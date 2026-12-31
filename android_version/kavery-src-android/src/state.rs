//! Состояние аккаунтов: балансы и nonce. Применение транзакций.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::tx::Transaction;
use crate::ChainError;

/// BTreeMap — детерминированный порядок ключей при сериализации.
pub type Accounts = BTreeMap<String, Account>;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Account {
    pub balance: u64,
    pub nonce: u64,
}

/// Проверить и применить транзакцию к состоянию.
///
/// Правила:
/// - nonce транзакции = текущий nonce отправителя (защита от replay);
/// - balance >= amount + fee;
/// - комиссия уходит валидатору (начисляется отдельно при применении блока);
/// - перевод самому себе допустим (сгорает только комиссия).
pub fn apply_tx(accounts: &mut Accounts, tx: &Transaction) -> Result<(), ChainError> {
    let sender = accounts
        .get(&tx.from)
        .ok_or_else(|| ChainError::invalid(format!("неизвестный отправитель {}", tx.from)))?;

    if sender.nonce != tx.nonce {
        return Err(ChainError::invalid(format!(
            "nonce не совпадает: ожидается {}, получен {}",
            sender.nonce, tx.nonce
        )));
    }
    let total = tx
        .amount
        .checked_add(tx.fee)
        .ok_or_else(|| ChainError::invalid("переполнение amount + fee"))?;
    if sender.balance < total {
        return Err(ChainError::invalid(format!(
            "недостаточно средств: {} < {}",
            sender.balance, total
        )));
    }

    let mut sender_acc = sender.clone();
    // Перевод самому себе: сумма ОСТАЁТСЯ у отправителя (v1.3.23), списывается
    // только комиссия — суммарный баланс сети инвариантен ЛЮБОЙ легальной
    // транзакции (раньше сумма самоперевода сгорала — противоречило
    // инварианту предложения и комментарию ниже).
    sender_acc.balance = sender_acc
        .balance
        .checked_sub(if tx.to == tx.from { tx.fee } else { total })
        .ok_or_else(|| ChainError::invalid("переполнение списания"))?;
    sender_acc.nonce += 1;
    accounts.insert(tx.from.clone(), sender_acc);

    // Перевод самому себе: отдельного зачисления не нужно — сумма уже
    // не списывалась (сгорает только комиссия, и та уходит пропозеру).
    if tx.to != tx.from {
        let mut receiver = accounts.get(&tx.to).cloned().unwrap_or_default();
        receiver.balance += tx.amount;
        accounts.insert(tx.to.clone(), receiver);
    }

    Ok(())
}

/// Начислить комиссии валидатору за блок. Комиссии — уже существующие
/// средства отправителей, новые монеты не создаются.
/// Аккаунт пропозера создаётся даже при нулевой комиссии (баланс 0):
/// так валидатор без genesis-alloc гарантированно есть в дереве эпохи.
pub fn credit_fees(accounts: &mut Accounts, proposer: &str, total_fee: u64) {
    let mut acc = accounts.get(proposer).cloned().unwrap_or_default();
    acc.balance += total_fee;
    accounts.insert(proposer.to_string(), acc);
}

/// Начислить валидатору НАГРАДУ ЭМИССИИ за скрепление блока (см. emission).
/// Сумма детерминирована высотой блока — все узлы сети начисляют одно и то же;
/// выплата вне графика невозможна: каждый узел проверяет state_root, который
/// считает по ТЕМ ЖЕ правилам. Это единственный легальный путь создания монет
/// после генезиса (v1.3.24); произвольного минта (API/gov/конфиг) не существует.
pub fn credit_emission(accounts: &mut Accounts, proposer: &str, reward: u64) {
    credit_fees(accounts, proposer, reward);
}

/// Суммарный баланс ВСЕХ аккаунтов — инвариант денежной политики v1.3.24:
/// переводы и комиссии его НЕ меняют (только двигают средства); меняют его
/// ровно две вещи — genesis-распределение и награда по графику эмиссии.
/// Проверяется в тестах на каждом блоке:
/// total_balance == genesis_alloc + emission::issued_through(высота).
pub fn total_balance(accounts: &Accounts) -> u64 {
    accounts.values().map(|a| a.balance).sum()
}

/// Корень Merkle-дерева состояния — шаг А zk-плана (state_root в заголовке
/// блока, см. block.rs). Лист аккаунта — SHA-256("acct|адрес|balance|nonce")
/// в hex; порядок листьев детерминирован (BTreeMap сортирует по адресу).
/// Корень считается поверх листьев тем же merkle_root, что и tx_root.
/// Пустое состояние → merkle_root(&[]) = SHA-256 пустой строки.
///
/// Префикс "acct|" отделяет листья состояния от листьев tx_root (там hex
/// идентификаторов транзакций) — деревья разных пространств не смешиваются.
pub fn state_root(accounts: &Accounts) -> String {
    let leaves: Vec<String> = accounts
        .iter()
        .map(|(addr, acc)| {
            crate::crypto::sha256_hex(
                format!("acct|{addr}|{}|{}", acc.balance, acc.nonce).as_bytes(),
            )
        })
        .collect();
    crate::merkle::merkle_root(&leaves)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KeyPair;
    use crate::tx::Transaction;

    fn funded_accounts(kp: &KeyPair, balance: u64) -> Accounts {
        let mut m = Accounts::new();
        m.insert(kp.address(), Account { balance, nonce: 0 });
        m
    }

    // ---------- state_root (шаг А) ----------

    #[test]
    fn state_root_deterministic() {
        let kp = KeyPair::random();
        let a = state_root(&funded_accounts(&kp, 1_000));
        let b = state_root(&funded_accounts(&kp, 1_000));
        assert_eq!(a, b, "одинаковое состояние — одинаковый корень");
        // пустое состояние = корень пустого набора листьев (как tx_root)
        let empty = Accounts::new();
        assert_eq!(state_root(&empty), crate::crypto::sha256_hex(b""));
        assert_ne!(a, state_root(&empty), "непустое состояние ≠ пустому");
    }

    #[test]
    fn state_root_changes_with_balance_and_nonce() {
        let kp = KeyPair::random();
        let r0 = state_root(&funded_accounts(&kp, 1_000));
        let mut accs = funded_accounts(&kp, 1_000);
        accs.get_mut(&kp.address()).unwrap().balance = 999;
        assert_ne!(r0, state_root(&accs), "изменение баланса меняет корень");
        accs.get_mut(&kp.address()).unwrap().balance = 1_000;
        accs.get_mut(&kp.address()).unwrap().nonce = 1;
        assert_ne!(r0, state_root(&accs), "изменение nonce меняет корень");
    }

    #[test]
    fn state_root_order_independent_but_set_sensitive() {
        // BTreeMap даёт одинаковый порядок для одинакового НАБОРА адресов —
        // корень зависит от содержимого, а не от порядка вставки.
        let k1 = KeyPair::from_hex(
            "1111111111111111111111111111111111111111111111111111111111111111",
        )
        .unwrap();
        let k2 = KeyPair::from_hex(
            "2222222222222222222222222222222222222222222222222222222222222222",
        )
        .unwrap();
        let mut a = Accounts::new();
        a.insert(k1.address(), Account { balance: 10, nonce: 0 });
        a.insert(k2.address(), Account { balance: 20, nonce: 1 });
        let mut b = Accounts::new();
        b.insert(k2.address(), Account { balance: 20, nonce: 1 });
        b.insert(k1.address(), Account { balance: 10, nonce: 0 });
        assert_eq!(state_root(&a), state_root(&b));
        // другой набор аккаунтов — другой корень
        a.remove(&k2.address());
        assert_ne!(state_root(&a), state_root(&b));
    }

    #[test]
    fn state_root_leaf_format_is_acct_prefixed() {
        // лист = sha256("acct|addr|bal|nonce") — прямой расчёт совпадает
        let kp = KeyPair::from_hex(
            "1111111111111111111111111111111111111111111111111111111111111111",
        )
        .unwrap();
        let leaf = crate::crypto::sha256_hex(
            format!("acct|{}|500|2", kp.address()).as_bytes(),
        );
        let mut accs = Accounts::new();
        accs.insert(kp.address(), Account { balance: 500, nonce: 2 });
        assert_eq!(state_root(&accs), leaf);
    }

    #[test]
    fn transfer_moves_funds_and_nonce() {
        let kp = KeyPair::random();
        let to = "0xreceiver".to_string();
        let mut accs = funded_accounts(&kp, 1_000);
        let mut tx = Transaction::new(kp.address(), to.clone(), 300, 5, 0);
        tx.sign_with(&kp);
        apply_tx(&mut accs, &tx).unwrap();
        assert_eq!(accs[&kp.address()].balance, 695);
        assert_eq!(accs[&kp.address()].nonce, 1);
        assert_eq!(accs[&to].balance, 300);
    }

    #[test]
    fn insufficient_funds_rejected() {
        let kp = KeyPair::random();
        let mut accs = funded_accounts(&kp, 10);
        let mut tx = Transaction::new(kp.address(), "0xr".into(), 100, 1, 0);
        tx.sign_with(&kp);
        assert!(apply_tx(&mut accs, &tx).is_err());
    }

    #[test]
    fn replay_rejected_by_nonce() {
        let kp = KeyPair::random();
        let mut accs = funded_accounts(&kp, 1_000);
        let mut tx = Transaction::new(kp.address(), "0xr".into(), 10, 1, 0);
        tx.sign_with(&kp);
        apply_tx(&mut accs, &tx).unwrap();
        assert!(apply_tx(&mut accs, &tx).is_err(), "повтор той же tx должен пасть");
    }

    #[test]
    fn unknown_sender_rejected() {
        let mut accs = Accounts::new();
        let kp = KeyPair::random();
        let mut tx = Transaction::new(kp.address(), "0xr".into(), 10, 1, 0);
        tx.sign_with(&kp);
        assert!(apply_tx(&mut accs, &tx).is_err());
    }

    #[test]
    fn self_transfer_moves_amount_only_fee_leaves() {
        // v1.3.23: самоперевод не сжигает сумму — списокывается только комиссия
        // (уходит пропозеру). Инвариант предложения соблюдается.
        let kp = KeyPair::random();
        let addr = kp.address();
        let mut accs = funded_accounts(&kp, 100);
        let mut tx = Transaction::new(addr.clone(), addr.clone(), 40, 2, 0);
        tx.sign_with(&kp);
        apply_tx(&mut accs, &tx).unwrap();
        assert_eq!(accs[&addr].balance, 98, "самоперевод: списана только комиссия 2");
        credit_fees(&mut accs, &"0x".repeat(20).as_str(), 2);
        assert_eq!(accs[&addr].balance, 98, "сумма у отправителя не изменилась");
        assert_eq!(total_balance(&accs), 100, "предложение неизменно");
    }

    /// v1.4.0 чат: сообщение (amount = 0) списывает только комиссию, nonce
    /// растёт, получатель создаётся с НУЛЕВЫМ балансом (нужен zk-шагу эпохи:
    /// дерево должно содержать и его лист), предложение инвариантно.
    #[test]
    fn message_moves_fee_only_and_creates_zero_receiver() {
        let kp = KeyPair::random();
        let to = "0x9999999999999999999999999999999999999999".to_string();
        let mut accs = funded_accounts(&kp, 100_000);
        let mut tx = Transaction::message_new(to.clone(), 10_060, 0, "01ff".into());
        tx.sign_with(&kp);
        apply_tx(&mut accs, &tx).unwrap();
        assert_eq!(accs[&kp.address()].balance, 100_000 - 10_060);
        assert_eq!(accs[&kp.address()].nonce, 1);
        assert_eq!(accs[&to].balance, 0, "получатель сообщения создаётся с нулём");
        credit_fees(&mut accs, "0x2222222222222222222222222222222222222222", 10_060);
        assert_eq!(total_balance(&accs), 100_000, "предложение неизменно");
    }

    /// v1.3.24: награда эмиссии начисляется пропозеру и ровно в размере графика
    /// (детерминирована высотой — все узлы начисляют одно и то же).
    #[test]
    fn emission_credit_is_deterministic() {
        let kp = KeyPair::from_hex(
            "3333333333333333333333333333333333333333333333333333333333333333",
        )
        .unwrap();
        let mut accs = Accounts::new();
        accs.insert(kp.address(), Account { balance: 0, nonce: 0 });
        let reward = crate::emission::reward_for_height(1);
        assert_eq!(reward, 2_500_000, "первая награда — 2.5 KERY");
        crate::state::credit_emission(&mut accs, &kp.address(), reward);
        assert_eq!(accs[&kp.address()].balance, 2_500_000);
        // инвариант предложения: genesis (0) + issued_through(1)
        assert_eq!(total_balance(&accs), crate::emission::issued_through(1));
    }

    /// Суммарный баланс сети инвариантен относительно любой легальной операции
    /// ПЕРЕВОДА: перевод/комиссии только двигают средства. Создать монету
    /// вне графика эмиссии не может ничто (пути минта отсутствуют в коде).
    #[test]
    fn supply_is_invariant_under_transfers_and_fees() {
        let k1 = KeyPair::from_hex(
            "1111111111111111111111111111111111111111111111111111111111111111",
        )
        .unwrap();
        let k2 = KeyPair::from_hex(
            "2222222222222222222222222222222222222222222222222222222222222222",
        )
        .unwrap();
        let mut accs = Accounts::new();
        accs.insert(k1.address(), Account { balance: 1_000, nonce: 0 });
        accs.insert(k2.address(), Account { balance: 7, nonce: 0 });
        let supply = total_balance(&accs);
        assert_eq!(supply, 1_007);
        // серия переводов с комиссиями — предложение неизменно
        for n in 0..5u64 {
            let mut tx = Transaction::new(k1.address(), k2.address(), 100, 3, n);
            tx.sign_with(&k1);
            apply_tx(&mut accs, &tx).unwrap();
            credit_fees(&mut accs, &k2.address(), tx.fee);
            assert_eq!(total_balance(&accs), supply, "шаг {n}: предложение изменилось!");
        }
        // перевод самому себе — тоже не меняет предложение
        let mut tx = Transaction::new(k1.address(), k1.address(), 50, 1, 5);
        tx.sign_with(&k1);
        apply_tx(&mut accs, &tx).unwrap();
        credit_fees(&mut accs, &k2.address(), tx.fee);
        assert_eq!(total_balance(&accs), supply);
    }
}
