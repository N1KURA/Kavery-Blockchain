//! Драйвер zk-контура: Poseidon-дерево над реальными Accounts, сборка
//! свидетеля перехода, генерация и верификация доказательства.
//!
//! Дерево: ключевой список задаётся ЯВНО. Шаг В (CLI `zk-prove`): объединение
//! адресов пары состояний. Шаг Г (эпоха): адреса КОНЕЧНОГО состояния эпохи —
//! один ключевой список на все шаги эпохи, корни соседних шагов сцепляются
//! (аккаунты не удаляются, созданные остаются — список покрывает всю эпоху).
//! Лист существующего аккаунта — Poseidon(тег, баланс, nonce, адрес);
//! отсутствующего — ноль поля.
//!
//! SRS и ключи кэшируются в процессе; шаг Г добавляет сериализацию SRS в
//! файл ([`save_keys`]/[`load_keys`]): VK детерминированно пересчитывается
//! из загруженного SRS в другом процессе — доказательство верифицируется
//! там, где приватных данных нет.

use std::sync::OnceLock;

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use ff::PrimeField;
use halo2_proofs::pasta::Fp;
use halo2_proofs::pasta::vesta::Affine;
use halo2_proofs::plonk::{create_proof, keygen_pk, keygen_vk, verify_proof, ProvingKey, VerifyingKey};
use halo2_proofs::poly::commitment::Params;
use halo2_proofs::transcript::{Blake2bRead, Blake2bWrite, Challenge255};
use rand::rngs::OsRng;

use super::circuit::{CreditPublic, CreditWitness, PublicInputs, StateTransitionCircuit, Witness};
use super::poseidon::{leaf_parts, tree_root, tree_root_and_path};
use super::{addr_to_fp, u64_to_fp, TREE_DEPTH};

/// Параметры доказательной системы: 2^12 строк достаточно (~2.9к занято).
pub const K: u32 = 12;

/// Переход: перевод с комиссией внутри одного блока.
#[derive(Clone, Debug)]
pub struct Transition {
    pub sender_addr: String,
    pub recipient_addr: String,
    pub amount: u64,
    pub fee: u64,
}

/// Свидетель перехода для драйвера (конкретные числа и пути).
#[derive(Clone, Debug)]
pub struct DriverWitness {
    pub sender_balance: u64,
    pub sender_nonce: u64,
    pub rec_balance: u64,
    pub rec_nonce: u64,
    pub rec_exists: bool,
    pub sender_pos: usize,
    pub rec_pos: usize,
    pub sender_old_sibs: Vec<Fp>,
    pub sender_new_sibs: Vec<Fp>,
    pub rec_old_sibs: Vec<Fp>,
    pub rec_new_sibs: Vec<Fp>,
}

/// SRS + ключи (лениво, один раз на процесс).
struct Keys {
    params: Params<Affine>,
    pk: ProvingKey<Affine>,
    vk: VerifyingKey<Affine>,
}

static KEYS: OnceLock<Keys> = OnceLock::new();

/// Круг с нулевым свидетелем — для keygen (VK зависит только от схемы).
fn dummy_circuit() -> StateTransitionCircuit {
    StateTransitionCircuit {
        public: PublicInputs {
            old_root: Fp::zero(),
            new_root: Fp::zero(),
            amount: Fp::zero(),
            fee: Fp::zero(),
            sender_addr: Fp::zero(),
            sender_new_balance: Fp::zero(),
            sender_new_nonce: Fp::zero(),
            rec_addr: Fp::zero(),
            rec_new_balance: Fp::zero(),
        },
        witness: Witness {
            sender_balance: Fp::zero(),
            sender_nonce: Fp::zero(),
            rec_balance: Fp::zero(),
            rec_nonce: Fp::zero(),
            sender_pos: 0,
            rec_pos: 0,
            rec_exists: false,
            sender_old_sibs: vec![Fp::zero(); TREE_DEPTH],
            sender_new_sibs: vec![Fp::zero(); TREE_DEPTH],
            rec_old_sibs: vec![Fp::zero(); TREE_DEPTH],
            rec_new_sibs: vec![Fp::zero(); TREE_DEPTH],
        },
    }
}

fn keys() -> &'static Keys {
    KEYS.get_or_init(|| {
        let params = Params::<Affine>::new(K);
        let dummy = dummy_circuit();
        let vk = keygen_vk(&params, &dummy).expect("vk");
        let pk = keygen_pk(&params, vk.clone(), &dummy).expect("pk");
        Keys { params, pk, vk }
    })
}

/// Лист дерева для слота ключевого списка: аккаунт есть — хэш полей,
/// нет — ноль поля (см. шапку модуля).
fn slot_leaf(addr: &str, acc: Option<&crate::state::Account>) -> Fp {
    match acc {
        Some(a) => leaf_parts(addr_to_fp(addr), u64_to_fp(a.balance), u64_to_fp(a.nonce)).1,
        None => Fp::zero(),
    }
}

/// Ключевой список: отсортированное объединение адресов двух состояний.
pub fn tree_keys(old: &crate::state::Accounts, new: &crate::state::Accounts) -> Vec<String> {
    let mut keys: std::collections::BTreeSet<String> = old.keys().cloned().collect();
    keys.extend(new.keys().cloned());
    keys.into_iter().collect()
}

/// Листы дерева над keys/state: аккаунт есть — хэш полей, нет — ноль поля.
/// v1.5.11.2: выделено из tree_at — один и тот же state нужен нескольким
/// путям (отправитель/получатель/корни), хэшировать все листы по разу.
fn leaves_of(keys: &[String], state: &crate::state::Accounts) -> Vec<Fp> {
    keys.iter()
        .map(|k| slot_leaf(k, state.get(k)))
        .collect()
}

/// (корень, лист, сиблинги, биты) для позиции pos в дереве над keys/state.
/// v1.5.11.2: Err вместо паники, если позиция вне дерева (глубина/листы).
fn tree_at(
    keys: &[String],
    state: &crate::state::Accounts,
    pos: usize,
) -> Result<(Fp, Fp, Vec<Fp>, Vec<bool>), String> {
    let leaves = leaves_of(keys, state);
    tree_at_leaves(&leaves, pos)
}

/// То же, но над ГОТОВЫМИ листами (без повторного хэширования состояния).
fn tree_at_leaves(
    leaves: &[Fp],
    pos: usize,
) -> Result<(Fp, Fp, Vec<Fp>, Vec<bool>), String> {
    let (root, sibs, bits) = tree_root_and_path(leaves, TREE_DEPTH, pos)?;
    let leaf = *leaves
        .get(pos)
        .ok_or_else(|| format!("позиция {pos} вне ключевого списка"))?;
    Ok((root, leaf, sibs, bits))
}

/// Собрать свидетель + публичные входы из пары состояний и перехода
/// НАД ЗАДАННЫМ ключевым списком (шаг Г: дерево эпохи фиксировано).
pub fn build_transition_on_keys(
    keys: &[String],
    accounts_old: &crate::state::Accounts,
    accounts_new: &crate::state::Accounts,
    tr: &Transition,
) -> Result<(Witness, PublicInputs, DriverWitness), String> {
    let sender_pos = keys
        .iter()
        .position(|k| k == &tr.sender_addr)
        .ok_or("отправитель не найден")?;
    let rec_pos = keys
        .iter()
        .position(|k| k == &tr.recipient_addr)
        .ok_or("получатель не найден")?;
    if sender_pos == rec_pos {
        return Err("перевод самому себе не доказывается этой схемой".to_string());
    }
    // v1.5.11.2: guard ЧИСТО от паники — число ключей обязано помещаться
    // в дерево глубины TREE_DEPTH (позиции листа = позиции в keys).
    if keys.len() > (1usize << TREE_DEPTH) {
        return Err(format!(
            "ключей {} больше листов дерева ({}) — zk-эпоха такой не строится, \
             увеличьте TREE_DEPTH",
            keys.len(),
            1usize << TREE_DEPTH
        ));
    }

    let sender_old = accounts_old.get(&tr.sender_addr);
    let rec_old = accounts_old.get(&tr.recipient_addr);
    let sender_new = accounts_new.get(&tr.sender_addr);
    let rec_new = accounts_new.get(&tr.recipient_addr);
    let sender_balance = sender_old.map(|a| a.balance).unwrap_or(0);
    let sender_nonce = sender_old.map(|a| a.nonce).unwrap_or(0);
    let rec_balance = rec_old.map(|a| a.balance).unwrap_or(0);
    let rec_nonce = rec_old.map(|a| a.nonce).unwrap_or(0);
    let rec_exists = rec_old.is_some();

    // v1.5.11.2: листы каждого состояния хэшируются РОВНО ОДИН раз (раньше
    // шесть вызовов tree_at пересчитывали все листы дерева на каждый путь —
    // при глубине 12 и сотнях аккаунтов это квадратично тормозило эпоху).
    let leaves_old = leaves_of(keys, accounts_old);
    let leaves_new = leaves_of(keys, accounts_new);
    let (_, _, sender_old_sibs, _) = tree_at_leaves(&leaves_old, sender_pos)?;
    let (_, _, sender_new_sibs, _) = tree_at_leaves(&leaves_new, sender_pos)?;
    let (_, _, rec_old_sibs, _) = tree_at_leaves(&leaves_old, rec_pos)?;
    let (_, _, rec_new_sibs, _) = tree_at_leaves(&leaves_new, rec_pos)?;

    let sender_addr = addr_to_fp(&tr.sender_addr);
    let rec_addr = addr_to_fp(&tr.recipient_addr);
    let amount = u64_to_fp(tr.amount);
    let fee = u64_to_fp(tr.fee);
    // v1.3.22: wrapping_sub — семантика поля Fp (арифметика по модулю),
    // как в release. Перевод в минус уходит «в wrap», range-check НЕ
    // пройдёт и верификация отвергнет такое доказательство (тест
    // underflow_rejected рассчитан именно на эту семантику; в debug
    // без wrapping вычитание паниковало раньше проверки диапазона).
    let new_bal = u64_to_fp(sender_balance.wrapping_sub(tr.amount).wrapping_sub(tr.fee));
    let new_nonce = u64_to_fp(sender_nonce + 1);
    let rec_new_bal = u64_to_fp(rec_balance + tr.amount);

    let witness = Witness {
        sender_balance: u64_to_fp(sender_balance),
        sender_nonce: u64_to_fp(sender_nonce),
        rec_balance: u64_to_fp(rec_balance),
        rec_nonce: u64_to_fp(rec_nonce),
        sender_pos,
        rec_pos,
        rec_exists,
        sender_old_sibs,
        sender_new_sibs,
        rec_old_sibs,
        rec_new_sibs,
    };
    // корни Poseidon-деревьев — публичные входы доказательства. Шаг Г:
    // корни ОБЯЗАНЫ считаться над ЗАДАННЫМ деревом эпохи (keys), иначе
    // соседние шаги не сцепятся (позиции/пути уже над ним); корень не
    // зависит от того, с какой позиции его считать.
    let (old_root, _, _, _) = tree_at_leaves(&leaves_old, sender_pos)?;
    let (new_root, _, _, _) = tree_at_leaves(&leaves_new, sender_pos)?;
    let public = PublicInputs {
        old_root,
        new_root,
        amount,
        fee,
        sender_addr,
        sender_new_balance: new_bal,
        sender_new_nonce: new_nonce,
        rec_addr,
        rec_new_balance: rec_new_bal,
    };
    let dw = DriverWitness {
        sender_balance,
        sender_nonce,
        rec_balance,
        rec_nonce,
        rec_exists,
        sender_pos,
        rec_pos,
        sender_old_sibs: witness.sender_old_sibs.clone(),
        sender_new_sibs: witness.sender_new_sibs.clone(),
        rec_old_sibs: witness.rec_old_sibs.clone(),
        rec_new_sibs: witness.rec_new_sibs.clone(),
    };
    Ok((witness, public, dw))
}

/// Собрать переход над объединением адресов пары состояний (шаг В, CLI).
pub fn build_transition(
    accounts_old: &crate::state::Accounts,
    accounts_new: &crate::state::Accounts,
    tr: &Transition,
) -> Result<(Witness, PublicInputs, DriverWitness), String> {
    let keys = tree_keys(accounts_old, accounts_new);
    build_transition_on_keys(&keys, accounts_old, accounts_new, tr)
}

/// Корни Poseidon-дерева для пары состояний (публичные входы доказательства).
pub fn poseidon_roots(
    accounts_old: &crate::state::Accounts,
    accounts_new: &crate::state::Accounts,
) -> Result<(Fp, Fp), String> {
    let keys = tree_keys(accounts_old, accounts_new);
    if keys.len() > (1usize << TREE_DEPTH) {
        return Err(format!(
            "ключей {} больше листов дерева ({})",
            keys.len(),
            1usize << TREE_DEPTH
        ));
    }
    let leaves_old = leaves_of(&keys, accounts_old);
    let leaves_new = leaves_of(&keys, accounts_new);
    let (ro, _, _, _) = tree_at_leaves(&leaves_old, 0)?;
    let (rn, _, _, _) = tree_at_leaves(&leaves_new, 0)?;
    Ok((ro, rn))
}

/// Корень состояния НАД ЗАДАННЫМ ключевым списком → hex (шаг Г). Отсутствующие
/// аккаунты — нулевые слоты; дерево эпохи фиксировано ключами конца эпохи.
pub fn poseidon_root_hex(accounts: &crate::state::Accounts, keys: &[String]) -> String {
    let leaves: Vec<Fp> = keys.iter().map(|k| slot_leaf(k, accounts.get(k))).collect();
    fp_hex(&tree_root(&leaves, TREE_DEPTH))
}

/// hex (LE-представление, 32 байта) → поле. Обратно к [`fp_hex`].
pub fn fp_of_hex(s: &str) -> Result<Fp, String> {
    let b = hex::decode(s).map_err(|e| format!("hex корня: {e}"))?;
    if b.len() != 32 {
        return Err(format!("корень: ожидалось 32 байта, получено {}", b.len()));
    }
    let mut repr = [0u8; 32];
    repr.copy_from_slice(&b);
    Ok(Fp::from_repr(repr).unwrap_or(Fp::zero()))
}

/// Поле → u64 (значение обязано помещаться в 64 бита — так строятся шаги).
pub fn fp_to_u64(v: &Fp) -> Result<u64, String> {
    let repr = v.to_repr();
    if repr[8..].iter().any(|b| *b != 0) {
        return Err("значение поля не помещается в 64 бита".to_string());
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(&repr[..8]);
    Ok(u64::from_le_bytes(b))
}

/// Свидетель + публичные входы кредитного шага (шаг Г): пропозер получает
/// комиссии+эмиссию блока (delta), nonce не меняется. Дерево — над keys эпохи.
pub fn build_credit_on_keys(
    keys: &[String],
    accounts_old: &crate::state::Accounts,
    accounts_new: &crate::state::Accounts,
    addr: &str,
    delta: u64,
) -> Result<(CreditWitness, CreditPublic), String> {
    let pos = keys
        .iter()
        .position(|k| k == addr)
        .ok_or("пропозер не найден в дереве эпохи")?;
    let old_bal = accounts_old.get(addr).map(|a| a.balance).unwrap_or(0);
    let nonce = accounts_old.get(addr).map(|a| a.nonce).unwrap_or(0);
    let new_bal = accounts_new.get(addr).map(|a| a.balance).unwrap_or(0);
    if old_bal.checked_add(delta) != Some(new_bal) {
        return Err(format!("кредит не сходится: {old_bal}+{delta} != {new_bal}"));
    }
    // v1.5.11.2: листы хэшируются по разу на состояние (см. build_transition_on_keys)
    let leaves_old = leaves_of(keys, accounts_old);
    let leaves_new = leaves_of(keys, accounts_new);
    let (old_root, _, old_sibs, _) = tree_at_leaves(&leaves_old, pos)?;
    let (new_root, _, new_sibs, _) = tree_at_leaves(&leaves_new, pos)?;
    Ok((
        CreditWitness {
            old_balance: u64_to_fp(old_bal),
            nonce: u64_to_fp(nonce),
            pos,
            old_sibs,
            new_sibs,
        },
        CreditPublic {
            old_root,
            new_root,
            addr: addr_to_fp(addr),
            delta: u64_to_fp(delta),
            new_balance: u64_to_fp(new_bal),
        },
    ))
}

/// Доказать переход. Возвращает (блоб доказательства, публичная строка).
pub fn prove(
    witness: Witness,
    public: PublicInputs,
) -> Result<(Vec<u8>, Vec<Fp>), String> {
    let k = keys();
    let row = public.to_row();
    let circuit = StateTransitionCircuit { public, witness };
    let mut transcript = Blake2bWrite::<_, Affine, Challenge255<_>>::init(vec![]);
    create_proof(
        &k.params,
        &k.pk,
        &[circuit],
        &[&[&row]],
        OsRng,
        &mut transcript,
    )
    .map_err(|e| format!("доказательство не построено: {e:?}"))?;
    Ok((transcript.finalize(), row))
}

/// Верифицировать доказательство против публичной строки.
pub fn verify(proof: &[u8], public: &[Fp]) -> bool {
    let k = keys();
    let mut transcript = Blake2bRead::<_, Affine, Challenge255<_>>::init(proof);
    verify_proof(
        &k.params,
        &k.vk,
        halo2_proofs::plonk::SingleVerifier::new(&k.params),
        &[&[public]],
        &mut transcript,
    )
    .is_ok()
}

/// Поле → hex (каноническое представление little-endian) — для логов/CLI.
pub fn fp_hex(v: &Fp) -> String {
    hex::encode(v.to_repr())
}

// ═════════════════════════════════════════════════════════════════════════════
// Шаг Г: zk-эпоха — доказательство перехода состояния ЦЕЛОЙ ЭПОХИ
// (чекпоинт..чекпоинт], встраиваемое в чекпоинт. Входящая нода верифицирует
// доказательства вместо истории: блоки до чекпоинта не передаются.
// ═════════════════════════════════════════════════════════════════════════════

/// Шаг эпохи: сериализуемые публичные входы + доказательство (hex).
/// Пустой proof — режим структуры (--steps-only / сухая сборка в тестах).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum ZkStep {
    /// T2 (круг шага В): перевод.
    Transfer {
        old_root: String,
        new_root: String,
        amount: u64,
        fee: u64,
        sender_addr: String,
        sender_new_balance: u64,
        sender_new_nonce: u64,
        rec_addr: String,
        rec_new_balance: u64,
        proof: String,
    },
    /// T1 (круг шага Г): кредит комиссий+эмиссии пропозеру за блок.
    Credit {
        old_root: String,
        new_root: String,
        addr: String,
        delta: u64,
        new_balance: u64,
        proof: String,
    },
}

impl ZkStep {
    /// (старый корень, новый корень) — связка цепочки шагов.
    pub fn roots(&self) -> Result<(String, String), String> {
        match self {
            ZkStep::Transfer { old_root, new_root, .. }
            | ZkStep::Credit { old_root, new_root, .. } => Ok((old_root.clone(), new_root.clone())),
        }
    }

    fn proof_mut(&mut self) -> &mut String {
        match self {
            ZkStep::Transfer { proof, .. } | ZkStep::Credit { proof, .. } => proof,
        }
    }

    /// Публичная строка шага (порядок полей — как в соответствующем круге).
    pub fn row(&self) -> Result<Vec<Fp>, String> {
        let root = |s: &str, tag: &str| fp_of_hex(s).map_err(|e| format!("{tag}: {e}"));
        match self {
            ZkStep::Transfer {
                old_root,
                new_root,
                amount,
                fee,
                sender_addr,
                sender_new_balance,
                sender_new_nonce,
                rec_addr,
                rec_new_balance,
                ..
            } => Ok(PublicInputs {
                old_root: root(old_root, "old_root")?,
                new_root: root(new_root, "new_root")?,
                amount: u64_to_fp(*amount),
                fee: u64_to_fp(*fee),
                sender_addr: addr_to_fp(sender_addr),
                sender_new_balance: u64_to_fp(*sender_new_balance),
                sender_new_nonce: u64_to_fp(*sender_new_nonce),
                rec_addr: addr_to_fp(rec_addr),
                rec_new_balance: u64_to_fp(*rec_new_balance),
            }
            .to_row()),
            ZkStep::Credit {
                old_root,
                new_root,
                addr,
                delta,
                new_balance,
                ..
            } => Ok(CreditPublic {
                old_root: root(old_root, "old_root")?,
                new_root: root(new_root, "new_root")?,
                addr: addr_to_fp(addr),
                delta: u64_to_fp(*delta),
                new_balance: u64_to_fp(*new_balance),
            }
            .to_row()),
        }
    }

    /// Верифицировать доказательство шага против его публичных входов.
    pub fn verify_proof(&self) -> Result<bool, String> {
        let row = self.row()?;
        let proof_hex = match self {
            ZkStep::Transfer { proof, .. } | ZkStep::Credit { proof, .. } => proof,
        };
        if proof_hex.is_empty() {
            return Err("шаг без доказательства".to_string());
        }
        let proof = hex::decode(proof_hex).map_err(|e| format!("proof hex: {e}"))?;
        Ok(match self {
            ZkStep::Transfer { .. } => verify(&proof, &row),
            ZkStep::Credit { .. } => super::circuit::verify_credit(&proof, &row),
        })
    }
}

/// zk-эпоха, встроенная в чекпоинт. НЕ входит в канон подписи: подписант
/// ручается за РЕЗУЛЬТАТ (poseidon_root в каноне), а шаги связываются
/// корнями и проверяются доказательствами — несоответствие обнаруживается.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZkEpoch {
    /// Ключевой список дерева эпохи = адреса КОНЕЧНОГО состояния (отсорт.).
    pub keys: Vec<String>,
    /// Корень НАЧАЛЬНОГО состояния эпохи над keys — проверяющий ПЕРЕСЧИТЫВАЕТ
    /// его из генезиса (первая эпоха) или снапшота предыдущего чекпоинта.
    pub start_root: String,
    /// Состояние на КОНЕЦ эпохи (= высота чекпоинта). В прототипе мало —
    /// по нему проверяющий воспроизводит оба корня без истории блоков.
    pub zk_snap: crate::state::Accounts,
    /// Шаги эпохи в порядке применения (связаны корнями).
    pub steps: Vec<ZkStep>,
}

/// Статистика построения эпохи (логи/CLI).
#[derive(Clone, Debug, Default)]
pub struct EpochStats {
    pub steps: usize,
    pub transfers: usize,
    pub credits: usize,
    pub prove_ms: u128,
    pub verify_us: u128,
    pub bytes: usize,
}

/// Подготовленный шаг: сериализуемая форма + witness для доказательства.
enum Prepared {
    T2(Witness, PublicInputs),
    T1(CreditWitness, CreditPublic),
}

/// Построить zk-эпоху (h−INTERVAL..h] по цепи. Блоки применяются ПРЯМО от
/// состояния начала эпохи (снапшот предыдущего чекпоинта / генезис) — БЕЗ
/// инверсии состояния, поэтому порядок tx в блоке не важен (в отличие от
/// поштучной инверсии шага В). Каждый шаг — перевод (T2) или кредит (T1).
/// Контроль: state_root конечного состояния = заголовку блока h (шаг А),
/// при h == вершине — ещё и живым аккаунтам.
/// `prove_steps = false` — только структура и связность (без доказательств).
pub fn build_epoch(
    chain: &crate::chain::Blockchain,
    h: u64,
    start: &crate::state::Accounts,
    prove_steps: bool,
) -> Result<(ZkEpoch, EpochStats), String> {
    const INTERVAL: u64 = crate::checkpoint::CHECKPOINT_INTERVAL;
    if h == 0 || h % INTERVAL != 0 {
        return Err(format!("высота {h} не кратна {INTERVAL}"));
    }
    if h > chain.height() {
        return Err(format!("высота {h} выше вершины {}", chain.height()));
    }
    let block_h = chain
        .block_by_height(h)
        .ok_or_else(|| format!("нет блока {h}"))?;

    // ── проход 1: прямое применение блоков эпохи, границы шагов
    enum StepKind {
        Transfer(Transition),
        Credit { addr: String, delta: u64 },
    }
    let mut cur = start.clone();
    let mut seq: Vec<(crate::state::Accounts, crate::state::Accounts, StepKind)> = Vec::new();
    for k in (h - INTERVAL + 1)..=h {
        let block = chain
            .block_by_height(k)
            .ok_or_else(|| format!("нет блока {k}"))?;
        let mut fee_total = 0u64;
        for tx in &block.transactions {
            if tx.is_gov() {
                continue; // gov меняет состав валидаторов, не состояние
            }
            let old = cur.clone();
            crate::state::apply_tx(&mut cur, tx)
                .map_err(|e| format!("блок {k}: прямое применение tx: {e}"))?;
            fee_total = fee_total
                .checked_add(tx.fee)
                .ok_or("переполнение суммарной комиссии")?;
            seq.push((
                old,
                cur.clone(),
                StepKind::Transfer(Transition {
                    sender_addr: tx.from.clone(),
                    recipient_addr: tx.to.clone(),
                    amount: tx.amount,
                    fee: tx.fee,
                }),
            ));
        }
        let old = cur.clone();
        crate::state::credit_fees(&mut cur, &block.header.proposer, fee_total);
        let reward = crate::emission::reward_for_height(k);
        if reward > 0 {
            crate::state::credit_emission(&mut cur, &block.header.proposer, reward);
        }
        seq.push((
            old,
            cur.clone(),
            StepKind::Credit {
                addr: block.header.proposer.clone(),
                delta: fee_total + reward,
            },
        ));
    }
    // ── контроль против цепи: state_root заголовка блока h (шаг А)
    let sha_final = crate::state::state_root(&cur);
    match &block_h.header.state_root {
        Some(sr) if *sr == sha_final => {}
        _ => {
            return Err(
                "конечное состояние эпохи не сходится с state_root заголовка блока h".to_string(),
            )
        }
    }
    if h == chain.height() && &cur != chain.accounts() {
        return Err("конечное состояние эпохи не сходится с живыми аккаунтами".to_string());
    }

    // ── дерево эпохи: ключи КОНЕЧНОГО состояния (аккаунты не удаляются,
    //    созданные остаются — список покрывает все состояния эпохи)
    let keys: Vec<String> = cur.keys().cloned().collect();
    // v1.5.11.2: честный guard ДО всякой работы — раньше переполнение дерева
    // ловилось паникой в фоновом потоке (индекс листа ≥ 1 << TREE_DEPTH).
    if keys.len() > (1usize << TREE_DEPTH) {
        return Err(format!(
            "аккаунтов {} больше листов zk-дерева ({}) — эпоха {h} не строится; \
             сеть больше расчётной ёмкости схемы (TREE_DEPTH {})",
            keys.len(),
            1usize << TREE_DEPTH,
            TREE_DEPTH
        ));
    }
    let start_root = poseidon_root_hex(start, &keys);

    // ── проход 2: свидетели и сериализуемые шаги над деревом эпохи
    let mut prepared: Vec<(ZkStep, Prepared)> = Vec::with_capacity(seq.len());
    let mut stats = EpochStats::default();
    for (old, new, kind) in &seq {
        let (step, prep) = match kind {
            StepKind::Transfer(tr) => {
                stats.transfers += 1;
                let (witness, public, _dw) = build_transition_on_keys(&keys, old, new, tr)?;
                (
                    ZkStep::Transfer {
                        old_root: fp_hex(&public.old_root),
                        new_root: fp_hex(&public.new_root),
                        amount: tr.amount,
                        fee: tr.fee,
                        sender_addr: tr.sender_addr.clone(),
                        sender_new_balance: fp_to_u64(&public.sender_new_balance)?,
                        sender_new_nonce: fp_to_u64(&public.sender_new_nonce)?,
                        rec_addr: tr.recipient_addr.clone(),
                        rec_new_balance: fp_to_u64(&public.rec_new_balance)?,
                        proof: String::new(),
                    },
                    Prepared::T2(witness, public),
                )
            }
            StepKind::Credit { addr, delta } => {
                stats.credits += 1;
                let (witness, public) = build_credit_on_keys(&keys, old, new, addr, *delta)?;
                (
                    ZkStep::Credit {
                        old_root: fp_hex(&public.old_root),
                        new_root: fp_hex(&public.new_root),
                        addr: addr.clone(),
                        delta: *delta,
                        new_balance: fp_to_u64(&public.new_balance)?,
                        proof: String::new(),
                    },
                    Prepared::T1(witness, public),
                )
            }
        };
        stats.steps += 1;
        prepared.push((step, prep));
    }
    // связность шагов: новый корень каждого = старому корню следующего
    for w in prepared.windows(2) {
        let (_, a_new) = w[0].0.roots()?;
        let (b_old, _) = w[1].0.roots()?;
        if a_new != b_old {
            return Err("цепочка шагов эпохи разорвана".to_string());
        }
    }

    // ── доказательства (если запрошены) + верификация каждого
    // Ф3 плана TPS — ГЛАВНЫЙ рычаг пропускной способности. Шаги эпохи
    // НЕЗАВИСИМЫ (каждый — отдельный экземпляр круга со своими свидетелями,
    // связность обеспечивают корни Позиона на границах шагов), а SRS/ключи
    // общие на весь процесс (OnceLock) — поэтому доказательства строятся
    // ПАРАЛЛЕЛЬНО в rayon: число одновременных задач ограничивает глобальный
    // пул (= числу ядер), порядок шагов par_iter сохраняет по индексам.
    // Раньше шаги доказывались строго последовательно — один поток давал
    // потолок ~3 TPS независимо от числа ядер.
    if prove_steps {
        let t0 = std::time::Instant::now();
        let proofs: Vec<Result<(Vec<u8>, Vec<Fp>), String>> = prepared
            .par_iter()
            .map(|(_, prep)| match prep {
                Prepared::T2(w, p) => prove(w.clone(), p.clone()),
                Prepared::T1(w, p) => super::circuit::prove_credit(w.clone(), p.clone()),
            })
            .collect();
        for ((step, prep), res) in prepared.iter_mut().zip(proofs) {
            let (proof, row) = res?;
            let t1 = std::time::Instant::now();
            let ok = match prep {
                Prepared::T2(..) => verify(&proof, &row),
                Prepared::T1(..) => super::circuit::verify_credit(&proof, &row),
            };
            stats.verify_us += t1.elapsed().as_micros();
            if !ok {
                return Err("шаг эпохи не верифицировался после генерации".to_string());
            }
            stats.bytes += proof.len();
            *step.proof_mut() = hex::encode(&proof);
        }
        stats.prove_ms = t0.elapsed().as_millis();
    }

    let zk = ZkEpoch {
        keys,
        start_root,
        zk_snap: cur,
        steps: prepared.into_iter().map(|(s, _)| s).collect(),
    };
    Ok((zk, stats))
}

/// Состояние на высоте h ПРЯМЫМ применением блоков от генезиса (CLI/тесты:
/// у файла цепи есть вся история). h == 0 → genesis-аккаунты.
pub fn state_at_by_forward(
    chain: &crate::chain::Blockchain,
    h: u64,
) -> Result<crate::state::Accounts, String> {
    if h > chain.height() {
        return Err(format!("высота {h} выше вершины {}", chain.height()));
    }
    let mut accs = chain.genesis_accounts();
    for k in 1..=h {
        let block = chain
            .block_by_height(k)
            .ok_or_else(|| format!("нет блока {k}"))?;
        let mut fee = 0u64;
        for tx in &block.transactions {
            if tx.is_gov() {
                continue;
            }
            crate::state::apply_tx(&mut accs, tx).map_err(|e| format!("блок {k}: {e}"))?;
            fee = fee.checked_add(tx.fee).ok_or("переполнение комиссии")?;
        }
        crate::state::credit_fees(&mut accs, &block.header.proposer, fee);
        let reward = crate::emission::reward_for_height(k);
        if reward > 0 {
            crate::state::credit_emission(&mut accs, &block.header.proposer, reward);
        }
    }
    Ok(accs)
}

/// Верификация с ЯВНЫМИ параметрами/VK (шаг Г: SRS между процессами).
pub fn verify_with(
    params: &Params<Affine>,
    vk: &VerifyingKey<Affine>,
    proof: &[u8],
    public: &[Fp],
) -> bool {
    let mut transcript = Blake2bRead::<_, Affine, Challenge255<_>>::init(proof);
    verify_proof(
        params,
        vk,
        halo2_proofs::plonk::SingleVerifier::new(params),
        &[&[public]],
        &mut transcript,
    )
    .is_ok()
}

/// Сохранить SRS (params) в файл — шаг Г: SRS больше не живёт только в
/// процессе. Ключи VK в halo2 0.3.5 не сериализуются — VK детерминированно
/// пересчитывается из SRS тем же кругом ([`load_keys`]), в том числе в
/// другом процессе.
pub fn save_keys(path: &std::path::Path) -> std::io::Result<()> {
    let k = keys();
    let mut buf = Vec::new();
    k.params.write(&mut buf)?;
    std::fs::write(path, buf)
}

/// Загрузить SRS из файла и пересчитать VK круга (детерминированно).
pub fn load_keys(path: &std::path::Path) -> Result<(Params<Affine>, VerifyingKey<Affine>), String> {
    let data = std::fs::read(path).map_err(|e| format!("SRS: {e}"))?;
    let mut cur = std::io::Cursor::new(data);
    let params = Params::<Affine>::read(&mut cur).map_err(|e| format!("SRS не читается: {e}"))?;
    let vk = keygen_vk(&params, &dummy_circuit()).map_err(|e| format!("vk: {e:?}"))?;
    Ok((params, vk))
}

/// Переход по РЕАЛЬНОМУ блоку: состояние ДО блока восстанавливается
/// инверсией (в chain.rs применяли txs → fees → emission, значит назад —
/// emission → fees → txs в обратном порядке; v1.3.24: эмиссия восстановлена),
/// с контрольной пере-аппликацией. Доказывается последняя не-gov транзакция блока.
pub fn transition_for_block(
    chain: &crate::chain::Blockchain,
    h: u64,
) -> Result<(Witness, PublicInputs), String> {
    if h == 0 || h > chain.height() {
        return Err(format!("высота {h} вне цепи (вершина {})", chain.height()));
    }
    // ХВОСТ №1 (разобран в шаге Г): инверсия откатывает состояние ВЕРШИНЫ,
    // поэтому база корректна только для h == вершины. Исторический h < tip
    // раньше «молча не сходился» с невнятной ошибкой — теперь честный отказ:
    // исторических состояний у узла нет (для эпох — build_epoch, прямой проход).
    if h != chain.height() {
        return Err(format!(
            "инверсия восстанавливает состояние из вершины: доказуем только блок \
             вершины (h = {h}, вершина {}) — исторические состояния узел не хранит",
            chain.height()
        ));
    }
    let block = chain
        .block_by_height(h)
        .ok_or_else(|| format!("нет блока {h}"))?;
    let mut old_accounts = chain.accounts().clone();
    let proposer = block.header.proposer.clone();
    let reward = crate::emission::reward_for_height(h);
    let mut undo_credit = |accs: &mut crate::state::Accounts, addr: &str, amt: u64| {
        if let Some(a) = accs.get_mut(addr) {
            a.balance = a.balance.saturating_sub(amt);
        }
    };
    if reward > 0 {
        undo_credit(&mut old_accounts, &proposer, reward);
    }
    let total_fee: u64 = block
        .transactions
        .iter()
        .filter(|tx| !tx.is_gov())
        .map(|tx| tx.fee)
        .sum();
    if total_fee > 0 {
        undo_credit(&mut old_accounts, &proposer, total_fee);
    }
    for tx in block.transactions.iter().rev() {
        if tx.is_gov() {
            continue;
        }
        if let Some(a) = old_accounts.get_mut(&tx.from) {
            a.balance += tx.amount + tx.fee;
            a.nonce = a.nonce.saturating_sub(1);
        }
        if let Some(a) = old_accounts.get_mut(&tx.to) {
            a.balance = a.balance.saturating_sub(tx.amount);
            if a.balance == 0 && a.nonce == 0 {
                old_accounts.remove(&tx.to);
            }
        }
    }
    // контроль честности инверсии: пере-аппликация обязана дать текущее состояние
    {
        let mut check = old_accounts.clone();
        for tx in &block.transactions {
            if !tx.is_gov() {
                crate::state::apply_tx(&mut check, tx)
                    .map_err(|e| format!("инверсия не сходится (tx): {e}"))?;
            }
        }
        let fee: u64 = block
            .transactions
            .iter()
            .filter(|tx| !tx.is_gov())
            .map(|tx| tx.fee)
            .sum();
        crate::state::credit_fees(&mut check, &proposer, fee);
        if reward > 0 {
            crate::state::credit_emission(&mut check, &proposer, reward);
        }
        if &check != chain.accounts() {
            return Err("инверсия состояния не сходится с цепью".to_string());
        }
    }
    let tx = block
        .transactions
        .iter()
        .rev()
        .find(|tx| !tx.is_gov())
        .ok_or("в блоке нет транзакций — схема доказывает перевод")?;
    // граница схемы шага В: пара переходов (отправитель, получатель) учитывает
    // только эффект транзакции. Если пропозер блока — участник перевода, его
    // баланс изменили ЕЩЁ и комиссия с наградой — такие блоки отвергаем честно
    // (шаг Г расширит круг на третий лист — зачисления пропозера).
    if block.header.proposer == tx.from || block.header.proposer == tx.to {
        return Err(format!(
            "пропозер блока {} — участник перевода: комиссия и награда блока \
             не входят в пару переходов (шаг Г); возьмите блок, скреплённый третьей стороной",
            &block.header.proposer[..10.min(block.header.proposer.len())]
        ));
    }
    let tr = Transition {
        sender_addr: tx.from.clone(),
        recipient_addr: tx.to.clone(),
        amount: tx.amount,
        fee: tx.fee,
    };
    let (witness, public, _dw) = build_transition(&old_accounts, chain.accounts(), &tr)?;
    Ok((witness, public))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use crate::state::{Account, Accounts};

    fn accounts(pairs: &[(&str, u64, u64)]) -> Accounts {
        pairs
            .iter()
            .map(|(a, b, n)| (a.to_string(), Account { balance: *b, nonce: *n }))
            .collect::<BTreeMap<_, _>>()
    }

    fn transition_case() -> (Accounts, Accounts, Transition) {
        let a = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let b = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let c = "0xcccccccccccccccccccccccccccccccccccccccc";
        let old = accounts(&[(a, 1_000, 0), (b, 500, 2), (c, 7, 0)]);
        // перевод a→b: 100 + комиссия 10
        let new = accounts(&[(a, 890, 1), (b, 600, 2), (c, 7, 0)]);
        let tr = Transition {
            sender_addr: a.to_string(),
            recipient_addr: b.to_string(),
            amount: 100,
            fee: 10,
        };
        (old, new, tr)
    }

    /// Отладка: какие гейты нарушены на честном свидетеле (MockProver).
    #[test]
    fn debug_mock_satisfiability() {
        let (old, new, tr) = transition_case();
        let (witness, public, _dw) = build_transition(&old, &new, &tr).unwrap();
        let row = public.to_row();
        let circuit = StateTransitionCircuit { public, witness };
        let prover = halo2_proofs::dev::MockProver::run(K, &circuit, vec![row]).unwrap();
        if let Err(failures) = prover.verify() {
            for f in &failures {
                eprintln!("VIOLATION: {f:?}");
            }
            panic!("нарушений быть не должно");
        }
    }

    #[test]
    fn poseidon_roots_reflect_changes() {
        let (old, new, _tr) = transition_case();
        let (ro, rn) = poseidon_roots(&old, &new).unwrap();
        assert_ne!(ro, rn, "перевод меняет корень Poseidon-дерева");
    }

    /// v1.5.11.2: переполнение дерева эпохи — честная ошибка, не паника.
    /// Ровно сценарий нагрузочного теста: аккаунтов больше листов дерева.
    #[test]
    fn oversized_key_set_is_honest_error() {
        // 300 адресов (> старых 256 листов при глубине 8; при глубине 12
        // тестовый переход строится нормально, а 4097 ключей — честный Err)
        let addr = |i: usize| format!("0x{:040x}", i + 0x1000);
        let mk = |n: usize| {
            (0..n)
                .map(|i| (addr(i), Account { balance: 1_000, nonce: 0 }))
                .collect::<Accounts>()
        };
        let old = mk(300);
        let mut new = old.clone();
        // перевод от первого ко второму
        new.get_mut(&addr(0)).unwrap().balance = 900;
        new.get_mut(&addr(0)).unwrap().nonce = 1;
        new.get_mut(&addr(1)).unwrap().balance = 1_100;
        let tr = Transition {
            sender_addr: addr(0),
            recipient_addr: addr(1),
            amount: 100,
            fee: 0,
        };
        let keys = tree_keys(&old, &new);
        let (w, p, _dw) = build_transition_on_keys(&keys, &old, &new, &tr).unwrap();
        assert!(verify(
            &prove(w.clone(), p.clone()).unwrap().0,
            &p.to_row()
        ));
        // 4097 ключей — за пределами дерева глубины 12
        let big_old = mk(4097);
        let big_new = big_old.clone();
        let big_keys = tree_keys(&big_old, &big_new);
        let err = build_transition_on_keys(&big_keys, &big_old, &big_new, &tr).unwrap_err();
        assert!(err.contains("листов"), "честный отказ: {err}");
        // и сборка корней пары тоже отказывается честно
        assert!(poseidon_roots(&big_old, &big_new).is_err());
    }

    /// v1.4.0 чат: переход «сообщение» (amount = 0, комиссия списывается,
    /// получатель создаётся с нулевым балансом — rec_exists = false)
    /// доказывается СУЩЕСТВУЮЩЕЙ схемой перевода — менять circuit не пришлось.
    #[test]
    fn message_transition_provable() {
        let a = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let b = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let old = accounts(&[(a, 1_000_000, 0)]);
        // сообщение a→b: комиссия 10_060 нит, получатель создаётся с нулём
        let new = accounts(&[(a, 989_940, 1), (b, 0, 0)]);
        let tr = Transition {
            sender_addr: a.to_string(),
            recipient_addr: b.to_string(),
            amount: 0,
            fee: 10_060,
        };
        let (witness, public, _dw) = build_transition(&old, &new, &tr).unwrap();
        let row = public.to_row();
        let circuit = StateTransitionCircuit { public, witness };
        let prover = halo2_proofs::dev::MockProver::run(K, &circuit, vec![row]).unwrap();
        assert!(
            prover.verify().is_ok(),
            "zk-шаг сообщения обязан доказываться схемой перевода (amount=0, новый получатель)"
        );
    }

    #[test]
    fn prove_and_verify_roundtrip() {
        let (old, new, tr) = transition_case();
        let (witness, public, _dw) = build_transition(&old, &new, &tr).unwrap();
        let (proof, row) = prove(witness, public.clone()).unwrap();
        assert!(verify(&proof, &row), "валидный переход обязан верифицироваться");
        // публичная строка согласована с полями PublicInputs
        assert_eq!(row, public.to_row());
    }

    #[test]
    fn tampered_root_rejected() {
        let (old, new, tr) = transition_case();
        let (witness, public, _dw) = build_transition(&old, &new, &tr).unwrap();
        let (proof, _row) = prove(witness, public.clone()).unwrap();
        // подменённый корень
        let mut bad = public.to_row();
        bad[1] = Fp::from(12345u64);
        assert!(!verify(&proof, &bad), "чужой new_root не проходит");
        // подменённая сумма
        let mut bad2 = public.to_row();
        bad2[2] = Fp::from(999u64);
        assert!(!verify(&proof, &bad2), "чужая сумма не проходит");
    }

    #[test]
    fn underflow_rejected() {
        let a = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let b = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let old = accounts(&[(a, 50, 0), (b, 500, 0)]);
        // a пытается перевести 100 при балансе 50 → уйдёт в минус
        let new = accounts(&[(a, 0, 1), (b, 600, 0)]);
        let tr = Transition { sender_addr: a.to_string(), recipient_addr: b.to_string(), amount: 100, fee: 10 };
        let (witness, public, _dw) = build_transition(&old, &new, &tr).unwrap();
        // halo2 не проверяет сатистируемость при создании: «доказательство»
        // построится, но НЕ верифицируется — range-check ловит минус на проверке
        let (proof, row) = prove(witness, public).unwrap();
        assert!(!verify(&proof, &row), "перевод в минус обязан отвергаться верификацией");
    }

    #[test]
    fn recipient_new_account_works() {
        let a = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let d = "0xdddddddddddddddddddddddddddddddddddddddd";
        let old = accounts(&[(a, 1_000, 0)]);
        let new = accounts(&[(a, 950, 1), (d, 50, 0)]);
        let tr = Transition { sender_addr: a.to_string(), recipient_addr: d.to_string(), amount: 50, fee: 0 };
        let (witness, public, _dw) = build_transition(&old, &new, &tr).unwrap();
        let (proof, row) = prove(witness, public).unwrap();
        assert!(verify(&proof, &row), "перевод новому аккаунту верифицируется");
    }

    #[test]
    fn wrong_public_nonce_rejected() {
        let (old, new, tr) = transition_case();
        let (witness, public, _dw) = build_transition(&old, &new, &tr).unwrap();
        let (proof, _row) = prove(witness, public.clone()).unwrap();
        let mut bad = public.to_row();
        bad[6] = u64_to_fp(99); // чужой новый nonce отправителя
        assert!(!verify(&proof, &bad));
    }
}
