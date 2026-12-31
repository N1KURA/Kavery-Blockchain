//! measure-kavery — П0: пере-снятие замеров C2.0 над реальными serde_json-
//! сериализациями прод-структур kavery 1.5.11.11 (тот же формат, что P2P
//! newline-JSON и файлы узла).
//!
//! Вывод: построчные `METRIC\t<имя>\t<значение>` — арифметику сводки считает
//! внешний python-скрипт (правило Части 0.1: числа — кодом, не в голове).

use kavery::block::Block;
use kavery::blockfile;
use kavery::chain::Blockchain;
use kavery::checkpoint::{Checkpoint, CheckpointSig};
use kavery::crypto::KeyPair;
use kavery::poa::ValidatorSet;
use kavery::p2p::PeerMsg;
use kavery::state::{state_root, Account, Accounts};
use kavery::tx::Transaction;
use std::collections::BTreeMap;
use std::time::Instant;

fn key(n: u64) -> KeyPair {
    let hex = format!("{n:064x}");
    KeyPair::from_hex(&hex).expect("ключ корректен")
}

fn json_len<T: serde::Serialize>(v: &T) -> usize {
    serde_json::to_vec(v).expect("сериализация").len()
}

/// Цепь из 3 валидаторов с alloc'ом, поднятая до высоты `to` (пустые блоки).
/// Время блоков — в прошлом с шагом 6 с (каденс MIN_BLOCK_GAP и «не будущее»).
fn chain3(to: u64) -> (Blockchain, Vec<KeyPair>) {
    let keys: Vec<KeyPair> = (1..=3).map(key).collect();
    let mut alloc = BTreeMap::new();
    for k in &keys {
        alloc.insert(k.address(), 1_000_000_000);
    }
    let mut chain = Blockchain::new(
        ValidatorSet::new(keys.iter().map(|k| k.address()).collect()),
        &alloc,
    )
    .expect("генезис");
    let now = kavery::now_ms();
    for h in 1..=to {
        let turn_owner = chain.validators().proposer_of(h);
        let kp = keys
            .iter()
            .find(|k| k.address() == turn_owner)
            .expect("turn-ключ");
        let ts = now.saturating_sub((to - h) * 6_000 + 60_000);
        let mut b = Block::seal_turn_root(h, chain.tip_hash(), vec![], kp, h, None);
        b.header.timestamp = ts;
        b.header.signature = kp.sign(Block::canonical(&b.header).as_bytes());
        b.hash = Block::compute_hash(&b.header);
        chain.append(b).expect("блок валиден");
    }
    (chain, keys)
}

/// Подписанный перевод 100 нит с комиссией 2.
fn signed_tx(from: &KeyPair, to: &str, nonce: u64) -> Transaction {
    let mut tx = Transaction::new(from.address(), to.to_string(), 100, 2, nonce);
    tx.sign_with(from);
    tx
}

fn main() {
    println!("METRIC\tkavery_version\t{}", kavery::VERSION);

    // ── Блоки: пустой и 500 tx ──────────────────────────────────────────
    let (chain, keys) = chain3(2);
    let empty = chain.block_by_height(2).unwrap().clone();
    println!("METRIC\tblock_empty_wire\t{}", json_len(&empty));
    println!("METRIC\tblock_empty_cert\t{}", blockfile::render_block(&empty).len());

    let gen = chain.block_by_height(0).unwrap().clone();
    println!("METRIC\tgenesis_wire\t{}", json_len(&gen));
    println!("METRIC\tgenesis_cert\t{}", blockfile::render_block(&gen).len());

    // Блок 500 tx: 500 подписанных переводов от k1 (nonce 0..499).
    let recv = "0x9999999999999999999999999999999999999999";
    let txs: Vec<Transaction> = (0..500).map(|i| signed_tx(&keys[0], recv, i)).collect();
    let mut b500 = Block::seal_turn_root(3, chain.tip_hash(), txs, &keys[1], 3, None);
    b500.header.timestamp = kavery::now_ms().saturating_sub(60_000);
    b500.header.signature = keys[1].sign(Block::canonical(&b500.header).as_bytes());
    b500.hash = Block::compute_hash(&b500.header);
    println!("METRIC\tblock500_tx\t{}", b500.transactions.len());
    println!("METRIC\tblock500_wire\t{}", json_len(&b500));
    println!("METRIC\tblock500_cert\t{}", blockfile::render_block(&b500).len());
    println!(
        "METRIC\tpeermsg_blocks_empty\t{}",
        json_len(&PeerMsg::Blocks { blocks: vec![empty.clone()], more: false })
    );
    println!(
        "METRIC\tpeermsg_blocks_500\t{}",
        json_len(&PeerMsg::Blocks { blocks: vec![b500.clone()], more: false })
    );

    // ── Файл цепи (journal::block_line) ─────────────────────────────────
    println!("METRIC\tchainline_empty\t{}", kavery::journal::block_line(2, &empty).len());
    let txs8: Vec<Transaction> = (0..8).map(|i| signed_tx(&keys[0], recv, i)).collect();
    let mut b8 = Block::seal_turn_root(4, chain.tip_hash(), txs8, &keys[1], 4, None);
    b8.header.timestamp = kavery::now_ms().saturating_sub(60_000);
    b8.header.signature = keys[1].sign(Block::canonical(&b8.header).as_bytes());
    b8.hash = Block::compute_hash(&b8.header);
    println!("METRIC\tchainline_8tx\t{}", kavery::journal::block_line(4, &b8).len());

    // ── Чекпоинт: сборка на вершине (h=20), 3 подписи, без zk ───────────
    let (chain, keys) = chain3(20);
    let mut cp = kavery::checkpoint::build_for(&chain, 20, None).expect("чекпоинт вершины");
    let cp_plain = json_len(&cp);
    println!("METRIC\tcheckpoint_plain\t{cp_plain}");
    println!("METRIC\tcheckpoint_canon\t{}", cp.canonical().len());
    for k in &keys {
        cp.sign_with(k);
    }
    let cp_json = serde_json::to_vec(&cp).expect("сериализация чекпоинта");
    println!("METRIC\tcheckpoint_3sig\t{}", cp_json.len());
    println!("METRIC\tcheckpoint_sig_count\t{}", cp.signatures.len());
    let sig0 = CheckpointSig { addr: keys[0].address(), sig: cp.signatures[0].sig.clone() };
    println!("METRIC\tcheckpoint_one_sig\t{}", json_len(&sig0));
    // время верификации окна из 3 подписей (кворум-проверка canon+recover)
    let canon = cp.canonical().as_bytes().to_vec();
    let t = Instant::now();
    let mut ok = 0usize;
    for s in &cp.signatures {
        if kavery::crypto::recover_address(&canon, &s.sig).is_ok() {
            ok += 1;
        }
    }
    println!("METRIC\twindow_verify_ms\t{}", t.elapsed().as_millis());
    println!("METRIC\twindow_verify_ok\t{ok}");

    // ── Снапшот аккаунтов: 10 и 10 000 ─────────────────────────────────
    let mk = |n: u64| -> Accounts {
        (0..n)
            .map(|i| {
                let addr = format!("0x{i:040x}");
                (addr, Account { balance: 1_000_000, nonce: i % 7 })
            })
            .collect()
    };
    println!("METRIC\tsnapshot_accounts_10\t{}", json_len(&mk(10)));
    println!("METRIC\tsnapshot_accounts_10k\t{}", json_len(&mk(10_000)));

    // ── Тайминги ────────────────────────────────────────────────────────
    // ECDSA-recover: 2000 повторов, среднее мкс → мс печатает python.
    let msg = b"kavery-measure-ecdsa-recover";
    let sig = keys[0].sign(msg);
    let t = Instant::now();
    let n = 2000;
    for _ in 0..n {
        let _ = kavery::crypto::recover_address(msg, &sig).expect("recover");
    }
    println!("METRIC\tecdsa_recover_us_total\t{}", t.elapsed().as_micros());
    println!("METRIC\tecdsa_recover_iters\t{n}");

    let accs10k = mk(10_000);
    let t = Instant::now();
    let r1 = state_root(&accs10k);
    println!("METRIC\tstate_root_10k_ms\t{}", t.elapsed().as_millis());
    let t = Instant::now();
    let r2 = state_root(&accs10k);
    println!("METRIC\tstate_root_10k_ms_run2\t{}", t.elapsed().as_millis());
    println!("METRIC\tstate_root_10k_equal\t{}", (r1 == r2) as u8);

    // ── Вариант «как C2.0»: блок с заполненным state_root (прод-формат) ─
    // Корень для замера РАЗМЕРА — любое 64-hex значение, размер поля одинаков.
    let root = kavery::state::state_root(chain.accounts());
    let mut er = empty.clone();
    er.header.state_root = Some(root.clone());
    println!("METRIC\tblock_empty_root_wire\t{}", json_len(&er));
    println!("METRIC\tblock_empty_root_cert\t{}", blockfile::render_block(&er).len());
    println!(
        "METRIC\tpm_blocks_empty_root\t{}",
        json_len(&PeerMsg::Blocks { blocks: vec![er.clone()], more: false })
    );
    println!("METRIC\tchainline_empty_root\t{}", kavery::journal::block_line(2, &er).len());

    // ── Кворум ──────────────────────────────────────────────────────────
    for n in 3..=6usize {
        println!("METRIC\tquorum_needed_{n}\t{}", Checkpoint::quorum_needed(n));
    }
    println!("METRIC\tquorum_gov3\t{}", (2 * 3 + 2) / 3);
}
