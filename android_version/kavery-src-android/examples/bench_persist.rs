//! Бенчмарк Фазы 2 плана оптимизации TPS (22.11.2026): перезапись цепи
//! «как сейчас» против журнального хранения.
//!
//! Строит синтетическую цепь (1 валидатор, 8 подписанных переводов на блок,
//! ~4000 получателей — карта аккаунтов растёт, как в боевой сети) и на
//! высотах 1 000 / 10 000 / 50 000 мерит:
//!  - legacy:  сериализация ВСЕЙ цепи + запись tmp+rename (persist_chain);
//!  - journal: дозапись 10 строк-блоков в .jrnl (средняя цена одного блока);
//!  - снапшот: та же полная запись, но раз в 100 блоков (амортизация ×100);
//!  - загрузка: разбор полной цепи (старт сегодня) против снапшота + хвоста
//!    журнала через journal::load_journaled (хвост — полный append).
//!
//! Запуск: cargo run --release --example bench_persist [-- "1000,10000,50000"]
//! Каждая метрика печатается строкой `RESULT ...` — их собирает протокол.

use kavery::block::{Block, GENESIS_TIMESTAMP, MIN_BLOCK_GAP_MS};
use kavery::chain::Blockchain;
use kavery::crypto::KeyPair;
use kavery::journal;
use kavery::poa::ValidatorSet;
use kavery::tx::Transaction;
use std::collections::BTreeMap;
use std::time::Instant;

const TXS_PER_BLOCK: usize = 8;
const RECIPIENTS: u128 = 4000;

fn recipient(h: u64, i: usize) -> String {
    let n = ((h as u128 * TXS_PER_BLOCK as u128 + i as u128) % RECIPIENTS) + 1;
    format!("0x{n:040x}")
}

fn median(xs: &mut Vec<f64>) -> f64 {
    xs.sort_by(|a, b| a.partial_cmp(b).unwrap());
    xs[xs.len() / 2]
}

fn main() {
    let heights: Vec<u64> = std::env::args()
        .nth(1)
        .map(|s| s.split(',').filter_map(|x| x.trim().parse().ok()).collect())
        .unwrap_or_else(|| vec![1_000, 10_000, 50_000]);
    let max_h = *heights.iter().max().expect("хотя бы одна высота");

    let dir = std::env::temp_dir().join("kavery-bench-persist");
    let _ = std::fs::create_dir_all(&dir);

    let proposer = KeyPair::random();
    let sender = KeyPair::random();
    let mut alloc = BTreeMap::new();
    alloc.insert(sender.address(), 10u64.pow(15)); // хватает на 50к блоков × 8 переводов
    let validators = ValidatorSet::new(vec![proposer.address()]);
    let genesis = Blockchain::new(validators.clone(), &alloc).expect("genesis");
    let genesis_hash = genesis.genesis_hash();

    println!("INFO строю {} блоков по {} подписанных переводов...", max_h, TXS_PER_BLOCK);
    let t0 = Instant::now();
    // переводы одним отправителем со сквозными nonce; таймштампы синтетические
    // (монотонные, зазор чуть больше MIN_BLOCK_GAP_MS) — валидацию НЕ зовём,
    // цепь собирается from_blocks_unchecked
    let mut blocks: Vec<Block> = Vec::with_capacity(max_h as usize);
    let mut prev = genesis.blocks()[0].hash.clone();
    for h in 1..=max_h {
        let mut txs = Vec::with_capacity(TXS_PER_BLOCK);
        for i in 0..TXS_PER_BLOCK {
            let nonce = (h - 1) * TXS_PER_BLOCK as u64 + i as u64;
            let mut tx = Transaction::new(sender.address(), recipient(h, i), 1, 1, nonce);
            tx.sign_with(&sender);
            txs.push(tx);
        }
        let mut b = Block::seal_turn_root(h, prev.clone(), txs, &proposer, h, None);
        b.header.timestamp = GENESIS_TIMESTAMP + h * (MIN_BLOCK_GAP_MS + 100);
        b.header.signature = proposer.sign(Block::canonical(&b.header).as_bytes());
        b.hash = Block::compute_hash(&b.header);
        prev = b.hash.clone();
        blocks.push(b);
    }
    println!("INFO блоки построены за {} мс", t0.elapsed().as_millis());

    for &h in &heights {
        println!("INFO ── высота {h} ──");
        // цепь этой высоты (применение txs без валидации — вне замеров)
        let chain = Blockchain::from_blocks_unchecked(
            validators.clone(),
            &alloc,
            blocks[..h as usize].to_vec(),
        )
        .expect("цепь");

        // ── legacy: полная перезапись (3 прогона, медиана)
        let save = dir.join("bench-legacy.json");
        let mut samples = Vec::new();
        let mut bytes = 0u64;
        for _ in 0..3 {
            let t = Instant::now();
            let json = serde_json::to_string(&chain).expect("сериализация");
            bytes = json.len() as u64;
            let tmp = dir.join("bench-legacy.json.tmp");
            std::fs::write(&tmp, json.as_bytes())
                .and_then(|()| std::fs::rename(&tmp, &save))
                .expect("запись legacy");
            samples.push(t.elapsed().as_millis() as f64);
        }
        println!(
            "RESULT legacy_write height={h} median_ms={:.1} bytes={bytes}",
            median(&mut samples)
        );

        // ── journal: дозапись 10 блоков (средняя цена одного блока)
        let stub = dir.join("bench-tail.json");
        let _ = std::fs::remove_file(journal::journal_path(&stub));
        let t = Instant::now();
        journal::append_tail(&stub, &chain, h - 9, h).expect("дозапись журнала");
        let per_block_us = t.elapsed().as_micros() as f64 / 10.0;
        println!("RESULT journal_append height={h} per_block_us={per_block_us:.0}");

        // ── загрузка legacy: разбор полной цепи (старт сегодня)
        let data = std::fs::read(&save).expect("файл legacy");
        let t = Instant::now();
        let full: Blockchain = serde_json::from_slice(&data).expect("парсинг полной цепи");
        assert_eq!(full.height(), h);
        println!(
            "RESULT load_full height={h} ms={} bytes={}",
            t.elapsed().as_millis(),
            data.len()
        );
        drop(full);

        // ── загрузка журнальная: снапшот (h−100) + 100 строк хвоста
        if h >= 110 {
            let snap_chain = Blockchain::from_blocks_unchecked(
                validators.clone(),
                &alloc,
                blocks[..(h - 100) as usize].to_vec(),
            )
            .expect("снапшот-цепь");
            let snap_json = serde_json::to_string(&snap_chain).expect("сериализация снапшота");
            let snap_path = dir.join("bench-snap.json");
            let jr_path = journal::journal_path(&snap_path);
            let _ = std::fs::remove_file(&jr_path);
            {
                use std::io::Write;
                let mut f = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&jr_path)
                    .expect("открыть журнал");
                for hh in (h - 99)..=h {
                    let b = chain.block_by_height(hh).expect("блок");
                    f.write_all(journal::block_line(hh, b).as_bytes()).unwrap();
                    f.write_all(b"\n").unwrap();
                }
                f.flush().unwrap();
            }
            std::fs::write(&snap_path, snap_json.as_bytes()).expect("запись снапшота");
            let t = Instant::now();
            let (restored, note) =
                journal::load_journaled(&snap_path, &genesis_hash).expect("восстановление");
            let ms = t.elapsed().as_millis();
            assert_eq!(restored.height(), h, "журнал должен восстановить всю высоту");
            println!("RESULT load_journaled height={h} ms={ms} replay=100 :: {note}");
        }
    }
    println!("INFO готово: строки RESULT — в протокол замеров");
}
