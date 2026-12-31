//! Журнальное хранение цепочки — Фаза 2 плана оптимизации TPS (22.11.2026).
//!
//! Проблема: `Node::persist_chain` при каждом новом блоке сериализует и
//! перезаписывает ВЕСЬ файл цепи — стоимость растёт линейно с высотой.
//! На высоте 50 000 блоков при 60 TPS это порядка 600 МБ/с записи, что
//! недостижимо для диска (замеры: `cargo run --release --example bench_persist`).
//!
//! Схема (append-only, O(1) от высоты на блок):
//! - снапшот — тот же файл `kavery-{имя}.json`, целиком раз в
//!   [`SNAPSHOT_EVERY`] блоков, атомарно (tmp + rename), как в v1.3.18;
//! - хвост — `kavery-{имя}.jrnl`, по одной JSON-строке на новый блок:
//!   `{"h":<высота>,"b":{блок}}` (append + flush);
//! - восстановление — снапшот читается обычным загрузчиком цепи, затем
//!   строки журнала применяются через `Blockchain::append` с ПОЛНОЙ
//!   консенсусной валидацией: журнал писал сам узел, но защита от
//!   испорченного или подправленного файла достаётся бесплатно;
//! - обрыв строки («выключение света» посреди записи) останавливает
//!   восстановление на последней целой строке — недостающие блоки узел
//!   доберёт ресинком у сети, как обычное отставание;
//! - остаток оборванного цикла «снапшот записан, журнал не обнулён»
//!   отбрасывается по высоте: строки с высотой не больше снапшотной
//!   пропускаются.
//!
//! Старый путь не тронут: без флага `--journal` узел работает ровно как
//! в v1.3.18, файл `.jrnl` не создаётся.

use crate::block::Block;
use crate::chain::Blockchain;
use std::path::Path;

/// Раз в столько блоков снапшот перезаписывается целиком, а журнал
/// обнуляется. Хвост между снапшотами — не более 100 строк.
pub const SNAPSHOT_EVERY: u64 = 100;

/// Строка журнала для блока: `{"h":<высота>,"b":{блок}}` (без '\n').
pub fn block_line(height: u64, block: &Block) -> String {
    format!(
        "{{\"h\":{height},\"b\":{}}}",
        serde_json::to_string(block).expect("сериализация блока не может упасть")
    )
}

/// Файл журнала рядом с файлом цепи: kavery-n1.json → kavery-n1.jrnl.
pub fn journal_path(save_path: &Path) -> std::path::PathBuf {
    save_path.with_extension("jrnl")
}

/// Дописать в журнал строки блоков [from..=to] (границы включительно).
/// Файл открывается в append-режиме: стоимость — O(разницы высот),
/// от высоты цепи НЕ зависит.
pub fn append_tail(save_path: &Path, chain: &Blockchain, from: u64, to: u64) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(journal_path(save_path))?;
    for h in from..=to {
        if let Some(b) = chain.block_by_height(h) {
            f.write_all(block_line(h, b).as_bytes())?;
            f.write_all(b"\n")?;
        }
    }
    f.flush()
}

/// Снапшот: перезаписать файл цепи целиком (tmp + rename, атомарно) и
/// обнулить журнал — все блоки снапшота больше не нужны в хвосте.
pub fn write_snapshot(save_path: &Path, json: &str) -> std::io::Result<()> {
    let tmp = save_path.with_extension("json.tmp");
    std::fs::write(&tmp, json.as_bytes()).and_then(|()| std::fs::rename(&tmp, save_path))?;
    let jr = journal_path(save_path);
    let tmp = jr.with_extension("tmp");
    std::fs::write(&tmp, b"").and_then(|()| std::fs::rename(&tmp, &jr))
}

/// Восстановить цепь из снапшота + журнала. Снапшот — обычный файл цепи,
/// поэтому legacy-сохранение v1.3.18 читается этим же загрузчиком (журнал
/// просто пуст). Возвращает (цепь, примечание для лога запуска).
pub fn load_journaled(save_path: &Path, expected_genesis: &str) -> Result<(Blockchain, String), String> {
    let mut chain = crate::node::load_saved_chain(save_path, expected_genesis)?;
    let snapshot_height = chain.height();
    let mut replayed = 0u64;
    let mut note_tail = String::new();
    let text = match std::fs::read_to_string(journal_path(save_path)) {
        Ok(t) => t,
        Err(_) => {
            return Ok((
                chain,
                format!("журнальный режим: снапшот {snapshot_height}, хвост журнала пуст"),
            ))
        }
    };
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let jl: JournalLine = match serde_json::from_str(line) {
            Ok(jl) => jl,
            Err(e) => {
                // обрыв посреди записи: строка не дописана до конца
                note_tail = format!(" (обрыв строки в журнале: {e} — хвост досинхронизируется у сети)");
                break;
            }
        };
        if jl.h <= snapshot_height {
            continue; // остаток оборванного цикла «снапшот записан, журнал не обнулён»
        }
        if let Err(e) = chain.append(jl.b) {
            note_tail = format!(" (строка высоты {} журнала не прошла валидацию: {e} — останавливаюсь на последней целой)", jl.h);
            break;
        }
        replayed += 1;
    }
    let note = format!(
        "журнальный режим: снапшот {snapshot_height} + {replayed} блоков из .jrnl, высота {}{note_tail}",
        chain.height()
    );
    Ok((chain, note))
}

/// Строка журнала: высота + блок.
#[derive(serde::Deserialize)]
struct JournalLine {
    h: u64,
    b: Block,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::{GENESIS_TIMESTAMP, MIN_BLOCK_GAP_MS};
    use crate::crypto::KeyPair;
    use crate::poa::ValidatorSet;
    use crate::tx::Transaction;
    use std::collections::BTreeMap;

    struct Fixture {
        proposer: KeyPair,
        sender: KeyPair,
        validators: ValidatorSet,
        alloc: BTreeMap<String, u64>,
    }

    fn fixture() -> Fixture {
        let proposer = KeyPair::random();
        let sender = KeyPair::random();
        let mut alloc = BTreeMap::new();
        alloc.insert(sender.address(), 1_000_000_000u64);
        Fixture {
            validators: ValidatorSet::new(vec![proposer.address()]),
            proposer,
            sender,
            alloc,
        }
    }

    /// Следующий блок: перевод от sender, синтетический монотонный таймштамп
    /// с зазором чуть больше MIN_BLOCK_GAP_MS (прошлое — не нарушает skew).
    fn seal_next(chain: &Blockchain, f: &Fixture, h: u64) -> Block {
        let mut tx = Transaction::new(f.sender.address(), format!("0x{h:040x}"), 10, 1, h - 1);
        tx.sign_with(&f.sender);
        let mut b = Block::seal_turn_root(h, chain.tip_hash(), vec![tx], &f.proposer, h, None);
        b.header.timestamp = GENESIS_TIMESTAMP + h * (MIN_BLOCK_GAP_MS + 100);
        b.header.signature = f.proposer.sign(Block::canonical(&b.header).as_bytes());
        b.hash = Block::compute_hash(&b.header);
        b
    }

    fn tmp_save(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("kavery-journal-test-{tag}"));
        let _ = std::fs::create_dir_all(&dir);
        dir.join("kavery-t.json")
    }

    #[test]
    fn journal_restore_roundtrip() {
        let f = fixture();
        let genesis_hash = Blockchain::new(f.validators.clone(), &f.alloc)
            .unwrap()
            .genesis_hash();
        let mut chain = Blockchain::new(f.validators.clone(), &f.alloc).unwrap();
        let save = tmp_save("roundtrip");
        let _ = std::fs::remove_file(&save);
        let _ = std::fs::remove_file(journal_path(&save));
        let snap = serde_json::to_string(&chain).unwrap();
        write_snapshot(&save, &snap).unwrap();
        for h in 1..=5 {
            let b = seal_next(&chain, &f, h);
            chain.append(b).unwrap();
            append_tail(&save, &chain, h, h).unwrap();
        }
        let root = crate::state::state_root(chain.accounts());
        let (restored, note) = load_journaled(&save, &genesis_hash).unwrap();
        assert_eq!(restored.height(), 5);
        assert_eq!(crate::state::state_root(restored.accounts()), root);
        assert!(note.contains("5 блоков"), "note: {note}");
    }

    #[test]
    fn journal_torn_tail_stops() {
        let f = fixture();
        let genesis_hash = Blockchain::new(f.validators.clone(), &f.alloc)
            .unwrap()
            .genesis_hash();
        let mut chain = Blockchain::new(f.validators.clone(), &f.alloc).unwrap();
        let save = tmp_save("torn");
        let _ = std::fs::remove_file(&save);
        let _ = std::fs::remove_file(journal_path(&save));
        let snap = serde_json::to_string(&chain).unwrap();
        write_snapshot(&save, &snap).unwrap();
        for h in 1..=3 {
            let b = seal_next(&chain, &f, h);
            chain.append(b).unwrap();
            append_tail(&save, &chain, h, h).unwrap();
        }
        // «выключение света» посреди записи: строка дописана не целиком
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(journal_path(&save))
                .unwrap();
            f.write_all(b"{\"h\":4,\"b\":{\"header\":{\"he").unwrap();
        }
        let (restored, note) = load_journaled(&save, &genesis_hash).unwrap();
        assert_eq!(restored.height(), 3, "обрыв не должен ломать восстановление");
        assert!(note.contains("обрыв"), "note: {note}");
    }

    #[test]
    fn journal_stale_lines_skipped() {
        let f = fixture();
        let genesis_hash = Blockchain::new(f.validators.clone(), &f.alloc)
            .unwrap()
            .genesis_hash();
        let mut chain = Blockchain::new(f.validators.clone(), &f.alloc).unwrap();
        let save = tmp_save("stale");
        let _ = std::fs::remove_file(&save);
        let _ = std::fs::remove_file(journal_path(&save));
        for h in 1..=3 {
            let b = seal_next(&chain, &f, h);
            chain.append(b).unwrap();
            append_tail(&save, &chain, h, h).unwrap();
        }
        // снапшот записан, журнал обнулиться не успел: строки h≤3 устарели
        let snap = serde_json::to_string(&chain).unwrap();
        let tmp = save.with_extension("json.tmp");
        std::fs::write(&tmp, snap.as_bytes()).unwrap();
        std::fs::rename(&tmp, &save).unwrap();
        let (restored, _note) = load_journaled(&save, &genesis_hash).unwrap();
        assert_eq!(restored.height(), 3, "устаревшие строки не должны дублировать блоки");
    }
}
