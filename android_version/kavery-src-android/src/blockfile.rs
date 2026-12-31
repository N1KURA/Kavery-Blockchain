//! Формат файла блока **Kavery** — человекочитаемое представление блока (НЕ JSON).
//!
//! Каждый скреплённый блок узел сохраняет отдельным файлом
//! `<data-dir>/blocks-<имя>/block-<высота:06>.kavery` — «сертификат» блока с
//! рамкой, всеми полями заголовка, списком транзакций и подписью proposer'а.
//!
//! Файл — это витрина и архивная копия: целостность блока проверяется
//! сравнением «ХЭШ БЛОКА» с цепочкой (хэш покрывает заголовок без подписи,
//! подпись proposer'а покрывает тот же payload).

use crate::block::Block;

/// Бренд проекта, печатается в шапке каждого файла.
pub const KAVERY_BRAND: &str = "Kavery — by N1KURA LAB";

/// Ширина рамки файла.
const LINE_W: usize = 74;

/// Имя файла блока по его высоте: block-000042.kavery
pub fn block_file_name(height: u64) -> String {
    format!("block-{height:06}.kavery")
}

fn rule(ch: char) -> String {
    std::iter::repeat(ch).take(LINE_W).collect()
}

/// Преобразовать epoch-миллисекунды в «YYYY-MM-DD HH:MM:SS» (UTC, без зависимостей).
pub fn utc_from_ms(ms: u64) -> String {
    let secs = (ms / 1000) as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Обратный алгоритм Говарда Хиннанта (days → civil date).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Отрисовать блок в текстовом формате Kavery.
pub fn render_block(block: &Block) -> String {
    let h = &block.header;
    let mut out = String::new();

    out.push_str(&rule('═'));
    out.push('\n');
    out.push_str(&format!("  {KAVERY_BRAND}\n"));
    if h.height == 0 {
        out.push_str("  ГЕНЕЗИС — начальный блок сети (список валидаторов и стартовые балансы)\n");
    } else {
        out.push_str(&format!("  БЛОК СЕТИ · Proof of Authority · высота {}\n", h.height));
    }
    out.push_str(&rule('═'));
    out.push('\n');

    // ── заголовок
    out.push_str("\n  ЗАГОЛОВОК БЛОКА\n");
    out.push_str(&format!("  ВЫСОТА            : {}\n", h.height));
    if h.turn.is_some() && h.turn != Some(h.height) {
        out.push_str(&format!(
            "  ХОД (TURN)        : {} (пропущено ходов: {})\n",
            block.turn_of(),
            block.turn_of().saturating_sub(h.height)
        ));
    } else if h.turn.is_some() {
        out.push_str(&format!("  ХОД (TURN)        : {}\n", block.turn_of()));
    }
    out.push_str(&format!("  ХЭШ БЛОКА         : {}\n", block.hash));
    out.push_str(&format!("  ХЭШ ПРЕДЫДУЩЕГО   : {}\n", h.prev_hash));
    out.push_str(&format!("  TX-ROOT (MERKLE)  : {}\n", h.tx_root));
    // Шаг А zk-плана: корень состояния после блока (старые блоки — без поля).
    match &h.state_root {
        Some(sr) => out.push_str(&format!("  STATE-ROOT        : {sr}\n")),
        None => out.push_str("  STATE-ROOT        : (нет — блок старого формата)\n"),
    }
    out.push_str(&format!("  ПРОПОНЕНТ         : {}\n", h.proposer));
    if h.signature.is_empty() {
        out.push_str("  ПОДПИСЬ           : (нет — genesis-блок не подписывается)\n");
    } else {
        out.push_str(&format!("  ПОДПИСЬ (r‖s‖v)   : {} (ECDSA secp256k1, восстановимая)\n", h.signature));
    }
    out.push_str(&format!("  ВРЕМЯ (UTC)       : {}\n", utc_from_ms(h.timestamp)));
    out.push_str(&format!("  ВРЕМЯ (EPOCH-МС)  : {}\n", h.timestamp));
    out.push_str(&format!("  ТРАНЗАКЦИЙ        : {}\n", block.transactions.len()));

    // ── транзакции
    out.push_str("\n");
    out.push_str(&format!("── ТРАНЗАКЦИИ {}─\n", "─".repeat(LINE_W - 15)));
    if block.transactions.is_empty() {
        out.push_str("\n  (пусто: в этом блоке нет транзакций)\n");
    } else {
        for (i, t) in block.transactions.iter().enumerate() {
            out.push_str(&format!("\n  [{}] ────────────────────────────────────────────────\n", i + 1));
            out.push_str(&format!("      ID        : {}\n", t.id));
            if t.is_gov() {
                // governance-транзакция: смена состава валидаторов голосом 2/3
                out.push_str("      ТИП       : GOV — СМЕНА СОСТАВА ВАЛИДАТОРОВ (голос ≥2/3)\n");
                if let Some(gov) = &t.gov {
                    if !gov.add.is_empty() {
                        out.push_str(&format!("      ДОБАВИТЬ  : {}\n", gov.add.join(", ")));
                    }
                    if !gov.remove.is_empty() {
                        out.push_str(&format!("      УБРАТЬ    : {}\n", gov.remove.join(", ")));
                    }
                }
                for (j, s) in t.gov_sigs.iter().enumerate() {
                    out.push_str(&format!(
                        "      ПОДПИСЬ {} : {}\n                   {}\n",
                        j + 1,
                        s.addr,
                        s.sig
                    ));
                }
            } else if t.is_message() {
                // v1.4.0 чат: сообщение — в файле блока только метаданные,
                // шифротекст (data) печатать незачем: посторонним читать нечего
                let text_bytes = t
                    .data
                    .as_deref()
                    .and_then(|d| crate::tx::chat::parse_envelope(d).ok())
                    .map(|(_, _, tb)| tb)
                    .unwrap_or(0);
                out.push_str("      ТИП       : СООБЩЕНИЕ ЧАТА (зашифровано, ECDH + AES-256-GCM)\n");
                out.push_str(&format!("      ОТ        : {}\n", t.from));
                out.push_str(&format!("      КОМУ      : {}\n", t.to));
                out.push_str(&format!(
                    "      ТЕКСТ     : ≈ {} байт (в цепи только шифротекст)\n",
                    text_bytes
                ));
                out.push_str(&format!(
                    "      КОМИССИЯ  : {} KERY ({} нит)\n",
                    crate::emission::format_kery(t.fee),
                    t.fee
                ));
                out.push_str(&format!("      NONCE     : {}\n", t.nonce));
                out.push_str(&format!(
                    "      ВРЕМЯ     : {} ({} мс)\n",
                    utc_from_ms(t.timestamp),
                    t.timestamp
                ));
                out.push_str(&format!("      ПОДПИСЬ   : {}\n", t.signature));
            } else {
                out.push_str(&format!("      ОТ        : {}\n", t.from));
                out.push_str(&format!("      КОМУ      : {}\n", t.to));
                out.push_str(&format!(
                    "      СУММА     : {} KERY ({} нит)\n",
                    crate::emission::format_kery(t.amount),
                    t.amount
                ));
                out.push_str(&format!(
                    "      КОМИССИЯ  : {} KERY ({} нит)\n",
                    crate::emission::format_kery(t.fee),
                    t.fee
                ));
                out.push_str(&format!("      NONCE     : {}\n", t.nonce));
                out.push_str(&format!(
                    "      ВРЕМЯ     : {} ({} мс)\n",
                    utc_from_ms(t.timestamp),
                    t.timestamp
                ));
                out.push_str(&format!("      ПОДПИСЬ   : {}\n", t.signature));
            }
        }
    }

    // ── контроль целостности
    out.push_str("\n");
    out.push_str(&format!("── КОНТРОЛЬ ЦЕЛОСТНОСТИ {}─\n", "─".repeat(LINE_W - 24)));
    out.push_str("  ХЭШ БЛОКА = SHA-256 строки «высота|prev|время|tx-root|proposer» (без хода).\n");
    out.push_str("  ПОДПИСЬ proposer'а покрывает ту же строку; адрес, восстановленный\n");
    out.push_str("  из подписи, обязан совпадать с ПРОПОНЕНТОМ (PoA). Очередь хода —\n");
    out.push_str("  по набору валидаторов ИЗ ЦЕПИ: validators[ход % число_валидаторов];\n");
    out.push_str("  состав меняется gov-транзакцией с подписями ≥2/3 действующих.\n");
    out.push_str("  Этот файл — человекочитаемая копия блока; проверяйте ХЭШ БЛОКА.\n");

    out.push_str("\n");
    out.push_str(&rule('═'));
    out.push('\n');
    out.push_str(&format!(
        "  конец файла блока #{} · {KAVERY_BRAND}\n",
        h.height
    ));
    out.push_str(&rule('═'));
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KeyPair;
    use crate::tx::Transaction;

    #[test]
    fn utc_conversion() {
        // 1_700_000_000_000 мс = 2023-11-14 22:13:20 UTC
        assert_eq!(utc_from_ms(1_700_000_000_000), "2023-11-14 22:13:20");
        // 0 мс = 1970-01-01 00:00:00
        assert_eq!(utc_from_ms(0), "1970-01-01 00:00:00");
        // високосный год: 2024-02-29 12:00:00 = 1709208000000
        assert_eq!(utc_from_ms(1_709_208_000_000), "2024-02-29 12:00:00");
    }

    #[test]
    fn file_name_format() {
        assert_eq!(block_file_name(0), "block-000000.kavery");
        assert_eq!(block_file_name(42), "block-000042.kavery");
        assert_eq!(block_file_name(123_456), "block-123456.kavery");
        assert_eq!(block_file_name(1_234_567), "block-1234567.kavery");
    }

    #[test]
    fn render_contains_all_fields() {
        let kp = KeyPair::from_hex(
            "1111111111111111111111111111111111111111111111111111111111111111",
        )
        .unwrap();
        let mut tx = Transaction::new(kp.address(), "0x99".into(), 250, 3, 0);
        tx.sign_with(&kp);
        let block = Block::seal(1, "0".repeat(64), vec![tx], &kp);
        let text = render_block(&block);
        assert!(text.contains(KAVERY_BRAND));
        assert!(text.contains("ВЫСОТА            : 1"));
        assert!(text.contains(&block.hash));
        assert!(text.contains(&block.header.signature));
        assert!(text.contains("СУММА     : 0.00025 KERY (250 нит)"));
        assert!(text.contains("КОМИССИЯ  : 0.000003 KERY (3 нит)"));
        assert!(text.contains("конец файла блока #1"));
        // genesis — без подписи
        let g = Block::genesis("0xaa".into(), "d".into());
        let gt = render_block(&g);
        assert!(gt.contains("ГЕНЕЗИС"));
        assert!(gt.contains("(нет — genesis-блок не подписывается)"));
    }
}
