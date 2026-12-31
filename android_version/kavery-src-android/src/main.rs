//! CLI узла Kavery: запуск пира, генерация ключей, отправка транзакций, проверка роли.
//!
//! ```
//! kavery node  --name n1 --api 127.0.0.1:7000 --p2p 127.0.0.1:7001 [--key 1|2|<hex>] [--peer host:port] [--seal-interval 8] [--validators 0x…,…|self] [--fresh]
//! kavery whoami --key <hex> [--validators 0x…,… | --api host:port]   — проверить ключ: валидатор или пир-реплика
//! kavery validators                                — показать пул валидаторов (сеть по умолчанию)
//! kavery keygen
//! kavery addresses
//! kavery send --api http://127.0.0.1:7000 --key <hex> --to 0x… --amount 100 [--fee 0.01]
//! ```

// v1.5.0: релизный exe для Windows — без консоли (GUI-приложение, как у
// Bitcoin Core). CLI-вызовы (kavery node … из батника) подключают консоль
// вручную через gui::attach_console(). В debug-сборках консоль остаётся.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use std::collections::BTreeMap;

use kavery::chain::Blockchain;
use kavery::crypto::KeyPair;
use kavery::node::{Node, NodeRole};
use kavery::poa::{parse_address, validators_root, ValidatorSet};
use kavery::tx::{GovPayload, GovSig, Transaction};
use kavery::{api, p2p, ChainResult};

/// ГОТОВЫЙ СТАРТОВЫЙ СОСТАВ СЕТИ: 10 главных валидаторов, адреса вшиты в код.
/// Ровно этот список (сортировка + дедуп) создаёт генезис-блок, а консенсус-хэш
/// списка (SHA-256, poa::validators_root) зашит в дескриптор генезиса — состав
/// стартовых валидаторов зафиксирован в самой цепи.
///
/// Приватные ключи НЕ хранятся ни в коде, ни в файлах поставки: каждый
/// валидатор вводит СВОЙ ключ при запуске (--key или батник). Два адреса
/// V9/V10 — из самой первой версии сети; их ключи знает только владелец,
/// офлайн-валидаторы не мешают: их ход пропускается по тайм-ауту.
///
/// Дальнейшие смены состава — только gov-голосованием действующих валидаторов
/// (2/3 подписей), без потолка числа валидаторов и без сброса цепи.
const RESERVED_VALIDATORS: [(&str, &str); 10] = [
    ("V1", "0x3b026048da1d2867b032897140ec5a6a8ef8f14f"),
    ("V2", "0xb3cfcdaf2ead2f5dfd69204b8818236fed5b8d5a"),
    ("V3", "0x4a66de4409fd48b1d514ac3712c78099582f5c5a"),
    ("V4", "0x67f332385875b9c1077441f0e15643405f24f5a1"),
    ("V5", "0x5c1b66f6cbc5929a290cdfd4d4d0bef33f274212"),
    ("V6", "0x276c0fb924fad0d58c83c955be9171f09e8c2253"),
    ("V7", "0xe407754465f0f2b2d5363377a00d40950526e7bb"),
    ("V8", "0x92c58b18b72a8217f3e57a04be2e372ea19ca308"),
    ("V9", "0xddda36cb2ce0cf9a4b6cf31426066bad408aabb4"),
    ("V10", "0xdd0bb22ca4c4aa521c03a3b4af27bac28c003fd1"),
];

/// Консенсус-хэш стартового состава (зашит в генезис-блок).
fn genesis_pool_root() -> String {
    let addrs: Vec<String> = RESERVED_VALIDATORS.iter().map(|(_, a)| a.to_string()).collect();
    validators_root(&addrs)
}

/// Демонстрационные ключи (⚠️ ТОЛЬКО для демо/тестов: захардкожены, публичны).
const DEV_KEYS: [&str; 2] = [
    "1111111111111111111111111111111111111111111111111111111111111111",
    "2222222222222222222222222222222222222222222222222222222222222222",
];

fn dev_key(i: usize) -> KeyPair {
    KeyPair::from_hex(DEV_KEYS[i - 1]).expect("dev-ключ корректен")
}

/// СТАРТОВЫЙ СОСТАВ генезиса — все 10 главных валидаторов.
fn default_validator_set() -> ValidatorSet {
    ValidatorSet::validated(
        RESERVED_VALIDATORS.iter().map(|(_, a)| a.to_string()).collect(),
    )
    .expect("вшитый стартовый состав корректен")
}

/// v1.3.6: если состав пересекается со стартовым пулом V1…V10 — это «сеть
/// семейства пула», и она АВТОМАТИЧЕСКИ расширяется до ПОЛНОГО старта (10).
///
/// Почему это нужно: сети, созданные v1.2/v1.3.x с частичным списком
/// (--validators V1,V2 из старых батников, --validators self), навсегда
/// оставляли остальные ключи пирами. Теперь ЛЮБОЙ такой запуск даёт один
/// и тот же полный состав: все узлы разворачивают список одинаково
/// (сортировка + дедуп), поэтому genesis и ротация сходятся, а ключ
/// участника — валидатор без всяких согласований списков.
/// Кастомная сеть из ЧУЖИХ адресов (ни одного из пула) остаётся ровно
/// как задана — она не «семейство пула».
fn expand_with_pool(vs: ValidatorSet) -> ValidatorSet {
    let addrs = vs.list();
    if addrs.iter().any(|a| pool_label_of(a).is_some()) {
        let mut all = addrs.to_vec();
        for (_, a) in RESERVED_VALIDATORS.iter() {
            all.push(a.to_string());
        }
        // ValidatorSet::new (без потолка 10): это внутреннее расширение пула,
        // а не пользовательский список. Сортировка + дедуп — детерминированы.
        ValidatorSet::new(all)
    } else {
        vs
    }
}

/// Адрес принадлежит стартовому составу V1…V10 (для подсказок «почему я пир?»).
fn pool_label_of(addr: &str) -> Option<&'static str> {
    RESERVED_VALIDATORS
        .iter()
        .find(|(_, a)| *a == addr)
        .map(|(label, _)| *label)
}

/// Разобрать "--key": индекс dev-ключа (1/2) или hex ключа.
fn resolve_key(spec: &str) -> ChainResult<KeyPair> {
    if let Ok(idx) = spec.parse::<usize>() {
        if (1..=DEV_KEYS.len()).contains(&idx) {
            return Ok(dev_key(idx));
        }
        return Err(kavery::ChainError::invalid(format!(
            "ключ {idx} не существует (доступно 1..={})",
            DEV_KEYS.len()
        )));
    }
    KeyPair::from_hex(spec)
}

/// Разобрать "--validators": "self" → адрес ключа узла; адреса нормализуются,
/// формат проверяется. Потолка числа валидаторов нет — состав меняется gov-голосованием.
fn parse_validators(spec: &str, me: &str) -> ChainResult<ValidatorSet> {
    let mut addrs = Vec::new();
    for part in spec.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if part.eq_ignore_ascii_case("self") {
            addrs.push(me.to_string());
        } else {
            addrs.push(parse_address(part)?);
        }
    }
    if addrs.is_empty() {
        return Err(kavery::ChainError::invalid(
            "--validators: пустой список (укажите 0xадреса через запятую или self)",
        ));
    }
    ValidatorSet::validated(addrs)
}

/// Разобрать "--alloc": addr=amount,… (адреса нормализуются, суммы — в KERY,
/// дробные допустимы: "2.5" → 2 500 000 нит, см. emission::parse_kery).
fn parse_alloc(spec: &str) -> ChainResult<BTreeMap<String, u64>> {
    let mut alloc = BTreeMap::new();
    for pair in spec.split(',') {
        let (addr, amount) = pair
            .split_once('=')
            .ok_or_else(|| kavery::ChainError::invalid("--alloc: ожидается addr=amount"))?;
        let nit = kavery::emission::parse_kery(amount)
            .map_err(|e| kavery::ChainError::invalid(format!("--alloc: {e}")))?;
        alloc.insert(parse_address(addr.trim())?, nit);
    }
    Ok(alloc)
}

fn main() {
    // v1.5.9.1: паники — в error log (путь уточнится, когда станут известны
    // папка данных и имя узла; до этого пишем в stderr как раньше)
    kavery::errlog::install_panic_hook();
    let args: Vec<String> = std::env::args().collect();

    // ── v1.5.0: exe БЕЗ аргументов (двойной клик) — открываем приложение:
    // окно панели запуска со встроенным обозревателем (внешний браузер не нужен).
    #[cfg(windows)]
    if args.len() == 1 {
        kavery::gui::run(); // не возвращает: event loop приложения
    }

    // ── v1.5.0: CLI-вызов (kavery node … и т.п.) под windows_subsystem —
    // вручную подключаем консоль вызвавшего (kavery.bat), иначе вывод уходит
    // «в никуда». На Linux-серверах и в debug-сборках это no-op.
    #[cfg(windows)]
    kavery::gui::attach_console();

    // Windows: консоль по умолчанию ждёт OEM-кодировку (CP866), а весь вывод
    // программы — UTF-8. Переключаем консоль на UTF-8 ДО любого println!,
    // иначе русский текст превращается в кракозябры. Ошибка не критична:
    // в крайнем случае вывод останется в OEM-кодировке.
    #[cfg(windows)]
    if let Err(e) = windows_console_utf8() {
        eprintln!("предупреждение: не удалось переключить консоль на UTF-8: {e}");
    }
    // Unix: ANSI-последовательности терминал понимает сам — окно статуса
    // включаем, если stdout терминал (не файл/пайп).
    #[cfg(not(windows))]
    {
        use std::io::IsTerminal;
        kavery::ui::set_ansi_enabled(std::io::stdout().is_terminal());
    }

    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("help");
    // ВАЖНО: args[2..] паниковал при запуске без аргументов (range out of range)
    let rest: &[String] = args.get(2..).unwrap_or(&[]);
    let result = match cmd {
        "node" => run_node(rest),
        "whoami" => run_whoami(rest),
        "addr-of" => run_addr_of(rest),
        // v1.3.18 (батник меню): addr-of печатает ТОЛЬКО адрес ключа —
        // ровно одну строку 0x…, без заголовков и подписи. Батник берёт
        // её в переменную для --validators/--alloc; лишняя строка ломает
        // командную строку узла. Печать идёт в stdout, ошибки — в stderr
        // (пустой stdout у батника = понятный «адрес не определился»).
        "addr-of" => run_addr_of(rest),
        "validators" => {
            print_validators();
            Ok(())
        }
        "keygen" => {
            println!(
                "{}",
                serde_json::to_string_pretty(&KeyPair::random().to_key_file()).unwrap()
            );
            Ok(())
        }
        "addresses" => {
            println!("стартовый состав сети — 10 главных валидаторов (genesis без --validators):");
            for (label, addr) in RESERVED_VALIDATORS.iter() {
                println!("  {:<4}: {}", label, addr);
            }
            println!("\nконсенсус-хэш состава (SHA-256, зашит в генезис-блок):");
            println!("  {}", genesis_pool_root());
            println!("\ndev-ключи (только для демо; в сеть по умолчанию НЕ входят):");
            for (i, _) in DEV_KEYS.iter().enumerate() {
                let kp = dev_key(i + 1);
                println!("  dev-ключ {}: {} (pub {})", i + 1, kp.address(), kp.public_hex());
            }
            Ok(())
        }
        "send" => run_send(rest),
        "zk-prove" => run_zk_prove(rest),
        "zk-epoch" => run_zk_epoch(rest),
        "zk-batch" => run_zk_batch(rest),
        "zk-verify" => run_zk_verify(rest),
        "gov" => run_gov(rest),
        "gov-apply" => run_gov_apply(rest),
        "--help" | "-h" | "help" => {
            print_help();
            Ok(())
        }
        // Ф5 плана TPS: версия для проверки «старый exe рядом с новым батником» —
        // батник парсит вывод и предупреждает о рассинхроне (кейс 1.3.17/1.3.18)
        "--version" | "-v" | "version" => {
            println!("kavery {}", kavery::VERSION);
            Ok(())
        }
        other => {
            // только stderr: help в stdout ломает захват вывода в скриптах
            // (kavery.bat берёт адрес в for /f — хвост help'а раньше
            // становился «адресом» и ломал командную строку узла)
            Err(kavery::ChainError::invalid(format!(
                "неизвестная команда {other} (см. kavery help)"
            )))
        }
    };
    if let Err(e) = result {
        eprintln!("ошибка: {e}");
        std::process::exit(1);
    }
}

/// Шаг В: zk-доказательство перехода состояния по реальному блоку.
/// Флаги: --chain-file <путь> [--height N] [--params-out F] [--proof-out F].
/// Состояние ДО блока восстанавливается инверсией (txs → fees → emission
/// применялись именно в таком порядке), затем доказывается перевод
/// последней транзакции. --params-out сохраняет SRS на диск (шаг Г:
/// верификация в другом процессе), --proof-out — блоб доказательства.
fn run_zk_prove(rest: &[String]) -> kavery::ChainResult<()> {
    use std::time::Instant;

    let mut chain_file: Option<String> = None;
    let mut height: Option<u64> = None;
    let mut params_out: Option<String> = None;
    let mut proof_out: Option<String> = None;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--chain-file" => {
                i += 1;
                chain_file = rest.get(i).cloned();
            }
            "--height" => {
                i += 1;
                height = rest.get(i).and_then(|s| s.parse().ok());
            }
            "--params-out" => {
                i += 1;
                params_out = rest.get(i).cloned();
            }
            "--proof-out" => {
                i += 1;
                proof_out = rest.get(i).cloned();
            }
            other => return Err(kavery::ChainError::invalid(format!("неизвестный флаг {other}"))),
        }
        i += 1;
    }
    let path = chain_file
        .ok_or_else(|| kavery::ChainError::invalid("нужен --chain-file <путь к kavery-<имя>.json>"))?;
    let data = std::fs::read(&path).map_err(|e| kavery::ChainError::Io(e.to_string()))?;
    let chain: kavery::chain::Blockchain = serde_json::from_slice(&data)
        .map_err(|e| kavery::ChainError::invalid(format!("цепь не читается: {e}")))?;

    let h = height.unwrap_or_else(|| chain.height());
    if h == 0 || h > chain.height() {
        return Err(kavery::ChainError::invalid(format!(
            "высота {h} вне цепи (вершина {})",
            chain.height()
        )));
    }
    let block = chain
        .block_by_height(h)
        .ok_or_else(|| kavery::ChainError::invalid(format!("нет блока {h}")))?;

    // ── инверсия + сборка перехода (общая с тестами логика)
    let (witness, public) = kavery::zk::driver::transition_for_block(&chain, h)
        .map_err(kavery::ChainError::invalid)?;
    let tx = block
        .transactions
        .iter()
        .rev()
        .find(|tx| !tx.is_gov())
        .ok_or_else(|| {
            kavery::ChainError::invalid("в блоке нет транзакций — схема доказывает перевод")
        })?;

    // ── перевод для доказательства: последняя не-gov транзакция блока
    let tx = block
        .transactions
        .iter()
        .rev()
        .find(|tx| !tx.is_gov())
        .ok_or_else(|| {
            kavery::ChainError::invalid("в блоке нет транзакций — схема доказывает перевод")
        })?;
    println!(
        "[zk] блок {}: перевод {} → {} ({} атомов, комиссия {})",
        h, &tx.from[..10.min(tx.from.len())], &tx.to[..10.min(tx.to.len())], tx.amount, tx.fee
    );

    println!(
        "[zk] Poseidon-корни: old {} → new {}",
        kavery::zk::driver::fp_hex(&public.old_root)[..16].to_string(),
        kavery::zk::driver::fp_hex(&public.new_root)[..16].to_string()
    );

    let t0 = Instant::now();
    let (proof, row) = kavery::zk::driver::prove(witness, public.clone()).map_err(kavery::ChainError::invalid)?;
    let prove_ms = t0.elapsed().as_millis();
    let t1 = Instant::now();
    let ok = kavery::zk::driver::verify(&proof, &row);
    let verify_ms = t1.elapsed().as_micros();

    println!("[zk] доказательство: {} байт, сгенерировано за {prove_ms} мс", proof.len());
    println!(
        "[zk] верификация: {} за {} мкс (на сторонах без приватных данных)",
        if ok { "ПРОЙДЕНА" } else { "ОТВЕРГНУТА" },
        verify_ms
    );
    if !ok {
        return Err(kavery::ChainError::invalid("доказательство не верифицировалось"));
    }
    // шаг Г: SRS на диск — другой процесс пересчитает VK и проверит блоб
    if let Some(path) = &params_out {
        kavery::zk::driver::save_keys(std::path::Path::new(path))
            .map_err(|e| kavery::ChainError::Io(format!("SRS не сохранён: {e}")))?;
        println!("[zk] SRS сохранён: {path} (VK пересчитывается детерминированно)");
    }
    if let Some(path) = &proof_out {
        std::fs::write(path, &proof)
            .map_err(|e| kavery::ChainError::Io(format!("доказательство не сохранено: {e}")))?;
        println!("[zk] доказательство сохранено: {path} ({} байт)", proof.len());
    }
    Ok(())
}

/// Шаг Г: построить (и доказать) zk-эпоху (h−20..h] по файлу цепи.
/// Флаги: --chain-file <путь> --height N [--steps-only]. Стартовое состояние
/// эпохи — ПРЯМОЕ применение блоков 1..=h−20 от генезиса (файл несёт всю
/// историю). Без --steps-only каждый шаг доказывается и верифицируется.
fn run_zk_epoch(rest: &[String]) -> kavery::ChainResult<()> {
    let mut chain_file: Option<String> = None;
    let mut height: Option<u64> = None;
    let mut steps_only = false;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--chain-file" => {
                i += 1;
                chain_file = rest.get(i).cloned();
            }
            "--height" => {
                i += 1;
                height = rest.get(i).and_then(|s| s.parse().ok());
            }
            "--steps-only" => steps_only = true,
            other => return Err(kavery::ChainError::invalid(format!("неизвестный флаг {other}"))),
        }
        i += 1;
    }
    const INTERVAL: u64 = kavery::checkpoint::CHECKPOINT_INTERVAL;
    let path = chain_file
        .ok_or_else(|| kavery::ChainError::invalid("нужен --chain-file <путь к kavery-<имя>.json>"))?;
    let data = std::fs::read(&path).map_err(|e| kavery::ChainError::Io(e.to_string()))?;
    let chain: kavery::chain::Blockchain = serde_json::from_slice(&data)
        .map_err(|e| kavery::ChainError::invalid(format!("цепь не читается: {e}")))?;
    let h = height.ok_or_else(|| {
        kavery::ChainError::invalid("нужна --height N (кратна 20 и не выше вершины цепи)")
    })?;
    if h == 0 || h % INTERVAL != 0 || h > chain.height() {
        return Err(kavery::ChainError::invalid(format!(
            "высота {h} обязана быть кратна {INTERVAL} и не выше вершины {}",
            chain.height()
        )));
    }
    println!(
        "[zk-epoch] эпоха ({}..{}], вершина цепи {}",
        h - INTERVAL,
        h,
        chain.height()
    );
    let start = kavery::zk::driver::state_at_by_forward(&chain, h - INTERVAL)
        .map_err(kavery::ChainError::invalid)?;
    println!(
        "[zk-epoch] стартовое состояние эпохи: {} аккаунтов (прямое применение блоков)",
        start.len()
    );
    let (zk, stats) = kavery::zk::driver::build_epoch(&chain, h, &start, !steps_only)
        .map_err(kavery::ChainError::invalid)?;
    println!(
        "[zk-epoch] шагов: {} ({} переводов + {} кредитов); ключей дерева эпохи: {}; \
         стартовый корень {}…",
        stats.steps,
        stats.transfers,
        stats.credits,
        zk.keys.len(),
        &zk.start_root[..16.min(zk.start_root.len())]
    );
    if steps_only {
        println!(
            "[zk-epoch] режим --steps-only: доказательства не строились — структура, \
             связность корней и сходимость с state_root блока {h} проверены"
        );
    } else {
        println!(
            "[zk-epoch] доказательства: {} байт суммарно, генерация {} мс, \
             верификация {} мкс — ВСЕ ПРОЙДЕНЫ",
            stats.bytes, stats.prove_ms, stats.verify_us
        );
    }
    Ok(())
}

/// Агрегация (п.2 команды Эйвери): вся эпоха — минимальным числом пруфов.
/// Флаги: --chain-file <путь> --height N [--chunk M=8] [--srs-out F]
/// Один пруф на чанк шагов вместо пруфа на каждый шаг; промежуточные
/// корни перестают быть публичными входами — публичны только границы эпохи.
fn run_zk_batch(rest: &[String]) -> kavery::ChainResult<()> {
    let mut chain_file: Option<String> = None;
    let mut height: Option<u64> = None;
    let mut chunk: usize = 8;
    let mut srs_out: Option<String> = None;
    let mut json_out: Option<String> = None;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--chain-file" => {
                i += 1;
                chain_file = rest.get(i).cloned();
            }
            "--height" => {
                i += 1;
                height = rest.get(i).and_then(|s| s.parse().ok());
            }
            "--chunk" => {
                i += 1;
                chunk = rest
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| kavery::ChainError::invalid("--chunk: нужно число"))?;
            }
            "--srs-out" => {
                i += 1;
                srs_out = rest.get(i).cloned();
            }
            "--json-out" => {
                i += 1;
                json_out = rest.get(i).cloned();
            }
            other => return Err(kavery::ChainError::invalid(format!("неизвестный флаг {other}"))),
        }
        i += 1;
    }
    const INTERVAL: u64 = kavery::checkpoint::CHECKPOINT_INTERVAL;
    let path = chain_file
        .ok_or_else(|| kavery::ChainError::invalid("нужен --chain-file <путь к kavery-<имя>.json>"))?;
    let data = std::fs::read(&path).map_err(|e| kavery::ChainError::Io(e.to_string()))?;
    let chain: kavery::chain::Blockchain = serde_json::from_slice(&data)
        .map_err(|e| kavery::ChainError::invalid(format!("цепь не читается: {e}")))?;
    let h = height.ok_or_else(|| {
        kavery::ChainError::invalid("нужна --height N (кратна 20 и не выше вершины цепи)")
    })?;
    if h == 0 || h % INTERVAL != 0 || h > chain.height() {
        return Err(kavery::ChainError::invalid(format!(
            "высота {h} обязана быть кратна {INTERVAL} и не выше вершины {}",
            chain.height()
        )));
    }
    println!(
        "[zk-batch] эпоха ({}..{}], вершина {}, чанк {} шагов",
        h - INTERVAL,
        h,
        chain.height(),
        chunk
    );
    let start = kavery::zk::driver::state_at_by_forward(&chain, h - INTERVAL)
        .map_err(kavery::ChainError::invalid)?;
    let epoch = kavery::zk::aggregate::build_epoch_batch(&chain, h, &start, chunk)
        .map_err(kavery::ChainError::invalid)?;
    let st = &epoch.stats;
    println!(
        "[zk-batch] шагов: {} ({} переводов + {} кредитов) → чанков: {}; \
         ключей дерева: {}",
        st.steps, st.transfers, st.credits, st.chunks, epoch.keys.len()
    );
    println!(
        "[zk-batch] границы эпохи: start {}… → end {}…",
        &epoch.start_root[..16],
        &epoch.end_root[..16]
    );
    println!(
        "[zk-batch] АГРЕГАЦИЯ: {} байт суммарно ({} пруфов) против ~{} байт \
         поштучно; генерация {} мс (ключи {} мс), верификация {} мкс, K_max {}",
        st.bytes_total,
        st.chunks,
        st.steps * 1600,
        st.prove_ms,
        st.keygen_ms,
        st.verify_us,
        st.k_max
    );
    println!("[zk-batch] все чанки верифицированы — ОК");
    if let Some(p) = srs_out {
        // SRS нужен для кросс-процессной верификации (K = K_max последнего чанка)
        let steps: Vec<kavery::zk::aggregate::BatchStep> = epoch
            .chunks
            .last()
            .ok_or_else(|| kavery::ChainError::invalid("нет чанков"))?
            .steps
            .iter()
            .map(kavery::zk::aggregate::BatchStep::public_from_zk)
            .collect::<Result<_, _>>()
            .map_err(kavery::ChainError::invalid)?;
        let k = kavery::zk::aggregate::k_for(&steps).map_err(kavery::ChainError::invalid)?;
        kavery::zk::aggregate::save_batch_srs(std::path::Path::new(&p), k, &steps)
            .map_err(kavery::ChainError::invalid)?;
        println!("[zk-batch] SRS сохранён: {p} (K={k}) — для zk-verify-пути");
    }
    if let Some(p) = json_out {
        let json = serde_json::to_vec_pretty(&epoch)
            .map_err(|e| kavery::ChainError::invalid(format!("json: {e}")))?;
        std::fs::write(&p, json).map_err(|e| kavery::ChainError::Io(e.to_string()))?;
        println!("[zk-batch] артефакт эпохи: {p}");
    }
    Ok(())
}

/// Шаг Г (хвост шага В): верификация в ДРУГОМ процессе по SRS из файла.
/// Флаги: --params-in F --proof-in F --chain-file <путь> [--height N].
/// Публичная строка пересобирается из цепи (детерминирована блоком),
/// VK пересчитывается из загруженного SRS — приватных данных не нужно.
fn run_zk_verify(rest: &[String]) -> kavery::ChainResult<()> {
    use std::time::Instant;

    let mut chain_file: Option<String> = None;
    let mut height: Option<u64> = None;
    let mut params_in: Option<String> = None;
    let mut proof_in: Option<String> = None;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--chain-file" => {
                i += 1;
                chain_file = rest.get(i).cloned();
            }
            "--height" => {
                i += 1;
                height = rest.get(i).and_then(|s| s.parse().ok());
            }
            "--params-in" => {
                i += 1;
                params_in = rest.get(i).cloned();
            }
            "--proof-in" => {
                i += 1;
                proof_in = rest.get(i).cloned();
            }
            other => return Err(kavery::ChainError::invalid(format!("неизвестный флаг {other}"))),
        }
        i += 1;
    }
    let params_path = params_in
        .ok_or_else(|| kavery::ChainError::invalid("нужен --params-in <файл SRS>"))?;
    let proof_path = proof_in
        .ok_or_else(|| kavery::ChainError::invalid("нужен --proof-in <файл доказательства>"))?;
    let chain_path = chain_file
        .ok_or_else(|| kavery::ChainError::invalid("нужен --chain-file <путь к цепи>"))?;

    let (params, vk) = kavery::zk::driver::load_keys(std::path::Path::new(&params_path))
        .map_err(kavery::ChainError::invalid)?;
    println!("[zk-verify] SRS загружен: {params_path} (K = {})", params.k());
    let proof = std::fs::read(&proof_path)
        .map_err(|e| kavery::ChainError::Io(format!("доказательство: {e}")))?;
    println!("[zk-verify] доказательство: {} байт из {proof_path}", proof.len());

    let data = std::fs::read(&chain_path).map_err(|e| kavery::ChainError::Io(e.to_string()))?;
    let chain: kavery::chain::Blockchain = serde_json::from_slice(&data)
        .map_err(|e| kavery::ChainError::invalid(format!("цепь не читается: {e}")))?;
    let h = height.unwrap_or_else(|| chain.height());
    let (_, public) = kavery::zk::driver::transition_for_block(&chain, h)
        .map_err(kavery::ChainError::invalid)?;
    let row = public.to_row();
    let t = Instant::now();
    let ok = kavery::zk::driver::verify_with(&params, &vk, &proof, &row);
    let verify_us = t.elapsed().as_micros();
    println!(
        "[zk-verify] блок {}: верификация ПО ЗАГРУЖЕННОМУ SRS: {} за {verify_us} мкс",
        h,
        if ok { "ПРОЙДЕНА" } else { "ОТВЕРГНУТА" }
    );
    if !ok {
        return Err(kavery::ChainError::invalid(
            "доказательство не верифицировалось против загруженного SRS",
        ));
    }
    Ok(())
}

fn print_help() {
    println!(
        "Kavery v{} — by N1KURA LAB · прототип блокчейна PoA\n\
         \n\
         Команды:\n\
           node        запустить узел/пир (флаги: --name --api --p2p --key --peer --seal-interval --validators --validators-exact --alloc --join --data-dir --fresh --zk-wait-secs --blocks-max)\n\
           whoami      проверить ключ: ВАЛИДАТОР или ПИР-РЕПЛИКА (флаги: --key <hex> [--validators 0x…,…|self | --api host:port])\n\
           addr-of     адрес ключа одной строкой 0x… (флаг: --key <1..10 | 0xключ | hex>; для скриптов)\n\
           addr-of     напечатать ТОЛЬКО адрес ключа — одна строка 0x… (для батников; флаги: --key 1|2|0x<hex>)\n\
           validators  показать пул валидаторов (он же — сеть по умолчанию)\n\
           keygen      сгенерировать пару ключей (JSON)\n\
           addresses   показать адреса пула и dev-ключей\n\
           send        подписать и отправить транзакцию (флаги: --api --key --to --amount --fee; суммы в KERY, дробные: --amount 2.5)\n\
           gov         подписать смену состава валидаторов (флаги: --key --add 0x… --remove 0x…)\n\
           gov-apply   собрать подписи ≥2/3 и применить (флаги: --api --add/--remove --sig 0xадрес=подпись)
           zk-prove    zk-доказательство перевода из блока (шаг В; --chain-file <путь> [--height N] [--params-out F] [--proof-out F])\n\
           zk-epoch    zk-доказательство эпохи (h−20..h] целиком (шаг Г; --chain-file <путь> --height N [--steps-only])\n\
           zk-batch    АГРЕГАЦИЯ: эпоха — по одному пруфу на чанк шагов (--chain-file <путь> --height N [--chunk M] [--srs-out F] [--json-out F])\n\
           zk-verify   верификация доказательства в ДРУГОМ процессе по SRS из файла (шаг Г; --params-in F --proof-in F --chain-file <путь> [--height N])\n\
         \n\
         СЕТЬ = 10 главных валидаторов V1…V10 (стартовый состав зашит в\n\
         генезис-блок вместе с консенсус-хэшем списка). Ключ валидатора\n\
         вводится при запуске (--key). Даже старые сети с частичным\n\
         --validators V1,V2 автоматически расширяются до полного старта.\n\
         Состав, введённый ПОДСКАЗКАМИ батника (сколько валидаторов, какие\n\
         ключи), передавайте через --validators-exact — расширения не будет:\n\
         сеть будет РОВНО из перечисленных валидаторов. Кастомная сеть из\n\
         чужих адресов — тоже --validators / --validators-exact.\n\
         Состав валидаторов хранится В САМОЙ ЦЕПИ: дальнейшие смены —\n\
         gov-транзакцией с подписями не менее 2/3 действующих, БЕЗ рестарта\n\
         и БЕЗ потолка: добавлять/убирать можно без ограничений.\n\
         Голосовать могут только действующие валидаторы.\n\
         При запуске узел сам печатает роль: адрес в составе из цепи — ВАЛИДАТОР.\n\
         \n\
         Блоки идут равномерно: новый блок — не раньше --seal-interval (по умолчанию\n\
         8 с) после предыдущего; офлайн-валидатор не останавливает сеть — его ход\n\
         пропускается по тайм-ауту 10 с (тайм-аут единый, без умножения на пропуски).\n\
         \n\
         ЭКОНОМИКА (v1.3.24): 1 KERY = 1 000 000 нит (аналог сатоши).\n\
         ЭМИССИЯ — единственная: награда 2.5 KERY валидатору за скрепление\n\
         блока, по жёсткому графику с халвингами (каждые 4 200 000 блоков,\n\
         12 халвингов, жёсткий потолок 21 000 000 KERY). Сумма награды зависит\n\
         только от высоты блока, поэтому произвольный минт невозможен: ни\n\
         API/RPC-маршрута, ни gov-транзакции минта, ни конфигурации не существует.\n\
         Genesis-распределение задаётся один раз флагом --alloc первого узла.\n\
         Доход валидатора = награда по графику + комиссии транзакций блока.\n\
         Суммы в командах и кошельке — в KERY, дробные допустимы.\n\
         \n\
         ЧАТ (v1.4.0): в кошельке вкладка «Личный кабинет» — текстовые\n\
         сообщения между адресами. Текст шифруется в браузере ECDH(secp256k1)\n\
         + AES-256-GCM: в цепи виден только шифротекст и факт переписки\n\
         (от → кому), узел прочитать его не может. Правила протокола:\n\
         комиссия 0.01 KERY база + 0.000005 KERY за байт текста (кириллица\n\
         = 2 байта/символ → 0.00001 KERY/символ), потолок 500 символов\n\
         (1000 байт), не более 10 сообщений одного адреса в блоке. Все\n\
         комиссии — валидатору, скрепившему блок. Пароль кабинета — отдельный\n\
         и локальный: он шифрует кэш переписки на устройстве и не заменяет\n\
         приватный ключ.\n\
         \n\
         Пример смены валидатора (2/3 подписей):\n\
           kavery gov --key 0x<ключ В1> --add 0x<новый адрес>\n\
           kavery gov --key 0x<ключ В2> --add 0x<новый адрес>\n\
           kavery gov-apply --add 0x<новый адрес> --sig 0x<адр В1>=<подпись> --sig 0x<адр В2>=<подпись>\n\
         \n\
         Обозреватель: http://127.0.0.1:7000/   Кошелёк: http://127.0.0.1:7000/wallet   Скачать клиент: http://127.0.0.1:7000/download",
        kavery::VERSION
    );
}

/// Windows: переключает консоль на UTF-8 (CP 65001), чтобы русский вывод
/// программы не превращался в кракозябры, и включает ANSI-режим
/// (ENABLE_VIRTUAL_TERMINAL_PROCESSING) — без него не рисуется
/// прокручивающееся окно статуса (модуль ui). Вызывается первой строкой main().
/// Также перекодирует аргументы командной строки из OEM/ANSI в UTF-8,
/// чтобы русские --name и пути работали корректно.
#[cfg(windows)]
fn windows_console_utf8() -> Result<(), std::io::Error> {
    // kernel32!SetConsoleOutputCP — кодовая страница вывода консоли.
    #[link(name = "kernel32")]
    extern "system" {
        fn SetConsoleOutputCP(code_page: u32) -> i32;
    }
    unsafe {
        // 65001 = UTF-8; ненулевой возврат = успех.
        if SetConsoleOutputCP(65001) == 0 {
            return Err(std::io::Error::other("SetConsoleOutputCP(65001) отклонён"));
        }
    }
    kavery::ui::set_ansi_enabled(enable_vt());
    Ok(())
}

/// Windows: включает ANSI-последовательности для стандартного вывода
/// (ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004). Возвращает true, если
/// терминал теперь понимает \x1b[…] — иначе окно статуса не рисуется.
#[cfg(windows)]
fn enable_vt() -> bool {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(nStdHandle: u32) -> *mut core::ffi::c_void;
        fn GetConsoleMode(hConsoleHandle: *mut core::ffi::c_void, lpMode: *mut u32) -> i32;
        fn SetConsoleMode(hConsoleHandle: *mut core::ffi::c_void, dwMode: u32) -> i32;
    }
    const STD_OUTPUT_HANDLE: u32 = u32::MAX - 11; // (DWORD)-11
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;
    unsafe {
        let h = GetStdHandle(STD_OUTPUT_HANDLE);
        if h.is_null() {
            return false;
        }
        let mut mode = 0u32;
        if GetConsoleMode(h, &mut mode) == 0 {
            return false; // вывод перенаправлен в файл — окно не нужно
        }
        SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
    }
}

/// Печать роли узла при запуске — ОДНОЙ строкой (v1.4.1: компактный вывод).
fn print_role(name: &str, me: &str, role: &NodeRole, validators: &ValidatorSet) {
    match role {
        NodeRole::Validator { index, total } => {
            kavery::wprintln!(
                "[{name}] {} — ВАЛИДАТОР ({}/{}): скрепляю каждый {}-й блок",
                me,
                index + 1,
                total,
                total
            );
        }
        NodeRole::Replica => {
            let _ = validators;
            kavery::wprintln!("[{name}] {} — ПИР (копия цепи), блоки не скрепляю", me);
        }
        NodeRole::Observer => {
            kavery::wprintln!("[{name}] наблюдатель — узел запущен без ключа");
        }
    }
}

#[tokio::main]
async fn run_node(args: &[String]) -> ChainResult<()> {
    let mut name = "node".to_string();
    let mut api_addr = "127.0.0.1:7000".to_string();
    let mut p2p_addr = "127.0.0.1:7001".to_string();
    let mut key_spec = "1".to_string();
    let mut seal_interval: u64 = 8;
    let mut peers: Vec<String> = Vec::new();
    let mut validators_spec: Option<String> = None;
    // Состав, заданный ЯВНО пользователем (батник собрал его опросом):
    // расширение пула НЕ применяется — сеть будет ровно из этих валидаторов.
    let mut validators_exact_spec: Option<String> = None;
    let mut joined: Option<(ValidatorSet, String, BTreeMap<String, u64>)> = None;
    let mut alloc: BTreeMap<String, u64> = BTreeMap::new();
    let mut data_dir = ".".to_string();
    let mut fresh = false;
    // Ф3 плана TPS: дедлайн ожидания фоновой сборки zk-эпохи (секунды)
    let mut zk_wait_secs: u64 = 900;
    // Фаза 2 плана TPS: журнальное сохранение (снапшот + хвост .jrnl)
    let mut journal_mode = false;
    // v1.5.9: лимит .kavery-файлов витрины (0 — без лимита)
    let mut blocks_max: u64 = 0;

    let mut it = args.iter();
    while let Some(flag) = it.next() {
        // следующее значение флага (замыкание мутирует итератор)
        let mut val = || -> ChainResult<String> {
            it.next()
                .cloned()
                .ok_or_else(|| kavery::ChainError::invalid(format!("{flag} требует значение")))
        };
        match flag.as_str() {
            "--name" => name = val()?,
            "--api" => api_addr = val()?,
            "--p2p" => p2p_addr = val()?,
            "--key" => key_spec = val()?,
            "--seal-interval" => seal_interval = val()?.parse().map_err(|_| kavery::ChainError::invalid("--seal-interval: число секунд"))?,
            "--peer" => peers.extend(val()?.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty())),
            "--validators" => validators_spec = Some(val()?),
            "--validators-exact" => validators_exact_spec = Some(val()?),
            "--join" => {
                // Пользовательский режим: ничего не знать о составе сети — взять
                // его у работающего узла (реестр валидаторов хранится в цепи).
                let api = val()?;
                let (vs, genesis, jalloc) = fetch_network(&api)?;
                let _ = genesis;
                // v1.4.1: одна короткая строка вместо двух длинных
                kavery::wprintln!(
                    "[{name}] сеть получена у {api}: валидаторов {}, балансов {}",
                    vs.len(),
                    jalloc.len()
                );
                joined = Some((vs, genesis, jalloc));
            }
            "--alloc" => {
                let parsed = parse_alloc(&val()?)?;
                for (k, v) in parsed {
                    alloc.insert(k, v);
                }
            }
            "--data-dir" => data_dir = val()?,
            "--fresh" => fresh = true,
            // v1.5.9: лимит .kavery-файлов витрины (0 — хранить все, как в 1.5.8)
            "--blocks-max" => {
                blocks_max = val()?.parse().map_err(|_| {
                    kavery::ChainError::invalid("--blocks-max: число файлов (0 — без лимита)")
                })?
            }
            "--zk-wait-secs" => zk_wait_secs = val()?.parse().map_err(|_| {
                kavery::ChainError::invalid("--zk-wait-secs: число секунд")
            })?,
            "--journal" => journal_mode = true,
            other => {
                return Err(kavery::ChainError::invalid(format!(
                    "неизвестный флаг {other} (см. kavery help)"
                )))
            }
        }
    }

    let keypair = Some(resolve_key(&key_spec)?);
    let me = keypair.as_ref().expect("ключ узла всегда задан").address();

    // Балансы genesis приходят от сети вместе с составом: без них генезис
    // собирается с нулевыми балансами (DEFAULT_GENESIS_ALLOCATION = 0) и его
    // хэш расходится с сетью при любом кастомном --alloc. Явный --alloc
    // пользователя сильнее полученного (or_insert).
    if let Some((_, _, jalloc)) = &joined {
        for (addr, amount) in jalloc {
            alloc.entry(addr.clone()).or_insert(*amount);
        }
    }

    // Набор валидаторов сети: явный --validators (совместимость со старыми
    // батниками), --validators-exact (состав собран ОПРОСОМ пользователя —
    // как задали, так и будет), --join (зеркало работающей сети) или стартовый
    // состав по умолчанию. Расширение до полного пула V1…V10 (v1.3.6) нужно
    // ТОЛЬКО для совместимости: старый батник v1.2 передаёт --validators V1,V2
    // и его цепь должна сойтись к стартовому составу. Списку, который пользователь
    // ввёл по подсказкам («Сколько валидаторов? 3»), расширение применять нельзя —
    // иначе сеть из 3 валидаторов молча превращается в V1…V10 с семью
    // «фантомными» местами, которые никто не скрепляет (пропуски ходов, гонки,
    // недостижимый кворум чекпоинтов).
    let validators = match (&validators_spec, &validators_exact_spec, &joined) {
        (Some(spec), _, _) => parse_validators(spec, &me)?,
        (_, Some(spec), _) => parse_validators(spec, &me)?,
        (_, _, Some((vs, _, _))) => vs.clone(),
        _ => default_validator_set(),
    };
    let no_expand = validators_exact_spec.is_some() || joined.is_some();
    let validators = if no_expand {
        validators
    } else {
        expand_with_pool(validators)
    };

    let fresh_chain = Blockchain::new(validators, &alloc)?;
    let genesis = fresh_chain.genesis_hash();
    if let Some((_, peer_genesis, _)) = &joined {
        if !peer_genesis.is_empty() && peer_genesis != &genesis {
            return Err(kavery::ChainError::invalid(format!(
                "genesis сети ({}) не совпадает с локальной сборкой ({}): \
                 у сети кастомный --alloc/состав, а её узел не отдал балансы genesis \
                 (СТАРЫЙ exe на первом узле), ИЛИ на каком-то узле другая версия. \
                 Обновите exe до v{} на ВСЕХ узлах; если состав сети создавался \
                 по флагам — перезапустите первый узел со сбросом (пункт 1, «y»)",
                &peer_genesis[..16.min(peer_genesis.len())],
                &genesis[..16.min(genesis.len())],
                kavery::VERSION
            )));
        }
    }

    // ── восстановление цепочки с диска (выключение света больше не «ГГ»)
    let dir = std::path::PathBuf::from(&data_dir);
    std::fs::create_dir_all(&dir)
        .map_err(|e| kavery::ChainError::Io(format!("data-dir {data_dir}: {e}")))?;
    // v1.5.9.1: с этого момента известны папка и имя узла — паники и ошибки
    // задач пишутся в error-<name>.log рядом с данными (см. errlog.rs)
    kavery::errlog::set_path(dir.join(format!("error-{name}.log")));
    let save_path = dir.join(format!("kavery-{name}.json"));
    let blocks_dir = dir.join(format!("blocks-{name}"));
    let (chain, load_note) = if fresh {
        if save_path.exists() {
            let _ = std::fs::rename(&save_path, save_path.with_extension("json.bak"));
        }
        // Ф2 плана TPS: журнал цепи принадлежит старой сети — уводим вместе
        // со снапшотом, иначе дозаписанные блоки «протекут» в новую цепь
        let chain_journal = kavery::node::chain_journal_path(&save_path);
        if chain_journal.exists() {
            let _ = std::fs::rename(&chain_journal, dir.join(format!("kavery-{name}.json.journal.bak")));
        }
        if blocks_dir.exists() {
            // старые файлы блоков принадлежат старой сети — уводим в .bak
            let bak = dir.join(format!("blocks-{name}.bak"));
            let _ = std::fs::remove_dir_all(&bak);
            let _ = std::fs::rename(&blocks_dir, &bak);
        }
        // ШАГ Г: хранилище чекпоинтов привязано к ЦЕПИ (подписи/снапшоты/
        // zk-эпохи этой сети) — при сбросе цепи уводим и его в .bak, иначе
        // остаточные записи отравляют сборку эпох на новой цепи. Ф2: журнал
        // чекпоинтов (дозаписанные события) уводится вместе с файлом.
        let cps_path = dir.join(format!("checkpoints-{name}.json"));
        if cps_path.exists() {
            let _ = std::fs::rename(&cps_path, dir.join(format!("checkpoints-{name}.json.bak")));
        }
        let cps_journal = dir.join(format!("checkpoints-{name}.json.journal"));
        if cps_journal.exists() {
            let _ = std::fs::rename(&cps_journal, dir.join(format!("checkpoints-{name}.json.journal.bak")));
        }
        // журнал Фазы 2 принадлежит старой цепи — тоже уводим в .bak
        let jr_path = save_path.with_extension("jrnl");
        if jr_path.exists() {
            let _ = std::fs::rename(&jr_path, jr_path.with_extension("jrnl.bak"));
        }
        (fresh_chain, Some("свежая цепь (--fresh), старая — в *.bak".to_string()))
    } else {
        // Фаза 2: журнальный режим — снапшот + хвост .jrnl (хвост проходит
        // ПОЛНУЮ валидацию через append). Без --journal — прежний путь:
        // обычный файл цепи, журнал не трогается.
        //
        // v1.3.25 КРИТИЧЕСКИЙ ФИКС СОХРАНЕНИЯ: раньше журнал блоков
        // (kavery-*.json.journal, который пишет persist_chain) БЕЗУСЛОВНО
        // переименовывался в .bak ДО загрузки цепи — в т.ч. при нормальном
        // рестарте. load_saved_chain после этого не находил журнал, и узел
        // поднимался с ПОСЛЕДНЕГО СНАПШОТА, теряя все блоки, накопленные
        // журналом (снапшот переписывается редко: старт/ресинк/компакция).
        // Замаскировано было тем, что форк-ресинки каждые 20 блоков сами
        // переписывали снапшот целиком; с фиксами синка v1.3.25 рестарт
        // трёх узлов одновременно обнулял бы цепь до старого снапшота.
        // Теперь журнал живёт, пока цепь читается; в .bak он уходит
        // ТОЛЬКО вместе со сбойным сохранением (ветки Err ниже).
        let jr_path = kavery::journal::journal_path(&save_path);
        if journal_mode && (save_path.exists() || jr_path.exists()) {
            match kavery::journal::load_journaled(&save_path, &genesis) {
                Ok((saved, note)) => (saved, Some(note)),
                Err(reason) => {
                    if save_path.exists() {
                        let _ = std::fs::rename(&save_path, save_path.with_extension("json.bak"));
                    }
                    // журнал принадлежит сбойному сохранению — убираем с дороги
                    let chain_journal = kavery::node::chain_journal_path(&save_path);
                    if chain_journal.exists() {
                        let _ = std::fs::rename(&chain_journal, dir.join(format!("kavery-{name}.json.journal.bak")));
                    }
                    (fresh_chain, Some(format!("{reason}: {}", save_path.display())))
                }
            }
        } else {
            match kavery::node::load_saved_chain(&save_path, &genesis) {
                Ok(saved) => {
                    let h = saved.height();
                    (saved, Some(format!("цепь восстановлена: высота {h}")))
                }
                Err(reason) => {
                    if save_path.exists() {
                        let _ = std::fs::rename(&save_path, save_path.with_extension("json.bak"));
                    }
                    // v1.3.25: журнал принадлежит сбойному сохранению —
                    // уводим в .bak вместе со снапшотом
                    let chain_journal = kavery::node::chain_journal_path(&save_path);
                    if chain_journal.exists() {
                        let _ = std::fs::rename(&chain_journal, dir.join(format!("kavery-{name}.json.journal.bak")));
                    }
                    (fresh_chain, Some(format!("{reason}: {}", save_path.display())))
                }
            }
        }
    };
    let loaded_height = chain.height();
    let node = std::sync::Arc::new(Node::new(name.clone(), chain, keypair, p2p_addr.clone()));
    node.set_persistence(save_path.clone(), loaded_height);
    node.set_journal_mode(journal_mode);
    node.set_blocks_dir(blocks_dir.clone());
    // v1.5.9: лимит .kavery-витрины (0 — без лимита, как в 1.5.8)
    node.set_blocks_max(blocks_max);
    // шаг Б: чекпоинты рядом с файлом цепи (подписи + снапшоты для быстрого синка)
    node.set_checkpoints_path(save_path.with_file_name(format!(
        "checkpoints-{}.json",
        name
    )));
    // каденс скрепления: следующий блок — не раньше интервала после предыдущего
    node.set_seal_interval(seal_interval);
    // Ф3: дедлайн ожидания параллельной сборки zk-эпохи (секунды)
    node.set_zk_wait_secs(zk_wait_secs);
    // гарантируем наличие .kavery-файлов для всех блоков (в т.ч. genesis)
    node.ensure_block_files().await;

    // v1.4.1 КОМПАКТНЫЙ СТАРТ: пользователю достаточно роли, адреса
    // обозревателя и подсказки выхода. Технические детали (genesis,
    // консенсус-хэш, пути сохранения, журнальный режим) остались в цепи
    // и в файлах данных — их не печатаем.
    kavery::wprintln!("[{name}] Kavery v{} — by N1KURA LAB · Proof of Authority", kavery::VERSION);
    if let Some(note) = &load_note {
        kavery::wprintln!("[{name}] {note}");
    }

    // ── проверка пира на валидатора (адрес ключа → есть ли в наборе сети)
    let role = node.role().await;
    print_role(&name, &me, &role, node.chain.read().await.validators());
    kavery::wprintln!("[{name}] API http://{api_addr} · обозреватель: http://{api_addr}/");

    // P2P-слушатель
    {
        let node = node.clone();
        let addr = p2p_addr.clone();
        // v1.5.9.1: паника слушателя раньше убивала узел МОЛЧА (процесс жил,
        // сеть стояла) — теперь это error log и громкий выход 101
        kavery::errlog::watch_task_fatal(
            "p2p-listen",
            tokio::spawn(async move {
                if let Err(e) = p2p::listen(node, &addr).await {
                    kavery::wprintln!("P2P не запустился: {e}");
                    std::process::exit(1);
                }
            }),
        );
    }

    // Первичные пиры
    for addr in peers {
        if addr != p2p_addr {
            node.add_peer(addr.clone()).await;
            tokio::spawn(p2p::dial(node.clone(), addr));
        }
    }

    // Поддержание соединений и discovery: переподключение к известным пирам
    kavery::errlog::watch_task_fatal(
        "p2p-maintenance",
        tokio::spawn(p2p::maintenance_loop(node.clone(), 5)),
    );

    // Автоскрепление: цикл запускается у любого узла С КЛЮЧОМ. Роль — не
    // «одноразовая наклейка» при старте: каждый тик цикл читает реестр
    // валидаторов из ЦЕПИ. Если адрес добавили голосом 2/3 пока узел был
    // репликой — после синка новых блоков узел сам начнёт скреплять блоки,
    // БЕЗ перезапуска (как у реальных сетей). Не входит в реестр — цикл
    // просто ждёт: узел остаётся пиром.
    if node.keypair.is_some() {
        // v1.5.9.1: паника цикла скрепления = «узел жив, но не скрепляет» —
        // теперь громкая смерть процесса + причина в error-<name>.log
        kavery::errlog::watch_task_fatal(
            "auto-seal",
            tokio::spawn(kavery::node::auto_seal_loop(node.clone(), seal_interval)),
        );
    }

    // REST API
    let listener = tokio::net::TcpListener::bind(&api_addr)
        .await
        .map_err(|e| kavery::ChainError::Io(format!("API {api_addr}: {e}")))?;
    let router = api::router(node.clone());
    kavery::wprintln!("[{name}] готов. Ctrl+C — выход.");
    tokio::select! {
        // v1.5.0: into_make_service_with_connect_info — обработчику /api/shutdown
        // нужен IP клиента (остановка узла разрешена только с 127.0.0.1)
        res = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        ) => res.map_err(|e| kavery::ChainError::Io(e.to_string()))?,
        _ = tokio::signal::ctrl_c() => {
            // сохранить цепь перед выходом — чтобы рестарт продолжил с той же высоты
            kavery::ui::clear_window();
            node.persist_chain().await;
            kavery::wprintln!("\n[{name}] остановлен. Цепь сохранена.");
        }
    }
    Ok(())
}

/// Проверка ключа БЕЗ запуска узла: валидатор или пир-реплика.
/// С флагом --api состав валидаторов берётся из РАБОТАЮЩЕГО узла (реестр в цепи).
/// Адрес ключа одной строкой для скриптов и kavery.bat (там его берут
/// в for /f): kavery addr-of --key <1..10 | 0xключ | hex> → "0x…".
/// В stdout печатается ТОЛЬКО адрес: любой посторонний вывод ломает
/// захват в for /f. Ошибки (неверный ключ, лишний флаг) уходят в stderr.
fn run_addr_of(args: &[String]) -> ChainResult<()> {
    let mut key_spec = String::new();
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--key" => {
                key_spec = it
                    .next()
                    .cloned()
                    .ok_or_else(|| kavery::ChainError::invalid("--key требует значение"))?;
            }
            other => {
                return Err(kavery::ChainError::invalid(format!(
                    "неизвестный флаг {other} (см. kavery help)"
                )))
            }
        }
    }
    if key_spec.is_empty() {
        return Err(kavery::ChainError::invalid(
            "addr-of: укажите ключ: kavery addr-of --key <1..10 | 0xключ | hex>",
        ));
    }
    let kp = resolve_key(&key_spec)?;
    println!("{}", kp.address());
    Ok(())
}

fn run_whoami(args: &[String]) -> ChainResult<()> {
    let mut key_spec = String::new();
    let mut validators_spec: Option<String> = None;
    let mut api: Option<String> = None;
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let mut val = || -> ChainResult<String> {
            it.next()
                .cloned()
                .ok_or_else(|| kavery::ChainError::invalid(format!("{flag} требует значение")))
        };
        match flag.as_str() {
            "--key" => key_spec = val()?,
            "--validators" => validators_spec = Some(val()?),
            "--api" => api = Some(val()?),
            other => {
                return Err(kavery::ChainError::invalid(format!(
                    "неизвестный флаг {other} (см. kavery help)"
                )))
            }
        }
    }
    if key_spec.is_empty() {
        return Err(kavery::ChainError::invalid(
            "whoami: укажите ключ: kavery whoami --key 0x<ключ> [--validators 0x…,… | --api host:port]",
        ));
    }
    let kp = resolve_key(&key_spec)?;
    let me = kp.address();
    let (validators, src_note) = match (&validators_spec, &api) {
        (Some(spec), _) => {
            let parsed = parse_validators(spec, &me)?;
            let base = parsed.len();
            let vs = expand_with_pool(parsed);
            let note = if vs.len() > base {
                "флаг --validators + стартовый состав".to_string()
            } else {
                "из флага --validators".to_string()
            };
            (vs, note)
        }
        (None, Some(api)) => {
            let (code, body) = http_call(api, "GET", "/api/stats", None)?;
            if code != 200 {
                return Err(kavery::ChainError::Io(format!("GET /api/stats: HTTP {code}")));
            }
            let info: serde_json::Value = serde_json::from_str(&body)
                .map_err(|e| kavery::ChainError::Io(format!("stats: {e}")))?;
            let list: Vec<String> = info["validators"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            if list.is_empty() {
                return Err(kavery::ChainError::Io(
                    "узел не вернул состав валидаторов".into(),
                ));
            }
            (
                ValidatorSet::validated(list)?,
                format!("из цепи (узел {api})"),
            )
        }
        (None, None) => {
            (default_validator_set(), "стартовый состав V1…V10 — сеть по умолчанию".to_string())
        }
    };
    println!("Kavery · whoami — проверка ключа (by N1KURA LAB)");
    println!("  ключ           : загружен (содержимое ключа не выводится)");
    println!("  адрес          : {me}");
    println!(
        "  валидаторы     : {} шт. — {} ({src_note})",
        validators.len(),
        validators.list().join(", ")
    );
    match validators.list().iter().position(|v| v == &me) {
        Some(index) => {
            let total = validators.len();
            println!("  РОЛЬ           : ВАЛИДАТОР (позиция {} из {total})", index + 1);
            println!(
                "                   этот ключ скрепляет блоки, когда высота h удовлетворяет h % {total} == {index}"
            );
        }
        None => {
            println!("  РОЛЬ           : ПИР (РЕПЛИКА)");
            println!(
                "                   адрес НЕ входит в валидаторы: узел станет копией блокчейна \
                 (кошелёк, обозреватель, синхронизация) и не будет скреплять блоки"
            );
            if let Some(label) = pool_label_of(&me) {
                println!(
                    "  подсказка      : адрес — {label} из стартового состава (V1…V10), но проверенный \
                     состав его не содержит. В сети по умолчанию (без --validators) этот \
                     ключ — ВАЛИДАТОР; здесь состав кастомный (чужие адреса, без пула) — \
                     попросите валидаторов этой сети добавить вас gov-голосованием, либо \
                     спросите роль у работающей сети: kavery whoami --key … --api host:port"
                );
            }
        }
    }
    Ok(())
}

/// Показать пул валидаторов (сеть по умолчанию).
fn print_validators() {
    println!("Kavery · валидаторы (by N1KURA LAB)");
    println!("\nстартовый состав V1…V10 — СЕТЬ ПО УМОЛЧАНИЮ: genesis без флага --validators");
    println!("строится ровно на нём, все 10 — главные (равноправные) валидаторы:");
    for (label, addr) in RESERVED_VALIDATORS.iter() {
        println!("  {:<4}: {}", label, addr);
    }
    println!("\nконсенсус-хэш стартового состава (SHA-256, зашит в генезис-блок):\n  {}", genesis_pool_root());
    println!("\nкастомная сеть: --validators 0x…,… (без потолка) или --validators self");
    println!("(соло). Состав хранится В ЦЕПИ: стартовый — в генезисе, смена —");
    println!("gov-транзакцией с подписями ≥2/3 действующих (kavery gov → kavery gov-apply)");
    println!("— БЕЗ сброса цепочки, перезапусков и потолка числа валидаторов.");
    println!("Голосовать могут только действующие валидаторы.");
    println!("Проверка ключа: kavery whoami --key 0x<ключ> [--validators …|--api host:port]");
}

fn run_send(args: &[String]) -> ChainResult<()> {
    let mut api_url = "http://127.0.0.1:7000".to_string();
    let mut key_spec = "1".to_string();
    let mut to = String::new();
    let mut amount: u64 = 0;
    let mut fee: u64 = 10_000; // комиссия по умолчанию: 0.01 KERY = 10 000 нит
    let mut nonce: Option<u64> = None;

    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let mut val = || -> ChainResult<String> {
            it.next()
                .cloned()
                .ok_or_else(|| kavery::ChainError::invalid(format!("{flag} требует значение")))
        };
        match flag.as_str() {
            "--api" => api_url = val()?,
            "--key" => key_spec = val()?,
            "--to" => to = val()?,
            "--amount" => {
                amount = kavery::emission::parse_kery(&val()?)
                    .map_err(|e| kavery::ChainError::invalid(format!("--amount: {e}")))?;
            }
            "--fee" => {
                fee = kavery::emission::parse_kery(&val()?)
                    .map_err(|e| kavery::ChainError::invalid(format!("--fee: {e}")))?;
            }
            "--nonce" => nonce = Some(val()?.parse().map_err(|_| kavery::ChainError::invalid("--nonce: число"))?),
            other => {
                return Err(kavery::ChainError::invalid(format!(
                    "неизвестный флаг {other}"
                )))
            }
        }
    }
    if to.is_empty() || amount == 0 {
        return Err(kavery::ChainError::invalid("--to и --amount обязательны"));
    }
    let to = parse_address(&to)?;

    let kp = resolve_key(&key_spec)?;
    // nonce берём из узла с учётом mempool, если не указан явно
    let nonce = match nonce {
        Some(n) => n,
        None => {
            let path = format!("/api/nonce/{}", kp.address());
            let (code, body) = http_call(&api_url, "GET", &path, None)?;
            if code != 200 {
                return Err(kavery::ChainError::Io(format!("GET {path}: HTTP {code}")));
            }
            let info: serde_json::Value = serde_json::from_str(&body)
                .map_err(|e| kavery::ChainError::Io(format!("nonce: {e}")))?;
            info["nonce"].as_u64().unwrap_or(0)
        }
    };

    let mut tx = Transaction::new(kp.address(), to, amount, fee, nonce);
    tx.sign_with(&kp);
    let body = serde_json::to_string(&tx)
        .map_err(|e| kavery::ChainError::Io(e.to_string()))?;
    let (code, resp) = http_call(&api_url, "POST", "/api/tx", Some(&body))?;
    println!("HTTP {code}: {resp}");
    if code == 200 {
        println!("tx id: {}", tx.id);
    } else {
        std::process::exit(1);
    }
    Ok(())
}

/// Подключиться к сети через API работающего узла: взять оттуда стартовый
/// состав валидаторов (genesis_validators из реестра цепи) и genesis-хэш.
/// Так пользовательский узел, не зная ничего о сети, строит ТОТ ЖЕ genesis
/// и подключается пиером (или валидатором — решает реестр в цепи).
fn fetch_network(api: &str) -> ChainResult<(ValidatorSet, String, BTreeMap<String, u64>)> {
    let (code, body) = http_call(api, "GET", "/api/stats", None)?;
    if code != 200 {
        return Err(kavery::ChainError::Io(format!(
            "сеть недоступна {api} (HTTP {code}) — сначала запустите узлы сети"
        )));
    }
    let info: serde_json::Value = serde_json::from_str(&body)
        .map_err(|e| kavery::ChainError::Io(format!("stats: {e}")))?;
    let list: Vec<String> = info["genesis_validators"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    if list.is_empty() {
        return Err(kavery::ChainError::Io(
            "узел не вернул стартовый состав валидаторов (старый exe?)".into(),
        ));
    }
    let genesis = info["genesis_hash"].as_str().unwrap_or("").to_string();
    // Балансы genesis (addr → нит): сеть с кастомным --alloc обязана отдать
    // их вместе с составом, иначе узел соберёт генезис с нулевыми балансами
    // и «не сойдётся». Старый exe поля не присылает — пустая карта, расхождение
    // поймает сравнение genesis_hash с внятной ошибкой.
    let mut genesis_alloc = BTreeMap::new();
    if let Some(obj) = info["genesis_alloc"].as_object() {
        for (addr, amount) in obj {
            if let Some(v) = amount.as_u64() {
                genesis_alloc.insert(addr.clone(), v);
            }
        }
    }
    Ok((ValidatorSet::validated(list)?, genesis, genesis_alloc))
}

/// ГОЛОСОВАНИЕ, шаг 1 — подписать смену состава валидаторов своим ключом.
/// Каждый действующий валидатор запускает эту команду С ОДИНАКОВЫМИ
/// --add/--remove: payload канонизируется (сортировка адресов, время = 0),
/// поэтому подписи всех валидаторов ложатся на один и тот же payload.
/// Печатает строку «gov-sig: 0xадрес=подпись» — её передают тому, кто
/// соберёт голоса и выполнит gov-apply.
fn run_gov(args: &[String]) -> ChainResult<()> {
    let mut key_spec = String::new();
    let mut add: Vec<String> = Vec::new();
    let mut remove: Vec<String> = Vec::new();
    // v1.5.10: голосование за параметры комиссий — JSON GovParams
    let mut params: Option<kavery::tx::GovParams> = None;
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let mut val = || -> ChainResult<String> {
            it.next()
                .cloned()
                .ok_or_else(|| kavery::ChainError::invalid(format!("{flag} требует значение")))
        };
        match flag.as_str() {
            "--key" => key_spec = val()?,
            "--add" => add.push(parse_address(&val()?)?),
            "--remove" => remove.push(parse_address(&val()?)?),
            "--params" => {
                let raw = val()?;
                params = Some(serde_json::from_str(&raw).map_err(|e| {
                    kavery::ChainError::invalid(format!(
                        "--params: некорректный JSON GovParams: {e}"
                    ))
                })?);
            }
            other => {
                return Err(kavery::ChainError::invalid(format!(
                    "неизвестный флаг {other} (см. kavery help)"
                )))
            }
        }
    }
    if key_spec.is_empty() {
        return Err(kavery::ChainError::invalid(
            "gov: укажите ключ: kavery gov --key 0x<ключ> --add 0x<новый адрес>",
        ));
    }
    if add.is_empty() && remove.is_empty() && params.is_none() {
        return Err(kavery::ChainError::invalid(
            "gov: нечего менять — укажите --add/--remove и/или --params",
        ));
    }
    let kp = resolve_key(&key_spec)?;
    let mut tx = Transaction::gov_new(GovPayload { add, remove, params });
    tx.gov_sign_with(&kp);
    println!("Kavery · gov — подпись смены состава валидаторов/параметров (by N1KURA LAB)");
    println!("  payload-hash : {}", tx.id);
    if let Some(gov) = &tx.gov {
        if !gov.add.is_empty() {
            println!("  добавить     : {}", gov.add.join(", "));
        }
        if !gov.remove.is_empty() {
            println!("  убрать       : {}", gov.remove.join(", "));
        }
        if let Some(p) = &gov.params {
            println!(
                "  параметры    : база {} нит/байт {} нит/потолок {} Б/антиспам {}/блок; \
                 переводы: {} bp + минимум {} нит; вступление с блока {}",
                p.base_fee_nit,
                p.fee_per_byte_nit,
                p.max_text_bytes,
                p.max_per_block_per_addr,
                p.fee_pct_bp,
                p.min_fee_nit,
                p.effective_height
            );
        }
    }
    let sig = &tx.gov_sigs[0];
    println!("  подписал     : {}", sig.addr);
    println!();
    println!("  gov-sig: {}={}", sig.addr, sig.sig);
    println!();
    println!("Передайте эту строку исполнителю gov-apply вместе с подписями остальных");
    println!("валидаторов (нужно не менее 2/3 действующего состава) и тем же --params.");
    Ok(())
}

/// ГОЛОСОВАНИЕ, шаг 2 — собрать ≥2/3 подписей и отправить gov-транзакцию узлу.
/// Payload восстанавливается из --add/--remove (та же канонизация), поэтому
/// подписи, полученные от `kavery gov`, сходятся. Узел ставит транзакцию в
/// mempool; валидатор, чей ход, вшивает её в блок — состав в цепи меняется.
fn run_gov_apply(args: &[String]) -> ChainResult<()> {
    let mut api_url = "http://127.0.0.1:7000".to_string();
    let mut add: Vec<String> = Vec::new();
    let mut remove: Vec<String> = Vec::new();
    let mut sigs: Vec<String> = Vec::new();
    // v1.5.10: тот же JSON GovParams, что подписали валидаторы в `kavery gov`
    let mut params: Option<kavery::tx::GovParams> = None;
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let mut val = || -> ChainResult<String> {
            it.next()
                .cloned()
                .ok_or_else(|| kavery::ChainError::invalid(format!("{flag} требует значение")))
        };
        match flag.as_str() {
            "--api" => api_url = val()?,
            "--add" => add.push(parse_address(&val()?)?),
            "--remove" => remove.push(parse_address(&val()?)?),
            "--sig" => sigs.push(val()?),
            "--params" => {
                let raw = val()?;
                params = Some(serde_json::from_str(&raw).map_err(|e| {
                    kavery::ChainError::invalid(format!(
                        "--params: некорректный JSON GovParams: {e}"
                    ))
                })?);
            }
            other => {
                return Err(kavery::ChainError::invalid(format!(
                    "неизвестный флаг {other} (см. kavery help)"
                )))
            }
        }
    }
    if add.is_empty() && remove.is_empty() && params.is_none() {
        return Err(kavery::ChainError::invalid(
            "gov-apply: нечего менять — укажите --add/--remove и/или --params",
        ));
    }
    if sigs.is_empty() {
        return Err(kavery::ChainError::invalid(
            "gov-apply: нет подписей — укажите --sig 0xадрес=подпись (от каждого голосовавшего)",
        ));
    }
    let mut gov_sigs: Vec<GovSig> = Vec::new();
    for s in &sigs {
        let (addr, sig) = s
            .split_once('=')
            .ok_or_else(|| kavery::ChainError::invalid("--sig: ожидается 0xадрес=подпись"))?;
        gov_sigs.push(GovSig {
            addr: parse_address(addr)?,
            sig: sig.trim().to_string(),
        });
    }
    let mut tx = Transaction::gov_new(GovPayload { add, remove, params });
    tx.gov_sigs = gov_sigs;
    tx.id = tx.hash();
    // локальная структурная проверка до отправки: подписи валидны и на одном payload
    tx.verify_gov_structure()?;
    let body = serde_json::json!({
        "add": tx.gov.as_ref().map(|g| g.add.clone()).unwrap_or_default(),
        "remove": tx.gov.as_ref().map(|g| g.remove.clone()).unwrap_or_default(),
        "params": tx.gov.as_ref().and_then(|g| g.params.clone()),
        "sigs": tx.gov_sigs,
    });
    let (code, resp) = http_call(
        &api_url,
        "POST",
        "/api/gov",
        Some(&serde_json::to_string(&body).map_err(|e| kavery::ChainError::Io(e.to_string()))?),
    )?;
    println!("HTTP {code}: {resp}");
    if code != 200 {
        std::process::exit(1);
    }
    Ok(())
}

/// Минимальный HTTP-клиент поверх std::net (без зависимостей): JSON API Kavery.
fn http_call(api: &str, method: &str, path: &str, body: Option<&str>) -> Result<(u16, String), String> {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let hostport = api
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_end_matches('/');
    let mut stream =
        TcpStream::connect(hostport).map_err(|e| format!("connect {hostport}: {e}"))?;
    let payload = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {hostport}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).map_err(|e| e.to_string())?;

    let (head, resp_body) = raw
        .split_once("\r\n\r\n")
        .ok_or_else(|| "битый HTTP-ответ".to_string())?;
    let status_line = head.lines().next().unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| format!("нет кода статуса: {status_line}"))?;
    Ok((code, resp_body.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Сеть, заданная ЧАСТЬЮ пула (список V1,V2 из старых батников v1.2),
    /// расширяется до ПОЛНОГО пула — ключ V8 становится валидатором.
    #[test]
    fn pool_family_expands_to_full_pool() {
        let part = ValidatorSet::validated(vec![
            "0x3b026048da1d2867b032897140ec5a6a8ef8f14f".into(),
            "0xb3cfcdaf2ead2f5dfd69204b8818236fed5b8d5a".into(),
        ])
        .unwrap();
        let full = expand_with_pool(part);
        assert_eq!(full.len(), RESERVED_VALIDATORS.len());
        for (_, a) in RESERVED_VALIDATORS.iter() {
            assert!(full.contains(a), "в расширенном составе нет {a}");
        }
    }

    /// Кастомная сеть из чужих адресов НЕ трогается: нет пересечения с пулом.
    #[test]
    fn foreign_custom_network_untouched() {
        let custom = ValidatorSet::validated(vec![
            format!("0x{:040x}", 0xaaaa),
            format!("0x{:040x}", 0xbbbb),
        ])
        .unwrap();
        let after = expand_with_pool(custom);
        assert_eq!(after.len(), 2);
    }

    /// Смешанный состав (чужой адрес + ключ пула) расширяется: пул целиком
    /// плюс чужой адрес, без дубликатов, отсортированно.
    #[test]
    fn mixed_set_expands_and_dedups() {
        let foreign = format!("0x{:040x}", 0xcccc);
        let mixed = ValidatorSet::validated(vec![
            foreign.clone(),
            "0x67f332385875b9c1077441f0e15643405f24f5a1".into(), // V4
        ])
        .unwrap();
        let after = expand_with_pool(mixed);
        assert_eq!(after.len(), RESERVED_VALIDATORS.len() + 1);
        assert!(after.contains(&foreign));
        // детерминизм: тот же вход — тот же порядок
        let again = expand_with_pool(
            ValidatorSet::validated(vec![
                "0x67f332385875b9c1077441f0e15643405f24f5a1".into(),
                foreign,
            ])
            .unwrap(),
        );
        assert_eq!(after.list(), again.list());
    }

    /// Полный пул расширяется сам в себя (idempotent).
    #[test]
    fn full_pool_is_idempotent() {
        let pool = default_validator_set();
        let after = expand_with_pool(pool.clone());
        assert_eq!(after.list(), pool.list());
    }
}
