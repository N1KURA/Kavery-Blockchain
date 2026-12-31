//! v1.5.9.1: журнал ошибок (error log). Паники и смерть критичных задач
//! раньше терялись «без видимой причины»: у GUI-процесса stderr уходит «в
//! никуда», а погибшая tokio-задача (например, цикл скрепления) молча
//! останавливала узел при живом процессе. Теперь всё дописывается в файл
//! рядом с данными узла: `error-<name>.log` (панель — `kavery-panel-error.log`),
//! плюс прежний вывод в stderr.
//!
//! Зависимостей нет: время — UTC из SystemTime (алгоритм civil_from_days).

use std::io::Write;
use std::path::PathBuf;
use std::sync::OnceLock;

/// Текущий файл журнала (None — пишем только в stderr).
static LOG_PATH: OnceLock<PathBuf> = OnceLock::new();

/// Задать файл журнала. Вызывается, когда известны папка данных и имя узла;
/// до этого паники уходят только в stderr (консоль).
pub fn set_path(p: PathBuf) {
    let _ = LOG_PATH.set(p);
}

/// Один ход часов без зависимостей: UTC «YYYY-MM-DD HH:MM:SS».
/// civil_from_days (H. Hinnant): дней от эпохи → (год, месяц, день).
fn utc_now_string() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs();
    let rem = secs % 86_400;
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Дописать строку в журнал. Ошибки записи игнорируются: журнал не должен
/// ронять узел (диск полон, файл заблокирован — это не повод умирать).
pub fn write_line(kind: &str, msg: &str) {
    if let Some(path) = LOG_PATH.get() {
        let line = format!("{} [{kind}] {msg}\n", utc_now_string());
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = f.write_all(line.as_bytes());
        }
    }
}

/// Паника → error log + прежнее поведение в stderr. Ставится в начале main();
/// путь журнала уточняется позже (set_path) — хук читает его при каждом панике.
pub fn install_panic_hook() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let thread = std::thread::current();
        let name = thread.name().unwrap_or("<unnamed>");
        let loc = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "<неизвестно>".into());
        let payload = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| (*s).to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "<нестроковая паника>".into());
        write_line("PANIC", &format!("поток {name} · {loc}: {payload}"));
        default(info);
    }));
}

/// Наблюдение за критичной tokio-задачей: паника внутри неё раньше гасила
/// узел МОЛЧА (процесс жил, цикл скрепления/синка стоял). Теперь паника
/// задачи — строка в error log и громкий выход процесса с кодом 101:
/// панель сразу видит остановку узла, причина — в error-<name>.log.
pub fn watch_task_fatal<T: Send + 'static>(task_name: &str, handle: tokio::task::JoinHandle<T>) {
    let task_name = task_name.to_string();
    tokio::spawn(async move {
        if let Err(e) = handle.await {
            let msg = format!("критичная задача «{task_name}» погибла: {e}");
            write_line("TASK-DIED", &msg);
            eprintln!("[error-log] {msg}");
            std::process::exit(101);
        }
    });
}

/// То же, но без выхода из процесса — для встраиваний (Android-мост):
/// там смерть процесса убила бы всё приложение.
pub fn watch_task<T: Send + 'static>(task_name: &str, handle: tokio::task::JoinHandle<T>) {
    let task_name = task_name.to_string();
    tokio::spawn(async move {
        if let Err(e) = handle.await {
            let msg = format!("задача «{task_name}» погибла: {e}");
            write_line("TASK-DIED", &msg);
            eprintln!("[error-log] {msg}");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_format_shape() {
        let s = utc_now_string();
        // «YYYY-MM-DD HH:MM:SS» — 19 символов
        assert_eq!(s.len(), 19, "{s}");
        assert_eq!(s.as_bytes()[4], b'-');
        assert_eq!(s.as_bytes()[10], b' ');
    }

    #[test]
    fn civil_from_days_known_dates() {
        // проверка алгоритма: 0 с от эпохи = 1970-01-01, 1_700_000_000 с =
        // 2023-11-14 (известная точка), 2_000_000_000 с = 2033-05-18
        let check = |secs: u64| {
            let z = (secs / 86_400) as i64 + 719_468;
            let era = z.div_euclid(146_097);
            let doe = z.rem_euclid(146_097);
            let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
            let mut y = yoe + era * 400;
            let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
            let mp = (5 * doy + 2) / 153;
            let d = doy - (153 * mp + 2) / 5 + 1;
            let m = if mp < 10 { mp + 3 } else { mp - 9 };
            if m <= 2 {
                y += 1;
            }
            (y, m, d)
        };
        assert_eq!(check(0), (1970, 1, 1));
        assert_eq!(check(1_700_000_000), (2023, 11, 14));
        assert_eq!(check(2_000_000_000), (2033, 5, 18));
    }

    #[test]
    fn write_line_creates_and_appends() {
        let dir = std::env::temp_dir().join(format!(
            "kavery-errlog-test-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("error-test.log");
        set_path(path.clone());
        write_line("TEST", "строка один");
        write_line("TEST", "строка два");
        let body = std::fs::read_to_string(&path).unwrap();
        assert!(body.contains("[TEST] строка один"));
        assert!(body.contains("[TEST] строка два"));
        // два хода = две строки
        assert_eq!(body.lines().count(), 2);
        std::fs::remove_dir_all(&dir).ok();
    }
}
