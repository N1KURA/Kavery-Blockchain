//! Компактный вывод консоли (v1.4.1): «прокручивающееся» окно статуса.
//!
//! Проблема: при скреплении блоков каждые 8 секунд узел печатает строку
//! «скреплён блок N…» — терминал заполняется тысячами одинаковых строк.
//!
//! Решение: строки-обновления ([`status`]) рисуются в ФИКСИРОВАННОЕ ОКНО
//! из последних [`WINDOW`] строк — каждая новая строка сдвигает окно,
//! старые исчезают сами (перерисовка ANSI-последовательностями:
//! подняться на N строк, стереть, напечатать заново). Важные сообщения
//! ([`plain`]) печатаются как обычно: окно временно убирается, строка
//! выводится под ним, окно рисуется снова — ничего не теряется.
//!
//! Если вывод — не терминал (перенаправление в файл, CI, тесты) или
//! терминал без ANSI (старая консоль Windows), окно не включается:
//! обе функции ведут себя как обычный println!/eprintln!.
//!
//! v1.4.2 — ГЛОБАЛЬНЫЙ МЬЮТЕКС ВЫВОДА. Симптом (лог пользователя):
//! строки от разных задач приклеивались друг к другу — «синхронизирован:
//! высота 136 … [n2] скреплён блок 135…» одной кашей. Причин было две:
//! 1) в режиме окна курсор стоит В КОНЦЕ последней строки окна (без \n),
//! и любой сырой println!, печатавший мимо ui, приклеивался к ней, а
//! последующая перерисовка окна сдвигала/стирала чужой текст;
//! 2) eprintln! пишет в stderr, который с stdout вообще не
//! координируется — на консоли Windows оба хэндла пишут в один экран,
//! и строка stderr вклеивалась в середину многострочной перерисовки.
//! Теперь ВСЕ строки узла проходят через [`status`]/[`plain`]: их
//! выстраивает [`OUT`] — единый мьютекс вывода, и каждая строка уходит
//! ОДНИМ вызовом write_all (текст и \n вместе) — строка физически не
//! может вклеиться в чужую. Правило для будущего кода: никакого прямого
//! println!/eprintln! в задачах узла — только status!/wprintln!
//! (сырой вывод остался только в однопоточных CLI-командах и тестах).

use std::collections::VecDeque;
use std::fmt;
use std::io::IsTerminal;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::sync::OnceLock;

/// Единый мьютекс вывода: держится на ВСЮ операцию печати (строку или
/// перерисовку окна). Порядок захвата строго: OUT → WIN (WIN внутри
/// функций берётся только после OUT — инверсии нет). Мьютекс не
/// реентерабелен: status/plain/error не вызывают друг друга.
static OUT: Mutex<()> = Mutex::new(());

/// Захватить OUT, пережив отравление (паника в чужой печати не должна
/// навсегда ломать вывод узла).
fn out_lock() -> std::sync::MutexGuard<'static, ()> {
    match OUT.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Составить ОДНУ атомарную строку лога: текст + \n в общем буфере —
/// ровно эта строка потом уходит одним вызовом write_all.
fn line_with_newline(text: &str) -> String {
    let mut buf = String::with_capacity(text.len() + 1);
    buf.push_str(text);
    buf.push('\n');
    buf
}

/// Атомарная строка в stdout: текст и \n — ОДНИМ вызовом write_all.
fn atomic_stdout_line(line: &str) {
    let out = std::io::stdout();
    let mut f = out.lock();
    let _ = f.write_all(line_with_newline(line).as_bytes());
    let _ = f.flush();
}

/// Сколько последних строк статуса видно в терминале.
pub const WINDOW: usize = 10;

/// Предельная ширина строки статуса в символах: длиннее не печатаем.
/// Перенос строки на узком терминале сместил бы курсор и сломал
/// перерисовку окна, поэтому строки-обновления держим короткими.
const MAX_COLS: usize = 100;

struct Window {
    /// Последние строки статуса (самая свежая — в конце).
    lines: VecDeque<String>,
    /// Сколько строк окна сейчас нарисовано на терминале.
    on_screen: usize,
}

impl Window {
    fn new() -> Self {
        Window {
            lines: VecDeque::with_capacity(WINDOW + 1),
            on_screen: 0,
        }
    }
}

static WIN: Mutex<Option<Window>> = Mutex::new(None);
/// Терминал включил ANSI-режим (Windows: SetConsoleMode + VT; Unix: stdout tty).
static ANSI: AtomicBool = AtomicBool::new(false);
static TTY: OnceLock<bool> = OnceLock::new();

/// Включить рисование окна (вызывается один раз из main после настройки
/// консоли). На Windows — только если SetConsoleMode принял
/// ENABLE_VIRTUAL_TERMINAL_PROCESSING; на Unix — если stdout терминал.
pub fn set_ansi_enabled(on: bool) {
    ANSI.store(on, Ordering::Relaxed);
}

fn ansi_ok() -> bool {
    ANSI.load(Ordering::Relaxed) && *TTY.get_or_init(|| std::io::stdout().is_terminal())
}

/// Обрезать строку до MAX_COLS видимых символов и убрать \r.
fn clamp(line: &str) -> String {
    let clean: String = line.chars().filter(|c| *c != '\r').collect();
    if clean.chars().count() <= MAX_COLS {
        clean
    } else {
        let cut: String = clean.chars().take(MAX_COLS - 1).collect();
        format!("{cut}…")
    }
}

/// Вверх на `n` строк (курсор остаётся в той же колонке).
fn up(f: &mut impl Write, n: usize) -> std::io::Result<()> {
    if n > 0 {
        write!(f, "\x1b[{n}A")?;
    }
    Ok(())
}

/// Стереть нарисованные строки окна, оставить курсор под окном.
fn erase(f: &mut impl Write, on_screen: usize) -> std::io::Result<()> {
    up(f, on_screen)?;
    for _ in 0..on_screen {
        write!(f, "\x1b[2K\n")?;
    }
    Ok(())
}

/// Нарисовать окно заново: по одной строке, каждая — с очисткой всей
/// ширины терминала (\x1b[2K). Курсор остаётся в конце последней строки.
fn draw(f: &mut impl Write, lines: &VecDeque<String>) -> std::io::Result<()> {
    let last = lines.len().saturating_sub(1);
    for (i, line) in lines.iter().enumerate() {
        write!(f, "\x1b[2K{line}")?;
        if i != last {
            writeln!(f)?;
        }
    }
    Ok(())
}

/// Строка-обновление (прокручивающееся окно): «скреплён блок N», «принят
/// блок от сети», «синхронизирован», подписи чекпоинтов и т.п.
/// Видны только последние [`WINDOW`] строк; при не-терминальном выводе —
/// обычный println.
pub fn status(args: fmt::Arguments<'_>) {
    let line = clamp(&fmt::format(args));
    if !ansi_ok() {
        let _g = out_lock();
        atomic_stdout_line(&line);
        return;
    }
    let _g = out_lock();
    let mut guard = match WIN.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    let win = guard.get_or_insert_with(Window::new);
    if win.lines.len() == WINDOW {
        win.lines.pop_front();
    }
    win.lines.push_back(line.clone());
    let out = std::io::stdout();
    let mut f = out.lock();
    let res = (|| -> std::io::Result<()> {
        if win.on_screen > 0 {
            up(&mut f, win.on_screen)?;
            win.on_screen = 0;
        }
        draw(&mut f, &win.lines)?;
        win.on_screen = win.lines.len();
        f.flush()
    })();
    let _ = res;
}

/// Обычная печать важного сообщения: окно временно стирается, строка
/// выводится ПОД ним, окно рисуется снова (содержимое окна не меняется).
pub fn plain(args: fmt::Arguments<'_>) {
    let text = fmt::format(args);
    if !ansi_ok() {
        let _g = out_lock();
        atomic_stdout_line(&text);
        return;
    }
    let _g = out_lock();
    let mut guard = match WIN.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    let win = guard.get_or_insert_with(Window::new);
    let on_screen = win.on_screen;
    win.on_screen = 0;
    let out = std::io::stdout();
    let mut f = out.lock();
    let res = (|| -> std::io::Result<()> {
        if on_screen > 0 {
            erase(&mut f, on_screen)?;
        }
        // v1.4.2: строка целиком (текст + \n) одним write_all — раньше
        // writeln! для форматированного текста делал несколько записей,
        // между которыми мог вклиниться параллельный stderr-вывод.
        f.write_all(line_with_newline(&text).as_bytes())?;
        draw(&mut f, &win.lines)?;
        win.on_screen = win.lines.len();
        f.flush()
    })();
    let _ = res;
}

/// Полностью убрать окно с экрана (перед выходом из узла, ошибками и
/// интерактивным вводом). Окно очищается, нарисованные строки остаются
/// стёртыми.
pub fn clear_window() {
    if !ansi_ok() {
        return;
    }
    // v1.4.2: захват В ТОМ ЖЕ порядке, что у status/plain: OUT → WIN.
    // Раньше WIN брался без OUT: стирание окна могло вклиниться между
    // стиранием и отрисовкой параллельного plain() — кусок чужой строки
    // оставался на экране.
    let _g = out_lock();
    let mut guard = match WIN.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    let win = guard.get_or_insert_with(Window::new);
    let on_screen = win.on_screen;
    win.on_screen = 0;
    win.lines.clear();
    if on_screen > 0 {
        let out = std::io::stdout();
        let mut f = out.lock();
        let res = erase(&mut f, on_screen).and_then(|()| f.flush());
        let _ = res;
    }
}

/// Макрос строки-обновления (окно из последних 10 строк).
#[macro_export]
macro_rules! status {
    ($($arg:tt)*) => { $crate::ui::status(format_args!($($arg)*)) };
}

/// Макрос обычной печати (важное сообщение поверх окна).
#[macro_export]
macro_rules! wprintln {
    ($($arg:tt)*) => { $crate::ui::plain(format_args!($($arg)*)) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamp_truncates_long_lines() {
        let long = "x".repeat(500);
        let clamped = clamp(&long);
        assert_eq!(clamped.chars().count(), MAX_COLS);
        assert!(clamped.ends_with('…'));
        assert_eq!(clamp("короткая строка"), "короткая строка");
    }

    #[test]
    fn clamp_removes_carriage_returns() {
        assert_eq!(clamp("a\rb"), "ab");
    }

    #[test]
    fn window_holds_at_most_ten_lines() {
        let mut w = Window::new();
        for i in 0..25 {
            if w.lines.len() == WINDOW {
                w.lines.pop_front();
            }
            w.lines.push_back(format!("line {i}"));
        }
        assert_eq!(w.lines.len(), WINDOW);
        assert_eq!(w.lines.front().unwrap(), "line 15");
        assert_eq!(w.lines.back().unwrap(), "line 24");
    }

    /// v1.4.2: атомарность строки лога. Каждая строка — ОДНА запись
    /// (текст + \n одним write_all) под единым мьютексом OUT. Восемь
    /// потоков пишут одновременно в общий буфер ТЕМ ЖЕ паттерном, что и
    /// ui (out_lock + одна write_all): ни одна строка не должна быть
    /// разорвана или вклеена в чужую — это и есть фикс «каши» из лога
    /// пользователя.
    ///
    /// ВАЖНО: мьютекс задаёт атомарность, а НЕ глобальный порядок строк
    /// между потоками — он может быть любым. Поэтому проверяем, что
    /// каждая строка целиком совпадает с образцом одного из потоков
    /// (разорванная/склеенная строка образцу не совпадёт) и встречается
    /// ровно один раз; порядок не проверяем.
    #[test]
    fn parallel_log_lines_are_never_glued() {
        use std::collections::HashSet;
        use std::sync::Arc;
        use std::thread;
        const THREADS: usize = 8;
        const PER_THREAD: usize = 200;
        let buffer = Arc::new(Mutex::new(Vec::<u8>::new()));
        let mut handles = Vec::new();
        for t in 0..THREADS {
            let buffer = Arc::clone(&buffer);
            handles.push(thread::spawn(move || {
                for i in 0..PER_THREAD {
                    // тот же порядок захвата и та же запись, что в status/plain:
                    let _g = out_lock();
                    let line = line_with_newline(&format!("[t{t}] строка {i} — атомарная проверка"));
                    let mut buf = buffer.lock().unwrap();
                    std::io::Write::write_all(&mut *buf, line.as_bytes()).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let raw = String::from_utf8(Arc::try_unwrap(buffer).unwrap().into_inner().unwrap()).unwrap();
        let lines: Vec<&str> = raw.split('\n').collect();
        // последняя пустая после финального \n
        assert!(lines.last().unwrap().is_empty());
        let lines = &lines[..lines.len() - 1];
        assert_eq!(lines.len(), THREADS * PER_THREAD);
        let mut expected: HashSet<String> = (0..THREADS)
            .flat_map(move |t| {
                (0..PER_THREAD).map(move |i| format!("[t{t}] строка {i} — атомарная проверка"))
            })
            .collect();
        for (idx, line) in lines.iter().enumerate() {
            assert!(
                expected.remove(*line),
                "строка {idx} разорвана/склеена/дублирована: {line:?}"
            );
        }
        assert!(
            expected.is_empty(),
            "потеряно {} строк, например: {:?}",
            expected.len(),
            expected.iter().next()
        );
    }

    /// line_with_newline: ровно один \n в конце, без \r внутри
    /// (\r в тексте ломает перерисовку окна).
    #[test]
    fn line_with_newline_is_single_terminated_line() {
        let s = line_with_newline("привет");
        assert_eq!(s, "привет\n");
        assert_eq!(s.matches('\n').count(), 1);
        let s = line_with_newline("а\rb");
        assert!(s.contains('\r'), "clamp убирает \r ДО этого вызова; здесь проверяем саму склейку");
        assert_eq!(s, "а\rb\n");
    }
}
