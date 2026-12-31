//! СУПЕРВИЗОР ПАНЕЛИ ЗАПУСКА (v1.5.0).
//!
//! kavery.exe без аргументов открывает графическую панель: кнопки повторяют
//! пункты 1–9 kavery.bat, узлы запускаются дочерними процессами того же exe
//! (ядро узла не тронуто), логи детей собираются в кольцевые буферы и
//! показываются на странице панели; после запуска узла панель сама
//! переключается на встроенный обозреватель (iframe в том же окне — внешний
//! браузер не нужен).
//!
//! Логика здесь кроссплатформенная (Linux-тесты гоняют её напрямую), Windows
//! — только окно/консоль в [`crate::gui`].
//!
//! Воспроизведённые правила батника 1.4.2b:
//! - n1: API 7000 / P2P 7001, серверный режим (0.0.0.0), ключ и состав сети
//!   запоминаются в data-n1\key.txt, net-v.txt, net-a.txt, net-mode.txt;
//! - ещё узел: номер N, API = 6998 + 2N, P2P = +1 (n2 → 7002/7003),
//!   подключение: локальный n1, а если он не отвечает — сервер SERVERIP;
//! - пользовательский узел: name=user, API 9000/9001, ключ обязателен,
//!   перед стартом — проверка роли (whoami у сервера сети);
//! - ключи: 1..10 (демо) или 0x/64 hex; адрес — только через addr-of
//!   дочернего exe, с той же строгой проверкой 0x + 40 hex, что и в батнике.

use std::collections::HashMap;
use std::io::BufRead;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::Html;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

use crate::SERVERIP;

pub const PANEL_HTML: &str = include_str!("../static/panel.html");

/// Буфер лога одного процесса: кольцевой, с глобальными номерами строк
/// (панель дозапрашивает только новые строки по /admin/log?after=SEQ).
pub struct LogBuf {
    inner: Mutex<LogInner>,
}
struct LogInner {
    /// последние до CAP строк
    lines: std::collections::VecDeque<String>,
    /// сколько всего строк напечатано (первая строка буфера = total - len)
    total: u64,
}
const LOG_CAP: usize = 6000;

impl LogBuf {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(LogInner {
                lines: std::collections::VecDeque::with_capacity(256),
                total: 0,
            }),
        }
    }
    pub fn push(&self, line: &str) {
        let mut g = self.inner.lock().unwrap();
        g.total += 1;
        if g.lines.len() == LOG_CAP {
            g.lines.pop_front();
        }
        g.lines.push_back(line.to_string());
    }
    /// Строки с номером > after + новый курсор.
    pub fn since(&self, after: u64) -> (Vec<String>, u64) {
        let g = self.inner.lock().unwrap();
        let start = g.total - g.lines.len() as u64;
        let from = after.max(start);
        let skip = (from - start) as usize;
        let out: Vec<String> = g.lines.iter().skip(skip).cloned().collect();
        (out, g.total)
    }
}

/// Запущенный дочерний узел.
pub struct NodeProc {
    pub name: String,
    pub kind: String,
    pub api_port: u16,
    pub p2p_port: u16,
    pub data_dir: String,
    pub child: Mutex<std::process::Child>,
    pub log: Arc<LogBuf>,
    pub started_ms: u64,
}

impl NodeProc {
    /// Жив ли процесс (без блокировки надолго).
    pub fn alive(&self) -> bool {
        match self.child.try_lock() {
            Ok(mut c) => matches!(c.try_wait(), Ok(None)),
            Err(_) => true, // кто-то уже держит — считаем живым
        }
    }
    /// Мягкая остановка: /api/shutdown узла (он сохранит цепь), затем kill.
    pub fn stop(&self) {
        if !self.alive() {
            return;
        }
        let _ = crate::sup::http_get_json_sync(
            &format!("127.0.0.1:{}", self.api_port),
            "/api/shutdown",
            Duration::from_secs(2),
        );
        // даём узлу до 3 с на сохранение
        for _ in 0..30 {
            if !self.alive() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if let Ok(mut c) = self.child.lock() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// Долгая задача (zk-batch): процесс + лог + статус.
pub struct Task {
    pub id: String,
    pub label: String,
    pub log: Arc<LogBuf>,
    pub exit_code: AtomicI64, // -1 = ещё работает
    pub started_ms: u64,
}

impl Task {
    pub fn running(&self) -> bool {
        self.exit_code.load(Ordering::Relaxed) == -1
    }
}

/// Замыкание «попросить окно закрыться» (из /admin/shutdown_app).
pub type ExitHook = Box<dyn Fn() + Send + Sync>;

/// Состояние супервизора.
pub struct SupState {
    pub nodes: Mutex<HashMap<String, Arc<NodeProc>>>,
    pub tasks: Mutex<HashMap<String, Arc<Task>>>,
    pub workdir: PathBuf,
    pub exit_hook: Mutex<Option<ExitHook>>,
    pub seq: AtomicI64,
}

impl SupState {
    pub fn new(workdir: PathBuf) -> Self {
        Self {
            nodes: Mutex::new(HashMap::new()),
            tasks: Mutex::new(HashMap::new()),
            workdir,
            exit_hook: Mutex::new(None),
            seq: AtomicI64::new(1),
        }
    }
    fn next_id(&self) -> String {
        let n = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        format!("t{n}")
    }
}

// ─────────────────────────── ПОРТЫ И АРГУМЕНТЫ ────────────────────────────

/// n1: API 7000, P2P 7001 (как в батнике).
pub fn ports_n1() -> (u16, u16) {
    (7000, 7001)
}
/// Ещё узел номер N (N≥2): API = 6998 + 2N, P2P = +1. n2 → 7002/7003.
pub fn ports_extra(num: u32) -> (u16, u16) {
    let api = 6998u32 + num * 2;
    (api as u16, (api + 1) as u16)
}
/// Пользовательский узел: 9000/9001 (как пункт 3 батника).
pub fn ports_user() -> (u16, u16) {
    (9000, 9001)
}

/// Строгая проверка ключа, как принимает exe: 1..999 (демо) или 64 hex
/// с 0x или без. Возвращает None, если формат чужой — в командную строку
/// такое не передаём (та же дисциплина, что у батника: белый список).
pub fn valid_key_spec(spec: &str) -> Option<String> {
    let s = spec.trim();
    if s.is_empty() {
        return None;
    }
    if s.chars().all(|c| c.is_ascii_digit()) && s.len() <= 3 {
        return Some(s.to_string());
    }
    let hex = s.strip_prefix("0x").unwrap_or(s);
    if hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Some(s.to_string());
    }
    None
}

/// IPv4-адрес, как в батнике (findstr по шаблону a.b.c.d).
pub fn valid_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 3 && p.chars().all(|c| c.is_ascii_digit()))
}

/// 0x + ровно 40 hex — единственное, что принимается как адрес
/// (подпрограмма addrof батника: любой другой вывод отбрасывается).
pub fn valid_addr(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 42
        && b[0] == b'0'
        && b[1] == b'x'
        && b[2..].iter().all(|c| c.is_ascii_hexdigit())
}

/// Состав сети: чистый спецификатор вида "addr1,addr2" без пробелов.
fn join_addrs(list: &[String]) -> String {
    list.join(",")
}

// ───────────── ЧИСТЫЕ СБОРЩИКИ АРГУМЕНТОВ (тестируемые) ───────────────────

pub struct N1NetSpec {
    pub vflag: &'static str,
    pub vlist: String,
    pub allocs: String,
}

/// Собрать --validators/--alloc для n1 (первый узел).
///
/// - `fresh && server_mode`: состав собран опросом — свой адрес + адреса
///   остальных ключей, каждому по 1000 KERY, `--validators-exact`
///   (батник: «ровно эти валидаторы, без расширения пула»);
/// - иначе если есть сохранённый состав (net-v/net-a/net-mode) — он;
/// - иначе локальная сеть: `--validators self --alloc ADDR=1000`.
pub fn n1_net_spec(
    my_addr: &str,
    extra_addrs: &[String],
    server_mode: bool,
    fresh: bool,
    saved: Option<(&str, &str, &str)>, // (net-v, net-a, net-mode)
) -> N1NetSpec {
    if server_mode && fresh && !extra_addrs.is_empty() {
        let mut list = vec![my_addr.to_string()];
        list.extend(extra_addrs.iter().cloned());
        let allocs: Vec<String> = list.iter().map(|a| format!("{a}=1000")).collect();
        return N1NetSpec {
            vflag: "--validators-exact",
            vlist: join_addrs(&list),
            allocs: join_addrs(&allocs),
        };
    }
    if server_mode && fresh {
        // сервер, первый запуск, валидатор один: фиксированный состав из себя
        return N1NetSpec {
            vflag: "--validators-exact",
            vlist: my_addr.to_string(),
            allocs: format!("{my_addr}=1000"),
        };
    }
    if let Some((v, a, mode)) = saved {
        if !v.is_empty() && !a.is_empty() {
            return N1NetSpec {
                vflag: if mode.trim() == "exact" {
                    "--validators-exact"
                } else {
                    "--validators"
                },
                vlist: v.trim().to_string(),
                allocs: a.trim().to_string(),
            };
        }
    }
    if server_mode {
        return N1NetSpec {
            vflag: "--validators-exact",
            vlist: my_addr.to_string(),
            allocs: format!("{my_addr}=1000"),
        };
    }
    N1NetSpec {
        vflag: "--validators",
        vlist: "self".to_string(),
        allocs: format!("{my_addr}=1000"),
    }
}

/// Аргументы запуска n1 (первый узел / сервер сети).
pub fn n1_args(addr: &str, spec: &N1NetSpec, fresh: bool) -> Vec<String> {
    let mut a: Vec<String> = [
        "node",
        "--name",
        "n1",
        "--api",
        "0.0.0.0:7000",
        "--p2p",
        "0.0.0.0:7001",
        "--seal-interval",
        "8",
        "--data-dir",
        "data-n1",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    // ключ НЕ входит сюда: он добавляется вызывающим кодом первым аргументом
    // после --key (строго проверенным), чтобы не зависеть от содержимого addr.
    a.push("--key".into());
    a.push("__KEY__".into());
    a.push(spec.vflag.into());
    a.push(spec.vlist.clone());
    a.push("--alloc".into());
    a.push(spec.allocs.clone());
    if fresh {
        a.push("--fresh".into());
    }
    let _ = addr;
    a
}

/// Аргументы «ещё одного узла» (пункт 2).
pub fn extra_args(num: u32, join_api: &str, join_p2p: &str, fresh: bool) -> Vec<String> {
    let (api, p2p) = ports_extra(num);
    let mut a: Vec<String> = [
        "node",
        "--name",
        &format!("n{num}"),
        "--api",
        &format!("127.0.0.1:{api}"),
        "--p2p",
        &format!("127.0.0.1:{p2p}"),
        "--seal-interval",
        "8",
        "--data-dir",
        &format!("data-n{num}"),
        "--join",
        join_api,
        "--peer",
        join_p2p,
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    a.push("--key".into());
    a.push("__KEY__".into());
    if fresh {
        a.push("--fresh".into());
    }
    a
}

/// Аргументы пользовательского узла (пункт 3).
pub fn user_args(ip: &str) -> Vec<String> {
    [
        "node",
        "--name",
        "user",
        "--api",
        "127.0.0.1:9000",
        "--p2p",
        "127.0.0.1:9001",
        "--seal-interval",
        "8",
        "--data-dir",
        "data-user",
        "--join",
        &format!("{ip}:7000"),
        "--peer",
        &format!("{ip}:7001"),
        "--key",
        "__KEY__",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

// ───────────── СОХРАНЁННЫЙ СОСТАВ СЕТИ (data-n1\*.txt) ────────────────────

pub fn read_line_file(p: &Path) -> Option<String> {
    std::fs::read_to_string(p).ok().map(|s| s.trim().to_string())
}

pub fn read_net_spec(dir: &Path) -> Option<(String, String, String)> {
    let v = read_line_file(&dir.join("net-v.txt"))?;
    let a = read_line_file(&dir.join("net-a.txt"))?;
    let m = read_line_file(&dir.join("net-mode.txt")).unwrap_or_default();
    Some((v, a, m))
}

pub fn write_net_spec(dir: &Path, v: &str, a: &str, mode: &str) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    std::fs::write(dir.join("net-v.txt"), format!("{v}\n"))?;
    std::fs::write(dir.join("net-a.txt"), format!("{a}\n"))?;
    std::fs::write(dir.join("net-mode.txt"), format!("{mode}\n"))?;
    Ok(())
}

pub fn save_key(dir: &Path, key: &str) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    std::fs::write(dir.join("key.txt"), format!("{key}\n"))
}

// ────────────────────── ЗАПУСК ДОЧЕРНИХ ПРОЦЕССОВ ─────────────────────────

fn spawn_self(args: &[String], log: &Arc<LogBuf>) -> std::io::Result<std::process::Child> {
    let exe = std::env::current_exe()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
    let mut cmd = std::process::Command::new(exe);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::null());
    #[cfg(windows)]
    {
        // без мигающей чёрной консоли
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd.spawn()?;
    let out = child.stdout.take().unwrap();
    let err = child.stderr.take().unwrap();
    let l1 = log.clone();
    std::thread::spawn(move || {
        let mut r = std::io::BufReader::new(out);
        let mut buf = Vec::new();
        loop {
            buf.clear();
            match r.read_until(b'\n', &mut buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    let line = String::from_utf8_lossy(&buf);
                    let line = line.trim_end_matches(['\n', '\r']);
                    // ANSI-управляющие последовательности узла в HTML-логе не
                    // нужны — панель показывает плоские строки
                    let clean = strip_ansi(line);
                    if !clean.is_empty() {
                        l1.push(&clean);
                    }
                }
            }
        }
    });
    let l2 = log.clone();
    std::thread::spawn(move || {
        let mut r = std::io::BufReader::new(err);
        let mut buf = Vec::new();
        loop {
            buf.clear();
            match r.read_until(b'\n', &mut buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    let line = String::from_utf8_lossy(&buf);
                    let line = line.trim_end_matches(['\n', '\r']);
                    let clean = strip_ansi(line);
                    if !clean.is_empty() {
                        l2.push(&clean);
                    }
                }
            }
        }
    });
    Ok(child)
}

/// Убрать ANSI-управляющие последовательности (окно перерисовки узла).
pub fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            // ESC [ ... буква
            if chars.peek() == Some(&'[') {
                chars.next();
                for c2 in chars.by_ref() {
                    if c2.is_ascii_alphabetic() {
                        break;
                    }
                }
                continue;
            }
            continue;
        }
        if c == '\r' {
            continue;
        }
        out.push(c);
    }
    out
}

/// Запустить дочерний процесс и ПОЛНОСТЬЮ собрать его вывод
/// (для коротких команд: whoami / send / gov / diag). Таймаут — kill.
/// cwd — рабочая папка процесса (None = как у супервизора; меняется ТОЛЬКО
/// у дочернего процесса, глобальный cwd приложения не трогается).
pub fn run_self_capture(
    args: &[String],
    timeout: Duration,
    log: Option<&Arc<LogBuf>>,
    cwd: Option<&Path>,
) -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut cmd = std::process::Command::new(exe);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::null());
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    let mut out = child.stdout.take().unwrap();
    let mut err = child.stderr.take().unwrap();
    let t1 = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = out.read_to_string(&mut s);
        s
    });
    let t2 = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = err.read_to_string(&mut s);
        s
    });
    let pid = child.id();
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match child.try_wait().map_err(|e| e.to_string())? {
            Some(status) => {
                let so = t1.join().unwrap_or_default();
                let se = t2.join().unwrap_or_default();
                let text = format!("{so}{se}");
                if let Some(l) = log {
                    for line in text.lines() {
                        l.push(&strip_ansi(line));
                    }
                }
                if !status.success() && text.trim().is_empty() {
                    return Err(format!("процесс завершился с кодом {status}"));
                }
                return Ok(text);
            }
            None => {
                if std::time::Instant::now() > deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("таймаут {timeout:?}: процесс {pid} не ответил"));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

/// addr-of: адрес ключа через дочерний exe, со СТРОГОЙ проверкой
/// 0x + 40 hex (как addrof в батнике: чужой вывод отбрасывается).
pub fn addr_of(spec: &str) -> Result<String, String> {
    let key = valid_key_spec(spec).ok_or_else(|| {
        "Ключ не принят: формат — 1..10 (демо-ключ) или 0x + 64 hex-символа".to_string()
    })?;
    let out = run_self_capture(
        &[
            "addr-of".to_string(),
            "--key".to_string(),
            key,
        ],
        Duration::from_secs(15),
        None,
        None,
    )?;
    let line = out.lines().map(|l| l.trim()).find(|l| l.starts_with("0x"));
    match line {
        Some(l) if valid_addr(l) => Ok(l.to_string()),
        _ => Err("Адрес ключа не определился — exe не ответил строкой 0x…".to_string()),
    }
}

// ─────────────────────────── МИНИ-HTTP КЛИЕНТ ─────────────────────────────

/// Блокирующий GET «host:port» → JSON (для /api/stats, /api/shutdown, IP-детекта).
/// Телом считается всё после первой пустой строки.
pub fn http_get_json_sync(
    hostport: &str,
    path: &str,
    timeout: Duration,
) -> Result<Value, String> {
    use std::io::Write;
    use std::net::TcpStream;
    let mut stream = TcpStream::connect(hostport).map_err(|e| format!("{hostport}: {e}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {hostport}\r\nConnection: close\r\nAccept: */*\r\nUser-Agent: kavery-sup/{}\r\n\r\n",
        crate::VERSION
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("{hostport}: {e}"))?;
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf);
    let body = match text.find("\r\n\r\n") {
        Some(i) => &text[i + 4..],
        None => &text[..],
    };
    let body = body.trim_start();
    if body.starts_with('{') || body.starts_with('[') {
        serde_json::from_str(body).map_err(|e| format!("{hostport}{path}: некорректный JSON: {e}"))
    } else {
        // не JSON — вернём как {"raw": ...}, чтобы вызывающий мог показать текст
        Ok(json!({ "raw": body.trim().to_string(), "status_line": text.lines().next().unwrap_or("") }))
    }
}

/// Проверка: отвечает ли локальный n1 (порт 7000) — как проверка батника
/// перед выбором цели подключения для пункта 2.
pub fn local_n1_alive() -> bool {
    http_get_json_sync("127.0.0.1:7000", "/api/stats", Duration::from_secs(2)).is_ok()
}

/// Публичный IP этой машины (серверный режим пункта 1). Батник пробует
/// api.ipify.org → ifconfig.me → icanhazip; повторяем ту же цепочку по http.
pub fn detect_public_ip() -> String {
    for (host, path) in [
        ("api.ipify.org", "/"),
        ("ifconfig.me", "/ip"),
        ("icanhazip.com", "/"),
    ] {
        if let Ok(v) = http_get_json_sync(host, path, Duration::from_secs(6)) {
            if let Some(raw) = v.get("raw").and_then(|x| x.as_str()) {
                let ip = raw.trim();
                if valid_ipv4(ip) {
                    return ip.to_string();
                }
            }
        }
    }
    String::new()
}

// ─────────────────────────────── МАРШРУТЫ ─────────────────────────────────

type S = State<Arc<SupState>>;

#[derive(Deserialize)]
pub struct LogQuery {
    name: String,
    after: Option<u64>,
}

#[derive(Deserialize)]
pub struct StartBody {
    kind: String,
    num: Option<u32>,
    key: Option<String>,
    fresh: Option<bool>,
    server_mode: Option<bool>,
    extra_keys: Option<Vec<String>>,
    ip: Option<String>,
    delete_dir: Option<bool>,
}

#[derive(Deserialize)]
pub struct NameBody {
    name: String,
}

#[derive(Deserialize)]
pub struct KeyBody {
    key: String,
}

#[derive(Deserialize)]
pub struct SendBody {
    api: Option<String>,
    key: String,
    to: String,
    amount: String,
    fee: Option<String>,
}

#[derive(Deserialize)]
pub struct WhoamiBody {
    key: String,
    api: Option<String>,
}

#[derive(Deserialize)]
pub struct ZkBody {
    chain: Option<String>,
    height: String,
    chunk: Option<String>,
}

#[derive(Deserialize)]
pub struct GovBody {
    api: Option<String>,
    /// "add" | "remove" | "params" (v1.5.10: голосование за параметры комиссий)
    mode: String,
    /// add/remove: ключ или 0x-адрес валидатора, которого принимаем/убираем;
    /// params: JSON GovParams (base_fee_nit, fee_per_byte_nit, max_text_bytes,
    /// max_per_block_per_addr, fee_pct_bp, min_fee_nit, effective_height)
    target: String,
    /// ключ ПОДПИСАНТА (действующего валидатора) — только для /admin/gov_sig
    key: Option<String>,
    sigs: Option<Vec<String>>,
}

pub fn router(state: Arc<SupState>) -> Router {
    Router::new()
        .route("/", get(panel))
        .route("/admin/state", get(state_of))
        .route("/admin/start", post(start_node))
        .route("/admin/stop", post(stop_node))
        .route("/admin/reset", post(reset_node))
        .route("/admin/log", get(node_log))
        .route("/admin/task_log", get(task_log))
        .route("/admin/keygen", post(keygen))
        .route("/admin/send", post(send))
        .route("/admin/whoami", post(whoami))
        .route("/admin/addr_of", post(addr_of_route))
        .route("/admin/diag", post(diag))
        .route("/admin/zk_batch", post(zk_batch))
        .route("/admin/gov_sig", post(gov_sig))
        .route("/admin/gov_apply", post(gov_apply))
        .route("/admin/stats_of", post(stats_of))
        .route("/admin/probe_join", post(probe_join))
        .route("/admin/probe_server", post(probe_server))
        .route("/admin/shutdown_app", post(shutdown_app))
        .with_state(state)
}

async fn panel() -> Html<&'static str> {
    Html(PANEL_HTML)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

async fn state_of(State(state): State<Arc<SupState>>) -> Json<Value> {
    let mut nodes_json = Vec::new();
    let map = state.nodes.lock().unwrap().clone();
    // соберём статистику каждого узла параллельно
    let mut futs = Vec::new();
    for (name, p) in &map {
        let api = format!("127.0.0.1:{}", p.api_port);
        nodes_json.push(json!({
            "name": name,
            "kind": p.kind,
            "api_port": p.api_port,
            "p2p_port": p.p2p_port,
            "data_dir": p.data_dir,
            "alive": p.alive(),
            "pid": p.child.lock().map(|c| c.id()).unwrap_or(0),
            "started_ms": p.started_ms,
        }));
        futs.push((name.clone(), tokio::task::spawn_blocking(move || {
            http_get_json_sync(&api, "/api/stats", Duration::from_secs(2)).ok()
        })));
    }
    let mut stats: HashMap<String, Value> = HashMap::new();
    for (name, j) in futs {
        if let Ok(Some(v)) = j.await {
            stats.insert(name, v);
        }
    }
    for n in nodes_json.iter_mut() {
        let name = n["name"].as_str().unwrap_or("").to_string();
        if let Some(s) = stats.get(&name) {
            n["stats"] = s.clone();
        }
    }
    let tasks_json: Vec<Value> = state
        .tasks
        .lock()
        .unwrap()
        .values()
        .map(|t| {
            json!({
                "id": t.id,
                "label": t.label,
                "running": t.running(),
                "exit_code": t.exit_code.load(Ordering::Relaxed),
                "started_ms": t.started_ms,
            })
        })
        .collect();
    Json(json!({
        "version": crate::VERSION,
        "serverip": SERVERIP,
        "nodes": nodes_json,
        "tasks": tasks_json,
    }))
}

async fn start_node(
    State(state): State<Arc<SupState>>,
    Json(body): Json<StartBody>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let kind = body.kind.as_str();
    let key_spec = body.key.clone().unwrap_or_default();
    let fresh = body.fresh.unwrap_or(false);

    let (name, args, api_port, data_dir) = match kind {
        "n1" => {
            // ── ПУНКТ 1 батника ──
            let dir = state.workdir.join("data-n1");
            let key = if key_spec.is_empty() {
                read_line_file(&dir.join("key.txt")).unwrap_or_else(|| "1".to_string())
            } else {
                key_spec.clone()
            };
            let key = valid_key_spec(&key).ok_or_else(|| bad("Ключ не принят: формат — 1..10 или 0x + 64 hex"))?;
            let server_mode = body.server_mode.unwrap_or(false);
            let my_addr = {
                let k = key.clone();
                tokio::task::spawn_blocking(move || addr_of(&k))
                    .await
                    .map_err(|e| bad(&format!("addr-of: {e}")))?
                    .map_err(|e| bad(&e))?
            };
            // состав: собранный опросом (fresh+server), сохранённый, или self
            let extra_addrs = resolve_extra_addrs(&state, body.extra_keys.as_deref().unwrap_or(&[])).await?;
            let saved = read_net_spec(&dir);
            let spec = n1_net_spec(
                &my_addr,
                &extra_addrs,
                server_mode,
                fresh,
                saved.as_ref().map(|(v, a, m)| (v.as_str(), a.as_str(), m.as_str())),
            );
            let mut args = n1_args(&my_addr, &spec, fresh);
            replace_key(&mut args, &key);
            if fresh {
                let mode = if spec.vflag == "--validators-exact" { "exact" } else { "pool" };
                write_net_spec(&dir, &spec.vlist, &spec.allocs, mode)
                    .map_err(|e| bad(&format!("не удалось записать состав сети: {e}")))?;
            }
            save_key(&dir, &key).map_err(|e| bad(&format!("не удалось сохранить ключ: {e}")))?;
            ("n1".to_string(), args, 7000u16, "data-n1".to_string())
        }
        "extra" => {
            // ── ПУНКТ 2 батника ──
            let num = body.num.unwrap_or(2);
            if num < 2 {
                return Err(bad("Номер узла — число: 2, 3, 4, … (n1 занят главным узлом)"));
            }
            let name = format!("n{num}");
            if state.nodes.lock().unwrap().contains_key(&name) {
                return Err(bad(&format!("Узел {name} уже запущен")));
            }
            let key = if key_spec.is_empty() {
                num.to_string()
            } else {
                key_spec.clone()
            };
            let key = valid_key_spec(&key).ok_or_else(|| bad("Ключ не принят: формат — 1..10 или 0x + 64 hex"))?;
            let join_api = if local_n1_alive() {
                "127.0.0.1:7000".to_string()
            } else {
                format!("{SERVERIP}:7000")
            };
            let join_p2p = if join_api.starts_with("127.0.0.1") {
                "127.0.0.1:7001".to_string()
            } else {
                format!("{SERVERIP}:7001")
            };
            let mut args = extra_args(num, &join_api, &join_p2p, fresh);
            replace_key(&mut args, &key);
            (name, args, ports_extra(num).0, format!("data-n{num}"))
        }
        "user" => {
            // ── ПУНКТ 3 батника ──
            let ip = body.ip.clone().unwrap_or_else(|| SERVERIP.to_string());
            if !valid_ipv4(&ip) {
                return Err(bad(&format!("«{ip}» — это не IP-адрес. Оставьте поле пустым — сервер уже вписан: {SERVERIP}")));
            }
            let key = valid_key_spec(&key_spec).ok_or_else(|| bad("Нужен ключ: 1..10 или 0x + 64 hex-символа"))?;
            if state.nodes.lock().unwrap().contains_key("user") {
                return Err(bad("Узел user уже запущен"));
            }
            // проверка роли у сервера сети (как в батнике: exe whoami --key --api)
            let check = {
                let k = key.clone();
                let ip2 = ip.clone();
                tokio::task::spawn_blocking(move || {
                    run_self_capture(
                        &["whoami".to_string(), "--key".to_string(), k, "--api".to_string(), format!("{ip2}:7000")],
                        Duration::from_secs(20),
                        None,
                        None,
                    )
                })
                .await
                .map_err(|e| bad(&format!("whoami: {e}")))?
            };
            let whoami_out = check.map_err(|e| bad(&format!("Сервер {ip}:7000 не отвечает ({e}). Правильный сервер вписан по умолчанию: {SERVERIP}")))?;
            let mut args = user_args(&ip);
            replace_key(&mut args, &key);
            return launch(state, "user".into(), "user".into(), args, ports_user().0, "data-user".into(), Some(whoami_out.trim().to_string())).await;
        }
        other => return Err(bad(&format!("Неизвестный тип запуска: {other}"))),
    };

    if state.nodes.lock().unwrap().contains_key(&name) {
        return Err(bad(&format!("Узел {name} уже запущен")));
    }
    let kind_s = match kind {
        "n1" => "n1",
        "extra" => "extra",
        _ => "node",
    };
    launch(state, name, kind_s.into(), args, api_port, data_dir, None).await
}

/// Разрешить ключи дополнительных валидаторов (строки поля «состав сети»).
/// Пустая строка на месте i — демо-ключ по номеру (2, 3, …), как в батнике
/// (Enter = демо-ключ I, «0» = хватит).
async fn resolve_extra_addrs(
    state: &Arc<SupState>,
    lines: &[String],
) -> Result<Vec<String>, (StatusCode, Json<Value>)> {
    let mut out = Vec::new();
    for (i, raw) in lines.iter().enumerate() {
        let line = raw.trim().to_string();
        if line == "0" {
            break; // «0 = хватит», как в батнике
        }
        // пустая строка на месте i — демо-ключ по номеру (2, 3, …)
        let spec = if line.is_empty() {
            format!("{}", i + 2)
        } else {
            line.clone()
        };
        let spec = valid_key_spec(&spec)
            .ok_or_else(|| bad(&format!("Ключ валидатора №{} не принят: {}", i + 2, line)))?;
        let a = {
            let s = spec.clone();
            tokio::task::spawn_blocking(move || addr_of(&s))
                .await
                .map_err(|e| bad(&format!("addr-of: {e}")))?
                .map_err(|e| bad(&format!("Ключ валидатора №{}: {e}", i + 2)))?
        };
        let _ = state;
        out.push(a);
    }
    Ok(out)
}

fn replace_key(args: &mut [String], key: &str) {
    for w in args.iter_mut() {
        if w == "__KEY__" {
            *w = key.to_string();
            return;
        }
    }
}

fn bad(msg: &str) -> (StatusCode, Json<Value>) {
    (StatusCode::BAD_REQUEST, Json(json!({ "ok": false, "error": msg })))
}

async fn launch(
    state: Arc<SupState>,
    name: String,
    kind: String,
    mut args: Vec<String>,
    api_port: u16,
    data_dir: String,
    precheck: Option<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    // v1.5.0: проверка занятости API-порта. Если там уже отвечает узел,
    // которого нет в реестре панели — это «сирота» после аварийного закрытия
    // приложения (или чужой процесс): узел бы тут же упал с ошибкой bind.
    {
        let api = format!("127.0.0.1:{api_port}");
        let busy = tokio::task::spawn_blocking(move || {
            http_get_json_sync(&api, "/api/stats", Duration::from_secs(1)).is_ok()
        })
        .await
        .unwrap_or(false);
        if busy {
            return Err(bad(&format!(
                "Порт {api_port} уже занят: там отвечает какой-то узел/процесс.\n\n                 Если это узел-сирота (приложение закрывали аварийно) — остановите kavery.exe                  через диспетчер задач, затем запустите снова. Либо удалите его папку data."
            )));
        }
    }
    let log = Arc::new(LogBuf::new());
    let p2p_port = api_port + 1;
    log.push(&format!(
        "[панель] запускаю kavery {} …",
        args.join(" ")
    ));
    let child = {
        let log2 = log.clone();
        tokio::task::spawn_blocking(move || spawn_self(&args, &log2))
            .await
            .map_err(|e| bad(&format!("spawn: {e}")))?
            .map_err(|e| bad(&format!("не удалось запустить узел: {e}")))?
    };
    let proc = Arc::new(NodeProc {
        name: name.clone(),
        kind,
        api_port,
        p2p_port,
        data_dir: data_dir.clone(),
        child: Mutex::new(child),
        log,
        started_ms: now_ms(),
    });
    state.nodes.lock().unwrap().insert(name.clone(), proc);
    let mut resp = json!({
        "ok": true,
        "name": name,
        "api_port": api_port,
        "explorer": format!("http://127.0.0.1:{api_port}/"),
    });
    if let Some(pre) = precheck {
        resp["precheck"] = json!(pre);
    }
    Ok(Json(resp))
}

async fn stop_node(State(state): State<Arc<SupState>>, Json(body): Json<NameBody>) -> Json<Value> {
    let proc = state.nodes.lock().unwrap().get(&body.name).cloned();
    match proc {
        Some(p) => {
            tokio::task::spawn_blocking(move || p.stop()).await.ok();
            state.nodes.lock().unwrap().remove(&body.name);
            Json(json!({ "ok": true, "stopped": body.name }))
        }
        None => Json(json!({ "ok": false, "error": format!("узел {} не запущен", body.name) })),
    }
}

async fn reset_node(State(state): State<Arc<SupState>>, Json(body): Json<NameBody>) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let proc = state.nodes.lock().unwrap().get(&body.name).cloned();
    if let Some(p) = proc {
        tokio::task::spawn_blocking(move || p.stop()).await.ok();
        state.nodes.lock().unwrap().remove(&body.name);
    }
    // --fresh сам уводит старую цепь в .bak; жёсткое удаление — по запросу
    if body.name == "user" || body.name.starts_with('n') {
        let dir = state.workdir.join(format!("data-{}", body.name));
        if dir.exists() {
            std::fs::remove_dir_all(&dir)
                .map_err(|e| bad(&format!("не удалось удалить {}: {e}", dir.display())))?;
        }
    }
    Ok(Json(json!({ "ok": true, "reset": body.name })))
}

async fn node_log(State(_state): State<Arc<SupState>>, Query(q): Query<LogQuery>) -> Json<Value> {
    let state = _state;
    let after = q.after.unwrap_or(0);
    let (lines, next) = match state.nodes.lock().unwrap().get(&q.name) {
        Some(p) => p.log.since(after),
        None => (vec![], after),
    };
    Json(json!({ "lines": lines, "next": next }))
}

async fn task_log(State(state): State<Arc<SupState>>, Query(q): Query<LogQuery>) -> Json<Value> {
    let after = q.after.unwrap_or(0);
    let (lines, next) = match state.tasks.lock().unwrap().get(&q.name) {
        Some(t) => t.log.since(after),
        None => (vec![], after),
    };
    Json(json!({ "lines": lines, "next": next }))
}

async fn keygen(State(state): State<Arc<SupState>>) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let fname = format!("key-{}.json", now_ms() % 1_000_000);
    let out = tokio::task::spawn_blocking(move || run_self_capture(&["keygen".to_string()], Duration::from_secs(20), None, None))
        .await
        .map_err(|e| bad(&format!("keygen: {e}")))?
        .map_err(|e| bad(&format!("Не удалось создать ключ: {e}")))?;
    let path = state.workdir.join(&fname);
    std::fs::write(&path, out.trim())
        .map_err(|e| bad(&format!("не удалось записать {fname}: {e}")))?;
    let j: Value = serde_json::from_str(out.trim()).unwrap_or(json!({}));
    let addr = j.get("address").and_then(|x| x.as_str()).unwrap_or("").to_string();
    Ok(Json(json!({ "ok": true, "file": fname, "address": addr, "json": j })))
}

async fn send(State(_state): State<Arc<SupState>>, Json(body): Json<SendBody>) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let api = body.api.clone().unwrap_or_else(|| format!("http://127.0.0.1:7000"));
    let key = valid_key_spec(&body.key).ok_or_else(|| bad("Ключ отправителя: 1..10 или 0x + 64 hex"))?;
    if !valid_addr(&body.to) {
        return Err(bad("Нужен адрес получателя: 0x + 40 hex-символов"));
    }
    let amount_ok = body.amount.chars().all(|c| c.is_ascii_digit() || c == '.') && !body.amount.is_empty();
    if !amount_ok {
        return Err(bad("Нужна сумма в KERY, например 2.5"));
    }
    let fee = body.fee.clone().unwrap_or_else(|| "0.01".to_string());
    let fee_ok = fee.chars().all(|c| c.is_ascii_digit() || c == '.') && !fee.is_empty();
    if !fee_ok {
        return Err(bad("Комиссия — число KERY, например 0.01"));
    }
    let args = vec![
        "send".to_string(),
        "--api".to_string(),
        api,
        "--key".to_string(),
        key,
        "--to".to_string(),
        body.to.clone(),
        "--amount".to_string(),
        body.amount.clone(),
        "--fee".to_string(),
        fee,
    ];
    let out = tokio::task::spawn_blocking(move || run_self_capture(&args, Duration::from_secs(60), None, None))
        .await
        .map_err(|e| bad(&format!("send: {e}")))?
        .map_err(|e| bad(&format!("Перевод не прошёл: {e}")))?;
    Ok(Json(json!({ "ok": true, "output": out.trim() })))
}

async fn whoami(State(_state): State<Arc<SupState>>, Json(body): Json<WhoamiBody>) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let key = valid_key_spec(&body.key).ok_or_else(|| bad("Ключ: 1..10 или 0x + 64 hex"))?;
    let mut args = vec!["whoami".to_string(), "--key".to_string(), key];
    if let Some(api) = body.api.clone() {
        args.push("--api".to_string());
        args.push(api);
    }
    let out = tokio::task::spawn_blocking(move || run_self_capture(&args, Duration::from_secs(20), None, None))
        .await
        .map_err(|e| bad(&format!("whoami: {e}")))?
        .map_err(|e| bad(&format!("whoami не ответил: {e}")))?;
    Ok(Json(json!({ "ok": true, "output": out.trim() })))
}

async fn addr_of_route(State(_state): State<Arc<SupState>>, Json(body): Json<KeyBody>) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let k = body.key.clone();
    let a = tokio::task::spawn_blocking(move || addr_of(&k))
        .await
        .map_err(|e| bad(&format!("addr-of: {e}")))?
        .map_err(|e| bad(&e))?;
    Ok(Json(json!({ "ok": true, "address": a })))
}

async fn diag(State(_state): State<Arc<SupState>>, Json(body): Json<KeyBody>) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let key = valid_key_spec(&body.key)
        .or_else(|| read_line_file(&_state.workdir.join("data-n1").join("key.txt")))
        .unwrap_or_else(|| "1".to_string());
    let key = valid_key_spec(&key).unwrap_or_else(|| "1".to_string());
    let out = tokio::task::spawn_blocking(move || -> Result<String, String> {
        let mut text = String::new();
        for (title, args) in [
            ("[1/4] validators — сеть по умолчанию:", vec!["validators".to_string()]),
            ("[2/4] addresses — адреса пула и демо-ключей:", vec!["addresses".to_string()]),
            ("[3/4] whoami — роль ключа:", vec!["whoami".to_string(), "--key".to_string(), key.clone()]),
            ("[4/4] справка по командам:", vec!["help".to_string()]),
        ] {
            text.push_str(title);
            text.push('\n');
            match run_self_capture(&args, Duration::from_secs(20), None, None) {
                Ok(o) => text.push_str(o.trim()),
                Err(e) => text.push_str(&format!("[ошибка] {e}")),
            }
            text.push_str("\n\n");
        }
        Ok(text)
    })
    .await
    .map_err(|e| bad(&format!("diag: {e}")))?
    .map_err(|e| bad(&e))?;
    Ok(Json(json!({ "ok": true, "output": out.trim_end() })))
}

async fn zk_batch(State(state): State<Arc<SupState>>, Json(body): Json<ZkBody>) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let chain = body.chain.clone().unwrap_or_else(|| "data-n1/kavery-n1.json".to_string());
    let chain_path = state.workdir.join(&chain);
    if !chain_path.exists() {
        return Err(bad(&format!("Файл цепи не найден: {chain}. Запустите узел (п.1) и дойдите хотя бы до 20 блоков.")));
    }
    let height_ok = !body.height.is_empty() && body.height.chars().all(|c| c.is_ascii_digit());
    if !height_ok {
        return Err(bad("Нужна высота N: кратно 20 и не выше вершины цепи"));
    }
    let id = state.next_id();
    let log = Arc::new(LogBuf::new());
    let task = Arc::new(Task {
        id: id.clone(),
        label: format!("zk-batch {chain} → высота {}", body.height),
        log: log.clone(),
        exit_code: AtomicI64::new(-1),
        started_ms: now_ms(),
    });
    state.tasks.lock().unwrap().insert(id.clone(), task.clone());
    let mut args = vec![
        "zk-batch".to_string(),
        "--chain-file".to_string(),
        chain,
        "--height".to_string(),
        body.height.clone(),
    ];
    if let Some(chunk) = body.chunk.clone().filter(|c| !c.is_empty() && c.chars().all(|c| c.is_ascii_digit())) {
        args.push("--chunk".to_string());
        args.push(chunk);
    }
    let workdir = state.workdir.clone();
    let id2 = id.clone();
    std::thread::spawn(move || {
        let code = match run_self_capture(&args, Duration::from_secs(6 * 3600), Some(&log), Some(&workdir)) {
            Ok(_) => 0,
            Err(e) => {
                log.push(&format!("[ошибка] {e}"));
                1
            }
        };
        task.exit_code.store(code, Ordering::Relaxed);
        let _ = id2;
    });
    Ok(Json(json!({ "ok": true, "task": id })))
}

/// Цель gov-голосования: адрес (или ключ → addr-of) для add/remove; для
/// режима params — JSON GovParams как есть (валидацию делает CLI/узел).
async fn gov_target_or_params(mode: &str, target: &str) -> Result<String, (StatusCode, Json<Value>)> {
    if mode == "params" {
        let t = target.trim().to_string();
        let ok = serde_json::from_str::<Value>(&t)
            .map(|v| v.is_object())
            .unwrap_or(false);
        if !ok {
            return Err(bad("target для режима params должен быть JSON-объектом GovParams"));
        }
        return Ok(t);
    }
    resolve_gov_target(target).await
}

async fn gov_sig(State(_state): State<Arc<SupState>>, Json(body): Json<GovBody>) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let mode = match body.mode.as_str() {
        "add" => "--add",
        "remove" => "--remove",
        "params" => "--params",
        other => return Err(bad(&format!("Режим должен быть add, remove или params (не «{other}»)"))),
    };
    // цель: адрес (add/remove) или JSON GovParams (params); КЛЮЧ ПОДПИСАНТА —
    // действующий валидатор, который голосует; это НЕ цель
    let target = gov_target_or_params(&body.mode, &body.target).await?;
    let signer = body.key.clone().unwrap_or_default();
    let key = valid_key_spec(&signer)
        .ok_or_else(|| bad("Нужен КЛЮЧ ПОДПИСАНТА — действующего валидатора (1..10 или 0x + 64 hex)"))?;
    let args = vec![
        "gov".to_string(),
        "--key".to_string(),
        key,
        mode.to_string(),
        target.clone(),
    ];
    let out = tokio::task::spawn_blocking(move || run_self_capture(&args, Duration::from_secs(20), None, None))
        .await
        .map_err(|e| bad(&format!("gov: {e}")))?
        .map_err(|e| bad(&e))?;
    // CLI печатает «gov-sig: 0xадрес=подпись» — берём строку целиком:
    // она годится и для add/remove, и для params (адрес — адрес подписанта)
    let sig_line = out
        .lines()
        .find(|l| l.contains("gov-sig:"))
        .and_then(|l| l.split("gov-sig:").nth(1))
        .map(|s| s.trim().replace(' ', ""))
        .unwrap_or_default();
    if !sig_line.contains('=') {
        return Err(bad("Команда gov не напечатала gov-sig — проверьте ключ"));
    }
    let signer_addr = sig_line
        .split('=')
        .next()
        .unwrap_or_default()
        .to_string();
    Ok(Json(json!({ "ok": true, "sig": sig_line, "address": signer_addr, "output": out.trim() })))
}

async fn gov_apply(State(state): State<Arc<SupState>>, Json(body): Json<GovBody>) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let mode = match body.mode.as_str() {
        "add" => "--add",
        "remove" => "--remove",
        "params" => "--params",
        other => return Err(bad(&format!("Режим должен быть add, remove или params (не «{other}»)"))),
    };
    let api = body.api.clone().unwrap_or_else(|| "127.0.0.1:7000".to_string());
    let target = gov_target_or_params(&body.mode, &body.target).await?;
    let mut args = vec![
        "gov-apply".to_string(),
        "--api".to_string(),
        format!("http://{api}"),
        mode.to_string(),
        target.clone(),
    ];
    let sigs = body.sigs.clone().unwrap_or_default();
    if sigs.is_empty() {
        return Err(bad("Нет ни одной подписи — соберите 2/3 действующего состава"));
    }
    for s in &sigs {
        if !valid_gov_sig(s) {
            return Err(bad("Подпись должна быть строкой gov-sig: 0xадрес=подпись (0x + 40 hex, знак «=», hex-подпись)"));
        }
        args.push("--sig".to_string());
        args.push(s.clone());
    }
    let label = if body.mode == "params" {
        "параметры комиссий".to_string()
    } else {
        format!("валидатора {target}")
    };
    let log = Arc::new(LogBuf::new());
    let out = tokio::task::spawn_blocking(move || run_self_capture(&args, Duration::from_secs(60), Some(&log), None))
        .await
        .map_err(|e| bad(&format!("gov-apply: {e}")))?
        .map_err(|e| bad(&format!("Узел отклонил голосование: {e} (обычно не хватает подписей — нужно 2/3 состава)")))?;
    Ok(Json(json!({ "ok": true, "address": target, "output": out.trim(), "subject": label })))
}

async fn resolve_gov_target(target: &str) -> Result<String, (StatusCode, Json<Value>)> {
    let t = target.trim();
    if t.starts_with("0x") {
        if valid_addr(t) {
            Ok(t.to_string())
        } else {
            Err(bad("Адрес должен быть 0x + 40 hex-символов"))
        }
    } else {
        let t2 = t.to_string();
        tokio::task::spawn_blocking(move || addr_of(&t2))
            .await
            .map_err(|e| bad(&format!("addr-of: {e}")))?
            .map_err(|e| bad(&e))
    }
}

/// gov-sig строка: 0x + 40 hex, «=», hex-подпись (проверка батника:
/// 0x на местах 0–1, «=» на месте 41).
pub fn valid_gov_sig(s: &str) -> bool {
    let b = s.as_bytes();
    // 0x + 40 hex (индексы 0..41) + '=' на индексе 42 + hex-подпись
    if b.len() < 44 || b[0] != b'0' || b[1] != b'x' || b[42] != b'=' {
        return false;
    }
    b[2..42].iter().all(|c| c.is_ascii_hexdigit()) && b[43..].iter().all(|c| c.is_ascii_hexdigit())
}

async fn stats_of(State(_state): State<Arc<SupState>>, Json(body): Json<NameBody>) -> Json<Value> {
    // body.name здесь — «host:port» API-узла
    let target = body.name.trim().to_string();
    let res = tokio::task::spawn_blocking(move || {
        http_get_json_sync(&target, "/api/stats", Duration::from_secs(3))
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(json!({ "ok": true, "stats": v })),
        Ok(Err(e)) => Json(json!({ "ok": false, "error": format!("узел не отвечает — состав не узнать ({e}); сначала запустите п.1/п.2") })),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

async fn probe_join(State(_state): State<Arc<SupState>>) -> Json<Value> {
    let local = tokio::task::spawn_blocking(local_n1_alive).await.unwrap_or(false);
    Json(json!({
        "local_n1": local,
        "join_api": if local { "127.0.0.1:7000" } else { SERVERIP },
        "join_p2p": if local { "127.0.0.1:7001" } else { SERVERIP },
    }))
}

async fn probe_server(State(_state): State<Arc<SupState>>) -> Json<Value> {
    let ip = tokio::task::spawn_blocking(detect_public_ip).await.unwrap_or_default();
    Json(json!({
        "ip": ip,
        "is_server": ip == SERVERIP,
        "serverip": SERVERIP,
    }))
}

async fn shutdown_app(State(state): State<Arc<SupState>>) -> Json<Value> {
    let map: Vec<Arc<NodeProc>> = state.nodes.lock().unwrap().values().cloned().collect();
    tokio::task::spawn_blocking(move || {
        for p in map {
            p.stop();
        }
    })
    .await
    .ok();
    let hook = state.exit_hook.lock().unwrap().take();
    if let Some(h) = hook {
        h();
    }
    Json(json!({ "ok": true }))
}

// ─────────────────────────────── ТЕСТЫ ────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_match_bat() {
        // батник: APIPORT = 6998 + NUM*2, P2P = API + 1
        assert_eq!(ports_extra(2), (7002, 7003));
        assert_eq!(ports_extra(3), (7004, 7005));
        assert_eq!(ports_extra(4), (7006, 7007));
        assert_eq!(ports_n1(), (7000, 7001));
        assert_eq!(ports_user(), (9000, 9001));
    }

    #[test]
    fn key_specs_like_bat() {
        assert!(valid_key_spec("1").is_some());
        assert!(valid_key_spec("10").is_some());
        assert!(valid_key_spec("5182d793cb17a6d0746fdd2a5b2d0af6c4d6f795c540e5b93a4af982f285ed19").is_some());
        assert!(valid_key_spec("0x5182d793cb17a6d0746fdd2a5b2d0af6c4d6f795c540e5b93a4af982f285ed19").is_some());
        // «ядовитые» значения не проходят — в командную строку не попадут
        assert!(valid_key_spec("1 & del *").is_none());
        assert!(valid_key_spec("").is_none());
        assert!(valid_key_spec("abc").is_none());
        assert!(valid_key_spec("0xzz").is_none());
        assert!(valid_key_spec("5182d793").is_none()); // неполный hex
        assert!(valid_key_spec("http://x").is_none());
    }

    #[test]
    fn ipv4_and_addr_and_govsig() {
        assert!(valid_ipv4("92.242.61.243"));
        assert!(valid_ipv4("127.0.0.1"));
        assert!(!valid_ipv4("example.com"));
        assert!(!valid_ipv4("1.2.3.9999"));
        assert!(!valid_ipv4("1..2.3"));
        let a = "0x3b026048da1d2867b032897140ec5a6a8ef8f14f";
        assert!(valid_addr(a));
        assert!(!valid_addr(&a[..41]));
        assert!(!valid_addr("3b026048da1d2867b032897140ec5a6a8ef8f14f"));
        let sig = format!("{a}={}", "ab".repeat(80));
        assert!(valid_gov_sig(&sig));
        assert!(!valid_gov_sig(&format!("{a}xx=ab")));
        assert!(!valid_gov_sig(&format!("{a}")));
    }

    #[test]
    fn n1_spec_local_fresh_is_self() {
        let a = "0xaaaa";
        let s = n1_net_spec(a, &[], false, true, None);
        assert_eq!(s.vflag, "--validators");
        assert_eq!(s.vlist, "self");
        assert_eq!(s.allocs, "0xaaaa=1000");
    }

    #[test]
    fn n1_spec_server_fresh_with_extras_is_exact() {
        let a = "0xaaaa";
        let extras = vec!["0xbbbb".to_string(), "0xcccc".to_string()];
        let s = n1_net_spec(a, &extras, true, true, None);
        assert_eq!(s.vflag, "--validators-exact");
        assert_eq!(s.vlist, "0xaaaa,0xbbbb,0xcccc");
        assert_eq!(s.allocs, "0xaaaa=1000,0xbbbb=1000,0xcccc=1000");
    }

    #[test]
    fn n1_spec_restart_uses_saved_net() {
        let s = n1_net_spec(
            "0xaaaa",
            &[],
            false,
            false,
            Some(("0xa1,0xa2", "0xa1=1000,0xa2=1000", "exact")),
        );
        assert_eq!(s.vflag, "--validators-exact");
        assert_eq!(s.vlist, "0xa1,0xa2");
        // сохранённый «pool» → --validators
        let s2 = n1_net_spec("0xaaaa", &[], false, false, Some(("0xa1", "0xa1=1000", "pool")));
        assert_eq!(s2.vflag, "--validators");
    }

    #[test]
    fn n1_spec_server_restart_without_saved() {
        let s = n1_net_spec("0xaaaa", &[], true, false, None);
        assert_eq!(s.vflag, "--validators-exact");
        assert_eq!(s.vlist, "0xaaaa");
    }

    #[test]
    fn n1_args_shape() {
        let spec = N1NetSpec { vflag: "--validators-exact", vlist: "0xa1,0xa2".into(), allocs: "0xa1=1000,0xa2=1000".into() };
        let args = n1_args("0xaaaa", &spec, true);
        let joined = args.join(" ");
        assert!(joined.contains("--name n1"));
        assert!(joined.contains("--api 0.0.0.0:7000"));
        assert!(joined.contains("--p2p 0.0.0.0:7001"));
        assert!(joined.contains("--data-dir data-n1"));
        assert!(joined.contains("--validators-exact 0xa1,0xa2"));
        assert!(joined.contains("--alloc 0xa1=1000,0xa2=1000"));
        assert!(joined.contains("--fresh"));
        assert!(args.iter().any(|w| w == "__KEY__"), "ключ подставляется вызывающим");
        let _ = replace_key_probe(&args);
    }

    fn replace_key_probe(args: &[String]) -> Vec<String> {
        let mut v = args.to_vec();
        replace_key(&mut v, "1");
        assert!(v.iter().any(|w| w == "1"));
        assert!(v.iter().all(|w| w != "__KEY__"));
        v
    }

    #[test]
    fn extra_and_user_args_shape() {
        let args = extra_args(2, "127.0.0.1:7000", "127.0.0.1:7001", false);
        let j = args.join(" ");
        assert!(j.contains("--name n2"));
        assert!(j.contains("--api 127.0.0.1:7002"));
        assert!(j.contains("--p2p 127.0.0.1:7003"));
        assert!(j.contains("--join 127.0.0.1:7000"));
        assert!(j.contains("--peer 127.0.0.1:7001"));
        assert!(j.contains("--data-dir data-n2"));
        assert!(!j.contains("--fresh"));

        let args = extra_args(5, "92.242.61.243:7000", "92.242.61.243:7001", true);
        let j = args.join(" ");
        assert!(j.contains("--name n5"));
        assert!(j.contains("--api 127.0.0.1:7008"));
        assert!(j.contains("--fresh"));

        let args = user_args("92.242.61.243");
        let j = args.join(" ");
        assert!(j.contains("--name user"));
        assert!(j.contains("--api 127.0.0.1:9000"));
        assert!(j.contains("--join 92.242.61.243:7000"));
        assert!(j.contains("--data-dir data-user"));
    }

    #[test]
    fn logbuf_seq_and_cap() {
        let l = LogBuf::new();
        for i in 0..(LOG_CAP + 500) {
            l.push(&format!("line-{i}"));
        }
        let (lines, next) = l.since(0);
        assert_eq!(lines.len(), LOG_CAP);
        assert_eq!(next, (LOG_CAP + 500) as u64);
        assert_eq!(lines.last().unwrap(), &format!("line-{}", LOG_CAP + 499));
        assert_eq!(lines.first().unwrap(), &format!("line-500"));
        // дозапрос только новых
        let (lines2, next2) = l.since(next - 5);
        assert_eq!(lines2.len(), 5);
        let (lines3, _) = l.since(next);
        assert!(lines3.is_empty());
    }

    #[test]
    fn strip_ansi_removes_redraw_sequences() {
        let s = "\x1b[3A\x1b[2Kскреплён блок 5549\x1b[0m";
        assert_eq!(strip_ansi(s), "скреплён блок 5549");
        assert_eq!(strip_ansi("просто строка\r\n"), "просто строка\n");
    }

    #[test]
    fn net_spec_roundtrip() {
        let dir = std::env::temp_dir().join(format!("kavery-sup-test-{}", std::process::id()));
        write_net_spec(&dir, "0xa1,0xa2", "0xa1=1000,0xa2=1000", "exact").unwrap();
        let (v, a, m) = read_net_spec(&dir).unwrap();
        assert_eq!(v, "0xa1,0xa2");
        assert_eq!(a, "0xa1=1000,0xa2=1000");
        assert_eq!(m, "exact");
        save_key(&dir, "5182").unwrap();
        assert_eq!(read_line_file(&dir.join("key.txt")).unwrap(), "5182");
        std::fs::remove_dir_all(&dir).ok();
    }
}
