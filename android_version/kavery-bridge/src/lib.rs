//! kavery-bridge — JNI-мост между Android-приложением (app.kavery.wallet.NodeBridge)
//! и ядром Kavery. Реконструкция утраченного исходника по экспорту/импортам
//! собранного libkavery_android.so 1.5.14.1, bytecode classes.dex (NodeService/
//! MainActivity) и Части VIII СВОДКА.
//!
//! Контракт (проверен по dexdump):
//! - `start(dataDir: String, server: String, apiPort: int) -> int` — 0 запущен,
//!   1 уже работает, 2 ошибка (Java: "node start failed: " + lastError);
//! - `stop() -> int` — узел сохраняет цепь, пауза 700 мс;
//! - `isRunning() -> boolean`;
//! - `lastError() -> String` — пустая строка, если ошибок нет (Java зовёт .isEmpty()).
//!
//! Узел: ТОТ ЖЕ крейт kavery, user-узел 127.0.0.1:apiPort/apiPort+1 (9000/9001),
//! БЕЗ ключа (реплика/чат, auto-seal не запускается), данные filesDir/data,
//! blocks_max=20 000 (память телефона), error-user.log.
//!
//! Поведение 1.5.14 (лечение «чёрного экрана»):
//! - ФАЗА A: API поднимается СРАЗУ на плейсхолдер-цепи — приложение открывает
//!   /dash; при первом открытии сессии dash мгновенно пересылает на /boot —
//!   отдельную страницу загрузки с логотипом (а не чёрный экран);
//! - ФАЗА B: конфиг сети (fetch /api/stats у server:7000) добирается попытками
//!   каждые 3 секунды (маркер NODE-RETRY в error-user.log); как только сеть
//!   ответила — цепь (сохранённая или свежая) подменяется в живой узел;
//! - ФАЗА C: P2P-слушатель, обслуживание соединений, скан пиров
//!   server:7000,7002,…,7014 с проверкой genesis (fallback server:7001),
//!   рескан каждые 30 с.
//!
//! stop(): рескан прерывается, цепь сохраняется (после присоединения к сети),
//! API закрывается gracefully, рантайм завершается.

use jni::objects::{JClass, JObject, JString};
use jni::sys::{jboolean, jint};
use jni::JNIEnv;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI32, Ordering};
use std::panic::AssertUnwindSafe;
use std::sync::Mutex;
use std::time::Duration;

use kavery::chain::Blockchain;
use kavery::node::Node;
use kavery::poa::ValidatorSet;

/// Адрес-заглушка для плейсхолдер-цепи ФАЗЫ A (до ответа сети).
const PLACEHOLDER_VALIDATOR: &str = "0x0000000000000000000000000000000000000001";

/// API-порты стартовых узлов сети для скана пиров (СВОДКА Часть VIII).
const API_BASE_PORTS: [u16; 8] = [7000, 7002, 7004, 7006, 7008, 7010, 7012, 7014];

/// Лимит .kavery-файлов витрины на телефоне (память устройства).
const BLOCKS_MAX: u64 = 20_000;

/// 0 — остановлен, 1 — работает (поток узла жив).
static RUNNING: AtomicI32 = AtomicI32::new(0);

/// Последняя ошибка для Java (пустая строка — ошибок нет).
static LAST_ERR: Mutex<String> = Mutex::new(String::new());

/// Сигнал останова для живого узла (watch::Sender; None — узел не запущен).
static SHUTDOWN: Mutex<Option<tokio::sync::watch::Sender<bool>>> = Mutex::new(None);

fn set_last_err(msg: &str) {
    if let Ok(mut guard) = LAST_ERR.lock() {
        *guard = msg.to_string();
    }
}

fn last_err() -> String {
    LAST_ERR.lock().map(|g| g.clone()).unwrap_or_default()
}

/// Дописать строку в error-user.log (путь известен мосту: <dataDir>/data).
fn log_line(data_dir: &str, line: &str) {
    let path = PathBuf::from(data_dir).join("data").join("error-user.log");
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "{line}");
    }
}

/// Строка паники для lastError (без панических бэктрейсов в UI).
fn panic_msg(p: &Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = p.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = p.downcast_ref::<String>() {
        s.clone()
    } else {
        "panic".to_string()
    }
}

// ─── JNI-экспорты app.kavery.wallet.NodeBridge ──────────────────────────────

#[no_mangle]
pub extern "system" fn Java_app_kavery_wallet_NodeBridge_start<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    data_dir: JString<'local>,
    server: JString<'local>,
    api_port: jint,
) -> jint {
    let data_dir = env
        .get_string(&data_dir)
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let server = env
        .get_string(&server)
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    if data_dir.is_empty() || server.is_empty() || api_port <= 0 {
        set_last_err("start: пустые dataDir/server или некорректный apiPort");
        return 2;
    }
    // Уже работает? (1 — Java трактует как «узел есть», ошибки нет)
    if RUNNING.swap(1, Ordering::SeqCst) == 1 {
        return 1;
    }
    set_last_err("");
    let port = api_port;
    let spawn_result = std::thread::Builder::new()
        .name("kavery-node".to_string())
        // v1.5.14.6: явный стек 16 МиБ — поток владеет рантаймом tokio и
        // всеми его задачами; дефолтные 2 МиБ не оставляют запаса под
        // крупные LTO-кадры (краш 1.5.14.5 на телефоне, томбстон abort).
        .stack_size(16 * 1024 * 1024)
        .spawn(move || {
            let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    // v1.5.14.6: воркеры и spawn_blocking — 4 МиБ на поток
                    // (дефолт 2 МиБ); глубокие LTO-кадры ресинка/zk.
                    .thread_stack_size(4 * 1024 * 1024)
                    .build()
                    .expect("tokio runtime");
                rt.block_on(run_user_node(&data_dir, &server, port))
            }));
            match result {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    set_last_err(&e);
                    log_line(&data_dir, &format!("TASK-DIED: {e}"));
                }
                Err(p) => {
                    let m = format!("TASK-DIED: {}", panic_msg(&p));
                    set_last_err(&m);
                    log_line(&data_dir, &m);
                }
            }
            RUNNING.store(0, Ordering::SeqCst);
        });
    match spawn_result {
        Ok(_) => 0,
        Err(e) => {
            RUNNING.store(0, Ordering::SeqCst);
            set_last_err(&format!("thread: {e}"));
            2
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_app_kavery_wallet_NodeBridge_stop<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jint {
    // Сигнал останова: узел сохраняет цепь и закрывает API; сам поток
    // завершается и снимает флаг RUNNING.
    if let Ok(mut guard) = SHUTDOWN.lock() {
        if let Some(tx) = guard.take() {
            let _ = tx.send(true);
        }
    }
    // СВОДКА Часть VIII: stop() — узел сохраняет цепь, sleep 700 мс.
    std::thread::sleep(Duration::from_millis(700));
    0
}

#[no_mangle]
pub extern "system" fn Java_app_kavery_wallet_NodeBridge_isRunning<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jboolean {
    (RUNNING.load(Ordering::SeqCst) == 1) as jboolean
}

#[no_mangle]
pub extern "system" fn Java_app_kavery_wallet_NodeBridge_lastError<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> JString<'local> {
    let err = last_err();
    if let Ok(s) = env.new_string(err.as_str()) {
        return s;
    }
    if let Ok(s) = env.new_string("") {
        return s;
    }
    JString::from(JObject::null())
}

// ─── Узел пользователя: три фазы запуска ────────────────────────────────────

async fn run_user_node(data_dir: &str, server: &str, api_port: jint) -> Result<(), String> {
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    if let Ok(mut guard) = SHUTDOWN.lock() {
        *guard = Some(stop_tx);
    }

    let name = "user".to_string();
    let dir = PathBuf::from(data_dir).join("data");
    std::fs::create_dir_all(&dir).map_err(|e| format!("data-dir {}: {e}", dir.display()))?;
    kavery::errlog::set_path(dir.join("error-user.log"));

    let api_addr = format!("127.0.0.1:{api_port}");
    let p2p_addr = format!("127.0.0.1:{}", api_port + 1);
    let save_path = dir.join(format!("kavery-{name}.json"));
    let blocks_dir = dir.join(format!("blocks-{name}"));

    // ── ФАЗА A: API отвечает сразу (плейсхолдер-цепь) — приложение открывает
    // /dash; первое открытие сессии пересылает на /boot (отдельная страница
    // загрузки), пока сеть не ответила.
    let placeholder = Blockchain::new(
        ValidatorSet::validated(vec![PLACEHOLDER_VALIDATOR.to_string()])
            .map_err(|e| e.to_string())?,
        &BTreeMap::new(),
    )
    .map_err(|e| e.to_string())?;
    let node = std::sync::Arc::new(Node::new(
        name.clone(),
        placeholder,
        None, // без ключа: реплика/чат, auto-seal не запускается
        p2p_addr.clone(),
    ));

    let listener = tokio::net::TcpListener::bind(&api_addr)
        .await
        .map_err(|e| format!("API {api_addr}: {e}"))?;
    let router = kavery::api::router(node.clone());
    let mut serve_rx = stop_rx.clone();
    tokio::spawn(async move {
        let _ = tokio::select! {
            res = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            ) => res,
            _ = serve_rx.changed() => Ok(()),
        };
    });

    // ── ФАЗА B: конфиг сети — попытки каждые 3 секунды (1.5.14: приложение
    // больше не «засыпает» навсегда без интернета).
    let (validators, net_genesis, net_alloc) = loop {
        tokio::select! {
            r = net_fetch(server) => match r {
                Ok(x) => break x,
                Err(e) => {
                    log_line(data_dir, &format!("NODE-RETRY: {e}"));
                }
            },
            _ = stop_rx.changed() => return Ok(()), // останов до присоединения
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    };
    kavery::wprintln!(
        "[{name}] сеть получена у {server}:7000: валидаторов {}, балансов genesis {}",
        validators.len(),
        net_alloc.len()
    );

    let fresh_chain =
        Blockchain::new(validators, &net_alloc).map_err(|e| e.to_string())?;
    let genesis = fresh_chain.genesis_hash();
    if !net_genesis.is_empty() && net_genesis != genesis {
        return Err(format!(
            "genesis сети ({}) не совпадает с локальной сборкой ({}) — обновите приложение",
            &net_genesis[..16.min(net_genesis.len())],
            &genesis[..16.min(genesis.len())]
        ));
    }

    // Цепь с диска (если совпадает genesis) или свежая.
    let (chain, note) = match kavery::node::load_saved_chain(&save_path, &genesis) {
        Ok(saved) => {
            let h = saved.height();
            (saved, format!("цепь восстановлена: высота {h}"))
        }
        Err(reason) => {
            if save_path.exists() {
                let _ = std::fs::rename(&save_path, save_path.with_extension("json.bak"));
            }
            (fresh_chain, format!("{reason}: {}", save_path.display()))
        }
    };
    let loaded_height = chain.height();

    // Подмена плейсхолдер-цепи на настоящую в живом узле.
    *node.chain.write().await = chain;
    node.set_persistence(save_path.clone(), loaded_height);
    node.set_blocks_dir(blocks_dir);
    node.set_checkpoints_path(dir.join(format!("checkpoints-{name}.json")));
    node.set_blocks_max(BLOCKS_MAX);
    node.ensure_block_files().await;

    kavery::wprintln!(
        "[{name}] Kavery v{} — by N1KURA LAB · узел-реплика (без ключа)",
        kavery::VERSION
    );
    kavery::wprintln!("[{name}] {note}");
    kavery::wprintln!("[{name}] API http://{api_addr} · кошелёк: http://{api_addr}/dash");

    // ── ФАЗА C: P2P-слушатель, обслуживание, пиры сети.
    {
        let node = node.clone();
        let addr = p2p_addr.clone();
        // В процессе приложения process::exit невозможен — ошибка слушателя
        // уходит в error-user.log и lastError, узел продолжает работать через API.
        kavery::errlog::watch_task("p2p-listen", tokio::spawn(async move {
            if let Err(e) = kavery::p2p::listen(node, &addr).await {
                let m = format!("P2P не запустился: {e}");
                set_last_err(&m);
                kavery::wprintln!("[user] {m}");
            }
        }));
    }
    kavery::errlog::watch_task(
        "p2p-maintenance",
        tokio::spawn(kavery::p2p::maintenance_loop(node.clone(), 5)),
    );

    add_scanned_peers(&node, server, &genesis).await;

    let scan_node = node.clone();
    let scan_server = server.to_string();
    let scan_genesis = genesis.clone();
    let rescan = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(30));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await; // первый тик сразу — основной скан уже сделан
        loop {
            tick.tick().await;
            add_scanned_peers(&scan_node, &scan_server, &scan_genesis).await;
        }
    });

    // Живём до останова; затем сохраняем цепь.
    let _ = stop_rx.changed().await;
    rescan.abort();
    node.persist_chain().await;
    kavery::wprintln!("[{name}] остановлен. Цепь сохранена.");
    Ok(())
}

/// Зеркало main.rs::fetch_network (без TLS — http_call std::net там же):
/// GET /api/stats → genesis_validators / genesis_hash / genesis_alloc.
async fn net_fetch(
    server: &str,
) -> Result<(ValidatorSet, String, BTreeMap<String, u64>), String> {
    let (code, body) = http_get(server, 7000, "/api/stats").await?;
    if code != 200 {
        return Err(format!("сеть недоступна {server}:7000 (HTTP {code})"));
    }
    let info: serde_json::Value =
        serde_json::from_str(&body).map_err(|e| format!("stats: {e}"))?;
    let list: Vec<String> = info["genesis_validators"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    if list.is_empty() {
        return Err("узел не вернул стартовый состав валидаторов".to_string());
    }
    let genesis = info["genesis_hash"].as_str().unwrap_or("").to_string();
    let mut genesis_alloc = BTreeMap::new();
    if let Some(obj) = info["genesis_alloc"].as_object() {
        for (addr, amount) in obj {
            if let Some(v) = amount.as_u64() {
                genesis_alloc.insert(addr.clone(), v);
            }
        }
    }
    let vs = ValidatorSet::validated(list).map_err(|e| e.to_string())?;
    Ok((vs, genesis, genesis_alloc))
}

/// Скан пиров сети (СВОДКА Часть VIII): host:7000,7002,…,7014, пиров годится
/// ответ /api/stats с НАШИМ genesis; пиры = P2P-порты (API+1). Fallback —
/// server:7001.
async fn add_scanned_peers(node: &std::sync::Arc<Node>, server: &str, genesis: &str) {
    let mut peers: Vec<String> = Vec::new();
    for port in API_BASE_PORTS {
        if let Ok((200, body)) = http_get(server, port, "/api/stats").await {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) {
                if v["genesis_hash"].as_str() == Some(genesis) {
                    peers.push(format!("{server}:{}", port + 1));
                }
            }
        }
    }
    if peers.is_empty() {
        peers.push(format!("{server}:7001"));
    }
    for addr in peers {
        if addr == node.p2p_addr {
            continue;
        }
        if node.add_peer(addr.clone()).await {
            tokio::spawn(kavery::p2p::dial(node.clone(), addr));
        }
    }
}

/// Минимальный HTTP GET поверх TCP (как http_call в main.rs: без TLS).
async fn http_get(host: &str, port: u16, path: &str) -> Result<(u16, String), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let addr = format!("{host}:{port}");
    let mut stream = tokio::net::TcpStream::connect(&addr)
        .await
        .map_err(|e| format!("{addr}: {e}"))?;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\nAccept: application/json\r\nUser-Agent: KaveryAndroid\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("{addr}: запись: {e}"))?;
    let mut buf = Vec::new();
    stream
        .read_to_end(&mut buf)
        .await
        .map_err(|e| format!("{addr}: чтение: {e}"))?;
    let raw = String::from_utf8_lossy(&buf).to_string();
    let (head, body) = raw
        .split_once("\r\n\r\n")
        .ok_or_else(|| format!("{addr}: нет разделителя заголовков"))?;
    let code: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|x| x.parse().ok())
        .ok_or_else(|| format!("{addr}: нет кода HTTP"))?;
    Ok((code, body.to_string()))
}
