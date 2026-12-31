//! REST API (axum) + встроенный веб-обозреватель проекта Kavery — by N1KURA LAB.
//!
//! Точки входа:
//! - GET  /                    — веб-обозреватель (публичная страница сети)
//! - GET  /wallet              — веб-кошелёк (подписание — только локально, из браузера)
//! - GET  /download            — страница «скачать клиент» (краткая инструкция)
//! - GET  /info                — справка «Инфо»: консенсус, подписи, экономика, роли
//! - GET  /download/kavery-windows.zip — архив клиента (если лежит рядом с kavery.exe)
//! - GET  /health              — живость
//! - GET  /api/stats           — сводка узла (включая роль и статусы валидаторов:
//!                                кто в сети, последний блок каждого)
//! - GET  /api/chain?from&limit— блоки (новые сверху)
//! - GET  /api/chain?tail=N    — ПОСЛЕДНИЕ N блоков (для таблицы обозревателя)
//! - GET  /block/{height|hash}
//! - GET  /api/tx/{id}         — транзакция в цепочке или mempool
//! - GET  /api/address/{addr} — всё об адресе: баланс, nonce, история
//!                               транзакций, скреплённые блоки, статус валидатора
//! - GET  /api/balances        — состояние аккаунтов
//! - GET  /api/peers           — известные пиры
//! - POST /api/peers           — добавить пир {"addr":"127.0.0.1:7001"}
//! - POST /api/tx              — отправить подписанную транзакцию
//! - POST /api/gov             — gov-транзакция (смена валидаторов, ≥2/3 подписей)
//! - POST /api/mine            — скрепить блок (если наша очередь PoA)

use std::{collections::HashMap, sync::Arc};

use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, Request, State};
use axum::http::header::{self, HeaderValue};
use axum::http::{Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::node::Node;
use crate::tx::{GovParams, GovPayload, GovSig, Transaction};
use crate::{p2p, ChainError};

/// Веб-обозреватель вшит в бинарник: без внешних файлов и CDN.
pub const EXPLORER_HTML: &str = include_str!("../static/explorer.html");
/// v1.5.4 (APK): дашборд сети — телефонный WebView открывает /dash при старте
pub const DASH_HTML: &str = include_str!("../static/dash.html");

/// v1.5.14.3: загрузочный экран — отдельная страница /boot (не оверлей в
/// дашборде): первое открытие сессии ведёт сюда, затем — на /dash.
pub const BOOT_HTML: &str = include_str!("../static/boot.html");
/// Кошелёк (подпись транзакций в браузере) — тоже вшит в бинарник.
pub const WALLET_HTML: &str = include_str!("../static/wallet.html");
/// Страница «скачать клиент» (инструкция + кнопка загрузки).
pub const DOWNLOAD_HTML: &str = include_str!("../static/download.html");
/// Справочная страница «Инфо» (консенсус, подписи, экономика, роли, безопасность).
pub const INFO_HTML: &str = include_str!("../static/info.html");
/// Страница блока (детали блока + все его транзакции) — вшита в бинарник.
pub const BLOCK_HTML: &str = include_str!("../static/block.html");
/// Страница транзакции (детали перевода + сводка его блока) — вшита в бинарник.
pub const TX_HTML: &str = include_str!("../static/tx.html");
/// Страница адреса (баланс + история операций) — вшита в бинарник.
pub const ADDRESS_HTML: &str = include_str!("../static/address.html");
/// Страница «Балансы всех адресов» с поиском (v1.3.23) — вшита в бинарник.
pub const BALANCES_HTML: &str = include_str!("../static/balances.html");
/// Страница живых графиков цепи (v1.3.25) — вшита в бинарник.
pub const CHARTS_HTML: &str = include_str!("../static/charts.html");

pub fn router(node: Arc<Node>) -> Router {
    Router::new()
        .route("/", get(explorer))
        .route("/dash", get(dash_page))
        .route("/boot", get(boot_page))
        .route("/wallet", get(wallet))
        .route("/block", get(block_page))
        .route("/tx", get(tx_page))
        .route("/address", get(address_page))
        .route("/balances", get(balances_page))
        .route("/charts", get(charts_page))
        .route("/download", get(download_page))
        .route("/info", get(info_page))
        .route("/download/kavery-windows.zip", get(download_zip))
        .route("/health", get(|| async { "ok" }))
        .route("/api/stats", get(stats))
        .route("/api/chain", get(chain))
        .route("/api/block/:key", get(block_by_key))
        .route("/api/tx/:id", get(tx_by_id))
        .route("/api/address/:addr", get(address_info))
        .route("/api/balances", get(balances))
        .route("/api/nonce/:addr", get(next_nonce))
        .route("/api/chat/:addr", get(chat_messages))
        .route("/api/pubkey/:addr", get(pubkey_of_addr))
        // v1.5.11: реестр профилей-ников + резолв nick → addr
        .route("/api/profiles", get(profiles))
        .route("/api/profile/:key", get(profile_of))
        .route("/api/peers", get(get_peers).post(add_peer))
        .route("/api/tx", post(submit_tx))
        .route("/api/gov", post(submit_gov))
        .route("/api/mine", post(mine))
        // v1.5.0: мягкая остановка для панели (супервизор): узел сохраняет цепь
        // и завершается сам. Разрешено ТОЛЬКО с 127.0.0.1 — проверка в обработчике.
        .route("/api/shutdown", post(shutdown))
        .layer(DefaultBodyLimit::max(1_000_000))
        // v1.5.10 (трек C): CORS ТОЛЬКО для безопасных GET /api/* — страницы
        // кошелька других узлов могут читать публичные данные сети (stats,
        // chain, peers). Всё меняющее состояние (POST /api/tx, /api/gov,
        // /api/mine, /api/shutdown) и страницы остаются same-origin: preflight
        // на POST остаётся без CORS-заголовков, и браузер сам его блокирует —
        // подпись транзакции по-прежнему уходит только «своему» узлу.
        .layer(middleware::from_fn(cors_safe_get))
        .with_state(node)
}

/// v1.5.10: добавить Access-Control-Allow-Origin только к GET /api/*.
async fn cors_safe_get(method: Method, request: Request, next: Next) -> Response {
    let open = method == Method::GET && request.uri().path().starts_with("/api/");
    let mut resp = next.run(request).await;
    if open {
        resp.headers_mut().insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("*"),
        );
    }
    resp
}

fn api_err(e: ChainError) -> Response {
    let status = match &e {
        ChainError::Invalid(_) => StatusCode::BAD_REQUEST,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, Json(json!({ "error": e.to_string() }))).into_response()
}

async fn explorer() -> Html<&'static str> {
    Html(EXPLORER_HTML)
}

/// v1.5.0: мягкая остановка узла по запросу супервизора панели (POST /api/shutdown).
/// Ответ уходит сразу, затем узел сохраняет цепь и завершается. Маршрут отвечает
/// только на запросы с 127.0.0.1 — наружу он не доступен ни при каком раскладе.
async fn shutdown(
    State(node): State<Arc<Node>>,
    ConnectInfo(addr): ConnectInfo<std::net::SocketAddr>,
) -> Json<Value> {
    if !addr.ip().is_loopback() {
        return Json(json!({ "ok": false, "error": "доступно только с 127.0.0.1" }));
    }
    tokio::spawn(async move {
        // пауза, чтобы ответ успел уйти клиенту до завершения процесса
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        node.persist_chain().await;
        std::process::exit(0);
    });
    Json(json!({ "ok": true }))
}

async fn wallet() -> Html<&'static str> {
    Html(WALLET_HTML)
}

async fn dash_page() -> Html<&'static str> {
    Html(DASH_HTML)
}

/// v1.5.14.3: отдельная страница загрузки; после готовности ведёт на /dash.
async fn boot_page() -> Html<&'static str> {
    Html(BOOT_HTML)
}

/// Страница блока: /block?h=<высота|хэш> — всё о блоке и его транзакциях.
async fn block_page() -> Html<&'static str> {
    Html(BLOCK_HTML)
}

/// Страница транзакции: /tx?id=<id> — всё о переводе + сводка его блока.
async fn tx_page() -> Html<&'static str> {
    Html(TX_HTML)
}

/// Страница адреса: /address?a=<0x…> — баланс, история, скреплённые блоки.
async fn address_page() -> Html<&'static str> {
    Html(ADDRESS_HTML)
}

/// Страница «Балансы всех адресов» (v1.3.23): полный список с поиском
/// по адресу и по сумме — стиль обозревателя, данные те же /api/balances.
async fn balances_page() -> Html<&'static str> {
    Html(BALANCES_HTML)
}

/// Страница живых графиков цепи (v1.3.25): /charts — рост цепи, интервалы,
/// транзакции, валидаторы, экономика эмиссии, лента блоков вживую.
async fn charts_page() -> Html<&'static str> {
    Html(CHARTS_HTML)
}

/// Публичная страница «скачать клиент» — описание установки и кнопка.
async fn download_page() -> Html<&'static str> {
    Html(DOWNLOAD_HTML)
}

/// Справочная страница «Инфо»: консенсус, подписи, экономика, роли, безопасность.
async fn info_page() -> Html<&'static str> {
    Html(INFO_HTML)
}

/// Раздача архива клиента: файл ищется РЯДОМ С kavery.exe. Узел не собирает
/// архив сам — если файла нет, страница честно предупреждает.
async fn download_zip() -> Response {
    let path = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("kavery-windows.zip")))
        .unwrap_or_else(|| std::path::PathBuf::from("kavery-windows.zip"));
    match tokio::fs::read(&path).await {
        Ok(bytes) => (
            StatusCode::OK,
            [
                (axum::http::header::CONTENT_TYPE, "application/zip"),
                (
                    axum::http::header::CONTENT_DISPOSITION,
                    "attachment; filename=\"kavery-windows.zip\"",
                ),
            ],
            bytes,
        )
            .into_response(),
        Err(_) => (
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": "файл kavery-windows.zip не найден рядом с kavery.exe — положите его рядом и повторите"
            })),
        )
            .into_response(),
    }
}

async fn stats(State(node): State<Arc<Node>>) -> Json<Value> {
    let (height, tip_hash, genesis_hash, validators, genesis_validators, genesis_alloc) = {
        let c = node.chain.read().await;
        (
            c.height(),
            c.tip_hash(),
            c.genesis_hash(),
            c.validators().list().to_vec(),
            c.genesis_validators().to_vec(),
            // балансы genesis: --join строит по ним тот же генезис
            // (без них кастомный --alloc сети не сходится у пира)
            c.genesis_alloc().clone(),
        )
    };
    let mempool_size = node.mempool.lock().await.len();
    let peers = node.peers_snapshot().await;
    // роль = наличие ключа И вход адреса в набор валидаторов (не просто «есть ключ»)
    let role = node.role().await;
    let (validator_index, validators_total) = match &role {
        crate::node::NodeRole::Validator { index, total } => (Some(*index), Some(*total)),
        _ => (None, Some(validators.len())),
    };
    // фактические статусы «в сети / не в сети»: доказательства — свежая
    // подпись в цепи или живой подписанный heartbeat (см. node::validator_statuses)
    let statuses = node.validator_statuses().await;
    let validators_online = statuses.iter().filter(|s| s.online).count();
    // ЭКОНОМИКА (v1.3.24): эмиссия — ТОЛЬКО награда за скрепление блока по
    // жёсткому графику (детерминирована высотой, потолок 21 млн); произвольный
    // минт (API/gov/конфиг) не существует — путей в коде нет.
    use crate::emission as e;
    let (issued, total_supply) = {
        let c = node.chain.read().await;
        (c.total_issued(), c.total_supply())
    };
    let height_now = height;
    let reward_now = e::reward_for_height(height_now + 1); // что получит следующий блок
    let epoch = e::epoch_of(height_now);
    let next_halving = e::next_halving_height(height_now);
    let to_next_halving = next_halving.map(|nh| nh.saturating_sub(height_now));
    // v1.5.10: ЖИВЫЕ параметры комиссий (под следующий блок) + pending-изменение
    // из gov-транзакции, ждущей в мемпуле, — по ним кошелёк и панель подстраивают
    // комиссии без обновления. v1.5.11: размер реестра профилей-ников.
    let (params_next, params_pending, profiles_count) = {
        let c = node.chain.read().await;
        let np = c.params_next_block();
        let pend = node
            .mempool
            .lock()
            .await
            .iter()
            .find_map(|t| {
                t.gov_params().map(|p| {
                    json!({
                        "base_fee_nit": p.base_fee_nit,
                        "fee_per_byte_nit": p.fee_per_byte_nit,
                        "max_text_bytes": p.max_text_bytes,
                        "max_per_block_per_addr": p.max_per_block_per_addr,
                        "fee_pct_bp": p.fee_pct_bp,
                        "min_fee_nit": p.min_fee_nit,
                        "effective_height": p.effective_height,
                        "gov_sigs": t.gov_sigs.len(),
                    })
                })
            });
        (np, pend, c.profiles().len())
    };
    Json(json!({
        "name": node.name,
        "version": crate::VERSION,
        "address": node.address(),
        "role": role.label(),
        "is_validator": matches!(role, crate::node::NodeRole::Validator { .. }),
        "validator_index": validator_index,
        "validators_total": validators_total,
        "height": height,
        "tip_hash": tip_hash,
        "genesis_hash": genesis_hash,
        "genesis_validators": genesis_validators,
        "genesis_alloc": genesis_alloc,
        "validators_root": crate::poa::validators_root(&genesis_validators),
        "mempool_size": mempool_size,
        "validators": validators,
        "validators_status": statuses,
        "validators_online": validators_online,
        "economy": {
            "unit": "нит",
            "unit_per_kery": e::UNIT,
            "max_supply_nit": e::MAX_SUPPLY,
            "max_supply_kery": e::format_kery(e::MAX_SUPPLY),
            "initial_reward_nit": e::INITIAL_REWARD,
            "halving_interval_blocks": e::HALVING_INTERVAL,
            "halvings_total": e::HALVINGS,
            "emission_end_height": e::EMISSION_END_HEIGHT,
            "height": height_now,
            "epoch": epoch,
            "reward_next_block_nit": reward_now,
            "reward_next_block_kery": e::format_kery(reward_now),
            "next_halving_height": next_halving,
            "blocks_to_next_halving": to_next_halving,
            "total_supply_nit": total_supply,
            "total_supply_kery": e::format_kery(total_supply),
            // выпущено ЭМИССИЕЙ (без genesis-распределения)
            "issued_nit": issued,
            "issued_kery": e::format_kery(issued),
            "remaining_nit": e::MAX_SUPPLY.saturating_sub(issued),
        },
        "peers": peers,
        "consensus": "proof-of-authority (round-robin, реестр валидаторов в цепи)",
        "block_size_limit_tx": crate::node::MAX_BLOCK_TXS,
        "chat": {
            // v1.5.10: живые gov-параметры (по умолчанию — константы 1.5.9)
            "base_fee_nit": params_next.base_fee_nit,
            "fee_per_byte_nit": params_next.fee_per_byte_nit,
            "max_text_bytes": params_next.max_text_bytes,
            "max_per_block_per_addr": params_next.max_per_block_per_addr,
            "envelope_overhead_bytes": crate::tx::chat::ENVELOPE_OVERHEAD,
            "fee_pct_bp": params_next.fee_pct_bp,
            "min_fee_nit": params_next.min_fee_nit,
            "effective_height": params_next.effective_height,
        },
        "gov_params_supported": true,
        "params_pending": params_pending,
        // v1.5.11: профили-ники (реестр вне state_root)
        "profiles_supported": true,
        "profiles_count": profiles_count,
        // v1.5.12: адрес сервера сети для страниц — мердж ников на свежем
        // узле без хардкода в HTML (узел после fast-sync не имеет старых ников)
        "server_api": format!("{}:7000", crate::SERVERIP),
        "project": "Kavery — by N1KURA LAB",
    }))
}

async fn chain(
    State(node): State<Arc<Node>>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<Value>, Response> {
    // Режим «tail=N» — ПОСЛЕДНИЕ N блоков независимо от высоты цепи.
    // Именно через него работает таблица блоков в обозревателе: раньше фронт
    // запрашивал /api/chain?limit=100 с from=0 по умолчанию и после 100-го
    // блока новые просто не попадали в таблицу.
    let tail: Option<usize> = params
        .get("tail")
        .and_then(|v| v.parse().ok())
        .map(|t: usize| t.min(500));
    let from: usize = params
        .get("from")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let limit: usize = params
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(50)
        .min(500);
    let (total, mut blocks): (usize, Vec<Value>) = {
        let c = node.chain.read().await;
        let all = c.blocks();
        let (start, end) = if let Some(t) = tail {
            let s = all.len().saturating_sub(t);
            (s, all.len())
        } else {
            let start = from.min(all.len());
            (start, (start + limit).min(all.len()))
        };
        let list: Vec<Value> = all[start..end]
            .iter()
            .map(|b| serde_json::to_value(b).expect("сериализация блока"))
            .collect();
        (all.len(), list)
    };
    blocks.reverse(); // новые сверху — удобно для обозревателя
    Ok(Json(json!({ "total": total, "blocks": blocks })))
}

async fn block_by_key(
    State(node): State<Arc<Node>>,
    Path(key): Path<String>,
) -> Result<Json<Value>, Response> {
    let c = node.chain.read().await;
    let block = if let Ok(h) = key.parse::<u64>() {
        c.block_by_height(h)
    } else {
        c.block_by_hash(&key)
    };
    match block {
        Some(b) => Ok(Json(serde_json::to_value(b).expect("сериализация блока"))),
        None => Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "блок не найден" })),
        )
            .into_response()),
    }
}

async fn tx_by_id(
    State(node): State<Arc<Node>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, Response> {
    {
        let c = node.chain.read().await;
        if let Some((block, tx)) = c.find_tx(&id) {
            let confirmations = c.height() - block.header.height + 1;
            return Ok(Json(json!({
                "mempool": false,
                "block_hash": block.hash,
                "block_height": block.header.height,
                "block_time": block.header.timestamp,
                "proposer": block.header.proposer,
                "confirmations": confirmations,
                "transaction": tx,
            })));
        }
    }
    let mp = node.mempool.lock().await;
    if let Some(tx) = mp.iter().find(|t| t.id == id) {
        return Ok(Json(json!({ "mempool": true, "transaction": tx })));
    }
    Err((
        StatusCode::NOT_FOUND,
        Json(json!({ "error": "транзакция не найдена" })),
    )
        .into_response())
}

async fn balances(State(node): State<Arc<Node>>) -> Json<Value> {
    let c = node.chain.read().await;
    Json(serde_json::to_value(c.accounts()).expect("сериализация аккаунтов"))
}

/// v1.5.11: весь реестр профилей — ник → {addr, status, height}. Словарь
/// для кошелька/обозревателя (ник вместо обрезанного адреса) и клиентской
/// сверки. Кэш браузера — localStorage, обновляется по этому ответу.
async fn profiles(State(node): State<Arc<Node>>) -> Json<Value> {
    let c = node.chain.read().await;
    let map: serde_json::Map<String, Value> = c
        .profiles()
        .iter()
        .map(|(nick, e)| {
            (
                nick.clone(),
                json!({ "addr": e.addr, "status": e.status, "height": e.height }),
            )
        })
        .collect();
    Json(json!({
        "profiles": map,
        "profiles_supported": true,
    }))
}

/// v1.5.11: профиль по ключу — 0x-адрес ИЛИ ник. Ответ несёт и ник, и
/// адрес: резолв «nick → addr» для поля получателя перевода.
async fn profile_of(
    State(node): State<Arc<Node>>,
    Path(key): Path<String>,
) -> Result<Json<Value>, Response> {
    // v1.5.14.3: ник резолвился мимо реестра — normalize_address дописывал
    // «0x» ЛЮБОМУ ключу без префикса, и /api/profile/aydan искал адрес
    // «0xaydan» (отсюда «ник не найден в цепи» при живых никах в сети).
    // Адрес — как раньше; ник — снимаем «@» и приводим к нижнему регистру.
    let raw = key.trim();
    let nick = raw.strip_prefix('@').unwrap_or(raw).to_lowercase();
    let key = if nick.len() == 42 && nick.starts_with("0x") {
        crate::poa::normalize_address(&nick)
    } else {
        nick
    };
    let c = node.chain.read().await;
    let found = if key.starts_with("0x") {
        c.profile_of_addr(&key).map(|(nick, e)| (nick.clone(), e.clone()))
    } else {
        c.profile_of_nick(&key).map(|e| (key.clone(), e.clone()))
    };
    match found {
        Some((nick, e)) => Ok(Json(json!({
            "nick": nick,
            "addr": e.addr,
            "status": e.status,
            "height": e.height,
            "profiles_supported": true,
        }))),
        None => Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "профиль не найден: нет ни адреса, ни ника" })),
        )
            .into_response()),
    }
}

/// Всё об одном адресе: /api/address/{addr}. Страница адреса обозревателя
/// (v1.3.9, формат без изменений) собирается из этих данных — один запрос вместо трёх.
///
/// Возвращает баланс и nonce (0/0 для адреса, которого нет в состоянии —
/// это нормально: он просто ещё не получал переводов и не скреплял блоки),
/// признак валидатора, число скреплённых блоков и историю транзакций
/// (входящие + исходящие, новые сверху), плюс число транзакций в mempool.
async fn address_info(
    State(node): State<Arc<Node>>,
    Path(addr): Path<String>,
) -> Result<Json<Value>, Response> {
    let addr = crate::poa::normalize_address(&addr);
    if crate::poa::parse_address(&addr).is_err() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "адрес некорректен: ожидается 0x + ровно 40 hex-символов"
            })),
        )
            .into_response());
    }

    let (balance, nonce, is_validator, sealed_heights, mut txs) = {
        let c = node.chain.read().await;
        let acc = c.accounts().get(&addr);
        let balance = acc.map(|a| a.balance).unwrap_or(0);
        let nonce = acc.map(|a| a.nonce).unwrap_or(0);
        let is_validator = c.validators().contains(&addr);
        // блоки, скреплённые этим адресом (для валидаторов; у остальных пусто)
        let sealed_heights: Vec<u64> = c
            .blocks()
            .iter()
            .filter(|b| b.header.proposer == addr)
            .map(|b| b.header.height)
            .collect();
        // история: входящие и исходящие переводы, новые сверху
        let mut txs: Vec<Value> = Vec::new();
        for b in c.blocks() {
            for t in &b.transactions {
                if t.is_gov() {
                    continue; // gov-транзакции не имеют отправителя/получателя
                }
                if t.from == addr || t.to == addr {
                    txs.push(json!({
                        "id": t.id,
                        "from": t.from,
                        "to": t.to,
                        "amount": t.amount,
                        "fee": t.fee,
                        "nonce": t.nonce,
                        "timestamp": t.timestamp,
                        "block_height": b.header.height,
                        "block_hash": b.hash,
                        "direction": if t.from == addr { "out" } else { "in" },
                    }));
                }
            }
        }
        (balance, nonce, is_validator, sealed_heights, txs)
    };
    txs.reverse(); // новые сверху

    // неподтверждённые (в mempool) транзакции адреса — тоже часть истории
    let pending = {
        let mp = node.mempool.lock().await;
        mp.iter()
            .filter(|t| t.from == addr || t.to == addr)
            .map(|t| {
                json!({
                    "id": t.id,
                    "from": t.from,
                    "to": t.to,
                    "amount": t.amount,
                    "fee": t.fee,
                    "nonce": t.nonce,
                    "timestamp": t.timestamp,
                    "direction": if t.from == addr { "out" } else { "in" },
                })
            })
            .collect::<Vec<_>>()
    };

    // награда за СЛЕДУЮЩИЙ блок — живая экономика валидатора (совпадает
    // с /api/stats): детерминирована высотой, 0 после конца графика (v1.3.24)
    let height_now = {
        let c = node.chain.read().await;
        c.height()
    };
    let reward_next = crate::emission::reward_for_height(height_now + 1);

    Ok(Json(json!({
        "addr": addr,
        "balance": balance,
        "nonce": nonce,
        "is_validator": is_validator,
        "sealed_blocks": sealed_heights.len(),
        "sealed_heights": sealed_heights,
        "transactions": txs,
        "pending": pending,
        "reward_next_block": reward_next,
    })))
}

/// Следующий nonce адреса с учётом неподтверждённых транзакций mempool —
/// чтобы CLI `send` не конфликтовал сам с собой при отправке подряд.
async fn next_nonce(State(node): State<Arc<Node>>, Path(addr): Path<String>) -> Json<Value> {
    let mut nonce = {
        let c = node.chain.read().await;
        c.accounts().get(&addr).map(|a| a.nonce).unwrap_or(0)
    };
    let mp = node.mempool.lock().await;
    nonce += mp.iter().filter(|t| t.from == addr).count() as u64;
    Json(json!({ "addr": addr, "nonce": nonce }))
}

/// ── v1.4.0 чат: сообщения личного кабинета ──────────────────────────

/// GET /api/chat/{addr}?after=H&cp=0x… — сообщения адреса.
///
/// Возвращает ЗАШИФРОВАННЫЕ конверты (узел не умеет их читать): расшифровка
/// происходит в кошельке стороны. Подбираются Message-транзакции, где адрес —
/// отправитель ИЛИ получатель. Параметры:
/// - `after` — только блоки с высотой > H (инкрементальный опрос кошелька);
/// - `cp` — только переписка с этим адресом (один диалог).
///
/// Ответ: confirmed — из блоков (по возрастанию высоты, старые сверху),
/// pending — из mempool (ещё не в блоке). Данные конверта лежат в поле
/// `data` (hex), размер открытого текста уже посчитан узлом (`text_bytes`).
async fn chat_messages(
    State(node): State<Arc<Node>>,
    Path(addr): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<Value>, Response> {
    let addr = crate::poa::normalize_address(&addr);
    if crate::poa::parse_address(&addr).is_err() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "адрес некорректен: ожидается 0x + ровно 40 hex-символов" })),
        )
            .into_response());
    }
    let after: u64 = params.get("after").and_then(|v| v.parse().ok()).unwrap_or(0);
    let cp: Option<String> = params
        .get("cp")
        .map(|c| crate::poa::normalize_address(c));
    if let Some(c) = &cp {
        if crate::poa::parse_address(c).is_err() {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "адрес собеседника (cp) некорректен" })),
            )
                .into_response());
        }
    }

    let mut confirmed: Vec<(u64, Value)> = Vec::new();
    let (height, pending): (u64, Vec<Value>) = {
        let c = node.chain.read().await;
        for b in c.blocks() {
            if b.header.height <= after {
                continue;
            }
            for tx in &b.transactions {
                if !tx.is_message() || (tx.from != addr && tx.to != addr) {
                    continue;
                }
                let other = if tx.from == addr { &tx.to } else { &tx.from };
                if let Some(c) = &cp {
                    if other != c {
                        continue;
                    }
                }
                let text_bytes = tx
                    .data
                    .as_deref()
                    .and_then(|d| crate::tx::chat::parse_envelope(d).ok())
                    .map(|(_, _, tb)| tb)
                    .unwrap_or(0);
                confirmed.push((
                    b.header.height,
                    json!({
                    "id": tx.id,
                    "from": tx.from,
                    "to": tx.to,
                    "cp": other,
                    "direction": if tx.from == addr { "out" } else { "in" },
                    "fee": tx.fee,
                    "nonce": tx.nonce,
                    "timestamp": tx.timestamp,
                    "data": tx.data,
                    "text_bytes": text_bytes,
                    "height": b.header.height,
                    "block_hash": b.hash,
                    "block_time": b.header.timestamp,
                }),
                ));
            }
        }
        let pending = {
            let mp = node.mempool.lock().await;
            mp.iter()
                .filter(|t| t.is_message() && (t.from == addr || t.to == addr))
                .filter(|t| match &cp {
                    Some(c) => (t.from == *c || t.to == *c),
                    None => true,
                })
                .map(|t| {
                    let other = if t.from == addr { &t.to } else { &t.from };
                    json!({
                        "id": t.id,
                        "from": t.from,
                        "to": t.to,
                        "cp": other,
                        "direction": if t.from == addr { "out" } else { "in" },
                        "fee": t.fee,
                        "nonce": t.nonce,
                        "timestamp": t.timestamp,
                        "data": t.data,
                    })
                })
                .collect()
        };
        (c.height(), pending)
    };
    // v1.5.4: локальная цепь может быть БЕЗ ИСТОРИИ (быстрый синк по
    // чекпоинтам — шаг Г: снапшот + хвост). При полном опросе (after=0)
    // достраиваем подтверждённую историю от пиров. Транзакции приходят
    // подписанными и проверяются у нас (Node::chat_tx_is_genuine) —
    // доверять пиру не требуется; конверты остаются зашифрованными,
    // E2E-шифрование не ослабляется.
    if after == 0 {
        for (h, tx) in node.chat_history_from_peers(&addr, 0).await {
            let other = if tx.from == addr {
                tx.to.clone()
            } else {
                tx.from.clone()
            };
            let text_bytes = tx
                .data
                .as_deref()
                .and_then(|d| crate::tx::chat::parse_envelope(d).ok())
                .map(|(_, _, tb)| tb)
                .unwrap_or(0);
            confirmed.push((
                h,
                json!({
                "id": tx.id,
                "from": tx.from,
                "to": tx.to,
                "cp": other,
                "direction": if tx.from == addr { "out" } else { "in" },
                "fee": tx.fee,
                "nonce": tx.nonce,
                "timestamp": tx.timestamp,
                "data": tx.data,
                "text_bytes": text_bytes,
                "height": h,
                "block_hash": "",
                "block_time": 0,
            }),
            ));
        }
    }
    // порядок: по высоте (id — чтобы дубликаты встали рядом), старые сверху
    confirmed.sort_by(|a, b| {
        (a.0, a.1["id"].as_str().unwrap_or("")).cmp(&(b.0, b.1["id"].as_str().unwrap_or("")))
    });
    confirmed.dedup_by(|a, b| a.1["id"] == b.1["id"]);
    // граница объёма: при after=0 история может быть длинной — отдаём хвост
    let truncated = confirmed.len() > 2000;
    if truncated {
        confirmed = confirmed.split_off(confirmed.len() - 2000);
    }
    let confirmed: Vec<Value> = confirmed.into_iter().map(|(_, v)| v).collect();
    Ok(Json(json!({
        "addr": addr,
        "height": height,
        "truncated": truncated,
        "confirmed": confirmed,
        "pending": pending,
    })))
}

/// GET /api/pubkey/{addr} — публичный ключ адреса для шифрования сообщений.
/// Ключ восстанавливается узлом из recoverable-подписи транзакций адреса
/// (или берётся из конверта Message): подделать привязку «ключ → адрес»
/// нельзя — подпись не врёт. Если адрес ещё НИКОГДА не подписывал
/// транзакции, ключа у сети нет и написать ему невозможно — кошелёк
/// покажет честный отказ.
async fn pubkey_of_addr(
    State(node): State<Arc<Node>>,
    Path(addr): Path<String>,
) -> Result<Json<Value>, Response> {
    let addr = crate::poa::normalize_address(&addr);
    if crate::poa::parse_address(&addr).is_err() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "адрес некорректен: ожидается 0x + ровно 40 hex-символов" })),
        )
            .into_response());
    }
    match node.pubkey_of(&addr).await {
        Some(pk) => Ok(Json(json!({ "addr": addr, "pubkey": pk }))),
        None => Err((
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": "публичный ключ адреса неизвестен: этот адрес ещё не подписывал \
                          ни одной транзакции в цепи — написать ему пока нельзя"
            })),
        )
            .into_response()),
    }
}

async fn get_peers(State(node): State<Arc<Node>>) -> Json<Value> {
    Json(json!({ "peers": node.peers_snapshot().await }))
}

#[derive(Deserialize)]
struct AddPeer {
    addr: String,
}

async fn add_peer(
    State(node): State<Arc<Node>>,
    Json(body): Json<AddPeer>,
) -> Result<Json<Value>, Response> {
    let addr = body.addr.trim().to_string();
    let ok = addr.rsplit_once(':').is_some()
        && addr.parse::<std::net::SocketAddr>().is_ok();
    if !ok {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "адрес должен быть host:port" })),
        )
            .into_response());
    }
    if addr == node.p2p_addr {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "это собственный p2p-адрес узла" })),
        )
            .into_response());
    }
    let added = node.add_peer(addr.clone()).await;
    tokio::spawn(p2p::dial(node.clone(), addr.clone()));
    Ok(Json(json!({ "added": added, "addr": addr })))
}

async fn submit_tx(
    State(node): State<Arc<Node>>,
    Json(tx): Json<Transaction>,
) -> Result<Json<Value>, Response> {
    let id = node.submit_tx(tx.clone()).await.map_err(api_err)?;
    // Шаг Д: транзакция живёт в мемпуле ПРИНЯВШЕГО узла — разошлём её пирам,
    // иначе она скрепится только если мемпул у скрепляющего узла
    crate::p2p::announce_tx(&node, &tx).await;
    Ok(Json(json!({ "accepted": true, "id": id })))
}

/// Governance: смена состава валидаторов И/ИЛИ параметров комиссий (v1.5.10)
/// транзакцией с подписями ≥2/3 действующих валидаторов. Тело:
/// {"add":["0x…"], "remove":["0x…"], "params":{...}|null,
/// "sigs":[{"addr":"0x…","sig":"hex"}, …]}. Подписи собираются командой
/// `kavery gov` (каждый валидатор подписывает), затем отправляются сюда через
/// `kavery gov-apply`. После включения в блок состав/параметры меняются
/// со следующего блока — без рестартов и без сброса цепочки.
#[derive(Deserialize)]
struct GovRequest {
    #[serde(default)]
    add: Vec<String>,
    #[serde(default)]
    remove: Vec<String>,
    #[serde(default)]
    params: Option<GovParams>,
    sigs: Vec<GovSig>,
}

async fn submit_gov(
    State(node): State<Arc<Node>>,
    Json(body): Json<GovRequest>,
) -> Result<Json<Value>, Response> {
    let mut tx = Transaction::gov_new(GovPayload {
        add: body.add,
        remove: body.remove,
        params: body.params,
    });
    tx.gov_sigs = body.sigs;
    tx.id = tx.hash();
    let id = node.submit_tx(tx).await.map_err(api_err)?;
    // если сейчас наш ход — не ждём автоскрепления, сцепим сразу
    if node.is_my_turn().await {
        if let Ok(block) = node.seal_block().await {
            crate::status!(
                "[{}] gov-транзакция вшита в блок {}",
                node.name, block.header.height
            );
            node.announce_block(&block).await;
        }
    }
    Ok(Json(json!({
        "accepted": true,
        "gov": true,
        "id": id,
        "note": "вступит в силу, когда валидатор включит её в блок (его ход)"
    })))
}

async fn mine(State(node): State<Arc<Node>>) -> Result<Json<Value>, Response> {
    let block = node.seal_block().await.map_err(|e| {
        // 409 «конфликт»: не наша очередь ИЛИ каденс ещё не истёк — оба случая
        // нормальны для PoA и не являются ошибкой запроса
        let msg = e.to_string();
        let status = if msg.contains("не очередь") || msg.contains("ещё рано") {
            StatusCode::CONFLICT
        } else {
            StatusCode::BAD_REQUEST
        };
        (status, Json(json!({ "error": msg }))).into_response()
    })?;
    node.announce_block(&block).await;
    Ok(Json(json!({
        "sealed": true,
        "height": block.header.height,
        "hash": block.hash,
        "transactions": block.transactions.len(),
    })))
}
