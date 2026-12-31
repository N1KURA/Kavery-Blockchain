//! Тесты веб-стека панели запуска (v1.5.0): sup::router без сети —
//! через tower::ServiceExt::oneshot. Проверяем, что панель отдаётся,
//! state отвечает, «ядовитый» ввод отсеивается.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use kavery::sup::{SupState, PANEL_HTML};
use serde_json::Value;
use tower::ServiceExt;

fn app() -> axum::Router {
    let dir = std::env::temp_dir().join(format!("kavery-panel-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    kavery::sup::router(std::sync::Arc::new(SupState::new(dir)))
}

async fn req(app: axum::Router, method: &str, uri: &str, json_body: Option<&str>) -> (StatusCode, Value) {
    let mut b = Request::builder().method(method).uri(uri);
    if json_body.is_some() {
        b = b.header("content-type", "application/json");
    }
    let r = b.body(Body::from(json_body.unwrap_or("").to_string())).unwrap();
    let resp = app.oneshot(r).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 2_000_000).await.unwrap();
    let text = String::from_utf8_lossy(&bytes).to_string();
    let v = if text.starts_with('{') {
        serde_json::from_str(&text).unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    (status, v)
}

#[tokio::test]
async fn panel_page_served() {
    let (status, _) = req(app(), "GET", "/", None).await;
    assert_eq!(status, StatusCode::OK);
    // панель содержит ключевые элементы интерфейса (v1.5.0, редизайн:
    // минималистичная палитра золотого куба, подписи без «инструкций»)
    for marker in [
        "Узлы и кошелёк",
        "Основной узел",
        "Дополнительный узел",
        "Подключение к сети",
        "Новый ключ",
        "Перевод KERY",
        "ZK-агрегация эпохи",
        "Диагностика",
        "Состав валидаторов",
        "Журнал",
        "admin/state",
        // исправленные механизмы: источник лога переключается сам (bugfix
        // «Журнал не работает») и живые цели в выпадающем списке
        "selectLogSource",
        "fillExplorerTargets",
        // v1.5.2: кнопки страниц вернулись в шапку панели — выпадающее меню
        // «Страницы» (страницы в iframe прячут свои шапки, kv-embed)
        "pages-menu",
        "btn-pages",
        "Страницы",
        "/download",
    ] {
        assert!(PANEL_HTML.contains(marker), "panel.html не содержит «{marker}»");
    }
}

#[tokio::test]
async fn state_json_shape() {
    let (status, v) = req(app(), "GET", "/admin/state", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["version"], kavery::VERSION);
    assert!(v["serverip"].as_str().unwrap().contains('.'));
    assert!(v["nodes"].is_array());
    assert!(v["tasks"].is_array());
}

#[tokio::test]
async fn start_rejects_bad_kind() {
    let (status, v) = req(app(), "POST", "/admin/start",
        Some(r#"{ "kind": "hacker", "key": "1 & del *" }"#)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(v["error"].as_str().unwrap().contains("Неизвестный тип запуска"));
}

#[tokio::test]
async fn start_rejects_bad_key_for_user() {
    let (status, v) = req(app(), "POST", "/admin/start",
        Some(r#"{ "kind": "user", "key": "http://evil" }"#)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(v["error"].as_str().unwrap().contains("Нужен ключ"));
}

#[tokio::test]
async fn start_rejects_bad_ip_for_user() {
    let (status, v) = req(app(), "POST", "/admin/start",
        Some(r#"{ "kind": "user", "ip": "example.com", "key": "1" }"#)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(v["error"].as_str().unwrap().contains("не IP-адрес"));
}

#[tokio::test]
async fn start_rejects_num_1_for_extra() {
    let (status, v) = req(app(), "POST", "/admin/start",
        Some(r#"{ "kind": "extra", "num": 1 }"#)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(v["error"].as_str().unwrap().contains("n1 занят"));
}

#[tokio::test]
async fn send_rejects_bad_addr() {
    let (status, v) = req(app(), "POST", "/admin/send",
        Some(r#"{ "key": "1", "to": "не адрес", "amount": "1" }"#)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(v["error"].as_str().unwrap().contains("адрес получателя"));
}

#[tokio::test]
async fn gov_apply_requires_sigs() {
    let (status, v) = req(app(), "POST", "/admin/gov_apply",
        Some(r#"{ "mode": "add", "target": "0x3b026048da1d2867b032897140ec5a6a8ef8f14f" }"#)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(v["error"].as_str().unwrap().contains("Нет ни одной подписи"));
}

#[tokio::test]
async fn log_of_unknown_node_is_empty() {
    let (status, v) = req(app(), "GET", "/admin/log?name=ghost&after=0", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(v["lines"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn stop_of_unknown_node_reports() {
    let (status, v) = req(app(), "POST", "/admin/stop",
        Some(r#"{ "name": "ghost" }"#)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["ok"], Value::Bool(false));
    assert!(v["error"].as_str().unwrap().contains("не запущен"));
}

/// v1.5.11: профили-ники в кошельке — словарь цепных ников (кэш в
/// localStorage), резолв ника в отправке, регистрация профиля своим
/// ключом; обозреватель показывает @ник вместо обрезанного адреса.
#[tokio::test]
async fn wallet_and_explorer_profile_markers() {
    for (html, markers) in [
        (
            kavery::api::WALLET_HTML,
            vec![
                "kv-chain-nicks",
                "kvLoadProfiles",
                "kvNickOfChain",
                "txPayloadProfile",
                "kvProfInit",
                "btn-prof",
                "kv-prof-nick",
                "/api/profile/",
                "ник в цепи",
                // v1.5.12: мердж ников сервера сети (фикс быстрого синка)
                "kvServNickMerge",
                "kvServLoad",
                "kv-chain-nicks-serv",
                "http://*:7000",
            ],
        ),
        (
            kavery::api::EXPLORER_HTML,
            vec![
                "kvNickByAddr",
                "kvLoadProfiles",
                "/api/profiles",
                "@",
                // v1.5.12: мердж ников сервера сети (фикс быстрого синка)
                "kvServNickMerge",
                "http://*:7000",
            ],
        ),
        // v1.5.13: ники на всех страницах обозревателя (словарь цепи + сервер
        // сети, сид из localStorage) — балансы, дашборд, графики, блок,
        // транзакция, адрес.
        (
            kavery::api::BALANCES_HTML,
            vec![
                "kvServNickMerge",
                "kvNickByAddr",
                "kvLoadProfiles",
                "/api/profiles",
                "http://*:7000",
                "kv-chain-nicks-serv",
                "1.5.14.6",
            ],
        ),
        (
            kavery::api::DASH_HTML,
            vec![
                "kvServNickMerge",
                "kvA(",
                "/api/profiles",
                "http://*:7000",
                "kv-chain-nicks-serv",
                "1.5.14.6",
            ],
        ),
        (
            kavery::api::CHARTS_HTML,
            vec![
                "kvServNickMerge",
                "kvA(",
                "/api/profiles",
                "http://*:7000",
                "kv-chain-nicks-serv",
                "1.5.14.6",
            ],
        ),
        (
            kavery::api::BLOCK_HTML,
            vec![
                "kvServNickMerge",
                "kvNickOf(",
                "/api/profiles",
                "http://*:7000",
                "kv-chain-nicks-serv",
                "1.5.14.6",
            ],
        ),
        (
            kavery::api::TX_HTML,
            vec![
                "kvServNickMerge",
                "kvNickOf(",
                "/api/profiles",
                "http://*:7000",
                "kv-chain-nicks-serv",
                "1.5.14.6",
            ],
        ),
        (
            kavery::api::ADDRESS_HTML,
            vec![
                "kvServNickMerge",
                "kvNickOf(",
                "/api/profiles",
                "http://*:7000",
                "kv-chain-nicks-serv",
                "1.5.14.6",
            ],
        ),
        // v1.5.14.3: загрузочный экран — отдельная страница /boot (не оверлей
        // в дашборде): N1KURA LAB на строке под Kavery, ведёт на /dash,
        // показывается только при первом открытии сессии.
        (
            kavery::api::BOOT_HTML,
            vec![
                "Kavery",
                "N1KURA LAB",
                "kv-booted",
                "location.replace(\"/dash\")",
                "kv-chain-loaded-at",
                "1.5.14.6",
            ],
        ),
    ] {
        for m in markers {
            assert!(html.contains(m), "страница не содержит «{m}»");
        }
    }
    // v1.5.14.3: сплэш больше НЕ вшит в дашборд (отдельная страница /boot)
    assert!(!kavery::api::DASH_HTML.contains("kv-load"),
        "в dash.html не должно остаться загрузочного оверлея kv-load");
}
