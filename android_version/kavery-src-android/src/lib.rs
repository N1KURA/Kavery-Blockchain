//! Kavery — by N1KURA LAB. Компактный прототип блокчейна на Proof of Authority.
//!
//! Модули:
//! - [`crypto`]    — ключи, подписи и адреса (secp256k1 / ECDSA)
//! - [`emission`]  — денежная политика (v1.3.24): единственная эмиссия —
//!   награда за скрепление блока по жёсткому графику (2.5 KERY, 12 халвингов,
//!   потолок 21 млн); произвольного минта (API/gov/конфиг) не существует
//! - [`journal`]   — журнальное хранение цепи (Фаза 2 плана TPS): снапшот + хвост .jrnl
//! - [`tx`]        — транзакции и их проверка
//! - [`merkle`]    — корень Merkle-дерева для набора транзакций
//! - [`block`]     — заголовок блока, блок, подпись валидатора
//! - [`state`]     — балансы и nonce'ы аккаунтов
//! - [`poa`]       — набор валидаторов и право скрепления блоков
//! - [`chain`]     — цепочка блоков, валидация, форк-чейн-выбор
//! - [`checkpoint`]— чекпоинты (шаг Б): подписанные 2/3 заявления о состоянии
//! - [`blockfile`] — красивое человекочитаемое представление блока (файл .kavery)
//! - [`node`]      — узел: mempool, скрепление блоков, файлы блоков .kavery
//! - [`p2p`]       — P2P-протокол синхронизации (newline-JSON поверх TCP),
//!                   быстрый синк по чекпоинтам (шаг Б)
//! - [`ui`]        — компактный вывод консоли: окно из 10 последних строк
//!                   при скреплении блоков
//! - [`api`]       — REST API (axum) и встроенный веб-обозреватель

pub mod api;
pub mod block;
pub mod checkpoint;
pub mod emission;
pub mod blockfile;
pub mod journal;
pub mod chain;
pub mod crypto;
pub mod errlog;
pub mod merkle;
pub mod node;
pub mod p2p;
pub mod poa;
pub mod state;
pub mod tx;
pub mod ui;
pub mod zk;

/// v1.5.0: супервизор панели запуска — аргументы узлов (логика батника),
/// кольцевые логи, HTTP-маршруты /admin/*. Кроссплатформенный (Linux-тесты).
pub mod sup;

/// v1.5.0: графический режим — окно tao + WebView2 (wry), иконка окна,
/// значок в трее, подключение консоли для CLI под windows_subsystem.
/// Только Windows: на Linux-тестах модуль не компилируется.
#[cfg(windows)]
pub mod gui;

/// Версия прототипа Kavery (печатается при запуске узла, в справке, отдаётся
/// в /api/stats и проверяется батником).
pub const VERSION: &str = "1.5.15.0";

/// Сервер сети по умолчанию (батник: SERVERIP; панель подключает к нему
/// дополнительные узлы, когда локальный n1 не запущен).
pub const SERVERIP: &str = "92.242.61.243";

/// МАРКЕР ПРАВИЛ ЦЕПИ (v1.4.0): пишется в сохранение цепи.
/// Правила БАЛАНСОВ не менялись с v3 (сообщение = комиссия+nonce, как у
/// перевода), вид Message аддитивен, поэтому:
/// - пустой маркер (цепи ≤1.3.22) — совместим, продолжается без сброса;
/// - "kavery-v3-poa-emission" (1.3.24/1.3.25) — совместим, продолжается без
///   сброса; после загрузки маркер поднимается до текущего (цепь уже не может
///   вернуться на старый узел: блоки с сообщениями тот не распарсит);
/// - "kavery-v2-fixed-supply" (промежуточная 1.3.23 без наград) —
///   НЕсовместим: загрузчик честно отказывает, цепь уходит в .bak.
pub const PROTOCOL: &str = "kavery-v4-poa-chat";

use std::fmt;

/// Единая ошибка прототипа: достаточно для чтения, легко расширять.
#[derive(Debug, Clone)]
pub enum ChainError {
    /// Некорректные данные (подпись, хэш, мерkle-корень, nonce и т.п.).
    Invalid(String),
    /// Ошибка криптографии.
    Crypto(String),
    /// Ошибка сети / ввода-вывода.
    Io(String),
}

impl ChainError {
    pub fn invalid(msg: impl Into<String>) -> Self {
        ChainError::Invalid(msg.into())
    }
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChainError::Invalid(m) => write!(f, "invalid: {m}"),
            ChainError::Crypto(m) => write!(f, "crypto: {m}"),
            ChainError::Io(m) => write!(f, "io: {m}"),
        }
    }
}

impl std::error::Error for ChainError {}

/// Удобно для мелких сетевых CLI-ошибок (строка → Io).
impl From<String> for ChainError {
    fn from(s: String) -> Self {
        ChainError::Io(s)
    }
}

pub type ChainResult<T> = Result<T, ChainError>;

/// Текущее время в миллисекундах (Unix epoch).
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock before 1970")
        .as_millis() as u64
}
