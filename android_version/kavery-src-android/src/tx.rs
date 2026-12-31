//! Транзакция: перевод средств, подписанный ECDSA.
//!
//! `id` = SHA-256 канонического payload (без подписи) — идентичность транзакции
//! не зависит от подписи. Nonce защищает от повторного воспроизведения.
//!
//! v1.4.0: появился вид `Message` — зашифрованное сообщение личного кабинета
//! (чат кошелька). Узел НЕ расшифровывает: он проверяет конверт, формулу
//! комиссии и подпись; расшифровка — только в кошельках сторон (ECDH).

use serde::{Deserialize, Serialize};

use crate::crypto::{recover_address, sha256_hex, KeyPair};
use crate::poa::ValidatorSet;
use crate::{now_ms, ChainError, ChainResult};

/// Тип транзакции. `Transfer` — обычный перевод (как раньше); `Gov` —
/// governance-транзакция «сменить состав валидаторов», подписанная
/// не менее чем 2/3 ДЕЙСТВУЮЩИХ валидаторов; `Message` — зашифрованное
/// сообщение чата (v1.4.0): amount = 0, комиссия по формуле от размера текста;
/// `Profile` — регистрация/обновление профиля-ника (v1.5.11): amount = 0,
/// от = к = владелец, обычная подпись, комиссия не ниже min_fee_nit.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum TxKind {
    #[default]
    Transfer,
    Gov,
    Message,
    Profile,
}

/// ПРАВИЛА ЧАТА (v1.4.0) — константы протокола, не настройки.
///
/// Сообщение — транзакция с зашифрованным текстом в `data`. Формат конверта
/// (последовательно, затем весь hex в `data`):
/// ```text
/// 1 байт  — версия конверта (сейчас 1)
/// 65 байт — несжатый SEC1 публичный ключ ОТПРАВИТЕЛЯ (0x04 ‖ x ‖ y)
/// 12 байт — nonce AES-256-GCM
/// N байт  — шифротекст + 16-байтный тег GCM
/// ```
/// Ключ AES обе стороны выводят из ECDH(мой приватный, его публичный):
/// SHA-256(x ‖ y) — одинаков у отправителя и получателя, узлу неизвестен.
/// Узел знает только РАЗМЕР открытого текста: N = len(data) - OVERHEAD.
/// Комиссия привязана к размеру — спам длинными сообщениями стоит дороже.
pub mod chat {
    /// Версия формата конверта.
    pub const ENVELOPE_VERSION: u8 = 1;
    /// База комиссии за отправку сообщения (нит): 0.01 KERY.
    pub const BASE_FEE_NIT: u64 = 10_000;
    /// Комиссия за каждый байт открытого текста (нит): 0.000005 KERY/байт.
    /// Кириллица в UTF-8 занимает 2 байта/символ → 0.00001 KERY за символ.
    pub const FEE_PER_BYTE_NIT: u64 = 5;
    /// Потолок открытого текста (байт): 500 кириллических символов.
    pub const MAX_TEXT_BYTES: usize = 1000;
    /// Постоянная часть конверта: версия(1) + pubkey(65) + nonce GCM(12) + тег GCM(16).
    pub const ENVELOPE_OVERHEAD: usize = 94;
    /// Антиспам: не более СТОЛЬКИХ сообщений от одного адреса в одном блоке.
    pub const MAX_PER_BLOCK_PER_ADDR: usize = 10;

    /// Минимальная комиссия сообщения из размера открытого текста (байт).
    pub fn required_fee(text_bytes: usize) -> u64 {
        BASE_FEE_NIT + FEE_PER_BYTE_NIT * text_bytes as u64
    }

    /// Разобрать hex-конверт сообщения без расшифровки (v1.5.10: потолок
    /// текста — из активных gov-параметров, а не из константы).
    /// Возвращает (версия, pubkey отправителя hex, байты открытого текста).
    pub fn parse_envelope_with(
        data_hex: &str,
        max_text_bytes: usize,
    ) -> Result<(u8, String, usize), String> {
        let raw = hex::decode(data_hex.trim())
            .map_err(|_| "конверт сообщения не hex".to_string())?;
        if raw.len() < ENVELOPE_OVERHEAD + 1 {
            return Err(format!(
                "конверт слишком короткий: {} байт, минимум {}",
                raw.len(),
                ENVELOPE_OVERHEAD + 1
            ));
        }
        let version = raw[0];
        if version != ENVELOPE_VERSION {
            return Err(format!(
                "неизвестная версия конверта сообщения: {version}"
            ));
        }
        let text_bytes = raw.len() - ENVELOPE_OVERHEAD;
        if text_bytes > max_text_bytes {
            return Err(format!(
                "текст сообщения слишком длинный: {text_bytes} байт (потолок {max_text_bytes})"
            ));
        }
        Ok((version, hex::encode(&raw[1..66]), text_bytes))
    }

    /// Разобрать конверт с потолком из констант протокола (до gov-параметров).
    pub fn parse_envelope(data_hex: &str) -> Result<(u8, String, usize), String> {
        parse_envelope_with(data_hex, MAX_TEXT_BYTES)
    }
}

/// ПАРАМЕТРЫ КОМИССИЙ (v1.5.10) — gov-регулируемая таблица правил.
///
/// Прежние константы чата (см. [`chat`]) стали НАЧАЛЬНЫМИ значениями
/// параметров: действующий состав валидаторов подписывает gov-транзакцию
/// с новым набором (порог тот же 2/3), параметры вступают в силу
/// со СЛЕДУЮЩЕГО блока после скрепления (поле [`GovParams::effective_height`]).
/// Для переводов добавляется процентная комиссия в базисных пунктах
/// с минимальным порогом — раньше у переводов минимальной комиссии не было.
///
/// Параметры живут РЯДОМ с составом валидаторов ВНЕ state_root: формат
/// заголовков блоков, чекпоинтов и zk-схема эпохи не меняются ни на байт.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GovParams {
    /// База комиссии сообщения (нит): 0.01 KERY по умолчанию.
    pub base_fee_nit: u64,
    /// Комиссия за каждый байт открытого текста (нит).
    pub fee_per_byte_nit: u64,
    /// Потолок открытого текста (байт).
    pub max_text_bytes: usize,
    /// Антиспам: максимум сообщений одного адреса в одном блоке.
    pub max_per_block_per_addr: usize,
    /// Процентная комиссия переводов, базисные пункты (1 bp = 0,01 %):
    /// 100 bp = 1 % от суммы перевода. Потолок — 500 bp (5 %).
    pub fee_pct_bp: u64,
    /// Минимальная комиссия перевода (нит): действует наравне с процентной —
    /// узел берёт максимум из двух.
    pub min_fee_nit: u64,
    /// Высота, С КОТОРОЙ параметры действуют: строго в будущем относительно
    /// блока с gov-транзакцией (gov скрепляется в блок N — параметры активны
    /// с N+1, то есть effective_height ≥ N+1).
    pub effective_height: u64,
}

/// Потолки при приёме gov-параметров: ловят опечатки и «голосование за
/// невозможное» — параметры выше потолка не пройдут валидацию ни на одном узле.
pub const FEE_PCT_BP_MAX: u64 = 500;
pub const MAX_TEXT_BYTES_CAP: usize = 100_000;
pub const MAX_PER_BLOCK_CAP: usize = 10_000;
/// 1000 KERY — потолок базы/минимальной комиссии перевода.
pub const FEE_NIT_CAP: u64 = 1_000_000_000;
/// 1 KERY за байт — потолок платы за байт.
pub const FEE_PER_BYTE_CAP: u64 = 1_000_000;

impl Default for GovParams {
    /// Дефолт = прежние константы протокола ([`chat`]): сети до 1.5.10 и
    /// цепи без gov-голосования за параметры работают по правилам 1.5.9.
    fn default() -> Self {
        Self {
            base_fee_nit: chat::BASE_FEE_NIT,
            fee_per_byte_nit: chat::FEE_PER_BYTE_NIT,
            max_text_bytes: chat::MAX_TEXT_BYTES,
            max_per_block_per_addr: chat::MAX_PER_BLOCK_PER_ADDR,
            fee_pct_bp: 0,
            min_fee_nit: 0,
            effective_height: 0,
        }
    }
}

impl GovParams {
    /// Базовые диапазоны (без привязки к высоте). Зовётся при структурной
    /// проверке gov-транзакции (подписант обязан подписывать валидное) и при
    /// применении блока в цепочке.
    pub fn validate_basic(&self) -> ChainResult<()> {
        if self.fee_pct_bp > FEE_PCT_BP_MAX {
            return Err(ChainError::invalid(format!(
                "fee_pct_bp {} выше потолка {FEE_PCT_BP_MAX} (5 %)",
                self.fee_pct_bp
            )));
        }
        if self.max_text_bytes == 0 || self.max_text_bytes > MAX_TEXT_BYTES_CAP {
            return Err(ChainError::invalid(format!(
                "max_text_bytes {} вне диапазона 1..={MAX_TEXT_BYTES_CAP}",
                self.max_text_bytes
            )));
        }
        if self.max_per_block_per_addr == 0 || self.max_per_block_per_addr > MAX_PER_BLOCK_CAP {
            return Err(ChainError::invalid(format!(
                "max_per_block_per_addr {} вне диапазона 1..={MAX_PER_BLOCK_CAP}",
                self.max_per_block_per_addr
            )));
        }
        if self.base_fee_nit > FEE_NIT_CAP {
            return Err(ChainError::invalid(format!(
                "base_fee_nit {} выше потолка {FEE_NIT_CAP}",
                self.base_fee_nit
            )));
        }
        if self.fee_per_byte_nit > FEE_PER_BYTE_CAP {
            return Err(ChainError::invalid(format!(
                "fee_per_byte_nit {} выше потолка {FEE_PER_BYTE_CAP}",
                self.fee_per_byte_nit
            )));
        }
        if self.min_fee_nit > FEE_NIT_CAP {
            return Err(ChainError::invalid(format!(
                "min_fee_nit {} выше потолка {FEE_NIT_CAP}",
                self.min_fee_nit
            )));
        }
        Ok(())
    }

    /// Полная проверка gov-параметров на высоте применения блока `current_height`:
    /// базовые диапазоны + вступление строго в будущем (см. шапку структуры).
    pub fn validate_for_height(&self, current_height: u64) -> ChainResult<()> {
        self.validate_basic()?;
        if self.effective_height <= current_height {
            return Err(ChainError::invalid(format!(
                "effective_height {} не в будущем:gov скрепляется в блок {current_height}, \
                 параметры обязаны действовать с более поздней высоты",
                self.effective_height
            )));
        }
        Ok(())
    }

    /// Минимальная комиссия СООБЩЕНИЯ по параметрам (нит).
    pub fn message_fee(&self, text_bytes: usize) -> u64 {
        self.base_fee_nit
            .saturating_add(self.fee_per_byte_nit.saturating_mul(text_bytes as u64))
    }

    /// Минимальная комиссия ПЕРЕВОДА по параметрам: максимум из минимального
    /// порога и процентной части (amount × fee_pct_bp / 10 000, с округлением
    /// вниз — комиссия не может требоваться «с потолка»). При дефолтных
    /// параметрах (0 bp, 0 порог) минимальной комиссии нет — как в 1.5.9.
    pub fn transfer_min_fee(&self, amount: u64) -> u64 {
        let pct = amount.saturating_mul(self.fee_pct_bp) / 10_000;
        pct.max(self.min_fee_nit)
    }

    /// Минимальная комиссия ПРОФИЛЯ (v1.5.11): плоская — min_fee_nit.
    /// У профиля нет суммы, процентная комиссия не применяется.
    pub fn profile_min_fee(&self) -> u64 {
        self.min_fee_nit
    }
}

/// ПРОФИЛИ-НИКИ (v1.5.11) — правила имён. Реестр живёт РЯДОМ с валидаторами
/// и параметрами ВНЕ state_root (zk-схема эпохи не тронута): Nick — не баланс,
/// в дерево переходов он не входит. Правило принадлежности — «кто первый
/// записал ник, того и имя»; повторная Profile-транзакция того же владельца
/// обновляет ник/статус (старый ник освобождается, новый обязан быть свободен).
pub mod profile {
    /// Минимальная и максимальная длина ника (в байтах UTF-8).
    pub const NICK_MIN: usize = 1;
    pub const NICK_MAX: usize = 32;
    /// Потолок статуса (bio) в байтах UTF-8.
    pub const STATUS_MAX_BYTES: usize = 200;
    /// Резервный получатель профиля: zk-схема эпохи доказывает ПАРЫ
    /// (отправитель ≠ получатель, см. zk/driver.rs) — самадресная
    /// транзакция не доказуема. Профиль уходит на нулевой слот с
    /// amount = 0 (ничего не переводит), комиссию получает пропозер
    /// блока, как у любой транзакции. Адрес канонический (0x + 40 нулей).
    pub const RECIPIENT: &str = "0x0000000000000000000000000000000000000000";

    /// Ник валиден: 1..=32 байта, только [a-z0-9_-] (строчные — канон:
    /// кошелёк приводит ввод к нижнему регистру, «Alice» и «alice» — одно имя).
    pub fn valid_nick(nick: &str) -> bool {
        let b = nick.as_bytes();
        (NICK_MIN..=NICK_MAX).contains(&b.len())
            && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
    }

    /// Статус валиден: непустой текст до STATUS_MAX_BYTES байт UTF-8.
    /// Пустой статус допустим (поле необязательное по смыслу) — но сам
    /// payload без ника не имеет смысла, ник проверяется отдельно.
    pub fn valid_status(status: &str) -> bool {
        status.len() <= STATUS_MAX_BYTES
    }
}

/// Payload профиль-транзакции (v1.5.11): ник и статус владельца.
/// Канон: ник и статус хранятся КАК ЕСТЬ (валидация ограничивает алфавит),
/// поэтому payload/подписи совпадают у всех узлов без дополнительной
/// нормализации.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProfilePayload {
    /// Ник владельца ([a-z0-9_-], 1..=32 байта — см. [`profile::valid_nick`]).
    pub nick: String,
    /// Статус (bio), ≤ 200 байт UTF-8; пустая строка допустима.
    #[serde(default)]
    pub status: String,
}

/// Что сделать с набором валидаторов: кого добавить и кого убрать.
/// Списки канонизируются (сортировка + нормализация адресов) до подписания,
/// поэтому все валидаторы подписывают ОДИН И ТОТ ЖЕ payload.
/// v1.5.10: тем же payload'ом — и НОВЫЕ ПАРАМЕТРЫ КОМИССИЙ (см. [`GovParams`]).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct GovPayload {
    #[serde(default)]
    pub add: Vec<String>,
    #[serde(default)]
    pub remove: Vec<String>,
    /// Изменение параметров комиссий (None — голосование только за состав).
    /// Поле в конце и не пишется в JSON при None: payload (и id) старых
    /// gov-транзакций не меняется ни на байт.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<GovParams>,
}

/// Одна подпись под governance-транзакцией: кто подписал и чем.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GovSig {
    pub addr: String,
    pub sig: String,
}

/// Не писать поле kind в JSON, если оно стандартное (Transfer):
/// старые цепочки и старые транзакции читаются БЕЗ изменений.
fn is_default_kind(k: &TxKind) -> bool {
    *k == TxKind::Transfer
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Transaction {
    /// SHA-256 payload'а (заполняется при подписании / проверке).
    pub id: String,
    /// Адрес отправителя "0x…" (для Gov — пустая строка, подписи в gov_sigs).
    pub from: String,
    /// Адрес получателя "0x…" (для Gov — пустая строка).
    pub to: String,
    /// Сумма перевода.
    pub amount: u64,
    /// Комиссия валидатору за включение в блок.
    pub fee: u64,
    /// Счётчик операций отправителя (защита от replay).
    pub nonce: u64,
    /// Время создания (мс).
    pub timestamp: u64,
    /// ECDSA-подпись payload'а (hex) — пустая до подписания.
    pub signature: String,
    /// Тип транзакции (Transfer по умолчанию; поле не пишется в JSON для Transfer).
    #[serde(default, skip_serializing_if = "is_default_kind")]
    pub kind: TxKind,
    /// Для Gov: кого добавить/убрать из валидаторов.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gov: Option<GovPayload>,
    /// Для Gov: подписи действующих валидаторов под payload'ом.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gov_sigs: Vec<GovSig>,
    /// Для Message: hex-конверт зашифрованного сообщения (см. [`chat`]).
    /// Поле в КОНЦЕ payload и не пишется в JSON для остальных видов —
    /// payload (и id) старых транзакций не меняется ни на байт.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    /// Для Profile: ник и статус (v1.5.11). Поле В САМОМ КОНЦЕ payload —
    /// payload (и id) старых транзакций не меняется ни на байт.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<ProfilePayload>,
}

impl Transaction {
    #[allow(clippy::too_many_arguments)]
    pub fn new(from: String, to: String, amount: u64, fee: u64, nonce: u64) -> Self {
        let mut tx = Self {
            id: String::new(),
            from,
            to,
            amount,
            fee,
            nonce,
            timestamp: now_ms(),
            signature: String::new(),
            kind: TxKind::Transfer,
            gov: None,
            gov_sigs: Vec::new(),
            data: None,
            profile: None,
        };
        tx.id = tx.hash();
        tx
    }

    /// Профиль-транзакция (v1.5.11): регистрация/обновление ника и статуса.
    /// from — владелец (заполняется при подписи), to — резервный слот
    /// [`profile::RECIPIENT`] (zk-схема доказывает пары), amount = 0,
    /// комиссия не ниже min_fee_nit — проверяется по живым параметрам.
    pub fn profile_new(nick: String, status: String, fee: u64, nonce: u64) -> Self {
        let mut tx = Self {
            id: String::new(),
            from: String::new(),
            to: profile::RECIPIENT.to_string(),
            amount: 0,
            fee,
            nonce,
            timestamp: now_ms(),
            signature: String::new(),
            kind: TxKind::Profile,
            gov: None,
            gov_sigs: Vec::new(),
            data: None,
            profile: Some(ProfilePayload { nick, status }),
        };
        tx.id = tx.hash();
        tx
    }

    /// Транзакция-сообщение чата: amount = 0, комиссия НЕ ниже формулы
    /// от размера текста (проверяется в verify_message). `data` — готовый
    /// hex-конверт (собирает кошелёк: ECDH + AES-256-GCM в браузере).
    pub fn message_new(to: String, fee: u64, nonce: u64, data: String) -> Self {
        let mut tx = Self {
            id: String::new(),
            from: String::new(),
            to,
            amount: 0,
            fee,
            nonce,
            timestamp: now_ms(),
            signature: String::new(),
            kind: TxKind::Message,
            gov: None,
            gov_sigs: Vec::new(),
            data: Some(data),
            profile: None,
        };
        tx.id = tx.hash();
        tx
    }

    /// Governance-транзакция «сменить состав валидаторов».
    /// `add`/`remove` канонизируются сразу: у всех валидаторов payload одинаковый.
    pub fn gov_new(mut payload: GovPayload) -> Self {
        payload.add.sort();
        payload.add.dedup();
        payload.remove.sort();
        payload.remove.dedup();
        let mut tx = Self {
            id: String::new(),
            from: String::new(),
            to: String::new(),
            amount: 0,
            fee: 0,
            nonce: 0,
            // ВРЕМЯ ФИКСИРОВАНО НУЛЁМ: payload gov-транзакции обязан быть
            // байт-в-байт одинаковым у всех валидаторов, которые её подписывают
            // (иначе подписи не сойдутся). Время здесь не несёт смысла —
            // момент вступления в силу определяет блок.
            timestamp: 0,
            signature: String::new(),
            kind: TxKind::Gov,
            gov: Some(payload),
            gov_sigs: Vec::new(),
            data: None,
            profile: None,
        };
        tx.id = tx.hash();
        tx
    }

    /// Добавить подпись текущего валидатора под governance-транзакцией.
    pub fn gov_sign_with(&mut self, kp: &KeyPair) {
        self.gov_sigs.push(GovSig {
            addr: kp.address(),
            sig: kp.sign(self.payload().as_bytes()),
        });
        self.id = self.hash();
    }

    /// Канонический payload: сериализация полей без id/signature.
    /// serde сериализует поля в порядке объявления — детерминированно на всех узлах.
    /// Для обычного перевода payload совпадает со старым форматом байт-в-байт.
    pub fn payload(&self) -> String {
        serde_json::to_string(&TxPayload {
            from: &self.from,
            to: &self.to,
            amount: self.amount,
            fee: self.fee,
            nonce: self.nonce,
            timestamp: self.timestamp,
            kind: self.kind,
            gov: self.gov.clone(),
            data: self.data.clone(),
            profile: self.profile.clone(),
        })
        .expect("сериализация payload не может упасть")
    }

    /// Хэш транзакции (= id).
    pub fn hash(&self) -> String {
        sha256_hex(self.payload().as_bytes())
    }

    /// Подписать своим ключом (адрес отправителя берётся из ключа).
    pub fn sign_with(&mut self, kp: &KeyPair) {
        self.from = kp.address();
        self.signature = kp.sign(self.payload().as_bytes());
        self.id = self.hash();
    }

    /// Полная проверка ПЕРЕВОДА: подпись восстановлена → from; id совпадает
    /// с payload; адрес получателя — канонический (0x + 40 hex). Проверка
    /// в одном месте — чтобы мусорные адреса не создавали «фантомные»
    /// аккаунты ни через API, ни через P2P-блоки.
    /// v1.5.10: `verify()` — проверка по дефолтным (legacy) параметрам;
    /// живые правила комиссий узла — через [`Transaction::verify_with`].
    pub fn verify(&self) -> ChainResult<()> {
        self.verify_with(&GovParams::default())
    }

    /// То же, но по АКТИВНЫМ параметрам комиссий: минимальная комиссия
    /// сообщения и перевода (процент + порог) берётся из `params`.
    /// v1.5.11: профиль — комиссия не ниже min_fee_nit.
    pub fn verify_with(&self, params: &GovParams) -> ChainResult<()> {
        if self.kind == TxKind::Gov {
            return self.verify_gov_structure();
        }
        if self.kind == TxKind::Message {
            return self.verify_message_with(params);
        }
        if self.kind == TxKind::Profile {
            return self.verify_profile_with(params);
        }
        if self.signature.is_empty() {
            return Err(ChainError::invalid("транзакция не подписана"));
        }
        crate::poa::parse_address(&self.to)?;
        let recovered = recover_address(self.payload().as_bytes(), &self.signature)?;
        if recovered != self.from {
            return Err(ChainError::invalid(format!(
                "подпись не соответствует отправителю: {recovered} != {}",
                self.from
            )));
        }
        let expected = self.hash();
        if self.id != expected {
            return Err(ChainError::invalid(format!(
                "id не совпадает с payload: {} != {expected}",
                self.id
            )));
        }
        // v1.5.10: минимальная комиссия перевода (порог + процент).
        let min_fee = params.transfer_min_fee(self.amount);
        if self.fee < min_fee {
            return Err(ChainError::invalid(format!(
                "комиссия ниже минимума переводов: нужно ≥ {min_fee} нит \
                 (порог {} + {} bp от суммы {}), подано {}",
                params.min_fee_nit, params.fee_pct_bp, self.amount, self.fee
            )));
        }
        Ok(())
    }

    /// Структурная проверка gov-транзакции (без привязки к набору валидаторов):
    /// есть что менять, id совпадает с payload, каждая подпись валидна и
    /// восстанавливается в свой адрес, адреса в подписях не дублируются.
    /// Порог 2/3 и принадлежность подписантов набору проверяет цепочка
    /// (см. `verify_gov_against`) — на момент применения блока.
    pub fn verify_gov_structure(&self) -> ChainResult<()> {
        let Some(gov) = &self.gov else {
            return Err(ChainError::invalid("gov-транзакция без payload"));
        };
        if gov.add.is_empty() && gov.remove.is_empty() && gov.params.is_none() {
            return Err(ChainError::invalid(
                "gov-транзакция пуста: нет ни добавлений, ни удалений, ни параметров",
            ));
        }
        // v1.5.10: подписант обязан подписывать параметры в допустимых
        // диапазонах (проверка высоты — при применении блока, см. chain.rs).
        if let Some(p) = &gov.params {
            p.validate_basic()?;
        }
        let expected = self.hash();
        if self.id != expected {
            return Err(ChainError::invalid(format!(
                "id не совпадает с payload: {} != {expected}",
                self.id
            )));
        }
        if self.gov_sigs.is_empty() {
            return Err(ChainError::invalid("gov-транзакция не подписана"));
        }
        let mut seen = std::collections::HashSet::new();
        for s in &self.gov_sigs {
            if !seen.insert(s.addr.clone()) {
                return Err(ChainError::invalid(format!(
                    "дубликат подписи от {}",
                    s.addr
                )));
            }
            let recovered = recover_address(self.payload().as_bytes(), &s.sig)?;
            if recovered != s.addr {
                return Err(ChainError::invalid(format!(
                    "gov-подпись не соответствует адресу: {recovered} != {}",
                    s.addr
                )));
            }
        }
        Ok(())
    }

    /// Полная проверка gov-транзакции против ДЕЙСТВУЮЩЕГО набора валидаторов:
    /// не менее 2/3 валидаторов подписали, адреса корректны, состав не пустой,
    /// состав не пустой. Потолка числа валидаторов нет — добавлять и убирать
    /// можно без ограничений. Возвращает НОВЫЙ набор валидаторов.
    pub fn verify_gov_against(&self, current: &ValidatorSet) -> ChainResult<ValidatorSet> {
        self.verify_gov_structure()?;
        let gov = self.gov.as_ref().expect("payload проверен");
        let n = current.len();
        let needed = (2 * n + 2) / 3; // ceil(2n/3)
        let mut confirmed = 0usize;
        for s in &self.gov_sigs {
            if current.contains(&s.addr) {
                confirmed += 1;
            }
        }
        if confirmed < needed {
            return Err(ChainError::invalid(format!(
                "недостаточно подписей валидаторов: {} из нужных {needed} (2/3 от {n})",
                confirmed
            )));
        }
        let mut keep: Vec<String> = current
            .list()
            .iter()
            .filter(|a| !gov.remove.contains(a))
            .cloned()
            .collect();
        keep.extend(gov.add.iter().cloned());
        let next = ValidatorSet::validated(keep)?;
        if next.is_empty() {
            return Err(ChainError::invalid(
                "состав валидаторов не может стать пустым",
            ));
        }
        Ok(next)
    }

    /// Полная проверка СООБЩЕНИЯ чата (v1.5.10 — по активным параметрам;
    /// дефолтная константная проверка — [`Transaction::verify_message`]).
    pub fn verify_message_with(&self, params: &GovParams) -> ChainResult<()> {
        if self.signature.is_empty() {
            return Err(ChainError::invalid("сообщение не подписано"));
        }
        if self.amount != 0 {
            return Err(ChainError::invalid(
                "сообщение не переводит средства: amount должен быть 0",
            ));
        }
        if self.from == self.to {
            return Err(ChainError::invalid(
                "сообщение самому себе недопустимо (не доказывается zk-схемой эпохи)",
            ));
        }
        let data = self
            .data
            .as_deref()
            .ok_or_else(|| ChainError::invalid("сообщение без конверта (data пуст)"))?;
        let (_, env_pubkey_hex, text_bytes) =
            chat::parse_envelope_with(data, params.max_text_bytes)
                .map_err(ChainError::invalid)?;
        let env_addr = crate::crypto::address_from_pubkey_hex(&env_pubkey_hex)
            .map_err(|e| ChainError::Crypto(e.to_string()))?;
        if env_addr != self.from {
            return Err(ChainError::invalid(
                "публичный ключ в конверте не принадлежит отправителю",
            ));
        }
        let required = params.message_fee(text_bytes);
        if self.fee < required {
            return Err(ChainError::invalid(format!(
                "комиссия ниже формулы чата: нужно ≥ {required} нит за {text_bytes} байт текста, подано {}",
                self.fee
            )));
        }
        crate::poa::parse_address(&self.to)?;
        let recovered = recover_address(self.payload().as_bytes(), &self.signature)?;
        if recovered != self.from {
            return Err(ChainError::invalid(format!(
                "подпись не соответствует отправителю: {recovered} != {}",
                self.from
            )));
        }
        let expected = self.hash();
        if self.id != expected {
            return Err(ChainError::invalid(format!(
                "id не совпадает с payload: {} != {expected}",
                self.id
            )));
        }
        Ok(())
    }

    /// Проверка сообщения по константам протокола (до gov-параметров) —
    /// осталась для старых вызовов и тестов формулы.
    pub fn verify_message(&self) -> ChainResult<()> {
        self.verify_message_with(&GovParams::default())
    }

    /// Полная проверка ПРОФИЛЯ (v1.5.11): payload есть и валиден (ник, статус),
    /// получатель — резервный слот (zk-схема доказывает пары: отправитель ≠
    /// получатель), amount = 0, комиссия не ниже min_fee_nit активных
    /// параметров, подпись восстанавливается во владельца. ПРИНАДЛЕЖНОСТЬ
    /// НИКА (кто первый записал) — уровень цепочки: проверяется против
    /// реестра профилей при приёме в mempool и в блоке.
    pub fn verify_profile_with(&self, params: &GovParams) -> ChainResult<()> {
        let p = self.profile.as_ref().ok_or_else(|| {
            ChainError::invalid("профиль-транзакция без payload")
        })?;
        if self.amount != 0 {
            return Err(ChainError::invalid(
                "профиль не переводит средства: amount должен быть 0",
            ));
        }
        if self.to != profile::RECIPIENT {
            return Err(ChainError::invalid(format!(
                "получатель профиля — резервный слот {} (zk-схема доказывает пары)",
                profile::RECIPIENT
            )));
        }
        if !profile::valid_nick(&p.nick) {
            return Err(ChainError::invalid(format!(
                "ник «{}» не подходит: 1..={} символов [a-z0-9_-]",
                p.nick,
                profile::NICK_MAX
            )));
        }
        if !profile::valid_status(&p.status) {
            return Err(ChainError::invalid(format!(
                "статус слишком длинный: {} байт (потолок {})",
                p.status.len(),
                profile::STATUS_MAX_BYTES
            )));
        }
        let min_fee = params.profile_min_fee();
        if self.fee < min_fee {
            return Err(ChainError::invalid(format!(
                "комиссия ниже минимума профилей: нужно ≥ {min_fee} нит, подано {}",
                self.fee
            )));
        }
        if self.signature.is_empty() {
            return Err(ChainError::invalid("профиль не подписан"));
        }
        let recovered = recover_address(self.payload().as_bytes(), &self.signature)?;
        if recovered != self.from {
            return Err(ChainError::invalid(format!(
                "подпись не соответствует отправителю: {recovered} != {}",
                self.from
            )));
        }
        let expected = self.hash();
        if self.id != expected {
            return Err(ChainError::invalid(format!(
                "id не совпадает с payload: {} != {expected}",
                self.id
            )));
        }
        Ok(())
    }

    /// Это governance-транзакция?
    pub fn is_gov(&self) -> bool {
        self.kind == TxKind::Gov
    }

    /// Это сообщение чата?
    pub fn is_message(&self) -> bool {
        self.kind == TxKind::Message
    }

    /// Это профиль-транзакция (v1.5.11)?
    pub fn is_profile(&self) -> bool {
        self.kind == TxKind::Profile
    }

    /// v1.5.10: параметры комиссий из gov-payload (None — голосование за состав).
    pub fn gov_params(&self) -> Option<&GovParams> {
        self.gov.as_ref().and_then(|g| g.params.as_ref())
    }
}

/// Канонический payload — кортеж ссылок, чтобы не клонировать поля.
/// kind/gov добавлены в КОНЕЦ и пропускаются для стандартных переводов:
/// payload (и id) старых транзакций не меняется ни на байт.
#[derive(Serialize)]
struct TxPayload<'a> {
    from: &'a str,
    to: &'a str,
    amount: u64,
    fee: u64,
    nonce: u64,
    timestamp: u64,
    #[serde(skip_serializing_if = "is_default_kind")]
    kind: TxKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    gov: Option<GovPayload>,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<ProfilePayload>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::verify_signature;

    /// Валидный тестовый получатель (0x + 40 hex).
    const RECV: &str = "0xabababababababababababababababababababab";

    /// Собрать структурно корректный конверт сообщения (узел не расшифровывает:
    /// шифротекст в тестах — нулевые байты нужной длины).
    fn fake_envelope(kp: &KeyPair, text: &[u8]) -> String {
        let mut raw = vec![chat::ENVELOPE_VERSION];
        raw.extend_from_slice(&hex::decode(kp.public_hex()).unwrap());
        raw.extend_from_slice(&[0u8; 12]); // nonce GCM
        raw.extend_from_slice(&[0u8; 16]); // тег GCM
        raw.extend_from_slice(text);
        hex::encode(raw)
    }

    fn signed_message(kp: &KeyPair, to: &str, text: &[u8], fee: u64, nonce: u64) -> Transaction {
        let mut tx = Transaction::message_new(to.into(), fee, nonce, fake_envelope(kp, text));
        tx.sign_with(kp);
        tx
    }

    #[test]
    fn sign_and_verify() {
        let kp = KeyPair::random();
        let mut tx = Transaction::new(kp.address(), RECV.into(), 100, 1, 0);
        tx.sign_with(&kp);
        assert_eq!(tx.from, kp.address());
        tx.verify().unwrap();
        assert!(verify_signature(&kp.public_hex(), tx.payload().as_bytes(), &tx.signature).unwrap());
    }

    #[test]
    fn bad_receiver_rejected() {
        let kp = KeyPair::random();
        let mut tx = Transaction::new(kp.address(), "0xr".into(), 100, 1, 0);
        tx.sign_with(&kp);
        let err = tx.verify().unwrap_err();
        assert!(err.to_string().contains("некорректен"), "{err}");
    }

    #[test]
    fn tampered_payload_fails() {
        let kp = KeyPair::random();
        let mut tx = Transaction::new(kp.address(), RECV.into(), 100, 1, 0);
        tx.sign_with(&kp);
        tx.amount = 1_000;
        assert!(tx.verify().is_err());
    }

    #[test]
    fn wrong_id_fails() {
        let kp = KeyPair::random();
        let mut tx = Transaction::new(kp.address(), RECV.into(), 100, 1, 0);
        tx.sign_with(&kp);
        tx.id = "0xdeadbeef".into();
        assert!(tx.verify().is_err());
    }

    #[test]
    fn unsigned_fails() {
        let tx = Transaction::new("0x11".into(), "0x99".into(), 100, 1, 0);
        assert!(tx.verify().is_err());
    }

    #[test]
    fn payload_is_deterministic() {
        let tx = Transaction::new("0x11".into(), "0x99".into(), 100, 1, 0);
        assert_eq!(tx.payload(), tx.payload());
        assert_eq!(tx.hash(), tx.hash());
    }

    // ---------- сообщения чата (v1.4.0) ----------

    /// Payload старого перевода не изменился ни на байт: поле data не пишется,
    /// id исторических транзакций воспроизводится.
    #[test]
    fn transfer_payload_unchanged_by_message_kind() {
        let kp = KeyPair::random();
        let mut tx = Transaction::new(kp.address(), RECV.into(), 100, 1, 0);
        tx.sign_with(&kp);
        assert!(!tx.payload().contains("data"), "в payload перевода нет data");
        assert!(!tx.payload().contains("kind"), "в payload перевода нет kind");
    }

    #[test]
    fn message_sign_verify_roundtrip() {
        let kp = KeyPair::random();
        let text = "Привет, это чат Kavery!".as_bytes();
        let tx = signed_message(&kp, RECV, text, chat::required_fee(text.len()), 0);
        tx.verify().unwrap();
        assert!(tx.is_message());
        assert_eq!(tx.from, kp.address());
    }

    #[test]
    fn message_fee_below_formula_rejected() {
        let kp = KeyPair::random();
        let text = "abc".as_bytes(); // 3 байта → нужно 10_015 нит
        let tx = signed_message(&kp, RECV, text, 10_000, 0);
        let err = tx.verify().unwrap_err();
        assert!(err.to_string().contains("ниже формулы"), "{err}");
    }

    #[test]
    fn message_oversized_text_rejected() {
        let kp = KeyPair::random();
        let text = vec![0x61u8; chat::MAX_TEXT_BYTES + 1];
        let tx = signed_message(&kp, RECV, &text, chat::required_fee(text.len()), 0);
        let err = tx.verify().unwrap_err();
        assert!(err.to_string().contains("слишком длинный"), "{err}");
    }

    #[test]
    fn message_self_rejected() {
        let kp = KeyPair::random();
        let addr = kp.address();
        let text = b"note";
        let tx = signed_message(&kp, &addr, text, chat::required_fee(text.len()), 0);
        let err = tx.verify().unwrap_err();
        assert!(err.to_string().contains("самому себе"), "{err}");
    }

    #[test]
    fn message_foreign_pubkey_in_envelope_rejected() {
        let kp = KeyPair::random();
        let other = KeyPair::random();
        let text = b"abc";
        let mut tx = Transaction::message_new(RECV.into(), chat::required_fee(text.len()), 0, fake_envelope(&other, text));
        tx.sign_with(&kp);
        let err = tx.verify().unwrap_err();
        assert!(err.to_string().contains("не принадлежит отправителю"), "{err}");
    }

    #[test]
    fn message_tampered_envelope_fails() {
        let kp = KeyPair::random();
        let text = b"abc";
        let mut tx = signed_message(&kp, RECV, text, chat::required_fee(text.len()), 0);
        tx.data = Some(fake_envelope(&kp, b"xyz"));
        assert!(tx.verify().is_err(), "подмена конверта после подписи ловится по id");
    }

    #[test]
    fn message_amount_must_be_zero() {
        let kp = KeyPair::random();
        let text = b"abc";
        let mut tx = signed_message(&kp, RECV, text, chat::required_fee(text.len()), 0);
        tx.amount = 5;
        tx.id = tx.hash();
        let err = tx.verify().unwrap_err();
        assert!(err.to_string().contains("amount"), "{err}");
    }

    #[test]
    fn message_fee_formula_matches_spec() {
        // Спец: 0.01 KERY база + 0.00001 KERY за кириллический символ (2 байта)
        assert_eq!(chat::required_fee(0), 10_000, "база 0.01 KERY");
        assert_eq!(chat::required_fee(2), 10_010, "1 кириллический символ");
        assert_eq!(chat::required_fee(1000), 15_000, "потолок 500 кириллических символов = 0.015 KERY");
    }

    #[test]
    fn message_envelope_roundtrip() {
        let kp = KeyPair::random();
        let text = "привет".as_bytes();
        let env = fake_envelope(&kp, text);
        let (v, pk, tb) = chat::parse_envelope(&env).unwrap();
        assert_eq!(v, 1);
        assert_eq!(pk, kp.public_hex());
        assert_eq!(tb, text.len());
    }

    // ---------- gov-параметры комиссий (v1.5.10) ----------

    #[test]
    fn gov_params_default_matches_protocol_constants() {
        let p = GovParams::default();
        assert_eq!(p.base_fee_nit, chat::BASE_FEE_NIT);
        assert_eq!(p.fee_per_byte_nit, chat::FEE_PER_BYTE_NIT);
        assert_eq!(p.max_text_bytes, chat::MAX_TEXT_BYTES);
        assert_eq!(p.max_per_block_per_addr, chat::MAX_PER_BLOCK_PER_ADDR);
        assert_eq!(p.fee_pct_bp, 0, "процентной комиссии по умолчанию нет");
        assert_eq!(p.min_fee_nit, 0, "минимального порога переводов нет");
    }

    #[test]
    fn gov_params_ranges_rejected() {
        let mut p = GovParams::default();
        p.fee_pct_bp = 501;
        assert!(p.validate_basic().is_err(), "процент выше 500 bp отвергается");
        p.fee_pct_bp = 500;
        assert!(p.validate_basic().is_ok(), "ровно 500 bp (5 %) допустимо");
        p.max_text_bytes = 0;
        assert!(p.validate_basic().is_err());
        p.max_text_bytes = MAX_TEXT_BYTES_CAP + 1;
        assert!(p.validate_basic().is_err());
        p.max_per_block_per_addr = 0;
        assert!(p.validate_basic().is_err());
        p.min_fee_nit = FEE_NIT_CAP + 1;
        assert!(p.validate_basic().is_err());
    }

    #[test]
    fn gov_params_effective_height_must_be_future() {
        let mut p = GovParams::default();
        p.effective_height = 10;
        assert!(p.validate_for_height(9).is_ok(), "вступление с 10-го блока ок");
        assert!(p.validate_for_height(10).is_err(), "вступление В том же блоке — нет");
        assert!(p.validate_for_height(11).is_err(), "вступление в прошлом — нет");
    }

    #[test]
    fn transfer_min_fee_formula() {
        let mut p = GovParams::default();
        assert_eq!(p.transfer_min_fee(1_000_000), 0, "legacy-параметры: минимума нет");
        p.min_fee_nit = 7_000;
        assert_eq!(p.transfer_min_fee(5), 7_000, "порог работает без процента");
        p.min_fee_nit = 0;
        p.fee_pct_bp = 250; // 2.5 %
        assert_eq!(p.transfer_min_fee(1_000_000), 25_000, "2.5 % от 1 KERY");
        assert_eq!(p.transfer_min_fee(3), 0, "процент от копеек округляется вниз");
        p.min_fee_nit = 7_000;
        assert_eq!(p.transfer_min_fee(1_000_000), 25_000, "берётся МАКСИМУМ из двух");
    }

    #[test]
    fn transfer_below_min_fee_rejected() {
        let kp = KeyPair::random();
        let mut tx = Transaction::new(kp.address(), RECV.into(), 1_000_000, 1, 0);
        tx.sign_with(&kp);
        // по дефолтным параметрам комиссия 1 нит легальна
        tx.verify().unwrap();
        // узел поднял минимум: та же транзакция отвергается
        let mut p = GovParams::default();
        p.min_fee_nit = 1_000;
        assert!(tx.verify_with(&p).is_err());
        // и после ЛЮБОЙ правки payload отвергается (id пересчитан честно —
        // причина именно комиссия)
        let mut tx2 = Transaction::new(kp.address(), RECV.into(), 1_000_000, 1_000, 0);
        tx2.sign_with(&kp);
        tx2.verify_with(&p).unwrap();
    }

    #[test]
    fn message_fee_uses_active_params() {
        let kp = KeyPair::random();
        let text = b"abc";
        let mut p = GovParams::default();
        p.base_fee_nit = 20_000;
        let tx = signed_message(&kp, RECV, text, 10_015, 0); // хватало по константам
        assert!(tx.verify().is_ok(), "legacy-проверка проходит");
        assert!(tx.verify_with(&p).is_err(), "новая база выше — отвергается");
        let tx2 = signed_message(&kp, RECV, text, 20_015, 1);
        tx2.verify_with(&p).unwrap();
    }

    #[test]
    fn message_oversized_under_raised_cap_passes() {
        let kp = KeyPair::random();
        let text = vec![0x61u8; chat::MAX_TEXT_BYTES + 10];
        let mut p = GovParams::default();
        p.max_text_bytes = chat::MAX_TEXT_BYTES + 100;
        let tx = signed_message(&kp, RECV, &text, p.message_fee(text.len()), 0);
        assert!(tx.verify().is_err(), "по константе — слишком длинное");
        tx.verify_with(&p).unwrap();
    }

    /// Payload gov-транзакции с параметрами каноничен: одинаковые параметры →
    /// одинаковый payload у всех подписантов; старый gov-payload (без поля)
    /// сериализуется как раньше.
    #[test]
    fn gov_payload_params_deterministic() {
        let mut p = GovParams::default();
        p.fee_pct_bp = 100;
        p.effective_height = 42;
        let a = Transaction::gov_new(GovPayload { add: vec![], remove: vec![], params: Some(p.clone()) });
        let b = Transaction::gov_new(GovPayload { add: vec![], remove: vec![], params: Some(p) });
        assert_eq!(a.id, b.id, "параметры в payload каноничны");
        let old = Transaction::gov_new(GovPayload { add: vec![], remove: vec![], params: None });
        assert!(!old.payload().contains("params"), "старый payload без params");
        assert!(a.payload().contains("params"), "новый payload несёт params");
        // params-only gov структурно валидна (пустые списки больше не ошибка)
        a.verify_gov_structure().unwrap_err(); // нет подписей — но не «пустая»
    }

    #[test]
    fn params_only_gov_not_considered_empty() {
        let mut p = GovParams::default();
        p.fee_pct_bp = 10;
        p.effective_height = 100;
        let tx = Transaction::gov_new(GovPayload { add: vec![], remove: vec![], params: Some(p) });
        let err = tx.verify_gov_structure().unwrap_err();
        assert!(
            err.to_string().contains("не подписана"),
            "ошибка должна быть про подписи, не про пустоту: {err}"
        );
    }

    // ---------- профили-ники (v1.5.11) ----------

    /// Payload перевода/сообщения не изменился ни на байт: поле profile
    /// не пишется для старых видов, id исторических транзакций воспроизводится.
    #[test]
    fn transfer_payload_unchanged_by_profile_kind() {
        let kp = KeyPair::random();
        let mut tx = Transaction::new(kp.address(), RECV.into(), 100, 1, 0);
        tx.sign_with(&kp);
        assert!(!tx.payload().contains("profile"), "в payload перевода нет profile");
        let text = b"abc";
        let msg = signed_message(&kp, RECV, text, chat::required_fee(text.len()), 0);
        assert!(!msg.payload().contains("profile"), "в payload сообщения нет profile");
    }

    /// Payload профиля каноничен: одинаковый (nick, status) → одинаковый id
    /// на всех узлах; from — владелец, to — резервный слот; подпись
    /// восстанавливается.
    #[test]
    fn profile_sign_verify_roundtrip() {
        let kp = KeyPair::random();
        let a = Transaction::profile_new("alice".into(), "тест".into(), 1, 0);
        let mut a = a;
        a.sign_with(&kp);
        let mut b = Transaction::profile_new("alice".into(), "тест".into(), 1, 1);
        b.sign_with(&kp);
        // nonce входит в payload → id разные; сам payload детерминирован
        assert_ne!(a.id, b.id);
        let mut c = Transaction::profile_new("alice".into(), "тест".into(), 1, 0);
        // v1.5.11.1: payload содержит timestamp (мс) — два вызова profile_new
        // в разные миллисекунды дают разные id (штатно: replay закрыт nonce+RBF).
        // Детерминизм id проверяем выравниванием timestamp: тот же payload —
        // тот же id. (Старый тест был плавающим: проходил, лишь если оба вызова
        // попадали в одну миллисекунду.)
        c.timestamp = a.timestamp;
        c.sign_with(&kp);
        assert_eq!(a.id, c.id, "одинаковый payload — одинаковый id");
        assert_eq!(a.from, kp.address());
        assert_eq!(a.to, profile::RECIPIENT, "получатель — резервный слот");
        assert_ne!(a.from, a.to, "пара доказуема zk-схемой");
        a.verify().unwrap();
        assert!(a.is_profile());
        assert!(a.payload().contains("\"kind\":\"Profile\""));
        assert!(a.payload().contains("\"profile\":{\"nick\":\"alice\",\"status\":\"тест\"}"));
    }

    /// Отказы структуры профиля: чужой to, amount > 0, без payload,
    /// неподходящий ник, статус длиннее потолка.
    #[test]
    fn profile_structure_rejections() {
        let kp = KeyPair::random();
        let other = KeyPair::random();
        // to не резервный слот
        let mut tx = Transaction::profile_new("bob".into(), "".into(), 1, 0);
        tx.from = kp.address();
        tx.to = other.address();
        tx.sign_with(&kp);
        let err = tx.verify().unwrap_err();
        assert!(err.to_string().contains("резервный слот"), "{err}");
        // amount > 0
        let mut tx2 = Transaction::profile_new("bob".into(), "".into(), 1, 0);
        tx2.sign_with(&kp);
        tx2.amount = 5;
        tx2.id = tx2.hash();
        let err = tx2.verify().unwrap_err();
        assert!(err.to_string().contains("amount"), "{err}");
        // payload отсутствует (kind Profile, profile None) — мусор из сети
        let mut tx3 = Transaction::profile_new("bob".into(), "".into(), 1, 0);
        tx3.sign_with(&kp);
        tx3.profile = None;
        tx3.id = tx3.hash();
        let err = tx3.verify().unwrap_err();
        assert!(err.to_string().contains("без payload"), "{err}");
        // статус длиннее потолка
        let long201: String = "x".repeat(201);
        let mut tx4 = Transaction::profile_new("bob".into(), long201, 1, 0);
        tx4.sign_with(&kp);
        let err = tx4.verify().unwrap_err();
        assert!(err.to_string().contains("статус"), "{err}");
    }

    /// Алфавит ников: валидные и невалидные границы (таблицей).
    #[test]
    fn profile_nick_charset() {
        let valid = ["a", "z9", "nick_1", "a-b_c9", "x", "0x1", &"y".repeat(32)];
        for n in valid {
            assert!(profile::valid_nick(n), "«{n}» должен быть валиден");
        }
        let long33: String = "x".repeat(33);
        let invalid: Vec<&str> = vec!["", "A", "Alice", "ник", "a b", "a!", long33.as_str()];
        for n in invalid {
            assert!(!profile::valid_nick(n), "«{n}» должен быть невалиден");
        }
    }
}
