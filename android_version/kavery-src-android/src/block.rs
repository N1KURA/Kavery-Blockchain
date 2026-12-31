//! Блок: заголовок + транзакции + ECDSA-подпись валидатора (proposer).
//!
//! Хэш блока = SHA-256 канонического представления заголовка БЕЗ подписи,
//! поэтому цепочка хэшей стабильна. Подпись валидатора — над тем же payload:
//! адрес, восстановленный из подписи, обязан совпадать с proposer (PoA).
//!
//! ПОЛЕ `turn` («ход») — индекс очереди в круглосписке валидаторов. В канон
//! хэша НЕ входит: во-первых, чей ход — определяется набором валидаторов из
//! цепи (подписанным governance-транзакцией), во-вторых, старые сохранённые
//! цепочки продолжают загружаться без пересчёта хэшей. Ход даёт живучесть:
//! если валидатор своей очереди офлайн, следующий валидатор скрепляет блок
//! с ходом на 1+ больше — но не раньше, чем пройдут тайм-ауты (проверяется
//! по временам блоков, детерминированно на всех узлах).

use serde::{Deserialize, Serialize};

use crate::crypto::{recover_address, sha256_hex, KeyPair};
use crate::merkle::merkle_root;
use crate::tx::Transaction;
use crate::{now_ms, ChainError, ChainResult};

/// Время генезиса (фиксированное, мс) — для детерминированного genesis-хэша.
pub const GENESIS_TIMESTAMP: u64 = 1_700_000_000_000;

/// Единый тайм-аут пропуска (мс): блок с пропущенными ходами допустим, только
/// если после вершины прошло не меньше этого времени (один раз, НЕ умножается
/// на число пропусков — иначе при 5 офлайн из 8 каждый блок шёл бы минуту).
/// Детерминированный тайм-аут: любой узел проверяет его по временам блоков.
pub const SKIP_STEP_MS: u64 = 10_000;

/// v1.3.13 «уступка хода» (мс): пропуская ЧУЖОЙ ход, узел сначала ждёт
/// ВЛАДЕЛЬЦА хода (жив = свежая подпись в цепи или подписанный heartbeat),
/// и лишь спустя этот запас скрепляет сам. Страховка от «пингует, но не
/// скрепляет»: цепь не должна стоять дольше этого срока. Запас обязан
/// покрывать SKIP_STEP_MS + сетевую латентность: владелец за VPN (RTT ~1 с)
/// должен успеть и начать, и донести свой блок до того, как его перехитрят
/// (реальный кейс: валидатор за VPN против двух на сервере — лестница
/// приоритета 400 мс/ход была короче RTT, и половина его блоков осиротела).
pub const YIELD_GRACE_MS: u64 = 15_000;

/// Локальный «приоритет очереди» (мс за пропущенный ход, консенсус НЕ меняет):
/// чем ближе ход валидатора к вершине (меньше пропусков), тем раньше он
/// ПОПЫТАЕТСЯ скрепить после общего тайм-аута. Без этого узел, скрепивший
/// предыдущий блок, выигрывал бы все гонки пропусков: его секундный тик ровно
/// совпадает с общим дедлайном (это он поставил время вершины), и один
/// валидатор монополизировал скрепление, хотя соседи тоже онлайн. Шаг больше
/// тика автоскрепления (250 мс), поэтому порядок попыток детерминирован.
pub const SKIP_PRIORITY_STEP_MS: u64 = 400;

/// МИНИМАЛЬНЫЙ интервал между ПОСЛЕДОВАТЕЛЬНЫМИ блоками цепи (консенсусное
/// правило, проверяется при валидации на всех узлах). Без него два валидатора,
/// опрашивающих сеть с небольшой рассинхронизацией тиков, скрепляли блоки
/// «пачками» — два блока подряд с разницей в секунду, потом долгая пауза.
/// Локальный каденс узла (--seal-interval) не может быть реже этого правила:
/// эффективный интервал = max(seal-interval, MIN_BLOCK_GAP_MS).
pub const MIN_BLOCK_GAP_MS: u64 = 3_000;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockHeader {
    pub height: u64,
    pub prev_hash: String,
    pub timestamp: u64,
    /// Корень Merkle-дерева хэшей транзакций.
    pub tx_root: String,
    /// Адрес валидатора, скрепившего блок.
    pub proposer: String,
    /// ECDSA-подпись canonical-строки заголовка (hex).
    pub signature: String,
    /// Индекс хода в круговой очереди валидаторов (None → равен высоте,
    /// поле не пишется в JSON — старые блоки читаются как есть).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<u64>,
    /// Корень Merkle-дерева состояния ПОСЛЕ этого блока (шаг А zk-плана).
    /// В канон хэша НЕ входит (по образцу turn: сохранённые цепи грузятся
    /// без пересчёта хэшей). Вместо привязки к хэшу корень гарантируется
    /// иначе: КАЖДЫЙ узел пересчитывает его применением блока к состоянию
    /// и отклоняет блок с чужим корнем (validate_block_full). Поле не пишется
    /// в JSON, если отсутствует, — старые блоки и старые сохранения читаются.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_root: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
    /// SHA-256 canonical-строки заголовка.
    pub hash: String,
}

impl Block {
    /// Эффективный ход блока: явный turn или высота (для старых блоков).
    pub fn turn_of(&self) -> u64 {
        self.header.turn.unwrap_or(self.header.height)
    }

    /// Канонический payload заголовка (без подписи).
    /// ВАЖНО: без поля turn — хэши всех старых блоков остаются прежними.
    pub fn canonical(header: &BlockHeader) -> String {
        format!(
            "{}|{}|{}|{}|{}",
            header.height, header.prev_hash, header.timestamp, header.tx_root, header.proposer
        )
    }

    /// Хэш блока по заголовку.
    pub fn compute_hash(header: &BlockHeader) -> String {
        sha256_hex(Self::canonical(header).as_bytes())
    }

    /// Скрепить блок: подпись валидатора + итоговый хэш (ход = высота).
    /// Блок БЕЗ state_root — формат старых цепей; прод-путь скрепления
    /// (node.rs) использует seal_turn_root и всегда пишет корень.
    pub fn seal(
        height: u64,
        prev_hash: String,
        transactions: Vec<Transaction>,
        kp: &KeyPair,
    ) -> Self {
        Self::seal_turn(height, prev_hash, transactions, kp, height)
    }

    /// Скрепить блок с явным ходом `turn` (может превышать высоту — пропуск
    /// оффлайн-валидаторов, см. SKIP_STEP_MS).
    pub fn seal_turn(
        height: u64,
        prev_hash: String,
        transactions: Vec<Transaction>,
        kp: &KeyPair,
        turn: u64,
    ) -> Self {
        Self::seal_turn_root(height, prev_hash, transactions, kp, turn, None)
    }

    /// Прод-скрепление: блок несёт корень состояния после применения
    /// транзакций, комиссий и эмиссии (state::state_root). Прод-путь передаёт
    /// Some(корень); None — формат старых цепей (проверка корня пропускается).
    pub fn seal_turn_root(
        height: u64,
        prev_hash: String,
        transactions: Vec<Transaction>,
        kp: &KeyPair,
        turn: u64,
        state_root: Option<String>,
    ) -> Self {
        let header = BlockHeader {
            height,
            prev_hash,
            timestamp: now_ms(),
            tx_root: merkle_root(
                &transactions.iter().map(|t| t.id.clone()).collect::<Vec<_>>(),
            ),
            proposer: kp.address(),
            signature: String::new(),
            turn: Some(turn),
            state_root,
        };
        let signature = kp.sign(Self::canonical(&header).as_bytes());
        let hash = Self::compute_hash(&header);
        Self {
            header: BlockHeader { signature, ..header },
            transactions,
            hash,
        }
    }

    /// Genesis-блок: пустой, prev_hash = 0x00…00, без подписи.
    ///
    /// `descriptor` однозначно описывает конфигурацию сети: список валидаторов
    /// и распределение genesis-балансов. Он входит в хэш — chains с разными
    /// настройками имеют разные genesis-хэши и не могут смешиваться при синке.
    /// Блок без state_root — формат старых сохранений; прод-путь (Blockchain::new)
    /// использует genesis_with_state и пишет корень genesis-состояния.
    pub fn genesis(proposer: String, descriptor: String) -> Self {
        Self::genesis_with_state(proposer, descriptor, None)
    }

    /// Genesis с корнем начального состояния (известен из genesis-распределения
    /// и проверяем каждым узлом по нему же).
    pub fn genesis_with_state(proposer: String, descriptor: String, state_root: Option<String>) -> Self {
        let header = BlockHeader {
            height: 0,
            prev_hash: "0".repeat(64),
            timestamp: GENESIS_TIMESTAMP,
            tx_root: merkle_root(&[]),
            proposer,
            signature: String::new(),
            turn: None,
            state_root,
        };
        let hash = sha256_hex(format!("{}|{}", Self::canonical(&header), descriptor).as_bytes());
        Self {
            header,
            transactions: Vec::new(),
            hash,
        }
    }

    /// Проверка PoA-подписи: proposer ∈ валидаторы и подпись восстанавливается в его адрес.
    pub fn verify_poa_signature(&self, is_validator: impl Fn(&str) -> bool) -> ChainResult<()> {
        let h = &self.header;
        if !is_validator(&h.proposer) {
            return Err(ChainError::invalid(format!(
                "proposer {} не входит в набор валидаторов",
                h.proposer
            )));
        }
        if h.signature.is_empty() {
            return Err(ChainError::invalid("блок не подписан"));
        }
        // canonical() не включает подпись — подписан именно payload заголовка.
        let recovered = recover_address(Self::canonical(&self.header).as_bytes(), &h.signature)?;
        if recovered != h.proposer {
            return Err(ChainError::invalid(format!(
                "подпись блока не соответствует proposer: {recovered} != {}",
                h.proposer
            )));
        }
        Ok(())
    }

    /// Проверка структуры: хэш и merkle-корень соответствуют содержимому.
    pub fn verify_structure(&self) -> ChainResult<()> {
        let expected_hash = Self::compute_hash(&self.header);
        if self.hash != expected_hash {
            return Err(ChainError::invalid(format!(
                "хэш блока не совпадает: {} != {expected_hash}",
                self.hash
            )));
        }
        let ids: Vec<String> = self.transactions.iter().map(|t| t.id.clone()).collect();
        if self.header.tx_root != merkle_root(&ids) {
            return Err(ChainError::invalid("merkle-корень не совпадает"));
        }
        let mut seen = std::collections::HashSet::new();
        for id in &ids {
            if !seen.insert(id.clone()) {
                return Err(ChainError::invalid(format!("дубликат транзакции {id}")));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genesis_deterministic() {
        let a = Block::genesis("0xaa".into(), "v|alloc".into());
        let b = Block::genesis("0xaa".into(), "v|alloc".into());
        assert_eq!(a, b);
        assert_eq!(a.hash, b.hash);
        assert_eq!(a.header.prev_hash, "0".repeat(64));
        // другой descriptor → другой genesis
        assert_ne!(
            a.hash,
            Block::genesis("0xaa".into(), "v|alloc2".into()).hash
        );
        assert_eq!(
            a.hash,
            sha256_hex(format!("{}|{}", Block::canonical(&a.header), "v|alloc").as_bytes())
        );
    }

    #[test]
    fn sealed_block_has_valid_signature() {
        let kp = crate::crypto::KeyPair::random();
        let tx = crate::tx::Transaction::new(kp.address(), "0x99".into(), 10, 1, 0);
        let genesis = Block::genesis("0xaa".into(), "d".into());
        let block = Block::seal(1, genesis.hash, vec![tx], &kp);
        block.verify_structure().unwrap();
        assert!(block
            .verify_poa_signature(|a| a == block.header.proposer)
            .is_ok());
    }

    #[test]
    fn tampered_hash_detected() {
        let kp = crate::crypto::KeyPair::random();
        let block = Block::seal(1, Block::genesis("0xaa".into(), "d".into()).hash, vec![], &kp);
        let mut bad = block.clone();
        bad.hash = "0x00".into();
        assert!(bad.verify_structure().is_err());
    }

    #[test]
    fn non_validator_rejected() {
        let kp = crate::crypto::KeyPair::random();
        let block = Block::seal(1, "0".repeat(64), vec![], &kp);
        assert!(block.verify_poa_signature(|_| false).is_err());
    }

    #[test]
    fn signature_covers_payload_not_sig() {
        // подпись не включена в canonical → хэш стабилен при пересчёте
        let kp = crate::crypto::KeyPair::random();
        let block = Block::seal(1, "0".repeat(64), vec![], &kp);
        assert_eq!(Block::compute_hash(&block.header), block.hash);
    }

    // ---------- state_root в заголовке (шаг А zk-плана) ----------

    #[test]
    fn sealed_root_block_carries_state_root() {
        let kp = crate::crypto::KeyPair::random();
        let block = Block::seal_turn_root(
            1,
            "0".repeat(64),
            vec![],
            &kp,
            1,
            Some("0xabc".into()),
        );
        assert_eq!(block.header.state_root.as_deref(), Some("0xabc"));
        // корень не входит в канон: хэш блока с корнем = хэш блока без корня
        let mut legacy = block.clone();
        legacy.header.state_root = None;
        assert_eq!(block.hash, legacy.hash, "state_root не меняет хэш блока");
    }

    #[test]
    fn legacy_seal_has_no_state_root() {
        let kp = crate::crypto::KeyPair::random();
        let block = Block::seal(1, "0".repeat(64), vec![], &kp);
        assert!(block.header.state_root.is_none(), "старый формат блока без корня");
    }

    #[test]
    fn genesis_with_state_root_is_deterministic() {
        let a = Block::genesis_with_state("0xaa".into(), "v|alloc".into(), Some("0xroot".into()));
        let b = Block::genesis_with_state("0xaa".into(), "v|alloc".into(), Some("0xroot".into()));
        assert_eq!(a, b);
        // корень НЕ входит в канон: genesis-хэш не меняется от корня (гарантия
        // совместимости — старые сохранения продолжают валидироваться), различие
        // видно в самом поле заголовка
        let other = Block::genesis_with_state("0xaa".into(), "v|alloc".into(), Some("0xroot2".into()));
        assert_eq!(a.hash, other.hash);
        assert_ne!(a.header.state_root, other.header.state_root);
    }
}
