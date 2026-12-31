//! Цепочка блоков: валидация, применение, форк-выбор (longest valid chain).
//!
//! Инварианты при добавлении блока:
//! 1. структура (хэш, merkle-корень, отсутствие дубликатов tx);
//! 2. высота и prev_hash стыкуются с текущей вершиной;
//! 3. время монотонно и не «из будущего»;
//! 4. PoA: proposer — валидатор, его ход (turn), подпись восстанавливается в его адрес;
//!    между блоками соблюдается минимальный интервал (каденс); пропуск оффлайн-
//!    валидаторов допустим не раньше детерминированного тайм-аута (10 с, единый);
//! 5. каждая транзакция подписана и валидна на копии состояния;
//!    gov-транзакция (смена валидаторов) подписана не менее чем 2/3 действующих;
//! 6. комиссии всех транзакций блока и НАГРАДА ЭМИССИИ (детерминирована
//!    высотой, см. emission) начисляются proposer'у. Комиссии —
//!    перераспределение средств отправителей; награда — единственный
//!    легальный путь эмиссии, жёстко по графику (v1.3.24): произвольный
//!    минт (API/gov/конфиг) в системе отсутствует;
//! 7. РЕЕСТР ВАЛИДАТОРОВ ХРАНИТСЯ В САМОЙ ЦЕПИ: начальный — в генезисе,
//!    дальнейшие смены — gov-транзакцией внутри блока. После блока с gov
//!    новый состав вступает в силу со СЛЕДУЮЩЕЙ высоты. Рестарты и
//!    включение/выключение узлов состав не трогают — он в цепи.

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::block::Block;
use crate::poa::ValidatorSet;
use crate::state::{apply_tx, credit_fees, Accounts};
use crate::tx::{GovParams, Transaction};
use crate::{now_ms, ChainError, ChainResult};

/// Допустимое отклонение времени блока в будущее (сглаживает расхождение часов узлов).
pub const MAX_FUTURE_SKEW_MS: u64 = 60_000;

/// Стартовый баланс genesis-аккаунтов по умолчанию: НОЛЬ.
/// Честный запуск сети — все балансы нулевые, монеты не возникают из воздуха.
/// Раздать стартовые суммы (если нужно) можно только явно — флагом --alloc.
pub const DEFAULT_GENESIS_ALLOCATION: u64 = 0;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Blockchain {
    blocks: Vec<Block>,
    accounts: Accounts,
    validators: ValidatorSet,
    /// Распределение на genesis (для сборки кандидат-цепочки при синке).
    genesis_alloc: BTreeMap<String, u64>,
    /// Состав валидаторов НА МОМЕНТ ГЕНЕЗИСА (реестр в цепи меняется gov-транзакциями,
    /// а genesis-хэш фиксирован стартовым составом). Для старых файлов сохранений
    /// поле отсутствует — тогда стартовым считается текущий состав.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    genesis_validators: Vec<String>,
    /// Индекс id транзакций для быстрой проверки дубликатов.
    tx_index: HashSet<String>,
    /// ШАГ Г: якорь входа «без истории» — (высота чекпоинта, состав на неё).
    /// Блоки до якоря у цепи отсутствуют, составы ДО якоря не выводятся —
    /// вывод идёт от якоря вперёд (gov-транзакции хвоста). У полных цепей
    /// якоря нет: состав выводится от генезиса, как в шагах А–В.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    zk_anchor: Option<(u64, Vec<String>)>,
    /// МАРКЕР ДЕНЕЖНОЙ ПОЛИТИКИ (v1.3.24: "kavery-v3-poa-emission").
    /// У цепей ≤1.3.22 поле пустое — правила эмиссии у них ИДЕНТИЧНЫ текущим,
    /// поэтому такие цепи продолжаются БЕЗ сброса (см. загрузчик в node.rs).
    /// Цепи 1.3.23 ("kavery-v2-fixed-supply", награды удалены) НЕ совместимы
    /// с текущими правилами — загрузчик отказывает им честно.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    protocol: String,
    /// v1.5.10: ИСТОРИЯ GOV-ПАРАМЕТРОВ КОМИССИЙ — (высота вступления,
    /// параметры), растёт по мере gov-голосований. Рядом с валидаторами,
    /// ВНЕ state_root (zk-схема эпохи не меняется). Пустая история —
    /// действуют константы протокола 1.5.9 (GovParams::default()).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    param_changes: Vec<(u64, GovParams)>,
    /// v1.5.11: РЕЕСТР ПРОФИЛЕЙ-НИКОВ — ник → запись (владелец, статус,
    /// высота). Рядом с валидаторами и параметрами, ВНЕ state_root: ник —
    /// не баланс, в Poseidon-дерево эпохи не входит (лист зашит схемой
    /// t=3: balance, nonce). Правило «кто первый записал ник — того и имя»;
    /// повторная Profile-транзакция владельца обновляет запись (старый ник
    /// освобождается, новый обязан быть свободен). Реестр переприменяется
    /// детерминированно при загрузке (как gov): полная цепь — из Profile-tx
    /// блоков, быстрый синк — из profile_txs чекпоинтов.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    profiles: BTreeMap<String, ProfileEntry>,
}

/// v1.5.11: запись реестра профилей — владелец ника и его статус.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProfileEntry {
    /// Адрес владельца ("0x…") — восстанавливается из подписи Profile-транзакции.
    pub addr: String,
    /// Статус (bio) владельца, ≤ 200 байт UTF-8 (правила в tx::profile).
    pub status: String,
    /// Высота последней Profile-транзакции этой записи.
    pub height: u64,
}

/// v1.5.11: применить правило ника к реестру. Ник свободен ИЛИ уже
/// принадлежит отправителю (тогда запись обновляется). Ник держит ДРУГОЙ
/// адрес — отказ: «кто первый записал ник, того и имя». Если владелец
/// переносит ник (запись с новым ником) — его прежний ник освобождается.
/// Вызывается ПОСЛЕ verify_profile_with — структурные проверки не дублируются.
pub fn profile_register(
    registry: &mut BTreeMap<String, ProfileEntry>,
    tx: &Transaction,
    height: u64,
) -> ChainResult<()> {
    let p = tx
        .profile
        .as_ref()
        .expect("profile_register зовётся только для kind Profile");
    if let Some(entry) = registry.get(&p.nick) {
        if entry.addr != tx.from {
            return Err(ChainError::invalid(format!(
                "ник «{}» уже занят другим адресом (кто первый записал — того и имя)",
                p.nick
            )));
        }
        // тот же владелец: обновление записи на месте
        registry.insert(
            p.nick.clone(),
            ProfileEntry { addr: tx.from.clone(), status: p.status.clone(), height },
        );
        return Ok(());
    }
    // ник свободен: прежний ник этого владельца (если был) освобождается
    registry.retain(|_, e| e.addr != tx.from);
    registry.insert(
        p.nick.clone(),
        ProfileEntry { addr: tx.from.clone(), status: p.status.clone(), height },
    );
    Ok(())
}

/// v1.5.14.5 (зеркало v1.5.11.10): снимок genesis-данных цепи для валидации
/// кандидата ресинка ВНЕ локов (Blockchain::replacement_parts →
/// build_replacement).
pub struct ReplacementParts {
    pub genesis_hash: String,
    pub genesis_validators: Vec<String>,
    pub genesis_alloc: BTreeMap<String, u64>,
    pub protocol: String,
    pub own_height: u64,
}

impl Blockchain {
    /// Создать цепочку с genesis-блоком. Стартовые балансы ВСЕГДА нулевые
    /// (`DEFAULT_GENESIS_ALLOCATION = 0`), кроме адресов, перечисленных явно
    /// во флаге `--alloc addr=amount,…`.
    pub fn new(validators: ValidatorSet, alloc: &BTreeMap<String, u64>) -> ChainResult<Self> {
        if validators.is_empty() {
            return Err(ChainError::invalid("набор валидаторов пуст"));
        }
        let mut genesis_alloc = BTreeMap::new();
        let mut accounts = Accounts::new();
        for v in validators.list() {
            let amount = alloc.get(v).copied().unwrap_or(DEFAULT_GENESIS_ALLOCATION);
            genesis_alloc.insert(v.clone(), amount);
            accounts.insert(
                v.clone(),
                crate::state::Account { balance: amount, nonce: 0 },
            );
        }
        // Явный --alloc для адресов НЕ-валидаторов тоже попадает в genesis:
        // раньше такие записи молча игнорировались («куда делись монеты?»).
        for (addr, amount) in alloc.iter() {
            if !genesis_alloc.contains_key(addr) {
                genesis_alloc.insert(addr.clone(), *amount);
                accounts.insert(
                    addr.clone(),
                    crate::state::Account { balance: *amount, nonce: 0 },
                );
            }
        }
        // КОНСЕНСУС-ХЭШ стартового состава валидаторов: SHA-256 по отсортированному
        // списку адресов. Зашивается в дескриптор генезиса вместе с составом —
        // генезис-блок создан ЭТИМИ адресами, и любой узел может проверить,
        // что сеть построена ровно на заявленном старте (подмена состава =
        // другой genesis-хэш = чужая сеть).
        let root = crate::poa::validators_root(validators.list());
        let descriptor = format!(
            "validators-root:{root}|{}|{}",
            validators.list().join(","),
            genesis_alloc
                .iter()
                .map(|(a, x)| format!("{a}={x}"))
                .collect::<Vec<_>>()
                .join(";")
        );
        // Шаг А zk-плана: genesis несёт корень начального состояния —
        // каждый узел собирает genesis из тех же validators+alloc и может
        // сверить корень, подмена распределения = другой genesis-хэш.
        let genesis_state_root = crate::state::state_root(&accounts);
        let genesis =
            Block::genesis_with_state(validators.proposer_of(0), descriptor, Some(genesis_state_root));
        let genesis_validators = validators.list().to_vec();
        Ok(Self {
            blocks: vec![genesis],
            accounts,
            validators,
            genesis_alloc,
            genesis_validators,
            tx_index: HashSet::new(),
            zk_anchor: None,
            protocol: crate::PROTOCOL.to_string(),
            param_changes: Vec::new(),
            profiles: BTreeMap::new(),
        })
    }

    /// Собрать цепочку из готовых блоков БЕЗ консенсусной валидации — только
    /// для бенчмарков и утилит (examples/bench_persist.rs). Состояние
    /// пересобирается прямым применением транзакций (как проход 1 сборки
    /// zk-эпохи в zk/driver.rs), комиссия и награда зачисляются пропозеру,
    /// tx_index восстанавливается по транзакциям. Живой путь этот конструктор
    /// не использует: сеть растёт только через append с полной валидацией.
    pub fn from_blocks_unchecked(
        validators: ValidatorSet,
        alloc: &BTreeMap<String, u64>,
        blocks: Vec<Block>,
    ) -> ChainResult<Self> {
        let mut chain = Self::new(validators, alloc)?;
        for block in blocks {
            let h = block.header.height;
            if h == 0 {
                continue; // genesis уже в цепи от Self::new
            }
            let mut fee_total = 0u64;
            for tx in &block.transactions {
                if tx.is_gov() {
                    continue;
                }
                crate::state::apply_tx(&mut chain.accounts, tx).map_err(|e| {
                    ChainError::invalid(format!("блок {h}: применить tx: {e}"))
                })?;
                fee_total = fee_total.saturating_add(tx.fee);
                chain.tx_index.insert(tx.id.clone());
            }
            let proposer = block.header.proposer.clone();
            crate::state::credit_fees(&mut chain.accounts, &proposer, fee_total);
            // НАГРАДА ЭМИССИИ (v1.3.24): детерминирована высотой — все узлы
            // начисляют proposer'у одно и то же (график см. emission).
            let reward = crate::emission::reward_for_height(h);
            if reward > 0 {
                crate::state::credit_emission(&mut chain.accounts, &proposer, reward);
            }
            chain.blocks.push(block);
        }
        Ok(chain)
    }

    // ---------- доступ только для чтения ----------

    pub fn height(&self) -> u64 {
        self.blocks[self.blocks.len() - 1].header.height
    }

    /// Ход (turn) вершины цепи — для расчёта следующей очереди скрепления.
    pub fn tip_turn(&self) -> u64 {
        self.blocks[self.blocks.len() - 1].turn_of()
    }

    /// Время вершины цепи (мс) — для детерминированного тайм-аута пропуска.
    pub fn tip_timestamp(&self) -> u64 {
        self.blocks[self.blocks.len() - 1].header.timestamp
    }

    pub fn tip_hash(&self) -> String {
        self.blocks[self.blocks.len() - 1].hash.clone()
    }

    pub fn genesis_hash(&self) -> String {
        self.blocks[0].hash.clone()
    }

    pub fn blocks(&self) -> &[Block] {
        &self.blocks
    }

    pub fn accounts(&self) -> &Accounts {
        &self.accounts
    }

    pub fn validators(&self) -> &ValidatorSet {
        &self.validators
    }

    /// v1.5.11: реестр профилей (ник → запись) — только для чтения.
    pub fn profiles(&self) -> &BTreeMap<String, ProfileEntry> {
        &self.profiles
    }

    /// v1.5.11: профиль по НИКУ.
    pub fn profile_of_nick(&self, nick: &str) -> Option<&ProfileEntry> {
        self.profiles.get(nick)
    }

    /// v1.5.11: профиль по АДРЕСУ владельца (линейный поиск — профилей
    /// на порядки меньше блоков, вызов редкий).
    pub fn profile_of_addr(&self, addr: &str) -> Option<(&String, &ProfileEntry)> {
        self.profiles.iter().find(|(_, e)| e.addr == addr)
    }

    /// v1.5.10: параметры комиссий, действующие НА высоте `height` (после
    /// gov-параметров всех блоков с effective_height ≤ height). История
    /// пуста или все записи позже — константы протокола (как в 1.5.9).
    /// Поздние записи перекрывают ранние: просмотр с конца истории.
    pub fn params_at(&self, height: u64) -> GovParams {
        for (eff, p) in self.param_changes.iter().rev() {
            if *eff <= height {
                return p.clone();
            }
        }
        GovParams::default()
    }

    /// v1.5.10: параметры, под которые попадёт СЛЕДУЮЩИЙ блок (высота tip+1).
    /// Мемпул и API проверяют комиссии именно по ним.
    pub fn params_next_block(&self) -> GovParams {
        self.params_at(self.height().saturating_add(1))
    }

    /// v1.5.10: живые параметры + pending-изменение из gov-payload (для API).
    pub fn param_changes(&self) -> &[(u64, GovParams)] {
        &self.param_changes
    }

    /// Состав валидаторов на момент генезиса (для --join: пользовательский узел
    /// строит ту же сеть). Для старых сохранений — текущий состав.
    pub fn genesis_validators(&self) -> &[String] {
        if self.genesis_validators.is_empty() {
            self.validators.list()
        } else {
            &self.genesis_validators
        }
    }

    /// Стартовые балансы генезиса (addr → нит). Присоединяющийся узел (--join)
    /// обязан восстановить из них те же аккаунты: без них генезис собирается
    /// с нулевыми балансами и его хэш не сходится с сетью (кастомный --alloc).
    pub fn genesis_alloc(&self) -> &BTreeMap<String, u64> {
        &self.genesis_alloc
    }

    /// Genesis-аккаунты, восстановленные из genesis_alloc (шаг Г: стартовое
    /// состояние первой zk-эпохи и пересчёт её стартового корня). Узел строит
    /// генезис из тех же флагов — реконструкция детерминирована.
    pub fn genesis_accounts(&self) -> Accounts {
        self.genesis_alloc
            .iter()
            .map(|(addr, amount)| {
                (
                    addr.clone(),
                    crate::state::Account {
                        balance: *amount,
                        nonce: 0,
                    },
                )
            })
            .collect()
    }

    /// Состояние аккаунтов НА высоте `height` — реплей уже ВАЛИДИРОВАННЫХ
    /// блоков 1..=height. Подписи/state_root не перепроверяем: эти блоки
    /// прошли полную валидацию при append/ресинке, у каждого в заголовке
    /// state_root, совпадающий с вычисленным. Порядок перехода состояния —
    /// ровно как в validate_block_full: транзакции блока (gov-транзакции
    /// аккаунты не трогают — их комиссия нулевая), затем комиссии пропозеру,
    /// затем эмиссия по высоте.
    ///
    /// Зачем: чекпоинт, собранный «задним числом» после ресинка (высота
    /// перескочена), раньше оставался БЕЗ снапшота — и zk-эпоха следующего
    /// чекпоинта не строилась («нет снапшота начала эпохи»). Реплей делает
    /// снапшот восстановимым всегда, пока в цепи есть блоки до высоты.
    /// Для цепи «без истории» (шаг Г) состояние до якоря недоступно — Err.
    pub fn accounts_at_height(&self, height: u64) -> ChainResult<Accounts> {
        if self.zk_anchor.is_some() {
            return Err(ChainError::invalid(
                "состояние до якоря «без истории» недоступно",
            ));
        }
        let idx = self.idx_of(height).ok_or_else(|| {
            ChainError::invalid(format!("блок {height} отсутствует в цепи"))
        })?;
        let mut acc = self.accounts_at_genesis();
        let mut expect = 1u64;
        for b in &self.blocks[1..=idx] {
            if b.header.height != expect {
                return Err(ChainError::invalid(format!(
                    "реплей состояния: ожидался блок {expect}, в цепи {}",
                    b.header.height
                )));
            }
            expect += 1;
            let mut total_fee = 0u64;
            for tx in &b.transactions {
                if tx.is_gov() {
                    continue; // gov не меняет аккаунты (комиссия нулевая)
                }
                apply_tx(&mut acc, tx)?;
                total_fee = total_fee
                    .checked_add(tx.fee)
                    .ok_or_else(|| ChainError::invalid("переполнение суммарной комиссии"))?;
            }
            credit_fees(&mut acc, &b.header.proposer, total_fee);
            // НАГРАДА ЭМИССИИ (v1.3.24): детерминирована высотой — реплей
            // сходится с apply блока (см. validate_block_full).
            let reward = crate::emission::reward_for_height(b.header.height);
            if reward > 0 {
                crate::state::credit_emission(&mut acc, &b.header.proposer, reward);
            }
        }
        Ok(acc)
    }

    /// Индекс блока с ТОЧНОЙ высотой h. Высоты монотонны; в цепи, вошедшей
    /// «без истории» (шаг Г), индекс ≠ высота — разрыв между генезисом и
    /// хвостом, поэтому высота — первоклассный ключ (бинарный поиск).
    pub fn idx_of(&self, h: u64) -> Option<usize> {
        self.blocks
            .binary_search_by_key(&h, |b| b.header.height)
            .ok()
    }

    pub fn block_by_height(&self, h: u64) -> Option<&Block> {
        self.idx_of(h).map(|i| &self.blocks[i])
    }

    pub fn block_by_hash(&self, hash: &str) -> Option<&Block> {
        self.blocks.iter().find(|b| b.hash == hash)
    }

    pub fn has_tx(&self, id: &str) -> bool {
        self.tx_index.contains(id)
    }

    /// Найти транзакцию по id: (блок, транзакция).
    pub fn find_tx(&self, id: &str) -> Option<(&Block, &Transaction)> {
        self.blocks.iter().find_map(|b| {
            b.transactions.iter().find(|t| t.id == id).map(|t| (b, t))
        })
    }

    /// Вся монета сети (ниты): genesis-распределение + выпущено по графику
    /// эмиссии к текущей высоте. Растёт ТОЛЬКО по графику (v1.3.24);
    /// произвольного минта не существует. Для API/обозревателя.
    pub fn total_supply(&self) -> u64 {
        self.genesis_alloc
            .values()
            .sum::<u64>()
            .saturating_add(crate::emission::issued_through(self.height()))
    }

    /// Суммарно выпущено монет ЭМИССИЕЙ к текущей высоте (ниты, без genesis).
    pub fn total_issued(&self) -> u64 {
        crate::emission::issued_through(self.height())
    }

    /// Маркер денежной политики цепи (для загрузчика сохранений).
    pub fn protocol(&self) -> &str {
        &self.protocol
    }

    /// Цепь создана на ТЕКУЩИХ правилах? Совместимые маркеры:
    /// "" (≤1.3.22) и "kavery-v3-poa-emission" (1.3.24/1.3.25): правила
    /// балансов у них идентичны текущим, вид Message аддитивен — продолжение
    /// без сброса; при загрузке маркер поднимается до текущего.
    /// "kavery-v2-fixed-supply" (1.3.23) по-прежнему отвергается.
    pub fn is_current_protocol(&self) -> bool {
        self.protocol.is_empty()
            || self.protocol == crate::PROTOCOL
            || self.protocol == "kavery-v3-poa-emission"
    }

    /// v1.4.0: поднять маркер совместимой старой цепи до текущего протокола.
    /// Зовётся загрузчиком ПОСЛЕ проверки совместимости: с этого момента цепь
    /// содержит (или может содержать) сообщения чата, и сохранение будет нести
    /// текущий маркер — старый узел честно откажется его грузить (.bak).
    pub fn upgrade_protocol(&mut self) {
        self.protocol = crate::PROTOCOL.to_string();
    }

    // ---------- валидация и применение ----------

    /// Полная проверка блока поверх текущей вершины. Возвращает новое состояние
    /// аккаунтов и НОВЫЙ набор валидаторов (если в блоке gov-транзакция),
    /// не изменяя цепочку (чистая функция — удобно для форк-выбора).
    pub fn validate_block(&self, block: &Block) -> ChainResult<Accounts> {
        self.validate_block_full(block).map(|(acc, _)| acc)
    }

    /// Полная проверка + вычисление следующего набора валидаторов.
    pub fn validate_block_full(
        &self,
        block: &Block,
    ) -> ChainResult<(Accounts, Option<ValidatorSet>)> {
        block.verify_structure()?;
        block.verify_poa_signature(|a| self.validators.contains(a))?;

        let tip = &self.blocks[self.blocks.len() - 1];
        let h = &block.header;
        let n = self.validators.len() as u64;
        if h.height != tip.header.height + 1 {
            return Err(ChainError::invalid(format!(
                "высота блока {} не продолжается после {}",
                h.height, tip.header.height
            )));
        }
        if h.prev_hash != tip.hash {
            return Err(ChainError::invalid("prev_hash не совпадает с вершиной"));
        }
        if h.timestamp < tip.header.timestamp {
            return Err(ChainError::invalid("время блока уходит в прошлое"));
        }
        if h.timestamp > now_ms().saturating_add(MAX_FUTURE_SKEW_MS) {
            return Err(ChainError::invalid("время блока слишком далеко в будущем"));
        }

        // ── PoA: чей ход. Ход обязан расти; пропуск хода = оффлайн-валидатор —
        // допустим только после детерминированного тайм-аута (SKIP_STEP_MS,
        // единый на пропуски — НЕ умножается на их число: иначе при 8 валидаторах
        // с 5 офлайн сеть ждала бы по 50–70 секунд на каждый блок), проверяемого
        // по временам блоков на всех узлах. Без пропуска действует минимальный
        // интервал между блоками (MIN_BLOCK_GAP_MS) — защита от «пачек» блоков
        // с разницей в секунду, которые штамповали рассинхронизированные узлы.
        let prev_turn = tip.turn_of();
        let turn = block.turn_of();
        if turn <= prev_turn {
            return Err(ChainError::invalid(format!(
                "ход блока {turn} не растёт после хода {prev_turn}"
            )));
        }
        if turn > prev_turn + n {
            return Err(ChainError::invalid(format!(
                "пропуск больше одного круга: ход {turn} после {prev_turn} при {n} валидаторах"
            )));
        }
        let skip = turn - prev_turn - 1;
        let min_gap = if skip == 0 {
            crate::block::MIN_BLOCK_GAP_MS
        } else {
            crate::block::SKIP_STEP_MS
        };
        if h.timestamp < tip.header.timestamp + min_gap {
            return Err(ChainError::invalid(format!(
                "блок идёт раньше каденса: после вершины (t={}) нужно выждать {min_gap} мс",
                tip.header.timestamp
            )));
        }
        let want = self.validators.list()[(turn % n) as usize].clone();
        if h.proposer != want {
            return Err(ChainError::invalid(format!(
                "не очередь {} скреплять блок на высоте {} (ход {turn}: должен {})",
                h.proposer, h.height, want
            )));
        }

        let mut next = self.accounts.clone();
        let mut total_fee = 0u64;
        let mut new_validators: Option<ValidatorSet> = None;
        // v1.5.11: поэтапное применение ников ЭТОГО блока к копии реестра —
        // конфликт внутри блока (два адреса требуют один ник) отвергает блок,
        // порядок транзакций в блоке детерминирован.
        let mut staged_profiles = self.profiles.clone();
        // v1.5.10: параметры комиссий, действующие НА ЭТОЙ высоте (gov-параметры
        // из ЭТОГО блока ещё не активны — они вступают с effective_height > h).
        let block_params = self.params_at(h.height);
        // Антиспам чата (v1.4.0): не более N сообщений от одного адреса в
        // блоке (потолок — gov-параметры, по умолчанию 10).
        let mut msg_count: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
        for tx in &block.transactions {
            if self.tx_index.contains(&tx.id) {
                return Err(ChainError::invalid(format!("транзакция {} уже в цепочке", tx.id)));
            }
            tx.verify_with(&block_params)?;
            if tx.is_gov() {
                // Смена состава валидаторов / параметров комиссий: 2/3 подписей
                // ДЕЙСТВУЮЩЕГО набора. Не более одной gov-транзакции в блоке —
                // иначе спор, какой состав (набор параметров) вступает в силу.
                if new_validators.is_some() {
                    return Err(ChainError::invalid(
                        "в блоке более одной gov-транзакции",
                    ));
                }
                if tx.fee != 0 {
                    return Err(ChainError::invalid("gov-транзакция не несёт комиссии"));
                }
                // v1.5.10: параметры обязаны иметь effective_height строго
                // в будущем относительно ЭТОГО блока.
                if let Some(p) = tx.gov_params() {
                    p.validate_for_height(h.height)?;
                }
                let next_set = tx.verify_gov_against(&self.validators)?;
                new_validators = Some(next_set);
            } else {
                if tx.is_message() {
                    let n = msg_count.entry(tx.from.as_str()).or_insert(0);
                    *n += 1;
                    if *n > block_params.max_per_block_per_addr {
                        return Err(ChainError::invalid(format!(
                            "в блоке больше {} сообщений от адреса {} (антиспам чата)",
                            block_params.max_per_block_per_addr, tx.from
                        )));
                    }
                }
                // v1.5.11: принадлежность ника — против реестра и требований
                // этого блока (структура/комиссия проверены verify_with выше).
                if tx.is_profile() {
                    profile_register(&mut staged_profiles, tx, h.height)?;
                }
                apply_tx(&mut next, tx)?;
                total_fee = total_fee
                    .checked_add(tx.fee)
                    .ok_or_else(|| ChainError::invalid("переполнение суммарной комиссии"))?;
            }
        }
        credit_fees(&mut next, &h.proposer, total_fee);
        // НАГРАДА ЭМИССИИ: детерминирована высотой блока (см. emission) —
        // все узлы начисляют proposer'у одно и то же, состояние сходится
        // (v1.3.24: единственная эмиссия после генезиса).
        let reward = crate::emission::reward_for_height(h.height);
        if reward > 0 {
            crate::state::credit_emission(&mut next, &h.proposer, reward);
        }
        // ── Шаг А zk-плана: state_root в заголовке. Каждый узел пересчитывает
        // корень ПРИМЕНЕНИЕМ блока (транзакции + комиссии + эмиссия) и сверяет
        // с заголовком: расхождение = блок отвергнут целиком. Блоки без поля
        // (старые сохранения, ручное скрепление в тестах) проверку пропускают —
        // совместимость с прежними цепями сохранена, как с полем turn.
        if let Some(sr) = &h.state_root {
            let expected = crate::state::state_root(&next);
            if *sr != expected {
                return Err(ChainError::invalid(format!(
                    "state_root в заголовке не совпадает с вычисленным: {sr} != {expected}"
                )));
            }
        }
        Ok((next, new_validators))
    }

    /// Валидировать и добавить блок. Если в блоке gov-транзакция — сменить
    /// набор валидаторов (вступает в силу со следующей высоты); v1.5.10:
    /// gov-параметры комиссий записываются в историю с их effective_height.
    pub fn append(&mut self, block: Block) -> ChainResult<()> {
        let (next, new_validators) = self.validate_block_full(&block)?;
        for tx in &block.transactions {
            self.tx_index.insert(tx.id.clone());
            // v1.5.10: gov-параметры в историю (порядок блоков детерминирован —
            // при спорных высотах вступления поздний блок перекрывает ранний).
            if let Some(p) = tx.gov_params() {
                self.param_changes.push((p.effective_height, p.clone()));
            }
            // v1.5.11: профиль в реестр (validate_block_full уже проверил
            // принадлежность ника — здесь повторное применение безошибочно).
            if tx.is_profile() {
                profile_register(&mut self.profiles, tx, block.header.height)?;
            }
        }
        self.accounts = next;
        if let Some(vs) = new_validators {
            self.validators = vs;
        }
        self.blocks.push(block);
        Ok(())
    }

    /// Состав валидаторов НА высоте `height` (после gov-транзакций блоков
    /// 1..=height) — для сборки чекпоинтов (шаг Б). Подписи каждой gov
    /// валидируются по 2/3 ДЕЙСТВУЮЩЕГО на её высоте состава: это даёт
    /// настоящую проверку gov-транзакций даже в быстросинковом префиксе,
    /// где блоки не проходят полную валидацию.
    /// ШАГ Г: у цепи со входом «без истории» составы выводятся от ЯКОРЯ
    /// (последний чекпоинт с zk-эпохами): блоки до якоря отсутствуют, gov
    /// до него учтены в подписанном составе якоря. Высоты до якоря честно
    /// недоступны (те чекпоинты уже собраны и хранятся).
    pub fn validators_at(&self, height: u64) -> ChainResult<ValidatorSet> {
        let (start_height, start_set) = match &self.zk_anchor {
            Some((ah, set)) => (*ah, set.clone()),
            None => (0u64, self.genesis_validators().to_vec()),
        };
        if height < start_height {
            return Err(ChainError::invalid(format!(
                "состав на высоте {height} недоступен: якорь «без истории» на {start_height}"
            )));
        }
        let mut set = ValidatorSet::new(start_set);
        if set.is_empty() {
            return Err(ChainError::invalid("стартовый состав пуст"));
        }
        // gov-транзакции между якорем и высотой — ПО ВЫСОТАМ (шаг Г: у цепи
        // «без истории» индекс блока ≠ высота)
        if let (Some(f), Some(l)) = (self.idx_of(start_height + 1), self.idx_of(height)) {
            for b in &self.blocks[f..=l] {
                for tx in &b.transactions {
                    if tx.is_gov() {
                        set = tx.verify_gov_against(&set)?;
                    }
                }
            }
        }
        Ok(set)
    }

    /// БЫСТРЫЙ СИНК (шаг Б): заменить цепь по чекпоинтам. Вместо полной
    /// валидации всех блоков от генезиса:
    /// 1. цепочка чекпоинтов проверяется от genesis-состава (кворум 2/3
    ///    на каждом шаге, состав выводится gov-транзакциями);
    /// 2. снапшот аккаунтов сверяется с подписанным state_root чекпоинта;
    /// 3. префикс до чекпоинта валидируется ДЁШЕВО: хэш-цепочка и целостность
    ///    транзакций (tx_root) — без ECDSA-подписей и применения транзакций;
    /// 4. хвост ПОСЛЕ чекпоинта — полная валидация (append, включая проверку
    ///    state_root шага А).
    /// Доверие к префиксу: подписанный кворумом корень состояния на высоте
    /// чекпоинта + нерушимая хэш-цепочка блоков от genesis. Подделка требует
    /// сговора 2/3 валидаторов — того же порога, что и сама цепь.
    pub fn replace_with_checkpoint(
        &mut self,
        foreign: Vec<Block>,
        checkpoints: &[crate::checkpoint::Checkpoint],
        snapshot: &Accounts,
    ) -> ChainResult<bool> {
        use crate::checkpoint::CHECKPOINT_INTERVAL;
        if foreign.is_empty() || foreign[0].hash != self.genesis_hash() {
            return Err(ChainError::invalid("чужой genesis не совпадает с нашим"));
        }
        // 1. Цепочка доверия от genesis-состава (или от якоря окна — v1.5.9).
        let last_cp = crate::checkpoint::verify_checkpoint_chain_window(
            self.genesis_validators(),
            &self.genesis_hash(),
            checkpoints,
        )?;
        if last_cp.height % CHECKPOINT_INTERVAL != 0 {
            return Err(ChainError::invalid("высота чекпоинта не кратна интервалу"));
        }
        // позиция блока чекпоинта — ПО ВЫСОТЕ (шаг Г: пир может отдать цепь
        // «без истории», где индекс ≠ высота; разрыв поймает проверка стыков)
        let h = foreign
            .iter()
            .position(|b| b.header.height == last_cp.height)
            .ok_or_else(|| {
                ChainError::invalid(format!(
                    "в переданной цепи нет блока на высоте чекпоинта {}",
                    last_cp.height
                ))
            })?;
        if foreign[h].hash != last_cp.block_hash {
            return Err(ChainError::invalid(format!(
                "блок на высоте чекпоинта {} не совпадает с block_hash",
                last_cp.height
            )));
        }
        // 2. Снапшот против подписанного корня состояния.
        if crate::state::state_root(snapshot) != last_cp.state_root {
            return Err(ChainError::invalid(
                "state_root снапшота аккаунтов не совпадает с подписанным в чекпоинте",
            ));
        }
        // 3. Кандидат: префикс до чекпоинта — дёшево, хвост — полностью.
        let mut candidate = Blockchain {
            blocks: Vec::with_capacity(foreign.len()),
            accounts: snapshot.clone(),
            validators: ValidatorSet::new(last_cp.validators.clone()),
            genesis_alloc: self.genesis_alloc.clone(),
            genesis_validators: self.genesis_validators.clone(),
            tx_index: HashSet::new(),
            zk_anchor: None,
            protocol: self.protocol.clone(),
            // v1.5.10: параметры из gov_txs чекпоинтов окна (состав и параметры
            // выводятся из проверенных gov-транзакций, а не из заявленного поля)
            param_changes: crate::checkpoint::params_from_checkpoints(checkpoints),
            // v1.5.11: реестр ников из profile_txs чекпоинтов (правило «кто
            // первый записал» применяется по порядку блоков; конфликт в
            // чекпоинте = отказ синку)
            profiles: crate::checkpoint::profiles_from_checkpoints(checkpoints)?,
        };
        candidate.blocks.push(foreign[0].clone());
        for b in &foreign[1..=h] {
            if b.hash != Block::compute_hash(&b.header) {
                return Err(ChainError::invalid(format!(
                    "хэш префикс-блока {} подделан",
                    b.header.height
                )));
            }
            let prev = candidate.blocks.last().expect("genesis уже в кандидате");
            if b.header.height != prev.header.height + 1 || b.header.prev_hash != prev.hash {
                return Err(ChainError::invalid(format!(
                    "префикс-блок {} не стыкуется с вершиной кандидата",
                    b.header.height
                )));
            }
            let ids: Vec<String> = b.transactions.iter().map(|t| t.id.clone()).collect();
            if b.header.tx_root != crate::merkle::merkle_root(&ids) {
                return Err(ChainError::invalid(format!(
                    "tx_root префикс-блока {} не совпадает",
                    b.header.height
                )));
            }
            candidate.blocks.push(b.clone());
            for id in &ids {
                candidate.tx_index.insert(id.clone());
            }
        }
        // 4. Хвост — полная валидация каждого блока (PoA, каденс, tx-подписи,
        // state_root).
        for b in &foreign[h + 1..] {
            candidate.append(b.clone())?;
        }
        if candidate.height() > self.height() {
            *self = candidate;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// БЫСТРЫЙ СИНК БЕЗ ИСТОРИИ (шаг Г): заменить цепь по чекпоинтам
    /// С zk-эпохами. Блоки до чекпоинта НЕ передаются вовсе:
    /// 1. цепочка чекпоинтов проверяется от genesis-состава (кворум 2/3,
    ///    составы выводятся gov-транзакциями) — как в шаге Б;
    /// 2. каждая zk-эпоха проверяется ([`crate::checkpoint::verify_epoch_chain`]):
    ///    стартовый корень пересчитывается из генезиса/предыдущего снапшота,
    ///    шаги сцеплены корнями, каждое доказательство верифицируется,
    ///    снапшот связан с обоими подписанными корнями (sha + poseidon);
    /// 3. состояние кандидата = снапшот последнего чекпоинта, состав —
    ///    из чекпоинта, якорь «без истории» фиксируется для validators_at;
    /// 4. первый блок хвоста: полная проверка, КРОМЕ стыка с блоком
    ///    чекпоинта — высота/prev_hash проверяются против ПОДПИСАННОГО
    ///    block_hash, а время/ход блока чекпоинта ручаются кворумом
    ///    (осознанная граница шага Г, см. README-CHANGES);
    /// 5. остальные блоки хвоста — полная валидация (append).
    pub fn replace_with_epoch(
        &mut self,
        tail: Vec<Block>,
        checkpoints: &[crate::checkpoint::Checkpoint],
    ) -> ChainResult<bool> {
        if tail.is_empty() {
            return Err(ChainError::invalid(
                "вход без истории: хвост пуст (вход ровно на высоте чекпоинта \
                 прототипом не поддерживается — ждите следующий блок сети)",
            ));
        }
        // 1+2. Цепочка доверия + zk-эпохи (подписи, составы, корни,
        //      доказательства). v1.5.9: цепочка может быть ОКНОМ — вход
        //      по якорю (кворум собственного состава + подпись
        //      генезис-валидатора), эпохи после якоря проверяются целиком.
        let genesis_accounts = self.genesis_accounts();
        let last_cp = crate::checkpoint::verify_checkpoint_chain_zk_window(
            &genesis_accounts,
            self.genesis_validators(),
            &self.genesis_hash(),
            checkpoints,
        )?;
        let zk = last_cp
            .zk_epoch
            .as_ref()
            .ok_or_else(|| ChainError::invalid("последний чекпоинт без zk-эпохи"))?;
        // 3. Снапшот против ПОДПИСАННЫХ корней (sha-шаг А + poseidon-шаг Г);
        //    остальное уже проверено в verify_epoch_chain — здесь явная связка.
        if crate::state::state_root(&zk.zk_snap) != last_cp.state_root {
            return Err(ChainError::invalid(
                "state_root снапшота аккаунтов не совпадает с подписанным в чекпоинте",
            ));
        }
        // 4. Стык хвоста с чекпоинтом.
        let first = &tail[0];
        if first.header.height != last_cp.height + 1 {
            return Err(ChainError::invalid(format!(
                "хвост начинается с высоты {}, а чекпоинт на {}",
                first.header.height, last_cp.height
            )));
        }
        if first.header.prev_hash != last_cp.block_hash {
            return Err(ChainError::invalid(
                "prev_hash первого блока хвоста не совпадает с block_hash чекпоинта",
            ));
        }
        // Кандидат: СВОЙ генезис + хвост; состояние = снапшот чекпоинта;
        // состав = подписанный; якорь для validators_at.
        let mut candidate = Blockchain {
            blocks: Vec::with_capacity(1 + tail.len()),
            accounts: zk.zk_snap.clone(),
            validators: ValidatorSet::new(last_cp.validators.clone()),
            genesis_alloc: self.genesis_alloc.clone(),
            genesis_validators: self.genesis_validators.clone(),
            tx_index: HashSet::new(),
            zk_anchor: Some((last_cp.height, last_cp.validators.clone())),
            protocol: self.protocol.clone(),
            // v1.5.10: параметры — из gov_txs проверенного окна чекпоинтов
            param_changes: crate::checkpoint::params_from_checkpoints(checkpoints),
            // v1.5.11: реестр ников — из profile_txs того же окна
            profiles: crate::checkpoint::profiles_from_checkpoints(checkpoints)?,
        };
        candidate.blocks.push(self.blocks[0].clone());
        // Первый блок хвоста: структура, PoA-подпись, proposer по очереди,
        // транзакции против снапшота, комиссии+эмиссия, state_root.
        // Каденс и рост хода против блока чекпоинта не проверяются — его
        // заголовок ручается кворумом через подписанный block_hash.
        candidate.push_first_tail_block(first, &last_cp)?;
        // 5. Остальной хвост — полная валидация.
        for b in &tail[1..] {
            candidate.append(b.clone())?;
        }
        if candidate.height() > self.height() {
            *self = candidate;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Полная валидация ПЕРВОГО блока хвоста «без истории» против снапшота
    /// чекпоинта (зеркало validate_block_full, кроме стыка с вершиной).
    fn push_first_tail_block(
        &mut self,
        block: &Block,
        last_cp: &crate::checkpoint::Checkpoint,
    ) -> ChainResult<()> {
        block.verify_structure()?;
        block.verify_poa_signature(|a| self.validators.contains(a))?;
        let h = &block.header;
        if h.height != last_cp.height + 1 {
            return Err(ChainError::invalid("высота первого блока хвоста не стыкуется"));
        }
        if h.prev_hash != last_cp.block_hash {
            return Err(ChainError::invalid("prev_hash не совпадает с block_hash чекпоинта"));
        }
        if h.timestamp > now_ms().saturating_add(MAX_FUTURE_SKEW_MS) {
            return Err(ChainError::invalid("время блока слишком далеко в будущем"));
        }
        // ход принадлежит очереди состава чекпоинта (рост хода от блока
        // чекпоинта не проверяется — заголовок ручается кворумом)
        let n = self.validators.len() as u64;
        let want = self.validators.list()[(block.turn_of() % n) as usize].clone();
        if h.proposer != want {
            return Err(ChainError::invalid(format!(
                "не очередь {} скреплять блок на высоте {}",
                h.proposer, h.height
            )));
        }
        let mut next = self.accounts.clone();
        let mut total_fee = 0u64;
        let mut new_validators: Option<ValidatorSet> = None;
        // v1.5.11: staged-реестр ников — конфликты в первом блоке хвоста
        // отвергают блок (зеркало validate_block_full).
        let mut staged_profiles = self.profiles.clone();
        // v1.5.10: параметры на этой высоте — из gov_txs чекпоинтов кандидата
        // (заполнены при сборке replace_with_epoch).
        let block_params = self.params_at(h.height);
        for tx in &block.transactions {
            if self.tx_index.contains(&tx.id) {
                return Err(ChainError::invalid(format!("транзакция {} уже в цепочке", tx.id)));
            }
            tx.verify_with(&block_params)?;
            if tx.is_gov() {
                if new_validators.is_some() {
                    return Err(ChainError::invalid("в блоке более одной gov-транзакции"));
                }
                if let Some(p) = tx.gov_params() {
                    p.validate_for_height(h.height)?;
                }
                new_validators = Some(tx.verify_gov_against(&self.validators)?);
            } else {
                // v1.5.11: ник — против реестра кандидата и этого блока
                if tx.is_profile() {
                    profile_register(&mut staged_profiles, tx, h.height)?;
                }
                apply_tx(&mut next, tx)?;
                total_fee = total_fee
                    .checked_add(tx.fee)
                    .ok_or_else(|| ChainError::invalid("переполнение суммарной комиссии"))?;
            }
        }
        credit_fees(&mut next, &h.proposer, total_fee);
        // НАГРАДА ЭМИССИИ (v1.3.24): как в validate_block_full — иначе
        // state_root блоков с наградой не сойдётся при доке.
        let reward = crate::emission::reward_for_height(h.height);
        if reward > 0 {
            crate::state::credit_emission(&mut next, &h.proposer, reward);
        }
        if let Some(sr) = &h.state_root {
            let expected = crate::state::state_root(&next);
            if *sr != expected {
                return Err(ChainError::invalid(format!(
                    "state_root в заголовке не совпадает с вычисленным: {sr} != {expected}"
                )));
            }
        }
        for tx in &block.transactions {
            self.tx_index.insert(tx.id.clone());
            if let Some(p) = tx.gov_params() {
                self.param_changes.push((p.effective_height, p.clone()));
            }
            // v1.5.11: профиль в реестр кандидата (проверено выше)
            if tx.is_profile() {
                profile_register(&mut self.profiles, tx, block.header.height)?;
            }
        }
        self.accounts = next;
        if let Some(vs) = new_validators {
            self.validators = vs;
        }
        self.blocks.push(block.clone());
        Ok(())
    }

    /// Заменить цепочку внешней (P2P-синк): генезис обязан совпадать,
    /// каждый блок обязан валиден. Принимается только БОЛЬШЕ длинная цепочка.
    /// v1.5.14.5 (зеркало v1.5.11.10): данные genesis для сборки кандидата
    /// ресинка. Копия дешёвая, снимается под read-локом; тяжёлая валидация
    /// идёт потом ВНЕ локов (spawn_blocking в p2p.rs).
    pub fn replacement_parts(&self) -> ReplacementParts {
        ReplacementParts {
            genesis_hash: self.genesis_hash(),
            genesis_validators: self.genesis_validators().to_vec(),
            genesis_alloc: self.genesis_alloc.clone(),
            protocol: self.protocol.clone(),
            own_height: self.height(),
        }
    }

    /// v1.5.14.5 (зеркало v1.5.11.10): сборка и ПОЛНАЯ валидация кандидата
    /// ресинка БЕЗ мутаций и БЕЗ локов. Some(кандидат), если он ДЛИННЕЕ
    /// собственной цепи. Раньше всё это делал replace_with под write-локом
    /// прямо в poll-задаче: на время проверки API/P2P замирали (LoadTest
    /// 6.12.2026: p95 13 с, «узел недоступен», 112 ошибок HTTP).
    pub fn build_replacement(
        parts: ReplacementParts,
        foreign: Vec<Block>,
    ) -> ChainResult<Option<Blockchain>> {
        if foreign.is_empty() || foreign[0].hash != parts.genesis_hash {
            return Err(ChainError::invalid("чужой genesis не совпадает с нашим"));
        }
        let mut candidate = Blockchain {
            blocks: vec![foreign[0].clone()],
            accounts: Blockchain::accounts_from_alloc(&parts.genesis_alloc),
            // v1.5.14.4 (зеркало фиксa v1.5.11.9): кандидат стартует с
            // ГЕНЕЗИСНОГО состава валидаторов и заново проходит gov-историю
            // стрима. Раньше здесь был ТЕКУЩИЙ состав узла: если состав хоть
            // раз менялся gov-транзакцией, ранняя история валидировалась не
            // тем набором («не очередь X скреплять блок на высоте Y»), полный
            // ресинк падал всегда — форк не мог срастись никогда (инцидент
            // 6.12.2026: высоты 29618–29623, n2 отстранил пира).
            validators: ValidatorSet::new(parts.genesis_validators.clone()),
            genesis_alloc: parts.genesis_alloc,
            genesis_validators: parts.genesis_validators,
            tx_index: HashSet::new(),
            zk_anchor: None,
            protocol: parts.protocol,
            // v1.5.10: полная цепь пира несёт свою историю параметров
            param_changes: foreign
                .iter()
                .flat_map(|b| b.transactions.iter())
                .filter_map(|tx| tx.gov_params().cloned())
                .map(|p| (p.effective_height, p))
                .collect(),
            // v1.5.11: реестр ников восстанавливается append'ом всех блоков
            // (полная валидация ниже) — стартуем с пустого
            profiles: BTreeMap::new(),
        };
        for block in &foreign[1..] {
            candidate.append(block.clone())?;
        }
        // v1.5.14.6: кандидат равной высоты ТОЖЕ возвращается — решение (длиннее
        // или тай-брейк) принимает вызывающий под write-локом; None — только
        // если кандидат КОРОЧЕ.
        Ok((candidate.height() >= parts.own_height).then_some(candidate))
    }

    /// v1.5.14.5 (зеркало v1.5.11.10): дешёвая подмена цепи проверенным
    /// кандидатом (под write-локом только присваивание).
    pub fn install_replacement(&mut self, candidate: Blockchain) {
        *self = candidate;
    }

    /// Прежний путь (тесты): валидация кандидата и подмена одним вызовом.
    pub fn replace_with(&mut self, foreign: Vec<Block>) -> ChainResult<bool> {
        let parts = self.replacement_parts();
        let own = parts.own_height;
        match Self::build_replacement(parts, foreign)? {
            // прежняя семантика (строго-длиннее): равные высоты отклоняем
            Some(candidate) if candidate.height() > own => {
                self.install_replacement(candidate);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn accounts_at_genesis(&self) -> Accounts {
        Self::accounts_from_alloc(&self.genesis_alloc)
    }

    /// v1.5.14.5 (зеркало v1.5.11.10): стартовые аккаунты из распределения
    /// genesis (статический хелпер — нужен сборке кандидата вне &self).
    fn accounts_from_alloc(alloc: &BTreeMap<String, u64>) -> Accounts {
        alloc
            .iter()
            .map(|(addr, amount)| {
                (addr.clone(), crate::state::Account { balance: *amount, nonce: 0 })
            })
            .collect()
    }

}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::Block;
    use crate::crypto::KeyPair;
    use crate::tx::Transaction;

    fn two_validators() -> (ValidatorSet, Vec<KeyPair>) {
        let k1 = KeyPair::from_hex(
            "1111111111111111111111111111111111111111111111111111111111111111",
        )
        .unwrap();
        let k2 = KeyPair::from_hex(
            "2222222222222222222222222222222222222222222222222222222222222222",
        )
        .unwrap();
        let vs = ValidatorSet::new(vec![k1.address(), k2.address()]);
        (vs, vec![k1, k2])
    }

    /// Ключ, чья очередь скреплять блок на высоте `height` (порядок в наборе
    /// определяется сортировкой адресов, поэтому не полагаемся на «первый ключ»).
    fn key_for_turn(keys: &[KeyPair], vs: &ValidatorSet, height: u64) -> KeyPair {
        let want = vs.proposer_of(height);
        keys.iter()
            .find(|k| k.address() == want)
            .expect("turn-ключ среди валидаторов")
            .clone()
    }

    fn other_key(keys: &[KeyPair], vs: &ValidatorSet, height: u64) -> KeyPair {
        let want = vs.proposer_of(height);
        keys.iter()
            .find(|k| k.address() != want)
            .expect("не-turn ключ среди валидаторов")
            .clone()
    }

    /// Тестовый стартовый баланс: дефолт genesis теперь НОЛЬ (честный старт),
    /// поэтому тестовые цепочки финансируются явно через --alloc-эквивалент.
    const TEST_GENESIS_ALLOC: u64 = 1_000;

    fn funded_chain() -> (Blockchain, Vec<KeyPair>) {
        let (vs, keys) = two_validators();
        let mut alloc = BTreeMap::new();
        for k in &keys {
            alloc.insert(k.address(), TEST_GENESIS_ALLOC);
        }
        (Blockchain::new(vs, &alloc).unwrap(), keys)
    }

    /// База времени для тестов каденса: сейчас минус минуту — в прошлом,
    /// но новее genesis (у genesis время фиксировано в 2023 году).
    fn t0() -> u64 {
        crate::now_ms().saturating_sub(60_000)
    }

    /// Скрепить блок с ЗАДАННЫМ временем (в реальности now_ms-подписи идут
    /// с разницей в микросекунды, а консенсус требует интервал между блоками).
    fn seal_at(height: u64, prev_hash: String, txs: Vec<Transaction>, kp: &KeyPair, ts: u64) -> Block {
        let mut b = Block::seal(height, prev_hash, txs, kp);
        b.header.timestamp = ts;
        b.header.signature = kp.sign(Block::canonical(&b.header).as_bytes());
        b.hash = Block::compute_hash(&b.header);
        b
    }

    fn signed_tx(from: &KeyPair, to: &str, nonce: u64) -> Transaction {
        let mut tx = Transaction::new(from.address(), to.into(), 100, 2, nonce);
        tx.sign_with(from);
        tx
    }

    // ---------- сообщения чата (v1.4.0) ----------

    const CHAT_ALLOC: u64 = 1_000_000;

    fn chat_chain() -> (Blockchain, Vec<KeyPair>) {
        let (vs, keys) = two_validators();
        let mut alloc = BTreeMap::new();
        for k in &keys {
            alloc.insert(k.address(), CHAT_ALLOC);
        }
        (Blockchain::new(vs, &alloc).unwrap(), keys)
    }

    fn signed_message(from: &KeyPair, to: &str, nonce: u64, text: &[u8]) -> Transaction {
        let mut raw = vec![crate::tx::chat::ENVELOPE_VERSION];
        raw.extend_from_slice(&hex::decode(from.public_hex()).unwrap());
        raw.extend_from_slice(&[0u8; 12]); // nonce GCM (узел не расшифровывает)
        raw.extend_from_slice(&[0u8; 16]); // тег GCM
        raw.extend_from_slice(text);
        let mut tx = Transaction::message_new(
            to.into(),
            crate::tx::chat::required_fee(text.len()),
            nonce,
            hex::encode(raw),
        );
        tx.sign_with(from);
        tx
    }

    /// Сообщение проходит блок: списывается ТОЛЬКО комиссия (по формуле),
    /// nonce растёт, получатель создаётся с нулевым балансом, инвариант
    /// предложения не тронут, state_root сходится (в заголовке блока).
    #[test]
    fn message_flow_in_block() {
        let (mut chain, keys) = chat_chain();
        let k1 = &keys[0];
        let receiver = "0xabababababababababababababababababababab".to_string();
        let s1 = key_for_turn(&keys, chain.validators(), 1);
        let text = "привет".as_bytes(); // 12 байт → fee 10_060
        let mut tx = signed_message(k1, &receiver, 0, text);
        // state_root в заголовке — как скрепляет настоящий узел
        let mut accs = chain.accounts().clone();
        apply_tx(&mut accs, &tx).unwrap();
        credit_fees(&mut accs, &s1.address(), tx.fee);
        let reward = crate::emission::reward_for_height(1);
        crate::state::credit_emission(&mut accs, &s1.address(), reward);
        let mut b = Block::seal(1, chain.tip_hash(), vec![tx.clone()], &s1);
        b.header.state_root = Some(crate::state::state_root(&accs));
        b.header.signature = s1.sign(Block::canonical(&b.header).as_bytes());
        b.hash = Block::compute_hash(&b.header);
        chain.append(b).unwrap();

        let mut expected_k1 = CHAT_ALLOC - tx.fee;
        if s1.address() == k1.address() {
            expected_k1 += tx.fee + crate::emission::reward_for_height(1);
        }
        assert_eq!(chain.accounts()[&k1.address()].balance, expected_k1);
        assert_eq!(chain.accounts()[&k1.address()].nonce, 1);
        assert_eq!(chain.accounts()[&receiver].balance, 0, "получатель с нулём");
        assert_eq!(chain.accounts()[&receiver].nonce, 0);
        assert_eq!(
            crate::state::total_balance(chain.accounts()),
            2 * CHAT_ALLOC + crate::emission::issued_through(1),
            "инвариант предложения: комиссия перешла пропозеру, монета не исчезла"
        );
    }

    /// Антиспам: 11 сообщений от одного адреса в одном блоке отвергаются.
    #[test]
    fn eleven_messages_in_block_rejected() {
        let (mut chain, keys) = chat_chain();
        let k1 = &keys[0];
        let receiver = "0xabababababababababababababababababababab".to_string();
        let s1 = key_for_turn(&keys, chain.validators(), 1);
        let txs: Vec<Transaction> = (0..11)
            .map(|i| signed_message(k1, &receiver, i, format!("msg {i}").as_bytes()))
            .collect();
        let b = Block::seal(1, chain.tip_hash(), txs, &s1);
        let err = chain.append(b).unwrap_err();
        assert!(
            err.to_string().contains("антиспам чата"),
            "ожидали отказ антиспама: {err}"
        );
    }

    /// Десять сообщений — граница лимита — проходят.
    #[test]
    fn ten_messages_in_block_pass() {
        let (mut chain, keys) = chat_chain();
        let k1 = &keys[0];
        let receiver = "0xabababababababababababababababababababab".to_string();
        let s1 = key_for_turn(&keys, chain.validators(), 1);
        let txs: Vec<Transaction> = (0..10)
            .map(|i| signed_message(k1, &receiver, i, format!("msg {i}").as_bytes()))
            .collect();
        let b = Block::seal(1, chain.tip_hash(), txs, &s1);
        chain.append(b).unwrap();
        let fee_sum = 10 * crate::tx::chat::required_fee(6);
        let mut expected = CHAT_ALLOC - fee_sum;
        if s1.address() == k1.address() {
            expected += fee_sum + crate::emission::reward_for_height(1);
        }
        assert_eq!(chain.accounts()[&k1.address()].balance, expected);
        assert_eq!(
            crate::state::total_balance(chain.accounts()),
            2 * CHAT_ALLOC + crate::emission::issued_through(1)
        );
    }

    #[test]
    fn genesis_is_valid() {
        let (chain, _) = funded_chain();
        assert_eq!(chain.height(), 0);
        let addr = chain.validators().list()[0].clone();
        assert_eq!(chain.accounts()[&addr].balance, TEST_GENESIS_ALLOC);
    }

    #[test]
    fn append_in_turn_order() {
        let (mut chain, keys) = funded_chain();
        let k = key_for_turn(&keys, chain.validators(), 1);
        let block = Block::seal(1, chain.tip_hash(), vec![], &k);
        chain.append(block).unwrap();
        assert_eq!(chain.height(), 1);
    }

    #[test]
    fn wrong_turn_rejected() {
        let (mut chain, keys) = funded_chain();
        let block = Block::seal(
            1,
            chain.tip_hash(),
            vec![],
            &other_key(&keys, chain.validators(), 1),
        );
        let err = chain.append(block).unwrap_err();
        assert!(err.to_string().contains("не очередь"));
    }

    #[test]
    fn bad_prev_hash_rejected() {
        let (mut chain, keys) = funded_chain();
        let block = Block::seal(
            1,
            "0".repeat(64),
            vec![],
            &key_for_turn(&keys, chain.validators(), 1),
        );
        assert!(chain.append(block).is_err());
    }

    #[test]
    fn tx_flow_and_fees() {
        let (mut chain, keys) = funded_chain();
        let k1 = &keys[0];
        let k2 = &keys[1];
        let receiver = "0xabababababababababababababababababababab".to_string();
        let s1 = key_for_turn(&keys, chain.validators(), 1);
        let s2 = key_for_turn(&keys, chain.validators(), 2);

        let b1 = seal_at(1, chain.tip_hash(), vec![signed_tx(k1, &receiver, 0)], &s1, t0());
        chain.append(b1).unwrap();
        let b2 = seal_at(
            2,
            chain.tip_hash(),
            vec![signed_tx(k2, &receiver, 0)],
            &s2,
            t0() + 10_000,
        );
        chain.append(b2).unwrap();

        assert_eq!(chain.height(), 2);
        assert_eq!(chain.accounts()[&receiver].balance, 200);
        // отправители: -100-2; скрепители: +2 комиссии + НАГРАДА ЭМИССИИ за
        // свой блок (v1.3.24: график 2.5 KERY, детерминирован высотой).
        let expected = |who: &str| -> u64 {
            let mut b = TEST_GENESIS_ALLOC - 102;
            if s1.address() == who {
                b += 2 + crate::emission::reward_for_height(1);
            }
            if s2.address() == who {
                b += 2 + crate::emission::reward_for_height(2);
            }
            b
        };
        assert_eq!(chain.accounts()[&k1.address()].balance, expected(&k1.address()));
        assert_eq!(chain.accounts()[&k2.address()].balance, expected(&k2.address()));
        // ИНВАРИАНТ ПРЕДЛОЖЕНИЯ: вся монета = genesis-распределение +
        // выпущено по графику эмиссии; переводы и комиссии монету не создают
        assert_eq!(
            crate::state::total_balance(chain.accounts()),
            2 * TEST_GENESIS_ALLOC + crate::emission::issued_through(2)
        );
        // API: объём монеты сети — genesis + график эмиссии, согласован
        assert_eq!(chain.total_issued(), crate::emission::issued_through(2));
        assert_eq!(chain.total_supply(), 2 * TEST_GENESIS_ALLOC + crate::emission::issued_through(2));
    }

    /// Реплей состояния (accounts_at_height) обязан совпадать с реальным
    /// состоянием цепи на промежуточных высотах: на этом строится снапшот
    /// чекпоинта, собранного «задним числом» после ресинка (иначе zk-эпоха
    /// следующего чекпоинта не построится — «нет снапшота начала эпохи»).
    #[test]
    fn accounts_at_height_replay_matches() {
        let (mut chain, keys) = funded_chain();
        let k1 = &keys[0];
        let k2 = &keys[1];
        let receiver = "0xabababababababababababababababababababab".to_string();
        let s1 = key_for_turn(&keys, chain.validators(), 1);
        let s2 = key_for_turn(&keys, chain.validators(), 2);
        let s3 = key_for_turn(&keys, chain.validators(), 3);
        chain
            .append(seal_at(
                1,
                chain.tip_hash(),
                vec![signed_tx(k1, &receiver, 0)],
                &s1,
                t0(),
            ))
            .unwrap();
        chain
            .append(seal_at(
                2,
                chain.tip_hash(),
                vec![signed_tx(k2, &receiver, 0)],
                &s2,
                t0() + 10_000,
            ))
            .unwrap();
        chain
            .append(seal_at(3, chain.tip_hash(), vec![], &s3, t0() + 20_000))
            .unwrap();

        // высота 1: получатель +100; отправитель -102 (комиссия и награда
        // эмиссии уходят скрепителю блока 1 — если он же отправитель,
        // баланс сходится с учётом этого)
        let snap1 = chain.accounts_at_height(1).unwrap();
        assert_eq!(snap1[&receiver].balance, 100);
        let expected_k1 = |who: &str| -> u64 {
            let mut b = TEST_GENESIS_ALLOC - 102;
            if s1.address() == who {
                b += 2 + crate::emission::reward_for_height(1);
            }
            b
        };
        assert_eq!(snap1[&k1.address()].balance, expected_k1(&k1.address()));
        let s1_expected = if s1.address() == k1.address() {
            TEST_GENESIS_ALLOC - 102 + 2 + crate::emission::reward_for_height(1)
        } else {
            TEST_GENESIS_ALLOC + 2 + crate::emission::reward_for_height(1)
        };
        assert_eq!(snap1[&s1.address()].balance, s1_expected);

        // реплей на текущей высоте == живое состояние цепи (по всем аккаунтам)
        assert_eq!(
            chain.accounts_at_height(3).unwrap(),
            chain.accounts().clone()
        );
        // реплей выше вершины / до genesis — честная ошибка, не паника
        assert!(chain.accounts_at_height(4).is_err());
    }

    #[test]
    fn duplicate_tx_rejected() {
        let (mut chain, keys) = funded_chain();
        let k1 = &keys[0];
        let tx = signed_tx(k1, "0xcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd", 0);
        chain
            .append(seal_at(
                1,
                chain.tip_hash(),
                vec![tx.clone()],
                &key_for_turn(&keys, chain.validators(), 1),
                t0(),
            ))
            .unwrap();
        let err = chain
            .append(seal_at(
                2,
                chain.tip_hash(),
                vec![tx],
                &key_for_turn(&keys, chain.validators(), 2),
                t0() + 10_000,
            ))
            .unwrap_err();
        assert!(err.to_string().contains("уже в цепочке") || err.to_string().contains("nonce"));
    }

    #[test]
    fn foreign_longer_chain_replaces() {
        let (mut chain_a, keys) = funded_chain();
        let (mut chain_b, _) = funded_chain();
        let k1 = &keys[0];
        let receiver = "0xefefefefefefefefefefefefefefefefefefefef".to_string();
        let s1 = key_for_turn(&keys, chain_a.validators(), 1);
        let s2 = key_for_turn(&keys, chain_a.validators(), 2);

        chain_a
            .append(seal_at(1, chain_a.tip_hash(), vec![signed_tx(k1, &receiver, 0)], &s1, t0()))
            .unwrap();
        chain_a
            .append(seal_at(2, chain_a.tip_hash(), vec![], &s2, t0() + 10_000))
            .unwrap();
        chain_b
            .append(seal_at(1, chain_b.tip_hash(), vec![], &s1, t0()))
            .unwrap();

        let foreign = chain_a.blocks().to_vec();
        assert!(chain_b.replace_with(foreign).unwrap());
        assert_eq!(chain_b.height(), 2);
        assert_eq!(chain_b.accounts()[&receiver].balance, 100);
    }

    #[test]
    fn foreign_shorter_chain_not_applied() {
        let (mut chain_a, keys) = funded_chain();
        let (mut chain_b, _) = funded_chain();
        let s1 = key_for_turn(&keys, chain_a.validators(), 1);
        let s2 = key_for_turn(&keys, chain_a.validators(), 2);
        chain_a
            .append(seal_at(1, chain_a.tip_hash(), vec![], &s1, t0()))
            .unwrap();
        chain_a
            .append(seal_at(2, chain_a.tip_hash(), vec![], &s2, t0() + 10_000))
            .unwrap();
        chain_b
            .append(seal_at(1, chain_b.tip_hash(), vec![], &s1, t0()))
            .unwrap();
        chain_b
            .append(seal_at(2, chain_b.tip_hash(), vec![], &s2, t0() + 10_000))
            .unwrap();
        let short = chain_a.blocks()[..2].to_vec();
        assert!(!chain_b.replace_with(short).unwrap());
        assert_eq!(chain_b.height(), 2);
    }

    #[test]
    fn foreign_genesis_mismatch_rejected() {
        let (chain_a, keys) = funded_chain();
        let mut alloc = BTreeMap::new();
        alloc.insert(keys[0].address(), 500u64);
        let mut chain_c = Blockchain::new(
            ValidatorSet::new(vec![keys[0].address(), keys[1].address()]),
            &alloc,
        )
        .unwrap();
        // другое genesis-распределение → другой genesis-хэш
        assert_ne!(chain_a.genesis_hash(), chain_c.genesis_hash());
        let err = chain_c.replace_with(chain_a.blocks().to_vec()).unwrap_err();
        assert!(err.to_string().contains("genesis"));
    }

    /// Gov-транзакция: добавить третьего валидатора голосом 2/2.
    #[test]
    fn gov_tx_changes_validator_registry() {
        let (mut chain, keys) = funded_chain();
        let newcomer = KeyPair::random();
        let mut gov = Transaction::gov_new(crate::tx::GovPayload {
            params: None,
            add: vec![newcomer.address()],
            remove: vec![],
        });
        gov.gov_sign_with(&keys[0]);
        gov.gov_sign_with(&keys[1]);
        //gov-транзакция подписана действующим составом 2/2 — идёт в блок
        let s1 = key_for_turn(&keys, chain.validators(), 1);
        chain
            .append(seal_at(1, chain.tip_hash(), vec![gov.clone()], &s1, t0()))
            .unwrap();

        // реестр в цепи обновился: новый адрес — валидатор
        let vs = chain.validators().clone();
        assert_eq!(vs.len(), 3);
        assert!(vs.contains(&newcomer.address()));
        // genesis-состав зафиксирован для --join
        assert_eq!(chain.genesis_validators().len(), 2);

        // следующий блок скрепляет тот, чей ход по НОВОМУ составу (turn 2)
        let want = vs.proposer_of(2);
        let k = if keys[0].address() == want {
            &keys[0]
        } else if keys[1].address() == want {
            &keys[1]
        } else {
            &newcomer
        };
        chain
            .append(seal_at(2, chain.tip_hash(), vec![], k, t0() + 10_000))
            .unwrap();
    }

    /// v1.5.14.4 РЕГРЕССИЯ ФОРКА 6.12.2026 (зеркало теста v1.5.11.9, высоты
    /// 29618–29623). Полный ресинк цепи, в истории которой состав валидаторов
    /// МЕНЯЛСЯ gov-транзакцией: кандидат в replace_with обязан стартовать с
    /// ГЕНЕЗИСНОГО состава и заново пройти gov-историю стрима. Раньше
    /// кандидат сеялся ТЕКУЩИМ составом узла — генезис-эра валидировалась
    /// не тем набором («не очередь … скреплять блок на высоте …»), полный
    /// ресинк падал всегда, и форк не мог срастись никогда.
    #[test]
    fn replace_with_after_gov_validator_change() {
        let k1 = KeyPair::from_hex(&"1".repeat(64)).unwrap();
        let k2 = KeyPair::from_hex(&"2".repeat(64)).unwrap();
        let k3 = KeyPair::from_hex(&"3".repeat(64)).unwrap();
        let keys3 = vec![k1, k2, k3];
        let vs3 = ValidatorSet::new(keys3.iter().map(|k| k.address()).collect());
        let mut alloc = BTreeMap::new();
        for k in &keys3 {
            alloc.insert(k.address(), TEST_GENESIS_ALLOC);
        }

        let mut chain_a = Blockchain::new(vs3.clone(), &alloc).unwrap();
        let removed = chain_a.validators().proposer_of(1).clone();
        // «Жертва» — та же история, ДЕЙСТВУЮЩИЙ состав уже новый (как узел
        // с восстановленной цепью после gov-сужения; genesis-состав — старый).
        let mut victim = Blockchain::new(vs3.clone(), &alloc).unwrap();
        for h in [1u64, 2] {
            let kp = key_for_turn(&keys3, chain_a.validators(), h);
            let b = seal_at(h, chain_a.tip_hash(), vec![], &kp, t0() + h * 10_000);
            chain_a.append(b.clone()).unwrap();
            victim.append(b).unwrap();
        }
        let mut gov = Transaction::gov_new(crate::tx::GovPayload {
            params: None,
            add: vec![],
            remove: vec![removed.clone()],
        });
        for k in &keys3 {
            if k.address() != removed {
                gov.gov_sign_with(k); // 2 подписи из 3 — ровно кворум 2/3
            }
        }
        let s3 = key_for_turn(&keys3, chain_a.validators(), 3);
        let b3 = seal_at(3, chain_a.tip_hash(), vec![gov], &s3, t0() + 30_000);
        chain_a.append(b3.clone()).unwrap();
        victim.append(b3).unwrap();
        assert_eq!(chain_a.validators().len(), 2);
        assert_eq!(victim.validators().len(), 2);
        for h in [4u64, 5, 6] {
            let kp = key_for_turn(&keys3, chain_a.validators(), h);
            let b = seal_at(h, chain_a.tip_hash(), vec![], &kp, t0() + h * 10_000);
            chain_a.append(b.clone()).unwrap();
            victim.append(b).unwrap();
        }

        // Пир ушёл вперёд на двух блоках (как n1 в инциденте: его ветка длиннее).
        let mut peer = Blockchain::new(vs3, &alloc).unwrap();
        for b in chain_a.blocks().to_vec() {
            if b.header.height > 0 {
                peer.append(b).unwrap();
            }
        }
        for h in [7u64, 8] {
            let kp = key_for_turn(&keys3, peer.validators(), h);
            let b = seal_at(h, peer.tip_hash(), vec![], &kp, t0() + h * 10_000);
            peer.append(b).unwrap();
        }
        assert_eq!(peer.height(), 8);

        // Полный ресинк жертвы к пиру обязан сойтись: раньше падал
        // «не очередь …» на ранней высоте генезис-эры.
        let applied = victim.replace_with(peer.blocks().to_vec()).unwrap();
        assert!(applied, "ресинк обязан применить более длинную цепь");
        assert_eq!(victim.height(), 8);
        assert_eq!(victim.tip_hash(), peer.tip_hash());
        assert_eq!(victim.validators().list(), peer.validators().list());
    }

    /// Gov-транзакция без 2/3 подписей — отклоняется целиком (блок не принят).
    #[test]
    fn gov_tx_without_quorum_rejected() {
        let (mut chain, keys) = funded_chain();
        let mut gov = Transaction::gov_new(crate::tx::GovPayload {
            params: None,
            add: vec![KeyPair::random().address()],
            remove: vec![],
        });
        gov.gov_sign_with(&keys[0]); // 1 подпись из 2 — мало
        let s1 = key_for_turn(&keys, chain.validators(), 1);
        let err = chain
            .append(Block::seal(1, chain.tip_hash(), vec![gov], &s1))
            .unwrap_err();
        assert!(err.to_string().contains("недостаточно подписей"), "{err}");
        // состав не изменился
        assert_eq!(chain.validators().len(), 2);
    }

    /// Старые блоки (без поля turn) читаются как есть, их хэши не меняются.
    #[test]
    fn old_chain_without_turn_field_still_valid() {
        let (mut chain, keys) = funded_chain();
        let s1 = key_for_turn(&keys, chain.validators(), 1);
        let mut b1 = Block::seal(1, chain.tip_hash(), vec![], &s1);
        // имитация старого сохранения: turn отсутствует
        b1.header.turn = None;
        b1.header.signature = b1.header.signature.clone();
        b1.hash = Block::compute_hash(&b1.header);
        b1.header.signature = {
            let kp = &s1;
            kp.sign(Block::canonical(&b1.header).as_bytes())
        };
        b1.hash = Block::compute_hash(&b1.header);
        chain.append(b1).unwrap();
        assert_eq!(chain.tip_turn(), 1); // turn = высота
    }

    /// Пропуск хода оффлайн-валидатора: раньше тайм-аута — отказ, после — приём.
    /// Тайм-аут ЕДИНЫЙ (10 с) и не умножается на число пропусков.
    #[test]
    fn offline_validator_slot_skipped_after_timeout() {
        let (mut chain, keys) = funded_chain();
        let s1 = key_for_turn(&keys, chain.validators(), 1);
        chain.append(seal_at(1, chain.tip_hash(), vec![], &s1, t0())).unwrap();

        // ход 2 принадлежит другому валидатору (офлайн). Его «сосед» скрепляет
        // с ходом 3 (пропуск 1): раньше тайм-аута — нельзя, после — можно.
        let skipper = key_for_turn(&keys, chain.validators(), 3);
        let prev_ts = chain.tip_timestamp();
        let tip = chain.tip_hash();
        let make = |ts: u64| {
            let mut b = Block::seal_turn(2, tip.clone(), vec![], &skipper, 3);
            b.header.timestamp = ts;
            b.header.signature = skipper.sign(Block::canonical(&b.header).as_bytes());
            b.hash = Block::compute_hash(&b.header);
            b
        };
        let too_early = make(prev_ts + 1_000);
        let err = chain.append(too_early).unwrap_err();
        assert!(err.to_string().contains("каденса"), "{err}");

        let in_time = make(prev_ts + crate::block::SKIP_STEP_MS + 1);
        chain.append(in_time).unwrap();
        assert_eq!(chain.tip_turn(), 3);

        // несколько пропусков подряд — тайм-аут тот же единый 10 с (не 20/30):
        // иначе в сети из 8 валидаторов с 5 офлайн каждый блок ждал бы минуту.
        let skipper2 = key_for_turn(&keys, chain.validators(), 5);
        let prev_ts2 = chain.tip_timestamp();
        let tip2 = chain.tip_hash();
        let mut b = Block::seal_turn(3, tip2, vec![], &skipper2, 5);
        b.header.timestamp = prev_ts2 + crate::block::SKIP_STEP_MS + 1;
        b.header.signature = skipper2.sign(Block::canonical(&b.header).as_bytes());
        b.hash = Block::compute_hash(&b.header);
        chain.append(b).unwrap();
        assert_eq!(chain.tip_turn(), 5);
    }

    /// РЕГРЕСС «блоки пачками по секунде»: два валидатора, опрашивающие сеть
    /// с рассинхронизированными тиками, раньше скрепляли блоки с разницей
    /// в секунду — теперь консенсус требует минимум MIN_BLOCK_GAP_MS между
    /// последовательными блоками.
    /// РЕГРЕСС «блоки пачками по секунде»: два валидатора, опрашивающие сеть
    /// с рассинхронизированными тиками, раньше скрепляли блоки с разницей
    /// в секунду — теперь консенсус требует минимум MIN_BLOCK_GAP_MS между
    /// последовательными блоками.
    #[test]
    fn block_burst_rejected_by_cadence() {
        let (mut chain, keys) = funded_chain();
        let s1 = key_for_turn(&keys, chain.validators(), 1);
        let s2 = key_for_turn(&keys, chain.validators(), 2);
        let t = t0();
        chain.append(seal_at(1, chain.tip_hash(), vec![], &s1, t)).unwrap();

        // блок №2 через секунду после №1 — «пачка», отказ
        let burst = seal_at(2, chain.tip_hash(), vec![], &s2, t + 1_000);
        let err = chain.append(burst).unwrap_err();
        assert!(err.to_string().contains("каденса"), "{err}");

        // через MIN_BLOCK_GAP_MS — принят
        let ok = seal_at(
            2,
            chain.tip_hash(),
            vec![],
            &s2,
            t + crate::block::MIN_BLOCK_GAP_MS,
        );
        chain.append(ok).unwrap();
        assert_eq!(chain.height(), 2);
    }

    /// Скрепить блок с КОРНЕМ состояния после блока — ровно как прод-путь
    /// (node.rs): транзакции, комиссии, эмиссия; корень считает state::state_root.
    fn seal_at_rooted(
        height: u64,
        prev_hash: String,
        txs: Vec<Transaction>,
        kp: &KeyPair,
        ts: u64,
        pre_state: &Accounts,
    ) -> Block {
        let mut accs = pre_state.clone();
        let mut total_fee = 0u64;
        for tx in &txs {
            if !tx.is_gov() {
                crate::state::apply_tx(&mut accs, tx).expect("тестовые tx применимы");
                total_fee = total_fee.saturating_add(tx.fee);
            }
        }
        crate::state::credit_fees(&mut accs, &kp.address(), total_fee);
        // НАГРАДА ЭМИССИИ: прод-путь начисляет её при apply блока (v1.3.24),
        // корень в тесте обязан считаться по ТЕМ ЖЕ правилам.
        let reward = crate::emission::reward_for_height(height);
        if reward > 0 {
            crate::state::credit_emission(&mut accs, &kp.address(), reward);
        }
        let root = crate::state::state_root(&accs);
        let mut b = Block::seal_turn_root(height, prev_hash, txs, kp, height, Some(root));
        b.header.timestamp = ts;
        b.header.signature = kp.sign(Block::canonical(&b.header).as_bytes());
        b.hash = Block::compute_hash(&b.header);
        b
    }

    /// Инвариант денежной политики v1.3.24: после серии блоков суммарный
    /// баланс ВСЕХ аккаунтов равен genesis-распределению + выпущено по
    /// графику эмиссии (награда — единственный путь создания монет, ровно
    /// по графику; произвольного минта не существует).
    #[test]
    fn supply_grows_only_by_emission_schedule() {
        let (mut chain, keys) = funded_chain();
        let genesis_supply = chain.total_issued() + chain.genesis_alloc().values().sum::<u64>();
        assert_eq!(
            crate::state::total_balance(chain.accounts()),
            genesis_supply,
            "генезис: предложение = распределению (эмиссия ещё не началась)"
        );
        let receiver = "0xc0ffee0000000000000000000000000000000000".to_string();
        let mut t = t0();
        for h in 1..=6u64 {
            let s = key_for_turn(&keys, chain.validators(), h);
            let sender = other_key(&keys, chain.validators(), h);
            let txs = if h % 2 == 0 {
                vec![signed_tx(&sender, &receiver, h / 2 - 1)]
            } else {
                vec![]
            };
            chain.append(seal_at_rooted(h, chain.tip_hash(), txs, &s, t, chain.accounts())).unwrap();
            t += 10_000;
            let expected = chain.genesis_alloc().values().sum::<u64>()
                + crate::emission::issued_through(h);
            assert_eq!(
                crate::state::total_balance(chain.accounts()),
                expected,
                "после блока {h}: предложение != genesis + график эмиссии",
            );
            // API-показатели согласованы между собой
            assert_eq!(chain.total_issued(), crate::emission::issued_through(h));
            assert_eq!(chain.total_supply(), expected);
        }
    }

    /// Шаг А: genesis несёт корень начального состояния; блок, скреплённый
    /// с честным корнем, принимается, и корень вершины совпадает с фактическим
    /// состоянием узла после блока.
    #[test]
    fn state_root_written_and_verified() {
        let (mut chain, keys) = funded_chain();
        let s1 = key_for_turn(&keys, chain.validators(), 1);
        // genesis: корень из genesis-распределения проверяется узлом
        assert_eq!(
            chain.blocks()[0].header.state_root.as_deref(),
            Some(crate::state::state_root(chain.accounts()).as_str())
        );
        let receiver = "0xabababababababababababababababababababab".to_string();
        let b1 = seal_at_rooted(
            1,
            chain.tip_hash(),
            vec![signed_tx(&s1, &receiver, 0)],
            &s1,
            t0(),
            chain.accounts(),
        );
        chain.append(b1).unwrap();
        assert_eq!(chain.height(), 1);
        assert_eq!(
            chain.blocks()[1].header.state_root.as_deref(),
            Some(crate::state::state_root(chain.accounts()).as_str()),
            "корень в заголовке = фактическому состоянию после блока"
        );
    }

    /// Шаг А: подменённый state_root — блок отвергнут целиком. Корень не входит
    /// в канон (хэш и подпись остаются валидными!), поэтому единственная
    /// защита — пересчёт корня на каждом узле. Тест фиксирует именно это:
    /// криптография не спасает, спасает детерминированная проверка состояния.
    #[test]
    fn wrong_state_root_rejected() {
        let (mut chain, keys) = funded_chain();
        let s1 = key_for_turn(&keys, chain.validators(), 1);
        let mut b1 = seal_at_rooted(1, chain.tip_hash(), vec![], &s1, t0(), chain.accounts());
        b1.header.state_root = Some("0xdeadbeef00000000".into());
        let err = chain.append(b1).unwrap_err();
        assert!(err.to_string().contains("state_root"), "{err}");
        // цепь не изменилась
        assert_eq!(chain.height(), 0);
    }

    /// Шаг А: блок старого формата (без поля state_root) принимается —
    /// совместимость сохранённых цепей, как с полем turn.
    #[test]
    fn legacy_block_without_state_root_still_valid() {
        let (mut chain, keys) = funded_chain();
        let s1 = key_for_turn(&keys, chain.validators(), 1);
        chain
            .append(seal_at(1, chain.tip_hash(), vec![], &s1, t0()))
            .unwrap();
        assert!(chain.blocks()[1].header.state_root.is_none());
        assert_eq!(chain.height(), 1);
    }

    /// Шаг А: внешняя цепь с ЧУЖИМ корнем в блоке не проходит синк
    /// (replace_with валидирует каждый блок — та же проверка на пути синка).
    #[test]
    fn foreign_chain_with_bad_state_root_rejected() {
        let (mut chain_a, keys) = funded_chain();
        let s1 = key_for_turn(&keys, chain_a.validators(), 1);
        let mut b1 = seal_at_rooted(1, chain_a.tip_hash(), vec![], &s1, t0(), chain_a.accounts());
        b1.header.state_root = Some("0xffffff".into());
        chain_a.blocks.push(b1); // форк с кривым корнем
        let (mut chain_b, _) = funded_chain();
        let err = chain_b
            .replace_with(chain_a.blocks().to_vec())
            .unwrap_err();
        assert!(err.to_string().contains("state_root"), "{err}");
    }

    // ---------- шаг Б: быстрый синк по чекпоинтам ----------

    /// Длинная цепь (45 блоков, 3 валидатора) с gov-сменой на блоке 3 —
    /// для тестов чекпоинт-синка. Возвращает также снапшот и чекпоинт
    /// на высоте 20 (собран в момент, когда цепь была ровно на 20-й высоте).
    fn long_chain_with_cp20()
    -> (Blockchain, Vec<Block>, Vec<KeyPair>, BTreeMap<String, u64>, Vec<String>, Accounts, crate::checkpoint::Checkpoint)
    {
        let k1 = KeyPair::from_hex(
            "1111111111111111111111111111111111111111111111111111111111111111",
        )
        .unwrap();
        let k2 = KeyPair::from_hex(
            "2222222222222222222222222222222222222222222222222222222222222222",
        )
        .unwrap();
        let k3 = KeyPair::from_hex(
            "3333333333333333333333333333333333333333333333333333333333333333",
        )
        .unwrap();
        let k4 = KeyPair::from_hex(
            "4444444444444444444444444444444444444444444444444444444444444444",
        )
        .unwrap();
        // генезис: k1..k3; gov на блоке 3 добавляет k4 (его ключ есть —
        // он скрепляет свои ходы, очередь после смены состава живая)
        let keys = vec![k1, k2, k3, k4];
        let list: Vec<String> = keys[..3].iter().map(|k| k.address()).collect();
        let mut alloc = BTreeMap::new();
        for a in &list {
            alloc.insert(a.clone(), 1_000u64);
        }
        let mut chain = Blockchain::new(ValidatorSet::new(list.clone()), &alloc).unwrap();

        let newcomer = keys[3].address();
        let mut gov = Transaction::gov_new(crate::tx::GovPayload {
            params: None,
            add: vec![newcomer.clone()],
            remove: vec![],
        });
        for k in &keys[..3] {
            gov.gov_sign_with(k);
        }

        // база времени: 45 блоков по MIN_BLOCK_GAP — все в прошлом
        let mut t = crate::now_ms().saturating_sub(300_000);
        let vs_at = |chain: &Blockchain, h: u64| -> KeyPair {
            let want = chain.validators().proposer_of(h);
            keys.iter().find(|k| k.address() == want).unwrap().clone()
        };
        let mut snapshot20: Option<Accounts> = None;
        let mut cp20: Option<crate::checkpoint::Checkpoint> = None;
        for h in 1..=45u64 {
            let txs = if h == 3 { vec![gov.clone()] } else { vec![] };
            let k = vs_at(&chain, h);
            let mut b = Block::seal_turn(h, chain.tip_hash(), txs, &k, h);
            b.header.timestamp = t;
            b.header.signature = k.sign(Block::canonical(&b.header).as_bytes());
            b.hash = Block::compute_hash(&b.header);
            chain.append(b).unwrap();
            t += crate::block::MIN_BLOCK_GAP_MS;
            if h == 20 {
                snapshot20 = Some(chain.accounts().clone());
                cp20 = Some(crate::checkpoint::build_for(&chain, 20, None).unwrap());
            }
        }
        let blocks = chain.blocks().to_vec();
        (
            chain,
            blocks,
            keys,
            alloc,
            list,
            snapshot20.expect("снапшот на 20 собран"),
            cp20.expect("чекпоинт на 20 собран"),
        )
    }

    /// Шаг Б: свежая нода входит в цепь по чекпоинту — высота, состояние и
    /// состав совпадают с полностью валидированной цепью.
    #[test]
    fn checkpoint_sync_replaces_chain() {
        let (chain_a, blocks, keys, alloc, list, snap20, cp20) = long_chain_with_cp20();
        let mut signed = cp20.clone();
        for k in &keys {
            signed.sign_with(k); // 3 подписи из 4 действующих (порог ceil(2*4/3)=3)
        }
        let mut chain_b = Blockchain::new(ValidatorSet::new(list), &alloc).unwrap();
        let ok = chain_b
            .replace_with_checkpoint(blocks, &[signed], &snap20)
            .unwrap();
        assert!(ok);
        assert_eq!(chain_b.height(), 45);
        assert_eq!(chain_b.accounts(), chain_a.accounts(), "состояние идентично");
        assert_eq!(
            chain_b.validators().list(),
            chain_a.validators().list(),
            "gov-смена на блоке 3 выведена через чекпоинт"
        );
    }

    /// Шаг Б: подменённый снапшот аккаунтов не проходит против подписанного
    /// state_root.
    #[test]
    fn checkpoint_sync_rejects_tampered_snapshot() {
        let (_, blocks, keys, alloc, list, mut snap20, cp20) = long_chain_with_cp20();
        let mut signed = cp20.clone();
        for k in &keys {
            signed.sign_with(k);
        }
        // подмешиваем монету в чужой аккаунт
        let victim = KeyPair::random().address();
        snap20.insert(victim, crate::state::Account { balance: 9_999, nonce: 0 });
        let mut chain_b = Blockchain::new(ValidatorSet::new(list), &alloc).unwrap();
        let err = chain_b
            .replace_with_checkpoint(blocks, &[signed], &snap20)
            .unwrap_err();
        assert!(err.to_string().contains("state_root"), "{err}");
    }

    /// Шаг Б: чекпоинт с чужим block_hash (вершина не та) отвергается.
    #[test]
    fn checkpoint_sync_rejects_bad_block_hash() {
        let (_, blocks, keys, alloc, list, snap20, mut cp20) = long_chain_with_cp20();
        cp20.block_hash = "0xdead".repeat(8);
        let mut signed = cp20.clone();
        for k in &keys {
            signed.sign_with(k);
        }
        let mut chain_b = Blockchain::new(ValidatorSet::new(list), &alloc).unwrap();
        let err = chain_b
            .replace_with_checkpoint(blocks, &[signed], &snap20)
            .unwrap_err();
        assert!(err.to_string().contains("block_hash") || err.to_string().contains("чекпоинт"), "{err}");
    }

    /// Шаг Б: без кворума 2/3 чекпоинт недействителен.
    #[test]
    fn checkpoint_sync_rejects_missing_quorum() {
        let (_, blocks, keys, alloc, list, snap20, mut cp20) = long_chain_with_cp20();
        cp20.sign_with(&keys[0]); // 1 подпись при пороге 3
        let mut chain_b = Blockchain::new(ValidatorSet::new(list), &alloc).unwrap();
        let err = chain_b
            .replace_with_checkpoint(blocks, &[cp20], &snap20)
            .unwrap_err();
        assert!(err.to_string().contains("недостаточно подписей"), "{err}");
    }

    /// Шаг Б: равная/короткая кандидат-цепь не применяется (Ok(false)).
    #[test]
    fn checkpoint_sync_equal_chain_not_applied() {
        let (chain_a, blocks, keys, alloc, list, snap20, cp20) = long_chain_with_cp20();
        let mut signed = cp20.clone();
        for k in &keys {
            signed.sign_with(k);
        }
        let mut chain_b = Blockchain::new(ValidatorSet::new(list), &alloc).unwrap();
        assert!(chain_b
            .replace_with_checkpoint(blocks.clone(), &[signed.clone()], &snap20)
            .unwrap());
        // повтор с теми же данными: не длиннее — не применяется
        assert!(!chain_b
            .replace_with_checkpoint(blocks, &[signed], &snap20)
            .unwrap());
        assert_eq!(chain_b.height(), chain_a.height());
    }

    /// Шаг Б: чекпоинт чужой сети (другой genesis) отвергается.
    #[test]
    fn checkpoint_sync_foreign_genesis_rejected() {
        let (_, blocks, keys, alloc, list, snap20, mut cp20) = long_chain_with_cp20();
        cp20.genesis_hash = "0xanother-network".into();
        let mut signed = cp20.clone();
        for k in &keys {
            signed.sign_with(k);
        }
        let mut chain_b = Blockchain::new(ValidatorSet::new(list), &alloc).unwrap();
        // genesis_b != genesis чекпоинта → расхождение по genesis
        let err = chain_b
            .replace_with_checkpoint(blocks, &[signed], &snap20)
            .unwrap_err();
        assert!(err.to_string().contains("genesis"), "{err}");
    }

    // ══════ Шаг Г: вход «без истории» (replace_with_epoch) ══════

    /// Скрепить блок с корнем состояния ПОСЛЕ блока (шаг А) — как в сети.
    fn seal_rooted_tx(height: u64, chain: &Blockchain, txs: Vec<Transaction>, kp: &KeyPair, ts: u64) -> Block {
        let mut accs = chain.accounts().clone();
        let mut fee = 0u64;
        for tx in &txs {
            if !tx.is_gov() {
                crate::state::apply_tx(&mut accs, tx).expect("тестовые tx применимы");
                fee += tx.fee;
            }
        }
        crate::state::credit_fees(&mut accs, &kp.address(), fee);
        // НАГРАДА ЭМИССИИ (v1.3.24): как в прод-пути apply блока.
        let reward = crate::emission::reward_for_height(height);
        if reward > 0 {
            crate::state::credit_emission(&mut accs, &kp.address(), reward);
        }
        let root = crate::state::state_root(&accs);
        let mut b = Block::seal_turn_root(height, chain.tip_hash(), txs, kp, height, Some(root));
        b.header.timestamp = ts;
        b.header.signature = kp.sign(Block::canonical(&b.header).as_bytes());
        b.hash = Block::compute_hash(&b.header);
        b
    }

    /// Цепь 40 блоков, 2 валидатора: блок 22 — ДВА перевода одного отправителя
    /// (хвост №1: прямой проход эпохи обязан сходиться), блок 24 — gov: входит
    /// третий валидатор (в ХВОСТЕ быстрого синка — проверка якоря состава).
    fn chain_40() -> (Blockchain, Vec<KeyPair>, KeyPair) {
        let (vs, keys) = two_validators();
        let k3 = KeyPair::from_hex(
            "3333333333333333333333333333333333333333333333333333333333333333",
        )
        .unwrap();
        let mut alloc = BTreeMap::new();
        for k in &keys {
            alloc.insert(k.address(), TEST_GENESIS_ALLOC);
        }
        let mut chain = Blockchain::new(vs, &alloc).unwrap();
        // k3 войдёт в состав gov-блоком 24 и обязан скреплять СВОИ ходы
        let mut all_keys = keys.clone();
        all_keys.push(k3.clone());
        let receiver = "0xf0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0".to_string();
        let mut t = t0();
        for h in 1..=40u64 {
            let k = key_for_turn(&all_keys, chain.validators(), h);
            let txs: Vec<Transaction> = match h {
                22 => {
                    let mut a = Transaction::new(keys[0].address(), receiver.clone(), 10, 1, 0);
                    a.sign_with(&keys[0]);
                    let mut b = Transaction::new(keys[0].address(), receiver.clone(), 20, 1, 1);
                    b.sign_with(&keys[0]);
                    vec![a, b]
                }
                24 => {
                    let mut g = Transaction::gov_new(crate::tx::GovPayload {
                        params: None,
                        add: vec![k3.address()],
                        remove: vec![],
                    });
                    g.gov_sign_with(&keys[0]);
                    g.gov_sign_with(&keys[1]);
                    vec![g]
                }
                _ => vec![],
            };
            let b = seal_rooted_tx(h, &chain, txs, &k, t);
            chain.append(b).unwrap();
            t += crate::block::MIN_BLOCK_GAP_MS;
        }
        (chain, keys, k3)
    }

    /// Доказанная zk-эпоха 20 + подписанный чекпоинт (историческая сборка:
    /// poseidon_root берётся из последнего корня шагов — как у сборки на вершине).
    fn proven_cp20(chain: &Blockchain, keys: &[KeyPair]) -> crate::checkpoint::Checkpoint {
        let start = crate::zk::driver::state_at_by_forward(chain, 0).unwrap();
        let (zk, _stats) = crate::zk::driver::build_epoch(chain, 20, &start, true).unwrap();
        let mut cp = crate::checkpoint::build_for(chain, 20, None).unwrap();
        cp.poseidon_root = zk.steps.last().unwrap().roots().unwrap().1;
        cp.zk_epoch = Some(zk);
        for k in keys {
            cp.sign_with(k);
        }
        cp
    }

    /// ХВОСТ №1 (эмпирическая проба): инверсия шага В на блоке с ДВУМЯ
    /// переводами одного отправителя на ВЕРШИНЕ цепи. transition_for_block
    /// восстанавливает состояние из вершины — корректен только для h == tip.
    #[test]
    fn probe_inversion_two_tx_same_sender_at_tip() {
        let (vs, keys) = two_validators();
        let mut alloc = BTreeMap::new();
        for k in &keys {
            alloc.insert(k.address(), TEST_GENESIS_ALLOC);
        }
        let mut chain = Blockchain::new(vs, &alloc).unwrap();
        let receiver = "0xf1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1".to_string();
        let mut t = t0();
        for h in 1..=22u64 {
            let k = key_for_turn(&keys, chain.validators(), h);
            let txs: Vec<Transaction> = if h == 22 {
                // отправитель — НЕ пропозер блока (граница схемы шага В)
                let sender = other_key(&keys, chain.validators(), h);
                let mut a = Transaction::new(sender.address(), receiver.clone(), 10, 1, 0);
                a.sign_with(&sender);
                let mut b = Transaction::new(sender.address(), receiver.clone(), 20, 1, 1);
                b.sign_with(&sender);
                vec![a, b]
            } else {
                vec![]
            };
            let b = seal_rooted_tx(h, &chain, txs, &k, t);
            chain.append(b).unwrap();
            t += crate::block::MIN_BLOCK_GAP_MS;
        }
        assert_eq!(chain.height(), 22);
        match crate::zk::driver::transition_for_block(&chain, 22) {
            Ok((_w, p)) => println!(
                "ПРОБА инверсии (h == tip): сошлась; old {}… → new {}…",
                crate::zk::driver::fp_hex(&p.old_root)[..16].to_string(),
                crate::zk::driver::fp_hex(&p.new_root)[..16].to_string()
            ),
            Err(e) => panic!("ПРОБА инверсии (h == tip): НЕ сошлась: {e}"),
        }
        // ХВОСТ №1, вторая половина: тот же сценарий на НЕ-вершине (цепь
        // chain_40 доросла до 40) — обязан ЧЕСТНО отвергаться с ясной ошибкой
        // (раньше «молча не сходился» с невнятным сообщением про инверсию)
        let (chain40, _keys40, _k3) = chain_40();
        let err = crate::zk::driver::transition_for_block(&chain40, 22).unwrap_err();
        println!("ПРОБА инверсии (h < tip): {err}");
        assert!(
            err.to_string().contains("только блок вершины"),
            "ожидался честный отказ: {err}"
        );
    }

    #[test]
    fn epoch_forward_pass_handles_two_tx_one_sender() {
        // проход эпохи применяет tx в порядке блока — обязан сходиться всегда
        // (в отличие от инверсии шага В, см. transition_for_block).
        let (chain, _keys, k3) = chain_40();
        let start = crate::zk::driver::state_at_by_forward(&chain, 20).unwrap();
        let (zk, stats) = crate::zk::driver::build_epoch(&chain, 40, &start, false).unwrap();
        assert_eq!(stats.transfers, 2, "оба перевода блока 22 в шагах эпохи");
        assert_eq!(stats.credits, 20);
        assert_eq!(zk.steps.len(), 22);
        // снапшот конца эпохи = состоянию после блока 40 (со сменой состава k3)
        let root40 = chain
            .block_by_height(40)
            .unwrap()
            .header
            .state_root
            .clone()
            .unwrap();
        assert_eq!(crate::state::state_root(&zk.zk_snap), root40);
        // gov-блок 24 не дал шагов (состояние не трогает), но k3 в составе 40
        assert!(chain.validators_at(40).unwrap().contains(&k3.address()));
    }

    #[test]
    fn replace_with_epoch_historyless() {
        let (chain, keys, k3) = chain_40();
        let cp = proven_cp20(&chain, &keys);
        assert_eq!(cp.height, 20);
        assert_eq!(cp.signatures.len(), 2, "кворум 2/2");

        // входящая нода: свой генезис, НОЛЬ блоков, кроме хвоста 21..=40
        let (vs, _keys2) = two_validators();
        let mut alloc = BTreeMap::new();
        for k in &keys {
            alloc.insert(k.address(), TEST_GENESIS_ALLOC);
        }
        let mut fresh = Blockchain::new(vs, &alloc).unwrap();
        assert_eq!(fresh.genesis_hash(), chain.genesis_hash());
        let tail: Vec<Block> = chain.blocks()[21..=40].to_vec();
        assert_eq!(tail.len(), 20, "хвост — только блоки после чекпоинта");

        let replaced = fresh
            .replace_with_epoch(tail, &[cp])
            .expect("вход без истории состоялся");
        assert!(replaced);
        assert_eq!(fresh.height(), 40);
        // ИСТОРИИ НЕТ: генезис + 20 блоков хвоста вместо 41
        assert_eq!(fresh.blocks().len(), 21, "блоки 1..=20 не передавались");
        // состояние идентично полностью валидированной цепи
        assert_eq!(fresh.accounts(), chain.accounts());
        // состав: якорь + gov из хвоста (блок 24) — k3 выведен БЕЗ истории
        assert_eq!(fresh.validators().list(), chain.validators().list());
        assert!(fresh.validators().contains(&k3.address()));
        assert_eq!(
            fresh.validators_at(40).unwrap().list(),
            chain.validators_at(40).unwrap().list()
        );
        // составы ДО якоря честно недоступны (блоков нет)
        assert!(fresh.validators_at(19).is_err());
        // и повторный вход следующего узла от этой цепи возможен: она хранит
        // потреблённые чекпоинты отдельно (node.rs), здесь — только инвариант цепи
        assert_eq!(fresh.genesis_hash(), chain.genesis_hash());
    }

    // ---------- gov-параметры комиссий (v1.5.10) ----------

    /// gov-транзакция «изменить параметры комиссий», подписанная всем составом.
    fn gov_params_tx(keys: &[KeyPair], p: crate::tx::GovParams) -> Transaction {
        let mut gov = Transaction::gov_new(crate::tx::GovPayload {
            add: vec![],
            remove: vec![],
            params: Some(p),
        });
        for k in keys {
            gov.gov_sign_with(k);
        }
        gov
    }

    /// Параметры вступают в силу СО СЛЕДУЮЩЕГО блока: в блоке 1 ещё константы,
    /// со 2-го — новый минимум комиссии; перевод «ниже минимума» отвергается
    /// целиком (блок), с достаточной комиссией принимается.
    #[test]
    fn gov_params_take_effect_next_block() {
        let (mut chain, keys) = funded_chain();
        let mut p = crate::tx::GovParams::default();
        p.min_fee_nit = 500;
        p.effective_height = 2;
        let gov = gov_params_tx(&keys, p.clone());
        let s1 = key_for_turn(&keys, chain.validators(), 1);
        chain
            .append(seal_at(1, chain.tip_hash(), vec![gov], &s1, t0()))
            .unwrap();
        assert_eq!(chain.params_at(1), crate::tx::GovParams::default());
        assert_eq!(chain.params_at(2), p);
        assert_eq!(chain.params_next_block(), p);
        let sender = other_key(&keys, chain.validators(), 2);
        let mut cheap = Transaction::new(
            sender.address(),
            "0xabababababababababababababababababababab".into(),
            100,
            1,
            0,
        );
        cheap.sign_with(&sender);
        let s2 = key_for_turn(&keys, chain.validators(), 2);
        let err = chain
            .append(seal_at(2, chain.tip_hash(), vec![cheap], &s2, t0() + 10_000))
            .unwrap_err();
        assert!(err.to_string().contains("ниже минимума"), "{err}");
        // цепь не изменилась
        assert_eq!(chain.height(), 1);
        let mut ok = Transaction::new(
            sender.address(),
            "0xabababababababababababababababababababab".into(),
            100,
            500,
            0,
        );
        ok.sign_with(&sender);
        chain
            .append(seal_at(2, chain.tip_hash(), vec![ok], &s2, t0() + 10_000))
            .unwrap();
        assert_eq!(chain.height(), 2);
    }

    /// effective_height «в текущем блоке» запрещён: gov скрепляется в блок N —
    /// параметры обязаны действовать с высоты > N.
    #[test]
    fn gov_params_effective_in_present_rejected() {
        let (mut chain, keys) = funded_chain();
        let mut p = crate::tx::GovParams::default();
        p.effective_height = 1;
        let gov = gov_params_tx(&keys, p);
        let s1 = key_for_turn(&keys, chain.validators(), 1);
        let err = chain
            .append(seal_at(1, chain.tip_hash(), vec![gov], &s1, t0()))
            .unwrap_err();
        assert!(err.to_string().contains("не в будущем"), "{err}");
        assert_eq!(chain.height(), 0);
    }

    /// Процентная комиссия переводов: блок с переводом «ниже процента» отвергнут.
    #[test]
    fn gov_params_pct_fee_enforced() {
        let (mut chain, keys) = funded_chain();
        let mut p = crate::tx::GovParams::default();
        p.fee_pct_bp = 500; // максимум допустимого: 5 %
        p.effective_height = 2;
        let gov = gov_params_tx(&keys, p);
        let s1 = key_for_turn(&keys, chain.validators(), 1);
        chain
            .append(seal_at(1, chain.tip_hash(), vec![gov], &s1, t0()))
            .unwrap();
        let sender = other_key(&keys, chain.validators(), 2);
        // сумма 1 000 нит → минимальная комиссия 50 нит (5 %)
        let mut cheap = Transaction::new(
            sender.address(),
            "0xabababababababababababababababababababab".into(),
            1_000,
            5,
            0,
        );
        cheap.sign_with(&sender);
        let s2 = key_for_turn(&keys, chain.validators(), 2);
        let err = chain
            .append(seal_at(2, chain.tip_hash(), vec![cheap], &s2, t0() + 10_000))
            .unwrap_err();
        assert!(err.to_string().contains("ниже минимума"), "{err}");
    }

    /// Антиспам-потолок сообщений берётся из gov-параметров, а не из константы:
    /// потолок поднят до 20 — 11 сообщений одного адреса в блоке проходят.
    #[test]
    fn gov_params_raise_message_cap() {
        // баланс побольше: 11 сообщений с комиссией по формуле
        let (vs, keys) = two_validators();
        let mut alloc = BTreeMap::new();
        for k in &keys {
            alloc.insert(k.address(), 1_000_000);
        }
        let mut chain = Blockchain::new(vs, &alloc).unwrap();
        let mut p = crate::tx::GovParams::default();
        p.max_per_block_per_addr = 20;
        p.effective_height = 2;
        let gov = gov_params_tx(&keys, p);
        let s1 = key_for_turn(&keys, chain.validators(), 1);
        chain
            .append(seal_at(1, chain.tip_hash(), vec![gov], &s1, t0()))
            .unwrap();
        let sender = other_key(&keys, chain.validators(), 2);
        let text = b"hi";
        let mut msgs = Vec::new();
        for i in 0..11u64 {
            let mut tx = Transaction::message_new(
                "0xabababababababababababababababababababab".into(),
                crate::tx::chat::required_fee(text.len()),
                i,
                fake_env(&sender, text),
            );
            tx.sign_with(&sender);
            msgs.push(tx);
        }
        let s2 = key_for_turn(&keys, chain.validators(), 2);
        chain
            .append(seal_at(2, chain.tip_hash(), msgs, &s2, t0() + 10_000))
            .unwrap();
        assert_eq!(chain.height(), 2);
    }

    /// Конверт сообщения для тестов (нулевой шифротекст нужной длины).
    fn fake_env(kp: &KeyPair, text: &[u8]) -> String {
        let mut raw = vec![crate::tx::chat::ENVELOPE_VERSION];
        raw.extend_from_slice(&hex::decode(kp.public_hex()).unwrap());
        raw.extend_from_slice(&[0u8; 12]);
        raw.extend_from_slice(&[0u8; 16]);
        raw.extend_from_slice(text);
        hex::encode(raw)
    }

    // ---------- профили-ники (v1.5.11) ----------

    fn profile_tx(kp: &KeyPair, nick: &str, status: &str, nonce: u64) -> Transaction {
        let mut tx = Transaction::profile_new(nick.into(), status.into(), 1, nonce);
        tx.sign_with(kp);
        tx
    }

    /// Профиль попадает в блок и реестр: ник → владелец, рестарт
    /// (serde-круг) реестр сохраняет.
    #[test]
    fn profile_registered_and_survives_restart() {
        let (mut chain, keys) = funded_chain();
        let sender = other_key(&keys, chain.validators(), 1);
        let tx = profile_tx(&sender, "alice", "основатель сети", 0);
        let s1 = key_for_turn(&keys, chain.validators(), 1);
        chain
            .append(seal_at(1, chain.tip_hash(), vec![tx], &s1, t0()))
            .unwrap();
        let e = chain.profile_of_nick("alice").expect("ник в реестре");
        assert_eq!(e.addr, sender.address());
        assert_eq!(e.status, "основатель сети");
        assert_eq!(e.height, 1);
        // рестарт: сериализация цепи → десериализация (путь журнала)
        let json = serde_json::to_string(&chain).unwrap();
        let back: Blockchain = serde_json::from_str(&json).unwrap();
        let e2 = back.profile_of_nick("alice").expect("реестр пережил рестарт");
        assert_eq!(e2.addr, sender.address());
    }

    /// «Кто первый записал ник — того и имя»: повторная заявка другого
    /// адреса отвергается В ЦЕЛОМ блоке (validate_block_full).
    #[test]
    fn nick_taken_by_other_addr_rejected() {
        let (mut chain, keys) = funded_chain();
        let s1 = key_for_turn(&keys, chain.validators(), 1);
        chain
            .append(seal_at(
                1,
                chain.tip_hash(),
                vec![profile_tx(&keys[0], "bob", "", 0)],
                &s1,
                t0(),
            ))
            .unwrap();
        // соперник — независимый ключ (не из состава: порядок ключей в
        // ValidatorSet отсортирован, other_key может вернуть владельца ника)
        let rival = KeyPair::random();
        let s2 = key_for_turn(&keys, chain.validators(), 2);
        let err = chain
            .append(seal_at(
                2,
                chain.tip_hash(),
                vec![profile_tx(&rival, "bob", "перехват", 0)],
                &s2,
                t0() + 10_000,
            ))
            .unwrap_err();
        assert!(
            err.to_string().contains("уже занят"),
            "ожидали отказ по занятости ника: {err}"
        );
        // реестр не изменился: владелец прежний
        assert_eq!(chain.profile_of_nick("bob").unwrap().addr, keys[0].address());
    }

    /// Владелец обновляет профиль: статус меняется, перенос ника
    /// освобождает старый, старый тут же забирает другой адрес.
    #[test]
    fn owner_updates_profile_and_moves_nick() {
        let (mut chain, keys) = funded_chain();
        let owner = other_key(&keys, chain.validators(), 1);
        let s1 = key_for_turn(&keys, chain.validators(), 1);
        chain
            .append(seal_at(
                1,
                chain.tip_hash(),
                vec![profile_tx(&owner, "carol", "v1", 0)],
                &s1,
                t0(),
            ))
            .unwrap();
        let s2 = key_for_turn(&keys, chain.validators(), 2);
        chain
            .append(seal_at(
                2,
                chain.tip_hash(),
                vec![profile_tx(&owner, "carol", "v2 обновлено", 1)],
                &s2,
                t0() + 10_000,
            ))
            .unwrap();
        assert_eq!(chain.profile_of_nick("carol").unwrap().status, "v2 обновлено");
        // перенос на новый ник: carol освобождается, dave занят
        let s3 = key_for_turn(&keys, chain.validators(), 3);
        chain
            .append(seal_at(
                3,
                chain.tip_hash(),
                vec![profile_tx(&owner, "dave", "", 2)],
                &s3,
                t0() + 20_000,
            ))
            .unwrap();
        assert!(chain.profile_of_nick("carol").is_none(), "старый ник освобождён");
        assert_eq!(chain.profile_of_nick("dave").unwrap().addr, owner.address());
        let rival = other_key(&keys, chain.validators(), 4);
        let s4 = key_for_turn(&keys, chain.validators(), 4);
        chain
            .append(seal_at(
                4,
                chain.tip_hash(),
                vec![profile_tx(&rival, "carol", "забрал", 0)],
                &s4,
                t0() + 30_000,
            ))
            .unwrap();
        assert_eq!(chain.profile_of_nick("carol").unwrap().addr, rival.address());
    }

    /// Некорректный ник (алфавит/длина) не проходит даже структурную проверку.
    #[test]
    fn invalid_nick_rejected() {
        let kp = KeyPair::random();
        let long33: String = "-".repeat(33);
        for nick in ["", "Alice", "с ником", "a b", long33.as_str()] {
            let tx = profile_tx(&kp, nick, "", 0);
            let err = tx.verify().unwrap_err();
            assert!(
                err.to_string().contains("ник") || err.to_string().contains("не подходит"),
                "ник «{nick}» должен быть отвергнут: {err}"
            );
        }
        // валидные границы
        for nick in ["a", "ab_12", "-x-", &"z".repeat(32)] {
            profile_tx(&kp, nick, "", 0).verify().unwrap();
        }
    }

    /// Комиссия профиля — плоский минимум (min_fee_nit): ниже — отказ,
    /// по дефолтным параметрам 0 нит легален.
    #[test]
    fn profile_fee_gates_by_params() {
        let kp = KeyPair::random();
        let tx = profile_tx(&kp, "erin", "", 0);
        tx.verify().unwrap();
        let mut p = crate::tx::GovParams::default();
        p.min_fee_nit = 5_000;
        let err = tx.verify_with(&p).unwrap_err();
        assert!(err.to_string().contains("минимума профилей"), "{err}");
        let mut ok = Transaction::profile_new("erin".into(), "".into(), 5_000, 0);
        ok.sign_with(&kp);
        ok.verify_with(&p).unwrap();
    }

    /// Реестр профилей ВНЕ state_root: мутация реестра не меняет корень.
    #[test]
    fn profiles_outside_state_root() {
        let (chain, keys) = funded_chain();
        let root_before = crate::state::state_root(chain.accounts());
        let mut copy = chain.clone();
        copy.profiles.insert(
            "frank".into(),
            ProfileEntry { addr: keys[0].address(), status: String::new(), height: 99 },
        );
        assert_eq!(
            root_before,
            crate::state::state_root(copy.accounts()),
            "реестр ников не участвует в state_root"
        );
    }

    /// Профиль доехал до чекпоинта (profile_txs) и восстановился при
    /// быстром синке шага Б (replace_with_checkpoint — окно чекпоинтов
    /// без zk-эпох: zk-путь требует «пустые» окна, см. СВОДКУ 14.4).
    #[test]
    fn profile_restored_via_checkpoint_fast_sync() {
        let (mut chain, keys) = funded_chain();
        let owner = other_key(&keys, chain.validators(), 1);
        let mut t = t0();
        for h in 1..=20u64 {
            let k = key_for_turn(&keys, chain.validators(), h);
            let txs: Vec<Transaction> = if h == 3 {
                vec![profile_tx(&owner, "grace", "чекпоинт-тест", 0)]
            } else {
                vec![]
            };
            let b = seal_rooted_tx(h, &chain, txs, &k, t);
            chain.append(b).unwrap();
            t += crate::block::MIN_BLOCK_GAP_MS;
        }
        let mut cp = crate::checkpoint::build_for(&chain, 20, None).unwrap();
        assert!(
            cp.profile_txs.iter().any(|x| x.is_profile()),
            "чекпоинт несёт Profile-транзакцию"
        );
        for k in &keys {
            cp.sign_with(k);
        }
        // цепь-получатель: тот же генезис, ноль истории (телефонный вход)
        let (mut dst, _dkeys) = funded_chain();
        let foreign: Vec<Block> = chain.blocks().to_vec();
        let snapshot = chain.accounts().clone();
        dst.replace_with_checkpoint(foreign, &[cp], &snapshot).unwrap();
        assert_eq!(dst.height(), 20);
        let e = dst.profile_of_nick("grace").expect("ник восстановлен из чекпоинта");
        assert_eq!(e.addr, owner.address());
        assert_eq!(e.status, "чекпоинт-тест");
    }

    /// Прямой тест profiles_from_checkpoints: порядок чекпоинтов даёт
    /// порядок применения; конфликт ников в чекпоинте — отказ.
    #[test]
    fn profiles_from_checkpoints_order_and_conflict() {
        use crate::checkpoint::{Checkpoint, CheckpointSig};
        let mk = |h: u64, prev: &str, txs: Vec<Transaction>| Checkpoint {
            genesis_hash: "0xgenesis".into(),
            height: h,
            block_hash: format!("0xb{h}"),
            state_root: format!("0xs{h}"),
            validators: vec!["0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()],
            gov_txs: vec![],
            profile_txs: txs,
            prev_checkpoint_hash: prev.into(),
            timestamp: 1,
            poseidon_root: String::new(),
            zk_epoch: None,
            signatures: vec![CheckpointSig { addr: "0xaaaa".into(), sig: "x".into() }],
        };
        let kp = KeyPair::random();
        let tx1 = profile_tx(&kp, "hank", "", 0);
        let c1 = mk(20, "0xgenesis", vec![tx1]);
        let tx2 = profile_tx(&kp, "hank", "обновлено из второго чекпоинта", 1);
        let c2 = mk(40, "0xb20", vec![tx2]);
        let reg = crate::checkpoint::profiles_from_checkpoints(&[c1.clone(), c2]).unwrap();
        assert_eq!(reg["hank"].status, "обновлено из второго чекпоинта");
        // конфликт: тот же ник требует ДРУГОЙ адрес — чекпоинт отвергнут
        let rival = KeyPair::random();
        let c3 = mk(60, "0xb40", vec![profile_tx(&rival, "hank", "перехват", 0)]);
        let err = crate::checkpoint::profiles_from_checkpoints(&[c1, c3]).unwrap_err();
        assert!(err.to_string().contains("уже занят"), "{err}");
    }
}
