//! Чекпоинты — шаг Б плана zk (чекпоинт-синхронизация) + шаг Г (zk-эпохи).
//!
//! Чекпоинт — подписанное заявление действующего состава валидаторов о том,
//! ЧТО на высоте H (кратной CHECKPOINT_INTERVAL) вершина цепи имеет хэш
//! `block_hash`, состояние — корень `state_root` (sha, шаг А), а активный
//! состав — `validators`. Порог подписей — тот же 2/3, что у gov-смены состава.
//!
//! ЦЕПОЧКА ДОВЕРИЯ: чекпоинты сцеплены хэшами (`prev_checkpoint_hash`), первый
//! ссылается на genesis-хэш. Входящая нода знает стартовый состав из СВОЕГО
//! генезиса и выводит состав каждого чекпоинта через gov-транзакции,
//! приложенные к чекпоинту (`gov_txs`) — они валидируются по 2/3 подписей
//! на каждом шаге. Подделать чекпоинт дороже, чем подделать цепь: нужен
//! сговор 2/3 действующих валидаторов на КАЖДОМ шаге от генезиса — ровно
//! тот же порог, что и у самой PoA-цепи.
//!
//! ШАГ Г — вход «без истории»: чекпоинт, собранный на вершине, несёт
//! `zk_epoch` — цепочку доказуемых шагов перехода состояния эпохи
//! (переводы T2 + кредиты T1, halo2). Стартовый корень эпохи пересчитывается
//! из генезиса/снапшота предыдущего чекпоинта, конечный — привязан к
//! снапшоту, чей sha-корень ПОДПИСАН (state_root); история блоков до
//! чекпоинта не нужна. `poseidon_root` — служебное поле вне канона.
//!
//! Что НЕ входит в канон подписи: `gov_txs` (ручается РЕЗУЛЬТАТ вывода
//! состава), `timestamp` (время сборки), `poseidon_root` (служебный,
//! пересчитывается из снапшота) и `zk_epoch` (шаги проверяются
//! доказательствами).

use serde::{Deserialize, Serialize};

use crate::chain::Blockchain;
use crate::crypto::{recover_address, sha256_hex, KeyPair};
use crate::poa::{self, ValidatorSet};
use crate::tx::Transaction;
use crate::{now_ms, ChainError, ChainResult};

/// Шаг чекпоинтов (высоты кратны этому числу). Единый на всех узлах:
/// высота чекпоинт-цикла — часть детерминированного протокола, а не настройка.
pub const CHECKPOINT_INTERVAL: u64 = 20;

/// ОКНО ХРАНЕНИЯ (v1.5.9): узел держит ПОЛНЫМИ (с zk-эпохой и снапшотом)
/// только последние CP_RETAIN чекпоинты; записи старше удаляются из памяти
/// и из файла чекпоинтов. Файл перестаёт расти с высотой: 225 КБ пруфов на
/// каждый чекпоинт с самого генезиса давали ~11 КБ на блок — на 50 000 000
/// блоков больше полутысячи гигабайт. Ровно столько, сколько нужно:
/// - последний чекпоинт — входящим нодам (снапшот + zk-эпоха);
/// - предпоследний — стартовое состояние следующей эпохи;
/// - третий — запас на сборку эпохи в полёте (подписи соседей).
///
/// Доверие при входе «без истории»: первый чекпоинт окна (якорь) верифицируется
/// кворумом 2/3 ЕГО СОБСТВЕННОГО состава + хотя бы одной подписью
/// ГЕНЕЗИС-валидатора (см. verify_checkpoint_chain_window). Дальше цепочка
/// сцеплена prev-хэшами и gov-выводом составов, как раньше. Это «слабая
/// субъективность» в малом: входящая нода доверяет составу якоря, потому что
/// под ним стоят живые подписи действующих и генезис-валидаторов сети.
pub const CP_RETAIN: usize = 3;

/// Подпись валидатора под чекпоинтом: адрес восстанавливается из подписи.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckpointSig {
    pub addr: String,
    pub sig: String,
}

/// Чекпоинт: подписанное заявление о состоянии цепи на высоте H.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Checkpoint {
    /// Genesis-хэш сети — защита от подмены сети при синке.
    pub genesis_hash: String,
    /// Высота чекпоинта (кратна CHECKPOINT_INTERVAL).
    pub height: u64,
    /// Хэш блока-вершины на высоте H.
    pub block_hash: String,
    /// Корень состояния на высоте H (шаг А — сверяется со снапшотом аккаунтов).
    pub state_root: String,
    /// Активный состав валидаторов НА высоте H (после всех gov до H включительно).
    pub validators: Vec<String>,
    /// gov-транзакции с предыдущего чекпоинта (или genesis) до H — для вывода
    /// состава. НЕ подписываются: ручается результат вывода (см. шапку модуля).
    #[serde(default)]
    pub gov_txs: Vec<Transaction>,
    /// v1.5.11: Profile-транзакции блоков (prev_height, height] — для
    /// восстановления реестра ников при быстром синке. НЕ подписываются
    /// (вне канона, как gov_txs): ручается детерминированное применение
    /// правила «кто первый записал ник» при сборке реестра.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profile_txs: Vec<Transaction>,
    /// Хэш предыдущего чекпоинта; у первого — genesis-хэш.
    pub prev_checkpoint_hash: String,
    /// Время сборки (мс) — не консенсусное поле, в канон не входит.
    pub timestamp: u64,
    /// ШАГ Г: корень Poseidon-дерева состояния ПОСЛЕ блока height (дерево
    /// эпохи — над ключами конечного состояния). СЛУЖЕБНОЕ ПОЛЕ, в канон НЕ
    /// входит: якорность даёт подписанный state_root — sha-корень снапшота
    /// эпохи обязан ему совпадать, а poseidon-корень снапшота пересчитывает
    /// сам проверяющий. Пусто у чекпоинтов, собранных НЕ на вершине.
    #[serde(default)]
    pub poseidon_root: String,
    /// ШАГ Г: zk-эпоха — шаги перехода (переводы + кредиты) с доказательствами.
    /// НЕ в каноне: шаги проверяются доказательствами и связкой снапшотов
    /// соседних чекпоинтов против ПОДПИСАННЫХ sha-корней.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zk_epoch: Option<crate::zk::driver::ZkEpoch>,
    /// Подписи действующего состава (кворум 2/3).
    #[serde(default)]
    pub signatures: Vec<CheckpointSig>,
}

impl Checkpoint {
    /// Каноническая строка для подписи: всё, за что ручается валидатор.
    /// Формат шага Б СОХРАНЁН (poseidon_root/zk_epoch вне канона): старые
    /// чекпоинты верифицируются без перезнакомства, а смешанные сети
    /// (узел собрал чекпоинт исторически, сосед — на вершине) дают
    /// ОДИНАКОВЫЙ канон — кросс-подписи сходятся всегда.
    pub fn canonical(&self) -> String {
        format!(
            "kavery-checkpoint|{}|{}|{}|{}|{}|{}",
            self.genesis_hash,
            self.height,
            self.block_hash,
            self.state_root,
            poa::validators_root(&self.validators),
            self.prev_checkpoint_hash,
        )
    }

    /// Хэш чекпоинта — звено цепочки чекпоинтов.
    pub fn hash(&self) -> String {
        sha256_hex(self.canonical().as_bytes())
    }

    /// Порог кворума: ceil(2n/3) — формула ТА ЖЕ, что у gov-смены состава
    /// (tx.rs: (2n+2)/3). Держим в одном месте с точным комментарием-ссылкой.
    pub fn quorum_needed(n: usize) -> usize {
        (2 * n + 2) / 3
    }

    /// Подписать чекпоинт своим ключом (при сборке на валидаторе).
    pub fn sign_with(&mut self, kp: &KeyPair) {
        let sig = kp.sign(self.canonical().as_bytes());
        self.attach_signature(kp.address(), sig);
    }

    /// Присоединить подпись БЕЗ проверки (проверка — при verify/attach_checked:
    /// принимающая сторона проверяет каждую пришлую подпись криптографически).
    pub fn attach_signature(&mut self, addr: String, sig: String) {
        if !self.signatures.iter().any(|s| s.addr == addr) {
            self.signatures.push(CheckpointSig { addr, sig });
        }
    }

    /// Проверить и присоединить ЧУЖУЮ подпись: адрес восстанавливается из
    /// подписи над каноном, принадлежит составу чекпоинта, не дублируется.
    /// Возвращает true, если подпись новая и корректная.
    pub fn attach_checked(&mut self, addr: &str, sig: &str) -> bool {
        let set = match ValidatorSet::new(self.validators.clone()) {
            s if s.is_empty() => return false,
            s => s,
        };
        if !set.contains(addr) || self.signatures.iter().any(|s| s.addr == addr) {
            return false;
        }
        match recover_address(self.canonical().as_bytes(), sig) {
            Ok(recovered) if recovered == addr => {
                self.attach_signature(addr.to_string(), sig.to_string());
                true
            }
            _ => false,
        }
    }

    /// Проверить чекпоинт на шаге цепочки доверия. `start_set` — состав НА
    /// ПРЕДЫДУЩЕЙ высоте (для первого — genesis-состав), `expected_prev` —
    /// ожидаемое звено (genesis-хэш для первого, хэш предыдущего для остальных).
    /// Возвращает выведенный состав НА высоте чекпоинта.
    pub fn verify_step(
        &self,
        start_set: &[String],
        expected_prev: &str,
    ) -> ChainResult<ValidatorSet> {
        if self.height == 0 || self.height % CHECKPOINT_INTERVAL != 0 {
            return Err(ChainError::invalid(format!(
                "высота чекпоинта {} не кратна {CHECKPOINT_INTERVAL}",
                self.height
            )));
        }
        if self.block_hash.is_empty() || self.state_root.is_empty() {
            return Err(ChainError::invalid("чекпоинт без block_hash/state_root"));
        }
        if self.prev_checkpoint_hash != expected_prev {
            return Err(ChainError::invalid(
                "чекпоинт не сцеплен с предыдущим (prev_checkpoint_hash)",
            ));
        }
        if self.genesis_hash.is_empty() {
            return Err(ChainError::invalid("чекпоинт без genesis-хэша"));
        }

        // Вывод состава: стартовый состав + gov-транзакции (каждая — с 2/3
        // подписей ДЕЙСТВУЮЩЕГО на её высоте состава, см. tx.rs) = заявленный.
        let mut set = ValidatorSet::new(start_set.to_vec());
        if set.is_empty() {
            return Err(ChainError::invalid("стартовый состав пуст"));
        }
        for gov in &self.gov_txs {
            if !gov.is_gov() {
                return Err(ChainError::invalid("в gov_txs не-gov транзакция"));
            }
            gov.verify()?;
            set = gov.verify_gov_against(&set)?;
        }
        // v1.5.11: profile_txs — только Profile-транзакции со структурной
        // проверкой (ник/статус/подпись). Принадлежность ников (кто первый
        // записал) проверяется при сборке реестра — profiles_from_checkpoints.
        for pr in &self.profile_txs {
            if !pr.is_profile() {
                return Err(ChainError::invalid("в profile_txs не-профиль транзакция"));
            }
            pr.verify()?;
        }
        // сравниваем через ValidatorSet: он сортирует/дедуплицирует — заявленный
        // список мог прийти в произвольном порядке
        let declared = ValidatorSet::new(self.validators.clone());
        if set.list() != declared.list() {
            return Err(ChainError::invalid(
                "заявленный состав не совпадает с выведенным из gov-транзакций",
            ));
        }

        // Кворум: уникальные подписи, восстанавливающиеся в адрес из состава.
        let canonical = self.canonical();
        let mut signers = std::collections::HashSet::new();
        for s in &self.signatures {
            if !set.contains(&s.addr) {
                continue; // не валидатор состава — подпись не считается
            }
            if let Ok(recovered) = recover_address(canonical.as_bytes(), &s.sig) {
                if recovered == s.addr {
                    signers.insert(s.addr.clone());
                }
            }
        }
        let needed = Self::quorum_needed(set.len());
        if signers.len() < needed {
            return Err(ChainError::invalid(format!(
                "недостаточно подписей чекпоинта: {} из нужных {needed} (2/3 от {})",
                signers.len(),
                set.len()
            )));
        }
        Ok(set)
    }
}

/// Проверить цепочку чекпоинтов от генезиса. Возвращает ПОСЛЕДНИЙ чекпоинт
/// (его состав уже проверен выводом gov-транзакций) — он задаёт доверенный
/// состав и высоту для быстрого синка.
pub fn verify_checkpoint_chain(
    genesis_validators: &[String],
    genesis_hash: &str,
    cps: &[Checkpoint],
) -> ChainResult<Checkpoint> {
    if cps.is_empty() {
        return Err(ChainError::invalid("цепочка чекпоинтов пуста"));
    }
    let mut prev_hash = genesis_hash.to_string();
    let mut set = genesis_validators.to_vec();
    let mut prev_height = 0u64;
    let mut last: Option<&Checkpoint> = None;
    for cp in cps {
        if cp.height <= prev_height {
            return Err(ChainError::invalid(format!(
                "высоты чекпоинтов не растут: {} после {prev_height}",
                cp.height
            )));
        }
        if cp.genesis_hash != genesis_hash {
            return Err(ChainError::invalid("чекпоинт чужой сети (genesis)"));
        }
        let derived = cp.verify_step(&set, &prev_hash)?;
        prev_hash = cp.hash();
        set = derived.list().to_vec();
        prev_height = cp.height;
        last = Some(cp);
    }
    Ok(last.expect("cps непуста").clone())
}

/// ШАГ Г: проверка zk-эпох ВСЕЙ цепочки чекпоинтов. Для каждой эпохи:
/// 1) ключи дерева = конечное состояние; 2) снапшот связан с ПОДПИСАННЫМИ
/// корнями (sha-шаг А + poseidon-шаг Г); 3) стартовый корень ПЕРЕСЧИТЫВАЕТСЯ
/// из генезиса (первая эпоха) или снапшота предыдущего чекпоинта — якорь без
/// блоков; 4) шаги сцеплены корнями и каждое доказательство верифицируется.
/// История блоков не нужна — переход состояния доказан криптографически.
pub fn verify_epoch_chain(
    genesis_accounts: &crate::state::Accounts,
    cps: &[Checkpoint],
) -> ChainResult<()> {
    if cps.is_empty() {
        return Err(ChainError::invalid("цепочка чекпоинтов пуста"));
    }
    let mut prev_snap = genesis_accounts.clone();
    for cp in cps {
        let zk = cp
            .zk_epoch
            .as_ref()
            .ok_or_else(|| ChainError::invalid(format!("чекпоинт {} без zk-эпохи", cp.height)))?;
        // 0) полнота эпохи: ровно INTERVAL шагов (по одному на блок). Без этой
        //    проверки эпоха с ВЫРЕЗАННЫМИ шагами проходила бы проверку
        //    «вакуумно»: пустой цикл шагов не рождает ошибок.
        if zk.steps.len() as u64 != CHECKPOINT_INTERVAL {
            return Err(ChainError::invalid(format!(
                "эпоха чекпоинта {} несёт {} шагов, а обязана {CHECKPOINT_INTERVAL} (по одному на блок)",
                cp.height,
                zk.steps.len()
            )));
        }
        // 1) ключи дерева эпохи = ключи конечного состояния
        let keys_sorted: Vec<String> = zk.zk_snap.keys().cloned().collect();
        if zk.keys != keys_sorted {
            return Err(ChainError::invalid(
                "ключевой список эпохи не совпадает с конечным состоянием",
            ));
        }
        // 2) снапшот ↔ подписанные корни (оба: sha и poseidon)
        if crate::state::state_root(&zk.zk_snap) != cp.state_root {
            return Err(ChainError::invalid(
                "sha-корень снапшота эпохи не совпадает с подписанным state_root",
            ));
        }
        let p_root = crate::zk::driver::poseidon_root_hex(&zk.zk_snap, &zk.keys);
        if p_root != cp.poseidon_root {
            return Err(ChainError::invalid(
                "poseidon-корень снапшота эпохи не совпадает с подписанным",
            ));
        }
        // 3) стартовый корень: пересчёт из предыдущего состояния
        let start_expected = crate::zk::driver::poseidon_root_hex(&prev_snap, &zk.keys);
        if zk.start_root != start_expected {
            return Err(ChainError::invalid(
                "стартовый корень эпохи не воспроизводится из предыдущего состояния",
            ));
        }
        // 4) шаги: связность + верификация каждого доказательства
        let mut cur = zk.start_root.clone();
        for (i, step) in zk.steps.iter().enumerate() {
            let (old, new) = step.roots().map_err(ChainError::invalid)?;
            if old != cur {
                return Err(ChainError::invalid(format!("шаг {i}: цепочка корней разорвана")));
            }
            match step.verify_proof() {
                Ok(true) => {}
                Ok(false) => {
                    return Err(ChainError::invalid(format!("шаг {i}: доказательство отвергнуто")))
                }
                Err(e) => return Err(ChainError::invalid(format!("шаг {i}: {e}"))),
            }
            cur = new;
        }
        if cur != cp.poseidon_root {
            return Err(ChainError::invalid(
                "последний корень эпохи не совпадает с подписанным poseidon_root",
            ));
        }
        prev_snap = zk.zk_snap.clone();
    }
    Ok(())
}

/// ШАГ Г: verify_checkpoint_chain + verify_epoch_chain — полный вход
/// «без истории». Возвращает последний чекпоинт.
pub fn verify_checkpoint_chain_zk(
    genesis_accounts: &crate::state::Accounts,
    genesis_validators: &[String],
    genesis_hash: &str,
    cps: &[Checkpoint],
) -> ChainResult<Checkpoint> {
    let last = verify_checkpoint_chain(genesis_validators, genesis_hash, cps)?;
    verify_epoch_chain(genesis_accounts, cps)?;
    Ok(last)
}

/// ── ВХОД ПО ОКНУ (v1.5.9) ────────────────────────────────────────────────
///
/// Цепочка чекпоинтов у узла теперь обрезана снизу: хранятся последние
/// CP_RETAIN записи. Первый чекпоинт такой цепочки ссылается не на genesis,
/// а на УДАЛЁННЫЙ чекпоинт — это якорь окна. Входящая нода проверяет его
/// иначе, чем полную цепочку:
///
/// 1. кворум 2/3 подписей СОБСТВЕННОГО состава якоря (подделать подписи
///    нельзя — ECDSA восстанавливает адрес из подписи над каноном);
/// 2. хотя бы одна подпись ГЕНЕЗИС-валидатора: в этой сети состав расширяется
///    gov-голосами, но генезис-валидаторы остаются — их подпись отличает
///    настоящий якорь от «самодельного состава» с чужими ключами;
/// 3. остальные чекпоинты окна — ПОЛНАЯ проверка, как раньше: сцепка
///    prev-хэшами, вывод состава gov-транзакциями, кворум на каждом шаге.
///
/// Если у якоря prev_checkpoint_hash == genesis_hash — цепочка полная,
/// работает прежний путь без послаблений.
pub fn verify_checkpoint_chain_window(
    genesis_validators: &[String],
    genesis_hash: &str,
    cps: &[Checkpoint],
) -> ChainResult<Checkpoint> {
    if cps.is_empty() {
        return Err(ChainError::invalid("цепочка чекпоинтов пуста"));
    }
    let first = &cps[0];
    if first.genesis_hash != genesis_hash {
        return Err(ChainError::invalid("чекпоинт чужой сети (genesis)"));
    }
    if first.prev_checkpoint_hash == genesis_hash {
        // полная цепочка от генезиса — прежний строгий путь
        return verify_checkpoint_chain(genesis_validators, genesis_hash, cps);
    }
    // ── ЯКОРЬ: кворум собственного состава + подпись генезис-валидатора ──
    if first.height == 0 || first.height % CHECKPOINT_INTERVAL != 0 {
        return Err(ChainError::invalid(format!(
            "высота чекпоинта-якоря {} не кратна {CHECKPOINT_INTERVAL}",
            first.height
        )));
    }
    if first.block_hash.is_empty() || first.state_root.is_empty() {
        return Err(ChainError::invalid("чекпоинт-якорь без block_hash/state_root"));
    }
    let set = ValidatorSet::new(first.validators.clone());
    if set.is_empty() {
        return Err(ChainError::invalid("состав якоря пуст"));
    }
    let canonical = first.canonical();
    let mut signers = std::collections::HashSet::new();
    let mut genesis_sig = false;
    for s in &first.signatures {
        if let Ok(recovered) = recover_address(canonical.as_bytes(), &s.sig) {
            if recovered == s.addr && set.contains(&s.addr) {
                signers.insert(s.addr.clone());
                if genesis_validators.iter().any(|g| g == &s.addr) {
                    genesis_sig = true;
                }
            }
        }
    }
    let needed = Checkpoint::quorum_needed(set.len());
    if signers.len() < needed {
        return Err(ChainError::invalid(format!(
            "якорь окна {}: недостаточно подписей собственного состава: {} из {needed}",
            first.height,
            signers.len()
        )));
    }
    if !genesis_sig {
        return Err(ChainError::invalid(
            "якорь окна не подтверждён ни одной подписью генезис-валидатора — \
             вход по такому якорю отклонён",
        ));
    }
    // ── остальное окно: строгая цепочка доверия от якоря ──
    let mut prev_hash = first.hash();
    let mut cur_set = set;
    let mut prev_height = first.height;
    let mut last = first.clone();
    for cp in &cps[1..] {
        if cp.height <= prev_height {
            return Err(ChainError::invalid(format!(
                "высоты чекпоинтов не растут: {} после {prev_height}",
                cp.height
            )));
        }
        if cp.genesis_hash != genesis_hash {
            return Err(ChainError::invalid("чекпоинт чужой сети (genesis)"));
        }
        let derived = cp.verify_step(&cur_set.list(), &prev_hash)?;
        prev_hash = cp.hash();
        cur_set = derived;
        prev_height = cp.height;
        last = cp.clone();
    }
    Ok(last)
}

/// v1.5.10: собрать ИСТОРИЮ gov-параметров комиссий из gov_txs чекпоинтов —
/// для кандидата быстрого синка (replace_with_checkpoint / replace_with_epoch).
/// gov_txs проверены кворумом при выводе состава (verify_step), поэтому значения
/// параметров доверены так же, как состав: params хранятся РЯДОМ с validators,
/// ВНЕ канона подписи. Записи с effective_height позже чекпоинта тоже
/// переносятся — они вступят в силу на соответствующей высоте хвоста.
pub fn params_from_checkpoints(cps: &[Checkpoint]) -> Vec<(u64, crate::tx::GovParams)> {
    let mut out = Vec::new();
    for cp in cps {
        for gov in &cp.gov_txs {
            if let Some(p) = gov.gov_params().cloned() {
                out.push((p.effective_height, p));
            }
        }
    }
    out
}

/// v1.5.11: собрать РЕЕСТР ПРОФИЛЕЙ-НИКОВ из profile_txs чекпоинтов —
/// для кандидата быстрого синка (replace_with_checkpoint /
/// replace_with_epoch). Транзакции применяются по порядку чекпоинтов и
/// блоков — правило «кто первый записал ник» детерминировано; конфликт
/// (ник держит другой адрес) = чекпоинт отвергнут целиком: честная сеть
/// таких чекпоинтов не собирает. Высота записи — высота чекпоинта
/// (точная высота транзакции в окне «без истории» недоступна).
pub fn profiles_from_checkpoints(
    cps: &[Checkpoint],
) -> ChainResult<std::collections::BTreeMap<String, crate::chain::ProfileEntry>> {
    let mut registry = std::collections::BTreeMap::new();
    for cp in cps {
        for pr in &cp.profile_txs {
            crate::chain::profile_register(&mut registry, pr, cp.height)?;
        }
    }
    Ok(registry)
}

/// Проверка zk-эпох ОКНА чекпоинтов. Для якоря (первый чекпоинт окна с
/// prev != genesis) стартовый корень эпохи НЕ пересчитывается — состояние
/// до якоря у узла отсутствует; его честность ручается кворумом удалённого
/// предыдущего чекпоинта через сцепку prev-хэшей. Все проверки, которые
/// можно провести локально, остаются: sha-корень снапшота = подписанный
/// state_root, poseidon-корень, сцепка шагов и верификация каждого
/// доказательства; для всех эпох ПОСЛЕ якоря — полный контроль, как раньше.
pub fn verify_epoch_chain_window(
    genesis_accounts: &crate::state::Accounts,
    genesis_hash: &str,
    cps: &[Checkpoint],
) -> ChainResult<()> {
    if cps.is_empty() {
        return Err(ChainError::invalid("цепочка чекпоинтов пуста"));
    }
    if cps[0].prev_checkpoint_hash == genesis_hash {
        return verify_epoch_chain(genesis_accounts, cps);
    }
    let mut prev_snap: Option<crate::state::Accounts> = None;
    for (i, cp) in cps.iter().enumerate() {
        let zk = cp
            .zk_epoch
            .as_ref()
            .ok_or_else(|| ChainError::invalid(format!("чекпоинт {} без zk-эпохи", cp.height)))?;
        // 0) полнота эпохи (см. verify_epoch_chain) — и у якоря тоже
        if zk.steps.len() as u64 != CHECKPOINT_INTERVAL {
            return Err(ChainError::invalid(format!(
                "эпоха чекпоинта {} несёт {} шагов, а обязана {CHECKPOINT_INTERVAL} (по одному на блок)",
                cp.height,
                zk.steps.len()
            )));
        }
        // 1) ключи дерева эпохи = ключи конечного состояния
        let keys_sorted: Vec<String> = zk.zk_snap.keys().cloned().collect();
        if zk.keys != keys_sorted {
            return Err(ChainError::invalid(
                "ключевой список эпохи не совпадает с конечным состоянием",
            ));
        }
        // 2) снапшот ↔ подписанные корни (оба: sha и poseidon)
        if crate::state::state_root(&zk.zk_snap) != cp.state_root {
            return Err(ChainError::invalid(
                "sha-корень снапшота эпохи не совпадает с подписанным state_root",
            ));
        }
        let p_root = crate::zk::driver::poseidon_root_hex(&zk.zk_snap, &zk.keys);
        if p_root != cp.poseidon_root {
            return Err(ChainError::invalid(
                "poseidon-корень снапшота эпохи не совпадает с подписанным",
            ));
        }
        // 3) стартовый корень: у якоря — не пересчитывается (состояния до
        //    якоря нет); у остальных — воспроизводится из снапшота соседа
        if let Some(prev) = &prev_snap {
            let start_expected = crate::zk::driver::poseidon_root_hex(prev, &zk.keys);
            if zk.start_root != start_expected {
                return Err(ChainError::invalid(
                    "стартовый корень эпохи не воспроизводится из предыдущего состояния",
                ));
            }
        }
        // 4) шаги: связность + верификация каждого доказательства
        let mut cur = zk.start_root.clone();
        for (j, step) in zk.steps.iter().enumerate() {
            let (old, new) = step.roots().map_err(ChainError::invalid)?;
            if old != cur {
                return Err(ChainError::invalid(format!("шаг {j}: цепочка корней разорвана")));
            }
            match step.verify_proof() {
                Ok(true) => {}
                Ok(false) => {
                    return Err(ChainError::invalid(format!("шаг {j}: доказательство отвергнуто")))
                }
                Err(e) => return Err(ChainError::invalid(format!("шаг {j}: {e}"))),
            }
            cur = new;
        }
        if cur != cp.poseidon_root {
            return Err(ChainError::invalid(
                "последний корень эпохи не совпадает с подписанным poseidon_root",
            ));
        }
        prev_snap = Some(zk.zk_snap.clone());
        let _ = i;
    }
    Ok(())
}

/// ШАГ Г + окно: полный вход «без истории» по обрезанной цепочке.
pub fn verify_checkpoint_chain_zk_window(
    genesis_accounts: &crate::state::Accounts,
    genesis_validators: &[String],
    genesis_hash: &str,
    cps: &[Checkpoint],
) -> ChainResult<Checkpoint> {
    let last = verify_checkpoint_chain_window(genesis_validators, genesis_hash, cps)?;
    verify_epoch_chain_window(genesis_accounts, genesis_hash, cps)?;
    Ok(last)
}

/// Собрать чекпоинт из локальной цепи на высоту `height` (height ≤ вершины,
/// кратен INTERVAL). Детерминирован: все честные валидаторы собирают
/// одинаковый канон и подписи восстанавливаются в свои адреса.
///
/// - `block_hash` — хэш блока на высоте height;
/// - `state_root` — корень состояния ПОСЛЕ блока height: на вершине цепи —
///   из живых аккаунтов (со сверкой с заголовком), для исторической высоты —
///   из заголовка САМОГО блока height (шаг А: блок несёт корень после себя);
/// - `validators` — состав на высоте height (вывод gov-транзакций, см.
///   Blockchain::validators_at);
/// - `gov_txs` — gov-транзакции блоков (prev_height, height].
///
/// Снапшот аккаунтов НЕ входит в чекпоинт: он передаётся отдельно и
/// проверяется входящей нодой против подписанного `state_root`.
pub fn build_for(
    chain: &Blockchain,
    height: u64,
    prev_checkpoint: Option<&Checkpoint>,
) -> ChainResult<Checkpoint> {
    if height == 0 || height % CHECKPOINT_INTERVAL != 0 {
        return Err(ChainError::invalid(format!(
            "высота чекпоинта {height} не кратна {CHECKPOINT_INTERVAL}"
        )));
    }
    if height > chain.height() {
        return Err(ChainError::invalid(format!(
            "высота чекпоинта {height} выше вершины {}",
            chain.height()
        )));
    }
    let block = chain
        .block_by_height(height)
        .ok_or_else(|| ChainError::invalid(format!("нет блока на высоте {height}")))?;

    // Корень состояния ПОСЛЕ блока h лежит в заголовке САМОГО блока h (шаг А:
    // блок несёт state_root после своего применения). На вершине цепи он ещё
    // и совпадает с живыми аккаунтами — сверяем оба источника: расхождение
    // означает баг узла или нестыковку цепи, чекпоинт собирать нельзя.
    let state_root = if height == chain.height() {
        let live = crate::state::state_root(chain.accounts());
        if let Some(in_header) = &block.header.state_root {
            if *in_header != live {
                return Err(ChainError::invalid(format!(
                    "state_root заголовка блока {height} не совпадает с живыми аккаунтами"
                )));
            }
        }
        live
    } else {
        block
            .header
            .state_root
            .clone()
            .ok_or_else(|| {
                ChainError::invalid(format!(
                    "блок {height} старого формата — корень состояния недоступен"
                ))
            })?
    };

    let validators = chain.validators_at(height)?.list().to_vec();

    let (prev_height, prev_hash) = match prev_checkpoint {
        Some(prev) => {
            if prev.height >= height {
                return Err(ChainError::invalid("предыдущий чекпоинт не ниже текущего"));
            }
            (prev.height, prev.hash())
        }
        None => (0u64, chain.genesis_hash()),
    };
    // gov-транзакции между prev и height — ПО ВЫСОТАМ (шаг Г: у цепи
    // «без истории» индекс блока ≠ высота)
    let gov_txs: Vec<Transaction> = match (chain.idx_of(prev_height + 1), chain.idx_of(height)) {
        (Some(f), Some(t)) if f <= t => chain.blocks()[f..=t]
            .iter()
            .flat_map(|b| b.transactions.iter().filter(|t| t.is_gov()).cloned())
            .collect(),
        _ => Vec::new(),
    };
    // v1.5.11: Profile-транзакции того же диапазона — для восстановления
    // реестра ников у узла быстрого синка.
    let profile_txs: Vec<Transaction> = match (chain.idx_of(prev_height + 1), chain.idx_of(height)) {
        (Some(f), Some(t)) if f <= t => chain.blocks()[f..=t]
            .iter()
            .flat_map(|b| b.transactions.iter().filter(|t| t.is_profile()).cloned())
            .collect(),
        _ => Vec::new(),
    };

    // ШАГ Г: poseidon-корень состояния после блока height — дерево эпохи
    // над ключами этого состояния. Поле СЛУЖЕБНОЕ (вне канона): якорность
    // даёт подписанный state_root.
    // На вершине цепи — живые аккаунты. Историческая высота: состояние
    // восстанавливается РЕПЛЕЕМ accounts_at_height (v1.3.21: блоки
    // валидированы, реплей доступен) — чекпоинт, собранный «задним числом»
    // после ресинка/рестарта, получает корень и может нести zk-эпоху.
    // Реплей недоступен (цепь «без истории», якорь выше) — пусто, как раньше.
    let poseidon_root = if height == chain.height() {
        let accs = chain.accounts();
        let keys: Vec<String> = accs.keys().cloned().collect();
        crate::zk::driver::poseidon_root_hex(accs, &keys)
    } else {
        match chain.accounts_at_height(height) {
            Ok(accs) => {
                let keys: Vec<String> = accs.keys().cloned().collect();
                crate::zk::driver::poseidon_root_hex(&accs, &keys)
            }
            Err(_) => String::new(),
        }
    };

    Ok(Checkpoint {
        genesis_hash: chain.genesis_hash(),
        height,
        block_hash: block.hash.clone(),
        state_root,
        validators,
        gov_txs,
        profile_txs,
        prev_checkpoint_hash: prev_hash,
        timestamp: now_ms(),
        poseidon_root,
        zk_epoch: None,
        signatures: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::Block;
    use crate::state::Accounts;
    use std::collections::BTreeMap;

    fn kp(hex: &str) -> KeyPair {
        KeyPair::from_hex(hex).unwrap()
    }
    const K1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const K2: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const K3: &str = "3333333333333333333333333333333333333333333333333333333333333333";
    const K4: &str = "4444444444444444444444444444444444444444444444444444444444444444";

    /// Голый чекпоинт для тестов verify_step (без реальной цепи).
    fn bare_cp(validators: Vec<String>, height: u64, prev: &str) -> Checkpoint {
        Checkpoint {
            genesis_hash: "0xgenesis".into(),
            height,
            block_hash: "0xblock".into(),
            state_root: "0xroot".into(),
            validators,
            gov_txs: vec![],
            profile_txs: vec![],
            prev_checkpoint_hash: prev.into(),
            timestamp: 1,
            poseidon_root: String::new(),
            zk_epoch: None,
            signatures: vec![],
        }
    }

    /// Подписать чекпоинт набором ключей.
    fn sign_all(cp: &mut Checkpoint, keys: &[KeyPair]) {
        for k in keys {
            cp.sign_with(k);
        }
    }

    #[test]
    fn canonical_and_hash_deterministic() {
        let mut a = bare_cp(vec!["0xa".into()], 20, "0xg");
        let b = a.clone();
        assert_eq!(a.canonical(), b.canonical());
        assert_eq!(a.hash(), b.hash());
        // любая правка канонического поля меняет хэш
        a.state_root = "0xother".into();
        assert_ne!(a.hash(), b.hash());
    }

    #[test]
    fn quorum_formula_matches_gov() {
        // ceil(2n/3): 2 из 2, 2 из 3, 7 из 10 — та же формула, что в tx.rs
        assert_eq!(Checkpoint::quorum_needed(1), 1);
        assert_eq!(Checkpoint::quorum_needed(2), 2);
        assert_eq!(Checkpoint::quorum_needed(3), 2);
        assert_eq!(Checkpoint::quorum_needed(10), 7);
    }

    #[test]
    fn verify_step_ok_with_quorum() {
        let k1 = kp(K1);
        let k2 = kp(K2);
        let mut cp = bare_cp(vec![k1.address(), k2.address()], 20, "0xg");
        sign_all(&mut cp, &[k1.clone(), k2.clone()]);
        let set = cp.verify_step(&[k1.address(), k2.address()], "0xg").unwrap();
        assert_eq!(set.len(), 2);
    }

    #[test]
    fn verify_step_without_quorum_rejected() {
        let k1 = kp(K1);
        let k2 = kp(K2);
        let mut cp = bare_cp(vec![k1.address(), k2.address()], 20, "0xg");
        cp.sign_with(&k1); // 1 подпись из 2 при пороге 2
        let err = cp
            .verify_step(&[k1.address(), k2.address()], "0xg")
            .unwrap_err();
        assert!(err.to_string().contains("недостаточно подписей"), "{err}");
    }

    #[test]
    fn verify_step_outsider_signature_not_counted() {
        let k1 = kp(K1);
        let k2 = kp(K2);
        let outsider = kp(K3);
        let mut cp = bare_cp(vec![k1.address(), k2.address()], 20, "0xg");
        cp.sign_with(&k1);
        // чужая подпись не увеличивает кворум
        cp.attach_signature(outsider.address(), outsider.sign(cp.canonical().as_bytes()));
        assert!(cp.verify_step(&[k1.address(), k2.address()], "0xg").is_err());
    }

    #[test]
    fn verify_step_tampered_state_root_rejected() {
        // подписи честные, но state_root подменён: подпись не ложится на канон
        let k1 = kp(K1);
        let k2 = kp(K2);
        let mut cp = bare_cp(vec![k1.address(), k2.address()], 20, "0xg");
        sign_all(&mut cp, &[k1.clone(), k2.clone()]);
        cp.state_root = "0xfake".into();
        assert!(cp
            .verify_step(&[k1.address(), k2.address()], "0xg")
            .is_err());
    }

    #[test]
    fn verify_step_declared_set_must_match_derivation() {
        // gov_txs отсутствуют, а состав заявлен другой — расхождение
        let k1 = kp(K1);
        let k2 = kp(K2);
        let mut cp = bare_cp(vec![k1.address(), k2.address()], 20, "0xg");
        sign_all(&mut cp, &[k1.clone(), k2.clone()]);
        cp.validators = vec![k1.address(), k2.address(), kp(K3).address()];
        assert!(cp.verify_step(&[k1.address(), k2.address()], "0xg").is_err());
    }

    #[test]
    fn verify_step_bad_prev_link_rejected() {
        let k1 = kp(K1);
        let k2 = kp(K2);
        let mut cp = bare_cp(vec![k1.address(), k2.address()], 20, "0xg");
        sign_all(&mut cp, &[k1.clone(), k2.clone()]);
        assert!(cp
            .verify_step(&[k1.address(), k2.address()], "0xNOT_THIS")
            .is_err());
    }


    /// Скрепить блок с КОРНЕМ состояния после блока (шаг А): транзакции,
    /// комиссии — тот же расчёт, что у валидатора при проверке (эмиссии нет,
    /// v1.3.23).
    fn seal_rooted(height: u64, chain: &Blockchain, txs: Vec<Transaction>, kp: &KeyPair, ts: u64) -> Block {
        let mut accs = chain.accounts().clone();
        let mut fee = 0u64;
        for tx in &txs {
            if !tx.is_gov() {
                crate::state::apply_tx(&mut accs, tx).expect("тестовые tx применимы");
                fee += tx.fee;
            }
        }
        crate::state::credit_fees(&mut accs, &kp.address(), fee);
        // НАГРАДА ЭМИССИИ (v1.3.24): как в прод-пути apply блока — иначе
        // state_root в заголовке не сойдётся при chain.append.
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

    /// Реальная цепь из 3 валидаторов, 40 блоков; gov-смена на блоке 3
    /// (добавлен k4 — его ключ есть в тесте, он скрепляет свои ходы).
    /// Блоки — нового формата (с state_root), каденс MIN_BLOCK_GAP_MS.
    fn chain_with_gov() -> (Blockchain, Vec<KeyPair>, KeyPair) {
        let k1 = kp(K1);
        let k2 = kp(K2);
        let k3 = kp(K3);
        let k4 = kp(K4);
        let mut alloc = BTreeMap::new();
        for k in &[&k1, &k2, &k3] {
            alloc.insert(k.address(), 1_000u64);
        }
        let mut chain = Blockchain::new(
            ValidatorSet::new(vec![k1.address(), k2.address(), k3.address()]),
            &alloc,
        )
        .unwrap();

        let keys = vec![k1.clone(), k2.clone(), k3.clone(), k4.clone()];
        let mut t = crate::now_ms().saturating_sub(30 * 60_000); // 30 мин назад
        // ход берётся ИЗ ЦЕПИ на каждой высоте: gov-смена на блоке 3 меняет
        // состав (и порядок очереди), закэшированный набор соврать не должен
        let mut seal = |height: u64, txs: Vec<Transaction>, chain: &mut Blockchain| {
            let want = chain.validators().proposer_of(height);
            let k = keys.iter().find(|k| k.address() == want).unwrap().clone();
            let b = seal_rooted(height, chain, txs, &k, t);
            chain.append(b).unwrap();
            t += crate::block::MIN_BLOCK_GAP_MS;
        };

        // gov-смена на блоке 3: k4 входит (голос 3/3 действующего состава)
        let mut gov = Transaction::gov_new(crate::tx::GovPayload {
            params: None,
            add: vec![k4.address()],
            remove: vec![],
        });
        gov.gov_sign_with(&k1);
        gov.gov_sign_with(&k2);
        gov.gov_sign_with(&k3);
        seal(1, vec![], &mut chain);
        seal(2, vec![], &mut chain);
        seal(3, vec![gov], &mut chain);
        for h in 4..=40u64 {
            seal(h, vec![], &mut chain);
        }
        (chain, keys, k4)
    }

    /// Чекпоинт на 20 (историческая высота при вершине 40): корень берётся
    /// из заголовка блока 21 (шаг А), состав выведен из gov блока 3.
    #[test]
    fn build_for_historical_and_chain_verification() {
        let (chain, keys, k4) = chain_with_gov();
        let cp = build_for(&chain, 20, None).unwrap();
        assert_eq!(cp.height, 20);
        assert_eq!(cp.block_hash, chain.block_by_height(20).unwrap().hash);
        // исторический корень = state_root САМОГО блока 20 (шаг А: корень
        // после блока лежит в его заголовке), НЕ текущий и не «следующего»
        let root_at_20 = chain
            .block_by_height(20)
            .unwrap()
            .header
            .state_root
            .clone()
            .expect("блок 20 нового формата");
        assert_eq!(cp.state_root, root_at_20);
        // v1.3.24: блоки 21..40 — пустые (0 tx, комиссия 0), но меняют состояние
        // только наградой эмиссии, поэтому корень на 20 НЕ равен корню вершины 40.
        // Он равен корню из заголовка блока 20 (шаг А) — а корень вершины отличается
        // ровно на накопленные награды пропозеров.
        assert_ne!(cp.state_root, crate::state::state_root(chain.accounts()),
            "пустые блоки с наградой всё равно меняют состояние");
        let issued_21_40: u64 = (21..=40)
            .map(crate::emission::reward_for_height)
            .sum();
        assert_eq!(issued_21_40, 20 * 2_500_000, "награды первых 20 блоков");
        assert!(cp.validators.contains(&k4.address()));
        assert_eq!(cp.gov_txs.len(), 1, "gov-транзакция блока 3 в чекпоинте");
        assert_eq!(cp.prev_checkpoint_hash, chain.genesis_hash());

        let mut signed = cp.clone();
        sign_all(&mut signed, &keys); // 4 подписи из 4 действующих (порог 3)
        let last = verify_checkpoint_chain(
            chain.genesis_validators(),
            &chain.genesis_hash(),
            &[signed],
        )
        .unwrap();
        assert_eq!(last.height, 20);
        assert_eq!(last.validators.len(), 4);
    }

    /// Чекпоинт на ВЕРШИНЕ цепи: корень считается из живых аккаунтов.
    #[test]
    fn build_for_current_height_uses_live_accounts() {
        let (chain, _, _) = chain_with_gov();
        assert_eq!(chain.height(), 40);
        let cp = build_for(&chain, 40, None).unwrap();
        assert_eq!(cp.state_root, crate::state::state_root(chain.accounts()));
        // и он совпадает с корнем из заголовка блока 40 (корень после себя)
        let root_header = chain
            .block_by_height(40)
            .unwrap()
            .header
            .state_root
            .clone()
            .unwrap();
        assert_eq!(cp.state_root, root_header);
    }

    /// Высота не кратна INTERVAL — сборка чекпоинта отвергается.
    #[test]
    fn build_for_rejects_non_multiple() {
        let (chain, _, _) = chain_with_gov();
        assert!(build_for(&chain, 22, None).is_err());
        assert!(build_for(&chain, 0, None).is_err());
        assert!(build_for(&chain, 41, None).is_err(), "выше вершины нельзя");
    }

    /// Цепочка из двух чекпоинтов (20 → 40): звенья сцеплены, составы
    /// выводятся, разорванное звено отвергается.
    #[test]
    fn chain_of_two_checkpoints_links() {
        let (chain, keys, _) = chain_with_gov();
        let cp20 = build_for(&chain, 20, None).unwrap();
        let cp40 = build_for(&chain, 40, Some(&cp20)).unwrap();
        assert_eq!(cp40.prev_checkpoint_hash, cp20.hash());

        let mut s20 = cp20.clone();
        sign_all(&mut s20, &keys);
        let mut s40 = cp40.clone();
        sign_all(&mut s40, &keys);
        let last = verify_checkpoint_chain(
            chain.genesis_validators(),
            &chain.genesis_hash(),
            &[s20.clone(), s40],
        )
        .unwrap();
        assert_eq!(last.height, 40);
        assert_eq!(last.validators.len(), 4);

        // разорванное звено: prev-хэш подменён у второго чекпоинта
        let mut s40_bad = cp40.clone();
        s40_bad.prev_checkpoint_hash = "0xbroken-link".into();
        sign_all(&mut s40_bad, &keys);
        assert!(verify_checkpoint_chain(
            chain.genesis_validators(),
            &chain.genesis_hash(),
            &[s20.clone(), s40_bad],
        )
        .is_err());
    }

    // ══════ Шаг Г: zk-эпохи и вход «без истории» ══════

    use crate::zk::driver as zkdrv;
    use crate::zk::circuit as zkcirc;

    // ══════ v1.5.9: вход по ОКНУ чекпоинтов (якорь) ══════

    /// Удлинить тестовую цепь пустыми блоками до высоты `upto` (фикстура
    /// chain_with_gov короткая — 40 блоков; окну из трёх чекпоинтов нужно 80).
    fn extend_chain(chain: &mut Blockchain, keys: &[KeyPair], upto: u64) {
        let mut t = chain.tip_timestamp() + crate::block::MIN_BLOCK_GAP_MS;
        for h in (chain.height() + 1)..=upto {
            let want = chain.validators().proposer_of(h);
            let k = keys.iter().find(|k| k.address() == want).unwrap().clone();
            let b = seal_rooted(h, chain, vec![], &k, t);
            chain.append(b).unwrap();
            t += crate::block::MIN_BLOCK_GAP_MS;
        }
    }

    /// Окно из трёх чекпоинтов (40, 60, 80): первый ссылается НЕ на genesis,
    /// а на удалённый чекпоинт 20 — это якорь окна. Подписи честные.
    #[test]
    fn window_anchored_chain_verifies() {
        let (mut chain, keys, _) = chain_with_gov();
        extend_chain(&mut chain, &keys, 80);
        let cp20 = build_for(&chain, 20, None).unwrap();
        let cp40 = build_for(&chain, 40, Some(&cp20)).unwrap();
        let cp60 = build_for(&chain, 60, Some(&cp40)).unwrap();
        let cp80 = build_for(&chain, 80, Some(&cp60)).unwrap();
        // окно после срезки: [40, 60, 80] — 20 удалён
        let mut s40 = cp40.clone();
        sign_all(&mut s40, &keys);
        let mut s60 = cp60.clone();
        sign_all(&mut s60, &keys);
        let mut s80 = cp80.clone();
        sign_all(&mut s80, &keys);
        let window = [s40, s60, s80];
        // прежний строгий путь отверг бы окно (prev якоря != genesis)
        assert!(verify_checkpoint_chain(
            chain.genesis_validators(),
            &chain.genesis_hash(),
            &window
        )
        .is_err());
        // оконный путь принимает: якорь по кворуму + генезис-подписи
        let last = verify_checkpoint_chain_window(
            chain.genesis_validators(),
            &chain.genesis_hash(),
            &window,
        )
        .expect("якорное окно верифицируется");
        assert_eq!(last.height, 80);
        assert_eq!(last.validators.len(), 4);
        // и полная цепочка (prev = genesis) через тот же вход — как раньше
        let mut s20 = cp20.clone();
        sign_all(&mut s20, &keys);
        let full = verify_checkpoint_chain_window(
            chain.genesis_validators(),
            &chain.genesis_hash(),
            &[s20, window[0].clone(), window[1].clone(), window[2].clone()],
        )
        .expect("полная цепочка тем же входом");
        assert_eq!(full.height, 80);
    }

    /// Якорь БЕЗ подписи генезис-валидатора отвергается: «самодельный состав»
    /// со своими ключами и своими подписями не становится сетью.
    #[test]
    fn window_anchor_without_genesis_sig_rejected() {
        let (chain, _, k4) = chain_with_gov();
        // k4 добавлен gov-голосом и НЕ является генезис-валидатором
        assert!(!chain.genesis_validators().contains(&k4.address()));
        let genesis_set: Vec<String> = chain
            .genesis_validators()
            .iter()
            .map(|a| a.clone())
            .collect();
        // состав из одного k4, подпись k4 — кворум состава из 1 есть (1 из 1),
        // но ни одной генезис-подписи: якорь обязан быть отвергнут
        let mut fake = bare_cp(vec![k4.address()], 20, "0xне-genesis");
        fake.sign_with(&k4);
        assert_eq!(Checkpoint::quorum_needed(1), 1);
        let err = verify_checkpoint_chain_window(
            &genesis_set,
            "0xgenesis",
            &[fake],
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("генезис-валидатора"),
            "ожидался отказ без генезис-подписи: {err}"
        );
        let _ = chain;
    }

    /// Оконная проверка эпох: стартовый корень ЯКОРЯ не пересчитывается из
    /// генезиса (состояния до якоря нет) — эпоха якоря с честным, но
    /// «невоспроизводимым от генезиса» стартом проходит дальше (до проверки
    /// доказательств); полный путь ту же эпоху роняет на «стартовый корень».
    /// Стартовый корень ВТОРОЙ эпохи окна проверяется строго (из снапшота
    /// якоря), а внутренняя сцепка шагов якоря проверяется и в оконном пути.
    #[test]
    fn window_epoch_anchored_skips_only_anchor_start() {
        let (mut chain, keys, _k4) = chain_with_gov();
        extend_chain(&mut chain, &keys, 60);
        // окно [40, 60]: у 40 prev = hash(cp20) != genesis — это якорь
        let cp20 = build_for(&chain, 20, None).unwrap();
        let mut cp40 = build_for(&chain, 40, Some(&cp20)).unwrap();
        cp40.zk_epoch = Some(dry_epoch(&chain, 40));
        let mut cp60 = build_for(&chain, 60, Some(&cp40)).unwrap();
        cp60.zk_epoch = Some(dry_epoch(&chain, 60));
        let mut s40 = cp40.clone();
        s40.sign_with(&keys[0]);
        // ПОЛНЫЙ путь: старт эпохи 40 = poseidon(состояние@20), а от генезиса
        // ожидается poseidon(генезис) — не сходится, якорь отвергается
        let err = verify_epoch_chain(&chain.genesis_accounts(), &[s40.clone()])
            .unwrap_err();
        assert!(
            err.to_string().contains("стартовый корень"),
            "полный путь роняет невоспроизводимый старт: {err}"
        );
        // ОКОННЫЙ путь: старт якоря не пересчитывается — проверка уходит
        // дальше, на доказательства (в сухой эпохе их нет)
        let mut s60 = cp60.clone();
        s60.sign_with(&keys[0]);
        let err = verify_epoch_chain_window(
            &chain.genesis_accounts(),
            &chain.genesis_hash(),
            &[s40, s60],
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("без доказательства"),
            "якорь не роняется на старте, проверка доходит до пруфов: {err}"
        );
        // ВТОРАЯ эпоха с подменённым стартом роняется на «стартовый корень»:
        // её старт обязан воспроизводиться из снапшота якоря. Якорь несёт
        // НАСТОЯЩУЮ доказанную эпоху (иначе его собственные сухие шаги
        // роняют проверку раньше второй эпохи).
        let start20 = zkdrv::state_at_by_forward(&chain, 20).unwrap();
        let (zk40_real, _st) = zkdrv::build_epoch(&chain, 40, &start20, true).unwrap();
        let mut cp40r = build_for(&chain, 40, Some(&cp20)).unwrap();
        cp40r.zk_epoch = Some(zk40_real);
        let mut s40r = cp40r.clone();
        s40r.sign_with(&keys[0]);
        let mut bad_second = cp60.clone();
        bad_second
            .zk_epoch
            .as_mut()
            .unwrap()
            .start_root = "0x00".repeat(32);
        let err = verify_epoch_chain_window(
            &chain.genesis_accounts(),
            &chain.genesis_hash(),
            &[s40r, bad_second],
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("стартовый корень"),
            "вторая эпоха проверяется строго: {err}"
        );
    }

    /// Сухая zk-эпоха (20..20+INTERVAL] для тестовой цепи: без доказательств,
    /// но со всей структурой (шаги, ключи, корни). Эпохи 40: старт —
    /// прямое применение блоков 1..=20 (у тестовой цепи вся история).
    fn dry_epoch(chain: &Blockchain, h: u64) -> crate::zk::driver::ZkEpoch {
        let start = zkdrv::state_at_by_forward(chain, h - crate::checkpoint::CHECKPOINT_INTERVAL)
            .expect("стартовое состояние эпохи");
        let (zk, _stats) = zkdrv::build_epoch(chain, h, &start, false).expect("эпоха строится");
        zk
    }

    /// Чекпоинт на h с прикреплённой СУХОЙ эпохой (корень из шагов).
    fn cp_with_dry_epoch(chain: &Blockchain, h: u64) -> Checkpoint {
        let zk = dry_epoch(chain, h);
        let mut cp = build_for(chain, h, None).unwrap();
        // v1.3.21: историческая сборка тоже несёт poseidon-корень (реплей
        // состояния доступен) — и он совпадает с последним корнем эпохи
        assert!(!cp.poseidon_root.is_empty(), "историческая сборка с zk-корнем");
        assert_eq!(
            cp.poseidon_root,
            zk.steps.last().unwrap().roots().unwrap().1,
            "корень исторической сборки = последний корень эпохи"
        );
        cp.zk_epoch = Some(zk);
        cp
    }

    #[test]
    fn epoch_structure_dry() {
        let (chain, _keys, _k4) = chain_with_gov();
        let zk = dry_epoch(&chain, 20);
        // 20 блоков, из них один gov (блок 3, состояние не трогает):
        // 20 кредитных шагов, переводов нет
        assert_eq!(zk.steps.len(), 20);
        assert!(zk
            .steps
            .iter()
            .all(|s| matches!(s, crate::zk::driver::ZkStep::Credit { .. })));
        // снапшот конца эпохи = состояние после блока 20 (sha-контроль шага А)
        let root20 = chain
            .block_by_height(20)
            .unwrap()
            .header
            .state_root
            .clone()
            .unwrap();
        assert_eq!(crate::state::state_root(&zk.zk_snap), root20);
        // стартовый корень = poseidon(genesis-аккаунты над ключами конца эпохи)
        let genesis = chain.genesis_accounts();
        assert_eq!(
            zk.start_root,
            zkdrv::poseidon_root_hex(&genesis, &zk.keys)
        );
        // связность шагов: новый корень каждого = старому корню следующего
        for w in zk.steps.windows(2) {
            assert_eq!(w[0].roots().unwrap().1, w[1].roots().unwrap().0);
        }
        // последний корень = poseidon-корню конечного состояния над ключами
        assert_eq!(
            zk.steps.last().unwrap().roots().unwrap().1,
            zkdrv::poseidon_root_hex(&zk.zk_snap, &zk.keys)
        );
    }

    #[test]
    fn epoch_covers_gov_validator_changes() {
        // gov на блоке 3 меняет состав — на СОСТОЯНИЕ не влияет, шаги эпохи
        // обязаны покрыть все 20 блоков независимо от gov
        let (chain, keys, k4) = chain_with_gov();
        let zk = dry_epoch(&chain, 20);
        assert_eq!(zk.steps.len(), 20);
        // состав чекпоинта 20 содержит k4 (gov учтён выводом gov_txs)
        let cp = cp_with_dry_epoch(&chain, 20);
        assert!(cp.validators.contains(&k4.address()));
        // канон шага Б сохранён: подписи верифицируются независимо от zk-полей
        let mut signed = cp;
        sign_all(&mut signed, &keys);
        verify_checkpoint_chain(
            chain.genesis_validators(),
            &chain.genesis_hash(),
            &[signed],
        )
        .expect("подписи над каноном шага Б (zk-поля вне канона)");
    }

    #[test]
    fn epoch_snap_tamper_rejected() {
        let (chain, keys, _k4) = chain_with_gov();
        let mut cp = cp_with_dry_epoch(&chain, 20);
        // подмена баланса в снапшоте: sha-корень не сойдётся с подписанным
        let victim = cp.zk_epoch.as_ref().unwrap().zk_snap.keys().next().cloned().unwrap();
        cp.zk_epoch.as_mut().unwrap().zk_snap.get_mut(&victim).unwrap().balance += 1;
        cp.poseidon_root = cp
            .zk_epoch
            .as_ref()
            .unwrap()
            .steps
            .last()
            .unwrap()
            .roots()
            .unwrap()
            .1;
        sign_all(&mut cp, &keys);
        let err = verify_epoch_chain(&chain.genesis_accounts(), &[cp]).unwrap_err();
        assert!(
            err.to_string().contains("sha-корень"),
            "ожидалась проверка sha-связки: {err}"
        );
    }

    #[test]
    fn epoch_start_root_tamper_rejected() {
        let (chain, keys, _k4) = chain_with_gov();
        let mut cp = cp_with_dry_epoch(&chain, 20);
        // фейковый стартовый корень: не воспроизводится из генезиса
        cp.zk_epoch.as_mut().unwrap().start_root = "0x00".repeat(32);
        sign_all(&mut cp, &keys);
        let err = verify_epoch_chain(&chain.genesis_accounts(), &[cp]).unwrap_err();
        assert!(
            err.to_string().contains("стартовый корень"),
            "ожидалась проверка стартового корня: {err}"
        );
    }

    #[test]
    fn epoch_without_proofs_rejected_by_verify() {
        // сухие шаги (без доказательств) полную верификацию не проходят
        let (chain, keys, _k4) = chain_with_gov();
        let mut cp = cp_with_dry_epoch(&chain, 20);
        sign_all(&mut cp, &keys);
        let err = verify_epoch_chain(&chain.genesis_accounts(), &[cp]).unwrap_err();
        assert!(
            err.to_string().contains("без доказательства"),
            "ожидалось требование доказательств: {err}"
        );
    }

    /// Один кредитный шаг (блок 21, эмиссия пропозеру) и один переводный
    /// шаг (блок 41 с переводом k1 → новому аккаунту): реальные halo2-пруфы.
    #[test]
    fn epoch_single_steps_prove_and_verify() {
        let (mut chain, keys, _k4) = chain_with_gov();
        // блок 41 с переводом (k1 ещё не тратил: nonce 0)
        let receiver = "0xe0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0".to_string();
        let mut tx = crate::tx::Transaction::new(keys[0].address(), receiver.clone(), 100, 5, 0);
        tx.sign_with(&keys[0]);
        let want = chain.validators().proposer_of(41);
        let k = keys.iter().find(|k| k.address() == want).unwrap().clone();
        let t = chain.tip_timestamp() + crate::block::MIN_BLOCK_GAP_MS;
        let b = seal_rooted(41, &chain, vec![tx.clone()], &k, t);
        chain.append(b).unwrap();

        // ── кредитный шаг блока 21 (дерево эпохи = ключи конца блока 21).
        // Блок 21 пуст (0 tx, комиссия 0), но несёт НАГРАДУ ЭМИССИИ пропозеру
        // (v1.3.24): кредит с дельтой по графику — ровно как в build_epoch.
        let s20 = zkdrv::state_at_by_forward(&chain, 20).unwrap();
        let s21 = zkdrv::state_at_by_forward(&chain, 21).unwrap();
        let keys21: Vec<String> = s21.keys().cloned().collect();
        let proposer21 = chain.block_by_height(21).unwrap().header.proposer.clone();
        let delta21 = crate::emission::reward_for_height(21); // v1.3.24: награда блока 21
        let (cw, cp) = zkdrv::build_credit_on_keys(&keys21, &s20, &s21, &proposer21, delta21)
            .expect("кредитный шаг строится");
        let (proof, row) = zkcirc::prove_credit(cw, cp.clone()).unwrap();
        assert!(zkcirc::verify_credit(&proof, &row), "кредитный шаг верифицируется");
        // подмена дельты отвергается
        let mut bad = row.clone();
        bad[3] = crate::zk::u64_to_fp(12345);
        assert!(!zkcirc::verify_credit(&proof, &bad));

        // ── переводный шаг блока 41: ПАРА состояний «до блока / после tx,
        //    но до кредита» (как в build_epoch); дерево — над ключами конца
        //    блока 41 (надмножество: и получатель, и пропозер в нём есть)
        let s40 = zkdrv::state_at_by_forward(&chain, 40).unwrap();
        let mut s41_mid = s40.clone();
        crate::state::apply_tx(&mut s41_mid, &tx).expect("тестовая tx применима");
        let s41 = zkdrv::state_at_by_forward(&chain, 41).unwrap();
        let keys41: Vec<String> = s41.keys().cloned().collect();
        let tr = zkdrv::Transition {
            sender_addr: keys[0].address(),
            recipient_addr: receiver,
            amount: 100,
            fee: 5,
        };
        let (w, p, _dw) = zkdrv::build_transition_on_keys(&keys41, &s40, &s41_mid, &tr)
            .expect("переводный шаг строится");
        let (proof2, row2) = zkdrv::prove(w, p.clone()).unwrap();
        assert!(zkdrv::verify(&proof2, &row2), "переводный шаг верифицируется");
    }

    /// v1.5.10: params-only gov-транзакция в gov_txs чекпоинта — verify_step
    /// проходит («пустых» списков больше не ошибка), параметры извлекаются
    /// params_from_checkpoints для кандидата быстрого синка.
    #[test]
    fn params_from_checkpoints_collects_gov_params() {
        let k1 = kp(K1);
        let k2 = kp(K2);
        let mut p = crate::tx::GovParams::default();
        p.min_fee_nit = 5_000;
        p.effective_height = 55;
        let mut gov = Transaction::gov_new(crate::tx::GovPayload {
            add: vec![],
            remove: vec![],
            params: Some(p.clone()),
        });
        gov.gov_sign_with(&k1);
        gov.gov_sign_with(&k2);
        let mut cp = bare_cp(vec![k1.address(), k2.address()], 40, "0xg");
        cp.gov_txs = vec![gov];
        sign_all(&mut cp, &[k1.clone(), k2.clone()]);
        // verify_step: состав выводится, params-only gov не «пустая»
        let set = cp.verify_step(&[k1.address(), k2.address()], "0xg").unwrap();
        assert_eq!(set.len(), 2);
        // история параметров извлекается
        assert_eq!(params_from_checkpoints(&[cp]), vec![(55, p)]);
    }
}
