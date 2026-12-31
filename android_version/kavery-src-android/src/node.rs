//! Узел сети: цепочка + mempool + ключ валидатора + список пиров.
//!
//! Все мутирующие операции идут через Node: API и P2P делят одно состояние.
//! Порядок захвата блокировок строго: `chain` → `mempool` / `peers` / `dialing`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};

use crate::block::{Block, SKIP_PRIORITY_STEP_MS, SKIP_STEP_MS, YIELD_GRACE_MS};
use crate::blockfile::{block_file_name, render_block};
use crate::chain::Blockchain;
use crate::crypto::KeyPair;
use crate::poa::ValidatorSet;
use crate::state::apply_tx;
use crate::tx::{Transaction, TxKind};
use crate::{p2p, ChainError, ChainResult};

/// Максимум транзакций в mempool (защита от переполнения).
pub const MAX_MEMPOOL: usize = 10_000;
/// Максимум транзакций в одном блоке.
pub const MAX_BLOCK_TXS: usize = 500;
/// Шаг Д: насколько далеко впереди по nonce принимаем перевод. Gossip
/// доставляет транзакции в произвольном порядке; очередь отправителя
/// в mempool + это окно — допустимая граница, «дальнее будущее» отвергается
/// сразу (спам/replay), а «ждущие предшественника» возвращаются в mempool
/// при скреплении и дожидаются своего хода.
pub const REMOTE_TX_NONCE_WINDOW: u64 = 4;
/// Ротация снапшотов (п.3 кандидатов Эйвери): храним снапшоты аккаунтов
/// только последних SNAPSHOT_RETENTION чекпоинтов, у более старых — None.
/// Память узла перестаёт расти линейно с высотой (Accounts на каждые 20
/// блоков), fast-sync и zk-бэклог используют последние — им хватает.
pub const SNAPSHOT_RETENTION: usize = 4;
/// Анти-форк-пауза скрепления: максимальный срок, на который poll-цикл
/// запрещает узлу скреплять блоки, обнаружив расхождение с пиром (форк).
/// Страховка от «вечной» паузы: если poll-сессия умерла, не сняв паузу,
/// узел вернётся к скреплению сам через это время.
pub const FORK_PAUSE_MAX_MS: u64 = 90_000;
/// Карантин пира от СИНКА (v1.5.9.1): пир, чья история не стыкуется с нашей
/// (узел вошёл «без истории» по якорю другой сети/высоты, чужой форк без
/// genesis), не может быть источником блоков. Раньше такой пир навсегда
/// крутил цикл «форк → полный ресинк → снова порция не от genesis» и своим
/// Hello держал порог скрепления на своей высоте — узел переставал
/// скреплять, пока пир подключён (лог 1.5.9: «порция пира от высоты 341…»
/// на каждом тике). Карантин снимается сам; gossip транзакций (чат) и
/// heartbeat карантин НЕ трогает.
pub const SYNC_QUARANTINE_MS: u64 = 15 * 60_000;
/// v1.5.11.1: ломик «заклинившей» очереди отправителя. Если в mempool НЕТ
/// tx с nonce == ожидаемому состоянию (дыра: предшественник потерян — RBF-гонка,
/// рестарт узла, потерянный ответ при подаче), очередь не может продвинуться
/// НИКОГДА: при скреплении всё возвращается «ждущим предшественника», а evict
/// по «nonce < state» её не берёт. Такую очередь держим JAM_EVICTION_MS с
/// момента СТАРОЙ tx (timestamp самой транзакции — одинаков на всех узлах),
/// затем выметаем ЦЕЛИКОМ и громко: отправителю нужно повторить подачу хвоста.
/// Правило детерминировано содержимым mempool — все узлы чинятся согласованно.
pub const JAM_EVICTION_MS: u64 = 10 * 60_000;

/// Replace-by-fee (п.3 кандидатов Эйвери): повторная транзакция того же
/// (from, nonce) с СТРОГО большей комиссией заменяет стоящую в mempool.
pub const RBF_ENABLED: bool = true;
/// Максимум пиров у узла.
pub const MAX_PEERS: usize = 64;

/// Интервал heartbeat-проверки живости пиров (секунды). Каждый узел раз в
/// этот срок шлёт каждому пиру подписанный Ping — тот подтверждает, что
/// валидаторский ключ в руках живого процесса. 8 с < READ_TIMEOUT (30 с),
/// поэтому сессия не успевает «уснуть» по таймауту чтения.
pub const HEARTBEAT_SECS: u64 = 8;
/// Окно свежести heartbeat (мс): валидатор считается отвечающим на связь,
/// если его подписанный Ping пришёл не позже этого срока. Три пропущенных
/// пинга — запас на задержки сети, и при этом офлайн виден быстро.
pub const HEARTBEAT_WINDOW_MS: u64 = 30_000;
/// Допустимое расхождение часов для ts внутри подписанного Ping (мс).
/// Защита от бесконечного повторения старых перехваченных пингов.
pub const HEARTBEAT_TS_TOLERANCE_MS: u64 = 30_000;

/// Ф2 плана TPS: горизонт компакции журнала цепи (байты). Журнал сворачивается
/// в полный снапшот, когда разросся сверх max(SNAPSHOT_BYTES_SHARE от
/// последнего снапшота, этот минимум): запись остаётся O(дельты) на каждом
/// блоке, компакция редкая и амортизированная. v1.5.9: минимум снижен с
/// 64 МиБ до 2 МиБ — у узла с маленьким состоянием (снапшот в килобайты)
/// журнал раньше рос до 64 МиБ прежде чем свернуться (замер узла n2: журнал
/// 435 КБ при снапшоте 1,6 КБ — порог по факту не работал).
pub const JOURNAL_COMPACT_MIN_BYTES: u64 = 2 * 1024 * 1024;
/// Доля снапшота, при превышении которой журнал сворачивается.
pub const JOURNAL_COMPACT_SHARE: u64 = 8;
/// Ф2: строк в журнале чекпоинтов до компакции (каждая строка — одна запись).
pub const CP_JOURNAL_COMPACT_LINES: u64 = 64;
/// v1.5.9: горизонт компакции журнала чекпоинтов ПО БАЙТАМ. Строка журнала —
/// полная запись чекпоинта, и с zk-эпохой она весит ~225 КБ: старый лимит
/// «64 строки» держал журнал до ~14 МБ (замер узла n2: журнал 6,6 МБ при
/// файле 5 МБ — журнал рос БОЛЬШЕ самого файла). Теперь журнал сворачивается
/// и при переполнении по байтам; вместе с окном чекпоинтов суммарный вес
/// файлов чекпоинтов становится константой.
pub const CP_JOURNAL_COMPACT_BYTES: u64 = 1024 * 1024;

/// Ф1 плана TPS: выполнить CPU-работу (проверка подписей ECDSA, сериализация)
/// вне воркеров tokio — общий пул spawn_blocking. Раньше verify() выполнялся
/// прямо в async-контексте, и на пиках входа API и P2P замирали на сотни
/// миллисекунд. Паника внутри замыкания (не ожидается) превращается
/// в понятную ChainError вместо развала задачи.
pub(crate) async fn cpu_blocking<T, F>(job: F) -> ChainResult<T>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    tokio::task::spawn_blocking(job)
        .await
        .map_err(|e| ChainError::invalid(format!("CPU-задача прервана: {e}")))
}

/// Ф1: CPU-работа, которая держит лок tokio (guard не Send+'static, его нельзя
/// переместить в spawn_blocking). block_in_place помечает текущий воркер
/// блокирующим — рантайм уводит другие задачи с него, поэтому CPU-работа
/// не заминает обработку API/P2P. В однопоточном рантайме (тесты tokio::test)
/// выполняется inline: защищать там нечего, а block_in_place в нём паникует.
pub(crate) fn cpu_in_place<R>(job: impl FnOnce() -> R) -> R {
    let multi = tokio::runtime::Handle::try_current()
        .map(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
        .unwrap_or(false);
    if multi {
        tokio::task::block_in_place(job)
    } else {
        job()
    }
}

/// v1.5.11.1: ВЫДЕЛЕННЫЙ rayon-пул консенсуса — пакетная проверка подписей
/// при скреплении блока. Раньше она шла в ГЛОБАЛЬНЫЙ пул rayon, который
/// забивают доказательства zk-эпох (halo2): на слабых машинах проверка блока
/// стояла за zk минутами — узел замирал, держа write-лок цепи (пустые блоки,
/// мёртвый API, «мемпул сдох»). Свой пул от этой судьбы не зависит.
pub(crate) fn consensus_pool() -> &'static rayon::ThreadPool {
    static POOL: std::sync::OnceLock<rayon::ThreadPool> = std::sync::OnceLock::new();
    POOL.get_or_init(|| {
        rayon::ThreadPoolBuilder::new()
            // v1.5.11.11: стек 4 МиБ (дефолт std 2 МиБ впритык под LTO)
            .stack_size(4 * 1024 * 1024)
            .num_threads(2)
            .thread_name(|i| format!("kavery-seal-{i}"))
            .build()
            .expect("rayon consensus pool")
    })
}

/// v1.5.11.1: ВЫДЕЛЕННЫЙ rayon-пул zk-доказательств (halo2). Раньше zk
/// заполнял ГЛОБАЛЬНЫЙ пул ВСЕМИ ядрами — на слабых машинах всё остальное
/// (скрепление, API, gossip) замирало до конца доказательства/таймаута 900 с.
/// Теперь zk получает половину ядер (минимум 1), консенсус всегда живой.
pub(crate) fn zk_pool() -> &'static rayon::ThreadPool {
    static POOL: std::sync::OnceLock<rayon::ThreadPool> = std::sync::OnceLock::new();
    POOL.get_or_init(|| {
        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2);
        rayon::ThreadPoolBuilder::new()
            // v1.5.11.11: стек 32 МиБ — доказательства шагов (halo2) идут
            // на воркерах пула; LTO-кадры крупные (томбстон 1.5.14.5).
            .stack_size(32 * 1024 * 1024)
            .num_threads(((cores / 2).max(1)) as usize)
            .thread_name(|i| format!("kavery-zk-{i}"))
            .build()
            .expect("rayon zk pool")
    })
}

/// Шаг F (ТЗ Эйвери): изоляция ZK-генерации чекпоинтов от рантайма tokio.
/// Тяжёлая CPU-работа (halo2: свидетели + доказательства шагов эпохи в
/// rayon) выполняется в ВЫДЕЛЕННОМ СИСТЕМНОМ потоке (std::thread::spawn) —
/// НЕ в общем пуле spawn_blocking (им же пользуются проверка подписей и
/// журнал цепи: долгая эпоха задерживала бы приём транзакций) и НЕ через
/// block_in_place (воркер tokio). Обмен данными — неблокирующий канал
/// tokio::sync::mpsc: снимок состояния уходит в фоновый поток мгновенно
/// (send не блокируется), готовый результат возвращается по тому же
/// принципу; основной поток всё это время пассивно ждёт по каналу —
/// мемпул (submit_tx), API и P2P принимают и валидируют транзакции
/// без пауз на всей длине доказательства.
pub(crate) async fn zk_off_runtime<R, F>(label: String, job: F) -> Result<R, String>
where
    R: Send + 'static,
    F: FnOnce() -> R + Send + 'static,
{
    // канал результатов: unbounded — отправка из фонового потока никогда
    // не блокируется и не требует рантайма tokio
    let (res_tx, mut res_rx) = tokio::sync::mpsc::unbounded_channel::<Result<R, String>>();
    // канал заданий: снимок состояния уходит в фоновый поток через mpsc;
    // отправка неблокирующая — основной поток освобождается сразу после неё
    let (job_tx, mut job_rx) = tokio::sync::mpsc::unbounded_channel::<F>();
    job_tx
        .send(job)
        .map_err(|_| format!("zk «{label}»: канал заданий закрыт"))?;
    drop(job_tx);
    let label_thread = label.clone();
    std::thread::Builder::new()
        .name(format!("zk-{label}"))
        // v1.5.11.11: 64 МиБ — на этом потоке исполняется install(job):
        // парсинг 30+ МиБ снимка цепи (serde_json, глубина рекурсии
        // десериализатора × жирные LTO-кадры) и сборка свидетелей.
        .stack_size(64 * 1024 * 1024)
        .spawn(move || {
            let label = label_thread;
            let out = match job_rx.blocking_recv() {
                Some(job) => {
                    // v1.5.11.1: доказательства (halo2 внутри job) исполняются
                    // в ВЫДЕЛЕННОМ пуле zk — глобальный пул rayon остаётся
                    // свободным для консенсуса и приёма транзакций.
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                        zk_pool().install(job)
                    }))
                        .map_err(|p| {
                            let msg = if let Some(s) = p.downcast_ref::<&str>() {
                                (*s).to_string()
                            } else if let Some(s) = p.downcast_ref::<String>() {
                                s.clone()
                            } else {
                                "неизвестная паника".to_string()
                            };
                            format!("zk «{label}»: паника в фоновом потоке: {msg}")
                        })
                }
                None => Err(format!("zk «{label}»: канал заданий закрыт")),
            };
            let _ = res_tx.send(out);
        })
        .map_err(|e| format!("zk «{label}»: не удалось запустить поток: {e}"))?;
    // основной поток: пассивное ожидание результата по mpsc — ни одного
    // вычисления halo2 в рантайме, ни одного удерживаемого guard'а цепи
    match res_rx.recv().await {
        Some(Ok(value)) => Ok(value),
        Some(Err(e)) => Err(e),
        None => Err(format!("zk «{label}»: поток завершился без результата")),
    }
}

/// Живой пир: чей валидаторский адрес он назвал в Hello и когда от него
/// последний раз приходил ПРАВИЛЬНО ПОДПИСАННЫЙ Ping.
#[derive(Clone, Debug)]
pub struct LivePeer {
    /// Адрес валидатора (0x…), подтверждённый подписью Ping.
    pub validator_addr: String,
    /// P2P-адрес пира (host:port) — для сопоставления с картой пиров.
    pub listen_addr: String,
    /// Момент последнего проверенного Ping (мс, часы ЭТОГО узла).
    pub last_seen_ms: u64,
}

/// Статус валидатора «в сети / не в сети» — фактический, без доверия словам.
#[derive(Clone, Debug, serde::Serialize)]
pub struct ValidatorStatus {
    /// Адрес валидатора.
    pub addr: String,
    /// true — узел жив: подписал один из последних блоков ИЛИ отвечает
    /// на подписанный heartbeat прямо сейчас.
    pub online: bool,
    /// Высота последнего скреплённого этим валидатором блока (None — ещё не ходил).
    pub last_block: Option<u64>,
    /// Мс с момента последнего проверенного heartbeat (None — связи не было).
    pub last_heartbeat_ms: Option<u64>,
    /// Откуда известно «в сети»: "блок" (свежая подпись в цепи), "ping"
    /// (живое соединение с подписью), "сам узел" (это наш собственный узел).
    pub source: String,
}

/// Проверка «ход валидатора ещё не прошёл впустую».
///
/// Валидатор, скрепивший блок на ходу `last_turn`, обязан скрепить и следующий
/// свой ход `last_turn + n`. Если `tip_turn` уже ушёл дальше — его ход прошёл,
/// а блока от него нет: узел молчит. Пока `tip_turn - last_turn < n`, его
/// следующий ход ещё не наступил/не пропущен, и свежая подпись в цепи —
/// честное доказательство, что процесс жив.
/// (pub для юнит-теста; вычисление чистое — без часов и сети.)
pub fn turn_is_fresh(tip_turn: u64, last_turn: u64, n: u64) -> bool {
    if n == 0 {
        return false;
    }
    tip_turn < last_turn.saturating_add(n)
}

pub struct Node {
    pub name: String,
    pub chain: RwLock<Blockchain>,
    pub mempool: Mutex<Vec<Transaction>>,
    pub peers: Mutex<Vec<String>>,
    /// Адреса, к которым уже идёт (или шёл) dial — защита от петель discovery.
    pub dialing: Mutex<std::collections::HashSet<String>>,
    /// Ключ валидатора этого узла (None — узел «только для чтения»).
    pub keypair: Option<KeyPair>,
    /// Собственный P2P-адрес (host:port) — чтобы не dial'ить себя.
    pub p2p_addr: String,
    /// Файл автосохранения цепочки (None — персистентность выключена).
    pub data_path: std::sync::Mutex<Option<PathBuf>>,
    /// Папка файлов блоков Kavery (None — отключены).
    pub blocks_dir: std::sync::Mutex<Option<PathBuf>>,
    /// Высота цепочки на момент последнего сохранения на диск.
    pub saved_height: AtomicU64,
    /// Фаза 2 плана TPS: журнальное сохранение (снапшот раз в
    /// SNAPSHOT_EVERY блоков + хвост дозаписью в .jrnl). По умолчанию
    /// выключено — работает прежняя перезапись файла целиком.
    pub journal_mode: AtomicBool,
    /// Genesis-хэши чужих конфигураций, о которых уже предупреждали.
    pub genesis_warned: Mutex<std::collections::HashSet<String>>,
    /// Момент запуска узла (мс): локальный прогрев перед пропуском чужого хода —
    /// валидатор не «перепрыгивает» оффлайн-соседа, пока не дал сети
    /// SKIP_STEP_MS поработать после своего старта (защита от форка на старте).
    pub started_ms: AtomicU64,
    /// Интервал автоскрепления (мс) — КАДЕНС: новый блок не раньше, чем через
    /// этот срок после предыдущего. 0 — не задан (эффективный = MIN_BLOCK_GAP_MS).
    /// До v1.3 узел скреплял «как только подошла очередь», и два узла,
    /// опрашивающих сеть с рассинхронизированными тиками, штамповали блоки
    /// пачками — два блока с разницей в секунду, потом долгая пауза.
    pub seal_interval_ms: AtomicU64,
    /// Живость пиров: P2P-адрес → последний ПРОВЕРЕННЫЙ подписанный heartbeat.
    /// Заполняется только подписанными Ping (подделать чужой адрес нельзя:
    /// подпись восстанавливается в адрес валидатора).
    pub liveness: Mutex<std::collections::HashMap<String, LivePeer>>,
    /// v1.3.11: высота самого высокого известного пира (AtomicU64: 0 — нет данных).
    /// Обновляется из P2P-сессий (Hello, poll-ответы). Если кто-то из пиров
    /// ВЫШЕ нашей цепи — скреплять нельзя: сначала досмотреть его блоки,
    /// иначе узел за NAT насертит свой блок в параллель (форк), и награды
    /// останутся только в его локальной цепи.
    pub best_peer_height: AtomicU64,
    /// v1.5.14.5 (зеркало v1.5.11.10): будильник poll-цикла P2P. Пропуская
    /// чужой ход (окно SKIP_STEP_MS), узел просит у пира свежие блоки СРАЗУ
    /// (внеплановый GetBlocks), а не ждёт 2-с тика опроса: под нагрузкой тик
    /// задерживался, чужой блок опаздывал — два валидатора скрепляли одну
    /// высоту в параллель (форк 30220 при лоадтесте 1 tx/с, 6.12.2026).
    pub poll_kick: Arc<tokio::sync::Notify>,
    /// метка последнего kick (now_ms; 0 — никогда): не чаще раза в секунду
    poll_kick_ms: AtomicU64,
    /// v1.5.9.1: высоты пиров ПО ОТДЕЛЬНОСТИ (P2P-адрес → высота из Hello/
    /// poll-ответа). Порог best_peer_height теперь возобновляемый: сессия
    /// с пиром закрылась — его высота уходит из порога (раньше отставший
    /// «максимум» оставался навсегда и молча запрещал скрепление).
    pub peer_heights: std::sync::Mutex<std::collections::HashMap<String, u64>>,
    /// v1.5.9.1: пир → срок карантина от синка (now_ms, до которого). См.
    /// SYNC_QUARANTINE_MS: пиров, чья история не стыкуется с нашей, poll не
    /// опрашивает, Hello не поднимает порог скрепления, fast-sync не ждёт.
    pub sync_quarantine: std::sync::Mutex<std::collections::HashMap<String, u64>>,
    /// Анти-форк: пока poll-цикл разбирает расхождение с пиром (порция
    /// «не стыкуется», append отвергнут по prev_hash, идёт ресинк) —
    /// скреплять НЕЛЬЗЯ (штамп времени до которого, 0 = паузы нет).
    /// Без паузы узел в 2-секундное окно до ресинка успевает насертить
    /// ещё блоков в параллель чужой цепи: форк углубляется, ресинок
    /// становится тяжелее, снапшоты эпох — недоступнее (см. лог 1.3.19:
    /// «скреплён 2711–2712 → форк → ресинк» каждый пятый блок).
    pub fork_pause_until_ms: AtomicU64,
    /// Шаг Б: чекпоинты этого узла (высота → запись). Хранят собранные
    /// подписи (свою + пришлые по gossip) и локальный снапшот аккаунтов на
    /// высоте чекпоинта — снапшот нужен, чтобы РАЗДАВАТЬ быстрый синк
    /// входящим нодам (у самой цепи исторических состояний нет).
    pub checkpoints: Mutex<BTreeMap<u64, StoredCheckpoint>>,
    /// Файл персистенции чекпоинтов (None — выключено).
    pub checkpoints_path: std::sync::Mutex<Option<PathBuf>>,
    /// Быстрый синк по чекпоинтам уже выполняется — защита от штампа
    /// параллельных сессий к разным пирам.
    pub fast_sync_busy: AtomicBool,
    /// ШАГ Г: zk-эпохи, чью сборку уже запустили (защита от дублей при
    /// параллельных вызовах sync_checkpoints_after_growth).
    pub zk_epochs_in_flight: std::sync::Mutex<std::collections::HashSet<u64>>,
    /// ШАГ Г: эпохи, чья сборка закончилась ошибкой (ждущие задачи прекращают
    /// опрос сразу, а не по тайм-ауту).
    pub zk_epochs_failed: std::sync::Mutex<std::collections::HashSet<u64>>,
    /// Ф3 плана TPS: дедлайн ожидания фоновой сборки zk-эпохи другой задачей
    /// (секунды). Раньше был зашит константой 900 с; с параллельным конвейером
    /// доказательств срок настраивается флагом --zk-wait-secs (медленное
    /// железо/большие эпохи — больше, быстрое — меньше).
    pub zk_wait_secs: AtomicU64,
    /// Ф2 плана TPS: число блоков в файле цепи на момент последнего сохранения.
    /// Журнал дописывает блоки ровно после этой границы — независимо от
    /// соответствия «высота ≠ индекс» у цепи без истории (шаг Г).
    pub persisted_len: AtomicU64,
    /// Ф2: хэш вершины на момент последнего сохранения. Дозапись журнала
    /// возможна ТОЛЬКО если цепь продолжает сохранённую (tip совпал); после
    /// ресинка на чужую цепь tip другой — выполняется полная перезапись,
    /// поэтому два форка в одном журнале не встречаются.
    pub persisted_tip: std::sync::Mutex<Option<String>>,
    /// Ф2: размер журнала цепи в байтах (счётчик дозаписей) и размер
    /// последнего полного снапшота. Компакция — когда журнал вырос сверх
    /// max(64 МиБ, снапшот/8): амортизированная стоимость записи остаётся
    /// O(дельты), а не O(высоты).
    pub journal_bytes: AtomicU64,
    pub snapshot_bytes: AtomicU64,
    /// Ф2: взаимное исключение сохранений (persist_chain может зваться
    /// из разных задач: свой блок, догон по сети, периодический тик).
    pub persist_io: tokio::sync::Mutex<()>,
    /// Ф2: строк журнала чекпоинтов с последней компакции.
    pub cp_journal_lines: AtomicU64,
    /// v1.5.9: байт журнала чекпоинтов с последней компакции (строка с
    /// zk-эпохой весит ~225 КБ — считать только строки значит жить до ~14 МБ).
    pub cp_journal_bytes: AtomicU64,
    /// v1.5.9: лимит файлов блоков .kavery в папке витрины (0 — хранить все).
    /// Старые файлы удаляются: витрина — человекочитаемые КОПИИ блоков, цепь
    /// от них не зависит (проверка блока — по хэшу в цепи). На 50 млн блоков
    /// папка «все подряд» дала бы десятки гигабайт мелких файлов.
    pub blocks_max: AtomicU64,
    /// v1.4.0 чат: индекс «адрес → публичный ключ» (SEC1 hex) + высота цепи,
    /// до которой индекс досканирован. Публичный ключ нужен кошельку для ECDH
    /// шифрования сообщений; в цепи хранятся только адреса-хэши, но ключ
    /// восстанавливается из recoverable-подписи ЛЮБОЙ транзакции адреса.
    /// Заполняется: досканирование цепи при первом промахе lookup + инкрементально
    /// по новым блокам; из конвертов Message — явно (там ключ лежит открыто).
    pub pubkeys: Mutex<PubkeyIndex>,
}

/// v1.4.0 чат: индекс публичных ключей + высота досканированной цепи.
#[derive(Default)]
pub struct PubkeyIndex {
    /// Высота последнего блока, чьи транзакции уже учтены в map.
    pub scanned_upto: u64,
    /// адрес (0x…) → публичный ключ (несжатый SEC1, hex).
    pub map: std::collections::HashMap<String, String>,
}

/// Чекпоинт + локальный снапшот аккаунтов на его высоте. Снапшот НЕ часть
/// подписанного чекпоинта — он проверяется входящей нодой против
/// подписанного state_root.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct StoredCheckpoint {
    pub cp: crate::checkpoint::Checkpoint,
    #[serde(default)]
    pub snapshot: Option<crate::state::Accounts>,
}

/// Роль узла в сети (проверяется при запуске: ключ → адрес → есть ли он в валидаторах).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeRole {
    /// Адрес ключа входит в набор валидаторов: index — позиция в отсортированном списке.
    Validator { index: usize, total: usize },
    /// Ключ есть, но адрес НЕ в валидаторах — узел-реплика (полная копия блокчейна).
    Replica,
    /// Узел запущен вообще без ключа.
    Observer,
}

impl NodeRole {
    pub fn label(&self) -> &'static str {
        match self {
            NodeRole::Validator { .. } => "валидатор",
            NodeRole::Replica => "пир (реплика)",
            NodeRole::Observer => "наблюдатель (без ключа)",
        }
    }
}

/// Что писать на диск при persist_chain (Фаза 2 плана TPS):
/// либо строки-хвосты журнала, либо полный JSON-снапшот.
enum PersistPayload {
    Tail(Vec<String>),
    Snapshot(String),
}

impl Node {
    pub fn new(name: String, chain: Blockchain, keypair: Option<KeyPair>, p2p_addr: String) -> Self {
        Self {
            name,
            chain: RwLock::new(chain),
            mempool: Mutex::new(Vec::new()),
            peers: Mutex::new(Vec::new()),
            dialing: Mutex::new(std::collections::HashSet::new()),
            keypair,
            p2p_addr,
            data_path: std::sync::Mutex::new(None),
            blocks_dir: std::sync::Mutex::new(None),
            saved_height: AtomicU64::new(0),
            journal_mode: AtomicBool::new(false),
            genesis_warned: Mutex::new(std::collections::HashSet::new()),
            started_ms: AtomicU64::new(crate::now_ms()),
            seal_interval_ms: AtomicU64::new(0),
            liveness: Mutex::new(std::collections::HashMap::new()),
            best_peer_height: AtomicU64::new(0),
            poll_kick: Arc::new(tokio::sync::Notify::new()),
            poll_kick_ms: AtomicU64::new(0),
            peer_heights: std::sync::Mutex::new(std::collections::HashMap::new()),
            sync_quarantine: std::sync::Mutex::new(std::collections::HashMap::new()),
            fork_pause_until_ms: AtomicU64::new(0),
            checkpoints: Mutex::new(BTreeMap::new()),
            checkpoints_path: std::sync::Mutex::new(None),
            fast_sync_busy: AtomicBool::new(false),
            zk_epochs_in_flight: std::sync::Mutex::new(std::collections::HashSet::new()),
            zk_epochs_failed: std::sync::Mutex::new(std::collections::HashSet::new()),
            zk_wait_secs: AtomicU64::new(900),
            persisted_len: AtomicU64::new(0),
            persisted_tip: std::sync::Mutex::new(None),
            journal_bytes: AtomicU64::new(0),
            snapshot_bytes: AtomicU64::new(0),
            persist_io: tokio::sync::Mutex::new(()),
            cp_journal_lines: AtomicU64::new(0),
            cp_journal_bytes: AtomicU64::new(0),
            blocks_max: AtomicU64::new(0),
            pubkeys: Mutex::new(PubkeyIndex::default()),
        }
    }

    // ── v1.4.0 чат: индекс «адрес → публичный ключ» ─────────────────────

    /// Запомнить публичный ключ адреса (ключ заранее проверен: хэш = адрес).
    async fn note_pubkey(&self, addr: &str, pubkey_hex: &str) {
        let mut idx = self.pubkeys.lock().await;
        idx.map
            .entry(addr.to_string())
            .or_insert_with(|| pubkey_hex.to_string());
    }

    /// Публичный ключ адреса для шифрования сообщений. При промахе —
    /// досканировать цепь (инкрементально от прошлой границы до вершины):
    /// ключ берётся из recoverable-подписи каждой транзакции и явно из
    /// конвертов Message. Ключ восстанавливается только из ВАЛИДНЫХ
    /// транзакций, а валидные транзакции в цепи уже проверены — подделать
    /// привязку «ключ → адрес» нельзя.
    pub async fn pubkey_of(&self, addr: &str) -> Option<String> {
        if let Some(pk) = self.pubkey_of_local(addr).await {
            return Some(pk);
        }
        // v1.5.4: локальной цепи может быть недостаточно — узел,
        // синхронизированный по чекпоинтам БЕЗ истории (шаг Г), не видел
        // старых транзакций и не имеет ключей старых участников. Спрашиваем
        // ключ у пиров: у пира с полной историей он есть. Ответ проверяем:
        // адрес ОБЯЗАН выводиться из ключа (0x + хвост SHA-256(pubkey)) —
        // чужой/подложный ключ отсеется сам.
        let addr = crate::poa::normalize_address(addr);
        for peer in self.peers_snapshot().await {
            if peer == self.p2p_addr || peer.is_empty() {
                continue;
            }
            let pk = match crate::p2p::fetch_pubkey_from_peer(self, &peer, &addr).await {
                Ok(Some(pk)) => pk,
                _ => continue,
            };
            let bound = crate::crypto::address_from_pubkey_hex(&pk)
                .map(|a| a == addr)
                .unwrap_or(false);
            if bound {
                self.note_pubkey(&addr, &pk).await;
                return Some(pk);
            }
        }
        None
    }

    /// Локальный поиск ключа: индекс + досканировать цепь до вершины. Без
    /// пиров — именно так отвечает P2P-обработчик GetPubkey (иначе запросы
    /// ключей зациклятся между узлами сети).
    pub async fn pubkey_of_local(&self, addr: &str) -> Option<String> {
        {
            let idx = self.pubkeys.lock().await;
            if let Some(pk) = idx.map.get(addr) {
                return Some(pk.clone());
            }
        }
        // промах: досканировать новые блоки и повторить
        self.scan_pubkeys().await;
        let idx = self.pubkeys.lock().await;
        idx.map.get(addr).cloned()
    }

    /// Досканировать цепь до вершины: пополнить индекс публичных ключей.
    /// ECDSA-восстановление — CPU-работа, уводится в пул блокинга.
    async fn scan_pubkeys(&self) {
        let (height, jobs): (u64, Vec<(String, Vec<u8>, String)>) = {
            let chain = self.chain.read().await;
            let mut idx = self.pubkeys.lock().await;
            let start = idx.scanned_upto;
            let mut jobs = Vec::new();
            for b in chain.blocks() {
                if b.header.height <= start {
                    continue;
                }
                for tx in &b.transactions {
                    if tx.is_gov() || tx.from.is_empty() || tx.signature.is_empty() {
                        continue;
                    }
                    // Message-конверт несёт ключ отправителя открыто — без ECDSA
                    if let (TxKind::Message, Some(data)) = (tx.kind, tx.data.as_deref()) {
                        if let Ok((_, pk, _)) = crate::tx::chat::parse_envelope(data) {
                            jobs.push((tx.from.clone(), Vec::new(), pk));
                            continue;
                        }
                    }
                    jobs.push((
                        tx.from.clone(),
                        tx.payload().as_bytes().to_vec(),
                        tx.signature.clone(),
                    ));
                }
                // подпись заголовка блока — подпись ПРОПОЗЕРА: любой валидатор,
                // скрепивший хотя бы один блок, доступен для переписки
                if !b.header.signature.is_empty() {
                    jobs.push((
                        b.header.proposer.clone(),
                        Block::canonical(&b.header).as_bytes().to_vec(),
                        b.header.signature.clone(),
                    ));
                }
            }
            (chain.height(), jobs)
        };
        let recovered: Vec<(String, Option<String>)> = cpu_blocking(move || {
            use rayon::prelude::*;
            jobs.into_par_iter()
                .map(|(from, msg, sig)| {
                    let pk = if msg.is_empty() {
                        Some(sig) // конверт Message: ключ уже лежит в sig-слоте
                    } else {
                        crate::crypto::recover_pubkey_hex(&msg, &sig).ok()
                    };
                    (from, pk)
                })
                .collect()
        })
        .await
        .unwrap_or_default();
        let mut idx = self.pubkeys.lock().await;
        for (from, pk) in recovered {
            if let Some(pk) = pk {
                if let Ok(addr) = crate::crypto::address_from_pubkey_hex(&pk) {
                    if addr == from {
                        idx.map.entry(from).or_insert(pk);
                    }
                }
            }
        }
        idx.scanned_upto = height;
    }

    /// ── v1.5.4: чат для узлов БЕЗ полной истории ─────────────────────
    ///
    /// Быстрый синк по чекпоинтам (шаг Г) приносит снапшот + хвост: балансы
    /// и nonce'ы честные, но Message-транзакции ДО чекпоинта в локальной цепи
    /// отсутствуют — у старых участников нет ключей, /api/chat не находит
    /// старую переписку. Пир с полной историей отдаёт и ключ, и историю;
    /// получатель проверяет каждую транзакцию подписью.

    /// Локальные подтверждённые Message-транзакции адреса (высота > after),
    /// старейшие сверху. Ответ на GetChat; потолок объёма — как в /api/chat
    /// (отдаём новейшие).
    pub async fn chat_confirmed(&self, addr: &str, after: u64) -> Vec<(u64, Transaction)> {
        let addr = crate::poa::normalize_address(addr);
        let c = self.chain.read().await;
        let mut out: Vec<(u64, Transaction)> = Vec::new();
        for b in c.blocks() {
            if b.header.height <= after {
                continue;
            }
            for tx in &b.transactions {
                if tx.is_message() && (tx.from == addr || tx.to == addr) {
                    out.push((b.header.height, tx.clone()));
                }
            }
        }
        const CHAT_REPLY_CAP: usize = 4000;
        if out.len() > CHAT_REPLY_CAP {
            out = out.split_off(out.len() - CHAT_REPLY_CAP);
        }
        out
    }

    /// Чужая Message-транзакция подлинная? Подпись восстанавливает ключ
    /// отправителя (адрес = from), конверт разбирается, ключ конверта
    /// хэшируется в from. Подделать «от кого» без приватного ключа
    /// отправителя нельзя — те же правила, что у приёма в mempool.
    fn chat_tx_is_genuine(tx: &Transaction, addr: &str) -> bool {
        if !tx.is_message() || (tx.from != addr && tx.to != addr) {
            return false;
        }
        let signed_by_from =
            crate::crypto::recover_pubkey_hex(tx.payload().as_bytes(), &tx.signature)
                .ok()
                .and_then(|pk| crate::crypto::address_from_pubkey_hex(&pk).ok())
                .map(|a| a == tx.from)
                .unwrap_or(false);
        if !signed_by_from {
            return false;
        }
        tx.data
            .as_deref()
            .and_then(|d| crate::tx::chat::parse_envelope(d).ok())
            .and_then(|(_, pk, _)| crate::crypto::address_from_pubkey_hex(&pk).ok())
            .map(|a| a == tx.from)
            .unwrap_or(false)
    }

    /// Достроить историю чата от пиров: каждая транзакция проходит
    /// chat_tx_is_genuine, высота обязана быть больше after. Пир может
    /// молчать/врать — его данные в результат не попадут.
    /// ECDSA-восстановление — CPU-работа, уводится в пул блокинга.
    pub async fn chat_history_from_peers(
        &self,
        addr: &str,
        after: u64,
    ) -> Vec<(u64, Transaction)> {
        let addr = crate::poa::normalize_address(addr);
        let mut out: Vec<(u64, Transaction)> = Vec::new();
        for peer in self.peers_snapshot().await {
            if peer == self.p2p_addr || peer.is_empty() {
                continue;
            }
            let items = match crate::p2p::fetch_chat_from_peer(self, &peer, &addr, after).await {
                Ok(items) => items,
                Err(_) => continue,
            };
            if items.is_empty() {
                continue;
            }
            let addr = addr.clone(); // своя копия в каждый cpu_blocking
            let mut checked: Vec<(u64, Transaction)> = cpu_blocking(move || {
                items
                    .into_iter()
                    .filter(|(h, tx)| *h > after && Self::chat_tx_is_genuine(tx, &addr))
                    .collect()
            })
            .await
            .unwrap_or_default();
            out.append(&mut checked);
        }
        out
    }

    /// Запомнить/обновить живость пира. Вызывается ТОЛЬКО после проверки
    /// ECDSA-подписи Ping (адрес восстановлен из подписи) — кто не владеет
    /// ключом валидатора, «в сети» за него показаться не может.
    pub async fn touch_heartbeat(&self, validator_addr: String, listen_addr: String) {
        let mut lv = self.liveness.lock().await;
        lv.insert(
            listen_addr.clone(),
            LivePeer {
                validator_addr,
                listen_addr,
                last_seen_ms: crate::now_ms(),
            },
        );
        // держим карту компактной: максимальный размер = потолок пиров
        if lv.len() > MAX_PEERS * 4 {
            let now = crate::now_ms();
            lv.retain(|_, p| now.saturating_sub(p.last_seen_ms) < 10 * HEARTBEAT_WINDOW_MS);
        }
    }

    /// Последний проверенный heartbeat валидатора (мс назад) — None, если
    /// подписанных пингов от него не было вовсе.
    async fn heartbeat_age_ms(&self, validator_addr: &str) -> Option<u64> {
        let lv = self.liveness.lock().await;
        let now = crate::now_ms();
        lv.values()
            .filter(|p| p.validator_addr == validator_addr)
            .map(|p| now.saturating_sub(p.last_seen_ms))
            .min()
    }

    /// Фактические статусы «в сети / не в сети» для всех валидаторов из цепи.
    ///
    /// Два независимых доказательства живости (достаточно любого):
    /// 1. ЦЕПЬ: валидатор подписал блок меньше одного полного круга назад
    ///    (tip_turn − его последний ход < n). Подпись в блоке проверена всей
    ///    сетью — подделать нельзя. Если же его ход уже прошёл впустую — узел
    ///    молчит, и это тоже факт из цепи.
    /// 2. СВЯЗЬ: подписанный Ping пришёл не позже HEARTBEAT_WINDOW_MS назад.
    ///    Цепь молчать не умеет (пустые блоки скрепляются по расписанию), но
    ///    ping быстрее ловит только что упавший/поднявшийся узел и покрывает
    ///    валидаторов, ещё не дождавшихся своего первого хода.
    pub async fn validator_statuses(&self) -> Vec<ValidatorStatus> {
        let chain = self.chain.read().await;
        let validators = chain.validators().list().to_vec();
        let n = validators.len() as u64;
        let tip_turn = chain.tip_turn();
        // Хвост цепи: 4 полных круга (запас на пропуски) — этого достаточно,
        // чтобы найти последний ход каждого валидатора.
        let tail_len = (4 * n).max(64) as usize;
        let tail_start = chain.blocks().len().saturating_sub(tail_len);
        // Идём с вершины к genesis: первая встреча proposer'а в хвосте и есть
        // его ПОСЛЕДНИЙ скреплённый блок (максимальный ход + его высота).
        let mut last_seal: std::collections::HashMap<String, (u64, u64)> =
            std::collections::HashMap::new(); // addr -> (turn, height)
        for b in chain.blocks()[tail_start..].iter().rev() {
            if b.header.height == 0 {
                continue; // genesis без подписи — не доказательство живости
            }
            last_seal
                .entry(b.header.proposer.clone())
                .or_insert((b.turn_of(), b.header.height));
        }
        let me = self.address();
        let mut out = Vec::with_capacity(validators.len());
        for v in &validators {
            let last_block = last_seal.get(v).map(|(_, h)| *h);
            let fresh_by_turn = last_seal
                .get(v)
                .map(|(t, _)| turn_is_fresh(tip_turn, *t, n))
                .unwrap_or(false);
            // валидатор, чей ход ещё НИ РАЗУ не наступал (tip_turn < n):
            // цепь молчит о нём — верим только живому ping
            let hb_age = self.heartbeat_age_ms(v).await;
            let fresh_by_ping = hb_age.map(|a| a <= HEARTBEAT_WINDOW_MS).unwrap_or(false);
            let (online, source) = if v == &me && self.keypair.is_some() {
                (true, "сам узел")
            } else if fresh_by_ping {
                (true, "ping")
            } else if fresh_by_turn {
                (true, "блок")
            } else {
                (false, "—")
            };
            out.push(ValidatorStatus {
                addr: v.clone(),
                online,
                last_block,
                last_heartbeat_ms: hb_age,
                source: source.to_string(),
            });
        }
        out
    }

    /// Локальный прогрев: мс с момента запуска этого узла.
    fn uptime_ms(&self) -> u64 {
        crate::now_ms().saturating_sub(self.started_ms.load(Ordering::Relaxed))
    }

    /// Задать интервал скрепления (секунды) — каденс новых блоков.
    pub fn set_seal_interval(&self, secs: u64) {
        self.seal_interval_ms
            .store(secs.saturating_mul(1000), Ordering::Relaxed);
    }

    /// Ф3 плана TPS: дедлайн ожидания фоновой сборки zk-эпохи (секунды).
    pub fn set_zk_wait_secs(&self, secs: u64) {
        self.zk_wait_secs.store(secs, Ordering::Relaxed);
    }

    /// Эффективный интервал скрепления (мс): локальный --seal-interval,
    /// но не меньше консенсусного минимума MIN_BLOCK_GAP_MS.
    fn effective_seal_interval_ms(&self) -> u64 {
        self.seal_interval_ms
            .load(Ordering::Relaxed)
            .max(crate::block::MIN_BLOCK_GAP_MS)
    }

    /// Включить автосохранение цепочки в файл. `loaded_height` — высота
    /// загруженной с диска цепочки (0, если стартовали с genesis).
    /// Ф2 плана TPS: persisted_len/tip остаются нулевыми — первое сохранение
    /// после старта выполняется ПОЛНОЙ перезаписью и обнуляет журнал
    /// (загрузчик уже replay'ил и обрезал журнал; здесь состояние нормализуется).
    pub fn set_persistence(&self, path: PathBuf, loaded_height: u64) {
        *self.data_path.lock().unwrap() = Some(path);
        self.saved_height.store(loaded_height, Ordering::Relaxed);
    }

    /// Фаза 2: включить журнальное сохранение цепи — снапшот раз в
    /// SNAPSHOT_EVERY блоков, между ними хвост дозаписью в .jrnl
    /// (O(разницы высот) вместо O(высоты)). По умолчанию выключено.
    pub fn set_journal_mode(&self, on: bool) {
        self.journal_mode.store(on, Ordering::Relaxed);
    }

    /// Включить сохранение каждого блока отдельным файлом .kavery в папку.
    pub fn set_blocks_dir(&self, dir: PathBuf) {
        *self.blocks_dir.lock().unwrap() = Some(dir);
    }

    /// v1.5.9: лимит файлов блоков .kavery в витрине (0 — хранить все, как
    /// в v1.5.8). Настраивается флагом --blocks-max; телефонный узел
    /// (APK-мост) задаёт его всегда — память телефона не резиновая.
    pub fn set_blocks_max(&self, n: u64) {
        self.blocks_max.store(n, Ordering::Relaxed);
    }

    /// v1.5.9: срезать старые .kavery-файлы сверх лимита blocks_max.
    /// Витрина — человекочитаемые КОПИИ блоков: цепь и консенсус от них
    /// не зависят (блок проверяется хэшем в цепи), поэтому удаление старых
    /// файлов не трогает фишки блокчейна — только экономит место.
    fn prune_block_files(&self, dir: &Path) {
        let max = self.blocks_max.load(Ordering::Relaxed);
        if max == 0 {
            return;
        }
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        let mut files: Vec<(u64, PathBuf)> = Vec::new();
        for e in rd.flatten() {
            let name = e.file_name();
            let name = name.to_string_lossy();
            if let Some(rest) = name
                .strip_prefix("block-")
                .and_then(|r| r.strip_suffix(".kavery"))
            {
                if let Ok(h) = rest.parse::<u64>() {
                    files.push((h, e.path()));
                }
            }
        }
        if files.len() <= max as usize {
            return;
        }
        files.sort_by_key(|(h, _)| *h);
        let excess = files.len() - max as usize;
        for (_, p) in &files[..excess] {
            let _ = std::fs::remove_file(p);
        }
    }

    /// Записать блок отдельным файлом .kavery (красивый человекочитаемый формат).
    /// Вызывается при скреплении блока, приёме от сети и восстановлении на старте.
    pub fn write_block_file(&self, block: &Block) {
        let Some(dir) = self.blocks_dir.lock().unwrap().clone() else {
            return;
        };
        Self::write_block_file_into(&self.name, &dir, block);
        // v1.5.9: окно витрины — старые файлы сверх blocks_max удаляются
        self.prune_block_files(&dir);
    }

    /// Запись одного .kavery-файла без обрезки окна (массовые проходы —
    /// ensure/rewrite — зовут её напрямую и обрезают окно один раз в конце).
    fn write_block_file_into(name: &str, dir: &Path, block: &Block) {
        if std::fs::create_dir_all(dir).is_err() {
            crate::wprintln!("[{name}] не удалось создать папку блоков {}", dir.display());
            return;
        }
        let path = dir.join(block_file_name(block.header.height));
        // атомарно: tmp + rename — «выключение света» не оставит полфайла
        let tmp = dir.join(format!(".{}.tmp", block_file_name(block.header.height)));
        let text = render_block(block);
        match std::fs::write(&tmp, text.as_bytes()).and_then(|()| std::fs::rename(&tmp, &path)) {
            Ok(()) => {}
            Err(e) => {
                crate::wprintln!("[{name}] файл блока {} не записан: {e}", path.display())
            }
        }
    }

    /// Гарантировать наличие .kavery-файлов для всех блоков текущей цепочки
    /// (заполняет пропуски, если папку удалили, а цепь восстановилась из json).
    pub async fn ensure_block_files(&self) {
        let Some(dir) = self.blocks_dir.lock().unwrap().clone() else {
            return;
        };
        let blocks = self.chain.read().await.blocks().to_vec();
        for b in &blocks {
            let path = dir.join(block_file_name(b.header.height));
            if !path.exists() {
                Self::write_block_file_into(&self.name, &dir, b);
            }
        }
        // v1.4.1: восстановление файлов — тихое, пользователю не нужно.
        // v1.5.9: окно витрины обрезается один раз на весь проход.
        self.prune_block_files(&dir);
    }

    /// Переписать .kavery-файлы заново по текущей цепочке (после ресинка цепь
    /// могла замениться целиком — старые файлы могут быть от отклонённого форка).
    pub async fn rewrite_all_block_files(&self) {
        let Some(dir) = self.blocks_dir.lock().unwrap().clone() else {
            return;
        };
        let blocks = self.chain.read().await.blocks().to_vec();
        let _ = std::fs::remove_dir_all(&dir);
        for b in &blocks {
            Self::write_block_file_into(&self.name, &dir, b);
        }
        // v1.5.9: окно витрины — один раз на весь проход
        self.prune_block_files(&dir);
    }

    /// Сохранить цепочку на диск, если её высота изменилась со времени
    /// прошлого сохранения. Ф2 плана TPS: вместо перезаписи ВСЕГО файла цепи
    /// при каждом блоке (O(высоты): на высоте 50 000 при 60 TPS это гигабайты
    /// на каждый каденс) новые блоки ДОПИСЫВАЮТСЯ в журнал
    /// `<файл цепи>.journal` — одна строка JSON на блок, запись O(дельты).
    /// Периодически (журнал разросся сверх max(64 МиБ, снапшот/8)) журнал
    /// сворачивается в полный снапшот — файл цепи прежнего формата, атомарно
    /// tmp + rename, журнал обнуляется. Дозапись разрешена, только если цепь
    /// продолжает сохранённую: блок на границе (persisted_len−1) обязан иметь
    /// тот же хэш, что при прошлой записи — после ресинка на чужую цепь
    /// граница сместится и выполняется полная перезапись, поэтому два форка
    /// в одном журнале не встречаются. Загрузка (load_saved_chain) replay'ит
    /// журнал валидацией append и обрезает оборванный хвост, поэтому
    /// «выключение света» посреди дозаписи не портит цепь. Тяжёлая работа
    /// (сериализация, запись) — в пуле spawn_blocking: воркеры tokio
    /// не замирают.
    pub async fn persist_chain(&self) {
        let Some(path) = self.data_path.lock().unwrap().clone() else {
            return;
        };
        let journal = path.with_extension("json.journal");
        // взаимное исключение: persist зовут из разных задач (свой блок,
        // догон, тик) — без сериализации операций возможны дубли строк
        let _io = self.persist_io.lock().await;
        let saved_len = self.persisted_len.load(Ordering::Relaxed);
        let result = {
            let c = self.chain.read().await;
            let len = c.blocks().len();
            let tip = c.tip_hash();
            // «ничего нового» — длина та же И вершина та же: после ресинка
            // на чужую цепь той же длины вершина другая, сохранять обязательно
            // (раньше сравнивалась только высота — файл хранил старый форк
            // до следующего роста цепи)
            if len as u64 == saved_len
                && self.persisted_tip.lock().unwrap().as_deref() == Some(tip.as_str())
            {
                return; // ничего нового — не перезаписываем
            }
            let height = c.height();
            let journal_bytes = self.journal_bytes.load(Ordering::Relaxed);
            let threshold = (self.snapshot_bytes.load(Ordering::Relaxed)
                / JOURNAL_COMPACT_SHARE)
            .max(JOURNAL_COMPACT_MIN_BYTES);
            // дозапись: граница прошлой записи на месте (тот же хэш блока),
            // журнал не разросся; старт (saved_len == 0) всегда полный снапшот
            let boundary_ok = saved_len > 0
                && (saved_len as usize) <= len
                && self.persisted_tip.lock().unwrap().as_deref()
                    == Some(c.blocks()[saved_len as usize - 1].hash.as_str());
            let continued = boundary_ok && journal_bytes < threshold;
            if continued {
                let blocks = c.blocks()[saved_len as usize..].to_vec();
                let last_tip = tip;
                let last_height = height;
                let wjournal = journal.clone();
                let outcome = cpu_blocking(move || {
                    let mut buf = String::new();
                    for b in &blocks {
                        let line = serde_json::to_string(b).map_err(|e| {
                            std::io::Error::new(std::io::ErrorKind::InvalidData, e)
                        })?;
                        buf.push_str(&line);
                        buf.push('\n');
                    }
                    use std::io::Write as _;
                    let mut f = std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&wjournal)?;
                    f.write_all(buf.as_bytes())?;
                    f.flush()?;
                    Ok::<usize, std::io::Error>(buf.len())
                })
                .await;
                outcome
                    .and_then(|inner| {
                        inner.map_err(|e| {
                            ChainError::invalid(format!("запись журнала не удалась: {e}"))
                        })
                    })
                    .map(|bytes| (bytes as u64, len as u64, last_height, last_tip, false))
            } else {
                // ПОЛНЫЙ СНАПШОТ: старт узла, ресинк на чужую цепь, компакция.
                // Сериализация всей цепи — CPU-работа (guard держим, уводим
                // воркер через block_in_place); запись — в spawn_blocking
                // (данные владеемые).
                let json = cpu_in_place(|| {
                    serde_json::to_string(&*c).expect("сериализация цепочки не может упасть")
                });
                let wpath = path.clone();
                let wjournal = journal.clone();
                let outcome = cpu_blocking(move || {
                    let tmp = wpath.with_extension("json.tmp");
                    std::fs::write(&tmp, json.as_bytes())
                        .and_then(|()| std::fs::rename(&tmp, &wpath))?;
                    // снапшот включает всё — журнал больше не нужен
                    // (файл создаём только если журнал уже существовал)
                    if wjournal.exists() {
                        std::fs::write(&wjournal, b"")?;
                    }
                    Ok::<usize, std::io::Error>(json.len())
                })
                .await;
                outcome
                    .and_then(|inner| {
                        inner.map_err(|e| {
                            ChainError::invalid(format!("запись снапшота не удалась: {e}"))
                        })
                    })
                    .map(|bytes| (bytes as u64, len as u64, height, tip, true))
            }
        };
        match result {
            Ok((written, new_len, new_height, new_tip, was_full)) => {
                self.persisted_len.store(new_len, Ordering::Relaxed);
                self.saved_height.store(new_height, Ordering::Relaxed);
                *self.persisted_tip.lock().unwrap() = Some(new_tip);
                if was_full {
                    self.journal_bytes.store(0, Ordering::Relaxed);
                    self.snapshot_bytes.store(written, Ordering::Relaxed);
                } else {
                    self.journal_bytes.fetch_add(written, Ordering::Relaxed);
                }
            }
            Err(e) => crate::wprintln!("[{}] сохранение цепочки не удалось: {e}", self.name),
        }
    }

    // ── шаг Б: чекпоинты (чекпоинт-синхронизация) ──────────────────────────

    /// Включить персистенцию чекпоинтов и загрузить сохранённые (если файл есть).
    /// Ф2: поверх полного файла replay'ится журнал (дозаписанные события —
    /// поздняя строка перекрывает раннюю); сбойный хвост (краш посреди записи)
    /// обрезается, свернутое состояние перезаписывается целиком.
    pub fn set_checkpoints_path(&self, path: PathBuf) {
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Ok(list) = serde_json::from_str::<Vec<StoredCheckpoint>>(&text) {
                if let Ok(mut store) = self.checkpoints.try_lock() {
                    for st in list {
                        store.insert(st.cp.height, st);
                    }
                }
            }
        }
        let journal = path.with_extension("json.journal");
        if let Ok(text) = std::fs::read_to_string(&journal) {
            if let Ok(mut store) = self.checkpoints.try_lock() {
                let mut good_offset = 0usize;
                let mut replayed = 0usize;
                for line in text.split('\n') {
                    if line.is_empty() {
                        if good_offset + 1 == text.len() {
                            good_offset += 1; // хвостовой \n — не сбой
                        }
                        break;
                    }
                    let line_len = line.len() + 1;
                    match serde_json::from_str::<StoredCheckpoint>(line) {
                        Ok(st) => {
                            store.insert(st.cp.height, st);
                            replayed += 1;
                            good_offset += line_len;
                        }
                        Err(_) => {
                            // оборванная строка или мусор — хвост журнала не годится
                            break;
                        }
                    }
                }
                if good_offset < text.len() {
                    let _ = std::fs::write(&journal, &text.as_bytes()[..good_offset.min(text.len())]);
                }
                // v1.5.9: счётчик байт журнала — честный после загрузки
                self.cp_journal_bytes.store(good_offset as u64, Ordering::Relaxed);
                if replayed > 0 {
                    crate::wprintln!("[persist] журнал чекпоинтов: восстановлено {replayed} запис(ей)");
                    self.persist_checkpoints(&store); // свернуть: полный файл + пустой журнал
                }
            }
        }
        // v1.5.10 (трек «диск»): старый накопительный файл чекпоинтов (до окна
        // CP_RETAIN из 1.5.9) при загрузке СРЕЗАЕТСЯ до окна: узлу нужны только
        // последние записи (последняя — входящим нодам, предпоследняя — старт
        // следующей эпохи, третья — запас на сборку эпохи в полёте). Файл на
        // диске перезаписывается окном сразу — диск перестаёт расти с высотой.
        *self.checkpoints_path.lock().unwrap() = Some(path);
        if let Ok(mut store) = self.checkpoints.try_lock() {
            if store.len() > crate::checkpoint::CP_RETAIN {
                let drop_cnt = store.len() - crate::checkpoint::CP_RETAIN;
                let oldest: Vec<u64> = store.keys().take(drop_cnt).copied().collect();
                for h in oldest {
                    store.remove(&h);
                }
                crate::wprintln!(
                    "[persist] чекпоинты: файл срезан до окна {} записей, удалено {drop_cnt} старых",
                    crate::checkpoint::CP_RETAIN
                );
                self.persist_checkpoints(&store);
            }
        }
    }

    /// Свернуть журнал чекпоинтов в полный файл (компакция): атомарно
    /// tmp + rename, журнал обнуляется. Ф2 плана TPS: разовые события
    /// (приём подписи, zk-эпоха, ротация снапшотов) ДОПИСЫВАЮТСЯ в журнал
    /// (cp_journal_append) — полная перезапись остаётся только на компакции
    /// и при загрузке. Файл маленький (подписи + снапшоты раз в INTERVAL),
    /// но при десятках тысяч блоков перезапись на каждое событие росла
    /// квадратично — дозапись устраняет это без смены формата.
    fn persist_checkpoints(&self, store: &BTreeMap<u64, StoredCheckpoint>) {
        let Some(path) = self.checkpoints_path.lock().unwrap().clone() else {
            return;
        };
        let list: Vec<&StoredCheckpoint> = store.values().collect();
        let json = match serde_json::to_string(&list) {
            Ok(j) => j,
            Err(_) => return,
        };
        let tmp = path.with_extension("json.tmp");
        let _ = std::fs::write(&tmp, json.as_bytes()).and_then(|()| std::fs::rename(&tmp, &path));
        let journal = path.with_extension("json.journal");
        let _ = std::fs::write(&journal, b"");
        self.cp_journal_lines.store(0, Ordering::Relaxed);
        self.cp_journal_bytes.store(0, Ordering::Relaxed);
    }

    /// Ф2: ДОПИСАТЬ изменённые записи чекпоинтов в журнал — одна строка JSON
    /// на запись, при replay поздняя строка перекрывает раннюю. Каждые
    /// CP_JOURNAL_COMPACT_LINES строк журнал сворачивается в полный файл.
    /// Одна строка = один write_all: оборванный хвост (краш посреди записи)
    /// загрузка (set_checkpoints_path) честно обрезает.
    fn cp_journal_append(&self, store: &BTreeMap<u64, StoredCheckpoint>, heights: &[u64]) {
        if heights.is_empty() {
            return;
        }
        let Some(path) = self.checkpoints_path.lock().unwrap().clone() else {
            return;
        };
        let mut buf = String::new();
        let mut written = 0usize;
        for h in heights {
            if let Some(st) = store.get(h) {
                if let Ok(line) = serde_json::to_string(st) {
                    buf.push_str(&line);
                    buf.push('\n');
                    written += 1;
                }
            }
        }
        if written == 0 {
            return;
        }
        let journal = path.with_extension("json.journal");
        let ok = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&journal)
            .and_then(|mut f| {
                use std::io::Write as _;
                f.write_all(buf.as_bytes())?;
                f.flush()
            })
            .is_ok();
        if ok {
            let lines =
                self.cp_journal_lines
                    .fetch_add(written as u64, Ordering::Relaxed) + written as u64;
            let bytes = self
                .cp_journal_bytes
                .fetch_add(buf.len() as u64, Ordering::Relaxed)
                + buf.len() as u64;
            // v1.5.9: компакция и по строкам, и по байтам — строка с
            // zk-эпохой весит сотни килобайт, «64 строки» держали журнал
            // до ~14 МБ, больше самого файла чекпоинтов.
            if lines >= CP_JOURNAL_COMPACT_LINES || bytes >= CP_JOURNAL_COMPACT_BYTES {
                self.persist_checkpoints(store);
            }
        }
    }

    /// ДОСЧИТАТЬ чекпоинты после роста цепи. Вызывается после каждого
    /// прироста (свой блок, принятый от сети, ресинк, быстрый синк).
    /// Для каждой кратной INTERVAL высоты ≤ вершины, которой ещё нет в
    /// хранилище: build_for (исторический корень — из заголовка блока h+1,
    /// шаг А), автоподпись своим ключом (если это валидатор). Снапшот
    /// аккаунтов хранится ТОЛЬКО для текущей высоты (исторических состояний
    /// у узла нет) — им узел раздаёт быстрый синк.
    pub async fn sync_checkpoints_after_growth(&self) {
        // Шаг Д: прирост цепи мог закрыть nonce транзакций в мемпуле
        self.evict_stale_mempool_txs().await;
        let (height, accounts, genesis) = {
            let c = self.chain.read().await;
            (c.height(), c.accounts().clone(), c.genesis_hash())
        };
        let mut new_sig: Option<(u64, String, String, String)> = None; // (h, block_hash, addr, sig)
        let mut store = self.checkpoints.lock().await;
        let mut changed = false;
        // Ф2: высоты записей, изменённых в этом проходе (для дозаписи в журнал)
        let mut inserted: Vec<u64> = Vec::new();
        // v1.5.9: досчёт начинается от СТАРШЕГО хранимого чекпоинта, а не от
        // генезиса: записи старше окна удалены (CP_RETAIN), пересобирать их
        // нельзя и не нужно — старт узла перестаёт линейно зависеть от высоты
        // (на 50 млн блоков прежний проход стоил бы 2,5 млн итераций на каждый
        // прирост цепи). Пустое хранилище — как раньше, от первого интервала.
        let mut h = store
            .keys()
            .next()
            .copied()
            .unwrap_or(crate::checkpoint::CHECKPOINT_INTERVAL);
        while h <= height {
            // v1.3.21: запись ЕСТЬ, но она собрана с ПРОИГРАВШЕЙ ветки форка
            // (ресинк заменил цепь, block_hash чекпоинта больше не совпадает
            // с блоком этой высоты в текущей цепи) или осталась БЕЗ снапшота
            // (рестарт, ротация, сбор на цепи «без истории»). Оба случая
            // раньше зависали навсегда: contains_key считал запись готовой,
            // zk-эпоха следующего чекпоинта падала «нет снапшота начала
            // эпохи» — и больше никогда не пыталась. Теперь: несовпадающий
            // block_hash — запись удаляется и пересобирается с текущей цепи
            // (вместе с zk-эпохой); отсутствующий снапшот — восстанавливается
            // реплеем accounts_at_height (блоки уже полностью валидированы
            // при append/ресинке, подписи не перепроверяются).
            if let Some(st) = store.get(&h) {
                let cp_stale = {
                    let c = self.chain.read().await;
                    match c.block_by_height(h) {
                        // блок есть и хэш разошёлся — запись с проигравшей ветки
                        Some(b) => b.hash != st.cp.block_hash,
                        // блока нет (цепь «без истории», якорь выше) — не трогаем
                        None => false,
                    }
                };
                if cp_stale {
                    crate::wprintln!(
                        "[{}] чекпоинт {h}: block_hash с проигравшей ветки (после ресинка) — пересобираю с текущей цепи",
                        self.name
                    );
                    store.remove(&h);
                    {
                        let mut failed = self.zk_epochs_failed.lock().unwrap();
                        failed.remove(&h);
                        failed.remove(&(h + crate::checkpoint::CHECKPOINT_INTERVAL));
                    }
                } else if st.snapshot.is_none() {
                    // Снапшот h нужен, пока не построена своя zk-эпоха и/или
                    // эпоха следующего чекпоинта (h+INTERVAL стартует с него).
                    const I: u64 = crate::checkpoint::CHECKPOINT_INTERVAL;
                    let needs_snap = st.cp.zk_epoch.is_none()
                        || h + I > height
                        || store
                            .get(&(h + I))
                            .map(|nx| nx.cp.zk_epoch.is_none())
                            .unwrap_or(false);
                    // Восстанавливаем только в окне ротации: старше — всё
                    // равно освободится rotate_snapshots, не боремся с ним.
                    let newest_cp = (height / I) * I;
                    let window_lo = newest_cp
                        .saturating_sub((SNAPSHOT_RETENTION as u64 - 1) * I);
                    if needs_snap && h >= window_lo {
                        let snap = {
                            let c = self.chain.read().await;
                            c.accounts_at_height(h).ok()
                        };
                        if let Some(snap) = snap {
                            if let Some(st) = store.get_mut(&h) {
                                st.snapshot = Some(snap);
                            }
                            inserted.push(h);
                            changed = true;
                            {
                                let mut failed = self.zk_epochs_failed.lock().unwrap();
                                failed.remove(&h);
                                failed.remove(&(h + I));
                            }
                            crate::wprintln!(
                                "[{}] чекпоинт {h}: снапшот восстановлен реплеем — zk-эпоха сможет строиться",
                                self.name
                            );
                        }
                    }
                }
            }
            if !store.contains_key(&h) {
                // v1.5.9: строим только при доступном ПРАВИЛЬНОМ предыдущем
                // звене (h == INTERVAL — prev = genesis, или h-I в хранилище).
                // Окно хранения может оставить h-I удалённым: прежняя логика
                // молча строила чекпоинт с prev = genesis — разрыв цепочки
                // доверия; теперь такой высоте нужен был бы полный ресинк
                // чекпоинтов от пиров, а сбор «задним числом» запрещён.
                let prev_ok = h == crate::checkpoint::CHECKPOINT_INTERVAL
                    || store.contains_key(&(h - crate::checkpoint::CHECKPOINT_INTERVAL));
                let prev = if h > crate::checkpoint::CHECKPOINT_INTERVAL {
                    store
                        .get(&(h - crate::checkpoint::CHECKPOINT_INTERVAL))
                        .map(|st| st.cp.clone())
                } else {
                    None
                };
                if prev_ok {
                // build_for читает цепь — берём короткий read-лок
                let built = {
                    let c = self.chain.read().await;
                    crate::checkpoint::build_for(&c, h, prev.as_ref())
                };
                match built {
                    Ok(mut cp) => {
                        if let Some(kp) = &self.keypair {
                            // подписываем только состав, в котором мы состоим
                            if cp.validators.iter().any(|a| a == &kp.address()) {
                                let sig = kp.sign(cp.canonical().as_bytes());
                                cp.attach_signature(kp.address(), sig.clone());
                                new_sig = Some((h, cp.block_hash.clone(), kp.address(), sig));
                            }
                        }
                        let snapshot = if h == height {
                            Some(accounts.clone())
                        } else {
                            // Ресинк/рестарт перескочил высоту h: чекпоинт
                            // собирается «задним числом». Раньше он оставался
                            // БЕЗ снапшота — и zk-эпоха чекпоинта h+INTERVAL
                            // не строилась никогда («нет снапшота начала
                            // эпохи», zk_epochs_failed навсегда). Состояние
                            // на высоте h восстанавливаем реплеем
                            // валидированных блоков 1..=h — дёшево (без
                            // ECDSA) и ровно то состояние, что было на
                            // вершине h (state_root каждого блока
                            // сверялся при принятии).
                            let snap = {
                                let c = self.chain.read().await;
                                c.accounts_at_height(h).ok()
                            };
                            if snap.is_some() {
                                // эпоха могла уже отметиться ошибкой из-за
                                // отсутствия снапшота — вернуть в строй
                                let mut failed =
                                    self.zk_epochs_failed.lock().unwrap();
                                failed.remove(&h);
                                failed
                                    .remove(&(h + crate::checkpoint::CHECKPOINT_INTERVAL));
                            }
                            snap
                        };
                        store.insert(h, StoredCheckpoint { cp, snapshot });
                        inserted.push(h);
                        changed = true;
                    }
                    Err(_) => {
                        // исторический корень недоступен (старый формат блока h+1)
                        // — этот чекпоинт не собираем; раздача усечётся честно
                    }
                }
                } // prev_ok
            }
            h += crate::checkpoint::CHECKPOINT_INTERVAL;
        }
        let _ = genesis;
        // Ротация снапшотов: у чекпоинтов старше последних SNAPSHOT_RETENTION
        // снапшот сбрасывается — память/диск узла не растут с высотой.
        let freed = Node::rotate_snapshots(&mut store);
        if !freed.is_empty() {
            changed = true;
            crate::status!(
                "[{}] ротация снапшотов: освобождено {} (храню последние {})",
                self.name,
                freed.len(),
                SNAPSHOT_RETENTION
            );
        }
        // v1.5.9 ОКНО ХРАНЕНИЯ: записи старше последних CP_RETAIN удаляются
        // совсем — с пруфами zk-эпох и снапшотами. Файл чекпоинтов и память
        // узла перестают расти с высотой (замер узла n2: 225 КБ на чекпоинт,
        // 11 КБ на каждый блок — на 50 млн блоков это ~560 ГБ только чекпоинтов).
        let pruned = self.prune_checkpoints_window(&mut store);
        if changed || pruned {
            if pruned {
                // Срезанные записи НЕ дозаписываются в журнал: при загрузке
                // журнал их вернул бы. Сворачиваем полный файл целиком
                // (он теперь константного размера) и обнуляем журнал.
                self.persist_checkpoints(&store);
            } else {
                // Ф2: дозапись изменённых записей в журнал (вместо перезаписи файла)
                let mut heights = inserted;
                heights.extend(freed.iter().copied());
                self.cp_journal_append(&store, &heights);
            }
        }
        drop(store);
        // наш автоподписанный голос — соседям (gossip, короткие соединения)
        if let Some((h, block_hash, addr, sig)) = new_sig {
            crate::p2p::announce_checkpoint_sig(self, h, &block_hash, &addr, &sig).await;
        }
    }

    /// Переразослать СВОИ подписи всех сохранённых чекпоинтов. Нужен, когда
    /// сосед записал чекпоинт ПОЗЖЕ нас (его запись не была при нашем
    /// первом gossip) или после рестарта узла с сохранёнными чекпоинтами.
    pub async fn announce_all_checkpoint_sigs(&self) {
        let Some(kp) = &self.keypair else {
            return;
        };
        let addr = kp.address();
        let store = self.checkpoints.lock().await;
        // v1.4.1: собираем (height, block_hash, addr, sig) и раздаём ВСЁ
        // одним соединением каждому пиру. Раньше каждая подпись открывала
        // свою короткую сессию: после ресинка у соседа сотни высот ждут
        // нашей подписи, и maintenance-тик выстреливал сотней соединений
        // (шторм на Windows — расшатанные 10053/10054, шум в логах пира).
        let sigs: Vec<(u64, String, String, String)> = store
            .values()
            .filter_map(|st| {
                st.cp
                    .signatures
                    .iter()
                    .find(|s| s.addr == addr)
                    .map(|s| {
                        (
                            st.cp.height,
                            st.cp.block_hash.clone(),
                            addr.clone(),
                            s.sig.clone(),
                        )
                    })
            })
            .collect();
        drop(store);
        crate::p2p::announce_checkpoint_sigs_batch(self, &sigs).await;
    }

    /// Принять ЧУЖУЮ подпись чекпоинта (gossip CheckpointSig): проверяется
    /// криптографически (адрес восстанавливается из подписи над каноном),
    /// адрес — из состава чекпоинта, block_hash — совпадать с нашим.
    pub async fn handle_checkpoint_sig(&self, height: u64, block_hash: &str, addr: &str, sig: &str) {
        let mut store = self.checkpoints.lock().await;
        if let Some(st) = store.get_mut(&height) {
            if st.cp.block_hash == block_hash && st.cp.attach_checked(addr, sig) {
                crate::status!(
                    "[{}] чекпоинт {}: подпись {} принята ({}/{} кворум)",
                    self.name,
                    height,
                    &addr[..addr.len().min(10)],
                    st.cp.signatures.len(),
                    crate::checkpoint::Checkpoint::quorum_needed(st.cp.validators.len())
                );
                // Ф2: дозапись обновлённой записи в журнал чекпоинтов
                self.cp_journal_append(&store, &[height]);
            }
        }
    }

    /// Цепочка чекпоинтов ≤ up_to для входящей ноды. Усекается до старшей
    /// высоты, ДЛЯ КОТОРОЙ есть снапшот (без него входящая нода не соберёт
    /// состояние и синк не состоится — честнее отдать короче).
    /// v1.5.9: отдаваемый список обязан быть СЦЕПЛЕННЫМ: у каждой записи
    /// prev_checkpoint_hash = хэшу предыдущей отданной. Окно хранения и
    /// «задние» ресинки могут оставить разрывы (запись удалена, соседняя
    /// ссылается на её хэш) — разорванное звено и всё после него не
    /// отдаётся: входящая нода отвергла бы цепочку на этой высоте.
    pub async fn checkpoint_chain_upto(&self, up_to: u64) -> Vec<crate::checkpoint::Checkpoint> {
        let store = self.checkpoints.lock().await;
        let mut newest_served = 0u64;
        for h in store.keys() {
            if *h <= up_to {
                if let Some(st) = store.get(h) {
                    if st.snapshot.is_some() {
                        newest_served = *h;
                    }
                }
            }
        }
        if newest_served == 0 {
            return vec![];
        }
        // сцепленный префикс до newest_served включительно
        let mut out: Vec<crate::checkpoint::Checkpoint> = Vec::new();
        for (_, st) in store.range(..=newest_served) {
            let linked = match out.last() {
                None => true, // первый элемент — genesis или якорь окна
                Some(prev) => st.cp.prev_checkpoint_hash == prev.hash(),
            };
            if !linked {
                break;
            }
            out.push(st.cp.clone());
        }
        out
    }

    /// Снапшот аккаунтов на высоте чекпоинта (None — не храним).
    pub async fn snapshot_at(&self, height: u64) -> Option<crate::state::Accounts> {
        let store = self.checkpoints.lock().await;
        store.get(&height).and_then(|st| st.snapshot.clone())
    }

    /// Залить чекпоинты, потреблённые при быстром синке (цепочка от пира):
    /// снапшот сохраняется только для последнего (единственный, который
    /// передавался). Перезаписывает конфликтующие записи по высоте.
    pub async fn store_consumed_checkpoints(
        &self,
        cps: &[crate::checkpoint::Checkpoint],
        snapshot_height: u64,
        snapshot: crate::state::Accounts,
    ) {
        let mut store = self.checkpoints.lock().await;
        let mut changed: Vec<u64> = Vec::new();
        for cp in cps {
            let snapshot = if cp.height == snapshot_height {
                Some(snapshot.clone())
            } else {
                None
            };
            store.insert(cp.height, StoredCheckpoint { cp: cp.clone(), snapshot });
            changed.push(cp.height);
        }
        let freed = Node::rotate_snapshots(&mut store);
        if !freed.is_empty() {
            crate::status!(
                "[{}] ротация снапшотов: освобождено {} (храню последние {})",
                self.name,
                freed.len(),
                SNAPSHOT_RETENTION
            );
            changed.extend(freed.iter().copied());
        }
        // v1.5.9: окно хранения — то же, что у основного хранилища
        let pruned = self.prune_checkpoints_window(&mut store);
        if pruned {
            self.persist_checkpoints(&store);
        } else {
            // Ф2: дозапись изменённых записей в журнал (вместо перезаписи файла)
            self.cp_journal_append(&store, &changed);
        }
    }

    /// Ротация снапшотов чекпоинтов: снапшоты аккаунтов остаются только у
    /// последних SNAPSHOT_RETENTION чекпоинтов (по высоте); у более старых —
    /// None. Возвращает ВЫСОТЫ изменённых записей (Ф2: они дозаписываются
    /// в журнал чекпоинтов, поэтому «число» превратилось в список).
    pub fn rotate_snapshots(store: &mut std::collections::BTreeMap<u64, StoredCheckpoint>) -> Vec<u64> {
        const I: u64 = crate::checkpoint::CHECKPOINT_INTERVAL;
        let mut heights: Vec<u64> = store.keys().copied().collect();
        heights.sort_unstable();
        let mut freed = Vec::new();
        if heights.len() > SNAPSHOT_RETENTION {
            // v1.4.1: снапшот чекпоинта h — СТАРТОВОЕ состояние zk-эпохи
            // чекпоинта h+I. Пока та эпоха не построена и её конец лежит
            // в окне хранения, снапшот h НЕ освобождаем: после ресинка
            // ротация успевала срезать его РАНЬШЕ сборки (лог узла:
            // «zk-эпоха 5180: не построена: нет снапшота начала эпохи
            // (чекпоинт 5160)»), и эпоха помечалась ошибкой навсегда.
            // Дополнительная память — максимум один снапшот поверх окна.
            let window_lo = heights[heights.len() - SNAPSHOT_RETENTION];
            let keep: std::collections::HashSet<u64> = store
                .iter()
                .filter(|(h, st)| **h >= window_lo && st.cp.zk_epoch.is_none())
                .map(|(h, _)| h.saturating_sub(I))
                .collect();
            for h in &heights[..heights.len() - SNAPSHOT_RETENTION] {
                if keep.contains(h) {
                    continue;
                }
                if let Some(st) = store.get_mut(h) {
                    if st.snapshot.take().is_some() {
                        freed.push(*h);
                    }
                }
            }
        }
        freed
    }

    /// v1.5.9 ОКНО ХРАНЕНИЯ: записи старше последних CP_RETAIN (по высоте)
    /// удаляются из хранилища целиком — cp, zk-эпоха, снапшот. Возвращает
    /// true, если срезка была. Заодно чистит отметки zk_epochs_failed /
    /// zk_epochs_in_flight срезанных высот (иначе оба набора росли бы вместе
    /// с высотой — на 50 млн блоков десятки мегабайт мёртвых ключей).
    fn prune_checkpoints_window(&self, store: &mut BTreeMap<u64, StoredCheckpoint>) -> bool {
        let retain = crate::checkpoint::CP_RETAIN;
        if store.len() <= retain {
            return false;
        }
        let cut: Vec<u64> = store.keys().take(store.len() - retain).copied().collect();
        {
            let mut failed = self.zk_epochs_failed.lock().unwrap();
            let mut in_flight = self.zk_epochs_in_flight.lock().unwrap();
            for h in &cut {
                store.remove(h);
                failed.remove(h);
                in_flight.remove(h);
            }
        }
        crate::status!(
            "[{}] окно чекпоинтов: срезано {} записей (храню последние {retain} полными)",
            self.name,
            cut.len()
        );
        true
    }

    // ── шаг Г: zk-эпохи (доказательства переходов, встраиваемые в чекпоинты) ─

    /// Запустить фоновую сборку zk-эпох для всех ГОТОВЫХ чекпоинтов
    /// (высота кратна INTERVAL, собран на вершине — есть снапшот и
    /// poseidon_root, zk ещё нет). Вызывается владельцами Arc<Node>
    /// после прироста цепи (p2p-обработчики, auto_seal_loop).
    pub async fn spawn_epoch_zk_builds(self: &Arc<Self>) {
        // v1.5.15 (ANDROID): реплика БЕЗ КЛЮЧА (телефон) zk-эпохи не строит.
        // Одна эпоха — ~61 с чистого CPU даже на десктопе; телефон на пути
        // инкрементального догона проходил тысячи эпох параллельно: CPU
        // уходил на доказательства, прирост цепи замирал, память переполняли
        // снапшоты эпох (лог n1 31.12.2026: APK остановился на блоке 78271).
        // Чекпоинты с zk телефон получает ГОТОВЫМИ от валидатора в быстром
        // синке (шаг Г), свои доказательства ему не нужны ни для чего:
        // переводы и чат работают от состояния вершины.
        if self.keypair.is_none() {
            return;
        }
        let tip = self.chain.read().await.height();
        let todo: Vec<u64> = {
            let store = self.checkpoints.lock().await;
            store
                .values()
                .filter(|st| {
                    st.cp.height % crate::checkpoint::CHECKPOINT_INTERVAL == 0
                        && st.cp.height <= tip
                        && st.cp.zk_epoch.is_none()
                        && st.snapshot.is_some()
                        && !st.cp.poseidon_root.is_empty()
                })
                .map(|st| st.cp.height)
                .collect()
        };
        for h in todo {
            let busy = self.zk_epochs_in_flight.lock().unwrap().contains(&h)
                || self.zk_epochs_failed.lock().unwrap().contains(&h);
            if busy {
                continue;
            }
            let node = self.clone();
            tokio::spawn(async move {
                if let Err(e) = node.build_epoch_zk(h).await {
                    crate::wprintln!("[{}] zk-эпоха {h}: не построена: {e}", node.name);
                }
            });
        }
    }

    /// Построить zk-эпоху (h−INTERVAL..h] для чекпоинта h: доказательства
    /// всех шагов (переводы + кредиты) и встраивание в чекпоинт. Идемпотентно;
    /// параллельные вызовы — один строит, остальные ждут результата в store.
    pub async fn build_epoch_zk(&self, h: u64) -> Result<crate::zk::driver::EpochStats, String> {
        let zk_done = || async {
            self.checkpoints
                .lock()
                .await
                .get(&h)
                .and_then(|st| st.cp.zk_epoch.as_ref())
                .is_some()
        };
        if zk_done().await {
            return Ok(Default::default());
        }
        if !self.zk_epochs_in_flight.lock().unwrap().insert(h) {
            // строит другая задача: дождаться её результата
            if self.zk_epochs_failed.lock().unwrap().contains(&h) {
                return Err("параллельная сборка уже завершилась ошибкой".into());
            }
            // Ф3 плана TPS: дедлайн ожидания параллельной сборки — параметр
            // --zk-wait-secs (раньше был зашит константой 900 с)
            let wait_secs = self.zk_wait_secs.load(Ordering::Relaxed);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(wait_secs);
            while !zk_done().await {
                if self.zk_epochs_failed.lock().unwrap().contains(&h) {
                    return Err("параллельная сборка завершилась ошибкой".into());
                }
                if std::time::Instant::now() > deadline {
                    return Err(format!(
                        "параллельная сборка не завершилась за {wait_secs} с"
                    ));
                }
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
            return Ok(Default::default());
        }
        let res = self.build_epoch_zk_inner(h).await;
        self.zk_epochs_in_flight.lock().unwrap().remove(&h);
        if res.is_err() {
            self.zk_epochs_failed.lock().unwrap().insert(h);
        }
        res
    }

    /// v1.4.1: восстановить снапшот состояния на высоте РЕПЛЕЕМ
    /// валидированных блоков (подписи уже проверены при приёме — ECDSA не
    /// нужен). Err — цепь «без истории»: состояние до якоря недоступно.
    async fn replay_snapshot(&self, h: u64) -> Result<crate::state::Accounts, String> {
        let c = self.chain.read().await;
        c.accounts_at_height(h).map_err(|e| format!("снапшот {h} недоступен: {e}"))
    }

    async fn build_epoch_zk_inner(
        &self,
        h: u64,
    ) -> Result<crate::zk::driver::EpochStats, String> {
        const INTERVAL: u64 = crate::checkpoint::CHECKPOINT_INTERVAL;
        // снапшот КОНЦА эпохи
        let snap_h = {
            let store = self.checkpoints.lock().await;
            match store.get(&h) {
                Some(st) => st.snapshot.clone(),
                None => return Err(format!("чекпоинт {h} не собран")),
            }
        };
        // v1.4.1: снапшот могла освободить ротация ДО сборки эпохи (гонка
        // ресинка/ротации) — восстанавливаем реплеем валидированных блоков,
        // как это делает sync_checkpoints_after_growth. Раньше сборка
        // падала «без снапшота (собран не на вершине)» и из-за
        // zk_epochs_failed больше не пыталась.
        let snap_h = match snap_h {
            Some(s) => s,
            None => self.replay_snapshot(h).await?,
        };
        // стартовое состояние эпохи: генезис (первая) или снапшот предыдущего
        let start = if h == INTERVAL {
            self.chain.read().await.genesis_accounts()
        } else {
            let prev = {
                let store = self.checkpoints.lock().await;
                store.get(&(h - INTERVAL)).and_then(|st| st.snapshot.clone())
            };
            match prev {
                Some(s) => s,
                // v1.4.1: «нет снапшота начала эпохи (чекпоинт N)» — главный
                // источник падений zk-эпох после ресинка: ротация успевала
                // срезать снапшот предыдущего чекпоинта раньше, чем эпоха
                // доходила до сборки. Восстанавливаем реплеем (подписи
                // блоков уже проверены при приёме — ECDSA не нужен).
                None => self.replay_snapshot(h - INTERVAL).await?,
            }
        };
        let (zk, stats) = {
            // ── Шаг F (ТЗ Эйвери): изоляция ZK-генерации от рантайма tokio ──
            // v1.3.25 ГЛАВНЫЙ ФИКС СИНКА. Раньше здесь на ВСЮ длительность
            // генерации доказательств (десятки секунд) удерживался внешний
            // read-guard цепи. Пока он висел, auto_seal вставал в очередь на
            // запись, а из-за справедливости tokio RwLock за писателем
            // замирали и все читатели: P2P-цикл переставал разбирать
            // сообщения пира («ответ на GetBlocks не пришёл за 15 с»), узел
            // отставал от сети на всю длину генерации, а сразу после её
            // окончания скреплял блок СТАРОЙ вершины — форк и полный ресинк
            // на каждой границе эпохи (каждые 20 блоков: 4700, 4740…).
            // Теперь guard живёт ТОЛЬКО на время сериализации снимка (доли
            // секунды), а halo2 работает в системном потоке вообще без
            // локов цепи: скрепление, приём блоков и синхронизация не
            // останавливаются ни на секунду.
            //
            // 1) Снимок состояния для чекпоинта: цепь сериализуется в JSON
            //    (Blockchain: Serialize/Deserialize — тот же формат, что у
            //    persist_chain) под КОРОТКИМ read-guard'ом; guard отпускается
            //    сразу после сериализации, ДО доказательств.
            let snap = {
                let chain = self.chain.read().await;
                cpu_in_place(|| {
                    serde_json::to_string(&*chain)
                        .expect("сериализация цепочки не может упасть")
                })
            };
            // 2) Фоновый СИСТЕМНЫЙ поток (std::thread::spawn, вне пулов tokio):
            //    снимок уходит туда через неблокирующий tokio::sync::mpsc,
            //    основной поток освобождается сразу после отправки; halo2
            //    (свидетели + параллельные доказательства шагов в rayon)
            //    выполняется ПОЛНОСТЬЮ вне рантайма — мемпул принимает
            //    транзакции спам-бота без пауз на всей длине сборки.
            let start_job = start.clone();
            match zk_off_runtime(
                format!("эпоха-{h}"),
                move || {
                    let chain: crate::chain::Blockchain = serde_json::from_str(&snap)
                        .map_err(|e| format!("снимок цепи для эпохи не читается: {e}"))?;
                    crate::zk::driver::build_epoch(&chain, h, &start_job, true)
                        .map_err(|e| format!("{e}"))
                },
            )
            .await
            {
                Ok(Ok(pair)) => pair,
                Ok(Err(e)) => return Err(e.into()),
                Err(e) => return Err(e.into()),
            }
        };
        if zk.zk_snap != snap_h {
            return Err("конечное состояние эпохи не совпадает со снапшотом чекпоинта".into());
        }
        // подписанный poseidon_root обязан совпасть с последним корнем шагов
        {
            let store = self.checkpoints.lock().await;
            let st = store.get(&h).ok_or("чекпоинт пропал при сборке эпохи")?;
            let last_root = zk
                .steps
                .last()
                .and_then(|s| s.roots().ok())
                .map(|(_, n)| n)
                .ok_or("эпоха без шагов")?;
            if st.cp.poseidon_root != last_root {
                return Err(format!(
                    "poseidon_root чекпоинта ({}) не совпадает с последним корнем эпохи ({})",
                    st.cp.poseidon_root, last_root
                ));
            }
        }
        {
            let mut store = self.checkpoints.lock().await;
            if let Some(st) = store.get_mut(&h) {
                st.cp.zk_epoch = Some(zk);
            }
            // Ф2: дозапись записи с zk-эпохой в журнал чекпоинтов
            self.cp_journal_append(&store, &[h]);
        }
        crate::status!(
            "[{}] ZK-эпоха ({}..{}]: {} шагов, {} байт пруфов, {} мс — все шаги ПРОЙДЕНЫ",
            self.name,
            h - INTERVAL,
            h,
            stats.steps,
            stats.bytes,
            stats.prove_ms
        );
        Ok(stats)
    }

    /// Предупредить (один раз на каждую чужую конфигурацию) о несовпадении genesis.
    /// v1.3.14: называет ПИРА (имя из его Hello) — раньше строка «у пира другой
    /// genesis» не говорила, КТО именно ходит со старым exe, и виновника
    /// приходилось искать руками по логам всех узлов.
    pub async fn warn_genesis_mismatch(&self, peer_genesis: &str, peer_name: &str) {
        let mut warned = self.genesis_warned.lock().await;
        if warned.insert(peer_genesis.to_string()) {
            let my = self.chain.read().await.genesis_hash();
            crate::wprintln!(
                "[{}] У ПИРА «{}» ДРУГОЙ GENESIS: его {}, наш {}. Это две разные сети — \
                 синхронизация с ним невозможна. Самая частая причина: узел «{}» \
                 работает СТАРЫМ exe — его genesis построен на другом составе. \
                 Обновите exe до v{} на узле «{}» (и проверьте остальные). Если \
                 конфигурацию (--validators/--alloc) меняли сознательно, убедитесь, \
                 что флаги ОДИНАКОВЫ; для старта с нуля запустите узел с --fresh \
                 (старая цепь уйдёт в .bak).",
                self.name,
                peer_name,
                &peer_genesis[..16.min(peer_genesis.len())],
                &my[..16.min(my.len())],
                peer_name,
                crate::VERSION,
                peer_name
            );
        }
    }

    /// Адрес узла (или "0x00…00", если ключа нет).
    pub fn address(&self) -> String {
        self.keypair
            .as_ref()
            .map(|k| k.address())
            .unwrap_or_else(|| format!("0x{}", "0".repeat(20)))
    }

    /// Принять транзакцию в mempool.
    ///
    /// Переводы: подпись, сумма > 0, отсутствие в цепочке, дубликаты по id и
    /// (from, nonce), ДОСТАТОЧНОСТЬ СРЕДСТВ с учётом уже стоящих в mempool
    /// переводов отправителя — отклоняем сразу с понятной ошибкой, а не
    /// «тихо» при скреплении блока.
    /// Gov-транзакции (смена валидаторов): структурная проверка + не менее
    /// 2/3 подписей ДЕЙСТВУЮЩЕГО состава, без балансов и nonce.
    pub async fn submit_tx(&self, tx: Transaction) -> ChainResult<String> {
        // ── v1.5.10: параметры для СЛЕДУЮЩЕГО блока — транзакция будет
        // скреплена не раньше высоты tip+1, комиссии проверяем по ним.
        // Порядок захвата блокировок строго: chain → mempool (как и в seal_block).
        let chain = self.chain.read().await;
        let params = chain.params_next_block();
        // Ф1 плана TPS: ECDSA-проверка — CPU-работа (~80 мкс на подпись);
        // в async-контексте пики входа замирали на воркерах tokio. Уводим
        // в общий пул spawn_blocking — API отвечает без задержек.
        let tx_for_sig = tx.clone();
        let params_for_sig = params.clone();
        cpu_blocking(move || tx_for_sig.verify_with(&params_for_sig)).await??;

        // ── gov-транзакция: отдельные правила приёма
        if tx.is_gov() {
            let mut mp = self.mempool.lock().await;
            if mp.len() >= MAX_MEMPOOL {
                return Err(ChainError::invalid("mempool переполнен"));
            }
            if chain.has_tx(&tx.id) {
                return Err(ChainError::invalid("транзакция уже в цепочке"));
            }
            if mp.iter().any(|t| t.id == tx.id) {
                return Err(ChainError::invalid("gov-транзакция уже в mempool"));
            }
            // порог 2/3 против состава, который действует СЕЙЧАС
            tx.verify_gov_against(chain.validators())?;
            // v1.5.10: gov-параметры обязаны иметь запас по высоте — gov
            // скрепляется в следующий блок (и позже, если ход не наш),
            // параметры действуют СО СЛЕДУЮЩЕГО после него блока.
            if let Some(p) = tx.gov_params() {
                p.validate_for_height(chain.height())?;
                if p.effective_height < chain.height() + 2 {
                    return Err(ChainError::invalid(format!(
                        "effective_height {} слишком близко: gov скрепляется не раньше \
                         блока {}, параметры вступают со следующего после него \
                         (минимум {})",
                        p.effective_height,
                        chain.height() + 1,
                        chain.height() + 2
                    )));
                }
            }
            let id = tx.id.clone();
            mp.push(tx);
            return Ok(id);
        }

        // Сообщение чата: amount ОБЯЗАН быть 0 (не перевод), лимиты размера/
        // комиссии уже проверены в tx.verify() выше. Дальше — общие правила
        // mempool (дубликаты, nonce, резерв баланса — резерв только под комиссию).
        // v1.5.11: профиль тоже amount = 0 (self-адресная транзакция).
        let is_msg = tx.is_message();
        if !is_msg && !tx.is_profile() && tx.amount == 0 {
            return Err(ChainError::invalid("сумма перевода должна быть больше 0"));
        }
        let total = tx
            .amount
            .checked_add(tx.fee)
            .ok_or_else(|| ChainError::invalid("переполнение amount + fee"))?;

        // Порядок захвата блокировок строго: chain → mempool — соблюдён выше.
        let mut mp = self.mempool.lock().await;
        if mp.len() >= MAX_MEMPOOL {
            return Err(ChainError::invalid("mempool переполнен"));
        }
        if chain.has_tx(&tx.id) {
            return Err(ChainError::invalid("транзакция уже в цепочке"));
        }
        if mp.iter().any(|t| t.id == tx.id) {
            return Err(ChainError::invalid("транзакция уже в mempool"));
        }
        // Replace-by-fee: та же (from, nonce) со СТРОГО большей комиссией
        // заменяет стоящую в очереди (подпись/сумма/nonce проверены выше).
        // Меньшая или равная — прежний отказ: гонки не должны крутить очередь.
        if let Some(pos) = mp.iter().position(|t| t.from == tx.from && t.nonce == tx.nonce) {
            if !RBF_ENABLED || tx.fee <= mp[pos].fee {
                return Err(ChainError::invalid(format!(
                    "в mempool уже есть транзакция с этим (from, nonce); \
                     замена требует комиссию строго больше {} (получено {})",
                    mp[pos].fee, tx.fee
                )));
            }
            mp.remove(pos);
        }
        // Шаг Д: nonce против состояния и очереди мемпула. Переводы приходят
        // и через gossip в произвольном порядке — принимаем в ОКНЕ впереди;
        // «прошлое» и «дальнее будущее» отвергаем сразу с понятной ошибкой.
        // v1.5.11.2: окно считается от КОНЦА НЕПРЕРЫВНОГО префикса очереди,
        // а не от количества tx. Счётчик принимал бесконечные цепочки ЗА
        // дырой: потерянная tx (обрыв ответа, гонка RBF, рестарт) навсегда
        // клинила очередь, а всё следующее за ней продолжало приниматься —
        // у нагрузчика так заклинило очередь на 14 tx с выметанием по TTL.
        // Дыра глубже окна теперь невозможна: хвост за ней отвергается
        // сразу с указанием недостающего nonce (отправитель повторит его).
        let state_nonce = chain.accounts().get(&tx.from).map(|a| a.nonce).unwrap_or(0);
        let mut expected = state_nonce;
        {
            let nonces: std::collections::HashSet<u64> = mp
                .iter()
                .filter(|t| t.from == tx.from)
                .map(|t| t.nonce)
                .collect();
            while nonces.contains(&expected) {
                expected += 1;
            }
        }
        if tx.nonce < state_nonce {
            return Err(ChainError::invalid(format!(
                "nonce {} уже в прошлом (текущий {})",
                tx.nonce, state_nonce
            )));
        }
        if tx.nonce > expected + REMOTE_TX_NONCE_WINDOW {
            return Err(ChainError::invalid(format!(
                "nonce {} слишком далеко впереди: непрерывно с {}, ожидался ≤ {}{}",
                tx.nonce,
                state_nonce,
                expected + REMOTE_TX_NONCE_WINDOW,
                if expected > state_nonce {
                    format!(" (дыра: в очереди нет nonce {expected} — повторите отправку с него)")
                } else {
                    String::new()
                }
            )));
        }
        // предыдущие непотверждённые переводы отправителя тоже «съедают» баланс
        let pending: u64 = mp
            .iter()
            .filter(|t| t.from == tx.from)
            .map(|t| t.amount.saturating_add(t.fee))
            .sum();
        let balance = chain.accounts().get(&tx.from).map(|a| a.balance).unwrap_or(0);
        if total > balance.saturating_sub(pending) {
            if pending == 0 {
                return Err(ChainError::invalid(format!(
                    "недостаточно средств: нужно {} (сумма {} + комиссия {}), баланс {}",
                    total, tx.amount, tx.fee, balance
                )));
            }
            return Err(ChainError::invalid(format!(
                "недостаточно средств: нужно {} (сумма {} + комиссия {}), баланс {}, \
                 из него уже зарезервировано в mempool {}",
                total, tx.amount, tx.fee, balance, pending
            )));
        }
        // v1.5.11: ник профиля — «кто первый записал». Против реестра цепи
        // (ник держит ДРУГОЙ адрес — отказ) и против заявок мемпула (чтобы
        // два претендента не столкнулись на скреплении блока).
        if tx.is_profile() {
            let p = tx.profile.as_ref().expect("kind Profile без payload");
            if let Some(entry) = chain.profile_of_nick(&p.nick) {
                if entry.addr != tx.from {
                    return Err(ChainError::invalid(format!(
                        "ник «{}» уже занят другим адресом (кто первый записал — того и имя)",
                        p.nick
                    )));
                }
            }
            if mp.iter().any(|t| {
                t.is_profile()
                    && t.from != tx.from
                    && t.profile.as_ref().map(|x| x.nick.as_str()) == Some(p.nick.as_str())
            }) {
                return Err(ChainError::invalid(format!(
                    "ник «{}» уже заявлен в mempool другим адресом",
                    p.nick
                )));
            }
        }
        let id = tx.id.clone();
        // v1.4.0 чат: вытащить публичный ключ отправителя ДО перемещения tx в
        // mempool — из конверта Message (проверен: хэш = from) или восстановить
        // из recoverable-подписи перевода. Один ECDSA-restore на tx — дешевле
        // отдельного индекса; fail-safe: не нашли — индекс досканирует цепь сам.
        let discovered: Option<(String, String)> = if is_msg {
            tx.data
                .as_deref()
                .and_then(|d| crate::tx::chat::parse_envelope(d).ok())
                .map(|(_, pk, _)| (tx.from.clone(), pk))
        } else {
            crate::crypto::recover_pubkey_hex(tx.payload().as_bytes(), &tx.signature)
                .ok()
                .filter(|pk| {
                    crate::crypto::address_from_pubkey_hex(pk)
                        .map(|a| a == tx.from)
                        .unwrap_or(false)
                })
                .map(|pk| (tx.from.clone(), pk))
        };
        mp.push(tx);
        drop(mp);
        drop(chain);
        if let Some((addr, pk)) = discovered {
            self.note_pubkey(&addr, &pk).await;
        }
        Ok(id)
    }

    /// Шаг Д: принять транзакцию от сети (gossip мемпула). Правила ТЕ ЖЕ,
    /// что у API-приёма (submit_tx): подпись, дубликаты по id и (from, nonce),
    /// средства с учётом очереди мемпула, окно nonce. Принятая транзакция
    /// пересылается дальше вызывающей стороной (p2p-обработчик).
    pub async fn accept_remote_tx(&self, tx: &Transaction) -> ChainResult<String> {
        self.submit_tx(tx.clone()).await
    }

    /// Шаг Д: выметать из мемпула переводы, чей (from, nonce) уже в прошлом
    /// состояния. Гонка двух узлов (разные tx с одним nonce поданы в разные
    /// мемпулы) закрывается ЧУЖИМ блоком — такие tx должны исчезнуть сразу
    /// и громко, а не молча выбрасываться при нашем скреплении.
    /// v1.5.10 (gov-комиссии): после вступления новых параметров здесь же
    /// выметаются транзакции ниже нового минимума — иначе они «съедали»
    /// слоты мемпула и отвергались каждым блоком.
    /// v1.5.11.1 (ломик заклинивших очередей см. evict_stale_mempool_txs).

    pub async fn evict_stale_mempool_txs(&self) {
        let (height, accounts, params, profiles) = {
            let c = self.chain.read().await;
            (
                c.height(),
                c.accounts().clone(),
                c.params_next_block(),
                c.profiles().clone(),
            )
        };
        let mut mp = self.mempool.lock().await;
        // v1.5.11.1: обнаружение заклинивших очередей (дыра по nonce) —
        // ДО retain: минимальный nonce очереди отправителя больше ожидаемого
        // состояния, и самая старая tx очереди старше JAM_EVICTION_MS.
        let now = crate::now_ms();
        let mut queues: std::collections::HashMap<String, (u64, u64)> = std::collections::HashMap::new();
        for t in mp.iter() {
            if t.is_gov() {
                continue;
            }
            let e = queues
                .entry(t.from.clone())
                .or_insert((u64::MAX, u64::MAX));
            e.0 = e.0.min(t.nonce);
            e.1 = e.1.min(t.timestamp);
        }
        let jam_ttl = std::env::var("KAVERY_JAM_TTL_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .map(|s| s.saturating_mul(1000))
            .unwrap_or(JAM_EVICTION_MS);
        let mut jammed: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
        for (from, (min_nonce, oldest)) in queues.iter() {
            let state_nonce = accounts.get(from).map(|a| a.nonce).unwrap_or(0);
            if *min_nonce > state_nonce && now >= oldest.saturating_add(jam_ttl) {
                jammed.insert(from.clone(), *min_nonce);
            }
        }
        for (from, state_nonce) in &jammed {
            let cnt = mp.iter().filter(|t| t.from == *from).count();
            crate::wprintln!(
                "[{}] очередь отправителя {from} заклинила: нет nonce {} (дыра), \
                 tx в очереди {}. Выметаю целиком (старше {} с) — \
                 повторите отправку хвоста начиная с nonce {}",
                self.name, state_nonce, cnt, jam_ttl / 1000, state_nonce
            );
        }
        // v1.5.11.2: раздельный учёт выбывших — «уже в цепи» (копии tx,
        // включённых ЧУЖИМ блоком: штатная чистка, не потеря) и по-настоящему
        // устаревших/неподходящих. Прежний общий счётчик выглядел как
        // «транзакции отбрасываются пачками» на каждом блоке.
        let mut evicted: Vec<(String, bool)> = Vec::new(); // (id, nonce < state)
        let keep = |t: &Transaction,
                    accounts: &crate::state::Accounts,
                    params: &crate::tx::GovParams,
                    profiles: &std::collections::BTreeMap<String, crate::chain::ProfileEntry>|
         -> bool {
            if t.is_gov() {
                // gov-параметры, чьё effective_height уже не достижимо
                // (нужно eff ≥ height+2), выметаются громко ниже
                return match t.gov_params() {
                    Some(p) => p.effective_height > height + 1,
                    None => true,
                };
            }
            // v1.5.11.1: tx заклинившей очереди — вон (ломик выше)
            if jammed.contains_key(t.from.as_str()) {
                return false;
            }
            let n = accounts.get(&t.from).map(|a| a.nonce).unwrap_or(0);
            if t.nonce < n {
                return false;
            }
            // v1.5.10: ниже минимума по НОВЫМ параметрам — вон
            let min_fee = if t.is_message() {
                t.data
                    .as_deref()
                    .and_then(|d| crate::tx::chat::parse_envelope_with(d, params.max_text_bytes).ok())
                    .map(|(_, _, tb)| params.message_fee(tb))
                    // конверт не разбирается — пусть решает проверка при скреплении
                    .unwrap_or(0)
            } else if t.is_profile() {
                // v1.5.11: ник уже забрали другим адресом (чужой блок опередил)
                // — вон; комиссия — плоский минимум профилей
                let p = t.profile.as_ref().expect("kind Profile без payload");
                if let Some(e) = profiles.get(&p.nick) {
                    if e.addr != t.from {
                        return false;
                    }
                }
                params.profile_min_fee()
            } else {
                params.transfer_min_fee(t.amount)
            };
            t.fee >= min_fee
        };
        mp.retain(|t| {
            let ok = keep(t, &accounts, &params, &profiles);
            if !ok {
                let n = accounts.get(&t.from).map(|a| a.nonce).unwrap_or(0);
                evicted.push((t.id.clone(), !t.is_gov() && t.nonce < n));
            }
            ok
        });
        if !evicted.is_empty() {
            drop(mp);
            // «уже в цепи» = копии tx, включённых чужим блоком (штатная
            // чистка), остальное — по-настоящему устаревшие/неподходящие
            let in_chain = {
                let c = self.chain.read().await;
                evicted.iter().filter(|(id, _)| c.has_tx(id)).count()
            };
            let stale = evicted.len() - in_chain;
            crate::status!(
                "[{}] mempool −{}: {} уже в цепи (чужой блок), {} устаревших/неподходящих",
                self.name,
                evicted.len(),
                in_chain,
                stale
            );
        }
    }

    /// Скрепить новый блок, если сейчас наш ход (PoA) и узел с ключом.
    /// Ход = индекс в круговой очереди валидаторов из ЦЕПИ; если валидатор
    /// своего хода офлайн, следующий валидатор скрепляет с ходом на 1 больше,
    /// но не раньше единого тайм-аута (SKIP_STEP_MS). Возвращает скреплённый
    /// блок (для анонса в P2P).
    pub async fn seal_block(&self) -> ChainResult<Block> {
        let kp = self.keypair.as_ref().ok_or_else(|| {
            ChainError::invalid("узел запущен без ключа валидатора, скреплять не может")
        })?;
        let mut chain = self.chain.write().await;
        // v1.3.25: повторная проверка ПОД замком. is_my_turn смотрел порог
        // «кто-то выше» ДО взятия write-лока; за это время poll-цикл мог
        // зафиксировать высоту пира больше нашей (или включить анти-форк-паузу).
        // Скреплять нельзя — сначала догоняем сеть, иначе наш блок уйдёт
        // в параллель чужой цепи. Ошибки «пиры впереди»/«пауза скрепления» —
        // нормальная работа каденса, auto_seal_loop их не логирует.
        if self.best_peer_height.load(Ordering::Relaxed) > chain.height() {
            return Err(ChainError::invalid("пиры впереди — сначала догоню сеть"));
        }
        if self.sealing_paused() {
            return Err(ChainError::invalid(
                "пауза скрепления: разбираю расхождение с пиром",
            ));
        }
        let height = chain.height() + 1;
        let me = kp.address();
        let validators = chain.validators().clone();
        let n = validators.len() as u64;
        let prev_turn = chain.tip_turn();
        // наш ближайший ход: первый t > prev_turn, чей proposer — мы
        let mut turn = None;
        for k in 1..=n {
            let t = prev_turn + k;
            if validators.list()[(t % n) as usize] == me {
                turn = Some(t);
                break;
            }
        }
        let turn = turn.ok_or_else(|| {
            ChainError::invalid(format!(
                "адрес {me} не входит в состав валидаторов из цепи ({} шт.)",
                n
            ))
        })?;
        let skip = turn - prev_turn - 1;
        // v1.5.14.5 (зеркало v1.5.11.10): идёт отсчёт окна пропуска чужого
        // хода — просим у пира свежие блоки немедленно (см. kick_poll).
        if skip > 0 {
            self.kick_poll();
        }
        // v1.5.11.1: запрет пропуска на genesis-высоте СНЯТ — он мёртвым
        // грузом блокировал старт сети при офлайн-валидаторе хода 1.
        // Безопасность: общий SKIP_STEP-таймаут, прогрев узла и лестница
        // приоритета (skip*400 мс) работают и на высоте 0; гонка высоты 1
        // само-лечится форк-паузой, как на любой другой высоте.
        // КАДЕНС (исправление v1.3): следующий блок — не раньше, чем через
        // эффективный интервал после ВРЕМЕНИ предыдущего блока. Раньше здесь
        // был только тайм-аут пропуска, без пропуска узел скреплял мгновенно
        // («как только очередь») — и два узла с рассинхронизированными тиками
        // штамповали блоки пачками с разницей в секунду.
        // Пропуск чужого хода — только после ЕДИНОГО тайм-аута SKIP_STEP_MS
        // (не умножается на число пропусков) И локального прогрева узла.
        let cadence = self.effective_seal_interval_ms();
        let min_gap = if skip == 0 {
            cadence
        } else {
            SKIP_STEP_MS.max(cadence)
        };
        let deadline = chain.tip_timestamp() + min_gap;
        let now = crate::now_ms();
        if now < deadline || (skip > 0 && self.uptime_ms() < SKIP_STEP_MS) {
            return Err(ChainError::invalid(format!(
                "скреплять блок {height} ещё рано: каденс истекает через {} мс",
                deadline.saturating_sub(now)
            )));
        }

        // v1.3.13 «уступка хода»: пропуская ЧУЖОЙ ход (skip>0), ждём его
        // владельца, если тот жив (свежая подпись в цепи или подписанный
        // heartbeat). Гонка лестницей приоритета (400 мс/ход) была короче
        // сетевой латентности: валидатор за VPN и два на сервере скрепляли
        // параллельно, и половина блоков проигравшего осиротела. Живой
        // владелец скрепит сам — подпись в цепи доказывает, что процесс жив.
        // ВАЖНО: здесь уже взят chain.write() — повторный лок внутри
        // turn_owner_is_alive умер бы навсегда, поэтому все данные цепи
        // (tip_turn, хвост блоков) собираем СЮДА до вызова.
        if skip > 0 {
            let tip_ts = chain.tip_timestamp();
            if now < tip_ts.saturating_add(YIELD_GRACE_MS) {
                // хвост 4 круга: последняя подпись каждого живого — тут
                let tail_len = (4 * n as usize).max(64);
                let blocks = chain.blocks()[chain.blocks().len().saturating_sub(tail_len)..].to_vec();
                for skipped in prev_turn + 1..turn {
                    if self.turn_owner_is_alive(&validators, skipped, prev_turn, &blocks).await {
                        return Err(ChainError::invalid(format!(
                            "уступаю ход {skipped}: его владелец жив, жду до истечения запаса"
                        )));
                    }
                }
            }
        }

        // Отфильтровать применимые транзакции на копии состояния.
        let candidates: Vec<Transaction> = {
            let mut mp = self.mempool.lock().await;
            let n0 = mp.len();
            let c: Vec<Transaction> = mp.drain(..).collect();
            if std::env::var("KAVERY_SEAL_DEBUG").is_ok() && n0 > 0 {
                crate::wprintln!(
                    "[{}] DBG seal: mempool {} -> candidates {}",
                    self.name, n0, c.len()
                );
            }
            c
        };
        // Шаг Д: gossip доставляет переводы в произвольном порядке —
        // применяем строго в nonce-порядке каждого отправителя (gov —
        // первыми, их в блоке максимум одна; nonce у gov нет).
        let mut candidates = candidates;
        candidates.sort_by(|a, b| match (a.is_gov(), b.is_gov()) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            (true, true) => std::cmp::Ordering::Equal,
            (false, false) => a.from.cmp(&b.from).then(a.nonce.cmp(&b.nonce)),
        });
        // v1.5.10: gov-параметры, чьё effective_height уже не достижимо
        // (нужно eff ≥ height+1 для валидации и ≥ height+2, чтобы не выметаться),
        // выбрасываются ГРОМКО — иначе такая gov навсегда застряла бы в мемпуле,
        // отвергаясь каждым блоком.
        let before_evict = candidates.len();
        candidates.retain(|tx| match tx.gov_params() {
            Some(p) => p.effective_height >= height + 1,
            None => true,
        });
        if candidates.len() != before_evict {
            crate::wprintln!(
                "[{}] gov-параметры не успели вступить до effective_height (блок {height}) — \
                 {} gov-транзакц. выброшено из mempool, нужно повторное голосование",
                self.name,
                before_evict - candidates.len()
            );
        }
        // v1.5.10: параметры, под которые скрепляется ЭТОТ блок (gov этого
        // блока ещё не активны — их effective_height в будущем)
        let block_params = chain.params_at(height);
        let mut accounts = chain.accounts().clone();
        let mut usable: Vec<Transaction> = Vec::new();
        let mut overflow: Vec<Transaction> = Vec::new();
        let mut invalid = 0usize;
        let mut gov_used = false;
        // Антиспам чата (v1.4.0): в блок попадает максимум N сообщений
        // от одного адреса (gov-параметры; то же правило проверяет
        // validate_block_full).
        let mut msg_count: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        // v1.5.11: заявки ников ЭТОГО блока (nick → адрес) — два претендента
        // на один ник не должны оба попасть в блок: validate_block_full
        // отверг бы блок целиком. Первый в порядке (from, nonce) получает ник.
        let mut nick_claims: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        // Ф1 плана TPS: подписи ВСЕЙ пачки кандидатов проверяем пакетно —
        // один заход в пул spawn_blocking с rayon-параллелизмом по ядрам
        // (результаты — в порядке candidates). Раньше каждая подпись
        // проверялась по одной прямо в async-контексте скрепления.
        let bp = block_params.clone();
        let (candidates, sig_ok): (Vec<Transaction>, Vec<bool>) = cpu_blocking(move || {
            // v1.5.11.1: малые пачки — последовательно, без rayon вовсе
            // (типичный блок: микросекунды); большие — в ВЫДЕЛЕННОМ пуле
            // консенсуса (см. consensus_pool): глобальный пул забивают zk.
            if candidates.len() <= 16 {
                let ok = candidates
                    .iter()
                    .map(|tx| tx.verify_with(&bp).is_ok())
                    .collect();
                (candidates, ok)
            } else {
                consensus_pool().install(|| {
                    use rayon::prelude::*;
                    let ok = candidates
                        .par_iter()
                        .map(|tx| tx.verify_with(&bp).is_ok())
                        .collect();
                    (candidates, ok)
                })
            }
        })
        .await?;
        for (i, tx) in candidates.into_iter().enumerate() {
            let sig_valid = sig_ok[i];
            let ok = if tx.is_gov() {
                // в блоке — максимум одна gov-транзакция (какая состав/параметры
                // вступят в силу)
                !gov_used
                    && sig_valid
                    && tx.gov_params().map(|p| p.effective_height > height).unwrap_or(true)
                    && tx.verify_gov_against(&validators).is_ok()
            } else {
                let under_msg_cap = if tx.is_message() {
                    let n = msg_count.entry(tx.from.clone()).or_insert(0);
                    *n += 1;
                    *n <= block_params.max_per_block_per_addr
                } else {
                    true
                };
                // v1.5.11: принадлежность ника против реестра цепи и заявок
                // этого блока (структура/комиссия уже проверены пакетно).
                let profile_ok = if tx.is_profile() {
                    let p = tx.profile.as_ref().expect("kind Profile без payload");
                    let free = chain
                        .profile_of_nick(&p.nick)
                        .map(|e| e.addr == tx.from)
                        .unwrap_or(true)
                        && nick_claims.get(&p.nick).map(|a| a == &tx.from).unwrap_or(true);
                    if free {
                        // владелец переносит ник — прежняя заявка снимается
                        nick_claims.retain(|_, a| a != &tx.from);
                        nick_claims.insert(p.nick.clone(), tx.from.clone());
                    }
                    free
                } else {
                    true
                };
                sig_valid && under_msg_cap && profile_ok && apply_tx(&mut accounts, &tx).is_ok()
            };
            if ok && usable.len() < MAX_BLOCK_TXS {
                if tx.is_gov() {
                    gov_used = true;
                }
                usable.push(tx);
            } else if ok {
                overflow.push(tx);
            } else if tx.is_gov() {
                // gov, которая не прошла против текущего состава (состав уже
                // сменился) — не теряем её, вернём в mempool на переподпись
                overflow.push(tx);
            } else {
                // Шаг Д: перевод, ждущий предшественника по nonce (его
                // предшественник ещё в мемпуле другого шага/не дошёл),
                // возвращается в mempool и дожидается своего хода; устаревшая
                // (nonce уже в прошлом) или неплатёжеспособная — выбрасывается
                let state_nonce = accounts.get(&tx.from).map(|a| a.nonce).unwrap_or(0);
                if tx.nonce > state_nonce {
                    overflow.push(tx);
                } else {
                    invalid += 1;
                }
            }
        }

        if std::env::var("KAVERY_SEAL_DEBUG").is_ok()
            && (invalid > 0 || !overflow.is_empty() || !usable.is_empty())
        {
            crate::wprintln!(
                "[{}] DBG seal: usable {} overflow {} invalid {}",
                self.name,
                usable.len(),
                overflow.len(),
                invalid
            );
        }
        // Шаг А zk-плана: корень состояния ПОСЛЕ блока — транзакции (gov
        // балансы не трогают), комиссии и НАГРАДА ЭМИССИИ proposer'у
        // (v1.3.24: график, детерминирован высотой). Ровно тот же
        // расчёт делает validate_block_full при проверке нашего блока, так
        // что расхождение здесь невозможно без бага — и тогда наш же
        // chain.append ниже отвергнет собственный блок (вернётся в mempool).
        let mut final_accs = chain.accounts().clone();
        let mut total_fee = 0u64;
        for tx in &usable {
            if !tx.is_gov() {
                crate::state::apply_tx(&mut final_accs, tx)
                    .expect("tx отфильтрованы по применимости выше");
                total_fee = total_fee.saturating_add(tx.fee);
            }
        }
        crate::state::credit_fees(&mut final_accs, &kp.address(), total_fee);
        let reward = crate::emission::reward_for_height(height);
        if reward > 0 {
            crate::state::credit_emission(&mut final_accs, &kp.address(), reward);
        }
        let state_root = crate::state::state_root(&final_accs);

        let block =
            Block::seal_turn_root(height, chain.tip_hash(), usable, kp, turn, Some(state_root));
        // Ф1 плана TPS: append перепроверяет подписи всех tx блока
        // (validate_block_full) — CPU-работа; guard записи chain нельзя
        // переместить в spawn_blocking ('static), поэтому block_in_place:
        // рантайм уводит другие задачи с воркера, пока идёт валидация.
        let own_append = {
            let b = block.clone();
            cpu_in_place(move || chain.append(b))
        };
        if let Err(e) = own_append {
            // блок не принят (например, у соседа часы убежали вперёд и tip
            // оказался «из будущего») — нельзя терять транзакции: вернём все
            let mut mp = self.mempool.lock().await;
            mp.extend(overflow);
            mp.extend(block.transactions);
            return Err(e);
        }
        // v1.3.11: наш блок стал вершиной — порог «кто-то выше» поднимаем
        // вместе с цепью, чтобы он не блокировал наши же следующие ходы
        self.note_own_height(height);

        self.log_validators_changed(validators.list()).await;
        if invalid > 0 {
            crate::status!(
                "[{}] блок {}: {} транзакций отброшено (средства/nonce изменились)",
                self.name, height, invalid
            );
        }
        // сверхлимитные вернуть в mempool
        if !overflow.is_empty() {
            let mut mp = self.mempool.lock().await;
            mp.extend(overflow);
        }
        self.persist_chain().await;
        // отдельный файл блока .kavery
        self.write_block_file(&block);
        // шаг Б: наш блок мог закрыть чекпоинтную высоту — досчитать и разослать
        self.sync_checkpoints_after_growth().await;
        Ok(block)
    }

    /// Если состав валидаторов изменился по сравнению с `before` — громко
    /// напечатать новый состав (голосование 2/3 принято и вшито в цепь).
    pub async fn log_validators_changed(&self, before: &[String]) {
        let c = self.chain.read().await;
        let now = c.validators().list();
        if now != before {
            crate::wprintln!(
                "[{}] ══ ГОЛОСОВАНИЕ 2/3 ПРИНЯТО: состав валидаторов изменён gov-транзакцией ══",
                self.name
            );
            crate::wprintln!(
                "[{}] валидаторы теперь ({} шт.): {}",
                self.name,
                now.len(),
                now.join(", ")
            );
            crate::wprintln!(
                "[{}] новый состав вступил в силу в цепи — перезапуски и --fresh не нужны",
                self.name
            );
        }
    }

    /// Роль этого узла в сети: валидатор / пир-реплика / наблюдатель.
    /// Проверка при запуске: адрес ключа ищется в наборе валидаторов цепочки.
    pub async fn role(&self) -> NodeRole {
        let Some(kp) = &self.keypair else {
            return NodeRole::Observer;
        };
        let chain = self.chain.read().await;
        let me = kp.address();
        if !chain.validators().contains(&me) {
            return NodeRole::Replica;
        }
        let index = chain
            .validators()
            .list()
            .iter()
            .position(|v| v == &me)
            .unwrap_or(0);
        NodeRole::Validator {
            index,
            total: chain.validators().len(),
        }
    }

    /// Зафиксировать анти-форк-паузу скрепления: poll-цикл P2P обнаружил
    /// расхождение с пиром (порция «не стыкуется», append отвергнут по
    /// prev_hash). Пауза продлевается при каждой новой неудаче и не может
    /// длиться дольше FORK_PAUSE_MAX_MS даже без явной отмены.
    pub fn pause_sealing_for_fork(&self) {
        let now = crate::now_ms();
        let cur = self.fork_pause_until_ms.load(Ordering::Relaxed);
        let until = now.max(cur).saturating_add(FORK_PAUSE_MAX_MS);
        self.fork_pause_until_ms.store(until, Ordering::Relaxed);
    }

    /// Форк resolved (ресинк сошёлся / догон прирос к чужой цепи) —
    /// скрепление можно вернуть.
    pub fn clear_fork_pause(&self) {
        self.fork_pause_until_ms.store(0, Ordering::Relaxed);
    }

    /// Идёт ли анти-форк-пауза (истёкшая пауза = нет паузы).
    pub fn sealing_paused(&self) -> bool {
        crate::now_ms() < self.fork_pause_until_ms.load(Ordering::Relaxed)
    }

    /// Наступил ли наш ход скреплять следующий блок. Ход обязан соблюдать
    /// КАДЕНС: не раньше эффективного интервала после предыдущего блока
    /// (интервал --seal-interval, но не меньше консенсусного MIN_BLOCK_GAP_MS).
    /// v1.5.14.5 (зеркало v1.5.11.10): разбудить poll-цикл P2P — немедленный
    /// внеплановый GetBlocks у пира. Вызывается из seal-цикла, пока узел ждёт
    /// чужой ход (skip>0): пропущенный блок приедет за один RTT, а не через
    /// 2-с тик опроса, который под нагрузкой опаздывал (форк 30220).
    /// Не чаще раза в секунду; permit у Notify коалесцирует лишние будильники.
    pub fn kick_poll(&self) {
        let now = crate::now_ms();
        let last = self.poll_kick_ms.load(Ordering::Relaxed);
        if now.saturating_sub(last) < 1000 {
            return;
        }
        self.poll_kick_ms.store(now, Ordering::Relaxed);
        self.poll_kick.notify_one();
    }

    /// Пропуск чужого хода — только после единого тайм-аута SKIP_STEP_MS
    /// и локального прогрева узла (если валидатор своего хода молчит).
    pub async fn is_my_turn(&self) -> bool {
        let Some(kp) = &self.keypair else {
            return false;
        };
        let chain = self.chain.read().await;
        let validators = chain.validators();
        let n = validators.len() as u64;
        if n == 0 {
            return false;
        }
        // v1.3.11: известен пир ВЫШЕ нашей цепи — скреплять нельзя. Сначала
        // надо досмотреть его блоки (poll-цикл P2P принесёт их за ≤2 с);
        // иначе узел за NAT насертит блок в параллель чужому (форк), и
        // награды достанутся цепи, которая в итоге победит, — не нам.
        if self.best_peer_height.load(Ordering::Relaxed) > chain.height() {
            return false;
        }
        // Анти-форк: poll-цикл разбирает расхождение с пиром — наш блок
        // сейчас уйдёт в параллель чужой цепи и углубит форк. Ждём
        // ресинка/догона (пауза самоснимается по таймауту FORK_PAUSE_MAX_MS).
        if self.sealing_paused() {
            return false;
        }
        let me = kp.address();
        let prev_turn = chain.tip_turn();
        let cadence = self.effective_seal_interval_ms();
        for k in 1..=n {
            let t = prev_turn + k;
            if validators.list()[(t % n) as usize] == me {
                let skip = k - 1;
                // v1.5.14.5 (зеркало v1.5.11.10): собираюсь пропустить ЧУЖОЙ
                // ход — прежде чем ждать его владельца до конца окна, активно
                // спрошу у пира свежие блоки (внеплановый GetBlocks). Раньше
                // узел пассивно ждал 2-с тика опроса: под нагрузкой тик
                // опаздывал, чужой блок не приходил вовремя — и валидаторы
                // скрепляли одну высоту в параллель (форк 30220, лоадтест).
                self.kick_poll();
                // v1.5.11.1: на genesis-высоте пропуск разрешён на ОБЩИХ
                // основаниях (SKIP_STEP + прогрев + приоритет лестницей).
                // Раньше пропуск был запрещён вовсе — и если валидатор хода 1
                // (list[1] после канонизации состава) на старте сети лежал,
                // цепь не могла начаться НИКОГДА: блок 1 не скреплял никто.
                // Гонка двух скреплений на высоте 1 исключается лестницей
                // приоритета (skip*400 мс) и само-лечится форк-паузой.
                // v1.3.13 «уступка хода»: пропуская ЧУЖОЙ ход, сначала ждём
                // его владельца, если тот жив (свежая подпись в цепи или
                // heartbeat). Пока запас YIELD_GRACE_MS не истёк — не ours.
                // Данные цепи собираем заранее (read-лок уже взят, но
                // единообразие с seal_block и дешёвый клон хвоста проще).
                if skip > 0 {
                    let tip_ts = chain.tip_timestamp();
                    if crate::now_ms() < tip_ts.saturating_add(YIELD_GRACE_MS) {
                        // хвост 4 круга: последняя подпись каждого живого — тут
                        let tail_len = (4 * n as usize).max(64);
                        let blocks =
                            chain.blocks()[chain.blocks().len().saturating_sub(tail_len)..].to_vec();
                        for skipped in prev_turn + 1..t {
                            if self
                                .turn_owner_is_alive(validators, skipped, prev_turn, &blocks)
                                .await
                            {
                                return false;
                            }
                        }
                    }
                }
                let min_gap = if skip == 0 {
                    cadence
                } else {
                    // Единый тайм-аут + «приоритет очереди»: чем ближе наш ход
                    // к вершине (меньше пропусков), тем раньше попытка. Без
                    // этого узел, скрепивший предыдущий блок, выигрывал бы ВСЕ
                    // гонки пропусков — его тик ровно совпадает с дедлайном
                    // (это он поставил время вершины) — и один валидатор
                    // монополизировал скрепление, хотя соседи тоже онлайн.
                    SKIP_STEP_MS.max(cadence) + skip * SKIP_PRIORITY_STEP_MS
                };
                return crate::now_ms() >= chain.tip_timestamp() + min_gap
                    && (skip == 0 || self.uptime_ms() >= SKIP_STEP_MS);
            }
        }
        false
    }

    /// v1.3.13: жив ли владелец хода `turn` (валидатор, чья очередь скреплять).
    /// «Жив» = свежая подпись в цепи (его последний ход не пропущен: см.
    /// turn_is_fresh) ИЛИ подписанный heartbeat не старше HEARTBEAT_WINDOW_MS.
    /// Мёртвым по цепи считается валидатор, чей ход уже прошёл впустую.
    /// Часы не участвуют: подпись и ping — факты, слова узла — нет.
    ///
    /// БЕЗ локов цепи: tip_turn и хвост блоков передаются вызвавшим
    /// (seal_block держит write-лок и повторный read умер бы навсегда).
    async fn turn_owner_is_alive(
        &self,
        validators: &ValidatorSet,
        turn: u64,
        tip_turn: u64,
        tail: &[Block],
    ) -> bool {
        let n = validators.len() as u64;
        if n == 0 {
            return false;
        }
        let owner = &validators.list()[(turn % n) as usize];
        // наш собственный ключ — мы и есть владелец (skip==0 сюда не попадает,
        // но защита от рассинхрона дёшева)
        if *owner == self.address() {
            return true;
        }
        // 1) ЦЕПЬ: последний блок владельца в хвосте — ход не пропущен?
        let mut owner_turn: Option<u64> = None;
        for b in tail.iter().rev() {
            if b.header.height == 0 {
                continue; // genesis без подписи — не доказательство живости
            }
            if &b.header.proposer == owner {
                owner_turn = Some(b.turn_of());
                break;
            }
        }
        if owner_turn
            .map(|t| turn_is_fresh(tip_turn, t, n))
            .unwrap_or(false)
        {
            return true;
        }
        // 2) цепь о нём молчит — решает подписанный ping
        self.heartbeat_age_ms(owner)
            .await
            .map(|a| a <= HEARTBEAT_WINDOW_MS)
            .unwrap_or(false)
    }

    /// Добавить адрес пира (без дубликатов, с потолком).
    pub async fn add_peer(&self, addr: String) -> bool {
        let mut peers = self.peers.lock().await;
        if peers.iter().any(|p| p == &addr) || peers.len() >= MAX_PEERS {
            return false;
        }
        peers.push(addr);
        true
    }

    /// v1.3.11: зафиксировать высоту пира, замеченную в P2P-сессии. Выше
    /// нашей цепи — скрепление блокируется до досмотра его блоков.
    pub fn note_peer_height(&self, height: u64) {
        let mut cur = self.best_peer_height.load(Ordering::Relaxed);
        while height > cur {
            match self.best_peer_height.compare_exchange(
                cur,
                height,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    /// v1.5.9.1: зафиксировать высоту пира ПО АДРЕСУ (P2P-сессия знает, с кем
    /// говорит). Карантинный пир порог не поднимает и в карту не попадает.
    pub fn note_peer_height_from(&self, addr: &str, height: u64) {
        if self.is_sync_quarantined(addr) {
            return;
        }
        let mut heights = self.peer_heights.lock().unwrap();
        let slot = heights.entry(addr.to_string()).or_insert(0);
        if height > *slot {
            *slot = height;
        }
        drop(heights);
        self.note_peer_height(height);
    }

    /// v1.5.9.1: пересчитать порог «кто-то выше» = max(своя высота, высоты
    /// ЖИВЫХ пиров). Пир ушёл из сети — его высота перестаёт блокировать
    /// скрепление (раньше порог был монотонным и застревал навсегда).
    pub async fn recompute_peer_height_threshold(&self) {
        let live = {
            let heights = self.peer_heights.lock().unwrap();
            heights.values().copied().max().unwrap_or(0)
        };
        let my = self.chain.read().await.height();
        self.best_peer_height
            .store(live.max(my), Ordering::Relaxed);
    }

    /// v1.5.9.1: P2P-сессия с пиром закрылась (dial/listen, любой исход) —
    /// его высота уходит из порога скрепления.
    pub async fn peer_session_closed(&self, addr: &str) {
        let had = self.peer_heights.lock().unwrap().remove(addr).is_some();
        if had {
            self.recompute_peer_height_threshold().await;
        }
    }

    /// v1.5.9.1: отстранить пир от СИНКА на SYNC_QUARANTINE_MS. Полный ресинк
    /// у него уже не помог — его история не стыкуется с нашей (порции не от
    /// genesis и не от нашей вершины). Порог скрепления пересчитываем без
    /// него: чужая высота больше не запрещает нам скреплять. Gossip
    /// транзакций и heartbeat работают как раньше.
    pub async fn quarantine_peer(&self, addr: &str, reason: &str) {
        let until = crate::now_ms().saturating_add(SYNC_QUARANTINE_MS);
        let fresh = {
            let mut q = self.sync_quarantine.lock().unwrap();
            match q.get(addr) {
                Some(&prev) if prev > crate::now_ms() => false, // уже в карантине
                _ => {
                    q.insert(addr.to_string(), until);
                    true
                }
            }
        };
        self.peer_heights.lock().unwrap().remove(addr);
        if fresh {
            self.recompute_peer_height_threshold().await;
            crate::status!(
                "[{}] пир {addr} отстранён от синка на {} мин: {reason}",
                self.name,
                SYNC_QUARANTINE_MS / 60_000
            );
        }
    }

    /// v1.5.9.1: под карантином ли пир (срок истёк — карантин снимается).
    pub fn is_sync_quarantined(&self, addr: &str) -> bool {
        let now = crate::now_ms();
        let mut q = self.sync_quarantine.lock().unwrap();
        match q.get(addr) {
            Some(&until) if until > now => true,
            Some(_) => {
                q.remove(addr);
                false
            }
            None => false,
        }
    }

    /// v1.3.11: наша цепь выросла (свой блок или принятый от сети) — опускать
    /// порог не нужно: монотонная высота по-прежнему отражает «кто-то выше»,
    /// если мы уже догнали, seal разрешён (сравнение строгое >).
    pub fn note_own_height(&self, height: u64) {
        // достаточно max-обновления: ставим нашу высоту, чтобы пиров, что
        // ниже, «не догонять» — они не блокируют seal
        let mut cur = self.best_peer_height.load(Ordering::Relaxed);
        while height > cur {
            match self.best_peer_height.compare_exchange(
                cur,
                height,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Снимок списка пиров.
    pub async fn peers_snapshot(&self) -> Vec<String> {
        self.peers.lock().await.clone()
    }

    /// Снимок цепочки (для REST и P2P-синка).
    pub async fn blocks_snapshot(&self) -> Vec<Block> {
        self.chain.read().await.blocks().to_vec()
    }

    /// Объявить блок пирам (gossip: каждый валидный приём снова анонсируется).
    pub async fn announce_block(self: &Arc<Self>, block: &Block) {
        p2p::announce_block(self, block).await;
    }
}

/// Загрузить сохранённую цепочку. Причины отказа возвращаются текстом —
/// их показывает стартовый лог узла.
/// Путь журнала цепи (Ф2): `<файл цепи>.json.journal` — дозаписанные блоки.
pub fn chain_journal_path(path: &std::path::Path) -> std::path::PathBuf {
    path.with_extension("json.journal")
}

/// Загрузить цепочку с диска: полный снапшот + дозаписанные блоки журнала
/// (Ф2 плана TPS). Журнал replay'ится ПОЛНОЙ валидацией (chain.append:
/// PoA, каденс, подписи, state_root) поверх снапшота — блок, который не
/// стыкуется (чужой форк, дыра), обрывает replay; оборванная последняя
/// строка (краш посреди дозаписи) и всё после сбойной строки обрезаются
/// от журнала, чтобы при следующем сохранении не писать мусор. Узел после
/// старта добирает недостающее от пиров — как и раньше.
pub fn load_saved_chain(path: &std::path::Path, expected_genesis: &str) -> Result<Blockchain, String> {
    let data = std::fs::read(path).map_err(|_| "нет файла сохранения — начинаю с genesis".to_string())?;
    let mut chain: Blockchain = serde_json::from_slice(&data)
        .map_err(|e| format!("файл сохранения повреждён ({e}) — начинаю с genesis"))?;
    if chain.genesis_hash() != expected_genesis {
        return Err(format!(
            "конфигурация сети изменилась: в файле genesis {}, по текущим флагам {} — \
             старая цепь несовместима (переименована в .bak)",
            &chain.genesis_hash()[..16.min(chain.genesis_hash().len())],
            &expected_genesis[..16.min(expected_genesis.len())]
        ));
    }
    // v1.3.24/v1.4.0: совместимость правил. Правила БАЛАНСОВ не менялись
    // с ≤1.3.22 (v1.3.24 вернул награды как были), вид Message аддитивен:
    // - цепи ≤1.3.22 (маркер пуст) продолжаются БЕЗ сброса;
    // - цепи 1.3.24/1.3.25 ("kavery-v3-poa-emission") продолжаются БЕЗ сброса,
    //   маркер поднимается до текущего (см. upgrade_protocol);
    // - цепи 1.3.23 (маркер "kavery-v2-fixed-supply", награды удалены)
    //   продолжить НЕЛЬЗЯ: их блоки не содержали наград, реплей состояния
    //   на новых правилах не сойдётся (state_root журнала отвергнет блоки).
    //   Честный отказ → main.rs уведёт цепь в .bak и начнёт свежую.
    // Отдельно: если в журнале цепи ≤1.3.22 есть самопереводы (баг сгорания
    // суммы исправлен в 1.3.23), реплей тоже честно не сойдётся — отказ.
    // ВАЖНО: узлы сети должны быть обновлены до 1.4.0 ЗА ОДИН ЗАХОД (сначала
    // сервер): старый узел не распарсит блок с сообщением (неизвестный вид
    // транзакции) и отвергнет его — сеть распадётся на два консенсуса.
    match chain.protocol() {
        "" => {} // ≤1.3.22: правила идентичны, продолжаем без сброса
        p if p == crate::PROTOCOL => {} // v1.4.0
        "kavery-v3-poa-emission" => {
            // 1.3.24/1.3.25: продолжаем без сброса, маркер поднимаем
            chain.upgrade_protocol();
            crate::wprintln!(
                "[persist] маркер цепи поднят до {} — теперь в ней может быть чат; \
                 узлы 1.3.25 и старше этот файл больше не загрузят",
                crate::PROTOCOL
            );
        }
        other => {
            return Err(format!(
                "цепь создана промежуточной версией 1.3.23 (маркер «{}») — \
                 в ней награды за блок удалены, и продолжить её на правилах \
                 с эмиссией невозможно: реплей состояния не сойдётся. Цепь будет \
                 переименована в .bak и начнётся новая (балансы genesis задаются \
                 заново флагом --alloc). Обновите exe на ВСЕХ узлах сети разом",
                other
            ));
        }
    }
    // ── Ф2: replay журнала поверх снапшота ──
    let journal = chain_journal_path(path);
    if journal.exists() {
        let text = std::fs::read_to_string(&journal).unwrap_or_default();
        let mut good_offset = 0usize;
        let mut replayed = 0usize;
        let mut stopped = false;
        for line in text.split('\n') {
            if line.is_empty() {
                // хвостовой \n после последней хорошей строки — это не сбой
                if good_offset + 1 == text.len() {
                    good_offset += 1;
                }
                break;
            }
            let line_len = line.len() + 1;
            let parsed = serde_json::from_str::<Block>(line)
                .map_err(|e| format!("строка журнала не читается: {e}"));
            match parsed.and_then(|b| chain.append(b).map_err(|e| e.to_string())) {
                Ok(()) => {
                    replayed += 1;
                    good_offset += line_len;
                }
                Err(e) => {
                    // чужой форк/дыра/мусор: остальной хвост журнала не годится
                    crate::wprintln!(
                        "[persist] журнал цепи: replay остановлен после {replayed} блок(ов): {e}"
                    );
                    stopped = true;
                    break;
                }
            }
        }
        if good_offset < text.len() || stopped {
            // обрезать сбойный хвост (в т.ч. оборванную последнюю строку)
            let _ = std::fs::write(&journal, &text.as_bytes()[..good_offset.min(text.len())]);
        }
        if replayed > 0 {
            crate::wprintln!(
                "[persist] журнал цепи: дозагружено {} блок(ов) поверх снапшота (высота {})",
                replayed,
                chain.height()
            );
        }
    }
    Ok(chain)
}

/// Фоновый цикл автоскрепления: раз в секунду проверяет очередь и КАДЕНС;
/// скрепляет, когда наш ход и прошло не меньше `interval_secs` с прошлого
/// блока, затем анонсирует. `interval_secs == 0` отключает цикл.
/// Раньше тик цикла и был интервалом (8 с) — два узла с рассинхронизированными
/// тиками давали «пачки» блоков с разницей в секунду (баг v1.2).
pub async fn auto_seal_loop(node: Arc<Node>, interval_secs: u64) {
    if interval_secs == 0 || node.keypair.is_none() {
        return;
    }
    node.set_seal_interval(interval_secs);
    // каденс определяется ВРЕМЕНЕМ блоков, поэтому опрос частый и дешёвый:
    // тик 250 мс — в 4 раза чаще шага приоритета SKIP_PRIORITY_STEP_MS,
    // чтобы порядок попыток валидаторов был детерминированным (тик 1 с
    // выравнивал фазу с дедлайном пропуска и отдавал все ходы одному узлу)
    let mut ticker = tokio::time::interval(std::time::Duration::from_millis(250));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // первый тик срабатывает мгновенно; подождём, пока узел поднимет
    // слушатели и пиры успеют подключиться
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    loop {
        ticker.tick().await;
        if !node.is_my_turn().await {
            if std::env::var("KAVERY_SEAL_DEBUG").is_ok() {
                crate::wprintln!(
                    "[{}] DBG tick: не мой ход (best_peer={}, paused={})",
                    node.name,
                    node.best_peer_height.load(std::sync::atomic::Ordering::Relaxed),
                    node.sealing_paused()
                );
            }
            continue;
        }
        if std::env::var("KAVERY_SEAL_DEBUG").is_ok() {
            crate::wprintln!("[{}] DBG tick: МОЙ ХОД — скрепляю", node.name);
        }
        match node.seal_block().await {
            Ok(block) => {
                crate::status!(
                    "[{}] скреплён блок {} ({} tx, hash {})",
                    node.name,
                    block.header.height,
                    block.transactions.len(),
                    &block.hash[..16.min(block.hash.len())]
                );
                node.announce_block(&block).await;
                // шаг Г: наш блок мог закрыть чекпоинтную высоту с zk-готовностью
                node.spawn_epoch_zk_builds().await;
            }
            Err(e) => {
                // «ещё рано», «не очередь» и «уступаю ход» — нормальная работа
                // каденса, гонки с соседним блоком из сети и уступки живого
                // чужого хода: не засоряем консоль. v1.3.25: сюда же — «пиры
                // впереди» (сначала догоняем сеть) и «пауза скрепления»
                // (разбор расхождения с пиром): обе ситуации штатные.
                let msg = e.to_string();
                if std::env::var("KAVERY_SEAL_DEBUG").is_ok()
                    || (!msg.contains("не очередь")
                        && !msg.contains("ещё рано")
                        && !msg.contains("уступаю ход")
                        && !msg.contains("пиры впереди")
                        && !msg.contains("пауза скрепления"))
                {
                    crate::wprintln!("[{}] ошибка скрепления: {e}", node.name);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KeyPair;

    /// Окно живости по ходам цепи: валидатор обязан скрепить каждый свой ход
    /// (ход приходит раз в n); если с его последнего блока прошло ≥ n ходов —
    /// его ход прошёл впустую → «не в сети».
    #[test]
    fn turn_freshness_window() {
        let n = 10u64;
        // последний блок валидатора на ходу 5, вершина на ходу 9 — его следующий
        // ход (15) ещё не наступил → жив
        assert!(turn_is_fresh(9, 5, n));
        // вершина ровно на его ходе 15 и блок НЕ его (иначе last_turn был бы 15) → умер
        assert!(!turn_is_fresh(15, 5, n));
        // вершина ушла дальше → тем более умер
        assert!(!turn_is_fresh(17, 5, n));
        // вершина ДО его последнего хода (синк от другого пира) — не «мёртв»
        assert!(turn_is_fresh(4, 5, n));
        // тривиальные случаи
        assert!(turn_is_fresh(0, 0, 1));
        assert!(!turn_is_fresh(1, 0, 1));
        assert!(!turn_is_fresh(0, 0, 0)); // пустой состав — ничего не «живо»
    }

    /// Анти-форк-пауза: poll-цикл запрещает скрепление при расхождении с
    /// пиром; ресинк/догон снимают запрет; пауза без явной отмены истекает
    /// по таймауту сама (узел не может навсегда потерять скрепление из-за
    /// умершей poll-сессии).
    #[test]
    fn fork_pause_gates_and_expires() {
        let ks = vec![dev_key(&"1".repeat(64))];
        let mut alloc = std::collections::BTreeMap::new();
        alloc.insert(ks[0].address(), TEST_NODE_ALLOC);
        let vs = crate::poa::ValidatorSet::new(vec![ks[0].address()]);
        let chain = Blockchain::new(vs, &alloc).unwrap();
        let node = Node::new("t".into(), chain, Some(ks[0].clone()), "127.0.0.1:0".into());

        assert!(!node.sealing_paused());
        node.pause_sealing_for_fork();
        assert!(node.sealing_paused());
        // повторное обнаружение форка продлевает паузу, а не снимает
        node.pause_sealing_for_fork();
        assert!(node.sealing_paused());
        // ресинк сошёлся — запрет снят
        node.clear_fork_pause();
        assert!(!node.sealing_paused());
        // пауза, не снятая явно (умерла poll-сессия), истекает сама
        node.fork_pause_until_ms.store(
            crate::now_ms().saturating_sub(1),
            std::sync::atomic::Ordering::Relaxed,
        );
        assert!(!node.sealing_paused());
    }

    /// Статусы «в сети/не в сети» после нескольких скреплённых блоков:
    /// скрепивший свой ход валидатор жив, а валидатор, чей ход ушел впустую,
    /// мёртв (всё доказывается одной цепью, без часов и сети).
    /// Genesis занимает ход 0 (validators[0] — его proposer), поэтому ПЕРВЫЙ
    /// настоящий блок скрепляет validators[1]. ValidatorSet хранит адреса
    /// ОТСОРТИРОВАННЫМИ — ключи в тесте выстраиваем по фактическому порядку.
    #[tokio::test]
    async fn validator_statuses_turn_based() {
        let mut ks = vec![
            dev_key(&"1".repeat(64)),
            dev_key(&"2".repeat(64)),
            dev_key(&"3".repeat(64)),
        ];
        ks.sort_by(|a, b| a.address().cmp(&b.address()));
        let addrs: Vec<String> = ks.iter().map(|k| k.address()).collect();
        let vs = crate::poa::ValidatorSet::new(addrs.clone());
        let mut alloc = std::collections::BTreeMap::new();
        for a in &addrs {
            alloc.insert(a.clone(), TEST_NODE_ALLOC);
        }
        let chain = Blockchain::new(vs, &alloc).unwrap();
        // узел с ключом validators[1] — он скрепляет первый настоящий блок
        let node = Arc::new(Node::new("t".into(), chain, Some(ks[1].clone()), "127.0.0.1:0".into()));
        assert_eq!(node.address(), addrs[1]);

        // ход 1 (высота 1) — первый блок после genesis
        let b1 = node.seal_block().await.expect("validators[1] скрепляет первый блок");
        assert_eq!(b1.turn_of(), 1);

        // validators[2] получает ту же цепь и скрепляет ход 2 (высота 2).
        // Каденс: после предыдущего блока должно пройти MIN_BLOCK_GAP_MS.
        // v1.3.13: каденс 8 с от вершины №1 — спим с запасом (это цепь
        // двух блоков, владелец хода 2 — validators[2], пропусков нет).
        tokio::time::sleep(std::time::Duration::from_millis(
            crate::block::MIN_BLOCK_GAP_MS + 100,
        ))
        .await;
        let chain2 = {
            let c = node.chain.read().await;
            serde_json::from_str::<Blockchain>(&serde_json::to_string(&*c).unwrap()).unwrap()
        };
        let node2 = Arc::new(Node::new("t2".into(), chain2, Some(ks[2].clone()), "127.0.0.1:0".into()));
        let b2 = node2.seal_block().await.expect("validators[2] скрепляет высоту 2");
        assert_eq!(b2.turn_of(), 2);
        // возвращаем блок validators[2] в цепь узла (в реальной сети это делает P2P-синк)
        *node.chain.write().await = node2.chain.read().await.clone();

        // tip_turn = 2: ход validators[0] (ход 3) ещё не наступил.
        // ks[1] — сам узел; ks[2] — жив по свежей подписи в цепи;
        // ks[0] ещё не ходил и не отвечает на связь → без доказательств не «в сети»
        let st = node.validator_statuses().await;
        assert_eq!(st.len(), 3);
        assert!(st[1].online && st[1].source == "сам узел");
        assert_eq!(st[1].last_block, Some(1));
        assert!(st[2].online && st[2].source == "блок");
        assert_eq!(st[2].last_block, Some(2));
        assert!(!st[0].online, "без доказательств валидатор не считается в сети");
        assert_eq!(st[0].last_block, None);

        // ход validators[0] уходит впустую (узел молчит): после SKIP_STEP_MS
        // ход 3 пропускается. v1.3.13 «уступка хода»: сначала узел ждёт
        // живого владельца (ks[2] жив по цепи — но ход 3 принадлежит ks[0],
        // тот мёртв и по цепи, и по эфиру → уступать некому), а после
        // YIELD_GRACE_MS от вершины страхующий узел скрепляет ход 4.
        tokio::time::sleep(std::time::Duration::from_millis(SKIP_STEP_MS + 200)).await;
        let b3 = node.seal_block().await;
        let b3 = match b3 {
            Ok(b) => b,
            Err(e) if e.to_string().contains("уступаю ход") => {
                // живой ks[2] ещё в окне уступки — досматриваем до истечения
                // YIELD_GRACE_MS: страховка обязана открыть скрепление
                tokio::time::sleep(std::time::Duration::from_millis(
                    crate::block::YIELD_GRACE_MS,
                ))
                .await;
                node.seal_block().await.expect("запас YIELD_GRACE_MS истёк — страховка скрепляет")
            }
            Err(e) => panic!("неожиданная ошибка скрепления: {e}"),
        };
        assert_eq!(b3.turn_of(), 4);
        let st = node.validator_statuses().await;
        // у ks[2] последний ход 2, следующий (5) ещё не прошёл → жив
        assert!(st[2].online);
        // у ks[0] блока нет вовсе, а его ход 3 уже ушёл впустую → не в сети
        assert!(!st[0].online);
        assert_eq!(st[0].last_block, None);
        assert_eq!(st[1].last_block, Some(3));
    }

    /// Подписанный heartbeat делает валидатора «в сети», даже пока цепь о нём
    /// молчит (ход ещё не наступил); самозванец без ключа — нет.
    #[tokio::test]
    async fn validator_statuses_heartbeat() {
        let k1 = dev_key(&"1".repeat(64));
        let k2 = dev_key(&"2".repeat(64));
        let addrs = vec![k1.address(), k2.address()];
        let vs = crate::poa::ValidatorSet::new(addrs);
        let chain = Blockchain::new(vs, &std::collections::BTreeMap::new()).unwrap();
        let node = Arc::new(Node::new("t".into(), chain, Some(k1.clone()), "127.0.0.1:0".into()));

        // подпись самозванца НЕ восстанавливается в адрес k2 → живость не засчитана
        let impostor = KeyPair::random();
        let ts = crate::now_ms();
        let bad_sig = impostor.sign(p2p::heartbeat_payload(&k2.address(), ts).as_bytes());
        let ok = crate::crypto::recover_address(
            p2p::heartbeat_payload(&k2.address(), ts).as_bytes(),
            &bad_sig,
        )
        .map(|a| a == k2.address())
        .unwrap_or(false);
        assert!(!ok, "подпись самозванца не должна восстанавливаться в адрес k2");

        // правильная подпись + touch после проверки → k2 «в сети» (source = ping)
        let good_sig = k2.sign(p2p::heartbeat_payload(&k2.address(), ts).as_bytes());
        assert_eq!(
            crate::crypto::recover_address(
                p2p::heartbeat_payload(&k2.address(), ts).as_bytes(),
                &good_sig,
            )
            .unwrap(),
            k2.address()
        );
        node.touch_heartbeat(k2.address(), "127.0.0.1:9001".into()).await;
        let st = node.validator_statuses().await;
        assert_eq!(st.len(), 2);
        let k2st = st.iter().find(|s| s.addr == k2.address()).unwrap();
        assert!(k2st.online && k2st.source == "ping");
        assert_eq!(k2st.last_block, None);
        assert!(k2st.last_heartbeat_ms.is_some());
    }

    // ── v1.5.9.1: карантин пира от синка и возобновляемый порог скрепления ──

    /// Пир, показавший большую высоту и отключившийся, не должен вечно
    /// запрещать скрепление (раньше порог был «липким»: узел на 52-й высоте,
    /// увидевший высоту 341, переставал скреплять до рестарта).
    #[tokio::test]
    async fn stale_peer_height_no_longer_blocks_sealing() {
        let node = test_node();
        node.note_peer_height_from("10.0.0.9:7001", 341);
        assert_eq!(node.best_peer_height.load(Ordering::Relaxed), 341);
        // сессия закрылась — высота пира уходит из порога
        node.peer_session_closed("10.0.0.9:7001").await;
        assert_eq!(
            node.best_peer_height.load(Ordering::Relaxed),
            node.chain.read().await.height()
        );
    }

    /// Карантин: карантинный пир не поднимает порог и карту высот, срок
    /// истекает сам, после снятия высота снова учитывается.
    #[tokio::test]
    async fn sync_quarantine_gates_height_and_threshold() {
        let node = test_node();
        assert!(!node.is_sync_quarantined("10.0.0.9:7001"));
        node.note_peer_height_from("10.0.0.9:7001", 341);
        node.quarantine_peer("10.0.0.9:7001", "тест").await;
        assert!(node.is_sync_quarantined("10.0.0.9:7001"));
        // карантинный пир не поднимает порог
        node.note_peer_height_from("10.0.0.9:7001", 500);
        assert_eq!(node.best_peer_height.load(Ordering::Relaxed), 0);
        assert!(node
            .peer_heights
            .lock()
            .unwrap()
            .get("10.0.0.9:7001")
            .is_none());
        // протухший карантин снимается
        *node
            .sync_quarantine
            .lock()
            .unwrap()
            .get_mut("10.0.0.9:7001")
            .unwrap() = crate::now_ms().saturating_sub(1);
        assert!(!node.is_sync_quarantined("10.0.0.9:7001"));
        // после снятия высота снова считается
        node.note_peer_height_from("10.0.0.9:7001", 500);
        assert_eq!(node.best_peer_height.load(Ordering::Relaxed), 500);
    }

    /// Здоровый лидер возвращает порог скрепления после сброса карантином:
    /// «телефон» с чужой высотой 341 больше не глушит узел, пока жив пир 120.
    #[tokio::test]
    async fn healthy_peer_restores_threshold_after_quarantine_reset() {
        let node = test_node();
        node.note_peer_height_from("10.0.0.9:7001", 341);
        node.quarantine_peer("10.0.0.9:7001", "тест").await;
        assert_eq!(node.best_peer_height.load(Ordering::Relaxed), 0);
        node.note_peer_height_from("10.0.0.2:7001", 120);
        assert_eq!(node.best_peer_height.load(Ordering::Relaxed), 120);
    }

    /// v1.5.11.1: заклинившая очередь (дыра по nonce: mempool держит nonces
    /// 5..6 при ожидаемом 0) выметается ломиком после TTL — иначе «ждущие
    /// предшественника» висят в mempool бесконечно. Свежая очередь (моложе
    /// TTL) НЕ трогается: gossip ещё может донести предшественника.
    #[tokio::test]
    async fn jammed_queue_evicted_after_ttl() {
        let node = test_node();
        let kp = KeyPair::random();
        let recv = KeyPair::random();
        let mk = |nonce: u64, ts: u64| {
            let mut t = Transaction::new(kp.address(), recv.address(), 1000, 5000, nonce);
            t.timestamp = ts;
            t.sign_with(&kp);
            t
        };
        let old = crate::now_ms().saturating_sub(crate::node::JAM_EVICTION_MS + 60_000);
        // заклинившая СТАРАЯ очередь: nonces 5,6 при ожидаемом 0
        node.mempool.lock().await.push(mk(5, old));
        node.mempool.lock().await.push(mk(6, old));
        node.evict_stale_mempool_txs().await;
        assert_eq!(
            node.mempool.lock().await.len(),
            0,
            "заклинившая старая очередь обязана выметаться"
        );
        // свежая очередь с той же дырой живёт: gossip донесёт предшественника
        let now = crate::now_ms();
        node.mempool.lock().await.push(mk(5, now));
        node.mempool.lock().await.push(mk(6, now));
        node.evict_stale_mempool_txs().await;
        assert_eq!(
            node.mempool.lock().await.len(),
            2,
            "свежая очередь с дырой не выметается — ждём предшественника"
        );
    }

    fn dev_key(hex: &str) -> KeyPair {
        KeyPair::from_hex(hex).unwrap()
    }

    /// Явный стартовый баланс тестовых узлов: дефолт genesis = 0 (честный старт),
    /// поэтому тестовые цепочки финансируются явно.
    const TEST_NODE_ALLOC: u64 = 1_000_000;

    fn test_node() -> Arc<Node> {
        let k1 = dev_key(&"1".repeat(64));
        let k2 = dev_key(&"2".repeat(64));
        let vs = crate::poa::ValidatorSet::new(vec![k1.address(), k2.address()]);
        let mut alloc = std::collections::BTreeMap::new();
        alloc.insert(k1.address(), TEST_NODE_ALLOC);
        alloc.insert(k2.address(), TEST_NODE_ALLOC);
        let chain = Blockchain::new(vs, &alloc).unwrap();
        Arc::new(Node::new("t".into(), chain, Some(k1), "127.0.0.1:0".into()))
    }

    fn signed_tx(from: &KeyPair, to: &str, amount: u64, fee: u64, nonce: u64) -> Transaction {
        let mut tx = Transaction::new(from.address(), to.into(), amount, fee, nonce);
        tx.sign_with(from);
        tx
    }

    fn signed_msg(from: &KeyPair, to: &str, nonce: u64, text: &[u8], fee: u64) -> Transaction {
        let mut raw = vec![crate::tx::chat::ENVELOPE_VERSION];
        raw.extend_from_slice(&hex::decode(from.public_hex()).unwrap());
        raw.extend_from_slice(&[0u8; 12]);
        raw.extend_from_slice(&[0u8; 16]);
        raw.extend_from_slice(text);
        let mut tx = Transaction::message_new(to.into(), fee, nonce, hex::encode(raw));
        tx.sign_with(from);
        tx
    }

    #[tokio::test]
    async fn chat_history_verification_rejects_forgery() {
        // v1.5.4: история чата, полученная от пира, проверяется подписью —
        // подделать «от кого» нельзя, чужое/испорченное отсеется.
        let to = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let k1 = dev_key(&"1".repeat(64));
        let stranger = dev_key(&"9".repeat(64));
        let good = signed_msg(&k1, to, 0, b"hi", 10_010);
        assert!(Node::chat_tx_is_genuine(&good, to));
        // подпись НЕ отправителя (говорим «от k1», подписал stranger)
        let mut forged = good.clone();
        forged.sign_with(&stranger);
        forged.id = forged.hash();
        assert!(!Node::chat_tx_is_genuine(&forged, to));
        // испорченный payload — подпись перестала накрывать транзакцию
        let mut tampered = good.clone();
        tampered.fee = 1;
        tampered.id = tampered.hash();
        assert!(!Node::chat_tx_is_genuine(&tampered, to));
        // конверт чужого ключа: ключ конверта не хэшируется в from
        let mut foreign_env = good.clone();
        foreign_env.data = Some(hex::encode(
            [
                vec![crate::tx::chat::ENVELOPE_VERSION],
                hex::decode(stranger.public_hex()).unwrap(),
                vec![0u8; 12],
                vec![0u8; 16],
                b"x".to_vec(),
            ]
            .concat(),
        ));
        foreign_env.id = foreign_env.hash();
        assert!(!Node::chat_tx_is_genuine(&foreign_env, to));
    }

    #[tokio::test]
    async fn message_accepted_to_mempool_and_pubkey_indexed() {
        let node = test_node();
        let k1 = dev_key(&"1".repeat(64));
        let tx = signed_msg(&k1, "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 0, b"hi", 10_010);
        let id = node.submit_tx(tx).await.unwrap();
        assert_eq!(node.mempool.lock().await.len(), 1);
        assert_eq!(node.mempool.lock().await[0].id, id);
        // индекс публичных ключей получил ключ отправителя из конверта
        let pk = node.pubkey_of(&k1.address()).await.unwrap();
        assert_eq!(pk, k1.public_hex());
    }

    #[tokio::test]
    async fn transfer_populates_pubkey_index_for_chat() {
        let node = test_node();
        let k1 = dev_key(&"1".repeat(64));
        node.submit_tx(signed_tx(&k1, "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 10, 2, 0))
            .await
            .unwrap();
        // ключ восстановлен из recoverable-подписи перевода: адресату можно писать
        let pk = node.pubkey_of(&k1.address()).await.unwrap();
        assert_eq!(pk, k1.public_hex());
    }

    #[tokio::test]
    async fn message_with_amount_rejected() {
        let node = test_node();
        let k1 = dev_key(&"1".repeat(64));
        let mut tx = signed_msg(&k1, "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 0, b"hi", 10_010);
        tx.amount = 100;
        tx.id = tx.hash();
        let err = node.submit_tx(tx).await.unwrap_err();
        assert!(err.to_string().contains("amount"), "{err}");
    }

    #[tokio::test]
    async fn message_fee_below_formula_rejected_at_submit() {
        let node = test_node();
        let k1 = dev_key(&"1".repeat(64));
        let tx = signed_msg(&k1, "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 0, b"hello", 10_000);
        let err = node.submit_tx(tx).await.unwrap_err();
        assert!(err.to_string().contains("ниже формулы"), "{err}");
    }

    #[tokio::test]
    async fn message_reserves_only_fee_from_balance() {
        let node = test_node();
        let k1 = dev_key(&"1".repeat(64));
        // amount = 0: резерв в mempool — только комиссия; 900 000 > 15 000 → обе проходят
        node.submit_tx(signed_msg(&k1, "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 0, "привет".as_bytes(), 0))
            .await
            .unwrap_err(); // fee ниже формулы — намеренно первая ошибка
        node.submit_tx(signed_msg(&k1, "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 0, "привет".as_bytes(), 10_060))
            .await
            .unwrap();
        node.submit_tx(signed_tx(&k1, "0xcccccccccccccccccccccccccccccccccccccccc", 900_000, 0, 1))
            .await
            .unwrap();
        assert_eq!(node.mempool.lock().await.len(), 2);
    }

    #[tokio::test]
    async fn message_seals_into_block_and_chat_state_settles() {
        let node = test_node();
        let k1 = dev_key(&"1".repeat(64));
        node.submit_tx(signed_msg(&k1, "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 0, "привет".as_bytes(), 10_060))
            .await
            .unwrap();
        let block = node.seal_block().await.unwrap();
        assert_eq!(block.transactions.len(), 1);
        assert!(block.transactions[0].is_message());
        // состояние: комиссия ушла пропозеру, отправитель заплатил ровно fee
        let c = node.chain.read().await;
        let sender = c.accounts().get(&k1.address()).unwrap();
        let recv = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        assert_eq!(sender.nonce, 1);
        assert_eq!(c.accounts().get(recv).unwrap().balance, 0);
    }

    /// Ручной блок для тестов персистенции: явный ход и время (каденс
    /// соблюдён без ожиданий), пустой набор tx, state_root нет (старый
    /// формат — проверка корня пропускается, как для легаси-блоков).
    fn manual_block(height: u64, prev: String, kp: &KeyPair, turn: u64, ts: u64) -> Block {
        let header = crate::block::BlockHeader {
            height,
            prev_hash: prev,
            timestamp: ts,
            tx_root: crate::merkle::merkle_root(&[]),
            proposer: kp.address(),
            signature: String::new(),
            turn: Some(turn),
            state_root: None,
        };
        let signature = kp.sign(Block::canonical(&header).as_bytes());
        let hash = Block::compute_hash(&header);
        Block {
            header: crate::block::BlockHeader { signature, ..header },
            transactions: vec![],
            hash,
        }
    }

    #[tokio::test]
    async fn insufficient_funds_rejected_immediately() {
        let node = test_node();
        // у обоих ключей тестового узла миллион; отправитель без аккаунта — «бедный»:
        let poor = KeyPair::random();
        // отправитель без аккаунта вообще
        let err = node.submit_tx(signed_tx(&poor, "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 10, 1, 0)).await.unwrap_err();
        assert!(err.to_string().contains("недостаточно средств"), "{err}");
    }

    #[tokio::test]
    async fn zero_amount_rejected() {
        let node = test_node();
        let k1 = dev_key(&"1".repeat(64));
        let err = node.submit_tx(signed_tx(&k1, "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 0, 1, 0)).await.unwrap_err();
        assert!(err.to_string().contains("больше 0"), "{err}");
    }

    #[tokio::test]
    async fn mempool_pending_reserves_balance() {
        let node = test_node();
        let k1 = dev_key(&"1".repeat(64));
        // баланс k1 — TEST_NODE_ALLOC (1 000 000): две транзакции по 600 000 —
        // вторая не должна пройти (мемпул резервирует сумму первой)
        node.submit_tx(signed_tx(&k1, "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 600_000, 0, 0)).await.unwrap();
        let err = node.submit_tx(signed_tx(&k1, "0xcccccccccccccccccccccccccccccccccccccccc", 600_000, 0, 1)).await.unwrap_err();
        assert!(err.to_string().contains("зарезервировано"), "{err}");
    }

    #[tokio::test]
    async fn persist_and_reload_roundtrip() {
        let dir = std::env::temp_dir().join(format!("kavery-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("chain.json");
        let node = test_node();
        node.set_persistence(path.clone(), 0);

        let k1 = dev_key(&"1".repeat(64));
        node.submit_tx(signed_tx(&k1, "0xdddddddddddddddddddddddddddddddddddddddd", 250, 3, 0)).await.unwrap();
        node.seal_block().await.unwrap();
        // seal_block сам сохраняет
        let saved: Blockchain =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved.height(), 1);
        assert_eq!(saved.accounts()["0xdddddddddddddddddddddddddddddddddddddddd"].balance, 250);

        // повторное сохранение без изменений — не перезаписывает
        let meta1 = std::fs::metadata(&path).unwrap().modified().unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        node.persist_chain().await;
        let meta2 = std::fs::metadata(&path).unwrap().modified().unwrap();
        assert_eq!(meta1, meta2);

        // загрузка с тем же genesis — ок
        let genesis = saved.genesis_hash();
        let reloaded = load_saved_chain(&path, &genesis).unwrap();
        assert_eq!(reloaded.height(), 1);
        // загрузка с другим genesis — отказ с пояснением
        let vs = crate::poa::ValidatorSet::new(vec![KeyPair::random().address()]);
        let other = Blockchain::new(vs, &std::collections::BTreeMap::new()).unwrap();
        let err = load_saved_chain(&path, &other.genesis_hash()).unwrap_err();
        assert!(err.contains("конфигурация"), "{err}");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Ф2 плана TPS: журнальное хранение. Первый save — полный снапшот,
    /// следующие — дозапись блоков в журнал; load_saved_chain replay'ит
    /// журнал поверх снапшота; оборванная строка (краш посреди записи)
    /// обрезается, недостающие блоки не теряются из снапшота+журнала.
    #[tokio::test]
    async fn journal_persist_reload_and_crash_tail() {
        let dir = std::env::temp_dir().join(format!("kavery-test-jrn-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("chain.json");
        let journal = chain_journal_path(&path);
        let node = test_node();
        node.set_persistence(path.clone(), 0);

        let k1 = dev_key(&"1".repeat(64));
        let k2 = dev_key(&"2".repeat(64));
        // адрес k2 (0x15e8…) < адреса k1 (0xd87f…) — состав отсортирован по
        // адресам: ход 1 = k1, ход 2 = k2. Пропусков нет — каденс 3 с.
        let t0 = crate::block::GENESIS_TIMESTAMP + crate::block::MIN_BLOCK_GAP_MS + 1;
        {
            let mut c = node.chain.write().await;
            let prev = c.tip_hash();
            c.append(manual_block(1, prev, &k1, 1, t0)).unwrap();
        }
        // первое сохранение — полный снапшот, журнала ещё нет
        node.persist_chain().await;
        assert!(
            !journal.exists() || std::fs::read_to_string(&journal).unwrap().is_empty(),
            "первая запись обязана быть полным снапшотом без журнала"
        );
        // блок 2: дозапись в журнал
        {
            let mut c = node.chain.write().await;
            let prev = c.tip_hash();
            c.append(manual_block(2, prev, &k2, 2, t0 + crate::block::MIN_BLOCK_GAP_MS + 1))
                .unwrap();
        }
        node.persist_chain().await;
        assert!(journal.exists(), "вторая запись обязана дописать журнал");
        let jtext = std::fs::read_to_string(&journal).unwrap();
        assert_eq!(jtext.lines().count(), 1, "в журнале один дозаписанный блок");
        let snap: Blockchain = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(snap.height(), 1, "снапшот остался на высоте компакции");

        // загрузка: снапшот + replay журнала = полная цепь
        let genesis = snap.genesis_hash();
        let reloaded = load_saved_chain(&path, &genesis).unwrap();
        assert_eq!(reloaded.height(), 2, "журнал дозагрузил блок 2");

        // краш посреди дозаписи: оборванная последняя строка обрезается
        use std::io::Write as _;
        let mut f = std::fs::OpenOptions::new().append(true).open(&journal).unwrap();
        f.write_all(b"{\"header\":{\"height\":3,\"broken").unwrap();
        drop(f);
        let again = load_saved_chain(&path, &genesis).unwrap();
        assert_eq!(again.height(), 2, "мусорный хвост не читается как блок");
        let cleaned = std::fs::read_to_string(&journal).unwrap();
        assert_eq!(cleaned, jtext, "обрыв обрезан, хорошие строки целы");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Ф2: ресинк на чужую цепь (хэш блока на границе сохранения изменился)
    /// выполняет ПОЛНУЮ перезапись снапшота и обнуляет журнал — два форка
    /// в одном журнале не встречаются.
    #[tokio::test]
    async fn journal_replaced_chain_writes_full_snapshot() {
        let dir = std::env::temp_dir().join(format!("kavery-test-fork-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("chain.json");
        let journal = chain_journal_path(&path);
        let node = test_node();
        node.set_persistence(path.clone(), 0);

        let k1 = dev_key(&"1".repeat(64));
        let k2 = dev_key(&"2".repeat(64));
        // адрес k2 (0x15e8…) < адреса k1 (0xd87f…) — ход 1 = k1, пустой блок
        let t0 = crate::block::GENESIS_TIMESTAMP + crate::block::MIN_BLOCK_GAP_MS + 1;
        {
            let mut c = node.chain.write().await;
            let prev = c.tip_hash();
            c.append(manual_block(1, prev, &k1, 1, t0)).unwrap();
        }
        node.persist_chain().await;
        // сейчас: снапшот на высоте 1, persisted_tip = наш блок 1

        // чужая цепь: тот же genesis, но СВОЙ блок 1 — другое время (и хэш);
        // ход 1 всё так же у k1 (первого адреса состава)
        let vs = crate::poa::ValidatorSet::new(vec![k1.address(), k2.address()]);
        let mut alloc = std::collections::BTreeMap::new();
        alloc.insert(k1.address(), TEST_NODE_ALLOC);
        alloc.insert(k2.address(), TEST_NODE_ALLOC);
        let mut fork = Blockchain::new(vs, &alloc).unwrap();
        let fork_genesis = fork.genesis_hash();
        let foreign = manual_block(1, fork.genesis_hash(), &k1, 1, t0 + 500);
        fork.append(foreign).unwrap();

        // ресинк: цепь узла заменена целиком (как делает replace_with)
        *node.chain.write().await = fork;
        node.persist_chain().await;
        let jtext = std::fs::read_to_string(&journal).unwrap_or_default();
        assert!(
            jtext.trim().is_empty(),
            "после замены цепи журнал обязан быть обнулён, а не продолжен"
        );
        // снапшот переписан чужой цепью: высота 1, время блока — чужое
        let reloaded = load_saved_chain(&path, &fork_genesis).unwrap();
        assert_eq!(reloaded.height(), 1, "снапшот перезаписан чужой цепью");
        assert_eq!(
            reloaded.block_by_height(1).unwrap().header.timestamp,
            t0 + 500,
            "блок 1 в снапшоте — чужой блок (другое время)"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// v1.5.9 ОКНО: срезка старых записей — хранятся последние CP_RETAIN,
    /// отметки zk_epochs_failed срезанных высот тоже чистятся.
    #[tokio::test]
    async fn window_prune_keeps_last_three() {
        let node = test_node();
        let cp = |h: u64| crate::checkpoint::Checkpoint {
            genesis_hash: "g".into(),
            height: h,
            block_hash: format!("b{h}"),
            state_root: format!("s{h}"),
            validators: vec!["0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()],
            gov_txs: vec![],
            profile_txs: vec![],
            prev_checkpoint_hash: format!("p{h}"),
            timestamp: 0,
            poseidon_root: String::new(),
            zk_epoch: None,
            signatures: vec![],
        };
        let mut store = node.checkpoints.lock().await;
        for h in [20u64, 40, 60, 80, 100] {
            store.insert(h, StoredCheckpoint { cp: cp(h), snapshot: None });
        }
        node.zk_epochs_failed.lock().unwrap().insert(20);
        let pruned = node.prune_checkpoints_window(&mut store);
        assert!(pruned, "срезка состоялась");
        let left: Vec<u64> = store.keys().copied().collect();
        assert_eq!(left, vec![60, 80, 100], "остались последние три");
        assert!(
            !node.zk_epochs_failed.lock().unwrap().contains(&20),
            "ошибка срезанной эпохи вычищена"
        );
        // и снова — уже на границе окна: пусто
        let pruned = node.prune_checkpoints_window(&mut store);
        assert!(!pruned, "окно не переполнено");
        drop(store);
    }

    /// v1.5.9: journal чекпоинтов сворачивается ПО БАЙТАМ — строка с
    /// zk-эпохой весит сотни килобайт, лимит «64 строки» держал журнал
    /// больше самого файла. Байтовый порог = 1 МиБ.
    #[tokio::test]
    async fn cp_journal_compacts_by_bytes() {
        let dir = std::env::temp_dir().join(format!("kavery-test-cpjb-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("checkpoints-t.json");
        let journal = path.with_extension("json.journal");
        let node = test_node();
        node.set_checkpoints_path(path.clone());
        let cp = |h: u64, junk: usize| crate::checkpoint::Checkpoint {
            genesis_hash: "g".into(),
            height: h,
            block_hash: format!("b{h}"),
            state_root: format!("s{h}"),
            validators: vec!["0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()],
            gov_txs: vec![],
            profile_txs: vec![],
            prev_checkpoint_hash: format!("p{h}"),
            timestamp: 0,
            // «пруфы»: мусорные подписи раздутой записи — вес строки
            signatures: (0..junk)
                .map(|i| crate::checkpoint::CheckpointSig {
                    addr: format!("0x{i:040x}"),
                    sig: format!("{:0>512}", "f"),
                })
                .collect(),
            poseidon_root: String::new(),
            zk_epoch: None,
        };
        // 5 строк по ~0.3 МиБ ≈ 1.5 МиБ > порога — журнал обязан свернуться
        let mut store = node.checkpoints.lock().await;
        for i in 0..5u64 {
            let h = 20 * (i + 1);
            store.insert(h, StoredCheckpoint { cp: cp(h, 700), snapshot: None });
            node.cp_journal_append(&store, &[h]);
        }
        let lines_now = node.cp_journal_lines.load(Ordering::Relaxed);
        drop(store);
        assert!(path.exists(), "полный файл записан при компакции");
        // без байтовой компакции было бы 5 строк и ~2 МиБ в журнале
        assert!(
            lines_now <= 2,
            "компакция по байтам сработала в середине прохода (строк в журнале: {lines_now})"
        );
        let jlen = std::fs::metadata(&journal).map(|m| m.len()).unwrap_or(0);
        assert!(jlen <= CP_JOURNAL_COMPACT_BYTES, "журнал не превысил порог: {jlen}");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// v1.5.9: раздача чекпоинтов входящим нодам — только СЦЕПЛЕННЫЙ префикс.
    /// Разрыв (запись удалена окном, сосед ссылается на её хэш) не отдаётся.
    #[tokio::test]
    async fn served_chain_is_connected() {
        let node = test_node();
        let mut prev = "g".to_string();
        let mut cps = Vec::new();
        for h in [20u64, 40, 60, 80] {
            let mut cp = crate::checkpoint::Checkpoint {
                genesis_hash: "g".into(),
                height: h,
                block_hash: format!("b{h}"),
                state_root: format!("s{h}"),
                validators: vec!["0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()],
                gov_txs: vec![],
            profile_txs: vec![],
                prev_checkpoint_hash: prev.clone(),
                timestamp: 0,
                poseidon_root: String::new(),
                zk_epoch: None,
                signatures: vec![],
            };
            prev = cp.hash();
            if h == 60 {
                // разрыв: чекпоинт 60 ссылается на потерянный хэш
                cp.prev_checkpoint_hash = "lost-link".into();
            }
            cps.push((h, cp));
        }
        let mut store = node.checkpoints.lock().await;
        for (h, cp) in &cps {
            store.insert(*h, StoredCheckpoint { cp: cp.clone(), snapshot: Some(Default::default()) });
        }
        drop(store);
        let served = node.checkpoint_chain_upto(80).await;
        // 60 разорван — отдаётся только [20, 40]
        assert_eq!(
            served.iter().map(|c| c.height).collect::<Vec<_>>(),
            vec![20, 40],
            "разорванное звено и всё после него не отдаётся"
        );
    }

    /// Ф2: журнал чекпоинтов — события дозаписываются, replay при загрузке
    /// восстанавливает записи (полный файл пишет только компакция).
    #[tokio::test]
    async fn checkpoint_journal_reloads() {
        let dir = std::env::temp_dir().join(format!("kavery-test-cpj-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("checkpoints-t.json");
        let journal = path.with_extension("json.journal");
        let node = test_node();
        node.set_checkpoints_path(path.clone());
        let cp = |h: u64| crate::checkpoint::Checkpoint {
            genesis_hash: "g".into(),
            height: h,
            block_hash: format!("b{h}"),
            state_root: format!("s{h}"),
            validators: vec!["0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()],
            gov_txs: vec![],
            profile_txs: vec![],
            prev_checkpoint_hash: "p".into(),
            timestamp: 0,
            poseidon_root: String::new(),
            zk_epoch: None,
            signatures: vec![],
        };
        let cps = vec![cp(20), cp(40)];
        node.store_consumed_checkpoints(&cps, 40, Default::default()).await;
        assert!(journal.exists(), "события дозаписаны в журнал чекпоинтов");
        let jtext = std::fs::read_to_string(&journal).unwrap();
        assert_eq!(jtext.lines().count(), 2, "две записи — две строки");

        // новый узел читает: полный файл ещё не писался (мало строк) —
        // записи восстанавливаются журналом
        let node2 = test_node();
        node2.set_checkpoints_path(path.clone());
        let store = node2.checkpoints.lock().await;
        assert!(
            store.contains_key(&20) && store.contains_key(&40),
            "replay журнала вернул оба чекпоинта"
        );
        assert!(store[&40].snapshot.is_some(), "снапшот последнего сохранён");
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Шаг F (ТЗ Эйвери): zk_off_runtime держит тяжёлую CPU-работу вне
    /// рантайма tokio — пока фоновый СИСТЕМНЫЙ поток «строит доказательство»,
    /// лёгкие async-задачи (мемпул/API: приём и валидация транзакций)
    /// выполняются, не дожидаясь окончания фоновой сборки.
    #[tokio::test]
    async fn zk_off_runtime_keeps_runtime_responsive() {
        let heavy = tokio::spawn(async move {
            zk_off_runtime("тест-эпоха".to_string(), move || {
                // имитация долгой halo2-сборки эпохи в фоновом потоке
                std::thread::sleep(std::time::Duration::from_millis(300));
                42u32
            })
            .await
            .unwrap()
        });
        // фоновый поток успевает забрать задание из канала и уйти в работу
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        // «приём транзакции в мемпул» во время доказательства: обязана
        // завершиться ЗАДАЛГОДО до окончания фоновой сборки (~300 мс)
        let t0 = std::time::Instant::now();
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        assert!(
            t0.elapsed() < std::time::Duration::from_millis(200),
            "лёгкая async-работа не должна ждать zk-поток ({} мс)",
            t0.elapsed().as_millis()
        );
        // готовый результат возвращается в основной поток по mpsc
        assert_eq!(heavy.await.unwrap(), 42);
    }

    /// Роль узла (валидатор/реплика) и сохранение каждого блока файлом .kavery.
    #[tokio::test]
    async fn role_detection_and_block_files() {
        let dir = std::env::temp_dir().join(format!("kavery-test-blocks-{}", std::process::id()));
        let blocks_dir = dir.join("blocks-n1");
        std::fs::create_dir_all(&blocks_dir).unwrap();

        let k1 = dev_key(&"1".repeat(64));
        let k2 = dev_key(&"2".repeat(64));
        let vs = crate::poa::ValidatorSet::new(vec![k1.address(), k2.address()]);
        let mut alloc = std::collections::BTreeMap::new();
        alloc.insert(k1.address(), TEST_NODE_ALLOC);
        alloc.insert(k2.address(), TEST_NODE_ALLOC);
        let chain = Blockchain::new(vs.clone(), &alloc).unwrap();
        let node = Arc::new(Node::new("t".into(), chain, Some(k1.clone()), "127.0.0.1:0".into()));
        node.set_blocks_dir(blocks_dir.clone());

        // k1 — валидатор (позиция определяется сортировкой адресов)
        let (idx, total) = match node.role().await {
            NodeRole::Validator { index, total } => (index, total),
            other => panic!("ожидался валидатор, получено {other:?}"),
        };
        assert_eq!(total, 2);
        assert_eq!(vs.list()[idx], k1.address());

        // узел со случайным чужим ключом — реплика
        let chain2 = Blockchain::new(vs, &std::collections::BTreeMap::new()).unwrap();
        let replica = Node::new("r".into(), chain2, Some(KeyPair::random()), "127.0.0.1:0".into());
        assert_eq!(replica.role().await, NodeRole::Replica);

        // скрепляем блок → появляется файл block-000001.kavery, генезиса пока нет
        node.submit_tx(signed_tx(&k1, "0xdddddddddddddddddddddddddddddddddddddddd", 100, 1, 0)).await.unwrap();
        node.seal_block().await.unwrap();
        assert!(blocks_dir.join("block-000001.kavery").exists());
        assert!(!blocks_dir.join("block-000000.kavery").exists());

        // ensure_block_files дописывает недостающие (genesis)
        node.ensure_block_files().await;
        assert!(blocks_dir.join("block-000000.kavery").exists());

        // содержимое файла — не JSON, читается как текст и содержит поля
        let text = std::fs::read_to_string(blocks_dir.join("block-000001.kavery")).unwrap();
        assert!(text.contains("Kavery — by N1KURA LAB"));
        assert!(text.contains("ХЭШ БЛОКА"));
        assert!(!text.trim_start().starts_with('{'));

        std::fs::remove_dir_all(&dir).ok();
    }

    // ══════ Шаг Д: gossip транзакций ══════

    /// Окно nonce: «дальнее будущее» отвергается сразу, очередь отправителя
    /// в пределах окна принимается в ЛЮБОМ порядке доставки (gossip).
    #[tokio::test]
    async fn tx_nonce_window_and_queue() {
        let node = test_node();
        let k1 = dev_key(&"1".repeat(64));

        // далеко за окном: nonce 100 при текущем 0
        let far = signed_tx(&k1, "0x9999000000000000000000000000000000000000", 10, 1, 100);
        let err = node.submit_tx(far).await.unwrap_err();
        assert!(err.to_string().contains("слишком далеко впереди"), "{err}");

        // произвольный порядок доставки: сначала nonce 2, потом 0 и 1 —
        // все в окне (текущий 0, очередь растёт вместе с приёмом)
        for nonce in [2u64, 0, 1] {
            node.submit_tx(signed_tx(&k1, "0x9999000000000000000000000000000000000000", 10, 1, nonce))
                .await
                .unwrap_or_else(|e| panic!("nonce {nonce} обязан приниматься: {e}"));
        }
        assert_eq!(node.mempool.lock().await.len(), 3);

        // дубль (from, nonce) — приём гасит повтор (шум gossip)
        assert!(node
            .submit_tx(signed_tx(&k1, "0x9999000000000000000000000000000000000000", 10, 1, 1))
            .await
            .is_err());
    }

    /// v1.5.11.2: окно nonce считается от КОНЦА непрерывного префикса, а не
    /// от числа tx — за дырой цепочка больше не может расти бесконечно
    /// (источник «заклинивших очередей» нагрузочного теста: одна потерянная
    /// tx клинила весь хвост, и он через TTL выметался целиком).
    #[tokio::test]
    async fn tx_nonce_window_blocks_growth_behind_hole() {
        let node = test_node();
        let k1 = dev_key(&"1".repeat(64));
        let to = "0x9999000000000000000000000000000000000000";

        // непрерывный префикс 0..5 принимается
        for nonce in 0..5u64 {
            node.submit_tx(signed_tx(&k1, to, 10, 1, nonce))
                .await
                .unwrap_or_else(|e| panic!("nonce {nonce} обязан приниматься: {e}"));
        }
        // небольшая дыра в пределах окна: 5..6 отсутствуют, 7..9 ещё проходят
        // (ожидались ≤ 5+4 = 9)
        for nonce in [7u64, 8, 9] {
            node.submit_tx(signed_tx(&k1, to, 10, 1, nonce))
                .await
                .unwrap_or_else(|e| panic!("nonce {nonce} в пределах окна: {e}"));
        }
        // дальше за дырой рост ОТСЕКАЕТСЯ: ожидалось ≤ 9 (при старом счётчике
        // pending_cnt=8 окно дотягивалось до 12 — цепочка росла бы вечно)
        let err = node
            .submit_tx(signed_tx(&k1, to, 10, 1, 10))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("дыра"), "{err}");
        assert!(err.to_string().contains("5"), "в ошибке названа дыра: {err}");
        // продолжение цепочки 11+ тоже отвергается — очередь не раздувается
        assert!(node
            .submit_tx(signed_tx(&k1, to, 10, 1, 11))
            .await
            .is_err());
        // в mempool ровно то, что принято: 0..5 и 7..9
        assert_eq!(node.mempool.lock().await.len(), 8);
    }

    /// v1.5.11.2: цепочка БЕЗ дыры продолжает приниматься — окно двигается
    /// вместе с непрерывным префиксом (штатная подача цепочкой, как у
    /// распределения нагрузчика, не сломана).
    #[tokio::test]
    async fn tx_nonce_window_follows_contiguous_prefix() {
        let node = test_node();
        let k1 = dev_key(&"1".repeat(64));
        let to = "0x9999000000000000000000000000000000000000";
        // цепочка 0..12 без дыр: окно ожидаемого nonce двигается вместе с
        // префиксом, каждая следующая tx проходит
        for nonce in 0..13u64 {
            node.submit_tx(signed_tx(&k1, to, 10, 1, nonce))
                .await
                .unwrap_or_else(|e| panic!("цепочка: nonce {nonce} обязан приниматься: {e}"));
        }
        assert_eq!(node.mempool.lock().await.len(), 13);
    }

    /// Скрепление собирает очередь в nonce-порядке независимо от порядка
    /// поступления; «ждущие предшественника» не выбрасываются из mempool.
    #[tokio::test]
    async fn seal_orders_nonce_queue_regardless_of_arrival() {
        let node = test_node(); // ключ узла — k1, он же отправитель
        let k1 = dev_key(&"1".repeat(64));
        // ход genesis = validators[0] = min(d87f…, 15e8…) — узел с k1
        // скрепляет первый настоящий блок только если его адрес validators[1];
        // проверим ход и при необходимости подменим отправителя:
        let chain = node.chain.read().await;
        let me = node.address();
        let first_turn_owner = chain.validators().list()[1].clone();
        drop(chain);
        let sender = if me == first_turn_owner { &k1 } else { panic!("тест-узел должен быть validators[1]") };

        // обратный порядок поступления: nonce 2, 1, затем 0
        for nonce in [2u64, 1, 0] {
            node.submit_tx(signed_tx(sender, "0x9999000000000000000000000000000000000000", 10, 1, nonce))
                .await
                .expect("все три в окне");
        }
        let block = node.seal_block().await.expect("узел на своём ходу");
        let nonces: Vec<u64> = block.transactions.iter().map(|t| t.nonce).collect();
        assert_eq!(nonces, vec![0, 1, 2], "nonce-порядок при скреплении");
        assert_eq!(node.mempool.lock().await.len(), 0, "очередь целиком в блоке");
    }

    /// Устаревшая транзакция (nonce уже в прошлом состояния) выбрасывается
    /// при скреплении, а не крутится в mempool вечно.
    #[tokio::test]
    async fn stale_nonce_tx_dropped_not_looped() {
        let node = test_node();
        let k1 = dev_key(&"1".repeat(64));
        let chain = node.chain.read().await;
        let me = node.address();
        let first_turn_owner = chain.validators().list()[1].clone();
        drop(chain);
        if me != first_turn_owner {
            panic!("тест-узел должен быть validators[1]");
        }
        // nonce 0 и 2 в мемпуле (nonce 1 «заблудился»)
        for nonce in [0u64, 2] {
            node.submit_tx(signed_tx(&k1, "0x9999000000000000000000000000000000000000", 10, 1, nonce))
                .await
                .unwrap();
        }
        let block = node.seal_block().await.expect("ход наш");
        assert_eq!(block.transactions.len(), 1, "в блок только nonce 0");
        // nonce 2 вернулся в mempool (ждёт предшественника), не выброшен
        assert_eq!(node.mempool.lock().await.len(), 1);
        assert_eq!(node.mempool.lock().await[0].nonce, 2);
    }

    /// Гонка двойного nonce (демо шага Д): tx_a в НАШЕМ мемпуле, tx_b с тем
    /// же (from, nonce) закрыла ЧУЖОЙ блок — вытеснение после прироста
    /// убирает tx_a громко и сразу.
    #[tokio::test]
    async fn stale_tx_evicted_after_foreign_block() {
        let node = test_node(); // ключ k1 = validators[1] — скрепляет блок 1
        let k1 = dev_key(&"1".repeat(64));
        let recv = "0x8888000000000000000000000000000000000000";
        let tx_a = signed_tx(&k1, recv, 10, 1, 0);
        node.submit_tx(tx_a.clone()).await.unwrap();
        assert_eq!(node.mempool.lock().await.len(), 1);

        // ЧУЖОЙ блок 1: та же (from, nonce), другая tx (tx_b) — ровно гонка
        let chain = node.chain.read().await;
        let tip = chain.tip_hash();
        drop(chain);
        let mut tx_b = crate::tx::Transaction::new(k1.address(), recv.into(), 20, 1, 0);
        tx_b.sign_with(&k1);
        let mut b = Block::seal_turn_root(1, tip, vec![tx_b], &k1, 1, None);
        b.header.timestamp = crate::now_ms();
        b.header.signature = k1.sign(Block::canonical(&b.header).as_bytes());
        b.hash = Block::compute_hash(&b.header);
        node.chain.write().await.append(b).expect("чужой блок валиден");

        node.evict_stale_mempool_txs().await;
        assert!(
            node.mempool.lock().await.is_empty(),
            "устаревшая tx_a обязана быть вытеснена"
        );
    }

    /// Replace-by-fee: та же (from, nonce) со СТРОГО большей комиссией
    /// заменяет стоящую в mempool; равная/меньшая — отказ.
    #[tokio::test]
    async fn replace_by_fee_replaces_higher_fee_only() {
        let node = test_node();
        let k1 = dev_key(&"1".repeat(64));
        let recv = "0x8888000000000000000000000000000000000000";
        let tx_a = signed_tx(&k1, recv, 10, 1, 0);
        node.submit_tx(tx_a.clone()).await.unwrap();
        assert_eq!(node.mempool.lock().await.len(), 1);

        // равная комиссия (другая сумма → другой id) — не заменяет
        let tx_eq = signed_tx(&k1, recv, 9, 1, 0);
        assert!(
            node.submit_tx(tx_eq).await.is_err(),
            "равная комиссия не имеет права замены"
        );
        assert_eq!(node.mempool.lock().await.len(), 1);

        // строго большая комиссия — заменяет
        let tx_hi = signed_tx(&k1, recv, 10, 2, 0);
        node.submit_tx(tx_hi.clone()).await.expect("замена по RBF");
        let mp = node.mempool.lock().await;
        assert_eq!(mp.len(), 1, "старая tx обязана уйти из очереди");
        assert_eq!(mp[0].id, tx_hi.id, "в очереди — замена с большей комиссией");
    }

    /// Ротация снапшотов: остаются только последние SNAPSHOT_RETENTION.
    /// v1.4.1: ПЛЮС снапшот-СТАРТ ещё не построенной zk-эпохи — снапшот
    /// чекпоинта h нужен сборке эпохи чекпоинта h+INTERVAL, и пока та не
    /// построена, ротация его не трогает (иначе «нет снапшота начала
    /// эпохи» навсегда, регресс живой сети). Построена — освобождается.
    #[test]
    fn snapshot_rotation_keeps_only_recent() {
        let epoch = || crate::zk::driver::ZkEpoch {
            keys: vec![],
            start_root: String::new(),
            zk_snap: Default::default(),
            steps: vec![],
        };
        let cp = |h: u64, zk: Option<crate::zk::driver::ZkEpoch>| crate::checkpoint::Checkpoint {
            genesis_hash: "g".into(),
            height: h,
            block_hash: format!("b{h}"),
            state_root: format!("s{h}"),
            validators: vec!["0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()],
            gov_txs: vec![],
            profile_txs: vec![],
            prev_checkpoint_hash: "p".into(),
            timestamp: 0,
            poseidon_root: String::new(),
            zk_epoch: zk,
            signatures: vec![],
        };
        let mut store = std::collections::BTreeMap::new();
        for h in [20u64, 40, 60, 80, 100] {
            store.insert(h, StoredCheckpoint { cp: cp(h, None), snapshot: Some(Default::default()) });
        }
        // эпоха чекпоинта 40 ещё НЕ построена → снапшот её старта (20) жив:
        // это стартовое состояние, без него сборка упадёт
        let freed = Node::rotate_snapshots(&mut store);
        assert_eq!(
            freed, Vec::<u64>::new(),
            "старт незавершённой zk-эпохи 40 (снапшот 20) не освобождается"
        );
        assert!(store[&20].snapshot.is_some());
        for h in [40u64, 60, 80, 100] {
            assert!(store[&h].snapshot.is_some(), "снапшот {h} обязан остаться");
        }
        // эпоха 40 построена → снапшот 20 освобождается штатно
        store.get_mut(&40).unwrap().cp.zk_epoch = Some(epoch());
        let freed = Node::rotate_snapshots(&mut store);
        assert_eq!(freed, vec![20], "освобождён только снапшот чекпоинта 20");
        assert!(store[&20].snapshot.is_none());
        // повторный вызов ничего не освобождает
        assert!(
            Node::rotate_snapshots(&mut store).is_empty(),
            "повторная ротация не трогает записи"
        );
    }

    // ---------- gov-параметры комиссий (v1.5.10) ----------

    /// Перевод ниже нового минимума выметается из мемпула; gov с effective_height,
    /// который уже недостижим (нужно eff ≥ height+2), выметается громко.
    /// Активные параметры видны evict через params_next_block() — из ЦЕПИ
    /// (gov из мемпула параметры не задают до скрепления).
    #[tokio::test]
    async fn evict_drops_txs_below_new_params_minimum() {
        let node = test_node();
        let k1 = dev_key(&"1".repeat(64));
        let k2 = dev_key(&"2".repeat(64));
        // перевод с комиссией 1 — по legacy-параметрам легален
        let cheap = signed_tx(&k1, &k2.address(), 100, 1, 0);
        node.submit_tx(cheap).await.unwrap();
        // gov-параметры с эффективной высотой «в упор» (height+1): submit_tx
        // её не примет, а если она попала в мемпул иным путём — evict её выметет
        let h = node.chain.read().await.height();
        let mut p = crate::tx::GovParams::default();
        p.min_fee_nit = 5_000;
        p.effective_height = h + 1;
        let gov_expired = Transaction::gov_new(crate::tx::GovPayload {
            add: vec![],
            remove: vec![],
            params: Some(p),
        });
        node.mempool.lock().await.push(gov_expired);
        assert_eq!(node.mempool.lock().await.len(), 2);
        node.evict_stale_mempool_txs().await;
        let rest = node.mempool.lock().await;
        assert_eq!(rest.len(), 1, "остался только перевод");
        assert!(!rest[0].is_gov(), "gov с eff ≤ height+1 выметена");
        // gov в мемпуле параметры не задаёт: до скрепления действуют константы
        assert_eq!(
            node.chain.read().await.params_next_block().min_fee_nit,
            0,
            "по legacy-параметрам перевод с комиссией 1 легален"
        );
    }

    /// submit_tx отвергает gov-параметры с effective_height «в упор»
    /// (скрепление в следующий блок, вступление со следующего после него).
    #[tokio::test]
    async fn submit_rejects_gov_params_with_tight_effective_height() {
        let node = test_node();
        let k1 = dev_key(&"1".repeat(64));
        let k2 = dev_key(&"2".repeat(64));
        let (h, tight, fine) = {
            let c = node.chain.read().await;
            let h = c.height();
            let mut t = crate::tx::GovParams::default();
            t.min_fee_nit = 1_000;
            t.effective_height = h + 1; // впритык — отказ
            let mut f = crate::tx::GovParams::default();
            f.min_fee_nit = 1_000;
            f.effective_height = h + 2; // минимально допустимый запас
            (h, t, f)
        };
        let mut gov_tight = Transaction::gov_new(crate::tx::GovPayload {
            add: vec![],
            remove: vec![],
            params: Some(tight),
        });
        gov_tight.gov_sign_with(&k1);
        gov_tight.gov_sign_with(&k2);
        let err = node.submit_tx(gov_tight).await.unwrap_err();
        assert!(err.to_string().contains("слишком близко"), "{err}");
        let mut gov_fine = Transaction::gov_new(crate::tx::GovPayload {
            add: vec![],
            remove: vec![],
            params: Some(fine),
        });
        gov_fine.gov_sign_with(&k1);
        gov_fine.gov_sign_with(&k2);
        node.submit_tx(gov_fine).await.unwrap();
        assert_eq!(node.mempool.lock().await.len(), 1);
        let _ = h;
    }
}
