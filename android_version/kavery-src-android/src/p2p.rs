//! P2P-протокол: newline-JSON поверх TCP.
//!
//! Сессия: обмен Hello (с genesis-хэшем — чужие конфигурации отсекаются сразу)
//! → GetPeers → (если peer выше) полный ресинк цепочки. Сессии живут до 30 с
//! idle-таймаута и переустанавливаются maintenance-циклом — новые короткие
//! соединения создаются только для анонсов блоков.
//!
//! С v1.3.7: валидаторские узлы раз в HEARTBEAT_SECS обмениваются ПОДПИСАННЫМ
//! Ping (ECDSA-подпись восстанавливается в адрес валидатора) — живость пира
//! становится фактом, а не предположением, и сессия не «уснет» по idle-таймауту.
//! Ping шлётся только пир-валидаторам новой версии (тем, кто назвал свой
//! валидаторский адрес в Hello) — сессии с репликами и старыми exe ведут себя
//! как раньше.
//!
//! С v1.3.11: в живой сессии раз в POLL_SECS узел ОПРАШИВАЕТ пира
//! (GetBlocks от своей высоты). Анонсы блоков идут отдельными короткими
//! соединениями на listen-адрес пира — за NAT они не доходят (адрес пира
//! «127.0.0.1» снаружи недостижим), и отставший узел раньше узнавал о новых
//! блоках только по Hello при переподключении. Но живая сессия с heartbeat
//! не рвётся — Hello не приходит повторно, и узел за NAT оставался «глухим»:
//! насертил свои блоки в параллель сети (форк), награды остались только в
//! его локальной цепи. Опрос же ходит по уже открытому наружу каналу,
//! понимается любым узлом старых версий и лечит глухоту без обновления
//! остальных узлов сети.
//!
//! С v1.3.12: опрос исправлен — просим блоки СТРОГО НОВЫЕ (с высоты tip+1),
//! а ответ прикладывается к вершине цепи инкрементально, ПОЛНОЙ валидацией
//! (append). В v1.3.11 ответ скармливался replace_with, которому нужен
//! genesis ПЕРВЫМ блоком порции, — опрос падал навсегда («replace: invalid:
//! чужой genesis не совпадает с нашим» на каждом тике), и узел за NAT
//! застревал на своей высоте, пока сервер фармит вперёд. При расхождении с
//! вершиной инкрементальный догон откатывается на полный ресинк (replace
//! принимает только более длинную цепь — спор решает длина).
//!
//! Закрытие всегда «мягкое»: shutdown(write) + дочитать буфер пира. Резкое
//! закрытие с непрочитанными данными Windows отвечает RST (ошибки 10053/10054),
//! поэтому соединение закрываем по-настоящему.
//!
//! Ограничения безопасности: размер сообщения ≤ 4 MiB (ответы GetBlocks
//! режутся и по размеру — v1.4.1 SOFT_PAYLOAD_BYTES, см. GetBlocks), таймаут
//! чтения 30 c, ≤ 1000 блоков на сообщение, ≤ 64 пиров, «unsolicited» Blocks
//! игнорируются.

use std::sync::atomic::Ordering;
use std::{sync::Arc, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use crate::block::Block;
use crate::checkpoint::Checkpoint;
use crate::node::{cpu_blocking, cpu_in_place, Node};
use crate::state::Accounts;
use crate::tx::Transaction;
use crate::{ChainError, ChainResult};

pub const MAX_LINE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_BLOCKS_PER_MSG: usize = 1000;
/// v1.4.1: мягкий лимит РАЗМЕРА одного ответа GetBlocks (половина
/// MAX_LINE_BYTES — запас на JSON-обрамление). Пустые блоки укладываются
/// в него тысячей (как раньше); тяжёлые чат-блоки режутся с more=true,
/// получатель догоняет продолжением — лимит «сообщение слишком большое»
/// больше не убивает сессию синка.
pub const SOFT_PAYLOAD_BYTES: usize = MAX_LINE_BYTES / 2;
pub const MAX_PEERS: usize = 64;

const READ_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Сколько ждать «хвоста» пира при мягком закрытии соединения.
const CLOSE_DRAIN: Duration = Duration::from_millis(1500);
/// v1.3.11: опрос пира в живой сессии раз в POLL_SECS. Анонсы блоков идут
/// ОТДЕЛЬНЫМИ короткими соединениями на listen-адрес пира — за NAT они не
/// доходят (listen «0.0.0.0»/127.0.0.1 снаружи недостижим), и тогда раньше
/// узел узнавал о новых блоках ТОЛЬКО по Hello при переподключении.
/// В живой сессии heartbeat держит канал открытым вечно — Hello не приходит
/// повторно, и отставший за NAT узел оставался «глухим»: насертил свои блоки
/// в параллель, получил форк и потерянные награды. Опрос же ходит по УЖЕ
/// ОТКРЫТОМУ каналу наружу (узел за NAT сам его открыл) — сервер отвечает
/// GetBlocks/Blocks штатно, никакой новой версии на нём не требуется.
/// v1.3.12: просим строго НОВЫЕ блоки (с tip+1, не с tip) — сервер отвечает
/// порцией, которая прикладывается к вершине инкрементальным append'ом.
const POLL_SECS: Duration = Duration::from_secs(2);
/// v1.3.12: максимум попыток инкрементального догона за одну сессию, прежде
/// чем откатиться на ПОЛНЫЙ ресинк (replace от genesis). Если пир долго не
/// отвечает или ответ всё время не стыкуется с вершиной — надёжнее заменить
/// цепь целиком: replace с более длинной цепью сам решает спор в пользу сети.
const POLL_APPEND_ATTEMPTS: u32 = 2;
/// v1.5.9.1: потолок накопителя порции в poll-цикле (блоков). Пир, стримящий
/// огромную историю (чужой стенд, мусор), раньше раздувал acc без предела —
/// сессия рвётся, как только накопитель превышает лимит.
const MAX_SYNC_ACC_BLOCKS: usize = 100_000;
/// v1.3.23: таймаут ОЖИДАНИЯ ответа на GetBlocks в живой сессии. РЕГРЕСС
/// n3 (залипание на высоте 1000): если ответ пира потерялся или пришёл
/// мусором, флаг expecting оставался взведённым НАВСЕГДА — poll_tick
/// смотрит на него и больше никогда не запрашивал блоки, а сессия не
/// рвалась (heartbeat ходит, мусорные строки сбрасывают таймаут чтения).
/// Узел становился глухим до рестарта. Теперь через EXPECTING_TIMEOUT
/// ожидание снимается, попытка считается (по накоплении — полный ресинк).
const EXPECTING_TIMEOUT: Duration = Duration::from_secs(15);
/// v1.5.4: таймаут ОТВЕТА на короткий запрос GetPubkey/GetChat. Ответы
/// маленькие (ключ, ≤4000 конвертов), скан цепи у пира — доли секунды.
/// Восемь секунд достаточно и для слабой машины; СТАРЫЙ exe (без этих
/// сообщений) ответит мусором/молчанием — клиент не висит полминуты,
/// а быстро переходит к следующему пиру или показывает честную ошибку.
const FETCH_ANSWER_TIMEOUT: Duration = Duration::from_secs(8);

/// Сообщения протокола (JSON, разделитель — перевод строки).
#[derive(serde::Serialize, serde::Deserialize, Debug)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PeerMsg {
    /// Рукопожатие. `listen_addr` — наш P2P-адрес: peer добавляет его в свой
    /// список, чтобы анонсы блоков доходили в обе стороны. `genesis` — хэш
    /// genesis-блока: пиры с другой конфигурацией сети узнаются сразу.
    /// `addr` — наш валидаторский адрес (пусто у узлов без ключа). Поле
    /// необязательное: узлы v1.3.6 и старше шлют Hello без него.
    Hello {
        height: u64,
        name: String,
        listen_addr: String,
        genesis: String,
        #[serde(default)]
        addr: String,
    },
    GetBlocks { from_height: u64 },
    Blocks {
        blocks: Vec<Block>,
        /// v1.4.1: у пира есть блоки ПОСЛЕ этой порции — порция обрезана по
        /// РАЗМЕРУ сообщения (SOFT_PAYLOAD_BYTES), а не потому, что блоки
        /// кончились. Получатель догоняет продолжением (GetBlocks от
        /// last+1), как и для полного счётного куска. Поле с
        /// #[serde(default)]: узлы 1.4.0 его не шлют (more=false — «это
        /// весь ответ») и не читают (serde игнорирует лишние поля) —
        /// обратная совместимость без смены правил консенсуса.
        #[serde(default)]
        more: bool,
    },
    NewBlock { block: Block },
    /// Шаг Д: пересылка транзакции (gossip мемпула). Транзакция живёт
    /// в мемпуле узла, принявшего её через API; без пересылки она
    /// скрепляется только если мемпул у СКРЕПЛЯЮЩЕГО узла. Приём проверяет
    /// те же правила, что и API (подпись, дубликаты, средства с учётом
    /// мемпула, окно nonce — gossip доставляет в произвольном порядке);
    /// принятая транзакция пересылается дальше.
    NewTx { tx: Transaction },
    GetPeers,
    Peers { peers: Vec<String> },
    /// Подписанный heartbeat-пинг: доказательство, что валидаторский ключ
    /// сейчас в руках живого процесса. Подпись — поверх
    /// heartbeat_payload(addr, ts); получатель восстанавливает адрес из
    /// подписи и обновляет карту живости. Шлётся раз в HEARTBEAT_SECS.
    Ping { addr: String, ts: u64, sig: String },
    /// Шаг Б: запросить цепочку чекпоинтов ≤ up_to_height (быстрый синк).
    GetCheckpointChain { up_to_height: u64 },
    /// Шаг Б: ответ — цепочка чекпоинтов от генезиса (может быть пустой:
    /// у пира их нет — запрашивающий откатится на полный ресинк).
    CheckpointChain { checkpoints: Vec<Checkpoint> },
    /// Шаг Б: запросить снапшот аккаунтов на высоте чекпоинта.
    GetSnapshot { height: u64 },
    /// Шаг Б: ответ — снапшот аккаунтов (None — не храним эту высоту).
    Snapshot { height: u64, accounts: Option<Accounts> },
    /// Шаг Б: gossip-подпись валидатора под чекпоинтом. Ходит короткими
    /// соединениями, как NewBlock. Получатель проверяет подпись криптографически
    /// (адрес восстанавливается над каноном) и присоединяет к своему чекпоинту.
    CheckpointSig { height: u64, block_hash: String, addr: String, sig: String },
    /// v1.5.4: запросить публичный ключ адреса для шифрования чата. Узлы,
    /// синхронизированные БЕЗ истории блоков (шаг Г, fast_sync_historyless),
    /// ключей старых участников у себя не имеют — индекс ключей сканирует
    /// только локальную цепь. Ключ запрашивается у пира с полной историей.
    GetPubkey { addr: String },
    /// v1.5.4: ответ — ключ адреса (None — пиру ключ неизвестен).
    PubkeyOf { addr: String, pubkey: Option<String> },
    /// v1.5.4: запросить подтверждённые Message-транзакции адреса с высотой
    /// > after — достройка истории чата у узла без полной истории.
    GetChat { addr: String, after: u64 },
    /// v1.5.4: ответ — (высота блока, транзакция). Транзакции подписаны:
    /// получатель проверяет каждую подпись и конверт
    /// (Node::chat_tx_is_genuine) — доверять пиру не требуется.
    ChatOf { addr: String, items: Vec<(u64, Transaction)> },
}

/// Каноническая строка для подписи heartbeat: адрес + момент отправки.
/// Время ограничивает срок жизни перехваченного пинга при повторе.
pub fn heartbeat_payload(addr: &str, ts: u64) -> String {
    format!("kavery-heartbeat|{addr}|{ts}")
}

fn err_io(e: std::io::Error) -> ChainError {
    // kind сохраняем в тексте: сообщения ОС локализованы (Windows пишет ошибки
    // по-русски), а вот ErrorKind одинаков везде.
    ChainError::Io(format!("[io:{:?}] {}", e.kind(), e))
}

/// Шумные, но нормальные для сети ошибки: сбросы/обрывы соединений, таймауты.
/// Не логируем — иначе Windows-пир засоряет консоль 10053/10054.
fn is_benign(e: &ChainError) -> bool {
    match e {
        ChainError::Io(m) => {
            m.contains("таймаут")
                || m.contains("ConnectionReset")      // os error 10054
                || m.contains("ConnectionAborted")    // os error 10053
                || m.contains("ConnectionRefused")    // пир ещё не поднялся
                || m.contains("BrokenPipe")
                || m.contains("TimedOut")
                || m.contains("UnexpectedEof")
                || m.contains("WouldBlock")
                || m.contains("Interrupted")
                // v1.4.1: параллельные сессии одновременно ушли в быстрый
                // синк — штатная гонка, победитель строит, проигравшие
                // остаются на обычном (теперь рабочем) синке; не ошибка.
                || m.contains("быстрый синк уже идёт")
        }
        _ => false,
    }
}

/// Мягко закрыть соединение: «я закончил» (FIN) + дочитать хвост пира.
/// Если просто дропнуть сокет с непрочитанными данными — Windows шлёт RST,
/// и у пира в лог падает страшная ошибка 10054.
async fn graceful_close(reader: &mut BufReader<ReadHalf<TcpStream>>, w: &mut WriteHalf<TcpStream>) {
    let _ = w.shutdown().await;
    // v1.4.1: буфер строки — у вызывавшего (см. read_msg): здесь чтение
    // последовательное, но единообразие и страховка от сюрпризов бесплатно
    let mut line: Vec<u8> = Vec::new();
    loop {
        match timeout(CLOSE_DRAIN, read_msg(reader, &mut line)).await {
            Ok(Ok(Some(_))) => continue, // дочитываем Hello/Peers/NewBlock пира
            _ => break,                  // EOF, ошибка или таймаут — хватит
        }
    }
}

async fn send_msg(w: &mut WriteHalf<TcpStream>, msg: &PeerMsg) -> ChainResult<()> {
    let mut line = serde_json::to_string(msg)
        .map_err(|e| ChainError::Io(format!("[io:Other] сериализация msg: {e}")))?;
    line.push('\n');
    w.write_all(line.as_bytes()).await.map_err(err_io)?;
    w.flush().await.map_err(err_io)
}

/// Результат чтения одной строки из P2P-сессии (v1.3.22, расширено v1.3.23).
/// Раньше любая строка, не разобравшаяся в PeerMsg, рвала сессию
/// («битое сообщение») — а в логе n3 за этим шли сессия-ресинк-шторм:
/// на порту 7001 иногда отвечает НЕ наш протокол (старый exe, чужой
/// сервис, ssh-туннель, перехвативший порт). Наш узел «голые» числа
/// отправить не может: PeerMsg всегда сериализуется объектом.
#[derive(Debug)]
enum MsgIn {
    Msg(PeerMsg),
    /// Строка не является PeerMsg ЦЕЛИКОМ. КАДРИРОВАНИЕ ЦЕЛО (построчное
    /// чтение BufReader не теряет синхронизацию) — сессию можно продолжать,
    /// счётчик ведёт вызывающий код. Хранит усечённое содержимое строки
    /// для журнала — по нему видно, КТО отвечает на порту. v1.3.23: второе
    /// поле — СПАСЁННЫЕ сообщения: если пир отправил в сокет склеенный
    /// или порезанный поток (два писателя у пира, туннель), в мусорной строке
    /// могут лежать ЦЕЛЫЕ JSON-объекты нашего протокола — они вычленяются
    /// и обрабатываются как обычные сообщения.
    Junk(String, Vec<PeerMsg>),
}

/// Лимит подряд идущих мусорных строк, при превышении которого сессия
/// рвётся (защита от бесконечного потока мусора).
const MAX_JUNK_STREAK: u32 = 8;

/// Усечь содержимое строки для журнала: до 120 байт, не разрезая символ
/// пополам (обрезка по границе char).
fn junk_preview(line: &str) -> String {
    const LIMIT: usize = 120;
    let s = line.trim_end_matches(['\r', '\n']);
    if s.len() <= LIMIT {
        return s.to_string();
    }
    let mut end = LIMIT;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…(+{} байт)", &s[..end], s.len() - end)
}

/// v1.3.23: максимум спасённых объектов из одной мусорной строки
/// (защита от вырожденно длинного перебора).
const MAX_SALVAGED: usize = 32;

/// Попытаться спасти валидные PeerMsg из «мусорной» строки: сканируем её
/// на полные JSON-объекты (балансировка скобок с учётом строк/экранирования),
/// каждый кандидат парсим как PeerMsg. Так поднимаются сообщения пира,
/// склеенные/порезанные его же ошибкой записи (два писателя в один сокет,
/// ssh-туннель, перехвативший порт): наш протокол — всегда объект
/// {"type":…}, обрамлённый мусором, и его можно вычленить.
fn salvage_peer_msgs(line: &str) -> Vec<PeerMsg> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && out.len() < MAX_SALVAGED {
        // кандидат — только {" — объект, начинающийся с поля type
        if bytes[i] == b'{'
            && bytes.get(i + 1) == Some(&b'"')
            && line[i + 2..].starts_with("type\"")
        {
            // балансировка скобок до конца кандидата
            let (mut depth, mut in_str, mut esc) = (0usize, false, false);
            let mut end = None;
            for (j, &b) in bytes[i..].iter().enumerate() {
                if in_str {
                    if esc {
                        esc = false;
                    } else if b == b'\\' {
                        esc = true;
                    } else if b == b'"' {
                        in_str = false;
                    }
                    continue;
                }
                match b {
                    b'"' => in_str = true,
                    b'{' => depth += 1,
                    b'}' => {
                        depth -= 1;
                        if depth == 0 {
                            end = Some(i + j + 1);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(e) = end {
                if let Ok(m) = serde_json::from_str::<PeerMsg>(&line[i..e]) {
                    out.push(m);
                }
                i = e;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// v1.4.1 ГЛАВНЫЙ ФИКС СИНКА. Раньше буфер строки жил ВНУТРИ read_msg, и
/// читали его через read_line — а токиовский ReadLine при отмене (select!
/// в handle_conn рвёт ожидающее чтение на каждом тике poll/ping) УНОСИТ
/// уже прочитанные байты в собственное поле и ОПУСТОШАЕТ буфер вызывавшего
/// (mem::take в конструкторе): частичная строка терялась вместе с
/// будущим, следующее чтение начиналось С СЕРЕДИНЫ чужого сообщения
/// (лог: «мусорная строка 1/8: [пир прислал: 85bf9b7d"},… +209315 байт]»
/// — хвост ответа Blocks без начала). Ответ терялся («ответ на GetBlocks
/// не пришёл за 15 с»), ресинк не мог завершиться, 8 мусорных строк
/// рвали сессию — синк вставал, а недоставленные блоки оборачивались
/// пропуском хода валидатора и форком.
/// Теперь: (1) буфер живёт у ВЫЗЫВАЮЩЕГО, (2) чтение — через read_until,
/// который пишет ПРЯМО в буфер вызывавшего: отмена посередине строки не
/// теряет НИ БАЙТА, следующий вызов дочитывает ту же строку. Полностью
/// дочитанная (но отменённая в select!) строка опознаётся по хвостовому
/// '\n' и обрабатывается без повторного чтения.
async fn read_msg(r: &mut BufReader<ReadHalf<TcpStream>>, line: &mut Vec<u8>) -> ChainResult<Option<MsgIn>> {
    if line.last() != Some(&b'\n') {
        match timeout(READ_TIMEOUT, r.read_until(b'\n', line)).await {
            Err(_) => return Err(ChainError::Io("таймаут чтения".into())),
            Ok(Err(e)) => return Err(err_io(e)),
            // EOF: пустой буфер — конец сессии; непустой без '\n' — пир
            // закрылся посреди строки, остаток обрабатываем как последнюю строку
            Ok(Ok(0)) if line.is_empty() => return Ok(None),
            Ok(Ok(_)) => {}
        }
    }
    let full = match String::from_utf8(std::mem::take(line)) {
        Ok(s) => s,
        // не-UTF-8 байты (чужой сервис/туннель на порту) — мусорная строка
        // с читабельным превью; salvage по lossy-тексту всё равно ищет
        // целые объекты протокола
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    };
    if full.len() > MAX_LINE_BYTES {
        return Err(ChainError::Invalid("сообщение слишком большое".into()));
    }
    match serde_json::from_str::<PeerMsg>(&full) {
        Ok(m) => Ok(Some(MsgIn::Msg(m))),
        // v1.3.22: мусорная строка — НЕ ошибка сессии. Кадрирование
        // цело, следующий read_msg честно прочитает следующую строку.
        // v1.3.23: из мусора вычленяем целые PeerMsg — salvage.
        Err(_) => Ok(Some(MsgIn::Junk(junk_preview(&full), salvage_peer_msgs(&full)))),
    }
}

/// Запустить P2P-слушатель на адресе (bind внутри).
pub async fn listen(node: Arc<Node>, addr: &str) -> ChainResult<()> {
    let listener = TcpListener::bind(addr).await.map_err(err_io)?;
    accept_loop(node, listener).await
}

/// Запустить P2P-обработку на уже привязанном listener (удобно для тестов
/// с портом 0).
pub async fn listen_on(node: Arc<Node>, listener: TcpListener) -> ChainResult<()> {
    accept_loop(node, listener).await
}

async fn accept_loop(node: Arc<Node>, listener: TcpListener) -> ChainResult<()> {
    let local = listener.local_addr().map_err(err_io)?;
    let _ = local; // v1.4.1: строка «P2P слушает …» убрана — порт известен из подсказки батника
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                crate::wprintln!("[{}] accept: {e}", node.name);
                continue;
            }
        };
        let node = node.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_conn(node.clone(), stream).await {
                if !is_benign(&e) {
                    crate::wprintln!("[{}] p2p conn: {e}", node.name);
                }
            }
        });
    }
}

/// Подключиться к пиру и открыть сессию (handshake, discovery, синк).
/// Возвращает управление, когда СЕССИЯ ЗАКОНЧИЛАСЬ (обрыв, чужой genesis,
/// таймаут чтения 30 с — пир замолчал, EOF). С валидатором v1.3.7+ сессия
/// живёт бесконечно — её держит подписанный heartbeat, поэтому вызывайте
/// dial в фоне (tokio::spawn), как делает maintenance-цикл.
pub async fn dial(node: Arc<Node>, addr: String) {
    if addr == node.p2p_addr || addr.is_empty() {
        return;
    }
    // Страховка: «неуказанный» хост — это «слушаю на всех интерфейсах», из
    // него нельзя подключиться (Windows: os error 10049). Хранилище пиров
    // уже нормализовано при приёме Hello/Peers — сюда адрес может дойти
    // только из --peer/старых данных; молча пропускаем, без спама в журнал.
    if let Some((h, _)) = addr.rsplit_once(':') {
        let h = h.trim_start_matches('[').trim_end_matches(']');
        if h.is_empty() || h == "0.0.0.0" || h == "::" {
            return;
        }
    }
    {
        let mut dialing = node.dialing.lock().await;
        if !dialing.insert(addr.clone()) {
            return; // сессия с этим пиром уже живёт
        }
    }
    let res = async {
        let stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(&addr))
            .await
            .map_err(|_| ChainError::Io(format!("dial {addr}: таймаут")))?
            .map_err(err_io)?;
        handle_conn(node.clone(), stream).await
    }
    .await;
    node.dialing.lock().await.remove(&addr);
    if let Err(e) = res {
        if !is_benign(&e) {
            crate::wprintln!("[{}] peer {addr}: {e}", node.name);
        }
    }
}

/// Анонс блока пиру: короткое соединение Hello → NewBlock → close.
pub async fn announce_block(node: &Arc<Node>, block: &Block) {
    for addr in node.peers_snapshot().await {
        let node = node.clone();
        let block = block.clone();
        tokio::spawn(async move {
            let _ = announce_to(&node, &addr, &block).await;
        });
    }
}

/// Фоновый maintenance-цикл: раз в `interval_secs` переподключается к известным
/// пиром (discovery + ресинк, если у них цепочка длиннее). `0` — отключить.
pub async fn maintenance_loop(node: Arc<Node>, interval_secs: u64) {
    if interval_secs == 0 {
        return;
    }
    loop {
        tokio::time::sleep(Duration::from_secs(interval_secs)).await;
        // страховка сохранения: любой блок, попавший в цепь (в т.ч. от сети),
        // окажется на диске не позже этого тика
        node.persist_chain().await;
        // шаг Б: переразослать свои подписи чекпоинтов — сосед мог записать
        // чекпоинт ПОЗЖЕ нас (наш первый gossip его не застал) или появиться
        // после рестарта. Штук мало, соединения короткие.
        node.announce_all_checkpoint_sigs().await;
        for addr in node.peers_snapshot().await {
            if addr == node.p2p_addr || addr.is_empty() {
                continue;
            }
            let node = node.clone();
            tokio::spawn(dial(node, addr));
        }
    }
}

async fn announce_to(node: &Arc<Node>, addr: &str, block: &Block) -> ChainResult<()> {
    let stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| ChainError::Io(format!("announce {addr}: таймаут")))?
        .map_err(err_io)?;
    stream.set_nodelay(true).ok();
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::with_capacity(64 * 1024, r);
    let height = node.chain.read().await.height();
    let genesis = node.chain.read().await.genesis_hash();
    send_msg(
        &mut w,
        &PeerMsg::Hello {
            height,
            name: node.name.clone(),
            listen_addr: node.p2p_addr.clone(),
            genesis,
            addr: node.address(),
        },
    )
    .await?;
    send_msg(&mut w, &PeerMsg::NewBlock { block: block.clone() }).await?;
    // мягкое закрытие: FIN + дочитать ответ пира (Hello/Peers), иначе RST
    graceful_close(&mut reader, &mut w).await;
    Ok(())
}

/// Шаг Д: разослать транзакцию всем пирам — короткими соединениями, как
/// анонс блока. Транзакция живёт в мемпуле принявшего узла: без пересылки
/// она скрепляется только если мемпул у СКРЕПЛЯЮЩЕГО (демо шага Г упёрлось
/// ровно в это). Принимает &Node: вызывается из методов Node и api.rs.
pub async fn announce_tx(node: &Node, tx: &Transaction) {
    let name = node.name.clone();
    let listen = node.p2p_addr.clone();
    let self_addr = node.address();
    let (height, genesis) = {
        let c = node.chain.read().await;
        (c.height(), c.genesis_hash())
    };
    for peer in node.peers_snapshot().await {
        if peer == node.p2p_addr || peer.is_empty() {
            continue;
        }
        let name = name.clone();
        let listen = listen.clone();
        let genesis = genesis.clone();
        let self_addr = self_addr.clone();
        let tx = tx.clone();
        let peer = peer.clone();
        tokio::spawn(async move {
            let stream = match timeout(CONNECT_TIMEOUT, TcpStream::connect(&peer)).await {
                Ok(Ok(s)) => s,
                _ => return, // пир недоступен: транзакцию донесёт re-gossip соседей
            };
            stream.set_nodelay(true).ok();
            let (r, mut w) = tokio::io::split(stream);
            let mut reader = BufReader::with_capacity(64 * 1024, r);
            let _ = send_msg(
                &mut w,
                &PeerMsg::Hello {
                    height,
                    name,
                    listen_addr: listen,
                    genesis,
                    addr: self_addr,
                },
            )
            .await;
            let _ = send_msg(&mut w, &PeerMsg::NewTx { tx }).await;
            // мягкое закрытие: FIN + дочитать ответ пира, иначе RST
            graceful_close(&mut reader, &mut w).await;
        });
    }
}

/// Шаг Б: разослать свою подпись чекпоинта всем пирам — короткими
/// соединениями, как анонс блока. Кворум собирается на каждом узле быстро.
/// Принимает &Node: данные для Hello копируются в задачу по значению,
/// Arc не требуется (вызывается из методов Node).
pub async fn announce_checkpoint_sig(
    node: &Node,
    height: u64,
    block_hash: &str,
    addr: &str,
    sig: &str,
) {
    let name = node.name.clone();
    let listen = node.p2p_addr.clone();
    let self_addr = node.address();
    let (tip_height, genesis) = {
        let c = node.chain.read().await;
        (c.height(), c.genesis_hash())
    };
    for peer in node.peers_snapshot().await {
        if peer == node.p2p_addr || peer.is_empty() {
            continue;
        }
        let name = name.clone();
        let listen = listen.clone();
        let self_addr = self_addr.clone();
        let genesis = genesis.clone();
        let bh = block_hash.to_string();
        let a = addr.to_string();
        let s = sig.to_string();
        tokio::spawn(async move {
            let _ = announce_sig_to(&peer, name, listen, self_addr, genesis, tip_height, height, &bh, &a, &s).await;
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn announce_sig_to(
    addr: &str,
    name: String,
    listen: String,
    self_addr: String,
    genesis: String,
    tip_height: u64,
    cp_height: u64,
    block_hash: &str,
    addr_sig: &str,
    sig: &str,
) -> ChainResult<()> {
    let stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| ChainError::Io(format!("announce-cp {addr}: таймаут")))?
        .map_err(err_io)?;
    stream.set_nodelay(true).ok();
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::with_capacity(64 * 1024, r);
    send_msg(
        &mut w,
        &PeerMsg::Hello {
            height: tip_height,
            name,
            listen_addr: listen,
            genesis,
            addr: self_addr,
        },
    )
    .await?;
    send_msg(
        &mut w,
        &PeerMsg::CheckpointSig {
            height: cp_height,
            block_hash: block_hash.to_string(),
            addr: addr_sig.to_string(),
            sig: sig.to_string(),
        },
    )
    .await?;
    graceful_close(&mut reader, &mut w).await;
    Ok(())
}

/// v1.4.1: разослать НЕСКОЛЬКО своих подписей чекпоинтов ОДНИМ коротким
/// соединением каждому пиру. Раньше каждая подпись открывала СВОЮ сессию
/// (announce_checkpoint_sig в цикле): после ресинка у соседа сотни высот
/// ждут нашей подписи, и maintenance-тик выстреливал сотней соединений
/// подряд (шторм на Windows, шум в логах, расшатанные 10053/10054).
/// Протокол не меняется: та же последовательность Hello + N × CheckpointSig,
/// просто в одном сокете. Вызывается из Node::announce_all_checkpoint_sigs.
pub async fn announce_checkpoint_sigs_batch(
    node: &Node,
    sigs: &[(u64, String, String, String)],
) {
    if sigs.is_empty() {
        return;
    }
    let name = node.name.clone();
    let listen = node.p2p_addr.clone();
    let self_addr = node.address();
    let (height, genesis) = {
        let c = node.chain.read().await;
        (c.height(), c.genesis_hash())
    };
    for peer in node.peers_snapshot().await {
        if peer == node.p2p_addr || peer.is_empty() {
            continue;
        }
        let sigs = sigs.to_vec();
        let name = name.clone();
        let listen = listen.clone();
        let self_addr = self_addr.clone();
        let genesis = genesis.clone();
        let tip_height = height;
        tokio::spawn(async move {
            let stream =
                match timeout(CONNECT_TIMEOUT, TcpStream::connect(&peer)).await {
                    Ok(Ok(s)) => s,
                    _ => return, // пир недоступен — следующий тик повторит
                };
            stream.set_nodelay(true).ok();
            let (r, mut w) = tokio::io::split(stream);
            let mut reader = BufReader::with_capacity(64 * 1024, r);
            let hello = PeerMsg::Hello {
                height: tip_height,
                name,
                listen_addr: listen,
                genesis,
                addr: self_addr,
            };
            if send_msg(&mut w, &hello).await.is_err() {
                return;
            }
            for (h, block_hash, addr, sig) in &sigs {
                let msg = PeerMsg::CheckpointSig {
                    height: *h,
                    block_hash: block_hash.clone(),
                    addr: addr.clone(),
                    sig: sig.clone(),
                };
                if send_msg(&mut w, &msg).await.is_err() {
                    break;
                }
            }
            graceful_close(&mut reader, &mut w).await;
        });
    }
}

/// ── v1.5.4: короткие запросы «ключ / история чата» у пира ─────────────
///
/// Узлы, синхронизированные по чекпоинтам БЕЗ истории блоков (шаг Г), не
/// находят у себя ни публичные ключи старых участников, ни старые сообщения
/// чата: и то и другое добывается сканированием ЛОКАЛЬНОЙ цепи. Пир с
/// полной историей отвечает на GetPubkey/GetChat; каждая транзакция
/// проверяется получателем подписью, ключ — привязкой «хэш ключа = адрес».

/// Спросить у пира публичный ключ адреса (для шифрования сообщений).
/// Ok(None) — пиру ключ неизвестен; Err — связь/протокол не сложились.
pub async fn fetch_pubkey_from_peer(
    node: &Node,
    peer: &str,
    addr: &str,
) -> ChainResult<Option<String>> {
    let (tip_height, genesis) = {
        let c = node.chain.read().await;
        (c.height(), c.genesis_hash())
    };
    let stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(peer))
        .await
        .map_err(|_| ChainError::Io(format!("get-pubkey {peer}: таймаут подключения")))?
        .map_err(err_io)?;
    stream.set_nodelay(true).ok();
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::with_capacity(64 * 1024, r);
    send_msg(
        &mut w,
        &PeerMsg::Hello {
            height: tip_height,
            name: node.name.clone(),
            listen_addr: node.p2p_addr.clone(),
            genesis,
            addr: node.address(),
        },
    )
    .await?;
    send_msg(&mut w, &PeerMsg::GetPubkey { addr: addr.to_string() }).await?;
    let mut line: Vec<u8> = Vec::new();
    let mut junk: u32 = 0;
    let res = loop {
        match timeout(FETCH_ANSWER_TIMEOUT, read_msg(&mut reader, &mut line)).await {
            Err(_) => break Err(ChainError::Io(format!("get-pubkey {peer}: таймаут ответа"))),
            Ok(Err(e)) => break Err(e),
            Ok(Ok(None)) => {
                break Err(ChainError::Io(format!("get-pubkey {peer}: пир закрыл соединение")))
            }
            Ok(Ok(Some(MsgIn::Msg(PeerMsg::PubkeyOf { pubkey, .. })))) => break Ok(pubkey),
            Ok(Ok(Some(MsgIn::Junk(s, salv)))) => {
                if let Some(PeerMsg::PubkeyOf { pubkey, .. }) = salv
                    .into_iter()
                    .find(|m| matches!(m, PeerMsg::PubkeyOf { .. }))
                {
                    break Ok(pubkey);
                }
                junk += 1;
                if junk > MAX_JUNK_STREAK {
                    break Err(ChainError::Io(format!(
                        "get-pubkey {peer}: мусорных строк {junk} подряд [пир прислал: {s}]"
                    )));
                }
            }
            // чужой Hello и прочее — ждём ответ на наш запрос
            Ok(Ok(Some(_))) => continue,
        }
    };
    graceful_close(&mut reader, &mut w).await;
    res
}

/// Спросить у пира подтверждённые Message-транзакции адреса с высотой
/// > after. Ответ — (высота блока, транзакция). Проверку подлинности
/// выполняет вызывающая сторона (Node::chat_history_from_peers).
pub async fn fetch_chat_from_peer(
    node: &Node,
    peer: &str,
    addr: &str,
    after: u64,
) -> ChainResult<Vec<(u64, Transaction)>> {
    let (tip_height, genesis) = {
        let c = node.chain.read().await;
        (c.height(), c.genesis_hash())
    };
    let stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(peer))
        .await
        .map_err(|_| ChainError::Io(format!("get-chat {peer}: таймаут подключения")))?
        .map_err(err_io)?;
    stream.set_nodelay(true).ok();
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::with_capacity(64 * 1024, r);
    send_msg(
        &mut w,
        &PeerMsg::Hello {
            height: tip_height,
            name: node.name.clone(),
            listen_addr: node.p2p_addr.clone(),
            genesis,
            addr: node.address(),
        },
    )
    .await?;
    send_msg(
        &mut w,
        &PeerMsg::GetChat { addr: addr.to_string(), after },
    )
    .await?;
    let mut line: Vec<u8> = Vec::new();
    let mut junk: u32 = 0;
    let res = loop {
        match timeout(FETCH_ANSWER_TIMEOUT, read_msg(&mut reader, &mut line)).await {
            Err(_) => break Err(ChainError::Io(format!("get-chat {peer}: таймаут ответа"))),
            Ok(Err(e)) => break Err(e),
            Ok(Ok(None)) => {
                break Err(ChainError::Io(format!("get-chat {peer}: пир закрыл соединение")))
            }
            Ok(Ok(Some(MsgIn::Msg(PeerMsg::ChatOf { items, .. })))) => break Ok(items),
            Ok(Ok(Some(MsgIn::Junk(s, salv)))) => {
                if let Some(PeerMsg::ChatOf { items, .. }) = salv
                    .into_iter()
                    .find(|m| matches!(m, PeerMsg::ChatOf { .. }))
                {
                    break Ok(items);
                }
                junk += 1;
                if junk > MAX_JUNK_STREAK {
                    break Err(ChainError::Io(format!(
                        "get-chat {peer}: мусорных строк {junk} подряд [пир прислал: {s}]"
                    )));
                }
            }
            Ok(Ok(Some(_))) => continue,
        }
    };
    graceful_close(&mut reader, &mut w).await;
    res
}

/// Шаг Б: БЫСТРЫЙ СИНК одним коротким соединением к пиру:
/// чекпоинты (цепочка доверия) → снапшот аккаунтов (сверка с подписанным
/// корнем) → все блоки (префикс валидируется дёшево, хвост — полностью).
/// Возвращает высоту чекпоинта, если синк состоялся (для логов/тестов).
pub async fn fast_sync_once(node: &Arc<Node>, addr: &str, peer_height: u64) -> ChainResult<u64> {
    // один быстрый синк за раз: параллельные сессии к разным пирам штампуют
    // друг другу работу, а replace_with_checkpoint и так сериализован write-локом.
    // v1.3.23: флаг освобождает guard через Drop — даже паника внутри
    // fast_sync_inner не оставит «быстрый синк уже идёт» навсегда.
    if node.fast_sync_busy.swap(true, Ordering::SeqCst) {
        return Err(ChainError::Io("быстрый синк уже идёт".into()));
    }
    let _guard = FastSyncGuard(&node.fast_sync_busy);
    fast_sync_inner(node, addr, peer_height).await
}

/// Panic-safe владелец флага fast_sync_busy: Drop освобождает его при любом
/// выходе (включая разматывание паники) — раньше паника внутри быстрого
/// синка навсегда забивала флаг, и все последующие попытки получали
/// «быстрый синк уже идёт» до рестарта узла.
struct FastSyncGuard<'a>(&'a std::sync::atomic::AtomicBool);
impl Drop for FastSyncGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

async fn fast_sync_inner(node: &Arc<Node>, addr: &str, peer_height: u64) -> ChainResult<u64> {
    let stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| ChainError::Io(format!("fast-sync {addr}: таймаут")))?
        .map_err(err_io)?;
    stream.set_nodelay(true).ok();
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::with_capacity(64 * 1024, r);
    // v1.4.1: буфер строки живёт вне read_msg — отмена чтения в select!
    // не теряет байты (детали — в доке read_msg)
    let mut line: Vec<u8> = Vec::new();
    let (my_height, genesis) = {
        let c = node.chain.read().await;
        (c.height(), c.genesis_hash())
    };
    send_msg(
        &mut w,
        &PeerMsg::Hello {
            height: my_height,
            name: node.name.clone(),
            listen_addr: node.p2p_addr.clone(),
            genesis: genesis.clone(),
            addr: node.address(),
        },
    )
    .await?;
    send_msg(&mut w, &PeerMsg::GetCheckpointChain { up_to_height: peer_height }).await?;

    // ждём CheckpointChain (фон в виде Hello/Peers пира — пропускаем)
    let mut junk: u32 = 0; // v1.3.22: мусорные строки не рвут сессию
    let cps = loop {
        match timeout(READ_TIMEOUT, read_msg(&mut reader, &mut line)).await {
            Err(_) => return Err(ChainError::Io("fast-sync: таймаут ожидания чекпоинтов".into())),
            Ok(Err(e)) => return Err(e),
            Ok(Ok(None)) => return Err(ChainError::Io("fast-sync: пир закрыл соединение".into())),
            Ok(Ok(Some(MsgIn::Msg(PeerMsg::CheckpointChain { checkpoints })))) => break checkpoints,
            Ok(Ok(Some(MsgIn::Junk(s, salv)))) => {
                // v1.3.23: salvage — в мусоре мог прятаться целый CheckpointChain
                if let Some(PeerMsg::CheckpointChain { checkpoints }) = salv
                    .into_iter()
                    .find(|m| matches!(m, PeerMsg::CheckpointChain { .. }))
                {
                    break checkpoints;
                }
                junk += 1;
                if junk > MAX_JUNK_STREAK {
                    return Err(ChainError::Invalid(format!(
                        "fast-sync: мусорных строк {junk} подряд от пира: [пир прислал: {s}]"
                    )));
                }
                continue;
            }
            Ok(Ok(Some(_))) => continue,
        }
    };
    if cps.is_empty() {
        return Err(ChainError::Io("fast-sync: у пира нет чекпоинтов".into()));
    }
    let genesis_validators = {
        let c = node.chain.read().await;
        c.genesis_validators().to_vec()
    };

    // ── ШАГ Г: вход БЕЗ ИСТОРИИ по хвосту чекпоинтов с zk-эпохами.
    //    v1.5.9: если самый свежий чекпоинт ещё не доказан (только что
    //    собран на вершине), отрезаем его — вход идёт по последнему
    //    ДОКАЗАННОМУ якорю, недостающие блоки доберутся хвостом. Раньше
    //    требовалось «все чекпоинты с zk» — свежий чекпоинт без пруфов
    //    откатывал вход на медленный шаг Б с полной доской блоков.
    //    Снапшот берём из последнего чекпоинта (проверен вместе с эпохами),
    //    блоки запрашиваем только ХВОСТ (после чекпоинта).
    let mut zk_cps: Vec<crate::checkpoint::Checkpoint> = cps.clone();
    while zk_cps
        .last()
        .map(|cp| cp.zk_epoch.is_none())
        .unwrap_or(false)
    {
        zk_cps.pop();
    }
    if !zk_cps.is_empty() && zk_cps.iter().all(|cp| cp.zk_epoch.is_some()) {
        return fast_sync_historyless(node, &mut reader, &mut w, zk_cps, &genesis_validators, &genesis, peer_height).await;
    }

    // v1.5.15 (ANDROID): реплика БЕЗ КЛЮЧА (телефон) шаг Б не делает.
    // «Чекпоинты + снапшот + ВСЕ блоки от genesis» на телефоне — сотни
    // мегабайт истории и часы валидации; вход в сеть для телефона — ТОЛЬКО
    // шаг Г (доказанное окно эпох + хвост). Пир без zk-окна не подходит —
    // попробуем другого (или этого позже, когда достроит эпохи).
    if node.keypair.is_none() {
        return Err(ChainError::Io(
            "fast-sync: у пира нет доказанного окна чекпоинтов (zk-эпохи) — \
             реплика без ключа полную историю не выкачивает"
                .into(),
        ));
    }

    // ── шаг Б (с историей): чекпоинты + снапшот + ВСЕ блоки
    // v1.5.9: цепочка может быть ОКНОМ (якорь + подписи, см. checkpoint.rs)
    let last_cp = crate::checkpoint::verify_checkpoint_chain_window(
        &genesis_validators,
        &genesis,
        &cps,
    )?;

    // снапшот аккаунтов на высоте чекпоинта + сверка с подписанным корнем
    send_msg(&mut w, &PeerMsg::GetSnapshot { height: last_cp.height }).await?;
    let mut junk: u32 = 0; // v1.3.22
    let accounts = loop {
        match timeout(READ_TIMEOUT, read_msg(&mut reader, &mut line)).await {
            Err(_) => return Err(ChainError::Io("fast-sync: таймаут ожидания снапшота".into())),
            Ok(Err(e)) => return Err(e),
            Ok(Ok(None)) => return Err(ChainError::Io("fast-sync: пир закрыл соединение".into())),
            Ok(Ok(Some(MsgIn::Msg(PeerMsg::Snapshot { height, accounts: Some(acc) })))) if height == last_cp.height => {
                break acc
            }
            Ok(Ok(Some(MsgIn::Msg(PeerMsg::Snapshot { height, accounts: None })))) if height == last_cp.height => {
                return Err(ChainError::Io("fast-sync: пир не хранит снапшот этой высоты".into()))
            }
            Ok(Ok(Some(MsgIn::Junk(s, salv)))) => {
                if let Some(PeerMsg::Snapshot { height, accounts: Some(acc) }) = salv
                    .into_iter()
                    .find(|m| matches!(m, PeerMsg::Snapshot { accounts: Some(_), .. }))
                {
                    if height == last_cp.height {
                        break acc;
                    }
                }
                junk += 1;
                if junk > MAX_JUNK_STREAK {
                    return Err(ChainError::Invalid(format!(
                        "fast-sync: мусорных строк {junk} подряд от пира: [пир прислал: {s}]"
                    )));
                }
                continue;
            }
            Ok(Ok(Some(_))) => continue,
        }
    };
    if crate::state::state_root(&accounts) != last_cp.state_root {
        return Err(ChainError::invalid(
            "fast-sync: state_root снапшота не совпал с подписанным в чекпоинте",
        ));
    }

    // все блоки от генезиса (префикс — дёшево, хвост — полностью, см. chain.rs)
    send_msg(&mut w, &PeerMsg::GetBlocks { from_height: 0 }).await?;
    let mut acc: Vec<Block> = Vec::new();
    let mut junk: u32 = 0; // v1.3.22
    loop {
        match timeout(READ_TIMEOUT, read_msg(&mut reader, &mut line)).await {
            Err(_) => return Err(ChainError::Io("fast-sync: таймаут ожидания блоков".into())),
            Ok(Err(e)) => return Err(e),
            Ok(Ok(None)) => return Err(ChainError::Io("fast-sync: пир закрыл соединение".into())),
            Ok(Ok(Some(MsgIn::Msg(PeerMsg::Blocks { blocks, more })))) => {
                // v1.4.1: more=true — порция обрезана по размеру, у пира есть
                // продолжение (догоним следующим GetBlocks)
                let short_batch = blocks.len() < MAX_BLOCKS_PER_MSG && !more;
                acc.extend(blocks);
                let last = acc.last().map(|b| b.header.height).unwrap_or(0);
                if last >= peer_height || short_batch {
                    break;
                }
                send_msg(&mut w, &PeerMsg::GetBlocks { from_height: last + 1 }).await?;
            }
            Ok(Ok(Some(MsgIn::Junk(s, salv)))) => {
                if let Some(PeerMsg::Blocks { blocks, more }) = salv
                    .into_iter()
                    .find(|m| matches!(m, PeerMsg::Blocks { .. }))
                {
                    let short_batch = blocks.len() < MAX_BLOCKS_PER_MSG && !more;
                    acc.extend(blocks);
                    let last = acc.last().map(|b| b.header.height).unwrap_or(0);
                    if last >= peer_height || short_batch {
                        break;
                    }
                    send_msg(&mut w, &PeerMsg::GetBlocks { from_height: last + 1 }).await?;
                    continue;
                }
                junk += 1;
                if junk > MAX_JUNK_STREAK {
                    return Err(ChainError::Invalid(format!(
                        "fast-sync: мусорных строк {junk} подряд от пира: [пир прислал: {s}]"
                    )));
                }
                continue;
            }
            Ok(Ok(Some(_))) => continue,
        }
    }
    if acc.is_empty() || acc[0].hash != genesis {
        return Err(ChainError::Io("fast-sync: кусок блоков не начинается с genesis".into()));
    }

    // применяем: цепочка чекпоинтов + снапшот + блоки (внутри полная проверка)
    let (replaced, cp_height) = {
        let mut c = node.chain.write().await;
        let r = c.replace_with_checkpoint(acc, &cps, &accounts)?;
        (r, last_cp.height)
    };
    if replaced {
        node.note_own_height(node.chain.read().await.height());
        node.persist_chain().await;
        node.rewrite_all_block_files().await;
        node.store_consumed_checkpoints(&cps, cp_height, accounts).await;
        crate::status!(
            "[{}] БЫСТРЫЙ СИНК: чекпоинт {} (кворум {} подписей), высота {} — префикс по хэш-цепочке, хвост валидирован полностью",
            node.name,
            cp_height,
            last_cp.signatures.len(),
            node.chain.read().await.height()
        );
        node.sync_checkpoints_after_growth().await;
        // шаг Г: запустить фоновую сборку zk-эпох для новых чекпоинтов
        node.spawn_epoch_zk_builds().await;
    }
    Ok(cp_height)
}

/// Шаг Г: вход «без истории». Чекпоинты с zk-эпохами уже получены — они
/// проверяются ЦЕЛИКОМ (подписи, составы, корни, доказательства шагов,
/// пересчёт стартовых корней из генезиса/снапшотов). v1.5.9: у узла-пира
/// хранится ОКНО чекпоинтов — вход по якорю (кворум собственного состава
/// якоря + подпись генезис-валидатора; эпохи после якоря — полный контроль).
/// Снапшот берётся из последнего чекпоинта; запрашиваются ТОЛЬКО блоки
/// хвоста (после чекпоинта) — история [1..=cp_height] не передаётся вовсе.
async fn fast_sync_historyless(
    node: &Arc<Node>,
    reader: &mut BufReader<ReadHalf<TcpStream>>,
    w: &mut WriteHalf<TcpStream>,
    cps: Vec<crate::checkpoint::Checkpoint>,
    genesis_validators: &[String],
    genesis: &str,
    peer_height: u64,
) -> ChainResult<u64> {
    let genesis_accounts = {
        let c = node.chain.read().await;
        c.genesis_accounts()
    };
    let last_cp = crate::checkpoint::verify_checkpoint_chain_zk_window(
        &genesis_accounts,
        genesis_validators,
        genesis,
        &cps,
    )?;
    let zk = last_cp
        .zk_epoch
        .as_ref()
        .ok_or_else(|| ChainError::invalid("последний чекпоинт без zk-эпохи"))?;
    let accounts = zk.zk_snap.clone();
    if crate::state::state_root(&accounts) != last_cp.state_root {
        return Err(ChainError::invalid(
            "fast-sync: state_root снапшота эпохи не совпал с подписанным",
        ));
    }
    let cp_height = last_cp.height;
    let epochs = cps.len();
    let steps: usize = cps
        .iter()
        .filter_map(|cp| cp.zk_epoch.as_ref())
        .map(|zk| zk.steps.len())
        .sum();

    // хвост: блоки ПОСЛЕ чекпоинта
    send_msg(w, &PeerMsg::GetBlocks { from_height: cp_height + 1 }).await?;
    let mut tail: Vec<Block> = Vec::new();
    let mut junk: u32 = 0; // v1.3.22
    // v1.4.1: буфер строки — вне read_msg (последовательное чтение)
    let mut line: Vec<u8> = Vec::new();
    loop {
        match timeout(READ_TIMEOUT, read_msg(reader, &mut line)).await {
            Err(_) => return Err(ChainError::Io("fast-sync: таймаут ожидания хвоста".into())),
            Ok(Err(e)) => return Err(e),
            Ok(Ok(None)) => return Err(ChainError::Io("fast-sync: пир закрыл соединение".into())),
            Ok(Ok(Some(MsgIn::Msg(PeerMsg::Blocks { blocks, more })))) => {
                // v1.4.1: more=true — порция обрезана по размеру, у пира есть
                // продолжение (догоним следующим GetBlocks)
                let short_batch = blocks.len() < MAX_BLOCKS_PER_MSG && !more;
                tail.extend(blocks);
                let last = tail.last().map(|b| b.header.height).unwrap_or(0);
                if last >= peer_height || short_batch {
                    break;
                }
                send_msg(w, &PeerMsg::GetBlocks { from_height: last + 1 }).await?;
            }
            Ok(Ok(Some(MsgIn::Junk(s, salv)))) => {
                if let Some(PeerMsg::Blocks { blocks, more }) = salv
                    .into_iter()
                    .find(|m| matches!(m, PeerMsg::Blocks { .. }))
                {
                    let short_batch = blocks.len() < MAX_BLOCKS_PER_MSG && !more;
                    tail.extend(blocks);
                    let last = tail.last().map(|b| b.header.height).unwrap_or(0);
                    if last >= peer_height || short_batch {
                        break;
                    }
                    send_msg(w, &PeerMsg::GetBlocks { from_height: last + 1 }).await?;
                    continue;
                }
                junk += 1;
                if junk > MAX_JUNK_STREAK {
                    return Err(ChainError::Invalid(format!(
                        "fast-sync: мусорных строк {junk} подряд от пира: [пир прислал: {s}]"
                    )));
                }
                continue;
            }
            Ok(Ok(Some(_))) => continue,
        }
    }
    if tail.is_empty() {
        return Err(ChainError::Io(
            "fast-sync: у пира нет хвоста после чекпоинта (вход ровно на высоте \
             чекпоинта прототипом не поддерживается — дождитесь следующего блока)"
                .into(),
        ));
    }

    // применяем: zk-цепочка эпох + снапшот + хвост (внутри полная проверка)
    let replaced = {
        let mut c = node.chain.write().await;
        c.replace_with_epoch(tail, &cps)?
    };
    if replaced {
        node.note_own_height(node.chain.read().await.height());
        node.persist_chain().await;
        node.rewrite_all_block_files().await;
        node.store_consumed_checkpoints(&cps, cp_height, accounts).await;
        crate::status!(
            "[{}] БЕЗ ИСТОРИИ: чекпоинт {} (кворум {} подписей, zk-эпох: {}, шагов доказательств: {}), \
             высота {} — блоки до чекпоинта не запрашивались",
            node.name,
            cp_height,
            last_cp.signatures.len(),
            epochs,
            steps,
            node.chain.read().await.height()
        );
        node.sync_checkpoints_after_growth().await;
        node.spawn_epoch_zk_builds().await;
    }
    Ok(cp_height)
}

/// Отправить подписанный heartbeat текущему пиру. Узел без ключа не пингует:
/// ему нечем доказать живость валидатора.
async fn send_ping(node: &Arc<Node>, w: &mut WriteHalf<TcpStream>) -> ChainResult<()> {
    let Some(kp) = &node.keypair else {
        return Ok(());
    };
    let addr = kp.address();
    let ts = crate::now_ms();
    let payload = heartbeat_payload(&addr, ts);
    let sig = kp.sign(payload.as_bytes());
    send_msg(
        w,
        &PeerMsg::Ping {
            addr,
            ts,
            sig,
        },
    )
    .await
}

/// Проверить входящий heartbeat: подпись обязана восстанавливаться в заявленный
/// адрес, а ts — быть около текущего времени (± HEARTBEAT_TS_TOLERANCE_MS,
/// защита от бесконечного повтора перехваченных пингов).
fn verify_ping(addr: &str, ts: u64, sig: &str) -> bool {
    if addr.is_empty() || sig.is_empty() {
        return false;
    }
    let now = crate::now_ms();
    let skew = now.saturating_sub(ts).max(ts.saturating_sub(now));
    if skew > crate::node::HEARTBEAT_TS_TOLERANCE_MS {
        return false;
    }
    let payload = heartbeat_payload(addr, ts);
    crate::crypto::recover_address(payload.as_bytes(), sig)
        .map(|rec| rec == addr)
        .unwrap_or(false)
}

/// Хост из «ip:port» (скобки IPv6 снимаются).
fn host_of(addr: &str) -> &str {
    addr.rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(addr)
        .trim_start_matches('[')
        .trim_end_matches(']')
}

/// «Неуказанный» хост в анонсируемом listen-адресе (сервер слушает на всех
/// интерфейсах и публикует «0.0.0.0:порт» дословно) для подключения бесполезен:
/// Windows сразу даёт os error 10049, Linux молча бьёт в localhost. Заменяем
/// хост на тот, с которого пир реально подключился: на одной машине это
/// 127.0.0.1 (второй рабочий маршрут к тому же узлу), из сети — его настоящий
/// адрес. Годный адрес возвращается как есть; None — адрес бесполезен,
/// не добавлять и не дозваниваться.
/// v1.5.14.4 (зеркало фиксa v1.5.11.9): ЛОКАЛЬНЫЙ хост в анонсе удалённого
/// пира бесполезен так же, как «0.0.0.0»: узел за NAT, слушающий только
/// 127.0.0.1:порт и публикующий его дословно, заставлял нас анонсировать
/// блоки СОБСТВЕННОМУ лупбэку (инцидент 6.12.2026: n1 хранил адрес n2 как
/// 127.0.0.1:7003 — короткие анонсы блоков n1→n2 не доходили никогда).
/// Если пир подключился НЕ с лупбэка — берём адрес подключения, как для
/// «0.0.0.0». Пир с того же лупбэка (наша машина) — оставляем как есть.
pub fn normalize_announced_addr(listen: &str, source_host: &str) -> Option<String> {
    let (h, port) = listen.rsplit_once(':')?;
    let h = h.trim_start_matches('[').trim_end_matches(']');
    let unspecified = h.is_empty() || h == "0.0.0.0" || h == "::";
    let loopback = h == "127.0.0.1" || h == "::1" || h.eq_ignore_ascii_case("localhost");
    let src = source_host.trim_start_matches('[').trim_end_matches(']');
    let src_loopback = src == "127.0.0.1" || src == "::1";
    if !(unspecified || (loopback && !src_loopback)) {
        return Some(listen.to_string());
    }
    if src.is_empty() || src == "0.0.0.0" || src == "::" {
        return None;
    }
    Some(format!("{src}:{port}"))
}

/// Основная сессия с пиром: handshake, discovery, синк, обработка анонсов,
/// heartbeat-пинги.
///
/// С валидаторами новой версии сессия живёт бесконечно — её держит
/// heartbeat (раз в HEARTBEAT_SECS), и maintenance-цикл не пересоздаёт
/// соединения. С репликами/старыми exe — как раньше: до 30 с idle-таймаута,
/// затем переподключение.
async fn handle_conn(node: Arc<Node>, stream: TcpStream) -> ChainResult<()> {
    stream.set_nodelay(true).ok();
    // адрес пира (до split): точка подключения — единственный ГАРАНТИРОВАННО
    // достижимый с нашей стороны путь к нему (listen за NAT может не отвечать)
    let peer_dial: String = stream
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_default();
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::with_capacity(64 * 1024, r);

    // ── наш Hello
    let (my_height, genesis) = {
        let c = node.chain.read().await;
        (c.height(), c.genesis_hash())
    };
    send_msg(
        &mut w,
        &PeerMsg::Hello {
            height: my_height,
            name: node.name.clone(),
            listen_addr: node.p2p_addr.clone(),
            genesis: genesis.clone(),
            addr: node.address(),
        },
    )
    .await?;

    let mut hello_replied = false;
    // у пира ДРУГАЯ конфигурация сети (genesis не совпал) — с ним не синхронизируемся
    let mut alien = false;
    // высота пира из последнего Hello (цель синка)
    let mut peer_height: Option<u64> = None;
    // мы запросили блоки и ждём
    let mut expecting = false;
    let mut acc: Vec<Block> = Vec::new();
    // v1.4.1: буфер ЧИТАЕМОЙ строки живёт в сессии: select! отменяет
    // незавершённое чтение каждые POLL_SECS, и раньше байты уже съеденной
    // части строки терялись вместе с будущим — следующее чтение начиналось
    // с середины чужого сообщения («мусорная строка» на больших ответах
    // Blocks). Теперь частичная строка переживает отмену и дочитывается
    // следующим вызовом read_msg. ДЕТАЛИ И ДИАГНОЗ — в доке read_msg.
    let mut rx_line: Vec<u8> = Vec::new();
    // идентификация пира (из его Hello): P2P-адрес и заявленный валидаторский адрес
    let mut peer_listen: Option<String> = None;
    let mut peer_validator: Option<String> = None;
    // v1.5.9.1: СТАБИЛЬНЫЙ ключ пира для карты высот/карантина. Входящее
    // соединение имеет эфемерный порт (при каждом переподключении новый) —
    // по нему карантин не узнает пира повторно. Объявленный в Hello
    // listen-адрес, нормализованный хостом подключения, стабилен для
    // устройства; до Hello — peer_dial (единственное, что известно).
    let stable_peer_key = |peer_listen: &Option<String>, peer_dial: &str| -> String {
        peer_listen
            .as_deref()
            .and_then(|l| normalize_announced_addr(l, host_of(peer_dial)))
            .unwrap_or_else(|| peer_dial.to_string())
    };
    // v1.3.12: счётчик неудачных инкрементальных догонов. GetBlocks в живой
    // сессии получает ответ ВКЛЮЧИТЕЛЬНО с запрошенной высоты — если просить
    // «с нашей вершины», ответ начинается с нашего же блока и НЕ содержит
    // genesis, поэтому скармливать его replace_with (v1.3.11) было ошибкой:
    // «replace: invalid: чужой genesis не совпадает с нашим» на каждом тике,
    // узел навсегда отставал. Теперь просим с tip+1 и прикладываем append'ом;
    // если не сложилось — считаем попытку и после POLL_APPEND_ATTEMPTS
    // откатываемся на полный ресинк (replace от genesis), он надёжнее.
    let mut poll_fails: u32 = 0;
    // v1.5.15 (ANDROID): момент последнего запуска fast_sync из опроса
    // (реплика без ключа) — меж попытками пауза, чтобы не штормить пира
    // переподключениями на каждом тике.
    let mut last_fast_attempt: Option<std::time::Instant> = None;
    // v1.5.9.1: полный ресинк от genesis в этой сессии уже пробовали. Если
    // после него порция пира ВНОВЬ не стыкуется (пир не может отдать историю,
    // продолжающую нашу: узел «без истории» чужого стенда, чужой форк без
    // genesis) — пир отстраняется от синка (карантин), вместо вечного цикла
    // «форк → ресинк → форк», который к тому же держал порог скрепления на
    // чужой высоте (лог: «порция пира от высоты 341…» на каждом тике).
    let mut resync_tried = false;
    // v1.3.22: счётчик ПОДРЯД идущих мусорных строк в сессии. Строка, не
    // разобравшаяся в PeerMsg, больше не рвёт сессию (на порту может
    // отвечать не наш протокол — старый exe/чужой сервис/туннель);
    // кадрирование цело. Валидная строка сбрасывает счётчик, больше
    // MAX_JUNK_STREAK подряд — сессия рвётся (защита от вечного мусора).
    let mut junk_streak: u32 = 0;
    // v1.3.23: с какого момента ждём Blocks после GetBlocks (EXPECTING_TIMEOUT).
    let mut expecting_since: Option<std::time::Instant> = None;
    // v1.3.23: спасённые из мусорных строк сообщения — обрабатываются как
    // обычные, в порядке поступления (перед чтением новой строки).
    let mut pending: std::collections::VecDeque<PeerMsg> = std::collections::VecDeque::new();
    // тикер heartbeat: раз в HEARTBEAT_SECS шлём подписанный Ping.
    // Первый тик интервала срабатывает мгновенно — расходуем его сразу:
    // только что открыли сессию, Hello уже доказал живость канала.
    let mut ping_tick = tokio::time::interval(Duration::from_secs(crate::node::HEARTBEAT_SECS));
    ping_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    ping_tick.tick().await;

    // v1.3.11: опрос пира в живой сессии. Пока не ждём Blocks (expecting),
    // раз в POLL_SECS просим у пира блоки от нашей высоты. Ответ «пусто»
    // (нет новых) и unsolicited-игнор нас не ломают: GetBlocks — обычное
    // сообщение протокола, его понимают все узлы начиная с ранних версий.
    // Именно так узел за NAT узнаёт, что peer ушёл вперёд, не полагаясь
    // на анонсы (которые за NAT до него не дойдут) и не прибегая к разрыву
    // живой сессии ради нового Hello.
    let mut poll_tick = tokio::time::interval(POLL_SECS);
    poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    poll_tick.tick().await;

    let res = loop {
        // v1.3.23: сначала спасённые из мусора сообщения — они уже прочитаны
        let msg = if let Some(m) = pending.pop_front() {
            m
        } else {
            tokio::select! {
            _ = ping_tick.tick() => {
                // пингуем только валидаторов новой версии: им наши пинги нужны
                // для честного «в сети». Реплики и старые exe получают сессию
                // с прежним поведением (30 с idle-таймаут).
                if peer_validator.is_some() {
                    if let Err(e) = send_ping(&node, &mut w).await {
                        break Err(e);
                    }
                }
                continue;
            }
            k = node.poll_kick.notified() => {
                // v1.5.14.5 (зеркало v1.5.11.10): seal-цикл пропускает чужой
                // ход и просит свежие блоки СЕЙЧАС (внеплановый GetBlocks
                // вместо 2-с тика). reset() делает следующий тик немедленным:
                // штатная ветка опроса ниже сама проверит expecting/стрим/
                // чужую сеть и отправит GetBlocks от корректной высоты.
                poll_tick.reset();
                continue;
            }
            _ = poll_tick.tick() => {
                // опрос только в живой сессии не с чужой сетью; не мешаем
                // идущему ресинку (expecting) и не спамим репликам, от которых
                // блоков не будет (peer_validator не задан). Пока идёт БЫСТРЫЙ
                // синк (шаг Б) — молчим: параллельный старый путь лишь
                // перегонял бы быстрый и портил демонстрацию пути.
                // v1.3.23: страховка «зависшего» expecting СТАЛА таймером:
                // ответ пира потерялся/пришёл мусором — снимаем ожидание,
                // копим попытку (после POLL_APPEND_ATTEMPTS уйдём в полный
                // ресинк) и спрашиваем заново на следующем тике. Раньше
                // expecting висел навсегда — узел замолкал до рестарта (n3).
                if expecting && expecting_since.is_some_and(|t| t.elapsed() > EXPECTING_TIMEOUT) {
                    expecting = false;
                    expecting_since = None;
                    peer_height = None;
                    acc.clear();
                    poll_fails += 1;
                    crate::status!(
                        "[{}] poll: ответ на GetBlocks не пришёл за {} с — повторю запрос (неудач: {poll_fails})",
                        node.name,
                        EXPECTING_TIMEOUT.as_secs()
                    );
                    if poll_fails >= POLL_APPEND_ATTEMPTS + 1 {
                        // ответов нет стабильно — просим полную цепь (replace решит)
                        // v1.5.15 (ANDROID): реплика БЕЗ КЛЮЧА (телефон) полную
                        // цепь не запрашивает — её вход только через быстрый
                        // синк; просто ждём следующего тика опроса.
                        poll_fails = 0;
                        if node.keypair.is_some() {
                            if let Err(e) = send_msg(&mut w, &PeerMsg::GetBlocks { from_height: 0 }).await {
                                break Err(e);
                            }
                            peer_height = Some(node
                                    .best_peer_height
                                    .load(Ordering::Relaxed)
                                    .max(node.chain.read().await.height()));
                            expecting = true;
                            expecting_since = Some(std::time::Instant::now());
                            acc.clear();
                        }
                    }
                    continue;
                }
                if !alien && !expecting && peer_validator.is_some()
                    && !node.is_sync_quarantined(&stable_peer_key(&peer_listen, &peer_dial))
                    && !node.fast_sync_busy.load(Ordering::SeqCst)
                {
                    // Просим СТРОГО НОВЫЕ блоки: с tip+1, не с tip — иначе
                    // сервер отвечает ВКЛЮЧИТЕЛЬНО с tip, порция начинается
                    // с нашего же блока, genesis в ней нет, и replace_with
                    // (v1.3.11) падал на каждом опросе — узел за NAT
                    // оставался позади навсегда, а консоль засорялась
                    // «replace: invalid: чужой genesis не совпадает с нашим».
                    let from = node.chain.read().await.height() + 1;
                    // v1.5.15 (ANDROID): реплика БЕЗ КЛЮЧА (телефон) при большом
                    // отставании историю не выкачивает. Инкрементальный догон
                    // от genesis валидирует каждый блок по одному и на каждой
                    // чекпоинтной высоте плодит работу — телефон замирал на
                    // десятках тысяч блоков (лог n1 31.12.2026: останов на
                    // 78271). Вместо этого — быстрый синк (чекпоинты + снапшот
                    // + хвост), история до чекпоинта не запрашивается вовсе.
                    let gap = node
                        .best_peer_height
                        .load(Ordering::Relaxed)
                        .saturating_sub(from.saturating_sub(1));
                    if node.keypair.is_none() && gap >= crate::checkpoint::CHECKPOINT_INTERVAL {
                        // Не чаще раза в 5 с: неудачный быстрый синк открывает
                        // короткое соединение — не превращаем опрос в шторм
                        // переподключений к пиру.
                        let now = std::time::Instant::now();
                        let cooled = last_fast_attempt
                            .map(|t| now.duration_since(t) >= Duration::from_secs(5))
                            .unwrap_or(true);
                        if cooled {
                            last_fast_attempt = Some(now);
                            let node2 = node.clone();
                            let dial = peer_dial.clone();
                            let target = node.best_peer_height.load(Ordering::Relaxed);
                            tokio::spawn(async move {
                                match fast_sync_once(&node2, &dial, target).await {
                                    Ok(_h) => {} // успех залогирован внутри
                                    Err(e) => {
                                        if !is_benign(&e) {
                                            crate::status!("[{}] fast-sync: {e} — повторю на следующем тике", node2.name);
                                        }
                                    }
                                }
                            });
                        }
                        continue;
                    }
                    if let Err(e) = send_msg(
                        &mut w,
                        &PeerMsg::GetBlocks { from_height: from },
                    )
                    .await
                    {
                        break Err(e);
                    }
                    peer_height = Some(from.saturating_sub(1)); // цель: высота вершины пира
                    expecting = true;
                    expecting_since = Some(std::time::Instant::now());
                    acc.clear();
                }
                continue;
            }
            m = read_msg(&mut reader, &mut rx_line) => match m {
                Ok(None) => break Ok(()),
                Ok(Some(MsgIn::Msg(m))) => {
                    junk_streak = 0; // валидная строка протокола — мусор кончился
                    m
                }
                Ok(Some(MsgIn::Junk(s, salv))) => {
                    // v1.3.23: salvage — в мусорной строке могут лежать ЦЕЛЫЕ
                    // объекты протокола (склейка двух писателей у пира/туннеля):
                    // обрабатываем их как обычные сообщения; счётчик мусора
                    // сбрасываем — валидные данные получены.
                    if !salv.is_empty() {
                        junk_streak = 0;
                        for m in salv {
                            pending.push_back(m);
                        }
                        crate::status!(
                            "[{}] peer {peer_dial}: мусорная строка со спасёнными сообщениями ({}): [пир прислал: {s}]",
                            node.name,
                            pending.len()
                        );
                        continue;
                    }
                    junk_streak += 1;
                    crate::status!(
                        "[{}] peer {peer_dial}: мусорная строка {junk_streak}/{MAX_JUNK_STREAK}: [пир прислал: {s}]",
                        node.name
                    );
                    if junk_streak > MAX_JUNK_STREAK {
                        break Err(ChainError::Invalid(format!(
                            "мусорных строк {junk_streak} подряд — на порту не наш протокол, сессия закрыта"
                        )));
                    }
                    continue;
                }
                Err(e) => break Err(e),
            }
            }
        };
        match msg {
            PeerMsg::Hello { height, listen_addr, genesis: peer_genesis, addr, name, .. } => {
                // регистрируем P2P-адрес пира, чтобы анонсы шли в обе стороны.
                // Анонс «0.0.0.0:порт» (серверный узел) чиним на адрес, с
                // которого пир реально подключился, — см. normalize_announced_addr
                if !listen_addr.is_empty() {
                    if let Some(fixed) = normalize_announced_addr(&listen_addr, host_of(&peer_dial)) {
                        if fixed != node.p2p_addr {
                            node.add_peer(fixed).await;
                        }
                    }
                    peer_listen = Some(listen_addr);
                }
                peer_validator = if addr.is_empty() { None } else { Some(addr) };
                // чужая конфигурация: genesis обязан совпадать, иначе «две сети»
                if !peer_genesis.is_empty() && peer_genesis != genesis {
                    alien = true;
                    node.warn_genesis_mismatch(&peer_genesis, &name).await;
                }
                if !hello_replied {
                    hello_replied = true;
                    send_msg(
                        &mut w,
                        &PeerMsg::Hello {
                            height: my_height,
                            name: node.name.clone(),
                            listen_addr: node.p2p_addr.clone(),
                            genesis: genesis.clone(),
                            addr: node.address(),
                        },
                    )
                    .await?;
                    send_msg(&mut w, &PeerMsg::GetPeers).await?;
                }
                let my_now = node.chain.read().await.height();
                // v1.3.11: фиксируем высоту пира — если он выше, is_my_turn
                // откажет скреплять, пока не досмотрим его блоки (анти-форк).
                // v1.5.9.1: по стабильному ключу пира (порог возобновляемый,
                // карантинный пир порог не поднимает).
                if !alien && height > my_now {
                    let pk = stable_peer_key(&peer_listen, &peer_dial);
                    node.note_peer_height_from(&pk, height);
                }
                if !alien
                    && height > my_now
                    && !expecting
                    && !node.is_sync_quarantined(&stable_peer_key(&peer_listen, &peer_dial))
                {
                    // peer выше. Шаг Б: отставание ≥ интервала чекпоинтов —
                    // быстрый синк отдельным соединением (чекпоинты + снапшот +
                    // префикс по хэш-цепочке + полный хвост). Он сам решает,
                    // быстрее ли старого пути; при неудаче остаётся обычный
                    // ресинк по тикам опроса. Малое отставание — старый путь.
                    let gap = height - my_now;
                    if gap >= crate::checkpoint::CHECKPOINT_INTERVAL && !peer_dial.is_empty() {
                        let node2 = node.clone();
                        let dial = peer_dial.clone();
                        let target = height;
                        tokio::spawn(async move {
                            match fast_sync_once(&node2, &dial, target).await {
                                Ok(_h) => {} // успех залогирован внутри
                                Err(e) => {
                                    if !is_benign(&e) {
                                        crate::status!("[{}] fast-sync: {e} — остаёмся на обычном синке", node2.name);
                                    }
                                }
                            }
                        });
                    } else {
                        // peer выше — просим всю цепочку (replace-подход)
                        send_msg(&mut w, &PeerMsg::GetBlocks { from_height: 0 }).await?;
                        peer_height = Some(height);
                        expecting = true;
                        expecting_since = Some(std::time::Instant::now());
                        acc.clear();
                    }
                }
            }
            PeerMsg::NewTx { tx } => {
                if alien {
                    continue; // транзакция чужой сети — игнорируем
                }
                match node.accept_remote_tx(&tx).await {
                    Ok(id) => {
                        // gossip дальше: получатели гасят дубликаты приёмом
                        crate::p2p::announce_tx(&node, &tx).await;
                        crate::status!(
                            "[{}] принята транзакция {} от сети",
                            node.name,
                            &id[..16.min(id.len())]
                        );
                    }
                    Err(e) => {
                        // дубликат — штатный шум gossip; остальное — честный отказ
                        if !format!("{e}").contains("уже в") {
                            crate::status!("[{}] транзакция от сети отклонена: {e}", node.name);
                        }
                    }
                }
            }
            PeerMsg::Ping { addr, ts, sig } => {
                // живость принимаем только за ПОДПИСАННЫЙ ping: адрес
                // обязан восстанавливаться из ECDSA-подписи. Без этого
                // кто угодно мог бы выдавать себя за валидатора.
                if verify_ping(&addr, ts, &sig) {
                    if let Some(l) = &peer_listen {
                        node.touch_heartbeat(addr, l.clone()).await;
                    }
                }
            }
            PeerMsg::GetBlocks { from_height } => {
                // v1.4.1: порция режется не только по ЧИСЛУ блоков, но и по
                // РАЗМЕРУ сериализации (SOFT_PAYLOAD_BYTES). Блоки с
                // чат-транзакциями (личный кабинет) во много раз тяжелее
                // пустых: лимитные 1000 таких блоков ОДНОЙ строкой превышали
                // бы транспортный лимит MAX_LINE_BYTES — у получателя сессия
                // умирала ошибкой «сообщение слишком большое». Теперь режем
                // заранее и помечаем more=true: получатель догонит
                // продолжением (GetBlocks от last+1), как и для полного
                // счётного куска. Пустым блокам (~600 байт) лимит не мешает:
                // 1000 блоков ≈ 600 КБ — проходят целиком, поведение как в 1.4.0.
                let (chunk, more) = {
                    let c = node.chain.read().await;
                    let all = c.blocks();
                    // высота — первоклассный ключ (шаг Г: у цепи «без истории»
                    // индекс ≠ высота): первый блок с высотой ≥ запрошенной
                    let start = all.partition_point(|b| b.header.height < from_height);
                    let end = (start + MAX_BLOCKS_PER_MSG).min(all.len());
                    let mut take = 0usize;
                    let mut budget = SOFT_PAYLOAD_BYTES;
                    for b in &all[start..end] {
                        let sz = serde_json::to_string(b)
                            .map(|s| s.len() + 1)
                            .unwrap_or(usize::MAX);
                        if take > 0 && sz > budget {
                            break;
                        }
                        budget = budget.saturating_sub(sz);
                        take += 1;
                    }
                    (
                        all[start..start + take].to_vec(),
                        start + take < all.len(),
                    )
                };
                send_msg(&mut w, &PeerMsg::Blocks { blocks: chunk, more }).await?;
            }
            PeerMsg::Blocks { blocks, more } => {
                if !expecting {
                    continue; // unsolicited — игнорируем
                }
                if blocks.is_empty() {
                    // v1.3.12: «новых блоков нет» — и это ОТВЕТ, а не сбой:
                    // сбрасываем ожидание и счётчик неудач, следующий опрос
                    // снова спросит tip+1. Пустой ответ ПРИ ВЫСОКОЙ ЦЕЛИ —
                    // пир не отдал кусок: тоже не «залипаем», позже спросим
                    // снова (или откатимся на полный ресинк по счётчику).
                    poll_fails = 0;
                    expecting = false;
                    expecting_since = None;
                    peer_height = None;
                    continue;
                }
                let short_batch = blocks.len() < MAX_BLOCKS_PER_MSG && !more;
                acc.extend(blocks);
                let last = acc.last().expect("acc не пуст").header.height;
                let target = peer_height.unwrap_or(0);
                // v1.3.11: пир показал блоки выше нашей вершины — фиксируем
                // его высоту (анти-форк-блокировка seal, пока не догоним).
                // v1.5.9.1: по стабильному ключу пира — порог возобновляемый.
                if last > node.chain.read().await.height() {
                    let pk = stable_peer_key(&peer_listen, &peer_dial);
                    node.note_peer_height_from(&pk, last);
                }
                // v1.5.9.1: предохранитель памяти. Порция копится в acc до
                // конца стрима пира; пир с огромной/чужой историей (или врёт)
                // не должен раздувать её бесконечно. Сессия рвётся —
                // maintenance переподключится, карантин при необходимости
                // отстранит пир от синка.
                if acc.len() > MAX_SYNC_ACC_BLOCKS {
                    break Err(ChainError::Invalid(format!(
                        "пир прислал порцию длиннее {MAX_SYNC_ACC_BLOCKS} блоков — сессия закрыта (защита памяти)"
                    )));
                }
                // v1.3.11: при опросе по POLL_SECS порция до 1000 блоков —
                // это уже ВЕСЬ ответ (peer сейчас не выше), а не «кусок
                // длиннее цели». Раньше условие «last >= target» прикрывало
                // только полный ресинк по Hello; теперь добавляем и признак
                // «короткой порции» (меньше лимита сообщения) — дожимать
                // GetBlocks дальше бессмысленно, сервер отдал всё, что есть.
                if acc.len() as u64 >= target + 1 || last >= target || short_batch {
                    // v1.3.12: ВЕСЬ ответ на poll — прикладываем к вершине
                    // ИНКРЕМЕНТАЛЬНО. Порция начинается с блоков СТРОГО ПОСЛЕ
                    // нашей вершины (мы просили tip+1), поэтому append
                    // применяет полную валидацию каждого блока (подпись,
                    // очередь PoA, каденс, prev_hash) — никакого
                    // «сборного» состояния. replace_with оставляем только
                    // полному ресинку от Hello/пропуска куска: он принимает
                    // лишь БОЛЕЕ ДЛИННУЮ цепь и переписывает всё от genesis.
                    let my_tip = node.chain.read().await.height();
                    let mut first = acc.first().expect("acc не пуст").header.height;
                    // v1.3.14: порция НЕ с нашей вершины и НЕ с нашего genesis —
                    // это ответ ЧУЖОЙ сети (пир с другим genesis, уже помечен
                    // alien): replace_with всё равно отклонит его «invalid»,
                    // а на каждом тике ресинка этот шум замусоривал лог.
                    // Молча выбрасываем порцию и выходим из ожидания.
                    if first != my_tip + 1
                        && first == 0
                        && acc.first().expect("acc не пуст").hash
                            != node.chain.read().await.genesis_hash()
                    {
                        poll_fails = 0;
                        acc.clear();
                        expecting = false;
                        expecting_since = None;
                        peer_height = None;
                        continue;
                    }
                    // v1.3.21 «безобидное перекрытие»: порция начинается НИЖЕ
                    // нашей вершины (first <= my_tip). Так бывает, когда ответ
                    // продолжения догона пришёл после того, как те же блоки
                    // уже приросли другим путём (gossip NewBlock, прошлое
                    // приложение порции), или полный ресинк вернул нашу же
                    // цепь. Если блоки ОБЩИХ высот совпадают хэш-в-хэш — это
                    // НЕ форк: перекрытие отбрасывается, хвост прикладывается
                    // штатным append (полная валидация). Раньше такой ответ
                    // объявлялся форком: пауза скрепления, копание неудач и
                    // полный ресинк с replace всей цепи от genesis — тысячи
                    // блоков повторной валидации и потерянные снапшоты
                    // чекпоинтов. Расхождение хотя бы на одном блоке общих
                    // высот — настоящий форк, его разбирает ветка ниже.
                    if first <= my_tip {
                        let common = acc.len().min((my_tip - first + 1) as usize);
                        let mut same = true;
                        {
                            let c = node.chain.read().await;
                            for (i, h) in (first..first + common as u64).enumerate() {
                                match (acc.get(i), c.block_by_height(h)) {
                                    (Some(pb), Some(ub)) if pb.hash == ub.hash => {}
                                    _ => {
                                        same = false;
                                        break;
                                    }
                                }
                            }
                        }
                        if same {
                            if acc.len() <= (my_tip - first + 1) as usize {
                                // у пира нет ничего сверх нашей вершины и
                                // общая часть совпала — «нового нет»
                                poll_fails = 0;
                                acc.clear();
                                expecting = false;
                                expecting_since = None;
                                peer_height = None;
                                continue;
                            }
                            let overlap = (my_tip - first + 1) as usize;
                            acc.drain(..overlap);
                            first = my_tip + 1;
                            crate::status!(
                                "[{}] poll: продолжаю с высоты {} (+{} блоков от пира)",
                                node.name,
                                first,
                                acc.len()
                            );
                        }
                    }
                    if first == my_tip + 1 {
                        // Ф1 плана TPS: валидация чужих блоков (подписи tx,
                        // PoA, каденс, state_root) — CPU-работа; guard записи
                        // нельзя унести в spawn_blocking ('static), поэтому
                        // block_in_place: рантайм освобождает воркер для
                        // других задач, пока идёт проверка пачки.
                        let (appended_to, last_err) = {
                            let mut c = node.chain.write().await;
                            cpu_in_place(|| {
                                let mut appended_to = 0usize;
                                let mut last_err = None;
                                for b in &acc {
                                    match c.append(b.clone()) {
                                        Ok(()) => appended_to += 1,
                                        Err(e) => {
                                            last_err = Some(e);
                                            break;
                                        }
                                    }
                                }
                                (appended_to, last_err)
                            })
                        };
                        if appended_to > 0 {
                            poll_fails = 0; // догон успешен — счётчик не копим
                            resync_tried = false; // v1.5.9.1: пир снова стыкуется
                            node.note_own_height(node.chain.read().await.height());
                            crate::status!(
                                "[{}] синхронизирован: высота {} (+{} блоков от сети)",
                                node.name,
                                node.chain.read().await.height(),
                                appended_to
                            );
                            node.persist_chain().await;
                            // при инкрементальном догоне новых файлов мало:
                            // дописываем только их, НЕ переписывая папку целиком
                            for b in acc.iter().take(appended_to) {
                                node.write_block_file(b);
                            }
                            // шаг Б: догон мог пересечь чекпоинтную высоту
                            node.sync_checkpoints_after_growth().await;
        // шаг Г: запустить фоновую сборку zk-эпох для новых чекпоинтов
        node.spawn_epoch_zk_builds().await;
                        }
                        if let Some(e) = last_err {
                            // последовательность оборвалась на невалидном блоке:
                            // дошло сколько-то валидных — высота уже выросла,
                            // на следующем тике опрос продолжит с новой вершины;
                            // если НЕ приросло ни одного — это «не стыкуется»,
                            // копим попытку и при необходимости уходим в ресинк
                            if appended_to == 0 {
                                poll_fails += 1;
                                // анти-форк: цепь пира разошлась с нашей —
                                // до ресинка скреплять нельзя, иначе углубим форк
                                node.pause_sealing_for_fork();
                                crate::status!(
                                    "[{}] poll: блок {} не принялся к вершине: {e}",
                                    node.name, first
                                );
                            } else {
                                // приросли к чужой цепи — форк resolved
                                node.clear_fork_pause();
                                crate::status!(
                                    "[{}] poll: досмотр {} блоков, далее {}: {e}",
                                    node.name, appended_to, first + (appended_to as u64)
                                );
                            }
                        }
                    } else if first == 0 {
                        // порция от genesis (полный ресинк, GetBlocks from_height: 0) —
                        // replace принимает только более длинную цепь.
                        // v1.5.14.5 (зеркало v1.5.11.10): валидация кандидата
                        // (десятки тысяч блоков — подписи пропозеров, все
                        // подписи tx, каденс, state_root) идёт в spawn_blocking
                        // и БЕЗ блокировки цепи. Раньше replace_with выполнялся
                        // прямо в poll-задаче под write-локом: на время всей
                        // проверки замирали и рантайм, и ВСЕ читатели цепи —
                        // API не отвечал (p95 13 с, «узел недоступен», 112
                        // ошибок HTTP LoadTest'а). Под локом — только подмена.
                        let parts = node.chain.read().await.replacement_parts();
                        let acc_moved = std::mem::take(&mut acc);
                        let validated = cpu_blocking(move || {
                            crate::chain::Blockchain::build_replacement(parts, acc_moved)
                        })
                        .await
                        .and_then(|inner| inner);
                        let replaced: crate::ChainResult<bool> = match validated {
                            Ok(Some(cand)) => {
                                let mut c = node.chain.write().await;
                                // v1.5.14.6 ТАЙ-БРЕЙК ФОРКОВ РАВНОЙ ДЛИНЫ. Пока
                                // критерий был «строго длиннее», две ветви
                                // равной высоты не срастались НИКОГДА: каждый
                                // полный ресинок валидировал кандидат,
                                // отказывал («не длиннее»), пир уходил в
                                // карантин — сеть раскалывалась навсегда
                                // (n1/n2, высоты 30220→37135+, 6-7.12.2026:
                                // оба узла неделями на своих ветвях). Правило
                                // ДЕТЕРМИНИРОВАННОЕ и одинаковое с обеих
                                // сторон: при равной высоте побеждает ветвь
                                // с ЛЕКСИКОГРАФИЧЕСКИ МЕНЬШИМ tip_hash —
                                // оба узла вычисляют один и тот же исход из
                                // одних и тех же данных и сходятся на одной
                                // ветви (проигравшая сторона жертвует свои
                                // форк-блоки — награды остаются в цепи-
                                // победителе, как и при любом форке).
                                if cand.height() > c.height() {
                                    c.install_replacement(cand);
                                    Ok(true)
                                } else if cand.height() == c.height()
                                    && cand.tip_hash() < c.tip_hash()
                                {
                                    c.install_replacement(cand);
                                    Ok(true)
                                } else {
                                    Ok(false)
                                }
                            }
                            Ok(None) => Ok(false),
                            Err(e) => Err(e),
                        };
                        match replaced {
                            Ok(true) => {
                                poll_fails = 0;
                                resync_tried = false; // v1.5.9.1: пир снова стыкуется
                                // анти-форк: цепь заменена на сетевую —
                                // расхождение resolved, скрепление можно вернуть
                                node.clear_fork_pause();
                                // v1.3.11: цепь заменена на более длинную — порог
                                // «кто-то выше» поднимаем до новой вершины (догнали)
                                node.note_own_height(node.chain.read().await.height());
                                crate::status!(
                                    "[{}] синхронизирован: высота {} (ресинк)",
                                    node.name,
                                    node.chain.read().await.height()
                                );
                                node.persist_chain().await;
                                // цепь могла замениться целиком — перезаписываем файлы блоков .kavery
                                node.rewrite_all_block_files().await;
                                // шаг Б: ресинк мог пересечь чекпоинтные высоты
                                node.sync_checkpoints_after_growth().await;
        // шаг Г: запустить фоновую сборку zk-эпох для новых чекпоинтов
        node.spawn_epoch_zk_builds().await;
                            }
                            Ok(false) => {
                                // наша цепь не короче — опрос на следующем тике
                                // сам продолжит с tip+1
                                poll_fails += 1;
                            }
                            Err(e) => {
                                poll_fails += 1;
                                crate::status!("[{}] replace: {e}", node.name);
                            }
                        }
                    } else {
                        // Срединная порция: первый блок НЕ с нашей вершины и НЕ
                        // genesis. До v1.3.18-хф3 она скармливалась replace_with,
                        // чья проверка печатала обманчивое «чужой genesis не
                        // совпадает с нашим» — это не чужая сеть, а ФОРК от
                        // пропуска хода (два узла скрепили одну высоту по-разному).
                        // Копим попытку опроса: после POLL_APPEND_ATTEMPTS уйдём
                        // в полный ресинк от genesis, он спор решает надёжно.
                        poll_fails += 1;
                        // анти-форк: до ресинка скреплять нельзя — наш блок
                        // углубит расхождение и сделает снапшоты эпох недоступнее
                        node.pause_sealing_for_fork();
                        crate::status!(
                            "[{}] poll: порция пира от высоты {} не стыкуется с нашей вершиной {} (форк) — через {} неудачи уйдём в полный ресинк",
                            node.name, first, my_tip, POLL_APPEND_ATTEMPTS
                        );
                        acc.clear();
                        expecting = false;
                        expecting_since = None;
                        peer_height = None;
                    }
                    // v1.3.12: инкрементальный догон сколько-то раз не складывался
                    // (пустые ответы при высокой цели / не стыкуется / replace
                    // отклонил) — уходим в ПОЛНЫЙ ресинк от genesis: самое
                    // надёжное, что умеет протокол, и лог «replace: invalid»
                    // при этом не повторяется (порция начинается с genesis).
                    // v1.5.9.1: ресинк уже пробовали и порция ВНОВЬ не от
                    // genesis — у пира нет истории, стыкующейся с нашей. Карантин
                    // вместо вечного цикла: poll больше не опрашивает его, Hello
                    // не поднимает порог скрепления, порог пересчитывается без
                    // него. Через SYNC_QUARANTINE_MS попытка повторится сама.
                    if poll_fails >= POLL_APPEND_ATTEMPTS {
                        poll_fails = 0;
                        if resync_tried {
                            acc.clear();
                            expecting = false;
                            expecting_since = None;
                            peer_height = None;
                            node.quarantine_peer(
                                &stable_peer_key(&peer_listen, &peer_dial),
                                "история не стыкуется с нашей — полный ресинк не помог",
                            )
                            .await;
                            continue;
                        }
                        // v1.5.15 (ANDROID): реплика БЕЗ КЛЮЧА (телефон) полный
                        // ресинк от genesis не делает (вся история в телефон) —
                        // её путь входа только через быстрый синк (см. ветку
                        // опроса выше: отставание ≥ интервала чекпоинтов
                        // уводит в fast_sync_once). Пир под карантин не
                        // отстраняем: fork-стык для реплики не чинится
                        // ресинком всё равно, следующий тик просто спросит
                        // заново, а Hello перезапустит быстрый синк.
                        if node.keypair.is_none() {
                            acc.clear();
                            expecting = false;
                            expecting_since = None;
                            peer_height = None;
                            continue;
                        }
                        resync_tried = true;
                        send_msg(&mut w, &PeerMsg::GetBlocks { from_height: 0 }).await?;
                        peer_height = Some(node
                                .best_peer_height
                                .load(Ordering::Relaxed)
                                .max(node.chain.read().await.height()));
                        expecting = true;
                        expecting_since = Some(std::time::Instant::now());
                        acc.clear();
                        continue;
                    }
                    acc.clear();
                    expecting = false;
                    expecting_since = None;
                    peer_height = None;
                } else {
                    send_msg(&mut w, &PeerMsg::GetBlocks { from_height: last + 1 }).await?;
                }
            }
            PeerMsg::NewBlock { block } => {
                if alien {
                    continue; // блок чужой сети — игнорируем (уже предупреждены)
                }
                let (my_height, tip) = {
                    let c = node.chain.read().await;
                    (c.height(), c.tip_hash())
                };
                if block.header.height == my_height + 1 && block.header.prev_hash == tip {
                    let before_validators = {
                        let c = node.chain.read().await;
                        c.validators().list().to_vec()
                    };
                    // Ф1 плана TPS: append валидирует чужой блок целиком
                    // (подпись пропозера + подписи всех tx + каденс) —
                    // CPU-работа; guard записи не 'static, поэтому
                    // block_in_place вместо spawn_blocking.
                    let appended = {
                        let mut c = node.chain.write().await;
                        let b = block.clone();
                        cpu_in_place(move || c.append(b))
                    };
                    match appended {
                        Ok(()) => {
                            // v1.3.11: наша цепь выросла — поднимаем порог
                            node.note_own_height(block.header.height);
                            crate::status!(
                                "[{}] принят блок {} от сети",
                                node.name, block.header.height
                            );
                            node.log_validators_changed(&before_validators).await;
                            node.persist_chain().await;
                            // отдельный файл блока .kavery
                            node.write_block_file(&block);
                            // gossip дальше
                            announce_block(&node, &block).await;
                            // шаг Б: блок мог закрыть чекпоинтную высоту
                            node.sync_checkpoints_after_growth().await;
        // шаг Г: запустить фоновую сборку zk-эпох для новых чекпоинтов
        node.spawn_epoch_zk_builds().await;
                            // подпись блока проверена chain.append → если блок от
                            // нашего пира-валидатора, он точно жив
                            let from_peer = peer_validator.as_deref()
                                == Some(block.header.proposer.as_str());
                            if from_peer {
                                if let Some(l) = &peer_listen {
                                    node.touch_heartbeat(
                                        block.header.proposer.clone(),
                                        l.clone(),
                                    )
                                    .await;
                                }
                            }
                        }
                        Err(e) => crate::status!("[{}] чужой блок {}: {e}", node.name, block.header.height),
                    }
                } else if block.header.height > my_height {
                    // пропустили кусок — просим ресинк у отправителя
                    if !expecting {
                        send_msg(&mut w, &PeerMsg::GetBlocks { from_height: 0 }).await?;
                        peer_height = Some(block.header.height);
                        expecting = true;
                        expecting_since = Some(std::time::Instant::now());
                        acc.clear();
                    }
                }
                // старый/повторный блок — игнорируем
            }
            PeerMsg::GetPeers => {
                send_msg(&mut w, &PeerMsg::Peers { peers: node.peers_snapshot().await }).await?;
            }
            PeerMsg::Peers { peers } => {
                // только пополняем список: подключение делает maintenance-цикл.
                // Список пришёл от пира через его сокет — «неуказанные» хосты
                // (0.0.0.0 у его соседей) чиним тем же источником
                let src = host_of(&peer_dial);
                for addr in peers {
                    if addr == node.p2p_addr || addr.is_empty() {
                        continue;
                    }
                    if let Some(fixed) = normalize_announced_addr(&addr, src) {
                        node.add_peer(fixed).await;
                    }
                }
            }
            PeerMsg::GetCheckpointChain { up_to_height } => {
                // шаг Б: отдать цепочку чекпоинтов (усечённую до старшей
                // высоты со снапшотом — без него синк не соберётся)
                let cps = node.checkpoint_chain_upto(up_to_height).await;
                send_msg(&mut w, &PeerMsg::CheckpointChain { checkpoints: cps }).await?;
            }
            PeerMsg::GetSnapshot { height } => {
                let accounts = node.snapshot_at(height).await;
                send_msg(&mut w, &PeerMsg::Snapshot { height, accounts }).await?;
            }
            PeerMsg::GetPubkey { addr } => {
                // v1.5.4: у нас спрашивают ключ для шифрования. Отвечаем ТОЛЬКО
                // локальным индексом (pubkey_of_local, без каскада к нашим
                // пирам) — иначе запросы ключей зациклятся между узлами.
                let pubkey = node.pubkey_of_local(&addr).await;
                send_msg(&mut w, &PeerMsg::PubkeyOf { addr, pubkey }).await?;
            }
            PeerMsg::GetChat { addr, after } => {
                // v1.5.4: у нас спрашивают историю чата адреса. Отдаём свои
                // подтверждённые Message-транзакции (зашифрованные конверты —
                // прочитать их может только владелец ключа).
                let items = node.chat_confirmed(&addr, after).await;
                send_msg(&mut w, &PeerMsg::ChatOf { addr, items }).await?;
            }
            PeerMsg::CheckpointSig { height, block_hash, addr, sig } => {
                // шаг Б: чужая подпись под чекпоинтом — проверяем и присоединяем
                node.handle_checkpoint_sig(height, &block_hash, &addr, &sig).await;
            }
            PeerMsg::CheckpointChain { .. }
            | PeerMsg::Snapshot { .. }
            | PeerMsg::PubkeyOf { .. }
            | PeerMsg::ChatOf { .. } => {
                // шаг Б / v1.5.4: ответы запрашивающей стороне — unsolicited
                // к нам приходят только от нечестного пира: молча игнорируем
            }
        }
    };
    // v1.5.9.1: сессия закрыта (любой исход) — высота пира уходит из порога
    // скрепления. Раньше порог был «липким»: узел, показавший большую высоту
    // и отключившийся, навсегда запрещал нам скреплять.
    node.peer_session_closed(&stable_peer_key(&peer_listen, &peer_dial))
        .await;
    graceful_close(&mut reader, &mut w).await;
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msg_json_roundtrip_chat_lookup() {
        // v1.5.4: запросы ключа/истории чата ходят по P2P как JSON
        let pairs: Vec<(PeerMsg, &str)> = vec![
            (
                PeerMsg::GetPubkey { addr: "0xa".into() },
                r#""type":"get_pubkey""#,
            ),
            (
                PeerMsg::PubkeyOf {
                    addr: "0xa".into(),
                    pubkey: Some("04".into()),
                },
                r#""type":"pubkey_of""#,
            ),
            (
                PeerMsg::GetChat {
                    addr: "0xa".into(),
                    after: 41,
                },
                r#""type":"get_chat""#,
            ),
        ];
        for (m, tag) in pairs {
            let s = serde_json::to_string(&m).unwrap();
            assert!(s.contains(tag), "{s}");
            let back: PeerMsg = serde_json::from_str(&s).unwrap();
            assert_eq!(serde_json::to_string(&back).unwrap(), s);
        }
        let tx = crate::tx::Transaction::new(
            "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            0,
            10,
            0,
        );
        let chat = PeerMsg::ChatOf {
            addr: "0xa".into(),
            items: vec![(42, tx)],
        };
        let s = serde_json::to_string(&chat).unwrap();
        assert!(s.contains(r#""type":"chat_of""#), "{s}");
        let back: PeerMsg = serde_json::from_str(&s).unwrap();
        assert_eq!(serde_json::to_string(&back).unwrap(), s);
    }

    #[test]
    fn msg_json_roundtrip() {
        let msg = PeerMsg::GetBlocks { from_height: 7 };
        let s = serde_json::to_string(&msg).unwrap();
        assert!(s.contains(r#""type":"get_blocks""#));
        let back: PeerMsg = serde_json::from_str(&s).unwrap();
        assert!(matches!(back, PeerMsg::GetBlocks { from_height: 7 }));
    }

    /// РЕГРЕСС «peer 0.0.0.0:7001: os error 10049»: серверный узел анонсирует
    /// listen «0.0.0.0» дословно, пир обязан не хранить его как цель подключения.
    #[test]
    fn normalize_announced_addr_replaces_unspecified_host() {
        // обе стороны на одной машине: маршрут через 127.0.0.1
        assert_eq!(
            normalize_announced_addr("0.0.0.0:7001", "127.0.0.1").as_deref(),
            Some("127.0.0.1:7001")
        );
        // пир из сети получает настоящий адрес сервера
        assert_eq!(
            normalize_announced_addr("0.0.0.0:7001", "92.242.61.243").as_deref(),
            Some("92.242.61.243:7001")
        );
        assert_eq!(
            normalize_announced_addr("[::]:7001", "127.0.0.1").as_deref(),
            Some("127.0.0.1:7001")
        );
        // годный адрес возвращается как есть
        assert_eq!(
            normalize_announced_addr("127.0.0.1:7001", "127.0.0.1").as_deref(),
            Some("127.0.0.1:7001")
        );
        // v1.5.14.4 РЕГРЕСС ФОРКА 6.12.2026: удалённый пир, слушающий только
        // свой лупбэк и публикующий «127.0.0.1:порт» дословно, не должен
        // заставить нас анонсировать СОБСТВЕННЫЙ лупбэк — берём адрес,
        // с которого он реально подключился
        assert_eq!(
            normalize_announced_addr("127.0.0.1:7003", "92.242.61.243").as_deref(),
            Some("92.242.61.243:7003")
        );
        assert_eq!(
            normalize_announced_addr("localhost:7003", "203.0.113.7").as_deref(),
            Some("203.0.113.7:7003")
        );
        assert_eq!(
            normalize_announced_addr("[::1]:7003", "203.0.113.7").as_deref(),
            Some("203.0.113.7:7003")
        );
        // починить нельзя — не добавлять
        assert_eq!(normalize_announced_addr("0.0.0.0:7001", "0.0.0.0"), None);
        assert_eq!(normalize_announced_addr("0.0.0.0:7001", ""), None);
        assert_eq!(normalize_announced_addr("без порта", "127.0.0.1"), None);
    }

    #[test]
    fn host_of_strips_port_and_brackets() {
        assert_eq!(host_of("127.0.0.1:7001"), "127.0.0.1");
        assert_eq!(host_of("[::1]:7003"), "::1");
        assert_eq!(host_of("92.242.61.243:7001"), "92.242.61.243");
    }

    /// v1.3.22 РЕГРЕСС «битое сообщение: integer 4»: мусорные строки в
    /// сессии больше не рвут её, кадрирование цело, валидное сообщение
    /// после мусора честно читается. Строгий контракт read_msg:
    /// Junk-строки → Junk с содержимым, PeerMsg → Msg, EOF → None.
    #[tokio::test]
    async fn read_msg_tolerates_junk_keeps_framing() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let writer_task = tokio::spawn(async move {
            let (mut w, _) = listener.accept().await.unwrap();
            use tokio::io::AsyncWriteExt;
            // сценарий из лога n3: «голые» числа на порту
            for junk in ["4\n", "8\n", "expected value at line 1 column 1\n", "\n"] {
                w.write_all(junk.as_bytes()).await.unwrap();
            }
            let msg = serde_json::to_string(&PeerMsg::GetBlocks { from_height: 7 }).unwrap();
            w.write_all(format!("{msg}\n").as_bytes()).await.unwrap();
            w.write_all("строка с юникодом тоже мусор\n".as_bytes()).await.unwrap();
        });

        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (r, _) = tokio::io::split(stream); // первый элемент — ReadHalf
        let mut r = BufReader::with_capacity(64 * 1024, r);
        // v1.4.1: буфер строки — у вызывавшего (контракт read_msg)
        let mut line: Vec<u8> = Vec::new();

        // мусорные строки → Junk, содержимое видно в журнале, спасённых — нет
        assert!(matches!(read_msg(&mut r, &mut line).await.unwrap(), Some(MsgIn::Junk(s, salv)) if s == "4" && salv.is_empty()));
        assert!(matches!(read_msg(&mut r, &mut line).await.unwrap(), Some(MsgIn::Junk(s, salv)) if s == "8" && salv.is_empty()));
        assert!(matches!(
            read_msg(&mut r, &mut line).await.unwrap(),
            Some(MsgIn::Junk(s, salv)) if s.contains("expected value") && salv.is_empty()
        ));
        assert!(matches!(read_msg(&mut r, &mut line).await.unwrap(), Some(MsgIn::Junk(s, salv)) if s.is_empty() && salv.is_empty()));
        // кадрирование цело: валидное сообщение после мусора читается
        match read_msg(&mut r, &mut line).await.unwrap() {
            Some(MsgIn::Msg(PeerMsg::GetBlocks { from_height: 7 })) => {}
            Some(other) => panic!("ожидали GetBlocks после мусора, получили иной вариант MsgIn: {other:?}"),
            None => panic!("пир закрыл соединение до валидного сообщения"),
        }
        // юникод-мусор тоже Junk (многобайтовые символы не рвут кадр)
        assert!(matches!(read_msg(&mut r, &mut line).await.unwrap(), Some(MsgIn::Junk(_, _))));
        writer_task.abort();
    }

    /// v1.4.1 ГЛАВНЫЙ РЕГРЕСС СИНКА: select! в handle_conn отменяет чтение
    /// по тикам poll/ping ПОСЕРЕДИНЕ длинной строки. Раньше байты уже
    /// съеденной части строки терялись вместе с отменённым будущим, и
    /// следующее чтение начиналось с середины сообщения — «мусорная
    /// строка» на больших ответах Blocks. Теперь буфер живёт у вызывавшего:
    /// отмена посередине строки не теряет НИ БАЙТА, следующий вызов
    /// дочитывает ту же строку целиком.
    #[tokio::test]
    async fn read_msg_survives_cancellation_mid_line() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // сообщение готовим ЗАРАНЕЕ (40 подписей ECDSA съедают больше
        // таймингов теста — писатель не должен «опаздывать» своим CPU),
        // писателю остаётся только писать два куска с паузой
        let kp = crate::crypto::KeyPair::random();
        let mut blocks = Vec::new();
        for i in 0..40u64 {
            blocks.push(Block::seal(i, "0".repeat(64), vec![], &kp));
        }
        // подписи/валидность блоков тут не важны — проверяем ТРАНСПОРТ:
        // строка обязана дойти целиком, какими бы длинными ни были блоки
        let msg = serde_json::to_string(&PeerMsg::Blocks { blocks, more: false }).unwrap();
        let bytes = format!("{msg}\n").into_bytes();
        // «медленный» пир: длинное сообщение Blocks (как ответ на ресинк)
        // прилетает ДВУМЯ кусками с паузой — между ними чтение отменяется
        let writer_task = tokio::spawn(async move {
            let (mut w, _) = listener.accept().await.unwrap();
            use tokio::io::AsyncWriteExt;
            let (head, tail) = bytes.split_at(bytes.len() / 2);
            w.write_all(head).await.unwrap(); // первая половина строки
            tokio::time::sleep(Duration::from_millis(400)).await;
            w.write_all(tail).await.unwrap(); // вторая половина + '\n'
        });

        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (r, _) = tokio::io::split(stream);
        let mut r = BufReader::with_capacity(64 * 1024, r);
        let mut line: Vec<u8> = Vec::new();

        // ждём, пока первая половина строки сядет в сокет
        tokio::time::sleep(Duration::from_millis(100)).await;
        // select!-стиль отмена посередине строки (таймаут = отмена будущего):
        // частичные байты уже съедены read_msg и обязаны выжить в буфере
        let cancelled =
            tokio::time::timeout(Duration::from_millis(50), read_msg(&mut r, &mut line)).await;
        assert!(cancelled.is_err(), "чтение должно было отмениться до конца строки");
        assert!(!line.is_empty() && !line.ends_with(b"\n"), "частичная строка осталась в буфере вызывавшего");

        // следующий вызов ДОЧИТЫВАЕТ ту же строку — без потери байтов
        match read_msg(&mut r, &mut line).await.unwrap() {
            Some(MsgIn::Msg(PeerMsg::Blocks { blocks, more })) => {
                assert_eq!(blocks.len(), 40, "строка дочитана ЦЕЛИКОМ, без потери начала");
                assert!(!more);
            }
            other => panic!("ожидали Blocks после отмены чтения, получили: {other:?}"),
        }
        // буфер чист — кадр следующей строки не пострадал
        assert!(line.is_empty());
        writer_task.abort();
    }

    /// v1.4.1: поле more в Blocks — сериализация без него (узлы 1.4.0) и
    /// с ним десериализуются одинаково; чужие поля игнорируются.
    #[test]
    fn blocks_more_field_is_backward_compatible() {
        // 1.4.0 не знал поля: JSON без more — парсится, more=false
        let old = r#"{"type":"blocks","blocks":[]}"#;
        match serde_json::from_str::<PeerMsg>(old).unwrap() {
            PeerMsg::Blocks { blocks, more } => {
                assert!(blocks.is_empty());
                assert!(!more, "без поля в JSON — more обязан быть false");
            }
            other => panic!("ожидали Blocks, получили {other:?}"),
        }
        // 1.4.1 пишет more — и сам же читает
        let s = serde_json::to_string(&PeerMsg::Blocks { blocks: vec![], more: true }).unwrap();
        assert!(s.contains("\"more\":true"));
        match serde_json::from_str::<PeerMsg>(&s).unwrap() {
            PeerMsg::Blocks { more, .. } => assert!(more),
            other => panic!("ожидали Blocks, получили {other:?}"),
        }
    }

    /// v1.3.23 РЕГРЕСС «склеенный/порезанный поток пира»: в мусорной строке
    /// лежат ЦЕЛЫЕ объекты протокола — salvage вычленяет их все, включая
    /// случай «мусор + объект + мусор + объект» (два писателя у пира).
    #[test]
    fn salvage_recovers_embedded_peer_msgs() {
        let gb = serde_json::to_string(&PeerMsg::GetBlocks { from_height: 41 }).unwrap();
        let hello = serde_json::to_string(&PeerMsg::GetPeers).unwrap();
        // сценарий склейки: хвост чужого JSON + наш объект + мусор + второй объект
        let line = format!(
            "4025190e9d333ac441bdaf55f943e7db6\"}},\"transactions\":[],\"hash\":\"107a\"{}trash!{}",
            gb, hello
        );
        let salv = salvage_peer_msgs(&line);
        assert_eq!(salv.len(), 2, "оба объекта спасены: {salv:?}");
        assert!(matches!(&salv[0], PeerMsg::GetBlocks { from_height: 41 }));
        assert!(matches!(&salv[1], PeerMsg::GetPeers));
        // наш сценарий n3: начало объекта потеряно, конец без закрывающей скобки
        // из полезной части — salvage НЕ должен выдумывать объекты
        let n3 = "4025190e9d333ac441bdaf55f943e7db6\"},\"transactions\":[],\"hash\":\"107a000758f9a8f3e8897183cf8e9a455f0fe57fd6c56db56fbcce328b";
        assert!(salvage_peer_msgs(n3).is_empty());
        // чистая валидная строка сюда не попадает (парсится целиком), но
        // salvage на ней должен вернуть 0 дублей (объект без мусора — тоже объект)
        let clean = serde_json::to_string(&PeerMsg::GetBlocks { from_height: 1 }).unwrap();
        assert_eq!(salvage_peer_msgs(&clean).len(), 1);
    }

    /// v1.3.23: salvage не зависит от кавычек/экранирования внутри полей:
    /// объект со строкой, содержащей фигурные скобки и \", парсится целиком.
    #[test]
    fn salvage_respects_strings_and_escapes() {
        // Hello с фигурными скобками и кавычкой внутри строки (валидный JSON):
        let hello = PeerMsg::Hello {
            height: 7,
            name: "n{\"type\":1}".into(),
            listen_addr: "127.0.0.1:7001".into(),
            genesis: "0xg".into(),
            addr: String::new(),
        };
        let s = serde_json::to_string(&hello).unwrap();
        let line = format!("xx{}yy", s);
        let salv = salvage_peer_msgs(&line);
        assert_eq!(salv.len(), 1, "скобки/кавычки внутри строк не путают сканер");
        assert!(matches!(&salv[0], PeerMsg::Hello { height: 7, .. }));
    }

    /// v1.3.23: контракт salvage — объекты БЕЗ поля type (или с чужим type)
    /// не считаются сообщениями протокола.
    #[test]
    fn salvage_ignores_foreign_objects() {
        let line = r#"{"type":"not_our_kind","x":1} {"no_type":true} {"type":"get_blocks","from_height":3}"#;
        let salv = salvage_peer_msgs(line);
        assert_eq!(salv.len(), 1, "только get_blocks — наш протокол");
        assert!(matches!(&salv[0], PeerMsg::GetBlocks { from_height: 3 }));
    }

    /// v1.3.22: усечение содержимого для журнала — короткое целиком,
    /// длинное обрезается по границе символа (многобайтовые не рвутся).
    #[test]
    fn junk_preview_truncates_on_char_boundary() {
        // короткое — как есть (символы \r\n от кадра отрезаны)
        assert_eq!(junk_preview("4\r\n"), "4");
        assert_eq!(junk_preview("hello\n"), "hello");

        // длинное ASCII: ровно 120 байт полезного + маркер усечения
        let long = "x".repeat(300);
        let p = junk_preview(&long);
        assert!(p.starts_with(&"x".repeat(120)), "первая часть — 120 байт");
        assert!(p.ends_with("…(+180 байт)"), "хвост — маркер с остатком: {p}");

        // многобайтовая строка: обрезка НЕ внутри символа
        let cyr = "я".repeat(100); // 200 байт UTF-8
        let p = junk_preview(&cyr);
        assert!(p.starts_with(&"я".repeat(60)), "120 байт = ровно 60 букв «я»");
        assert!(p.ends_with("…(+80 байт)"));
    }

    /// v1.3.22: контракт лимита — сессия живёт до MAX_JUNK_STREAK подряд
    /// мусорных строк (защита от бесконечного потока мусора).
    #[test]
    fn max_junk_streak_is_eight() {
        assert_eq!(MAX_JUNK_STREAK, 8);
    }
}
