//! Денежная политика KERY — ЕДИНСТВЕННАЯ эмиссия: награда за скрепление
//! блока по жёсткому графику халвингов (v1.3.24).
//!
//! ЕДИНИЦЫ: балансы и суммы хранятся в «нитах» — минимальной неделимой
//! единице: **1 KERY = 1 000 000 нит** (аналог сатоши у Bitcoin). Дробные
//! суммы везде вводятся и показываются в KERY с точностью до 6 знаков.
//!
//! ГРАФИК ЭМИССИИ (детерминирован высотой блока — все узлы сходятся):
//! - награда за скрепление блока: 2.5 KERY (2 500 000 нит);
//! - ХАЛВИНГ каждые 4 200 000 блоков (при каденсе 8 секунд — примерно
//!   раз в 389 дней, около 13 месяцев);
//! - полный график — 12 халвингов (около 12,8 лет), после чего награда
//!   равна нулю: эмиссия завершена;
//! - ЖЁСТКИЙ ПОТОЛОК: 21 000 000 KERY — больше никогда не выпускается.
//!   Сумма по графику ≈ 20 994 859,2 KERY: остаток до потолка не выпускается
//!   из-за округления награды вниз на поздних эпохах — ровно так же у
//!   Bitcoin фактический максимум чуть меньше 21 000 000 BTC.
//!
//! ПОЧЕМУ НАГРАДА — НЕ МИНТ-УЯЗВИМОСТЬ (v1.3.24, исправление ошибки 1.3.23):
//! награда валидатору — штатная эмиссия протокола, а не «дыра для печати»:
//! - сумма ЖЁСТКО детерминирована высотой блока (reward_for_height) — ни
//!   валидатор, ни оператор узла не могут повлиять на размер выплаты;
//! - зачисление происходит ТОЛЬКО в consensus-коде apply блока (chain.rs,
//!   node.rs) и проверяется каждым узлом сети через state_root в заголовке —
//!   выплатить себе больше графика технически невозможно;
//! - график ограничен потолком MAX_SUPPLY и завершается на EMISSION_END_HEIGHT.
//!
//! ПРОИЗВОЛЬНЫЙ МИНТ ПО-ПРЕЖНЕМУ ЗАПРЕЩЁН ПОЛНОСТЬЮ (харденинг v1.3.23
//! сохранён): других путей создания монет в коде НЕ СУЩЕСТВУЕТ — ни
//! API/RPC-маршрута, ни gov-транзакции минта, ни faucet/airdrop, ни
//! конфигурационной опции, ни доступа оператора узла. Единственные два
//! источника монет во всей системе: (1) genesis-распределение `--alloc`
//! у первого узла, (2) награда по графику этого модуля. Инвариант
//! «сумма балансов == genesis-alloc + выпущено по графику» проверяется
//! в тестах на каждом блоке и на живом узле стенда.
//!
//! Награда зачисляется валидатору, скрепившему блок, вместе с комиссиями
//! всех транзакций блока. Genesis-блок (высота 0) награды не получает.
//!
//! ВАЖНО: правила эмиссии — константы протокола (не конфигурация цепи),
//! поэтому генезис-хэш и формат файлов .kavery не меняются. Правила
//! v1.3.24 совпадают с правилами ≤1.3.22, поэтому цепи, созданные
//! версиями ≤1.3.22, продолжаются БЕЗ сброса (см. загрузчик в node.rs).
//! Цепи промежуточной версии 1.3.23 (без наград) продолжить нельзя —
//! честный отказ и свежая цепь.

/// Минимальная единица монеты: нит в одном KERY (10^6, как сатоши у Bitcoin).
pub const UNIT: u64 = 1_000_000;

/// Жёсткий потолок эмиссии: 21 000 000 KERY.
pub const MAX_SUPPLY: u64 = 21_000_000 * UNIT;

/// Стартовая награда за блок: 2.5 KERY = 2 500 000 нит.
pub const INITIAL_REWARD: u64 = 2_500_000;

/// Халвинг каждые 4 200 000 блоков (при каденсе 8 с — примерно 389 дней).
pub const HALVING_INTERVAL: u64 = 4_200_000;

/// Полный график: 12 халвингов (около 12,8 лет), затем награда = 0.
pub const HALVINGS: u64 = 12;

/// Высота, на которой эмиссия завершена (после неё награды нет).
pub const EMISSION_END_HEIGHT: u64 = HALVINGS * HALVING_INTERVAL;

/// Награда за блок высоты `h` (в нитах).
///
/// Правило чистое и детерминированное: зависит ТОЛЬКО от высоты, поэтому
/// любой узел сети вычисляет одинаково и состояние сходится.
/// Высота 0 (genesis) и высоты после конца графика — награда 0.
/// Потолок MAX_SUPPLY соблюдается всегда (последняя награда урезается).
pub fn reward_for_height(h: u64) -> u64 {
    if h == 0 || h > EMISSION_END_HEIGHT {
        return 0;
    }
    let epoch = (h - 1) / HALVING_INTERVAL; // 0-я эпоха: высоты 1..=HALVING_INTERVAL
    let base = INITIAL_REWARD >> epoch; // floor(2 500 000 / 2^epoch)
    let issued = issued_through(h.saturating_sub(1));
    let remaining = MAX_SUPPLY.saturating_sub(issued);
    base.min(remaining)
}

/// Суммарно выпущено с начала цепи по высоту `h` включительно (ниты).
/// Закрытая формула по эпохам — без прохода по всем блокам.
pub fn issued_through(h: u64) -> u64 {
    let h = h.min(EMISSION_END_HEIGHT);
    let epochs_done = h / HALVING_INTERVAL; // завершённых эпох
    let rem = h % HALVING_INTERVAL; // блоков в текущей (незавершённой) эпохе
    let mut total = 0u64;
    for k in 0..epochs_done {
        total = total.saturating_add((INITIAL_REWARD >> k).saturating_mul(HALVING_INTERVAL));
    }
    if rem > 0 {
        total = total
            .saturating_add((INITIAL_REWARD >> epochs_done).saturating_mul(rem));
    }
    total.min(MAX_SUPPLY)
}

/// Номер эпохи халвинга для высоты `h` (0 — первая эпоха с наградой 2.5 KERY).
/// Высота 0 (genesis) — эмиссия ещё не началась, показываем 0-ю эпоху.
pub fn epoch_of(h: u64) -> u64 {
    if h == 0 {
        return 0;
    }
    if h > EMISSION_END_HEIGHT {
        return HALVINGS; // «после графика»
    }
    (h - 1) / HALVING_INTERVAL
}

/// Высота следующего халвинга (None — халвингов больше нет).
pub fn next_halving_height(h: u64) -> Option<u64> {
    let n = (h / HALVING_INTERVAL + 1) * HALVING_INTERVAL;
    if n <= EMISSION_END_HEIGHT { Some(n) } else { None }
}

/// Красивое число нит → строка KERY (до 6 знаков, без лишних нулей).
pub fn format_kery(nit: u64) -> String {
    let whole = nit / UNIT;
    let frac = nit % UNIT;
    if frac == 0 {
        format!("{whole}")
    } else {
        let mut s = format!("{:06}", frac);
        while s.ends_with('0') {
            s.pop();
        }
        format!("{whole}.{s}")
    }
}

/// Разбор суммы, введённой пользователем в KERY ("2.5", "10", "0.001") → ниты.
/// Без float: строка разбирается точно, максимум 6 знаков после точки.
pub fn parse_kery(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let (whole, frac) = match s.split_once('.') {
        None => (s, ""),
        Some((w, f)) => (w, f),
    };
    if whole.is_empty() && frac.is_empty() {
        return Err("пустая сумма".into());
    }
    if !whole.is_empty() && !whole.chars().all(|c| c.is_ascii_digit()) {
        return Err(format!("сумма «{s}»: целая часть — только цифры"));
    }
    if !frac.chars().all(|c| c.is_ascii_digit()) {
        return Err(format!("сумма «{s}»: дробная часть — только цифры"));
    }
    if frac.len() > 6 {
        return Err(format!(
            "сумма «{s}»: максимум 6 знаков после точки (1 KERY = {UNIT} нит)"
        ));
    }
    let whole_v: u64 = if whole.is_empty() {
        0
    } else {
        whole.parse().map_err(|_| format!("сумма «{s}» слишком велика"))?
    };
    let mut padded = frac.to_string();
    while padded.len() < 6 {
        padded.push('0');
    }
    let frac_v: u64 = padded.parse().map_err(|_| format!("сумма «{s}» слишком велика"))?;
    let total = whole_v
        .checked_mul(UNIT)
        .ok_or_else(|| format!("сумма «{s}» слишком велика"))?
        .checked_add(frac_v)
        .ok_or_else(|| format!("сумма «{s}» слишком велика"))?;
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_constants() {
        assert_eq!(UNIT, 1_000_000);
        assert_eq!(MAX_SUPPLY, 21_000_000_000_000);
        assert_eq!(EMISSION_END_HEIGHT, 50_400_000);
        assert_eq!(HALVINGS * HALVING_INTERVAL, EMISSION_END_HEIGHT);
    }

    #[test]
    fn first_epoch_reward() {
        assert_eq!(reward_for_height(0), 0, "genesis без награды");
        assert_eq!(reward_for_height(1), 2_500_000);
        assert_eq!(reward_for_height(HALVING_INTERVAL), 2_500_000);
        assert_eq!(reward_for_height(HALVING_INTERVAL + 1), 1_250_000);
        assert_eq!(
            reward_for_height(EMISSION_END_HEIGHT),
            INITIAL_REWARD >> 11
        );
        assert_eq!(reward_for_height(EMISSION_END_HEIGHT + 1), 0, "график кончился");
    }

    #[test]
    fn total_issued_matches_bitcoin_style_cap() {
        let total = issued_through(EMISSION_END_HEIGHT);
        assert_eq!(total, 20_994_859_200_000);
        assert!(total < MAX_SUPPLY, "график не превышает потолок");
        assert_eq!(format_kery(total), "20994859.2");
    }

    #[test]
    fn cumulative_consistent_with_reward() {
        //reward(h) == issued(h) - issued(h-1) на каждой высоте графика
        let mut acc = 0u64;
        for h in 1..=2_000u64 {
            let r = reward_for_height(h);
            acc += r;
            assert_eq!(acc, issued_through(h), "h={h}");
        }
        for h in [
            HALVING_INTERVAL,
            HALVING_INTERVAL + 1,
            2 * HALVING_INTERVAL,
            5 * HALVING_INTERVAL + 123,
            EMISSION_END_HEIGHT - 1,
            EMISSION_END_HEIGHT,
        ] {
            assert_eq!(
                reward_for_height(h),
                issued_through(h) - issued_through(h - 1),
                "h={h}"
            );
        }
    }

    #[test]
    fn never_exceeds_cap() {
        let mut acc = 0u64;
        for h in 1..=EMISSION_END_HEIGHT {
            acc += reward_for_height(h);
        }
        assert!(acc <= MAX_SUPPLY);
        assert_eq!(acc, issued_through(EMISSION_END_HEIGHT));
    }

    #[test]
    fn epoch_and_halving_helpers() {
        assert_eq!(epoch_of(0), 0, "genesis — эмиссия ещё не началась");
        assert_eq!(epoch_of(1), 0);
        assert_eq!(epoch_of(HALVING_INTERVAL), 0);
        assert_eq!(epoch_of(HALVING_INTERVAL + 1), 1);
        assert_eq!(next_halving_height(0), Some(HALVING_INTERVAL));
        assert_eq!(next_halving_height(1), Some(HALVING_INTERVAL));
        assert_eq!(next_halving_height(HALVING_INTERVAL), Some(2 * HALVING_INTERVAL));
        assert_eq!(next_halving_height(EMISSION_END_HEIGHT - 1), Some(EMISSION_END_HEIGHT));
        assert_eq!(next_halving_height(EMISSION_END_HEIGHT), None);
    }

    #[test]
    fn format_and_parse_roundtrip() {
        assert_eq!(format_kery(0), "0");
        assert_eq!(format_kery(1_000_000), "1");
        assert_eq!(format_kery(2_500_000), "2.5");
        assert_eq!(format_kery(1_000_001), "1.000001");
        assert_eq!(format_kery(1_230_000), "1.23");
        assert_eq!(format_kery(21_000_000_000_000), "21000000");
        assert_eq!(parse_kery("2.5").unwrap(), 2_500_000);
        assert_eq!(parse_kery("10").unwrap(), 10_000_000);
        assert_eq!(parse_kery("0.000001").unwrap(), 1);
        assert_eq!(parse_kery(".5").unwrap(), 500_000);
        assert_eq!(parse_kery("2.").unwrap(), 2_000_000);
        assert_eq!(parse_kery(" 3.125 ").unwrap(), 3_125_000);
        assert!(parse_kery("0.0000001").is_err(), "7 знаков — нельзя");
        assert!(parse_kery("2.5.1").is_err());
        assert!(parse_kery("abc").is_err());
        assert!(parse_kery("2,5").is_err(), "запятая не разделитель");
        assert!(parse_kery("").is_err());
        assert!(parse_kery("-5").is_err(), "отрицательные суммы не существуют");
        // обратный ход: парс -> формат -> парс даёт то же значение
        for s in ["0", "1", "2.5", "10.000001", "123.456"] {
            let nit = parse_kery(s).unwrap();
            assert_eq!(parse_kery(&format_kery(nit)).unwrap(), nit, "s={s}");
        }
    }

    #[test]
    fn overflow_rejected() {
        assert!(parse_kery("99999999999999999999").is_err(), "переполнение u64");
    }
}
