//! Proof of Authority: детерминированный набор валидаторов (без потолка — состав
//! меняется gov-голосованием) и ротация права скрепления.
//!
//! Блок на высоте `h` обязан быть подписан валидатором `validators[h % n]`
//! (упрощённый Clique-style round-robin). Один и тот же proposer на высоте
//! исключает «гонку» разных узлов за одну высоту.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;

use crate::ChainError;
use crate::crypto::sha256_hex;

/// КОНСЕНСУС-ХЭШ состава валидаторов: SHA-256 по каноническому списку
/// (нормализация адресов + сортировка + дедуп). Эта сумма зашивается в
/// генезис-блок: состав стартовых валидаторов зафиксирован в самой цепи,
/// и сеть с другим составом имеет другой genesis-хэш — сети не смешаются.
pub fn validators_root(addrs: &[String]) -> String {
    let mut canon: Vec<String> = addrs.iter().map(|a| normalize_address(a)).collect();
    canon.sort();
    canon.dedup();
    let joined = canon.join(",");
    sha256_hex(format!("kavery-genesis-validators-v1|{joined}").as_bytes())
}

/// Привести адрес к каноническому виду: trim, строчный регистр, префикс «0x».
/// Без нормализации «0xABCD…» и «0xabcd…» считались бы РАЗНЫМИ валидаторами —
/// это реальный источник «молчаливых» расхождений genesis между узлами.
pub fn normalize_address(s: &str) -> String {
    let t = s.trim();
    let t = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    let lower = t.to_lowercase();
    if lower.starts_with("0x") {
        format!("0x{}", &lower[2..])
    } else {
        format!("0x{lower}")
    }
}

/// Разобрать и проверить адрес: 0x + ровно 40 hex-символов.
pub fn parse_address(s: &str) -> Result<String, ChainError> {
    let norm = normalize_address(s);
    let body = &norm[2..];
    if body.len() != 40 || !body.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ChainError::Invalid(format!(
            "адрес «{s}» некорректен: ожидается 0x + ровно 40 hex-символов"
        )));
    }
    Ok(norm)
}

/// Сортированный дедуплицированный список адресов валидаторов.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ValidatorSet {
    validators: Vec<String>,
}

impl ValidatorSet {
    pub fn new(addrs: Vec<String>) -> Self {
        let mut addrs: Vec<String> =
            addrs.into_iter().map(|a| normalize_address(&a)).collect();
        addrs.sort();
        addrs.dedup();
        Self { validators: addrs }
    }

    /// То же, но с проверкой формата адресов. Потолка числа валидаторов НЕТ:
    /// состав меняется gov-голосованием действующих без ограничений.
    pub fn validated(addrs: Vec<String>) -> Result<Self, ChainError> {
        let mut out = Vec::with_capacity(addrs.len());
        for a in &addrs {
            out.push(parse_address(a)?);
        }
        Ok(Self::new(out))
    }

    pub fn contains(&self, addr: &str) -> bool {
        self.validators.iter().any(|v| v == addr)
    }

    /// Адрес валидатора, который должен скрепить блок на высоте `height`.
    pub fn proposer_of(&self, height: u64) -> String {
        let n = self.validators.len();
        self.validators[(height % n as u64) as usize].clone()
    }

    /// Проверка полного набора обязанностей proposer'а на высоте.
    pub fn verify_turn(&self, height: u64, addr: &str) -> bool {
        self.proposer_of(height) == addr
    }

    pub fn list(&self) -> &[String] {
        &self.validators
    }

    pub fn len(&self) -> usize {
        self.validators.len()
    }

    pub fn is_empty(&self) -> bool {
        self.validators.is_empty()
    }

    pub fn as_hash_set(&self) -> HashSet<&str> {
        self.validators.iter().map(|s| s.as_str()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorted_and_deduped() {
        let vs = ValidatorSet::new(vec!["0xb".into(), "0xa".into(), "0xa".into()]);
        assert_eq!(vs.list(), &["0xa".to_string(), "0xb".to_string()]);
    }

    #[test]
    fn addresses_are_normalized() {
        // «0XABC…» и «0xabc…» — один и тот же валидатор, а не два разных
        let vs = ValidatorSet::new(vec!["0XABC".into(), "0xabc".into(), "ABC".into()]);
        assert_eq!(vs.len(), 1);
        assert_eq!(vs.list()[0], "0xabc");
    }

    #[test]
    fn validated_rejects_bad_format() {
        assert!(ValidatorSet::validated(vec!["0xzz".into()]).is_err());
        let long = format!("0x{}", "a".repeat(41));
        assert!(ValidatorSet::validated(vec![long]).is_err());
        let ok = format!("0x{}", "a".repeat(40));
        assert!(ValidatorSet::validated(vec![ok]).is_ok());
    }

    #[test]
    fn validated_has_no_cap() {
        // потолка нет: 12 валидаторов — корректный состав
        let addrs: Vec<String> = (0..12)
            .map(|i| format!("0x{:040x}", i))
            .collect();
        assert_eq!(ValidatorSet::validated(addrs).unwrap().len(), 12);
    }

    #[test]
    fn validators_root_is_deterministic() {
        // порядок и регистр не влияют на консенсус-хэш
        let a = "0x3b026048da1d2867b032897140ec5a6a8ef8f14f".to_string();
        let b = "0xb3cfcdaf2ead2f5dfd69204b8818236fed5b8d5a".to_string();
        let r1 = validators_root(&[a.clone(), b.clone()]);
        let r2 = validators_root(&[b.clone(), a.clone()]);
        let up = a.to_uppercase();
        let r3 = validators_root(&[up, b]);
        assert_eq!(r1, r2);
        assert_eq!(r1, r3);
        assert_eq!(r1.len(), 64);
    }

    #[test]
    fn round_robin_rotation() {
        let vs = ValidatorSet::new(vec!["0xa".into(), "0xb".into()]);
        assert_eq!(vs.proposer_of(0), "0xa");
        assert_eq!(vs.proposer_of(1), "0xb");
        assert_eq!(vs.proposer_of(2), "0xa");
        assert_eq!(vs.proposer_of(3), "0xb");
    }

    #[test]
    fn turn_check() {
        let vs = ValidatorSet::new(vec!["0xa".into(), "0xb".into()]);
        assert!(vs.verify_turn(2, "0xa"));
        assert!(!vs.verify_turn(2, "0xb"));
    }

    #[test]
    fn single_validator() {
        let vs = ValidatorSet::new(vec!["0xa".into()]);
        for h in 0..5u64 {
            assert_eq!(vs.proposer_of(h), "0xa");
        }
    }
}
