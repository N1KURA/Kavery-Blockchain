//! Merkle-дерево над хэшами транзакций.
//!
//! Схема: листья — hex-хэши; узел = SHA-256(левый_hex ++ правый_hex) как UTF-8 байты.
//! Нечётное число листьев: последний дублируется. Пустой набор: SHA-256 пустой строки.

use crate::crypto::sha256_hex;

pub fn merkle_root(leaves: &[String]) -> String {
    if leaves.is_empty() {
        return sha256_hex(b"");
    }
    let mut level: Vec<String> = leaves.to_vec();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            let last = level.last().cloned().expect("непустой уровень");
            level.push(last);
        }
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks(2) {
            let joined = format!("{}{}", pair[0], pair[1]);
            next.push(sha256_hex(joined.as_bytes()));
        }
        level = next;
    }
    level[0].clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_root() {
        assert_eq!(merkle_root(&[]), sha256_hex(b""));
    }

    #[test]
    fn single_leaf_is_root() {
        let leaf = sha256_hex(b"a");
        assert_eq!(merkle_root(&[leaf.clone()]), leaf);
    }

    #[test]
    fn two_leaves() {
        let a = sha256_hex(b"a");
        let b = sha256_hex(b"b");
        assert_eq!(merkle_root(&[a.clone(), b.clone()]), sha256_hex(format!("{a}{b}").as_bytes()));
    }

    #[test]
    fn odd_leaves_duplicate_last() {
        let a = sha256_hex(b"a");
        let b = sha256_hex(b"b");
        let c = sha256_hex(b"c");
        let manual = {
            let ab = sha256_hex(format!("{a}{b}").as_bytes());
            let cc = sha256_hex(format!("{c}{c}").as_bytes());
            sha256_hex(format!("{ab}{cc}").as_bytes())
        };
        assert_eq!(merkle_root(&[a, b, c]), manual);
    }

    #[test]
    fn order_matters() {
        let a = sha256_hex(b"a");
        let b = sha256_hex(b"b");
        assert_ne!(merkle_root(&[a.clone(), b.clone()]), merkle_root(&[b, a]));
    }
}
