//! Poseidon вне круга: единая спека для драйвера и круга.
//!
//! Параметры: t=3, alpha=5, 8 полных раундов, 56 частичных.
//! MDS — матрица Вандермонда [[1,1,1],[1,2,4],[1,3,9]] (различные узлы →
//! обратима и MDS). Раундовые константы детерминированы: sha256 тегов
//! "kavery-poseidon-rc-<idx>" → little-endian Fp. Любое изменение спеки ломает
//! VK круга — осознанно: константы связаны гейтами, рассинхрон невозможен
//! молча (доказательство перестанет верифицироваться).

use ff::{Field, PrimeField};
use halo2_proofs::pasta::Fp;
use sha2::{Digest, Sha256};

/// Число линий состояния (t=3).
pub const T: usize = 3;
/// Степень S-box.
pub const ALPHA: u64 = 5;
/// Полные раунды (до и после частичных).
pub const RF: usize = 8;
/// Частичные раунды (в середине).
pub const RP: usize = 56;
/// Всего раундов.
pub const ROUNDS: usize = RF + RP;

/// Половина полных раундов (частичные между ними).
const RF_HALF: usize = RF / 2;

/// MDS-матрица Вандермонда: строка i — [x_i^0, x_i^1, x_i^2] для x = [1,2,3].
pub fn mds() -> [[Fp; T]; T] {
    let xs = [1u64, 2, 3];
    let mut m = [[Fp::zero(); T]; T];
    for (i, x) in xs.iter().enumerate() {
        let x = Fp::from(*x);
        let mut acc = Fp::one();
        for j in 0..T {
            m[i][j] = acc;
            acc *= x;
        }
    }
    m
}

/// Детерминированная константа из тега (sha256 → LE Fp).
fn rc_const(tag: &str) -> Fp {
    let h: [u8; 32] = Sha256::digest(tag.as_bytes()).into();
    Fp::from_repr(h).unwrap_or(Fp::zero())
}

/// Раундовые константы: RC[r][lane]. Полные раунды — на все линии,
/// частичные — только на линию 0. Порядок: половина полных, RP частичных,
/// половина полных (классический Poseidon).
pub fn round_constants() -> Vec<[Fp; T]> {
    let mut out = Vec::with_capacity(ROUNDS);
    for r in 0..ROUNDS {
        let is_full = r < RF_HALF || r >= RF_HALF + RP;
        let mut c = [Fp::zero(); T];
        for lane in 0..T {
            if is_full || lane == 0 {
                c[lane] = rc_const(&format!("kavery-poseidon-rc-{r}-{lane}"));
            }
        }
        out.push(c);
    }
    out
}

/// Одна пермутация Poseidon над тремя элементами.
pub fn permute(input: [Fp; T]) -> [Fp; T] {
    permute_trace(input).pop().expect("трассировка непуста")
}

/// Полная трассировка: состояния [до раунда 0, после раунда 0, …, после
/// последнего] — ровно ROUNDS+1 состояний. Круг назначает каждое состояние
/// в свою строку и связывает гейтами; драйвер обязан давать ту же трассу.
pub fn permute_trace(input: [Fp; T]) -> Vec<[Fp; T]> {
    let mds = mds();
    let rc = round_constants();
    let mut states = Vec::with_capacity(ROUNDS + 1);
    let mut s = input;
    states.push(s);
    for r in 0..ROUNDS {
        let is_full = r < RF_HALF || r >= RF_HALF + RP;
        if is_full {
            for lane in 0..T {
                s[lane] = (s[lane] + rc[r][lane]).pow_vartime(&[ALPHA]);
            }
        } else {
            s[0] = (s[0] + rc[r][0]).pow_vartime(&[ALPHA]);
        }
        let a = s;
        for i in 0..T {
            s[i] = mds[i][0] * a[0] + mds[i][1] * a[1] + mds[i][2] * a[2];
        }
        states.push(s);
    }
    states
}

/// Теги домена: разные типы узлов дают разные хэши даже при совпадении значений.
pub const TAG_LEAF1: u64 = 1001;
pub const TAG_LEAF2: u64 = 1002;
pub const TAG_NODE: u64 = 2001;

/// Хэш листа аккаунта: две пермутации (t=3 не вмещает адрес+баланс+nonce+тег
/// разом, поэтому двухслойно — все поля и оба тега внутри).
/// Возвращает (x, leaf): x — промежуточный слой (нужен кругу), leaf — лист.
pub fn leaf_parts(addr: Fp, balance: Fp, nonce: Fp) -> (Fp, Fp) {
    let x = permute([Fp::from(TAG_LEAF1), balance, nonce])[0];
    let leaf = permute([Fp::from(TAG_LEAF2), addr, x])[0];
    (x, leaf)
}

/// Хэш внутреннего узла.
pub fn node_hash(left: Fp, right: Fp) -> Fp {
    permute([Fp::from(TAG_NODE), left, right])[0]
}

/// Хэш пустого слота (паддинг дерева): node_hash(0, 0).
pub fn empty_node() -> Fp {
    node_hash(Fp::zero(), Fp::zero())
}

/// Путь к листу `leaf_index` в дереве из `leaves` (паддинг до 1 << DEPTH):
/// возвращает (root, сиблинги снизу вверх, биты снизу вверх).
/// Нулевая длина листов — корень пустого дерева (все нули).
/// v1.5.11.2: индекс вне дерева — ЧЕСТНАЯ ошибка, а не паника (раньше
/// leaf_index ≥ 1 << depth рвал доступ level[sib] и валил фоновый поток zk:
/// «index out of bounds: the len is 256 but the index is 496»).
pub fn tree_root_and_path(
    leaves: &[Fp],
    depth: usize,
    leaf_index: usize,
) -> Result<(Fp, Vec<Fp>, Vec<bool>), String> {
    let size = 1usize << depth;
    if leaf_index >= size {
        return Err(format!(
            "лист {} вне дерева глубины {} ({} листов)",
            leaf_index, depth, size
        ));
    }
    let mut level: Vec<Fp> = (0..size)
        .map(|i| leaves.get(i).copied().unwrap_or(Fp::zero()))
        .collect();
    let mut siblings = Vec::with_capacity(depth);
    let mut bits = Vec::with_capacity(depth);
    let mut idx = leaf_index;
    for _ in 0..depth {
        let sib = if idx % 2 == 0 { idx + 1 } else { idx - 1 };
        siblings.push(level[sib]);
        bits.push(idx % 2 == 1);
        let mut next = Vec::with_capacity(level.len() / 2);
        for i in (0..level.len()).step_by(2) {
            next.push(node_hash(level[i], level[i + 1]));
        }
        level = next;
        idx /= 2;
    }
    Ok((level[0], siblings, bits))
}

/// Корень дерева (без пути). Индекс 0 лежит в дереве при любом depth ≥ 1,
/// а при depth = 0 цикл пуст — ошибки здесь быть не может.
pub fn tree_root(leaves: &[Fp], depth: usize) -> Fp {
    tree_root_and_path(leaves, depth, 0)
        .expect("индекс 0 всегда в дереве")
        .0
}

/// Проверка направления при сборке пути: слева или справа стоит сиблинг.
pub fn fold_with_path(leaf: Fp, siblings: &[Fp], bits: &[bool]) -> Fp {
    let mut acc = leaf;
    for (sib, bit) in siblings.iter().zip(bits.iter()) {
        acc = if *bit {
            node_hash(*sib, acc)
        } else {
            node_hash(acc, *sib)
        };
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permutation_deterministic() {
        let a = permute([Fp::from(1u64), Fp::from(2u64), Fp::from(3u64)]);
        let b = permute([Fp::from(1u64), Fp::from(2u64), Fp::from(3u64)]);
        assert_eq!(a, b);
        let c = permute([Fp::from(1u64), Fp::from(2u64), Fp::from(4u64)]);
        assert_ne!(a, c);
    }

    #[test]
    fn path_folds_back_to_root() {
        let leaves: Vec<Fp> = (0..5u64)
            .map(|i| leaf_parts(Fp::from(i), Fp::from(100u64 + i), Fp::from(i)).1)
            .collect();
        for idx in 0..5 {
            let (root, sibs, bits) = tree_root_and_path(&leaves, 4, idx).unwrap();
            assert_eq!(fold_with_path(leaves[idx], &sibs, &bits), root);
        }
        // корень привязан к глубине дерева (пустые поддеревья — не ноль:
        // node_hash(0,0) ≠ 0) — это свойство связывает VK с глубиной
        assert_ne!(tree_root(&leaves, 4), tree_root(&leaves, 8));
    }

    /// v1.5.11.2: индекс вне дерева — честная ошибка, никакой паники.
    #[test]
    fn out_of_range_leaf_is_error_not_panic() {
        let leaves: Vec<Fp> = (0..3u64)
            .map(|i| leaf_parts(Fp::from(i), Fp::from(i), Fp::from(i)).1)
            .collect();
        // ровно тот сценарий из журнала: len 256, индекс 496 (глубина 8)
        let err = tree_root_and_path(&leaves, 8, 496).unwrap_err();
        assert!(err.contains("496"), "в ошибке назван лист: {err}");
        // и на текущей глубине контура (12) тоже
        assert!(tree_root_and_path(&leaves, 12, 4096).is_err());
        // граничные значения внутри дерева работают
        assert!(tree_root_and_path(&leaves, 12, 4095).is_ok());
        assert!(tree_root_and_path(&leaves, 2, 0).is_ok());
    }

    #[test]
    fn zero_leaf_hash_differs_from_zero() {
        let (_, leaf) = leaf_parts(Fp::from(7u64), Fp::zero(), Fp::zero());
        assert_ne!(leaf, Fp::zero(), "хэш нулевого аккаунта ≠ 0 (позиция узнаваема)");
        // пустой слот — ровно ноль: различие пустых и нулевых аккаунтов
        let (root_full, _, _) = tree_root_and_path(&[leaf], 2, 0).unwrap();
        assert_eq!(root_full != tree_root(&[], 2), true);
    }
}
