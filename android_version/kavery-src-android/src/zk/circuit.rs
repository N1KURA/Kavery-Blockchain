//! halo2-круг StateTransition (шаг В).
//!
//! Доказывает корректный переход двух листов Poseidon-дерева состояния:
//! отправитель (−amount −fee, nonce+1, range-check 64 бита) и получатель
//! (+amount). Публичные входы: старый/новый корни, параметры перевода,
//! новые баланс/nonce отправителя и баланс получателя. Приватные: старые
//! значения листов и Merkle-пути.
//!
//! Архитектура констант: RC Poseidon — в FIXED-колонках (обязательство на
//! них входит в VK при keygen; подмена фиксированных значений ломает
//! доказательство). MDS и теги домена — Expression::Constant в полиномах
//! гейтов. Спека одна в драйвере ([`super::poseidon`]) и круге: рассинхрон
//! невозможен молча — доказательство просто не верифицируется.

use std::sync::OnceLock;

use halo2_proofs::circuit::{AssignedCell, Layouter, Region, SimpleFloorPlanner, Value};
use ff::PrimeField;
use halo2_proofs::pasta::Fp;
use halo2_proofs::pasta::vesta::Affine;
use halo2_proofs::plonk::{
    create_proof, keygen_pk, keygen_vk, verify_proof, Advice, Circuit, Column, ConstraintSystem,
    Error, Expression, Fixed, Instance, ProvingKey, Selector, VerifyingKey,
};
use halo2_proofs::poly::commitment::Params;
use halo2_proofs::poly::Rotation;
use halo2_proofs::transcript::{Blake2bRead, Blake2bWrite, Challenge255};
use rand::rngs::OsRng;

use super::poseidon::{
    mds, permute_trace, round_constants, RF, ROUNDS, RP, TAG_LEAF1, TAG_LEAF2, TAG_NODE,
};
use super::TREE_DEPTH;

const RF_HALF: usize = RF / 2;

/// Публичные входы круга (в порядке строк instance-колонки).
#[derive(Clone, Debug)]
pub struct PublicInputs {
    pub old_root: Fp,
    pub new_root: Fp,
    pub amount: Fp,
    pub fee: Fp,
    pub sender_addr: Fp,
    pub sender_new_balance: Fp,
    pub sender_new_nonce: Fp,
    pub rec_addr: Fp,
    pub rec_new_balance: Fp,
}

impl PublicInputs {
    /// Строки instance-колонки (порядок обязан совпадать с synthesize).
    pub fn to_row(&self) -> Vec<Fp> {
        vec![
            self.old_root,
            self.new_root,
            self.amount,
            self.fee,
            self.sender_addr,
            self.sender_new_balance,
            self.sender_new_nonce,
            self.rec_addr,
            self.rec_new_balance,
        ]
    }
}

/// Приватные входы круга (свидетель).
#[derive(Clone, Debug)]
pub struct Witness {
    pub sender_balance: Fp,
    pub sender_nonce: Fp,
    pub rec_balance: Fp,
    pub rec_nonce: Fp,
    /// Позиции листов в дереве (биты пути выводятся из индекса).
    pub sender_pos: usize,
    pub rec_pos: usize,
    /// Получатель существовал в старом дереве (иначе его старый лист — ноль).
    pub rec_exists: bool,
    /// Сиблинги снизу вверх: старое и новое деревья (листы изменились —
    /// пути могут различаться на каждом уровне).
    pub sender_old_sibs: Vec<Fp>,
    pub sender_new_sibs: Vec<Fp>,
    pub rec_old_sibs: Vec<Fp>,
    pub rec_new_sibs: Vec<Fp>,
}

pub struct StateTransitionCircuit {
    pub public: PublicInputs,
    pub witness: Witness,
}

/// Конфигурация круга.
#[derive(Clone, Debug)]
pub struct Config {
    pub(crate) s: [Column<Advice>; 3],
    pub(crate) t: [Column<Advice>; 9], // p/q/w на каждую из 3 линий
    pub(crate) g: [Column<Advice>; 4], // z,x,y1,y2 / l,n,sib,r
    pub(crate) b: [Column<Advice>; 2], // running sum, bit
    pub(crate) f_rc: [Column<Fixed>; 3],
    pub(crate) instance: Column<Instance>,
    pub(crate) sel_full: Selector,
    pub(crate) sel_part: Selector,
    pub(crate) sel_absorb_leaf1: Selector,
    pub(crate) sel_absorb_leaf2: Selector,
    pub(crate) sel_absorb_node: Selector,
    pub(crate) sel_sub: Selector,
    pub(crate) sel_add: Selector,
    pub(crate) sel_ninc: Selector,
    pub(crate) sel_swap: Selector,
    pub(crate) sel_bool: Selector,
    pub(crate) sel_bits: Selector,
    pub(crate) sel_bits0: Selector,
    pub(crate) sel_or_zero: Selector,
}

impl Config {
    pub(crate) fn configure(meta: &mut ConstraintSystem<Fp>) -> Self {
        let s: [Column<Advice>; 3] = [
            meta.advice_column(),
            meta.advice_column(),
            meta.advice_column(),
        ];
        let t: [Column<Advice>; 9] = [
            meta.advice_column(),
            meta.advice_column(),
            meta.advice_column(),
            meta.advice_column(),
            meta.advice_column(),
            meta.advice_column(),
            meta.advice_column(),
            meta.advice_column(),
            meta.advice_column(),
        ];
        let g: [Column<Advice>; 4] = [
            meta.advice_column(),
            meta.advice_column(),
            meta.advice_column(),
            meta.advice_column(),
        ];
        let b: [Column<Advice>; 2] = [meta.advice_column(), meta.advice_column()];
        let f_rc: [Column<Fixed>; 3] = [
            meta.fixed_column(),
            meta.fixed_column(),
            meta.fixed_column(),
        ];
        let instance = meta.instance_column();

        // все advice-колонки участвуют в копированиях (copy_advice) —
        // включаем в permutation; instance тоже (публичные входы)
        for col in s.iter().chain(t.iter()).chain(g.iter()).chain(b.iter()) {
            meta.enable_equality(*col);
        }
        meta.enable_equality(instance);

        let sel_full = meta.selector();
        let sel_part = meta.selector();
        let sel_absorb_leaf1 = meta.selector();
        let sel_absorb_leaf2 = meta.selector();
        let sel_absorb_node = meta.selector();
        let sel_sub = meta.selector();
        let sel_add = meta.selector();
        let sel_ninc = meta.selector();
        let sel_swap = meta.selector();
        let sel_bool = meta.selector();
        let sel_bits = meta.selector();
        let sel_bits0 = meta.selector();
        let sel_or_zero = meta.selector();

        let m = mds();
        let cc = |v: Fp| Expression::Constant(v);
        let tag1 = cc(Fp::from(TAG_LEAF1));
        let tag2 = cc(Fp::from(TAG_LEAF2));
        let tagn = cc(Fp::from(TAG_NODE));

        // ── полные раунды: S-box x^5 по всем линиям + MDS-микс.
        // RC — из fixed-колонок ТЕКУЩЕЙ строки (row-зависимые константы,
        // обязательство в VK).
        meta.create_gate("poseidon_full", |meta| {
            let sel = meta.query_selector(sel_full);
            let mut eqs = Vec::with_capacity(12);
            let mut p = Vec::new();
            let mut w = Vec::new();
            for lane in 0..3 {
                let sv = meta.query_advice(s[lane], Rotation::cur());
                let pj = meta.query_advice(t[3 * lane], Rotation::cur());
                let qj = meta.query_advice(t[3 * lane + 1], Rotation::cur());
                let wj = meta.query_advice(t[3 * lane + 2], Rotation::cur());
                let rcj = meta.query_fixed(f_rc[lane]);
                eqs.push(pj.clone() - sv.clone() - rcj);
                eqs.push(qj.clone() - pj.clone() * pj.clone());
                eqs.push(wj.clone() - qj.clone() * qj.clone());
                p.push(pj);
                w.push(wj);
            }
            for i in 0..3 {
                let s_next = meta.query_advice(s[i], Rotation::next());
                let mix = cc(m[i][0]) * p[0].clone() * w[0].clone()
                    + cc(m[i][1]) * p[1].clone() * w[1].clone()
                    + cc(m[i][2]) * p[2].clone() * w[2].clone();
                eqs.push(s_next - mix);
            }
            eqs.into_iter().map(|e| sel.clone() * e).collect::<Vec<_>>()
        });

        // ── частичные раунды: S-box только на линии 0.
        meta.create_gate("poseidon_part", |meta| {
            let sel = meta.query_selector(sel_part);
            let sv = meta.query_advice(s[0], Rotation::cur());
            let p0 = meta.query_advice(t[0], Rotation::cur());
            let q0 = meta.query_advice(t[1], Rotation::cur());
            let w0 = meta.query_advice(t[2], Rotation::cur());
            let rc0 = meta.query_fixed(f_rc[0]);
            let s1 = meta.query_advice(s[1], Rotation::cur());
            let s2 = meta.query_advice(s[2], Rotation::cur());
            let mut eqs = Vec::with_capacity(6);
            eqs.push(p0.clone() - sv.clone() - rc0);
            eqs.push(q0.clone() - p0.clone() * p0.clone());
            eqs.push(w0.clone() - q0.clone() * q0.clone());
            let fifth = p0 * w0;
            for i in 0..3 {
                let s_next = meta.query_advice(s[i], Rotation::next());
                eqs.push(
                    s_next - cc(m[i][0]) * fifth.clone() - cc(m[i][1]) * s1.clone()
                        - cc(m[i][2]) * s2.clone(),
                );
            }
            eqs.into_iter().map(|e| sel.clone() * e).collect::<Vec<_>>()
        });

        // ── absorb-строки: первый слот — тег домена (константа в полиноме),
        // остальные два — копии источников (связаны constrain_equal).
        meta.create_gate("absorb_leaf1", |meta| {
            let sel = meta.query_selector(sel_absorb_leaf1);
            let s0 = meta.query_advice(s[0], Rotation::cur());
            vec![sel * (s0 - tag1.clone())]
        });
        meta.create_gate("absorb_leaf2", |meta| {
            let sel = meta.query_selector(sel_absorb_leaf2);
            let s0 = meta.query_advice(s[0], Rotation::cur());
            vec![sel * (s0 - tag2.clone())]
        });
        meta.create_gate("absorb_node", |meta| {
            let sel = meta.query_selector(sel_absorb_node);
            let s0 = meta.query_advice(s[0], Rotation::cur());
            vec![sel * (s0 - tagn.clone())]
        });

        // ── арифметика перехода (y1/y2 — копии instance-ячеек: привязаны).
        meta.create_gate("sub_amount_fee", |meta| {
            let sel = meta.query_selector(sel_sub);
            let z = meta.query_advice(g[0], Rotation::cur());
            let x = meta.query_advice(g[1], Rotation::cur());
            let y1 = meta.query_advice(g[2], Rotation::cur());
            let y2 = meta.query_advice(g[3], Rotation::cur());
            vec![sel * (z - x + y1 + y2)]
        });
        meta.create_gate("add_amount", |meta| {
            let sel = meta.query_selector(sel_add);
            let z = meta.query_advice(g[0], Rotation::cur());
            let x = meta.query_advice(g[1], Rotation::cur());
            let y1 = meta.query_advice(g[2], Rotation::cur());
            vec![sel * (z - x - y1)]
        });
        meta.create_gate("nonce_inc", |meta| {
            let sel = meta.query_selector(sel_ninc);
            let z = meta.query_advice(g[0], Rotation::cur());
            let x = meta.query_advice(g[1], Rotation::cur());
            vec![sel * (z - x - cc(Fp::one()))]
        });

        // ── направление пути: l = n + bit·(sib − n), r = sib + bit·(n − sib)
        meta.create_gate("path_swap", |meta| {
            let sel = meta.query_selector(sel_swap);
            let l = meta.query_advice(g[0], Rotation::cur());
            let n = meta.query_advice(g[1], Rotation::cur());
            let sib = meta.query_advice(g[2], Rotation::cur());
            let r = meta.query_advice(g[3], Rotation::cur());
            let bit = meta.query_advice(b[1], Rotation::cur());
            vec![
                sel.clone()
                    * (l.clone() - n.clone() - bit.clone() * sib.clone()
                        + bit.clone() * n.clone()),
                sel * (r - sib.clone() - bit.clone() * n.clone() + bit * sib),
            ]
        });
        meta.create_gate("bool_bit", |meta| {
            let sel = meta.query_selector(sel_bool);
            let bit = meta.query_advice(b[1], Rotation::cur());
            vec![sel * ((cc(Fp::one()) - bit.clone()) * bit)]
        });

        // ── 64-битное разложение: run' = 2·run + bit, run0 = bit
        meta.create_gate("bits_step", |meta| {
            let sel = meta.query_selector(sel_bits);
            let run = meta.query_advice(b[0], Rotation::cur());
            let run_prev = meta.query_advice(b[0], Rotation::prev());
            let bit = meta.query_advice(b[1], Rotation::cur());
            vec![sel * (run - cc(Fp::from(2u64)) * run_prev - bit)]
        });
        meta.create_gate("bits_first", |meta| {
            let sel = meta.query_selector(sel_bits0);
            let run = meta.query_advice(b[0], Rotation::cur());
            let bit = meta.query_advice(b[1], Rotation::cur());
            vec![sel * (run - bit)]
        });

        // ── лист получателя: chosen = exists·h (отсутствующий = ноль дерева)
        meta.create_gate("leaf_or_zero", |meta| {
            let sel = meta.query_selector(sel_or_zero);
            let chosen = meta.query_advice(g[0], Rotation::cur());
            let h = meta.query_advice(g[1], Rotation::cur());
            let exists = meta.query_advice(b[1], Rotation::cur());
            vec![sel * (chosen - exists * h)]
        });

        Config {
            s,
            t,
            g,
            b,
            f_rc,
            instance,
            sel_full,
            sel_part,
            sel_absorb_leaf1,
            sel_absorb_leaf2,
            sel_absorb_node,
            sel_sub,
            sel_add,
            sel_ninc,
            sel_swap,
            sel_bool,
            sel_bits,
            sel_bits0,
            sel_or_zero,
        }
    }
}

/// Биты u64-значения (младший бит первым) — для range-check.
/// pasta Fp::to_bytes — little-endian сериализация.
fn bits_le64(v: &Fp) -> Vec<bool> {
    let bytes = v.to_repr();
    let mut out = Vec::with_capacity(64);
    for i in 0..8 {
        let byte = bytes[i];
        for j in 0..8 {
            out.push((byte >> j) & 1 == 1);
        }
    }
    out
}

impl StateTransitionCircuit {
    /// Пермутация Poseidon: absorb-строка + 64 строки раундов. Каждая
    /// advice-ячейка назначается ОДИН раз; значения передаются явно
    /// (Value в 0.3.5 не разворачивается, свидетель — в структуре круга).
    /// Возвращает (ячейки выхода, значение выхода, новая позиция).
    pub(crate) fn permute(
        region: &mut Region<'_, Fp>,
        cfg: &Config,
        offset: usize,
        absorb_sel: Selector,
        inputs: [&AssignedCell<Fp, Fp>; 2],
        input_vals: [Fp; 3], // [тег, in1, in2]
    ) -> Result<([AssignedCell<Fp, Fp>; 3], Fp, usize), Error> {
        let rc = round_constants();
        // absorb-строка: s0 — тег (гейт привязывает к константе), s1/s2 — копии
        let tag = input_vals[0];
        let s0 = region.assign_advice(|| "absorb.tag", cfg.s[0], offset, || Value::known(tag))?;
        let s1 = inputs[0].copy_advice(|| "absorb.in1", region, cfg.s[1], offset)?;
        let s2 = inputs[1].copy_advice(|| "absorb.in2", region, cfg.s[2], offset)?;
        absorb_sel.enable(region, offset)?;

        let states = permute_trace([tag, input_vals[1], input_vals[2]]);
        let mut cur_cells: [AssignedCell<Fp, Fp>; 3] = [s0, s1, s2];
        for r in 0..ROUNDS {
            let row = offset + r;
            let is_full = r < RF_HALF || r >= RF_HALF + RP;
            for lane in 0..3 {
                let cval = if is_full || lane == 0 { rc[r][lane] } else { Fp::zero() };
                region.assign_fixed(|| "rc", cfg.f_rc[lane], row, || Value::known(cval))?;
            }
            for lane in 0..3 {
                if is_full || lane == 0 {
                    let pv = states[r][lane] + rc[r][lane];
                    region.assign_advice(|| "p", cfg.t[3 * lane], row, || Value::known(pv))?;
                    region.assign_advice(|| "q", cfg.t[3 * lane + 1], row, || Value::known(pv * pv))?;
                    region.assign_advice(|| "w", cfg.t[3 * lane + 2], row, || Value::known(pv * pv * pv * pv))?;
                }
            }
            let mut next_cells: [AssignedCell<Fp, Fp>; 3] = cur_cells.clone();
            for lane in 0..3 {
                next_cells[lane] = region.assign_advice(
                    || "s_next",
                    cfg.s[lane],
                    row + 1,
                    || Value::known(states[r + 1][lane]),
                )?;
            }
            if is_full {
                cfg.sel_full.enable(region, row)?;
            } else {
                cfg.sel_part.enable(region, row)?;
            }
            cur_cells = next_cells;
        }
        Ok((cur_cells, states[ROUNDS][0], offset + ROUNDS + 1))
    }

    /// Хэш листа (две пермутации). Возвращает (ячейка, значение, позиция).
    pub(crate) fn leaf_hash(
        region: &mut Region<'_, Fp>,
        cfg: &Config,
        offset: usize,
        addr: &AssignedCell<Fp, Fp>,
        balance: &AssignedCell<Fp, Fp>,
        nonce: &AssignedCell<Fp, Fp>,
        addr_v: Fp,
        balance_v: Fp,
        nonce_v: Fp,
    ) -> Result<(AssignedCell<Fp, Fp>, Fp, usize), Error> {
        let (x_cells, x_v, off) = Self::permute(
            region, cfg, offset, cfg.sel_absorb_leaf1,
            [balance, nonce], [Fp::from(TAG_LEAF1), balance_v, nonce_v],
        )?;
        let (leaf_cells, leaf_v, off2) = Self::permute(
            region, cfg, off, cfg.sel_absorb_leaf2,
            [addr, &x_cells[0]], [Fp::from(TAG_LEAF2), addr_v, x_v],
        )?;
        Ok((leaf_cells[0].clone(), leaf_v, off2))
    }

    /// Проход по пути: swap каждого уровня + node-хэш. Сиблинги и биты —
    /// конкретные значения; возвращает (корень, значение корня, биты, поз.).
    #[allow(clippy::type_complexity)]
    pub(crate) fn path_fold(
        region: &mut Region<'_, Fp>,
        cfg: &Config,
        offset: usize,
        leaf: &AssignedCell<Fp, Fp>,
        leaf_v: Fp,
        sibs: &[Fp],
        bits: &[bool],
        bit_source: Option<&[AssignedCell<Fp, Fp>]>,
    ) -> Result<(AssignedCell<Fp, Fp>, Fp, Vec<AssignedCell<Fp, Fp>>, usize), Error> {
        let mut node = leaf.clone();
        let mut node_v = leaf_v;
        let mut off = offset;
        let mut bit_cells = Vec::new();
        for level in 0..TREE_DEPTH {
            let bit_cell = match bit_source {
                Some(src) => src[level].copy_advice(|| "bit.copy", region, cfg.b[1], off)?,
                None => region.assign_advice(
                    || "bit",
                    cfg.b[1],
                    off,
                    || Value::known(Fp::from(bits[level] as u64)),
                )?,
            };
            bit_cells.push(bit_cell.clone());
            let _n_cell = node.copy_advice(|| "n", region, cfg.g[1], off)?;
            let sib_cell = region.assign_advice(|| "sib", cfg.g[2], off, || Value::known(sibs[level]))?;
            let bit = bits[level];
            let (n_v, sib_v) = (node_v, sibs[level]);
            let l_v = n_v + Fp::from(bit as u64) * (sib_v - n_v);
            let r_v = sib_v + Fp::from(bit as u64) * (n_v - sib_v);
            let l_cell = region.assign_advice(|| "l", cfg.g[0], off, || Value::known(l_v))?;
            let r_cell = region.assign_advice(|| "r", cfg.g[3], off, || Value::known(r_v))?;
            cfg.sel_swap.enable(region, off)?;
            cfg.sel_bool.enable(region, off)?;
            off += 1;
            let (nh, nh_v, off2) = Self::permute(
                region, cfg, off, cfg.sel_absorb_node,
                [&l_cell, &r_cell], [Fp::from(TAG_NODE), l_v, r_v],
            )?;
            let _ = (sib_cell, _n_cell);
            node = nh[0].clone();
            node_v = nh_v;
            off = off2;
        }
        Ok((node, node_v, bit_cells, off))
    }

    /// 64-битный range-check значения (биты — свидетель, сумма связана).
    pub(crate) fn range_check(
        region: &mut Region<'_, Fp>,
        cfg: &Config,
        offset: usize,
        value: &AssignedCell<Fp, Fp>,
        value_v: Fp,
    ) -> Result<usize, Error> {
        // run' = 2·run + bit собирает значение СТАРШИМ битом вперёд:
        // разворачиваем LSB-список (to_repr — little-endian) в MSB-порядок
        let mut bits = bits_le64(&value_v);
        bits.reverse();
        let mut off = offset;
        let mut run_cell: Option<AssignedCell<Fp, Fp>> = None;
        for (i, bit) in bits.iter().enumerate() {
            let _bit_cell = region.assign_advice(
                || "rb",
                cfg.b[1],
                off,
                || Value::known(Fp::from(*bit as u64)),
            )?;
            let run_v = if i == 0 {
                Fp::from(*bit as u64)
            } else {
                let prev = bits[..i].iter().fold(0u64, |acc, b| (acc * 2) + *b as u64);
                Fp::from(prev * 2 + *bit as u64)
            };
            let rc_cell = region.assign_advice(|| "run", cfg.b[0], off, || Value::known(run_v))?;
            if i == 0 {
                cfg.sel_bits0.enable(region, off)?;
            } else {
                cfg.sel_bits.enable(region, off)?;
            }
            cfg.sel_bool.enable(region, off)?;
            run_cell = Some(rc_cell);
            off += 1;
        }
        region.constrain_equal(value.cell(), run_cell.expect("биты назначены").cell())?;
        Ok(off)
    }
}

impl Circuit<Fp> for StateTransitionCircuit {
    type Config = Config;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        StateTransitionCircuit {
            public: self.public.clone(),
            witness: Witness {
                sender_balance: Fp::zero(),
                sender_nonce: Fp::zero(),
                rec_balance: Fp::zero(),
                rec_nonce: Fp::zero(),
                sender_pos: 0,
                rec_pos: 0,
                rec_exists: false,
                sender_old_sibs: vec![Fp::zero(); TREE_DEPTH],
                sender_new_sibs: vec![Fp::zero(); TREE_DEPTH],
                rec_old_sibs: vec![Fp::zero(); TREE_DEPTH],
                rec_new_sibs: vec![Fp::zero(); TREE_DEPTH],
            },
        }
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Config {
        Config::configure(meta)
    }

    fn synthesize(&self, config: Config, mut layouter: impl Layouter<Fp>) -> Result<(), Error> {
        layouter.assign_region(
            || "state transition",
            |mut region| {
                let region = &mut region;
                let cfg = &config;
                let mut off = 0usize;

                // ── публичные ячейки (строки 0..8 instance-колонки)
                let inst: Vec<AssignedCell<Fp, Fp>> = (0..9)
                    .map(|i| {
                        region.assign_advice_from_instance(
                            || format!("pub{}", i),
                            cfg.instance,
                            i,
                            cfg.g[1],
                            off + i,
                        )
                    })
                    .collect::<Result<_, _>>()?;
                off += 9;
                let (old_root, new_root) = (inst[0].clone(), inst[1].clone());
                let sender_addr = inst[4].clone();
                let rec_addr = inst[7].clone();

                // ── конкретные значения (свидетель круга)
                let amount_v = self.public.amount;
                let fee_v = self.public.fee;
                let sbal_v = self.witness.sender_balance;
                let snon_v = self.witness.sender_nonce;
                let rbal_v = self.witness.rec_balance;
                let rnon_v = self.witness.rec_nonce;
                let saddr_v = self.public.sender_addr;
                let raddr_v = self.public.rec_addr;
                let new_bal_v = sbal_v - amount_v - fee_v;
                let new_non_v = snon_v + Fp::one();
                let rec_new_v = rbal_v + amount_v;

                // ── приватные исходные ячейки
                let sbal = region.assign_advice(|| "sbal", cfg.g[1], off, || Value::known(sbal_v))?;
                let snon = region.assign_advice(|| "snon", cfg.g[2], off, || Value::known(snon_v))?;
                let rbal = region.assign_advice(|| "rbal", cfg.g[3], off, || Value::known(rbal_v))?;
                off += 1;
                let rnon = region.assign_advice(|| "rnon", cfg.g[0], off, || Value::known(rnon_v))?;
                off += 1;

                // ── старые листы
                let (s_leaf, s_leaf_v, o1) =
                    Self::leaf_hash(region, cfg, off, &sender_addr, &sbal, &snon, saddr_v, sbal_v, snon_v)?;
                let (r_leaf_raw, r_leaf_raw_v, o2) =
                    Self::leaf_hash(region, cfg, o1, &rec_addr, &rbal, &rnon, raddr_v, rbal_v, rnon_v)?;
                off = o2;
                // лист получателя в СТАРОМ дереве: exists ? H(...) : 0
                let exists_v = self.witness.rec_exists;
                let oz = off;
                let _h = r_leaf_raw.copy_advice(|| "rec.h", region, cfg.g[1], oz)?;
                let _e = region.assign_advice(
                    || "rec.exists",
                    cfg.b[1],
                    oz,
                    || Value::known(Fp::from(exists_v as u64)),
                )?;
                let rec_leaf = region.assign_advice(
                    || "rec.chosen",
                    cfg.g[0],
                    oz,
                    || Value::known(Fp::from(exists_v as u64) * r_leaf_raw_v),
                )?;
                cfg.sel_or_zero.enable(region, oz)?;
                cfg.sel_bool.enable(region, oz)?;
                off += 1;
                let r_leaf = rec_leaf;
                let r_leaf_v = Fp::from(exists_v as u64) * r_leaf_raw_v;

                // ── новый баланс: z = sbal − amount − fee; range-check; = публичному
                let z_row = off;
                let _a1 = inst[2].copy_advice(|| "amount", region, cfg.g[2], z_row)?;
                let _f1 = inst[3].copy_advice(|| "fee", region, cfg.g[3], z_row)?;
                let _s1 = sbal.copy_advice(|| "sbal.x", region, cfg.g[1], z_row)?;
                let new_bal = region.assign_advice(|| "new_bal", cfg.g[0], z_row, || Value::known(new_bal_v))?;
                cfg.sel_sub.enable(region, z_row)?;
                off += 1;
                off = Self::range_check(region, cfg, off, &new_bal, new_bal_v)?;
                region.constrain_equal(new_bal.cell(), inst[5].cell())?;

                // ── nonce: z = snon + 1; = публичному
                let n_row = off;
                let _s2 = snon.copy_advice(|| "snon.x", region, cfg.g[1], n_row)?;
                let new_non = region.assign_advice(|| "new_non", cfg.g[0], n_row, || Value::known(new_non_v))?;
                cfg.sel_ninc.enable(region, n_row)?;
                off += 1;
                region.constrain_equal(new_non.cell(), inst[6].cell())?;

                // ── баланс получателя: z = rbal + amount; = публичному
                let ra_row = off;
                let _a2 = inst[2].copy_advice(|| "amount2", region, cfg.g[2], ra_row)?;
                let _r1 = rbal.copy_advice(|| "rbal.x", region, cfg.g[1], ra_row)?;
                let rec_new_bal = region.assign_advice(|| "rec_new_bal", cfg.g[0], ra_row, || Value::known(rec_new_v))?;
                cfg.sel_add.enable(region, ra_row)?;
                off += 1;
                region.constrain_equal(rec_new_bal.cell(), inst[8].cell())?;

                // ── новые листы
                let (s_leaf_new, s_leaf_new_v, o3) =
                    Self::leaf_hash(region, cfg, off, &sender_addr, &new_bal, &new_non, saddr_v, new_bal_v, new_non_v)?;
                let (r_leaf_new, r_leaf_new_v, o4) =
                    Self::leaf_hash(region, cfg, o3, &rec_addr, &rec_new_bal, &rnon, raddr_v, rec_new_v, rnon_v)?;
                off = o4;

                // ── пути старого дерева (оба листа → old_root)
                let bits_of = |pos: usize| -> Vec<bool> {
                    (0..TREE_DEPTH).map(|lvl| (pos >> lvl) & 1 == 1).collect()
                };
                let bits_s = bits_of(self.witness.sender_pos);
                let bits_r = bits_of(self.witness.rec_pos);
                let (root_s_old, _sv1, bits_s_cells, o5) =
                    Self::path_fold(region, cfg, o4, &s_leaf, s_leaf_v, &self.witness.sender_old_sibs, &bits_s, None)?;
                region.constrain_equal(root_s_old.cell(), old_root.cell())?;
                let (root_r_old, _sv2, bits_r_cells, o6) =
                    Self::path_fold(region, cfg, o5, &r_leaf, r_leaf_v, &self.witness.rec_old_sibs, &bits_r, None)?;
                region.constrain_equal(root_r_old.cell(), old_root.cell())?;

                // ── пути нового дерева (те же позиции — биты копируются)
                let (root_s_new, _sv3, _b1, o7) =
                    Self::path_fold(region, cfg, o6, &s_leaf_new, s_leaf_new_v, &self.witness.sender_new_sibs, &bits_s, Some(&bits_s_cells))?;
                region.constrain_equal(root_s_new.cell(), new_root.cell())?;
                let (root_r_new, _sv4, _b2, o8) =
                    Self::path_fold(region, cfg, o7, &r_leaf_new, r_leaf_new_v, &self.witness.rec_new_sibs, &bits_r, Some(&bits_r_cells))?;
                region.constrain_equal(root_r_new.cell(), new_root.cell())?;
                off = o8;
                let _ = (off, new_root.clone());
                Ok(())
            },
        )?;
        Ok(())
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// Шаг Г: круг CreditTransition (T1) — кредит комиссий+эмиссии пропозеру блока.
// Единственный изменённый лист — аккаунт пропозера: new = old + delta
// (64-битный range-check — переполнение ловится), nonce НЕ меняется.
// Колонки/гейты — ТЕ ЖЕ, что у StateTransition (Config общий): RC Poseidon
// вшиты в fixed-колонки и в этом VK обязательством. ~1.4к строк → K=11.
// ═════════════════════════════════════════════════════════════════════════════

/// Публичные входы кредитного шага (порядок строк instance-колонки).
#[derive(Clone, Debug)]
pub struct CreditPublic {
    pub old_root: Fp,
    pub new_root: Fp,
    pub addr: Fp,
    pub delta: Fp,
    pub new_balance: Fp,
}

impl CreditPublic {
    /// Строки instance-колонки (порядок обязан совпадать с synthesize).
    pub fn to_row(&self) -> Vec<Fp> {
        vec![
            self.old_root,
            self.new_root,
            self.addr,
            self.delta,
            self.new_balance,
        ]
    }
}

/// Приватные входы кредитного шага.
#[derive(Clone, Debug)]
pub struct CreditWitness {
    pub old_balance: Fp,
    pub nonce: Fp,
    /// Позиция листа пропозера в дереве эпохи.
    pub pos: usize,
    pub old_sibs: Vec<Fp>,
    pub new_sibs: Vec<Fp>,
}

pub struct CreditCircuit {
    pub public: CreditPublic,
    pub witness: CreditWitness,
}

/// Параметр кредитного круга: 2^11 строк (~1.4к занято).
pub const K_CREDIT: u32 = 11;

impl Circuit<Fp> for CreditCircuit {
    type Config = Config;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        CreditCircuit {
            public: self.public.clone(),
            witness: CreditWitness {
                old_balance: Fp::zero(),
                nonce: Fp::zero(),
                pos: 0,
                old_sibs: vec![Fp::zero(); TREE_DEPTH],
                new_sibs: vec![Fp::zero(); TREE_DEPTH],
            },
        }
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Config {
        Config::configure(meta)
    }

    fn synthesize(&self, config: Config, mut layouter: impl Layouter<Fp>) -> Result<(), Error> {
        layouter.assign_region(
            || "credit transition",
            |mut region| {
                let region = &mut region;
                let cfg = &config;
                let mut off = 0usize;

                // ── публичные ячейки (строки 0..4 instance-колонки)
                let inst: Vec<AssignedCell<Fp, Fp>> = (0..5)
                    .map(|i| {
                        region.assign_advice_from_instance(
                            || format!("pub{}", i),
                            cfg.instance,
                            i,
                            cfg.g[1],
                            off + i,
                        )
                    })
                    .collect::<Result<_, _>>()?;
                off += 5;
                let (old_root, new_root) = (inst[0].clone(), inst[1].clone());
                let addr = inst[2].clone();

                let old_bal_v = self.witness.old_balance;
                let nonce_v = self.witness.nonce;
                let new_bal_v = self.public.new_balance;
                let addr_v = self.public.addr;

                let old_bal = region.assign_advice(
                    || "old_bal",
                    cfg.g[2],
                    off,
                    || Value::known(old_bal_v),
                )?;
                let nonce =
                    region.assign_advice(|| "nonce", cfg.g[3], off, || Value::known(nonce_v))?;
                off += 1;

                // ── старый лист пропозера
                let (leaf_old, leaf_old_v, o1) = StateTransitionCircuit::leaf_hash(
                    region, cfg, off, &addr, &old_bal, &nonce, addr_v, old_bal_v, nonce_v,
                )?;

                // ── new = old + delta: range-check 64 бита, равенство публичному
                let z_row = o1;
                let _d = inst[3].copy_advice(|| "delta", region, cfg.g[2], z_row)?;
                let _x = old_bal.copy_advice(|| "old_bal.x", region, cfg.g[1], z_row)?;
                let new_bal = region.assign_advice(
                    || "new_bal",
                    cfg.g[0],
                    z_row,
                    || Value::known(new_bal_v),
                )?;
                cfg.sel_add.enable(region, z_row)?;
                off = StateTransitionCircuit::range_check(region, cfg, z_row + 1, &new_bal, new_bal_v)?;
                region.constrain_equal(new_bal.cell(), inst[4].cell())?;

                // ── новый лист пропозера (nonce не менялся)
                let (leaf_new, leaf_new_v, o2) = StateTransitionCircuit::leaf_hash(
                    region, cfg, off, &addr, &new_bal, &nonce, addr_v, new_bal_v, nonce_v,
                )?;

                // ── пути: старое дерево → old_root, новое → new_root (биты те же)
                let bits: Vec<bool> = (0..TREE_DEPTH)
                    .map(|lvl| (self.witness.pos >> lvl) & 1 == 1)
                    .collect();
                let (root_old, _v1, bits_cells, o3) = StateTransitionCircuit::path_fold(
                    region, cfg, o2, &leaf_old, leaf_old_v, &self.witness.old_sibs, &bits, None,
                )?;
                region.constrain_equal(root_old.cell(), old_root.cell())?;
                let (root_new, _v2, _b, _o4) = StateTransitionCircuit::path_fold(
                    region,
                    cfg,
                    o3,
                    &leaf_new,
                    leaf_new_v,
                    &self.witness.new_sibs,
                    &bits,
                    Some(&bits_cells),
                )?;
                region.constrain_equal(root_new.cell(), new_root.cell())?;
                let _ = off;
                Ok(())
            },
        )?;
        Ok(())
    }
}

// ── ключи кредитного круга (лениво, один раз на процесс) ────────────────────

struct CreditKeys {
    params: Params<Affine>,
    pk: ProvingKey<Affine>,
    vk: VerifyingKey<Affine>,
}

static CREDIT_KEYS: OnceLock<CreditKeys> = OnceLock::new();

fn credit_keys() -> &'static CreditKeys {
    CREDIT_KEYS.get_or_init(|| {
        let params = Params::<Affine>::new(K_CREDIT);
        let dummy = CreditCircuit {
            public: CreditPublic {
                old_root: Fp::zero(),
                new_root: Fp::zero(),
                addr: Fp::zero(),
                delta: Fp::zero(),
                new_balance: Fp::zero(),
            },
            witness: CreditWitness {
                old_balance: Fp::zero(),
                nonce: Fp::zero(),
                pos: 0,
                old_sibs: vec![Fp::zero(); TREE_DEPTH],
                new_sibs: vec![Fp::zero(); TREE_DEPTH],
            },
        };
        let vk = keygen_vk(&params, &dummy).expect("credit vk");
        let pk = keygen_pk(&params, vk.clone(), &dummy).expect("credit pk");
        CreditKeys { params, pk, vk }
    })
}

/// Доказать кредитный шаг. Возвращает (блоб доказательства, публичная строка).
pub fn prove_credit(
    witness: CreditWitness,
    public: CreditPublic,
) -> Result<(Vec<u8>, Vec<Fp>), String> {
    let k = credit_keys();
    let row = public.to_row();
    let circuit = CreditCircuit { public, witness };
    let mut transcript = Blake2bWrite::<_, Affine, Challenge255<_>>::init(vec![]);
    create_proof(&k.params, &k.pk, &[circuit], &[&[&row]], OsRng, &mut transcript)
        .map_err(|e| format!("кредитное доказательство не построено: {e:?}"))?;
    Ok((transcript.finalize(), row))
}

/// Верифицировать кредитное доказательство против публичной строки.
pub fn verify_credit(proof: &[u8], public: &[Fp]) -> bool {
    let k = credit_keys();
    verify_credit_with(&k.params, &k.vk, proof, public)
}

/// Верификация с ЯВНО заданными параметрами — для zk-verify с ключами,
/// загруженными из файла (SRS между процессами, шаг Г).
pub fn verify_credit_with(
    params: &Params<Affine>,
    vk: &VerifyingKey<Affine>,
    proof: &[u8],
    public: &[Fp],
) -> bool {
    let mut transcript = Blake2bRead::<_, Affine, Challenge255<_>>::init(proof);
    verify_proof(
        params,
        vk,
        halo2_proofs::plonk::SingleVerifier::new(params),
        &[&[public]],
        &mut transcript,
    )
    .is_ok()
}

#[cfg(test)]
mod credit_tests {
    use super::*;
    use crate::state::{Account, Accounts};
    use crate::zk::poseidon::{leaf_parts, tree_root_and_path};
    use crate::zk::{addr_to_fp, u64_to_fp};
    use std::collections::BTreeMap;

    /// Случай: пропозер `a` с балансом 100 получает кредит delta=15 (nonce 3).
    /// Дерево эпохи — над ключами КОНЕЧНОГО состояния (шаг Г).
    fn build_case(old_bal: u64, delta: u64, new_bal: u64, nonce: u64) -> (CreditWitness, CreditPublic) {
        let a = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let b = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let mut old = Accounts::new();
        old.insert(a.into(), Account { balance: old_bal, nonce });
        old.insert(b.into(), Account { balance: 7, nonce: 0 });
        let mut new = Accounts::new();
        new.insert(a.into(), Account { balance: new_bal, nonce });
        new.insert(b.into(), Account { balance: 7, nonce: 0 });
        let keys: Vec<String> = new.keys().cloned().collect();
        let pos = keys.iter().position(|k| k == a).unwrap();
        let leaves = |st: &Accounts| -> Vec<Fp> {
            keys.iter()
                .map(|k| {
                    st.get(k)
                        .map(|acc| leaf_parts(addr_to_fp(k), u64_to_fp(acc.balance), u64_to_fp(acc.nonce)).1)
                        .unwrap_or(Fp::zero())
                })
                .collect()
        };
        let (ro, sibs_old, _) = tree_root_and_path(&leaves(&old), TREE_DEPTH, pos).unwrap();
        let (rn, sibs_new, _) = tree_root_and_path(&leaves(&new), TREE_DEPTH, pos).unwrap();
        (
            CreditWitness {
                old_balance: u64_to_fp(old_bal),
                nonce: u64_to_fp(nonce),
                pos,
                old_sibs: sibs_old,
                new_sibs: sibs_new,
            },
            CreditPublic {
                old_root: ro,
                new_root: rn,
                addr: addr_to_fp(a),
                delta: u64_to_fp(delta),
                new_balance: u64_to_fp(new_bal),
            },
        )
    }

    #[test]
    fn credit_roundtrip() {
        let (w, p) = build_case(100, 15, 115, 3);
        let (proof, row) = prove_credit(w, p.clone()).unwrap();
        assert_eq!(row, p.to_row());
        assert!(verify_credit(&proof, &row), "кредитный шаг обязан верифицироваться");
    }

    #[test]
    fn credit_tampered_delta_rejected() {
        let (w, p) = build_case(100, 15, 115, 3);
        let (proof, row) = prove_credit(w, p).unwrap();
        let mut bad = row.clone();
        bad[3] = Fp::from(16u64); // чужая дельта
        assert!(!verify_credit(&proof, &bad));
        let mut bad2 = row;
        bad2[4] = Fp::from(999u64); // чужой новый баланс
        assert!(!verify_credit(&proof, &bad2));
    }

    #[test]
    fn credit_overflow_rejected() {
        // 100 + (2^64 - 1) переполняет u64: range-check обязан отвергнуть
        let (w, p) = build_case(100, u64::MAX, 99, 3);
        let (proof, row) = prove_credit(w, p).unwrap();
        assert!(!verify_credit(&proof, &row), "переполнение баланса не проходит");
    }

    #[test]
    fn credit_mock_satisfiable() {
        let (w, p) = build_case(100, 15, 115, 3);
        let row = p.to_row();
        let circuit = CreditCircuit { public: p, witness: w };
        let prover = halo2_proofs::dev::MockProver::run(K_CREDIT, &circuit, vec![row]).unwrap();
        if let Err(failures) = prover.verify() {
            for f in &failures {
                eprintln!("CREDIT VIOLATION: {f:?}");
            }
            panic!("нарушений быть не должно");
        }
    }
}
