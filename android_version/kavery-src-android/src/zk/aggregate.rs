//! Агрегация zk-доказательств эпохи: много шагов → ОДИН halo2-пруф (на чанк).
//!
//! Идея (п.2 команды Эйвери): вместо проверки N доказательств по шагам
//! проверяется ОДНО доказательство, внутри которого вся цепочка переходов
//! эпохи: корень шага i+1 копией связан с корнем шага i, первый корень —
//! публичный (состояние на границе эпохи), последний — публичный
//! (= state_root заголовка блока h, шаг А). Публичные параметры шагов
//! (суммы, адреса, новые балансы) лежат в instance-строках — верификатор
//! берёт их из сериализованной эпохи (ZkStep), приватные пути — witness.
//!
//! Шаги эпохи — T2 (перевод, круг шага В) и T1 (кредит, круг шага Г):
//! те же колонки/селекторы ([`Config`]), та же Poseidon-спека. Тело
//! перехода повторено для батча с копийной связкой корней. VK свой на
//! (K, состав шагов) — ключи кэшируются в процессе.
//!
//! Границы прототипа: полный рекурсивный верификатор (проверка доказательства
//! ВНУТРИ круга — folding/Nova) — следующий этап; здесь «агрегация» =
//! развёртка всех шагов чанка в один круг: N проверок → 1, промежуточные
//! корни перестают быть публичными входами.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use ff::PrimeField;
use halo2_proofs::circuit::{AssignedCell, Layouter, Region, SimpleFloorPlanner, Value};
use halo2_proofs::pasta::Fp;
use halo2_proofs::pasta::vesta::Affine;
use halo2_proofs::plonk::{
    create_proof, keygen_pk, keygen_vk, verify_proof, Circuit, ConstraintSystem, Error, ProvingKey,
    VerifyingKey,
};
use halo2_proofs::poly::commitment::Params;
use halo2_proofs::transcript::{Blake2bRead, Blake2bWrite, Challenge255};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};

use crate::zk::circuit::{
    Config, CreditPublic, CreditWitness, PublicInputs, StateTransitionCircuit, Witness,
};
use crate::zk::driver::{
    build_credit_on_keys, build_transition_on_keys, fp_hex, fp_of_hex, fp_to_u64,
    poseidon_root_hex, ZkStep,
};
use super::u64_to_fp;
use super::TREE_DEPTH;

/// Оценка строк на перевод (T2): 599 + 264·TREE_DEPTH (глубина 12 → 3767) + запас.
const ROWS_T2: usize = 3_800;
/// Оценка строк на кредит (T1): ~334 + 132·TREE_DEPTH (глубина 12 → ~1918) + запас.
const ROWS_T1: usize = 2_000;
/// Запас на публичные строки и служебные ряды.
const ROWS_SLACK: usize = 256;
/// Потолок K (память прувера растёт как 2^K): выше — отказ с подсказкой.
pub const K_MAX: u32 = 18;

/// Шаг эпохи в батч-круге: публичные входы + приватный свидетель.
#[derive(Clone, Debug)]
pub enum BatchStep {
    Transfer {
        public: PublicInputs,
        witness: Witness,
    },
    Credit {
        public: CreditPublic,
        witness: CreditWitness,
    },
}

impl BatchStep {
    /// Публичная часть шага из сериализованной формы (ZkStep); свидетель —
    /// нулевой (для VK/row; настоящий witness даёт драйвер эпохи).
    pub fn public_from_zk(step: &ZkStep) -> Result<Self, String> {
        match step {
            ZkStep::Transfer {
                old_root,
                new_root,
                amount,
                fee,
                sender_addr,
                sender_new_balance,
                sender_new_nonce,
                rec_addr,
                rec_new_balance,
                ..
            } => Ok(BatchStep::Transfer {
                public: PublicInputs {
                    old_root: fp_of_hex(old_root)?,
                    new_root: fp_of_hex(new_root)?,
                    amount: u64_to_fp(*amount),
                    fee: u64_to_fp(*fee),
                    sender_addr: super::addr_to_fp(sender_addr),
                    sender_new_balance: u64_to_fp(*sender_new_balance),
                    sender_new_nonce: u64_to_fp(*sender_new_nonce),
                    rec_addr: super::addr_to_fp(rec_addr),
                    rec_new_balance: u64_to_fp(*rec_new_balance),
                },
                witness: zero_witness(),
            }),
            ZkStep::Credit {
                old_root,
                new_root,
                addr,
                delta,
                new_balance,
                ..
            } => Ok(BatchStep::Credit {
                public: CreditPublic {
                    old_root: fp_of_hex(old_root)?,
                    new_root: fp_of_hex(new_root)?,
                    addr: super::addr_to_fp(addr),
                    delta: u64_to_fp(*delta),
                    new_balance: u64_to_fp(*new_balance),
                },
                witness: zero_credit_witness(),
            }),
        }
    }
}

fn zero_witness() -> Witness {
    Witness {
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
    }
}

fn zero_credit_witness() -> CreditWitness {
    CreditWitness {
        old_balance: Fp::zero(),
        nonce: Fp::zero(),
        pos: 0,
        old_sibs: vec![Fp::zero(); TREE_DEPTH],
        new_sibs: vec![Fp::zero(); TREE_DEPTH],
    }
}

/// Публичная строка батч-круга: [корень_начала, корень_конца, параметры
/// шагов…] (7 полей на перевод, 3 на кредит — в порядке шагов).
pub fn batch_row(steps: &[BatchStep]) -> Result<Vec<Fp>, String> {
    if steps.is_empty() {
        return Err("батч не может быть пустым".to_string());
    }
    let first_old = match &steps[0] {
        BatchStep::Transfer { public, .. } => public.old_root,
        BatchStep::Credit { public, .. } => public.old_root,
    };
    let last = steps.last().unwrap();
    let last_new = match last {
        BatchStep::Transfer { public, .. } => public.new_root,
        BatchStep::Credit { public, .. } => public.new_root,
    };
    let mut row = vec![first_old, last_new];
    for s in steps {
        match s {
            BatchStep::Transfer { public, .. } => {
                row.extend([
                    public.amount,
                    public.fee,
                    public.sender_addr,
                    public.sender_new_balance,
                    public.sender_new_nonce,
                    public.rec_addr,
                    public.rec_new_balance,
                ]);
            }
            BatchStep::Credit { public, .. } => {
                row.extend([public.addr, public.delta, public.new_balance]);
            }
        }
    }
    Ok(row)
}

/// Паттерн шагов "T2=0 / T1=1" — ключ кэша VK (структура круга от него).
fn pattern_of(steps: &[BatchStep]) -> String {
    steps
        .iter()
        .map(|s| match s {
            BatchStep::Transfer { .. } => '0',
            BatchStep::Credit { .. } => '1',
        })
        .collect()
}

/// Оценка K по числу/типу шагов (с потолком [`K_MAX`]).
pub fn k_for(steps: &[BatchStep]) -> Result<u32, String> {
    let mut need = 2usize + ROWS_SLACK;
    for s in steps {
        need += match s {
            BatchStep::Transfer { .. } => ROWS_T2,
            BatchStep::Credit { .. } => ROWS_T1,
        };
    }
    let mut k = 12u32;
    while (1usize << k) < need {
        k += 1;
    }
    if k > K_MAX {
        return Err(format!(
            "чанк требует K={k} (> {K_MAX}) — уменьшите --chunk (шагов: {})",
            steps.len()
        ));
    }
    Ok(k)
}

/// Батч-круг: вся цепочка переходов чанка в одном synthesize.
pub struct BatchCircuit {
    pub steps: Vec<BatchStep>,
}

impl BatchCircuit {
    fn without_witnesses_steps(&self) -> Self {
        BatchCircuit {
            steps: self
                .steps
                .iter()
                .map(|s| match s {
                    BatchStep::Transfer { public, .. } => BatchStep::Transfer {
                        public: public.clone(),
                        witness: zero_witness(),
                    },
                    BatchStep::Credit { public, .. } => BatchStep::Credit {
                        public: public.clone(),
                        witness: zero_credit_witness(),
                    },
                })
                .collect(),
        }
    }
}

impl Circuit<Fp> for BatchCircuit {
    type Config = Config;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        self.without_witnesses_steps()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Config {
        Config::configure(meta)
    }

    fn synthesize(&self, config: Config, mut layouter: impl Layouter<Fp>) -> Result<(), Error> {
        layouter.assign_region(
            || "epoch batch",
            |mut region| {
                let region = &mut region;
                let cfg = &config;
                let mut off = 0usize;
                let mut inst_row = 0usize;

                // публичные корни эпохи (строки 0 и 1 instance-колонки)
                let old_root = region.assign_advice_from_instance(
                    || "epoch.old",
                    cfg.instance,
                    0,
                    cfg.g[1],
                    off,
                )?;
                let new_root = region.assign_advice_from_instance(
                    || "epoch.new",
                    cfg.instance,
                    1,
                    cfg.g[1],
                    off + 1,
                )?;
                off += 2;
                inst_row += 2;

                let mut cur_root = old_root.clone();
                for (j, step) in self.steps.iter().enumerate() {
                    cur_root = match step {
                        BatchStep::Transfer { public, witness } => {
                            let mut inst = Vec::with_capacity(7);
                            for i in 0..7 {
                                inst.push(region.assign_advice_from_instance(
                                    || format!("t{j}.p{i}"),
                                    cfg.instance,
                                    inst_row + i,
                                    cfg.g[1],
                                    off + i,
                                )?);
                            }
                            off += 7;
                            inst_row += 7;
                            let (cell, off_new) =
                                transfer_body(region, cfg, j, off, &inst, &cur_root, public, witness)?;
                            off = off_new;
                            cell
                        }
                        BatchStep::Credit { public, witness } => {
                            let mut inst = Vec::with_capacity(3);
                            for i in 0..3 {
                                inst.push(region.assign_advice_from_instance(
                                    || format!("c{j}.p{i}"),
                                    cfg.instance,
                                    inst_row + i,
                                    cfg.g[1],
                                    off + i,
                                )?);
                            }
                            off += 3;
                            inst_row += 3;
                            let (cell, off_new) =
                                credit_body(region, cfg, j, off, &inst, &cur_root, public, witness)?;
                            off = off_new;
                            cell
                        }
                    };
                }
                region.constrain_equal(cur_root.cell(), new_root.cell())?;
                let _ = off;
                Ok(())
            },
        )?;
        Ok(())
    }
}

/// Тело перевода (T2) в батче: то же, что в шаге В, но старый корень —
/// копия корня предыдущего шага, новый корень НЕ публичен (уходит в цепочку).
#[allow(clippy::too_many_arguments)]
fn transfer_body(
    region: &mut Region<'_, Fp>,
    cfg: &Config,
    j: usize,
    off0: usize,
    inst: &[AssignedCell<Fp, Fp>], // [amount, fee, saddr, snewbal, snewnon, raddr, rnewbal]
    old_root: &AssignedCell<Fp, Fp>,
    public: &PublicInputs,
    witness: &Witness,
) -> Result<(AssignedCell<Fp, Fp>, usize), Error> {
    let mut off = off0;
    let sender_addr = inst[2].clone();
    let rec_addr = inst[5].clone();

    let amount_v = public.amount;
    let fee_v = public.fee;
    let sbal_v = witness.sender_balance;
    let snon_v = witness.sender_nonce;
    let rbal_v = witness.rec_balance;
    let rnon_v = witness.rec_nonce;
    let saddr_v = public.sender_addr;
    let raddr_v = public.rec_addr;
    let new_bal_v = sbal_v - amount_v - fee_v;
    let new_non_v = snon_v + Fp::one();
    let rec_new_v = rbal_v + amount_v;

    let sbal = region.assign_advice(|| format!("t{j}.sbal"), cfg.g[1], off, || Value::known(sbal_v))?;
    let snon = region.assign_advice(|| format!("t{j}.snon"), cfg.g[2], off, || Value::known(snon_v))?;
    let rbal = region.assign_advice(|| format!("t{j}.rbal"), cfg.g[3], off, || Value::known(rbal_v))?;
    off += 1;
    let rnon = region.assign_advice(|| format!("t{j}.rnon"), cfg.g[0], off, || Value::known(rnon_v))?;
    off += 1;

    // старые листы
    let (s_leaf, s_leaf_v, o1) = StateTransitionCircuit::leaf_hash(
        region, cfg, off, &sender_addr, &sbal, &snon, saddr_v, sbal_v, snon_v,
    )?;
    let (r_leaf_raw, r_leaf_raw_v, o2) = StateTransitionCircuit::leaf_hash(
        region, cfg, o1, &rec_addr, &rbal, &rnon, raddr_v, rbal_v, rnon_v,
    )?;
    off = o2;
    // лист получателя в старом дереве: exists ? H(...) : 0
    let exists_v = witness.rec_exists;
    let oz = off;
    let _h = r_leaf_raw.copy_advice(|| format!("t{j}.rec.h"), region, cfg.g[1], oz)?;
    let _e = region.assign_advice(
        || format!("t{j}.rec.exists"),
        cfg.b[1],
        oz,
        || Value::known(Fp::from(exists_v as u64)),
    )?;
    let rec_leaf = region.assign_advice(
        || format!("t{j}.rec.chosen"),
        cfg.g[0],
        oz,
        || Value::known(Fp::from(exists_v as u64) * r_leaf_raw_v),
    )?;
    cfg.sel_or_zero.enable(region, oz)?;
    cfg.sel_bool.enable(region, oz)?;
    off += 1;
    let r_leaf_v = Fp::from(exists_v as u64) * r_leaf_raw_v;

    // новый баланс: z = sbal − amount − fee; range-check; = публичному
    let z_row = off;
    let _a1 = inst[0].copy_advice(|| format!("t{j}.amount"), region, cfg.g[2], z_row)?;
    let _f1 = inst[1].copy_advice(|| format!("t{j}.fee"), region, cfg.g[3], z_row)?;
    let _s1 = sbal.copy_advice(|| format!("t{j}.sbal.x"), region, cfg.g[1], z_row)?;
    let new_bal =
        region.assign_advice(|| format!("t{j}.new_bal"), cfg.g[0], z_row, || Value::known(new_bal_v))?;
    cfg.sel_sub.enable(region, z_row)?;
    off += 1;
    off = StateTransitionCircuit::range_check(region, cfg, off, &new_bal, new_bal_v)?;
    region.constrain_equal(new_bal.cell(), inst[3].cell())?;

    // nonce: z = snon + 1; = публичному
    let n_row = off;
    let _s2 = snon.copy_advice(|| format!("t{j}.snon.x"), region, cfg.g[1], n_row)?;
    let new_non =
        region.assign_advice(|| format!("t{j}.new_non"), cfg.g[0], n_row, || Value::known(new_non_v))?;
    cfg.sel_ninc.enable(region, n_row)?;
    off += 1;
    region.constrain_equal(new_non.cell(), inst[4].cell())?;

    // баланс получателя: z = rbal + amount; = публичному
    let ra_row = off;
    let _a2 = inst[0].copy_advice(|| format!("t{j}.amount2"), region, cfg.g[2], ra_row)?;
    let _r1 = rbal.copy_advice(|| format!("t{j}.rbal.x"), region, cfg.g[1], ra_row)?;
    let rec_new_bal = region.assign_advice(
        || format!("t{j}.rec_new_bal"),
        cfg.g[0],
        ra_row,
        || Value::known(rec_new_v),
    )?;
    cfg.sel_add.enable(region, ra_row)?;
    off += 1;
    region.constrain_equal(rec_new_bal.cell(), inst[6].cell())?;

    // новые листы
    let (s_leaf_new, s_leaf_new_v, o3) = StateTransitionCircuit::leaf_hash(
        region, cfg, off, &sender_addr, &new_bal, &new_non, saddr_v, new_bal_v, new_non_v,
    )?;
    let (r_leaf_new, r_leaf_new_v, o4) = StateTransitionCircuit::leaf_hash(
        region, cfg, o3, &rec_addr, &rec_new_bal, &rnon, raddr_v, rec_new_v, rnon_v,
    )?;
    off = o4;

    // пути старого дерева (оба листа → old_root == корню предыдущего шага)
    let bits_of = |pos: usize| -> Vec<bool> {
        (0..TREE_DEPTH).map(|lvl| (pos >> lvl) & 1 == 1).collect()
    };
    let bits_s = bits_of(witness.sender_pos);
    let bits_r = bits_of(witness.rec_pos);
    let (root_s_old, _sv1, bits_s_cells, o5) = StateTransitionCircuit::path_fold(
        region, cfg, o4, &s_leaf, s_leaf_v, &witness.sender_old_sibs, &bits_s, None,
    )?;
    region.constrain_equal(root_s_old.cell(), old_root.cell())?;
    let (root_r_old, _sv2, bits_r_cells, o6) = StateTransitionCircuit::path_fold(
        region, cfg, o5, &rec_leaf, r_leaf_v, &witness.rec_old_sibs, &bits_r, None,
    )?;
    region.constrain_equal(root_r_old.cell(), old_root.cell())?;

    // пути нового дерева — оба пути обязаны сойтись на одном новом корне
    let (root_s_new, _sv3, _b1, o7) = StateTransitionCircuit::path_fold(
        region, cfg, o6, &s_leaf_new, s_leaf_new_v, &witness.sender_new_sibs, &bits_s,
        Some(&bits_s_cells),
    )?;
    let (root_r_new, _sv4, _b2, o8) = StateTransitionCircuit::path_fold(
        region, cfg, o7, &r_leaf_new, r_leaf_new_v, &witness.rec_new_sibs, &bits_r,
        Some(&bits_r_cells),
    )?;
    region.constrain_equal(root_s_new.cell(), root_r_new.cell())?;
    Ok((root_s_new, o8))
}

/// Тело кредита (T1) в батче: new = old + delta, nonce не меняется.
#[allow(clippy::too_many_arguments)]
fn credit_body(
    region: &mut Region<'_, Fp>,
    cfg: &Config,
    j: usize,
    off0: usize,
    inst: &[AssignedCell<Fp, Fp>], // [addr, delta, new_balance]
    old_root: &AssignedCell<Fp, Fp>,
    public: &CreditPublic,
    witness: &CreditWitness,
) -> Result<(AssignedCell<Fp, Fp>, usize), Error> {
    let mut off = off0;
    let addr = inst[0].clone();

    let old_bal_v = witness.old_balance;
    let nonce_v = witness.nonce;
    let new_bal_v = public.new_balance;
    let addr_v = public.addr;

    let old_bal = region.assign_advice(|| format!("c{j}.old_bal"), cfg.g[2], off, || Value::known(old_bal_v))?;
    let nonce = region.assign_advice(|| format!("c{j}.nonce"), cfg.g[3], off, || Value::known(nonce_v))?;
    off += 1;

    let (leaf_old, leaf_old_v, o1) = StateTransitionCircuit::leaf_hash(
        region, cfg, off, &addr, &old_bal, &nonce, addr_v, old_bal_v, nonce_v,
    )?;

    // new = old + delta: range-check 64 бита, равенство публичному
    let z_row = o1;
    let _d = inst[1].copy_advice(|| format!("c{j}.delta"), region, cfg.g[2], z_row)?;
    let _x = old_bal.copy_advice(|| format!("c{j}.old_bal.x"), region, cfg.g[1], z_row)?;
    let new_bal =
        region.assign_advice(|| format!("c{j}.new_bal"), cfg.g[0], z_row, || Value::known(new_bal_v))?;
    cfg.sel_add.enable(region, z_row)?;
    off = StateTransitionCircuit::range_check(region, cfg, z_row + 1, &new_bal, new_bal_v)?;
    region.constrain_equal(new_bal.cell(), inst[2].cell())?;

    let (leaf_new, leaf_new_v, o2) = StateTransitionCircuit::leaf_hash(
        region, cfg, off, &addr, &new_bal, &nonce, addr_v, new_bal_v, nonce_v,
    )?;

    let bits: Vec<bool> = (0..TREE_DEPTH)
        .map(|lvl| (witness.pos >> lvl) & 1 == 1)
        .collect();
    let (root_old, _v1, bits_cells, o3) = StateTransitionCircuit::path_fold(
        region, cfg, o2, &leaf_old, leaf_old_v, &witness.old_sibs, &bits, None,
    )?;
    region.constrain_equal(root_old.cell(), old_root.cell())?;
    let (root_new, _v2, _b, o4) = StateTransitionCircuit::path_fold(
        region,
        cfg,
        o3,
        &leaf_new,
        leaf_new_v,
        &witness.new_sibs,
        &bits,
        Some(&bits_cells),
    )?;
    Ok((root_new, o4))
}

// ═══════════════════════ ключи, доказательство, верификация ═══════════════════

struct BatchKeys {
    params: Params<Affine>,
    pk: ProvingKey<Affine>,
    vk: VerifyingKey<Affine>,
}

static BATCH_KEYS: OnceLock<Mutex<HashMap<(u32, String), Arc<BatchKeys>>>> = OnceLock::new();

/// Ключи батч-круга: VK/PK зависят от (K, паттерн T1/T2) — кэшируются.
fn batch_keys(k: u32, steps: &[BatchStep]) -> Result<Arc<BatchKeys>, String> {
    let pattern = pattern_of(steps);
    let cache = BATCH_KEYS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut m = cache.lock().expect("batch keys lock");
    if let Some(x) = m.get(&(k, pattern.clone())) {
        return Ok(x.clone());
    }
    let params = Params::<Affine>::new(k);
    let dummy = BatchCircuit {
        steps: steps
            .iter()
            .map(|s| match s {
                BatchStep::Transfer { public, .. } => BatchStep::Transfer {
                    public: public.clone(),
                    witness: zero_witness(),
                },
                BatchStep::Credit { public, .. } => BatchStep::Credit {
                    public: public.clone(),
                    witness: zero_credit_witness(),
                },
            })
            .collect(),
    };
    let vk = keygen_vk(&params, &dummy).map_err(|e| format!("batch vk: {e:?}"))?;
    let pk = keygen_pk(&params, vk.clone(), &dummy).map_err(|e| format!("batch pk: {e:?}"))?;
    let keys = Arc::new(BatchKeys { params, pk, vk });
    m.insert((k, pattern), keys.clone());
    Ok(keys)
}

/// Доказать чанк эпохи ОДНИМ пруфом. Возвращает (блоб, публичная строка, K).
pub fn prove_batch(steps: &[BatchStep]) -> Result<(Vec<u8>, Vec<Fp>, u32), String> {
    let k = k_for(steps)?;
    let keys = batch_keys(k, steps)?;
    let row = batch_row(steps)?;
    let circuit = BatchCircuit {
        steps: steps.to_vec(),
    };
    let mut transcript = Blake2bWrite::<_, Affine, Challenge255<_>>::init(vec![]);
    create_proof(
        &keys.params,
        &keys.pk,
        &[circuit],
        &[&[&row]],
        OsRng,
        &mut transcript,
    )
    .map_err(|e| format!("батч-доказательство не построено: {e:?}"))?;
    Ok((transcript.finalize(), row, k))
}

/// Верифицировать батч-пруф против публичной строки (те же ключи процесса).
pub fn verify_batch(proof: &[u8], row: &[Fp], steps: &[BatchStep]) -> bool {
    let k = match k_for(steps) {
        Ok(k) => k,
        Err(_) => return false,
    };
    let keys = match batch_keys(k, steps) {
        Ok(x) => x,
        Err(_) => return false,
    };
    let mut transcript = Blake2bRead::<_, Affine, Challenge255<_>>::init(proof);
    verify_proof(
        &keys.params,
        &keys.vk,
        halo2_proofs::plonk::SingleVerifier::new(&keys.params),
        &[&[row]],
        &mut transcript,
    )
    .is_ok()
}

/// Верификация с явно переданными SRS+VK (кросс-процессный путь).
pub fn verify_batch_with(
    params: &Params<Affine>,
    vk: &VerifyingKey<Affine>,
    proof: &[u8],
    row: &[Fp],
) -> bool {
    let mut transcript = Blake2bRead::<_, Affine, Challenge255<_>>::init(proof);
    verify_proof(
        params,
        vk,
        halo2_proofs::plonk::SingleVerifier::new(params),
        &[&[row]],
        &mut transcript,
    )
    .is_ok()
}

/// SRS батч-круга в файл (для верификации в другом процессе).
pub fn save_batch_srs(path: &std::path::Path, k: u32, steps: &[BatchStep]) -> Result<(), String> {
    let keys = batch_keys(k, steps)?;
    let mut buf = Vec::new();
    keys.params
        .write(&mut buf)
        .map_err(|e| format!("SRS write: {e}"))?;
    std::fs::write(path, buf).map_err(|e| format!("SRS file: {e}"))
}

// ═══════════════════════ драйвер: эпоха → чанки-пруфы ═══════════════════════

/// Сериализуемый чанк эпохи: шаги + один пруф на весь чанк.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchChunk {
    /// Шаги чанка в порядке применения (связаны корнями; proof пуст —
    /// доказательство одно на чанк, лежит в proof_hex).
    pub steps: Vec<ZkStep>,
    pub k: u32,
    pub proof_hex: String,
    /// Публичная строка (поле → LE-hex): [корни границы, параметры шагов…].
    pub row_hex: Vec<String>,
    pub prove_ms: u128,
    pub verify_us: u128,
    pub bytes: usize,
}

/// Итог агрегации эпохи.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchEpoch {
    /// Ключевое дерево эпохи (= адреса конечного состояния).
    pub keys: Vec<String>,
    /// Poseidon-корень НАЧАЛА эпохи (верификатор пересчитывает из генезиса/снапшота).
    pub start_root: String,
    /// Poseidon-корень КОНЦА эпохи (сверяется с state_root заголовка блока h — шаг А).
    pub end_root: String,
    pub chunks: Vec<BatchChunk>,
    pub stats: BatchStats,
}

/// Статистика агрегации (логи/CLI/отчёт).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BatchStats {
    pub steps: usize,
    pub transfers: usize,
    pub credits: usize,
    pub chunks: usize,
    pub keygen_ms: u128,
    pub prove_ms: u128,
    pub verify_us: u128,
    pub bytes_total: usize,
    pub k_max: u32,
}

/// Построить zk-эпоху (h−INTERVAL..h] и СЖАТЬ её в батч-пруфы по `chunk`
/// шагов. Проход по блокам и свидетели — те же, что в [`crate::zk::driver::build_epoch`]
/// (прямое применение от состояния начала эпохи, дерево эпохи = ключи конца).
pub fn build_epoch_batch(
    chain: &crate::chain::Blockchain,
    h: u64,
    start: &crate::state::Accounts,
    chunk: usize,
) -> Result<BatchEpoch, String> {
    if chunk == 0 {
        return Err("--chunk должен быть ≥ 1".to_string());
    }
    const INTERVAL: u64 = crate::checkpoint::CHECKPOINT_INTERVAL;
    if h == 0 || h % INTERVAL != 0 {
        return Err(format!("высота {h} не кратна {INTERVAL}"));
    }
    if h > chain.height() {
        return Err(format!("высота {h} выше вершины {}", chain.height()));
    }
    let block_h = chain
        .block_by_height(h)
        .ok_or_else(|| format!("нет блока {h}"))?;

    // ── проход 1: прямое применение блоков эпохи, границы шагов
    enum Kind {
        Transfer(crate::zk::driver::Transition),
        Credit { addr: String, delta: u64 },
    }
    let mut cur = start.clone();
    let mut seq: Vec<(crate::state::Accounts, crate::state::Accounts, Kind)> = Vec::new();
    for k in (h - INTERVAL + 1)..=h {
        let block = chain
            .block_by_height(k)
            .ok_or_else(|| format!("нет блока {k}"))?;
        let mut fee_total = 0u64;
        for tx in &block.transactions {
            if tx.is_gov() {
                continue;
            }
            let old = cur.clone();
            crate::state::apply_tx(&mut cur, tx)
                .map_err(|e| format!("блок {k}: прямое применение tx: {e}"))?;
            fee_total = fee_total
                .checked_add(tx.fee)
                .ok_or("переполнение суммарной комиссии")?;
            seq.push((
                old,
                cur.clone(),
                Kind::Transfer(crate::zk::driver::Transition {
                    sender_addr: tx.from.clone(),
                    recipient_addr: tx.to.clone(),
                    amount: tx.amount,
                    fee: tx.fee,
                }),
            ));
        }
        let old = cur.clone();
        crate::state::credit_fees(&mut cur, &block.header.proposer, fee_total);
        let reward = crate::emission::reward_for_height(k);
        if reward > 0 {
            crate::state::credit_emission(&mut cur, &block.header.proposer, reward);
        }
        seq.push((
            old,
            cur.clone(),
            Kind::Credit {
                addr: block.header.proposer.clone(),
                delta: fee_total + reward,
            },
        ));
    }
    // ── контроль против цепи: state_root заголовка блока h (шаг А)
    let sha_final = crate::state::state_root(&cur);
    match &block_h.header.state_root {
        Some(sr) if *sr == sha_final => {}
        _ => {
            return Err(
                "конечное состояние эпохи не сходится с state_root заголовка блока h".to_string(),
            )
        }
    }
    if h == chain.height() && &cur != chain.accounts() {
        return Err("конечное состояние эпохи не сходится с живыми аккаунтами".to_string());
    }

    // ── дерево эпохи: ключи КОНЕЧНОГО состояния
    let keys: Vec<String> = cur.keys().cloned().collect();
    let start_root = poseidon_root_hex(start, &keys);
    let end_root = poseidon_root_hex(&cur, &keys);

    // ── проход 2: свидетели над деревом эпохи
    let mut batch_steps: Vec<BatchStep> = Vec::with_capacity(seq.len());
    let mut zk_steps: Vec<ZkStep> = Vec::with_capacity(seq.len());
    let mut transfers = 0usize;
    let mut credits = 0usize;
    for (old, new, kind) in &seq {
        match kind {
            Kind::Transfer(tr) => {
                transfers += 1;
                let (witness, public, _dw) = build_transition_on_keys(&keys, old, new, tr)?;
                zk_steps.push(ZkStep::Transfer {
                    old_root: fp_hex(&public.old_root),
                    new_root: fp_hex(&public.new_root),
                    amount: tr.amount,
                    fee: tr.fee,
                    sender_addr: tr.sender_addr.clone(),
                    sender_new_balance: fp_to_u64(&public.sender_new_balance)?,
                    sender_new_nonce: fp_to_u64(&public.sender_new_nonce)?,
                    rec_addr: tr.recipient_addr.clone(),
                    rec_new_balance: fp_to_u64(&public.rec_new_balance)?,
                    proof: String::new(),
                });
                batch_steps.push(BatchStep::Transfer { public, witness });
            }
            Kind::Credit { addr, delta } => {
                credits += 1;
                let (witness, public) = build_credit_on_keys(&keys, old, new, addr, *delta)?;
                zk_steps.push(ZkStep::Credit {
                    old_root: fp_hex(&public.old_root),
                    new_root: fp_hex(&public.new_root),
                    addr: addr.clone(),
                    delta: *delta,
                    new_balance: fp_to_u64(&public.new_balance)?,
                    proof: String::new(),
                });
                batch_steps.push(BatchStep::Credit { public, witness });
            }
        }
    }
    if batch_steps.is_empty() {
        return Err("в эпохе нет ни одного шага — нечего агрегировать".to_string());
    }

    // связность шагов: новый корень каждого = старому корню следующего
    for w in zk_steps.windows(2) {
        let (_, a_new) = w[0].roots()?;
        let (b_old, _) = w[1].roots()?;
        if a_new != b_old {
            return Err("цепочка шагов эпохи разорвана".to_string());
        }
    }
    // границы эпохи: первый старый корень = корню начала, последний новый = концу
    {
        let (s_old, _) = zk_steps[0].roots()?;
        let (_, s_last_new) = zk_steps.last().unwrap().roots()?;
        if s_old != start_root {
            return Err("первый шаг эпохи не начинается с корня начала эпохи".to_string());
        }
        if s_last_new != end_root {
            return Err("последний шаг эпохи не приходит к корню конца эпохи".to_string());
        }
    }

    // ── чанки: доказательство на группу шагов
    let t0 = std::time::Instant::now();
    let mut chunks = Vec::new();
    let mut stats = BatchStats {
        steps: zk_steps.len(),
        transfers,
        credits,
        ..Default::default()
    };
    let mut k_max = 0u32;
    for (ci, group) in batch_steps.chunks(chunk).enumerate() {
        let zk_group: Vec<ZkStep> = zk_steps[ci * chunk..ci * chunk + group.len()].to_vec();
        let t1 = std::time::Instant::now();
        let (proof, row, k) = prove_batch(group)?;
        let keygen_done = t1.elapsed().as_millis();
        let t2 = std::time::Instant::now();
        let ok = verify_batch(&proof, &row, group);
        let verify_us = t2.elapsed().as_micros();
        if !ok {
            return Err(format!("чанк {ci} не верифицировался после генерации"));
        }
        stats.keygen_ms += keygen_done;
        stats.prove_ms += t1.elapsed().as_millis();
        stats.verify_us += verify_us;
        stats.bytes_total += proof.len();
        stats.chunks += 1;
        k_max = k_max.max(k);
        chunks.push(BatchChunk {
            steps: zk_group,
            k,
            proof_hex: hex::encode(&proof),
            row_hex: row.iter().map(fp_hex).collect(),
            prove_ms: t1.elapsed().as_millis(),
            verify_us,
            bytes: proof.len(),
        });
    }
    stats.k_max = k_max;
    stats.prove_ms += 0;
    let _total = t0.elapsed().as_millis();

    Ok(BatchEpoch {
        keys,
        start_root,
        end_root,
        chunks,
        stats,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{Account, Accounts};
    use std::collections::BTreeMap;

    const A: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const C: &str = "0xcccccccccccccccccccccccccccccccccccccccc";
    const E: &str = "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    const P: &str = "0x1111111111111111111111111111111111111111";

    fn accs(pairs: &[(&str, u64, u64)]) -> Accounts {
        pairs
            .iter()
            .map(|(a, b, n)| (a.to_string(), Account { balance: *b, nonce: *n }))
            .collect::<BTreeMap<_, _>>()
    }

    /// Эпоха из 3 шагов: T2 a→b, T2 a→e (новый аккаунт), T1 кредит p.
    fn epoch_3() -> (Vec<String>, Vec<BatchStep>, Vec<Fp>) {
        let s0 = accs(&[(A, 1000, 0), (B, 500, 2), (C, 7, 0), (P, 100, 1)]);
        let s1 = accs(&[(A, 890, 1), (B, 600, 2), (C, 7, 0), (P, 100, 1)]);
        let s2 = accs(&[(A, 835, 2), (B, 600, 2), (C, 7, 0), (E, 50, 0), (P, 100, 1)]);
        let s3 = accs(&[(A, 835, 2), (B, 600, 2), (C, 7, 0), (E, 50, 0), (P, 115, 1)]);
        let keys: Vec<String> = s3.keys().cloned().collect();
        let tr1 = crate::zk::driver::Transition {
            sender_addr: A.to_string(),
            recipient_addr: B.to_string(),
            amount: 100,
            fee: 10,
        };
        let tr2 = crate::zk::driver::Transition {
            sender_addr: A.to_string(),
            recipient_addr: E.to_string(),
            amount: 50,
            fee: 5,
        };
        let (w1, p1, _dw1) = build_transition_on_keys(&keys, &s0, &s1, &tr1).unwrap();
        let (w2, p2, _dw2) = build_transition_on_keys(&keys, &s1, &s2, &tr2).unwrap();
        let (w3, p3) = build_credit_on_keys(&keys, &s2, &s3, P, 15).unwrap();
        let steps = vec![
            BatchStep::Transfer {
                public: p1,
                witness: w1,
            },
            BatchStep::Transfer {
                public: p2,
                witness: w2,
            },
            BatchStep::Credit {
                public: p3,
                witness: w3,
            },
        ];
        let row = batch_row(&steps).unwrap();
        (keys, steps, row)
    }

    /// Отладка: какие гейты нарушены на честном свидетеле (MockProver).
    #[test]
    fn batch_mock_satisfiability() {
        let (_keys, steps, row) = epoch_3();
        let k = k_for(&steps).unwrap();
        let circuit = BatchCircuit { steps };
        let prover = halo2_proofs::dev::MockProver::run(k, &circuit, vec![row]).unwrap();
        if let Err(failures) = prover.verify() {
            for f in &failures {
                eprintln!("VIOLATION: {f:?}");
            }
            panic!("нарушений быть не должно");
        }
    }

    #[test]
    fn batch_roundtrip_and_tamper() {
        let (_keys, steps, row) = epoch_3();
        let (proof, row2, _k) = prove_batch(&steps).unwrap();
        assert_eq!(row, row2, "публичная строка согласована");
        assert!(
            verify_batch(&proof, &row, &steps),
            "батч обязан верифицироваться"
        );
        // подмена конечного корня эпохи
        let mut bad = row.clone();
        bad[1] = Fp::from(12345u64);
        assert!(!verify_batch(&proof, &bad, &steps), "чужой end_root не проходит");
        // подмена суммы первого шага
        let mut bad = row.clone();
        bad[2] = Fp::from(101u64);
        assert!(!verify_batch(&proof, &bad, &steps), "чужая сумма не проходит");
        // подмена баланса получателя в середине чанка
        let mut bad = row.clone();
        bad[2 + 7 + 6] = Fp::from(49u64);
        assert!(
            !verify_batch(&proof, &bad, &steps),
            "чужой rec_new_balance не проходит"
        );
    }

    /// Экономика агрегации: 3 шага → 1 пруф, меньше суммы поштучных.
    #[test]
    fn batch_compresses_checks() {
        let (_keys, steps, _row) = epoch_3();
        let mut per_bytes = 0usize;
        for s in &steps {
            let (proof, row) = match s {
                BatchStep::Transfer { public, witness } => {
                    crate::zk::driver::prove(witness.clone(), public.clone()).unwrap()
                }
                BatchStep::Credit { public, witness } => {
                    crate::zk::circuit::prove_credit(witness.clone(), public.clone()).unwrap()
                }
            };
            let ok = match s {
                BatchStep::Transfer { .. } => crate::zk::driver::verify(&proof, &row),
                BatchStep::Credit { .. } => crate::zk::circuit::verify_credit(&proof, &row),
            };
            assert!(ok);
            per_bytes += proof.len();
        }
        let (proof, _row, _k) = prove_batch(&steps).unwrap();
        println!(
            "АГРЕГАЦИЯ: 3 шага → 1 пруф: {} байт против {} байт поштучно ({}%)",
            proof.len(),
            per_bytes,
            100 * proof.len() / per_bytes
        );
        assert!(
            proof.len() < per_bytes,
            "один пруф обязан быть меньше суммы поштучных"
        );
    }
}
