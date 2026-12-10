//! The generator of `PoolStarkVerifier._evalConstraints`: the transact AIR's constraints, read
//! from `PoolAir::eval` through Plonky3's symbolic builder, turned into a straight-line program
//! (a "tape") and emitted as Solidity/Yul over PQ9's packed extension elements.
//!
//! **Why a tape.** The symbolic constraints are trees with shared subtrees; the tape hash-conses
//! them (one slot per distinct subexpression), folds constants and drops `+ 0` / `* 1`, so the
//! contract computes each value once. The verifier then folds the constraints as `p3-uni-stark`'s
//! `VerifierConstraintFolder` does: `acc = acc * alpha + c` in the AIR's order.
//!
//! **Fused records (PQ13 gas saving D).** A value used once, by the next operation that reads it,
//! is not stored: the two operations share one record, `outer(inner(a, b), c)`, so the contract
//! dispatches once. The Poseidon2 S-box `x^7` (four products on the tape) is one record. The
//! values computed are the tape's, in the same order; only the encoding changes.
//!
//! **Checks.** [`Tape::eval`] runs the tape in Rust; a test compares it, at random points, with a
//! direct evaluation of the symbolic constraints (the AIR itself); [`Encoded::run`] runs the blob
//! as the contract does and a test compares its fold with the tape's; and the forge tests verify
//! real proofs with the emitted contract and refuse mutated ones (`contracts/test/stark/`).

use crate::air::{Kind, PoolAir};
use crate::config::{Challenge, Val};
use p3_field::{AbstractExtensionField, AbstractField, PrimeField32};
use p3_uni_stark::{get_symbolic_constraints, Entry, SymbolicExpression};
use std::collections::HashMap;
use std::fmt::Write;
use std::rc::Rc;

/// One tape instruction; operands are earlier slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Op {
    /// A trace value at zeta (`next = false`) or zeta * g (`next = true`).
    Main { next: bool, col: usize },
    Public(usize),
    IsFirst,
    IsLast,
    IsTransition,
    Const(u32),
    Add(usize, usize),
    Sub(usize, usize),
    Neg(usize),
    Mul(usize, usize),
    /// slot * a base constant.
    MulC(usize, u32),
    /// slot + a base constant.
    AddC(usize, u32),
}

#[derive(Default)]
pub struct Tape {
    pub ops: Vec<Op>,
    /// The constraints' slots, in the AIR's order.
    pub outputs: Vec<usize>,
    index: HashMap<Op, usize>,
}

type Sym = SymbolicExpression<Val>;

impl Tape {
    fn push(&mut self, op: Op) -> usize {
        if let Some(&i) = self.index.get(&op) {
            return i;
        }
        self.ops.push(op);
        self.index.insert(op, self.ops.len() - 1);
        self.ops.len() - 1
    }

    fn konst(&self, i: usize) -> Option<u32> {
        match self.ops[i] {
            Op::Const(c) => Some(c),
            _ => None,
        }
    }

    fn c(x: Val) -> u32 {
        x.as_canonical_u32()
    }

    fn add(&mut self, a: usize, b: usize) -> usize {
        match (self.konst(a), self.konst(b)) {
            (Some(x), Some(y)) => self.push(Op::Const(Self::c(Val::from_canonical_u32(x) + Val::from_canonical_u32(y)))),
            (Some(0), _) => b,
            (_, Some(0)) => a,
            (Some(x), _) => self.push(Op::AddC(b, x)),
            (_, Some(y)) => self.push(Op::AddC(a, y)),
            _ => self.push(Op::Add(a.min(b), a.max(b))),
        }
    }

    fn neg(&mut self, a: usize) -> usize {
        match self.konst(a) {
            Some(x) => self.push(Op::Const(Self::c(-Val::from_canonical_u32(x)))),
            None => self.push(Op::Neg(a)),
        }
    }

    fn sub(&mut self, a: usize, b: usize) -> usize {
        match (self.konst(a), self.konst(b)) {
            (Some(x), Some(y)) => self.push(Op::Const(Self::c(Val::from_canonical_u32(x) - Val::from_canonical_u32(y)))),
            (_, Some(0)) => a,
            (Some(0), _) => self.neg(b),
            (_, Some(y)) => self.push(Op::AddC(a, Self::c(-Val::from_canonical_u32(y)))),
            _ => self.push(Op::Sub(a, b)),
        }
    }

    fn mul(&mut self, a: usize, b: usize) -> usize {
        match (self.konst(a), self.konst(b)) {
            (Some(x), Some(y)) => self.push(Op::Const(Self::c(Val::from_canonical_u32(x) * Val::from_canonical_u32(y)))),
            (Some(0), _) | (_, Some(0)) => self.push(Op::Const(0)),
            (Some(1), _) => b,
            (_, Some(1)) => a,
            (Some(x), _) => self.push(Op::MulC(b, x)),
            (_, Some(y)) => self.push(Op::MulC(a, y)),
            _ => self.push(Op::Mul(a.min(b), a.max(b))),
        }
    }

    fn walk(&mut self, e: &Sym, memo: &mut HashMap<*const Sym, usize>) -> usize {
        match e {
            Sym::Variable(v) => match v.entry {
                Entry::Main { offset } => self.push(Op::Main { next: offset == 1, col: v.index }),
                Entry::Public => self.push(Op::Public(v.index)),
                other => panic!("evalgen: unsupported variable {other:?}"),
            },
            Sym::IsFirstRow => self.push(Op::IsFirst),
            Sym::IsLastRow => self.push(Op::IsLast),
            Sym::IsTransition => self.push(Op::IsTransition),
            Sym::Constant(c) => self.push(Op::Const(Self::c(*c))),
            Sym::Add { x, y, .. } => {
                let (a, b) = (self.walk_rc(x, memo), self.walk_rc(y, memo));
                self.add(a, b)
            }
            Sym::Sub { x, y, .. } => {
                let (a, b) = (self.walk_rc(x, memo), self.walk_rc(y, memo));
                self.sub(a, b)
            }
            Sym::Neg { x, .. } => {
                let a = self.walk_rc(x, memo);
                self.neg(a)
            }
            Sym::Mul { x, y, .. } => {
                let (a, b) = (self.walk_rc(x, memo), self.walk_rc(y, memo));
                self.mul(a, b)
            }
        }
    }

    fn walk_rc(&mut self, e: &Rc<Sym>, memo: &mut HashMap<*const Sym, usize>) -> usize {
        let p = Rc::as_ptr(e);
        if let Some(&i) = memo.get(&p) {
            return i;
        }
        let i = self.walk(e, memo);
        memo.insert(p, i);
        i
    }

    /// The tape of an AIR's constraints.
    pub fn of(air: &PoolAir) -> Self {
        let cs = get_symbolic_constraints::<Val, _>(air, 0, air.num_public());
        let mut t = Tape::default();
        let mut memo = HashMap::new();
        for c in &cs {
            let o = t.walk(c, &mut memo);
            t.outputs.push(o);
        }
        t
    }

    /// Runs the tape: every slot's value, given the openings, publics and selectors.
    pub fn eval(&self, local: &[Challenge], next: &[Challenge], public: &[Val], sel: [Challenge; 3]) -> Vec<Challenge> {
        let mut v: Vec<Challenge> = Vec::with_capacity(self.ops.len());
        let b = |x: u32| Val::from_canonical_u32(x);
        for op in &self.ops {
            let r = match *op {
                Op::Main { next: false, col } => local[col],
                Op::Main { next: true, col } => next[col],
                Op::Public(i) => Challenge::from_base(public[i]),
                Op::IsFirst => sel[0],
                Op::IsLast => sel[1],
                Op::IsTransition => sel[2],
                Op::Const(c) => Challenge::from_base(b(c)),
                Op::Add(x, y) => v[x] + v[y],
                Op::Sub(x, y) => v[x] - v[y],
                Op::Neg(x) => -v[x],
                Op::Mul(x, y) => v[x] * v[y],
                Op::MulC(x, c) => v[x] * b(c),
                Op::AddC(x, c) => v[x] + Challenge::from_base(b(c)),
            };
            v.push(r);
        }
        v
    }

    /// `acc = acc * alpha + c` over the constraints, as the uni-stark verifier folds them.
    pub fn fold(&self, values: &[Challenge], alpha: Challenge) -> Challenge {
        self.outputs.iter().fold(Challenge::zero(), |acc, &o| acc * alpha + values[o])
    }

    /// Counts per op kind (for the record).
    pub fn stats(&self) -> String {
        let mut m: std::collections::BTreeMap<&str, usize> = Default::default();
        for op in &self.ops {
            let k = match op {
                Op::Main { .. } => "main",
                Op::Public(_) => "public",
                Op::IsFirst | Op::IsLast | Op::IsTransition => "selector",
                Op::Const(_) => "const",
                Op::Add(..) => "add",
                Op::Sub(..) => "sub",
                Op::Neg(_) => "neg",
                Op::Mul(..) => "mul",
                Op::MulC(..) => "mulc",
                Op::AddC(..) => "addc",
            };
            *m.entry(k).or_default() += 1;
        }
        format!("slots {} constraints {} {:?}", self.ops.len(), self.outputs.len(), m)
    }
}

/// The transact AIR's tape at the pool's depth.
pub fn transact_tape() -> Tape {
    Tape::of(&PoolAir::new(Kind::Transact, crate::DEPTH))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{Rng, SeedableRng};

    /// A direct evaluation of a symbolic expression (the AIR's own constraint), memoised only on
    /// the shared subtrees' addresses: no hash-consing, no constant folding.
    struct Ev<'a> {
        local: &'a [Challenge],
        next: &'a [Challenge],
        public: &'a [Val],
        sel: [Challenge; 3],
        memo: HashMap<*const Sym, Challenge>,
    }

    impl Ev<'_> {
        fn rc(&mut self, x: &Rc<Sym>) -> Challenge {
            let p = Rc::as_ptr(x);
            if let Some(v) = self.memo.get(&p) {
                return *v;
            }
            let v = self.e(x);
            self.memo.insert(p, v);
            v
        }
        fn e(&mut self, e: &Sym) -> Challenge {
            match e {
                Sym::Variable(v) => match v.entry {
                    Entry::Main { offset: 0 } => self.local[v.index],
                    Entry::Main { .. } => self.next[v.index],
                    _ => Challenge::from_base(self.public[v.index]),
                },
                Sym::IsFirstRow => self.sel[0],
                Sym::IsLastRow => self.sel[1],
                Sym::IsTransition => self.sel[2],
                Sym::Constant(c) => Challenge::from_base(*c),
                Sym::Add { x, y, .. } => self.rc(x) + self.rc(y),
                Sym::Sub { x, y, .. } => self.rc(x) - self.rc(y),
                Sym::Neg { x, .. } => -self.rc(x),
                Sym::Mul { x, y, .. } => self.rc(x) * self.rc(y),
            }
        }
    }

    fn rand_ext(rng: &mut impl Rng) -> Challenge {
        Challenge::from_base_fn(|_| Val::from_canonical_u32(rng.gen_range(0..Val::ORDER_U32)))
    }

    #[test]
    fn the_tape_computes_the_airs_constraints() {
        for kind in [Kind::Transact, Kind::Deposit] {
            let air = PoolAir::new(kind, crate::DEPTH);
            let tape = Tape::of(&air);
            let cs = get_symbolic_constraints::<Val, _>(&air, 0, air.num_public());
            assert_eq!(tape.outputs.len(), cs.len());
            let mut rng = rand::rngs::StdRng::seed_from_u64(7);
            for _ in 0..2 {
                let w = air.c.width;
                let local: Vec<Challenge> = (0..w).map(|_| rand_ext(&mut rng)).collect();
                let next: Vec<Challenge> = (0..w).map(|_| rand_ext(&mut rng)).collect();
                let public: Vec<Val> = (0..air.num_public()).map(|_| Val::from_canonical_u32(rng.gen_range(0..Val::ORDER_U32))).collect();
                let sel = [rand_ext(&mut rng), rand_ext(&mut rng), rand_ext(&mut rng)];
                let v = tape.eval(&local, &next, &public, sel);
                let mut ev = Ev { local: &local, next: &next, public: &public, sel, memo: HashMap::new() };
                for (k, c) in cs.iter().enumerate() {
                    assert_eq!(v[tape.outputs[k]], ev.e(c), "{kind:?} constraint {k}");
                }
            }
            eprintln!("evalgen {kind:?}: {}", tape.stats());
        }
    }
}

// ------------------------------------------------------------------ the on-chain encoding

/// Inner operations of a record (its op byte's low 3 bits): `r = inner(s[a], s[b])`.
pub const OP_ADD: u8 = 1;
pub const OP_SUB: u8 = 2;
pub const OP_NEG: u8 = 3;
pub const OP_MUL: u8 = 4;
/// a times the base constant held (as an extension element) in slot b.
pub const OP_MULB: u8 = 5;
/// s[a]^7, the Poseidon2 S-box (`x2 = x * x; x3 = x2 * x; x3 * x3 * x`), in one record.
pub const OP_POW7: u8 = 6;
/// Outer operations (the op byte's bits 3..5; PQ13 gas saving D): a fused record carries a third
/// operand c and computes `r = outer(inner(s[a], s[b]), s[c])`, the inner value never stored.
pub const OUTER_ADD: u8 = 1;
/// inner - s[c]
pub const OUTER_SUB: u8 = 2;
/// s[c] - inner
pub const OUTER_RSUB: u8 = 3;
pub const OUTER_MUL: u8 = 4;
/// Bytes of a plain record (op, a u16, b u16) and of a fused one (op, a, b, c u16).
pub const RECORD: usize = 5;
pub const RECORD_FUSED: usize = 7;
/// The largest runtime a data contract may have (EIP-170), less its leading STOP byte.
pub const CHUNK: usize = 24_000;

/// One record of the packed program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rec {
    pub inner: u8,
    pub a: u16,
    pub b: u16,
    /// The outer operation and its operand, if fused.
    pub outer: Option<(u8, u16)>,
}

impl Rec {
    pub fn len(&self) -> usize {
        if self.outer.is_some() {
            RECORD_FUSED
        } else {
            RECORD
        }
    }
    pub fn op_byte(&self) -> u8 {
        self.inner | (self.outer.map_or(0, |(k, _)| k) << 3)
    }
}

/// A fused record's third operand: a tape slot or a base constant.
#[derive(Clone, Copy)]
enum Z {
    Slot(usize),
    Const(u32),
}

/// How each tape op is encoded (PQ13 gas saving D).
struct Plan {
    /// Ops that get no record: the S-box's inner products and the values fused into their user.
    skip: Vec<bool>,
    /// `Some(x)`: this op is `x^7` (one OP_POW7 record).
    pow7: Vec<Option<usize>>,
    /// `Some((outer, producer, z))`: this op's record computes `outer(producer, z)`.
    fused: Vec<Option<(u8, usize, Z)>>,
}

impl Plan {
    fn of(tape: &Tape) -> Self {
        let n = tape.ops.len();
        let operands = |op: &Op| -> Vec<usize> {
            match *op {
                Op::Add(a, b) | Op::Sub(a, b) | Op::Mul(a, b) => vec![a, b],
                Op::Neg(a) | Op::MulC(a, _) | Op::AddC(a, _) => vec![a],
                _ => vec![],
            }
        };
        let mut uses = vec![0usize; n];
        for op in &tape.ops {
            for x in operands(op) {
                uses[x] += 1;
            }
        }
        for &o in &tape.outputs {
            uses[o] += 1;
        }
        let mut p = Plan { skip: vec![false; n], pow7: vec![None; n], fused: vec![None; n] };
        // The S-box: x7 = Mul(x6, x), x6 = Mul(x3, x3), x3 = Mul(x2, x), x2 = Mul(x, x), the inner
        // products used nowhere else.
        let is_mul = |i: usize| match tape.ops[i] {
            Op::Mul(a, b) => Some((a, b)),
            _ => None,
        };
        let other = |(a, b): (usize, usize), v: usize| if a == v { Some(b) } else if b == v { Some(a) } else { None };
        for i in 0..n {
            let Some(m7) = is_mul(i) else { continue };
            for x6 in [m7.0, m7.1] {
                let Some(x) = other(m7, x6) else { continue };
                let (Some((x3, x3b)), true) = (is_mul(x6), uses[x6] == 1) else { continue };
                if x3 != x3b || uses[x3] != 2 {
                    continue;
                }
                let Some(m3) = is_mul(x3) else { continue };
                let Some(x2) = other(m3, x) else { continue };
                if x2 == x || uses[x2] != 1 || is_mul(x2) != Some((x, x)) || p.skip[x6] {
                    continue;
                }
                p.pow7[i] = Some(x);
                for s in [x2, x3, x6] {
                    p.skip[s] = true;
                }
                break;
            }
        }
        // The operands each record reads, after the S-box rewrite; then single-use values fused
        // into their user, a maximum matching found greedily from the leaves (the tape is in
        // dependency order).
        let eff = |i: usize, p: &Plan| -> Vec<usize> {
            if p.skip[i] {
                vec![]
            } else if let Some(x) = p.pow7[i] {
                vec![x]
            } else {
                operands(&tape.ops[i])
            }
        };
        let mut uses = vec![0usize; n];
        let mut user = vec![usize::MAX; n];
        for i in 0..n {
            for x in eff(i, &p) {
                uses[x] += 1;
                user[x] = i;
            }
        }
        for &o in &tape.outputs {
            uses[o] += 1;
            user[o] = usize::MAX;
        }
        let record = |i: usize, p: &Plan| !p.skip[i] && (p.pow7[i].is_some() || !operands(&tape.ops[i]).is_empty());
        let mut matched = vec![false; n];
        for pr in 0..n {
            let c = user[pr];
            if !record(pr, &p) || uses[pr] != 1 || c == usize::MAX || matched[pr] || matched[c] || p.pow7[c].is_some() {
                continue;
            }
            let f = match tape.ops[c] {
                Op::Add(a, b) => Some((OUTER_ADD, Z::Slot(if a == pr { b } else { a }))),
                Op::Mul(a, b) => Some((OUTER_MUL, Z::Slot(if a == pr { b } else { a }))),
                Op::AddC(_, k) => Some((OUTER_ADD, Z::Const(k))),
                Op::Sub(a, b) if a == pr => Some((OUTER_SUB, Z::Slot(b))),
                Op::Sub(a, _) => Some((OUTER_RSUB, Z::Slot(a))),
                _ => None,
            };
            if let Some((k, z)) = f {
                p.fused[c] = Some((k, pr, z));
                p.skip[pr] = true;
                matched[pr] = true;
                matched[c] = true;
            }
        }
        p
    }
}

/// The tape as the contract runs it. Memory slots, 32 bytes each, in this order: the trace's
/// out-of-domain values as the calldata holds them (`crates/p00r-stark/src/calldata.rs`: the
/// columns read on the next row at zeta, the same at zeta * g, the other columns at zeta; `width
/// + next` slots, copied in one loop), the public values, the three selectors (first, last,
/// transition), the constants, then one slot per record. The data blob is the records (5 bytes,
/// or 7 when fused), then the constraint slots (u16 each, the AIR's order), then the constants
/// (u32 each), all big-endian.
pub struct Encoded {
    pub width: usize,
    /// The columns read at zeta * g and the committed order (`p00r_stark::zk::TraceSplit`).
    pub split: p00r_stark::zk::TraceSplit,
    pub num_public: usize,
    pub consts: Vec<u32>,
    pub records: Vec<Rec>,
    pub outputs: Vec<u16>,
}

impl Encoded {
    /// The out-of-domain trace values' slots: `width + next`.
    pub fn leaves(&self) -> usize {
        self.width + self.split.next.len()
    }
    pub fn base_consts(&self) -> usize {
        self.leaves() + self.num_public + 3
    }
    /// The slot of AIR column `col` at zeta (`next = false`) or zeta * g.
    pub fn main_slot(&self, next: bool, col: usize) -> usize {
        let nr = self.split.next.len();
        match (next, self.split.next.binary_search(&col)) {
            (false, Ok(k)) => k,
            (false, Err(_)) => 2 * nr + self.split.rest.binary_search(&col).expect("a trace column"),
            (true, Ok(k)) => nr + k,
            (true, Err(_)) => panic!("evalgen: column {col} is read at zeta * g but not opened there"),
        }
    }
    pub fn base_records(&self) -> usize {
        self.base_consts() + self.consts.len()
    }
    pub fn slots(&self) -> usize {
        self.base_records() + self.records.len()
    }
    /// The records' bytes in the blob.
    pub fn record_bytes(&self) -> usize {
        self.records.iter().map(Rec::len).sum()
    }
    pub fn fused(&self) -> usize {
        self.records.iter().filter(|r| r.outer.is_some()).count()
    }

    pub fn of(tape: &Tape, split: &p00r_stark::zk::TraceSplit, num_public: usize) -> Self {
        let width = split.width;
        let plan = Plan::of(tape);
        // Constants first (each distinct value once), so every other slot index is known.
        let mut consts: Vec<u32> = vec![];
        let mut const_ix: HashMap<u32, usize> = HashMap::new();
        let mut want = |c: u32, consts: &mut Vec<u32>| {
            *const_ix.entry(c).or_insert_with(|| {
                consts.push(c);
                consts.len() - 1
            })
        };
        let mut cslot_of_op: HashMap<usize, usize> = HashMap::new();
        for (i, op) in tape.ops.iter().enumerate() {
            match *op {
                Op::Const(c) => {
                    cslot_of_op.insert(i, want(c, &mut consts));
                }
                Op::MulC(_, c) | Op::AddC(_, c) => {
                    want(c, &mut consts);
                }
                _ => {}
            }
        }
        let mut e = Encoded { width, split: split.clone(), num_public, consts, records: vec![], outputs: vec![] };
        let leaves = e.leaves();
        let bc = e.base_consts();
        let br = e.base_records();
        let cslot = |c: u32, e: &Encoded| (bc + e.consts.iter().position(|x| *x == c).unwrap()) as u16;
        let mut map = vec![usize::MAX; tape.ops.len()];
        let slot = |x: usize, map: &[usize]| {
            assert!(map[x] != usize::MAX, "evalgen: slot {x} read but not stored");
            map[x] as u16
        };
        // The inner operation of op i: (inner, a, b).
        let inner = |i: usize, map: &[usize], e: &Encoded| -> (u8, u16, u16) {
            if let Some(x) = plan.pow7[i] {
                return (OP_POW7, slot(x, map), 0);
            }
            match tape.ops[i] {
                Op::Add(x, y) => (OP_ADD, slot(x, map), slot(y, map)),
                Op::AddC(x, c) => (OP_ADD, slot(x, map), cslot(c, e)),
                Op::Sub(x, y) => (OP_SUB, slot(x, map), slot(y, map)),
                Op::Neg(x) => (OP_NEG, slot(x, map), 0),
                Op::Mul(x, y) => (OP_MUL, slot(x, map), slot(y, map)),
                Op::MulC(x, c) => (OP_MULB, slot(x, map), cslot(c, e)),
                ref o => panic!("evalgen: {o:?} is not a record"),
            }
        };
        for (i, op) in tape.ops.iter().enumerate() {
            map[i] = match *op {
                Op::Main { next, col } => e.main_slot(next, col),
                Op::Public(k) => leaves + k,
                Op::IsFirst => leaves + num_public,
                Op::IsLast => leaves + num_public + 1,
                Op::IsTransition => leaves + num_public + 2,
                Op::Const(_) => bc + cslot_of_op[&i],
                _ if plan.skip[i] => usize::MAX,
                _ => {
                    let s = br + e.records.len();
                    let rec = match plan.fused[i] {
                        Some((k, pr, z)) => {
                            let (op, a, b) = inner(pr, &map, &e);
                            let c = match z {
                                Z::Slot(x) => slot(x, &map),
                                Z::Const(k) => cslot(k, &e),
                            };
                            Rec { inner: op, a, b, outer: Some((k, c)) }
                        }
                        None => {
                            let (op, a, b) = inner(i, &map, &e);
                            Rec { inner: op, a, b, outer: None }
                        }
                    };
                    e.records.push(rec);
                    s
                }
            };
        }
        assert!(e.slots() < 1 << 16, "slot indices are u16");
        e.outputs = tape.outputs.iter().map(|&o| slot(o, &map)).collect();
        e
    }

    pub fn blob(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(self.record_bytes() + 2 * self.outputs.len() + 4 * self.consts.len());
        for r in &self.records {
            b.push(r.op_byte());
            b.extend_from_slice(&r.a.to_be_bytes());
            b.extend_from_slice(&r.b.to_be_bytes());
            if let Some((_, c)) = r.outer {
                b.extend_from_slice(&c.to_be_bytes());
            }
        }
        for o in &self.outputs {
            b.extend_from_slice(&o.to_be_bytes());
        }
        for c in &self.consts {
            b.extend_from_slice(&c.to_be_bytes());
        }
        b
    }

    /// Runs the blob as the contract does (a check of the encoding): the folded constraints.
    /// `local` and `next` are in the AIR's column order (only the read columns of `next` are
    /// used: the contract gets no others).
    pub fn run(&self, local: &[Challenge], next: &[Challenge], public: &[Val], sel: [Challenge; 3], alpha: Challenge) -> Challenge {
        let blob = self.blob();
        let mut s: Vec<Challenge> = Vec::with_capacity(self.slots());
        let sp = &self.split;
        s.extend(sp.next.iter().map(|&c| local[c]));
        s.extend(sp.next.iter().map(|&c| next[c]));
        s.extend(sp.rest.iter().map(|&c| local[c]));
        s.extend(public.iter().map(|p| Challenge::from_base(*p)));
        s.extend_from_slice(&sel);
        let rb = self.record_bytes();
        let cbase = rb + 2 * self.outputs.len();
        for k in 0..self.consts.len() {
            let c = u32::from_be_bytes(blob[cbase + 4 * k..cbase + 4 * k + 4].try_into().unwrap());
            s.push(Challenge::from_base(Val::from_canonical_u32(c)));
        }
        let u16at = |i: usize| u16::from_be_bytes([blob[i], blob[i + 1]]) as usize;
        let mut ip = 0;
        while ip < rb {
            let op = blob[ip];
            let (x, y) = (s[u16at(ip + 1)], s[u16at(ip + 3)]);
            let mut v = match op & 7 {
                OP_ADD => x + y,
                OP_SUB => x - y,
                OP_NEG => -x,
                OP_MUL => x * y,
                OP_MULB => x * <Challenge as AbstractExtensionField<Val>>::as_base_slice(&y)[0],
                OP_POW7 => {
                    let x3 = x * x * x;
                    x3 * x3 * x
                }
                _ => panic!("bad op"),
            };
            ip += RECORD;
            if op >> 3 != 0 {
                let z = s[u16at(ip)];
                v = match op >> 3 {
                    OUTER_ADD => v + z,
                    OUTER_SUB => v - z,
                    OUTER_RSUB => z - v,
                    OUTER_MUL => v * z,
                    _ => panic!("bad outer op"),
                };
                ip += 2;
            }
            s.push(v);
        }
        assert_eq!(ip, rb);
        let mut acc = Challenge::zero();
        for k in 0..self.outputs.len() {
            acc = acc * alpha + s[u16at(rb + 2 * k)];
        }
        acc
    }
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(2 * b.len());
    for x in b {
        write!(s, "{x:02x}").unwrap();
    }
    s
}

/// `contracts/src/stark/PoolStarkVerifier.sol`: PQ9's `StarkVerifier` with the transact AIR. The
/// FRI parameters, the AIR id, the width, the quotient degree and the trace height come from this
/// crate (`config.rs`, `air.rs`), so the contract and the prover cannot drift apart silently.
/// Degree-4 arithmetic: only in the default build (P2's contract is [`verifier_contract_p2`]).
#[cfg(not(feature = "params-p2"))]
pub fn verifier_contract() -> String {
    let air = PoolAir::new(Kind::Transact, crate::DEPTH);
    let tape = Tape::of(&air);
    let split = crate::prover::trace_split(&air);
    let enc = Encoded::of(&tape, &split, air.num_public());
    let blob = enc.blob();
    let chunks: Vec<&[u8]> = blob.chunks(CHUNK).collect();
    let log_q = p3_uni_stark::get_log_quotient_degree::<Val, _>(&air, 0, air.num_public());
    let degree_bits = air.height().trailing_zeros() as usize;
    let p = crate::config::PARAMS;
    let nr = enc.records.len();
    let mut consts_decl = String::new();
    let mut deploy = String::new();
    let mut copy = String::new();
    let mut imm = String::new();
    let mut off = 0usize;
    for (i, c) in chunks.iter().enumerate() {
        writeln!(consts_decl, "    bytes internal constant DATA{i} = hex\"{}\";", hex(c)).unwrap();
        writeln!(imm, "    address internal immutable data{i};").unwrap();
        writeln!(deploy, "        data{i} = _deployData(DATA{i});").unwrap();
        writeln!(copy, "        address d{i} = data{i};").unwrap();
        let _ = off;
        off += c.len();
    }
    let mut asm_copy = String::new();
    let mut o = 0usize;
    for (i, c) in chunks.iter().enumerate() {
        writeln!(asm_copy, "            extcodecopy(d{i}, add(data, {o}), 1, {})", c.len()).unwrap();
        o += c.len();
    }
    format!(
        r#"// SPDX-License-Identifier: MIT OR Apache-2.0
// GENERATED by crates/p00r-pool-stark (`poolgen sol`, src/evalgen.rs). Do not edit: change the AIR
// (src/air.rs) or the configuration (src/config.rs) and regenerate. LOCAL TESTING ONLY, unaudited.
pragma solidity 0.8.33;

import {{StarkVerifier}} from "./StarkVerifier.sol";

/// @title PoolStarkVerifier
/// @notice The private pool's transact statement (2 inputs, 2 outputs, two asset slots; PQ13) as
/// a hash-based STARK verifier: PQ9's `StarkVerifier` (Keccak-256 Merkle trees and transcript,
/// FRI) with the transact AIR of `crates/p00r-pool-stark` ({nc} constraints, trace width {w},
/// {rows} rows: 64 scheduled and 64 blinding rows, quotient degree 2^{log_q}, {np} public values).
/// Zero-knowledge mode: {qchunks} masked quotient chunks and a randomizer (quotient round of {qw}
/// columns), salted Merkle leaves (`crates/p00r-stark/src/zk.rs`). The trace is opened at
/// zeta * g only in the {nnext} columns the constraints read there (gas saving F;
/// `p00r_pool_stark::prover::trace_split`).
/// @dev `_evalConstraints` runs a straight-line program generated from the AIR's symbolic
/// constraints (one slot per distinct subexpression, {nr} records: {nfused} of them fused, an
/// operation and its single user in one record, and the S-box x^7 as one record; gas saving D),
/// stored as data in {nchunks} this constructor deploys, and folds the constraints with
/// powers of alpha in the AIR's order, as `p3-uni-stark`'s verifier does.
contract PoolStarkVerifier is StarkVerifier {{
    /// ASCII "ptx1", `config::AIR_ID_TRANSACT` in the crate.
    uint256 public constant POOL_TRANSACT_AIR_ID = {air_id};
    /// The trace has exactly 2^7 rows (the AIR refuses fewer; this pins it).
    uint256 public constant DEGREE_BITS = {degree_bits};
    /// The parameters of `crates/p00r-pool-stark/src/config.rs` (= `p00r_stark::PARAMS`):
    /// {cb} conjectured bits.
    uint256 public constant CONFIG_LOG_BLOWUP = {lb};
    uint256 public constant CONFIG_NUM_QUERIES = {nq};
    uint256 public constant CONFIG_POW_BITS = {pow};
    /// The trace columns opened at zeta * g: the ones the AIR's constraints read on the next row.
    uint256 public constant POOL_NEXT_WIDTH = {nnext};

    uint256 internal constant NUM_SLOTS = {slots};
    uint256 internal constant NUM_RECORDS = {nr};
    uint256 internal constant NUM_OUTPUTS = {nc};
    uint256 internal constant NUM_CONSTS = {ncs};
    uint256 internal constant BLOB_LEN = {blob_len};

{consts_decl}
{imm}
    constructor()
        StarkVerifier(POOL_TRANSACT_AIR_ID, {w}, POOL_NEXT_WIDTH, {log_q}, {np}, CONFIG_LOG_BLOWUP, CONFIG_NUM_QUERIES, CONFIG_POW_BITS, DEGREE_BITS, true)
    {{
{deploy}    }}

    /// @notice Verifies a transact proof (zero-knowledge calldata format v2 of
    /// `crates/p00r-stark/src/calldata.rs`, `to_calldata_zk`: one Merkle multi-proof per tree)
    /// for its 58 public values; reverts with a named error if it does not hold.
    function verifyTransact(bytes calldata proof, uint256[] calldata publicValues) external view returns (bool) {{
        if (proof.length == 0 || uint8(proof[0]) != DEGREE_BITS) revert InvalidProofShape();
        _verify(proof, publicValues);
        return true;
    }}

    /// A contract whose code is a STOP byte then `data` (read back with extcodecopy).
    function _deployData(bytes memory data) internal returns (address a) {{
        bytes memory init = abi.encodePacked(hex"61", uint16(data.length + 1), hex"80600a3d393df300", data);
        assembly ("memory-safe") {{
            a := create(0, add(init, 0x20), mload(init))
        }}
        require(a != address(0), "pool verifier: data");
    }}

    function _evalConstraints(
        uint256 localOff,
        uint256, /* nextOff: the leaves are copied in calldata order from localOff */
        uint256[] calldata publicValues,
        uint256 isFirstRow,
        uint256 isLastRow,
        uint256 isTransition,
        uint256 alpha
    ) internal view override returns (uint256 acc) {{
{copy}        assembly ("memory-safe") {{
            function fadd(a, b) -> r {{
                r := or(
                    or(shl(96, addmod(shr(96, a), shr(96, b), {pmod})), shl(64, addmod(and(shr(64, a), 0xffffffff), and(shr(64, b), 0xffffffff), {pmod}))),
                    or(shl(32, addmod(and(shr(32, a), 0xffffffff), and(shr(32, b), 0xffffffff), {pmod})), addmod(and(a, 0xffffffff), and(b, 0xffffffff), {pmod}))
                )
            }}
            function fsub(a, b) -> r {{
                r := or(
                    or(
                        shl(96, addmod(shr(96, a), sub({pmod}, shr(96, b)), {pmod})),
                        shl(64, addmod(and(shr(64, a), 0xffffffff), sub({pmod}, and(shr(64, b), 0xffffffff)), {pmod}))
                    ),
                    or(
                        shl(32, addmod(and(shr(32, a), 0xffffffff), sub({pmod}, and(shr(32, b), 0xffffffff)), {pmod})),
                        addmod(and(a, 0xffffffff), sub({pmod}, and(b, 0xffffffff)), {pmod})
                    )
                )
            }}
            function fmul(a, b) -> r {{
                let a0 := shr(96, a)
                let a1 := and(shr(64, a), 0xffffffff)
                let a2 := and(shr(32, a), 0xffffffff)
                let a3 := and(a, 0xffffffff)
                let b0 := shr(96, b)
                let b1 := and(shr(64, b), 0xffffffff)
                let b2 := and(shr(32, b), 0xffffffff)
                let b3 := and(b, 0xffffffff)
                let r0 := mod(add(mul(a0, b0), mul(11, add(add(mul(a1, b3), mul(a2, b2)), mul(a3, b1)))), {pmod})
                let r1 := mod(add(add(mul(a0, b1), mul(a1, b0)), mul(11, add(mul(a2, b3), mul(a3, b2)))), {pmod})
                let r2 := mod(add(add(add(mul(a0, b2), mul(a1, b1)), mul(a2, b0)), mul(11, mul(a3, b3))), {pmod})
                let r3 := mod(add(add(add(mul(a0, b3), mul(a1, b2)), mul(a2, b1)), mul(a3, b0)), {pmod})
                r := or(or(shl(96, r0), shl(64, r1)), or(shl(32, r2), r3))
            }}
            function fmulb(a, s) -> r {{
                r := or(
                    or(shl(96, mulmod(shr(96, a), s, {pmod})), shl(64, mulmod(and(shr(64, a), 0xffffffff), s, {pmod}))),
                    or(shl(32, mulmod(and(shr(32, a), 0xffffffff), s, {pmod})), mulmod(and(a, 0xffffffff), s, {pmod}))
                )
            }}

            let data := mload(0x40)
{asm_copy}            let slots := add(data, {blob_pad})
            mstore(0x40, add(slots, {slot_bytes}))
            // Leaves: the openings (as the calldata holds them: the read columns at zeta, at
            // zeta * g, the other columns at zeta), the public values (canonical: checked by
            // _init), the selectors.
            for {{ let i := 0 }} lt(i, {leaves}) {{ i := add(i, 1) }} {{
                mstore(add(slots, shl(5, i)), shr(128, calldataload(add(localOff, shl(4, i)))))
            }}
            let pv := add(slots, {pv_off})
            for {{ let i := 0 }} lt(i, {np}) {{ i := add(i, 1) }} {{
                mstore(add(pv, shl(5, i)), shl(96, calldataload(add(publicValues.offset, shl(5, i)))))
            }}
            mstore(add(pv, {sel0}), isFirstRow)
            mstore(add(pv, {sel1}), isLastRow)
            mstore(add(pv, {sel2}), isTransition)
            let cs := add(data, {consts_off})
            let cdst := add(slots, {consts_slot_off})
            for {{ let k := 0 }} lt(k, {ncs}) {{ k := add(k, 1) }} {{
                mstore(add(cdst, shl(5, k)), shl(96, shr(224, mload(add(cs, shl(2, k))))))
            }}
            // The program: one record per slot, (op, a, b) or, fused, (op, a, b, c): r = inner(a, b)
            // by the op byte's low 3 bits, then r = outer(r, c) by its bits 3..5 if not zero.
            let out := add(slots, {rec_slot_off})
            let end := add(data, {rec_bytes})
            for {{ let ip := data }} lt(ip, end) {{ }} {{
                let w := mload(ip)
                let op := byte(0, w)
                let x := mload(add(slots, shl(5, and(shr(232, w), 0xffff))))
                let y := mload(add(slots, shl(5, and(shr(216, w), 0xffff))))
                let r := 0
                switch and(op, 7)
                case {op_mul} {{ r := fmul(x, y) }}
                case {op_add} {{ r := fadd(x, y) }}
                case {op_mulb} {{ r := fmulb(x, shr(96, y)) }}
                case {op_sub} {{ r := fsub(x, y) }}
                case {op_pow7} {{
                    let x3 := fmul(fmul(x, x), x)
                    r := fmul(fmul(x3, x3), x)
                }}
                default {{ r := fsub(0, x) }}
                let k := shr(3, op)
                switch k
                case 0 {{ ip := add(ip, {record}) }}
                default {{
                    let z := mload(add(slots, shl(5, and(shr(200, w), 0xffff))))
                    switch k
                    case {outer_add} {{ r := fadd(r, z) }}
                    case {outer_mul} {{ r := fmul(r, z) }}
                    case {outer_sub} {{ r := fsub(r, z) }}
                    default {{ r := fsub(z, r) }}
                    ip := add(ip, {record_fused})
                }}
                mstore(out, r)
                out := add(out, 32)
            }}
            // acc = acc * alpha + c, in the AIR's order.
            let os := end
            for {{ let k := 0 }} lt(k, {nc}) {{ k := add(k, 1) }} {{
                let s := shr(240, mload(add(os, shl(1, k))))
                acc := fadd(fmul(acc, alpha), mload(add(slots, shl(5, s))))
            }}
        }}
    }}
}}
"#,
        nc = enc.outputs.len(),
        w = enc.width,
        nnext = split.next.len(),
        leaves = enc.leaves(),
        rows = air.height(),
        log_q = log_q,
        qchunks = p00r_stark::zk::num_chunks(log_q),
        qw = p00r_stark::zk::quotient_width(log_q),
        np = enc.num_public,
        nr = nr,
        nfused = enc.fused(),
        nchunks = if chunks.len() == 1 { "1 contract".to_string() } else { format!("{} contracts", chunks.len()) },
        air_id = crate::config::AIR_ID_TRANSACT,
        degree_bits = degree_bits,
        cb = crate::config::conjectured_bits(),
        lb = p.log_blowup,
        nq = p.num_queries,
        pow = p.pow_bits,
        slots = enc.slots(),
        ncs = enc.consts.len(),
        blob_len = blob.len(),
        consts_decl = consts_decl,
        imm = imm,
        deploy = deploy,
        copy = copy,
        pmod = Val::ORDER_U32,
        asm_copy = asm_copy,
        blob_pad = (blob.len() + 32 + 31) / 32 * 32,
        slot_bytes = 32 * enc.slots(),
        pv_off = 32 * enc.leaves(),
        sel0 = 32 * enc.num_public,
        sel1 = 32 * (enc.num_public + 1),
        sel2 = 32 * (enc.num_public + 2),
        consts_off = enc.record_bytes() + 2 * enc.outputs.len(),
        consts_slot_off = 32 * enc.base_consts(),
        rec_slot_off = 32 * enc.base_records(),
        rec_bytes = enc.record_bytes(),
        record = RECORD,
        record_fused = RECORD_FUSED,
        op_add = OP_ADD,
        op_mul = OP_MUL,
        op_mulb = OP_MULB,
        op_sub = OP_SUB,
        op_pow7 = OP_POW7,
        outer_add = OUTER_ADD,
        outer_mul = OUTER_MUL,
        outer_sub = OUTER_SUB,
    )
}

/// `contracts/src/stark/PoolStarkVerifierP2.sol` (built with `--features params-p2`):
/// `StarkVerifier5` (BabyBear^5, `x^5 - 2`) with the transact AIR and configuration P2's
/// parameters. The program blob and its encoding are [`verifier_contract`]'s (the AIR does not
/// depend on the extension); the emitted Yul reads 20-byte extension elements packed as
/// `BabyBear5` packs them (`c0 << 128 | ... | c4`) and multiplies modulo `x^5 - 2`.
#[cfg(feature = "params-p2")]
pub fn verifier_contract_p2() -> String {
    assert_eq!(crate::config::EXT_DEGREE, 5, "P2 is the degree-5 build");
    let air = PoolAir::new(Kind::Transact, crate::DEPTH);
    let tape = Tape::of(&air);
    let split = crate::prover::trace_split(&air);
    let enc = Encoded::of(&tape, &split, air.num_public());
    let blob = enc.blob();
    let chunks: Vec<&[u8]> = blob.chunks(CHUNK).collect();
    let log_q = p3_uni_stark::get_log_quotient_degree::<Val, _>(&air, 0, air.num_public());
    let degree_bits = air.height().trailing_zeros() as usize;
    let p = crate::config::PARAMS;
    let nr = enc.records.len();
    let mut consts_decl = String::new();
    let mut deploy = String::new();
    let mut copy = String::new();
    let mut imm = String::new();
    let mut asm_copy = String::new();
    let mut o = 0usize;
    for (i, c) in chunks.iter().enumerate() {
        writeln!(consts_decl, "    bytes internal constant DATA{i} = hex\"{}\";", hex(c)).unwrap();
        writeln!(imm, "    address internal immutable data{i};").unwrap();
        writeln!(deploy, "        data{i} = _deployData(DATA{i});").unwrap();
        writeln!(copy, "        address d{i} = data{i};").unwrap();
        writeln!(asm_copy, "            extcodecopy(d{i}, add(data, {o}), 1, {})", c.len()).unwrap();
        o += c.len();
    }
    format!(
        r#"// SPDX-License-Identifier: MIT OR Apache-2.0
// GENERATED by crates/p00r-pool-stark (`poolgen sol` built with `--features params-p2`,
// src/evalgen.rs). Do not edit: change the AIR (src/air.rs) or the configuration (src/config.rs)
// and regenerate. LOCAL TESTING ONLY, unaudited, not deployed.
pragma solidity 0.8.33;

import {{StarkVerifier5}} from "./StarkVerifier5.sol";

/// @title PoolStarkVerifierP2
/// @notice The private pool's transact statement (PQ13) under configuration P2 of
/// ROADMAP-post-quantum-v0.3 §4: challenges in BabyBear's degree-5 extension (x^5 - 2), blowup
/// 2^{lb}, {nq} queries, {pow} grinding bits ({cb} conjectured bits, capped by the field; 101.5
/// provable bits under the Johnson reading (classical) by `scripts/pq9/params.py --p2`, if that
/// reading holds for batched FRI with DEEP, an open question for the cryptographer). The transact
/// AIR of `crates/p00r-pool-stark` ({nc} constraints, trace width {w}, {rows} rows: {active}
/// scheduled and {blind} blinding rows, quotient degree 2^{log_q}, {np} public values).
/// Zero-knowledge mode: {qchunks} masked quotient chunks and a randomizer (quotient round of {qw}
/// columns), salted Merkle leaves. The trace is opened at zeta * g only in the {nnext} columns
/// the constraints read there.
/// @dev `_evalConstraints` runs the same straight-line program as `PoolStarkVerifier` ({nr}
/// records: {nfused} of them fused), stored as data in {nchunks} this constructor deploys, over
/// degree-5 extension elements.
contract PoolStarkVerifierP2 is StarkVerifier5 {{
    /// ASCII "ptx1", `config::AIR_ID_TRANSACT` in the crate.
    uint256 public constant POOL_TRANSACT_AIR_ID = {air_id};
    /// The trace has exactly 2^{degree_bits} rows (the AIR refuses fewer; this pins it).
    uint256 public constant DEGREE_BITS = {degree_bits};
    /// The parameters of `crates/p00r-pool-stark/src/config.rs` under `params-p2`
    /// (= `p00r_stark::PARAMS_P2`).
    uint256 public constant CONFIG_LOG_BLOWUP = {lb};
    uint256 public constant CONFIG_NUM_QUERIES = {nq};
    uint256 public constant CONFIG_POW_BITS = {pow};
    /// The trace columns opened at zeta * g: the ones the AIR's constraints read on the next row.
    uint256 public constant POOL_NEXT_WIDTH = {nnext};

    uint256 internal constant NUM_SLOTS = {slots};
    uint256 internal constant NUM_RECORDS = {nr};
    uint256 internal constant NUM_OUTPUTS = {nc};
    uint256 internal constant NUM_CONSTS = {ncs};
    uint256 internal constant BLOB_LEN = {blob_len};

{consts_decl}
{imm}
    constructor()
        StarkVerifier5(POOL_TRANSACT_AIR_ID, {w}, POOL_NEXT_WIDTH, {log_q}, {np}, CONFIG_LOG_BLOWUP, CONFIG_NUM_QUERIES, CONFIG_POW_BITS, DEGREE_BITS, true)
    {{
{deploy}    }}

    /// @notice Verifies a transact proof (zero-knowledge calldata format v2 of
    /// `crates/p00r-stark/src/calldata.rs` with 20-byte extension elements) for its {np} public
    /// values; reverts with a named error if it does not hold.
    function verifyTransact(bytes calldata proof, uint256[] calldata publicValues) external view returns (bool) {{
        if (proof.length == 0 || uint8(proof[0]) != DEGREE_BITS) revert InvalidProofShape();
        _verify(proof, publicValues);
        return true;
    }}

    /// Every entry point (`verify`, `verifyAndLog`, `verifyTransact`) takes exactly 2^{degree_bits}
    /// rows (audit R-3 I-1): a shorter trace would satisfy the AIR with too few blinding rows for
    /// zero knowledge.
    function _checkDegree(uint256 n) internal pure override {{
        if (n != DEGREE_BITS) revert InvalidProofShape();
    }}

    /// A contract whose code is a STOP byte then `data` (read back with extcodecopy).
    function _deployData(bytes memory data) internal returns (address a) {{
        bytes memory init = abi.encodePacked(hex"61", uint16(data.length + 1), hex"80600a3d393df300", data);
        assembly ("memory-safe") {{
            a := create(0, add(init, 0x20), mload(init))
        }}
        require(a != address(0), "pool verifier: data");
    }}

    function _evalConstraints(
        uint256 localOff,
        uint256, /* nextOff: the leaves are copied in calldata order from localOff */
        uint256[] calldata publicValues,
        uint256 isFirstRow,
        uint256 isLastRow,
        uint256 isTransition,
        uint256 alpha
    ) internal view override returns (uint256 acc) {{
{copy}        assembly ("memory-safe") {{
            function fadd(a, b) -> r {{
                r := or(
                    or(
                        or(shl(128, addmod(shr(128, a), shr(128, b), {pmod})), shl(96, addmod(and(shr(96, a), 0xffffffff), and(shr(96, b), 0xffffffff), {pmod}))),
                        or(shl(64, addmod(and(shr(64, a), 0xffffffff), and(shr(64, b), 0xffffffff), {pmod})), shl(32, addmod(and(shr(32, a), 0xffffffff), and(shr(32, b), 0xffffffff), {pmod})))
                    ),
                    addmod(and(a, 0xffffffff), and(b, 0xffffffff), {pmod})
                )
            }}
            function fsub(a, b) -> r {{
                r := or(
                    or(
                        or(
                            shl(128, addmod(shr(128, a), sub({pmod}, shr(128, b)), {pmod})),
                            shl(96, addmod(and(shr(96, a), 0xffffffff), sub({pmod}, and(shr(96, b), 0xffffffff)), {pmod}))
                        ),
                        or(
                            shl(64, addmod(and(shr(64, a), 0xffffffff), sub({pmod}, and(shr(64, b), 0xffffffff)), {pmod})),
                            shl(32, addmod(and(shr(32, a), 0xffffffff), sub({pmod}, and(shr(32, b), 0xffffffff)), {pmod}))
                        )
                    ),
                    addmod(and(a, 0xffffffff), sub({pmod}, and(b, 0xffffffff)), {pmod})
                )
            }}
            function fmul(a, b) -> r {{
                let a0 := shr(128, a)
                let a1 := and(shr(96, a), 0xffffffff)
                let a2 := and(shr(64, a), 0xffffffff)
                let a3 := and(shr(32, a), 0xffffffff)
                let a4 := and(a, 0xffffffff)
                let b0 := shr(128, b)
                let b1 := and(shr(96, b), 0xffffffff)
                let b2 := and(shr(64, b), 0xffffffff)
                let b3 := and(shr(32, b), 0xffffffff)
                let b4 := and(b, 0xffffffff)
                r := shl(128, mod(add(mul(a0, b0), shl(1, add(add(mul(a1, b4), mul(a2, b3)), add(mul(a3, b2), mul(a4, b1))))), {pmod}))
                r := or(r, shl(96, mod(add(add(mul(a0, b1), mul(a1, b0)), shl(1, add(add(mul(a2, b4), mul(a3, b3)), mul(a4, b2)))), {pmod})))
                r := or(r, shl(64, mod(add(add(add(mul(a0, b2), mul(a1, b1)), mul(a2, b0)), shl(1, add(mul(a3, b4), mul(a4, b3)))), {pmod})))
                r := or(r, shl(32, mod(add(add(add(mul(a0, b3), mul(a1, b2)), add(mul(a2, b1), mul(a3, b0))), shl(1, mul(a4, b4))), {pmod})))
                r := or(r, mod(add(add(add(mul(a0, b4), mul(a1, b3)), add(mul(a2, b2), mul(a3, b1))), mul(a4, b0)), {pmod}))
            }}
            function fmulb(a, s) -> r {{
                r := or(
                    or(
                        or(shl(128, mulmod(shr(128, a), s, {pmod})), shl(96, mulmod(and(shr(96, a), 0xffffffff), s, {pmod}))),
                        or(shl(64, mulmod(and(shr(64, a), 0xffffffff), s, {pmod})), shl(32, mulmod(and(shr(32, a), 0xffffffff), s, {pmod})))
                    ),
                    mulmod(and(a, 0xffffffff), s, {pmod})
                )
            }}

            let data := mload(0x40)
{asm_copy}            let slots := add(data, {blob_pad})
            mstore(0x40, add(slots, {slot_bytes}))
            // Leaves: the openings (as the calldata holds them, 20 bytes each: the read columns at
            // zeta, at zeta * g, the other columns at zeta), the public values (canonical: checked
            // by _init), the selectors.
            for {{ let i := 0 }} lt(i, {leaves}) {{ i := add(i, 1) }} {{
                mstore(add(slots, shl(5, i)), shr(96, calldataload(add(localOff, mul(20, i)))))
            }}
            let pv := add(slots, {pv_off})
            for {{ let i := 0 }} lt(i, {np}) {{ i := add(i, 1) }} {{
                mstore(add(pv, shl(5, i)), shl(128, calldataload(add(publicValues.offset, shl(5, i)))))
            }}
            mstore(add(pv, {sel0}), isFirstRow)
            mstore(add(pv, {sel1}), isLastRow)
            mstore(add(pv, {sel2}), isTransition)
            let cs := add(data, {consts_off})
            let cdst := add(slots, {consts_slot_off})
            for {{ let k := 0 }} lt(k, {ncs}) {{ k := add(k, 1) }} {{
                mstore(add(cdst, shl(5, k)), shl(128, shr(224, mload(add(cs, shl(2, k))))))
            }}
            // The program: one record per slot, (op, a, b) or, fused, (op, a, b, c): r = inner(a, b)
            // by the op byte's low 3 bits, then r = outer(r, c) by its bits 3..5 if not zero.
            let out := add(slots, {rec_slot_off})
            let end := add(data, {rec_bytes})
            for {{ let ip := data }} lt(ip, end) {{ }} {{
                let w := mload(ip)
                let op := byte(0, w)
                let x := mload(add(slots, shl(5, and(shr(232, w), 0xffff))))
                let y := mload(add(slots, shl(5, and(shr(216, w), 0xffff))))
                let r := 0
                switch and(op, 7)
                case {op_mul} {{ r := fmul(x, y) }}
                case {op_add} {{ r := fadd(x, y) }}
                case {op_mulb} {{ r := fmulb(x, shr(128, y)) }}
                case {op_sub} {{ r := fsub(x, y) }}
                case {op_pow7} {{
                    let x3 := fmul(fmul(x, x), x)
                    r := fmul(fmul(x3, x3), x)
                }}
                default {{ r := fsub(0, x) }}
                let k := shr(3, op)
                switch k
                case 0 {{ ip := add(ip, {record}) }}
                default {{
                    let z := mload(add(slots, shl(5, and(shr(200, w), 0xffff))))
                    switch k
                    case {outer_add} {{ r := fadd(r, z) }}
                    case {outer_mul} {{ r := fmul(r, z) }}
                    case {outer_sub} {{ r := fsub(r, z) }}
                    default {{ r := fsub(z, r) }}
                    ip := add(ip, {record_fused})
                }}
                mstore(out, r)
                out := add(out, 32)
            }}
            // acc = acc * alpha + c, in the AIR's order.
            let os := end
            for {{ let k := 0 }} lt(k, {nc}) {{ k := add(k, 1) }} {{
                let s := shr(240, mload(add(os, shl(1, k))))
                acc := fadd(fmul(acc, alpha), mload(add(slots, shl(5, s))))
            }}
        }}
    }}
}}
"#,
        nc = enc.outputs.len(),
        w = enc.width,
        nnext = split.next.len(),
        leaves = enc.leaves(),
        rows = air.height(),
        active = air.active_rows(),
        blind = air.blinding_rows(),
        log_q = log_q,
        qchunks = p00r_stark::zk::num_chunks(log_q),
        qw = p00r_stark::zk::quotient_width(log_q),
        np = enc.num_public,
        nr = nr,
        nfused = enc.fused(),
        nchunks = if chunks.len() == 1 { "1 contract".to_string() } else { format!("{} contracts", chunks.len()) },
        air_id = crate::config::AIR_ID_TRANSACT,
        degree_bits = degree_bits,
        cb = crate::config::conjectured_bits(),
        lb = p.log_blowup,
        nq = p.num_queries,
        pow = p.pow_bits,
        slots = enc.slots(),
        ncs = enc.consts.len(),
        blob_len = blob.len(),
        consts_decl = consts_decl,
        imm = imm,
        deploy = deploy,
        copy = copy,
        pmod = Val::ORDER_U32,
        asm_copy = asm_copy,
        blob_pad = (blob.len() + 32 + 31) / 32 * 32,
        slot_bytes = 32 * enc.slots(),
        pv_off = 32 * enc.leaves(),
        sel0 = 32 * enc.num_public,
        sel1 = 32 * (enc.num_public + 1),
        sel2 = 32 * (enc.num_public + 2),
        consts_off = enc.record_bytes() + 2 * enc.outputs.len(),
        consts_slot_off = 32 * enc.base_consts(),
        rec_slot_off = 32 * enc.base_records(),
        rec_bytes = enc.record_bytes(),
        record = RECORD,
        record_fused = RECORD_FUSED,
        op_add = OP_ADD,
        op_mul = OP_MUL,
        op_mulb = OP_MULB,
        op_sub = OP_SUB,
        op_pow7 = OP_POW7,
        outer_add = OUTER_ADD,
        outer_mul = OUTER_MUL,
        outer_sub = OUTER_SUB,
    )
}

#[cfg(test)]
mod encoding_tests {
    use super::*;
    use rand::{Rng, SeedableRng};

    #[test]
    fn the_blob_folds_like_the_tape() {
        let air = PoolAir::new(Kind::Transact, crate::DEPTH);
        let tape = Tape::of(&air);
        let enc = Encoded::of(&tape, &crate::prover::trace_split(&air), air.num_public());
        let mut rng = rand::rngs::StdRng::seed_from_u64(9);
        let mut r = || Challenge::from_base_fn(|_| Val::from_canonical_u32(rng.gen_range(0..Val::ORDER_U32)));
        let w = air.c.width;
        let local: Vec<Challenge> = (0..w).map(|_| r()).collect();
        let next: Vec<Challenge> = (0..w).map(|_| r()).collect();
        let sel = [r(), r(), r()];
        let alpha = r();
        let public: Vec<Val> = (0..air.num_public()).map(|i| Val::from_canonical_u32(1000 + i as u32)).collect();
        let v = tape.eval(&local, &next, &public, sel);
        assert_eq!(enc.run(&local, &next, &public, sel, alpha), tape.fold(&v, alpha));
        let pow7 = enc.records.iter().filter(|r| r.inner == OP_POW7).count();
        eprintln!(
            "evalgen blob: {} records ({} fused, {} x^7), {} constants, {} slots, {} bytes; log quotient degree {}",
            enc.records.len(),
            enc.fused(),
            pow7,
            enc.consts.len(),
            enc.slots(),
            enc.blob().len(),
            p3_uni_stark::get_log_quotient_degree::<Val, _>(&air, 0, air.num_public())
        );
    }
}

// The committed default contracts are PQ9's configuration; P2's are checked by `drift_tests_p2`.
#[cfg(all(test, not(feature = "params-p2")))]
mod drift_tests {
    /// The committed contracts are this crate's output: regenerate with `poolgen sol contracts`
    /// after any change to the AIR, the hash or the configuration.
    #[test]
    fn the_committed_contracts_match_the_generator() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../contracts/");
        let v = std::fs::read_to_string(format!("{root}src/stark/PoolStarkVerifier.sol")).expect("PoolStarkVerifier.sol");
        assert!(v == super::verifier_contract(), "PoolStarkVerifier.sol is stale: run poolgen sol contracts");
        let h = std::fs::read_to_string(format!("{root}src/private/v2/Poseidon2BB24Hasher.sol")).expect("Poseidon2BB24Hasher.sol");
        assert!(h == crate::solidity::hasher_contract(), "Poseidon2BB24Hasher.sol is stale: run poolgen sol contracts");
    }
}

// P2's committed contract (`cargo test --features params-p2`).
#[cfg(all(test, feature = "params-p2"))]
mod drift_tests_p2 {
    /// `contracts/src/stark/PoolStarkVerifierP2.sol` is this crate's output under `params-p2`:
    /// regenerate with `cargo run --features params-p2 --bin poolgen -- sol contracts`.
    #[test]
    fn the_committed_p2_contract_matches_the_generator() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../contracts/");
        let v = std::fs::read_to_string(format!("{root}src/stark/PoolStarkVerifierP2.sol")).expect("PoolStarkVerifierP2.sol");
        assert!(v == super::verifier_contract_p2(), "PoolStarkVerifierP2.sol is stale: run poolgen sol contracts with --features params-p2");
    }
}
