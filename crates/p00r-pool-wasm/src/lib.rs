// SPDX-License-Identifier: MIT OR Apache-2.0
//! The mini SDK's private pool module (roadmap C2, PQ13; **local testing, unaudited, nothing here
//! holds value**). One visitor's pool wallet on the hash-based pool (`PrivatePoolV2`), rebuilt
//! from the chain's events, that makes the notes and proofs the pool takes:
//!
//! | Step | What | From |
//! |---|---|---|
//! | keys | 8-lane BabyBear keys from the ZIP 32 registered path the Groth16 pool used | [`keys`] |
//! | deposit | a note to oneself: `P = h(pk, blinding, P)` and the 1,185-byte ciphertext (note encryption v2: X25519 + ML-KEM-768) `deposit` takes; the pool computes the commitment | [`enc`] |
//! | scan | the pool's `Deposited` and `Transacted` logs, trial-decrypted; the leaves and each root as the pool keeps it (eagerly: every action pushes a root) | [`abi`] |
//! | prove | a 2-in/2-out transfer or withdrawal as a STARK (`p00r-pool-stark` on PQ9's `p00r-stark`: BabyBear, Keccak-256, blowup 16, 21 queries, 16 grinding bits), verified here before it is returned, and its calldata | `p00r_pool_stark::prover` |
//!
//! **No proving key, no trusted setup.** **Blinding:** every proof's trace carries random
//! blinding rows drawn from the operating system's randomness (in a tab, the worker's
//! `crypto.getRandomValues`, through getrandom's `js` backend), so an observer cannot solve the
//! openings for the spent notes or the asset (PQ13 contracts record §3); two proofs of one
//! statement differ (a test here, and the browser gate checks it in the tab). **Zero knowledge**
//! (2026-12-04, `p00r_stark::zk`): the quotient chunks are masked, a randomizer sits in the FRI
//! batch and every Merkle leaf is salted, all from the same randomness
//! (RECORD-pq13-zk-masking-2026-12-04.md).
//!
//! Otherwise deterministic: the notes' rseeds and the dummy input's randomness are the caller's.

pub mod abi;
pub mod enc;
pub mod keys;
pub mod mc;
pub mod short;

use abi::{decode, PoolEvent, RawLog, TransactCall};
use enc::{encrypt, try_decrypt_deposit, Plain};
use keys::{lanes, pack, PoolAddress, ScanKey, SpendingKey};
use p00r_pool_stark::air::{Kind, PoolAir};
use p00r_pool_stark::note::{ExtData, LeanImt, Path};
use p00r_pool_stark::poseidon2::{h, Digest, TAG_P};
use p00r_pool_stark::prover::{prove_transact, split_calldata, to_calldata, transact_public, verify_transact, InputWitness, OutputWitness, TransactWitness};
use p00r_pool_stark::scenario::rho_of_leaf;
use p00r_pool_stark::DEPTH;
use p3_field::PrimeField32;
use serde_json::{json, Value};
use std::collections::HashSet;

#[cfg(target_arch = "wasm32")]
mod web;

/// The pool's ring of recent roots (`PrivatePoolV2.ROOT_HISTORY`).
pub const ROOT_HISTORY: u64 = 256;
/// What the page shows about the proof system (configuration P2's label in a P2 build: [`P2_LABEL`]).
pub const PROOF_LABEL: &str = if p00r_pool_stark::config::PARAMS.num_queries == 46 { P2_LABEL } else { "hash-based STARK (p00r-stark: BabyBear, Keccak-256, blowup 16, 21 queries, 16 grinding bits; 100 conjectured bits), no trusted setup, blinded, zero-knowledge masking" };

pub type Res<T> = Result<T, String>;

// ------------------------------------------------------------------ hex

pub fn hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(2 + 2 * b.len());
    s.push_str("0x");
    for x in b {
        s.push(D[(x >> 4) as usize] as char);
        s.push(D[(x & 15) as usize] as char);
    }
    s
}

pub fn unhex(s: &str, what: &str) -> Res<Vec<u8>> {
    let t = s.strip_prefix("0x").ok_or_else(|| format!("{what}: 0x hex expected"))?;
    if t.len() % 2 != 0 {
        return Err(format!("{what}: odd hex length"));
    }
    (0..t.len()).step_by(2).map(|i| u8::from_str_radix(&t[i..i + 2], 16).map_err(|_| format!("{what}: not hex"))).collect()
}

fn fixed<const N: usize>(s: &str, what: &str) -> Res<[u8; N]> {
    unhex(s, what)?.try_into().map_err(|_| format!("{what}: {N} bytes expected"))
}

/// A digest as the pool's packed uint256, 0x hex.
pub fn d_hex(d: &Digest) -> String {
    hex(&pack(d))
}

fn u128_in(v: &Value, what: &str) -> Res<u128> {
    match v {
        Value::Number(n) => n.as_u64().map(u128::from).ok_or_else(|| format!("{what}: an unsigned integer")),
        Value::String(s) => match s.strip_prefix("0x") {
            Some(h) => u128::from_str_radix(h, 16),
            None => s.parse::<u128>(),
        }
        .map_err(|_| format!("{what}: an unsigned integer below 2^128")),
        Value::Null => Err(format!("{what}: missing")),
        _ => Err(format!("{what}: an unsigned integer")),
    }
}

fn u64_in(v: &Value, what: &str) -> Res<u64> {
    u64::try_from(u128_in(v, what)?).map_err(|_| format!("{what}: below 2^64"))
}

fn addr_in(v: &Value, what: &str) -> Res<[u8; 20]> {
    fixed::<20>(v.as_str().ok_or_else(|| format!("{what}: an address"))?, what)
}

// ------------------------------------------------------------------ the wallet

/// A note this wallet holds.
#[derive(Clone, Copy, Debug)]
pub struct Owned {
    pub note: Plain,
    pub leaf: u64,
    pub block: u64,
    pub nf: Digest,
}

/// The pool's latest root as this wallet computed it: its sequence number and the leaves under it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Root {
    pub seq: u64,
    pub size: u64,
    pub root: Digest,
}

/// One visitor's pool wallet on one pool.
pub struct Session {
    sk: SpendingKey,
    scan: ScanKey,
    notes: Vec<Owned>,
    spent: HashSet<[u8; 32]>,
    leaves: Vec<Option<Digest>>,
    latest: Option<(u64, u64)>,
    outputs_scanned: u64,
    chain_id: u64,
    pool: [u8; 20],
    last_block: u64,
    /// The pool's deploy block: the scan starts there (every leaf is needed for the paths).
    birthday: u64,
}

/// What a transfer or a withdrawal asks for (the caller's JSON, see [`Session::transact`]).
#[derive(Clone, Debug)]
pub struct Request {
    pub asset: u32,
    pub amount: u128,
    /// A transfer's recipient (a pool address), or `None` for a withdrawal.
    pub to: Option<PoolAddress>,
    pub recipient: [u8; 20],
    pub executor: [u8; 20],
    /// The least relayer fee (base units of `fee_asset`); 0 when the wallet sends itself.
    pub fee: u128,
    /// The one shared asset every relayer fee is paid in (the relayer's `POOLRELAY_FEE_ASSET`),
    /// from a note of that asset in slot 1. Required when `fee` > 0; 0 otherwise.
    pub fee_asset: u32,
    /// The most this wallet pays when it spends a whole fee note as the fee (a transfer of
    /// another asset that leaves change); 0 means `fee`.
    pub max_fee: u128,
    pub valid_after: u64,
    pub deadline: u64,
    /// 96 bytes: the two outputs' rseeds, then the dummy input's randomness. The proof's
    /// blinding rows are not from here: the prover draws them from the operating system.
    pub entropy: [u8; 96],
    /// For the P2 split pool (`PrivatePoolV2Split`, DECISIONS 2026-12-07): also return the
    /// proof cut in two and the calls of its two transactions (`calldata1`, `calldata2`).
    pub split: bool,
}

/// A wallet error that means "make a fee note first" (the page acts on this prefix).
pub const NO_FEE_NOTE: &str = "no_fee_note";

/// One output of a plan: to whom, how much, in which slot.
struct Out {
    to: PoolAddress,
    value: u128,
    slot: bool,
}

/// What a transact spends and makes, before any proof (see [`Session::plan`]).
struct Plan<'a> {
    slot_asset: [u32; 2],
    /// The spent notes (None: a zero-value dummy) and their slots.
    ins: [(Option<&'a Owned>, bool); 2],
    outs: [Out; 2],
    withdraw: [u128; 2],
    /// The fee paid (at least the request's) and its slot.
    fee: u128,
    fee_slot: u8,
    /// What comes back to this wallet: in the moved asset, and in the fee asset.
    change: u128,
    fee_change: u128,
}

impl Session {
    /// The wallet of a 64-byte BIP 39 seed at `account`.
    pub fn new(seed: &[u8], account: u32, chain_id: u64, pool: [u8; 20], birthday: u64) -> Res<Self> {
        let sk = SpendingKey::from_seed(seed, account).map_err(|e| format!("pool key: {e:?}"))?;
        let scan = sk.scan_key();
        Ok(Session { sk, scan, notes: vec![], spent: HashSet::new(), leaves: vec![], latest: None, outputs_scanned: 0, chain_id, pool, last_block: 0, birthday })
    }

    pub fn address(&self) -> PoolAddress {
        self.scan.address()
    }

    /// A deposit's note to `to` (oneself when `None`): `(P, ciphertext)` for `deposit(asset,
    /// amount, P, ciphertext)`; the pool computes the commitment from them and the leaf index.
    pub fn deposit_note(&self, to: Option<PoolAddress>, asset: u32, amount: u128, rseed: &[u8; 32]) -> Res<(Digest, Vec<u8>)> {
        if amount == 0 || amount >> 96 != 0 {
            return Err("amount: 1 to 2^96 - 1".into());
        }
        let e = encrypt(&to.unwrap_or_else(|| self.address()), asset, amount, rseed).map_err(|e| format!("encrypt: {e:?}"))?;
        Ok((e.p, e.ciphertext))
    }

    fn set_leaf(&mut self, i: u64, cm: Digest) {
        let i = i as usize;
        if self.leaves.len() <= i {
            self.leaves.resize(i + 1, None);
        }
        self.leaves[i] = Some(cm);
    }

    /// One output; `deposit` is a `Deposited` event's `(asset, amount)` (the template rule, enc.rs).
    fn output(&mut self, cm: Digest, rho: Digest, ct: &[u8], leaf: u64, block: u64, deposit: Option<(u32, u128)>) {
        self.outputs_scanned += 1;
        if let Some(note) = try_decrypt_deposit(&self.scan, &cm, &rho, ct, deposit) {
            let nf = self.sk.nullifier(&cm);
            self.notes.push(Owned { note, leaf, block, nf });
        }
    }

    /// Takes the pool's raw logs in chain order, each once. Returns how many were pool events.
    pub fn ingest(&mut self, logs: &[RawLog]) -> Res<usize> {
        let mut n = 0;
        let done = self.last_block;
        for log in logs {
            if log.block < self.last_block || (done != 0 && log.block <= done) {
                return Err(format!("log of block {} after block {}: not in chain order, or read twice", log.block, self.last_block));
            }
            self.last_block = log.block;
            let Some(ev) = decode(log) else { continue };
            n += 1;
            match ev {
                PoolEvent::Deposited { asset, amount, cm, leaf, seq, ciphertext } => {
                    self.set_leaf(leaf, cm);
                    self.latest = Some((seq, leaf + 1));
                    // p00rnames: a one-time receiver's template takes the asset and amount from here.
                    self.output(cm, rho_of_leaf(leaf), &ciphertext, leaf, log.block, Some((asset, amount)));
                }
                PoolEvent::Transacted { nf, cm, first_leaf, seq, ciphertext } => {
                    for j in 0..2 {
                        self.spent.insert(pack(&nf[j]));
                        self.set_leaf(first_leaf + j as u64, cm[j]);
                    }
                    self.latest = Some((seq, first_leaf + 2));
                    for j in 0..2 {
                        self.output(cm[j], nf[j], &ciphertext[j], first_leaf + j as u64, log.block, None);
                    }
                }
            }
        }
        Ok(n)
    }

    fn is_spent(&self, n: &Owned) -> bool {
        self.spent.contains(&pack(&n.nf))
    }

    fn unspent(&self) -> impl Iterator<Item = &Owned> {
        self.notes.iter().filter(|n| !self.is_spent(n))
    }

    /// The tree of every leaf seen, and the root the pool pushed with it.
    fn tree(&self) -> Res<(LeanImt, Root)> {
        let (seq, size) = self.latest.ok_or("no pool event seen yet")?;
        let mut t = LeanImt::default();
        for i in 0..size as usize {
            let leaf = self.leaves.get(i).copied().flatten().ok_or_else(|| format!("leaf {i} not seen: scan from the pool's deploy block"))?;
            t.insert(leaf);
        }
        let root = t.root();
        Ok((t, Root { seq, size, root }))
    }

    /// The latest root as computed here (the page compares it with the pool's `currentRoot()`).
    pub fn root(&self) -> Option<Root> {
        self.tree().ok().map(|(_, r)| r)
    }

    /// The wallet's state as JSON: address, balances, notes, the latest root.
    pub fn state(&self) -> Value {
        let notes: Vec<Value> = self
            .notes
            .iter()
            .map(|n| {
                let spent = self.is_spent(n);
                json!({"asset": n.note.asset, "value": n.note.value.to_string(), "leaf": n.leaf, "block": n.block, "spent": spent, "spendable": !spent && n.note.value != 0})
            })
            .collect();
        let mut bal = std::collections::BTreeMap::<u32, u128>::new();
        for n in self.unspent() {
            *bal.entry(n.note.asset).or_default() += n.note.value;
        }
        let b: serde_json::Map<String, Value> = bal.iter().filter(|(_, v)| **v != 0).map(|(a, v)| (a.to_string(), json!(v.to_string()))).collect();
        let r = self.root();
        json!({
            "address": self.address().encode(),
            "balance": b.clone(),
            // Eager roots: a note is spendable as soon as its event is read.
            "spendable": b,
            "notes": notes,
            "outputsScanned": self.outputs_scanned,
            "leaves": self.leaves.len(),
            "root": r.map(|r| json!({"seq": r.seq, "rootIndex": r.seq % ROOT_HISTORY, "root": d_hex(&r.root), "size": r.size})),
            "lastBlock": self.last_block,
            "birthday": self.birthday,
        })
    }

    /// This wallet's spendable notes of `asset` under the root of `size` leaves, smallest first.
    fn notes_of(&self, asset: u32, size: u64) -> Vec<&Owned> {
        let mut v: Vec<&Owned> = self.unspent().filter(|n| n.note.asset == asset && n.note.value != 0 && n.leaf < size).collect();
        v.sort_by(|a, b| a.note.value.cmp(&b.note.value).then(a.leaf.cmp(&b.leaf)));
        v
    }

    /// The smallest single note of `asset` holding at least `need`, else the two largest.
    fn pick(&self, asset: u32, need: u128, size: u64) -> Res<Vec<&Owned>> {
        let c = self.notes_of(asset, size);
        let ins: Vec<&Owned> = match c.iter().find(|n| n.note.value >= need) {
            Some(one) => vec![*one],
            None => c.iter().rev().take(2).copied().collect(),
        };
        let have: u128 = ins.iter().map(|n| n.note.value).sum();
        if have < need {
            return Err(format!("asset {asset}: {need} needed, the two largest notes hold {have} (merge notes first)"));
        }
        Ok(ins)
    }

    /// The smallest single note of `asset` holding at least `need` (one slot takes one note
    /// when the other slot holds the fee note).
    fn pick_one(&self, asset: u32, need: u128, size: u64, what: &str) -> Res<&Owned> {
        self.notes_of(asset, size).into_iter().find(|n| n.note.value >= need).ok_or_else(|| format!("asset {asset}: no single note of {need} or more for the {what} (merge notes first)"))
    }

    /// Which notes a request spends and what it makes. Privacy (DECISIONS 2026-12-05, "The p00l
    /// wallet stops naming a transfer's asset"): a relayed transact pays its fee in the one
    /// shared fee asset from slot 1, so the only asset its calldata names is the fee asset (and
    /// a withdrawal's own asset, which leaves the pool in public). Three shapes:
    /// - no fee (the wallet sends itself): one slot, two notes of the asset, nothing named for a
    ///   transfer;
    /// - the fee asset itself: everything in slot 1, two notes of it;
    /// - another asset: its note in slot 0, a fee-asset note in slot 1. A withdrawal and a
    ///   transfer of a whole note fit in two outputs (the fee note's change comes back); a
    ///   transfer that leaves change in the asset spends a whole small fee note as the fee
    ///   (at most `max_fee`), or fails with [`NO_FEE_NOTE`] so the caller makes one first (a
    ///   transfer of the fee asset to itself).
    fn plan(&self, r: &Request, size: u64) -> Res<Plan<'_>> {
        let me = self.address();
        let withdrawal = r.to.is_none();
        let to = r.to.unwrap_or(me);
        let need = r.amount.checked_add(r.fee).filter(|n| *n >> 96 == 0).ok_or("amount + fee: below 2^96")?;
        fn pair(slot: bool, ins: Vec<&Owned>) -> [(Option<&Owned>, bool); 2] {
            [(Some(ins[0]), slot), (ins.get(1).copied(), slot)]
        }
        if r.fee == 0 || r.fee_asset == r.asset {
            // One slot: slot 0 when nobody is paid, slot 1 (the fee slot) for the fee asset.
            let s = r.fee != 0;
            let ins = self.pick(r.asset, need, size)?;
            let change = ins.iter().map(|n| n.note.value).sum::<u128>() - need;
            let outs = if withdrawal { [Out { to: me, value: change, slot: s }, Out { to: me, value: 0, slot: s }] } else { [Out { to, value: r.amount, slot: s }, Out { to: me, value: change, slot: s }] };
            let wd = if withdrawal { r.amount } else { 0 };
            return Ok(Plan {
                slot_asset: if s { [r.asset, r.asset] } else { [r.asset, 0] },
                ins: pair(s, ins),
                outs,
                withdraw: if s { [0, wd] } else { [wd, 0] },
                fee: r.fee,
                fee_slot: s as u8,
                change,
                fee_change: 0,
            });
        }
        let f = r.fee_asset;
        if f == 0 {
            return Err("feeAsset: a relayed transfer pays its fee in the shared fee asset (the relayer's POOLRELAY_FEE_ASSET)".into());
        }
        let slot_asset = [r.asset, f];
        if withdrawal {
            let x = self.pick_one(r.asset, r.amount, size, "withdrawal")?;
            let fnote = self.pick_one(f, r.fee, size, "fee")?;
            let (change, fee_change) = (x.note.value - r.amount, fnote.note.value - r.fee);
            return Ok(Plan {
                slot_asset,
                ins: [(Some(x), false), (Some(fnote), true)],
                outs: [Out { to: me, value: change, slot: false }, Out { to: me, value: fee_change, slot: true }],
                withdraw: [r.amount, 0],
                fee: r.fee,
                fee_slot: 1,
                change,
                fee_change,
            });
        }
        let xs = self.notes_of(r.asset, size);
        let fs = self.notes_of(f, size);
        // A whole note of the amount: the fee note's change comes back in slot 1.
        if let (Some(x), Some(fnote)) = (xs.iter().find(|n| n.note.value == r.amount), fs.iter().find(|n| n.note.value >= r.fee)) {
            let fee_change = fnote.note.value - r.fee;
            return Ok(Plan {
                slot_asset,
                ins: [(Some(*x), false), (Some(*fnote), true)],
                outs: [Out { to, value: r.amount, slot: false }, Out { to: me, value: fee_change, slot: true }],
                withdraw: [0, 0],
                fee: r.fee,
                fee_slot: 1,
                change: 0,
                fee_change,
            });
        }
        // Change in the asset: a small fee note is spent whole as the fee.
        let cap = r.max_fee.max(r.fee);
        let Some(fnote) = fs.iter().find(|n| n.note.value >= r.fee && n.note.value <= cap) else {
            return Err(format!("{NO_FEE_NOTE}: a transfer of asset {} with change pays its relayer fee with a whole fee note of asset {f} between {} and {cap}: make one first (send yourself that much of asset {f})", r.asset, r.fee));
        };
        let x = self.pick_one(r.asset, r.amount, size, "transfer")?;
        let change = x.note.value - r.amount;
        Ok(Plan {
            slot_asset,
            ins: [(Some(x), false), (Some(*fnote), true)],
            outs: [Out { to, value: r.amount, slot: false }, Out { to: me, value: change, slot: false }],
            withdraw: [0, 0],
            fee: fnote.note.value,
            fee_slot: 1,
            change,
            fee_change: 0,
        })
    }

    /// Builds and proves a transfer (`to` set) or a withdrawal (`to` None, `recipient` set) of
    /// `amount` of `asset`, with `fee` to the executor in the shared fee asset ([`Self::plan`]),
    /// against the latest root. The change goes back to this wallet. The proof is verified here
    /// before it is returned. Returns the `transact(TxArgs, ExtData)` arguments and their
    /// calldata as JSON. The calldata's `slotAssets[i]` is 0 for every slot with no outflow: the
    /// pool refuses a named asset there (`AssetNamed`, audit v0.12 R-B-I1), and the proof binds
    /// the real asset privately.
    pub fn transact(&self, r: &Request) -> Res<Value> {
        if r.asset == 0 {
            return Err("asset: 1 to 4".into());
        }
        if r.amount == 0 {
            return Err("amount: above 0".into());
        }
        if r.to.is_none() && r.recipient == [0u8; 20] {
            return Err("a withdrawal needs a recipient".into());
        }
        let (tree, root) = self.tree()?;
        let plan = self.plan(r, root.size)?;
        self.prove_spend(SpendIn {
            plan,
            tree: &tree,
            root: root.root,
            root_index: abi::w_u((root.seq % ROOT_HISTORY) as u128),
            recipient: if r.to.is_some() { [0u8; 20] } else { r.recipient },
            executor: r.executor,
            valid_after: r.valid_after,
            deadline: r.deadline,
            entropy: &r.entropy,
            exit: None,
            split: r.split,
        })
    }

    /// Proves a planned spend against `tree` (whose root is `root`, named by `root_index`):
    /// encrypts the outputs, builds `ExtData` and its hash (an exit's with its tuple, and the
    /// destination note's ciphertext as `ciphertext1`), proves, verifies here, and returns the
    /// arguments and the calls as JSON.
    fn prove_spend(&self, s: SpendIn<'_>) -> Res<Value> {
        let SpendIn { plan, tree, root, root_index, recipient, executor, valid_after, deadline, entropy, exit, split } = s;
        let rs = [&entropy[..32], &entropy[32..64]];
        let mut enc_out = vec![];
        for (j, o) in plan.outs.iter().enumerate() {
            let rs: [u8; 32] = rs[j].try_into().unwrap();
            enc_out.push(encrypt(&o.to, plan.slot_asset[o.slot as usize], o.value, &rs).map_err(|e| format!("encrypt: {e:?}"))?);
        }
        // A zero-value dummy input with random blinding and rho: its nullifier is fresh and its
        // path is not checked (the AIR skips the path of a zero-value input).
        let mut d = [0u8; 64];
        d[..32].copy_from_slice(&entropy[64..96]);
        let db = lanes(&dummy_expand(&d, 1));
        let dr = lanes(&dummy_expand(&d, 2));
        d.fill(0);
        let input = |(n, slot): (Option<&Owned>, bool)| match n {
            Some(n) => InputWitness { sk: self.sk.sk, value: n.note.value, blinding: n.note.blinding, rho: n.note.rho, slot, path: tree.path(n.leaf as usize, DEPTH) },
            None => InputWitness { sk: self.sk.sk, value: 0, blinding: db, rho: dr, slot, path: Path::dummy(DEPTH) },
        };
        let out = |j: usize| OutputWitness { p: h(&plan.outs[j].to.pk, &enc_out[j].blinding, TAG_P), value: plan.outs[j].value, slot: plan.outs[j].slot };
        let w = TransactWitness { slot_asset: plan.slot_asset, ins: [input(plan.ins[0]), input(plan.ins[1])], outs: [out(0), out(1)] };
        // An exit's output 1 is a zero-value note to this wallet that nobody needs to find: its
        // ciphertext slot carries the destination note's (`PrivatePoolV2X.transactPart2Exit`).
        let ct1 = match &exit {
            Some((_, ct)) => ct.clone(),
            None => enc_out[1].ciphertext.clone(),
        };
        let ext = ExtData {
            recipient,
            executor,
            withdraw: plan.withdraw,
            fee: plan.fee,
            fee_slot: plan.fee_slot,
            gas_drop: 0,
            valid_after,
            deadline,
            ciphertext: [enc_out[0].ciphertext.clone(), ct1],
        };
        let ext_hash = match &exit {
            Some((x, _)) => mc::exit_hash(&ext, self.chain_id, &self.pool, x),
            None => ext.hash(self.chain_id, &self.pool),
        };
        let public = transact_public(&w, root, [ext.outflow(0), ext.outflow(1)], ext_hash);
        let proof = prove_transact(DEPTH, &w, &public);
        // A self-check of the proof just made (the shape checks of audit-fable F-PROTO-01 make
        // `verify_transact` sound on foreign proofs too; the contract judges the calldata below).
        verify_transact(DEPTH, &public, &proof).map_err(|e| format!("the proof does not verify here: {e:?}"))?;
        let cd = to_calldata(&PoolAir::new(Kind::Transact, DEPTH), &public.to_vec(), &proof).map_err(|e| format!("calldata: {e:?}"))?;
        // The assets the calldata names: the public ones only (0 for a slot with no outflow).
        let named = public.pa;
        let call = TransactCall {
            proof: &cd,
            root: pack(&public.root),
            root_index,
            nullifiers: [pack(&public.nf[0]), pack(&public.nf[1])],
            commitments: [pack(&public.cm[0]), pack(&public.cm[1])],
            slot_assets: named,
            recipient: ext.recipient,
            executor: ext.executor,
            withdraw: ext.withdraw,
            fee: ext.fee,
            fee_slot: ext.fee_slot,
            gas_drop: 0,
            valid_after: ext.valid_after,
            deadline: ext.deadline,
            ciphertext: [&ext.ciphertext[0], &ext.ciphertext[1]],
        };
        // A multichain p00l has no one-transaction `transact`: an exit is split only.
        let calldata = if exit.is_some() { Value::Null } else { json!(hex(&call.encode())) };
        // The P2 split pool: the proof cut at the median of its query indices, and the two calls.
        let split = if split || exit.is_some() {
            let parts = split_calldata(&PoolAir::new(Kind::Transact, DEPTH), &public.to_vec(), &cd).map_err(|e| format!("split: {e:?}"))?;
            let (c1, c2) = match &exit {
                Some((x, _)) => (call.encode_part1_exit(&parts.part1, x), call.encode_part2_exit(&parts.part2, x, &[])),
                None => (call.encode_part1(&parts.part1), call.encode_part2(&parts.part2, &[])),
            };
            json!({
                "calldata1": hex(&c1),
                "calldata2": hex(&c2),
                "part1": hex(&parts.part1),
                "part2": hex(&parts.part2),
                "part1Bytes": parts.part1.len(),
                "part2Bytes": parts.part2.len(),
                "queries": parts.unique,
                "lower": parts.lower,
            })
        } else {
            Value::Null
        };
        let mut v = json!({
            "split": split,
            "args": {
                "proofBytes": cd.len(),
                "root": d_hex(&public.root),
                // Decimal as before; a foreign index (top bit set) as 0x hex (BigInt reads both).
                "rootIndex": if root_index[..16].iter().all(|b| *b == 0) { u128::from_be_bytes(root_index[16..].try_into().unwrap()).to_string() } else { hex(&root_index) },
                "nullifiers": [d_hex(&public.nf[0]), d_hex(&public.nf[1])],
                "commitments": [d_hex(&public.cm[0]), d_hex(&public.cm[1])],
                "slotAssets": named,
            },
            "ext": {
                "recipient": hex(&ext.recipient),
                "executor": hex(&ext.executor),
                "withdraw0": ext.withdraw[0].to_string(),
                "withdraw1": ext.withdraw[1].to_string(),
                "fee": ext.fee.to_string(),
                "feeSlot": ext.fee_slot,
                "gasDrop": "0",
                "validAfter": ext.valid_after.to_string(),
                "deadline": ext.deadline.to_string(),
                "ciphertext0": hex(&ext.ciphertext[0]),
                "ciphertext1": hex(&ext.ciphertext[1]),
            },
            "calldata": calldata,
            "proofSha": hex(&p00r_pool_stark::note::keccak(&cd)),
            "spends": plan.ins.iter().filter_map(|(n, _)| n.map(|n| n.leaf)).collect::<Vec<_>>(),
            "change": plan.change.to_string(),
            "fee": plan.fee.to_string(),
            "feeAsset": if plan.fee == 0 { 0 } else { plan.slot_asset[plan.fee_slot as usize] },
            "feeChange": plan.fee_change.to_string(),
            "extHash": d_hex(&public.ext),
            "publicValues": public.to_vec().iter().map(|x| x.as_canonical_u32()).collect::<Vec<u32>>(),
        });
        if let Some((x, _)) = &exit {
            v["exit"] = json!({"destChainId": x.dest_chain_id, "destPool": hex(&x.dest_pool), "pB": hex(&x.p_b), "carryFee": x.carry_fee.to_string()});
        }
        Ok(v)
    }
}

/// What [`Session::prove_spend`] takes.
struct SpendIn<'a> {
    plan: Plan<'a>,
    tree: &'a LeanImt,
    root: Digest,
    root_index: [u8; 32],
    recipient: [u8; 20],
    executor: [u8; 20],
    valid_after: u64,
    deadline: u64,
    entropy: &'a [u8; 96],
    /// An exit: its tuple and the destination note's ciphertext.
    exit: Option<(abi::ExitWords, Vec<u8>)>,
    split: bool,
}

/// 64 bytes of BLAKE2b-512 under the pool's expand personalisation with a tag (the dummy input).
fn dummy_expand(seed: &[u8; 64], t: u8) -> [u8; 64] {
    let mut out = [0u8; 64];
    out.copy_from_slice(p00r_hybrid_kem::blake2b(b"p00rPool_Dummy_1", 64, &[seed, &[t]]).as_bytes());
    out
}

// ------------------------------------------------------------------ JSON in

/// Logs as `eth_getLogs` returns them: `[{blockNumber, topics, data}, …]`.
pub fn logs_from_json(v: &Value) -> Res<Vec<RawLog>> {
    let arr = v.as_array().ok_or("logs: an array")?;
    arr.iter()
        .map(|l| {
            let block = u64_in(&l["blockNumber"], "blockNumber")?;
            let topics = l["topics"].as_array().ok_or("topics: an array")?.iter().map(|t| fixed::<32>(t.as_str().unwrap_or(""), "topic")).collect::<Res<Vec<_>>>()?;
            let data = unhex(l["data"].as_str().ok_or("data: hex")?, "data")?;
            Ok(RawLog { block, topics, data })
        })
        .collect()
}

/// A request: `{asset, amount, to?: "p00rpool1…", recipient?: "0x…", executor, fee, feeAsset,
/// maxFee?, validAfter, deadline}` plus 96 bytes of the caller's entropy (`feeAsset` is required
/// when `fee` is above 0: see [`Session::transact`]).
pub fn request_from_json(v: &Value, entropy: &[u8]) -> Res<Request> {
    let asset = u32::try_from(u64_in(&v["asset"], "asset")?).map_err(|_| "asset: below 2^32")?;
    let to = match v.get("to").and_then(Value::as_str) {
        Some(s) if !s.is_empty() => Some(pool_address(s).map_err(|e| format!("to: {e}"))?),
        _ => None,
    };
    let recipient = match v.get("recipient") {
        Some(Value::String(_)) => addr_in(&v["recipient"], "recipient")?,
        _ => [0u8; 20],
    };
    Ok(Request {
        asset,
        amount: u128_in(&v["amount"], "amount")?,
        to,
        recipient,
        executor: addr_in(&v["executor"], "executor")?,
        fee: if v.get("fee").is_some() { u128_in(&v["fee"], "fee")? } else { 0 },
        fee_asset: if v.get("feeAsset").is_some() { u32::try_from(u64_in(&v["feeAsset"], "feeAsset")?).map_err(|_| "feeAsset: below 2^32")? } else { 0 },
        max_fee: if v.get("maxFee").is_some() { u128_in(&v["maxFee"], "maxFee")? } else { 0 },
        valid_after: if v.get("validAfter").is_some() { u64_in(&v["validAfter"], "validAfter")? } else { 0 },
        deadline: u64_in(&v["deadline"], "deadline")?,
        entropy: entropy.try_into().map_err(|_| "entropy: 96 bytes")?,
        split: v.get("split").and_then(Value::as_bool).unwrap_or(false),
    })
}

/// A recipient: a version-4 address or a payment link (a short address with its key, checked).
/// A bare short address is refused here: the page fetches its key first (`resolveKeyLog`).
pub fn pool_address(s: &str) -> Res<PoolAddress> {
    short::parse(s).and_then(|p| p.full().copied().ok_or(keys::KeyError::NeedsKey)).map_err(|e| match e {
        keys::KeyError::NeedsKey => "a short p00l address (version 5): its ML-KEM-768 key is fetched from the key registry or comes in a payment link; nothing is sent without it".into(),
        keys::KeyError::WrongKey => "the ML-KEM-768 key does not match the short address's hash (or is not a valid key): refused".into(),
        keys::KeyError::Groth16Address => "an address of the Groth16 pool (version 2 or 5): ask the recipient for its address on the hash-based pool".into(),
        keys::KeyError::OldAddress => "an old p00l address (version 3, before the key-derivation fix): the recipient opens the p00l app again and shares its new address (version 4)".into(),
        _ => "not a pool address (p00rpool1…)".into(),
    })
}

/// What the page shows of a recipient it was given (JSON): its kind (`v4`, `v5` or `link`), the
/// short address, the registry's index `addrHash`, `ekHash`, `pk`, `kpk`, and `full` (the
/// version-4 address) when the key is known.
pub fn parse_address_json(s: &str) -> Res<Value> {
    let p = short::parse(s).map_err(|e| match e {
        keys::KeyError::WrongKey => "the payment link's ML-KEM-768 key does not match its short address's hash (or is not a valid key): refused".to_string(),
        _ => pool_address(s).err().unwrap_or_else(|| "not a p00l address".into()),
    })?;
    let sh = p.short();
    let mut v = json!({
        "kind": match p { short::Parsed::Full(_) => "v4", short::Parsed::Link(_) => "link", short::Parsed::Short(_) => "v5" },
        "short": sh.encode(), "addrHash": hex(&sh.addr_hash()), "ekHash": hex(&sh.ek_hash), "pk": hex(&pack(&sh.pk)), "kpk": hex(&sh.kpk),
    });
    if let Some(a) = p.full() {
        v["full"] = json!(a.encode());
    }
    Ok(v)
}

/// A short address and a key it was given (0x hex): the version-4 address, only if they match.
pub fn resolve_short(s: &str, ek: &str) -> Res<String> {
    let sh = short::ShortAddress::decode(s).map_err(|_| "not a short p00l address (version 5)".to_string())?;
    sh.with_key(&unhex(ek, "ek")?).map(|a| a.encode()).map_err(|_| "the ML-KEM-768 key does not match the short address's hash (or is not a valid key): refused".into())
}

/// A `KeyPublished` log of `P00lKeyRegistry` (its data, 0x hex) for `addrHash`: the short and the
/// version-4 address, only if everything in it matches `addrHash`.
pub fn resolve_key_log_json(addr_hash: &str, data: &str) -> Res<Value> {
    let a = short::resolve_key_log(&fixed::<32>(addr_hash, "addrHash")?, &unhex(data, "data")?)
        .map_err(|_| "the registry's key does not match the address's hash (or is not a valid ML-KEM-768 key): refused".to_string())?;
    Ok(json!({"short": a.short().encode(), "full": a.encode()}))
}

/// What registering in `P00lKeyRegistry` takes (JSON): `pk`, `kpk`, `ekHash`, `ek`, `addrHash`
/// and the short address.
pub fn registry_fields(a: &PoolAddress) -> Value {
    let sh = a.short();
    json!({"pk": hex(&pack(&a.pk)), "kpk": hex(&a.kpk), "ekHash": hex(&sh.ek_hash), "ek": hex(&a.ek), "addrHash": hex(&sh.addr_hash()), "short": sh.encode()})
}

pub fn address_in(s: &str) -> Res<[u8; 20]> {
    fixed::<20>(s, "pool")
}

/// A one-time receiver's template note to `to` (p00rnames, [`enc::template`]): `(P, ciphertext)`,
/// both bound into the receiver's 0x address; the sweep's deposit completes it. Needs no wallet:
/// the resolver makes it from the owner's public address and a per-request rseed, and can never
/// spend it (spending needs the owner's spending key).
pub fn template_note(to: &PoolAddress, rseed: &[u8; 32]) -> Res<(Digest, Vec<u8>)> {
    let e = enc::template(to, rseed).map_err(|e| format!("encrypt: {e:?}"))?;
    Ok((e.p, e.ciphertext))
}

/// The commitment `PrivatePoolV2.deposit` computes, for the page's check of the receipt.
pub fn deposit_commitment(asset: u32, amount: u128, p: &Digest, leaf: u64) -> Digest {
    p00r_pool_stark::scenario::deposit_commitment(asset, amount, p, leaf)
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_short;
#[cfg(test)]
mod tests_template;

/// The label under configuration P2 (ROADMAP-post-quantum-v0.3 §4), when the module is built with
/// `--features p00r-pool-stark/params-p2` (`build.sh` with POOL_PARAMS=p2): its proofs are read
/// only by `PoolStarkVerifierP2`. Kept at the end of the file, and the feature not declared here,
/// so the default build's `.wasm` stays byte for byte what it was (panic locations and the crate's
/// metadata hash unchanged).
pub const P2_LABEL: &str = "hash-based STARK, configuration P2 (p00r-stark: BabyBear^5, Keccak-256, blowup 16, 46 queries, 20 grinding bits; 62 bits proven under unique decoding, an estimated 101.5 under the Johnson-bound analysis, conditional on a cryptographer's check; classical), no trusted setup, blinded, zero-knowledge masking";
