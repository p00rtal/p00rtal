// SPDX-License-Identifier: MIT OR Apache-2.0
//! `PrivatePoolV2`'s events, decoded from raw logs, and its `transact` calldata, encoded. The
//! event signatures are v0.1's (the same field order); digests are packed uint256s whose lanes
//! must be canonical.

use crate::keys::unpack;
use p00r_pool_stark::note::keccak;
use p00r_pool_stark::poseidon2::Digest;

pub const SIG_DEPOSITED: &str = "Deposited(uint256,uint256,uint256,uint256,uint256,bytes)";
pub const SIG_TRANSACTED: &str = "Transacted(uint256,uint256,uint256,uint256,uint256,uint256,bytes,bytes)";
pub const SIG_TRANSACT: &str =
    "transact((bytes,uint256,uint256,uint256[2],uint256[2],uint32[2]),(address,address,uint96,uint96,uint96,uint8,uint96,uint64,uint64,bytes,bytes))";

pub fn topic(sig: &str) -> [u8; 32] {
    keccak(sig.as_bytes())
}

#[derive(Clone, Debug)]
pub struct RawLog {
    pub block: u64,
    pub topics: Vec<[u8; 32]>,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum PoolEvent {
    Deposited { asset: u32, amount: u128, cm: Digest, leaf: u64, seq: u64, ciphertext: Vec<u8> },
    Transacted { nf: [Digest; 2], cm: [Digest; 2], first_leaf: u64, seq: u64, ciphertext: [Vec<u8>; 2] },
}

pub(crate) fn word(d: &[u8], i: usize) -> Option<[u8; 32]> {
    d.get(32 * i..32 * (i + 1))?.try_into().ok()
}

pub(crate) fn uint(w: &[u8; 32]) -> Option<u64> {
    if w[..24].iter().any(|b| *b != 0) {
        return None;
    }
    Some(u64::from_be_bytes(w[24..].try_into().unwrap()))
}

pub(crate) fn uint128(w: &[u8; 32]) -> Option<u128> {
    if w[..16].iter().any(|b| *b != 0) {
        return None;
    }
    Some(u128::from_be_bytes(w[16..].try_into().unwrap()))
}

pub(crate) fn dig(d: &[u8], i: usize) -> Option<Digest> {
    unpack(&word(d, i)?)
}

pub(crate) fn bytes_at(d: &[u8], i: usize) -> Option<Vec<u8>> {
    let off = uint(&word(d, i)?)? as usize;
    let len = uint(d.get(off..off + 32)?.try_into().ok()?)? as usize;
    Some(d.get(off + 32..off + 32 + len)?.to_vec())
}

/// A pool event, or `None` for another log (or a malformed one).
pub fn decode(log: &RawLog) -> Option<PoolEvent> {
    let t0 = *log.topics.first()?;
    let d = &log.data;
    if t0 == topic(SIG_DEPOSITED) {
        return Some(PoolEvent::Deposited {
            asset: u32::try_from(uint(log.topics.get(1)?)?).ok()?,
            amount: uint128(&word(d, 0)?)?,
            cm: dig(d, 1)?,
            leaf: uint(&word(d, 2)?)?,
            seq: uint(&word(d, 3)?)?,
            ciphertext: bytes_at(d, 4)?,
        });
    }
    if t0 == topic(SIG_TRANSACTED) {
        return Some(PoolEvent::Transacted {
            nf: [dig(d, 0)?, dig(d, 1)?],
            cm: [dig(d, 2)?, dig(d, 3)?],
            first_leaf: uint(&word(d, 4)?)?,
            seq: uint(&word(d, 5)?)?,
            ciphertext: [bytes_at(d, 6)?, bytes_at(d, 7)?],
        });
    }
    None
}

pub fn w_u(x: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[16..].copy_from_slice(&x.to_be_bytes());
    w
}

pub fn w_addr(a: &[u8; 20]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}

/// `len ‖ data` padded to 32 bytes.
pub fn tail(b: &[u8]) -> Vec<u8> {
    let mut out = w_u(b.len() as u128).to_vec();
    out.extend_from_slice(b);
    out.resize(32 + b.len().div_ceil(32) * 32, 0);
    out
}

/// `transact`'s arguments, as the pool takes them.
pub struct TransactCall<'a> {
    pub proof: &'a [u8],
    pub root: [u8; 32],
    /// The ring index as a uint256 word (a multichain claim's names the foreign ring: its top
    /// bit set, `PrivatePoolV2X.FOREIGN_FLAG | route << 128 | slot`).
    pub root_index: [u8; 32],
    pub nullifiers: [[u8; 32]; 2],
    pub commitments: [[u8; 32]; 2],
    pub slot_assets: [u32; 2],
    pub recipient: [u8; 20],
    pub executor: [u8; 20],
    pub withdraw: [u128; 2],
    pub fee: u128,
    pub fee_slot: u8,
    pub gas_drop: u128,
    pub valid_after: u64,
    pub deadline: u64,
    pub ciphertext: [&'a [u8]; 2],
}

pub const SIG_TRANSACT_PART1: &str =
    "transactPart1((bytes,uint256,uint256,uint256[2],uint256[2],uint32[2]),(address,address,uint96,uint96,uint96,uint8,uint96,uint64,uint64,bytes32,bytes32))";
pub const SIG_TRANSACT_PART2: &str = "transactPart2((bytes,uint256,uint256,uint256[2],uint256[2],uint32[2]),(address,address,uint96,uint96,uint96,uint8,uint96,uint64,uint64,bytes,bytes),bytes)";

impl TransactCall<'_> {
    /// `TxArgs` with `proof` as its bytes: bytes (offset), root, rootIndex, nullifiers[2],
    /// commitments[2], slotAssets[2], then the proof's tail.
    fn tx_args(&self, proof: &[u8]) -> Vec<u8> {
        let mut t: Vec<u8> = Vec::with_capacity(9 * 32 + 32 + proof.len() + 32);
        t.extend(w_u(9 * 32));
        t.extend(self.root);
        t.extend(self.root_index);
        for x in self.nullifiers.iter().chain(&self.commitments) {
            t.extend(x);
        }
        for a in self.slot_assets {
            t.extend(w_u(a as u128));
        }
        t.extend(tail(proof));
        t
    }

    /// The nine static words `ExtData` and the split pool's `ExtHead` share.
    fn ext_static(&self) -> Vec<u8> {
        let mut e = vec![];
        for w in [
            w_addr(&self.recipient),
            w_addr(&self.executor),
            w_u(self.withdraw[0]),
            w_u(self.withdraw[1]),
            w_u(self.fee),
            w_u(self.fee_slot as u128),
            w_u(self.gas_drop),
            w_u(self.valid_after as u128),
            w_u(self.deadline as u128),
        ] {
            e.extend(w);
        }
        e
    }

    /// `ExtData`: 9 static words, then the two ciphertexts' offsets and tails.
    fn ext_data(&self) -> Vec<u8> {
        let mut e = self.ext_static();
        let c0 = tail(self.ciphertext[0]);
        let c1 = tail(self.ciphertext[1]);
        e.extend(w_u(11 * 32));
        e.extend(w_u((11 * 32 + c0.len()) as u128));
        e.extend(c0);
        e.extend(c1);
        e
    }

    /// The calldata: selector, then the two dynamic tuples (Solidity's ABI encoding).
    pub fn encode(&self) -> Vec<u8> {
        let t = self.tx_args(self.proof);
        let mut out = topic(SIG_TRANSACT)[..4].to_vec();
        out.extend(w_u(64));
        out.extend(w_u((64 + t.len()) as u128));
        out.extend(t);
        out.extend(self.ext_data());
        out
    }

    /// `PrivatePoolV2Split.transactPart1(t, h)` with `t.proof = part1`; `h` is the `ExtData` with
    /// its ciphertexts as their keccak256 (a static tuple: it sits in the head).
    pub fn encode_part1(&self, part1: &[u8]) -> Vec<u8> {
        let mut out = topic(SIG_TRANSACT_PART1)[..4].to_vec();
        out.extend(w_u(12 * 32));
        out.extend(self.ext_static());
        out.extend(keccak(self.ciphertext[0]));
        out.extend(keccak(self.ciphertext[1]));
        out.extend(self.tx_args(part1));
        out
    }

    /// `PrivatePoolV2Split.transactPart2(t, e, state)` with `t.proof = part2`. `state` is what
    /// part 1 stores the hash of (the pool's `part1State`): the wallet leaves it empty, and the
    /// relayer, which reads it from the chain, fills it in.
    pub fn encode_part2(&self, part2: &[u8], state: &[u8]) -> Vec<u8> {
        let t = self.tx_args(part2);
        let e = self.ext_data();
        let mut out = topic(SIG_TRANSACT_PART2)[..4].to_vec();
        out.extend(w_u(96));
        out.extend(w_u((96 + t.len()) as u128));
        out.extend(w_u((96 + t.len() + e.len()) as u128));
        out.extend(t);
        out.extend(e);
        out.extend(tail(state));
        out
    }

    /// `PrivatePoolV2X.transactPart1Exit(t, h, x)` with `t.proof = part1`: `t`'s offset, then
    /// the static `ExtHead` (11 words) and `Exit` (4 words) in the head, then `t`.
    pub fn encode_part1_exit(&self, part1: &[u8], x: &ExitWords) -> Vec<u8> {
        let mut out = topic(SIG_TRANSACT_PART1_EXIT)[..4].to_vec();
        out.extend(w_u(16 * 32));
        out.extend(self.ext_static());
        out.extend(keccak(self.ciphertext[0]));
        out.extend(keccak(self.ciphertext[1]));
        out.extend(x.words());
        out.extend(self.tx_args(part1));
        out
    }

    /// `PrivatePoolV2X.transactPart2Exit(t, e, x, state)` with `t.proof = part2`: the offsets of
    /// `t` and `e`, `Exit` inline (4 words), the offset of `state`, then the three tails.
    pub fn encode_part2_exit(&self, part2: &[u8], x: &ExitWords, state: &[u8]) -> Vec<u8> {
        let t = self.tx_args(part2);
        let e = self.ext_data();
        let head = 7 * 32;
        let mut out = topic(SIG_TRANSACT_PART2_EXIT)[..4].to_vec();
        out.extend(w_u(head as u128));
        out.extend(w_u((head + t.len()) as u128));
        out.extend(x.words());
        out.extend(w_u((head + t.len() + e.len()) as u128));
        out.extend(t);
        out.extend(e);
        out.extend(tail(state));
        out
    }
}

// ------------------------------------------------------------------ multichain p00ls (PrivatePoolV2X)

pub const SIG_TRANSACT_PART1_EXIT: &str = "transactPart1Exit((bytes,uint256,uint256,uint256[2],uint256[2],uint32[2]),(address,address,uint96,uint96,uint96,uint8,uint96,uint64,uint64,bytes32,bytes32),(uint256,address,uint256,uint96))";
pub const SIG_TRANSACT_PART2_EXIT: &str = "transactPart2Exit((bytes,uint256,uint256,uint256[2],uint256[2],uint32[2]),(address,address,uint96,uint96,uint96,uint8,uint96,uint64,uint64,bytes,bytes),(uint256,address,uint256,uint96),bytes)";
/// `P00lOutbox.Exited`: the route note an exit inserted in the route's tree.
pub const SIG_EXITED: &str = "Exited(uint256,uint64,uint256,uint32,uint256,uint256,bytes)";

/// An exit's `Exit` tuple (`PrivatePoolV2X.Exit`): where the value goes and the destination
/// note's recipient part `pB` (a packed digest).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExitWords {
    pub dest_chain_id: u64,
    pub dest_pool: [u8; 20],
    pub p_b: [u8; 32],
    pub carry_fee: u128,
}

impl ExitWords {
    /// The four static words, as `abi.encode` lays the tuple out.
    pub fn words(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(128);
        v.extend(w_u(self.dest_chain_id as u128));
        v.extend(w_addr(&self.dest_pool));
        v.extend(self.p_b);
        v.extend(w_u(self.carry_fee));
        v
    }
}

/// One `Exited` log of a source outbox: a route leaf.
#[derive(Clone, Debug, PartialEq)]
pub struct RouteLeaf {
    pub dest_chain_id: u64,
    pub leaf: u64,
    pub cm: Digest,
    pub asset: u32,
    pub value: u128,
    pub carry_fee: u128,
    pub ciphertext: Vec<u8>,
}

/// An `Exited` log, or `None` for another log (or a malformed one).
pub fn decode_exited(log: &RawLog) -> Option<RouteLeaf> {
    if *log.topics.first()? != topic(SIG_EXITED) {
        return None;
    }
    let d = &log.data;
    Some(RouteLeaf {
        dest_chain_id: uint(log.topics.get(1)?)?,
        leaf: uint(&word(d, 0)?)?,
        cm: dig(d, 1)?,
        asset: u32::try_from(uint(&word(d, 2)?)?).ok()?,
        value: uint128(&word(d, 3)?)?,
        carry_fee: uint128(&word(d, 4)?)?,
        ciphertext: bytes_at(d, 5)?,
    })
}
