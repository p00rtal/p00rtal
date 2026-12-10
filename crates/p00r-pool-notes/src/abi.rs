// SPDX-License-Identifier: MIT OR Apache-2.0
//! The pool's events, decoded from raw logs (`contracts/src/private/PrivatePool.sol` and
//! `PrivatePoolLazyRoot.sol`). A scanner needs only these three events; it never reads calldata,
//! so a transaction sent through a multicall or a relayer contract is found the same way.

use crate::keys::fr_from_bytes;
use crate::scan::PoolEvent;
use ark_bn254::Fr;
use p00r_pool_circuit::note::keccak;

pub const SIG_DEPOSITED: &str = "Deposited(uint256,uint256,uint256,uint256,uint256,bytes)";
pub const SIG_TRANSACTED: &str =
    "Transacted(uint256,uint256,uint256,uint256,uint256,uint256,bytes,bytes)";
pub const SIG_ROOT_FOLDED: &str = "RootFolded(uint256,uint256,uint256)";

pub fn topic(sig: &str) -> [u8; 32] {
    keccak(sig.as_bytes())
}

/// One raw log: block number, topics and data.
#[derive(Clone, Debug)]
pub struct RawLog {
    pub block: u64,
    pub topics: Vec<[u8; 32]>,
    pub data: Vec<u8>,
}

fn word(d: &[u8], i: usize) -> Option<[u8; 32]> {
    d.get(32 * i..32 * (i + 1))?.try_into().ok()
}

fn uint(w: &[u8; 32]) -> Option<u64> {
    if w[..24].iter().any(|b| *b != 0) {
        return None;
    }
    Some(u64::from_be_bytes(w[24..].try_into().unwrap()))
}

fn uint128(w: &[u8; 32]) -> Option<u128> {
    if w[..16].iter().any(|b| *b != 0) {
        return None;
    }
    Some(u128::from_be_bytes(w[16..].try_into().unwrap()))
}

fn fr(w: &[u8; 32]) -> Option<Fr> {
    fr_from_bytes(w)
}

/// The `bytes` value whose head word (an offset into `d`) is word `i`.
fn bytes_at(d: &[u8], i: usize) -> Option<Vec<u8>> {
    let off = uint(&word(d, i)?)? as usize;
    let len = uint(d.get(off..off + 32)?.try_into().ok()?)? as usize;
    Some(d.get(off + 32..off + 32 + len)?.to_vec())
}

/// Decodes a pool log, or `None` for any other log (or a malformed one).
pub fn decode(log: &RawLog) -> Option<PoolEvent> {
    let t0 = *log.topics.first()?;
    let d = &log.data;
    if t0 == topic(SIG_DEPOSITED) {
        let asset = uint(log.topics.get(1)?)? as u32;
        return Some(PoolEvent::Deposited {
            block: log.block,
            asset,
            amount: uint128(&word(d, 0)?)?,
            cm: fr(&word(d, 1)?)?,
            leaf: uint(&word(d, 2)?)?,
            ciphertext: bytes_at(d, 4)?,
        });
    }
    if t0 == topic(SIG_TRANSACTED) {
        return Some(PoolEvent::Transacted {
            block: log.block,
            nf: [fr(&word(d, 0)?)?, fr(&word(d, 1)?)?],
            cm: [fr(&word(d, 2)?)?, fr(&word(d, 3)?)?],
            first_leaf: uint(&word(d, 4)?)?,
            ciphertext: [bytes_at(d, 6)?, bytes_at(d, 7)?],
        });
    }
    if t0 == topic(SIG_ROOT_FOLDED) {
        return Some(PoolEvent::RootFolded {
            block: log.block,
            root: fr(&word(d, 0)?)?,
            size: uint(&word(d, 1)?)?,
        });
    }
    None
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn w_u128(x: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[16..].copy_from_slice(&x.to_be_bytes());
    w
}

fn tail(b: &[u8]) -> Vec<u8> {
    let mut out = w_u128(b.len() as u128).to_vec();
    out.extend_from_slice(b);
    out.resize(32 + b.len().div_ceil(32) * 32, 0);
    out
}

/// The raw log the pool emits for an event (the inverse of [`decode`]), for tests and benches.
/// `rootSeq` is not read by scanners and is written as 0.
pub fn encode(ev: &PoolEvent) -> RawLog {
    use crate::keys::fr_bytes;
    let (block, topics, data) = match ev {
        PoolEvent::Deposited {
            block,
            asset,
            amount,
            cm,
            leaf,
            ciphertext,
        } => {
            let mut d = Vec::new();
            for w in [
                w_u128(*amount),
                fr_bytes(cm),
                w_u128(*leaf as u128),
                w_u128(0),
                w_u128(5 * 32),
            ] {
                d.extend_from_slice(&w);
            }
            d.extend(tail(ciphertext));
            (
                *block,
                vec![topic(SIG_DEPOSITED), w_u128(*asset as u128)],
                d,
            )
        }
        PoolEvent::Transacted {
            block,
            nf,
            cm,
            first_leaf,
            ciphertext,
        } => {
            let t0 = tail(&ciphertext[0]);
            let mut d = Vec::new();
            for w in [
                fr_bytes(&nf[0]),
                fr_bytes(&nf[1]),
                fr_bytes(&cm[0]),
                fr_bytes(&cm[1]),
                w_u128(*first_leaf as u128),
                w_u128(0),
                w_u128(8 * 32),
                w_u128(8 * 32 + t0.len() as u128),
            ] {
                d.extend_from_slice(&w);
            }
            d.extend(t0);
            d.extend(tail(&ciphertext[1]));
            (*block, vec![topic(SIG_TRANSACTED)], d)
        }
        PoolEvent::RootFolded { block, root, size } => {
            let mut d = fr_bytes(root).to_vec();
            d.extend_from_slice(&w_u128(*size as u128));
            (*block, vec![topic(SIG_ROOT_FOLDED), w_u128(0)], d)
        }
    };
    RawLog {
        block,
        topics,
        data,
    }
}

/// Parses the line format `bench/fetch_logs.py` writes: `<block> <data hex> <topic0> [<topic1> ...]`.
pub fn parse_line(line: &str) -> Option<RawLog> {
    let mut it = line.split_whitespace();
    let block = it.next()?.parse().ok()?;
    let data = unhex(it.next()?)?;
    let topics = it
        .map(|t| unhex(t).and_then(|b| b.try_into().ok()))
        .collect::<Option<Vec<[u8; 32]>>>()?;
    Some(RawLog {
        block,
        topics,
        data,
    })
}
