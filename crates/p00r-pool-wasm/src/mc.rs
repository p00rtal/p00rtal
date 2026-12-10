// SPDX-License-Identifier: MIT OR Apache-2.0
//! The multichain p00ls' spends (`PrivatePoolV2X`, an internal record;
//! **stage: private testnet, local testing; unaudited; test assets with no value**): an exit to
//! another chain's p00l and the claim of the route note it made there, proven with the same AIR
//! and prover as a transfer (no AIR change: the proof binds `extHash` as 8 lanes whatever its
//! preimage).
//!
//! | Spend | Where | What this module adds to a withdrawal |
//! |---|---|---|
//! | exit | the source p00l | `ExtData`'s recipient is the source outbox, `withdraw0 = v + carryFee`; `extHash`'s preimage gains `(EXIT_TAG, destChainId, destPool, pB, carryFee)` ([`exit_hash`]); `ciphertext1` is the destination note's ciphertext (`pB` its recipient part, made here) |
//! | claim | the destination p00l | the spent note is the route note `cm_x = h(av(dstAssetId, v), h(pB, rho_x, R), CM)` with `rho_x = [leafIndex, routeTag, 0, …]` ([`route_rho`], [`route_tag`]), found by trial-decrypting the source outbox's `Exited` logs ([`Session::scan_route`]); its path is in the route's tree; `rootIndex` names the foreign ring |
//!
//! The preimage and the public values are the SDK's (`p00r_sdk::mc::exit_hash`,
//! `public_values`): the shared vectors (`crates/p00r-sdk/tests/vectors/mc-v1.json`) check both
//! here, and the CLI's tests check a real proof's against the SDK's.

use crate::abi::{decode_exited, w_addr, w_u, ExitWords, RawLog};
use crate::enc::{encrypt, try_decrypt_deposit};
use crate::keys::{pack, PoolAddress};
use crate::{d_hex, hex, Out, Owned, Plan, Request, Res, Session, SpendIn};
use p00r_pool_stark::note::{bytes_to_digest, keccak, ExtData, LeanImt};
use p00r_pool_stark::poseidon2::{zero_digest, Digest, F};
use p00r_pool_stark::prover::TransactPublic;
use p3_field::{AbstractField, PrimeField32};
use serde_json::{json, Value};

/// BabyBear's modulus.
pub const P: u32 = 2_013_265_921;
/// `PrivatePoolV2X.EXIT_TAG`'s preimage.
pub const EXIT_TAG: &[u8] = b"p00rtal-p00l-exit-v1";
/// `PrivatePoolV2X.FOREIGN_FLAG`: the top bit of a claim's `rootIndex`.
pub fn foreign_root_index(route: u8, slot: u64) -> [u8; 32] {
    let mut w = w_u(slot as u128);
    w[0] |= 0x80;
    // route << 128: byte 15 holds bits [128, 136).
    w[15] = route;
    w
}

/// `PrivatePoolV2X._preimage`: the 13 words of an `extHash` (`p00r_pool_stark::note::ExtData::hash`'s).
pub fn ext_words(e: &ExtData, chain_id: u64, pool: &[u8; 20]) -> Vec<u8> {
    let mut b = Vec::with_capacity(13 * 32);
    for w in [
        w_u(chain_id as u128),
        w_addr(pool),
        w_addr(&e.recipient),
        w_addr(&e.executor),
        w_u(e.withdraw[0]),
        w_u(e.withdraw[1]),
        w_u(e.fee),
        w_u(e.fee_slot as u128),
        w_u(e.gas_drop),
        w_u(e.valid_after as u128),
        w_u(e.deadline as u128),
        keccak(&e.ciphertext[0]),
        keccak(&e.ciphertext[1]),
    ] {
        b.extend_from_slice(&w);
    }
    b
}

/// `PrivatePoolV2X.exitHash`: the 13 words, then `(EXIT_TAG, destChainId, destPool, pB, carryFee)`.
pub fn exit_hash(e: &ExtData, chain_id: u64, pool: &[u8; 20], x: &ExitWords) -> Digest {
    let mut b = ext_words(e, chain_id, pool);
    b.extend_from_slice(&keccak(EXIT_TAG));
    b.extend(x.words());
    bytes_to_digest(&keccak(&b))
}

/// A big-endian 256-bit word mod `m`.
fn word_mod(w: &[u8; 32], m: u64) -> u64 {
    w.iter().fold(0u64, |r, b| ((r << 8) | *b as u64) % m)
}

/// `P00lLib.routeTag`: `1 + keccak(abi.encode("p00rtal-route-v1", srcChainId, srcOutbox,
/// destChainId, destPool)) mod (p − 1)`, lane 1 of a route note's rho.
pub fn route_tag(src_chain: u64, src_outbox: &[u8; 20], dest_chain: u64, dest_pool: &[u8; 20]) -> u32 {
    let s = b"p00rtal-route-v1";
    let mut b = Vec::with_capacity(7 * 32);
    b.extend(w_u(5 * 32));
    b.extend(w_u(src_chain as u128));
    b.extend(w_addr(src_outbox));
    b.extend(w_u(dest_chain as u128));
    b.extend(w_addr(dest_pool));
    b.extend(w_u(s.len() as u128));
    let mut t = [0u8; 32];
    t[..s.len()].copy_from_slice(s);
    b.extend(t);
    (1 + word_mod(&keccak(&b), (P - 1) as u64)) as u32
}

/// `P00lLib.assetId`: `1 + keccak(abi.encode("p00rtal-p00l-asset-v1", chainId, pool, token)) mod (p − 2)`.
pub fn asset_id(chain_id: u64, pool: &[u8; 20], token: &[u8; 20]) -> u32 {
    let s = b"p00rtal-p00l-asset-v1";
    let mut b = Vec::with_capacity(6 * 32);
    b.extend(w_u(4 * 32));
    b.extend(w_u(chain_id as u128));
    b.extend(w_addr(pool));
    b.extend(w_addr(token));
    b.extend(w_u(s.len() as u128));
    let mut t = [0u8; 32];
    t[..s.len()].copy_from_slice(s);
    b.extend(t);
    (1 + word_mod(&keccak(&b), (P - 2) as u64)) as u32
}

/// A route note's rho: `uint256(leafIndex) | routeTag << 32`, lanes `[leafIndex, routeTag, 0, …]`.
pub fn route_rho(leaf: u64, tag: u32) -> Digest {
    let mut d = zero_digest();
    d[0] = F::from_canonical_u32(leaf as u32);
    d[1] = F::from_canonical_u32(tag);
    d
}

/// The route note commitment `P00lOutbox.record` inserts.
pub fn route_commitment(dst_asset: u32, value: u128, p_b: &Digest, leaf: u64, tag: u32) -> Digest {
    p00r_pool_stark::note::commitment(dst_asset, value, p_b, &route_rho(leaf, tag))
}

/// The 58 public values `PrivatePoolV2X.publicValues(t, out0, out1, ext)` builds, as u32s: the
/// slot's asset only where something leaves it (the contract's rule).
pub fn public_values(root: Digest, nf: [Digest; 2], cm: [Digest; 2], slot_assets: [u32; 2], out: [u128; 2], ext: Digest) -> Vec<u32> {
    let pa = [if out[0] != 0 { slot_assets[0] } else { 0 }, if out[1] != 0 { slot_assets[1] } else { 0 }];
    TransactPublic { root, nf, cm, pa, out, ext }.to_vec().iter().map(|x| x.as_canonical_u32()).collect()
}

// ------------------------------------------------------------------ requests

/// An exit of `value` (+ `carry_fee`) of the source p00l's `asset` to `dest_pool` on
/// `dest_chain_id`, where the route note is made in the destination's id `dest_asset` for `to`
/// (this wallet when `None`).
#[derive(Clone, Debug)]
pub struct ExitRequest {
    pub asset: u32,
    pub value: u128,
    pub carry_fee: u128,
    pub outbox: [u8; 20],
    pub dest_chain_id: u64,
    pub dest_pool: [u8; 20],
    pub dest_asset: u32,
    pub to: Option<PoolAddress>,
    pub executor: [u8; 20],
    pub valid_after: u64,
    pub deadline: u64,
    /// 128 bytes: the two outputs' rseeds, the dummy input's randomness, the route note's rseed.
    pub entropy: [u8; 128],
}

/// The claim of this wallet's route note under a carried root.
#[derive(Clone, Debug)]
pub struct ClaimRequest {
    /// Paid out to this address in the same spend; `None`: kept in the p00l (a note to this wallet).
    pub recipient: Option<[u8; 20]>,
    pub executor: [u8; 20],
    pub valid_after: u64,
    pub deadline: u64,
    /// The carried root (`currentForeignRoot`) and the `rootIndex` that names it.
    pub foreign_root: Digest,
    pub root_index: [u8; 32],
    /// Which route note (its leaf index); `None`: the first unspent one under the root.
    pub leaf: Option<u64>,
    /// 96 bytes: the two outputs' rseeds, the dummy input's randomness.
    pub entropy: [u8; 96],
}

/// A route's leaves (every one, from leaf 0) and this wallet's notes among them.
#[derive(Clone, Debug, Default)]
pub struct Route {
    pub tag: u32,
    pub leaves: Vec<Digest>,
    pub notes: Vec<Owned>,
}

impl Session {
    /// The route `src_chain`'s outbox `src_outbox` → this p00l: its `Exited` logs (every one
    /// since the outbox's deploy, in chain order; other routes' are skipped), trial-decrypted
    /// with each leaf's `rho_x`.
    pub fn scan_route(&self, logs: &[RawLog], src_chain: u64, src_outbox: &[u8; 20]) -> Res<Route> {
        let tag = route_tag(src_chain, src_outbox, self.chain_id, &self.pool);
        let mut r = Route { tag, ..Route::default() };
        for log in logs {
            let Some(x) = decode_exited(log) else { continue };
            if x.dest_chain_id != self.chain_id {
                continue;
            }
            if x.leaf != r.leaves.len() as u64 {
                return Err(format!("route leaf {} after {} leaves: scan the source outbox from its deploy block, each log once", x.leaf, r.leaves.len()));
            }
            r.leaves.push(x.cm);
            if let Some(note) = try_decrypt_deposit(&self.scan, &x.cm, &route_rho(x.leaf, tag), &x.ciphertext, None) {
                if note.asset == x.asset && note.value == x.value {
                    let nf = self.sk.nullifier(&x.cm);
                    r.notes.push(Owned { note, leaf: x.leaf, block: log.block, nf });
                }
            }
        }
        Ok(r)
    }

    /// A route's notes as JSON: leaf, asset, value, spent (as far as this wallet's scan of the
    /// destination p00l knows).
    pub fn route_state(&self, r: &Route) -> Value {
        json!({
            "tag": r.tag,
            "leaves": r.leaves.len(),
            "notes": r.notes.iter().map(|n| json!({"leaf": n.leaf, "asset": n.note.asset, "value": n.note.value.to_string(), "spent": self.is_spent(n), "nullifier": d_hex(&n.nf)})).collect::<Vec<_>>(),
        })
    }

    /// An exit, proven and verified here: a withdrawal of `value + carry_fee` to the source
    /// outbox from this wallet's notes (the change comes back), its `extHash` the exit's, and
    /// the destination note's ciphertext as `ciphertext1`. Self-executed (no relayer fee): the
    /// executor sends both parts.
    pub fn exit(&self, r: &ExitRequest) -> Res<Value> {
        if r.asset == 0 || r.dest_asset == 0 || r.dest_asset >= P {
            return Err("asset, destAsset: a p00l's asset id".into());
        }
        if r.value == 0 || r.outbox == [0u8; 20] || r.dest_pool == [0u8; 20] {
            return Err("value, outbox, destPool: required".into());
        }
        let need = r.value.checked_add(r.carry_fee).filter(|n| *n >> 96 == 0).ok_or("value + carryFee: below 2^96")?;
        let (tree, root) = self.tree()?;
        let mut e96 = [0u8; 96];
        e96.copy_from_slice(&r.entropy[..96]);
        let req = Request { asset: r.asset, amount: need, to: None, recipient: r.outbox, executor: r.executor, fee: 0, fee_asset: 0, max_fee: 0, valid_after: r.valid_after, deadline: r.deadline, entropy: e96, split: true };
        let plan = self.plan(&req, root.size)?;
        let rseed: [u8; 32] = r.entropy[96..].try_into().unwrap();
        let to = r.to.unwrap_or_else(|| self.address());
        let note = encrypt(&to, r.dest_asset, r.value, &rseed).map_err(|e| format!("encrypt: {e:?}"))?;
        let x = ExitWords { dest_chain_id: r.dest_chain_id, dest_pool: r.dest_pool, p_b: pack(&note.p), carry_fee: r.carry_fee };
        let mut v = self.prove_spend(SpendIn {
            plan,
            tree: &tree,
            root: root.root,
            root_index: w_u((root.seq % crate::ROOT_HISTORY) as u128),
            recipient: r.outbox,
            executor: r.executor,
            valid_after: r.valid_after,
            deadline: r.deadline,
            entropy: &e96,
            exit: Some((x, note.ciphertext)),
            split: true,
        })?;
        e96.fill(0);
        v["routeNote"] = json!({"asset": r.dest_asset, "value": r.value.to_string(), "to": to.encode(), "pB": d_hex(&note.p)});
        Ok(v)
    }

    /// A claim of this wallet's route note under the carried root, proven and verified here:
    /// the note and a zero-value dummy in, its value paid out to `recipient` (or a note to this
    /// wallet when `None`). The route's tree is the prefix of its leaves whose root is the
    /// carried one.
    pub fn claim(&self, route: &Route, r: &ClaimRequest) -> Res<Value> {
        let mut t = LeanImt::default();
        let mut n = None;
        for (i, l) in route.leaves.iter().enumerate() {
            t.insert(*l);
            if t.root() == r.foreign_root {
                n = Some(i as u64 + 1);
                break;
            }
        }
        let n = n.ok_or("the carried root is not a root of the route's leaves: scan the source outbox from its deploy block, or wait for the newer root")?;
        let note = route
            .notes
            .iter()
            .find(|o| o.leaf < n && o.note.value != 0 && !self.is_spent(o) && r.leaf.is_none_or(|l| l == o.leaf))
            .ok_or("no unspent route note of this wallet under the carried root")?;
        let me = self.address();
        let (a, v) = (note.note.asset, note.note.value);
        let wd = r.recipient.is_some();
        let plan = Plan {
            slot_asset: [a, 0],
            ins: [(Some(note), false), (None, false)],
            outs: [Out { to: me, value: if wd { 0 } else { v }, slot: false }, Out { to: me, value: 0, slot: false }],
            withdraw: [if wd { v } else { 0 }, 0],
            fee: 0,
            fee_slot: 0,
            change: if wd { 0 } else { v },
            fee_change: 0,
        };
        let mut out = self.prove_spend(SpendIn {
            plan,
            tree: &t,
            root: r.foreign_root,
            root_index: r.root_index,
            recipient: r.recipient.unwrap_or([0u8; 20]),
            executor: r.executor,
            valid_after: r.valid_after,
            deadline: r.deadline,
            entropy: &r.entropy,
            exit: None,
            split: true,
        })?;
        out["claimed"] = json!({"leaf": note.leaf, "asset": a, "value": v.to_string(), "routeLeaves": n});
        Ok(out)
    }
}

// ------------------------------------------------------------------ JSON in

fn field_u64(v: &Value, k: &str) -> Res<u64> {
    crate::u64_in(&v[k], k)
}

fn field_addr(v: &Value, k: &str) -> Res<[u8; 20]> {
    crate::addr_in(&v[k], k)
}

fn asset_in(v: &Value, k: &str) -> Res<u32> {
    u32::try_from(field_u64(v, k)?).map_err(|_| format!("{k}: below 2^32"))
}

/// `{asset, value, carryFee, outbox, destChainId, destPool, destAsset, to?, executor,
/// validAfter?, deadline}` and 128 bytes of entropy.
pub fn exit_request_from_json(v: &Value, entropy: &[u8]) -> Res<ExitRequest> {
    let to = match v.get("to").and_then(Value::as_str) {
        Some(s) if !s.is_empty() => Some(crate::pool_address(s).map_err(|e| format!("to: {e}"))?),
        _ => None,
    };
    Ok(ExitRequest {
        asset: asset_in(v, "asset")?,
        value: crate::u128_in(&v["value"], "value")?,
        carry_fee: if v.get("carryFee").is_some() { crate::u128_in(&v["carryFee"], "carryFee")? } else { 0 },
        outbox: field_addr(v, "outbox")?,
        dest_chain_id: field_u64(v, "destChainId")?,
        dest_pool: field_addr(v, "destPool")?,
        dest_asset: asset_in(v, "destAsset")?,
        to,
        executor: field_addr(v, "executor")?,
        valid_after: if v.get("validAfter").is_some() { field_u64(v, "validAfter")? } else { 0 },
        deadline: field_u64(v, "deadline")?,
        entropy: entropy.try_into().map_err(|_| "entropy: 128 bytes")?,
    })
}

/// `{recipient?, executor, validAfter?, deadline, foreignRoot, rootIndex, leaf?}` and 96 bytes
/// of entropy. `foreignRoot` and `rootIndex` as `currentForeignRoot` returns them (0x hex words).
pub fn claim_request_from_json(v: &Value, entropy: &[u8]) -> Res<ClaimRequest> {
    let word = |k: &str| -> Res<[u8; 32]> {
        let s = v[k].as_str().ok_or_else(|| format!("{k}: a 0x uint256 word"))?;
        let b = crate::unhex(s, k)?;
        if b.len() > 32 {
            return Err(format!("{k}: at most 32 bytes"));
        }
        let mut w = [0u8; 32];
        w[32 - b.len()..].copy_from_slice(&b);
        Ok(w)
    };
    let recipient = match v.get("recipient") {
        Some(Value::String(s)) if !s.is_empty() => Some(field_addr(v, "recipient")?),
        _ => None,
    };
    Ok(ClaimRequest {
        recipient,
        executor: field_addr(v, "executor")?,
        valid_after: if v.get("validAfter").is_some() { field_u64(v, "validAfter")? } else { 0 },
        deadline: field_u64(v, "deadline")?,
        foreign_root: crate::keys::unpack(&word("foreignRoot")?).ok_or("foreignRoot: a non-canonical lane")?,
        root_index: word("rootIndex")?,
        leaf: if v.get("leaf").is_some_and(|l| !l.is_null()) { Some(field_u64(v, "leaf")?) } else { None },
        entropy: entropy.try_into().map_err(|_| "entropy: 96 bytes")?,
    })
}

/// The hex of a digest's packed word (re-exported for the bindings).
pub fn digest_hex(d: &Digest) -> String {
    hex(&pack(d))
}

#[cfg(test)]
#[path = "tests_mc.rs"]
mod tests;
