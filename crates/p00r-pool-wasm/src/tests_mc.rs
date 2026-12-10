// SPDX-License-Identifier: MIT OR Apache-2.0
//! The multichain spends: the shared vectors (`p00r-sdk`'s mc-v1.json: the SDK's extHash
//! preimages, public values and asset ids, recomputed here), then a real exit and a real claim
//! (proven and verified here), each checked against the public values `PrivatePoolV2X` builds
//! from the calldata alone, and the route note as `P00lOutbox.record` makes it.

use super::*;
use crate::abi::{topic, RawLog, SIG_DEPOSITED, SIG_EXITED, SIG_TRANSACT_PART1, SIG_TRANSACT_PART1_EXIT, SIG_TRANSACT_PART2_EXIT};
use crate::keys::unpack;
use crate::{deposit_commitment, unhex};
use p00r_pool_stark::note::ExtData;
use serde_json::Value;

const VECTORS: &str = include_str!("../../p00r-sdk/tests/vectors/mc-v1.json");

/// A decimal or 0x string as a big-endian uint256 word.
fn word(s: &str) -> [u8; 32] {
    if let Some(h) = s.strip_prefix("0x") {
        let b = unhex(&format!("0x{h:0>64}"), "w").unwrap();
        return b.try_into().unwrap();
    }
    let mut w = [0u8; 32];
    for c in s.bytes() {
        let mut carry = (c - b'0') as u32;
        for b in w.iter_mut().rev() {
            let x = *b as u32 * 10 + carry;
            *b = x as u8;
            carry = x >> 8;
        }
        assert_eq!(carry, 0, "overflow");
    }
    w
}

fn dig(s: &str) -> Digest {
    unpack(&word(s)).expect("canonical")
}

fn addr(v: &Value) -> [u8; 20] {
    unhex(v.as_str().unwrap(), "a").unwrap().try_into().unwrap()
}

fn num(v: &Value) -> u128 {
    match v {
        Value::Number(n) => n.as_u64().unwrap() as u128,
        Value::String(s) => s.parse().unwrap(),
        _ => panic!("not a number: {v}"),
    }
}

/// The SDK's four spends (two exits, a claim paid out, a private claim): this module's extHash
/// preimage and public values equal the SDK's, word for word.
#[test]
fn the_sdk_vectors_ext_hashes_and_public_values() {
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    let zero = vec![0u8; crate::enc::CT_LEN];
    let mut exits = 0;
    for sp in v["spends"].as_array().unwrap() {
        let p = &sp["params"];
        let (w0, fee) = (num(&p["withdraw0"]), num(&p["fee"]));
        let ext = ExtData {
            recipient: addr(&p["recipient"]),
            executor: addr(&p["executor"]),
            withdraw: [w0, 0],
            fee,
            fee_slot: 0,
            gas_drop: 0,
            valid_after: 0,
            deadline: num(&p["deadline"]) as u64,
            ciphertext: [zero.clone(), zero.clone()],
        };
        let (chain, pool) = (num(&p["chainId"]) as u64, addr(&p["pool"]));
        let e = match p.get("exit").filter(|x| !x.is_null()) {
            Some(x) => {
                exits += 1;
                let xw = ExitWords { dest_chain_id: num(&x["destChainId"]) as u64, dest_pool: addr(&x["destPool"]), p_b: word(x["pB"].as_str().unwrap()), carry_fee: num(&x["carryFee"]) };
                exit_hash(&ext, chain, &pool, &xw)
            }
            None => ext.hash(chain, &pool),
        };
        assert_eq!(e, dig(sp["extHash"].as_str().unwrap()), "{}: extHash", p["name"]);
        let d2 = |k: &str| [dig(sp[k][0].as_str().unwrap()), dig(sp[k][1].as_str().unwrap())];
        let out0 = w0 + fee;
        let sa = [if out0 == 0 { 0 } else { num(&p["assetId"]) as u32 }, 0];
        let pv = public_values(dig(p["root"].as_str().unwrap()), d2("nullifiers"), d2("commitments"), sa, [out0, 0], e);
        let want: Vec<u32> = sp["publicValues"].as_array().unwrap().iter().map(|x| num(x) as u32).collect();
        assert_eq!(pv, want, "{}: public values", p["name"]);
    }
    assert_eq!(exits, 2);
}

/// `P00lLib.assetId` against the deployed pilot's ids (the deploy script checked them on chain).
#[test]
fn asset_ids_are_the_contracts() {
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    let mut n = 0;
    for (id, c) in v["pilot"].as_object().unwrap() {
        let Some(pool) = c.get("PrivatePoolV2X") else { continue };
        let ids = c["assetIds"].as_array().unwrap();
        for (i, sym) in ["mUSD", "mBTC", "mETH"].iter().enumerate() {
            assert_eq!(asset_id(id.parse().unwrap(), &addr(pool), &addr(&c[*sym])) as u64, ids[i].as_u64().unwrap(), "{id} {sym}");
            n += 1;
        }
    }
    assert_eq!(n, 6);
}

#[test]
fn foreign_index_layout() {
    let w = foreign_root_index(1, 5);
    assert_eq!(w[0], 0x80);
    assert_eq!(w[15], 1);
    assert_eq!(w[31], 5);
    assert!(w[1..15].iter().all(|b| *b == 0) && w[16..31].iter().all(|b| *b == 0));
    // The SDK's claim vector names route 0, a slot: top bit, then the slot in the low bytes.
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    let claim = v["spends"].as_array().unwrap().iter().find(|s| s["params"]["exit"].is_null()).unwrap();
    let ri = word(claim["params"]["rootIndex"].as_str().unwrap());
    assert_eq!(foreign_root_index(ri[15], u64::from_be_bytes(ri[24..].try_into().unwrap())), ri);
}

// ------------------------------------------------------------------ real proofs

const SRC_CHAIN: u64 = 84532;
const DST_CHAIN: u64 = 421614;
const SRC_POOL: [u8; 20] = [0x2c; 20];
const DST_POOL: [u8; 20] = [0x3d; 20];
const OUTBOX: [u8; 20] = [0x08; 20];
const ME: [u8; 20] = [0xaa; 20];
const PAID_TO: [u8; 20] = [0xbb; 20];

fn deposited(asset: u32, amount: u128, p: &Digest, ct: &[u8], leaf: u64, block: u64) -> RawLog {
    let cm = deposit_commitment(asset, amount, p, leaf);
    let mut d = vec![];
    for x in [w_u(amount), pack(&cm), w_u(leaf as u128), w_u(leaf as u128 + 1), w_u(5 * 32)] {
        d.extend(x);
    }
    d.extend(crate::abi::tail(ct));
    RawLog { block, topics: vec![topic(SIG_DEPOSITED), w_u(asset as u128)], data: d }
}

fn exited(dest: u64, leaf: u64, cm: &Digest, asset: u32, value: u128, carry: u128, ct: &[u8], block: u64) -> RawLog {
    let mut d = vec![];
    for x in [w_u(leaf as u128), pack(cm), w_u(asset as u128), w_u(value), w_u(carry), w_u(6 * 32)] {
        d.extend(x);
    }
    d.extend(crate::abi::tail(ct));
    RawLog { block, topics: vec![topic(SIG_EXITED), w_u(dest as u128)], data: d }
}

fn bytes(v: &Value) -> Vec<u8> {
    unhex(v.as_str().unwrap(), "hex").unwrap()
}

/// What `PrivatePoolV2X` reads from a part 1 call: TxArgs, ExtHead (and an exit's tuple), then
/// the 58 public values it builds (its `publicValues(t, out0, out1, extHashHead|exitHashHead)`).
struct Part1 {
    root: [u8; 32],
    root_index: [u8; 32],
    slot_assets: [u32; 2],
    recipient: [u8; 20],
    withdraw0: u128,
    pv: Vec<u32>,
}

fn read_part1(cd: &[u8], chain: u64, pool: &[u8; 20]) -> Part1 {
    let exit = cd[..4] == topic(SIG_TRANSACT_PART1_EXIT)[..4];
    if !exit {
        assert_eq!(&cd[..4], &topic(SIG_TRANSACT_PART1)[..4]);
    }
    let b = &cd[4..];
    let w = |i: usize| -> [u8; 32] { b[32 * i..32 * i + 32].try_into().unwrap() };
    let n = |x: [u8; 32]| u128::from_be_bytes(x[16..].try_into().unwrap());
    let ad = |x: [u8; 32]| -> [u8; 20] { x[12..].try_into().unwrap() };
    let t = n(w(0)) as usize / 32;
    // ExtHead: words 1..=11.
    let mut pre = vec![];
    pre.extend(w_u(chain as u128));
    pre.extend(crate::abi::w_addr(pool));
    for i in 1..=11 {
        pre.extend(w(i));
    }
    if exit {
        pre.extend(keccak(EXIT_TAG));
        for i in 12..16 {
            pre.extend(w(i));
        }
    }
    let ext = bytes_to_digest(&keccak(&pre));
    let (w0, w1, fee, fee_slot) = (n(w(3)), n(w(4)), n(w(5)), n(w(6)));
    let out = [w0 + if fee_slot == 0 { fee } else { 0 }, w1 + if fee_slot == 1 { fee } else { 0 }];
    let d = |i: usize| unpack(&w(t + i)).expect("canonical");
    let sa = [n(w(t + 7)) as u32, n(w(t + 8)) as u32];
    let pv = public_values(d(1), [d(3), d(4)], [d(5), d(6)], sa, out, ext);
    Part1 { root: w(t + 1), root_index: w(t + 2), slot_assets: sa, recipient: ad(w(1)), withdraw0: w0, pv }
}

fn pv_of(out: &Value) -> Vec<u32> {
    out["publicValues"].as_array().unwrap().iter().map(|x| x.as_u64().unwrap() as u32).collect()
}

/// A deposit on the source p00l, a real exit to the destination (route note to oneself), the
/// route leaf as the outbox inserts it, then a real claim on the destination under the carried
/// root, paid out; and a private claim. Each proof's public values are the pool's, built from
/// its calldata alone. Prints each spend's proving time.
#[test]
fn exit_then_claim_with_real_proofs() {
    let seed = [7u8; 64];
    let a_id = asset_id(SRC_CHAIN, &SRC_POOL, &[0xf4; 20]);
    let b_id = asset_id(DST_CHAIN, &DST_POOL, &[0xf4; 20]);
    let src = Session::new(&seed, 0, SRC_CHAIN, SRC_POOL, 1).unwrap();
    let mut src = src;
    let (p, ct) = src.deposit_note(None, a_id, 1_000_000_000, &[1u8; 32]).unwrap();
    src.ingest(&[deposited(a_id, 1_000_000_000, &p, &ct, 0, 2)]).unwrap();

    let (v, carry) = (100_000_000u128, 100_000u128);
    let mut ent = [0u8; 128];
    ent.iter_mut().enumerate().for_each(|(i, b)| *b = i as u8);
    let r = ExitRequest { asset: a_id, value: v, carry_fee: carry, outbox: OUTBOX, dest_chain_id: DST_CHAIN, dest_pool: DST_POOL, dest_asset: b_id, to: None, executor: ME, valid_after: 0, deadline: 1_900_000_000, entropy: ent };
    let t = std::time::Instant::now();
    let out = src.exit(&r).unwrap();
    eprintln!("exit proven and verified in {} ms (proof {} B, part 1 {} B, part 2 {} B)", t.elapsed().as_millis(), out["args"]["proofBytes"], out["split"]["part1Bytes"], out["split"]["part2Bytes"]);
    assert!(out["calldata"].is_null(), "a multichain p00l has no one-transaction transact");
    let c1 = bytes(&out["split"]["calldata1"]);
    let seen = read_part1(&c1, SRC_CHAIN, &SRC_POOL);
    assert_eq!(seen.pv, pv_of(&out), "the exit's public values, as the p00l builds them from part 1");
    assert_eq!((seen.recipient, seen.withdraw0, seen.slot_assets), (OUTBOX, v + carry, [a_id, 0]));
    let c2 = bytes(&out["split"]["calldata2"]);
    assert_eq!(&c2[..4], &topic(SIG_TRANSACT_PART2_EXIT)[..4]);
    // The change (1,000 − 100.1 mUSD) comes back as output 0.
    assert_eq!(out["change"], "899900000");

    // P00lOutbox.record: a stranger's route leaf first, then ours (pB from the exit tuple).
    let tag = route_tag(SRC_CHAIN, &OUTBOX, DST_CHAIN, &DST_POOL);
    let p_b = dig(out["exit"]["pB"].as_str().unwrap());
    let other = route_commitment(b_id, 1_000_000, &dig("12345"), 0, tag);
    let ours = route_commitment(b_id, v, &p_b, 1, tag);
    let ct1 = bytes(&out["ext"]["ciphertext1"]);
    let logs = vec![
        exited(DST_CHAIN, 0, &other, b_id, 1_000_000, 1_000, &vec![0u8; crate::enc::CT_LEN], 10),
        exited(7, 0, &other, b_id, 1, 0, &[], 10),
        exited(DST_CHAIN, 1, &ours, b_id, v, carry, &ct1, 11),
    ];
    let mut dst = Session::new(&seed, 0, DST_CHAIN, DST_POOL, 1).unwrap();
    let route = dst.scan_route(&logs, SRC_CHAIN, &OUTBOX).unwrap();
    assert_eq!((route.tag, route.leaves.len(), route.notes.len()), (tag, 2, 1));
    assert_eq!((route.notes[0].leaf, route.notes[0].note.asset, route.notes[0].note.value), (1, b_id, v));
    // Another wallet finds nothing.
    let stranger = Session::new(&[9u8; 64], 0, DST_CHAIN, DST_POOL, 1).unwrap();
    assert!(stranger.scan_route(&logs, SRC_CHAIN, &OUTBOX).unwrap().notes.is_empty());

    let mut tr = LeanImt::default();
    tr.insert(other);
    let only_first = tr.root();
    tr.insert(ours);
    let froot = tr.root();
    let ri = foreign_root_index(0, 3);
    let mut e96 = [3u8; 96];
    e96[0] = 1;
    // The root of the stranger's leaf alone does not cover ours.
    let early = ClaimRequest { recipient: Some(PAID_TO), executor: ME, valid_after: 0, deadline: 1_900_000_000, foreign_root: only_first, root_index: ri, leaf: None, entropy: e96 };
    assert!(dst.claim(&route, &early).unwrap_err().contains("no unspent route note"));
    let wrong = ClaimRequest { foreign_root: dig("99"), ..early.clone() };
    assert!(dst.claim(&route, &wrong).unwrap_err().contains("not a root"));

    let cr = ClaimRequest { foreign_root: froot, ..early.clone() };
    let t = std::time::Instant::now();
    let out = dst.claim(&route, &cr).unwrap();
    eprintln!("claim (paid out) proven and verified in {} ms", t.elapsed().as_millis());
    let seen = read_part1(&bytes(&out["split"]["calldata1"]), DST_CHAIN, &DST_POOL);
    assert_eq!(seen.pv, pv_of(&out), "the claim's public values, as the p00l builds them from part 1");
    assert_eq!((seen.root, seen.root_index), (pack(&froot), ri));
    assert_eq!((seen.recipient, seen.withdraw0, seen.slot_assets), (PAID_TO, v, [b_id, 0]));

    let private = ClaimRequest { recipient: None, ..cr.clone() };
    let out = dst.claim(&route, &private).unwrap();
    let seen = read_part1(&bytes(&out["split"]["calldata1"]), DST_CHAIN, &DST_POOL);
    assert_eq!(seen.pv, pv_of(&out));
    assert_eq!((seen.recipient, seen.withdraw0, seen.slot_assets), ([0u8; 20], 0, [0, 0]), "a private claim names nothing");
    assert_eq!(out["change"], v.to_string());

    // Once the destination p00l shows the note's nullifier spent, it is not offered again.
    let nf = route.notes[0].nf;
    dst.spent.insert(pack(&nf));
    assert!(dst.claim(&route, &cr).is_err());
}

#[test]
fn exit_requests_from_json() {
    let v: Value = serde_json::json!({"asset": 409270875, "value": "100000000", "carryFee": "100000", "outbox": "0x08C56F7D17385c87Af12BDb964673F9d8720FB3A",
        "destChainId": 421614, "destPool": "0x2cfD95F4EA4C4b2d46Ad7CA19C8A0dc1cBE9a347", "destAsset": 844383, "executor": "0xdcFb588F591173dA39b697BFdeab264Af12cb621", "deadline": 1900000000});
    let r = exit_request_from_json(&v, &[0u8; 128]).unwrap();
    assert_eq!((r.value, r.carry_fee, r.dest_asset, r.to.is_none()), (100_000_000, 100_000, 844_383, true));
    assert!(exit_request_from_json(&v, &[0u8; 96]).is_err());
    let c = serde_json::json!({"executor": "0xdcFb588F591173dA39b697BFdeab264Af12cb621", "deadline": 1, "foreignRoot": "0x05", "rootIndex": "0x8000000000000000000000000000000000000000000000000000000000000003"});
    let r = claim_request_from_json(&c, &[0u8; 96]).unwrap();
    assert_eq!((r.recipient, r.root_index[0], r.root_index[31], r.leaf), (None, 0x80, 3, None));
}

// ------------------------------------------------------------------ the visitor audit's fixture

/// AUDIT-ethskills-multichain-visitor-2026-12-08 (AI pre-audit hygiene, not a professional audit):
/// the fixture of `contracts/test/poc-mc-visitor`. Two visitors deposit on the harness's chain A
/// (after its two float deposits), each exits to B with a real proof (executor VISITOR), and each
/// claims its route note on B under the carried root of both route leaves, paid out. The addresses
/// and ids are the harness's deterministic ones (`VisitorHonest.test_dumpInputs`). Writes
/// `fixture.json` and each spend's two calls (`<spend>.calldata1.bin`, `.calldata2.bin`) to
/// `MC_VISITOR_FIXTURE_DIR`. Ignored: run with `MC_VISITOR_FIXTURE_DIR=<dir> cargo test -j2
/// --features p00r-pool-stark/params-p2 --lib mc_visitor_audit_fixture -- --ignored`. The proofs'
/// blinding rows come from the OS, so each run writes different (equally valid) proofs.
#[test]
#[ignore]
fn mc_visitor_audit_fixture() {
    let out_dir = std::env::var("MC_VISITOR_FIXTURE_DIR").expect("MC_VISITOR_FIXTURE_DIR");
    let a: u64 = 31338;
    let b: u64 = 3133731;
    let ad = |s: &str| -> [u8; 20] { unhex(s, "a").unwrap().try_into().unwrap() };
    let pool_a = ad("0x212224D2F2d262cd093eE13240ca4873fcCBbA3C");
    let outbox_a = ad("0x2a07706473244BC757E10F2a9E86fB532828afe3");
    let pool_b = ad("0x13aa49bAc059d709dd0a18D6bb63290076a702D7");
    let (id_a0, id_a1, id_b0) = (942833273u32, 675151447u32, 1317636275u32);
    let visitor = ad("0x00000000000000000000000000000000000aA1AA");
    let paid = [ad("0x00000000000000000000000000000000000BB1BB"), ad("0x00000000000000000000000000000000000BB2BB")];
    let amount = 1_000_000_000u128;
    let (v, carry) = (100_000_000u128, 100_000u128);
    let deadline = 1_900_000_000u64;

    let seeds = [[7u8; 64], [8u8; 64]];
    let mut s = [Session::new(&seeds[0], 0, a, pool_a, 1).unwrap(), Session::new(&seeds[1], 0, a, pool_a, 1).unwrap()];
    // The harness's float: p = ctr | 0x5eed << 32, 1e11 of each asset, zero ciphertexts.
    let zero = vec![0u8; crate::enc::CT_LEN];
    let mut logs = vec![
        deposited(id_a0, 100_000_000_000, &dig("0x5eed00000001"), &zero, 0, 2),
        deposited(id_a1, 100_000_000_000, &dig("0x5eed00000002"), &zero, 1, 3),
    ];
    let mut dep = vec![];
    for (k, ss) in s.iter().enumerate() {
        let (p, ct) = ss.deposit_note(None, id_a0, amount, &[k as u8 + 1; 32]).unwrap();
        logs.push(deposited(id_a0, amount, &p, &ct, 2 + k as u64, 4 + k as u64));
        dep.push(serde_json::json!({"p": d_hex(&p), "ct": crate::hex(&ct)}));
    }
    for ss in s.iter_mut() {
        ss.ingest(&logs).unwrap();
    }
    let mut j = serde_json::json!({"depositAmount": amount.to_string(), "v1": dep[0], "v2": dep[1], "value": v.to_string(), "carryFee": carry.to_string()});
    let tag = route_tag(a, &outbox_a, b, &pool_b);
    let mut leaves = vec![];
    let mut ex_logs = vec![];
    for k in 0..2 {
        let mut ent = [0u8; 128];
        ent.iter_mut().enumerate().for_each(|(i, x)| *x = (i as u8).wrapping_mul(3).wrapping_add(k as u8 * 101 + 1));
        let r = ExitRequest { asset: id_a0, value: v, carry_fee: carry, outbox: outbox_a, dest_chain_id: b, dest_pool: pool_b, dest_asset: id_b0, to: None, executor: visitor, valid_after: 0, deadline, entropy: ent };
        let out = s[k].exit(&r).unwrap();
        let seen = read_part1(&bytes(&out["split"]["calldata1"]), a, &pool_a);
        assert_eq!(seen.pv, pv_of(&out));
        let p_b = dig(out["exit"]["pB"].as_str().unwrap());
        let cm = route_commitment(id_b0, v, &p_b, k as u64, tag);
        let ct1 = bytes(&out["ext"]["ciphertext1"]);
        ex_logs.push(exited(b, k as u64, &cm, id_b0, v, carry, &ct1, 20 + k as u64));
        leaves.push(cm);
        for c in ["calldata1", "calldata2"] {
            std::fs::write(format!("{out_dir}/e{}.{c}.bin", k + 1), bytes(&out["split"][c])).unwrap();
        }
        j[format!("e{}", k + 1)] = serde_json::json!({"routeCm": d_hex(&cm), "pB": out["exit"]["pB"]});
    }
    let mut tr = LeanImt::default();
    for cm in &leaves {
        tr.insert(*cm);
    }
    let froot = tr.root();
    j["foreignRoot"] = serde_json::json!(d_hex(&froot));
    for k in 0..2 {
        let d = Session::new(&seeds[k], 0, b, pool_b, 1).unwrap();
        let route = d.scan_route(&ex_logs, a, &outbox_a).unwrap();
        assert_eq!(route.notes.len(), 1);
        let mut e96 = [0u8; 96];
        e96.iter_mut().enumerate().for_each(|(i, x)| *x = (i as u8).wrapping_mul(5).wrapping_add(k as u8 * 37 + 2));
        let cr = ClaimRequest { recipient: Some(paid[k]), executor: visitor, valid_after: 0, deadline, foreign_root: froot, root_index: foreign_root_index(0, 1), leaf: None, entropy: e96 };
        let out = d.claim(&route, &cr).unwrap();
        let seen = read_part1(&bytes(&out["split"]["calldata1"]), b, &pool_b);
        assert_eq!(seen.pv, pv_of(&out));
        for c in ["calldata1", "calldata2"] {
            std::fs::write(format!("{out_dir}/c{}.{c}.bin", k + 1), bytes(&out["split"][c])).unwrap();
        }
        j[format!("c{}", k + 1)] = serde_json::json!({"nullifier": d_hex(&route.notes[0].nf)});
    }
    std::fs::write(format!("{out_dir}/fixture.json"), serde_json::to_string_pretty(&j).unwrap()).unwrap();
}
