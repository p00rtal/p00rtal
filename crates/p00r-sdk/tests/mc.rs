//! The multichain p00ls pilot (`p00r_sdk::mc`) against `tests/vectors/mc-v1.json`, made by
//! `gen_vectors_mc.py` with no Rust (its own nested ABI encoder, the watcher client's keccak, the
//! p00l's hashes written from the Solidity source, the pilot's addresses parsed from the deploy
//! record). Stage: local testing.
//!
//! The same file is read by the WASM binding's tests (native and in Node) and the CLI's, so the
//! three build the same calls and read the same status.

use p00r_sdk::mc::{self, Actor, ExitTo, L2ToL1, Pilot, Reads, SpendParams, abi::RootMsg, calldata};
use p00r_sdk::{Address, B256, Bytes, U256};
use serde_json::Value;

fn v() -> Value {
    serde_json::from_str(include_str!("vectors/mc-v1.json")).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn u(v: &Value) -> U256 {
    match v {
        Value::String(x) => x.parse().unwrap(),
        Value::Number(n) => U256::from(n.as_u64().unwrap()),
        _ => panic!("not a number: {v}"),
    }
}

fn n(v: &Value) -> u64 {
    u(v).to::<u64>()
}

fn ad(v: &Value) -> Address {
    s(v).parse().unwrap()
}

fn hexb(v: &Value) -> Bytes {
    s(v).parse().unwrap()
}

fn topics(l: &Value) -> Vec<B256> {
    l["topics"].as_array().unwrap().iter().map(|t| s(t).parse().unwrap()).collect()
}

#[test]
fn the_deployed_pilot_is_the_record() {
    let p = Pilot::deployed();
    let vv = v();
    let pl = &vv["pilot"];
    assert_eq!(p.hub, ad(&pl["11155111"]["P00lHubL1"]));
    assert_eq!(p.operator, ad(&pl["11155111"]["operator"]));
    for (sp, k) in [(&p.base, "84532"), (&p.arb, "421614")] {
        let c = &pl[k];
        assert_eq!(sp.pool, ad(&c["PrivatePoolV2X"]));
        assert_eq!(sp.outbox, ad(&c["P00lOutbox"]));
        assert_eq!(sp.inbox, ad(&c["P00lInbox"]));
        assert_eq!(sp.verifier, ad(&c["PilotSplitVerifier"]));
        assert_eq!(sp.tokens, [ad(&c["mUSD"]), ad(&c["mBTC"]), ad(&c["mETH"])]);
    }
    // And the embedded copy against the record itself, line by line.
    let record = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/records/RECORD-multichain-pilot-deploy-2026-12-08.md")).unwrap();
    let embedded: Value = serde_json::from_str(mc::PILOT_JSON).unwrap();
    for (cid, c) in embedded["chains"].as_object().unwrap() {
        let start = record.find(&format!("### {cid}\n```json\n")).unwrap() + format!("### {cid}\n```json\n").len();
        let end = start + record[start..].find("```").unwrap();
        let r: Value = serde_json::from_str(&record[start..end]).unwrap();
        for (k, val) in c.as_object().unwrap() {
            assert_eq!(&r[k], val, "{cid} {k}");
        }
    }
}

#[test]
fn digests_and_derivation() {
    let vv = v();
    for d in vv["digest"].as_array().unwrap() {
        assert_eq!(mc::digest(s(&d["in"]).parse().unwrap()), u(&d["out"]));
    }
    for d in vv["derive"].as_array().unwrap() {
        assert_eq!(mc::derive(&s(&d["seed"]).parse().unwrap(), s(&d["label"]), n(&d["index"]) as u32), u(&d["out"]));
    }
}

/// The vector's spend parameters as the SDK takes them.
pub fn params(p: &Value) -> SpendParams {
    let seed: B256 = s(&p["seed"]).parse().unwrap();
    SpendParams {
        chain_id: n(&p["chainId"]),
        pool: ad(&p["pool"]),
        executor: ad(&p["executor"]),
        root: u(&p["root"]),
        root_index: u(&p["rootIndex"]),
        asset_id: n(&p["assetId"]) as u32,
        recipient: ad(&p["recipient"]),
        withdraw0: n(&p["withdraw0"]) as u128,
        fee: n(&p["fee"]) as u128,
        deadline: n(&p["deadline"]),
        exit: p.get("exit").map(|x| ExitTo { dest_chain_id: n(&x["destChainId"]), dest_pool: ad(&x["destPool"]), p_b: u(&x["pB"]), carry_fee: n(&x["carryFee"]) as u128 }),
        keys: mc::spend_keys(&seed, s(&p["what"]), n(&p["attempt"]) as u32),
    }
}

#[test]
fn spends() {
    let vv = v();
    for sp in vv["spends"].as_array().unwrap() {
        let p = params(&sp["params"]);
        assert_eq!(p.keys.nullifiers[0], u(&sp["nullifiers"][0]));
        assert_eq!(p.keys.commitments[1], u(&sp["commitments"][1]));
        assert_eq!(p.keys.part1, hexb(&sp["part1Proof"]));
        let plan = mc::plan_spend(&p).unwrap();
        let name = s(&sp["params"]["name"]);
        assert_eq!(plan.ext_hash, u(&sp["extHash"]), "{name}");
        assert_eq!(plan.state, hexb(&sp["state"]), "{name}");
        assert_eq!(plan.public_values.len(), 58);
        assert_eq!(plan.part1, hexb(&sp["part1"]), "{name}");
        assert_eq!(plan.part2, hexb(&sp["part2"]), "{name}");
    }
}

fn root_msg(vv: &Value) -> RootMsg {
    let f = &vv["rootMsg"]["fields"];
    let arr4 = |k: &str| -> [u128; 4] { core::array::from_fn(|i| n(&f[k][i]) as u128) };
    RootMsg {
        srcChainId: u(&f["srcChainId"]),
        srcOutbox: ad(&f["srcOutbox"]),
        destChainId: u(&f["destChainId"]),
        destPool: ad(&f["destPool"]),
        root: u(&f["root"]),
        leafCount: n(&f["leafCount"]),
        dstAssetIds: core::array::from_fn(|i| n(&f["dstAssetIds"][i]) as u32),
        burnedOut: arr4("burnedOut"),
        feesOut: arr4("feesOut"),
        pusher: ad(&f["pusher"]),
        forwarder: Address::repeat_byte(0x99),
    }
}

#[test]
fn messages_and_calldata() {
    let vv = v();
    let m = root_msg(&vv);
    assert_eq!(mc::msg_hash(&m), s(&vv["rootMsg"]["msgHash"]).parse::<B256>().unwrap());
    assert_eq!(mc::decode_root_msg(&hexb(&vv["rootMsg"]["receiveFromL2"])).unwrap().root, m.root);
    let w = &vv["withdrawal"];
    let wd = mc::abi::IOpPortal::WithdrawalTransaction { nonce: u(&w["nonce"]), sender: ad(&w["sender"]), target: ad(&w["target"]), value: u(&w["value"]), gasLimit: u(&w["gasLimit"]), data: hexb(&w["data"]) };
    assert_eq!(mc::op_withdrawal_hash(&wd), s(&w["hash"]).parse::<B256>().unwrap());

    let c = &vv["calldata"];
    let pool = ad(&vv["pilot"]["84532"]["PrivatePoolV2X"]);
    assert_eq!(calldata::approve(pool, U256::from(1_000_000_000u64)), hexb(&c["approve"]["out"]));
    let d = &c["deposit"]["args"];
    let (ct, _) = mc::zero_ciphertext();
    assert_eq!(calldata::deposit(n(&d["assetId"]) as u32, n(&d["amount"]) as u128, u(&d["p"]), &ct).unwrap(), hexb(&c["deposit"]["out"]));
    let p = &c["push"]["args"];
    assert_eq!(calldata::push(n(&p["destChainId"]), ad(&p["beneficiary"]), n(&p["gasLimit"])), hexb(&c["push"]["out"]));
    let f = &c["forward"]["args"];
    assert_eq!(calldata::forward(&m, ad(&f["forwarder"]), n(&f["gasLimit"]), u(&f["maxSubmissionCost"]), u(&f["maxFeePerGas"])), hexb(&c["forward"]["out"]));
    assert_eq!(calldata::op_finalize_external(&wd, ad(&c["opFinalizeExternal"]["args"]["submitter"])), hexb(&c["opFinalizeExternal"]["out"]));
    let am = &vv["arbMessage"];
    let arb = mc::ArbMessage { position: n(&am["position"]), caller: ad(&am["caller"]), destination: ad(&am["destination"]), arb_block: u(&am["arbBlock"]), eth_block: u(&am["ethBlock"]), timestamp: u(&am["timestamp"]), callvalue: u(&am["callvalue"]), data: hexb(&am["data"]) };
    let proof: Vec<B256> = c["arbExecute"]["args"]["proof"].as_array().unwrap().iter().map(|x| s(x).parse().unwrap()).collect();
    assert_eq!(calldata::arb_execute(&proof, &arb), hexb(&c["arbExecute"]["out"]));
}

#[test]
fn logs() {
    let vv = v();
    let l = &vv["logs"];
    let dec = |k: &str| (topics(&l[k]), hexb(&l[k]["data"]));

    let (t, d) = dec("exited");
    let e = mc::decode_exited(&t, &d).unwrap().unwrap();
    let w = &l["exited"]["want"];
    assert_eq!((e.dest_chain_id, e.leaf_index, e.commitment, e.dst_asset_id as u64, e.value, e.carry_fee), (n(&w["destChainId"]), n(&w["leafIndex"]), u(&w["commitment"]), n(&w["dstAssetId"]), u(&w["value"]), u(&w["carryFee"])));
    assert_eq!(mc::decode_exited(&t[..0], &d).unwrap(), None);

    let (t, d) = dec("rootPushed");
    let (dest, root, lc, pusher) = mc::decode_root_pushed(&t, &d).unwrap().unwrap();
    let w = &l["rootPushed"]["want"];
    assert_eq!((dest, root, lc, pusher), (n(&w["destChainId"]), u(&w["root"]), n(&w["leafCount"]), ad(&w["pusher"])));

    for k in ["opMessagePassed", "mockMessagePassed"] {
        let (t, d) = dec(k);
        let w = &l[k]["want"];
        let Some(L2ToL1::Op(m)) = mc::decode_l2l1(&t, &d).unwrap() else { panic!("{k}") };
        assert_eq!(m.withdrawal_hash, s(&w["withdrawalHash"]).parse::<B256>().unwrap(), "{k}");
        assert_eq!(m.tx.nonce, u(&w["nonce"]));
        assert_eq!(m.tx.gasLimit, u(&w["gasLimit"]));
        let rm = L2ToL1::Op(m).root_msg().unwrap();
        assert_eq!(mc::msg_hash(&rm), s(&w["msgHash"]).parse::<B256>().unwrap());
    }
    // A real MessagePassed whose withdrawalHash lies is refused.
    let (t, mut d) = dec("opMessagePassed");
    let at = d.len() - 32;
    let mut dv = d.to_vec();
    dv[at] ^= 1;
    d = dv.into();
    assert!(mc::decode_l2l1(&t, &d).is_err());

    for k in ["arbL2ToL1Tx", "mockL2ToL1Tx"] {
        let (t, d) = dec(k);
        let w = &l[k]["want"];
        let Some(L2ToL1::Arb(m)) = mc::decode_l2l1(&t, &d).unwrap() else { panic!("{k}") };
        assert_eq!((m.position, m.caller, m.destination), (n(&w["position"]), ad(&w["caller"]), ad(&w["destination"])), "{k}");
        assert_eq!(mc::msg_hash(&L2ToL1::Arb(m).root_msg().unwrap()), s(&w["msgHash"]).parse::<B256>().unwrap());
    }

    let (t, d) = dec("foreignRoot");
    let w = &l["foreignRoot"]["want"];
    assert_eq!(mc::decode_foreign_root(&t, &d).unwrap().unwrap(), (n(&w["route"]) as u8, n(&w["seq"]), u(&w["root"]), n(&w["leafCount"])));
    let (t, d) = dec("deposited");
    let w = &l["deposited"]["want"];
    assert_eq!(mc::decode_deposited(&t, &d).unwrap().unwrap(), (n(&w["assetId"]) as u32, u(&w["amount"]), u(&w["commitment"]), n(&w["leafIndex"])));
    let (t, d) = dec("transactBegun");
    let w = &l["transactBegun"]["want"];
    assert_eq!(mc::decode_transact_begun(&t, &d).unwrap().unwrap(), (s(&w["key"]).parse().unwrap(), n(&w["until"])));
}

/// The vector's reads as the SDK takes them.
pub fn reads(r: &Value) -> Reads {
    let o = |k: &str| r.get(k).filter(|x| !x.is_null()).map(n);
    Reads {
        src_kind: n(&r["srcKind"]) as u8,
        dst_chain_id: n(&r["dstChainId"]),
        now: n(&r["now"]),
        exited_at: o("exitedAt"),
        pushed_at: o("pushedAt"),
        proven_at: o("provenAt"),
        game_created_at: o("gameCreatedAt"),
        game_resolved_at: o("gameResolvedAt"),
        game_status: o("gameStatus").map(|x| x as u8),
        finality_delay: o("finalityDelay").unwrap_or(0),
        maturity_delay: o("maturityDelay").unwrap_or(0),
        hub_arrived_at: o("hubArrivedAt"),
        forwarded_at: o("forwardedAt"),
        delivered: r.get("delivered").and_then(Value::as_bool).unwrap_or(false),
        foreign_at: o("foreignAt"),
        claim_delay: o("claimDelay").unwrap_or(0),
        ring_step: o("ringStep").unwrap_or(0),
        claimed: r.get("claimed").and_then(Value::as_bool).unwrap_or(false),
    }
}

#[test]
fn status() {
    let vv = v();
    for c in vv["status"].as_array().unwrap() {
        let st = mc::assess(&reads(&c["reads"]));
        assert_eq!(st.phase.name(), s(&c["phase"]), "{c}");
        assert_eq!(st.actor.name(), s(&c["actor"]), "{c}");
        assert_eq!(st.eta, c["eta"].as_u64(), "{c}");
        let mine: Vec<&str> = c["doItMyself"].as_array().unwrap().iter().map(s).collect();
        assert_eq!(st.do_it_myself, mine, "{c}");
        assert!(st.actor != Actor::You || st.do_it_myself.is_empty());
    }
}
