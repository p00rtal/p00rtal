//! The multichain p00ls pilot for the page (`p00r_sdk::mc`; **stage: private testnet**, test
//! assets, a stand-in verifier: the pilot's spends are its operator's only). Plain JSON in and
//! out, so it runs and is tested natively; `lib.rs` exports each as `mc…`. No I/O: the page reads
//! the three chains (its own RPCs) and sends what this returns.

use crate::api::{Res, address, b32, bytes, uint};
use alloy_primitives::{Address, B256, Bytes, U256};
use p00r_sdk::mc::abi::{IAsset, IHub, IInbox, IOpPortal, IOutbox, IP00lX, IStandIn, RootMsg};
use p00r_sdk::mc::{self, ExitTo, L2ToL1, Pilot, Reads, SolCall, SpendParams};
use serde_json::{Value, json};

fn s<'a>(o: &'a Value, k: &str) -> Res<&'a str> {
    o.get(k).and_then(Value::as_str).ok_or_else(|| format!("{k}: missing or not a string"))
}

/// A uint as a decimal string, 0x hex, or an exact JSON integer.
fn u(o: &Value, k: &str) -> Res<U256> {
    match o.get(k) {
        Some(Value::String(x)) => uint(x, k),
        Some(Value::Number(n)) => n.as_u64().map(U256::from).ok_or_else(|| format!("{k}: not an unsigned integer")),
        _ => Err(format!("{k}: missing")),
    }
}

fn n64(o: &Value, k: &str) -> Res<u64> {
    u64::try_from(u(o, k)?).map_err(|_| format!("{k}: above 2^64"))
}

fn n128(o: &Value, k: &str) -> Res<u128> {
    u128::try_from(u(o, k)?).map_err(|_| format!("{k}: above 2^128"))
}

fn a(o: &Value, k: &str) -> Res<Address> {
    address(s(o, k)?, k)
}

fn sdk<T>(r: p00r_sdk::Result<T>) -> Res<T> {
    r.map_err(|e| format!("sdk: {e}"))
}

fn spoke_json(x: &mc::Spoke) -> Value {
    json!({
        "chainId": x.chain_id, "kind": if x.kind == mc::L2Kind::Op { "op" } else { "arb" }, "name": mc::chain_name(x.chain_id),
        "pool": x.pool.to_string(), "outbox": x.outbox.to_string(), "inbox": x.inbox.to_string(), "verifier": x.verifier.to_string(),
        "tokens": {"mUSD": x.tokens[0].to_string(), "mBTC": x.tokens[1].to_string(), "mETH": x.tokens[2].to_string()},
    })
}

/// The deployed pilot (or, with `chains`, a local run's three addresses-<id>.json objects).
pub fn pilot(chains: Option<&Value>) -> Res<Value> {
    let p = match chains {
        None => Pilot::deployed(),
        Some(c) => {
            let arr = c.as_array().filter(|x| x.len() == 3).ok_or("chains: [hub, spokeA, spokeB]")?;
            sdk(Pilot::from_chains(&arr[0], &arr[1], &arr[2]))?
        }
    };
    Ok(json!({
        "stage": "private testnet: the multichain p00ls pilot (test assets; a stand-in verifier: spends are the operator's only)",
        "hubChain": p.hub_chain, "hub": p.hub.to_string(), "operator": p.operator.to_string(),
        "base": spoke_json(&p.base), "arb": spoke_json(&p.arb), "assets": mc::ASSETS,
        "forwardExclusive": mc::FORWARD_EXCLUSIVE,
        "timing": {
            "opProveAfterPush": mc::timing::OP_PROVE_AFTER_PUSH, "opGameResolve": mc::timing::OP_GAME_RESOLVE,
            "arbConfirmAfterPush": mc::timing::ARB_CONFIRM_AFTER_PUSH, "l1l2Base": mc::timing::L1L2_BASE, "l1l2Arb": mc::timing::L1L2_ARB,
        },
        "topics": {
            "exited": mc::topics::exited().to_string(), "rootPushed": mc::topics::root_pushed().to_string(),
            "forwarded": mc::topics::forwarded().to_string(), "foreignRoot": mc::topics::foreign_root().to_string(), // no-ip-ok: the hub's Forwarded message phase, not an HTTP header
            "rootAccepted": mc::topics::root_accepted().to_string(),
        },
    }))
}

pub fn derive(seed: &str, label: &str, index: u32) -> Res<String> {
    Ok(mc::derive(&b32(seed, "seed")?, label, index).to_string())
}

pub fn spend_keys(seed: &str, what: &str, attempt: u32) -> Res<Value> {
    let k = mc::spend_keys(&b32(seed, "seed")?, what, attempt);
    Ok(json!({"nullifiers": [k.nullifiers[0].to_string(), k.nullifiers[1].to_string()], "commitments": [k.commitments[0].to_string(), k.commitments[1].to_string()], "part1": k.part1.to_string()}))
}

/// `SpendParams` from the page's object (its keys derived from `seed`, `what`, `attempt`).
pub fn spend_params(p: &Value) -> Res<SpendParams> {
    let exit = match p.get("exit").filter(|x| !x.is_null()) {
        Some(x) => Some(ExitTo { dest_chain_id: n64(x, "destChainId")?, dest_pool: a(x, "destPool")?, p_b: u(x, "pB")?, carry_fee: n128(x, "carryFee")? }),
        None => None,
    };
    let attempt = u32::try_from(n64(p, "attempt").unwrap_or(0)).map_err(|_| "attempt: too large")?;
    Ok(SpendParams {
        chain_id: n64(p, "chainId")?,
        pool: a(p, "pool")?,
        executor: a(p, "executor")?,
        root: u(p, "root")?,
        root_index: u(p, "rootIndex")?,
        asset_id: u32::try_from(n64(p, "assetId")?).map_err(|_| "assetId: above 2^32")?,
        recipient: a(p, "recipient")?,
        withdraw0: n128(p, "withdraw0")?,
        fee: n128(p, "fee")?,
        deadline: n64(p, "deadline")?,
        exit,
        keys: mc::spend_keys(&b32(s(p, "seed")?, "seed")?, s(p, "what")?, attempt),
    })
}

pub fn plan_spend(p: &Value) -> Res<Value> {
    let plan = sdk(mc::plan_spend(&spend_params(p)?))?;
    Ok(json!({
        "part1": plan.part1.to_string(), "part2": plan.part2.to_string(), "extHash": plan.ext_hash.to_string(),
        "state": plan.state.to_string(), "publicValues": plan.public_values.iter().map(|x| x.to_string()).collect::<Vec<_>>(),
    }))
}

fn root_msg_of(args: &Value) -> Res<RootMsg> {
    sdk(mc::decode_root_msg(&bytes(s(args, "message")?, "message")?))
}

fn withdrawal(w: &Value) -> Res<IOpPortal::WithdrawalTransaction> {
    Ok(IOpPortal::WithdrawalTransaction { nonce: u(w, "nonce")?, sender: a(w, "sender")?, target: a(w, "target")?, value: u(w, "value")?, gasLimit: u(w, "gasLimit")?, data: bytes(s(w, "data")?, "data")?.into() })
}

fn arb_message(m: &Value) -> Res<mc::ArbMessage> {
    Ok(mc::ArbMessage {
        position: n64(m, "position")?,
        caller: a(m, "caller")?,
        destination: a(m, "destination")?,
        arb_block: u(m, "arbBlock")?,
        eth_block: u(m, "ethBlock")?,
        timestamp: u(m, "timestamp")?,
        callvalue: u(m, "callvalue")?,
        data: bytes(s(m, "data")?, "data")?.into(),
    })
}

/// Calldata of a journey's call or read, by name (see `McCallName`).
pub fn call(name: &str, x: &Value) -> Res<String> {
    let b: Bytes = match name {
        "approve" => mc::calldata::approve(a(x, "spender")?, u(x, "value")?),
        "deposit" => {
            let ct = match x.get("ciphertext").and_then(Value::as_str).filter(|c| *c != "zero") {
                Some(c) => bytes(c, "ciphertext")?,
                None => mc::zero_ciphertext().0.to_vec(),
            };
            sdk(mc::calldata::deposit(u32::try_from(n64(x, "assetId")?).map_err(|_| "assetId")?, n128(x, "amount")?, u(x, "p")?, &ct))?
        }
        "push" => mc::calldata::push(n64(x, "destChainId")?, a(x, "beneficiary")?, n64(x, "gasLimit")?),
        "forward" => mc::calldata::forward(&root_msg_of(x)?, a(x, "forwarder")?, n64(x, "gasLimit")?, u(x, "maxSubmissionCost")?, u(x, "maxFeePerGas")?),
        "opFinalizeExternal" => mc::calldata::op_finalize_external(&withdrawal(x.get("withdrawal").ok_or("withdrawal: missing")?)?, a(x, "submitter")?),
        "arbExecute" => {
            let proof = x.get("proof").and_then(Value::as_array).ok_or("proof: an array")?.iter().map(|p| b32(p.as_str().unwrap_or(""), "proof")).collect::<Res<Vec<B256>>>()?;
            mc::calldata::arb_execute(&proof, &arb_message(x.get("message").ok_or("message: missing")?)?)
        }
        "currentRoot" => IP00lX::currentRootCall {}.abi_encode().into(),
        "currentForeignRoot" => IP00lX::currentForeignRootCall { route: u8::try_from(n64(x, "route")?).map_err(|_| "route")? }.abi_encode().into(),
        "assetIds" => IP00lX::assetIdsCall {}.abi_encode().into(),
        "minDeposit" => IP00lX::minDepositCall { assetId: u(x, "assetId")? }.abi_encode().into(),
        "claimDelay" => IP00lX::claimDelayCall {}.abi_encode().into(),
        "ringStep" => IP00lX::ringStepCall {}.abi_encode().into(),
        "verifier" => IP00lX::verifierCall {}.abi_encode().into(),
        "nullifierSpent" => IP00lX::nullifierSpentCall { nullifier: u(x, "nullifier")? }.abi_encode().into(),
        "standInOperator" => IStandIn::operatorCall {}.abi_encode().into(),
        "leafCountOf" => IOutbox::leafCountOfCall { destChainId: u(x, "destChainId")? }.abi_encode().into(),
        "routeOf" => IOutbox::routeOfCall { destChainId: u(x, "destChainId")? }.abi_encode().into(),
        "denominations" => IOutbox::denominationsCall { assetIndex: u(x, "assetIndex")? }.abi_encode().into(),
        "exitsOpen" => IOutbox::exitsOpenCall {}.abi_encode().into(),
        "inboxRouteOf" => IInbox::routeOfCall { srcChainId: u(x, "srcChainId")? }.abi_encode().into(),
        "inboxStateOf" => IInbox::stateOfCall { route: u8::try_from(n64(x, "route")?).map_err(|_| "route")? }.abi_encode().into(),
        "arrivedAt" => IHub::arrivedAtCall { msgHash: b32(s(x, "msgHash")?, "msgHash")? }.abi_encode().into(),
        "spokeOf" => IHub::spokeOfCall { chainId: u(x, "chainId")? }.abi_encode().into(),
        "provenWithdrawals" => IOpPortal::provenWithdrawalsCall { withdrawalHash: b32(s(x, "withdrawalHash")?, "withdrawalHash")?, submitter: a(x, "submitter")? }.abi_encode().into(),
        "finalizedWithdrawals" => IOpPortal::finalizedWithdrawalsCall { withdrawalHash: b32(s(x, "withdrawalHash")?, "withdrawalHash")? }.abi_encode().into(),
        "balanceOf" => IAsset::balanceOfCall { who: a(x, "who")? }.abi_encode().into(),
        "allowance" => IAsset::allowanceCall { owner: a(x, "owner")?, spender: a(x, "spender")? }.abi_encode().into(),
        "decimals" => IAsset::decimalsCall {}.abi_encode().into(),
        "part1State" => return part1_state(s(x, "part1")?, s(x, "extHash")?),
        _ => return Err(format!("{name}: not a multichain call the SDK builds")),
    };
    Ok(b.to_string())
}

fn ret<C: SolCall>(answer: &[u8]) -> Res<C::Return> {
    C::abi_decode_returns(answer).map_err(|_| format!("{}: not its answer", C::SIGNATURE))
}

/// A read's answer (`eth_call` result), decoded, for the views `call` builds.
pub fn decode_return(name: &str, answer: &str) -> Res<Value> {
    let r = bytes(answer, "answer")?;
    Ok(match name {
        "currentRoot" => {
            let x = ret::<IP00lX::currentRootCall>(&r)?;
            json!({"root": x.root.to_string(), "rootIndex": x.rootIndex.to_string()})
        }
        "currentForeignRoot" => {
            let x = ret::<IP00lX::currentForeignRootCall>(&r)?;
            json!({"root": x.root.to_string(), "rootIndex": x.rootIndex.to_string(), "at": x.at})
        }
        "assetIds" => json!(ret::<IP00lX::assetIdsCall>(&r)?),
        "minDeposit" | "claimDelay" | "ringStep" => json!(U256::from_be_slice(r.get(..32).ok_or("answer: short")?).to_string()),
        "verifier" | "standInOperator" => json!(ret::<IP00lX::verifierCall>(&r)?.to_string()),
        "nullifierSpent" | "exitsOpen" => json!(ret::<IP00lX::nullifierSpentCall>(&r)?),
        "leafCountOf" => json!(ret::<IOutbox::leafCountOfCall>(&r)?),
        "routeOf" => {
            let x = ret::<IOutbox::routeOfCall>(&r)?;
            json!({"destChainId": x.destChainId.to_string(), "destPool": x.destPool.to_string(), "destInbox": x.destInbox.to_string(), "kind": x.kind, "messenger": x.messenger.to_string(), "minGas": x.minGas, "dstAssetIds": x.dstAssetIds})
        }
        "denominations" => json!(ret::<IOutbox::denominationsCall>(&r)?.iter().map(|d| d.to_string()).collect::<Vec<_>>()),
        "inboxRouteOf" => {
            let x = ret::<IInbox::routeOfCall>(&r)?;
            json!({"route": x.route, "srcOutbox": x.srcOutbox.to_string(), "sender": x.sender.to_string()})
        }
        "inboxStateOf" => {
            let x = ret::<IInbox::stateOfCall>(&r)?;
            json!({"leafCount": x.leafCount, "acceptedAt": x.acceptedAt, "accepted": x.accepted})
        }
        "arrivedAt" => json!(ret::<IHub::arrivedAtCall>(&r)?),
        "spokeOf" => {
            let x = ret::<IHub::spokeOfCall>(&r)?;
            json!({"chainId": x.chainId.to_string(), "outbox": x.outbox.to_string(), "inbox": x.inbox.to_string(), "l2ToL1Kind": x.l2ToL1Kind, "l1Receiver": x.l1Receiver.to_string(), "l1ToL2Kind": x.l1ToL2Kind, "l1ToL2Messenger": x.l1ToL2Messenger.to_string(), "minGas": x.minGas})
        }
        "provenWithdrawals" => {
            let x = ret::<IOpPortal::provenWithdrawalsCall>(&r)?;
            json!({"disputeGameProxy": x.disputeGameProxy.to_string(), "timestamp": x.timestamp})
        }
        "finalizedWithdrawals" => json!(ret::<IOpPortal::finalizedWithdrawalsCall>(&r)?),
        "balanceOf" | "allowance" => json!(U256::from_be_slice(r.get(..32).ok_or("answer: short")?).to_string()),
        "decimals" => json!(ret::<IAsset::decimalsCall>(&r)?),
        "part1State" => json!(Bytes::from(ret::<IP00lX::part1StateCall>(&r)?).to_string()),
        _ =>return Err(format!("{name}: not a multichain read the SDK decodes")),
    })
}

fn topics_of(topics: &[String]) -> Res<Vec<B256>> {
    topics.iter().map(|t| b32(t, "topic")).collect()
}

fn root_msg_json(m: &RootMsg) -> Value {
    json!({
        "srcChainId": m.srcChainId.to_string(), "srcOutbox": m.srcOutbox.to_string(), "destChainId": m.destChainId.to_string(), "destPool": m.destPool.to_string(),
        "root": m.root.to_string(), "leafCount": m.leafCount, "dstAssetIds": m.dstAssetIds,
        "burnedOut": m.burnedOut.iter().map(|x| x.to_string()).collect::<Vec<_>>(), "feesOut": m.feesOut.iter().map(|x| x.to_string()).collect::<Vec<_>>(),
        "pusher": m.pusher.to_string(), "msgHash": mc::msg_hash(m).to_string(),
    })
}

/// One pilot log, decoded; None for another event.
pub fn decode_log(topics: &[String], data: &str) -> Res<Option<Value>> {
    let t = topics_of(topics)?;
    let d = bytes(data, "data")?;
    if let Some(e) = sdk(mc::decode_exited(&t, &d))? {
        return Ok(Some(json!({"event": "Exited", "destChainId": e.dest_chain_id, "leafIndex": e.leaf_index, "commitment": e.commitment.to_string(), "dstAssetId": e.dst_asset_id, "value": e.value.to_string(), "carryFee": e.carry_fee.to_string()})));
    }
    if let Some((dest, root, lc, pusher)) = sdk(mc::decode_root_pushed(&t, &d))? {
        return Ok(Some(json!({"event": "RootPushed", "destChainId": dest, "root": root.to_string(), "leafCount": lc, "pusher": pusher.to_string()})));
    }
    if let Some(m) = sdk(mc::decode_l2l1(&t, &d))? {
        let rm = sdk(m.root_msg())?;
        return Ok(Some(match &m {
            L2ToL1::Op(o) => json!({"event": "OpMessage", "withdrawal": {"nonce": o.tx.nonce.to_string(), "sender": o.tx.sender.to_string(), "target": o.tx.target.to_string(), "value": o.tx.value.to_string(), "gasLimit": o.tx.gasLimit.to_string(), "data": o.tx.data.to_string()}, "withdrawalHash": o.withdrawal_hash.to_string(), "rootMsg": root_msg_json(&rm)}),
            L2ToL1::Arb(x) => json!({"event": "ArbMessage", "message": {"position": x.position, "caller": x.caller.to_string(), "destination": x.destination.to_string(), "arbBlock": x.arb_block.to_string(), "ethBlock": x.eth_block.to_string(), "timestamp": x.timestamp.to_string(), "callvalue": x.callvalue.to_string(), "data": x.data.to_string()}, "rootMsg": root_msg_json(&rm)}),
        }));
    }
    if let Some((route, seq, root, lc)) = sdk(mc::decode_foreign_root(&t, &d))? {
        return Ok(Some(json!({"event": "ForeignRoot", "route": route, "seq": seq, "root": root.to_string(), "leafCount": lc})));
    }
    if let Some((aid, amount, cm, leaf)) = sdk(mc::decode_deposited(&t, &d))? {
        return Ok(Some(json!({"event": "Deposited", "assetId": aid, "amount": amount.to_string(), "commitment": cm.to_string(), "leafIndex": leaf})));
    }
    if let Some((key, until)) = sdk(mc::decode_transact_begun(&t, &d))? {
        return Ok(Some(json!({"event": "TransactBegun", "key": key.to_string(), "until": until})));
    }
    Ok(None)
}

/// msgHash of the RootMsg in `receiveFromL2` calldata (the hub's `arrivedAt` key).
pub fn msg_hash(data: &str) -> Res<String> {
    Ok(mc::msg_hash(&sdk(mc::decode_root_msg(&bytes(data, "data")?))?).to_string())
}

/// The status of a journey from the page's reads (see `McReads`).
pub fn status(r: &Value) -> Res<Value> {
    let o = |k: &str| -> Res<Option<u64>> { if r.get(k).is_none_or(Value::is_null) { Ok(None) } else { n64(r, k).map(Some) } };
    let reads = Reads {
        src_kind: u8::try_from(n64(r, "srcKind")?).map_err(|_| "srcKind")?,
        dst_chain_id: n64(r, "dstChainId")?,
        now: n64(r, "now")?,
        exited_at: o("exitedAt")?,
        pushed_at: o("pushedAt")?,
        proven_at: o("provenAt")?,
        game_created_at: o("gameCreatedAt")?,
        game_resolved_at: o("gameResolvedAt")?,
        game_status: o("gameStatus")?.map(|x| x as u8),
        finality_delay: o("finalityDelay")?.unwrap_or(0),
        maturity_delay: o("maturityDelay")?.unwrap_or(0),
        hub_arrived_at: o("hubArrivedAt")?,
        forwarded_at: o("forwardedAt")?,
        delivered: r.get("delivered").and_then(Value::as_bool).unwrap_or(false),
        foreign_at: o("foreignAt")?,
        claim_delay: o("claimDelay")?.unwrap_or(0),
        ring_step: o("ringStep")?.unwrap_or(0),
        claimed: r.get("claimed").and_then(Value::as_bool).unwrap_or(false),
    };
    let st = mc::assess(&reads);
    Ok(json!({"phase": st.phase.name(), "actor": st.actor.name(), "next": st.next, "eta": st.eta, "source": st.source, "doItMyself": st.do_it_myself}))
}

/// Part 1 as the SDK's ABI reads it: `(t, h, x)` (an exit's `transactPart1Exit` or a plain `transactPart1`).
fn decode_part1(c1: &[u8]) -> Res<(IP00lX::TxArgs, IP00lX::ExtHead, Option<IP00lX::Exit>)> {
    if c1.get(..4) == Some(&IP00lX::transactPart1ExitCall::SELECTOR[..]) {
        let c = IP00lX::transactPart1ExitCall::abi_decode(c1).map_err(|e| format!("part 1 (exit): {e}"))?;
        return Ok((c.t, c.h, Some(c.x)));
    }
    let c = IP00lX::transactPart1Call::abi_decode(c1).map_err(|e| format!("part 1: {e}"))?;
    Ok((c.t, c.h, None))
}

/// `part1State(t, h, ext)` calldata for a spend's part 1: the p00l runs the verifier's part 1 as a
/// read and returns what part 1 stored the hash of, which part 2 carries. `ext`: the spend's extHash.
pub fn part1_state(part1: &str, ext: &str) -> Res<String> {
    let (t, h, _) = decode_part1(&bytes(part1, "part1")?)?;
    Ok(Bytes::from(IP00lX::part1StateCall { t, h, ext: uint(ext, "extHash")? }.abi_encode()).to_string())
}

/// Part 2 with the state filled in (the wallet module leaves it empty): `state` is the
/// `part1State` answer, decoded (`mcDecodeReturn("part1State", …)`).
pub fn with_state(part2: &str, state: &str) -> Res<String> {
    let c2 = bytes(part2, "part2")?;
    let st: Bytes = bytes(state, "state")?.into();
    let out = if c2.get(..4) == Some(&IP00lX::transactPart2ExitCall::SELECTOR[..]) {
        let mut c = IP00lX::transactPart2ExitCall::abi_decode(&c2).map_err(|e| format!("part 2 (exit): {e}"))?;
        c.state = st;
        c.abi_encode()
    } else {
        let mut c = IP00lX::transactPart2Call::abi_decode(&c2).map_err(|e| format!("part 2: {e}"))?;
        c.state = st;
        c.abi_encode()
    };
    Ok(Bytes::from(out).to_string())
}

/// The wallet module's spend (`PoolSession.exit` / `claim`: `{split: {calldata1}, publicValues,
/// extHash}`) against the SDK, as `p00r mc` checks it before sending (crates/p00r-cli/src/mc_p2.rs):
/// part 1 decodes with the SDK's ABI, and the public values the p00l will build from that very call
/// (`public_values` of its own arguments; the extHash by `ext_hash`, or `exit_hash` for an exit) are
/// the proof's, and so is the extHash. Returns the extHash (decimal) and what part 1 names.
pub fn check_spend(out: &Value, chain_id: u64, pool: &str) -> Res<Value> {
    let pool = address(pool, "pool")?;
    let c1 = out.get("split").and_then(|s| s.get("calldata1")).and_then(Value::as_str).ok_or("split.calldata1: missing")?;
    let (t, h, x) = decode_part1(&bytes(c1, "calldata1")?)?;
    let ext = match &x {
        Some(x) => mc::exit_hash(chain_id, pool, &h, x),
        None => mc::ext_hash(chain_id, pool, &h),
    };
    let (w0, w1, fee) = (U256::from(h.withdraw0.to::<u128>()), U256::from(h.withdraw1.to::<u128>()), U256::from(h.fee.to::<u128>()));
    let (out0, out1) = if h.feeSlot == 0 { (w0 + fee, w1) } else { (w0, w1 + fee) };
    let pv: Vec<u64> = mc::public_values(&t, out0, out1, ext).iter().map(|v| v.to::<u64>()).collect();
    let theirs: Vec<u64> = out.get("publicValues").and_then(Value::as_array).ok_or("publicValues: missing")?.iter().map(|v| v.as_u64().unwrap_or(u64::MAX)).collect();
    if pv != theirs {
        return Err("the wallet module's public values are not the SDK's for its own calldata: stopped before sending".into());
    }
    let theirs_ext = out.get("extHash").and_then(Value::as_str).map(|e| uint(e, "extHash")).transpose()?;
    if theirs_ext != Some(ext) {
        return Err("the wallet module's extHash is not the SDK's: stopped before sending".into());
    }
    Ok(json!({
        "extHash": ext.to_string(), "recipient": h.recipient.to_string(), "executor": h.executor.to_string(),
        "withdraw0": h.withdraw0.to_string(), "deadline": h.deadline.to_string(),
        "exit": x.map(|x| json!({"destChainId": x.destChainId.to_string(), "destPool": x.destPool.to_string(), "pB": x.pB.to_string(), "carryFee": x.carryFee.to_string()})),
    }))
}

pub fn digest(h: &str) -> Res<String> {
    Ok(mc::digest(b32(h, "hash")?).to_string())
}

pub fn foreign_root_index(route: u8, slot: u64) -> String {
    mc::foreign_root_index(route, slot).to_string()
}

pub fn carry_fee(value: &str, permille: &str) -> Res<String> {
    let v = u128::try_from(uint(value, "value")?).map_err(|_| "value: too large")?;
    let p = u128::try_from(uint(permille, "permille")?).map_err(|_| "permille: too large")?;
    Ok(mc::carry_fee(v, p).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v() -> Value {
        serde_json::from_str(include_str!("../../p00r-sdk/tests/vectors/mc-v1.json")).unwrap()
    }

    #[test]
    fn the_vectors() {
        let vv = v();
        let p = pilot(None).unwrap();
        assert_eq!(p["hub"], vv["pilot"]["11155111"]["P00lHubL1"]);
        assert_eq!(p["base"]["pool"], vv["pilot"]["84532"]["PrivatePoolV2X"]);
        assert_eq!(p["arb"]["tokens"]["mUSD"], vv["pilot"]["421614"]["mUSD"]);
        for d in vv["derive"].as_array().unwrap() {
            assert_eq!(derive(d["seed"].as_str().unwrap(), d["label"].as_str().unwrap(), d["index"].as_u64().unwrap() as u32).unwrap(), d["out"].as_str().unwrap());
        }
        for sp in vv["spends"].as_array().unwrap() {
            let plan = plan_spend(&sp["params"]).unwrap();
            assert_eq!(plan["part1"], sp["part1"]);
            assert_eq!(plan["part2"], sp["part2"]);
            assert_eq!(plan["extHash"], sp["extHash"]);
        }
        let c = &vv["calldata"];
        assert_eq!(call("approve", &c["approve"]["args"]).unwrap(), c["approve"]["out"].as_str().unwrap());
        assert_eq!(call("deposit", &c["deposit"]["args"]).unwrap(), c["deposit"]["out"].as_str().unwrap());
        assert_eq!(call("push", &c["push"]["args"]).unwrap(), c["push"]["out"].as_str().unwrap());
        let mut f = c["forward"]["args"].clone();
        f["message"] = vv["rootMsg"]["receiveFromL2"].clone();
        assert_eq!(call("forward", &f).unwrap(), c["forward"]["out"].as_str().unwrap());
        let fin = json!({"withdrawal": vv["withdrawal"], "submitter": c["opFinalizeExternal"]["args"]["submitter"]});
        assert_eq!(call("opFinalizeExternal", &fin).unwrap(), c["opFinalizeExternal"]["out"].as_str().unwrap());
        let ex = json!({"proof": c["arbExecute"]["args"]["proof"], "message": vv["arbMessage"]});
        assert_eq!(call("arbExecute", &ex).unwrap(), c["arbExecute"]["out"].as_str().unwrap());
        assert_eq!(msg_hash(vv["rootMsg"]["receiveFromL2"].as_str().unwrap()).unwrap(), vv["rootMsg"]["msgHash"].as_str().unwrap());
        for (k, want) in [("exited", "Exited"), ("rootPushed", "RootPushed"), ("opMessagePassed", "OpMessage"), ("mockMessagePassed", "OpMessage"), ("arbL2ToL1Tx", "ArbMessage"), ("mockL2ToL1Tx", "ArbMessage"), ("foreignRoot", "ForeignRoot"), ("deposited", "Deposited"), ("transactBegun", "TransactBegun")] {
            let l = &vv["logs"][k];
            let t: Vec<String> = l["topics"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
            let e = decode_log(&t, l["data"].as_str().unwrap()).unwrap().unwrap();
            assert_eq!(e["event"], want, "{k}");
            if let Some(h) = l["want"].get("msgHash") {
                assert_eq!(&e["rootMsg"]["msgHash"], h, "{k}");
            }
        }
        for c in vv["status"].as_array().unwrap() {
            let st = status(&c["reads"]).unwrap();
            assert_eq!(st["phase"], c["phase"]);
            assert_eq!(st["actor"], c["actor"]);
            assert_eq!(st["eta"], c["eta"]);
            assert_eq!(st["doItMyself"], c["doItMyself"]);
        }
    }

    /// The card's split spend: the module's output checked against the SDK (the vectors' four
    /// spends pass; another chain, p00l, public value or extHash is refused), `part1State` built
    /// from part 1 with the same (t, h), and part 2 with the state put back.
    #[test]
    fn split_spends() {
        let vv = v();
        for sp in vv["spends"].as_array().unwrap() {
            let p = &sp["params"];
            let plan = plan_spend(p).unwrap();
            let pv: Vec<Value> = plan["publicValues"].as_array().unwrap().iter().map(|x| json!(x.as_str().unwrap().parse::<u64>().unwrap())).collect();
            let out = json!({"split": {"calldata1": plan["part1"]}, "publicValues": pv, "extHash": plan["extHash"]});
            let (chain, pool) = (p["chainId"].as_u64().unwrap(), p["pool"].as_str().unwrap());
            let ok = check_spend(&out, chain, pool).unwrap();
            assert_eq!(ok["extHash"], plan["extHash"]);
            assert_eq!(ok["exit"].is_null(), p["exit"].is_null());
            assert!(check_spend(&out, chain + 1, pool).is_err(), "another chain");
            assert!(check_spend(&out, chain, "0x00000000000000000000000000000000000000aa").is_err(), "another p00l");
            let mut bad = out.clone();
            bad["publicValues"][3] = json!(bad["publicValues"][3].as_u64().unwrap() ^ 1);
            assert!(check_spend(&bad, chain, pool).is_err(), "a public value");
            let mut bad = out.clone();
            bad["extHash"] = json!("7");
            assert!(check_spend(&bad, chain, pool).is_err(), "the extHash");
            let q = part1_state(plan["part1"].as_str().unwrap(), plan["extHash"].as_str().unwrap()).unwrap();
            assert_eq!(call("part1State", &json!({"part1": plan["part1"], "extHash": plan["extHash"]})).unwrap(), q);
            let c = IP00lX::part1StateCall::abi_decode(&bytes(&q, "q").unwrap()).unwrap();
            let (t, h, _) = decode_part1(&bytes(plan["part1"].as_str().unwrap(), "p1").unwrap()).unwrap();
            assert_eq!((c.t.root, c.t.nullifiers, c.h.recipient, c.h.deadline), (t.root, t.nullifiers, h.recipient, h.deadline));
            assert_eq!(c.ext.to_string(), plan["extHash"].as_str().unwrap());
            assert_eq!(with_state(plan["part2"].as_str().unwrap(), plan["state"].as_str().unwrap()).unwrap(), plan["part2"].as_str().unwrap());
            assert_ne!(with_state(plan["part2"].as_str().unwrap(), "0x").unwrap(), plan["part2"].as_str().unwrap());
        }
        let st = format!("0x{:064x}{:064x}{}", 32, 3, "abcdef".to_string() + &"0".repeat(58));
        assert_eq!(decode_return("part1State", &st).unwrap(), json!("0xabcdef"));
        assert!(check_spend(&json!({}), 1, "0x00000000000000000000000000000000000000aa").is_err());
    }

    #[test]
    fn reads_and_refusals() {
        assert!(call("nope", &json!({})).is_err());
        assert!(call("push", &json!({"destChainId": 1})).is_err());
        let r = decode_return("currentRoot", &format!("0x{:064x}{:064x}", 7, 3)).unwrap();
        assert_eq!(r, json!({"root": "7", "rootIndex": "3"}));
        assert_eq!(decode_return("arrivedAt", &format!("0x{:064x}", 99)).unwrap(), json!(99));
        assert!(decode_return("currentRoot", "0x00").is_err());
        assert_eq!(foreign_root_index(1, 7), mc::foreign_root_index(1, 7).to_string());
        assert_eq!(carry_fee("100000000", "1").unwrap(), "100000");
    }
}
