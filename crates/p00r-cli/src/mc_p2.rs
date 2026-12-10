//! `p00r mc` on a p00l that verifies real P2 proofs (the visitor profile,
//! an internal record; **stage: private testnet, local testing first**):
//! the deposit's note, the exit and the claim are the wallet module's (`p00r_pool_wasm`: the same
//! prover the p00ls tab runs), proven here, checked against the SDK's ABI and public values, then
//! sent as two parts each by the visitor's own key (no relayer fee). The stand-in path
//! (`super::spend`) stays for the deployed pilot.
//!
//! **The journey's p00l key.** The notes belong to a one-time p00l key derived from the journey's
//! seed ([`journey_pool_seed`]), not to the words' p00l wallet: the claim can be made from the
//! record alone (as on the pilot), and two journeys share no key. A claim kept in the p00l (no
//! `--to-addr`) stays under that key: the record holds what spends it.

use super::*;
use p00r_pool_wasm::Session;
use p00r_pool_wasm::keys::{pack, unpack};
use p00r_pool_wasm::mc::{ClaimRequest, ExitRequest};
use p00r_sdk::mc::abi::IP2;
use zeroize::Zeroize;

/// Part 2's gas when the node cannot estimate it yet (a lagging public node that does not see
/// part 1): P2's part 2 measured 4.17 M (RECORD-p2-split-2026-12-07) plus an exit's outbox record,
/// with margin.
const PART2_GAS_P2: u64 = 7_000_000;

/// The largest signed transaction a chain takes: Arbitrum Nitro's sequencer refuses one over
/// `max-tx-data-size`, default 95,000 B, counted on the whole signed transaction
/// (`execution/gethexec/sequencer.go`); geth's and reth's txpools refuse one over 131,072 B
/// (an internal record §1).
pub fn max_tx_bytes(chain_id: u64) -> usize {
    if chain_id == mc::ARB_CHAIN { 95_000 } else { 131_072 }
}

/// A bound on what signing adds to a call in a type-2 transaction (about 170 B: the fields, the
/// RLP headers and the signature; the test below measures it).
const SIGNED_OVERHEAD: usize = 256;

/// What part 2 gains when its state is filled in: the verifier's 26 words.
const STATE_BYTES: usize = 26 * 32;

/// Both parts fit the chain, checked before part 1 is sent: a part 2 the node refuses after part 1
/// landed would lock the notes and spend part 1's gas on every new attempt.
pub fn check_sizes(chain_id: u64, what: &str, c1: usize, c2: usize) -> Result<(), String> {
    let max = max_tx_bytes(chain_id);
    for (part, n) in [(1, c1 + SIGNED_OVERHEAD), (2, c2 + STATE_BYTES + SIGNED_OVERHEAD)] {
        if n > max {
            return Err(format!(
                "the {what}'s part {part} would be about {n} B signed, over the {max} B {} takes: nothing sent, no note locked. \
                 Run the command again (a new proof is a few hundred bytes different) or see an internal record",
                mc::chain_name(chain_id)
            ));
        }
    }
    Ok(())
}

/// The journey's one-time p00l key: 64 bytes, `keccak256("p00rtal-mc-journey-pool-key-v1" ‖ seed ‖ i)`
/// for i = 0, 1 (the input `SpendingKey::from_seed` takes).
pub fn journey_pool_seed(seed: &B256) -> [u8; 64] {
    let mut out = [0u8; 64];
    for i in 0..2u8 {
        let mut b = b"p00rtal-mc-journey-pool-key-v1".to_vec();
        b.extend_from_slice(seed.as_slice());
        b.push(i);
        out[32 * i as usize..32 * (i as usize + 1)].copy_from_slice(&p00r_pool_stark::note::keccak(&b));
        b.zeroize();
    }
    out
}

fn session(seed: &B256, chain_id: u64, pool: Address, from_block: u64) -> Result<Session, String> {
    let mut s = journey_pool_seed(seed);
    let r = Session::new(&s, 0, chain_id, pool.into_array(), from_block);
    s.zeroize();
    r
}

fn entropy<const N: usize>() -> Result<[u8; N], String> {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).map_err(|e| format!("entropy: {e}"))?;
    Ok(b)
}

/// The deposit's note to the journey's key: `(p, ciphertext)` for `deposit`. Its rseed is derived
/// from the seed (`keccak256(seed ‖ "deposit/rseed")`), so a rerun makes the same note.
pub fn deposit_note(seed: &B256, chain_id: u64, pool: Address, asset_id: u32, amount: u128) -> Result<(U256, Vec<u8>), String> {
    let s = session(seed, chain_id, pool, 0)?;
    let mut b = seed.to_vec();
    b.extend_from_slice(b"deposit/rseed");
    let rseed = p00r_pool_stark::note::keccak(&b);
    let (p, ct) = s.deposit_note(None, asset_id, amount, &rseed)?;
    Ok((U256::from_be_bytes(pack(&p)), ct))
}

/// Whether the p00l's verifier is the real P2 one; the stand-in answers `WHAT()`.
pub fn is_p2(ch: &Chain, verifier: Address) -> Result<bool, String> {
    if !ch.view(verifier, IStandIn::WHATCall {}).unwrap_or_default().is_empty() {
        return Ok(false);
    }
    let n = ch.view(verifier, IP2::NUM_PUBLIC_VALUESCall {})?;
    let q = ch.view(verifier, IP2::CONFIG_NUM_QUERIESCall {})?;
    if n != U256::from(58) || q != U256::from(46) {
        return Err(format!("the p00l's verifier {verifier} on {} is neither the pilot's stand-in nor configuration P2 ({n} public values, {q} queries)", ch.name()));
    }
    Ok(true)
}

/// A p00l's logs from its `fromBlock` to the head, as the wallet module reads them.
fn pool_logs(ch: &Chain, addr: Address, topics: Value, from: u64) -> Result<Vec<p00r_pool_wasm::abi::RawLog>, String> {
    let head = ch.head()?.0;
    let v = ch.logs(addr, topics, from, head)?;
    p00r_pool_wasm::logs_from_json(&Value::Array(v))
}

fn u32s(v: &Value) -> Vec<u32> {
    v.as_array().map(|a| a.iter().filter_map(|x| x.as_u64().map(|x| x as u32)).collect()).unwrap_or_default()
}

fn bytes_of(v: &Value, what: &str) -> Result<Vec<u8>, String> {
    unhex(v.as_str().ok_or_else(|| format!("{what}: missing"))?).map_err(|e| format!("{what}: {e}"))
}

/// Part 1 as the SDK's ABI reads it: `(t, h, x)`.
fn decode_part1(c1: &[u8]) -> Result<(IP00lX::TxArgs, IP00lX::ExtHead, Option<IP00lX::Exit>), String> {
    if c1.get(..4) == Some(&IP00lX::transactPart1ExitCall::SELECTOR[..]) {
        let c = IP00lX::transactPart1ExitCall::abi_decode(c1).map_err(|e| format!("part 1 (exit): {e}"))?;
        return Ok((c.t, c.h, Some(c.x)));
    }
    let c = IP00lX::transactPart1Call::abi_decode(c1).map_err(|e| format!("part 1: {e}"))?;
    Ok((c.t, c.h, None))
}

/// The wallet module's spend against the SDK: its part 1 decodes with the SDK's ABI, and the
/// public values the p00l will build from it (`mc::public_values` of the call's own arguments,
/// its extHash or exit hash by `mc::ext_hash` / `mc::exit_hash`) are the ones the proof was made
/// and verified for. Returns the extHash.
pub fn check_against_sdk(out: &Value, chain_id: u64, pool: Address) -> Result<U256, String> {
    let c1 = bytes_of(&out["split"]["calldata1"], "calldata1")?;
    let (t, h, x) = decode_part1(&c1)?;
    let ext = match &x {
        Some(x) => mc::exit_hash(chain_id, pool, &h, x),
        None => mc::ext_hash(chain_id, pool, &h),
    };
    let (w0, w1, fee) = (U256::from(h.withdraw0.to::<u128>()), U256::from(h.withdraw1.to::<u128>()), U256::from(h.fee.to::<u128>()));
    let (out0, out1) = if h.feeSlot == 0 { (w0 + fee, w1) } else { (w0, w1 + fee) };
    let pv: Vec<u32> = mc::public_values(&t, out0, out1, ext).iter().map(|v| v.to::<u32>()).collect();
    if pv != u32s(&out["publicValues"]) {
        return Err("the wallet module's public values are not the SDK's for its own calldata: stopped before sending".into());
    }
    if out["extHash"].as_str().and_then(|s| s.parse::<U256>().ok()) != Some(ext) {
        return Err("the wallet module's extHash is not the SDK's: stopped before sending".into());
    }
    Ok(ext)
}

/// What part 1 stored the hash of: the p00l's `part1State(t, h, ext)` (it runs the verifier's
/// part 1 as a read), for part 2.
fn part1_state(ch: &Chain, pool: Address, c1: &[u8], ext: U256) -> Result<Bytes, String> {
    let (t, h, _) = decode_part1(c1)?;
    ch.view(pool, IP00lX::part1StateCall { t, h, ext })
}

/// Part 2 with the state filled in (the wallet module leaves it empty).
pub fn with_state(c2: &[u8], state: Bytes) -> Result<Vec<u8>, String> {
    if c2.get(..4) == Some(&IP00lX::transactPart2ExitCall::SELECTOR[..]) {
        let mut c = IP00lX::transactPart2ExitCall::abi_decode(c2).map_err(|e| format!("part 2 (exit): {e}"))?;
        c.state = state;
        return Ok(c.abi_encode());
    }
    let mut c = IP00lX::transactPart2Call::abi_decode(c2).map_err(|e| format!("part 2: {e}"))?;
    c.state = state;
    Ok(c.abi_encode())
}

/// A spend's two parts with a real proof, resumable as the stand-in's: a part 1 that lapsed is a
/// new attempt (a new proof); a part 1 that landed is finished from the record.
fn spend(cx: &Ctx, jr: &mut Journey, what: &str, chain: u64, pool: Address, prove: &dyn Fn(u64) -> Result<Value, String>) -> Result<Value, String> {
    let ch = cx.chain(chain);
    loop {
        let rec = jr.j[what].clone();
        let attempt = rec["attempt"].as_u64().unwrap_or(0);
        let part1_done = rec["part1"].is_string();
        if part1_done && ch.head()?.1 > rec["until"].as_u64().unwrap_or(0) {
            (cx.say)(&format!("   part 1 of the {what} lapsed its lock before part 2: a new attempt (a new proof)"));
            jr.j[what] = json!({"attempt": attempt + 1});
            jr.save()?;
            continue;
        }
        if !part1_done {
            let dl = ch.head()?.1 + 3600;
            let t = std::time::Instant::now();
            let out = prove(dl)?;
            let ms = t.elapsed().as_millis() as u64;
            let ext = check_against_sdk(&out, chain, pool)?;
            let (n1, n2) = (bytes_of(&out["split"]["calldata1"], "calldata1")?.len(), bytes_of(&out["split"]["calldata2"], "calldata2")?.len());
            check_sizes(chain, what, n1, n2)?;
            (cx.say)(&format!(
                "   {what}: proven and verified here in {:.1} s (P2 STARK, {} B; part 1 {} B, part 2 {} B); public values = the SDK's",
                ms as f64 / 1000.0,
                out["args"]["proofBytes"],
                out["split"]["part1Bytes"],
                out["split"]["part2Bytes"]
            ));
            jr.j[what] = json!({"attempt": attempt, "proofs": "p2", "deadline": dl, "proveMs": ms, "extHash": ext.to_string(),
                "root": out["args"]["root"], "rootIndex": out["args"]["rootIndex"], "nullifiers": out["args"]["nullifiers"],
                "part1Bytes": out["split"]["part1Bytes"], "part2Bytes": out["split"]["part2Bytes"],
                "calldata1": out["split"]["calldata1"], "calldata2": out["split"]["calldata2"]});
            jr.save()?;
            let c1 = bytes_of(&out["split"]["calldata1"], "calldata1")?;
            let rc = send_step(cx, jr, &format!("{what} part 1"), chain, pool, &c1, U256::ZERO, None)?;
            let until = logs_of(&rc, pool).find_map(|(t, d)| mc::decode_transact_begun(&t, &d).ok().flatten()).map(|x| x.1).ok_or("part 1 left no TransactBegun")?;
            jr.j[what]["part1"] = json!(rc["transactionHash"]);
            jr.j[what]["part1Gas"] = json!(num(&rc["gasUsed"]).unwrap_or(0));
            jr.j[what]["until"] = json!(until);
            jr.save()?;
        }
        let rec = jr.j[what].clone();
        let c1 = bytes_of(&rec["calldata1"], "the record's calldata1")?;
        let c2 = bytes_of(&rec["calldata2"], "the record's calldata2")?;
        let ext: U256 = rec["extHash"].as_str().and_then(|s| s.parse().ok()).ok_or("the record has no extHash")?;
        let state = part1_state(ch, pool, &c1, ext)?;
        let part2 = with_state(&c2, state)?;
        let gas = ch.estimate(cx.key()?.address(), pool, &part2, U256::ZERO).unwrap_or(PART2_GAS_P2);
        let rc = send_step(cx, jr, &format!("{what} part 2"), chain, pool, &part2, U256::ZERO, Some(gas))?;
        let t = ch.block_time(block_of(&rc))?;
        jr.j[what]["tx"] = json!(rc["transactionHash"]);
        jr.j[what]["part2Gas"] = json!(num(&rc["gasUsed"]).unwrap_or(0));
        jr.j[what]["block"] = json!(block_of(&rc));
        jr.j[what]["time"] = json!(t);
        // The calls are kept only until they landed (each about 80 kB).
        if let Some(o) = jr.j[what].as_object_mut() {
            o.remove("calldata1");
            o.remove("calldata2");
        }
        jr.save()?;
        return Ok(rc);
    }
}

/// The exit with a real proof: the journey key's deposit note (scanned from the source p00l's
/// logs), `value + carryFee` to the outbox, the route note to the same key on the destination.
pub fn exit(cx: &Ctx, jr: &mut Journey, src: &Spoke, dst: &Spoke) -> Result<Value, String> {
    let me = cx.key()?.address();
    let seed = jr.seed()?;
    let (value, carry) = (jr.big("value").to::<u128>(), jr.big("carryFee").to::<u128>());
    let (src_aid, dst_aid) = (jr.u("srcAssetId")? as u32, jr.u("dstAssetId")? as u32);
    let ch = cx.chain(src.chain_id);
    let prove = |deadline: u64| -> Result<Value, String> {
        let mut s = session(&seed, src.chain_id, src.pool, src.from_block)?;
        s.ingest(&pool_logs(ch, src.pool, json!([]), src.from_block)?)?;
        let r = s.root().ok_or("the source p00l has no leaf yet")?;
        let onchain = ch.view(src.pool, IP00lX::currentRootCall {})?;
        if U256::from_be_bytes(pack(&r.root)) != onchain.root {
            return Err("the wallet's root of the source p00l is not the p00l's current root (a log missing): try again".into());
        }
        let mut ent = entropy::<128>()?;
        let req = ExitRequest {
            asset: src_aid,
            value,
            carry_fee: carry,
            outbox: src.outbox.into_array(),
            dest_chain_id: dst.chain_id,
            dest_pool: dst.pool.into_array(),
            dest_asset: dst_aid,
            to: None,
            executor: me.into_array(),
            valid_after: 0,
            deadline,
            entropy: ent,
        };
        ent.zeroize();
        s.exit(&req)
    };
    spend(cx, jr, "exit", src.chain_id, src.pool, &prove)
}

/// The claim with a real proof: the route's leaves from the source outbox's `Exited` logs, the
/// journey key's route note among them, the carried root (`currentForeignRoot`); paid out to
/// `recipient`, or kept in the destination p00l under the journey key.
pub fn claim(cx: &Ctx, jr: &mut Journey, route: u8, recipient: Option<Address>) -> Result<Value, String> {
    let me = cx.key()?.address();
    let seed = jr.seed()?;
    let src = cx.spoke(jr.src())?.clone();
    let dst = cx.spoke(jr.dst())?.clone();
    let (sch, dch) = (cx.chain(src.chain_id), cx.chain(dst.chain_id));
    let leaf = jr.leaf();
    let prove = |deadline: u64| -> Result<Value, String> {
        let mut s = session(&seed, dst.chain_id, dst.pool, dst.from_block)?;
        // The destination p00l's logs: the nullifiers already spent there.
        s.ingest(&pool_logs(dch, dst.pool, json!([]), dst.from_block)?)?;
        let dest_topic = B256::from(U256::from(dst.chain_id).to_be_bytes::<32>());
        let logs = pool_logs(sch, src.outbox, json!([mc::topics::exited().to_string(), dest_topic.to_string()]), src.from_block)?;
        let r = s.scan_route(&logs, src.chain_id, &src.outbox.into_array())?;
        if r.notes.is_empty() {
            return Err(format!("no route note of this journey among the {} leaves of {} -> {}", r.leaves.len(), mc::chain_name(src.chain_id), mc::chain_name(dst.chain_id)));
        }
        let f = dch.view(dst.pool, IP00lX::currentForeignRootCall { route })?;
        let foreign_root = unpack(&f.root.to_be_bytes::<32>()).ok_or("the carried root is not a canonical digest")?;
        let mut ent = entropy::<96>()?;
        let req = ClaimRequest {
            recipient: recipient.map(|r| r.into_array()),
            executor: me.into_array(),
            valid_after: 0,
            deadline,
            foreign_root,
            root_index: f.rootIndex.to_be_bytes::<32>(),
            leaf,
            entropy: ent,
        };
        ent.zeroize();
        s.claim(&r, &req)
    };
    spend(cx, jr, "claim", dst.chain_id, dst.pool, &prove)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p00r_pool_wasm::abi::{RawLog, SIG_DEPOSITED, tail, topic, w_u};

    /// The wallet module's exit (P2, the journey's key, its deposit note) passes the SDK's check:
    /// part 1 decodes with the SDK's ABI and the SDK's public values of its arguments are the
    /// proof's; another chain, p00l or public value is refused; part 2 takes the state.
    #[test]
    fn a_wallet_module_exit_is_the_sdks() {
        let seed = B256::repeat_byte(7);
        let (chain, pool, outbox) = (84532u64, Address::repeat_byte(0xa1), Address::repeat_byte(0xb2));
        let (dchain, dpool) = (421614u64, Address::repeat_byte(0xa2));
        let tok = [0xf4u8; 20];
        let aid = p00r_pool_wasm::mc::asset_id(chain, &pool.into_array(), &tok);
        let did = p00r_pool_wasm::mc::asset_id(dchain, &dpool.into_array(), &tok);
        let (p, ct) = deposit_note(&seed, chain, pool, aid, 1_000_000_000).unwrap();
        assert_eq!(deposit_note(&seed, chain, pool, aid, 1_000_000_000).unwrap().0, p, "a rerun makes the same note");
        let pd = unpack(&p.to_be_bytes::<32>()).unwrap();
        let cm = p00r_pool_wasm::deposit_commitment(aid, 1_000_000_000, &pd, 0);
        let mut d = vec![];
        for x in [w_u(1_000_000_000), pack(&cm), w_u(0), w_u(1), w_u(5 * 32)] {
            d.extend(x);
        }
        d.extend(tail(&ct));
        let mut s = session(&seed, chain, pool, 1).unwrap();
        s.ingest(&[RawLog { block: 2, topics: vec![topic(SIG_DEPOSITED), w_u(aid as u128)], data: d }]).unwrap();
        let req = ExitRequest {
            asset: aid,
            value: 100_000_000,
            carry_fee: 100_000,
            outbox: outbox.into_array(),
            dest_chain_id: dchain,
            dest_pool: dpool.into_array(),
            dest_asset: did,
            to: None,
            executor: [0x11; 20],
            valid_after: 0,
            deadline: 1_900_000_000,
            entropy: [3u8; 128],
        };
        let out = s.exit(&req).unwrap();
        let ext = check_against_sdk(&out, chain, pool).unwrap();
        assert_eq!(out["extHash"].as_str().unwrap().parse::<U256>().unwrap(), ext);
        assert!(check_against_sdk(&out, dchain, pool).is_err());
        assert!(check_against_sdk(&out, chain, dpool).is_err());
        let mut bad = out.clone();
        bad["publicValues"][3] = json!(bad["publicValues"][3].as_u64().unwrap() ^ 1);
        assert!(check_against_sdk(&bad, chain, pool).is_err());
        let c2 = bytes_of(&out["split"]["calldata2"], "c2").unwrap();
        let full = with_state(&c2, Bytes::from(vec![9u8; 40])).unwrap();
        let c = IP00lX::transactPart2ExitCall::abi_decode(&full).unwrap();
        assert_eq!(c.state.as_ref(), &[9u8; 40][..]);
        assert_ne!(journey_pool_seed(&seed), journey_pool_seed(&B256::repeat_byte(8)), "two journeys share no key");
    }

    /// Signing adds at most SIGNED_OVERHEAD to a call, even with every field at its widest.
    #[test]
    fn signing_adds_less_than_the_overhead_bound() {
        let key = p00r_sdk::key::Signer::from_bytes(&[0x42; 32]).unwrap();
        let data = vec![0xa5u8; 80_324];
        let tx = crate::evmtx::Tx {
            chain_id: u64::MAX,
            nonce: u64::MAX,
            max_priority_fee_per_gas: u128::MAX,
            max_fee_per_gas: u128::MAX,
            gas: u64::MAX,
            to: Address::repeat_byte(0xff),
            value: U256::MAX,
            data: data.clone(),
        };
        let (raw, _) = tx.sign(&key).unwrap();
        let extra = raw.len() - data.len();
        assert!(extra <= SIGNED_OVERHEAD, "signing added {extra} B");
    }

    /// The claim fixtures (real P2, the visitor set's prover) fit Arbitrum's 95,000 B; a part over
    /// it is refused before anything is sent, part 2 counted with its state; other chains take 131,072 B.
    #[test]
    fn part_sizes_are_checked_per_chain() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts/test/fixtures/stark/mc-visitor");
        for s in ["c1", "c2", "e1", "e2"] {
            let n = |p: &str| std::fs::read(dir.join(format!("{s}.{p}.bin"))).unwrap().len();
            check_sizes(mc::ARB_CHAIN, "claim", n("calldata1"), n("calldata2")).unwrap();
        }
        assert!(check_sizes(mc::ARB_CHAIN, "claim", 95_000 - SIGNED_OVERHEAD, 0).is_ok());
        let e = check_sizes(mc::ARB_CHAIN, "claim", 95_000 - SIGNED_OVERHEAD + 1, 0).unwrap_err();
        assert!(e.contains("part 1") && e.contains("95000 B") && e.contains("nothing sent"), "{e}");
        let e = check_sizes(mc::ARB_CHAIN, "claim", 80_000, 95_000 - SIGNED_OVERHEAD - STATE_BYTES + 1).unwrap_err();
        assert!(e.contains("part 2"), "{e}");
        assert!(check_sizes(mc::BASE_CHAIN, "exit", 120_000, 120_000).is_ok());
        assert!(check_sizes(mc::HUB_CHAIN, "exit", 131_000, 0).is_err());
    }
}
