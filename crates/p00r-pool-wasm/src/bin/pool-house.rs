// SPDX-License-Identifier: MIT OR Apache-2.0
//! `pool-house`: the house's pool wallet for the S0 swap desk (roadmap B5c; **local testing and
//! test networks only, unaudited, nothing here holds value**). The same Rust wallet the visitor's
//! tab runs (this crate's [`Session`], on the hash-based pool `PrivatePoolV2`), built natively,
//! as a helper process the worker's `swap-desk` role drives over its stdin and stdout, one JSON
//! object per line each way. So the worker gains no proving stack of its own.
//!
//! Requests (`id` is echoed back):
//! - `{"cmd":"open","seed":"0x…64 bytes","account":0,"chainId":N,"pool":"0x…","birthday":N}`
//! - `{"cmd":"ingest","logs":[eth_getLogs output, in chain order, each once]}`
//! - `{"cmd":"state"}`
//! - `{"cmd":"depositNote","asset":N,"amount":"…","rseed":"0x…32 bytes","to":"p00rpool1…"?}`
//! - `{"cmd":"templateNote","rseed":"0x…32 bytes","to":"p00rpool1…"}` (p00rnames: a one-time
//!   receiver's template note, asset 0 and value 0; no `open` needed, the resolver holds no seed)
//! - `{"cmd":"address","address":"p00rpool1…"}`: its kind, short form and registry `addrHash` (no `open`)
//! - `{"cmd":"registryFields","address":"p00rpool1…"}`: what `P00lKeyRegistry.publish` takes
//!   (`pk`, `kpk`, `ekHash`, `ek`, `addrHash`, `short`) for a version-4 address (no `open`)
//! - `{"cmd":"transact","request":{…as Session::transact},"entropy":"0x…96 bytes"}`: the answer
//!   carries `calldata`, the exact `transact` calldata to send. With `"split":true` in the request
//!   (the P2 split pool `PrivatePoolV2Split`, DECISIONS 2026-12-07) it also carries `split`: the
//!   proof cut at the median of its query indices and the two calls, `calldata1`
//!   (`transactPart1`) and `calldata2` (`transactPart2` with an empty `state`), exactly what the
//!   tab gives the pool relayer; the sender reads `state` with the pool's `part1State` and fills
//!   it in (crates/p00r-worker/src/swapdesk.rs `send_split`).
//!
//! **Parameters.** The default build proves for today's `PoolStarkVerifier`. Configuration P2
//! (ROADMAP-post-quantum-v0.3 §4, `PoolStarkVerifierP2`, the split pool's verifier) is the same
//! feature the WASM build takes with POOL_PARAMS=p2 (`build.sh`), in its own target directory:
//! `cargo build --release --locked --bin pool-house --features p00r-pool-stark/params-p2
//! --target-dir target/p2`. `open` answers which one this binary is (`params`: `default` or `p2`,
//! and `queries`), so the desk refuses a helper that cannot prove for its pool.
//!
//! Answers: `{"id":…,"ok":true,…}` or `{"id":…,"ok":false,"error":"…"}`. The seed never leaves
//! this process and is never written; the notes' random bytes are the caller's, the proof's
//! blinding rows the operating system's.

use p00r_pool_wasm::*;
use serde_json::{json, Value};
use std::io::{BufRead, Write};

fn main() {
    let stdin = std::io::stdin();
    let mut out = std::io::stdout();
    let mut session: Option<Session> = None;
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let (id, res) = match serde_json::from_str::<Value>(&line) {
            Ok(v) => (v["id"].clone(), handle(&v, &mut session)),
            Err(e) => (Value::Null, Err(format!("bad json: {e}"))),
        };
        let mut a = match res {
            Ok(Value::Object(m)) => Value::Object(m),
            Ok(other) => json!({ "value": other }),
            Err(e) => json!({ "ok": false, "error": e }),
        };
        if a.get("ok").is_none() {
            a["ok"] = json!(true);
        }
        a["id"] = id;
        if writeln!(out, "{a}").and_then(|_| out.flush()).is_err() {
            break;
        }
    }
}

/// Which proof parameters this binary was built with: `p2` (46 queries, `PoolStarkVerifierP2`)
/// or `default` (today's `PoolStarkVerifier`).
fn params() -> &'static str {
    if PROOF_LABEL == P2_LABEL {
        "p2"
    } else {
        "default"
    }
}

fn handle(v: &Value, session: &mut Option<Session>) -> Res<Value> {
    let num = |k: &str| v[k].as_u64().ok_or_else(|| format!("{k}: a number"));
    match v["cmd"].as_str().unwrap_or("") {
        "open" => {
            let mut seed = unhex(v["seed"].as_str().unwrap_or(""), "seed")?;
            if seed.len() != 64 {
                seed.fill(0);
                return Err("seed: 64 bytes (a BIP 39 seed)".into());
            }
            let pool = address_in(v["pool"].as_str().unwrap_or(""))?;
            let s = Session::new(&seed, num("account").unwrap_or(0) as u32, num("chainId")?, pool, num("birthday")?);
            seed.fill(0);
            let s = s?;
            let a = s.address().encode();
            *session = Some(s);
            Ok(json!({ "address": a, "params": params(), "queries": p00r_pool_stark::config::PARAMS.num_queries }))
        }
        "ingest" => {
            let s = session.as_mut().ok_or("open first")?;
            let n = s.ingest(&logs_from_json(&v["logs"])?)?;
            Ok(json!({ "events": n, "state": s.state() }))
        }
        "state" => Ok(json!({ "state": session.as_ref().ok_or("open first")?.state() })),
        "depositNote" => {
            let s = session.as_ref().ok_or("open first")?;
            let rseed: [u8; 32] = unhex(v["rseed"].as_str().unwrap_or(""), "rseed")?.try_into().map_err(|_| "rseed: 32 bytes")?;
            let amount: u128 = v["amount"].as_str().unwrap_or("").parse().map_err(|_| "amount: a decimal string")?;
            let to = match v["to"].as_str() {
                Some(t) if !t.is_empty() => Some(pool_address(t)?),
                _ => None,
            };
            let (p, ct) = s.deposit_note(to, num("asset")? as u32, amount, &rseed)?;
            Ok(json!({ "p": d_hex(&p), "ciphertext": hex(&ct) }))
        }
        // p00rnames' resolver (crates/p00r-worker/src/names.rs): a one-time receiver's template
        // note to the owner's version-4 address. No wallet is opened: no seed, no session.
        "templateNote" => {
            let rseed: [u8; 32] = unhex(v["rseed"].as_str().unwrap_or(""), "rseed")?.try_into().map_err(|_| "rseed: 32 bytes")?;
            let to = pool_address(v["to"].as_str().unwrap_or(""))?;
            let (p, ct) = template_note(&to, &rseed)?;
            Ok(json!({ "p": d_hex(&p), "ciphertext": hex(&ct) }))
        }
        // What an address is: its short form and the registry's `addrHash` (parse_address_json).
        "address" => parse_address_json(v["address"].as_str().unwrap_or("")),
        // What `P00lKeyRegistry.publish` takes for a version-4 address (registry_fields).
        "registryFields" => Ok(registry_fields(&pool_address(v["address"].as_str().unwrap_or(""))?)),
        "transact" => {
            let s = session.as_ref().ok_or("open first")?;
            let mut entropy = unhex(v["entropy"].as_str().unwrap_or(""), "entropy")?;
            let r = request_from_json(&v["request"], &entropy);
            entropy.fill(0);
            let r = r?;
            let t = std::time::Instant::now();
            let mut out = s.transact(&r)?;
            out["proveMs"] = json!(t.elapsed().as_millis() as u64);
            Ok(out)
        }
        c => Err(format!("unknown cmd {c:?}")),
    }
}
