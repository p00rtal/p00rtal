//! The p00rnames resolver kit for a page or a wallet (`p00r_sdk::resolve`,
//! an internal record; local testing). Sans I/O: `namesResolveStart` says
//! which two `eth_call`s to make, `namesResolveLogs` which `eth_getLogs` (or none), and
//! `namesResolveFinish` checks the answers and returns the name's addresses; `namesPayTo` picks
//! where to pay (p00l > shielded > transparent > EVM unless the wallet says otherwise). Plain JSON
//! in and out, so it runs and is tested natively; `lib.rs` exports each.

use crate::api::{Res, address, b32, bytes};
use alloy_primitives::{B256, hex};
use p00r_sdk::resolve::{self, Log, NameQuery, Resolution, ResolverRef, Target, DEFAULT_PRIORITY};
use serde_json::{Value, json};

fn err(e: resolve::ResolveError) -> String {
    format!("{}: {e}", e.code())
}

fn endings(v: &Value) -> Res<Vec<String>> {
    v.as_array().ok_or("endings: not an array")?.iter().map(|e| e.as_str().map(str::to_ascii_lowercase).ok_or_else(|| "endings: not strings".to_string())).collect()
}

fn query(name: &str, endings_v: &Value) -> Res<NameQuery> {
    resolve::parse_name(name, &endings(endings_v)?).map_err(err)
}

fn h(b: &[u8]) -> String {
    hex::encode_prefixed(b)
}

/// `{label, ending, labelhash, calls: {recordOf: {to, data}, ownerOf: {to, data}}}`.
pub fn start(name: &str, registry: &str, endings_v: &Value) -> Res<Value> {
    let q = query(name, endings_v)?;
    let to = address(registry, "registry")?.to_checksum(None);
    Ok(json!({
        "label": q.label, "ending": q.ending, "labelhash": q.labelhash.to_string(),
        "calls": {
            "recordOf": {"to": to, "data": h(&resolve::record_of_call(q.labelhash))},
            "ownerOf": {"to": to, "data": h(&resolve::owner_of_call(q.labelhash))},
        },
    }))
}

/// The `eth_getLogs` to make after the two calls (`{topics, fromBlock, toBlock}` with 0x block
/// numbers, as JSON-RPC takes them), or `null` when the name does not resolve. Asked for every held
/// record: the `RecordSet` reveals the Zcash address and resolver reference, and its nonce says
/// whether intents followed the set (the resolution's `renewalFilter`). Make both calls and every
/// log read at one block (take `eth_blockNumber` once).
pub fn logs_filter(labelhash: &str, record_of: &str, owner_of: &str) -> Res<Value> {
    let lh = b32(labelhash, "labelhash")?;
    let rec = resolve::decode_record(&bytes(record_of, "recordOf")?).map_err(err)?;
    let owner = resolve::decode_owner(&bytes(owner_of, "ownerOf")?).map_err(err)?;
    if rec.owner.is_zero() || owner.is_zero() {
        return Ok(Value::Null);
    }
    Ok(match resolve::set_filter(lh, &rec) {
        None => Value::Null,
        Some(f) => {
            let b = format!("0x{:x}", f.block);
            json!({"topics": [f.topics[0].to_string(), f.topics[1].to_string()], "fromBlock": b, "toBlock": b})
        }
    })
}

fn log_of(v: &Value) -> Res<Log> {
    let topics = v.get("topics").and_then(Value::as_array).ok_or("log: topics")?.iter().map(|t| b32(t.as_str().unwrap_or(""), "log topic")).collect::<Res<Vec<B256>>>()?;
    Ok(Log { topics, data: bytes(v.get("data").and_then(Value::as_str).ok_or("log: data")?, "log data")? })
}

pub fn resolution_json(r: &Resolution) -> Value {
    json!({
        "label": r.label, "labelhash": r.labelhash.to_string(), "owner": r.owner.to_checksum(None), "expires": r.expires, "generation": r.generation,
        "p00l": r.p00l.map(|x| x.to_string()), "zcashShielded": r.zcash_shielded, "zcashShieldedKind": r.zcash_shielded_kind.map(|k| k.as_str()),
        "zcashTransparent": r.zcash_transparent, "evm": r.evm.map(|a| a.to_checksum(None)),
        "contenthash": r.contenthash.as_deref().map(h), "onion": r.onion.as_deref().map(h), "resolverUrl": r.resolver_url,
        "receivePolicy": r.receive_policy.as_deref().map(h),
        "warnings": r.warnings.iter().map(|w| w.code()).collect::<Vec<_>>(),
        "targets": r.targets().into_iter().map(Target::as_str).collect::<Vec<_>>(),
        "nonce": r.nonce, "setNonce": r.set_nonce, "ownerCheck": r.owner_check.as_str(),
        "renewalFilter": r.renewals_filter().map(|f| json!({"topics": [f.topics[0].to_string(), f.topics[1].to_string()], "fromBlock": format!("0x{:x}", f.from_block)})),
    })
}

/// `{name, endings, recordOf, ownerOf, logs?, renewals?}` (the call answers as 0x hex, the logs
/// as `eth_getLogs` returned them) → the checked resolution, or a thrown `code: reason`. While its
/// `ownerCheck` is `pending` it offers nothing to pay: read `renewalFilter` from its `fromBlock` to
/// the block the two calls were made at and call again with those logs as `renewals`. The values
/// stand only when every intent after their set is found there as a renewal (audit-fable
/// F-NAMES-02); otherwise `changed`: every value is void (the name changed owner, or a log was
/// not answered). `transfers`, the key before, is read as more `renewals`: a caller that still
/// sends `Transferred` logs there gets `changed`, never a payment to a previous owner.
pub fn finish(input: &Value) -> Res<Value> {
    let s = |k: &str| input.get(k).and_then(Value::as_str).ok_or_else(|| format!("{k}: missing or not a string"));
    let q = query(s("name")?, input.get("endings").ok_or("endings: missing")?)?;
    let rec = resolve::decode_record(&bytes(s("recordOf")?, "recordOf")?).map_err(err)?;
    let owner = resolve::decode_owner(&bytes(s("ownerOf")?, "ownerOf")?).map_err(err)?;
    let logs = match input.get("logs") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => v.as_array().ok_or("logs: not an array")?.iter().map(log_of).collect::<Res<Vec<_>>>()?,
    };
    let mut r = resolve::finish(&q, &rec, owner, &logs).map_err(err)?;
    let mut answered = None;
    for k in ["renewals", "transfers"] {
        match input.get(k) {
            None | Some(Value::Null) => {}
            Some(v) => answered.get_or_insert_with(Vec::new).extend(v.as_array().ok_or_else(|| format!("{k}: not an array"))?.iter().map(log_of).collect::<Res<Vec<_>>>()?),
        }
    }
    if let Some(ls) = answered {
        r.apply_renewals(&ls);
    }
    Ok(resolution_json(&r))
}

fn targets(v: Option<&Value>, k: &str) -> Res<Option<Vec<Target>>> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(a) => a
            .as_array()
            .ok_or_else(|| format!("{k}: not an array"))?
            .iter()
            .map(|t| t.as_str().and_then(Target::parse).ok_or_else(|| format!("{k}: p00l, zcashShielded, zcashTransparent or evm")))
            .collect::<Res<Vec<_>>>()
            .map(Some),
    }
}

fn resolution_of(v: &Value) -> Res<Resolution> {
    let o = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
    Ok(Resolution {
        label: o("label").unwrap_or_default(),
        labelhash: b32(&o("labelhash").ok_or("labelhash: missing")?, "labelhash")?,
        owner: address(&o("owner").ok_or("owner: missing")?, "owner")?,
        expires: v.get("expires").and_then(Value::as_u64).unwrap_or(0),
        generation: v.get("generation").and_then(Value::as_u64).unwrap_or(0) as u32,
        nonce: v.get("nonce").and_then(Value::as_u64).unwrap_or(0) as u32,
        set_nonce: v.get("setNonce").and_then(Value::as_u64).map(|n| n as u32),
        updated_block: 0,
        // A resolution without its owner check offers nothing to pay (fail closed).
        owner_check: v.get("ownerCheck").and_then(Value::as_str).and_then(resolve::OwnerCheck::parse).unwrap_or(resolve::OwnerCheck::Pending),
        p00l: o("p00l").map(|x| b32(&x, "p00l")).transpose()?,
        zcash_shielded: o("zcashShielded"),
        zcash_shielded_kind: o("zcashShielded").map(|z| resolve::zcash_kind(&z)),
        zcash_transparent: o("zcashTransparent"),
        evm: o("evm").map(|x| address(&x, "evm")).transpose()?,
        contenthash: None,
        onion: None,
        resolver_url: None,
        receive_policy: None,
        warnings: Vec::new(),
    })
}

/// `resolution` (as `namesResolveFinish` returned it), `opts` `{priority?, supports?}` → the
/// choice `{target, value, public, skippedPrivate}` or `null`.
pub fn pay_to(resolution: &Value, opts: &Value) -> Res<Value> {
    let r = resolution_of(resolution)?;
    let priority = targets(opts.get("priority"), "priority")?.unwrap_or_else(|| DEFAULT_PRIORITY.to_vec());
    let supports = targets(opts.get("supports"), "supports")?.unwrap_or_default();
    Ok(match r.pay_to(&priority, &supports) {
        None => Value::Null,
        Some(c) => json!({"target": c.target.as_str(), "value": c.value, "public": c.public, "skippedPrivate": c.skipped_private}),
    })
}

/// ENSIP-9 / ENSIP-11 `addr(coinType)` of a resolution, as text (or `null`).
pub fn addr(resolution: &Value, coin_type: u32) -> Res<Value> {
    Ok(resolution_of(resolution)?.addr(coin_type).map(Value::String).unwrap_or(Value::Null))
}

/// `resolverRef` bytes → its entries.
pub fn resolver_ref_decode(b: &str) -> Res<Value> {
    let r = ResolverRef::decode(&bytes(b, "resolverRef")?).map_err(err)?;
    Ok(json!({
        "version": r.version, "resolverUrl": r.resolver_url, "contenthash": r.contenthash.as_deref().map(h), "onion": r.onion.as_deref().map(h),
        "pin": r.pin.as_deref().map(h), "zcashTransparent": r.zcash_transparent, "receivePolicy": r.receive_policy.as_deref().map(h),
    }))
}

/// `{resolverUrl?, contenthash?, onion?, pin?, zcashTransparent?}` → `resolverRef` v1 bytes (`0x`
/// when empty). A wallet that publishes `zcashTransparent` must have warned first (design §4).
pub fn resolver_ref_encode(v: &Value) -> Res<String> {
    let o = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
    let b = |k: &str| o(k).map(|x| bytes(&x, k)).transpose();
    let r = ResolverRef {
        version: 1,
        resolver_url: o("resolverUrl"),
        contenthash: b("contenthash")?,
        onion: b("onion")?,
        pin: b("pin")?,
        zcash_transparent: o("zcashTransparent"),
        receive_policy: b("receivePolicy")?,
    };
    Ok(h(&r.encode().map_err(err)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v() -> Value {
        serde_json::from_str(include_str!("../../p00r-sdk/tests/vectors/resolver-v1.json")).unwrap()
    }

    #[test]
    fn the_vectors_resolve_through_the_json_steps() {
        let f = v();
        let reg = f["registry"].as_str().unwrap();
        for c in f["cases"].as_array().unwrap() {
            let name = c["name"].as_str().unwrap();
            let st = start(name, reg, &f["endings"]).unwrap();
            assert_eq!(&st["calls"]["recordOf"]["data"].as_str().unwrap()[..10], f["selectors"]["recordOf"].as_str().unwrap());
            let lf = logs_filter(st["labelhash"].as_str().unwrap(), c["recordOf"].as_str().unwrap(), c["ownerOf"].as_str().unwrap()).unwrap();
            // Every held, unexpired record's RecordSet is asked for (for its nonce).
            assert_eq!(lf.is_null(), c["logFilter"].is_null(), "{}", c["case"]);
            if !c["logFilter"].is_null() {
                assert_eq!(lf["topics"], c["logFilter"]["topics"]);
                assert_eq!(lf["fromBlock"].as_str().unwrap(), format!("0x{:x}", c["logFilter"]["block"].as_u64().unwrap()));
            }
            // Every vector case was set at its latest intent: no renewal is needed.
            let input = json!({"name": name, "endings": f["endings"], "recordOf": c["recordOf"], "ownerOf": c["ownerOf"], "logs": c["logs"], "renewals": []});
            match c.get("error") {
                Some(e) => assert!(finish(&input).unwrap_err().starts_with(e.as_str().unwrap()), "{}", c["case"]),
                None => {
                    let r = finish(&input).unwrap();
                    for k in ["label", "labelhash", "owner", "expires", "generation", "p00l", "zcashShielded", "zcashShieldedKind", "zcashTransparent", "evm", "contenthash", "onion", "resolverUrl", "warnings"] {
                        assert_eq!(r[k], c["resolution"][k], "{} {k}", c["case"]);
                    }
                    for p in c["payTo"].as_array().unwrap() {
                        let opts = json!({"priority": p["priority"], "supports": p["supports"]});
                        assert_eq!(pay_to(&r, &opts).unwrap(), p["choice"], "{} {p}", c["case"]);
                    }
                    for (coin, want) in c["addr"].as_object().unwrap() {
                        assert_eq!(addr(&r, coin.parse().unwrap()).unwrap(), *want, "{} {coin}", c["case"]);
                    }
                }
            }
        }
    }

    /// A name that changed owner (2026-12-09), and the void rule with positive evidence
    /// (audit-fable F-NAMES-02): every `voidRule` case of the shared vectors through the JSON
    /// steps. Pending (nothing to pay) until the renewals are answered; then `clean` only when
    /// every intent after the set is found as a renewal, else `changed` and every value void.
    #[test]
    fn the_void_rule_holds_through_the_json_steps() {
        let f = v();
        let vr = &f["voidRule"];
        for c in vr["cases"].as_array().unwrap() {
            let name = c["case"].as_str().unwrap();
            let want = c["void"].as_bool().unwrap();
            let mut input = json!({"name": "alice.p00r", "endings": f["endings"], "recordOf": c["recordOf"], "ownerOf": c["ownerOf"], "logs": c["recordSetLogs"]});
            let r = finish(&input).unwrap();
            if r["ownerCheck"] == "pending" {
                assert_eq!(r["renewalFilter"]["topics"][0], vr["renewedTopic"], "{name}");
                assert_eq!(r["renewalFilter"]["fromBlock"], json!(format!("0x{:x}", vr["updatedBlock"].as_u64().unwrap())), "{name}");
                assert_eq!(pay_to(&r, &json!({})).unwrap(), Value::Null, "{name}: nothing while pending");
                assert_eq!(r["targets"], json!([]), "{name}");
            }
            input["renewals"] = c["renewalLogs"].clone();
            let r = finish(&input).unwrap();
            assert_eq!(r["ownerCheck"].as_str(), Some(if want { "changed" } else { "clean" }), "{name}");
            if want {
                assert_eq!((&r["p00l"], &r["warnings"]), (&Value::Null, &json!(["owner_changed"])), "{name}");
                assert_eq!(pay_to(&r, &json!({})).unwrap(), Value::Null, "{name}");
            } else {
                assert_eq!(pay_to(&r, &json!({})).unwrap()["target"], "p00l", "{name}");
            }
        }
        // A caller written before the fix sends Transferred logs as `transfers`: no renewal, void.
        let c = vr["cases"].as_array().unwrap().iter().find(|c| c["case"] == "renewed-once").unwrap();
        let input = json!({"name": "alice.p00r", "endings": f["endings"], "recordOf": c["recordOf"], "ownerOf": c["ownerOf"], "logs": c["recordSetLogs"], "transfers": []});
        assert_eq!(finish(&input).unwrap()["ownerCheck"], "changed");
    }

    #[test]
    fn resolver_ref_round_trips() {
        let x = json!({"contenthash": "0xe301", "zcashTransparent": "t1abc"});
        let enc = resolver_ref_encode(&x).unwrap();
        let back = resolver_ref_decode(&enc).unwrap();
        assert_eq!(back["contenthash"], "0xe301");
        assert_eq!(back["zcashTransparent"], "t1abc");
        assert_eq!(resolver_ref_encode(&json!({})).unwrap(), "0x");
    }
}
