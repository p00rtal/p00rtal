//! An EIP-1559 (type 2) transaction signed by the tab key: what the multichain card sends itself
//! (the visitor's deposit, exit and claim on the spokes, each spend in two parts; no house executor
//! for a visitor's own steps). The same RLP as the CLI's `crates/p00r-cli/src/evmtx.rs`, checked
//! against the shared vector (`crates/p00r-sdk/tests/vectors/mc-v1.json`, `tx`).

use crate::api::{Res, address, bytes, uint};
use alloy_primitives::{B256, U256};
use p00r_sdk::key::{DigestSigner, Signer};
use serde_json::{Value, json};

fn rlp_len(prefix: u8, len: usize) -> Vec<u8> {
    if len < 56 {
        return vec![prefix + len as u8];
    }
    let b = len.to_be_bytes();
    let n = b.iter().position(|&x| x != 0).unwrap_or(b.len() - 1);
    let mut v = vec![prefix + 55 + (b.len() - n) as u8];
    v.extend_from_slice(&b[n..]);
    v
}

fn rlp_bytes(b: &[u8]) -> Vec<u8> {
    if b.len() == 1 && b[0] < 0x80 {
        return b.to_vec();
    }
    let mut v = rlp_len(0x80, b.len());
    v.extend_from_slice(b);
    v
}

fn rlp_uint(x: U256) -> Vec<u8> {
    let be = x.to_be_bytes::<32>();
    let n = be.iter().position(|&b| b != 0).unwrap_or(32);
    rlp_bytes(&be[n..])
}

fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = items.concat();
    let mut v = rlp_len(0xc0, body.len());
    v.extend(body);
    v
}

fn field(o: &Value, k: &str) -> Res<U256> {
    match o.get(k) {
        Some(Value::String(s)) => uint(s, k),
        Some(Value::Number(n)) => n.as_u64().map(U256::from).ok_or_else(|| format!("{k}: not an unsigned integer")),
        _ => Err(format!("{k}: missing")),
    }
}

/// `{chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gas, to, value?, data?}` signed:
/// `{raw, hash}` (0x hex). No access list; `to` is required (no contract creation from the tab).
pub fn sign(key: &Signer, tx: &Value) -> Res<Value> {
    let to = address(tx.get("to").and_then(Value::as_str).ok_or("to: missing")?, "to")?;
    let data = match tx.get("data").and_then(Value::as_str) {
        Some(d) => bytes(d, "data")?,
        None => Vec::new(),
    };
    let value = if tx.get("value").is_some_and(|v| !v.is_null()) { field(tx, "value")? } else { U256::ZERO };
    let (prio, max) = (field(tx, "maxPriorityFeePerGas")?, field(tx, "maxFeePerGas")?);
    if prio > max {
        return Err("maxPriorityFeePerGas: above maxFeePerGas".into());
    }
    let chain = field(tx, "chainId")?;
    if chain.is_zero() {
        return Err("chainId: 0".into());
    }
    let fields = vec![
        rlp_uint(chain),
        rlp_uint(field(tx, "nonce")?),
        rlp_uint(prio),
        rlp_uint(max),
        rlp_uint(field(tx, "gas")?),
        rlp_bytes(to.as_slice()),
        rlp_uint(value),
        rlp_bytes(&data),
        rlp_list(&[]),
    ];
    let mut pre = vec![2u8];
    pre.extend(rlp_list(&fields));
    let sighash: B256 = p00r_sdk::mc::keccak(&pre);
    let sig = key.sign_digest(sighash).map_err(|e| format!("sign: {e}"))?;
    let s = sig.as_bytes();
    let mut f = fields;
    f.push(rlp_uint(U256::from(s[64] - 27)));
    f.push(rlp_uint(U256::from_be_slice(&s[..32])));
    f.push(rlp_uint(U256::from_be_slice(&s[32..64])));
    let mut raw = vec![2u8];
    raw.extend(rlp_list(&f));
    let hash = p00r_sdk::mc::keccak(&raw);
    Ok(json!({"raw": alloy_primitives::hex::encode_prefixed(&raw), "hash": hash.to_string()}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_vector() {
        let v: Value = serde_json::from_str(include_str!("../../p00r-sdk/tests/vectors/mc-v1.json")).unwrap();
        let t = &v["tx"];
        let key = Signer::from_slice(&bytes(t["secret"].as_str().unwrap(), "secret").unwrap()).unwrap();
        assert_eq!(key.address().to_string(), t["address"].as_str().unwrap());
        let out = sign(&key, t).unwrap();
        assert_eq!(out["raw"], t["raw"]);
        assert_eq!(out["hash"], t["hash"]);
        let mut bad = t.clone();
        bad["maxPriorityFeePerGas"] = json!("400000000");
        assert!(sign(&key, &bad).is_err());
        let mut bad = t.clone();
        bad.as_object_mut().unwrap().remove("to");
        assert!(sign(&key, &bad).is_err());
    }
}
