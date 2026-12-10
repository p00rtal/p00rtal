// SPDX-License-Identifier: MIT OR Apache-2.0
//! The tab's entry points (wasm32 only), used from a Web Worker (`web/app/pool-worker.js`).
//! JSON text in and out; the seed and the entropy are wiped after use.

use crate::*;
use wasm_bindgen::prelude::*;

fn je(e: String) -> JsError {
    JsError::new(&e)
}

fn now_ms() -> f64 {
    js_sys::Date::now()
}

/// The proof system and its parameters, for the page to show.
#[wasm_bindgen(js_name = setupInfo)]
pub fn setup_info() -> String {
    let p = p00r_pool_stark::config::PARAMS;
    json!({"label": PROOF_LABEL, "logBlowup": p.log_blowup, "queries": p.num_queries, "powBits": p.pow_bits,
           "conjecturedBits": p00r_pool_stark::config::conjectured_bits(), "depth": DEPTH, "trustedSetup": false, "zeroKnowledge": true})
    .to_string()
}

/// The commitment the pool computes for a deposit (`p`: the packed recipient part, 0x hex), so
/// the page can check the `Deposited` event against its own note.
#[wasm_bindgen(js_name = depositCommitment)]
pub fn deposit_commitment_js(asset: u32, amount: &str, p: &str, leaf: f64) -> Result<String, JsError> {
    let amount: u128 = amount.parse().map_err(|_| JsError::new("amount: a decimal integer"))?;
    if amount >> 96 != 0 {
        return Err(JsError::new("amount: below 2^96"));
    }
    let p = keys::unpack(&fixed::<32>(p, "p").map_err(je)?).ok_or_else(|| JsError::new("p: a non-canonical lane"))?;
    Ok(d_hex(&deposit_commitment(asset, amount, &p, leaf as u64)))
}

/// A recipient as given (a version-4 address, a short one, or a payment link), JSON text:
/// `{kind, short, addrHash, ekHash, pk, kpk, full?}`.
#[wasm_bindgen(js_name = parseP00lAddress)]
pub fn parse_p00l_address(s: &str) -> Result<String, JsError> {
    parse_address_json(s).map(|v| v.to_string()).map_err(je)
}

/// The version-4 address of a short address and its ML-KEM-768 key (0x hex), only if they match.
#[wasm_bindgen(js_name = resolveShort)]
pub fn resolve_short_js(short: &str, ek: &str) -> Result<String, JsError> {
    resolve_short(short, ek).map_err(je)
}

/// A `KeyPublished` log's data for `addrHash`, checked: `{short, full}` (JSON text).
#[wasm_bindgen(js_name = resolveKeyLog)]
pub fn resolve_key_log_js(addr_hash: &str, data: &str) -> Result<String, JsError> {
    resolve_key_log_json(addr_hash, data).map(|v| v.to_string()).map_err(je)
}

/// One visitor's pool wallet on one pool.
#[wasm_bindgen]
pub struct PoolSession {
    s: Session,
    /// A multichain p00l's inbound route, as `ingestRoute` last read it (the claim's tree).
    route: Option<mc::Route>,
}

#[wasm_bindgen]
impl PoolSession {
    /// `seed`: the 64-byte BIP 39 seed (wiped here). `pool`: the pool's address.
    #[wasm_bindgen(constructor)]
    pub fn new(seed: &mut [u8], account: u32, chain_id: f64, pool: &str, birthday: f64) -> Result<PoolSession, JsError> {
        let r = address_in(pool).and_then(|a| Session::new(seed, account, chain_id as u64, a, birthday as u64));
        seed.fill(0);
        Ok(PoolSession { s: r.map_err(je)?, route: None })
    }

    /// The pool address (`p00rpool1…`).
    pub fn address(&self) -> String {
        self.s.address().encode()
    }

    /// The short address (version 5, `p00rpool1…`, 171 characters).
    #[wasm_bindgen(js_name = shortAddress)]
    pub fn short_address(&self) -> String {
        self.s.address().short().encode()
    }

    /// The payment link token: `<short address>.<base64url of the ML-KEM-768 key>`.
    #[wasm_bindgen(js_name = paymentLink)]
    pub fn payment_link(&self) -> String {
        self.s.address().payment_link()
    }

    /// What registering in `P00lKeyRegistry` takes (JSON text).
    #[wasm_bindgen(js_name = registryFields)]
    pub fn registry_fields_js(&self) -> String {
        registry_fields(&self.s.address()).to_string()
    }

    /// A deposit's `P` (packed, 0x hex) and ciphertext for a note of `amount` (decimal) of
    /// `asset` to `to` (a pool address; oneself if empty). `rseed`: 32 fresh bytes, wiped here.
    #[wasm_bindgen(js_name = depositNote)]
    pub fn deposit_note(&self, asset: u32, amount: &str, rseed: &mut [u8], to: &str) -> Result<String, JsError> {
        let r: Result<[u8; 32], _> = (&*rseed).try_into();
        rseed.fill(0);
        let r = r.map_err(|_| JsError::new("rseed: 32 bytes"))?;
        let amount: u128 = amount.parse().map_err(|_| JsError::new("amount: a decimal integer"))?;
        let to = if to.is_empty() { None } else { Some(pool_address(to).map_err(je)?) };
        let (p, ct) = self.s.deposit_note(to, asset, amount, &r).map_err(je)?;
        Ok(json!({"p": d_hex(&p), "ciphertext": hex(&ct)}).to_string())
    }

    /// Takes `eth_getLogs` output on the pool (JSON text), in chain order, each log once.
    pub fn ingest(&mut self, logs: &str) -> Result<usize, JsError> {
        let v: Value = serde_json::from_str(logs).map_err(|e| JsError::new(&format!("logs: {e}")))?;
        self.s.ingest(&logs_from_json(&v).map_err(je)?).map_err(je)
    }

    /// Balances, notes and the latest root (JSON text).
    pub fn state(&self) -> String {
        self.s.state().to_string()
    }

    /// A transfer or a withdrawal, proven (blinded) and verified here (JSON text in and out; see
    /// `Session::transact`). `entropy`: 96 fresh bytes, wiped here.
    pub fn transact(&self, request: &str, entropy: &mut [u8]) -> Result<String, JsError> {
        let v: Result<Value, _> = serde_json::from_str(request);
        let r = v.map_err(|e| e.to_string()).and_then(|v| request_from_json(&v, entropy));
        entropy.fill(0);
        let r = r.map_err(je)?;
        let t = now_ms();
        let mut out = self.s.transact(&r).map_err(je)?;
        out["proveMs"] = json!((now_ms() - t).round());
        Ok(out.to_string())
    }

    /// A multichain p00l (`PrivatePoolV2X`): an exit to another chain's p00l, proven and verified
    /// here (JSON text in and out; see `Session::exit`). `entropy`: 128 fresh bytes, wiped here.
    /// The page sends `split.calldata1`, reads the state (`part1State`), then sends part 2 with it.
    pub fn exit(&self, request: &str, entropy: &mut [u8]) -> Result<String, JsError> {
        let v: Result<Value, _> = serde_json::from_str(request);
        let r = v.map_err(|e| e.to_string()).and_then(|v| mc::exit_request_from_json(&v, entropy));
        entropy.fill(0);
        let r = r.map_err(je)?;
        let t = now_ms();
        let mut out = self.s.exit(&r).map_err(je)?;
        out["proveMs"] = json!((now_ms() - t).round());
        Ok(out.to_string())
    }

    /// The source outbox's `Exited` logs (`eth_getLogs` JSON text, every one since its deploy, in
    /// chain order) for the route into this p00l: kept for `claim`; returns its notes (JSON text).
    #[wasm_bindgen(js_name = ingestRoute)]
    pub fn ingest_route(&mut self, logs: &str, src_chain_id: f64, src_outbox: &str) -> Result<String, JsError> {
        let v: Value = serde_json::from_str(logs).map_err(|e| JsError::new(&format!("logs: {e}")))?;
        let logs = logs_from_json(&v).map_err(je)?;
        let r = self.s.scan_route(&logs, src_chain_id as u64, &address_in(src_outbox).map_err(je)?).map_err(je)?;
        let out = self.s.route_state(&r).to_string();
        self.route = Some(r);
        Ok(out)
    }

    /// The claim of this wallet's route note under the carried root, proven and verified here
    /// (see `Session::claim`). `entropy`: 96 fresh bytes, wiped here.
    pub fn claim(&self, request: &str, entropy: &mut [u8]) -> Result<String, JsError> {
        let v: Result<Value, _> = serde_json::from_str(request);
        let r = v.map_err(|e| e.to_string()).and_then(|v| mc::claim_request_from_json(&v, entropy));
        entropy.fill(0);
        let r = r.map_err(je)?;
        let route = self.route.as_ref().ok_or_else(|| JsError::new("ingestRoute first"))?;
        let t = now_ms();
        let mut out = self.s.claim(route, &r).map_err(je)?;
        out["proveMs"] = json!((now_ms() - t).round());
        Ok(out.to_string())
    }
}

/// `P00lLib.assetId(chainId, pool, token)`: a multichain p00l's id of a token.
#[wasm_bindgen(js_name = mcAssetId)]
pub fn mc_asset_id(chain_id: f64, pool: &str, token: &str) -> Result<u32, JsError> {
    Ok(mc::asset_id(chain_id as u64, &address_in(pool).map_err(je)?, &address_in(token).map_err(je)?))
}
