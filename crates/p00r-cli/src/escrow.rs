//! The escrow side of the bridge (slice 3), as web/app/app.js and transport.js do it: the
//! site's config for the bridge, the escrow's and the light client's reads through `/rpc`, the
//! signed intents (the SDK's typed data and envelopes, `p00r_sdk_wasm::api`, the functions the
//! tab's `sdk.*` calls are built from), the house executor's intent endpoint, and the escrow's
//! logs with a saved read point (cache.rs, as the p00l's).
//!
//! **The executor** (`/intent/v1/intent`, transport.js `httpTransport`): `POST` one item,
//! sealed to the endpoint's published hybrid key (`sealKey` in config.json; X25519 + ML-KEM-768,
//! the SDK's `sealFor`, context `p00rtal-seal-v1/intent/<chain id>/<escrow, lowercase>`) and posted
//! as `application/octet-stream`; it answers `{"id"}`; `GET /intent/v1/intent/<id>` answers
//! `{"state":"queued"|"sent"|"mined"|"refused","tx"?,"reason"?,"note"?}`, read every second
//! until mined or refused, for at most 120 s (transport.js `settle`). `p00r` sends nothing to the
//! executor unsealed: an exit's receivers and a claim kit carry what only the house should see.
//!
//! **The items**, byte for byte as the tab's `JSON.stringify` (keys in the order its object
//! literals give them; an envelope's `message` in the SDK's canonical order):
//!
//! ```text
//! permit  {"v":1,"kind":"permit","message":{"owner","spender","value","nonce","deadline"},"sig"}
//! open    {"v":1,"kind":"open","message":<envelope less sig>,"sig","receivers":"<file>"}
//! reserve, withdraw, claim   {"v":1,"kind",…,"message","sig"}
//! kit     {"v":1,"kind":"kit","message","sig","dispute":{"fillId","lane","tag","txid","index","opening"}}
//! front   {"v":1,"kind":"front","message":{"fillId","holder","fronter","asset","minOut","nonce","deadline"},"sig",
//!          "kit":{"v":1,"fillId","checkpointId","lane","paymentTag","data","dispute":{…,"v":2,"recvSalt","recvPath"}}}
//! ```

use crate::cache::{Saved, ScanCache};
use crate::pool::ordered;
use crate::site::{Config, Rpc, clean, fmt_units, quantity};
use crate::transport::Transport;
use p00r_sdk::key::{DigestSigner, Signer};
use p00r_sdk_wasm::api;
use serde_json::{Value, json};
use std::cell::RefCell;
use std::path::Path;
use std::time::{Duration, Instant};

pub const ZERO: &str = "0x0000000000000000000000000000000000000000";
pub const INTENT_PATH: &str = "/intent/v1/intent";
/// The house LP's fill sizes on the test network (app.js `EXIT_FILL`; LP_MIN_FILL and
/// LP_MAX_FILL in infra/private-testnet/box-c.yaml): one exit is one fill of 0.00025 to 0.01
/// test zZEC. config.json `exitFill: {min, max}` (zat) overrides them when present.
pub const EXIT_FILL: (u128, u128) = (25_000, 1_000_000);
/// The bridge back's default amount on the test network (app.js `BACK_DEFAULT`).
pub const BACK_DEFAULT: &str = "0.008";
/// How long `bridge back` (and `bridge status --wait`) waits for a reserve the executor holds
/// queued (`--max-wait S` overrides): the reserve's own deadline is 600 s after it is signed, so
/// past it the reserve either was mined or never will be.
pub const RESERVE_WAIT_S: u64 = 600;
/// The house's entry orders on the test network (app.js `BACK_ORDER`), for the fee warning.
pub const BACK_ORDER_MAX: u128 = 1_000_000;
/// Our chain's network fee for the bridge back's payment, said apart (app.js `BACK_FEE_ZAT`).
pub const BACK_FEE_ZAT: u128 = 10_000;
/// The fee share above which the quote warns (app.js `FEE_WARN_BPS`).
pub const FEE_WARN_BPS: u128 = 1000;
/// The tip over the base fee the executor pays (app.js `TIP_WEI`).
pub const TIP_WEI: u128 = 1_000_000;
/// The last blocks of the escrow's logs read again each time within a run (app.js `REORG`).
pub const REORG: u64 = 12;

/// The part of config.json the bridge reads.
#[derive(Clone, Debug)]
pub struct BridgeCfg {
    pub chain_id: u64,
    pub escrow: String,
    pub zzec: String,
    pub light_client: String,
    pub token_name: String,
    pub executor: String,
    pub fronter: Option<String>,
    pub seal_key: Option<String>,
    pub zc: bool,
    pub receivers: bool,
    /// W7b: the confirmations after which the house fronts a bridge back before any proof
    /// (config.json `earlyConfs`); None: no early front. 0 (DECISIONS 2026-12-09, our
    /// house-mined Zcash chain only): as soon as the payment is in the fronter's node's mempool.
    pub early_confs: Option<u64>,
    pub from_block: u64,
    pub log_chunk: u64,
    pub reorg_margin: u64,
    pub zc_poll: u64,
    pub exit_fill: (u128, u128),
    /// The house entry keeper's refill period in minutes (config.json `entryKeep.refillMin`; None
    /// without a keeper): said when no order has room for a bridge back.
    pub refill_min: Option<u64>,
    /// How far back a bridge back looks for an open order ([`ORDER_LOOKBACK_S`]; config.json
    /// `orderLookbackS`).
    pub order_lookback_s: u64,
}

/// An address in its EIP-55 form (the tab checksums config.json's addresses).
pub fn checksum(s: &str, what: &str) -> Result<String, String> {
    api::address(s, what).map(|a| a.to_string()).map_err(|_| format!("config.json: {what} is not an address"))
}

impl BridgeCfg {
    pub fn parse(cfg: &Config) -> Result<BridgeCfg, String> {
        let v = &cfg.raw;
        let a = |k: &str| checksum(v[k].as_str().unwrap_or(""), k);
        let escrow = a("escrow")?;
        if escrow == ZERO {
            return Err("this site has no escrow (config.json escrow is 0): no bridge here".into());
        }
        let executor = checksum(v["house"]["executor"].as_str().ok_or("config.json: no house.executor")?, "house.executor")?;
        let fronter = v["house"]["fronter"].as_str().map(|f| checksum(f, "house.fronter")).transpose()?;
        let n = |x: &Value| x.as_u64().or_else(|| x.as_str().and_then(|s| s.parse().ok()));
        let exit_fill = match (n(&v["exitFill"]["min"]), n(&v["exitFill"]["max"])) {
            (Some(lo), Some(hi)) if lo > 0 && lo <= hi => (lo as u128, hi as u128),
            _ => EXIT_FILL,
        };
        Ok(BridgeCfg {
            chain_id: cfg.chain_id,
            escrow,
            zzec: a("zzec")?,
            light_client: a("lightClient")?,
            token_name: v["tokenName"].as_str().unwrap_or("").to_string(),
            executor,
            fronter,
            seal_key: v["sealKey"].as_str().filter(|s| !s.is_empty()).map(String::from),
            zc: v["zc"] == json!(true),
            receivers: v["receivers"] == json!(true),
            early_confs: n(&v["earlyConfs"]),
            from_block: n(&v["fromBlock"]).unwrap_or(0),
            log_chunk: n(&v["logChunk"]).or_else(|| n(&v["pool"]["logChunk"])).filter(|c| *c > 0).unwrap_or(if cfg.chain_id == 84532 { 200 } else { 2000 }),
            reorg_margin: n(&v["pool"]["reorgMargin"]).unwrap_or(crate::cache::DEFAULT_REORG_MARGIN),
            zc_poll: n(&v["zcPoll"]).filter(|p| *p >= 2).unwrap_or(5),
            exit_fill,
            refill_min: n(&v["entryKeep"]["refillMin"]).filter(|m| *m > 0),
            order_lookback_s: n(&v["orderLookbackS"]).filter(|s| *s > 0).unwrap_or(ORDER_LOOKBACK_S),
        })
    }

    /// What a trip needs that the tab also needs (app.js `laneP`, `zcOn`): the Zcash wallet
    /// (`zc`), the LPs' published receivers (`receivers`), and the sealed transport (`sealKey`).
    pub fn check_trip(&self) -> Result<(), String> {
        if !self.zc {
            return Err("this site serves no Zcash wallet (config.json zc): no bridge from here".into());
        }
        if !self.receivers {
            return Err("this site publishes no LP receivers (config.json receivers): no bridge from here".into());
        }
        if self.seal_key.is_none() {
            return Err("this site publishes no seal key for its executor (config.json sealKey): p00r sends receivers and claims sealed only".into());
        }
        Ok(())
    }

    /// The seal's context (app.js `main`).
    pub fn seal_context(&self) -> String {
        format!("p00rtal-seal-v1/intent/{}/{}", self.chain_id, self.escrow.to_ascii_lowercase())
    }
}

/// A decimal or `0x` integer of up to 128 bits from the SDK's answers.
pub fn dec(v: &Value) -> Result<u128, String> {
    match v {
        Value::String(s) if s.starts_with("0x") => quantity(v).or_else(|_| u128::from_str_radix(s.trim_start_matches("0x").trim_start_matches('0'), 16).map_err(|_| format!("{s}: not a number"))),
        Value::String(s) => s.parse().map_err(|_| format!("{s}: not a number")),
        Value::Number(n) => n.as_u64().map(u128::from).ok_or_else(|| format!("{n}: not a number")),
        _ => Err(format!("{v}: not a number")),
    }
}

/// A word (`0x` + 64 hex) as a number of up to 128 bits.
pub fn word128(w: &str) -> Result<u128, String> {
    let h = w.trim_start_matches("0x");
    if h.len() != 64 || h[..32].bytes().any(|b| b != b'0') {
        return Err("a word over 128 bits".into());
    }
    u128::from_str_radix(&h[32..], 16).map_err(|_| "not hex".into())
}

/// A final checkpoint of the light client (app.js `finalAbove`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub id: String,
    pub height: u32,
    pub root: String,
    pub at: u64,
}

/// The escrow and its token, read through `/rpc`.
pub struct Escrow<'a> {
    pub rpc: Rpc<'a>,
    pub t: &'a dyn Transport,
    pub c: BridgeCfg,
    used_nonces: RefCell<Vec<String>>,
}

impl<'a> Escrow<'a> {
    pub fn new(t: &'a dyn Transport, c: BridgeCfg) -> Self {
        Escrow { rpc: Rpc::new(t), t, c, used_nonces: RefCell::new(vec![]) }
    }

    /// `eth_call` of `name` with `args` on `to` (app.js `read`).
    pub fn read(&self, to: &str, name: &str, args: Value) -> Result<String, String> {
        self.rpc.eth_call(to, &api::call(name, &args)?)
    }

    pub fn small(&self, name: &str, bits: usize, args: Value) -> Result<u64, String> {
        api::decode_small(&self.read(&self.c.escrow, name, args)?, bits)
    }

    pub fn word(&self, name: &str, args: Value) -> Result<u128, String> {
        dec(&json!(api::decode_word(&self.read(&self.c.escrow, name, args)?)?))
    }

    pub fn now(&self) -> Result<u64, String> {
        self.rpc.now()
    }

    pub fn base_fee(&self) -> Result<u128, String> {
        quantity(&self.rpc.latest()?["baseFeePerGas"]).map_err(|_| "the latest block has no baseFeePerGas".to_string())
    }

    /// The test zZEC at `who` (app.js `balance`).
    pub fn balance(&self, who: &str) -> Result<u128, String> {
        self.rpc.token_balance(&self.c.zzec, who)
    }

    pub fn order(&self, order_id: &str, now: u64) -> Result<Value, String> {
        api::decode_order(&self.read(&self.c.escrow, "getOrder", json!({"orderId": order_id}))?, now)
    }

    pub fn fill(&self, fill_id: &str) -> Result<Value, String> {
        api::decode_fill(&self.read(&self.c.escrow, "getFill", json!({"fillId": fill_id}))?)
    }

    pub fn payout_holder(&self, fill_id: &str) -> Result<String, String> {
        api::decode_address(&self.read(&self.c.escrow, "payoutHolder", json!({"fillId": fill_id}))?)
    }

    pub fn words(&self, to: &str, name: &str, args: Value) -> Result<Vec<String>, String> {
        api::decode_words(&self.read(to, name, args)?)
    }

    /// A free intent nonce of `owner` in the first four words of its bitmap (app.js `freeNonce`).
    pub fn free_nonce(&self, owner: &str) -> Result<String, String> {
        for w in 0..4 {
            let word = api::decode_word(&self.read(&self.c.escrow, "nonceBitmap", json!({"owner": owner, "word": w.to_string()}))?)?;
            let used = self.used_nonces.borrow().clone();
            if let Some(n) = api::pick_nonce(&w.to_string(), &word, &used)? {
                self.used_nonces.borrow_mut().push(n.clone());
                return Ok(n);
            }
        }
        Err("no free intent nonce in the first 1,024".into())
    }

    /// The executor's price for `gas` at 2 × the base fee, capped at `cap` (app.js
    /// `sdk.feeQuote(gas, gasPrice(), share, cap)`): `(maxFee, rung)`, refused when no executor
    /// would take it.
    pub fn fee_quote(&self, gas_kind: &str, cap: u128, what: &str) -> Result<(String, u64), String> {
        let share = self.small("premiumShareBps", 16, json!({}))? as u16;
        let gas = api::fee_gas()[gas_kind].as_u64().ok_or("feeGas")?;
        let q = api::fee_quote(gas, &(2 * self.base_fee()?).to_string(), share, &cap.to_string())?;
        let max = q["maxFee"].as_str().ok_or_else(|| format!("no executor would take this {what} at today's gas price"))?;
        Ok((max.to_string(), q["rung"].as_u64().unwrap_or(0)))
    }

    /// The intent fields every envelope carries (app.js `intentFields`).
    pub fn intent_fields(&self, max_fee: &str, rung: u64, nonce: &str, deadline: u64) -> Value {
        json!({"maxFee": max_fee, "executor": self.c.executor, "nonce": nonce, "deadline": deadline.to_string(), "openAfter": "0", "integrator": ZERO, "integratorBps": 0, "ethZatRung": rung})
    }

    /// The escrow's EIP-712 domain (the SDK fills its name and version).
    pub fn domain(&self) -> Value {
        json!({"chainId": self.c.chain_id, "verifyingContract": self.c.escrow})
    }

    /// The first final checkpoint above `h` (app.js `finalAbove`).
    pub fn final_above(&self, h: u32) -> Result<Option<Checkpoint>, String> {
        let w = self.words(&self.c.light_client, "firstFinalAbove", json!({"h": h.to_string()}))?;
        if w.len() < 3 || word128(&w[0])? == 0 {
            return Ok(None);
        }
        let id = word128(&w[1])?.to_string();
        let at = word128(&w[2])? as u64;
        let c = self.words(&self.c.light_client, "finalCheckpoint", json!({"id": id}))?;
        if c.len() < 3 {
            return Err("finalCheckpoint: a short answer".into());
        }
        Ok(Some(Checkpoint { id, height: word128(&c[0])? as u32, root: c[2].clone(), at }))
    }

    /// The light client's challenge window (s): a checkpoint is final that long after it is
    /// posted (app.js `finalWait`; `challengeWindow()` by its selector).
    pub fn light_window(&self) -> Result<u64, String> {
        let sel = &api::keccak(&format!("0x{}", p00r_zweb::scan::hex(b"challengeWindow()")))?[..10];
        Ok(dec(&json!(api::decode_word(&self.rpc.eth_call(&self.c.light_client, sel)?)?))? as u64)
    }

    /// The escrow's challenge window (s) and a fill's `claimSlot` (`capEnd`, `notBefore`).
    pub fn challenge_window(&self) -> Result<u64, String> {
        let sel = &api::keccak(&format!("0x{}", p00r_zweb::scan::hex(b"challengeWindow()")))?[..10];
        Ok(dec(&json!(api::decode_word(&self.rpc.eth_call(&self.c.escrow, sel)?)?))? as u64)
    }

    pub fn claim_slot(&self, fill_id: &str) -> Result<(u64, u64), String> {
        let sel = &api::keccak(&format!("0x{}", p00r_zweb::scan::hex(b"claimSlot(uint256)")))?[..10];
        let id: u128 = fill_id.parse().map_err(|_| "fillId: not a number")?;
        let w = api::decode_words(&self.rpc.eth_call(&self.c.escrow, &format!("{sel}{id:064x}"))?)?;
        Ok((word128(w.first().ok_or("claimSlot")?)? as u64, word128(w.get(1).ok_or("claimSlot")?)? as u64))
    }

    /// When a fill's claim can settle (app.js `settleAt`): a pending claim's postedAt plus the
    /// challenge window, not before its slot; a proven claim, now; `None` without a live claim.
    pub fn settle_at(&self, fill_id: &str) -> Result<Option<u64>, String> {
        let f = self.fill(fill_id)?;
        if f["status"] != "Reserved" {
            return Ok(None);
        }
        if f["claimStatus"] == "Proven" {
            return self.now().map(Some);
        }
        if f["claimStatus"] != "Pending" {
            return Ok(None);
        }
        let at = dec(&f["postedAt"])? as u64 + self.challenge_window()?;
        let (_, not_before) = self.claim_slot(fill_id)?;
        Ok(Some(at.max(not_before)))
    }

    /// Signs an intent into an envelope with the words' key and checks it as the tab does
    /// (`signEnvelope`, then `verifyEnvelope` at the chain's time).
    pub fn envelope(&self, signer: &Signer, primary: &str, req: &Value, kind: &str) -> Result<String, String> {
        let env = api::sign_envelope(signer, primary, req)?;
        let checked = api::verify_envelope(&env, self.c.chain_id, &self.c.escrow, self.now()?)?;
        if checked["signer"].as_str() != Some(&signer.address().to_string()) || checked["kind"] != kind {
            return Err(format!("the SDK does not verify the {kind} envelope signed here"));
        }
        Ok(env)
    }

    /// Signs typed data (a permit, a front) with the words' key: the 65-byte signature, hex.
    pub fn sign_typed(&self, signer: &Signer, primary: &str, req: &Value) -> Result<String, String> {
        let d = api::signed(primary, req)?.digest();
        signer.sign_digest(d).map(|s| s.to_hex()).map_err(|e| format!("sign: {e}"))
    }

    /// The escrow's and the token's logs of a receipt, decoded (app.js `decode`).
    pub fn decode(&self, logs: &Value) -> Vec<Value> {
        let mine = [self.c.escrow.to_ascii_lowercase(), self.c.zzec.to_ascii_lowercase()];
        logs.as_array()
            .map(|ls| {
                ls.iter()
                    .filter(|l| l["address"].as_str().is_some_and(|a| mine.contains(&a.to_ascii_lowercase())))
                    .filter_map(|l| {
                        let topics: Vec<String> = l["topics"].as_array()?.iter().filter_map(|t| t.as_str().map(String::from)).collect();
                        let mut e = api::decode_log(&topics, l["data"].as_str()?).ok()??;
                        e["block"] = json!(quantity(&l["blockNumber"]).unwrap_or(0) as u64);
                        e["li"] = json!(quantity(&l["logIndex"]).unwrap_or(0) as u64);
                        e["tx"] = l["transactionHash"].clone();
                        Some(e)
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}

// ------------------------------------------------------------------ the items, byte for byte

/// The item of an envelope (transport.js `itemFromEnvelope`): `{"v":1,"kind","message","sig"}`
/// with `message` the envelope less its `sig`, then `extra` in order; `kind` replaces the
/// envelope's kind in place (a claim kit: `{...item, kind: 'kit', dispute}`).
pub fn envelope_item(envelope: &str, kind: Option<&str>, extra: &[(&str, Value)]) -> Result<String, String> {
    let mut e: Value = serde_json::from_str(envelope).map_err(|_| "the envelope is not JSON")?;
    let o = e.as_object_mut().ok_or("the envelope is not an object")?;
    let sig = o.remove("sig").ok_or("the envelope has no sig")?;
    let k = kind.map(Value::from).unwrap_or_else(|| o.get("kind").cloned().unwrap_or(Value::Null));
    let mut pairs: Vec<(&str, Value)> = vec![("v", json!(1)), ("kind", k), ("message", e), ("sig", sig)];
    pairs.extend(extra.iter().cloned());
    Ok(ordered(&pairs))
}

/// The token's Permit message for the escrow, keys in the tab's order.
pub fn permit_message(owner: &str, spender: &str, value: u128, nonce: &str, deadline: u64) -> String {
    ordered(&[("owner", json!(owner)), ("spender", json!(spender)), ("value", json!(value.to_string())), ("nonce", json!(nonce)), ("deadline", json!(deadline.to_string()))])
}

/// `{"v":1,"kind":"permit","message":{…},"sig"}`.
pub fn permit_item(message: &str, sig: &str) -> String {
    format!("{{\"v\":1,\"kind\":\"permit\",\"message\":{message},\"sig\":{}}}", json!(sig))
}

/// The front's authorization (app.js `auth`), keys in the tab's order.
pub fn front_auth(fill_id: &str, holder: &str, fronter: &str, asset: &str, min_out: u128, nonce: &str, deadline: u64) -> String {
    ordered(&[("fillId", json!(fill_id)), ("holder", json!(holder)), ("fronter", json!(fronter)), ("asset", json!(asset)), ("minOut", json!(min_out.to_string())), ("nonce", json!(nonce)), ("deadline", json!(deadline.to_string()))])
}

/// The escrow's Cap A (`REWARD_PREMIUM_CAP_BPS`, 500): a front's price is at least the payout
/// less this, so a quote above it can never be paid.
pub const CAP_A_BPS: u32 = 500;
/// A quote must stay live this long after the offer is signed (the fronter needs the time).
pub const QUOTE_LEAD_S: u64 = 60;

/// Open fronting (the worker's src/fronters.rs `best`; transport.js `pickQuote`): among the
/// executor's live quotes (`GET /v1/intent/quotes`, already checked by it: signature, deployment,
/// admitted fronter, early tiers only with its consent), those for this chain and escrow that carry
/// `tier` (`"0"`, `"3"`… or `"final"`), front `payout` and live `lead` seconds past `now`: the
/// lowest discount at most Cap A, ties to the lower address. (fronter, bps, minOut); None: offer
/// as before (the house fronter, 90 %).
pub fn pick_quote(quotes: &[Value], chain: u64, escrow: &str, tier: &str, payout: u128, now: u64) -> Option<(String, u32, u128)> {
    let num = |v: &Value| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok()));
    quotes
        .iter()
        .filter_map(|q| {
            let m = &q["message"];
            let fronter = m["fronter"].as_str()?;
            if num(&m["chain"])? != chain || !m["escrow"].as_str()?.eq_ignore_ascii_case(escrow) || fronter.eq_ignore_ascii_case(ZERO) {
                return None;
            }
            if num(&m["expires"])? < now + QUOTE_LEAD_S || u128::from(num(&m["maxZat"])?) < payout {
                return None;
            }
            let bps = u32::try_from(num(&m["tiers"][tier])?).ok().filter(|b| *b <= CAP_A_BPS)?;
            Some((bps, fronter.to_lowercase(), fronter.to_string()))
        })
        .min()
        .map(|(bps, _, f)| (f, bps, payout * u128::from(10_000 - bps) / 10_000))
}

/// The payer's dispute record (app.js `dispute`): v1, the kit's.
pub fn dispute(fill_id: &str, tag: &str, txid: &str, index: u32, opening: &str) -> String {
    ordered(&[("fillId", json!(fill_id)), ("lane", json!(1)), ("tag", json!(tag)), ("txid", json!(txid)), ("index", json!(index)), ("opening", json!(opening))])
}

/// The v2 record a front offer carries (app.js `frontRecord`): v1's fields, then `v`,
/// `recvSalt`, `recvPath`. Without the receiver's opening, the v1 record.
pub fn front_record(fill_id: &str, tag: &str, txid: &str, index: u32, opening: &str, recv_salt: &str, recv_path: &[String]) -> String {
    if recv_salt.is_empty() {
        return dispute(fill_id, tag, txid, index, opening);
    }
    ordered(&[("fillId", json!(fill_id)), ("lane", json!(1)), ("tag", json!(tag)), ("txid", json!(txid)), ("index", json!(index)), ("opening", json!(opening)), ("v", json!(2)), ("recvSalt", json!(recv_salt)), ("recvPath", json!(recv_path))])
}

/// A front offer's kit: `{"v":1,"fillId","checkpointId","lane","paymentTag","data","dispute"}`.
pub fn front_kit(fill_id: &str, checkpoint_id: u64, tag: &str, data: &str, record: &str) -> String {
    format!(
        "{{\"v\":1,\"fillId\":{},\"checkpointId\":{checkpoint_id},\"lane\":1,\"paymentTag\":{},\"data\":{},\"dispute\":{record}}}",
        json!(fill_id),
        json!(tag),
        json!(data)
    )
}

/// `{"v":1,"kind":"front","message":<auth>,"sig","kit"}`.
pub fn front_item(auth: &str, sig: &str, kit: &str) -> String {
    format!("{{\"v\":1,\"kind\":\"front\",\"message\":{auth},\"sig\":{},\"kit\":{kit}}}", json!(sig))
}

/// A claim kit for the fill's sponsor (app.js `{ ...itemFromEnvelope(env), kind: 'kit', dispute }`):
/// the claim's item with its kind replaced in place and the v1 record (its text, in the tab's
/// key order) after it.
pub fn kit_item(claim_envelope: &str, record: &str) -> Result<String, String> {
    let item = envelope_item(claim_envelope, Some("kit"), &[])?;
    Ok(format!("{},\"dispute\":{record}}}", &item[..item.len() - 1]))
}

// ------------------------------------------------------------------ the executor

/// The house executor's intent endpoint (transport.js `httpTransport`), sealed.
pub struct Executor<'a> {
    t: &'a dyn Transport,
    seal: Option<(p00r_hybrid_kem::seal::PublicKey, String)>,
    pub key_id: String,
    /// The poll period and limit of [`Executor::settle`] (1 s and 120 s, as transport.js).
    pub poll: Duration,
    pub limit: Duration,
    /// The unit of [`SEND_RETRY_UNITS`] (1 s; shorter in tests).
    pub retry_unit: Duration,
}

/// The waits before each new try of an item the executor could not take for a passing reason,
/// in [`Executor::retry_unit`]s: 60 s in all.
pub const SEND_RETRY_UNITS: [u64; 5] = [2, 4, 8, 16, 30];

/// How an item that could not be taken in all its tries is said (its error starts with it).
pub const UNAVAILABLE: &str = "the house executor could not take";

/// Whether the executor's answer is a passing failure worth the same item again: it could not
/// reach the chain (503 `chain_unavailable`), its gateway or upstream failed (5xx), or it is
/// busy (429). Never a refusal about the item.
pub fn passing(status: u16, code: &str) -> bool {
    status == 429 || status >= 500 || ["chain_unavailable", "busy", "rate_limited"].contains(&code)
}

/// What `send` last sealed: the JSON's and the box's lengths.
#[derive(Clone, Copy, Debug, Default)]
pub struct SealedSizes {
    pub plain: usize,
    pub sealed: usize,
}

impl<'a> Executor<'a> {
    /// With config.json's `sealKey` (refused when it is not a hybrid public key).
    pub fn new(t: &'a dyn Transport, c: &BridgeCfg) -> Result<Executor<'a>, String> {
        let seal = match &c.seal_key {
            Some(k) => {
                let b = p00r_zweb::scan::unhex(k.trim().trim_start_matches("0x")).map_err(|_| "config.json: sealKey is not hex")?;
                let pk = p00r_hybrid_kem::seal::PublicKey::from_bytes(&b).map_err(|e| format!("config.json: sealKey: {}", e.code()))?;
                Some((pk, c.seal_context()))
            }
            None => None,
        };
        let key_id = seal.as_ref().map(|(pk, _)| p00r_zweb::scan::hex(&pk.key_id())).unwrap_or_default();
        Ok(Executor { t, seal, key_id, poll: Duration::from_secs(1), limit: Duration::from_secs(120), retry_unit: Duration::from_secs(1) })
    }

    /// The body as it leaves this machine: the item sealed to the endpoint's key.
    pub fn body(&self, item: &str) -> Result<(Vec<u8>, &'static str, SealedSizes), String> {
        let Some((pk, ctx)) = &self.seal else {
            return Err("the executor publishes no seal key: not sent (p00r sends intents sealed only)".into());
        };
        let mut rnd = [0u8; 64];
        getrandom::getrandom(&mut rnd).map_err(|_| "no random numbers from the OS")?;
        let b = p00r_hybrid_kem::seal::seal(pk, ctx.as_bytes(), item.as_bytes(), &rnd).map_err(|e| format!("seal: {}", e.code()));
        rnd.fill(0);
        let b = b?;
        let sizes = SealedSizes { plain: item.len(), sealed: b.len() };
        Ok((b, "application/octet-stream", sizes))
    }

    /// Sends one item; returns its id (transport.js `send`). A passing failure is not a refusal
    /// (2026-12-09: one Tor stream of the executor's failed, it answered the front offer 503
    /// `chain_unavailable`, and the bridge back ended): the same sealed item is sent again after
    /// [`SEND_RETRY_UNITS`] (2, 4, 8, 16 and 30 s: 60 s in all), each retry said through `out`.
    /// The endpoint answers the same item with the same id, so a retry never queues it twice.
    /// A refusal about the item itself (`bad_signature`, `nonce_used`, …) ends at once.
    pub fn send_told(&self, item: &str, kind: &str, out: &dyn Fn(&str)) -> Result<(String, SealedSizes), String> {
        let (body, ct, sizes) = self.body(item)?;
        let mut tries = 0;
        loop {
            let why = match self.t.post(INTENT_PATH, ct, &body) {
                Ok(r) => {
                    let j = r.json().unwrap_or(json!({}));
                    let code = j["error"].as_str().map(clean).unwrap_or_else(|| r.status.to_string());
                    match j["id"].as_str() {
                        Some(id) if (200..300).contains(&r.status) && !id.is_empty() => return Ok((clean(id), sizes)),
                        _ if passing(r.status, &code) => format!("the house executor could not take the {kind} just now ({code})"),
                        _ => return Err(format!("the executor refused the {kind}: {code}")),
                    }
                }
                Err(e) => format!("the executor did not answer the {kind}: {e}"),
            };
            let Some(units) = SEND_RETRY_UNITS.get(tries) else {
                let all: u64 = SEND_RETRY_UNITS.iter().sum();
                return Err(format!("{UNAVAILABLE} the {kind} in {} tries over {all} s; the last: {why}", tries + 1));
            };
            tries += 1;
            out(&format!("{why}, not a refusal: the same {kind} again in {units} s (try {} of {})", tries + 1, SEND_RETRY_UNITS.len() + 1));
            std::thread::sleep(self.retry_unit * *units as u32);
        }
    }

    /// [`Executor::send_told`], the retries unsaid.
    pub fn send(&self, item: &str, kind: &str) -> Result<(String, SealedSizes), String> {
        self.send_told(item, kind, &|_| {})
    }

    /// Open fronting: the executor's live quotes (transport.js `quotes`); none when it serves
    /// none or does not answer (an executor from before open fronting: 404), so the offer goes
    /// as before.
    pub fn quotes(&self) -> Vec<Value> {
        match self.t.get(&format!("{INTENT_PATH}/quotes")) {
            Ok(r) if r.status == 200 => r.json().and_then(|v| v["quotes"].as_array().cloned()).unwrap_or_default(),
            _ => vec![],
        }
    }

    /// The item's state (transport.js `status`).
    pub fn status(&self, id: &str) -> Result<Value, String> {
        let enc: String = id.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect();
        let r = self.t.get(&format!("{INTENT_PATH}/{enc}"))?;
        if r.status != 200 {
            return Err(format!("the executor does not know {id} ({})", r.status));
        }
        r.json().ok_or_else(|| format!("the executor's status of {id}: not JSON"))
    }

    /// Waits until the item is mined or refused (transport.js `settle`); each new state, and each
    /// new note of the executor's under the same state, said; a note that says the executor's key
    /// lacks the ETH for the transaction (or the fill bond) said in plain words once.
    pub fn settle(&self, id: &str, kind: &str, out: &dyn Fn(&str)) -> Result<Value, String> {
        let t0 = Instant::now();
        let mut last = (String::new(), String::new());
        let mut funds = false;
        loop {
            let s = self.status(id)?;
            let st = s["state"].as_str().unwrap_or("").to_string();
            let note = s["note"].as_str().map(clean).unwrap_or_default();
            if (st.as_str(), note.as_str()) != (last.0.as_str(), last.1.as_str()) {
                out(&state_line(kind, &s));
                if !funds && out_of_funds(&note) {
                    out(&funds_line(kind));
                    funds = true;
                }
            }
            last = (st.clone(), note.clone());
            match st.as_str() {
                "mined" => return Ok(s),
                "refused" => return Err(refusal(kind, &s)),
                _ => {}
            }
            if t0.elapsed() > self.limit {
                return Err(format!(
                    "still {st} after {} s{}{}",
                    self.limit.as_secs(),
                    if note.is_empty() { String::new() } else { format!("; the executor's note: {note}") },
                    if funds { format!(". {}", funds_line(kind)) } else { String::new() }
                ));
            }
            std::thread::sleep(self.poll);
        }
    }
}

/// The executor's status of an item in one line: `<kind>: <state> [tx] [(note)]`.
pub fn state_line(kind: &str, s: &Value) -> String {
    format!(
        "{kind}: {}{}{}",
        s["state"].as_str().map(clean).unwrap_or_default(),
        s["tx"].as_str().map(|t| format!(" {}", clean(t))).unwrap_or_default(),
        s["note"].as_str().map(|n| format!(" ({})", clean(n))).unwrap_or_default()
    )
}

/// Whether the executor's note or reason says its key lacks the ETH to send the transaction (the
/// live 2026-12-08 case: `would revert: eth_estimateGas OutOfFunds` for a reserve's 0.02 ETH fill
/// bond).
pub fn out_of_funds(note: &str) -> bool {
    let n = note.to_ascii_lowercase().replace([' ', '_', '-'], "");
    ["outoffunds", "insufficientfunds", "insufficientbalance"].iter().any(|k| n.contains(k))
}

/// What an out-of-funds note means, in plain words.
pub fn funds_line(kind: &str) -> String {
    if kind == "reserve" {
        "the house executor cannot post the fill bond right now; nothing was paid".into()
    } else {
        format!("the house executor cannot pay for the {kind}'s transaction right now (its key lacks ETH)")
    }
}

/// The executor's refusal of an item, said plainly when it is the executor's own funds.
pub fn refusal(kind: &str, s: &Value) -> String {
    let why = s["reason"].as_str().or(s["note"].as_str()).map(clean).unwrap_or_else(|| "no reason given".into());
    if out_of_funds(&why) { format!("the executor refused the {kind}: {}; its note: {why}", funds_line(kind)) } else { format!("the executor refused it: {why}") }
}

// ------------------------------------------------------------------ the escrow's logs

/// The escrow's logs from its deploy block (config.json `fromBlock`), read in `logChunk` ranges
/// and kept with a saved read point as the p00l's (cache.rs: public logs only, the reorg margin
/// read again on resume); within a run, the last [`REORG`] blocks are read again each time
/// (app.js `getLogsChunked`).
///
/// **The read point's checks** (as the p00l's root check): a long read saves its point every
/// [`SAVE_EVERY`] ranges, so a run that stops halfway goes on from there; a resumed read is
/// checked against the escrow itself: every fill id below `nextFillId()` (read before the head)
/// must have its `FillReserved` in the logs, and the chain's head must not be before the saved
/// point. Otherwise the file is discarded, said, and the logs read again from the deploy block.
pub struct EscrowLogs<'a> {
    rpc: &'a Rpc<'a>,
    address: String,
    from: u64,
    chunk: u64,
    cache: Option<ScanCache>,
    pub logs: Vec<Value>,
    pub next: u64,
    out: &'a dyn Fn(&str),
    /// Resumed from a saved point and not yet checked against the escrow.
    unchecked: bool,
}

/// A long read saves its read point every this many ranges.
pub const SAVE_EVERY: u64 = 20;

/// The topic of an event by its signature.
pub fn topic(sig: &str) -> String {
    api::keccak(&format!("0x{}", p00r_zweb::scan::hex(sig.as_bytes()))).unwrap_or_default()
}

pub const FILL_RESERVED: &str = "FillReserved(uint256,bytes32,address,address,uint256,uint16,uint32,uint32)";

impl<'a> EscrowLogs<'a> {
    pub fn open(rpc: &'a Rpc<'a>, c: &BridgeCfg, cache_dir: Option<&Path>, out: &'a dyn Fn(&str)) -> EscrowLogs<'a> {
        let cache = cache_dir.map(|d| ScanCache::new(d, c.chain_id, &c.escrow, c.from_block));
        let mut l = EscrowLogs { rpc, address: c.escrow.clone(), from: c.from_block, chunk: c.log_chunk, cache, logs: vec![], next: c.from_block, out, unchecked: false };
        if let Some(cc) = l.cache.clone() {
            match cc.load() {
                Ok(Some(s)) => {
                    let to = s.scanned_to;
                    if let Some((logs, next)) = s.resume(c.from_block, c.reorg_margin) {
                        (l.out)(&format!("the escrow's saved read point: block {to}; reading from block {next}"));
                        l.logs = logs;
                        l.next = next;
                        l.unchecked = true;
                    }
                }
                Ok(None) => {}
                Err(why) => {
                    cc.discard();
                    (l.out)(&format!("the escrow's saved read point is not usable ({why}): discarded; reading its logs from its deploy block"));
                }
            }
        }
        l
    }

    /// Reads to the head (the last [`REORG`] blocks again) and saves the read point; a resumed
    /// read is checked against the escrow first (above).
    pub fn read(&mut self) -> Result<(), String> {
        if !self.unchecked {
            return self.read_to_head();
        }
        self.unchecked = false;
        let next_fill = self.next_fill_id()?;
        let head = self.rpc.block_number()?;
        let bad = if head + 1 + REORG < self.next {
            Some(format!("the chain's head {head} is before it"))
        } else {
            self.read_to_head()?;
            self.missing_fill(next_fill).map(|id| format!("it misses fill {id}, which the escrow has (nextFillId {next_fill})"))
        };
        if let Some(why) = bad {
            if let Some(c) = &self.cache {
                c.discard();
            }
            (self.out)(&format!("the escrow's saved read point disagrees with the escrow ({why}): discarded; reading its logs from its deploy block"));
            self.logs.clear();
            self.next = self.from;
            self.read_to_head()?;
        }
        Ok(())
    }

    /// The escrow's `nextFillId()` (by its selector).
    fn next_fill_id(&self) -> Result<u128, String> {
        let sel = &api::keccak(&format!("0x{}", p00r_zweb::scan::hex(b"nextFillId()")))?[..10];
        dec(&json!(api::decode_word(&self.rpc.eth_call(&self.address, sel)?)?))
    }

    /// The first fill id below `next_fill` with no `FillReserved` in the logs.
    pub fn missing_fill(&self, next_fill: u128) -> Option<u128> {
        let t = topic(FILL_RESERVED);
        let ids: std::collections::HashSet<u128> = self
            .logs
            .iter()
            .filter(|l| l["topics"][0].as_str().is_some_and(|x| x.eq_ignore_ascii_case(&t)))
            .filter_map(|l| l["topics"][1].as_str().and_then(|w| word128(w).ok()))
            .collect();
        (1..next_fill).find(|i| !ids.contains(i))
    }

    fn save(&self, to: u64) {
        if let Some(c) = &self.cache
            && let Err(e) = c.save(&Saved { scanned_to: to, logs: self.logs.clone() })
        {
            (self.out)(&format!("the escrow's read point was not saved: {e}"));
        }
    }

    fn read_to_head(&mut self) -> Result<(), String> {
        let head = self.rpc.block_number()?;
        let again = self.from.max(self.next.min(head + 1).saturating_sub(REORG));
        if again < self.next {
            self.logs.retain(|l| quantity(&l["blockNumber"]).map(|b| (b as u64) < again).unwrap_or(false));
            self.next = again;
        }
        if head < self.next {
            return Ok(());
        }
        let n = head - self.next + 1;
        let t = Instant::now();
        let long = n > SAVE_EVERY * self.chunk;
        if long {
            (self.out)(&format!(
                "reading the escrow's logs: {n} blocks from block {} in ranges of {}{}",
                self.next,
                self.chunk,
                if self.cache.is_some() { format!(" (the read point saved every {SAVE_EVERY} ranges)") } else { String::new() }
            ));
        }
        let filter = json!({"address": self.address});
        let mut b = self.next;
        let mut ranges = 0;
        while b <= head {
            let e = (b + self.chunk - 1).min(head);
            for l in self.rpc.get_logs(&filter, b, e)? {
                self.logs.push(keep(&l));
            }
            b = e + 1;
            self.next = b;
            ranges += 1;
            if long && ranges % SAVE_EVERY == 0 && b <= head {
                self.save(e);
            }
        }
        self.next = head + 1;
        if long {
            (self.out)(&format!("read to block {head} in {:.1} s", t.elapsed().as_secs_f64()));
        }
        self.save(head);
        Ok(())
    }

    /// The decoded events from block `from` on, in chain order (app.js `escrowEvents`).
    pub fn events(&self, from: u64) -> Vec<Value> {
        decode_events(&self.logs, from)
    }
}

/// Kept logs (`blockNumber`, `logIndex`, `transactionHash`, `topics`, `data`) decoded, from
/// block `from` on, in chain order.
pub fn decode_events(logs: &[Value], from: u64) -> Vec<Value> {
    let mut v: Vec<Value> = logs
        .iter()
        .filter(|l| quantity(&l["blockNumber"]).is_ok_and(|b| b as u64 >= from))
        .filter_map(|l| {
            let topics: Vec<String> = l["topics"].as_array()?.iter().filter_map(|t| t.as_str().map(String::from)).collect();
            let mut e = api::decode_log(&topics, l["data"].as_str()?).ok()??;
            e["block"] = json!(quantity(&l["blockNumber"]).unwrap_or(0) as u64);
            e["li"] = json!(quantity(&l["logIndex"]).unwrap_or(0) as u64);
            e["tx"] = l["transactionHash"].clone();
            Some(e)
        })
        .collect();
    v.sort_by_key(|e| (e["block"].as_u64().unwrap_or(0), e["li"].as_u64().unwrap_or(0)));
    v
}

/// The parts of a log the escrow's readers keep.
fn keep(l: &Value) -> Value {
    json!({"blockNumber": l["blockNumber"], "logIndex": l["logIndex"], "transactionHash": l["transactionHash"], "topics": l["topics"], "data": l["data"]})
}

// ------------------------------------------------------------------ open orders, newest first

/// How far back a bridge back looks for an open order, in seconds: the house entry keeper's
/// order lives 6 h (`ENTRY_KEEP_TTL`, default 21600), the house's exit offers 1 h (`ORDER_TTL`).
/// The escrow sets no upper bound on an order's expiry, so an order opened longer ago with a
/// longer life is not seen here; config.json `orderLookbackS` moves the bound.
pub const ORDER_LOOKBACK_S: u64 = 21_600;
/// Added to the lookback for the error of the block time's estimate.
pub const LOOKBACK_SLACK_S: u64 = 900;
/// The first range asked for when reading back from the head: a public Base Sepolia node takes
/// 50,000 blocks a query (publicnode, 2026-12-09); halved on a refusal, down to `logChunk`.
pub const ORDER_SCAN_CHUNK: u64 = 50_000;
/// Blocks between the two timestamps that estimate the chain's block time.
pub const PROBE_BLOCKS: u64 = 10_000;
/// Seconds a block when the estimate fails (Base Sepolia makes one every 2 s: the smaller value
/// only reads further back).
const FALLBACK_BLOCK_S: f64 = 0.2;

/// The escrow's recent logs, to find an open order fast (app.js `openOrders`): read back from
/// the head in large ranges, stopping at the first range that holds a usable order or at the
/// lookback bound, instead of forward from the deploy block or an old read point (2026-12-09:
/// 452,847 blocks in 91 s over Tor before the LP's order was found). Later looks read only the
/// blocks since. An order found here is a candidate: the caller reads it on chain (`getOrder`)
/// before it reserves.
pub struct OrderWindow<'a> {
    rpc: &'a Rpc<'a>,
    address: String,
    floor: u64,
    min_chunk: u64,
    /// The range asked for now (halved after a refusal, for the rest of the run).
    pub chunk: u64,
    lookback_s: u64,
    logs: Vec<Value>,
    lo: u64,
    hi: Option<u64>,
    /// `eth_getLogs` calls made, refusals included.
    pub ranges: u64,
}

impl<'a> OrderWindow<'a> {
    pub fn new(rpc: &'a Rpc<'a>, c: &BridgeCfg) -> OrderWindow<'a> {
        let min_chunk = c.log_chunk.max(1);
        OrderWindow { rpc, address: c.escrow.clone(), floor: c.from_block, min_chunk, chunk: ORDER_SCAN_CHUNK.max(min_chunk), lookback_s: c.order_lookback_s, logs: vec![], lo: 0, hi: None, ranges: 0 }
    }

    /// The oldest block worth reading at `head` (time `now`): the lookback in blocks, from the
    /// block time over the last [`PROBE_BLOCKS`]; never before the deploy block.
    pub fn bound(&self, head: u64, now: u64) -> Result<u64, String> {
        let probe = head.saturating_sub(PROBE_BLOCKS).max(self.floor);
        let spb = if probe < head {
            let s = now.saturating_sub(self.rpc.block_time(probe)?) as f64 / (head - probe) as f64;
            if s > 0.0 { s.min(60.0) } else { FALLBACK_BLOCK_S }
        } else {
            FALLBACK_BLOCK_S
        };
        let back = ((self.lookback_s + LOOKBACK_SLACK_S) as f64 / spb).ceil() as u64;
        Ok(head.saturating_sub(back).max(self.floor))
    }

    /// The logs of [a, b] in ranges of `chunk`; a refused range is halved, down to `logChunk`
    /// (the config's own range, then asked with the usual retries).
    fn fetch(&mut self, a: u64, b: u64) -> Result<Vec<Value>, String> {
        let filter = json!({"address": self.address});
        let mut out = vec![];
        let mut x = a;
        while x <= b {
            let e = x.saturating_add(self.chunk - 1).min(b);
            self.ranges += 1;
            let got = if self.chunk > self.min_chunk { self.rpc.get_logs_once(&filter, x, e) } else { self.rpc.get_logs(&filter, x, e) };
            match got {
                Ok(v) => {
                    out.extend(v.iter().map(keep));
                    x = e + 1;
                }
                Err(_) if self.chunk > self.min_chunk => self.chunk = (self.chunk / 2).max(self.min_chunk),
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    /// The first look: back from the head, range by range. `usable` gets each range's decoded
    /// events (the newest range first) and says whether they hold a usable order, which ends the
    /// read. Returns the blocks read.
    pub fn back(&mut self, now: u64, usable: &mut dyn FnMut(&[Value]) -> Result<bool, String>) -> Result<u64, String> {
        let head = self.rpc.block_number()?;
        let bound = self.bound(head, now)?;
        self.hi = Some(head);
        self.lo = head + 1;
        while self.lo > bound {
            let b = self.lo - 1;
            let a = b.saturating_sub(self.chunk - 1).max(bound);
            let mut got = self.fetch(a, b)?;
            self.lo = a;
            let found = usable(&decode_events(&got, 0))?;
            got.append(&mut self.logs);
            self.logs = got;
            if found {
                break;
            }
        }
        Ok(head + 1 - self.lo)
    }

    /// A later look: the blocks since the last one (the last [`REORG`] again).
    pub fn forward(&mut self) -> Result<(), String> {
        let Some(hi) = self.hi else { return Ok(()) };
        let head = self.rpc.block_number()?;
        let again = self.lo.max((hi + 1).min(head + 1).saturating_sub(REORG));
        self.logs.retain(|l| quantity(&l["blockNumber"]).is_ok_and(|b| (b as u64) < again));
        if head >= again {
            let mut got = self.fetch(again, head)?;
            self.logs.append(&mut got);
        }
        self.hi = Some(head);
        Ok(())
    }

    /// Every event read, in chain order.
    pub fn events(&self) -> Vec<Value> {
        decode_events(&self.logs, 0)
    }

    /// The oldest block read.
    pub fn lo(&self) -> u64 {
        self.lo
    }
}

// ------------------------------------------------------------------ quotes (app.js tripQuote, quoteLines)

/// A trip's expected payout and fee share before signing (app.js `tripQuote`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TripQuote {
    pub max_fee: Option<u128>,
    pub fee: u128,
    pub payout: u128,
    pub bps: u128,
    pub min: Option<u128>,
    pub pf: u128,
}

/// The quote of a trip of `amount` (zat) from the escrow's shares and today's base fee: `out`
/// prices the open (capped at the balance left), `back` the reserve after the protocol fee.
pub fn trip_quote(out: bool, amount: u128, base_fee: u128, share: u16, protocol_fee_bps: u128, bal: Option<u128>) -> Result<Option<TripQuote>, String> {
    let gas = |k: &str| api::fee_gas()[k].as_u64().unwrap_or(0);
    let q = |k: &str, price: u128, cap: u128| api::fee_quote(gas(k), &price.to_string(), share, &cap.to_string());
    let of = |fee: u128| (fee * 10_000).checked_div(amount).unwrap_or(10_000);
    let ceil = |a: u128, b: u128| a.div_ceil(b);
    if out {
        let Some(bal) = bal else { return Ok(None) };
        let cap = bal.saturating_sub(amount);
        let Some(max) = q("open", 2 * base_fee, cap)?["maxFee"].as_str().map(|s| s.parse::<u128>().unwrap_or(0)) else { return Ok(None) };
        let want: u128 = q("open", base_fee + TIP_WEI, cap)?["want"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0);
        let fee = want.min(max);
        return Ok(Some(TripQuote { max_fee: Some(max), fee, payout: amount, bps: of(fee), min: Some(ceil(10_000 * fee, FEE_WARN_BPS)), pf: 0 }));
    }
    let gross = amount - amount * protocol_fee_bps / 10_000;
    let max = q("reserveAll", 2 * base_fee, gross)?["maxFee"].as_str().and_then(|s| s.parse::<u128>().ok());
    let want: u128 = q("reserveAll", base_fee + TIP_WEI, gross)?["want"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0);
    let fee = match max {
        Some(m) if want >= m => m,
        _ => want,
    };
    let payout = gross.saturating_sub(fee);
    let min = (FEE_WARN_BPS > protocol_fee_bps).then(|| ceil(10_000 * fee, FEE_WARN_BPS - protocol_fee_bps));
    Ok(Some(TripQuote { max_fee: max, fee, payout, bps: of(amount - payout), min, pf: protocol_fee_bps }))
}

/// An amount at a glance: three significant digits (app.js `about`).
pub fn about(zat: u128) -> String {
    if zat == 0 {
        return "0.00000000".into();
    }
    let x = zat as f64 / 1e8;
    let digits = 3 - 1 - x.abs().log10().floor() as i32;
    let s = if digits > 0 { format!("{:.*}", digits as usize, x) } else { format!("{}", (x / 10f64.powi(-digits)).round() * 10f64.powi(-digits)) };
    // JS `String(Number(x.toPrecision(3)))`: no trailing zeros.
    if s.contains('.') { s.trim_end_matches('0').trim_end_matches('.').to_string() } else { s }
}

fn pct(bps: u128) -> String {
    let n = if bps < 10_000 {
        let s = format!("{:.1}", bps as f64 / 100.0);
        s.strip_suffix(".0").map(String::from).unwrap_or(s)
    } else {
        format!("{}", (bps as f64 / 100.0).round())
    };
    n + "%"
}

/// What a quote shows before signing (app.js `quoteLines`): what you receive and the fee share,
/// and above [`FEE_WARN_BPS`] a warning with the smallest amount under it.
pub fn quote_lines(out: bool, amount: u128, tq: &TripQuote) -> (String, String) {
    let asset = if out { "shielded test ZEC" } else { "test zZEC" };
    let round = |z: u128| z.div_ceil(10_000) * 10_000;
    let net = if out { String::new() } else { format!(", plus our chain's {} test ZEC network fee", about(BACK_FEE_ZAT)) };
    if !out && tq.payout == 0 {
        let warn = tq.min.map(|m| format!("From {} test zZEC the fees are under {}.", about(round(m)), pct(FEE_WARN_BPS))).unwrap_or_default();
        return (format!("at {} the fees (about {} test zZEC) take the whole payout", about(amount), about(amount - tq.payout)), warn);
    }
    let get = format!("you receive about {} {asset} (fees about {} of the amount{net})", about(tq.payout), pct(tq.bps));
    if tq.bps <= FEE_WARN_BPS {
        return (get, String::new());
    }
    let mut warn = format!("Fees are above {} at this amount: the house's costs are about the same for every trip.", pct(FEE_WARN_BPS));
    let Some(m) = tq.min else { return (get, warn) };
    let m = round(m);
    if !out && m > BACK_ORDER_MAX {
        let a = BACK_ORDER_MAX;
        let at_max = ((a * tq.pf) / 10_000 + tq.fee) * 10_000 / a;
        warn += &format!(" At today's gas they fall under {} only from {}, above the house's largest order ({}, about {} in fees).", pct(FEE_WARN_BPS), about(m), about(a), pct(at_max));
    } else {
        warn += &format!(" From {} test zZEC they are under {}.", about(m), pct(FEE_WARN_BPS));
    }
    (get, warn)
}

/// An amount of test zZEC or test ZEC as the bridge's fields read it (app.js `parseZz`): up to 9
/// digits, a point, up to 8 decimals, digits on at least one side (".5" and "5." are 0.5 and 5).
pub fn parse_zz(text: &str) -> Result<u128, String> {
    let bad = || format!("\"{text}\" is not an amount: digits, and at most 8 after the point");
    let t = text.trim();
    let (i, f) = t.split_once('.').unwrap_or((t, ""));
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if i.len() > 9 || f.len() > 8 || !digits(i) || !digits(f) || (i.is_empty() && f.is_empty()) {
        return Err(bad());
    }
    let int: u128 = if i.is_empty() { 0 } else { i.parse().map_err(|_| bad())? };
    let frac: u128 = format!("{f:0<8}").parse().map_err(|_| bad())?;
    Ok(int * 100_000_000 + frac)
}

/// "0.0001 test zZEC" style: the tab's `zz` with 8 decimals.
pub fn zz(v: u128) -> String {
    let s = format!("{v:09}");
    let (i, f) = s.split_at(s.len() - 8);
    format!("{i}.{f}")
}

/// A short id for reading (app.js `short`).
pub fn short(h: &str) -> String {
    if h.chars().count() > 14 { format!("{}…{}", &h[..8], &h[h.len() - 6..]) } else { h.to_string() }
}

/// The units of a zat amount without trailing zeros.
pub fn zec(v: u128) -> String {
    fmt_units(v, 8)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> BridgeCfg {
        let v: Value = serde_json::from_str(include_str!("../../../infra/private-testnet/web-c-84532/config.json")).unwrap();
        BridgeCfg::parse(&Config::parse(v).unwrap()).unwrap()
    }

    #[test]
    fn the_private_testnets_bridge_config() {
        let c = cfg();
        assert!(c.escrow.eq_ignore_ascii_case("0x33fde0e5cca61171d6c84a02f7b9990a51900604"));
        assert!(c.escrow != c.escrow.to_ascii_lowercase(), "checksummed (EIP-55), as the tab's main(): {}", c.escrow);
        assert_eq!(c.executor, "0x90B8943F99B447E433bC09B5Fb510aAcFAef10a9");
        assert!(c.zc && c.receivers && c.seal_key.is_some());
        assert_eq!((c.from_block, c.log_chunk, c.zc_poll, c.early_confs), (68236296, 5000, 10, None));
        assert_eq!(c.exit_fill, EXIT_FILL);
        assert_eq!(c.fronter, None, "the repo's config names no house.fronter: no early front");
        assert_eq!(c.seal_context(), format!("p00rtal-seal-v1/intent/84532/{}", c.escrow.to_ascii_lowercase()));
        c.check_trip().unwrap();
        let mut v: Value = serde_json::from_str(include_str!("../../../infra/private-testnet/web-c-84532/config.json")).unwrap();
        v["exitFill"] = json!({"min": 10, "max": "20"});
        v["sealKey"] = json!("");
        let d = BridgeCfg::parse(&Config::parse(v).unwrap()).unwrap();
        assert_eq!(d.exit_fill, (10, 20));
        assert!(d.check_trip().unwrap_err().contains("sealKey"));
    }

    /// The items as the tab's JSON.stringify writes them: an envelope's message in canonical
    /// order with its sig moved out, extra keys after, the kit's kind replaced in place.
    #[test]
    fn items_byte_for_byte() {
        let env = r#"{"chain":84532,"escrow":"0xE","intent":{"deadline":"9","nonce":"1"},"kind":"open","order":{"amount":"5"},"premium":{"duration":0},"sig":"0xs","signer":"0xS","v":2}"#;
        assert_eq!(
            envelope_item(env, None, &[("receivers", json!("{\"lane\":\"P\"}"))]).unwrap(),
            r#"{"v":1,"kind":"open","message":{"chain":84532,"escrow":"0xE","intent":{"deadline":"9","nonce":"1"},"kind":"open","order":{"amount":"5"},"premium":{"duration":0},"signer":"0xS","v":2},"sig":"0xs","receivers":"{\"lane\":\"P\"}"}"#
        );
        let d = dispute("7", "0xt", "ab", 1, "cd");
        assert_eq!(d, r#"{"fillId":"7","lane":1,"tag":"0xt","txid":"ab","index":1,"opening":"cd"}"#);
        let pm = permit_message("0xO", "0xE", 1_000_123, "0", 77);
        assert_eq!(permit_item(&pm, "0xs"), r#"{"v":1,"kind":"permit","message":{"owner":"0xO","spender":"0xE","value":"1000123","nonce":"0","deadline":"77"},"sig":"0xs"}"#);
        let a = front_auth("7", "0xH", ZERO, "0xZ", 90, "123", 900);
        let rec = front_record("7", "0xt", "ab", 1, "cd", "ee", &["11".into(), "22".into()]);
        assert_eq!(rec, r#"{"fillId":"7","lane":1,"tag":"0xt","txid":"ab","index":1,"opening":"cd","v":2,"recvSalt":"ee","recvPath":["11","22"]}"#);
        assert_eq!(front_record("7", "0xt", "ab", 1, "cd", "", &[]), d, "no receiver opening: the v1 record");
        let kit = front_kit("7", 12, "0xt", "0x", &rec);
        assert_eq!(
            front_item(&a, "0xs", &kit),
            format!(r#"{{"v":1,"kind":"front","message":{{"fillId":"7","holder":"0xH","fronter":"{ZERO}","asset":"0xZ","minOut":"90","nonce":"123","deadline":"900"}},"sig":"0xs","kit":{{"v":1,"fillId":"7","checkpointId":12,"lane":1,"paymentTag":"0xt","data":"0x","dispute":{rec}}}}}"#)
        );
    }

    /// Open fronting: the visitor addresses its offer to the cheapest live quote for its tier.
    #[test]
    fn the_offer_goes_to_the_cheapest_live_quote_for_its_tier() {
        let q = |fronter: &str, tiers: Value, max: &str, expires: u64| json!({"v": 1, "kind": "quote", "message": {"chain": "84532", "escrow": "0xE5", "fronter": fronter, "tiers": tiers, "maxZat": max, "expires": expires.to_string()}, "sig": "0x"});
        let now = 1_000;
        let qs = vec![
            q("0xA1", json!({"0": 111, "final": 39}), "10000000", now + 600),
            q("0xB2", json!({"0": 60, "final": 20}), "10000000", now + 600),
            q("0xC3", json!({"final": 5}), "100", now + 600),        // too small
            q("0xD4", json!({"final": 4}), "10000000", now + 30),    // dies within the lead
            q("0xE5", json!({"final": 600}), "10000000", now + 600), // above Cap A
        ];
        assert_eq!(pick_quote(&qs, 84532, "0xe5", "0", 1_000_000, now), Some(("0xB2".into(), 60, 994_000)));
        assert_eq!(pick_quote(&qs, 84532, "0xE5", "final", 1_000_000, now), Some(("0xB2".into(), 20, 998_000)));
        assert_eq!(pick_quote(&qs, 84532, "0xE5", "final", 50, now), Some(("0xC3".into(), 5, 49)));
        assert_eq!(pick_quote(&qs, 84532, "0xE5", "3", 1_000_000, now), None, "no quote for the tier: as before");
        assert_eq!(pick_quote(&qs, 1, "0xE5", "0", 1_000_000, now), None, "another chain");
        assert_eq!(pick_quote(&qs, 84532, "0xFF", "0", 1_000_000, now), None, "another escrow");
        assert_eq!(pick_quote(&[], 84532, "0xE5", "0", 1_000_000, now), None);
        // a tie goes to the lower address
        let tie = vec![q("0xB2", json!({"final": 9}), "10000000", now + 600), q("0xa1", json!({"final": 9}), "10000000", now + 600)];
        assert_eq!(pick_quote(&tie, 84532, "0xE5", "final", 1_000, now).unwrap().0, "0xa1");
    }

    /// The kit's dispute is the v1 record in the tab's key order: `envelope_item` keeps an extra
    /// object's text only when it re-serializes the same, so the kit is built from its text.
    #[test]
    fn kit_keeps_the_records_order() {
        let claim = r#"{"claim":{"fillId":"7"},"kind":"claim","sig":"0xs","v":2}"#;
        let d = dispute("7", "0xt", "ab", 1, "cd");
        let k = kit_item(claim, &d).unwrap();
        assert_eq!(k, format!(r#"{{"v":1,"kind":"kit","message":{{"claim":{{"fillId":"7"}},"kind":"claim","v":2}},"sig":"0xs","dispute":{d}}}"#));
    }

    #[test]
    fn the_executor_seals_and_opens() {
        use p00r_hybrid_kem::seal::SecretKey;
        let sk = SecretKey::from_seed(&[4; 32]);
        let mut c = cfg();
        c.seal_key = Some(p00r_zweb::scan::hex(&sk.public().to_bytes()));
        struct No;
        impl Transport for No {
            fn get(&self, _: &str) -> Result<crate::transport::Reply, String> {
                Err("no".into())
            }
            fn post(&self, _: &str, _: &str, _: &[u8]) -> Result<crate::transport::Reply, String> {
                Err("no".into())
            }
            fn describe(&self) -> String {
                "no".into()
            }
        }
        let e = Executor::new(&No, &c).unwrap();
        let (b, ct, s) = e.body("{\"v\":1}").unwrap();
        assert_eq!(ct, "application/octet-stream");
        assert!(s.sealed > s.plain);
        assert_eq!(sk.open(c.seal_context().as_bytes(), &b).unwrap(), b"{\"v\":1}");
        assert!(sk.open(b"p00rtal-seal-v1/intent/1/0x0", &b).is_err(), "bound to this deployment");
        c.seal_key = None;
        assert!(Executor::new(&No, &c).unwrap().body("{}").unwrap_err().contains("sealed only"));
    }

    /// The quote lines, against the tab's arithmetic (app.js `tripQuote`, `quoteLines`), at the
    /// founder's first bridge back's base fee (2026-12-07, about 0.005 gwei).
    #[test]
    fn quotes_as_the_tab() {
        assert_eq!(about(128_347), "0.00128");
        assert_eq!(about(800_000), "0.008");
        assert_eq!(about(10_000), "0.0001");
        assert_eq!(about(1_234_567_890), "12.3");
        assert_eq!(pct(930), "9.3%");
        assert_eq!(pct(1000), "10%");
        assert_eq!(pct(25_000), "250%");
        let q = trip_quote(false, 800_000, 5_000_000, 0, 25, None).unwrap().unwrap();
        assert_eq!(q.payout, 800_000 - 2000 - q.fee);
        let (get, warn) = quote_lines(false, 800_000, &q);
        assert!(get.starts_with("you receive about ") && get.ends_with("of the amount, plus our chain's 0.0001 test ZEC network fee)"), "{get}");
        assert_eq!(warn.is_empty(), q.bps <= FEE_WARN_BPS);
        let o = trip_quote(true, 1_000_000, 5_000_000, 0, 0, Some(5_000_000)).unwrap().unwrap();
        assert_eq!(o.payout, 1_000_000);
        assert!(o.fee <= o.max_fee.unwrap());
        assert!(quote_lines(true, 1_000_000, &o).0.contains("shielded test ZEC (fees about "));
        assert_eq!(trip_quote(true, 1, 1, 0, 0, None).unwrap(), None);
        // A payout of nothing: the whole amount in fees, and the smallest amount under 10%.
        let tiny = trip_quote(false, 1_000, 5_000_000, 0, 25, None).unwrap().unwrap();
        assert_eq!(tiny.payout, 0);
        assert!(quote_lines(false, 1_000, &tiny).0.contains("take the whole payout"));
    }

    /// The live note of 2026-12-08 and its kin read as the executor's own funds; settle says each
    /// new note under the same state, the plain line once, and stops with both on its limit.
    #[test]
    fn the_executors_notes_and_its_funds() {
        assert!(out_of_funds("would revert: eth_estimateGas OutOfFunds"));
        assert!(out_of_funds("insufficient funds for gas * price + value"));
        assert!(out_of_funds("Insufficient_Balance"));
        assert!(!out_of_funds("waiting for a slot"));
        assert!(!out_of_funds(""));
        assert_eq!(funds_line("reserve"), "the house executor cannot post the fill bond right now; nothing was paid");
        assert!(funds_line("claim").contains("claim's transaction"));
        let r = refusal("reserve", &json!({"state": "refused", "reason": "would revert: OutOfFunds"}));
        assert!(r.contains("cannot post the fill bond right now; nothing was paid") && r.contains("its note: would revert: OutOfFunds"), "{r}");
        assert_eq!(refusal("open", &json!({"state": "refused", "reason": "bad nonce"})), "the executor refused it: bad nonce");
        assert_eq!(state_line("reserve", &json!({"state": "sent", "tx": "0xt", "note": "n"})), "reserve: sent 0xt (n)");

        struct Seq(RefCell<Vec<Value>>);
        impl Transport for Seq {
            fn get(&self, _: &str) -> Result<crate::transport::Reply, String> {
                let mut v = self.0.borrow_mut();
                let s = if v.len() > 1 { v.remove(0) } else { v[0].clone() };
                Ok(crate::transport::Reply { status: 200, body: s.to_string().into_bytes() })
            }
            fn post(&self, _: &str, _: &str, _: &[u8]) -> Result<crate::transport::Reply, String> {
                Err("no".into())
            }
            fn describe(&self) -> String {
                "seq".into()
            }
        }
        let oof = json!({"state": "queued", "note": "would revert: eth_estimateGas OutOfFunds"});
        let t = Seq(RefCell::new(vec![json!({"state": "queued"}), oof.clone(), oof.clone(), json!({"state": "mined", "tx": "0xt"})]));
        let mut x = Executor::new(&t, &cfg()).unwrap();
        x.poll = Duration::from_millis(1);
        let lines = RefCell::new(vec![]);
        let out = |l: &str| lines.borrow_mut().push(l.to_string());
        assert_eq!(x.settle("1", "reserve", &out).unwrap()["tx"], json!("0xt"));
        assert_eq!(
            *lines.borrow(),
            ["reserve: queued", "reserve: queued (would revert: eth_estimateGas OutOfFunds)", "the house executor cannot post the fill bond right now; nothing was paid", "reserve: mined 0xt"]
        );
        let t = Seq(RefCell::new(vec![oof]));
        let mut x = Executor::new(&t, &cfg()).unwrap();
        x.poll = Duration::from_millis(1);
        x.limit = Duration::from_millis(20);
        let e = x.settle("1", "reserve", &|_| {}).unwrap_err();
        assert!(e.starts_with("still queued after 0 s; the executor's note: would revert") && e.ends_with("cannot post the fill bond right now; nothing was paid"), "{e}");
    }

    #[test]
    fn amounts_as_parse_zz() {
        assert_eq!(parse_zz(".5").unwrap(), 50_000_000);
        assert_eq!(parse_zz("5.").unwrap(), 500_000_000);
        assert_eq!(parse_zz(" 0.008 ").unwrap(), 800_000);
        assert_eq!(parse_zz("0.00025").unwrap(), 25_000);
        assert_eq!(parse_zz("123456789.12345678").unwrap(), 12_345_678_912_345_678);
        for bad in ["", ".", "1.123456789", "1234567890", "1,5", "-1", "1e3", "0x10", "1 .5"] {
            assert!(parse_zz(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn numbers_and_words() {
        assert_eq!(zz(800_000), "0.00800000");
        assert_eq!(zz(123_456_789), "1.23456789");
        assert_eq!(dec(&json!("0x10")).unwrap(), 16);
        assert_eq!(dec(&json!("42")).unwrap(), 42);
        assert_eq!(dec(&json!(7)).unwrap(), 7);
        assert_eq!(word128(&format!("0x{:064x}", 99u8)).unwrap(), 99);
        assert!(word128(&format!("0x1{}", "0".repeat(63))).is_err());
        assert_eq!(short("0x1234567890abcdef1234"), "0x123456…ef1234");
    }
}
