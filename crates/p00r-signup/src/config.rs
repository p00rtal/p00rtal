//! `signup.json` (example: `infra/signup/signup.example.json`).
//!
//! Two state directories (both gitignored, 0700):
//! - `state_dir` (the online intake: scanner + onion form) holds `intake.ivk` (viewing key only),
//!   `scan.json` (cursor) and `queue.json` (sealed applications);
//! - `admin_dir` (the review tool only; never mounted into a container) holds `seal.key` (opens
//!   sealed boxes), `intake.sk` (the intake's spending key, kept offline for sweeps) and
//!   `reply.key` (the transparent float that pays approval memos).

use crate::chain::Net;
use crate::h2::Endpoint;
use anyhow::{Context, Result, anyhow, ensure};
use serde_json::Value;
use std::path::PathBuf;

#[derive(Clone, Debug)]
pub struct Config {
    /// Domain separator signed into every application (one per deployment).
    pub signup_id: String,
    pub network: String,
    pub net: Net,
    /// Compressed secp256k1 public key applications are sealed to (v1, classical: the memo
    /// channel).
    pub seal_pk: [u8; 33],
    /// PQ11: the hybrid key (X25519 + ML-KEM-768, 1,217 bytes, PQ4's sealed box) v2 applications
    /// are sealed to, for the onion and CLI channels; derived from the same seal secret
    /// (`p00r-signup keygen` prints it). Unset: every channel stays v1.
    pub seal_pk_v2: Option<crate::seal::HybridPublicKey>,
    /// The intake UA applicants pay (testnet `utest1…`).
    pub intake_ua: String,
    pub intake_receiver: orchard::Address,
    /// lightwalletd endpoints; with two or more, every compact block is cross-checked.
    pub servers: Vec<Endpoint>,
    pub socks: Option<String>,
    /// First height to scan (the intake key's birthday).
    pub start_height: u64,
    pub confirmations: u64,
    pub scan_every_secs: u64,
    /// Up to this many other shielded transactions of the same block are fetched along with an
    /// application, so a light server can't tell which one was the sign-up.
    pub decoys: usize,
    pub listen: String,
    pub http_threads: usize,
    /// Applications (and their sealed contacts) are deleted after this many days.
    pub retention_days: u64,
    /// Lowest PoW difficulty accepted (default and maximum: 10, what applicants solve).
    pub pow_difficulty: u8,
    pub state_dir: PathBuf,
    pub queue: PathBuf,
    pub admin_dir: PathBuf,
    /// `p00r-faucet`'s config (its state dir has the pepper; `invites` is the store).
    pub faucet_config: Option<PathBuf>,
    /// Pre-beta default slots for a tester's own code.
    pub code_slots: String,
    /// Zats sent with an approval memo.
    pub reply_zat: u64,
    /// Confirmations a coin needs before `--send` spends it.
    pub min_conf: u64,
    /// Shown in approval memos (the faucet's onion URL).
    pub faucet_url: String,
}

fn s(v: &Value, k: &str) -> Result<String> {
    v[k].as_str().map(str::to_string).with_context(|| format!("config: `{k}` must be a string"))
}
fn n(v: &Value, k: &str, d: u64) -> Result<u64> {
    match &v[k] {
        Value::Null => Ok(d),
        x => x.as_u64().with_context(|| format!("config: `{k}` must be a non-negative integer")),
    }
}

impl Config {
    pub fn load(path: &std::path::Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("read config {}", path.display()))?;
        Self::parse(&serde_json::from_str(&text).context("config is not JSON")?)
    }

    pub fn parse(v: &Value) -> Result<Self> {
        let signup_id = s(v, "signup_id")?;
        ensure!(!signup_id.is_empty() && signup_id.len() <= 64 && signup_id.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)), "config: signup_id must be 1-64 of [A-Za-z0-9-_.]");
        let network = v["network"].as_str().unwrap_or("test").to_string();
        let net = Net::parse(&network)?;
        let seal_pk: [u8; 33] = p00r_faucet::hex::decode_fixed(&s(v, "seal_pk")?).context("config: seal_pk must be 66 hex characters (compressed secp256k1)")?;
        crate::seal::parse_pk(&seal_pk)?;
        let seal_pk_v2 = match v["seal_pk_v2"].as_str() {
            None => None,
            Some(h) => Some(crate::seal::parse_hybrid_pk(&p00r_faucet::hex::decode(h).context("config: seal_pk_v2 must be hex")?).context("config: seal_pk_v2")?),
        };
        let intake_ua = s(v, "intake_ua")?;
        let intake_receiver = crate::chain::parse_ua(&intake_ua, &net).map_err(|e| anyhow!("config: intake_ua: {e}"))?;
        let socks = v["socks"].as_str().map(str::to_string);
        let servers = v["light_servers"]
            .as_array()
            .context("config: light_servers must be a list of URLs")?
            .iter()
            .map(|u| Endpoint::parse(u.as_str().context("config: light server URLs are strings")?, socks.as_deref()))
            .collect::<Result<Vec<_>>>()?;
        ensure!(!servers.is_empty(), "config: at least one light server");
        let state_dir = PathBuf::from(s(v, "state_dir")?);
        Ok(Config {
            signup_id,
            network,
            net,
            seal_pk,
            seal_pk_v2,
            intake_ua,
            intake_receiver,
            servers,
            socks,
            start_height: n(v, "start_height", 1)?,
            confirmations: n(v, "confirmations", 3)?.clamp(1, 100),
            scan_every_secs: n(v, "scan_every_secs", 120)?.clamp(10, 3600),
            decoys: n(v, "decoys", 4)?.min(32) as usize,
            listen: v["listen"].as_str().unwrap_or("127.0.0.1:8620").to_string(),
            http_threads: n(v, "http_threads", 4)?.clamp(1, 32) as usize,
            retention_days: n(v, "retention_days", 30)?.clamp(1, 30),
            pow_difficulty: n(v, "pow_difficulty", 10)?.clamp(1, 10) as u8,
            queue: v["queue"].as_str().map(PathBuf::from).unwrap_or_else(|| state_dir.join("queue.json")),
            state_dir,
            admin_dir: PathBuf::from(v["admin_dir"].as_str().unwrap_or("admin")),
            faucet_config: v["faucet_config"].as_str().map(PathBuf::from),
            code_slots: v["code_slots"].as_str().unwrap_or("lp=0,light=2").to_string(),
            reply_zat: n(v, "reply_zat", 10_000)?,
            min_conf: n(v, "min_conf", 1)?.clamp(1, 1000),
            faucet_url: v["faucet_url"].as_str().unwrap_or("").chars().take(120).collect(),
        })
    }

    pub fn max_age_secs(&self) -> u64 {
        self.retention_days * 86_400
    }
}
