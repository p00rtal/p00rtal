//! Payout backends. Each backend is owned by one payout thread, so a backend never runs two
//! payouts at once (EVM nonces, Zcash coin selection) and needs no internal locking.

use super::ledger::Amount;
use crate::proto::Kind;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

pub mod evm;
pub mod evmrpc;
#[cfg(feature = "zec")]
pub mod zec;

/// A pure address validator, callable from request threads without touching the backend.
pub type AddrCheck = Arc<dyn Fn(&str) -> bool + Send + Sync>;

#[derive(Debug, Default)]
pub struct PayOutcome {
    /// Transaction ids that went out.
    pub txids: Vec<String>,
    /// Currencies that certainly did not go out (released back to the cap and the float).
    /// Everything else in the claim counts as spent, including unknown outcomes.
    pub released: Vec<String>,
    /// A short `[a-z_]` reason when something failed. Never an RPC message or URL.
    pub error: Option<&'static str>,
}

pub trait Payout: Send {
    fn kind(&self) -> Kind;
    /// What one claim pays.
    fn amounts(&self) -> Vec<Amount>;
    /// Validates a payout address (cheap, no I/O).
    fn address_check(&self) -> AddrCheck;
    /// Current float balances per currency.
    fn balances(&mut self) -> anyhow::Result<Vec<(String, u128)>>;
    /// Pays one claim to `to` (already validated): exactly `items`, the amounts reserved for it
    /// (a role's multiple of `amounts()`, or its fixed amounts). Currencies it does not handle
    /// come back in `released`.
    fn pay(&mut self, to: &str, items: &[Amount]) -> PayOutcome;
    /// [`Payout::pay`] plus the p00l gift's deposits (`super::p00l`): `items` carries the gift's
    /// `p00l:<symbol>` currencies too. A backend without deposits pays the rest and releases them.
    fn pay_p00l(&mut self, to: &str, items: &[Amount], notes: &[super::p00l::Note]) -> PayOutcome {
        let _ = notes;
        let (gift, rest): (Vec<Amount>, Vec<Amount>) = items.iter().cloned().partition(|a| a.currency.starts_with("p00l:"));
        let mut out = self.pay(to, &rest);
        out.released.extend(gift.into_iter().map(|a| a.currency));
        out
    }
}

/// Sends nothing; records payouts. For tests and local end-to-end runs.
pub struct MockPayout {
    pub kind: Kind,
    pub amounts: Vec<Amount>,
    pub balances: BTreeMap<String, u128>,
    pub check: AddrCheck,
    /// Number of payouts made, shared with the test.
    pub paid: Arc<Mutex<Vec<String>>>,
    /// The amounts of each payout, in order, shared with the test.
    pub paid_items: Arc<Mutex<Vec<Vec<Amount>>>>,
    /// The p00l notes of each payout that carried them, in order, shared with the test.
    pub paid_notes: Arc<Mutex<Vec<Vec<super::p00l::Note>>>>,
    /// Fail every payout before broadcast (tests release paths).
    pub fail: bool,
    /// Simulated latency per payout.
    pub delay: std::time::Duration,
}

impl MockPayout {
    pub fn new(kind: Kind, amounts: Vec<Amount>, float: u128, check: AddrCheck) -> Self {
        let balances = amounts.iter().map(|a| (a.currency.clone(), float)).collect();
        Self { kind, amounts, balances, check, paid: Default::default(), paid_items: Default::default(), paid_notes: Default::default(), fail: false, delay: Default::default() }
    }

    /// A float for the p00l gift's currencies too (`p00l:<symbol>`).
    pub fn with_p00l(mut self, gift: &super::p00l::Gift, float: u128) -> Self {
        for (c, _) in gift.caps() {
            self.balances.insert(c, float);
        }
        self
    }
}

impl Payout for MockPayout {
    fn kind(&self) -> Kind {
        self.kind
    }
    fn amounts(&self) -> Vec<Amount> {
        self.amounts.clone()
    }
    fn address_check(&self) -> AddrCheck {
        self.check.clone()
    }
    fn balances(&mut self) -> anyhow::Result<Vec<(String, u128)>> {
        Ok(self.balances.iter().map(|(k, v)| (k.clone(), *v)).collect())
    }
    fn pay(&mut self, to: &str, items: &[Amount]) -> PayOutcome {
        std::thread::sleep(self.delay);
        if self.fail {
            return PayOutcome { released: items.iter().map(|a| a.currency.clone()).collect(), error: Some("mock_failure"), ..Default::default() };
        }
        let mut paid = self.paid.lock().unwrap();
        paid.push(to.to_string());
        self.paid_items.lock().unwrap().push(items.to_vec());
        for a in items {
            let b = self.balances.get_mut(&a.currency).unwrap();
            *b = b.saturating_sub(a.value);
        }
        let txid = crate::hex::encode(&crate::sig::keccak256(format!("mock-{}-{}", self.kind.as_str(), paid.len()).as_bytes()));
        PayOutcome { txids: vec![txid], ..Default::default() }
    }
    fn pay_p00l(&mut self, to: &str, items: &[Amount], notes: &[super::p00l::Note]) -> PayOutcome {
        let out = self.pay(to, items);
        if out.error.is_none() {
            self.paid_notes.lock().unwrap().push(notes.to_vec());
        }
        out
    }
}

/// JSON-RPC over HTTP. Errors name the method, never the endpoint (it may carry credentials).
pub struct Rpc {
    url: String,
    agent: ureq::Agent,
}

#[derive(Debug)]
pub enum RpcError {
    /// The node answered with a JSON-RPC error: the request was definitely refused.
    Refused(String),
    /// Transport failure or garbage: the outcome is unknown.
    Unknown(String),
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RpcError::Refused(m) => write!(f, "{m}"),
            RpcError::Unknown(m) => write!(f, "{m}"),
        }
    }
}
impl std::error::Error for RpcError {}

impl Rpc {
    pub fn new(url: &str) -> Self {
        let agent = ureq::Agent::config_builder().timeout_global(Some(std::time::Duration::from_secs(30))).build().into();
        Self { url: url.to_string(), agent }
    }

    pub fn call(&self, method: &str, params: serde_json::Value) -> Result<serde_json::Value, RpcError> {
        let body = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let mut resp = self
            .agent
            .post(&self.url)
            .config()
            .http_status_as_error(false)
            .build()
            .header("content-type", "application/json")
            .send(body.to_string())
            .map_err(|e| RpcError::Unknown(format!("{method}: transport: {}", redact(&e.to_string()))))?;
        let bytes = resp.body_mut().with_config().limit(32 << 20).read_to_vec().map_err(|_| RpcError::Unknown(format!("{method}: reading reply")))?;
        let v: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| RpcError::Unknown(format!("{method}: reply is not JSON")))?;
        if let Some(err) = v.get("error").filter(|e| !e.is_null()) {
            let msg: String = err["message"].as_str().unwrap_or("error").chars().take(200).collect();
            return Err(RpcError::Refused(format!("{method}: {}", redact(&msg))));
        }
        Ok(v["result"].clone())
    }
}

/// Drops URLs and anything that looks like an IP address from a message.
pub fn redact(s: &str) -> String {
    s.split(' ')
        .map(|t| {
            let ipish = t.chars().filter(|c| *c == '.').count() >= 3 && t.chars().any(|c| c.is_ascii_digit()) || t.matches(':').count() >= 2;
            if t.contains("://") || ipish { "<redacted>" } else { t }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn parse_quantity(v: &serde_json::Value) -> Option<u128> {
    let s = v.as_str()?.strip_prefix("0x")?;
    if s.is_empty() || s.len() > 32 {
        return None;
    }
    u128::from_str_radix(s, 16).ok()
}

#[cfg(test)]
mod tests {
    #[test]
    fn redaction() {
        assert_eq!(super::redact("connect http://10.0.0.1:8545 failed"), "connect <redacted> failed");
        assert_eq!(super::redact("peer 192.168.1.20 refused"), "peer <redacted> refused");
        assert_eq!(super::redact("dial [fe80::1]:80"), "dial <redacted>");
        assert_eq!(super::redact("nonce too low"), "nonce too low");
    }
}
