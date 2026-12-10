//! EVM payouts from a hot key on our private chain: native ETH plus ERC-20 test tokens
//! (tzZEC, mock USDC/…) held by the hot key. Type-2 (EIP-1559) transactions, signed locally;
//! the node only sees signed transactions.
//!
//! One claim = one ETH transfer + one `transfer(to, amount)` per token, on consecutive nonces;
//! with the p00l gift (`crate::server::p00l`), then `approve(pool, max)` for a token the pool may
//! not pull yet and one `deposit` per note, on the following nonces.
//! Outcome per currency: mined with status 1 → spent; refused by the node or reverted →
//! released; broadcast but not mined within `confirm_secs` → unknown (counted as spent).
//!
//! The node is a list (`EVM_RPCS`) with failover ([`super::evmrpc`]). Nonces: each claim reads the
//! pending nonce from whichever node answers, and takes the larger of it and a local floor: one
//! past the highest nonce whose receipt this process has seen. A receipt means that nonce is used
//! on the chain (status 1 or 0), so the floor is never above the chain's true count and cannot
//! open a gap; it stops a node that lags behind our own mined payouts from handing back a used
//! nonce. A nonce is never taken from a send that got no reply: such a transaction may or may not
//! exist, and reusing its nonce can at worst replace it (one of the two is mined, never both),
//! while skipping it would stall every later payout.

use super::evmrpc::EvmRpc;
use super::{AddrCheck, PayOutcome, Payout, RpcError, parse_quantity};
use crate::proto::Kind;
use crate::server::config::{EvmConfig, Token};
use crate::server::ledger::Amount;
use crate::sig::{Address, LocalKey, fmt_address, parse_address};
use crate::server::p00l::{self, Gift, Note};
use anyhow::{Context, Result, anyhow, ensure};
use serde_json::json;
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub struct EvmPayout {
    rpc: EvmRpc,
    /// One past the highest nonce whose receipt was seen (see the module doc).
    mined_next: Option<u64>,
    chain_id: u64,
    key: LocalKey,
    eth_wei: u128,
    fee_reserve: u128,
    tokens: Vec<Token>,
    max_fee_wei: u128,
    confirm: Duration,
    /// The p00l gift, when configured: its pool and tokens.
    gift: Option<Gift>,
    /// Tokens whose allowance to the pool is known to be ample (read or approved here).
    approved: HashSet<Address>,
}

/// One transaction of a payout: the ledger currency it pays (`None`: an approval, which moves
/// nothing), where, the value, the calldata, the gas fallback and the most an estimate may ask.
struct Step {
    cur: Option<String>,
    dest: Address,
    value: u128,
    data: Vec<u8>,
    fallback: u64,
    cap: u64,
    approves: Option<Address>,
}

pub struct Tx1559 {
    pub chain_id: u64,
    pub nonce: u64,
    pub max_priority_fee: u128,
    pub max_fee: u128,
    pub gas: u64,
    pub to: Address,
    pub value: u128,
    pub data: Vec<u8>,
}

fn rlp_len(out: &mut Vec<u8>, len: usize, offset: u8) {
    if len < 56 {
        out.push(offset + len as u8);
    } else {
        let be = len.to_be_bytes();
        let lb = &be[be.iter().position(|b| *b != 0).unwrap_or(be.len() - 1)..];
        out.push(offset + 55 + lb.len() as u8);
        out.extend_from_slice(lb);
    }
}
fn rlp_bytes(out: &mut Vec<u8>, b: &[u8]) {
    if b.len() == 1 && b[0] < 0x80 {
        out.push(b[0]);
    } else {
        rlp_len(out, b.len(), 0x80);
        out.extend_from_slice(b);
    }
}
fn rlp_uint(out: &mut Vec<u8>, be: &[u8]) {
    let start = be.iter().position(|b| *b != 0).unwrap_or(be.len());
    rlp_bytes(out, &be[start..]);
}
fn rlp_list(items: &[u8]) -> Vec<u8> {
    let mut out = vec![];
    rlp_len(&mut out, items.len(), 0xc0);
    out.extend_from_slice(items);
    out
}

impl Tx1559 {
    fn fields(&self) -> Vec<u8> {
        let mut f = vec![];
        rlp_uint(&mut f, &self.chain_id.to_be_bytes());
        rlp_uint(&mut f, &self.nonce.to_be_bytes());
        rlp_uint(&mut f, &self.max_priority_fee.to_be_bytes());
        rlp_uint(&mut f, &self.max_fee.to_be_bytes());
        rlp_uint(&mut f, &self.gas.to_be_bytes());
        rlp_bytes(&mut f, &self.to);
        rlp_uint(&mut f, &self.value.to_be_bytes());
        rlp_bytes(&mut f, &self.data);
        f.push(0xc0); // empty access list
        f
    }
    pub fn signing_hash(&self) -> [u8; 32] {
        crate::sig::keccak256(&[&[2u8][..], &rlp_list(&self.fields())].concat())
    }
    pub fn sign(&self, key: &LocalKey) -> Vec<u8> {
        let (y, r, s) = key.sign_tx_hash(&self.signing_hash());
        let mut f = self.fields();
        rlp_uint(&mut f, &[y as u8]);
        rlp_uint(&mut f, &r);
        rlp_uint(&mut f, &s);
        [&[2u8][..], &rlp_list(&f)].concat()
    }
}

/// `transfer(address,uint256)` calldata.
pub fn erc20_transfer(to: &Address, amount: u128) -> Vec<u8> {
    let mut d = vec![0xa9, 0x05, 0x9c, 0xbb];
    d.extend_from_slice(&[0u8; 12]);
    d.extend_from_slice(to);
    d.extend_from_slice(&[0u8; 16]);
    d.extend_from_slice(&amount.to_be_bytes());
    d
}

fn hex0x(b: &[u8]) -> String {
    format!("0x{}", crate::hex::encode(b))
}

impl EvmPayout {
    /// Connects and checks the nodes serve `chain_id` before anything is signed: every node
    /// that answers must, and at least one must answer.
    pub fn new(cfg: &EvmConfig, key: LocalKey) -> Result<Self> {
        ensure!(!cfg.rpcs.is_empty(), "no EVM node configured (EVM_RPCS, EVM_RPC or evm.rpc)");
        let rpc = EvmRpc::new(cfg.rpcs.clone(), cfg.chain_id);
        super::super::log(&format!("evm: {} node(s) from {}: {}", cfg.rpcs.len(), cfg.rpcs_from, rpc.labels().join(", ")));
        Self::with_rpc(cfg, key, rpc)
    }

    pub fn with_rpc(cfg: &EvmConfig, key: LocalKey, rpc: EvmRpc) -> Result<Self> {
        rpc.check_chain()?;
        Ok(Self {
            rpc,
            mined_next: None,
            chain_id: cfg.chain_id,
            key,
            eth_wei: cfg.eth_wei,
            fee_reserve: cfg.fee_reserve_wei,
            tokens: cfg.tokens.clone(),
            max_fee_wei: cfg.max_fee_gwei as u128 * 1_000_000_000,
            confirm: Duration::from_secs(cfg.confirm_secs),
            gift: None,
            approved: HashSet::new(),
        })
    }

    /// Pays the p00l gift's deposits too.
    pub fn with_p00l(mut self, gift: Option<Gift>) -> Self {
        self.gift = gift;
        self
    }

    /// A token balance of the hot key.
    fn token_balance(&self, symbol: &str, token: &Address) -> Result<u128> {
        let mut data = vec![0x70, 0xa0, 0x82, 0x31];
        data.extend_from_slice(&[0u8; 12]);
        data.extend_from_slice(&self.key.address);
        let r = self.rpc.call("eth_call", json!([{"to": fmt_address(token), "data": hex0x(&data)}, "latest"]))?;
        let b = crate::hex::decode(r.as_str().unwrap_or("")).filter(|b| b.len() == 32).ok_or_else(|| anyhow!("balanceOf({symbol}) reply"))?;
        ensure!(b[..16].iter().all(|x| *x == 0), "token {symbol} balance exceeds u128");
        Ok(u128::from_be_bytes(b[16..].try_into().unwrap()))
    }

    /// Whether the pool may already pull `need` of `token` from the hot key; `None` if unread.
    fn allowance_ok(&mut self, token: &Address, pool: &Address, need: u128) -> Option<bool> {
        if self.approved.contains(token) {
            return Some(true);
        }
        let data = p00l::allowance_call(&self.key.address, pool);
        let r = self.rpc.call("eth_call", json!([{"to": fmt_address(token), "data": hex0x(&data)}, "latest"])).ok()?;
        let b = crate::hex::decode(r.as_str().unwrap_or("")).filter(|b| b.len() == 32)?;
        // Ample: at least 2^128 (an approval of the maximum, less what deposits took).
        let ample = b[..16].iter().any(|x| *x != 0);
        if ample {
            self.approved.insert(*token);
        }
        Some(ample || u128::from_be_bytes(b[16..].try_into().unwrap()) >= need)
    }

    pub fn address(&self) -> Address {
        self.key.address
    }

    /// Daily caps per currency for the ledger.
    pub fn caps(cfg: &EvmConfig) -> Vec<(String, u128)> {
        let mut v = vec![("ETH".to_string(), cfg.eth_daily_cap_wei)];
        v.extend(cfg.tokens.iter().map(|t| (t.symbol.clone(), t.daily_cap)));
        v
    }

    pub fn amounts_for(cfg: &EvmConfig) -> Vec<Amount> {
        let mut v = vec![Amount { currency: "ETH".into(), value: cfg.eth_wei, fee_reserve: cfg.fee_reserve_wei }];
        v.extend(cfg.tokens.iter().map(|t| Amount { currency: t.symbol.clone(), value: t.amount, fee_reserve: 0 }));
        v
    }

    fn fees(&self) -> Result<(u128, u128)> {
        let block = self.rpc.call("eth_getBlockByNumber", json!(["latest", false]))?;
        let base = parse_quantity(&block["baseFeePerGas"]).context("the chain has no EIP-1559 base fee")?;
        let tip = self.rpc.call("eth_maxPriorityFeePerGas", json!([])).ok().and_then(|v| parse_quantity(&v)).unwrap_or(1_000_000_000);
        Ok((tip, base * 2 + tip))
    }

    fn estimate(&self, to: &Address, value: u128, data: &[u8], fallback: u64, cap: u64) -> u64 {
        let call = json!({"from": fmt_address(&self.key.address), "to": fmt_address(to), "value": format!("0x{value:x}"), "data": hex0x(data)});
        match self.rpc.call("eth_estimateGas", json!([call])).ok().and_then(|v| parse_quantity(&v)) {
            Some(g) => ((g as u64).saturating_mul(5) / 4).clamp(21_000, cap),
            None => fallback,
        }
    }

    /// A node that has not seen the transaction yet answers null: the others are asked too.
    fn receipt_status(&self, hash: &str) -> Option<bool> {
        let r = self.rpc.call_found("eth_getTransactionReceipt", json!([hash])).ok()?;
        if r.is_null() {
            return None;
        }
        Some(parse_quantity(&r["status"]) == Some(1))
    }
}

impl Payout for EvmPayout {
    fn kind(&self) -> Kind {
        Kind::Evm
    }

    fn amounts(&self) -> Vec<Amount> {
        let mut v = vec![Amount { currency: "ETH".into(), value: self.eth_wei, fee_reserve: self.fee_reserve }];
        v.extend(self.tokens.iter().map(|t| Amount { currency: t.symbol.clone(), value: t.amount, fee_reserve: 0 }));
        v
    }

    fn address_check(&self) -> AddrCheck {
        Arc::new(|s: &str| parse_address(s).is_ok())
    }

    fn balances(&mut self) -> Result<Vec<(String, u128)>> {
        let me = fmt_address(&self.key.address);
        // "pending" includes our own unmined payouts.
        let eth = parse_quantity(&self.rpc.call("eth_getBalance", json!([me, "pending"]))?).context("eth_getBalance")?;
        let mut out = vec![("ETH".to_string(), eth)];
        for t in &self.tokens {
            out.push((t.symbol.clone(), self.token_balance(&t.symbol, &t.address)?));
        }
        // The gift's float: the same token balances, under the gift's own currencies.
        for a in self.gift.iter().flat_map(|g| g.assets.iter()) {
            let bal = match out.iter().find(|(c, _)| *c == a.symbol) {
                Some((_, v)) => *v,
                None => self.token_balance(&a.symbol, &a.token)?,
            };
            out.push((p00l::currency(&a.symbol), bal));
        }
        Ok(out)
    }

    fn pay(&mut self, to: &str, items: &[Amount]) -> PayOutcome {
        self.pay_all(to, items, &[])
    }

    fn pay_p00l(&mut self, to: &str, items: &[Amount], notes: &[Note]) -> PayOutcome {
        self.pay_all(to, items, notes)
    }
}

impl EvmPayout {
    fn pay_all(&mut self, to: &str, items: &[Amount], notes: &[Note]) -> PayOutcome {
        let all: Vec<String> = items.iter().map(|a| a.currency.clone()).collect();
        let release_all = |e| PayOutcome { released: all.clone(), error: Some(e), ..Default::default() };
        let Ok(to) = parse_address(to) else { return release_all("bad_address") };
        let me = fmt_address(&self.key.address);
        let Some(chain_nonce) = self.rpc.call("eth_getTransactionCount", json!([me, "pending"])).ok().and_then(|v| parse_quantity(&v)) else {
            return release_all("rpc_unavailable");
        };
        let Ok(chain_nonce) = u64::try_from(chain_nonce) else { return release_all("bad_rpc_reply") };
        // A node behind our own mined payouts would hand back a used nonce (module doc).
        let nonce = match self.mined_next {
            Some(floor) if floor > chain_nonce => {
                super::super::log(&format!("evm: the node's pending nonce is behind our receipts by {}; using the local floor", floor - chain_nonce));
                floor
            }
            _ => chain_nonce,
        };
        let Ok((tip, max_fee)) = self.fees() else { return release_all("rpc_unavailable") };
        if max_fee > self.max_fee_wei {
            return release_all("gas_price_above_cap");
        }
        let tip = tip.min(max_fee);

        // Exactly the reserved items, ETH first, then the tokens in config order, then the
        // gift's deposits (an approval first where the pool may not pull the token yet).
        let mut out = PayOutcome::default();
        let value_of = |cur: &str| items.iter().find(|a| a.currency == cur).map(|a| a.value).filter(|v| *v > 0);
        let mut plan: Vec<Step> = vec![];
        if let Some(v) = value_of("ETH") {
            plan.push(Step { cur: Some("ETH".into()), dest: to, value: v, data: vec![], fallback: 21_000, cap: 300_000, approves: None });
        }
        for t in &self.tokens {
            if let Some(v) = value_of(&t.symbol) {
                plan.push(Step { cur: Some(t.symbol.clone()), dest: t.address, value: 0, data: erc20_transfer(&to, v), fallback: 100_000, cap: 300_000, approves: None });
            }
        }
        if let (Some(g), false) = (self.gift.clone(), notes.is_empty()) {
            for a in &g.assets {
                let cur = p00l::currency(&a.symbol);
                let mine: Vec<&Note> = notes.iter().filter(|n| n.asset == a.id).collect();
                if mine.is_empty() || value_of(&cur).is_none() {
                    continue;
                }
                let need: u128 = mine.iter().map(|n| n.amount).sum();
                match self.allowance_ok(&a.token, &g.pool, need) {
                    Some(true) => {}
                    Some(false) => plan.push(Step { cur: None, dest: a.token, value: 0, data: p00l::approve_max(&g.pool), fallback: 80_000, cap: 300_000, approves: Some(a.token) }),
                    // Not read: no deposit of this asset (released below).
                    None => continue,
                }
                for n in mine {
                    plan.push(Step { cur: Some(cur.clone()), dest: g.pool, value: 0, data: p00l::deposit_calldata(n), fallback: g.deposit_gas, cap: g.deposit_gas, approves: None });
                }
            }
        }
        // Per currency: its transactions, and how many certainly did not go out.
        let mut count: BTreeMap<String, (usize, usize)> = BTreeMap::new();
        for st in &plan {
            if let Some(c) = &st.cur {
                count.entry(c.clone()).or_default().0 += 1;
            }
        }
        let not_out = |count: &mut BTreeMap<String, (usize, usize)>, cur: &Option<String>| {
            if let Some(e) = cur.as_ref().and_then(|c| count.get_mut(c)) {
                e.1 += 1;
            }
        };
        // (currency, the token it approves, hash, nonce) of each transaction a node took.
        let mut sent: Vec<(Option<String>, Option<Address>, String, u64)> = vec![];
        let mut stop = false;
        for (i, st) in plan.into_iter().enumerate() {
            if stop {
                not_out(&mut count, &st.cur);
                continue;
            }
            let gas = self.estimate(&st.dest, st.value, &st.data, st.fallback, st.cap);
            let n = nonce + i as u64;
            let what = st.cur.clone().unwrap_or_else(|| "approve".into());
            let tx = Tx1559 { chain_id: self.chain_id, nonce: n, max_priority_fee: tip, max_fee, gas, to: st.dest, value: st.value, data: st.data };
            let raw = tx.sign(&self.key);
            // The hash is the signed bytes' own: the same on every node they may reach.
            let hash = hex0x(&crate::sig::keccak256(&raw));
            match self.rpc.send_raw(&raw, &hash) {
                Ok(h) => sent.push((st.cur, st.approves, h, n)),
                Err(RpcError::Refused(m)) => {
                    super::super::log(&format!("evm payout: {what} refused by node: {m}"));
                    not_out(&mut count, &st.cur);
                    out.error = Some("send_refused");
                    stop = true; // later nonces would be gapped
                }
                Err(RpcError::Unknown(m)) => {
                    super::super::log(&format!("evm payout: {what} outcome unknown: {m}"));
                    out.error = Some("send_unknown");
                    stop = true; // counted as spent
                }
            }
        }

        // Wait for receipts (any node's: one may not know a transaction another took).
        let until = Instant::now() + self.confirm;
        let mut pending = sent;
        let mut mined: Option<u64> = None;
        while !pending.is_empty() {
            let mut done: Vec<(Option<String>, Option<Address>, bool)> = vec![];
            pending.retain(|(cur, appr, h, n)| match self.receipt_status(h) {
                Some(ok) => {
                    // Mined, status 1 or 0: nonce n is used on the chain.
                    mined = mined.max(Some(n + 1));
                    if ok && appr.is_none() {
                        out.txids.push(h.clone());
                    }
                    if !ok {
                        out.error = Some("reverted");
                    }
                    done.push((cur.clone(), *appr, ok));
                    false
                }
                None => true,
            });
            for (cur, appr, ok) in done {
                match (ok, appr) {
                    (true, Some(t)) => {
                        self.approved.insert(t);
                    }
                    (false, _) => not_out(&mut count, &cur),
                    _ => {}
                }
            }
            if pending.is_empty() {
                break;
            }
            if Instant::now() >= until {
                // Unknown: counted as spent; report the hashes anyway.
                out.txids.extend(pending.iter().filter(|p| p.1.is_none()).map(|p| p.2.clone()));
                out.error = out.error.or(Some("unconfirmed"));
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        // Released: a currency with no transaction (a zero amount, an unknown currency, an
        // allowance not read), or none of whose transactions went out. A partly paid currency
        // (some of an asset's deposits) counts as spent: the cap fails closed.
        out.released.extend(all.iter().filter(|c| count.get(*c).is_none_or(|(t, n)| t == n)).cloned());
        self.mined_next = self.mined_next.max(mined);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The worker's EIP-1559 test vector shape: the signed envelope recovers the hot key.
    #[test]
    fn eip1559_signature_recovers_sender() {
        let key = LocalKey::generate();
        let tx = Tx1559 { chain_id: 31337, nonce: 7, max_priority_fee: 1_000_000_000, max_fee: 3_000_000_000, gas: 21_000, to: [0x11; 20], value: 10u128.pow(17), data: vec![] };
        let raw = tx.sign(&key);
        assert_eq!(raw[0], 2);
        let h = tx.signing_hash();
        let (y, r, s) = key.sign_tx_hash(&h);
        let mut sig = [0u8; 65];
        sig[..32].copy_from_slice(&r);
        sig[32..64].copy_from_slice(&s);
        sig[64] = y as u8;
        assert_eq!(crate::sig::recover(&h, &sig), Some(key.address));
    }

    // ---------------------------------------------------------------- nonces over failover

    use crate::server::config::Backend;
    use crate::server::payout::evmrpc::tests::{CHAIN, Mock, chain_node, ok, pool};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    fn rlp_item(b: &[u8], p: &mut usize) -> Vec<u8> {
        let h = b[*p];
        if h < 0x80 {
            *p += 1;
            return vec![h];
        }
        let l = (h - 0x80) as usize;
        let v = b[*p + 1..*p + 1 + l].to_vec();
        *p += 1 + l;
        v
    }

    /// The nonce of a signed type-2 transaction: 0x02 || rlp([chain_id, nonce, ...]).
    fn nonce_of(raw_hex: &str) -> u64 {
        let b = crate::hex::decode(raw_hex).unwrap();
        assert_eq!(b[0], 2);
        let mut p = 2 + if b[1] > 0xf7 { (b[1] - 0xf7) as usize } else { 0 };
        let _chain = rlp_item(&b, &mut p);
        rlp_item(&b, &mut p).iter().fold(0u64, |a, x| a << 8 | *x as u64)
    }

    /// A Base-like node: pending nonce `base` plus what it took itself (`own`), receipts for
    /// what it took; `down` answers HTTP 503 to everything but its chain id.
    fn evm_node(base: u64, own: bool, down: Arc<AtomicBool>) -> (Mock, Arc<Mutex<Vec<String>>>) {
        let took: Arc<Mutex<Vec<String>>> = Default::default();
        let t = took.clone();
        let m = chain_node(move |v| {
            if down.load(Ordering::SeqCst) {
                return (503, "down".into());
            }
            let mut t = t.lock().unwrap();
            match v["method"].as_str().unwrap_or("") {
                "eth_getTransactionCount" => ok(json!(format!("0x{:x}", base + if own { t.len() as u64 } else { 0 }))),
                "eth_getBlockByNumber" => ok(json!({"baseFeePerGas": "0x1"})),
                "eth_maxPriorityFeePerGas" => ok(json!("0x1")),
                "eth_estimateGas" => ok(json!("0x5208")),
                "eth_sendRawTransaction" => {
                    let raw = v["params"][0].as_str().unwrap().to_string();
                    let h = hex0x(&crate::sig::keccak256(&crate::hex::decode(&raw).unwrap()));
                    t.push(raw);
                    ok(json!(h))
                }
                "eth_getTransactionReceipt" => {
                    let known = t.iter().any(|r| hex0x(&crate::sig::keccak256(&crate::hex::decode(r).unwrap())) == v["params"][0]);
                    ok(if known { json!({"status": "0x1"}) } else { Value::Null })
                }
                _ => ok(Value::Null),
            }
        });
        (m, took)
    }

    fn cfg() -> EvmConfig {
        EvmConfig {
            backend: Backend::Rpc,
            rpc: String::new(),
            rpcs: vec![],
            rpcs_from: "evm.rpc",
            chain_id: CHAIN,
            eth_wei: 1000,
            eth_daily_cap_wei: 10_000,
            fee_reserve_wei: 0,
            per_key_per_day: 1,
            max_fee_gwei: 100,
            confirm_secs: 5,
            tokens: vec![],
        }
    }

    use serde_json::Value;

    #[test]
    fn a_lagging_node_never_hands_back_a_used_nonce() {
        let (a_down, b_down) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
        // A is current; B lags: its pending nonce stays at 5 whatever was mined.
        let (a, a_took) = evm_node(5, true, a_down.clone());
        let (b, b_took) = evm_node(5, false, b_down);
        let mut pay = EvmPayout::with_rpc(&cfg(), LocalKey::generate(), pool(&[&a.url, &b.url])).unwrap();
        let to = fmt_address(&[0x22; 20]);
        let eth = [Amount { currency: "ETH".into(), value: 1000, fee_reserve: 0 }];

        let o = pay.pay(&to, &eth);
        assert_eq!((o.error, o.txids.len()), (None, 1), "{o:?}");
        assert_eq!(nonce_of(&a_took.lock().unwrap()[0]), 5);

        // A goes away; B answers the reads (pending 5) and takes the send: nonce 6, not 5 again.
        a_down.store(true, Ordering::SeqCst);
        let o = pay.pay(&to, &eth);
        assert_eq!((o.error, o.txids.len()), (None, 1), "{o:?}");
        assert_eq!(b_took.lock().unwrap().iter().map(|r| nonce_of(r)).collect::<Vec<_>>(), vec![6]);

        // A node ahead of the floor (it holds our later transactions) is followed.
        let (c, c_took) = evm_node(9, true, Arc::new(AtomicBool::new(false)));
        let mut pay2 = EvmPayout::with_rpc(&cfg(), LocalKey::generate(), pool(&[&c.url])).unwrap();
        pay2.mined_next = Some(7);
        assert_eq!(pay2.pay(&to, &eth).error, None);
        assert_eq!(nonce_of(&c_took.lock().unwrap()[0]), 9);
    }

    #[test]
    fn a_node_down_at_start_does_not_stop_payouts() {
        let (a, a_took) = evm_node(3, true, Arc::new(AtomicBool::new(false)));
        let (b, b_took) = evm_node(3, true, Arc::new(AtomicBool::new(false)));
        let dead = crate::server::payout::evmrpc::tests::dead();
        // The dead node is first: its chain check fails, so it never saw the send.
        let mut pay = EvmPayout::with_rpc(&cfg(), LocalKey::generate(), pool(&[&dead, &a.url, &b.url])).unwrap();
        let o = pay.pay(&fmt_address(&[0x22; 20]), &[Amount { currency: "ETH".into(), value: 1000, fee_reserve: 0 }]);
        assert_eq!((o.error, o.txids.len()), (None, 1), "{o:?}");
        assert_eq!((a_took.lock().unwrap().len(), b_took.lock().unwrap().len()), (1, 0), "one node took it, none other was asked");
    }

    #[test]
    fn transfer_calldata() {
        let d = erc20_transfer(&[0xab; 20], 1);
        assert_eq!(d.len(), 68);
        assert_eq!(&d[..4], &[0xa9, 0x05, 0x9c, 0xbb]);
        assert_eq!(d[67], 1);
        assert_eq!(&d[16..36], &[0xab; 20]);
    }

    #[test]
    fn rlp() {
        let mut o = vec![];
        rlp_uint(&mut o, &0u64.to_be_bytes());
        rlp_uint(&mut o, &0x7fu64.to_be_bytes());
        rlp_uint(&mut o, &0x80u64.to_be_bytes());
        rlp_uint(&mut o, &1024u64.to_be_bytes());
        assert_eq!(o, vec![0x80, 0x7f, 0x81, 0x80, 0x82, 0x04, 0x00]);
        assert_eq!(rlp_list(&[]), vec![0xc0]);
    }
}
