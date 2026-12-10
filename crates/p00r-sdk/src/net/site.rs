//! The site's config (`/app/config.json`, what the tab reads first) and its chain relay
//! (`POST /rpc`), and the balances the tab shows: ETH and the test tokens at the EVM address.

use super::transport::Transport;
use serde_json::{Value, json};
use std::cell::Cell;

/// The base test network (Base Sepolia): the private testnet's EVM chain.
pub const PRIVATE_TESTNET_CHAIN: u64 = 84532;

/// A token the tab shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asset {
    pub symbol: String,
    pub decimals: u32,
    pub token: String,
}

/// The part of config.json slice 1 reads.
#[derive(Clone, Debug)]
pub struct Config {
    pub chain_id: u64,
    pub zzec: String,
    /// tzZEC, pUSD, pBTC, pETH: the p00l's assets (config.json `pool.assets`); test zZEC alone
    /// when the site has no p00l.
    pub assets: Vec<Asset>,
    pub raw: Value,
}

fn address(v: &Value, what: &str) -> Result<String, String> {
    let s = v.as_str().ok_or_else(|| format!("config.json: no {what}"))?;
    let ok = s.len() == 42 && s.starts_with("0x") && s[2..].bytes().all(|b| b.is_ascii_hexdigit());
    ok.then(|| s.to_string()).ok_or_else(|| format!("config.json: {what} is not an address"))
}

impl Config {
    pub fn parse(v: Value) -> Result<Config, String> {
        let chain_id = v["chainId"].as_u64().ok_or("config.json: no chainId")?;
        let zzec = address(&v["zzec"], "zzec")?;
        let mut assets = vec![];
        if let Some(list) = v["pool"]["assets"].as_array() {
            for a in list {
                let symbol = a["symbol"].as_str().filter(|s| !s.is_empty() && s.len() <= 12 && s.bytes().all(|b| b.is_ascii_alphanumeric())).ok_or("config.json: a pool asset without a plain symbol")?;
                let decimals = a["decimals"].as_u64().filter(|d| *d <= 36).ok_or("config.json: a pool asset without decimals")? as u32;
                assets.push(Asset { symbol: symbol.into(), decimals, token: address(&a["token"], "a pool asset's token")? });
            }
        }
        if !assets.iter().any(|a| a.token.eq_ignore_ascii_case(&zzec)) {
            assets.insert(0, Asset { symbol: "tzZEC".into(), decimals: 8, token: zzec.clone() });
        }
        Ok(Config { chain_id, zzec, assets, raw: v })
    }

    /// `GET /app/config.json`.
    pub fn fetch(t: &dyn Transport) -> Result<Config, String> {
        let r = t.get("/app/config.json")?;
        if r.status != 200 {
            return Err(format!("/app/config.json: HTTP {}", r.status));
        }
        Config::parse(r.json().ok_or("/app/config.json: not JSON")?)
    }
}

/// JSON-RPC through the site's relay, as app.js `rpc()`.
pub struct Rpc<'a> {
    t: &'a dyn Transport,
    id: Cell<u64>,
    path: &'static str,
}

impl<'a> Rpc<'a> {
    pub fn new(t: &'a dyn Transport) -> Self {
        Rpc { t, id: Cell::new(0), path: "/rpc" }
    }

    /// A JSON-RPC endpoint at `path` of the transport's base (`/` for a chain's own RPC URL).
    pub fn at(t: &'a dyn Transport, path: &'static str) -> Self {
        Rpc { t, id: Cell::new(0), path }
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        self.try_call(method, params).map_err(|(_, e)| e)
    }

    /// One call; the error says whether asking again may help (app.js `getLogsRetry`: the
    /// network, a 429 or a 5xx from /rpc's upstream; never a JSON-RPC error).
    fn try_call(&self, method: &str, params: Value) -> Result<Value, (bool, String)> {
        self.id.set(self.id.get() + 1);
        let body = json!({"jsonrpc": "2.0", "id": self.id.get(), "method": method, "params": params}).to_string();
        let r = self.t.post(self.path, "application/json", body.as_bytes()).map_err(|e| (true, e))?;
        let again = r.status == 429 || r.status >= 500;
        let j = r.json().ok_or_else(|| (again, format!("{method}: HTTP {}, not JSON", r.status)))?;
        if let Some(e) = j.get("error").filter(|e| !e.is_null()) {
            let why = e.as_str().map(String::from).or_else(|| e["message"].as_str().map(String::from)).unwrap_or_else(|| e.to_string());
            return Err((again, format!("{method}: {}", clean(&why))));
        }
        if r.status != 200 {
            return Err((again, format!("{method}: HTTP {}", r.status)));
        }
        Ok(j["result"].clone())
    }

    /// `eth_getLogs` of `filter` over blocks [from, to], asked again 0.5, 1, 2 and 4 s apart when
    /// the network or the upstream failed (app.js `getLogsRetry`).
    pub fn get_logs(&self, filter: &Value, from: u64, to: u64) -> Result<Vec<Value>, String> {
        let mut f = filter.clone();
        f["fromBlock"] = json!(format!("0x{from:x}"));
        f["toBlock"] = json!(format!("0x{to:x}"));
        let mut i = 0;
        loop {
            match self.try_call("eth_getLogs", json!([f])) {
                Ok(v) => return v.as_array().cloned().ok_or_else(|| "eth_getLogs: not a list".to_string()),
                Err((again, e)) if !again || i >= 4 => return Err(e),
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(500 << i)),
            }
            i += 1;
        }
    }

    /// `eth_getLogs` over [from, to] asked once: for a range that may be over the upstream's
    /// limit, where the caller halves the range instead of asking the same again.
    pub fn get_logs_once(&self, filter: &Value, from: u64, to: u64) -> Result<Vec<Value>, String> {
        let mut f = filter.clone();
        f["fromBlock"] = json!(format!("0x{from:x}"));
        f["toBlock"] = json!(format!("0x{to:x}"));
        self.call("eth_getLogs", json!([f]))?.as_array().cloned().ok_or_else(|| "eth_getLogs: not a list".to_string())
    }

    /// The time of block `n`, in seconds.
    pub fn block_time(&self, n: u64) -> Result<u64, String> {
        let b = self.call("eth_getBlockByNumber", json!([format!("0x{n:x}"), false]))?;
        quantity(&b["timestamp"]).and_then(|q| u64::try_from(q).map_err(|_| "timestamp: too large".into()))
    }

    pub fn block_number(&self) -> Result<u64, String> {
        quantity(&self.call("eth_blockNumber", json!([]))?).and_then(|q| u64::try_from(q).map_err(|_| "eth_blockNumber: too large".into()))
    }

    /// The latest block (`timestamp`, `baseFeePerGas`, …).
    pub fn latest(&self) -> Result<Value, String> {
        let b = self.call("eth_getBlockByNumber", json!(["latest", false]))?;
        if !b.is_object() {
            return Err("eth_getBlockByNumber: no block".into());
        }
        Ok(b)
    }

    /// The latest block's time (app.js `now`), in seconds.
    pub fn now(&self) -> Result<u64, String> {
        quantity(&self.latest()?["timestamp"]).and_then(|q| u64::try_from(q).map_err(|_| "timestamp: too large".into()))
    }

    /// `eth_call` at the latest block: the answer's hex.
    pub fn eth_call(&self, to: &str, data: &str) -> Result<String, String> {
        let r = self.call("eth_call", json!([{"to": to, "data": data}, "latest"]))?;
        r.as_str().map(String::from).ok_or_else(|| "eth_call: not hex".to_string())
    }

    /// `eth_call` at block `block` (a reader pinning several reads to one block): the answer's hex.
    pub fn eth_call_at(&self, to: &str, data: &str, block: u64) -> Result<String, String> {
        let r = self.call("eth_call", json!([{"to": to, "data": data}, format!("0x{block:x}")]))?;
        r.as_str().map(String::from).ok_or_else(|| "eth_call: not hex".to_string())
    }

    /// The receipt of `hash`, asked for until it is mined (app.js `receipt`: 60 s).
    pub fn receipt(&self, hash: &str) -> Result<Value, String> {
        let t = std::time::Instant::now();
        loop {
            let rc = self.call("eth_getTransactionReceipt", json!([hash]))?;
            if rc.is_object() {
                return Ok(rc);
            }
            if t.elapsed() > std::time::Duration::from_secs(60) {
                return Err(format!("transaction {hash} not mined in 60 s"));
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    }

    pub fn chain_id(&self) -> Result<u64, String> {
        quantity(&self.call("eth_chainId", json!([]))?).and_then(|q| u64::try_from(q).map_err(|_| "eth_chainId: too large".into()))
    }

    pub fn eth_balance(&self, who: &str) -> Result<u128, String> {
        quantity(&self.call("eth_getBalance", json!([who, "latest"]))?)
    }

    /// ERC-20 `balanceOf(who)` (selector 0x70a08231).
    pub fn token_balance(&self, token: &str, who: &str) -> Result<u128, String> {
        let data = format!("0x70a08231{:0>64}", who.trim_start_matches("0x").to_ascii_lowercase());
        let r = self.call("eth_call", json!([{"to": token, "data": data}, "latest"]))?;
        word(&r)
    }
}

/// A server's text, cut and stripped of control characters before it is shown.
pub fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(200).collect()
}

/// A JSON-RPC quantity (`0x…`, up to 128 bits).
pub fn quantity(v: &Value) -> Result<u128, String> {
    let s = v.as_str().and_then(|s| s.strip_prefix("0x")).ok_or("not a quantity")?;
    if s.is_empty() || s.len() > 32 {
        return Err("not a 128-bit quantity".into());
    }
    u128::from_str_radix(s, 16).map_err(|_| "not a quantity".into())
}

/// A 32-byte ABI word that holds at most 128 bits.
pub fn word(v: &Value) -> Result<u128, String> {
    let s = v.as_str().and_then(|s| s.strip_prefix("0x")).ok_or("eth_call: not hex")?;
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("eth_call: not one 32-byte word (is the token deployed?)".into());
    }
    if s[..32].bytes().any(|b| b != b'0') {
        return Err("eth_call: a balance over 128 bits".into());
    }
    u128::from_str_radix(&s[32..], 16).map_err(|_| "eth_call: not hex".into())
}

/// `v` with `dec` decimals, trailing zeros dropped (pools.js `fmt`).
pub fn fmt_units(v: u128, dec: u32) -> String {
    if dec == 0 {
        return v.to_string();
    }
    let s = format!("{:0>width$}", v, width = dec as usize + 1);
    let (int, frac) = s.split_at(s.len() - dec as usize);
    let frac = frac.trim_end_matches('0');
    if frac.is_empty() { int.to_string() } else { format!("{int}.{frac}") }
}

/// One balance line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Balance {
    pub symbol: String,
    pub decimals: u32,
    pub value: u128,
}

/// ETH, then every asset of the config, at `who`.
pub fn balances(rpc: &Rpc, cfg: &Config, who: &str) -> Result<Vec<Balance>, String> {
    let mut out = vec![Balance { symbol: "ETH".into(), decimals: 18, value: rpc.eth_balance(who)? }];
    for a in &cfg.assets {
        out.push(Balance { symbol: a.symbol.clone(), decimals: a.decimals, value: rpc.token_balance(&a.token, who).map_err(|e| format!("{}: {e}", a.symbol))? });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn units() {
        assert_eq!(fmt_units(30_000_000, 8), "0.3");
        assert_eq!(fmt_units(100_000_000, 8), "1");
        assert_eq!(fmt_units(0, 6), "0");
        assert_eq!(fmt_units(1, 18), "0.000000000000000001");
        assert_eq!(fmt_units(12, 0), "12");
    }

    #[test]
    fn words_and_quantities() {
        assert_eq!(quantity(&json!("0x0")).unwrap(), 0);
        assert_eq!(quantity(&json!("0x14a34")).unwrap(), 84532);
        assert!(quantity(&json!("12")).is_err());
        assert_eq!(word(&json!(format!("0x{:064x}", 5u8))).unwrap(), 5);
        assert!(word(&json!("0x")).is_err());
        assert!(word(&json!(format!("0x1{}", "0".repeat(63)))).is_err());
    }

    #[test]
    fn the_private_testnets_config() {
        let v: Value = serde_json::from_str(include_str!("../../../../infra/private-testnet/web-c-84532/config.json")).unwrap();
        let c = Config::parse(v).unwrap();
        assert_eq!(c.chain_id, PRIVATE_TESTNET_CHAIN);
        let syms: Vec<_> = c.assets.iter().map(|a| a.symbol.as_str()).collect();
        assert_eq!(syms, ["tzZEC", "pUSD", "pBTC", "pETH"]);
    }
}
