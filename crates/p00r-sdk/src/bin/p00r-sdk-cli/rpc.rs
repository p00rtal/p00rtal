//! The CLI's transport: JSON-RPC over plain HTTP to a node on this machine, and the visitor's own
//! transactions (EIP-1559, signed in memory with the SDK's key).
//!
//! **Loopback only.** The URL must be `http://127.0.0.1:<port>` (or `localhost`): this build is
//! for local testing, it speaks no TLS, and it refuses anything that would leave the machine.

use p00r_sdk::key::{DigestSigner, Signer};
use p00r_sdk::{Address, B256, U256};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

pub type Res<T> = std::result::Result<T, String>;

pub struct Rpc {
    host: String,
    port: u16,
    pub chain_id: u64,
}

/// A transaction's outcome, with its logs as (address, topics, data).
pub struct Receipt {
    pub hash: B256,
    pub ok: bool,
    pub gas_used: u64,
    pub logs: Vec<(Address, Vec<B256>, Vec<u8>)>,
}

/// A call that reverted: the revert data, for the caller to name.
#[derive(Debug)]
pub struct Revert(pub Vec<u8>);

fn a(x: Address) -> String {
    x.to_string()
}

fn hx(b: &[u8]) -> String {
    alloy_primitives::hex::encode_prefixed(b)
}

fn q(v: U256) -> String {
    format!("{v:#x}")
}

fn hex_u64(v: &Value) -> Res<u64> {
    let s = v.as_str().ok_or("not a hex string")?;
    u64::from_str_radix(s.trim_start_matches("0x"), 16).map_err(|e| e.to_string())
}

fn hex_bytes(v: &Value) -> Res<Vec<u8>> {
    let s = v.as_str().ok_or("not a hex string")?;
    alloy_primitives::hex::decode(s).map_err(|e| e.to_string())
}

fn hex_u256(v: &Value) -> Res<U256> {
    let s = v.as_str().ok_or("not a hex string")?;
    U256::from_str_radix(s.trim_start_matches("0x"), 16).map_err(|e| e.to_string())
}

impl Rpc {
    pub fn new(url: &str) -> Res<Self> {
        let rest = url.strip_prefix("http://").ok_or("the RPC URL must be http://127.0.0.1:<port> (local testing only)")?;
        let (host, port) = rest.trim_end_matches('/').split_once(':').ok_or("the RPC URL needs a port")?;
        if host != "127.0.0.1" && host != "localhost" {
            return Err("refused: this CLI talks to a node on this machine only (127.0.0.1)".into());
        }
        let mut r = Self { host: "127.0.0.1".into(), port: port.parse().map_err(|_| "bad port")?, chain_id: 0 };
        r.chain_id = hex_u64(&r.req("eth_chainId", json!([]))?)?;
        Ok(r)
    }

    /// One JSON-RPC request. `Err` carries the node's error (message and data) as text.
    pub fn req(&self, method: &str, params: Value) -> Res<Value> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
        let mut s = TcpStream::connect((self.host.as_str(), self.port)).map_err(|e| format!("connect: {e}"))?;
        s.set_read_timeout(Some(Duration::from_secs(60))).ok();
        let head = format!("POST / HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", self.host, self.port, body.len());
        s.write_all(head.as_bytes()).and_then(|_| s.write_all(body.as_bytes())).map_err(|e| format!("send: {e}"))?;
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).map_err(|e| format!("read: {e}"))?;
        let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("no HTTP header end")?;
        let headers = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
        let mut payload = raw[split + 4..].to_vec();
        if headers.contains("transfer-encoding: chunked") {
            payload = dechunk(&payload)?;
        }
        let v: Value = serde_json::from_slice(&payload).map_err(|e| format!("{method}: bad JSON: {e}"))?;
        if let Some(err) = v.get("error") {
            return Err(format!("{method}: {err}"));
        }
        Ok(v.get("result").cloned().unwrap_or(Value::Null))
    }

    /// `eth_call` at the latest block. `Err(Revert)` with the revert data if it reverts.
    pub fn call(&self, to: Address, data: &[u8]) -> std::result::Result<Vec<u8>, Revert> {
        match self.req("eth_call", json!([{"to": a(to), "data": hx(data)}, "latest"])) {
            Ok(v) => hex_bytes(&v).map_err(|e| Revert(e.into_bytes())),
            Err(e) => Err(Revert(revert_data(&e))),
        }
    }

    /// `eth_call` as `from` (an executor's dry run).
    pub fn call_from(&self, from: Address, to: Address, data: &[u8], value: U256) -> std::result::Result<Vec<u8>, Revert> {
        match self.req("eth_call", json!([{"from": a(from), "to": a(to), "data": hx(data), "value": q(value)}, "latest"])) {
            Ok(v) => hex_bytes(&v).map_err(|e| Revert(e.into_bytes())),
            Err(e) => Err(Revert(revert_data(&e))),
        }
    }

    pub fn accounts(&self) -> Res<Vec<Address>> {
        let v = self.req("eth_accounts", json!([]))?;
        v.as_array().ok_or("eth_accounts")?.iter().map(|a| a.as_str().ok_or("address")?.parse().map_err(|_| "address".to_string())).collect()
    }

    pub fn now(&self) -> Res<u64> {
        hex_u64(&self.req("eth_getBlockByNumber", json!(["latest", false]))?["timestamp"])
    }

    pub fn block_number(&self) -> Res<u64> {
        hex_u64(&self.req("eth_blockNumber", json!([]))?)
    }

    /// The latest block's base fee (wei a gas).
    pub fn base_fee(&self) -> Res<u128> {
        Ok(hex_u256(&self.req("eth_getBlockByNumber", json!(["latest", false]))?["baseFeePerGas"])?.to::<u128>())
    }

    /// Local chains only: moves the clock `secs` forward and mines a block.
    pub fn warp(&self, secs: u64) -> Res<()> {
        self.req("evm_increaseTime", json!([secs]))?;
        self.req("evm_mine", json!([]))?;
        Ok(())
    }

    /// A transaction from one of the node's unlocked accounts (the house roles).
    pub fn send_unlocked(&self, from: Address, to: Address, data: &[u8], value: U256) -> Res<Receipt> {
        let h = self.req("eth_sendTransaction", json!([{"from": a(from), "to": a(to), "data": hx(data), "value": q(value)}]))?;
        self.receipt(h.as_str().ok_or("tx hash")?.parse().map_err(|_| "tx hash")?)
    }

    /// The visitor's own transaction: EIP-1559, signed in memory by `key`.
    pub fn send_signed(&self, key: &Signer, to: Address, data: &[u8], value: U256) -> Res<Receipt> {
        let from = key.address();
        let nonce = hex_u64(&self.req("eth_getTransactionCount", json!([a(from), "pending"]))?)?;
        let gas = hex_u64(&self.req("eth_estimateGas", json!([{"from": a(from), "to": a(to), "data": hx(data), "value": q(value)}]))?)?;
        let gas = gas + gas / 5;
        let base = self.base_fee()?;
        let tip = 1u128;
        let max_fee = 2 * base + tip;
        let fields = |sig: Option<(u8, U256, U256)>| {
            let mut l = vec![
                rlp_uint(U256::from(self.chain_id)),
                rlp_uint(U256::from(nonce)),
                rlp_uint(U256::from(tip)),
                rlp_uint(U256::from(max_fee)),
                rlp_uint(U256::from(gas)),
                rlp_bytes(to.as_slice()),
                rlp_uint(value),
                rlp_bytes(data),
                rlp_list(&[]),
            ];
            if let Some((y, r, s)) = sig {
                l.extend([rlp_uint(U256::from(y)), rlp_uint(r), rlp_uint(s)]);
            }
            let mut out = vec![0x02u8];
            out.extend(rlp_list(&l));
            out
        };
        let sighash = alloy_primitives::keccak256(fields(None));
        let sig = key.sign_digest(sighash).map_err(|e| e.to_string())?;
        let b = sig.as_bytes();
        let raw = fields(Some((b[64] - 27, U256::from_be_slice(&b[..32]), U256::from_be_slice(&b[32..64]))));
        let h = self.req("eth_sendRawTransaction", json!([hx(&raw)]))?;
        self.receipt(h.as_str().ok_or("tx hash")?.parse().map_err(|_| "tx hash")?)
    }

    pub fn receipt(&self, hash: B256) -> Res<Receipt> {
        for _ in 0..200 {
            let r = self.req("eth_getTransactionReceipt", json!([format!("{hash}")]))?;
            if r.is_null() {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
            let logs = r["logs"]
                .as_array()
                .ok_or("logs")?
                .iter()
                .map(|l| {
                    let topics = l["topics"].as_array().ok_or("topics")?.iter().map(|t| t.as_str().ok_or("topic")?.parse::<B256>().map_err(|_| "topic".to_string())).collect::<Res<Vec<_>>>()?;
                    Ok((l["address"].as_str().ok_or("address")?.parse().map_err(|_| "address")?, topics, hex_bytes(&l["data"])?))
                })
                .collect::<Res<Vec<_>>>()?;
            return Ok(Receipt { hash, ok: hex_u64(&r["status"])? == 1, gas_used: hex_u64(&r["gasUsed"])?, logs });
        }
        Err("no receipt".into())
    }

    /// Every log of `address` from `from_block` on, as (topics, data).
    pub fn logs(&self, address: Address, from_block: u64) -> Res<Vec<(Vec<B256>, Vec<u8>)>> {
        let v = self.req("eth_getLogs", json!([{"address": a(address), "fromBlock": format!("{from_block:#x}"), "toBlock": "latest"}]))?;
        v.as_array()
            .ok_or("logs")?
            .iter()
            .map(|l| {
                let topics = l["topics"].as_array().ok_or("topics")?.iter().map(|t| t.as_str().ok_or("topic")?.parse::<B256>().map_err(|_| "topic".to_string())).collect::<Res<Vec<_>>>()?;
                Ok((topics, hex_bytes(&l["data"])?))
            })
            .collect()
    }

    /// `eth_signTypedData_v4` by an unlocked account: the node acts as a wallet that holds its
    /// own key and signs the JSON it is given.
    pub fn sign_typed_data(&self, account: Address, json_text: &str) -> Res<Vec<u8>> {
        let doc: Value = serde_json::from_str(json_text).map_err(|e| format!("typed data is not JSON: {e}"))?;
        hex_bytes(&self.req("eth_signTypedData_v4", json!([a(account), doc]))?)
    }
}

/// The revert data in a node's error text (`"data":"0x…"`), if any.
fn revert_data(err: &str) -> Vec<u8> {
    if let Some(i) = err.find("\"data\":\"0x") {
        let rest = &err[i + 10..];
        let end = rest.find('"').unwrap_or(rest.len());
        if let Ok(b) = alloy_primitives::hex::decode(&rest[..end]) {
            return b;
        }
    }
    err.as_bytes().to_vec()
}

fn dechunk(mut b: &[u8]) -> Res<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = b.windows(2).position(|w| w == b"\r\n").ok_or("bad chunk")?;
        let size = usize::from_str_radix(std::str::from_utf8(&b[..line_end]).map_err(|_| "bad chunk")?.split(';').next().unwrap().trim(), 16).map_err(|_| "bad chunk size")?;
        b = &b[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        out.extend_from_slice(b.get(..size).ok_or("short chunk")?);
        b = b.get(size + 2..).ok_or("short chunk")?;
    }
}

fn rlp_len(prefix: u8, len: usize) -> Vec<u8> {
    if len < 56 {
        vec![prefix + len as u8]
    } else {
        let be = (len as u64).to_be_bytes();
        let lb: Vec<u8> = be.iter().copied().skip_while(|b| *b == 0).collect();
        let mut v = vec![prefix + 55 + lb.len() as u8];
        v.extend(lb);
        v
    }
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
    let trimmed: Vec<u8> = be.iter().copied().skip_while(|b| *b == 0).collect();
    rlp_bytes(&trimmed)
}

fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = items.concat();
    let mut v = rlp_len(0xc0, body.len());
    v.extend(body);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rlp_examples() {
        // the RLP spec's examples
        assert_eq!(rlp_bytes(b"dog"), vec![0x83, b'd', b'o', b'g']);
        assert_eq!(rlp_uint(U256::ZERO), vec![0x80]);
        assert_eq!(rlp_uint(U256::from(15)), vec![0x0f]);
        assert_eq!(rlp_uint(U256::from(1024)), vec![0x82, 0x04, 0x00]);
        assert_eq!(rlp_list(&[rlp_bytes(b"cat"), rlp_bytes(b"dog")]), vec![0xc8, 0x83, b'c', b'a', b't', 0x83, b'd', b'o', b'g']);
        assert_eq!(rlp_list(&[]), vec![0xc0]);
        let long = vec![b'a'; 56];
        assert_eq!(&rlp_bytes(&long)[..2], &[0xb8, 56]);
    }

    #[test]
    fn only_loopback() {
        assert!(Rpc::new("http://10.0.0.1:8545").is_err());
        assert!(Rpc::new("https://127.0.0.1:8545").is_err());
    }
}
