//! An EIP-1559 (type 2) transaction, signed here with the SDK's in-memory key: what `p00r mc`
//! sends itself (the multichain pilot has no house executor for a user's steps). RLP by hand,
//! as the SDK's local CLI and the watcher client do; checked against the watcher client's own
//! RLP and RFC 6979 in `crates/p00r-sdk/tests/vectors/mc-v1.json` (`tx`).

use p00r_sdk::key::{DigestSigner, Signer};
use p00r_sdk::{Address, B256, U256};

/// One unsigned type-2 transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tx {
    pub chain_id: u64,
    pub nonce: u64,
    pub max_priority_fee_per_gas: u128,
    pub max_fee_per_gas: u128,
    pub gas: u64,
    pub to: Address,
    pub value: U256,
    pub data: Vec<u8>,
}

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

fn keccak(b: &[u8]) -> B256 {
    p00r_sdk::mc::keccak(b)
}

impl Tx {
    fn fields(&self) -> Vec<Vec<u8>> {
        vec![
            rlp_uint(U256::from(self.chain_id)),
            rlp_uint(U256::from(self.nonce)),
            rlp_uint(U256::from(self.max_priority_fee_per_gas)),
            rlp_uint(U256::from(self.max_fee_per_gas)),
            rlp_uint(U256::from(self.gas)),
            rlp_bytes(self.to.as_slice()),
            rlp_uint(self.value),
            rlp_bytes(&self.data),
            rlp_list(&[]),
        ]
    }

    /// The signing hash: keccak256(0x02 ‖ rlp(fields)).
    pub fn sighash(&self) -> B256 {
        let mut b = vec![2u8];
        b.extend(rlp_list(&self.fields()));
        keccak(&b)
    }

    /// The raw signed transaction and its hash.
    pub fn sign(&self, key: &Signer) -> Result<(Vec<u8>, B256), String> {
        let sig = key.sign_digest(self.sighash()).map_err(|e| format!("sign: {e}"))?;
        let s = sig.as_bytes();
        let mut f = self.fields();
        f.push(rlp_uint(U256::from(s[64] - 27)));
        f.push(rlp_uint(U256::from_be_slice(&s[..32])));
        f.push(rlp_uint(U256::from_be_slice(&s[32..64])));
        let mut raw = vec![2u8];
        raw.extend(rlp_list(&f));
        let h = keccak(&raw);
        Ok((raw, h))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn rlp_basics() {
        assert_eq!(rlp_bytes(b"dog"), hex("83646f67"));
        assert_eq!(rlp_list(&[rlp_bytes(b"cat"), rlp_bytes(b"dog")]), hex("c88363617483646f67"));
        assert_eq!(rlp_uint(U256::ZERO), hex("80"));
        assert_eq!(rlp_uint(U256::from(1024)), hex("820400"));
        assert_eq!(rlp_list(&[]), hex("c0"));
        assert_eq!(rlp_len(0x80, 56), hex("b838"));
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn the_vector() {
        let v: Value = serde_json::from_str(include_str!("../../p00r-sdk/tests/vectors/mc-v1.json")).unwrap();
        let t = &v["tx"];
        let s = |k: &str| t[k].as_str().unwrap().to_string();
        let key = Signer::from_slice(&hex(&s("secret")[2..])).unwrap();
        assert_eq!(key.address(), s("address").parse::<Address>().unwrap());
        let tx = Tx {
            chain_id: t["chainId"].as_u64().unwrap(),
            nonce: t["nonce"].as_u64().unwrap(),
            max_priority_fee_per_gas: s("maxPriorityFeePerGas").parse().unwrap(),
            max_fee_per_gas: s("maxFeePerGas").parse().unwrap(),
            gas: t["gas"].as_u64().unwrap(),
            to: s("to").parse().unwrap(),
            value: s("value").parse().unwrap(),
            data: hex(&s("data")[2..]),
        };
        let (raw, h) = tx.sign(&key).unwrap();
        assert_eq!(format!("0x{}", raw.iter().map(|b| format!("{b:02x}")).collect::<String>()), s("raw"));
        assert_eq!(format!("{h}"), s("hash"));
    }
}
