//! Worker keys are EVM hot keys (secp256k1). The faucet gates on them with EIP-191
//! `personal_sign` signatures, so the worker's existing key, `cast wallet sign` or any Ethereum
//! wallet can sign a challenge.
//!
//! The secret never leaves [`LocalKey`]: no `Debug`/`Display`, errors never quote key material.

use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use sha3::{Digest, Keccak256};
use std::path::Path;

pub type Address = [u8; 20];

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    Keccak256::digest(data).into()
}

/// EIP-191 version 0x45 ("personal_sign") hash of `msg`.
pub fn eip191_hash(msg: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(b"\x19Ethereum Signed Message:\n");
    h.update(msg.len().to_string().as_bytes());
    h.update(msg);
    h.finalize().into()
}

pub fn address_of(vk: &VerifyingKey) -> Address {
    let p = vk.to_encoded_point(false);
    let h = keccak256(&p.as_bytes()[1..]);
    h[12..].try_into().unwrap()
}

/// The signer of `sig` (65 bytes `r ‖ s ‖ v`, v ∈ {0, 1, 27, 28}) over `prehash`. High-s
/// signatures are refused (no malleated duplicates).
pub fn recover(prehash: &[u8; 32], sig: &[u8]) -> Option<Address> {
    if sig.len() != 65 {
        return None;
    }
    let v = match sig[64] {
        0 | 27 => 0,
        1 | 28 => 1,
        _ => return None,
    };
    let s = Signature::from_slice(&sig[..64]).ok()?;
    if s.normalize_s().is_some() {
        return None;
    }
    let vk = VerifyingKey::recover_from_prehash(prehash, &s, RecoveryId::from_byte(v)?).ok()?;
    Some(address_of(&vk))
}

/// Lowercase `0x…` form.
pub fn fmt_address(a: &Address) -> String {
    format!("0x{}", crate::hex::encode(a))
}

/// EIP-55 mixed-case form.
pub fn checksum_address(a: &Address) -> String {
    let lower = crate::hex::encode(a);
    let h = keccak256(lower.as_bytes());
    let mut out = String::from("0x");
    for (i, c) in lower.chars().enumerate() {
        let nibble = (h[i / 2] >> (if i % 2 == 0 { 4 } else { 0 })) & 0xf;
        out.push(if c.is_ascii_alphabetic() && nibble >= 8 { c.to_ascii_uppercase() } else { c });
    }
    out
}

/// Parses a `0x` + 40 hex address. Mixed case must be a valid EIP-55 checksum. The zero
/// address is refused.
pub fn parse_address(s: &str) -> Result<Address, &'static str> {
    let body = s.strip_prefix("0x").ok_or("address must start with 0x")?;
    if body.len() != 40 {
        return Err("address must be 40 hex characters");
    }
    let a: Address = crate::hex::decode_fixed(body).ok_or("address is not hex")?;
    let mixed = body.chars().any(|c| c.is_ascii_uppercase()) && body.chars().any(|c| c.is_ascii_lowercase());
    if mixed && checksum_address(&a) != s {
        return Err("bad EIP-55 checksum");
    }
    if a == [0u8; 20] {
        return Err("zero address");
    }
    Ok(a)
}

/// A secp256k1 key held in memory (the faucet's EVM hot key, or a worker key in the CLI/tests).
pub struct LocalKey {
    sk: SigningKey,
    pub address: Address,
}

impl LocalKey {
    pub fn from_bytes(b: &[u8; 32]) -> Option<Self> {
        let sk = SigningKey::from_slice(b).ok()?;
        let address = address_of(sk.verifying_key());
        Some(Self { sk, address })
    }

    pub fn generate() -> Self {
        let mut b = [0u8; 32];
        loop {
            getrandom::getrandom(&mut b).expect("os rng");
            if let Some(k) = Self::from_bytes(&b) {
                b.fill(0);
                return k;
            }
        }
    }

    /// Reads a key file: 64 hex characters (optional `0x`), mode 0600 on unix.
    pub fn from_file(path: &Path) -> anyhow::Result<Self> {
        let b = read_secret_hex(path)?;
        Self::from_bytes(&b).ok_or_else(|| anyhow::anyhow!("key file {} does not hold a secp256k1 secret", path.display()))
    }

    /// Writes a fresh key to `path` (0600, never overwrites).
    pub fn generate_file(path: &Path) -> anyhow::Result<Self> {
        let k = Self::generate();
        let mut text = crate::hex::encode(&k.sk.to_bytes()).into_bytes();
        text.push(b'\n');
        let r = write_new_private(path, &text);
        text.fill(0);
        r.map(|_| k)
    }

    /// (r ‖ s ‖ v) with v ∈ {27, 28}, low-s, over a 32-byte prehash.
    pub fn sign_prehash(&self, h: &[u8; 32]) -> [u8; 65] {
        let (sig, rid) = self.sk.sign_prehash_recoverable(h).expect("ecdsa signing");
        let mut out = [0u8; 65];
        out[..64].copy_from_slice(&sig.to_bytes());
        out[64] = 27 + rid.is_y_odd() as u8;
        out
    }

    /// (y parity, r, s) for an EIP-1559 transaction.
    pub fn sign_tx_hash(&self, h: &[u8; 32]) -> (bool, [u8; 32], [u8; 32]) {
        let s = self.sign_prehash(h);
        (s[64] == 28, s[..32].try_into().unwrap(), s[32..64].try_into().unwrap())
    }
}

/// Reads a 32-byte secret stored as hex. Refuses files readable by group or others, and never
/// quotes the file in errors.
pub fn read_secret_hex(path: &Path) -> anyhow::Result<[u8; 32]> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).map_err(|e| anyhow::anyhow!("key file {}: {e}", path.display()))?.permissions().mode();
        anyhow::ensure!(mode & 0o077 == 0, "key file {} is readable by group or others; chmod 600 it", path.display());
    }
    let mut raw = std::fs::read(path).map_err(|e| anyhow::anyhow!("read key file {}: {e}", path.display()))?;
    let out = std::str::from_utf8(&raw).ok().and_then(|t| crate::hex::decode_fixed::<32>(t.trim()));
    raw.fill(0);
    out.ok_or_else(|| anyhow::anyhow!("key file {} does not hold 64 hex characters", path.display()))
}

/// Creates `path` with mode 0600 and writes `data`; fails if it already exists.
pub fn write_new_private(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path).map_err(|e| anyhow::anyhow!("create {} (it must not exist yet): {e}", path.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_of_scalar_one() {
        let mut b = [0u8; 32];
        b[31] = 1;
        let k = LocalKey::from_bytes(&b).unwrap();
        assert_eq!(fmt_address(&k.address), "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf");
        assert_eq!(checksum_address(&k.address), "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf");
    }

    #[test]
    fn sign_recover_and_reject_high_s() {
        let k = LocalKey::generate();
        let h = eip191_hash(b"hello");
        let mut s = k.sign_prehash(&h);
        assert_eq!(recover(&h, &s), Some(k.address));
        // Same signature with v as 0/1.
        let mut s01 = s;
        s01[64] -= 27;
        assert_eq!(recover(&h, &s01), Some(k.address));
        // Other message → other signer (or none).
        assert_ne!(recover(&eip191_hash(b"hellp"), &s), Some(k.address));
        // High-s twin (n - s) is refused.
        let sig = Signature::from_slice(&s[..64]).unwrap();
        let (r, ss) = sig.split_scalars();
        let high = Signature::from_scalars(r.to_bytes(), (-*ss).to_bytes()).unwrap();
        s[..64].copy_from_slice(&high.to_bytes());
        s[64] ^= 1;
        assert_eq!(recover(&h, &s), None);
        assert_eq!(recover(&h, &s[..64]), None);
    }

    #[test]
    fn eip191_known_vector() {
        // keccak256("\x19Ethereum Signed Message:\n5hello")
        assert_eq!(crate::hex::encode(&eip191_hash(b"hello")), "50b2c43fd39106bafbba0da34fc430e1f91e3c96ea2acee2bc34119f92b37750");
    }

    #[test]
    fn parse_addresses() {
        assert!(parse_address("0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf").is_ok());
        assert!(parse_address("0x7e5f4552091a69125d5dfcb7b8c2659029395bdf").is_ok());
        assert_eq!(parse_address("0x7E5F4552091A69125d5DfCb7b8C2659029395BdF"), Err("bad EIP-55 checksum"));
        assert!(parse_address("7e5f4552091a69125d5dfcb7b8c2659029395bdf").is_err());
        assert!(parse_address("0x0000000000000000000000000000000000000000").is_err());
        assert!(parse_address("0x7e5f").is_err());
    }
}
