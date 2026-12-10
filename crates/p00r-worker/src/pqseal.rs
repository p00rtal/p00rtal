//! Claim kits and dispute openings sealed to the receiver's hybrid key in transit (roadmap PQ4,
//! `an internal record`; local testing). The box is `p00r-hybrid-kem`'s sealed
//! box: X25519 + ML-KEM-768 with the same combiner as the pool's note encryption v2 (PQ1), so a
//! recording of today's traffic cannot be opened later by breaking the transport's classical key
//! exchange (TLS, an onion stream). Only the body's confidentiality is post-quantum: who may send
//! it is still the ECDSA signature inside.
//!
//! Two receivers, each with its own 32-byte secret (hex, mode 0600, like the kit key):
//! - **the intent endpoint** (src/intentapi.rs): `INTENT_SEAL_KEY`, default `intent-seal.key`
//!   next to STATE. The web app seals each item to it (`config.json` `sealKey`); the context
//!   binds the deployment (`p00rtal-seal-v1/intent/<chain>/<escrow>`).
//! - **the dispute verifier's remote inbox** (src/dispute.rs): `DISPUTE_SEAL_KEY`, default
//!   `dispute-seal.key` next to STATE. LPs seal their response to `DISPUTE_SEAL_PUB` (the public
//!   key in hex, or a file holding it); context `p00rtal-seal-v1/dispute/<chain>/<escrow>`.
//!
//! **Published means required.** A receiver whose key file exists opens sealed bodies and refuses
//! a plain body that carries an opening (`unsealed`): a kit, a front offer with a kit, a dispute
//! response. Without the file, a sealed body is refused (`no_seal_key`) and plain bodies are
//! taken as before. `p00r-worker seal-key intent|dispute` makes the file (if missing) and prints
//! the public key for the deploy config.
//!
//! On the wire a sealed body is the box itself (`application/octet-stream`); its first byte is
//! the format's version (0x01), never `{`.

use alloy_primitives::{Address, hex};
use anyhow::{Context, Result, anyhow};
pub use p00r_hybrid_kem::seal::{PublicKey, SealError, SecretKey, sealed_len};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Intent,
    Dispute,
}

impl Role {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "intent" => Some(Role::Intent),
            "dispute" => Some(Role::Dispute),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Role::Intent => "intent",
            Role::Dispute => "dispute",
        }
    }

    /// The receiver's secret: `INTENT_SEAL_KEY` / `DISPUTE_SEAL_KEY`, default next to STATE.
    pub fn key_path(self) -> PathBuf {
        let (var, file) = match self {
            Role::Intent => ("INTENT_SEAL_KEY", "intent-seal.key"),
            Role::Dispute => ("DISPUTE_SEAL_KEY", "dispute-seal.key"),
        };
        std::env::var(var).map(PathBuf::from).unwrap_or_else(|_| Path::new(&crate::env("STATE", "sim/state/eth.json")).with_file_name(file))
    }

    /// What a box for this receiver is bound to: its use and the deployment.
    pub fn context(self, chain: u64, escrow: Address) -> String {
        format!("p00rtal-seal-v1/{}/{chain}/{escrow:#x}", self.name())
    }
}

/// A receiver's secret, loaded once.
pub struct Receiver {
    pub role: Role,
    key: SecretKey,
    context: String,
}

impl std::fmt::Debug for Receiver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Receiver({:?}, key id {})", self.role, hex::encode(self.key.public().key_id()))
    }
}

impl Receiver {
    pub fn new(role: Role, seed: &[u8; 32], chain: u64, escrow: Address) -> Self {
        Self { role, key: SecretKey::from_seed(seed), context: role.context(chain, escrow) }
    }

    /// The receiver at `path`, if its key file exists (published); `create` makes it first.
    pub fn load(role: Role, path: &Path, create: bool, chain: u64, escrow: Address) -> Result<Option<Self>> {
        Ok(crate::kit::key_bytes(path, create)?.map(|seed| Self::new(role, &seed, chain, escrow)))
    }

    pub fn public(&self) -> &PublicKey {
        self.key.public()
    }

    /// Opens a sealed body; the error is a short reply code.
    pub fn open(&self, body: &[u8]) -> std::result::Result<Vec<u8>, &'static str> {
        self.key.open(self.context.as_bytes(), body).map_err(SealError::code)
    }
}

/// Is `body` a sealed box (its first byte the format's version) rather than JSON?
pub fn is_sealed(body: &[u8]) -> bool {
    body.first() == Some(&p00r_hybrid_kem::seal::VERSION)
}

/// A receiver's reading of a request body: a sealed one is opened with its key (`no_seal_key`
/// without one); a plain one passes when no key is published, or when `plain_ok` (a body that
/// carries no opening), else `unsealed`.
pub fn open_body<'a>(key: Option<&Receiver>, body: &'a [u8], plain_ok: bool) -> std::result::Result<std::borrow::Cow<'a, [u8]>, &'static str> {
    if is_sealed(body) {
        return key.ok_or("no_seal_key")?.open(body).map(std::borrow::Cow::Owned);
    }
    if key.is_some() && !plain_ok {
        return Err("unsealed");
    }
    Ok(std::borrow::Cow::Borrowed(body))
}

/// Seals `message` to `to` for `role`'s context, with 64 fresh bytes from the OS.
pub fn seal_to(to: &PublicKey, role: Role, chain: u64, escrow: Address, message: &[u8]) -> Result<Vec<u8>> {
    let mut r = k256::elliptic_curve::zeroize::Zeroizing::new([0u8; 64]);
    getrandom::getrandom(&mut r[..]).map_err(|e| anyhow!("os rng: {e}"))?;
    p00r_hybrid_kem::seal::seal(to, role.context(chain, escrow).as_bytes(), message, &r).map_err(|e| anyhow!("seal: {}", e.code()))
}

/// A published key from its hex (`0x` optional), or from a file that holds the hex.
pub fn parse_public(s: &str) -> Result<PublicKey> {
    let s = s.trim();
    let text = if s.len() < 2 * p00r_hybrid_kem::seal::PUBLIC_LEN { std::fs::read_to_string(s).with_context(|| format!("{s}: neither a seal key's hex nor a file"))? } else { s.to_string() };
    let b = hex::decode(text.trim()).map_err(|_| anyhow!("a seal key is {} bytes in hex", p00r_hybrid_kem::seal::PUBLIC_LEN))?;
    PublicKey::from_bytes(&b).map_err(|e| anyhow!("seal key: {}", e.code()))
}

/// The dispute verifier's published key (`DISPUTE_SEAL_PUB`), if set.
pub fn dispute_public() -> Result<Option<PublicKey>> {
    match std::env::var("DISPUTE_SEAL_PUB").ok().filter(|s| !s.trim().is_empty()) {
        Some(s) => parse_public(&s).context("DISPUTE_SEAL_PUB").map(Some),
        None => Ok(None),
    }
}

/// `p00r-worker seal-key intent|dispute`: makes the receiver's secret if missing (mode 0600) and
/// prints its public key for the deploy config.
pub fn cmd_seal_key(args: &[String]) -> Result<()> {
    let role = args.first().and_then(|r| Role::parse(r)).context("usage: seal-key intent|dispute")?;
    let path = role.key_path();
    let r = Receiver::load(role, &path, true, 0, Address::ZERO)?.context("seal key")?;
    println!(
        "{}",
        serde_json::json!({"role": role.name(), "path": path.display().to_string(), "public": hex::encode(r.public().to_bytes()), "keyId": hex::encode(r.public().key_id())})
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTORS: &str = include_str!("../../p00r-hybrid-kem/vectors/seal-v1.json");

    fn field<'a>(line: &'a str, key: &str) -> &'a str {
        let k = format!("\"{key}\":\"");
        let at = line.find(&k).unwrap() + k.len();
        &line[at..at + line[at..].find('"').unwrap()]
    }

    /// The committed vectors (the same bytes the web app's WASM seals, test-node.cjs) open here,
    /// under the receiver's context for that deployment, and under no other.
    #[test]
    fn the_shared_vectors_open_in_the_worker() {
        let escrow: Address = "0x5fbdb2315678afecb367f032d93f642f64180aa3".parse().unwrap();
        let mut n = 0;
        for line in VECTORS.lines().filter(|l| l.contains("p00rtal-seal-v1/intent/") || l.contains("p00rtal-seal-v1/dispute/")) {
            let seed: [u8; 32] = hex::decode(field(line, "seed")).unwrap().try_into().unwrap();
            let role = if field(line, "context").contains("/intent/") { Role::Intent } else { Role::Dispute };
            assert_eq!(role.context(31337, escrow), field(line, "context"));
            let r = Receiver::new(role, &seed, 31337, escrow);
            assert_eq!(hex::encode(r.public().to_bytes()), field(line, "public"));
            let sealed = hex::decode(field(line, "sealed")).unwrap();
            assert!(is_sealed(&sealed));
            assert_eq!(hex::encode(r.open(&sealed).unwrap()), field(line, "message"));
            // Another deployment's receiver with the same key: refused.
            assert_eq!(Receiver::new(role, &seed, 8453, escrow).open(&sealed), Err("seal_does_not_open"));
            n += 1;
        }
        assert_eq!(n, 2);
    }

    #[test]
    fn keys_files_and_public_keys() {
        let d = std::env::temp_dir().join(format!("p00r-pqseal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let p = d.join("intent-seal.key");
        assert!(Receiver::load(Role::Intent, &p, false, 1, Address::ZERO).unwrap().is_none(), "a reader never makes the key");
        let r = Receiver::load(Role::Intent, &p, true, 1, Address::ZERO).unwrap().unwrap();
        let again = Receiver::load(Role::Intent, &p, false, 1, Address::ZERO).unwrap().unwrap();
        assert_eq!(r.public(), again.public(), "the same file, the same key");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let text = hex::encode(r.public().to_bytes());
        assert_eq!(parse_public(&text).unwrap(), *r.public());
        assert_eq!(parse_public(&format!("0x{text}")).unwrap(), *r.public());
        std::fs::write(d.join("pub.hex"), &text).unwrap();
        assert_eq!(parse_public(d.join("pub.hex").to_str().unwrap()).unwrap(), *r.public());
        assert!(parse_public(&text[..text.len() - 2]).is_err());
        let sealed = seal_to(r.public(), Role::Intent, 1, Address::ZERO, b"{\"kind\":\"kit\"}").unwrap();
        assert_eq!(sealed.len(), sealed_len(14));
        assert_eq!(r.open(&sealed).unwrap(), b"{\"kind\":\"kit\"}");
        // The dispute receiver's context differs: a box for the intent endpoint does not open there.
        assert_eq!(Receiver::new(Role::Dispute, &[0u8; 32], 1, Address::ZERO).open(&sealed), Err("other_seal_key"));
        std::fs::remove_dir_all(d).unwrap();
    }

    /// The dispute inbox's rule: with a published key only sealed bodies pass; without one,
    /// plain bodies pass and sealed ones are refused.
    #[test]
    fn the_inbox_takes_sealed_bodies_only_once_its_key_is_published() {
        let escrow = Address::repeat_byte(0xe5);
        let r = Receiver::new(Role::Dispute, &[9u8; 32], 31337, escrow);
        let plain = br#"{"v":1,"response":"{\"opening\":\"11\"}"}"#;
        let sealed = seal_to(r.public(), Role::Dispute, 31337, escrow, plain).unwrap();
        assert_eq!(open_body(Some(&r), &sealed, false).unwrap().as_ref(), plain);
        assert_eq!(open_body(Some(&r), plain, false).unwrap_err(), "unsealed");
        assert_eq!(open_body(Some(&r), plain, true).unwrap().as_ref(), plain);
        assert_eq!(open_body(None, plain, false).unwrap().as_ref(), plain);
        assert_eq!(open_body(None, &sealed, false).unwrap_err(), "no_seal_key");
        let mut t = sealed.clone();
        t[2000] ^= 1;
        assert_eq!(open_body(Some(&r), &t, false).unwrap_err(), "seal_does_not_open");
        // A response fits the inbox's 16 KiB cap with room to spare: 2,169 bytes for one under 1,021.
        assert_eq!(sealed.len(), 2169);
        assert!(sealed_len(4000) < crate::inbox::MAX_BODY);
    }

    /// Over loopback HTTP (TLS off, as a test build below the terminator): the bytes the inbox
    /// receives hold no byte of the opening, and the inbox opens them; a plain body is refused.
    #[test]
    fn a_sealed_response_crosses_loopback_without_its_opening() {
        use std::io::{Read, Write};
        let escrow = Address::repeat_byte(0xe5);
        let r = std::sync::Arc::new(Receiver::new(Role::Dispute, &[9u8; 32], 31337, escrow));
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let addr = format!("127.0.0.1:{port}");
        let opening = "11".repeat(64);
        let (tx, rx) = std::sync::mpsc::channel::<(Vec<u8>, Option<Vec<u8>>)>();
        let (key, tx) = (r.clone(), std::sync::Mutex::new(tx));
        crate::inbox::serve(
            &addr,
            "test-sealed-inbox",
            "/v1/dispute",
            Box::new(move |body: &[u8]| {
                let opened = open_body(Some(&key), body, false).map(|b| b.into_owned());
                let _ = tx.lock().unwrap().send((body.to_vec(), opened.as_ref().ok().cloned()));
                opened.map(|_| ())
            }),
        )
        .unwrap();
        let send = |body: &[u8]| -> String {
            let mut s = std::net::TcpStream::connect(&addr).unwrap();
            s.write_all(format!("POST /v1/dispute HTTP/1.1\r\ncontent-type: application/octet-stream\r\ncontent-length: {}\r\n\r\n", body.len()).as_bytes()).unwrap();
            s.write_all(body).unwrap();
            let mut out = String::new();
            let _ = s.read_to_string(&mut out);
            out
        };
        let plain = format!("{{\"v\":1,\"chain\":31337,\"response\":\"{{\\\"opening\\\":\\\"{opening}\\\"}}\"}}");
        let sealed = seal_to(r.public(), Role::Dispute, 31337, escrow, plain.as_bytes()).unwrap();
        assert!(send(&sealed).contains("{\"ok\":true}"));
        let (wire, opened) = rx.recv().unwrap();
        assert_eq!(wire, sealed);
        assert!(!alloy_primitives::hex::encode(&wire).contains(&opening) && !wire.windows(7).any(|w| w == b"opening"), "no opening on the wire");
        assert_eq!(opened.unwrap(), plain.as_bytes());
        assert!(send(plain.as_bytes()).contains("unsealed"));
    }
}
