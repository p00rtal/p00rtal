//! Payout addresses sealed in transit (PQ-G14a, W9 and W10; local testing). The worker's TLS
//! offers X25519 only, so a recording of a claim could later show a tester's unified address.
//! The faucet and the pool therefore publish a hybrid key (X25519 + ML-KEM-768, the sealed box
//! of `p00r-hybrid-kem`, PQ4) in `GET /v1/info` as `seal_pub`, and the client sends the payout
//! address only as a box to it (`to_sealed`, `payout_sealed`; hex). The signed message still
//! names the address in clear, so the signature binds it as before; the server opens the box,
//! then checks the signature over what it opened.
//!
//! The service's key needs no new file: its 32-byte seed is HMAC-SHA256 of the service's own
//! `pepper` (already secret, 0600, in its state dir) under a fixed label, so it is stable across
//! restarts and differs between services. The box's context binds the service and its id
//! (`p00rtal-seal-v1/<service>/<id>/<field>`): a box for one faucet does not open at another.

use p00r_hybrid_kem::seal;
pub use p00r_hybrid_kem::seal::{PublicKey, SecretKey};

/// What a box for `field` of service `service` (`faucet`, `pool`) with id `id` is bound to.
pub fn context(service: &str, id: &str, field: &str) -> String {
    format!("p00rtal-seal-v1/{service}/{id}/{field}")
}

/// The service's seal key from its pepper: `HMAC-SHA256(pepper, "p00rtal seal key v1/<service>")`.
pub fn secret_from_pepper(pepper: &[u8; 32], service: &str) -> SecretKey {
    use hmac::{Hmac, Mac};
    let mut m = <Hmac<sha2::Sha256> as Mac>::new_from_slice(pepper).expect("any key length");
    m.update(format!("p00rtal seal key v1/{service}").as_bytes());
    let seed: [u8; 32] = m.finalize().into_bytes().into();
    SecretKey::from_seed(&seed)
}

/// A published key as hex (what `/v1/info` carries).
pub fn public_hex(pk: &PublicKey) -> String {
    crate::hex::encode(&pk.to_bytes())
}

/// A published key from `/v1/info`; `None` if missing or malformed.
pub fn parse_public_hex(s: &str) -> Option<PublicKey> {
    crate::hex::decode(s).and_then(|b| PublicKey::from_bytes(&b).ok())
}

/// Seals `message` to `to` under `context`, with 64 fresh bytes from the OS; hex.
pub fn seal_hex(to: &PublicKey, context: &str, message: &str) -> Result<String, &'static str> {
    let mut r = [0u8; 64];
    getrandom::getrandom(&mut r).map_err(|_| "os_rng")?;
    let b = seal::seal(to, context.as_bytes(), message.as_bytes(), &r).map_err(seal::SealError::code);
    r.fill(0);
    Ok(crate::hex::encode(&b?))
}

/// Opens a hex box sealed under `context` to UTF-8 text; the error is a short reply code.
pub fn open_hex(key: &SecretKey, context: &str, sealed: &str) -> Result<String, &'static str> {
    let b = crate::hex::decode(sealed).ok_or("bad_seal")?;
    let m = key.open(context.as_bytes(), &b).map_err(seal::SealError::code)?;
    String::from_utf8(m).map_err(|_| "bad_seal")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_box_opens_at_its_service_only() {
        let (fa, fb) = (secret_from_pepper(&[1; 32], "faucet"), secret_from_pepper(&[2; 32], "faucet"));
        assert_eq!(secret_from_pepper(&[1; 32], "faucet").public(), fa.public(), "stable across restarts");
        assert_ne!(secret_from_pepper(&[1; 32], "pool").public(), fa.public(), "one key per service");
        let pk = parse_public_hex(&public_hex(fa.public())).unwrap();
        let ua = "utest1qqqsealedpayoutaddress";
        let ctx = context("faucet", "f-1", "to");
        let s = seal_hex(&pk, &ctx, ua).unwrap();
        assert!(!s.contains(&crate::hex::encode(ua.as_bytes())), "no address in the box");
        assert_eq!(s.len(), 2 * seal::sealed_len(ua.len()));
        assert_eq!(open_hex(&fa, &ctx, &s).unwrap(), ua);
        assert!(open_hex(&fb, &ctx, &s).is_err(), "another faucet's key");
        assert!(open_hex(&fa, &context("faucet", "f-2", "to"), &s).is_err(), "another faucet id");
        assert_eq!(open_hex(&fa, &ctx, "zz"), Err("bad_seal"));
        assert!(parse_public_hex("00").is_none());
    }

    /// The committed vectors for the faucet's and the pool's payout boxes open here, under the
    /// context this module builds.
    #[test]
    fn the_payout_vectors_open_under_this_context() {
        const VECTORS: &str = include_str!("../../p00r-hybrid-kem/vectors/seal-v1.json");
        let field = |line: &str, key: &str| -> String {
            let k = format!("\"{key}\":\"");
            let at = line.find(&k).unwrap() + k.len();
            line[at..at + line[at..].find('"').unwrap()].to_string()
        };
        let mut n = 0;
        for (service, id, f) in [("faucet", "test-faucet", "to"), ("pool", "test-pool", "payout")] {
            let ctx = context(service, id, f);
            let line = VECTORS.lines().find(|l| l.contains(&format!("\"context\":\"{ctx}\""))).expect("vector");
            let seed: [u8; 32] = crate::hex::decode_fixed(&field(line, "seed")).unwrap();
            let sk = SecretKey::from_seed(&seed);
            assert_eq!(public_hex(sk.public()), field(line, "public"));
            assert_eq!(crate::hex::encode(open_hex(&sk, &ctx, &field(line, "sealed")).unwrap().as_bytes()), field(line, "message"));
            n += 1;
        }
        assert_eq!(n, 2);
    }
}
