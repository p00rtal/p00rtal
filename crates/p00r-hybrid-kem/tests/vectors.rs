// SPDX-License-Identifier: MIT OR Apache-2.0
//! The sealed box's test vectors (`vectors/seal-v1.json`): the receiver's seed, its public key,
//! the context, the message, the sender's 64 random bytes and the box. The web app's WASM
//! (`crates/p00r-sdk-wasm/test-node.cjs`) must seal to the same bytes, and the worker
//! (`src/pqseal.rs`) must open them. `WRITE_VECTORS=1 cargo test --test vectors` rewrites the file.

use p00r_hybrid_kem::seal::{seal, PublicKey, SecretKey};

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/seal-v1.json");

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// A regtest unified address's shape (the box treats it as opaque text).
const UA: &str = "uregtest1qq6k9khu6f0uwuyx8k3e2mzr8fxw3yd5tz3l3kxh6zz8dp6q8x9vn2ml7m4z5c0gq9w8h3jx7n4u2k5r6s7t8v9w0x1y2z3a4b5c6d7e8f9g0h";

/// (label, seed byte, context, message, random byte)
fn cases() -> Vec<(&'static str, u8, &'static str, String, u8)> {
    let opening = "11".repeat(64);
    let tag = format!("0x{}", "05".repeat(32));
    let response = format!("{{\"fillId\":\"7\",\"lane\":1,\"tag\":\"{tag}\",\"txid\":\"{}\",\"index\":0,\"opening\":\"{opening}\"}}", "ab".repeat(32));
    let dispute = format!("{{\"v\":1,\"chain\":31337,\"escrow\":\"0x5fbdb2315678afecb367f032d93f642f64180aa3\",\"response\":{},\"sig\":\"0x{}\"}}", json_string(&response), "cd".repeat(65));
    let kit = format!("{{\"v\":1,\"kind\":\"kit\",\"message\":{{\"v\":2,\"kind\":\"claim\"}},\"sig\":\"0x{}\",\"dispute\":{response}}}", "ef".repeat(65));
    vec![
        ("dispute response to the verifier's inbox", 0x21, "p00rtal-seal-v1/dispute/31337/0x5fbdb2315678afecb367f032d93f642f64180aa3", dispute, 0x31),
        ("claim kit to the intent endpoint", 0x22, "p00rtal-seal-v1/intent/31337/0x5fbdb2315678afecb367f032d93f642f64180aa3", kit, 0x32),
        ("empty message", 0x23, "p00rtal-seal-v1/test", String::new(), 0x33),
        // PQ-G14a (W9, W10): a tester's payout UA to the faucet and to the pool
        // (crates/p00r-faucet/src/seal.rs; the context is `<service>/<id>/<field>`).
        ("payout address to the faucet", 0x24, "p00rtal-seal-v1/faucet/test-faucet/to", UA.into(), 0x34),
        ("payout address to the pool", 0x25, "p00rtal-seal-v1/pool/test-pool/payout", UA.into(), 0x35),
    ]
}

fn json_string(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The value of `"key":"…"` in one vector line.
fn field<'a>(line: &'a str, key: &str) -> &'a str {
    let k = format!("\"{key}\":\"");
    let at = line.find(&k).unwrap_or_else(|| panic!("{key}")) + k.len();
    &line[at..at + line[at..].find('"').unwrap()]
}

fn render() -> String {
    let mut lines = Vec::new();
    for (label, s, ctx, msg, r) in cases() {
        let sk = SecretKey::from_seed(&[s; 32]);
        let pk = sk.public();
        let b = seal(pk, ctx.as_bytes(), msg.as_bytes(), &[r; 64]).unwrap();
        lines.push(format!(
            "  {{\"label\":\"{label}\",\"seed\":\"{}\",\"public\":\"{}\",\"keyId\":\"{}\",\"context\":\"{ctx}\",\"message\":\"{}\",\"random\":\"{}\",\"sealed\":\"{}\",\"sealedLen\":\"{}\"}}",
            hex(&[s; 32]),
            hex(&pk.to_bytes()),
            hex(&pk.key_id()),
            hex(msg.as_bytes()),
            hex(&[r; 64]),
            hex(&b),
            b.len()
        ));
    }
    format!("[\n{}\n]\n", lines.join(",\n"))
}

#[test]
fn vectors_match() {
    let want = render();
    if std::env::var("WRITE_VECTORS").as_deref() == Ok("1") {
        std::fs::write(PATH, &want).unwrap();
    }
    let have = std::fs::read_to_string(PATH).expect("vectors/seal-v1.json (WRITE_VECTORS=1 writes it)");
    assert_eq!(have, want, "the committed vectors are what this code seals");
    // And each committed box opens with its seed to its message.
    for line in have.lines().filter(|l| l.contains("\"sealed\"")) {
        let seed: [u8; 32] = unhex(field(line, "seed")).try_into().unwrap();
        let sk = SecretKey::from_seed(&seed);
        assert_eq!(PublicKey::from_bytes(&unhex(field(line, "public"))).unwrap(), *sk.public());
        let opened = sk.open(field(line, "context").as_bytes(), &unhex(field(line, "sealed"))).unwrap();
        assert_eq!(hex(&opened), field(line, "message"));
    }
}
