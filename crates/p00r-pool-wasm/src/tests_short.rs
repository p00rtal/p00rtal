// SPDX-License-Identifier: MIT OR Apache-2.0
//! The short p00l address (version 5), the payment link and the key registry's log: round trips,
//! the golden file (`vectors/pool-keys-v5.json`, also read by the registry's forge tests), and a
//! tampered key refused everywhere.

use super::*;
use crate::keys::KeyError;
use crate::short::{b64url, b64url_decode, ek_hash, parse, resolve_key_log, Parsed, ShortAddress, SHORT_LEN};

const POOL: [u8; 20] = [0x11; 20];

fn addr(s: u8, account: u32) -> PoolAddress {
    SpendingKey::from_seed(&[s; 64], account).unwrap().scan_key().address()
}

/// `KeyPublished`'s data as the registry emits it: pk, kpk, ekHash, offset, length, ek.
fn log_data(a: &PoolAddress) -> Vec<u8> {
    let sh = a.short();
    let mut d = vec![];
    d.extend(pack(&sh.pk));
    d.extend(sh.kpk);
    d.extend(sh.ek_hash);
    let mut w = [0u8; 32];
    w[31] = 0x80;
    d.extend(w);
    w = [0u8; 32];
    w[30..].copy_from_slice(&1184u16.to_be_bytes());
    d.extend(w);
    d.extend(a.ek);
    d
}

#[test]
fn v5_round_trips_and_its_length() {
    let a = addr(1, 0);
    let sh = a.short();
    let s = sh.encode();
    println!("v5 address: {} characters, {} bytes; v4: {} characters; payment link: {} characters", s.len(), SHORT_LEN, a.encode().len(), a.payment_link().len());
    assert!(s.starts_with("p00rpool1"));
    assert_eq!(s.len(), 171, "8 (hrp) + 1 + ceil(97 * 8 / 5) + 6");
    assert_eq!(sh.to_bytes()[0], 5);
    assert_eq!(ShortAddress::decode(&s).unwrap(), sh);
    assert_eq!(sh.ek_hash, ek_hash(&a.ek));
    assert_eq!(sh.with_key(&a.ek).unwrap(), a);
    // A v5 address is not a full one: decoding it as such asks for the key.
    assert_eq!(PoolAddress::decode(&s), Err(KeyError::NeedsKey));
    assert_eq!(parse(&s).unwrap(), Parsed::Short(sh));
    // v4 still decodes, as before.
    assert_eq!(parse(&a.encode()).unwrap(), Parsed::Full(a));
    assert_eq!(PoolAddress::decode(&a.encode()).unwrap(), a);
    // A non-canonical owner key and a wrong length are refused.
    let mut b = sh.to_bytes();
    b[1..5].copy_from_slice(&[0xff; 4]);
    assert_eq!(ShortAddress::from_bytes(&b), Err(KeyError::BadAddress));
    assert_eq!(ShortAddress::from_bytes(&sh.to_bytes()[..96]), Err(KeyError::BadAddress));
    // The Groth16 crate's 1,249-byte version 5 is still refused by name.
    let mut g = a.to_bytes();
    g[0] = 5;
    assert_eq!(PoolAddress::from_bytes(&g), Err(KeyError::Groth16Address));
}

#[test]
fn payment_link_round_trips_and_a_tampered_key_is_refused() {
    let a = addr(9, 0);
    let link = a.payment_link();
    assert_eq!(parse(&link).unwrap(), Parsed::Link(a));
    assert_eq!(pool_address(&link).unwrap(), a);
    // One bit of the key flipped: the hash no longer matches.
    let (s, k) = link.split_once('.').unwrap();
    let mut ek = b64url_decode(k).unwrap();
    ek[100] ^= 1;
    let bad = format!("{s}.{}", b64url(&ek));
    assert_eq!(parse(&bad), Err(KeyError::WrongKey));
    assert!(pool_address(&bad).unwrap_err().contains("does not match"));
    // Another address's key: refused too.
    let other = addr(9, 1);
    assert_eq!(a.short().with_key(&other.ek), Err(KeyError::WrongKey));
    assert_eq!(parse(&format!("{s}.{}", b64url(&other.ek))), Err(KeyError::WrongKey));
    // A key that hashes right but fails FIPS 203's check: refused (a coefficient >= q).
    let mut junk = [0xffu8; 1184];
    junk[1152..].copy_from_slice(&a.ek[1152..]);
    let forged = ShortAddress { ek_hash: ek_hash(&junk), ..a.short() };
    assert_eq!(forged.with_key(&junk), Err(KeyError::WrongKey));
    // A bare short address is no recipient until its key is fetched.
    assert!(pool_address(&a.short().encode()).unwrap_err().contains("short p00l address"));
    // Base64url: no padding, no other alphabet, no stray bits.
    for (raw, enc) in [(&b""[..], ""), (b"f", "Zg"), (b"fo", "Zm8"), (b"foo", "Zm9v"), (b"\xfb\xff", "-_8")] {
        assert_eq!(b64url(raw), enc);
        assert_eq!(b64url_decode(enc).unwrap(), raw);
    }
    assert!(b64url_decode("Zg==").is_none());
    assert!(b64url_decode("Zh").is_none(), "non-zero trailing bits");
    assert!(b64url_decode("Z").is_none());
    assert!(b64url_decode("Zm+v").is_none());
}

#[test]
fn registry_log_resolves_and_tampering_is_refused() {
    let a = addr(1, 1);
    let h = a.short().addr_hash();
    let d = log_data(&a);
    assert_eq!(resolve_key_log(&h, &d).unwrap(), a);
    let v = resolve_key_log_json(&hex(&h), &hex(&d)).unwrap();
    assert_eq!(v["full"], a.encode());
    assert_eq!(v["short"], a.short().encode());
    // Every byte of the log matters: the key, the fields, the offset, the length.
    for at in [0usize, 40, 70, 31 + 96, 31 + 128, 160, 160 + 1183] {
        let mut t = d.clone();
        t[at] ^= 1;
        assert_eq!(resolve_key_log(&h, &t), Err(KeyError::WrongKey), "byte {at}");
    }
    // Another address's index, a short log, a padded one: refused.
    assert_eq!(resolve_key_log(&addr(1, 0).short().addr_hash(), &d), Err(KeyError::WrongKey));
    assert_eq!(resolve_key_log(&h, &d[..d.len() - 1]), Err(KeyError::WrongKey));
    let mut long = d.clone();
    long.push(0);
    assert_eq!(resolve_key_log(&h, &long), Err(KeyError::WrongKey));
    assert!(resolve_key_log_json(&hex(&h), &hex(&d[..100])).is_err());
}

#[test]
fn parse_json_for_the_page() {
    let a = addr(1, 0);
    let v4 = parse_address_json(&a.encode()).unwrap();
    assert_eq!(v4["kind"], "v4");
    assert_eq!(v4["full"], a.encode());
    assert_eq!(v4["short"], a.short().encode());
    let v5 = parse_address_json(&a.short().encode()).unwrap();
    assert_eq!(v5["kind"], "v5");
    assert!(v5.get("full").is_none());
    assert_eq!(v5["addrHash"], hex(&a.short().addr_hash()));
    let l = parse_address_json(&a.payment_link()).unwrap();
    assert_eq!(l["kind"], "link");
    assert_eq!(l["full"], a.encode());
    assert_eq!(resolve_short(&a.short().encode(), &hex(&a.ek)).unwrap(), a.encode());
    assert!(resolve_short(&a.short().encode(), &hex(&addr(2, 0).ek)).is_err());
    assert!(parse_address_json("0x1111111111111111111111111111111111111111").is_err());
    let f = registry_fields(&a);
    assert_eq!(f["addrHash"], v5["addrHash"]);
    assert_eq!(f["ekHash"], v5["ekHash"]);
}

/// Encryption to a key fetched for a short address opens with the recipient's key, as to v4.
#[test]
fn a_note_to_a_resolved_short_address_opens() {
    let bob = Session::new(&[2; 64], 0, 31337, POOL, 0).unwrap();
    let alice = Session::new(&[3; 64], 0, 31337, POOL, 0).unwrap();
    let to = pool_address(&bob.address().payment_link()).unwrap();
    let (p, ct) = alice.deposit_note(Some(to), 1, 42, &[7; 32]).unwrap();
    let cm = deposit_commitment(1, 42, &p, 0);
    let got = enc::try_decrypt(&bob.scan, &cm, &p00r_pool_stark::scenario::rho_of_leaf(0), &ct).expect("opens");
    assert_eq!(got.value, 42);
}

// ------------------------------------------------------------------ golden vectors

const VECTORS: &str = include_str!("../vectors/pool-keys-v5.json");

fn vectors_json() -> String {
    let mut out = vec![];
    for (label, s) in [("seed-0x01", 1u8), ("seed-0x09", 9)] {
        for account in [0u32, 1] {
            let a = addr(s, account);
            let sh = a.short();
            out.push(format!(
                "    {{\"label\":\"{label}\",\"account\":{account},\"pk\":\"{}\",\"kpk\":\"{}\",\"ek\":\"{}\",\"ekHash\":\"{}\",\"addrHash\":\"{}\",\"v5\":\"{}\",\"v4\":\"{}\",\"link\":\"{}\"}}",
                hex(&pack(&a.pk)),
                hex(&a.kpk),
                hex(&a.ek),
                hex(&sh.ek_hash),
                hex(&sh.addr_hash()),
                sh.encode(),
                a.encode(),
                a.payment_link(),
            ));
        }
    }
    format!(
        "{{\n  \"format\":\"p00rtal-pool-keys-v5/1\",\n  \"stage\":\"local testing\",\n  \"note\":\"TEST VECTORS ONLY (keys of public test seeds; never fund them). The short p00l address (version 5) of pool-keys-v4.json's keys (same seeds, same derivation). ekHash = keccak256('p00rPool_EKhash5' || ek); v5 = bech32m without its length limit, HRP 'p00rpool', over 0x05 || pk || kpk || ekHash (97 bytes); addrHash = keccak256 of those 97 bytes (P00lKeyRegistry's index); v4 = the full address (0x04 || pk || kpk || ek); link = v5 '.' base64url(ek) without padding.\",\n  \"keys\":[\n{}\n  ]\n}}\n",
        out.join(",\n")
    )
}

/// The checked-in golden file equals what this code computes (regenerate with
/// `P00R_WRITE_VECTORS=1 cargo test --offline golden_v5`), and each entry's three forms agree.
#[test]
fn golden_v5_vectors() {
    let now = vectors_json();
    if std::env::var_os("P00R_WRITE_VECTORS").is_some() {
        std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/pool-keys-v5.json"), &now).unwrap();
        return;
    }
    assert_eq!(now, VECTORS, "regenerate with P00R_WRITE_VECTORS=1 cargo test --offline golden_v5");
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    let v4: Value = serde_json::from_str(include_str!("../vectors/pool-keys-v4.json")).unwrap();
    for (k, k4) in v["keys"].as_array().unwrap().iter().zip(v4["keys"].as_array().unwrap()) {
        assert_eq!(k["v4"], k4["address"], "the same keys as v4's golden file");
        let full = PoolAddress::decode(k["v4"].as_str().unwrap()).unwrap();
        let sh = ShortAddress::decode(k["v5"].as_str().unwrap()).unwrap();
        assert_eq!(full.short(), sh);
        assert_eq!(pool_address(k["link"].as_str().unwrap()).unwrap(), full);
        assert_eq!(hex(&sh.addr_hash()), k["addrHash"].as_str().unwrap());
    }
}
