//! p00rnames against `tests/vectors/names-v1.json`, made by `gen_vectors_names.py` with no Rust
//! (the registry's type strings read from its Solidity source, the watcher client's keccak,
//! RFC 6979 on its own curve code). Stage: local testing.
//!
//! The same file is read by the WASM binding's tests (native and in Node), the CLI's claim body
//! test and the web app's names test, so the four sign the same bytes.

use p00r_sdk::key::{DigestSigner, Signer};
use p00r_sdk::names::{self, Names};
use p00r_sdk::{Address, B256};
use serde_json::Value;

fn v() -> Value {
    serde_json::from_str(include_str!("vectors/names-v1.json")).unwrap()
}

fn b(v: &Value) -> B256 {
    v.as_str().unwrap().parse().unwrap()
}

fn ad(v: &Value) -> Address {
    v.as_str().unwrap().parse().unwrap()
}

fn n32(v: &Value) -> u32 {
    v.as_str().unwrap().parse().unwrap()
}

fn n64(v: &Value) -> u64 {
    v.as_str().unwrap().parse().unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    let h = v.as_str().unwrap().trim_start_matches("0x");
    (0..h.len() / 2).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn secret(v: &Value) -> [u8; 32] {
    bytes(v).try_into().unwrap()
}

#[test]
fn labels_and_ext_hashes_are_the_registrys() {
    let f = v();
    for (label, want) in f["labels"]["ok"].as_object().unwrap() {
        assert_eq!(names::labelhash(label).unwrap(), b(want), "{label}");
    }
    for label in f["labels"]["refused"].as_array().unwrap() {
        assert!(names::labelhash(label.as_str().unwrap()).is_err(), "{label}");
    }
    for e in f["extHashes"].as_array().unwrap() {
        assert_eq!(names::ext_hash(&bytes(&e["zcashShielded"]), &bytes(&e["resolverRef"])), b(&e["extHash"]));
    }
}

#[test]
fn every_names_digest_typed_data_and_signature_is_the_vectors() {
    let f = v();
    let reg = Names::new(f["chainId"].as_u64().unwrap(), ad(&f["registry"]));
    assert_eq!(reg.domain_separator(), b(&f["domainSeparator"]));
    let owner = Signer::from_bytes(&secret(&f["ownerSecret"])).unwrap();
    let ens = Signer::from_bytes(&secret(&f["ensSecret"])).unwrap();
    assert_eq!(owner.address(), ad(&f["owner"]));
    assert_eq!(ens.address(), ad(&f["ensHolder"]));
    let items = f["items"].as_array().unwrap();
    assert_eq!(items.len(), 8);
    for it in items {
        let case = it["case"].as_str().unwrap();
        let m = &it["request"]["message"];
        let lh = names::labelhash(m["label"].as_str().unwrap()).unwrap();
        let ext = || names::ext_hash(&bytes(&m["zcashShielded"]), &bytes(&m["resolverRef"]));
        let (d, doc) = match it["primaryType"].as_str().unwrap() {
            "Claim" => {
                let a = (lh, ad(&m["owner"]), b(&m["p00lAddrHash"]), ext(), ad(&m["evmOptIn"]), n32(&m["nonce"]), n64(&m["deadline"]));
                (reg.claim_digest(a.0, a.1, a.2, a.3, a.4, a.5, a.6), reg.claim_typed_data(a.0, a.1, a.2, a.3, a.4, a.5, a.6))
            }
            "Update" => {
                let a = (lh, b(&m["p00lAddrHash"]), ext(), ad(&m["evmOptIn"]), n32(&m["generation"]), n32(&m["nonce"]), n64(&m["deadline"]));
                (reg.update_digest(a.0, a.1, a.2, a.3, a.4, a.5, a.6), reg.update_typed_data(a.0, a.1, a.2, a.3, a.4, a.5, a.6))
            }
            "Renew" => (reg.renew_digest(lh, n32(&m["generation"]), n32(&m["nonce"]), n64(&m["deadline"])), reg.renew_typed_data(lh, n32(&m["generation"]), n32(&m["nonce"]), n64(&m["deadline"]))),
            "Transfer" => {
                let a = (lh, ad(&m["newOwner"]), n32(&m["generation"]), n32(&m["nonce"]), n64(&m["deadline"]));
                (reg.transfer_digest(a.0, a.1, a.2, a.3, a.4), reg.transfer_typed_data(a.0, a.1, a.2, a.3, a.4))
            }
            "Release" => (reg.release_digest(lh, n32(&m["generation"]), n32(&m["nonce"]), n64(&m["deadline"])), reg.release_typed_data(lh, n32(&m["generation"]), n32(&m["nonce"]), n64(&m["deadline"]))),
            "Sunrise" => (reg.sunrise_digest(lh, ad(&m["owner"]), n32(&m["nonce"]), n64(&m["deadline"])), reg.sunrise_typed_data(lh, ad(&m["owner"]), n32(&m["nonce"]), n64(&m["deadline"]))),
            p => panic!("{p}"),
        };
        assert_eq!(d, b(&it["digest"]), "{case}: digest");
        assert_eq!(serde_json::from_str::<Value>(&doc).unwrap(), it["typedData"], "{case}: typed data");
        let key = if ad(&it["signer"]) == ens.address() { &ens } else { &owner };
        assert_eq!(key.sign_digest(d).unwrap().to_hex(), it["sig"].as_str().unwrap(), "{case}: RFC 6979 signature");
    }
}

/// `vectors/names-labels-v1.json`: a name as typed reads to the same label here as in the CLI, the
/// web app (web/app/test-names.mjs) and the gate (crates/p00r-worker/src/names.rs): case,
/// endings, trimmed spaces, look-alikes kept apart, non-ASCII refused, the filter's length and
/// `--` rules; `ending` is what makes it payable by name (`is_p00r_name`).
#[test]
fn names_as_typed_read_as_in_every_reader() {
    use p00r_sdk::resolve::{ResolveError, is_p00r_name, parse_name};
    let f: Value = serde_json::from_str(include_str!("vectors/names-labels-v1.json")).unwrap();
    let endings: Vec<String> = f["endings"].as_array().unwrap().iter().map(|e| e.as_str().unwrap().to_string()).collect();
    for c in f["cases"].as_array().unwrap() {
        let input = c["in"].as_str().unwrap();
        let got = parse_name(input, &endings);
        match c["refused"].as_str() {
            Some(kind) => {
                let k = match got {
                    Err(ResolveError::BadName) => "bad",
                    Err(ResolveError::UnknownEnding) => "unknown_ending",
                    Err(ResolveError::NeedsNormalizer) => "needs_normalizer",
                    ref other => panic!("{input:?}: {other:?}"),
                };
                assert_eq!(k, kind, "{input:?}");
            }
            None => {
                let q = got.unwrap_or_else(|e| panic!("{input:?}: {e:?}"));
                assert_eq!(q.label, c["label"].as_str().unwrap(), "{input:?}");
                assert_eq!(q.ending.as_deref(), c["ending"].as_str(), "{input:?}");
                assert_eq!(q.labelhash, names::labelhash(&q.label).unwrap());
                assert_eq!(is_p00r_name(input, &endings), c["ending"].is_string(), "{input:?}");
            }
        }
    }
}

/// `vectors/names-skeleton-v1.json`: a label's look-alike skeleton and the payer's digit warning
/// read the same here as in the CLI, the gate and the web app (web/app/test-names.mjs).
#[test]
fn skeletons_are_the_vectors() {
    let f: Value = serde_json::from_str(include_str!("vectors/names-skeleton-v1.json")).unwrap();
    assert_eq!(f["chars"].as_object().unwrap().len(), names::SKELETON_CHARS.len(), "the same map");
    for (from, to) in names::SKELETON_CHARS {
        assert_eq!(f["chars"][from.to_string()].as_str(), Some(to.to_string().as_str()), "{from}");
    }
    for c in f["cases"].as_array().unwrap() {
        let input = c["in"].as_str().unwrap();
        assert_eq!(names::skeleton(input), c["skeleton"].as_str().unwrap(), "{input:?}");
        assert_eq!(names::digits_next_to_letters(input), c["digits"].as_bool().unwrap(), "{input:?}");
    }
}
