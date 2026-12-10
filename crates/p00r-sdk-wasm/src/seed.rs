//! The visitor's one backup (roadmap C5; DECISIONS 2026-11-30, F10): 24 BIP-39 words made in the
//! tab, the 64-byte seed the Zcash side derives from (ZIP 32, as the worker's zseed keys), and the
//! tab's EVM key at BIP-44 `m/44'/60'/0'/0/0`, the first account any standard EVM wallet derives
//! from the same words. Stage: local testing, unaudited.
//!
//! BIP-39 is the `bip0039` crate the worker pins; BIP-32 is the few lines below on the k256 and
//! HMAC-SHA512 the SDK already locks. Intermediate secrets are wiped.

use bip0039::{English, Mnemonic};
use hmac::{Hmac, Mac};
use k256::ecdsa::SigningKey;
use k256::elliptic_curve::PrimeField;
use k256::elliptic_curve::zeroize::Zeroize;
use k256::{FieldBytes, Scalar};
use p00r_sdk::key::Signer;
use sha2::Sha512;

type HmacSha512 = Hmac<Sha512>;

/// The words for 32 bytes of entropy: 24 English words, single-spaced.
pub fn words_from_entropy(entropy: &[u8]) -> Result<String, String> {
    if entropy.len() != 32 {
        return Err("entropy: 32 bytes for 24 words".into());
    }
    let m = <Mnemonic<English>>::from_entropy(entropy.to_vec()).map_err(|e| format!("bip39: {e}"))?;
    Ok(m.phrase().into())
}

/// English BIP-39 words are lowercase ASCII, for which NFKD changes nothing: the phrase is taken
/// as already normalized, so the Unicode tables stay out of the build (about 100 KB gzip).
fn mnemonic(words: &str) -> Result<Mnemonic<English>, String> {
    if !words.bytes().all(|b| b.is_ascii_lowercase() || b == b' ') {
        return Err("these are not valid seed words: lowercase English words, one space apart".into());
    }
    let m = <Mnemonic<English>>::from_normalized_phrase(words).map_err(|e| format!("these are not valid seed words: {e}"))?;
    if m.phrase().split(' ').count() != 24 {
        return Err("the demo's seed has 24 words".into());
    }
    Ok(m)
}

/// The phrase, checked (wordlist and checksum) and normalized; an error says what is wrong.
pub fn check(words: &str) -> Result<String, String> {
    Ok(mnemonic(words)?.phrase().into())
}

/// The BIP-39 seed, empty passphrase: PBKDF2-HMAC-SHA512, 2048 rounds, salt "mnemonic". One
/// 64-byte block, written out here so the crate's own `to_seed` (which normalizes the salt) is
/// not linked.
pub fn seed(words: &str) -> Result<[u8; 64], String> {
    let m = mnemonic(words)?;
    let mac = HmacSha512::new_from_slice(m.phrase().as_bytes()).map_err(|_| "hmac")?;
    let mut u: [u8; 64] = {
        let mut h = mac.clone();
        h.update(b"mnemonic");
        h.update(&1u32.to_be_bytes());
        h.finalize().into_bytes().into()
    };
    let mut out = u;
    for _ in 1..2048 {
        let mut h = mac.clone();
        h.update(&u);
        u = h.finalize().into_bytes().into();
        out.iter_mut().zip(u.iter()).for_each(|(o, x)| *o ^= x);
    }
    u.zeroize();
    Ok(out)
}

const H: u32 = 0x8000_0000;
/// m/44'/60'/0'/0/0
pub const EVM_PATH: [u32; 5] = [44 | H, 60 | H, H, 0, 0];

fn child(k: &mut [u8; 32], c: &mut [u8; 32], index: u32) -> Result<(), String> {
    let mut mac = HmacSha512::new_from_slice(c).map_err(|_| "hmac")?;
    if index & H != 0 {
        mac.update(&[0]);
        mac.update(k);
    } else {
        let sk = SigningKey::from_slice(k).map_err(|_| "bip32: bad parent key")?;
        mac.update(sk.verifying_key().to_encoded_point(true).as_bytes());
    }
    mac.update(&index.to_be_bytes());
    let mut i: [u8; 64] = mac.finalize().into_bytes().into();
    let repr = |b: &[u8]| {
        let mut f = FieldBytes::default();
        f.copy_from_slice(b);
        Option::<Scalar>::from(Scalar::from_repr(f))
    };
    let (il, parent) = (repr(&i[..32]), repr(&k[..]));
    let next = match (il, parent) {
        (Some(il), Some(p)) => il + p,
        _ => {
            i.zeroize();
            return Err("bip32: invalid child (try other words)".into());
        }
    };
    if bool::from(next.is_zero()) {
        i.zeroize();
        return Err("bip32: invalid child (try other words)".into());
    }
    k.copy_from_slice(&next.to_bytes());
    c.copy_from_slice(&i[32..]);
    i.zeroize();
    Ok(())
}

/// The secp256k1 key at `path` under a BIP-32 seed.
pub fn derive(seed: &[u8], path: &[u32]) -> Result<Signer, String> {
    let mut mac = HmacSha512::new_from_slice(b"Bitcoin seed").map_err(|_| "hmac")?;
    mac.update(seed);
    let mut i: [u8; 64] = mac.finalize().into_bytes().into();
    let (mut k, mut c) = ([0u8; 32], [0u8; 32]);
    k.copy_from_slice(&i[..32]);
    c.copy_from_slice(&i[32..]);
    i.zeroize();
    let mut r = Ok(());
    for &ix in path {
        r = child(&mut k, &mut c, ix);
        if r.is_err() {
            break;
        }
    }
    let out = r.and_then(|_| Signer::from_bytes(&k).map_err(|e| format!("sdk: {e}")));
    k.zeroize();
    c.zeroize();
    out
}

/// The extended public key at `path` under a BIP-32 seed: the compressed key (33 bytes) followed
/// by the chain code (32 bytes). p00rnames hands it (at `m/44'/60'/0'/1`) to the resolver, which
/// derives each one-time receiver's recovery address as a non-hardened child with public
/// derivation only; the private keys stay in the words.
pub fn xpub(seed: &[u8], path: &[u32]) -> Result<[u8; 65], String> {
    let mut mac = HmacSha512::new_from_slice(b"Bitcoin seed").map_err(|_| "hmac")?;
    mac.update(seed);
    let mut i: [u8; 64] = mac.finalize().into_bytes().into();
    let (mut k, mut c) = ([0u8; 32], [0u8; 32]);
    k.copy_from_slice(&i[..32]);
    c.copy_from_slice(&i[32..]);
    i.zeroize();
    let mut r = Ok(());
    for &ix in path {
        r = child(&mut k, &mut c, ix);
        if r.is_err() {
            break;
        }
    }
    let out = r.and_then(|_| {
        let sk = SigningKey::from_slice(&k).map_err(|_| "bip32: bad key".to_string())?;
        let mut x = [0u8; 65];
        x[..33].copy_from_slice(sk.verifying_key().to_encoded_point(true).as_bytes());
        x[33..].copy_from_slice(&c);
        Ok(x)
    });
    k.zeroize();
    c.zeroize();
    out
}

/// p00rnames' recovery branch: `m/44'/60'/0'/1` (its child `i` recovers one-time receiver `i`).
pub const RECOVERY_PATH: [u32; 4] = [44 | H, 60 | H, H, 1];

/// The tab's EVM key from the words.
pub fn evm_signer(words: &str) -> Result<Signer, String> {
    let mut s = seed(words)?;
    let r = derive(&s, &EVM_PATH);
    s.zeroize();
    r
}

/// Another EVM key of the same words: `m/44'/60'/0'/0/index` (index 0 is [`evm_signer`]'s).
pub fn evm_signer_at(words: &str, index: u32) -> Result<Signer, String> {
    if index >= H {
        return Err("index: below 2^31 (a non-hardened child)".into());
    }
    let mut path = EVM_PATH;
    path[4] = index;
    let mut s = seed(words)?;
    let r = derive(&s, &path);
    s.zeroize();
    r
}

/// The seed as bytes for the Zcash builder (a JS `Uint8Array`); the caller wipes it after use.
pub fn seed_vec(words: &str) -> Result<Vec<u8>, String> {
    let mut s = seed(words)?;
    let v = s.to_vec();
    s.zeroize();
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p00r_sdk::key::DigestSigner;

    #[test]
    fn anvil_mnemonic_gives_anvil_account_0() {
        // Foundry's public test mnemonic (12 words): BIP-44 account 0 is anvil's dev account 0.
        let m = <Mnemonic<English>>::from_phrase("test test test test test test test test test test test junk").unwrap();
        let s = derive(&m.to_seed(""), &EVM_PATH).unwrap();
        assert_eq!(s.address().to_string(), "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266");
    }

    #[test]
    fn anvil_mnemonic_index_1_is_anvil_account_1() {
        let m = <Mnemonic<English>>::from_phrase("test test test test test test test test test test test junk").unwrap();
        let s = derive(&m.to_seed(""), &[44 | H, 60 | H, H, 0, 1]).unwrap();
        assert_eq!(s.address().to_string(), "0x70997970C51812dc3A010C7d01b50e0d17dc79C8");
        let w = words_from_entropy(&[7u8; 32]).unwrap();
        assert!(evm_signer_at(&w, H).is_err());
        assert_eq!(evm_signer_at(&w, 0).unwrap().address(), evm_signer(&w).unwrap().address());
        assert_ne!(evm_signer_at(&w, 1).unwrap().address(), evm_signer(&w).unwrap().address());
    }

    /// The xpub's child i, derived in public, is the private derivation's child i (the resolver
    /// hands out recovery addresses the words can sign for).
    #[test]
    fn xpub_is_the_paths_public_key() {
        let m = <Mnemonic<English>>::from_phrase("test test test test test test test test test test test junk").unwrap();
        let s = m.to_seed("");
        let x = xpub(&s, &[44 | H, 60 | H, H, 0]).unwrap();
        let k = derive(&s, &[44 | H, 60 | H, H, 0]).unwrap();
        let vk = k256::ecdsa::VerifyingKey::from_sec1_bytes(&x[..33]).unwrap();
        assert_eq!(p00r_sdk::key::address_of(&vk), k.address());
        let r = xpub(&s, &RECOVERY_PATH).unwrap();
        assert_ne!(r, x);
        assert_eq!(xpub(&s, &[]).unwrap().len(), 65);
    }

    #[test]
    fn zero_entropy_is_abandon_art() {
        let w = words_from_entropy(&[0u8; 32]).unwrap();
        assert_eq!(w, format!("{}art", "abandon ".repeat(23)));
        assert_eq!(check(&w).unwrap(), w);
        assert!(check(&format!("{}abandon", "abandon ".repeat(23))).is_err(), "checksum");
        assert!(check("test test test test test test test test test test test junk").is_err(), "24 words only");
        assert!(check(&w.to_uppercase()).is_err(), "lowercase only (the page lowercases)");
        // BIP-39's vector: the same seed as the crate's own to_seed("").
        assert_eq!(seed(&w).unwrap(), <Mnemonic<English>>::from_phrase(w.as_str()).unwrap().to_seed(""));
    }
}
