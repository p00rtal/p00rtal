//! The visitor's 24 words and what the tab derives from them, by the same Rust the tab's WASM
//! modules run:
//!
//! | What | The tab | Here |
//! |---|---|---|
//! | the words | `sdk.seedWords` / `sdk.checkSeedWords` | `p00r_sdk_wasm::seed::{words_from_entropy, check}` |
//! | the EVM key, `m/44'/60'/0'/0/0` | `sdk.TabKey.fromSeedWords` | `p00r_sdk_wasm::seed::evm_signer` |
//! | the 64-byte seed | `sdk.seedBytes` | `p00r_sdk_wasm::seed::seed` |
//! | the shielded address and viewing keys (ZIP 32 account 0, coin type 1) | `zweb.ZWallet(seed)` in zc-worker.js | `p00r_zweb::spending_key` + `p00r_zweb::scan::unified_*` |
//! | the p00l address, full (v4), short (v5) and payment link | `pool.PoolSession(seed, 0, …)` in pool-worker.js | `p00r_pool_wasm::keys::SpendingKey::from_seed(seed, 0)` |
//!
//! `tests/derive.rs` checks every line against the deployed WASM modules' output for fixed public
//! test words (`tests/vectors/derive.json`, made by `tests/wasm-derive.mjs`).

use crate::secret::Secret;
use p00r_sdk::key::{DigestSigner, Signer};
use p00r_sdk_wasm::seed;

/// Everything public the words derive: what `words new` and `words restore` print.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Derived {
    /// The EVM address (EIP-55 checksummed), the tab's "key from your words".
    pub evm: String,
    /// The shielded Zcash address on our test chain (`utest1…`, one Ironwood receiver).
    pub zec: String,
    /// The unified full viewing key (`uviewtest1…`): the step the tab shows by default.
    pub ufvk: String,
    /// The unified incoming viewing key (`uivktest1…`).
    pub uivk: String,
    /// The full p00l address (version 4, `p00rpool1…`).
    pub p00l: String,
    /// The short p00l address (version 5, 171 characters).
    pub p00l_short: String,
    /// The payment link token: `<short>.<base64url of the ML-KEM-768 key>`.
    pub p00l_link: String,
}

impl Derived {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "evm": self.evm, "zec": self.zec, "ufvk": self.ufvk, "uivk": self.uivk,
            "p00l": self.p00l, "p00lShort": self.p00l_short, "p00lLink": self.p00l_link,
        })
    }
}

/// What the tab does to restored words before checking them: trim, lowercase, single spaces
/// (app.js `restoreWords`).
pub fn normalize(typed: &str) -> Secret {
    Secret::new(typed.trim().to_lowercase().split_whitespace().collect::<Vec<_>>().join(" "))
}

/// The words checked (wordlist, checksum, 24 of them) in their normal form.
pub fn check(words: &Secret) -> Result<Secret, String> {
    seed::check(words.expose()).map(Secret::new)
}

/// New words from 32 bytes of the OS's entropy (the tab: `crypto.getRandomValues`).
pub fn generate() -> Result<Secret, String> {
    let mut entropy = [0u8; 32];
    getrandom::getrandom(&mut entropy).map_err(|_| "no random numbers from the OS".to_string())?;
    let w = seed::words_from_entropy(&entropy);
    entropy.fill(0);
    w.map(Secret::new)
}

/// The tab's EVM key from the words (held in memory; never exported).
pub fn evm_signer(words: &Secret) -> Result<Signer, String> {
    seed::evm_signer(words.expose())
}

/// Everything public the words derive. The seed is wiped before this returns.
pub fn derive(words: &Secret) -> Result<Derived, String> {
    let evm = evm_signer(words)?.address().to_string();
    let mut s = seed::seed(words.expose())?;
    let r = derive_from_seed(&s);
    s.fill(0);
    let (zec, ufvk, uivk, p00l, p00l_short, p00l_link) = r?;
    Ok(Derived { evm, zec, ufvk, uivk, p00l, p00l_short, p00l_link })
}

type Six = (String, String, String, String, String, String);

fn derive_from_seed(s: &[u8; 64]) -> Result<Six, String> {
    // zc-worker.js: `new ZWallet(seed)`: ZIP 32 account 0, coin type 1.
    let zsk = p00r_zweb::spending_key(s, 0).map_err(|e| format!("zcash key: {e}"))?;
    let fvk = (&zsk).into();
    let zec = p00r_zweb::scan::unified_address(&fvk);
    let ufvk = p00r_zweb::scan::unified_fvk(&fvk);
    let uivk = p00r_zweb::scan::unified_ivk(&fvk);
    // pool-worker.js: `new PoolSession(seed, 0, chainId, pool, birthday)`: the address depends on
    // the seed and the account only.
    let psk = p00r_pool_wasm::keys::SpendingKey::from_seed(s, 0).map_err(|e| format!("p00l key: {e:?}"))?;
    let a = psk.scan_key().address();
    Ok((zec, ufvk, uivk, a.encode(), a.short().encode(), a.payment_link()))
}

/// The 64-byte seed, for later slices (the Zcash wallet and the p00l wallet); the caller wipes it.
pub fn seed_bytes(words: &Secret) -> Result<[u8; 64], String> {
    seed::seed(words.expose())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_as_the_tab() {
        let w = normalize("  Abandon\tabandon \n ART ");
        assert_eq!(w.expose(), "abandon abandon art");
    }

    #[test]
    fn generate_gives_24_checked_words() {
        let w = generate().unwrap();
        assert_eq!(w.expose().split(' ').count(), 24);
        assert_eq!(check(&w).unwrap().expose(), w.expose());
    }
}
