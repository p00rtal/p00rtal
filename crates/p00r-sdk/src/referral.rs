//! Referral codes, read from a link's fragment.
//!
//! A referral link carries its code after the `#` (DECISIONS 2026-11-30), as `#r=<code>`. A
//! browser never sends the fragment to the server, so the site that serves the page does not
//! see the code; the client reads it locally and hands it to this module.
//!
//! Two kinds of code:
//!
//! | Kind | Form | Length |
//! |---|---|---|
//! | random | `p00r-` and 32 lowercase hex characters (16 random bytes: the faucet's code format) | 37 |
//! | custom | lowercase letters, digits and single inner hyphens; starts and ends with a letter or digit; never starts with `p00r-` | 4 to 24 |
//!
//! A code is a bearer secret. [`ReferralCode`] has no `Display`, its `Debug` prints the kind
//! only, it is wiped on drop, two codes are compared in constant time, and no error quotes the
//! input. The text leaves only through [`ReferralCode::expose`], which the caller uses to send
//! the code over its own transport. A service stores [`ReferralCode::hash`], never the code.
//!
//! The form `#r=` and the custom alphabet are this crate's proposal (the link's form is still
//! open in DECISIONS); the faucet issues random codes only today.

use crate::error::{Error, Result, malformed};
use core::fmt;
use k256::elliptic_curve::subtle::ConstantTimeEq;
use k256::elliptic_curve::zeroize::Zeroizing;
use sha2::{Digest, Sha256};

/// The longest link read.
pub const MAX_LINK: usize = 2048;
/// The longest fragment read.
pub const MAX_FRAGMENT: usize = 256;
/// The fragment key that carries the code.
pub const FRAGMENT_KEY: &str = "r";
/// Random codes start with this; custom codes may not.
pub const RANDOM_PREFIX: &str = "p00r-";
/// Hex characters of a random code after the prefix.
pub const RANDOM_HEX: usize = 32;
pub const CUSTOM_MIN: usize = 4;
pub const CUSTOM_MAX: usize = 24;
/// The longest code (a random one).
pub const MAX_CODE: usize = RANDOM_PREFIX.len() + RANDOM_HEX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeKind {
    Random,
    Custom,
}

pub struct ReferralCode {
    bytes: Zeroizing<[u8; MAX_CODE]>,
    len: u8,
    kind: CodeKind,
}

impl ReferralCode {
    /// Reads one code. Nothing is trimmed or folded: a space, an uppercase letter or a percent
    /// escape is an error.
    pub fn parse(code: &str) -> Result<Self> {
        let b = code.as_bytes();
        if b.len() > MAX_CODE {
            return Err(Error::TooLong { field: "referral code", max: MAX_CODE });
        }
        let kind = match code.strip_prefix(RANDOM_PREFIX) {
            Some(hex) => {
                if hex.len() != RANDOM_HEX || !hex.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
                    return malformed("referral code", "a random code is p00r- and 32 lowercase hex characters");
                }
                CodeKind::Random
            }
            None => {
                let alnum = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
                if b.len() < CUSTOM_MIN || b.len() > CUSTOM_MAX {
                    return malformed("referral code", "a custom code has 4 to 24 characters");
                }
                if !b.iter().all(|c| alnum(*c) || *c == b'-') || !alnum(b[0]) || !alnum(b[b.len() - 1]) || b.windows(2).any(|w| w == b"--") {
                    return malformed("referral code", "lowercase letters, digits and single inner hyphens only");
                }
                CodeKind::Custom
            }
        };
        let mut bytes = Zeroizing::new([0u8; MAX_CODE]);
        bytes[..b.len()].copy_from_slice(b);
        Ok(Self { bytes, len: b.len() as u8, kind })
    }

    /// The code in a fragment: `r=<code>`, alone or among `&`-separated parts, with or without
    /// the leading `#`. `Ok(None)`: no code. A second `r=` is an error.
    pub fn from_fragment(fragment: &str) -> Result<Option<Self>> {
        let f = fragment.strip_prefix('#').unwrap_or(fragment);
        if f.len() > MAX_FRAGMENT {
            return Err(Error::TooLong { field: "link fragment", max: MAX_FRAGMENT });
        }
        let mut found = None;
        for part in f.split('&') {
            if let Some((key, value)) = part.split_once('=')
                && key == FRAGMENT_KEY
            {
                if found.is_some() {
                    return malformed("link fragment", "more than one code");
                }
                found = Some(Self::parse(value)?);
            }
        }
        Ok(found)
    }

    /// The code in a link: what follows its first `#`. `Ok(None)`: no fragment or no code.
    pub fn from_link(link: &str) -> Result<Option<Self>> {
        if link.len() > MAX_LINK {
            return Err(Error::TooLong { field: "link", max: MAX_LINK });
        }
        match link.split_once('#') {
            Some((_, fragment)) => Self::from_fragment(fragment),
            None => Ok(None),
        }
    }

    pub fn kind(&self) -> CodeKind {
        self.kind
    }

    /// The code's text, to send it over the caller's transport. Don't log it.
    pub fn expose(&self) -> &str {
        // Only ASCII is ever stored (`parse`), so this cannot fail.
        core::str::from_utf8(&self.bytes[..self.len as usize]).unwrap_or("")
    }

    /// What a service stores in place of the code: SHA-256 of `"p00r-faucet/v1 code"` and the
    /// code (the faucet's `code_hash`, `crates/p00r-faucet/src/server/invite.rs`).
    pub fn hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"p00r-faucet/v1 code");
        h.update(&self.bytes[..self.len as usize]);
        h.finalize().into()
    }
}

/// Constant time: the comparison takes the same steps whatever the two codes are.
impl PartialEq for ReferralCode {
    fn eq(&self, other: &Self) -> bool {
        (self.bytes[..].ct_eq(&other.bytes[..]) & self.len.ct_eq(&other.len)).into()
    }
}

impl Eq for ReferralCode {}

impl fmt::Debug for ReferralCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            CodeKind::Random => f.write_str("ReferralCode(random, ..)"),
            CodeKind::Custom => f.write_str("ReferralCode(custom, ..)"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::string::String;

    const RANDOM: &str = "p00r-000102030405060708090a0b0c0d0e0f";

    #[test]
    fn random_and_custom_codes_parse() {
        let r = ReferralCode::parse(RANDOM).unwrap();
        assert_eq!((r.kind(), r.expose()), (CodeKind::Random, RANDOM));
        for ok in ["abcd", "zec-2026", "a1b2", "x-y-z-1", "abcdefghijklmnopqrstuvwx"] {
            let c = ReferralCode::parse(ok).unwrap();
            assert_eq!((c.kind(), c.expose()), (CodeKind::Custom, ok));
        }
    }

    #[test]
    fn the_alphabet_and_the_lengths_are_enforced() {
        for bad in [
            "",
            "abc",                                    // too short
            "abcdefghijklmnopqrstuvwxy",              // 25 characters
            "ABCD",                                   // uppercase
            "abcD",
            "ab cd",                                  // a space
            " abcd",
            "abcd\n",
            "-abcd",                                  // hyphen at an end
            "abcd-",
            "ab--cd",                                 // double hyphen
            "ab_cd",
            "ab.cd",
            "ab%2dcd",                                // a percent escape
            "abcdé",                                  // not ASCII
            "p00r-",                                  // the reserved prefix, alone
            "p00r-abcd",                              // reserved prefix, not 32 hex
            "p00r-000102030405060708090a0b0c0d0e0",   // 31 hex
            "p00r-000102030405060708090a0b0c0d0e0g",  // not hex
            "p00r-000102030405060708090A0B0C0D0E0F",  // uppercase hex
            "p00r-000102030405060708090a0b0c0d0e0f0", // 33 hex: over the limit
            "P00R-000102030405060708090a0b0c0d0e0f",
        ] {
            assert!(ReferralCode::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn links_and_fragments() {
        let get = |link: &str| ReferralCode::from_link(link).unwrap().map(|c| String::from(c.expose()));
        assert_eq!(get("https://demo.example/#r=zec-2026").as_deref(), Some("zec-2026"));
        assert_eq!(get(&format!("http://exampleonionaddress.onion/start#r={RANDOM}")).as_deref(), Some(RANDOM));
        assert_eq!(get("https://demo.example/#lang=es&r=abcd&x").as_deref(), Some("abcd"));
        assert_eq!(get("https://demo.example/"), None, "no fragment");
        assert_eq!(get("https://demo.example/#"), None);
        assert_eq!(get("https://demo.example/#lang=es"), None);
        assert_eq!(get("https://demo.example/?r=abcd"), None, "a query is sent to the server: never read");
        assert_eq!(get("https://demo.example/#abcd"), None, "a bare fragment is not a code");
        assert_eq!(get("https://demo.example/#R=abcd"), None, "the key is lowercase");
        assert!(ReferralCode::from_link("https://demo.example/#r=abcd&r=efgh").is_err(), "two codes");
        assert!(ReferralCode::from_link("https://demo.example/#r=AB").is_err());
        assert!(ReferralCode::from_link("https://demo.example/#r=").is_err());
        assert!(ReferralCode::from_link("https://demo.example/#r=abcd#x").is_err(), "a second # is part of the value");
        assert_eq!(ReferralCode::from_fragment("#r=abcd").unwrap().unwrap().expose(), "abcd");
        assert_eq!(ReferralCode::from_fragment("r=abcd").unwrap().unwrap().expose(), "abcd");
        // limits
        let long = format!("https://demo.example/#r=abcd&{}", "x".repeat(MAX_FRAGMENT));
        assert_eq!(ReferralCode::from_link(&long).unwrap_err(), Error::TooLong { field: "link fragment", max: MAX_FRAGMENT });
        let longer = format!("https://demo.example/{}#r=abcd", "x".repeat(MAX_LINK));
        assert_eq!(ReferralCode::from_link(&longer).unwrap_err(), Error::TooLong { field: "link", max: MAX_LINK });
    }

    #[test]
    fn a_code_never_shows_in_debug_or_errors() {
        let c = ReferralCode::parse(RANDOM).unwrap();
        assert_eq!(format!("{c:?}"), "ReferralCode(random, ..)");
        assert_eq!(format!("{:?}", ReferralCode::parse("zec-2026").unwrap()), "ReferralCode(custom, ..)");
        let secret = "p00r-000102030405060708090a0b0c0d0eXX";
        let e = ReferralCode::parse(secret).unwrap_err();
        assert!(!format!("{e} {e:?}").contains("0001"), "{e:?}");
        let e = ReferralCode::from_link("https://demo.example/#r=SECRETCODE").unwrap_err();
        assert!(!format!("{e} {e:?}").contains("SECRET"));
    }

    #[test]
    fn equality_and_hash() {
        let a = ReferralCode::parse("abcd").unwrap();
        assert!(a == ReferralCode::parse("abcd").unwrap());
        assert!(a != ReferralCode::parse("abce").unwrap());
        assert!(a != ReferralCode::parse("abcd0").unwrap(), "a prefix is not equal");
        assert_eq!(a.hash(), ReferralCode::parse("abcd").unwrap().hash());
        assert_ne!(a.hash(), ReferralCode::parse("abce").unwrap().hash());
    }

    #[test]
    fn the_buffer_is_wiped_on_drop() {
        fn wiped<T: k256::elliptic_curve::zeroize::ZeroizeOnDrop>() {}
        wiped::<Zeroizing<[u8; MAX_CODE]>>();
    }
}
