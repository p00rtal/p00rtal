//! Wire protocol v1: endpoints, the exact strings that get signed, and limits shared by client
//! and server.
//!
//! Every request carrying a key, an address or a ticket is a JSON `POST` body; the server
//! refuses any URL with a query string, so none of them can end up in a proxy's access log.
//!
//! | Endpoint | Body | Reply |
//! |---|---|---|
//! | `GET /v1/info` | — | `{faucet_id, kinds, pow, seal_pub}` |
//! | `POST /v1/redeem` | `{code, role, key, ts, sig}` | `{role}` |
//! | `POST /v1/challenge` | `{kind, key, ts, rid, sig}` | `{id, seed, pow, expires_in}` |
//! | `POST /v1/claim` | `{id, nonce, to_sealed, sig}` | `202 {ticket}` |
//! | `POST /v1/status` | `{ticket}` | `{state, txids?, reason?}` |
//!
//! Signatures are EIP-191 `personal_sign` over [`challenge_message`] / [`claim_message`].
//! `to_sealed` is the payout address sealed to `seal_pub` (hex, [`crate::seal`]; PQ-G14a, W9):
//! the claim message signs the address in clear, and the faucet checks it after opening the box.
//! A plain `to` is refused (`unsealed`).

/// A claim's sealed address is a 2,169-byte box (4,338 hex characters) for any address up to
/// 1,020 bytes, so bodies may be up to 8 KiB.
pub const MAX_BODY: usize = 8192;
/// A claim may also carry the p00l gift's notes, sealed (`p00l_sealed`, `server::p00l`): about
/// 2.5 KB of JSON a note (its 1,185-byte ciphertext in hex), so a claim body may be up to 96 KiB
/// (12 notes, the most a gift has, seal to about 33 KB, 66 KB in hex).
pub const MAX_CLAIM_BODY: usize = 96 * 1024;
/// Allowed clock skew for a challenge request's `ts`, seconds.
pub const TS_SKEW: u64 = 120;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    /// Private-chain ZEC to a shielded unified address.
    Zec,
    /// Private-chain ETH plus test tokens (tzZEC, mocks) to a 0x address.
    Evm,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Zec => "zec",
            Kind::Evm => "evm",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "zec" => Some(Kind::Zec),
            "evm" => Some(Kind::Evm),
            _ => None,
        }
    }
}

/// What the worker signs to ask for a challenge. `key` is the lowercase `0x…` address; `rid` is
/// 16 random bytes in hex, so two honest requests never sign the same message (an identical
/// signed request is a replay and is refused).
pub fn challenge_message(faucet_id: &str, kind: Kind, key: &str, ts: u64, rid: &str) -> String {
    format!("p00r-faucet/v1 challenge\nfaucet: {faucet_id}\nkind: {}\nkey: {key}\nts: {ts}\nrid: {rid}", kind.as_str())
}

pub fn random_rid() -> String {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).expect("os rng");
    crate::hex::encode(&b)
}

/// What the worker signs to redeem an invite code for its key (proves it holds the key).
pub fn redeem_message(faucet_id: &str, role: &str, key: &str, ts: u64) -> String {
    format!("p00r-faucet/v1 redeem\nfaucet: {faucet_id}\nrole: {role}\nkey: {key}\nts: {ts}")
}

/// What the worker signs to claim: binds the payout address to this one challenge, so nobody
/// on the path can redirect the payout.
pub fn claim_message(faucet_id: &str, challenge_id: &str, seed: &str, nonce: u64, kind: Kind, to: &str) -> String {
    format!("p00r-faucet/v1 claim\nfaucet: {faucet_id}\nchallenge: {challenge_id}\nseed: {seed}\nnonce: {nonce}\nkind: {}\nto: {to}", kind.as_str())
}

/// Server error codes are short `[a-z_]` words; the client shows nothing else from the server
/// (no raw strings that could carry terminal escapes).
pub fn clean_code(s: &str) -> String {
    let ok = !s.is_empty() && s.len() <= 40 && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
    if ok { s.to_string() } else { "unknown".into() }
}

pub fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}
