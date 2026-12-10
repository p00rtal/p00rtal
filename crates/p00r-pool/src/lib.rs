//! p00rtal pre-beta mining pool for the private Zcash chain ("p00rpriv"). Design, protocol and
//! payout curve: `crates/p00r-pool/README.md`.
//!
//! - **Client** (always built; what the worker's `mine` role links with
//!   `default-features = false`): [`proto`] (signed messages, nonce layout, share targets) and
//!   [`client`] (long-poll job, submit share).
//! - **Server** (feature `server`): template poller and jobs, share verification, vardiff,
//!   per-epoch accounting with a capped concave payout, and the shielded payout wallet (the
//!   faucet's Ironwood builder path, spending the pool's Ironwood coinbase notes).

pub mod client;
pub mod proto;

#[cfg(feature = "server")]
pub mod server;

/// Lowercase hex.
pub fn hex(b: &[u8]) -> String {
    p00r_faucet::hex::encode(b)
}
