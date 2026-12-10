//! p00rtal pre-beta faucet: invite-gated, Argon2id proof-of-work, capped payouts on our private
//! chains. Design and API: `infra/faucet/README.md`.
//!
//! - **Client** (always built, what the worker links with `default-features = false`):
//!   [`client::claim`] runs challenge → bounded proof of work → signed claim → status polling.
//! - **Server** (feature `server`): the HTTP service, invite list, caps ledger and payout
//!   backends ([`server::payout::Payout`]): EVM (ETH + ERC-20 test tokens from a hot key) and,
//!   with feature `zec`, shielded ZEC (transparent float → Ironwood output to the worker's UA).
//!
//! The wire protocol (messages that are signed, PoW input) lives in [`proto`] and [`pow`] so
//! client and server cannot drift apart.

// The blocking HTTP client (ureq): native only. On wasm32 the page does the transport
// (crates/p00r-sdk-wasm, `faucet`).
#[cfg(not(target_arch = "wasm32"))]
pub mod client;
pub mod heights;
pub mod hex;
pub mod pow;
pub mod proto;
pub mod relaycodes;
pub mod runend;
pub mod seal;
pub mod sig;

#[cfg(feature = "server")]
pub mod server;
