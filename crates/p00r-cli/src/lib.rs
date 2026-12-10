//! p00r, the visitor's command line for p00rtal, a bridge to shielded ZEC. **Stage: private
//! testnet** (the Base test network, chain 84532, and the project's own Zcash test chain, served
//! behind a Tor onion). Unaudited. Test coins have no value.
//!
//! It does what the web app does for a visitor, from the SDK alone: the same Rust the tab's WASM
//! modules are built from, linked natively. Slice 1: the words and what they derive ([`words`]),
//! the code-gated faucet ([`faucet`]), balances ([`site`]). Slice 2: the p00l wallet on the
//! split p00l ([`pool`]: balance, deposit, send, withdraw, the STARK proof made here) and the
//! house's swap desk ([`desk`]), with a saved read point of the p00l's logs ([`cache`]). Slice 3:
//! the Zcash light wallet ([`zec`]) and the bridge to shielded ZEC ([`escrow`], [`bridge`]: out,
//! back with the Lane P proof made here, cancel, withdraw). Every request goes through
//! [`transport::Transport`] (SOCKS5h
//! only). The later slices are in an internal record.

pub mod bridge;
pub mod cache;
pub mod code;
pub mod desk;
pub mod escrow;
pub mod evmtx;
pub mod faucet;
pub mod keyreg;
pub mod mc;
pub mod name;
pub mod pool;
pub mod secret;
pub mod site;
pub mod transport;
pub mod words;
pub mod zec;
