//! p00rtal SDK core. **Stage: local testing. Unaudited. Nothing here holds value.**
//!
//! The part of a client that is pure and deterministic, for the proof-of-concept demo's CLI, web
//! and Android clients (`an internal record`):
//!
//! - [`eip712`]: the digests of the escrow's signed entry points (`openWithSig`,
//!   `reserveWithSig`, `withdrawZzecWithSig`, `claimWithSig`, `front`, `releaseUnserved`), the
//!   order id, the token's EIP-2612 permit and the `TesterRegistry` registration, each bound to a
//!   chain id and a contract address.
//! - [`key`]: an in-memory secp256k1 key, 65-byte low-s signatures, recovery.
//! - [`order`]: the order and intent types and the rules the contract checks on them.
//! - [`envelope`]: a signed intent as it travels to an executor, with strict JSON.
//! - [`nonce`]: the escrow's nonce bitmap (picking a free nonce, cancelling nonces).
//! - [`registry`]: the hidden claim commitment.
//! - [`referral`]: referral codes from a link fragment.
//!
//! Set B, what a client needs for a round trip with nothing but this crate on the EVM side:
//!
//! - [`calldata`]: every call a visitor sends or hands to an executor, and the reads.
//! - [`state`]: the escrow's order and fill state and its events, decoded.
//! - [`fee`]: the fee rung and the `maxFee` to sign.
//! - [`lanet`]: Lane T receivers (an order's 256 one-time transparent receivers and their tree).
//! - [`typed_data`]: `eth_signTypedData_v4` JSON for wallets that hold their own key.
//! - [`registry::ticket_line`]: the printed backup of a hidden registration.
//! - [`abi`]: the contracts' ABI as the SDK uses it.
//! - [`resolve`]: the p00rnames resolver kit (a name to a p00l, shielded or opt-in public
//!   address, every revealed value checked against the record; payment priority).
//! - [`swapdesk`]: the house swap desk's request bodies and its quote, typed, with its time left
//!   by the chain's clock (quote first: a client shows the quote, then pays that very quote).
//!
//! With the feature `net` (std), [`net`] adds the transport a program needs around the core: a
//! SOCKS5h-only HTTP client, the site's config and its JSON-RPC relay (what `p00r` uses).
//!
//! # What the core never does
//!
//! - **No network.** The caller reads the chain (nonce words, deadlines, the block time) and
//!   passes the results in; it posts what the core returns. A transport layer sits outside this
//!   crate, so the same code runs in a browser tab, on a phone and in the worker, and the core
//!   can never send an address or a code anywhere.
//! - **No storage.** Keys and codes live in memory only and are wiped on drop. The caller owns
//!   storage.
//! - **No clock, no randomness.** `now` and every salt are arguments; signing is RFC 6979.
//! - **No logging**, and no `Debug` or `Display` of a key or a code. Errors carry fixed text,
//!   never the input.
//!
//! # Versions
//!
//! The crate signs for one set of EIP-712 domains ([`eip712::ESCROW_VERSION`] and the others) and
//! one envelope format ([`envelope::ENVELOPE_VERSION`]). A contract release that changes a type
//! string changes its domain version; the tests read the type strings from `contracts/src`, so
//! they fail until this crate follows.

#![cfg_attr(not(feature = "net"), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod abi;
pub mod calldata;
pub mod eip712;
pub mod envelope;
pub mod error;
pub mod fee;
mod json;
pub mod key;
pub mod lanet;
pub mod mc;
pub mod names;
#[cfg(feature = "net")]
pub mod net;
pub mod nonce;
pub mod order;
pub mod referral;
pub mod registry;
pub mod resolve;
pub mod state;
pub mod swapdesk;
pub mod typed_data;

pub use alloy_primitives::{Address, B256, Bytes, U256};
pub use error::{Error, Result};

/// This crate's version.
pub const SDK_VERSION: &str = env!("CARGO_PKG_VERSION");
