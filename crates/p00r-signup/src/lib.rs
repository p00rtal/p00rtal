//! p00rtal anonymous pre-beta sign-up. Design, flows and wire format: `infra/signup/README.md`.
//!
//! - [`format`]: the one signed application payload (memo, onion form, CLI POST) and the reply.
//! - [`seal`]: contact, reply address and invite code sealed to the intake seal key.
//! - [`h2`], [`lwd`]: a minimal gRPC client for public lightwalletd servers (optionally over Tor).
//! - [`chain`]: testnet parameters, trial decryption, the memo-carrying transaction.
//! - [`queue`]: pending applications, deduplicated by worker key, with retention.
//! - [`scan`]: the IVK-only intake scanner.
//! - [`http`]: the onion-service form backend.
//! - [`admin`]: review, approve (faucet invite store) and reject.

pub mod chain;
pub mod format;
pub mod h2;
pub mod lwd;
pub mod seal;
pub mod admin;
pub mod config;
pub mod http;
pub mod queue;
pub mod scan;
