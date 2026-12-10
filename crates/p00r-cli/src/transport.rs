//! How a request reaches the site: the SDK's transport (`p00r_sdk::net::transport`, feature
//! `net`), re-exported so the commands' paths stay. Moved into the SDK 2026-12-09: an
//! integrator's program (tools/sdk-demo) and `p00r` send through the same code.

pub use p00r_sdk::net::transport::*;
