//! The SDK's transport (feature `net`; needs `std`): how a client reaches a p00rtal site, the
//! site's config and its chain relay. **Stage: private testnet. Unaudited.**
//!
//! Everything else in this crate is pure (no I/O). This module is the minimum glue a program
//! needs to post what the core returns: one [`transport::Transport`] trait, HTTP through a
//! SOCKS5h proxy only ([`transport::SocksHttp`]; it never connects directly) or to this
//! machine's loopback for local testing ([`transport::LoopbackHttp`]), and JSON-RPC through the
//! site's relay ([`site::Rpc`]). The `p00r` command line sends through this very code (moved here
//! from it on 2026-12-09).
//!
//! Which proxy: [`transport::choose_proxy`] (a given one, else a Tor already running on
//! 127.0.0.1:9050 or 9150, else the program's own). With the opt-in feature `tor`, `tor` is that
//! own one: an embedded Tor (Arti, the worker's pinned version) behind a local SOCKS5 bridge,
//! so a program's users need no Tor install. Without it, a program passes a SOCKS5h proxy.

pub mod site;
#[cfg(feature = "tor")]
pub mod tor;
pub mod transport;

/// The chains a program built on this SDK may act on: the private testnet's (Base Sepolia,
/// 84532) and a local anvil's (31337); for an inter-EVM transfer also Arbitrum Sepolia (421614)
/// and Sepolia (11155111). Every other chain id, mainnets included, is refused.
pub fn test_chain_ok(chain_id: u64, multichain: bool) -> bool {
    matches!(chain_id, 84532 | 31337) || (multichain && matches!(chain_id, 421614 | 11155111))
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_test_chains() {
        for c in [84532, 31337] {
            assert!(super::test_chain_ok(c, false) && super::test_chain_ok(c, true));
        }
        for c in [421614, 11155111] {
            assert!(!super::test_chain_ok(c, false) && super::test_chain_ok(c, true));
        }
        for c in [1, 8453, 42161, 10, 0] {
            assert!(!super::test_chain_ok(c, false) && !super::test_chain_ok(c, true));
        }
    }
}
