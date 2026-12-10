//! Derives the proof-of-burn address of a `BurnMint` deployment from its `burnDomain()`
//! (`p00r_payment_circuit::burn`) and prints, as JSON: the domain, the burn address (raw
//! 43-byte Orchard/Ironwood receiver), its full viewing key (raw 96 bytes: public by design),
//! and `burnRecvRoot` for the deploy (`BURN_RECV_ROOT`).
//!
//! Usage: burn-address <burnDomain as 0x-prefixed 32-byte hex>
//!
//! The domain, before deployment, from the mint's predicted address:
//!   cast keccak $(cast abi-encode "f(string,uint256,address,uint8)" p00rtal-burn-v1 $CHAIN_ID $MINT 1)

use p00r_payment_circuit::burn;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn parse32(s: &str) -> Option<[u8; 32]> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn main() {
    let arg = std::env::args().nth(1).unwrap_or_default();
    let Some(domain) = parse32(&arg) else {
        eprintln!("usage: burn-address <burnDomain: 0x + 64 hex digits>");
        std::process::exit(2);
    };
    let b = burn::derive(&domain);
    println!(
        "{{\"burnDomain\":\"0x{}\",\"ctr\":{},\"rawAddress\":\"{}\",\"fullViewingKey\":\"{}\",\"recvLeaf\":\"0x{}\",\"burnRecvRoot\":\"0x{}\"}}",
        hex(&b.domain),
        b.ctr,
        hex(&b.address.to_raw_address_bytes()),
        hex(&b.fvk.to_bytes()),
        hex(&p00r_payment_circuit::to_be_bytes(b.recv_leaf)),
        hex(&b.recv_root_bytes32()),
    );
}
