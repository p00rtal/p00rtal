// SPDX-License-Identifier: MIT OR Apache-2.0
//! Restores a pool wallet from its 24 words alone and scans the pool's logs (local testing).
//!
//!     poolscan --words-file FILE [--account N] [--birthday BLOCK] [--name NAME] < logs.txt
//!
//! The words are read from a file (never argv, which other users can see); a BIP39 passphrase, if
//! any, from the environment variable P00R_POOL_PASSPHRASE. `logs.txt` is the line format of
//! `bench/fetch_logs.py` (eth_getLogs of the pool, in order). Prints one summary line.

use p00r_pool_notes::abi::{decode, parse_line};
use p00r_pool_notes::scan::PoolWallet;
use std::io::BufRead;

fn arg(name: &str) -> Option<String> {
    let a: Vec<String> = std::env::args().collect();
    a.iter()
        .position(|x| x == name)
        .and_then(|i| a.get(i + 1).cloned())
}

fn main() {
    let file = arg("--words-file").expect("--words-file FILE");
    let words = std::fs::read_to_string(&file).expect("read the words file");
    let words = words.split_whitespace().collect::<Vec<_>>().join(" ");
    let pass = std::env::var("P00R_POOL_PASSPHRASE").unwrap_or_default();
    let account: u32 = arg("--account").map_or(0, |v| v.parse().expect("--account"));
    let birthday: u64 = arg("--birthday").map_or(0, |v| v.parse().expect("--birthday"));
    let name = arg("--name").unwrap_or_else(|| "wallet".into());
    let mut w = PoolWallet::restore(&words, &pass, account, birthday).expect("valid 24 words");
    let (mut lines, mut events) = (0usize, vec![]);
    for l in std::io::stdin().lock().lines() {
        let l = l.expect("stdin");
        if l.trim().is_empty() {
            continue;
        }
        lines += 1;
        if let Some(ev) = parse_line(&l).as_ref().and_then(decode) {
            events.push(ev);
        }
    }
    w.scan(&events);
    eprintln!("{name}: {lines} logs, {} pool events", events.len());
    println!("{}", w.summary(&name));
}
