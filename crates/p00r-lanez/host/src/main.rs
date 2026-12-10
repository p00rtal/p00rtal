//! Runs the Lane Z payment guest in SP1 **execute mode** (cycle counts, no proof) on real
//! Ironwood vectors (`p00r_lanez::vectors`): batches of N (default 1 and 10), checked against the
//! native statement, and a set of false statements the guest must reject.
//!
//!     cargo run --release                # N = 1, 10
//!     cargo run --release -- 1 10 100    # any batch sizes
//!
//! Local testing only. No proving key, GPU or network prover is touched.

use std::time::Instant;

use p00r_lanez::{encode_input, vectors, Item, Witness};
use sp1_sdk::{include_elf, Elf, Prover, ProverClient, SP1Stdin};

const ELF: Elf = include_elf!("p00r-lanez-guest");
const SECTIONS: [&str; 5] = ["note", "tag", "receiver", "tree", "memo"];

async fn execute(client: &impl Prover, input: Vec<u8>) -> Result<(Vec<u8>, sp1_sdk::ExecutionReport), String> {
    let mut stdin = SP1Stdin::new();
    stdin.write_vec(input);
    match client.execute(ELF, stdin).await {
        Ok((pv, report)) if report.exit_code == 0 => Ok((pv.to_vec(), report)),
        Ok((_, report)) => Err(format!("exit code {}", report.exit_code)),
        Err(e) => Err(format!("{e}")),
    }
}

#[tokio::main]
async fn main() {
    let ns: Vec<usize> = {
        let a: Vec<usize> = std::env::args().skip(1).map(|s| s.parse().expect("batch size")).collect();
        if a.is_empty() { vec![1, 10] } else { a }
    };
    // The light prover only executes (and verifies): no CPU prover, no keys. `from_env()` builds
    // the full CPU prover, which needs far more memory than execute mode.
    let client = ProverClient::builder().light().build().await;
    println!("SP1 v6.10.0, execute mode, guest p00r-lanez-guest ({} bytes of ELF)", ELF.len());
    println!();
    println!("| N | instructions | per item | syscalls | {} | rest | native check |", SECTIONS.join(" | "));
    println!("|---:|---:|---:|---:|{}---:|---:|", "---:|".repeat(SECTIONS.len()));
    for &n in &ns {
        let (items, ws): (Vec<Item>, Vec<Witness>) = vectors::batch(2026, n, 2).into_iter().unzip();
        let input = encode_input(&items, &ws);
        let t = Instant::now();
        let native = p00r_lanez::run(&input).expect("the native statement holds");
        let native_ms = t.elapsed().as_secs_f64() * 1e3;
        let (pv, report) = execute(&client, input).await.expect("the guest accepts a true statement");
        assert_eq!(pv, native, "the guest commits exactly the native public values");
        let total = report.total_instruction_count();
        let sec: Vec<u64> = SECTIONS.iter().map(|s| report.cycle_tracker.get(*s).copied().unwrap_or(0)).collect();
        let rest = total.saturating_sub(sec.iter().sum());
        println!(
            "| {n} | {total} | {} | {} | {} | {rest} | {native_ms:.1} ms |",
            total / n as u64,
            report.total_syscall_count(),
            sec.iter().map(|c| c.to_string()).collect::<Vec<_>>().join(" | "),
        );
    }

    // False statements: the guest must panic (no proof exists).
    println!();
    let (items, ws): (Vec<Item>, Vec<Witness>) = vectors::batch(2026, 1, 2).into_iter().unzip();
    let (item, w) = (items[0], ws[0].clone());
    let mut cases: Vec<(&str, Vec<Item>, Vec<Witness>)> = vec![];
    let mut i = item;
    i.amount += 1;
    cases.push(("wrong amount", vec![i], vec![w.clone()]));
    let mut i = item;
    i.recv_root = vectors::burn_address(&[0x5a; 32]).recv_root;
    cases.push(("wrong recipient", vec![i], vec![w.clone()]));
    let mut i = item;
    i.ironwood_root[0] ^= 1;
    cases.push(("wrong anchor", vec![i], vec![w.clone()]));
    let mut x = w.clone();
    x.enc_ciphertext[100] ^= 1;
    cases.push(("tampered memo", vec![item], vec![x]));
    cases.push(("replayed tag", vec![item, item], vec![w.clone(), w.clone()]));
    let mut i = item;
    i.binding[31] ^= 1;
    cases.push(("wrong binding", vec![i], vec![w.clone()]));
    for (name, is, wit) in cases {
        let native = p00r_lanez::run(&encode_input(&is, &wit));
        let guest = execute(&client, encode_input(&is, &wit)).await;
        assert!(native.is_err() && guest.is_err(), "{name}: a false statement was accepted");
        println!("rejected: {name} (native: {})", native.unwrap_err());
    }
}
