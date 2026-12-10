//! p00rtal Lane Z payment guest (SP1, `riscv64im-succinct-zkvm-elf`). Spike, unaudited.
//!
//! Reads one input blob (`p00r_lanez::encode_input`), checks the Lane Z statement for every item
//! (`p00r_lanez::run`), and commits the ABI public values `abi.encode(LANEZ_DOMAIN, items)`.
//! A false statement panics, so no proof exists for it. Statement and encoding:
//! `crates/p00r-lanez/src/lib.rs`, `an internal record`.
#![no_main]
sp1_zkvm::entrypoint!(main);

pub fn main() {
    let input = sp1_zkvm::io::read_vec();
    // Section markers for the execution report's cycle tracker (summed over the batch).
    let mut trace = |label: &'static str, start: bool| {
        if start {
            println!("cycle-tracker-report-start: {label}");
        } else {
            println!("cycle-tracker-report-end: {label}");
        }
    };
    match p00r_lanez::run_traced(&input, &mut trace) {
        Ok(public_values) => sp1_zkvm::io::commit_slice(&public_values),
        Err(e) => panic!("Lane Z statement is false: {e}"),
    }
}
