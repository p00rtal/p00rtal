// Builds the guest ELF with the `succinct` toolchain (riscv64im-succinct-zkvm-elf, locked to the
// guest's own Cargo.lock) and exposes it to `include_elf!`.
fn main() {
    sp1_build::build_program_with_args("../guest", sp1_build::BuildArgs { locked: true, ..Default::default() });
}
