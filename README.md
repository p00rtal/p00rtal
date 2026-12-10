# p00rtal: a bridge to shielded ZEC

**0xoucan**

p00rtal is a bridge to shielded ZEC: Zcash on one side, EVM chains (Ethereum, Base, Arbitrum) on the other. On the EVM side, value can rest in p00ls, shielded pools whose spends are zero-knowledge proofs. The design is post-quantum first: the p00l's proofs are hash-based STARKs with no pairing and no elliptic curve, and notes are sealed with a hybrid key exchange that includes ML-KEM (FIPS 203). The aim is a fully post-quantum protocol; the only non-post-quantum parts it accepts are the EVM chains themselves and Zcash.

**Stage: private testnet, test coins only.** The Base test network (Base Sepolia, chain 84532), Arbitrum Sepolia and the project's own Zcash test chain, reached through a Tor onion service. Access is by invite code. Every worker is run by the project for now. Nothing here holds or promises value: test zZEC, test ZEC and the test assets are worth nothing. Do not deploy any of it to a mainnet.

**Unaudited.** Every review so far is an AI pre-audit, not an audit. See the [audit kit](https://github.com/p00rtal/audit-kit) and [docs/records/audit-fable/](docs/records/audit-fable/SUMMARY.md).

## Read first

- The abstract: [docs/public/ABSTRACT-public-v0.1.md](docs/public/ABSTRACT-public-v0.1.md)
- The black paper: [docs/public/BLACKPAPER-public-v0.1.md](docs/public/BLACKPAPER-public-v0.1.md)
- The tutorial, v0.2 (PC, phone and command line): [docs/public/TUTORIAL-v0.2.md](docs/public/TUTORIAL-v0.2.md)
- The SDK quickstart: [docs/SDK-quickstart-v0.1.md](docs/SDK-quickstart-v0.1.md)
- The audit kit (the p00l's STARK verifier, its scope, the letter to cryptographers and the open challenge): [github.com/p00rtal/audit-kit](https://github.com/p00rtal/audit-kit)
- The latest AI pre-audit (a blind review, not an audit): [docs/records/audit-fable/SUMMARY.md](docs/records/audit-fable/SUMMARY.md)

## Command line

The `p00r` command line carries its own Tor, so testers need no Tor install: it uses a Tor already running on the machine if it finds one, and starts its own otherwise. Start with the CLI quickstart: [docs/CLI-quickstart-v0.1.md](docs/CLI-quickstart-v0.1.md).

## What is here

```
contracts/   Solidity (Foundry): the escrow and light client, the p00ls and their STARK verifiers,
             names, the multichain p00ls; tests and deploy scripts
crates/      Rust: the SDK, the p00r command line (p00r-cli), the worker, the p00l prover and notes,
             the STARK, the hybrid KEM, the Zcash browser wallet (p00r-zweb), the faucet, signup
web/         the web app (web/app), the landing site, the black paper, abstract and tutorial pages,
             the brand assets
tools/       sdk-demo, names checks, live bytecode verification, browser scenarios, pairing vectors
scripts/     repository checks (no BN254, no IP logging, dependency age, publish scan), the P2
             soundness arithmetic
docs/        the public documents, the SDK quickstart, the latest AI pre-audit
config/, infra/, watchers/vectors/
             only the files the crates compile in or test against (example configs, the private
             testnet's public site config, the signup form, test vectors)
```

This tree is a snapshot exported from a private repository with a reviewed allow-list, with a fresh history. Some modules of the private repository are not part of it, so a few tests and the local full-stack deploy (`contracts/script/Deploy.s.sol`, used by `web/app/run-*.sh` and the SDK's live tests) are not here either.

## Build and test

Dependencies are fetched once (network), then everything runs offline.

**Rust** (stable; `crates/p00r-worker/rust-toolchain.toml` pins the worker's toolchain). Each crate has its own `Cargo.lock`; use `--locked`:

```sh
cd crates/p00r-cli && cargo build --release --locked      # the `p00r` command line
cd crates/p00r-sdk && cargo test --locked                 # the SDK
cd crates/p00r-pool-stark && cargo test --locked --features params-p2
```

**Solidity** (Foundry, solc 0.8.33, via-IR). The two libraries are git submodules pinned to these commits:

| Library | Commit |
|---|---|
| `contracts/lib/forge-std` (github.com/foundry-rs/forge-std) | `15b2df92a05d4d2f76a06653872fefb287e0e01c` |
| `contracts/lib/openzeppelin-contracts` (github.com/OpenZeppelin/openzeppelin-contracts) | `c64a1edb67b6e3f4a15cca8909c9482ad33a02b0` |

```sh
git submodule update --init --recursive
cd contracts && forge build && forge test
```

The via-IR compile of the p00l's STARK verifier holds about 8.5 to 9.5 GB in one solc process. Use a machine with 12 GB of RAM or more, one compile at a time; the audit kit's `light` profile fits a small machine.

**Web app.** `python3 -I web/app/build.py --check` checks the wording and request rules on the sources; `build.py --out DIR --sdk PKG` builds the static tree from the WASM packages (`crates/p00r-sdk-wasm/build.sh`, `crates/p00r-pool-wasm/build.sh`). See the header of `web/app/build.py`.

**Repository checks** (Python standard library only): `python3 -I scripts/check-no-bn254.py`, `python3 -I scripts/check-no-ip-logging.py`, `python3 -I scripts/scan-public.py DIR`.

## Reporting a problem

Report security issues privately: contact 0xoucan. Test coins only; nothing here holds value.

## License

MIT OR Apache-2.0, at your option ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).
