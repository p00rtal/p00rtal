# Wycheproof test vectors (copied, unmodified)

Read by `crates/p00r-hybrid-kem/tests/wycheproof.rs` (and two of them by `tests/vectors/combiner_kat.py`).

- **Source:** C2SP/wycheproof, <https://github.com/C2SP/wycheproof> (its JSON test-vector files, same names).
- **Commit:** `c0cfeee0654850a5f407628a00381e6e685227cd` (2026-11-29). Fetched once outside the
  repo (ops/tools/wycheproof-c0cfeee0/), copied here byte for byte; nothing is fetched at build or
  test time.
- **Licence:** Apache License 2.0 (the Wycheproof project's licence). The files are data; their
  copyright stays with the Wycheproof authors and the sources each test group names (FIPS 203
  round-3 seeds, C2SP CCTV, github.com/007bsd/mlkem-implicit-rejection).
- **Size:** 3,168,608 B in all; the largest file is 987,465 B, so every file is kept whole (no gzip,
  no trimming): every vector of every file runs.

| file | tests | schema | SHA-256 |
|---|---:|---|---|
| `mlkem_768_keygen_seed_test.json` | 100 | mlkem_keygen_seed_test_schema.json | `fde5abe284396f4cb3c4610b90d680f0b57782e94c3365c97aee59e24881ebe4` |
| `mlkem_768_encaps_test.json` | 265 | mlkem_encaps_test_schema.json | `9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713` |
| `mlkem_768_test.json` | 201 | mlkem_test_schema.json | `c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90` |
| `x25519_test.json` | 518 | xdh_comp_schema_v1.json | `35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d` |
| `chacha20_poly1305_test.json` | 325 | aead_test_schema_v1.json | `fe61d25f90e1bde4461d00eafe61049e5f29bd999f36b766df9cda90906ad53d` |

Check with `sha256sum -c SHA256SUMS` in this directory. Results: `an internal record`.
