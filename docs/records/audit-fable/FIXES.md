# audit-fable: fixes

Stage: private testnet. One row per finding fixed: the commit, the regression test that held the
bug and now holds the fix (its `finding_*` reproducer flipped and renamed), and where and when the
fix is deployed. A pre-audit by AI, not an audit.

| Id | Commit | Test | Deployed |
|---|---|---|---|
| F-NAMES-01 (High) | `9644baa11` | `crates/p00r-cli/tests/audit_fable_names.rs` `name_set_on_a_void_name_starts_from_empty_fields`; `crates/p00r-sdk/tests/audit_fable_names.rs` `an_update_after_a_transfer_offers_only_the_new_owners_values` | CLI release 678694a0… built 2026-12-09 ~20:55Z; live read checked on alice-e6a486.p00r |
| F-NAMES-02 (Medium) | `2c262d938` | `crates/p00r-sdk/tests/resolver.rs` `the_void_rule_holds_as_the_shared_vectors`; `crates/p00r-sdk/tests/audit_fable_names.rs` `a_missing_or_late_log_answer_voids_the_values`; `crates/p00r-cli/tests/audit_fable_names.rs` `a_head_behind_the_record_read_voids_the_values`; `crates/p00r-cli/src/name.rs` `the_void_rule_holds_as_the_shared_vectors`; `crates/p00r-worker/src/nameresolver.rs` `the_void_rule_holds_as_the_shared_vectors`; `crates/p00r-sdk-wasm/src/resolve.rs` `the_void_rule_holds_through_the_json_steps`; `crates/p00r-sdk-wasm/test-node.cjs`; `web/app/audit_fable_names.test.mjs`; `web/app/test-names.mjs` (`voidRule` loop) | box C 2026-12-09 ~21:00Z: worker ea1d3fa4…, web with sdk-pkg cd03d840…; CLI release 678694a0… |
| F-PROTO-01 | `b4fb364f5` | `crates/p00r-pool-stark/tests/bincode_verifier_shape.rs` (was `audit_fable_proto_bincode_forgery.rs`; `--features params-p2`); `p00r-stark` unit tests `zk::tests::a_zk_proof_of_the_wrong_opening_shape_is_refused`, `calldata::tests::a_plain_proof_of_the_wrong_opening_shape_is_refused` | box C 2026-12-09 ~21:00Z (wallet WASM rebuilt in the web deploy) |
