use super::*;
use halo2_base::poseidon::hasher::PoseidonHasher;

const K: usize = 16;
const LB: usize = 15;
const D: usize = 16;

/// Asserts the MockProver rejects, for the expected kind of failure
/// ("Equality" = a copy/equality constraint, "Lookup" = a range check).
fn expect_fail(res: Result<(), String>, kind: &str) {
    let err = res.expect_err("constraint system must reject");
    eprintln!("rejected as expected: {}", &err[..err.len().min(160)]);
    assert!(err.contains(kind), "expected a {kind} failure, got: {err}");
}

#[test]
fn native_port_matches_halo2_base_poseidon() {
    // halo2-base's sponge on [x, y]: perm([2^64, x, y]), then padding perm with +1 in s[1], output s[1].
    let spec = spec();
    let (x, y) = (Fr::from(11), Fr::from(22));
    let mut s = permute_native(&spec, [Fr::from_u128(1u128 << 64), x, y]);
    s[1] += Fr::ONE;
    let expected = permute_native(&spec, s)[1];

    let mut builder = new_builder(CircuitBuilderStage::Mock, K, LB);
    let range = builder.range_chip();
    let ctx = builder.main(0);
    let mut hasher = PoseidonHasher::<Fr, T, RATE>::new(spec.clone());
    hasher.initialize_consts(ctx, range.gate());
    let xs = [ctx.load_witness(x), ctx.load_witness(y)];
    let got = hasher.hash_fix_len_array(ctx, range.gate(), &xs);
    assert_eq!(*got.value(), expected);

    // And the in-circuit port agrees with the native port on an arbitrary state.
    let init = [Fr::from(5), Fr::from(6), Fr::from(tag::CM)];
    let cells = init.map(|v| ctx.load_witness(v));
    let out = permute(ctx, range.gate(), &spec, cells);
    let native = permute_native(&spec, init);
    for i in 0..T {
        assert_eq!(*out[i].value(), native[i]);
    }
}

#[test]
fn valid_witness_satisfies_and_instances_match() {
    let w = sample_witness(D, 1);
    let expected = expected_instances(&w);
    let spec = spec();
    let mut builder = new_builder(CircuitBuilderStage::Mock, K, LB);
    let counts = synthesize(&mut builder, &spec, &w);
    assert_eq!(counts.permutations, 16 + 2 * D);
    let got: Vec<Fr> = builder.assigned_instances[0]
        .iter()
        .map(|v| *v.value())
        .collect();
    assert_eq!(got, expected);
    mock_check(K, LB, &w, expected).expect("valid witness must satisfy");
}

#[test]
fn inflation_attempt_fails() {
    // outputs > inputs + pubVal in slot 0.
    let mut w = sample_witness(D, 2);
    w.outputs[0].value += 1;
    let inst = expected_instances(&w);
    expect_fail(mock_check(K, LB, &w, inst), "Equality");
    // slot 1 too, via a smaller declared withdrawal (pubVal larger than what was deposited).
    let mut w = sample_witness(D, 3);
    w.slot[1] = slot_value(w.sa[1], 67_891);
    let inst = expected_instances(&w);
    expect_fail(mock_check(K, LB, &w, inst), "Equality");
}

#[test]
fn value_overflow_rejected() {
    // A 2^96 output value (would allow wrap tricks) must fail the range check.
    let mut w = sample_witness(D, 4);
    w.outputs[1].value += 1u128 << 96;
    w.slot[1] = slot_value(w.sa[1], 67_890 + (1i128 << 96));
    let inst = expected_instances(&w);
    expect_fail(mock_check(K, LB, &w, inst), "Lookup");
}

#[test]
fn membership_and_dummy_inputs() {
    // Wrong root with non-zero value fails.
    let mut w = sample_witness(D, 5);
    w.root += Fr::ONE;
    let inst = expected_instances(&w);
    expect_fail(mock_check(K, LB, &w, inst), "Equality");

    // A zero-value input with a garbage path is accepted (dummy input skips the root check).
    let mut w = sample_witness(D, 6);
    w.inputs[1].value = 0;
    w.inputs[1].siblings[3] += Fr::ONE;
    w.outputs[1].value = 67_890; // = 0 + deposit
    let inst = expected_instances(&w);
    mock_check(K, LB, &w, inst).expect("dummy input must be accepted");
}

#[test]
fn disclosure_enforced() {
    // pubVal != 0 but pa = 0 (hiding the asset) must fail.
    let mut w = sample_witness(D, 7);
    w.slot[0] = slot_value(0, -12_345);
    let inst = expected_instances(&w);
    expect_fail(mock_check(K, LB, &w, inst), "Equality");

    // pubVal = 0 requires pa = 0: move the withdrawal into output 0 and zero slot 0.
    let mut w = sample_witness(D, 8);
    w.outputs[0].value += 12_345;
    w.slot[0] = slot_value(0, 0);
    let inst = expected_instances(&w);
    mock_check(K, LB, &w, inst.clone()).expect("pubVal = 0, pa = 0 is valid");
    let mut w2 = w.clone();
    w2.slot[0] = slot_value(w.sa[0], 0);
    let inst = expected_instances(&w2);
    expect_fail(mock_check(K, LB, &w2, inst), "Equality");
}

#[test]
fn real_proof_verifies_and_inflation_proof_rejected() {
    let params = dev_srs(K as u32);
    let w = sample_witness(D, 9);
    let keys = keygen(&params, K, LB, &w);

    let (circuit, instances) = prover_circuit(&keys, &w);
    let proof = prove(&params, &keys.pk, circuit, &instances, random_rng());
    assert!(verify(&params, keys.pk.get_vk(), &instances, &proof));
    // Tampered public input.
    let mut bad = instances.clone();
    bad[6] += Fr::ONE;
    assert!(!verify(&params, keys.pk.get_vk(), &bad, &proof));

    // Inflation: the honest prover code path happily builds a witness, the proof must not verify.
    let mut wi = w.clone();
    wi.outputs[0].value += 1_000_000;
    let (circuit, instances) = prover_circuit(&keys, &wi);
    let proof = prove(&params, &keys.pk, circuit, &instances, random_rng());
    assert!(!verify(&params, keys.pk.get_vk(), &instances, &proof));
}
