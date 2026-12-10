//! Prove and verify in Rust; the calldata has the length the format says; the false statements
//! the Solidity tests also refuse are refused here too.
use p00r_stark::air::{fib_trace, FibLanesAir, FIB_AIR_ID};
use p00r_stark::{calldata, prove, verify, Params, Val, EXT_DEGREE, PARAMS};
use p3_field::AbstractField;

// Small parameters keep the debug-build tests short; the shape is the same.
const P: Params = Params { log_blowup: 2, num_queries: 8, pow_bits: 4 };

#[test]
fn proves_and_verifies_one_lane() {
    let air = FibLanesAir { lanes: 1 };
    let (trace, pis) = fib_trace(1, 6, 0, 1);
    // fib(64) mod p from (0, 1): the last row's right column.
    let proof = prove(P, FIB_AIR_ID, &air, trace, &pis);
    verify(P, FIB_AIR_ID, &air, &proof, &pis).expect("an honest proof verifies");
    let cd = calldata::to_calldata(&proof, P, FIB_AIR_ID, 2, &pis);
    let idx = calldata::challenges_of(&cd, P, FIB_AIR_ID, &pis, 2, 2, EXT_DEGREE).expect("header").indices;
    assert_eq!(cd.len(), calldata::layout(P, 2, 2, EXT_DEGREE, 0, 6, &idx).len);
    assert!(cd.len() < calldata::len_without_multiproofs(P, 2, 2, EXT_DEGREE, 0, 6));
    assert_eq!(cd[0], 6);
}

#[test]
fn proves_and_verifies_eight_lanes_with_the_chosen_parameters() {
    let air = FibLanesAir { lanes: 8 };
    let (trace, pis) = fib_trace(8, 5, 3, 5);
    let proof = prove(PARAMS, FIB_AIR_ID, &air, trace, &pis);
    verify(PARAMS, FIB_AIR_ID, &air, &proof, &pis).expect("an honest proof verifies");
    let cd = calldata::to_calldata(&proof, PARAMS, FIB_AIR_ID, 16, &pis);
    let idx = calldata::challenges_of(&cd, PARAMS, FIB_AIR_ID, &pis, 16, 16, EXT_DEGREE).expect("header").indices;
    assert_eq!(cd.len(), calldata::layout(PARAMS, 16, 16, EXT_DEGREE, 0, 5, &idx).len);
}

#[test]
fn refuses_a_changed_public_value() {
    let air = FibLanesAir { lanes: 1 };
    let (trace, mut pis) = fib_trace(1, 6, 0, 1);
    let proof = prove(P, FIB_AIR_ID, &air, trace, &pis);
    pis[2] += Val::one();
    assert!(verify(P, FIB_AIR_ID, &air, &proof, &pis).is_err());
}

#[test]
fn refuses_another_air_id_or_parameters() {
    let air = FibLanesAir { lanes: 1 };
    let (trace, pis) = fib_trace(1, 6, 0, 1);
    let proof = prove(P, FIB_AIR_ID, &air, trace, &pis);
    assert!(verify(P, FIB_AIR_ID + 1, &air, &proof, &pis).is_err());
    let other = Params { pow_bits: 5, ..P };
    assert!(verify(other, FIB_AIR_ID, &air, &proof, &pis).is_err());
}

#[test]
fn a_false_trace_does_not_verify() {
    // A prover that claims a wrong x: whatever it produces is refused.
    let air = FibLanesAir { lanes: 1 };
    let (trace, mut pis) = fib_trace(1, 6, 0, 1);
    pis[2] += Val::one();
    let made = std::panic::catch_unwind(|| prove(P, FIB_AIR_ID, &air, trace, &pis));
    if let Ok(proof) = made {
        assert!(verify(P, FIB_AIR_ID, &air, &proof, &pis).is_err());
    }
}
