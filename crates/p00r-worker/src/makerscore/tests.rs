//! The scorer's rules, and the model's gaming cases (`MODEL-p00ls-liquidity-v0.1.md` §4) as
//! executable scenarios. Attestations go through the TEST-ONLY clear stub (not zero knowledge).
use super::sim::*;
use super::*;

fn one(id: Identity, nfs: Vec<Nullifier>, units: u64, at: u64) -> Attestation {
    Attestation { identity: id, snapshot: 0, asset: ASSET, nullifiers: nfs, units, at_block: at, proof: vec![] }
}

fn setup() -> (TestOnlyClearStub, Rng) {
    (TestOnlyClearStub::default(), Rng::new(7))
}

fn note(rng: &mut Rng, stub: &mut TestOnlyClearStub, id: Identity, v: u128) -> Nullifier {
    let nf = rng.nullifier();
    stub.ledger.insert(nf, (ASSET, v, id));
    nf
}

const Q: u128 = u128::MAX;

#[test]
fn counted_depth_is_the_claim_capped_by_what_is_quoted() {
    let (mut stub, mut rng) = setup();
    let p = params();
    let nf = note(&mut rng, &mut stub, 1, 1_000_000_000); // $1,000
    let a = one(1, vec![nf], 100, 105);
    // Quoting $400 in the band: counted $400. Quoting $5,000: counted the $1,000 claimed.
    let s = score_snapshot(0, 100, &[a.clone()], &HashMap::from([((1, ASSET), 400_000_000)]), &|_| None, &stub, &p);
    assert_eq!(s.counted[&1], 400.0);
    let s = score_snapshot(0, 100, &[a.clone()], &HashMap::from([((1, ASSET), 5_000_000_000)]), &|_| None, &stub, &p);
    assert_eq!(s.counted[&1], 1_000.0);
    // Holding without quoting (no quote in the band at the snapshot) counts 0.
    let s = score_snapshot(0, 100, &[a], &HashMap::new(), &|_| None, &stub, &p);
    assert_eq!(s.counted[&1], 0.0);
}

#[test]
fn an_attestation_out_of_its_window_or_malformed_counts_zero() {
    let (mut stub, mut rng) = setup();
    let p = params();
    let qd = HashMap::from([((1, ASSET), Q)]);
    let nf = note(&mut rng, &mut stub, 1, 1_000_000_000);
    let check = |a: Attestation, want: Void| {
        let s = score_snapshot(0, 100, &[a], &qd, &|_| None, &stub, &p);
        assert_eq!(s.voided.get(&want), Some(&1), "{want:?}");
        assert!(s.counted.is_empty());
    };
    check(one(1, vec![nf], 100, 99), Void::Early);
    check(one(1, vec![nf], 100, 100 + TAU_BLOCKS + 1), Void::Late);
    check(one(1, vec![nf; 5], 100, 105), Void::TooManyNotes);
    check(one(1, vec![nf, nf], 100, 105), Void::TooManyNotes);
    check(one(1, vec![], 0, 105), Void::TooManyNotes);
    check(Attestation { asset: 9, ..one(1, vec![nf], 100, 105) }, Void::UnknownAsset);
    // Claiming $1,010 on $1,000; another identity's note; a note of another asset.
    check(one(1, vec![nf], 101, 105), Void::BadProof);
    check(one(2, vec![nf], 1, 105), Void::BadProof);
    let other = rng.nullifier();
    stub_insert_other(&mut stub, other);
    let s = score_snapshot(0, 100, &[one(1, vec![other], 1, 105)], &qd, &|_| None, &stub, &p);
    assert_eq!(s.voided.get(&Void::BadProof), Some(&1));
    // At the window's last block it counts.
    let s = score_snapshot(0, 100, &[one(1, vec![nf], 100, 100 + TAU_BLOCKS)], &qd, &|_| None, &stub, &p);
    assert_eq!(s.counted[&1], 1_000.0);
}

fn stub_insert_other(stub: &mut TestOnlyClearStub, nf: Nullifier) {
    stub.ledger.insert(nf, (ASSET + 1, 1_000_000_000, 1));
}

#[test]
fn the_spent_check_voids_a_note_spent_in_the_window_and_a_shared_nullifier() {
    let (mut stub, mut rng) = setup();
    let p = params();
    let qd = HashMap::from([((1, ASSET), Q), ((2, ASSET), Q)]);
    let nf = note(&mut rng, &mut stub, 1, 1_000_000_000);
    let a = one(1, vec![nf], 100, 105);
    for (spent, counts) in [(Some(100), false), (Some(100 + TAU_BLOCKS + 2), false), (Some(100 + TAU_BLOCKS + 3), true), (None, true)] {
        let s = score_snapshot(0, 100, &[a.clone()], &qd, &|_| spent, &stub, &p);
        assert_eq!(s.counted.contains_key(&1), counts, "spent at {spent:?}");
    }
    // The same nullifier in two attestations of one snapshot: both void.
    stub.ledger.insert(nf, (ASSET, 1_000_000_000, 1));
    let s = score_snapshot(0, 100, &[a.clone(), one(2, vec![nf], 100, 106)], &qd, &|_| None, &stub, &p);
    assert_eq!(s.voided.get(&Void::SharedNullifier), Some(&2));
}

#[test]
fn one_refused_probe_forfeits_the_epoch() {
    let mk = |id: Identity, c: f64| SnapshotScore { counted: HashMap::from([(id, c)]), voided: HashMap::new() };
    let snaps = [mk(1, 100.0), mk(1, 50.0), mk(2, 80.0)];
    let e = score_epoch(&snaps, &[(1, true), (1, true), (2, true), (2, false)]);
    assert_eq!((e[&1], e[&2]), (150.0, 0.0));
}

// ------------------------------------------------------------------ the model's gaming cases

#[test]
fn self_filling_earns_nothing() {
    let (without, with, cost, volume) = self_fill(1, 50, 1_000.0);
    assert!(without > 0.0);
    assert_eq!(with, without, "fills are not an input of the measure");
    // 50 round trips of two relayed transfers on Base: $17.40 lost; a volume measure would have
    // counted $50,000.
    assert!((cost - 17.4).abs() < 1e-9 && volume == 50_000.0);
}

#[test]
fn depth_never_filled_is_capped_by_the_claim() {
    let (worst, voided) = depth_faking(3, 2_000);
    assert!(worst <= 1.0, "counted at most what it holds: {worst}");
    assert!(worst > 0.99, "an honest claim counts nearly all of it (grid $10): {worst}");
    assert_eq!(voided, 1.0, "every claim above the notes' sum is refused by the proof check");
}

#[test]
fn selective_refusal_is_caught_at_the_models_rates() {
    // Tolerance: 20,000 weeks give a standard error of 0.35 points; 2 points is about 6 of them.
    for (how, d) in [(Refuser::Random(0.10), 0.10), (Refuser::Random(0.20), 0.20), (Refuser::FastRegime, FAST_SHARE), (Refuser::LargeOnly(0.10), 0.10)] {
        let (caught, refused) = refusal(11, how, 8, 60, 20_000);
        assert!((caught - p_caught(d, 8)).abs() < 0.02, "{how:?}: caught {caught:.4} vs the model's {:.4}", p_caught(d, 8));
        assert!((refused - d).abs() < 0.01, "{how:?}: refused {refused:.4} of takers' requests");
    }
    // The model's table: 10% at k = 8 caught 57% of weeks, 20% 83%; 18% about 80%.
    assert!((p_caught(0.10, 8) - 0.57).abs() < 0.005 && (p_caught(0.20, 8) - 0.83).abs() < 0.005 && (p_caught(0.18, 8) - 0.80).abs() < 0.005);
}

#[test]
fn a_sybil_split_gains_nothing_on_the_grid() {
    for n in [2, 4, 8] {
        let (pow2_mean, pow2_max, grid_max, scorer_ok) = sybil(5 + n as u64, n, 5_000);
        assert!(grid_max <= 1.0, "n = {n}: a split never scores above one identity on the grid ({grid_max})");
        assert!(scorer_ok, "n = {n}: through the scorer and the stub, too");
        // The model's power-of-2 buckets would pay a split: kept as a measured finding.
        assert!(pow2_mean > 1.2 && pow2_max <= 2.0, "n = {n}: {pow2_mean} {pow2_max}");
    }
}

#[test]
fn one_inventory_for_many_identities_is_counted_once() {
    let (n, with, without) = hop(2, 1_000_000_000);
    assert_eq!(n, 30, "tau 60 s on Base's 2 s blocks: 30 identities, as the model");
    assert_eq!(with, 1.0, "the spent check counts the inventory once");
    assert_eq!(without, 30.0, "without it, 30 times");
}

#[test]
fn the_report_is_deterministic() {
    let a = report(1);
    assert_eq!(a, report(1));
    assert!(a.contains("TEST-ONLY clear stub (not zero knowledge)"));
}
