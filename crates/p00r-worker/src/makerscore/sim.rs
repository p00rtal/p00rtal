//! The measure's gaming scenarios, simulated (seeded and deterministic: the same seed gives the
//! same report, byte for byte). Phase 1, unpaid; stage: local testing. `p00r-worker
//! maker-score-sim [SEED]` prints [`report`]; the tests in `makerscore/tests.rs` hold each
//! scenario to the model's numbers.
//!
//! **[`TestOnlyClearStub`] is TEST ONLY and NOT ZERO KNOWLEDGE**: it checks an attestation by
//! reading the notes' assets, values and owners in the clear from the simulation's ledger.

use super::*;

// ------------------------------------------------------------------ randomness

/// splitmix64: a small seeded generator (no OS randomness, so runs repeat exactly).
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed ^ 0x9E37_79B9_7F4A_7C15)
    }
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    /// Uniform in [0, 1).
    pub fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    pub fn nullifier(&mut self) -> Nullifier {
        let mut b = [0u8; 32];
        for c in b.chunks_mut(8) {
            c.copy_from_slice(&self.next().to_le_bytes());
        }
        b
    }
}

// ------------------------------------------------------------------ the TEST-ONLY stub

/// **TEST ONLY, NOT ZERO KNOWLEDGE.** Stands in for the attestation's verifier by reading the
/// simulation's ledger in the clear: every nullifier is a live note of the attested asset owned by
/// the attesting identity, and their values sum to at least the claim. A real verifier learns
/// none of this; it checks the proof of RECORD §4.
#[derive(Default)]
pub struct TestOnlyClearStub {
    /// Nullifier to (asset, value, owner identity).
    pub ledger: HashMap<Nullifier, (u32, u128, Identity)>,
}

impl Verifier for TestOnlyClearStub {
    fn verify(&self, a: &Attestation, grid: u128) -> bool {
        let mut sum = 0u128;
        for nf in &a.nullifiers {
            match self.ledger.get(nf) {
                Some((asset, v, owner)) if *asset == a.asset && *owner == a.identity => sum += v,
                _ => return false,
            }
        }
        sum >= a.units as u128 * grid
    }
}

// ------------------------------------------------------------------ the scenarios

/// pUSD (asset 2, 6 decimals): grid unit $10.
pub const ASSET: u32 = 2;
pub const GRID: u128 = 10_000_000;
/// Base: a relayed p00l transfer at stack S3 (model §4: wash round trip $0.348).
pub const RELAYED_TRANSFER_USD: f64 = 0.174;
/// Base's block time (s), and the attestation window tau = 60 s in blocks.
pub const BLOCK_S: u64 = 2;
pub const TAU_BLOCKS: u64 = 30;

pub fn params() -> Params {
    Params { tau_blocks: TAU_BLOCKS, grid: HashMap::from([(ASSET, GRID)]), usd: HashMap::from([(ASSET, 1e-6)]) }
}

/// One maker identity holding `notes` (base units) of pUSD; returns its nullifiers.
fn hold(rng: &mut Rng, stub: &mut TestOnlyClearStub, id: Identity, notes: &[u128]) -> Vec<Nullifier> {
    notes
        .iter()
        .map(|v| {
            let nf = rng.nullifier();
            stub.ledger.insert(nf, (ASSET, *v, id));
            nf
        })
        .collect()
}

fn attest(id: Identity, snap: u64, nfs: Vec<Nullifier>, units: u64, at_block: u64) -> Attestation {
    Attestation { identity: id, snapshot: snap, asset: ASSET, nullifiers: nfs, units, at_block, proof: vec![] }
}

/// A: self-filling. One identity holds $2,000 in two notes and quotes $1,000 in the band, over 7
/// snapshots a week; then the same week with `fills` self-fills (each a round trip of two relayed
/// transfers). Returns (score without, score with, what the fills cost, what a volume measure
/// would have counted).
pub fn self_fill(seed: u64, fills: u32, fill_usd: f64) -> (f64, f64, f64, f64) {
    let mut rng = Rng::new(seed);
    let p = params();
    // A self-fill spends the maker's notes and makes new ones of the same total (it pays itself):
    // the notes churn between snapshots, outside the windows. The measure has no fill input.
    let run = |rng: &mut Rng, with_fills: bool| -> f64 {
        let mut stub = TestOnlyClearStub::default();
        let mut nfs = hold(rng, &mut stub, 1, &[1_000_000_000, 1_000_000_000]);
        let mut spent: HashMap<Nullifier, u64> = HashMap::new();
        let quoted = HashMap::from([((1, ASSET), 1_000_000_000u128)]);
        let mut snaps = vec![];
        let blocks: Vec<u64> = (0..7u64).map(|s| s * 43_200 + rng.below(43_200 - 2 * TAU_BLOCKS)).collect();
        for (s, block) in blocks.iter().enumerate() {
            let a = attest(1, s as u64, nfs.clone(), 200, block + 1);
            snaps.push(score_snapshot(s as u64, *block, &[a], &quoted, &|nf| spent.get(nf).copied(), &stub, &p));
            if with_fills {
                // The week's fills between this snapshot's window and the next snapshot.
                for nf in &nfs {
                    spent.insert(*nf, block + TAU_BLOCKS + 3);
                }
                nfs = hold(rng, &mut stub, 1, &[1_000_000_000, 1_000_000_000]);
            }
        }
        score_epoch(&snaps, &[(1, true)])[&1]
    };
    let without = run(&mut rng, false);
    let with = run(&mut rng, true);
    (without, with, fills as f64 * 2.0 * RELAYED_TRANSFER_USD, fills as f64 * fill_usd)
}

/// B: quoting depth it never intends to fill. A maker holding `held` quotes `held x factor`, and
/// claims (a) honestly what it holds, (b) what it quotes. Returns (counted / held at most over
/// the trials, the share of over-claims voided).
pub fn depth_faking(seed: u64, trials: u32) -> (f64, f64) {
    let mut rng = Rng::new(seed);
    let p = params();
    let (mut worst, mut voided) = (0.0f64, 0u32);
    for t in 0..trials {
        let mut stub = TestOnlyClearStub::default();
        let held = GRID * (1 + rng.below(5_000)) as u128 + rng.below(GRID as u64) as u128;
        let factor = 1 + rng.below(100) as u128;
        let quoted = HashMap::from([((1, ASSET), held * factor)]);
        let nfs = hold(&mut rng, &mut stub, 1, &[held / 2, held - held / 2]);
        let honest = attest(1, t as u64, nfs.clone(), (held / GRID) as u64, 10);
        let s = score_snapshot(t as u64, 10, &[honest], &quoted, &|_| None, &stub, &p);
        worst = worst.max(s.counted.get(&1).copied().unwrap_or(0.0) / (held as f64 * 1e-6));
        let over = attest(1, t as u64, nfs, ((held * factor) / GRID) as u64 + 1, 10);
        let s = score_snapshot(t as u64, 10, &[over], &quoted, &|_| None, &stub, &p);
        if s.voided.get(&Void::BadProof) == Some(&1) && s.counted.is_empty() {
            voided += 1;
        }
    }
    (worst, voided as f64 / trials as f64)
}

/// How a maker refuses requests. It sees a request's size and the market's regime, never whether
/// it is a probe (probes are drawn like takers' requests).
#[derive(Clone, Copy, Debug)]
pub enum Refuser {
    /// Refuses a share of requests at random.
    Random(f64),
    /// Refuses every request in the fast regime (18% of 5-minute slots, the model's fit).
    FastRegime,
    /// Refuses requests above the size quantile 1 - d (keeps its inventory).
    LargeOnly(f64),
}

/// The fast regime's weight in the model's fit of ZEC moves (`p00ls.py` MIX: calm 82%).
pub const FAST_SHARE: f64 = 0.18;

/// A request's size: log-normal-like, $10 to ~$3,000 (a sum of uniforms in log space).
fn size(rng: &mut Rng) -> f64 {
    let z = (0..4).map(|_| rng.unit()).sum::<f64>() - 2.0;
    (5.0 + 1.2 * z * 1.7).exp()
}

/// C: selective refusal over `weeks`, `users` takers' requests and `probes` executed probes a
/// week, shuffled together. Returns (the share of weeks the maker is caught, the share of takers'
/// requests it refused).
pub fn refusal(seed: u64, how: Refuser, probes: u32, users: u32, weeks: u32) -> (f64, f64) {
    let mut rng = Rng::new(seed);
    // The size quantile for LargeOnly, from the same distribution.
    let cut = if let Refuser::LargeOnly(d) = how {
        let mut s: Vec<f64> = (0..20_000).map(|_| size(&mut rng)).collect();
        s.sort_by(|a, b| a.partial_cmp(b).unwrap());
        s[((1.0 - d) * s.len() as f64) as usize]
    } else {
        f64::INFINITY
    };
    let (mut caught, mut refused_users, mut users_seen) = (0u32, 0u64, 0u64);
    for _ in 0..weeks {
        // 2,016 five-minute slots a week, each calm or fast.
        let mut caught_week = false;
        let n = probes + users;
        for i in 0..n {
            let slot_fast = rng.unit() < FAST_SHARE;
            let sz = size(&mut rng);
            let refuse = match how {
                Refuser::Random(d) => rng.unit() < d,
                Refuser::FastRegime => slot_fast,
                Refuser::LargeOnly(_) => sz > cut,
            };
            // Which requests are probes: the maker's decision above used only the size and the
            // regime, drawn the same way for probes and takers, so marking the first `probes`
            // of the week is the same as a random order.
            let probe = i < probes;
            if probe {
                caught_week |= refuse;
            } else {
                users_seen += 1;
                refused_users += refuse as u64;
            }
        }
        caught += caught_week as u32;
    }
    (caught as f64 / weeks as f64, refused_users as f64 / users_seen as f64)
}

/// The model's closed form: P(caught) = 1 - (1 - d)^k.
pub fn p_caught(d: f64, k: u32) -> f64 {
    1.0 - (1.0 - d).powi(k as i32)
}

/// Largest power of 2 at most `x` (0 for 0).
pub fn floor_pow2(x: u128) -> u128 {
    if x == 0 { 0 } else { 1u128 << (127 - x.leading_zeros()) }
}

/// D: sybil split. An inventory `V` (grid units, log-uniform 2^4..2^20) split over `n` identities
/// the most favourable way for each rule: (a) the model's power-of-2 bucket per identity: the top n-1 binary
/// digits as their own identities and the rest on the last; (b) a fixed grid: any split. Returns
/// (pow2 mean gain, pow2 max gain, grid max gain, grid split checked through the scorer and stub).
pub fn sybil(seed: u64, n: u32, trials: u32) -> (f64, f64, f64, bool) {
    let mut rng = Rng::new(seed);
    let p = params();
    let (mut sum, mut max, mut grid_max, mut scorer_ok) = (0.0, 0.0f64, 0.0f64, true);
    for t in 0..trials {
        let bits = 4.0 + 16.0 * rng.unit();
        let v = (2f64.powf(bits)) as u128;
        // (a) power-of-2 buckets.
        let single = floor_pow2(v);
        let (mut rest, mut split) = (v, 0u128);
        for _ in 0..n.saturating_sub(1) {
            let top = floor_pow2(rest);
            split += top;
            rest -= top;
        }
        split += floor_pow2(rest);
        let g = split as f64 / single as f64;
        sum += g;
        max = max.max(g);
        // (b) the grid, in base units with a random remainder, split at random across n.
        let base = v * GRID + rng.below(GRID as u64) as u128;
        let mut cuts: Vec<u128> = (0..n - 1).map(|_| (rng.unit() * base as f64) as u128).collect();
        cuts.push(0);
        cuts.push(base);
        cuts.sort();
        let parts: Vec<u128> = cuts.windows(2).map(|w| w[1] - w[0]).collect();
        let split_grid: u128 = parts.iter().map(|x| x / GRID).sum();
        grid_max = grid_max.max(split_grid as f64 / (base / GRID) as f64);
        // Through the scorer: n identities each claiming their whole floor, against one identity
        // holding the same notes; both quote everything.
        if t < 200 {
            let mut stub = TestOnlyClearStub::default();
            let mut atts = vec![];
            let mut quoted = HashMap::new();
            for (i, x) in parts.iter().enumerate() {
                let id = 100 + i as u64;
                let nf = hold(&mut rng, &mut stub, id, &[*x]);
                atts.push(attest(id, 0, nf, (x / GRID) as u64, 5));
                quoted.insert((id, ASSET), u128::MAX);
            }
            let split_score: f64 = score_snapshot(0, 1, &atts, &quoted, &|_| None, &stub, &p).counted.values().sum();
            // At most MAX_NOTES per attestation: the single identity consolidates first (its
            // attestation's self-transfer), modelled as one note of the sum.
            let mut one = TestOnlyClearStub::default();
            let merged = rng.nullifier();
            one.ledger.insert(merged, (ASSET, base, 1));
            let single_score: f64 = score_snapshot(0, 1, &[attest(1, 0, vec![merged], (base / GRID) as u64, 5)], &HashMap::from([((1, ASSET), u128::MAX)]), &|_| None, &one, &p).counted.values().sum();
            scorer_ok &= split_score <= single_score + 1e-9;
        }
    }
    (sum / trials as f64, max, grid_max, scorer_ok)
}

/// E: one inventory, many identities. One note of `v` hops to a new identity every block within
/// the window (spend, then a new note to the next key), each attesting; with and without the
/// spent check. Returns (identities that attested, counted with the check, counted without, in
/// multiples of the inventory).
pub fn hop(seed: u64, v: u128) -> (u64, f64, f64) {
    let mut rng = Rng::new(seed);
    let p = params();
    let snap_block = 1_000;
    let mut stub = TestOnlyClearStub::default();
    let mut atts = vec![];
    let mut spent_at: HashMap<Nullifier, u64> = HashMap::new();
    let mut quoted = HashMap::new();
    let n = TAU_BLOCKS;
    let mut prev: Option<Nullifier> = None;
    for i in 0..n {
        let id = 1 + i;
        let block = snap_block + i;
        if let Some(nf) = prev {
            spent_at.insert(nf, block);
        }
        let nf = hold(&mut rng, &mut stub, id, &[v]);
        atts.push(attest(id, 0, nf.clone(), (v / GRID) as u64, block));
        quoted.insert((id, ASSET), v);
        prev = Some(nf[0]);
    }
    let with = score_snapshot(0, snap_block, &atts, &quoted, &|nf| spent_at.get(nf).copied(), &stub, &p);
    let without = score_snapshot(0, snap_block, &atts, &quoted, &|_| None, &stub, &p);
    let inv = (v / GRID * GRID) as f64 * 1e-6;
    (n, with.counted.values().sum::<f64>() / inv, without.counted.values().sum::<f64>() / inv)
}

/// The whole report (markdown), deterministic for a seed.
pub fn report(seed: u64) -> String {
    let mut o = String::new();
    o.push_str(&format!("# Maker rewards measure: gaming scenarios (seed {seed}; phase 1, unpaid; local testing)\n\n"));
    o.push_str("Attestations are checked by the TEST-ONLY clear stub (not zero knowledge). no reward is paid; the scores are what a budget would split.\n\n");
    let (a0, a1, cost, vol) = self_fill(seed, 50, 1_000.0);
    o.push_str("## A. Self-filling (one maker, $2,000 held, $1,000 quoted, 7 snapshots, 50 self-fills of $1,000 a week, Base)\n\n");
    o.push_str("| | score (USD x snapshots) | what the fills cost | what a volume measure would count |\n|---|--:|--:|--:|\n");
    o.push_str(&format!("| no fills | {a0:.0} | $0 | $0 |\n| 50 self-fills | {a1:.0} | ${cost:.2} | ${vol:.0} |\n\n"));
    o.push_str(&format!("Gain from self-filling: {:.0} (the measure takes no fill as input); the fills cost ${:.2} a week.\n\n", a1 - a0, cost));
    let (worst, voided) = depth_faking(seed, 2_000);
    o.push_str("## B. Quoting depth it never intends to fill (2,000 trials, quoting 1-100x what it holds)\n\n");
    o.push_str(&format!("| largest counted / held | over-claims voided by the proof check |\n|--:|--:|\n| {worst:.4} | {:.1}% |\n\n", voided * 100.0));
    o.push_str("## C. Selective refusal: share of weeks caught at k executed probes a week (60 takers' requests a week, 20,000 weeks)\n\n");
    o.push_str("| maker | k | caught, simulated | model 1-(1-d)^k | takers' requests refused |\n|---|--:|--:|--:|--:|\n");
    for (label, how, d) in [("refuses 10% at random", Refuser::Random(0.10), 0.10), ("refuses 20% at random", Refuser::Random(0.20), 0.20), ("refuses in the fast regime (18%)", Refuser::FastRegime, FAST_SHARE), ("refuses the largest 10%", Refuser::LargeOnly(0.10), 0.10)] {
        for k in [2u32, 8] {
            let (c, r) = refusal(seed ^ k as u64, how, k, 60, 20_000);
            o.push_str(&format!("| {label} | {k} | {:.1}% | {:.1}% | {:.1}% |\n", c * 100.0, p_caught(d, k) * 100.0, r * 100.0));
        }
    }
    o.push_str("\n## D. Sybil split: score of one inventory split over n identities, against one identity (10,000 trials)\n\n");
    o.push_str("| n identities | power-of-2 buckets: mean gain | max gain | fixed grid: max gain | grid through the scorer: split <= single |\n|--:|--:|--:|--:|---|\n");
    for n in [2u32, 4, 8] {
        let (m, mx, g, ok) = sybil(seed ^ (n as u64) << 8, n, 10_000);
        o.push_str(&format!("| {n} | {:.3}x | {:.3}x | {:.3}x | {} |\n", m, mx, g, if ok { "yes" } else { "NO" }));
    }
    let (n, with, without) = hop(seed, 1_000_000_000);
    o.push_str(&format!("\n## E. One inventory for many identities ($1,000 hopping every block within tau = {} s on Base)\n\n", TAU_BLOCKS * BLOCK_S));
    o.push_str(&format!("| identities that attested | counted with the spent check | without it |\n|--:|--:|--:|\n| {n} | {with:.0}x the inventory | {without:.0}x |\n"));
    o
}
