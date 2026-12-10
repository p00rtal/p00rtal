//! The maker rewards measure, **attested, honoured depth x time** (`an internal record`
//! §4; DECISIONS 2026-12-05 "p00l liquidity design accepted", item 2), as a deterministic
//! scorer. **Phase 1: no on-chain rewards; the measure runs unpaid.** Stage: local testing.
//!
//! **No zero knowledge yet.** The attestation's proof is checked through [`Verifier`]. Its one
//! implementation is [`sim::TestOnlyClearStub`]: a **TEST-ONLY stub that reads note values in
//! the clear** from the simulation's ledger. It proves nothing and hides nothing. The statement a
//! real verifier must check (over the p00l's note commitments, with `crates/p00r-stark`) is
//! specified in `an internal record` §4 and is not built.
//!
//! **The measure, per epoch:**
//! 1. **Snapshots** at random blocks, unannounced. Within `tau_blocks` a maker that wants to be
//!    counted sends, per asset, an [`Attestation`] under an identity key fresh for the epoch: the
//!    nullifiers of at most [`MAX_NOTES`] notes and a claimed amount `units x grid` (the asset's
//!    grid unit `g`), with a proof that the notes are in the p00l's tree, are of that asset,
//!    belong to the key, and sum to at least the claim.
//! 2. **Counted depth** at a snapshot, per identity and asset: min(claimed, the largest size the
//!    maker quoted within the band of the reference at that snapshot, as a blinded request saw
//!    it). Holding without quoting counts 0; quoting more than it holds counts what it holds.
//! 3. **Spent check**: an attestation whose nullifier appears on chain at or before
//!    `snapshot block + tau_blocks + 2`, or that shares a nullifier with another attestation of
//!    the snapshot, counts 0. So one inventory hopping between identities is counted once.
//! 4. **Honour**: probes (requests indistinguishable from takers', a few executed) during the
//!    epoch; one refusal, unpaid quote or late refund forfeits the identity's whole epoch.
//! 5. **Score** = the sum over snapshots of counted depth in USD at the snapshot's reference. Fills
//!    and fees are not inputs: self-filling cannot move it.
//!
//! **Why a fixed grid, not powers of 2.** The model proposed power-of-2 buckets. Measured here
//! ([`sim::report`], scenario D), a power-of-2 floor lets one inventory split across identities
//! score up to about 2x (sum of floors of parts > floor of the sum). A fixed grid per asset has
//! floor(a) + floor(b) <= floor(a + b), so splitting never gains; the maker still chooses how much
//! to claim (any multiple of `g` up to its holding), so one that wants to reveal less claims a
//! round power-of-2 multiple and gives up the difference.

use std::collections::{HashMap, HashSet};

/// At most this many notes per attestation (the statement's size; RECORD §4).
pub const MAX_NOTES: usize = 4;

pub type Nullifier = [u8; 32];
/// An identity key fresh for the epoch (its id).
pub type Identity = u64;

/// One identity's claim for one asset at one snapshot.
#[derive(Clone, Debug, PartialEq)]
pub struct Attestation {
    pub identity: Identity,
    pub snapshot: u64,
    pub asset: u32,
    pub nullifiers: Vec<Nullifier>,
    /// The claim, in grid units of the asset.
    pub units: u64,
    /// The block the attestation was received at.
    pub at_block: u64,
    pub proof: Vec<u8>,
}

/// Checks an attestation's proof. The real one verifies the zero-knowledge statement of RECORD
/// §4 (not built); its one implementation is the simulation's TEST-ONLY clear stub.
pub trait Verifier {
    fn verify(&self, a: &Attestation, grid: u128) -> bool;
}

/// The measure's settings.
#[derive(Clone, Debug)]
pub struct Params {
    pub tau_blocks: u64,
    /// The grid unit per asset (base units).
    pub grid: HashMap<u32, u128>,
    /// USD per base unit per asset at the snapshot's reference.
    pub usd: HashMap<u32, f64>,
}

/// Why an attestation counted 0 (for the measuring workers' counts; never published per maker).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Void {
    BadProof,
    TooManyNotes,
    Late,
    Early,
    UnknownAsset,
    SharedNullifier,
    SpentInWindow,
}

/// One snapshot's counted depth (USD) per identity, and what was voided.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SnapshotScore {
    pub counted: HashMap<Identity, f64>,
    pub voided: HashMap<Void, u32>,
}

/// Scores one snapshot taken at `snap_block`. `quoted[(identity, asset)]` is the largest size (base
/// units) the identity quoted within the band at the snapshot (absent: 0); `spent(nf)` is the
/// block a nullifier appeared on chain, if it did.
pub fn score_snapshot(snap: u64, snap_block: u64, atts: &[Attestation], quoted: &HashMap<(Identity, u32), u128>, spent: &dyn Fn(&Nullifier) -> Option<u64>, v: &dyn Verifier, p: &Params) -> SnapshotScore {
    let mut out = SnapshotScore::default();
    let mut seen: HashMap<Nullifier, u32> = HashMap::new();
    for a in atts.iter().filter(|a| a.snapshot == snap) {
        for nf in a.nullifiers.iter().collect::<HashSet<_>>() {
            *seen.entry(*nf).or_default() += 1;
        }
    }
    let mut claimed: HashMap<(Identity, u32), u128> = HashMap::new();
    for a in atts.iter().filter(|a| a.snapshot == snap) {
        let void = if a.nullifiers.is_empty() || a.nullifiers.len() > MAX_NOTES || a.nullifiers.iter().collect::<HashSet<_>>().len() != a.nullifiers.len() {
            Some(Void::TooManyNotes)
        } else if a.at_block < snap_block {
            Some(Void::Early)
        } else if a.at_block > snap_block + p.tau_blocks {
            Some(Void::Late)
        } else if !p.grid.contains_key(&a.asset) || !p.usd.contains_key(&a.asset) {
            Some(Void::UnknownAsset)
        } else if a.nullifiers.iter().any(|nf| seen[nf] > 1) {
            Some(Void::SharedNullifier)
        } else if a.nullifiers.iter().any(|nf| spent(nf).is_some_and(|b| b <= snap_block + p.tau_blocks + 2)) {
            Some(Void::SpentInWindow)
        } else if !v.verify(a, p.grid[&a.asset]) {
            Some(Void::BadProof)
        } else {
            None
        };
        match void {
            Some(k) => *out.voided.entry(k).or_default() += 1,
            None => *claimed.entry((a.identity, a.asset)).or_default() += a.units as u128 * p.grid[&a.asset],
        }
    }
    for ((id, asset), c) in claimed {
        let q = quoted.get(&(id, asset)).copied().unwrap_or(0);
        *out.counted.entry(id).or_default() += c.min(q) as f64 * p.usd[&asset];
    }
    out
}

/// An epoch: the snapshots' counted depth summed; an identity with any refused probe scores 0.
pub fn score_epoch(snaps: &[SnapshotScore], probes: &[(Identity, bool)]) -> HashMap<Identity, f64> {
    let refused: HashSet<Identity> = probes.iter().filter(|(_, ok)| !ok).map(|(i, _)| *i).collect();
    let mut out: HashMap<Identity, f64> = HashMap::new();
    for s in snaps {
        for (id, c) in &s.counted {
            *out.entry(*id).or_default() += if refused.contains(id) { 0.0 } else { *c };
        }
    }
    out
}

pub mod sim;

#[cfg(test)]
mod tests;
