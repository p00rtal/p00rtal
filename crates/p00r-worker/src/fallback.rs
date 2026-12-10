// The LP role that uses these runs only in the wallet builds (`zwallet`).
#![cfg_attr(not(feature = "zwallet"), allow(dead_code))]
//! The beneficiary's fallback claim (escrow v0.07 C-3, v0.08 M-1/M-2; `claimWithSig`).
//!
//! A worker acting for a user who paid ZEC on a **sponsored** fill (`reserveFor` /
//! `reserveWithSig`: someone else is the filler and the only claimant) hands its sponsor the
//! claim kit (src/kit.rs) and then watches the fill. If the sponsor withholds past
//! `fallbackOpensAt(fill)` (the first finalized checkpoint above `hProof`, plus
//! `sponsorHeadStart`), the beneficiary signs a `ClaimIntent` over the same claim and submits
//! `claimWithSig` itself, posting fresh bonds (when it holds ETH), or posts the intent for an
//! executor (src/intents.rs). It also replaces a sponsor claim that is challenged and
//! unanswered past stage 1 (M-2: the sponsor's bonds are forfeited, the challenger gets only its
//! own bond back). A pending or proven sponsor claim settles and pays the beneficiary anyway.
//!
//! After the fallback claim is posted the beneficiary may sell the payout with `front`; v0.08
//! dropped the no-consent sale before the claim.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Not a sponsored fill of ours, already fronted, already fallback-claimed, or over.
    NotOurs,
    /// The sponsor still has its head start (`opens_at` = 0: no finalized checkpoint above
    /// `hProof` yet).
    HeadStart { opens_at: u64 },
    /// The sponsor's claim is pending or proven: it settles and pays us.
    SponsorClaimed,
    /// Claim now (`replace`: over a challenged sponsor claim past stage 1).
    Claim { replace: bool },
    /// A challenged sponsor claim still in stage 1: the sponsor may yet answer.
    Stage1 { until: u64 },
    /// Claims are closed with no claim: the fill will expire (the sponsor's bonds burn).
    TooLate,
}

#[derive(Clone, Copy, Debug)]
pub struct FillView {
    pub reserved: bool,
    pub claim_status: u8,
    pub sponsored: bool,
    pub ours: bool,
    pub fronted: bool,
    pub fallback_done: bool,
    pub opens_at: u64,
    pub challenged_at: u64,
    pub claims_closed: bool,
}

pub fn decide(f: &FillView, respond_window: u64, now: u64) -> Step {
    if !f.reserved || !f.sponsored || !f.ours || f.fronted || f.fallback_done {
        return Step::NotOurs;
    }
    match f.claim_status {
        crate::CL_PENDING | crate::CL_PROVEN => Step::SponsorClaimed,
        crate::CL_CHALLENGED => {
            if f.opens_at == 0 || now < f.opens_at {
                Step::HeadStart { opens_at: f.opens_at }
            } else if now > f.challenged_at + respond_window {
                Step::Claim { replace: true }
            } else {
                Step::Stage1 { until: f.challenged_at + respond_window }
            }
        }
        _ if f.claims_closed => Step::TooLate,
        _ if f.opens_at == 0 || now < f.opens_at => Step::HeadStart { opens_at: f.opens_at },
        _ => Step::Claim { replace: false },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CL_CHALLENGED, CL_NONE, CL_PENDING, CL_PROVEN};

    fn v(status: u8) -> FillView {
        FillView { reserved: true, claim_status: status, sponsored: true, ours: true, fronted: false, fallback_done: false, opens_at: 1_000, challenged_at: 0, claims_closed: false }
    }

    #[test]
    fn fallback_waits_out_the_head_start_then_claims() {
        assert_eq!(decide(&FillView { opens_at: 0, ..v(CL_NONE) }, 100, 5_000), Step::HeadStart { opens_at: 0 }, "no finalized checkpoint above hProof yet");
        assert_eq!(decide(&v(CL_NONE), 100, 999), Step::HeadStart { opens_at: 1_000 });
        assert_eq!(decide(&v(CL_NONE), 100, 1_000), Step::Claim { replace: false }, "the sponsor withheld");
        assert_eq!(decide(&v(CL_PENDING), 100, 5_000), Step::SponsorClaimed);
        assert_eq!(decide(&v(CL_PROVEN), 100, 5_000), Step::SponsorClaimed);
        let ch = FillView { challenged_at: 2_000, ..v(CL_CHALLENGED) };
        assert_eq!(decide(&ch, 100, 2_100), Step::Stage1 { until: 2_100 }, "the sponsor may still answer in stage 1");
        assert_eq!(decide(&ch, 100, 2_101), Step::Claim { replace: true }, "M-2: replace an unanswered sponsor claim after stage 1");
        assert_eq!(decide(&FillView { claims_closed: true, ..v(CL_NONE) }, 100, 5_000), Step::TooLate);
        for f in [FillView { fronted: true, ..v(CL_NONE) }, FillView { sponsored: false, ..v(CL_NONE) }, FillView { fallback_done: true, ..v(CL_NONE) }, FillView { ours: false, ..v(CL_NONE) }, FillView { reserved: false, ..v(CL_NONE) }] {
            assert_eq!(decide(&f, 100, 5_000), Step::NotOurs);
        }
    }
}
