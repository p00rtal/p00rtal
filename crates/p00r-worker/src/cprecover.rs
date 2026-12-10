//! The poster's live checkpoints, read from the light client's state rather than its logs.
//!
//! A poster used to learn checkpoints only from `CheckpointPosted` logs, scanned from the
//! deployment block one `LOG_CHUNK` a round. After a restart on Base Sepolia (`LOG_CHUNK` 200)
//! the scan was far behind the head, so the poster did not know its own pending checkpoint #25:
//! nobody finalized it, and since it led under the tip the poster also never posted on top of
//! it. The light client stalled ~45 minutes, silently (docs/records/
//! RECORD-poster-restart-stall-2026-12-07.md).
//!
//! Now the poster reads `nextId`/`tipId` and walks the ids:
//! - every live checkpoint above the tip whose parent is the tip (anyone's: finalizing is
//!   permissionless and helps everyone), and every live one of its own above the tip;
//! - its own live checkpoints below the tip posted within `horizon` (a challenged one still
//!   needs its answer; a pending sibling of a finalized tip still has its bond to return);
//! - in later rounds only the ids posted since (one `nextId` read when nothing is new), with a
//!   full walk every [`FULL_EVERY`] rounds.
//!
//! Ids are assigned in posting order and `postedAt` never decreases with them, so the walk
//! down from `nextId` stops at the first checkpoint below the tip older than `horizon`, and
//! never reads more than [`MAX_IDS`] ids.

use crate::{CP_CHALLENGED, CP_PENDING, CP_PROVEN, CP_REJECTED, CP_STALE, Checkpoint, Ctx, ILightClient, Windows, checkpoint_ready, cp_terminal};
use alloy_primitives::Address;
use anyhow::Result;
use std::collections::BTreeSet;

/// The most ids one walk reads.
pub(crate) const MAX_IDS: u64 = 512;
/// Rounds between full walks (the rounds between only read the ids posted since).
pub(crate) const FULL_EVERY: u32 = 60;

/// What the poster reads of the light client in force (a trait so restarts are tested on a fake).
pub(crate) trait LcState {
    fn tip_id(&self) -> Result<u64>;
    fn next_id(&self) -> Result<u64>;
    fn checkpoint(&self, id: u64) -> Result<Checkpoint>;
    fn leader(&self, parent: u64) -> Result<u64>;
    fn proven_leader(&self, parent: u64) -> Result<u64>;
}

impl LcState for Ctx {
    fn tip_id(&self) -> Result<u64> {
        self.view(self.lc(), ILightClient::tipIdCall {})
    }
    fn next_id(&self) -> Result<u64> {
        self.view(self.lc(), ILightClient::nextIdCall {})
    }
    fn checkpoint(&self, id: u64) -> Result<Checkpoint> {
        self.cp(id)
    }
    fn leader(&self, parent: u64) -> Result<u64> {
        self.view(self.lc(), ILightClient::leaderCall { parentId: parent })
    }
    fn proven_leader(&self, parent: u64) -> Result<u64> {
        self.view(self.lc(), ILightClient::provenLeaderCall { parentId: parent })
    }
}

/// How far back (s) the walk looks below the tip: twice the longest a checkpoint can stay
/// answerable (challenged at the end of its window, answered at the end of both stages).
pub(crate) fn horizon(window: u64, w: &Windows) -> u64 {
    2 * (window + w.respond + w.late)
}

/// The poster's walk over the light client's ids (see the module docs).
#[derive(Default)]
pub(crate) struct Recovery {
    /// `nextId` at the last walk that completed (None: walk everything again).
    seen_next: Option<u64>,
    rounds: u32,
}

impl Recovery {
    /// Adds to `set` the live checkpoints the poster `me` should track now; returns those it
    /// did not have. An error leaves the walk to redo next round.
    pub(crate) fn round(&mut self, lc: &impl LcState, me: Address, now: u64, horizon: u64, set: &mut BTreeSet<u64>) -> Result<Vec<u64>> {
        self.rounds += 1;
        if self.rounds >= FULL_EVERY {
            self.rounds = 0;
            self.seen_next = None;
        }
        let next = lc.next_id()?;
        if self.seen_next == Some(next) {
            return Ok(vec![]);
        }
        let tip = lc.tip_id()?;
        // Down from the newest id: everything since the last walk, or (full walk) everything
        // above the tip and our own below it within the horizon.
        let floor = self.seen_next.unwrap_or(1).max(next.saturating_sub(MAX_IDS)).max(1);
        let mut added = vec![];
        for id in (floor..next).rev() {
            let c = lc.checkpoint(id)?;
            if id <= tip && c.postedAt.saturating_add(horizon) < now {
                break;
            }
            let ours = c.poster == me;
            let relevant = !cp_terminal(c.status) && (ours || (id > tip && c.parentId == tip));
            if relevant && set.insert(id) {
                added.push(id);
            }
        }
        added.reverse();
        self.seen_next = Some(next);
        Ok(added)
    }
}

/// Fork choice mirror (`finalizeCheckpoint`): may `id` (ready) finalize now? A sibling of the
/// finalized tip becomes Stale (bond returned). Otherwise only the parent's most-work leader
/// may, or, once the leader is out (rejected, stale, or challenged and past stage 1), the
/// parent's heaviest proven child.
pub(crate) fn may_finalize(lc: &impl LcState, id: u64, c: &Checkpoint, tip_id: u64, w: &Windows, now: u64) -> Result<bool> {
    if c.parentId != tip_id {
        return Ok(true); // becomes Stale, bond returned
    }
    let l = lc.leader(c.parentId)?;
    if l == id {
        return Ok(true);
    }
    let lead = lc.checkpoint(l)?;
    let out = lead.status == CP_REJECTED || lead.status == CP_STALE || (lead.status == CP_CHALLENGED && w.past_stage1(lead.challengedAt, now));
    Ok(out && lc.proven_leader(c.parentId)? == id)
}

/// One pass of the poster over the checkpoints it tracks.
#[derive(Default)]
pub(crate) struct Pass {
    /// Ready and allowed by fork choice: finalize now (anyone's).
    pub(crate) finalize: Vec<(u64, Checkpoint)>,
    /// Ours, challenged: answer.
    pub(crate) defend: Vec<(u64, Checkpoint)>,
    /// A live checkpoint of ours under the tip that can't finalize yet: don't post over it.
    pub(crate) own_live: Option<(u64, Checkpoint)>,
    /// Terminal: stop tracking.
    pub(crate) done: Vec<u64>,
    /// Past its window but held by fork choice: why (logged once per checkpoint).
    pub(crate) held: Vec<(u64, String)>,
}

/// Why fork choice holds a ready `id` under the tip (see [`may_finalize`]).
fn held_reason(lc: &impl LcState, id: u64, c: &Checkpoint) -> Result<String> {
    let l = lc.leader(c.parentId)?;
    let lead = lc.checkpoint(l)?;
    let pl = lc.proven_leader(c.parentId)?;
    Ok(format!(
        "not finalizing: checkpoint #{id} h={} is past its window but #{l} (status {}) leads under the tip and the proven leader is #{pl}",
        c.height, lead.status
    ))
}

pub(crate) fn pass(lc: &impl LcState, ids: &BTreeSet<u64>, me: Address, tip_id: u64, w: &Windows, window: u64, now: u64) -> Result<Pass> {
    let mut p = Pass::default();
    for &id in ids {
        let c = lc.checkpoint(id)?;
        if cp_terminal(c.status) {
            p.done.push(id); // never changes again: stop polling it
            continue;
        }
        let ours = c.poster == me;
        let defend = ours && c.status == CP_CHALLENGED;
        let ready = checkpoint_ready(&c, now, window);
        if ready && may_finalize(lc, id, &c, tip_id, w, now)? {
            p.finalize.push((id, c));
            continue;
        }
        if ready {
            p.held.push((id, held_reason(lc, id, &c)?));
        }
        if c.parentId == tip_id && ours {
            if p.own_live.is_none() {
                p.own_live = Some((id, c.clone()));
            }
            if defend {
                p.defend.push((id, c));
            }
        } else if defend {
            p.defend.push((id, c));
        }
    }
    Ok(p)
}

/// The line the poster logs, once per checkpoint, when it doesn't post because `c` is live
/// under the tip (a stall is then visible in the log).
pub(crate) fn waiting_line(id: u64, c: &Checkpoint, window: u64, w: &Windows) -> String {
    let who = if c.status == CP_CHALLENGED {
        format!("challenged, answerable until {}", w.deadline(c.challengedAt))
    } else {
        let s = if c.status == CP_PROVEN { "proven" } else if c.status == CP_PENDING { "pending" } else { "live" };
        format!("{s}, final at {}", c.postedAt.saturating_add(window))
    };
    format!("not posting: checkpoint #{id} h={} under the tip is live ({who}; poster {})", c.height, c.poster)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CP_FINAL;
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    const WINDOW: u64 = 1800;
    const W: Windows = Windows { respond: 600, late: 600 };

    /// `ZcashLightClient` in miniature: ids, tip, leader per parent, post and finalize.
    #[derive(Default)]
    struct FakeLc {
        cps: RefCell<BTreeMap<u64, Checkpoint>>,
        tip: RefCell<u64>,
        leader: RefCell<BTreeMap<u64, u64>>,
        reads: RefCell<u64>,
    }

    impl LcState for FakeLc {
        fn tip_id(&self) -> Result<u64> {
            Ok(*self.tip.borrow())
        }
        fn next_id(&self) -> Result<u64> {
            Ok(self.cps.borrow().keys().next_back().map_or(1, |k| k + 1))
        }
        fn checkpoint(&self, id: u64) -> Result<Checkpoint> {
            *self.reads.borrow_mut() += 1;
            Ok(self.cps.borrow().get(&id).cloned().unwrap_or_default())
        }
        fn leader(&self, parent: u64) -> Result<u64> {
            Ok(self.leader.borrow().get(&parent).copied().unwrap_or(0))
        }
        fn proven_leader(&self, _: u64) -> Result<u64> {
            Ok(0)
        }
    }

    impl FakeLc {
        /// A light client whose tip is #`tip` at `h` (ids 1..=tip final, one every 600 s up to `t`).
        fn at(tip: u64, h: u32, t: u64) -> Self {
            let lc = Self::default();
            for id in 0..=tip {
                let back = (tip - id) * 600;
                let c = Checkpoint { height: h - (tip - id) as u32 * 10, parentId: id.saturating_sub(1), postedAt: t - back, finalizedAt: t - back, status: CP_FINAL, ..Default::default() };
                lc.cps.borrow_mut().insert(id, c);
            }
            *lc.tip.borrow_mut() = tip;
            lc
        }
        fn post(&self, poster: Address, height: u32, now: u64) -> u64 {
            let parent = *self.tip.borrow();
            let id = self.next_id().unwrap();
            self.cps.borrow_mut().insert(id, Checkpoint { height, parentId: parent, postedAt: now, status: CP_PENDING, poster, ..Default::default() });
            self.leader.borrow_mut().entry(parent).or_insert(id);
            id
        }
        fn finalize(&self, id: u64, now: u64) {
            let mut cps = self.cps.borrow_mut();
            let c = cps.get_mut(&id).unwrap();
            assert!(c.status == CP_PENDING && now >= c.postedAt + WINDOW, "BadStatus");
            if c.parentId != *self.tip.borrow() {
                c.status = CP_STALE;
                return;
            }
            assert_eq!(self.leader.borrow().get(&c.parentId), Some(&id), "NotLeader");
            c.status = CP_FINAL;
            c.finalizedAt = now;
            *self.tip.borrow_mut() = id;
        }
        /// The poster's decision to post: no live own checkpoint under the tip and no live leader.
        fn blocker(&self) -> Option<u64> {
            let tip = *self.tip.borrow();
            let l = *self.leader.borrow().get(&tip)?;
            (!cp_terminal(self.cps.borrow()[&l].status)).then_some(l)
        }
    }

    /// One poster round after the restart: recover, pass, finalize what's due. Returns the
    /// waiting line it would log (if it doesn't post) and whether it posted.
    fn round(lc: &FakeLc, rec: &mut Recovery, set: &mut BTreeSet<u64>, me: Address, now: u64, logged: &mut BTreeSet<u64>) -> (Vec<String>, Option<u64>) {
        rec.round(lc, me, now, horizon(WINDOW, &W), set).unwrap();
        let tip = lc.tip_id().unwrap();
        let p = pass(lc, set, me, tip, &W, WINDOW, now).unwrap();
        for id in &p.done {
            set.remove(id);
        }
        for (id, _) in &p.finalize {
            lc.finalize(*id, now);
        }
        let mut lines = vec![];
        let blocker = p.own_live.as_ref().map(|(id, _)| *id).or_else(|| lc.blocker());
        match blocker {
            Some(id) => {
                if logged.insert(id) {
                    lines.push(waiting_line(id, &lc.checkpoint(id).unwrap(), WINDOW, &W));
                }
                (lines, None)
            }
            None => {
                let h = lc.checkpoint(lc.tip_id().unwrap()).unwrap().height + 147;
                (lines, Some(lc.post(me, h, now)))
            }
        }
    }

    /// The 2026-12-07 stall: our #25 pending under tip #24 h=2737
    /// when the containers were recreated. The new process finds it, logs once that it waits,
    /// finalizes it when its window ends, and posts #26 the same round.
    #[test]
    fn restart_with_own_pending_checkpoint_finalizes_it_and_posts_the_next() {
        let (me, t25) = (Address::repeat_byte(0xaa), 1_796_616_586);
        let lc = FakeLc::at(24, 2737, t25 - 900);
        assert_eq!(lc.post(me, 2737 + 100, t25), 25);
        // The restart: an empty book, ~18 min after the post.
        let (mut rec, mut set, mut logged) = (Recovery::default(), BTreeSet::new(), BTreeSet::new());
        let (lines, posted) = round(&lc, &mut rec, &mut set, me, 1_796_617_660, &mut logged);
        assert_eq!(set, BTreeSet::from([25]), "the restart knows its pending #25");
        assert_eq!(posted, None, "#25 leads under the tip: no displacing post");
        assert_eq!(lines, vec![format!("not posting: checkpoint #25 h=2837 under the tip is live (pending, final at {}; poster {me})", t25 + WINDOW)]);
        let (lines, _) = round(&lc, &mut rec, &mut set, me, t25 + WINDOW - 1, &mut logged);
        assert!(lines.is_empty(), "the wait is logged once per checkpoint");
        // Window over: finalized and the next posted in the same round.
        let (_, posted) = round(&lc, &mut rec, &mut set, me, t25 + WINDOW, &mut logged);
        assert_eq!(*lc.tip.borrow(), 25);
        assert_eq!(posted, Some(26));
        assert!(!set.contains(&25) || cp_terminal(lc.checkpoint(25).unwrap().status));
        // The next round tracks #26 from `nextId` alone (no log scan).
        round(&lc, &mut rec, &mut set, me, t25 + WINDOW + 5, &mut logged);
        assert!(set.contains(&26));
        assert!(!set.contains(&25), "final: no longer tracked");
        // Live data: #26, posted by the restarted poster itself, also waited for a hand finalize
        // (its log scan was still behind). Now it is finalized the round its window ends.
        let t26 = lc.checkpoint(26).unwrap().postedAt;
        round(&lc, &mut rec, &mut set, me, t26 + WINDOW - 1, &mut logged);
        assert_eq!(*lc.tip.borrow(), 25);
        let (_, posted) = round(&lc, &mut rec, &mut set, me, t26 + WINDOW, &mut logged);
        assert_eq!(*lc.tip.borrow(), 26, "finalized with no slack");
        assert_eq!(posted, Some(27));
    }

    /// Another poster's checkpoint under the tip: finalizing it is permissionless and unblocks
    /// everyone, so a restarted poster finalizes it too.
    #[test]
    fn restart_finalizes_another_posters_pending_checkpoint() {
        let (me, other, t) = (Address::repeat_byte(0xaa), Address::repeat_byte(0xbb), 1_000_000);
        let lc = FakeLc::at(24, 2737, t - 900);
        assert_eq!(lc.post(other, 2840, t), 25);
        let (mut rec, mut set, mut logged) = (Recovery::default(), BTreeSet::new(), BTreeSet::new());
        let (lines, posted) = round(&lc, &mut rec, &mut set, me, t + 60, &mut logged);
        assert_eq!(set, BTreeSet::from([25]));
        assert_eq!(posted, None);
        assert!(lines[0].starts_with("not posting: checkpoint #25 h=2840 under the tip is live (pending"), "{lines:?}");
        let (_, posted) = round(&lc, &mut rec, &mut set, me, t + WINDOW, &mut logged);
        assert_eq!(*lc.tip.borrow(), 25, "finalized by us");
        assert_eq!(posted, Some(26));
    }

    /// What the walk keeps: anyone's live child of the tip, our own live ones (a challenged one
    /// below the tip within the horizon too), never others' orphans or terminal ones; it stops
    /// at the horizon and reads only new ids between full walks.
    #[test]
    fn the_walk_keeps_what_the_poster_owes_and_is_bounded() {
        let (me, other, t) = (Address::repeat_byte(0xaa), Address::repeat_byte(0xbb), 10_000_000);
        let lc = FakeLc::at(40, 5000, t - 100_000);
        let hz = horizon(WINDOW, &W);
        // Below the tip: ours challenged within the horizon, ours pending beyond it, another's.
        {
            let mut cps = lc.cps.borrow_mut();
            for (id, poster, status, at) in [(38, me, CP_CHALLENGED, t - 100), (39, other, CP_PENDING, t - 50), (12, me, CP_PENDING, t - hz - 10)] {
                let c = cps.get_mut(&id).unwrap();
                (c.poster, c.status, c.postedAt) = (poster, status, at);
            }
            // Keep postedAt monotonic in id like the contract: the final ones in between too.
            for id in 13..=40 {
                let c = cps.get_mut(&id).unwrap();
                c.postedAt = c.postedAt.max(t - 200);
            }
            cps.get_mut(&40).unwrap().postedAt = t - 40;
        }
        *lc.tip.borrow_mut() = 40;
        let c41 = lc.post(other, 5100, t - 30); // other's child of the tip: kept
        lc.cps.borrow_mut().insert(42, Checkpoint { height: 5050, parentId: 39, postedAt: t - 20, status: CP_PENDING, poster: other, ..Default::default() }); // other's orphan
        let mut set = BTreeSet::new();
        let mut rec = Recovery::default();
        *lc.reads.borrow_mut() = 0;
        let added = rec.round(&lc, me, t, hz, &mut set).unwrap();
        assert_eq!(added, vec![38, c41]);
        assert!(*lc.reads.borrow() < 40, "stops at the horizon: {} reads", lc.reads.borrow());
        // Nothing new: no checkpoint read at all.
        *lc.reads.borrow_mut() = 0;
        assert!(rec.round(&lc, me, t + 5, hz, &mut set).unwrap().is_empty());
        assert_eq!(*lc.reads.borrow(), 0);
        // One new post: one read.
        let id = lc.post(me, 5110, t + 10);
        assert_eq!(rec.round(&lc, me, t + 15, hz, &mut set).unwrap(), vec![id]);
        assert_eq!(*lc.reads.borrow(), 1);
        // The pass defends the challenged one below the tip and finalizes nothing early.
        let p = pass(&lc, &set, me, 40, &W, WINDOW, t + 15).unwrap();
        assert_eq!(p.defend.iter().map(|(i, _)| *i).collect::<Vec<_>>(), vec![38]);
        assert!(p.finalize.is_empty());
        assert_eq!(p.own_live.map(|(i, _)| i), Some(id));
    }

    /// A ready checkpoint fork choice holds (another leads under the tip) is not finalized, and
    /// the pass says why.
    #[test]
    fn a_ready_checkpoint_held_by_fork_choice_is_reported() {
        let (me, other, t) = (Address::repeat_byte(0xaa), Address::repeat_byte(0xbb), 1_000_000);
        let lc = FakeLc::at(24, 2737, t - 900);
        assert_eq!(lc.post(other, 2840, t), 25); // leads
        assert_eq!(lc.post(me, 2830, t + 1), 26); // lighter sibling
        let set = BTreeSet::from([25, 26]);
        let p = pass(&lc, &set, me, 24, &W, WINDOW, t + WINDOW + 1).unwrap();
        assert_eq!(p.finalize.iter().map(|(i, _)| *i).collect::<Vec<_>>(), vec![25]);
        assert_eq!(p.held.len(), 1);
        assert_eq!(p.held[0].0, 26);
        assert!(p.held[0].1.starts_with("not finalizing: checkpoint #26 h=2830 is past its window but #25 (status 1) leads"), "{}", p.held[0].1);
    }

    #[test]
    fn the_walk_never_reads_more_than_max_ids() {
        let (me, t) = (Address::repeat_byte(0xaa), 1_000_000);
        let lc = FakeLc::at(0, 10, t);
        for k in 0..2000u64 {
            lc.post(Address::repeat_byte(0xbb), 11 + k as u32, t); // never finalized, all under #0
        }
        let mut set = BTreeSet::new();
        *lc.reads.borrow_mut() = 0;
        Recovery::default().round(&lc, me, t, 3600, &mut set).unwrap();
        assert_eq!(*lc.reads.borrow(), MAX_IDS);
        assert_eq!(set.len() as u64, MAX_IDS);
    }
}
