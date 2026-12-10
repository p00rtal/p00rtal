//! The end of the demo's run in the worker (roadmap A12e, DECISIONS 2026-12-01). The setting and
//! its parser are the faucet crate's (`p00r_faucet::runend`): `RUN_ENDS_AT`, unix seconds, which
//! the deploy writes as the escrow's deploy time + `VERIFIER_RUN` (30 days). After it the attested
//! dispute verifier is close to its `expiresAt`, past which every open challenge wins, so:
//!
//! | role | at `RUN_ENDS_AT` |
//! |------|------------------|
//! | `user` (the activity bot) | opens no new offers; its open ones expire and are reclaimed |
//! | `lp` | reserves no new fills and publishes no quote; reserved fills are paid, claimed, settled |
//! | `adversary` (the drill, F22) | posts nothing false; still finalizes and sweeps |
//! | `poster`, `watcher`, `prover` (the attesters), `pool-relayer`, every other role | unchanged |
//!
//! On the Base test network (84532) `user` and `lp` refuse to start without the setting (F22).
//!
//! The worker compares the setting with the chain's time (the latest block's timestamp), the clock
//! the verifier's `expiresAt` is read against. `RUN_ENDS_AT` comes from the environment, else from
//! the deployment file's `runEndsAt` (STATE), so a worker pointed at the deploy's addresses file
//! needs nothing more. `RUN_END_WARN_HOURS` (default 24): one warning that long before.

pub use p00r_faucet::runend::{RunEnd, Switch};

/// What a role stops at the run's end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stops {
    /// The role starts nothing the verifier's end could hurt: it runs on.
    Nothing,
    BotOffers,
    LpReserves,
    /// The adversary drill (roadmap F22): no false post, reserve or grief challenge.
    FalsePosts,
}

/// The Base test network, where the demo runs against the attested verifier.
pub const BASE_TEST_NETWORK: u64 = 84532;

impl Stops {
    pub fn of(role: &str) -> Self {
        match role {
            "user" => Stops::BotOffers,
            "lp" => Stops::LpReserves,
            "adversary" => Stops::FalsePosts,
            _ => Stops::Nothing,
        }
    }

    pub fn what(self) -> &'static str {
        match self {
            Stops::Nothing => "",
            Stops::BotOffers => "the activity bot opens no new offers",
            Stops::LpReserves => "the LP reserves no new fills (fills already reserved are paid, claimed and settled)",
            Stops::FalsePosts => "the adversary drill posts nothing false (no checkpoint, challenge, reserve or claim; it still finalizes and sweeps)",
        }
    }
}

/// Roadmap F22: on the Base test network `user` and `lp` start only with a run end, so the house
/// can't open or reserve past the attested verifier's expiry by an operator's omission.
pub fn require(role: &str, chain_id: u64, run: Option<RunEnd>) -> anyhow::Result<()> {
    let needs = matches!(Stops::of(role), Stops::BotOffers | Stops::LpReserves);
    anyhow::ensure!(
        !(needs && chain_id == BASE_TEST_NETWORK && run.is_none()),
        "the {role} role refuses to start on chain {chain_id} without RUN_ENDS_AT (unix seconds; the deploy's runEndsAt in STATE, or the environment): the attested verifier's run ends, and past it every open challenge wins"
    );
    Ok(())
}

/// One role's gate: whether it may start new work now.
pub struct Gate {
    stops: Stops,
    switch: Switch,
}

impl Gate {
    pub fn new(role: &str, run: Option<RunEnd>) -> Self {
        let stops = Stops::of(role);
        Gate { stops, switch: Switch::new(if stops == Stops::Nothing { None } else { run }) }
    }

    /// May this role start new work at chain time `now`? Logs the warning and the switch once
    /// each (through `log`); always true for a role that stops nothing.
    pub fn may_start(&self, now: u64, log: impl FnOnce(String)) -> bool {
        !self.switch.ended(now, self.stops.what(), log)
    }
}

/// `RUN_ENDS_AT` from the environment, else the deployment file's `runEndsAt` (a number or a
/// decimal string); `RUN_END_WARN_HOURS` from the environment.
pub fn load(state: &serde_json::Value) -> anyhow::Result<Option<RunEnd>> {
    let env = std::env::var("RUN_ENDS_AT").ok().filter(|v| !v.trim().is_empty());
    let file = match &state["runEndsAt"] {
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::String(s) => Some(s.clone()),
        _ => None,
    };
    RunEnd::parse(env.or(file).as_deref(), std::env::var("RUN_END_WARN_HOURS").ok().as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const END: u64 = 1_800_000_000;
    const RUN: Option<RunEnd> = Some(RunEnd { ends_at: END, warn_secs: 6 * 3600 });

    /// Roadmap A12e: the bot opens offers before the end and none from it on, with one warning
    /// and one line at the switch.
    #[test]
    fn the_bot_stops_opening_at_the_end() {
        let g = Gate::new("user", RUN);
        let lines = RefCell::new(vec![]);
        let log = |l: String| lines.borrow_mut().push(l);
        assert!(g.may_start(END - 7 * 3600, log), "a day before: opens");
        assert!(g.may_start(END - 3600, log), "inside the warning: still opens");
        assert!(!g.may_start(END, log), "at the end: no new offer");
        assert!(!g.may_start(END + 86_400, log));
        let lines = lines.into_inner();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].starts_with("WARNING the demo's run ends in 1 h 00 min") && lines[0].contains("the activity bot opens no new offers"), "{}", lines[0]);
        assert!(lines[1].contains("RUN_ENDS_AT=1800000000") && lines[1].contains("the activity bot opens no new offers"), "{}", lines[1]);
    }

    /// The LP reserves before the end and not after it (what it reserved still settles: only
    /// `reserve` and the quote sit behind the gate in `Lp::round`).
    #[test]
    fn the_lp_stops_reserving_at_the_end() {
        let g = Gate::new("lp", RUN);
        let lines = RefCell::new(vec![]);
        let log = |l: String| lines.borrow_mut().push(l);
        assert!(g.may_start(END - 1, log));
        assert!(!g.may_start(END, log));
        assert!(lines.into_inner().last().unwrap().contains("the LP reserves no new fills"));
    }

    /// Roadmap F22: the adversary drill posts no false checkpoint, claim, reserve or grief
    /// challenge from the run's end on (the verifier's end would let a grief challenge win); it
    /// still finalizes and sweeps what it holds.
    #[test]
    fn the_adversary_stops_false_posts_at_the_end() {
        let g = Gate::new("adversary", RUN);
        assert_eq!(Stops::of("adversary"), Stops::FalsePosts);
        let lines = RefCell::new(vec![]);
        let log = |l: String| lines.borrow_mut().push(l);
        assert!(g.may_start(END - 1, log));
        assert!(!g.may_start(END, log));
        assert!(lines.into_inner().last().unwrap().contains("the adversary drill posts nothing false"));
    }

    /// Roadmap F22: on the Base test network (84532) `user` and `lp` refuse to start without
    /// `RUN_ENDS_AT`; other chains, other roles and a set end start as before.
    #[test]
    fn user_and_lp_need_the_setting_on_the_base_test_network() {
        for role in ["user", "lp"] {
            let e = require(role, BASE_TEST_NETWORK, None).unwrap_err().to_string();
            assert!(e.contains("RUN_ENDS_AT") && e.contains("84532"), "{role}: {e}");
            assert!(require(role, BASE_TEST_NETWORK, RUN).is_ok(), "{role} with the setting");
            assert!(require(role, 31337, None).is_ok(), "{role} on a local chain");
        }
        for role in ["poster", "watcher", "prover", "adversary", "executor", "pool-relayer"] {
            assert!(require(role, BASE_TEST_NETWORK, None).is_ok(), "{role}");
        }
    }

    /// The poster, the watchers and the attesters (the `prover` role) keep running past the end,
    /// so every open fill and challenge settles; so does every other role, the pool relayer too.
    #[test]
    fn poster_watchers_and_attesters_run_on() {
        for role in ["poster", "watcher", "prover", "executor", "fronter", "miner", "house", "pool-relayer", "fold-keeper"] {
            let g = Gate::new(role, RUN);
            assert_eq!(Stops::of(role), Stops::Nothing, "{role}");
            assert!(g.may_start(END + 30 * 86_400, |l| panic!("{role} logged {l}")), "{role}");
        }
        // No setting: nothing stops.
        assert!(Gate::new("user", None).may_start(u64::MAX, |_| panic!("no line without RUN_ENDS_AT")));
    }

    #[test]
    fn the_setting_from_the_deployment_file() {
        // The environment is not set in the test run (RUN_ENDS_AT would win over the file).
        if std::env::var("RUN_ENDS_AT").is_ok() {
            return;
        }
        assert_eq!(load(&serde_json::json!({})).unwrap(), None);
        assert_eq!(load(&serde_json::json!({"runEndsAt": 1_800_000_000u64})).unwrap().unwrap().ends_at, END);
        assert_eq!(load(&serde_json::json!({"runEndsAt": "1800000000"})).unwrap().unwrap().ends_at, END);
        assert!(load(&serde_json::json!({"runEndsAt": "30 days"})).is_err());
    }
}
