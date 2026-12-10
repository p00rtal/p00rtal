//! What this build is, and the startup check that it can run the role it was given.
//!
//! On box C (2026-12-08) the worker binary was rebuilt without `--features zwallet,zsync`. For
//! about 14 h the executor refused every bridge-out open (`no_receivers`, src/intentapi.rs) and
//! the house LP retried "this build has no Zcash wallet" every 15 s; nothing alarmed. Now:
//! - `p00r-worker --features` (also `--version`) prints one line with the version and the
//!   compiled features, so a build script and a gate can check a binary before and after a swap
//!   (infra/private-testnet/build-worker-box.sh, boxgates.py `features`);
//! - a role that can't work without the Zcash wallet logs one `FATAL-CONFIG` line and exits
//!   with [`EX_CONFIG`] instead of looping.

/// sysexits.h EX_CONFIG: a configuration error, not a transient one.
pub const EX_CONFIG: i32 = 78;

/// Every optional feature of the crate and whether this build has it (Cargo.toml `[features]`;
/// `simwallet` is `zwallet`'s alias and is not listed).
pub fn features() -> [(&'static str, bool); 6] {
    [
        ("privacy", cfg!(feature = "privacy")),
        ("miner", cfg!(feature = "miner")),
        ("zwallet", cfg!(feature = "zwallet")),
        ("zsync", cfg!(feature = "zsync")),
        ("cosign", cfg!(feature = "cosign")),
        ("gpu-broker", cfg!(feature = "gpu-broker")),
    ]
}

/// `p00r-worker 0.0.1 features=privacy,miner,zwallet,zsync`: one line, parsed by the build
/// script and the box gates (they look for `zwallet` in the comma list).
pub fn features_line() -> String {
    let on: Vec<&str> = features().iter().filter(|(_, on)| *on).map(|(n, _)| *n).collect();
    format!("p00r-worker {} features={}", env!("CARGO_PKG_VERSION"), if on.is_empty() { "none".to_string() } else { on.join(",") })
}

/// The `FATAL-CONFIG` reason when `role` can't do its work in this build, else None.
/// `zwallet`: whether the build has the Zcash wallet; `var`: the environment.
/// - `lp`: always needs it;
/// - `house` with `lp` in HOUSE_ROLES (the default roles include it);
/// - `executor` with an intent endpoint (INTENT_LISTEN) or RECEIVERS set: without the wallet
///   every bridge-out open is refused (`no_receivers`). ALLOW_NO_ZWALLET=1 runs it anyway (an
///   executor that only serves withdraw intents).
pub fn fatal_config(role: &str, zwallet: bool, var: impl Fn(&str) -> Option<String>) -> Option<String> {
    if zwallet {
        return None;
    }
    let set = |k: &str| var(k).is_some_and(|v| !v.trim().is_empty());
    let rebuild = "rebuild with `--features zwallet,zsync` (infra/private-testnet/build-worker-box.sh) and swap the binary";
    match role {
        "lp" => Some(format!("role lp needs the Zcash wallet and this build has none ({}); {rebuild}", features_line())),
        "house" => {
            let roles = var("HOUSE_ROLES").unwrap_or_else(|| "user,lp,poster,watcher".into());
            roles.split(',').any(|r| r.trim() == "lp").then(|| {
                format!("house runs lp (HOUSE_ROLES={roles}) and this build has no Zcash wallet ({}); {rebuild}", features_line())
            })
        }
        "executor" if (set("INTENT_LISTEN") || set("RECEIVERS")) && var("ALLOW_NO_ZWALLET").as_deref() != Some("1") => Some(format!(
            "executor with an intent endpoint or RECEIVERS would refuse every bridge-out open (no_receivers): this build has no Zcash wallet ({}); {rebuild}, or set ALLOW_NO_ZWALLET=1 to serve withdraw intents only",
            features_line()
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn envs(kv: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: BTreeMap<String, String> = kv.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        move |k| m.get(k).cloned()
    }

    #[test]
    fn the_features_line_lists_this_build() {
        let l = features_line();
        assert!(l.starts_with(&format!("p00r-worker {} features=", env!("CARGO_PKG_VERSION"))));
        assert_eq!(l.contains("zwallet"), cfg!(feature = "zwallet"));
        assert_eq!(l.lines().count(), 1);
    }

    #[test]
    fn roles_that_need_the_wallet_refuse_to_start_without_it() {
        // With the wallet: nothing to say, whatever the role.
        for r in ["lp", "house", "executor"] {
            assert_eq!(fatal_config(r, true, envs(&[("INTENT_LISTEN", "unix:/x")])), None);
        }
        // lp: always.
        assert!(fatal_config("lp", false, envs(&[])).unwrap().contains("needs the Zcash wallet"));
        // house: when lp is among its roles (the default has it).
        assert!(fatal_config("house", false, envs(&[])).is_some());
        assert!(fatal_config("house", false, envs(&[("HOUSE_ROLES", "user, lp")])).is_some());
        assert_eq!(fatal_config("house", false, envs(&[("HOUSE_ROLES", "user,poster")])), None);
        // executor: with an intent endpoint or receivers, unless told it serves withdrawals only.
        assert!(fatal_config("executor", false, envs(&[("INTENT_LISTEN", "unix:/run/p00r-intent/intent.sock")])).unwrap().contains("no_receivers"));
        assert!(fatal_config("executor", false, envs(&[("RECEIVERS", "/data/receivers")])).is_some());
        assert_eq!(fatal_config("executor", false, envs(&[("INTENT_LISTEN", " ")])), None);
        assert_eq!(fatal_config("executor", false, envs(&[])), None);
        assert_eq!(fatal_config("executor", false, envs(&[("INTENT_LISTEN", "unix:/x"), ("ALLOW_NO_ZWALLET", "1")])), None);
        // Other roles run on any build (phones verify Lane P proofs as watchers).
        for r in ["watcher", "poster", "prover", "pool-relayer", "fronter", "report"] {
            assert_eq!(fatal_config(r, false, envs(&[("INTENT_LISTEN", "unix:/x")])), None);
        }
    }
}
