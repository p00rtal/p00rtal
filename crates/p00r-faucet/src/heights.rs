//! Network upgrade activation heights of a Zebra configured testnet (our private Zcash chain
//! p00rpriv, `infra/zcash-private/`): the one parser of the `activation_heights` object, shared by
//! the faucet's config (`zec.activation_heights`) and the worker (`ZCASH_NETWORK=p00rpriv`,
//! `ZCASH_HEIGHTS_FILE`), so the two never build transactions for different consensus branches.
//!
//! Keys (all optional): `overwinter`, `sapling`, `blossom`, `heartwood`, `canopy` (default 1),
//! `nu5` (default 2), and `nu6`, `nu6_1`, `nu6_2`, `nu6_3`, `nu7` (default: `nu5`). Integers, as
//! JSON numbers or decimal strings. Client side: no Zcash crate (the worker and the faucet each
//! turn it into their `LocalNetwork`).

use anyhow::{Context, Result, anyhow, bail, ensure};
use serde_json::Value;
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Heights {
    pub overwinter: u32,
    pub sapling: u32,
    pub blossom: u32,
    pub heartwood: u32,
    pub canopy: u32,
    pub nu5: u32,
    pub nu6: u32,
    pub nu6_1: u32,
    pub nu6_2: u32,
    pub nu6_3: u32,
    pub nu7: u32,
}

fn height(v: &Value, k: &str, d: u32) -> Result<u32> {
    match &v[k] {
        Value::Null => Ok(d),
        Value::Number(n) => n.as_u64().and_then(|n| u32::try_from(n).ok()).with_context(|| format!("config: `{k}` must be an integer that fits a block height")),
        Value::String(t) => t.parse::<u32>().map_err(|_| anyhow!("config: `{k}` must be a decimal block height")),
        _ => bail!("config: `{k}` must be an integer"),
    }
}

impl Heights {
    /// The `activation_heights` object (null or absent: every default).
    pub fn from_json(h: &Value) -> Result<Self> {
        ensure!(h.is_null() || h.is_object(), "config: `activation_heights` must be an object");
        let nu5 = height(h, "nu5", 2)?;
        let out = Heights {
            overwinter: height(h, "overwinter", 1)?,
            sapling: height(h, "sapling", 1)?,
            blossom: height(h, "blossom", 1)?,
            heartwood: height(h, "heartwood", 1)?,
            canopy: height(h, "canopy", 1)?,
            nu5,
            nu6: height(h, "nu6", nu5)?,
            nu6_1: height(h, "nu6_1", nu5)?,
            nu6_2: height(h, "nu6_2", nu5)?,
            nu6_3: height(h, "nu6_3", nu5)?,
            nu7: height(h, "nu7", nu5)?,
        };
        let order = out.in_order();
        ensure!(order.windows(2).all(|w| w[0].1 <= w[1].1), "config: activation heights must not decrease from one upgrade to the next ({order:?})");
        Ok(out)
    }

    /// The heights from a JSON file: the faucet's own config (`zec.activation_heights`), or any
    /// object with a top-level `activation_heights`. One of the two must be there: a file without
    /// them is refused rather than read as the defaults.
    pub fn from_file(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        let v: Value = serde_json::from_str(&text).with_context(|| format!("{} is not JSON", path.display()))?;
        let h = if v["zec"]["activation_heights"].is_object() {
            &v["zec"]["activation_heights"]
        } else if v["activation_heights"].is_object() {
            &v["activation_heights"]
        } else {
            bail!("{} has neither `zec.activation_heights` (a faucet config) nor `activation_heights`", path.display());
        };
        Self::from_json(h).with_context(|| path.display().to_string())
    }

    /// Every upgrade with its height, oldest first.
    pub fn in_order(&self) -> [(&'static str, u32); 11] {
        [
            ("overwinter", self.overwinter),
            ("sapling", self.sapling),
            ("blossom", self.blossom),
            ("heartwood", self.heartwood),
            ("canopy", self.canopy),
            ("nu5", self.nu5),
            ("nu6", self.nu6),
            ("nu6_1", self.nu6_1),
            ("nu6_2", self.nu6_2),
            ("nu6_3", self.nu6_3),
            ("nu7", self.nu7),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn defaults_and_the_faucet_example() {
        let all2 = Heights { overwinter: 1, sapling: 1, blossom: 1, heartwood: 1, canopy: 1, nu5: 2, nu6: 2, nu6_1: 2, nu6_2: 2, nu6_3: 2, nu7: 2 };
        assert_eq!(Heights::from_json(&Value::Null).unwrap(), all2);
        let ex: Value = serde_json::from_str(include_str!("../../../infra/faucet/faucet.example.json")).unwrap();
        assert_eq!(Heights::from_json(&ex["zec"]["activation_heights"]).unwrap(), all2);
        let h = Heights::from_json(&json!({"nu5": "10", "nu7": 30})).unwrap();
        assert_eq!((h.nu5, h.nu6_3, h.nu7), (10, 10, 30));
        assert!(Heights::from_json(&json!({"nu5": 10, "nu6": 5})).is_err(), "decreasing");
        assert!(Heights::from_json(&json!({"nu7": -1})).is_err());
        assert!(Heights::from_json(&json!([1])).is_err());
    }

    #[test]
    fn a_file_without_heights_is_refused() {
        let d = std::env::temp_dir().join(format!("p00r-heights-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("h.json");
        std::fs::write(&f, r#"{"zec": {"activation_heights": {"nu5": 3}}}"#).unwrap();
        assert_eq!(Heights::from_file(&f).unwrap().nu7, 3);
        std::fs::write(&f, r#"{"activation_heights": {"nu5": 4}}"#).unwrap();
        assert_eq!(Heights::from_file(&f).unwrap().nu7, 4);
        std::fs::write(&f, r#"{"zec": {}}"#).unwrap();
        assert!(Heights::from_file(&f).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
}
