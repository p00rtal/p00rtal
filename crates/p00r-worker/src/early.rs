//! **Early fronting** (roadmap W7b, DECISIONS 2026-12-03). **Proof of concept only, test
//! networks only.** Stage: local testing.
//!
//! The house fronter may buy a joined entry's payout (blackpaper §5.6) **before any claim
//! exists**, once the visitor's Lane P payment has [`MIN_CONFS`] (3) confirmations on the
//! fronter's own Zcash node, instead of waiting for a final checkpoint and the Lane P proof
//! (35 to 56 minutes at the proof of concept's windows, W7). The visitor's front offer then
//! carries an **early kit** (src/kit.rs: no checkpoint, no proof, only the payer's dispute
//! record with the opening), and the fronter checks, on its own node:
//!
//! - the payment transaction is mined, between the fill's `reserveTip` and `hPay`, with at least
//!   `FRONT_EARLY_CONFS` confirmations (3; never fewer), or, **on our house-mined Zcash chain
//!   only** (DECISIONS 2026-12-09), in our node's mempool at 0 confirmations: see "0
//!   confirmations" below;
//! - the opening opens the paying action: its memo binds this fill, its tag is the kit's tag,
//!   its value is the fill amount (the memo rule, as in a dispute, src/dispute.rs);
//! - the note pays receiver `leafIndex` of the order's published receivers, which open the
//!   order's `recvRoot` (the half of the Lane P statement the memo rule leaves out).
//!
//! **Caps.** Each early front pays at most `FRONT_EARLY_MAX_ZAT` (0.1 test zZEC, the per-transfer
//! cap; lowered from 1 by DECISIONS 2026-12-08, Fronter liquidity, D3; a larger value is
//! refused at start); at most `FRONT_EARLY_DAY_CAP` (200, DECISIONS 2026-12-09; it was 50) early fronts in any 24 hours, counted
//! from the fronter's own sealed opening store. **Chains:** only local chain ids
//! ([`crate::auditview::LOCAL_CHAINS`]) and the test networks 84532 and 11155111; every mainnet
//! id ([`crate::house::MAINNETS`]) and every other id is refused, whatever the configuration.
//! Mainnet keeps final-checkpoint fronting. `FRONT_EARLY=0` turns it off.
//!
//! **0 confirmations** (DECISIONS 2026-12-09; an internal record §1.4).
//! `FRONT_EARLY_CONFS=0` is accepted only when the Zcash chain is our private one (`ZCASH_NETWORK`
//! p00rpriv, or regtest) **and** the EVM chain is 84532 or 31337 ([`ZERO_CONF_EVM`]); it is refused
//! at start anywhere else, the way src/entrykeep.rs refuses chains, and [`Policy::admit`] checks it
//! again on every front. On that chain every block is the house's: a visitor controls no hash
//! power, so a payment in our node's mempool cannot be reorged away by its payer. The fronter then
//! buys as soon as the payment is in its node's mempool, checked as a mined one is (the opening,
//! the memo binding, the receiver), with the block it will land in (the tip + 1) inside
//! `reserveTip..=hPay` (the tab's payment expires at hPay, so it is mined by then or never). The
//! residual risk, a node bug that admits a payment the miner later drops, is bounded by the 0.1
//! cap and the day cap and booked as the house's loss (the reorg rule below).
//!
//! **After the front** the fronter is the fill's only claimant, so it posts the claim:
//! - with the tab's own kit, if the visitor's tab is still open: it proves Lane P once a final
//!   checkpoint covers the payment and hands the kit to the house executor's intent endpoint
//!   (src/intentapi.rs accepts a kit for a fill our fronter holds);
//! - otherwise with the house's own proof (feature `zwallet`): `FRONT_EARLY_TAB_SECS` (60) after
//!   the first usable final checkpoint, it opens the note with the opening it already holds,
//!   builds the witness from its own node and proves (src/lanep.rs `prove_claim`).
//!
//! **The risk is the house's.** A reorg deeper than the confirmations that drops the payment for
//! good (the node's own "no such transaction", past `hPay`, on two rounds: the LP's rule,
//! src/lpguard.rs) leaves a fill nobody can claim: the price is booked as a loss in the journal
//! and logged with the fill id only, never an address. At a payer hash share q = 0.01 the loss
//! probability per front is 1.3e-5 (DECISIONS 2026-12-03); on our closed chain, mined by the
//! house, q is about 0.

use alloy_primitives::U256;
use anyhow::{Context, Result, ensure};
use serde_json::Value;

/// The fewest confirmations an early front accepts (DECISIONS 2026-12-03) on every chain but our
/// house-mined one ([`zero_conf_allowed`]).
pub const MIN_CONFS: u32 = 3;
/// The EVM chains a 0-confirmation early front may run on (DECISIONS 2026-12-09): the private
/// testnet's Base Sepolia and a local anvil. Never 11155111, never a mainnet id.
pub const ZERO_CONF_EVM: [u64; 2] = [84_532, 31_337];
/// The `ZCASH_NETWORK` names of our private, house-mined Zcash chain (src/zwallet.rs
/// `PRIVATE_NAMES`); unset or `regtest` is the local regtest chain.
pub const PRIVATE_ZCASH: [&str; 2] = ["p00rpriv", "private"];
/// The early-front day cap by default (DECISIONS 2026-12-09: 200; it was 50).
pub const DAY_CAP: u64 = 200;
/// The largest early front: 0.1 test zZEC, the per-transfer cap (DECISIONS 2026-12-08, D3; it was 1).
pub const MAX_FRONT_ZAT: u64 = 10_000_000;
/// The test networks early fronting runs on besides the local chains: Base Sepolia, Sepolia.
pub const TEST_NETWORKS: [u64; 2] = [84_532, 11_155_111];
/// How long the house waits for the tab's proof after a covering final checkpoint, by default.
pub const TAB_SECS: u64 = 60;
const DAY: u64 = 86_400;

/// Whether `ZCASH_NETWORK` (None: unset) names our private Zcash chain or regtest: a chain only the
/// house mines.
pub fn private_zcash(network: Option<&str>) -> bool {
    match network.map(str::trim) {
        None | Some("regtest") => true,
        Some(n) => PRIVATE_ZCASH.contains(&n),
    }
}

/// Whether an early front may take a payment at fewer than [`MIN_CONFS`] confirmations (down to
/// 0, in the mempool): only on our house-mined Zcash chain (`private_zcash`) with the EVM chain
/// 84532 or 31337, and never a mainnet id.
pub fn zero_conf_allowed(evm_chain: u64, private_zcash: bool) -> bool {
    private_zcash && ZERO_CONF_EVM.contains(&evm_chain) && !crate::house::MAINNETS.contains(&evm_chain)
}

/// Whether early fronting may run on `chain`: a local chain id or a listed test network, and
/// never a mainnet id.
pub fn chain_allowed(chain: u64) -> bool {
    !crate::house::MAINNETS.contains(&chain) && (crate::auditview::LOCAL_CHAINS.contains(&chain) || TEST_NETWORKS.contains(&chain))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub confs: u32,
    /// Our house-mined Zcash chain with 84532 or 31337 ([`zero_conf_allowed`]): fewer than
    /// [`MIN_CONFS`] confirmations may be accepted.
    pub house_chain: bool,
    pub max_zat: u64,
    pub day_cap: usize,
    /// Seconds after the first usable final checkpoint that the house waits for the tab's kit
    /// before it proves itself.
    pub tab_secs: u64,
}

impl Policy {
    /// The policy on `chain`, or None where early fronting is off (`FRONT_EARLY=0`) or refused
    /// (every chain id outside [`chain_allowed`]).
    /// (`ZCASH_NETWORK` decides whether fewer than [`MIN_CONFS`] may be allowed.)
    pub fn from_env(chain: u64) -> Result<Option<Self>> {
        Self::from_vars(chain, |k| std::env::var(k).ok())
    }

    pub fn from_vars(chain: u64, var: impl Fn(&str) -> Option<String>) -> Result<Option<Self>> {
        let on = var("FRONT_EARLY").is_none_or(|v| v.trim() != "0");
        if !on || !chain_allowed(chain) {
            return Ok(None);
        }
        let house_chain = zero_conf_allowed(chain, private_zcash(var("ZCASH_NETWORK").as_deref()));
        let n = |k: &str, d: u64| -> Result<u64> { var(k).filter(|v| !v.trim().is_empty()).map(|v| v.trim().parse::<u64>().with_context(|| k.to_string())).transpose().map(|v| v.unwrap_or(d)) };
        let confs = u32::try_from(n("FRONT_EARLY_CONFS", u64::from(MIN_CONFS))?).context("FRONT_EARLY_CONFS")?;
        ensure!(
            confs >= MIN_CONFS || house_chain,
            "FRONT_EARLY_CONFS={confs} refused on EVM chain {chain} with ZCASH_NETWORK={}: fewer than {MIN_CONFS} confirmations only on our house-mined Zcash chain (p00rpriv or regtest) with EVM chain 84532 or 31337 (DECISIONS 2026-12-09)",
            var("ZCASH_NETWORK").unwrap_or_else(|| "regtest".into())
        );
        let max_zat = n("FRONT_EARLY_MAX_ZAT", MAX_FRONT_ZAT)?;
        ensure!(max_zat > 0 && max_zat <= MAX_FRONT_ZAT, "FRONT_EARLY_MAX_ZAT must be 1 to {MAX_FRONT_ZAT} (0.1 test zZEC)");
        let day_cap = usize::try_from(n("FRONT_EARLY_DAY_CAP", DAY_CAP)?).context("FRONT_EARLY_DAY_CAP")?;
        Ok(Some(Self { confs, house_chain, max_zat, day_cap, tab_secs: n("FRONT_EARLY_TAB_SECS", TAB_SECS)? }))
    }

    /// Whether a payment still in our node's mempool may be bought (0 confirmations).
    pub fn takes_mempool(&self) -> bool {
        self.confs == 0 && self.house_chain
    }

    /// Whether an early front at `price` may go ahead now, or why not.
    pub fn admit(&self, chain: u64, confs: u32, price: U256, fronts_last_day: usize) -> std::result::Result<(), String> {
        if !chain_allowed(chain) {
            return Err(format!("early fronting is refused on chain {chain} (mainnet keeps final-checkpoint fronting)"));
        }
        if confs < MIN_CONFS && !(self.house_chain && ZERO_CONF_EVM.contains(&chain)) {
            return Err(format!("{confs} confirmations: fewer than {MIN_CONFS} only on our house-mined Zcash chain with EVM chain 84532 or 31337 (chain {chain})"));
        }
        if confs < self.confs {
            return Err(format!("the payment has {confs} of {} confirmations on our node", self.confs));
        }
        if price > U256::from(self.max_zat) {
            return Err(format!("above the early-front cap ({price} zat; at most {})", self.max_zat));
        }
        if fronts_last_day >= self.day_cap {
            return Err(format!("the house's cap of {} early fronts a day is reached", self.day_cap));
        }
        Ok(())
    }
}

/// Confirmations of a transaction mined at `mined` when the node's tip is `tip` (1 in its own
/// block; 0 if the tip is below it, as during a reorg).
pub fn confirmations(tip: u32, mined: u32) -> u32 {
    if tip >= mined { tip - mined + 1 } else { 0 }
}

/// How many of the opening store's records are early fronts bought in the 24 hours before `now`.
pub fn fronts_last_day<'a>(records: impl IntoIterator<Item = &'a Value>, now: u64) -> usize {
    records.into_iter().filter(|r| r["early"].as_bool() == Some(true) && r["at"].as_u64().is_some_and(|t| t + DAY > now)).count()
}

/// A held early front's payment, looked up again every round.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Held {
    /// Mined, unmined for now, or no usable answer: keep it.
    Holding,
    /// Gone for good: definitely unknown to our node past `hPay`, on two rounds.
    Lost,
}

/// What our node says about the payment (src/lpguard.rs `TxSeen`, which only `zwallet` builds have).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seen {
    Mined(u32),
    /// In the node's mempool.
    Pending,
    /// The node's own "no such transaction": a definite answer.
    Missing,
    /// No answer or another error: we know nothing.
    Unknown,
}

/// [`Seen`] from `Zcash::lookup_tx`'s answer (src/lpguard.rs `tx_seen`, for every build).
pub fn seen_of<E>(r: std::result::Result<Option<Value>, E>) -> Seen {
    match r {
        Ok(Some(tx)) => match tx["height"].as_u64().and_then(|h| u32::try_from(h).ok()) {
            Some(h) => Seen::Mined(h),
            None => Seen::Pending,
        },
        Ok(None) => Seen::Missing,
        Err(_) => Seen::Unknown,
    }
}

/// What the fronter's watch between rounds compares (src/fronter.rs `watch_between`): where our
/// node has the payment, and for a mined one the tip (each block is one more confirmation). A
/// payment in the mempool or missing does not change with the tip.
pub fn payment_state(tip: Option<u32>, seen: &Seen) -> String {
    match seen {
        Seen::Mined(h) => format!("mined {h} tip {}", tip.map_or("?".into(), |t| t.to_string())),
        Seen::Pending => "mempool".into(),
        Seen::Missing => "missing".into(),
        Seen::Unknown => "unknown".into(),
    }
}

/// Whether the watch evaluates an offer now: a new offer, or one whose payment's state on our
/// node changed since we last looked. An unreadable node ("unknown") never wakes it.
pub fn wakes(new: bool, last: Option<&String>, state: &str) -> bool {
    new || (state != "unknown" && last.is_none_or(|l| l != state))
}

/// The LP's rule for a payment that is not mined (src/lpguard.rs `unmined`), applied to the
/// payment an early front bought: only a definite "not found" past `hPay`, seen on two rounds,
/// is a loss; a mined or pending payment resets the count, an RPC error leaves it.
pub fn watch(seen: &Seen, z_tip: u32, h_pay: u32, misses: &mut u32) -> Held {
    match seen {
        Seen::Unknown => Held::Holding,
        Seen::Missing if z_tip > h_pay => {
            *misses = misses.saturating_add(1);
            if *misses >= 2 { Held::Lost } else { Held::Holding }
        }
        Seen::Missing | Seen::Pending | Seen::Mined(_) => {
            *misses = 0;
            Held::Holding
        }
    }
}

/// The log line of a booked loss: the fill and the amount, never an address.
pub fn loss_line(fill_id: U256, zat: &str) -> String {
    let zat: String = zat.chars().filter(char::is_ascii_digit).take(30).collect();
    format!(
        "fronted fill #{fill_id}: its payment left our node's chain (a reorg deeper than the early front's confirmations) and expired; nobody can claim it, so the {} tzat paid is booked as the house's loss",
        if zat.is_empty() { "0" } else { &zat }
    )
}

/// What the fronter's node says about an early kit's payment.
#[cfg(feature = "zwallet")]
pub struct Paying {
    /// The block it is mined in, or for a payment still in the mempool the block it can land in
    /// next (our tip + 1).
    pub mined: u32,
    /// 0 for a payment in the mempool.
    pub confs: u32,
}

/// Where a payment our node knows sits: mined at a height, or in its mempool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Where {
    Mined(u32),
    Mempool,
}

/// The block a payment is judged at, and its confirmations, from where our node has it and our
/// tip; None for a mempool payment when `mempool_ok` is false (fewer than 3 confirmations only on
/// our house-mined chain: [`Policy::takes_mempool`]).
pub fn judged_at(w: Where, tip: u32, mempool_ok: bool) -> Option<(u32, u32)> {
    match w {
        Where::Mined(h) => Some((h, confirmations(tip, h))),
        Where::Mempool if mempool_ok => Some((tip.saturating_add(1), 0)),
        Where::Mempool => None,
    }
}

/// Checks an early kit's payment on our own node (see the module docs): Ok(Ok(..)) when it
/// holds, Ok(Err(why)) when it doesn't (yet), Err on an RPC failure. With `mempool_ok` (0
/// confirmations on our house-mined chain only) a payment still in the node's mempool is checked
/// from its raw transaction, as the block it lands in next (the tip + 1).
#[cfg(feature = "zwallet")]
pub fn check_payment(z: &crate::rpc::Zcash, f: &crate::Fill, binding: alloy_primitives::B256, recv_root: alloy_primitives::B256, k: &crate::kit::ClaimKit, mempool_ok: bool) -> Result<std::result::Result<Paying, String>> {
    use crate::lpguard::{TxSeen, tx_seen};
    let Some(p) = k.dispute.as_ref().and_then(crate::dispute::Paid::from_json) else { return Ok(Err("no dispute record in the early kit".into())) };
    let Some(opening) = p.opening_bytes() else { return Ok(Err("no opening in the dispute record".into())) };
    if p.fill_id != k.fill_id || p.tag != k.tag || p.lane != crate::LANE_P {
        return Ok(Err("the dispute record is for another fill, tag or lane".into()));
    }
    let found = z.lookup_tx(&p.txid);
    let raw_hex = found.as_ref().ok().and_then(|t| t.as_ref()).and_then(|t| t["hex"].as_str().map(str::to_string));
    let at = match tx_seen(found) {
        TxSeen::Mined(h) => Where::Mined(h),
        TxSeen::Pending => Where::Mempool,
        TxSeen::Missing => return Ok(Err("the payment is not on our node (neither mined nor in its mempool)".into())),
        TxSeen::Unknown(e) => anyhow::bail!("our node: {e}"),
    };
    let tip = z.tip()?;
    let Some((mined, confs)) = judged_at(at, tip, mempool_ok) else { return Ok(Err("the payment is not mined on our node".into())) };
    if mined < f.reserveTip || mined > f.hPay {
        return Ok(Err(match at {
            Where::Mined(_) => format!("the payment is mined at {mined}, outside {}..={}", f.reserveTip, f.hPay),
            Where::Mempool => format!("the payment is in our mempool but the next block {mined} is outside {}..={}", f.reserveTip, f.hPay),
        }));
    }
    let net = crate::zwallet::Net::from_env()?;
    let fields = match at {
        Where::Mined(_) => {
            let mut chain = crate::lanep::IronwoodChain::default();
            chain.block(z, net, mined)?.iter().find(|t| t.txid == p.txid).and_then(|t| t.actions.get(p.index as usize).cloned())
        }
        Where::Mempool => {
            let raw = alloy_primitives::hex::decode(raw_hex.context("getrawtransaction hex")?)?;
            let parsed = zcash_primitives::transaction::Transaction::read(&raw[..], net.branch(mined))?;
            parsed.ironwood_bundle().and_then(|b| b.actions().get(p.index as usize)).map(p00r_memo::ActionFields::from)
        }
    };
    let Some(fields) = fields else {
        return Ok(Err("the paying action is not in its transaction".into()));
    };
    let s = crate::PaymentStatement { fillBinding: binding, paymentTag: k.tag, amount: f.amount, ..Default::default() };
    if let Err(why) = crate::dispute::check_shielded_action(&fields, &opening, &s) {
        return Ok(Err(format!("the opening does not hold: {why}")));
    }
    let note = p00r_memo::check_memo_binding(&fields, &p00r_memo::Opening(opening), &binding.0).map_err(|e| anyhow::anyhow!("{e}"))?;
    let Some(set) = crate::lanep::ShieldedReceivers::load(recv_root) else { return Ok(Err("the order's receivers are not published here (RECEIVERS)".into())) };
    let Some((addr, _, _)) = set.leaf(f.leafIndex) else { return Ok(Err("leaf out of range".into())) };
    if addr.to_raw_address_bytes() != note.recipient().to_raw_address_bytes() {
        return Ok(Err(format!("the note does not pay receiver {} of the order", f.leafIndex)));
    }
    Ok(Ok(Paying { mined, confs }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Seen as TxSeen;
    use serde_json::json;

    fn vars(kv: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: std::collections::BTreeMap<String, String> = kv.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        move |k| m.get(k).cloned()
    }

    fn pol() -> Policy {
        Policy::from_vars(31337, vars(&[])).unwrap().unwrap()
    }

    #[test]
    fn defaults_are_the_decided_ones() {
        // 3 confirmations unless set; the day cap 200 (DECISIONS 2026-12-09; it was 50). ZCASH_NETWORK
        // unset is regtest, a house-mined chain, and 31337 a local anvil: 0 may be set there.
        assert_eq!(pol(), Policy { confs: 3, house_chain: true, max_zat: 10_000_000, day_cap: 200, tab_secs: 60 });
    }

    #[test]
    fn refused_on_every_mainnet_id_whatever_the_config() {
        for chain in crate::house::MAINNETS {
            assert!(!chain_allowed(chain), "{chain}");
            assert_eq!(Policy::from_vars(chain, vars(&[("FRONT_EARLY", "1")])).unwrap(), None, "{chain}");
            assert!(pol().admit(chain, 10, U256::from(1), 0).unwrap_err().contains("refused on chain"), "{chain}");
        }
        // Unknown ids are refused too: only the local ids and the two test networks.
        for chain in [0u64, 5, 17000, 8453, 1_882_206_321] {
            assert_eq!(Policy::from_vars(chain, vars(&[])).unwrap(), None, "{chain}");
        }
        for chain in crate::auditview::LOCAL_CHAINS.into_iter().chain(TEST_NETWORKS) {
            assert!(Policy::from_vars(chain, vars(&[])).unwrap().is_some(), "{chain}");
        }
        assert_eq!(Policy::from_vars(84_532, vars(&[("FRONT_EARLY", "0")])).unwrap(), None, "off by config");
    }

    #[test]
    fn three_confirmations_and_never_fewer() {
        let p = pol();
        assert_eq!(confirmations(100, 100), 1);
        assert_eq!(confirmations(102, 100), 3);
        assert_eq!(confirmations(99, 100), 0, "a tip below the block (a reorg) is no confirmation");
        assert!(p.admit(31337, confirmations(101, 100), U256::from(1), 0).unwrap_err().contains("2 of 3 confirmations"));
        assert!(p.admit(31337, confirmations(102, 100), U256::from(1), 0).is_ok());
        let testnet = [("FRONT_EARLY_CONFS", "2"), ("ZCASH_NETWORK", "testnet")];
        assert!(Policy::from_vars(31337, vars(&testnet)).is_err(), "fewer than 3 is refused at start off our chain");
        assert_eq!(Policy::from_vars(31337, vars(&[("FRONT_EARLY_CONFS", "6")])).unwrap().unwrap().confs, 6);
    }

    /// DECISIONS 2026-12-09: 0 confirmations only on our house-mined Zcash chain (p00rpriv or
    /// regtest) with EVM chain 84532 or 31337; refused at start on every other pair, and by
    /// `admit` on every front whatever the policy says.
    #[test]
    fn zero_confirmations_only_on_the_house_mined_chain() {
        // The allowed pairs.
        for (chain, net) in [(84_532u64, Some("p00rpriv")), (84_532, Some("private")), (31_337, Some("regtest")), (31_337, None), (84_532, Some("regtest"))] {
            let mut kv = vec![("FRONT_EARLY_CONFS", "0")];
            if let Some(n) = net {
                kv.push(("ZCASH_NETWORK", n));
            }
            let p = Policy::from_vars(chain, vars(&kv)).unwrap().unwrap();
            assert!(p.house_chain && p.takes_mempool(), "{chain} {net:?}");
            assert_eq!(p.confs, 0);
            assert!(p.admit(chain, 0, U256::from(1), 0).is_ok(), "{chain} {net:?}: a payment in the mempool");
            assert!(p.admit(chain, 1, U256::from(1), 0).is_ok());
        }
        // The public Zcash testnet (or any other name) on an allowed EVM chain: refused at start.
        for net in ["testnet", "test", "mainnet", "main", ""] {
            let e = Policy::from_vars(84_532, vars(&[("FRONT_EARLY_CONFS", "0"), ("ZCASH_NETWORK", net)])).unwrap_err().to_string();
            assert!(e.contains("house-mined Zcash chain") && e.contains("84532 or 31337"), "{net}: {e}");
            let p = Policy::from_vars(84_532, vars(&[("ZCASH_NETWORK", net)])).unwrap().unwrap();
            assert!(!p.house_chain && !p.takes_mempool(), "{net}: 3 confirmations there");
        }
        // Our chain, but an EVM chain other than 84532 and 31337: refused at start.
        for chain in [11_155_111u64, 1_882_206_322, 31_338] {
            if !chain_allowed(chain) {
                continue;
            }
            let e = Policy::from_vars(chain, vars(&[("FRONT_EARLY_CONFS", "0"), ("ZCASH_NETWORK", "p00rpriv")])).unwrap_err().to_string();
            assert!(e.contains(&format!("EVM chain {chain}")), "{chain}: {e}");
            assert!(!Policy::from_vars(chain, vars(&[("ZCASH_NETWORK", "p00rpriv")])).unwrap().unwrap().house_chain, "{chain}");
        }
        assert!(Policy::from_vars(11_155_111, vars(&[("FRONT_EARLY_CONFS", "1"), ("ZCASH_NETWORK", "p00rpriv")])).is_err(), "1 is fewer than 3 too");
        // Mainnet ids: early fronting is off whatever is set, and zero_conf_allowed is false.
        for chain in crate::house::MAINNETS {
            assert!(!zero_conf_allowed(chain, true), "{chain}");
            assert_eq!(Policy::from_vars(chain, vars(&[("FRONT_EARLY_CONFS", "0"), ("ZCASH_NETWORK", "p00rpriv")])).unwrap(), None, "{chain}");
        }
        // `admit` refuses fewer than 3 on any other chain, even with a policy that allows it.
        let p = Policy::from_vars(84_532, vars(&[("FRONT_EARLY_CONFS", "0"), ("ZCASH_NETWORK", "p00rpriv")])).unwrap().unwrap();
        assert!(p.admit(11_155_111, 0, U256::from(1), 0).unwrap_err().contains("fewer than 3"));
        assert!(p.admit(8453, 2, U256::from(1), 0).unwrap_err().contains("refused on chain"));
        let off = Policy { house_chain: false, ..p };
        assert!(off.admit(84_532, 0, U256::from(1), 0).unwrap_err().contains("fewer than 3"), "not our chain: 0 is refused");
        assert!(off.admit(84_532, 2, U256::from(1), 0).is_err());
        // The caps hold at 0 confirmations too.
        assert!(p.admit(84_532, 0, U256::from(10_000_001u64), 0).unwrap_err().contains("cap"));
        assert!(p.admit(84_532, 0, U256::from(1), 200).unwrap_err().contains("200 early fronts a day"));
        // The block a mempool payment is judged at: the tip + 1, with 0 confirmations; only if allowed.
        assert_eq!(judged_at(Where::Mempool, 100, true), Some((101, 0)));
        assert_eq!(judged_at(Where::Mempool, 100, false), None);
        assert_eq!(judged_at(Where::Mined(99), 100, false), Some((99, 2)));
        assert_eq!(judged_at(Where::Mempool, u32::MAX, true), Some((u32::MAX, 0)));
        assert!(private_zcash(None) && private_zcash(Some("regtest")) && private_zcash(Some(" p00rpriv ")));
        assert!(!private_zcash(Some("testnet")) && !private_zcash(Some("")));
    }

    #[cfg(feature = "zwallet")]
    #[test]
    fn private_names_are_the_wallets() {
        assert_eq!(PRIVATE_ZCASH, crate::zwallet::PRIVATE_NAMES);
    }

    /// The fronter's watch between rounds wakes an offer when it is new or its payment moved on
    /// our node; an RPC error never wakes it.
    #[test]
    fn the_watch_wakes_on_a_change_only() {
        let ok = |h: Option<u64>| -> std::result::Result<Option<Value>, String> { Ok(Some(match h { Some(h) => json!({"height": h}), None => json!({"height": -1}) })) };
        assert_eq!(seen_of(ok(Some(7))), Seen::Mined(7));
        assert_eq!(seen_of(ok(None)), Seen::Pending, "zebrad's mempool answer has no usable height");
        assert_eq!(seen_of::<String>(Ok(None)), Seen::Missing);
        assert_eq!(seen_of::<String>(Err("down".into())), Seen::Unknown);
        let st = |s: &Seen, tip| payment_state(Some(tip), s);
        let mem = st(&Seen::Pending, 10);
        assert_eq!(mem, st(&Seen::Pending, 11), "the tip does not change a mempool payment");
        assert!(wakes(true, None, ""), "a new offer");
        assert!(wakes(false, None, &mem), "first look at a waiting payment");
        assert!(!wakes(false, Some(&mem), &mem));
        assert!(wakes(false, Some(&mem), &st(&Seen::Mined(11), 11)), "mined");
        assert!(wakes(false, Some(&st(&Seen::Mined(11), 11)), &st(&Seen::Mined(11), 12)), "one more block");
        assert!(!wakes(false, Some(&mem), "unknown"), "an RPC error never wakes");
        assert!(!wakes(false, Some(&String::new()), ""), "an offer with no early payment waits for its round");
    }

    #[test]
    fn caps_per_front_and_per_day() {
        let p = pol();
        assert!(p.admit(84_532, 3, U256::from(10_000_000u64), 0).is_ok(), "exactly 0.1 test zZEC");
        assert!(p.admit(84_532, 3, U256::from(10_000_001u64), 0).unwrap_err().contains("cap"));
        assert!(p.admit(84_532, 3, U256::from(100_000_000u64), 0).is_err(), "1 test zZEC, the old cap, is refused");
        assert!(p.admit(84_532, 3, U256::from(1), 199).is_ok());
        assert!(p.admit(84_532, 3, U256::from(1), 200).unwrap_err().contains("200 early fronts a day"));
        assert!(Policy::from_vars(31337, vars(&[("FRONT_EARLY_MAX_ZAT", "10000001")])).is_err(), "above 0.1 test zZEC is refused at start");
        assert!(Policy::from_vars(31337, vars(&[("FRONT_EARLY_MAX_ZAT", "100000000")])).is_err(), "the old 1 test zZEC too");
        assert!(Policy::from_vars(31337, vars(&[("FRONT_EARLY_MAX_ZAT", "0")])).is_err());
        let cap0 = Policy::from_vars(31337, vars(&[("FRONT_EARLY_DAY_CAP", "0")])).unwrap().unwrap();
        assert!(cap0.admit(31337, 3, U256::from(1), 0).is_err(), "a cap of 0 fronts nothing");
        // The day is the 24 hours before now, from the store's records.
        let now = 1_000_000;
        let recs = [
            json!({"early": true, "at": now - 10}),
            json!({"early": true, "at": now - DAY + 1}),
            json!({"early": true, "at": now - DAY}),
            json!({"early": false, "at": now}),
            json!({"paid": "5"}),
        ];
        assert_eq!(fronts_last_day(&recs, now), 2);
    }

    /// A reorg deeper than the confirmations: the payment vanishes from our node. Held while it
    /// might come back (before hPay, an RPC error, back in the mempool), lost only when the node
    /// says "not found" past hPay twice; then the loss is booked without a panic and logged
    /// without an address.
    #[test]
    fn a_deep_reorg_is_a_booked_loss() {
        let mut misses = 0;
        assert_eq!(watch(&TxSeen::Mined(100), 103, 130, &mut misses), Held::Holding);
        assert_eq!(watch(&TxSeen::Missing, 104, 130, &mut misses), Held::Holding, "before hPay it may be mined again");
        assert_eq!(watch(&TxSeen::Pending, 120, 130, &mut misses), Held::Holding, "back in the mempool");
        assert_eq!(watch(&TxSeen::Unknown, 131, 130, &mut misses), Held::Holding, "an RPC error is not a loss");
        assert_eq!(watch(&TxSeen::Missing, 131, 130, &mut misses), Held::Holding, "once past hPay: look again");
        assert_eq!(watch(&TxSeen::Missing, 132, 130, &mut misses), Held::Lost);
        // A re-mined payment resets the count.
        let mut m2 = 1;
        assert_eq!(watch(&TxSeen::Mined(129), 131, 130, &mut m2), Held::Holding);
        assert_eq!(m2, 0);
        // Odd inputs never panic.
        let mut m3 = u32::MAX;
        let _ = watch(&TxSeen::Missing, u32::MAX, 0, &mut m3);
        let _ = watch(&TxSeen::Missing, 0, u32::MAX, &mut m3);
        let line = loss_line(U256::from(7), "2842874");
        assert!(line.contains("#7") && line.contains("2842874 tzat") && line.contains("loss"), "{line}");
        assert!(!line.contains("0x"), "no address in the loss line: {line}");
        let odd = loss_line(U256::MAX, "0xdeadbeef not a number");
        assert!(!odd.contains("0x"), "{odd}");
        assert!(loss_line(U256::ZERO, "").contains("the 0 tzat"));
    }
}
