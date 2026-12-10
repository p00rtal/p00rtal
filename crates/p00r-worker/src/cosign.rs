//! Split spend authority for the LP float (feature `cosign`; an internal record
//! and v0.2). **A prototype at local testing.** Nothing here talks to a network yet.
//!
//! The float lives in the **Ironwood** pool. Its spend authorizing key `ask` exists only as
//! 2-of-3 FROST shares (ZIP 312, FROST(Pallas, BLAKE2b-512), re-randomized):
//! - one on the worker box;
//! - one on the **standby**, a second always-on worker: the owner's other LP box, or a second
//!   VPS at another provider. It co-signs every payment and takes over as coordinator when the
//!   box stops sending heartbeats ([`Failover`]);
//! - one in the owner's phone, which signs only when the box or the standby is down, and for
//!   recovery. No payment waits for the phone while both workers are up (v0.2's G0 and G-phone).
//!
//! A thief with live root on the box gets one share, the full viewing key and the EVM claim
//! key. One share can't sign. Any two devices sign, so losing one device, the box included,
//! loses nothing.
//!
//! **Keys** ([`deal`]): the owner's app is the dealer at pairing. It draws a fresh `ask`, splits
//! it, draws `nk` and `rivk`, and keeps no copy of `ask`. The group key is normalised to an even
//! ỹ, since Orchard requires `ak` with ỹ = 0 (reddsa's `EvenY`). The full viewing key
//! `ak ‖ nk ‖ rivk` goes to every device: it is needed to build, check and scan, and it can't
//! spend. Production would use FROST's DKG (`keys::dkg`) so that no dealer ever holds `ask`.
//!
//! **A payment** ([`Coordinator`], on the box):
//! 1. The box builds the Ironwood bundle as a PCZT: the float note in, the fill's payment out
//!    with memo `fill_memo(fillBinding)`, change back to the float, every output encrypted to
//!    the float's own OVK.
//! 2. It computes the v6 shielded sighash, signs its dummy spends and asks one co-signer.
//! 3. FROST's randomizer is the PCZT spend's `alpha`. `rk = ak + [alpha]G` is a public input of
//!    the proof, so `alpha` is fixed before signing. The sighash commits to `rk`, so FROST's
//!    binding factors commit to `alpha`. The co-signer checks `rk` itself.
//! 4. The two shares are aggregated into one RedPallas `SpendAuth` signature, which
//!    `apply_signature` verifies against `rk`. Then come the proof, the binding signature and the
//!    v6 transaction.
//!
//! **The co-signer's check** ([`Signer::sign`]) uses only what it computes itself, from the PCZT
//! and from its own view of the fill (its own RPCs; [`FillView`]):
//! - every spend is a note of this float, or a zero-value dummy (nullifier, `rk`, `cv_net`);
//! - every output decrypts with the float's OVK to the note its commitment says;
//! - a payment pays exactly the fill's receiver its amount, with the fill's memo;
//! - every other output is change to the float itself, or a zero-value dummy;
//! - the fee is exactly ZIP 317's;
//! - the sighash it computes is the message it signs;
//! - the expiry is at most `hPay`;
//! - the fill is reserved, ours (the LP's claim address) and sponsored to `LP_BENEFICIARY`, within
//!   the limits and paid only once;
//! - it is not tripped.
//!
//! **The fake-order defence.** A box that withholds a claim trips the co-signer
//! ([`Signer::claim_withheld`]), and the beneficiary's fallback claim (src/fallback.rs) takes
//! the zZEC. A sweep pays only the owner's address that was fixed in the co-signer at pairing.
//!
//! **Nonces** are kept in memory only and are taken out before use. A co-signer that restarts
//! drops them and makes new commitments. A commitment is never signed with twice.
//!
//! **Paid at most once with two coordinators.** Each signer records the sighash it signed for
//! each fill, durably when it has a log ([`Signer::with_log`]), and refuses any other
//! transaction for that fill. It signs the same transaction again, so the standby can finish a
//! payment the box started and died in. Any two 2-of-3 quorums share a signer, so no two
//! different transactions for one fill both get two shares. This holds only while no signer's
//! record rolls back (a restored disk or VM snapshot): the drills test it.
//!
//! **Pre-signed sweeps.** A sweep of a mined float note to the owner's address can be signed
//! ahead with expiry 0 (no expiry): it stays valid until the note is spent, and whoever
//! broadcasts it only moves the float to the owner. A payment can't be pre-signed (its sighash
//! commits to the fill's receiver, amount and memo), and the check refuses a payment with no
//! expiry.
//!
//! **Not built yet:**
//! - the wire format (the PCZT encoding of the `pczt` crate) and the onion channel;
//! - the co-signer's RPC reads and the leaf check behind [`FillView`];
//! - note scanning and witnesses for the float (src/zsync.rs has the scanning stack);
//! - the box's payer switch-over, and the heartbeat channel behind [`Failover`];
//! - more than one real spend per payment (a float of many notes is merged first);
//! - the app side.
//!
//! **Unaudited:** re-randomized FROST is outside NCC's audit of frost-core, and the RedPallas
//! ciphersuite is reddsa 0.5.2's `frost` feature. Both need an audit before mainnet.

// Only the `cosign` build calls this; the CLI entry point is `cosign-demo`.
#![cfg_attr(not(test), allow(dead_code))]

use alloy_primitives::{Address, B256, U256};
use anyhow::{Context, Result, anyhow, bail, ensure};
use orchard::{
    Address as ZAddress, Note,
    bundle::BundleVersion,
    keys::{FullViewingKey, OutgoingViewingKey, Scope},
    pczt::Bundle as Pczt,
    primitives::redpallas::{self, SpendAuth},
    value::NoteValue,
};
use reddsa05::frost::redpallas as frost;
use frost::keys::EvenY;
use std::collections::BTreeMap;
use zcash_primitives::transaction::{
    Authorization, TransactionData,
    sighash::{PrecomputedSighashData, SignableInput},
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId},
    value::ZatBalance,
};

/// Devices that hold a share. The identifiers are FROST's, 1 to 3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Device {
    Box = 1,
    /// A second always-on worker that stands by (module docs).
    Standby = 2,
    /// The owner's phone: substitute and recovery only.
    Phone = 3,
}

impl Device {
    pub fn id(self) -> frost::Identifier {
        frost::Identifier::try_from(self as u16).expect("1-3 are valid identifiers")
    }
}

pub const MAX_SIGNERS: u16 = 3;
pub const MIN_SIGNERS: u16 = 2;
/// ZIP 317: 5,000 zat a logical action, at least 2.
pub const MARGINAL_FEE: u64 = 5_000;

fn os_rng() -> rand_core06::OsRng {
    rand_core06::OsRng
}

fn std_rng() -> Result<rand::rngs::StdRng> {
    <rand::rngs::StdRng as rand::SeedableRng>::try_from_rng(&mut rand::rngs::SysRng).map_err(|e| anyhow!("os rng: {e}"))
}

/// The float's public half: its full viewing key and FROST's public key package.
#[derive(Clone)]
pub struct Float {
    pub fvk: FullViewingKey,
    pub pubkeys: frost::keys::PublicKeyPackage,
}

impl Float {
    /// The float's receiving address (an Ironwood receiver; a UA's Orchard-typecode item).
    pub fn address(&self) -> ZAddress {
        self.fvk.address_at(0u32, Scope::External)
    }
    pub fn change_address(&self) -> ZAddress {
        self.fvk.address_at(0u32, Scope::Internal)
    }
    pub fn ovk(&self) -> OutgoingViewingKey {
        self.fvk.to_ovk(Scope::External)
    }
}

/// The dealer (the owner's app at pairing): a fresh 2-of-3 float. Returns the public half and
/// one key package per device. `ask` itself is never formed outside FROST's dealer function.
pub fn deal() -> Result<(Float, BTreeMap<Device, frost::keys::KeyPackage>)> {
    use ff::{Field, PrimeField};
    let ids = [Device::Box.id(), Device::Standby.id(), Device::Phone.id()];
    for _ in 0..16 {
        let (shares, pubkeys) = frost::keys::generate_with_dealer(MAX_SIGNERS, MIN_SIGNERS, frost::keys::IdentifierList::Custom(&ids), os_rng())
            .map_err(|e| anyhow!("FROST dealer: {e}"))?;
        let even = pubkeys.has_even_y();
        let pubkeys = pubkeys.into_even_y(Some(even));
        let mut rng = std_rng()?;
        let mut fvk_bytes = [0u8; 96];
        fvk_bytes[..32].copy_from_slice(&pubkeys.verifying_key().serialize().map_err(|e| anyhow!("group key: {e}"))?);
        fvk_bytes[32..64].copy_from_slice(&pasta_curves::pallas::Base::random(&mut rng).to_repr());
        fvk_bytes[64..].copy_from_slice(&pasta_curves::pallas::Scalar::random(&mut rng).to_repr());
        // from_bytes refuses an ak with odd ỹ and an ivk of 0 or ⊥; the latter is negligible, so retry.
        let Some(fvk) = FullViewingKey::from_bytes(&fvk_bytes) else { continue };
        let mut kps = BTreeMap::new();
        for (dev, id) in [Device::Box, Device::Standby, Device::Phone].into_iter().zip(ids) {
            let share = shares.get(&id).context("dealer share")?.clone().into_even_y(Some(even));
            kps.insert(dev, frost::keys::KeyPackage::try_from(share).map_err(|e| anyhow!("key package: {e}"))?);
        }
        return Ok((Float { fvk, pubkeys }, kps));
    }
    bail!("no valid full viewing key in 16 draws")
}

/// The fill as the co-signer reads it from its own RPCs (two EVM sources; the receiver resolved
/// from the order's `recvRoot` leaf by the co-signer itself).
#[derive(Clone, Debug)]
pub struct FillView {
    pub chain_id: u64,
    pub escrow: Address,
    pub fill_id: U256,
    pub filler: Address,
    pub beneficiary: Address,
    pub amount: u64,
    pub receiver: ZAddress,
    pub h_pay: u32,
    pub reserved: bool,
}

impl FillView {
    pub fn key(&self) -> (u64, Address, U256) {
        (self.chain_id, self.escrow, self.fill_id)
    }
    /// The escrow's `fillBinding(fillId)`, recomputed as the watchers do (SPEC A2).
    pub fn binding(&self) -> B256 {
        let f = crate::Fill { filler: self.filler, beneficiary: self.beneficiary, ..Default::default() };
        crate::fill_binding_of(self.chain_id, self.escrow, self.fill_id, &f)
    }
}

/// What a spend is for.
#[derive(Clone, Debug)]
pub enum Purpose {
    /// Pay a reserved fill.
    Pay(FillView),
    /// Sweep to the owner's address (the fund-cap sweep, `--retire`, a lost-device recovery).
    Sweep { to: ZAddress, amount: u64 },
}

/// The co-signer's fixed settings, set at pairing (never taken from the box).
#[derive(Clone, Debug)]
pub struct Policy {
    /// The LP's filler address (its EVM claim key).
    pub filler: Address,
    /// `LP_BENEFICIARY`: fills must be sponsored to it, so the fallback claim can take the zZEC.
    pub beneficiary: Address,
    /// The owner's own Ironwood address, the only sweep destination.
    pub owner: ZAddress,
    pub min_fill: u64,
    pub max_fill: u64,
    /// Co-signed fills whose claim is not yet posted, in zat, at most this.
    pub outstanding_cap: u64,
}

/// One signing request from the coordinator.
pub struct Request<'a> {
    pub pczt: &'a Pczt,
    pub branch: BranchId,
    pub expiry: u32,
    pub purpose: Purpose,
    pub package: frost::SigningPackage,
}

/// The shielded sighash of a v6 transaction that carries only this Ironwood bundle.
struct Effects;
impl Authorization for Effects {
    type TransparentAuth = zcash_transparent::builder::Unauthorized;
    type SaplingAuth = sapling_crypto::bundle::Authorized;
    type OrchardAuth = orchard::bundle::EffectsOnly;
}

pub fn sighash(pczt: &Pczt, branch: BranchId, expiry: u32) -> Result<[u8; 32]> {
    let eff = pczt.extract_effects::<ZatBalance>().map_err(|e| anyhow!("PCZT effects: {e:?}"))?.context("empty Ironwood bundle")?;
    let tx = TransactionData::<Effects>::from_parts_v6(branch, 0, BlockHeight::from_u32(expiry), None, None, None, Some(eff));
    let pre = PrecomputedSighashData::new_zip244(tx).map_err(|_| anyhow!("not a ZIP 244 transaction"))?;
    Ok(*pre.signature_hash(&SignableInput::Shielded).as_ref())
}

/// ZIP 317's conventional fee for an Ironwood-only transaction of `actions` actions.
pub fn fee_for(actions: usize) -> u64 {
    MARGINAL_FEE * actions.max(2) as u64
}

/// What the check found, for the caller's log.
#[derive(Debug, PartialEq, Eq)]
pub struct Checked {
    pub spent: u64,
    pub paid: u64,
    pub change: u64,
    pub fee: u64,
    pub alpha: [u8; 32],
}

/// A share holder: the box, the standby or the owner's phone. The same check runs on each.
pub struct Signer {
    pub device: Device,
    key: frost::keys::KeyPackage,
    pub float: Float,
    pub policy: Policy,
    /// Commitment bytes -> nonces; in memory only, taken out before use.
    nonces: BTreeMap<Vec<u8>, frost::round1::SigningNonces>,
    /// Fills co-signed: amount, whether their claim is posted, and the sighash signed.
    cosigned: BTreeMap<(u64, Address, U256), (u64, bool, [u8; 32])>,
    tripped: Option<String>,
    /// The append-only record on disk, when there is one.
    log: Option<std::path::PathBuf>,
}

impl Signer {
    pub fn new(device: Device, key: frost::keys::KeyPackage, float: Float, policy: Policy) -> Self {
        Signer { device, key, float, policy, nonces: BTreeMap::new(), cosigned: BTreeMap::new(), tripped: None, log: None }
    }

    /// Keeps the record in an append-only file, fsynced before a share leaves the signer, and
    /// replays it now: a restarted signer still refuses a second transaction for a fill and stays
    /// tripped.
    pub fn with_log(mut self, path: &std::path::Path) -> Result<Self> {
        if let Ok(text) = std::fs::read_to_string(path) {
            for (n, line) in text.lines().enumerate() {
                let f: Vec<&str> = line.split(' ').collect();
                let key = |i: usize| -> Result<(u64, Address, U256)> {
                    Ok((f.get(i).context("chain")?.parse()?, f.get(i + 1).context("escrow")?.parse()?, U256::from_str_radix(f.get(i + 2).context("fill")?, 10)?))
                };
                match f.first().copied() {
                    Some("s") => {
                        let h = unhex32(f.get(5).context("sighash")?)?;
                        self.cosigned.insert(key(1)?, (f.get(4).context("amount")?.parse()?, false, h));
                    }
                    Some("p") => self.claim_posted(key(1)?),
                    Some("w") => self.claim_withheld(key(1)?),
                    _ => bail!("{}: line {} is not a record", path.display(), n + 1),
                }
            }
        }
        self.log = Some(path.to_path_buf());
        Ok(self)
    }

    fn append(&self, line: String) -> Result<()> {
        let Some(path) = &self.log else { return Ok(()) };
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
        f.write_all(format!("{line}\n").as_bytes())?;
        f.sync_all()?;
        Ok(())
    }

    pub fn tripped(&self) -> Option<&str> {
        self.tripped.as_deref()
    }

    /// Round 1: a fresh commitment (FROST preprocessing; the box may cache a few).
    pub fn commit(&mut self) -> Result<frost::round1::SigningCommitments> {
        let (n, c) = frost::round1::commit(self.key.signing_share(), &mut os_rng());
        self.nonces.insert(c.serialize().map_err(|e| anyhow!("commitment: {e}"))?, n);
        Ok(c)
    }

    /// The box withheld this fill's claim past the sponsor head start: stop co-signing.
    pub fn claim_withheld(&mut self, fill: (u64, Address, U256)) {
        if self.cosigned.contains_key(&fill) {
            self.tripped = Some(format!("the claim of fill {} on chain {} was withheld", fill.2, fill.0));
            if let Err(e) = self.append(format!("w {} {} {}", fill.0, fill.1, fill.2)) {
                eprintln!("cosign: the record could not be written: {e}");
            }
        }
    }

    pub fn claim_posted(&mut self, fill: (u64, Address, U256)) {
        if let Some(e) = self.cosigned.get_mut(&fill) {
            if !e.1 {
                e.1 = true;
                if let Err(e) = self.append(format!("p {} {} {}", fill.0, fill.1, fill.2)) {
                    eprintln!("cosign: the record could not be written: {e}");
                }
            }
        }
    }

    fn outstanding(&self) -> u64 {
        self.cosigned.values().filter(|(_, claimed, _)| !claimed).map(|(a, _, _)| a).sum()
    }

    /// The check (module docs), with no side effects.
    pub fn check(&self, r: &Request) -> Result<Checked> {
        if let Some(t) = &self.tripped {
            bail!("tripped: {t}");
        }
        let b = r.pczt;
        ensure!(*b.bundle_version() == BundleVersion::ironwood_v3(), "not an Ironwood bundle");
        let msg = sighash(b, r.branch, r.expiry)?;
        ensure!(r.package.message() == &msg[..], "the signing package's message is not the sighash of this PCZT");

        let fvk = &self.float.fvk;
        let ovks = [fvk.to_ovk(Scope::External), fvk.to_ovk(Scope::Internal)];
        let (mut spent, mut paid, mut change, mut alpha, mut real_spends) = (0u64, 0u64, 0u64, None, 0usize);
        let mut payment_seen = false;
        for (i, a) in b.actions().iter().enumerate() {
            let s = a.spend();
            s.verify_nullifier(Some(fvk)).map_err(|e| anyhow!("action {i}: spend: {e}"))?;
            s.verify_rk(Some(fvk)).map_err(|e| anyhow!("action {i}: rk: {e}"))?;
            a.verify_cv_net().map_err(|e| anyhow!("action {i}: value commitment: {e}"))?;
            a.output().verify_note_commitment(s).map_err(|e| anyhow!("action {i}: output: {e}"))?;
            let v = s.value().context("spend value")?.inner();
            if v > 0 {
                real_spends += 1;
                spent += v;
                alpha = *s.alpha();
            }
            let out_v = a.output().value().context("output value")?.inner();
            if out_v == 0 {
                continue; // padding: moves nothing
            }
            let to = a.output().recipient().context("output recipient")?;
            let rec = ovks
                .iter()
                .find_map(|k| a.recover_output_with_ovk(k, *b.bundle_version()).ok().flatten())
                .with_context(|| format!("action {i}: the output is not readable with the float's OVK"))?;
            ensure!(rec.1 == to && rec.0.value().inner() == out_v, "action {i}: the ciphertext is not the committed note");
            if fvk.scope_for_address(&to).is_some() {
                change += out_v;
                continue;
            }
            ensure!(!payment_seen, "action {i}: a second payment output");
            payment_seen = true;
            match &r.purpose {
                Purpose::Pay(f) => {
                    ensure!(to == f.receiver, "action {i}: pays someone other than the fill's receiver");
                    ensure!(out_v == f.amount, "action {i}: pays {out_v} zat, the fill is {} zat", f.amount);
                    ensure!(rec.2 == p00r_memo::fill_memo(&f.binding().0), "action {i}: the memo is not this fill's binding");
                }
                Purpose::Sweep { to: dest, amount } => {
                    ensure!(*dest == self.policy.owner && to == self.policy.owner, "action {i}: a sweep pays only the owner's address");
                    ensure!(out_v == *amount, "action {i}: sweeps {out_v} zat, asked {amount}");
                }
            }
            paid += out_v;
        }
        ensure!(real_spends == 1, "{real_spends} real spends; this prototype signs exactly one");
        ensure!(payment_seen, "no payment output");
        let fee = spent.checked_sub(paid + change).context("outputs exceed the spend")?;
        ensure!(fee == fee_for(b.actions().len()), "fee {fee} zat, ZIP 317 says {}", fee_for(b.actions().len()));
        let vb = i64::try_from(*b.value_sum()).map_err(|_| anyhow!("value sum"))?;
        ensure!(vb == fee as i64, "value balance {vb} is not the fee {fee}");

        if let Purpose::Pay(f) = &r.purpose {
            ensure!(f.reserved, "fill {} is not reserved", f.fill_id);
            ensure!(f.filler == self.policy.filler, "fill {} is not ours (filler {})", f.fill_id, f.filler);
            ensure!(f.beneficiary == self.policy.beneficiary, "fill {} is sponsored to {}, not LP_BENEFICIARY", f.fill_id, f.beneficiary);
            ensure!(r.expiry != 0, "a payment with no expiry (0) stays valid after hPay");
            ensure!(r.expiry <= f.h_pay, "expiry {} is past hPay {}", r.expiry, f.h_pay);
            ensure!((self.policy.min_fill..=self.policy.max_fill).contains(&f.amount), "fill amount {} is outside the limits", f.amount);
            match self.cosigned.get(&f.key()) {
                // The same transaction again (the standby finishing what the box started).
                Some((_, _, h)) => ensure!(*h == msg, "fill {} was already co-signed once, for another transaction", f.fill_id),
                None => ensure!(self.outstanding() + f.amount <= self.policy.outstanding_cap, "co-signed fills without a posted claim would exceed the cap"),
            }
        }
        use ff::PrimeField;
        let alpha = alpha.context("the real spend has no alpha")?.to_repr();
        Ok(Checked { spent, paid, change, fee, alpha })
    }

    /// Round 2, after the check. The nonces of the commitment named in the package are taken
    /// out first, so they can never sign twice.
    pub fn sign(&mut self, r: &Request) -> Result<frost::round2::SignatureShare> {
        let mine = r.package.signing_commitments().get(&self.device.id()).context("the package has no commitment of ours")?;
        let key = mine.serialize().map_err(|e| anyhow!("commitment: {e}"))?;
        let nonces = self.nonces.remove(&key).context("unknown or already used commitment")?;
        let c = self.check(r)?;
        let randomizer = frost::rerandomized::Randomizer::deserialize(&c.alpha).map_err(|e| anyhow!("alpha: {e}"))?;
        // The randomizer is the PCZT's alpha (module docs, point 3). frost-rerandomized 3.0
        // deprecates passing one in favour of deriving it from the commitments, which can't be
        // done here because alpha is fixed by the proof's rk before the commitments exist.
        #[allow(deprecated)]
        let share = frost_rerandomized::sign(&r.package, &nonces, &self.key, randomizer).map_err(|e| anyhow!("FROST round 2: {e}"))?;
        if let Purpose::Pay(f) = &r.purpose {
            if !self.cosigned.contains_key(&f.key()) {
                let h = sighash(r.pczt, r.branch, r.expiry)?;
                // On disk before the share leaves: a crash after this line can only over-refuse.
                self.append(format!("s {} {} {} {} {}", f.chain_id, f.escrow, f.fill_id, f.amount, hex32(&h)))?;
                self.cosigned.insert(f.key(), (f.amount, false, h));
            }
        }
        Ok(share)
    }
}

fn hex32(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex32(s: &str) -> Result<[u8; 32]> {
    ensure!(s.len() == 64, "a sighash is 64 hex digits");
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)?;
    }
    Ok(out)
}

/// Who coordinates payments (v0.2's standby pair): the box while its heartbeats arrive, the
/// standby once they stop for `tau`, and the box again when they resume. Both may briefly
/// coordinate at once; the signers' records keep each fill paid at most once (module docs).
pub struct Failover {
    pub tau: std::time::Duration,
    last_box: Option<std::time::Instant>,
}

impl Failover {
    pub fn new(tau: std::time::Duration) -> Self {
        Failover { tau, last_box: None }
    }

    pub fn box_beat(&mut self, now: std::time::Instant) {
        self.last_box = Some(now);
    }

    pub fn coordinator(&self, now: std::time::Instant) -> Device {
        match self.last_box {
            Some(t) if now.saturating_duration_since(t) <= self.tau => Device::Box,
            _ => Device::Standby,
        }
    }
}

/// The coordinator role (the box, or the standby after a failover).
pub struct Coordinator;

impl Coordinator {
    /// The signing package for `pczt`, with the commitments of the two signers.
    pub fn package(pczt: &Pczt, branch: BranchId, expiry: u32, commitments: BTreeMap<frost::Identifier, frost::round1::SigningCommitments>) -> Result<frost::SigningPackage> {
        Ok(frost::SigningPackage::new(commitments, &sighash(pczt, branch, expiry)?))
    }

    /// Aggregates the shares into the spend's RedPallas signature and applies it to the PCZT
    /// (orchard verifies it against `rk`).
    pub fn apply(float: &Float, pczt: &mut Pczt, branch: BranchId, expiry: u32, package: &frost::SigningPackage, shares: &BTreeMap<frost::Identifier, frost::round2::SignatureShare>) -> Result<()> {
        use ff::PrimeField;
        let msg = sighash(pczt, branch, expiry)?;
        let idx = pczt.actions().iter().position(|a| a.spend().value().is_some_and(|v| v.inner() > 0)).context("no real spend")?;
        let alpha = pczt.actions()[idx].spend().alpha().context("no alpha")?.to_repr();
        let randomizer = frost::rerandomized::Randomizer::deserialize(&alpha).map_err(|e| anyhow!("alpha: {e}"))?;
        let params = frost::rerandomized::RandomizedParams::from_randomizer(float.pubkeys.verifying_key(), randomizer);
        let sig = frost::rerandomized::aggregate(package, shares, &float.pubkeys, &params).map_err(|e| anyhow!("FROST aggregate: {e}"))?;
        let bytes: [u8; 64] = sig.serialize().map_err(|e| anyhow!("signature: {e}"))?.try_into().map_err(|_| anyhow!("signature length"))?;
        let sig = redpallas::Signature::<SpendAuth>::from(bytes);
        pczt.actions_mut()[idx].apply_signature(msg, sig).map_err(|e| anyhow!("the aggregate does not verify under rk: {e}"))?;
        Ok(())
    }
}

/// The inputs a payment or sweep spends: the float note and its Merkle path.
pub struct Coin {
    pub note: Note,
    pub path: orchard::tree::MerklePath,
    pub anchor: orchard::Anchor,
}

/// Builds the PCZT for one coin: `amount` to `to` with `memo`, the rest less ZIP 317's fee
/// back to the float's change address. Every output is encrypted to the float's OVK.
pub fn build(float: &Float, coin: &Coin, to: ZAddress, amount: u64, memo: [u8; 512], rng: &mut rand::rngs::StdRng) -> Result<Pczt> {
    let v = BundleVersion::ironwood_v3();
    let total = coin.note.value().inner();
    let mut b = orchard::builder::Builder::new(orchard::builder::BundleType::DEFAULT, v, v.default_flags(), coin.anchor).map_err(|e| anyhow!("builder: {e:?}"))?;
    b.add_spend(float.fvk.clone(), coin.note, coin.path.clone()).map_err(|e| anyhow!("spend: {e:?}"))?;
    let ovk = Some(float.ovk());
    b.add_output(ovk.clone(), to, NoteValue::from_raw(amount), memo).map_err(|e| anyhow!("output: {e:?}"))?;
    let fee = fee_for(2);
    let change = total.checked_sub(amount + fee).context("the coin does not cover amount + fee")?;
    if change > 0 {
        b.add_output(ovk, float.change_address(), NoteValue::from_raw(change), crate::zwallet::empty_memo()).map_err(|e| anyhow!("change: {e:?}"))?;
    }
    let (p, _meta) = b.build_for_pczt(&mut *rng).map_err(|e| anyhow!("build: {e:?}"))?;
    ensure!(p.actions().len() == 2, "{} actions; the fee assumed 2", p.actions().len());
    Ok(p)
}

/// The proving key for Ironwood actions, built once.
fn proving_key() -> &'static orchard::circuit::ProvingKey {
    static PK: std::sync::OnceLock<orchard::circuit::ProvingKey> = std::sync::OnceLock::new();
    PK.get_or_init(|| orchard::circuit::ProvingKey::build(BundleVersion::ironwood_v3().circuit_version()))
}

fn verifying_key() -> &'static orchard::circuit::VerifyingKey {
    static VK: std::sync::OnceLock<orchard::circuit::VerifyingKey> = std::sync::OnceLock::new();
    VK.get_or_init(|| orchard::circuit::VerifyingKey::build(BundleVersion::ironwood_v3().circuit_version()))
}

/// After the FROST signature: the dummy spends' signatures and the binding key (IO finalizer),
/// the proof, the binding signature; then the full proof and signature check of the bundle and
/// the serialized v6 transaction.
pub fn finish(mut pczt: Pczt, branch: BranchId, expiry: u32, rng: &mut rand::rngs::StdRng) -> Result<(Vec<u8>, String)> {
    let msg = sighash(&pczt, branch, expiry)?;
    pczt.create_proof(proving_key(), &mut *rng).map_err(|e| anyhow!("proof: {e:?}"))?;
    let unbound = pczt.extract::<ZatBalance>().map_err(|e| anyhow!("extract: {e:?}"))?.context("empty bundle")?;
    let bundle = unbound.apply_binding_signature(msg, &mut *rng).context("binding signature")?;
    let mut v = orchard::bundle::BatchValidator::new(verifying_key());
    v.add_bundle(&bundle, msg).map_err(|e| anyhow!("batch validator: {e:?}"))?;
    ensure!(v.validate(&mut *rng), "the Ironwood bundle does not validate (proof or signatures)");
    let tx = TransactionData::<zcash_primitives::transaction::Authorized>::from_parts_v6(branch, 0, BlockHeight::from_u32(expiry), None, None, None, Some(bundle)).freeze()?;
    let mut raw = vec![];
    tx.write(&mut raw)?;
    Ok((raw, tx.txid().to_string()))
}

/// The IO finalizer's step: signs the dummy spends and computes the binding key.
pub fn finalize_io(pczt: &mut Pczt, branch: BranchId, expiry: u32, rng: &mut rand::rngs::StdRng) -> Result<()> {
    let msg = sighash(pczt, branch, expiry)?;
    pczt.finalize_io(msg, &mut *rng).map_err(|e| anyhow!("IO finalizer: {e:?}"))
}

/// A note of `value` zat to the float and a one-leaf tree for it (tests and `cosign-demo` only:
/// a real float's notes come from the chain).
pub fn fixture_coin(float: &Float, value: u64) -> Result<Coin> {
    use ff::{Field, PrimeField};
    use incrementalmerkletree::{Hashable, Level};
    let mut rng = std_rng()?;
    for _ in 0..64 {
        let rho = orchard::note::Rho::from_bytes(&pasta_curves::pallas::Base::random(&mut rng).to_repr());
        let Some(rho) = Option::from(rho) else { continue };
        let seed = pasta_curves::pallas::Base::random(&mut rng).to_repr();
        let Some(rseed) = Option::from(orchard::note::RandomSeed::from_bytes(seed, &rho)) else { continue };
        let Some(note) = Option::<Note>::from(Note::from_parts(float.address(), NoteValue::from_raw(value), rho, rseed, orchard::note::NoteVersion::V3)) else { continue };
        let auth: [orchard::tree::MerkleHashOrchard; 32] = std::array::from_fn(|i| orchard::tree::MerkleHashOrchard::empty_root(Level::from(i as u8)));
        let path = orchard::tree::MerklePath::from_parts(0, auth);
        let anchor = path.root(note.commitment().into());
        return Ok(Coin { note, path, anchor });
    }
    bail!("no valid fixture note in 64 draws")
}

/// `p00r-worker cosign-demo`: one 2-of-3 payment and one recovery sweep in this process, with
/// timings. Local testing; no network, no keys kept.
pub fn demo() -> Result<()> {
    let t = std::time::Instant::now();
    let (float, mut kps) = deal()?;
    println!("dealt a 2-of-3 float in {:.1} ms; Ironwood address held by box, standby and phone", t.elapsed().as_secs_f64() * 1e3);
    let policy = demo_policy(&float)?;
    let mut signers: BTreeMap<Device, Signer> = [Device::Box, Device::Standby, Device::Phone]
        .into_iter()
        .map(|d| (d, Signer::new(d, kps.remove(&d).expect("dealt"), float.clone(), policy.clone())))
        .collect();
    let (branch, expiry) = (BranchId::Nu7, 1_000);
    let coin = fixture_coin(&float, 100_000_000)?;
    let fill = demo_fill(&policy)?;
    let mut rng = std_rng()?;
    let t = std::time::Instant::now();
    let pczt = build(&float, &coin, fill.receiver, fill.amount, p00r_memo::fill_memo(&fill.binding().0), &mut rng)?;
    println!("box: PCZT built in {:.1} ms", t.elapsed().as_secs_f64() * 1e3);
    let (raw, txid, timings) = ceremony(&mut signers, [Device::Box, Device::Standby], pczt, branch, expiry, Purpose::Pay(fill))?;
    println!("box + standby: {timings}; v6 tx {txid}, {} bytes, validates", raw.len());
    let coin2 = fixture_coin(&float, 50_000_000)?;
    let amount = 50_000_000 - fee_for(2);
    let pczt = build(&float, &coin2, policy.owner, amount, crate::zwallet::empty_memo(), &mut rng)?;
    let (raw, txid, timings) = ceremony(&mut signers, [Device::Standby, Device::Phone], pczt, branch, expiry, Purpose::Sweep { to: policy.owner, amount })?;
    println!("standby + phone, no box (a lost box): {timings}; sweep {txid}, {} bytes, validates", raw.len());
    Ok(())
}

fn demo_policy(float: &Float) -> Result<Policy> {
    let _ = float;
    let owner_fvk = FullViewingKey::from(&orchard::keys::SpendingKey::from_bytes([7; 32]).into_option().context("owner key")?);
    Ok(Policy {
        filler: Address::repeat_byte(0xf1),
        beneficiary: Address::repeat_byte(0xbe),
        owner: owner_fvk.address_at(0u32, Scope::External),
        min_fill: 10_000_000,
        max_fill: 100_000_000,
        outstanding_cap: 100_000_000,
    })
}

fn demo_fill(policy: &Policy) -> Result<FillView> {
    let user = FullViewingKey::from(&orchard::keys::SpendingKey::from_bytes([9; 32]).into_option().context("user key")?);
    Ok(FillView {
        chain_id: 8453,
        escrow: Address::repeat_byte(0xe5),
        fill_id: U256::from(42),
        filler: policy.filler,
        beneficiary: policy.beneficiary,
        amount: 30_000_000,
        receiver: user.address_at(3u32, Scope::External),
        h_pay: 1_200,
        reserved: true,
    })
}

/// Two devices sign `pczt` for `purpose`; returns the serialized transaction and timings.
fn ceremony(signers: &mut BTreeMap<Device, Signer>, pair: [Device; 2], mut pczt: Pczt, branch: BranchId, expiry: u32, purpose: Purpose) -> Result<(Vec<u8>, String, String)> {
    let mut rng = std_rng()?;
    finalize_io(&mut pczt, branch, expiry, &mut rng)?;
    let mut commitments = BTreeMap::new();
    for d in pair {
        commitments.insert(d.id(), signers.get_mut(&d).context("signer")?.commit()?);
    }
    let package = Coordinator::package(&pczt, branch, expiry, commitments)?;
    let mut shares = BTreeMap::new();
    let mut ms = vec![];
    for d in pair {
        let t = std::time::Instant::now();
        let r = Request { pczt: &pczt, branch, expiry, purpose: purpose.clone(), package: package.clone() };
        shares.insert(d.id(), signers.get_mut(&d).context("signer")?.sign(&r)?);
        ms.push(format!("{d:?} checked and signed in {:.1} ms", t.elapsed().as_secs_f64() * 1e3));
    }
    let float = signers.get(&pair[0]).context("signer")?.float.clone();
    Coordinator::apply(&float, &mut pczt, branch, expiry, &package, &shares)?;
    let t = std::time::Instant::now();
    let (raw, txid) = finish(pczt, branch, expiry, &mut rng)?;
    ms.push(format!("proof, binding signature and validation in {:.0} ms", t.elapsed().as_secs_f64() * 1e3));
    Ok((raw, txid, ms.join("; ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct World {
        float: Float,
        signers: BTreeMap<Device, Signer>,
        policy: Policy,
    }

    fn world() -> World {
        let (float, mut kps) = deal().unwrap();
        let policy = demo_policy(&float).unwrap();
        let signers = [Device::Box, Device::Standby, Device::Phone]
            .into_iter()
            .map(|d| (d, Signer::new(d, kps.remove(&d).unwrap(), float.clone(), policy.clone())))
            .collect();
        World { float, signers, policy }
    }

    const BR: BranchId = BranchId::Nu7;
    const EXP: u32 = 1_000;

    fn rng() -> rand::rngs::StdRng {
        std_rng().unwrap()
    }

    fn pay_pczt(w: &World, fill: &FillView, to: ZAddress, amount: u64, memo: [u8; 512]) -> Pczt {
        let _ = fill;
        let coin = fixture_coin(&w.float, 100_000_000).unwrap();
        let mut p = build(&w.float, &coin, to, amount, memo, &mut rng()).unwrap();
        finalize_io(&mut p, BR, EXP, &mut rng()).unwrap();
        p
    }

    /// The co-signer's verdict on a PCZT the box made, for a fresh commitment pair.
    fn verdict(w: &mut World, pczt: &Pczt, purpose: Purpose, expiry: u32) -> Result<frost::round2::SignatureShare> {
        let mut cm = BTreeMap::new();
        for d in [Device::Box, Device::Standby] {
            cm.insert(d.id(), w.signers.get_mut(&d).unwrap().commit().unwrap());
        }
        let package = Coordinator::package(pczt, BR, expiry, cm).unwrap();
        let r = Request { pczt, branch: BR, expiry, purpose, package };
        w.signers.get_mut(&Device::Standby).unwrap().sign(&r)
    }

    #[test]
    fn two_of_three_pays_and_a_lost_box_recovers() {
        let mut w = world();
        let fill = demo_fill(&w.policy).unwrap();
        let p = build(&w.float, &fixture_coin(&w.float, 100_000_000).unwrap(), fill.receiver, fill.amount, p00r_memo::fill_memo(&fill.binding().0), &mut rng()).unwrap();
        let (raw, _txid, _) = ceremony(&mut w.signers, [Device::Box, Device::Standby], p, BR, EXP, Purpose::Pay(fill.clone())).unwrap();
        assert!(raw.len() > 1000, "a v6 transaction with a proof");
        // The box and the phone, then the standby and the phone without the box (it was lost).
        let fill2 = FillView { fill_id: U256::from(43), ..fill.clone() };
        let p = build(&w.float, &fixture_coin(&w.float, 100_000_000).unwrap(), fill2.receiver, fill2.amount, p00r_memo::fill_memo(&fill2.binding().0), &mut rng()).unwrap();
        ceremony(&mut w.signers, [Device::Box, Device::Phone], p, BR, EXP, Purpose::Pay(fill2)).unwrap();
        let amount = 100_000_000 - fee_for(2);
        let p = build(&w.float, &fixture_coin(&w.float, 100_000_000).unwrap(), w.policy.owner, amount, crate::zwallet::empty_memo(), &mut rng()).unwrap();
        ceremony(&mut w.signers, [Device::Standby, Device::Phone], p, BR, EXP, Purpose::Sweep { to: w.policy.owner, amount }).unwrap();
    }

    #[test]
    fn one_share_cannot_sign() {
        let mut w = world();
        let fill = demo_fill(&w.policy).unwrap();
        let mut p = pay_pczt(&w, &fill, fill.receiver, fill.amount, p00r_memo::fill_memo(&fill.binding().0));
        // The box alone: a package with one commitment is below the threshold.
        let mut cm = BTreeMap::new();
        cm.insert(Device::Box.id(), w.signers.get_mut(&Device::Box).unwrap().commit().unwrap());
        let package = Coordinator::package(&p, BR, EXP, cm).unwrap();
        let r = Request { pczt: &p, branch: BR, expiry: EXP, purpose: Purpose::Pay(fill.clone()), package: package.clone() };
        let share = w.signers.get_mut(&Device::Box).unwrap().sign(&r);
        let mut shares = BTreeMap::new();
        if let Ok(s) = share {
            shares.insert(Device::Box.id(), s);
        }
        assert!(Coordinator::apply(&w.float.clone(), &mut p, BR, EXP, &package, &shares).is_err(), "one share is not a signature");
        // Nor does the box's share plus a share it forges for the standby (a new fill: the box's
        // own check already counted fill 42 as co-signed).
        let fill2 = FillView { fill_id: U256::from(77), ..fill };
        let mut p = pay_pczt(&w, &fill2, fill2.receiver, fill2.amount, p00r_memo::fill_memo(&fill2.binding().0));
        let mut cm = BTreeMap::new();
        for d in [Device::Box, Device::Standby] {
            cm.insert(d.id(), w.signers.get_mut(&d).unwrap().commit().unwrap());
        }
        let package = Coordinator::package(&p, BR, EXP, cm).unwrap();
        let r = Request { pczt: &p, branch: BR, expiry: EXP, purpose: Purpose::Pay(fill2), package: package.clone() };
        let mine = w.signers.get_mut(&Device::Box).unwrap().sign(&r).unwrap();
        let forged = frost::round2::SignatureShare::deserialize(&mine.serialize()).unwrap();
        let shares: BTreeMap<_, _> = [(Device::Box.id(), mine), (Device::Standby.id(), forged)].into_iter().collect();
        assert!(Coordinator::apply(&w.float.clone(), &mut p, BR, EXP, &package, &shares).is_err(), "a forged share is caught");
    }

    #[test]
    fn the_cosigner_refuses_what_the_fill_does_not_say() {
        let mut w = world();
        let fill = demo_fill(&w.policy).unwrap();
        let memo = p00r_memo::fill_memo(&fill.binding().0);
        let thief = FullViewingKey::from(&orchard::keys::SpendingKey::from_bytes([5; 32]).into_option().unwrap()).address_at(0u32, Scope::External);
        // A fill the box built honestly for, but that the co-signer's policy refuses: the memo
        // matches that fill's binding, so the policy check is what refuses it.
        let honest_for = |f: &FillView| pay_pczt(&w, f, f.receiver, f.amount, p00r_memo::fill_memo(&f.binding().0));
        let not_ours = FillView { filler: Address::repeat_byte(1), ..fill.clone() };
        let not_lpb = FillView { beneficiary: Address::repeat_byte(2), ..fill.clone() };
        let unreserved = FillView { reserved: false, ..fill.clone() };
        let small = FillView { fill_id: U256::from(45), amount: 5_000_000, ..fill.clone() };
        let cases: Vec<(&str, &str, Pczt, Purpose, u32)> = vec![
            ("below the minimum fill", "outside the limits", honest_for(&small), Purpose::Pay(small.clone()), EXP),
            ("another receiver", "someone other than", pay_pczt(&w, &fill, thief, fill.amount, memo), Purpose::Pay(fill.clone()), EXP),
            ("another amount", "the fill is", pay_pczt(&w, &fill, fill.receiver, fill.amount + 1, memo), Purpose::Pay(fill.clone()), EXP),
            ("another memo", "memo", pay_pczt(&w, &fill, fill.receiver, fill.amount, p00r_memo::fill_memo(&[3; 32])), Purpose::Pay(fill.clone()), EXP),
            ("not reserved", "not reserved", honest_for(&unreserved), Purpose::Pay(unreserved.clone()), EXP),
            ("not our filler", "not ours", honest_for(&not_ours), Purpose::Pay(not_ours.clone()), EXP),
            ("not LP_BENEFICIARY", "LP_BENEFICIARY", honest_for(&not_lpb), Purpose::Pay(not_lpb.clone()), EXP),
            ("expiry past hPay", "past hPay", pay_pczt(&w, &fill, fill.receiver, fill.amount, memo), Purpose::Pay(fill.clone()), fill.h_pay + 1),
            ("a sweep elsewhere", "owner's address", pay_pczt(&w, &fill, thief, 30_000_000, crate::zwallet::empty_memo()), Purpose::Sweep { to: thief, amount: 30_000_000 }, EXP),
        ];
        for (what, expect, p, purpose, exp) in cases {
            let err = verdict(&mut w, &p, purpose, exp).expect_err(what).to_string();
            println!("{what}: {err}");
            assert!(err.contains(expect), "{what}: {err}");
        }
        // A fee above ZIP 317's: the box keeps the change (spends 1 ZEC, pays 0.3, no change).
        let coin = fixture_coin(&w.float, 100_000_000).unwrap();
        let v = BundleVersion::ironwood_v3();
        let mut b = orchard::builder::Builder::new(orchard::builder::BundleType::DEFAULT, v, v.default_flags(), coin.anchor).unwrap();
        b.add_spend(w.float.fvk.clone(), coin.note, coin.path.clone()).unwrap();
        b.add_output(Some(w.float.ovk()), fill.receiver, NoteValue::from_raw(fill.amount), memo).unwrap();
        let (mut p, _) = b.build_for_pczt(&mut rng()).unwrap();
        finalize_io(&mut p, BR, EXP, &mut rng()).unwrap();
        assert!(verdict(&mut w, &p, Purpose::Pay(fill.clone()), EXP).unwrap_err().to_string().contains("fee"));
        // An output the co-signer can't read (no OVK): refused, even to the right receiver.
        let coin = fixture_coin(&w.float, 100_000_000).unwrap();
        let mut b = orchard::builder::Builder::new(orchard::builder::BundleType::DEFAULT, v, v.default_flags(), coin.anchor).unwrap();
        b.add_spend(w.float.fvk.clone(), coin.note, coin.path.clone()).unwrap();
        b.add_output(None, fill.receiver, NoteValue::from_raw(fill.amount), memo).unwrap();
        b.add_output(Some(w.float.ovk()), w.float.change_address(), NoteValue::from_raw(100_000_000 - fill.amount - fee_for(2)), crate::zwallet::empty_memo()).unwrap();
        let (mut p, _) = b.build_for_pczt(&mut rng()).unwrap();
        finalize_io(&mut p, BR, EXP, &mut rng()).unwrap();
        assert!(verdict(&mut w, &p, Purpose::Pay(fill.clone()), EXP).unwrap_err().to_string().contains("OVK"));
        // A note that isn't the float's.
        let other = deal().unwrap().0;
        let coin = fixture_coin(&other, 100_000_000).unwrap();
        let p = {
            let mut p = build(&other, &coin, fill.receiver, fill.amount, memo, &mut rng()).unwrap();
            finalize_io(&mut p, BR, EXP, &mut rng()).unwrap();
            p
        };
        assert!(verdict(&mut w, &p, Purpose::Pay(fill.clone()), EXP).is_err());
        // The honest PCZT passes, and passes again (the same transaction), but no other one does.
        let p = pay_pczt(&w, &fill, fill.receiver, fill.amount, memo);
        verdict(&mut w, &p, Purpose::Pay(fill.clone()), EXP).unwrap();
        verdict(&mut w, &p, Purpose::Pay(fill.clone()), EXP).unwrap();
        let p2 = pay_pczt(&w, &fill, fill.receiver, fill.amount, memo);
        let again = verdict(&mut w, &p2, Purpose::Pay(fill.clone()), EXP).unwrap_err().to_string();
        assert!(again.contains("already co-signed once, for another transaction"), "{again}");
    }

    #[test]
    fn signing_package_must_be_this_pczt_and_nonces_are_single_use() {
        let mut w = world();
        let fill = demo_fill(&w.policy).unwrap();
        let memo = p00r_memo::fill_memo(&fill.binding().0);
        let honest = pay_pczt(&w, &fill, fill.receiver, fill.amount, memo);
        let other = pay_pczt(&w, &fill, fill.receiver, fill.amount, memo);
        let mut cm = BTreeMap::new();
        for d in [Device::Box, Device::Standby] {
            cm.insert(d.id(), w.signers.get_mut(&d).unwrap().commit().unwrap());
        }
        // A package for one PCZT, sent with another: the message is not the sighash.
        let package = Coordinator::package(&other, BR, EXP, cm.clone()).unwrap();
        let r = Request { pczt: &honest, branch: BR, expiry: EXP, purpose: Purpose::Pay(fill.clone()), package };
        assert!(w.signers.get_mut(&Device::Standby).unwrap().sign(&r).unwrap_err().to_string().contains("sighash"));
        // That commitment is spent even though the check failed: it can't be offered again.
        let package = Coordinator::package(&honest, BR, EXP, cm).unwrap();
        let r = Request { pczt: &honest, branch: BR, expiry: EXP, purpose: Purpose::Pay(fill.clone()), package };
        assert!(w.signers.get_mut(&Device::Standby).unwrap().sign(&r).unwrap_err().to_string().contains("already used"));
    }

    #[test]
    fn a_withheld_claim_trips_and_the_outstanding_cap_holds() {
        let mut w = world();
        let fill = demo_fill(&w.policy).unwrap();
        let memo = p00r_memo::fill_memo(&fill.binding().0);
        let p = pay_pczt(&w, &fill, fill.receiver, fill.amount, memo);
        verdict(&mut w, &p, Purpose::Pay(fill.clone()), EXP).unwrap();
        // Outstanding: 0.3 of a 1 ZEC cap. Three more 0.3 ZEC fills would pass 1 ZEC.
        for id in 50..52 {
            let f = FillView { fill_id: U256::from(id), ..fill.clone() };
            let p = pay_pczt(&w, &f, f.receiver, f.amount, p00r_memo::fill_memo(&f.binding().0));
            verdict(&mut w, &p, Purpose::Pay(f), EXP).unwrap();
        }
        let f = FillView { fill_id: U256::from(52), ..fill.clone() };
        let p = pay_pczt(&w, &f, f.receiver, f.amount, p00r_memo::fill_memo(&f.binding().0));
        assert!(verdict(&mut w, &p, Purpose::Pay(f.clone()), EXP).unwrap_err().to_string().contains("cap"));
        // A posted claim frees room; a withheld one trips the co-signer for good.
        w.signers.get_mut(&Device::Standby).unwrap().claim_posted(fill.key());
        let p = pay_pczt(&w, &f, f.receiver, f.amount, p00r_memo::fill_memo(&f.binding().0));
        verdict(&mut w, &p, Purpose::Pay(f.clone()), EXP).unwrap();
        w.signers.get_mut(&Device::Standby).unwrap().claim_withheld(f.key());
        let g = FillView { fill_id: U256::from(60), ..fill };
        let p = pay_pczt(&w, &g, g.receiver, g.amount, p00r_memo::fill_memo(&g.binding().0));
        assert!(verdict(&mut w, &p, Purpose::Pay(g), EXP).unwrap_err().to_string().contains("tripped"));
        assert!(w.signers[&Device::Standby].tripped().is_some());
    }

    /// Round 1 and 2 for `pair` on `pczt`: the package and the shares, or the first refusal.
    fn shares_for(w: &mut World, pair: [Device; 2], pczt: &Pczt, purpose: Purpose, expiry: u32) -> Result<(frost::SigningPackage, BTreeMap<frost::Identifier, frost::round2::SignatureShare>)> {
        let mut cm = BTreeMap::new();
        for d in pair {
            cm.insert(d.id(), w.signers.get_mut(&d).unwrap().commit()?);
        }
        let package = Coordinator::package(pczt, BR, expiry, cm)?;
        let mut shares = BTreeMap::new();
        for d in pair {
            let r = Request { pczt, branch: BR, expiry, purpose: purpose.clone(), package: package.clone() };
            shares.insert(d.id(), w.signers.get_mut(&d).unwrap().sign(&r)?);
        }
        Ok((package, shares))
    }

    #[test]
    fn failover_hands_over_after_tau_and_back() {
        let t0 = std::time::Instant::now();
        let tau = std::time::Duration::from_secs(120);
        let mut f = Failover::new(tau);
        assert_eq!(f.coordinator(t0), Device::Standby, "no heartbeat yet");
        f.box_beat(t0);
        assert_eq!(f.coordinator(t0 + tau), Device::Box);
        assert_eq!(f.coordinator(t0 + tau + std::time::Duration::from_secs(1)), Device::Standby);
        f.box_beat(t0 + 3 * tau);
        assert_eq!(f.coordinator(t0 + 3 * tau), Device::Box);
    }

    #[test]
    fn the_standby_finishes_what_the_box_started_and_no_fill_pays_twice() {
        let mut w = world();
        let fill = demo_fill(&w.policy).unwrap();
        let memo = p00r_memo::fill_memo(&fill.binding().0);
        let p = pay_pczt(&w, &fill, fill.receiver, fill.amount, memo);
        // The box and the standby both sign; the box dies before it aggregates or broadcasts.
        shares_for(&mut w, [Device::Box, Device::Standby], &p, Purpose::Pay(fill.clone()), EXP).unwrap();
        // The standby takes over with the PCZT it was sent and the phone: the same transaction.
        let mut q = p;
        let (package, shares) = shares_for(&mut w, [Device::Standby, Device::Phone], &q, Purpose::Pay(fill.clone()), EXP).unwrap();
        Coordinator::apply(&w.float.clone(), &mut q, BR, EXP, &package, &shares).unwrap();
        finish(q, BR, EXP, &mut rng()).unwrap();
        // The box comes back and builds another transaction for the same fill: every pair refuses.
        let p2 = pay_pczt(&w, &fill, fill.receiver, fill.amount, memo);
        for pair in [[Device::Box, Device::Standby], [Device::Box, Device::Phone], [Device::Standby, Device::Phone]] {
            let err = shares_for(&mut w, pair, &p2, Purpose::Pay(fill.clone()), EXP).unwrap_err().to_string();
            assert!(err.contains("another transaction"), "{pair:?}: {err}");
        }
    }

    #[test]
    fn a_restarted_signer_keeps_its_record() {
        let dir = std::env::temp_dir().join(format!("p00r-cosign-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("standby.record");
        let _ = std::fs::remove_file(&log);
        let (float, mut kps) = deal().unwrap();
        let policy = demo_policy(&float).unwrap();
        let standby_key = kps.remove(&Device::Standby).unwrap();
        let mut signers: BTreeMap<Device, Signer> = BTreeMap::new();
        signers.insert(Device::Box, Signer::new(Device::Box, kps.remove(&Device::Box).unwrap(), float.clone(), policy.clone()));
        signers.insert(Device::Standby, Signer::new(Device::Standby, standby_key.clone(), float.clone(), policy.clone()).with_log(&log).unwrap());
        let mut w = World { float: float.clone(), signers, policy: policy.clone() };
        let fill = demo_fill(&policy).unwrap();
        let memo = p00r_memo::fill_memo(&fill.binding().0);
        let p = pay_pczt(&w, &fill, fill.receiver, fill.amount, memo);
        shares_for(&mut w, [Device::Box, Device::Standby], &p, Purpose::Pay(fill.clone()), EXP).unwrap();
        let g = FillView { fill_id: U256::from(61), ..fill.clone() };
        let pg = pay_pczt(&w, &g, g.receiver, g.amount, p00r_memo::fill_memo(&g.binding().0));
        shares_for(&mut w, [Device::Box, Device::Standby], &pg, Purpose::Pay(g.clone()), EXP).unwrap();
        w.signers.get_mut(&Device::Standby).unwrap().claim_posted(fill.key());
        w.signers.get_mut(&Device::Standby).unwrap().claim_withheld(g.key());
        // A restart: a new signer from the same share and the same record.
        let restarted = Signer::new(Device::Standby, standby_key, float.clone(), policy.clone()).with_log(&log).unwrap();
        assert!(restarted.tripped().is_some(), "a withheld claim still trips it");
        assert_eq!(restarted.cosigned.get(&fill.key()).map(|e| e.1), Some(true));
        assert_eq!(restarted.cosigned.get(&g.key()).map(|e| e.2), Some(sighash(&pg, BR, EXP).unwrap()));
        let text = std::fs::read_to_string(&log).unwrap();
        assert_eq!(text.lines().count(), 4, "{text}");
        std::fs::write(&log, "x junk\n").unwrap();
        assert!(Signer::new(Device::Standby, kps.remove(&Device::Phone).unwrap(), float, policy).with_log(&log).is_err(), "a damaged record is refused, not skipped");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_presigned_sweep_has_no_expiry_and_a_payment_must_have_one() {
        let mut w = world();
        // A sweep signed ahead with expiry 0 (no expiry) by the box and the standby.
        let amount = 100_000_000 - fee_for(2);
        let coin = fixture_coin(&w.float, 100_000_000).unwrap();
        let mut p = build(&w.float, &coin, w.policy.owner, amount, crate::zwallet::empty_memo(), &mut rng()).unwrap();
        finalize_io(&mut p, BR, 0, &mut rng()).unwrap();
        let owner = w.policy.owner;
        let (package, shares) = shares_for(&mut w, [Device::Box, Device::Standby], &p, Purpose::Sweep { to: owner, amount }, 0).unwrap();
        Coordinator::apply(&w.float.clone(), &mut p, BR, 0, &package, &shares).unwrap();
        let (raw, _txid) = finish(p, BR, 0, &mut rng()).unwrap();
        assert!(raw.len() > 1000);
        // A payment with no expiry is refused.
        let fill = demo_fill(&w.policy).unwrap();
        let mut q = build(&w.float, &fixture_coin(&w.float, 100_000_000).unwrap(), fill.receiver, fill.amount, p00r_memo::fill_memo(&fill.binding().0), &mut rng()).unwrap();
        finalize_io(&mut q, BR, 0, &mut rng()).unwrap();
        let err = verdict(&mut w, &q, Purpose::Pay(fill), 0).unwrap_err().to_string();
        assert!(err.contains("no expiry"), "{err}");
    }

    #[test]
    fn the_float_key_is_a_valid_orchard_key_with_even_y() {
        let (float, kps) = deal().unwrap();
        assert!(float.pubkeys.has_even_y());
        let ak = float.pubkeys.verifying_key().serialize().unwrap();
        assert_eq!(&float.fvk.to_bytes()[..32], &ak[..]);
        assert_eq!(kps.len(), 3);
    }
}
