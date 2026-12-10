//! **Spike W1** (an internal record): the browser wallet's payment builder.
//! Local testing, unaudited.
//!
//! One Ironwood note in, one Ironwood output to the fill's receiver with the fill memo
//! (`p00r_memo::fill_memo`), Ironwood change back to the payer's internal address, in a v6
//! transaction (ZIP 244 sighash) for our chain's consensus branch. No transparent part
//! (`secp256k1` is still linked through `zcash_transparent`, but never called). The same
//! librustzcash calls as the worker's Lane P payer (`crates/p00r-worker/src/zwallet.rs`,
//! `sign_ironwood`), minus the transparent inputs, plus one spend.
//!
//! Two phases, so a tab can time and show them apart: [`build_unproven`] (key derivation,
//! the Ironwood bundle, the sighash: milliseconds) and [`prove_and_sign`] (the action proof
//! and the RedPallas signatures: the long part). No clock, no threads, no I/O: the caller
//! supplies the RNG, the anchor and the note's witness.

use orchard::{
    Address, Anchor, Note,
    builder::{Builder, BundleType, InProgress, Unauthorized, Unproven},
    bundle::BundleVersion,
    circuit::ProvingKey,
    keys::{FullViewingKey, OutgoingViewingKey, Scope, SpendAuthorizingKey, SpendingKey},
    tree::{MerkleHashOrchard, MerklePath},
    value::NoteValue,
};
use rand::{CryptoRng, Rng};
use zcash_primitives::transaction::{
    Authorization, Authorized, TransactionData, TxVersion,
    fees::{FeeRule, zip317},
    sighash::{PrecomputedSighashData, SignableInput},
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId},
    local_consensus::LocalNetwork,
    value::{ZatBalance, Zatoshis},
};

pub use orchard;
pub use p00r_memo;

pub mod lanep;
pub mod scan;

#[cfg(target_arch = "wasm32")]
mod web;

/// ZIP 32 coin type of the test networks (testnet and regtest), as the worker derives.
pub const COIN_TYPE_TEST: u32 = 1;

/// Actions in a payment: one spend and two outputs (the payment and the change) fit in two.
pub const ACTIONS: usize = 2;

/// Our chain's consensus parameters: every upgrade through NU7 active at height 2. The same
/// values as the worker's `zwallet::regtest()` (config/zebrad.toml).
pub fn our_chain() -> LocalNetwork {
    let h = |n| Some(BlockHeight::from_u32(n));
    LocalNetwork {
        overwinter: h(1),
        sapling: h(1),
        blossom: h(1),
        heartwood: h(1),
        canopy: h(1),
        nu5: h(2),
        nu6: h(2),
        nu6_1: h(2),
        nu6_2: h(2),
        nu6_3: h(2),
        nu7: h(2),
    }
}

/// The consensus branch of a block at `height` on our chain.
pub fn branch(height: u32) -> BranchId {
    BranchId::for_height(&our_chain(), BlockHeight::from_u32(height))
}

/// The ZIP 317 fee of a shielded-only payment with `ironwood_actions` actions.
pub fn fee(ironwood_actions: usize) -> Result<u64, Error> {
    let none: [usize; 0] = [];
    zip317::FeeRule::standard()
        .fee_required(&our_chain(), BlockHeight::from_u32(2), [], none, 0, 0, 0, ironwood_actions)
        .map(Zatoshis::into_u64)
        .map_err(|e| Error(format!("fee: {e:?}")))
}

/// The ZIP 32 Orchard-family spending key (which also holds Ironwood notes) of account
/// `account` of a BIP 39 seed: the same derivation as the worker's zseed-v1 keys.
pub fn spending_key(seed: &[u8; 64], account: u32) -> Result<SpendingKey, Error> {
    let account = zip32::AccountId::try_from(account).map_err(|_| Error("account index".into()))?;
    SpendingKey::from_zip32_seed(seed, COIN_TYPE_TEST, account).map_err(|e| Error(format!("zip32: {e:?}")))
}

/// The payer's outgoing viewing key, under which the payment's opening is recovered.
pub fn ovk(sk: &SpendingKey) -> OutgoingViewingKey {
    FullViewingKey::from(sk).to_ovk(Scope::External)
}

/// Any failure, as text (the tab shows it; nothing secret is ever put in it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

fn err<E: core::fmt::Debug>(what: &'static str) -> impl FnOnce(E) -> Error {
    move |e| Error(format!("{what}: {e:?}"))
}

/// A note the visitor's scan found, with its witness at the anchor the payment uses.
pub struct Spendable {
    pub note: Note,
    pub path: MerklePath,
}

/// What the payment does.
pub struct Request {
    /// The fill's Ironwood receiver.
    pub to: Address,
    pub amount: u64,
    /// `p00r_memo::fill_memo(fillBinding)`.
    pub memo: [u8; 512],
    /// The height of the next block (the consensus branch is taken from it).
    pub target_height: u32,
    /// `nExpiryHeight` (ZIP 203): the payment must not land after it.
    pub expiry: u32,
}

/// A v6 transaction whose Ironwood bundle is built but not yet proven or signed.
struct IronwoodUnauthorized;

impl Authorization for IronwoodUnauthorized {
    type TransparentAuth = zcash_transparent::builder::Unauthorized;
    type SaplingAuth = sapling_crypto::bundle::Authorized;
    type OrchardAuth = InProgress<Unproven, Unauthorized>;
}

/// Phase 1's result: the transaction with its sighash, waiting for the proof.
pub struct Built {
    sighash: PrecomputedSighashData<IronwoodUnauthorized>,
    ask: SpendAuthorizingKey,
    ovk: OutgoingViewingKey,
    output_index: usize,
    pub fee: u64,
}

/// A proven, signed payment, ready for `sendrawtransaction` (never sent by this crate).
pub struct Payment {
    pub raw: Vec<u8>,
    pub txid: String,
    pub fee: u64,
    /// Index of the paying action in the Ironwood bundle.
    pub action_index: u32,
    /// `pk_d ‖ esk` of the paying output, recovered with the payer's ovk: the claim's opening.
    pub opening: p00r_memo::Opening,
    /// The paying output's note, reopened from the transaction with the opening (what a Lane P
    /// proof is about), and its `cmx` (the leaf the scan watches for).
    pub note: Note,
    pub cmx: [u8; 32],
}

/// Phase 1: the Ironwood bundle (one spend, the payment, the change) and the ZIP 244 sighash.
pub fn build_unproven<R: Rng + CryptoRng>(sk: &SpendingKey, input: Spendable, anchor: Anchor, req: &Request, rng: &mut R) -> Result<Built, Error> {
    if req.expiry < req.target_height {
        return Err(Error(format!("expiry height {} is below the next block {}", req.expiry, req.target_height)));
    }
    let branch = branch(req.target_height);
    if TxVersion::suggested_for_branch(branch) != TxVersion::V6 {
        return Err(Error(format!("branch {branch:?} at height {} has no Ironwood pool", req.target_height)));
    }
    let fee = fee(ACTIONS)?;
    let have = input.note.value().inner();
    let change = have.checked_sub(req.amount).and_then(|r| r.checked_sub(fee)).ok_or_else(|| Error(format!("insufficient funds: note {have} zat, need {} + fee {fee}", req.amount)))?;

    let fvk = FullViewingKey::from(sk);
    let ovk = fvk.to_ovk(Scope::External);
    let version = BundleVersion::ironwood_v3();
    let mut b = Builder::new(BundleType::DEFAULT, version, version.default_flags(), anchor).map_err(err("Ironwood builder"))?;
    b.add_spend(fvk.clone(), input.note, input.path).map_err(err("Ironwood spend"))?;
    b.add_output(Some(ovk.clone()), req.to, NoteValue::from_raw(req.amount), req.memo).map_err(err("Ironwood output"))?;
    if change > 0 {
        let internal = fvk.address_at(0u32, Scope::Internal);
        b.add_output(Some(fvk.to_ovk(Scope::Internal)), internal, NoteValue::from_raw(change), [0xF6; 512]).map_err(err("Ironwood change"))?;
    }
    let (bundle, meta) = b.build::<ZatBalance>(&mut *rng).map_err(err("Ironwood build"))?.ok_or_else(|| Error("empty Ironwood bundle".into()))?;
    if bundle.actions().len() != ACTIONS {
        return Err(Error(format!("{} actions, fee assumed {ACTIONS}", bundle.actions().len())));
    }
    let output_index = meta.output_action_index(0).ok_or_else(|| Error("output action index".into()))?;
    let unsigned = TransactionData::<IronwoodUnauthorized>::from_parts_v6(branch, 0, BlockHeight::from_u32(req.expiry), None, None, None, Some(bundle));
    let sighash = PrecomputedSighashData::new_zip244(unsigned).map_err(|_| Error("not a ZIP 244 transaction".into()))?;
    Ok(Built { sighash, ask: SpendAuthorizingKey::from(sk), ovk, output_index, fee })
}

/// Phase 2: the action proof, the spend authorization and binding signatures, serialization.
pub fn prove_and_sign<R: Rng + CryptoRng>(pk: &ProvingKey, u: Built, rng: &mut R) -> Result<Payment, Error> {
    let shielded: [u8; 32] = *u.sighash.signature_hash(&SignableInput::Shielded).as_ref();
    let ask = u.ask;
    let tx = u
        .sighash
        .into_tx()
        .try_map_bundles::<Authorized, Error>(
            |_| Ok(None),
            |_| Ok(None),
            |b| b.map(|b| b.create_proof(pk, &mut *rng).and_then(|b| b.apply_signatures(&mut *rng, shielded, core::slice::from_ref(&ask))).map_err(err("Ironwood proof/signatures"))).transpose(),
        )?
        .freeze()
        .map_err(err("freeze"))?;
    let act = &tx.ironwood_bundle().ok_or_else(|| Error("no Ironwood bundle".into()))?.actions()[u.output_index];
    let opening = p00r_memo::Opening::recover_with_ovk(&u.ovk, act).ok_or_else(|| Error("our ovk does not open our own output".into()))?;
    let fields = p00r_memo::ActionFields::from(act);
    let (note, _) = p00r_memo::open_output(&fields, &opening).map_err(err("reopen our own output"))?;
    let mut raw = vec![];
    tx.write(&mut raw).map_err(err("write"))?;
    Ok(Payment { raw, txid: tx.txid().to_string(), fee: u.fee, action_index: u.output_index as u32, opening, note, cmx: fields.cmx })
}

/// The post-NU6.3 action proving key (Halo2: built from the circuit, nothing downloaded).
pub fn proving_key() -> ProvingKey {
    ProvingKey::build(BundleVersion::ironwood_v3().circuit_version())
}

/// The witness of the only leaf of a one-note tree, and its root: a test fixture for a tab
/// with no scanner yet (W3 brings real witnesses from the chain's tree).
pub fn single_leaf_witness(note: &Note) -> (Anchor, MerklePath) {
    use incrementalmerkletree::{Hashable, Level};
    let auth: [MerkleHashOrchard; 32] = core::array::from_fn(|i| MerkleHashOrchard::empty_root(Level::from(i as u8)));
    let path = MerklePath::from_parts(0, auth);
    let anchor = path.root(note.commitment().into());
    (anchor, path)
}

/// A test note for `to`: the output of an (unproven) output-only Ironwood bundle, decrypted
/// with the owner's ivk. Stands in for a note the scan found; it is in no real tree.
pub fn fixture_note<R: Rng + CryptoRng>(fvk: &FullViewingKey, value: u64, rng: &mut R) -> Result<Note, Error> {
    let version = BundleVersion::ironwood_v3();
    let mut b = Builder::new(BundleType::DEFAULT, version, version.default_flags(), Anchor::empty_tree()).map_err(err("fixture builder"))?;
    b.add_output(None, fvk.address_at(0u32, Scope::External), NoteValue::from_raw(value), [0xF6; 512]).map_err(err("fixture output"))?;
    let (bundle, meta) = b.build::<i64>(&mut *rng).map_err(err("fixture build"))?.ok_or_else(|| Error("empty".into()))?;
    let k = meta.output_action_index(0).ok_or_else(|| Error("index".into()))?;
    bundle.decrypt_output_with_key(k, &fvk.to_ivk(Scope::External)).map(|(n, _, _)| n).ok_or_else(|| Error("fixture note does not decrypt".into()))
}
