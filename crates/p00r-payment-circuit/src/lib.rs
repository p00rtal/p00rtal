//! p00rtal Lane P payment circuit (spike, unaudited).
//!
//! Statement: the prover (the payer, who created the note) knows an Ironwood/Orchard note
//! `(g_d, pk_d, v, ρ, ψ, rcm)`, a receiver salt and two authentication paths such that:
//!
//! 1. `cmx = Extract(NoteCommit_rcm(g_d, pk_d, v, ρ, ψ))`           (Orchard NoteCommit gadget)
//! 2. `cmx` is a leaf of the note commitment tree with root `anchor` (Sinsemilla path, depth 32)
//! 3. the note's receiver is leaf `leaf_index` of the order's receiver tree `recv_root`:
//!    - `leaf = Poseidon(x(g_d), y(g_d), x(pk_d), y(pk_d), salt)`;
//!    - `node = Poseidon(left, right)`, depth [`RECV_DEPTH`] = 8, so 256 fills per order;
//!    - `leaf_index = Σ bit_i · 2^i`, where `bit_i` picks the side at level `i` (1 = the
//!      current node is the right child). The bits are boolean, so `leaf_index < 256`.
//! 4. `v` equals the public `value` (exactly: one note per fill);
//! 5. `payment_tag = Poseidon(TAG_DOMAIN, ψ, cmx)`: the note's one-time tag, single-use onchain,
//!    over the same `ψ` cell that (1) commits to, and the `cmx` that (1) computes
//!    (see [the payment tag](#the-payment-tag));
//! 6. `fill_binding_hi`, `fill_binding_lo` are the two 128-bit halves of the escrow's
//!    `fillBinding(fillId)` (keccak over chain id, escrow, fillId, filler and beneficiary).
//!    They are witnessed and constrained to the instance, so a proof is made for one fill.
//!    The note itself does not commit to them: see [the memo rule](#the-memo-rule-fresh-root-replay).
//!
//! All Poseidon hashes are `P128Pow5T3` over the Pallas base field with `ConstantLength<L>`;
//! the length `L` is in the initial capacity element (`L · 2^64`), so leaves (L = 5), nodes
//! (L = 2) and tags (L = 3, with the constant [`memo::TAG_DOMAIN`] first) are domain-separated.
//!
//! Public inputs (instance column, in order): `anchor, recv_root, leaf_index, value,
//! payment_tag, fill_binding_hi, fill_binding_lo` ([`NUM_PUBLIC`] = 7).
//!
//! Encodings to and from the escrow's `PaymentStatement` ([`PublicInputs::from_statement`]):
//! - `anchor`: the light client's `ironwoodRoot`, read as the canonical 32-byte
//!   little-endian Pallas encoding (Zcash's own serialization of an Orchard anchor);
//! - `recv_root`, `payment_tag`: `bytes32(uint256(x))`, big-endian, canonical (`< p`). The
//!   escrow rejects a Lane P tag `>= p`, so one note has exactly one onchain tag;
//! - `leaf_index`: the fill's `leafIndex`; `value`: the fill's `amount` in zatoshi;
//! - `fill_binding`: `hi = fillBinding >> 128`, `lo = fillBinding mod 2^128`. Both are below
//!   2^128 < p, so the split is injective.
//!
//! Not proven here (handled optimistically, see an internal record §2.2):
//! that the note ciphertext decrypts for the receiver, and the block height of the note.
//!
//! # The payment tag
//!
//! The tag used to be `Poseidon(cmx)`. `cmx` is public on the Zcash chain, so anyone could hash
//! every `cmx` and link each EVM fill to the Zcash transaction that paid it (its time and
//! amount), and so to an EVM address. Now the tag also hashes the note's secret
//! `ψ = ToBase(PRF^expand_rseed([9] ‖ ρ))`:
//!
//! - only the note's sender (the LP, which knows `rseed`), its receiver and a dispute verifier
//!   given the `pk_d ‖ esk` opening can compute it. `cmx` is a hiding commitment, so public
//!   data does not give `ψ`;
//! - it is bound to the very note in (1): the hash takes the `ψ` cell that `NoteCommit` copies
//!   (and range-checks as canonical) and the `cmx` cell it outputs. That `cmx` is the leaf proven
//!   in (2), and its `g_d, pk_d` are the receiver in (3). Another `ψ` for the same `cmx` would
//!   break `NoteCommit`'s binding, so one note has one tag. Replays of a note still share its
//!   tag, so the duplicate-tag rule and the LP's auto-challenge still work;
//! - `ψ` is the cheapest secret the circuit already holds: one base-field cell. `rcm` is a
//!   scalar held as fixed-base windows, `rseed` is not witnessed (BLAKE2b in-circuit) and `ρ` is
//!   public (the action's nullifier). The cost is one more Poseidon permutation (L = 3 needs
//!   two absorptions). That adds rows but keeps K = 11, so the proof size is unchanged.
//!
//! Seed reuse, the no-framing argument and the dispute recomputation:
//! [`memo`'s tag section](memo#the-payment-tag). Lane T keeps `keccak(txid:vout)`, since a
//! transparent payment is public anyway.
//!
//! # The memo rule (fresh-root replay)
//!
//! `fill_binding` is a public input, but the note does not commit to it. The locker is the
//! receiver: it can decrypt the LP's note, put the LP's leaf at index k of a **fresh** receiver
//! tree for a sybil order, and prove this same relation for the sybil fill. So this proof alone
//! does not make a payment pay one fill. The payment binds its fill through the Zcash memo
//! instead, which is fixed once mined: the LP writes `memo::fill_memo(fillBinding)` into the
//! paying Ironwood output,
//!
//! ```text
//! [0] 0xFF (ZIP 302 arbitrary data)  [1..4] "p0f"  [4] 0x01  [5..37] fillBinding  [37..512] 0
//! ```
//!
//! and the **dispute-path** statement of Lanes P and Z also requires that the memo of the
//! output with `cmx` is exactly that, for the statement's own `fillBinding`. The fast proof
//! here is unchanged (same phone cost); the memo is checked only in disputes, by the SP1
//! payment guest or, before it exists, the trusted pre-beta verifier. The responder reveals
//! the output's 64-byte sender opening `pk_d ‖ esk` only in a dispute response (a private
//! witness of the SP1 guest), never in a claim. Format, opening, privacy cost, Ironwood (V3,
//! `IronwoodDomain`, ρ = the action's `nf`) details and the reference checker
//! `memo::check_memo_binding`: crate `p00r-memo`, re-exported as [`memo`].

pub use p00r_memo as memo;

/// The proof-of-burn address (per chain, mint deployment and pool): unspendable, public FVK.
pub mod burn;

use ff::{Field, FromUniformBytes, PrimeField};
use group::Curve;
use halo2_gadgets::{
    ecc::{
        chip::{EccChip, EccConfig},
        CircuitVersion, NonIdentityPoint, ScalarFixed,
    },
    poseidon::{
        primitives::{self as poseidon, ConstantLength, P128Pow5T3},
        Hash as PoseidonHash, Pow5Chip as PoseidonChip, Pow5Config as PoseidonConfig,
    },
    sinsemilla::{
        chip::{SinsemillaChip, SinsemillaConfig},
        merkle::{
            chip::{MerkleChip, MerkleConfig},
            MerklePath as GadgetMerklePath,
        },
    },
    utilities::lookup_range_check::{LookupRangeCheck, LookupRangeCheckConfig},
};
use halo2_proofs::{
    circuit::{floor_planner, AssignedCell, Layouter, Value},
    plonk::{
        self, Advice, Column, ConstraintSystem, Constraints, Expression, Fixed, Instance, Selector,
        SingleVerifier,
    },
    poly::{commitment::Params, Rotation},
    transcript::{Blake2bRead, Blake2bWrite},
};
use orchard::{
    circuit::{
        gadget::assign_free_advice,
        note_commit::{gadgets::note_commit, NoteCommitChip, NoteCommitConfig},
    },
    constants::{OrchardCommitDomains, OrchardFixedBases, OrchardHashDomains},
    keys::{FullViewingKey, Scope, SpendingKey},
    note::{ExtractedNoteCommitment, Rho},
    tree::MerklePath,
    value::NoteValue,
    Note, NoteVersion, NOTE_COMMITMENT_TREE_DEPTH,
};
use pasta_curves::{arithmetic::CurveAffine, pallas, vesta};
use rand::{Rng, RngExt};

/// Circuit size: 2^K rows. Must be ≥ 11 for the 1024-entry Sinsemilla lookup table.
pub const K: u32 = 11;

/// Depth of an order's receiver tree: 2^8 = 256 fills per order (the escrow's
/// `MAX_FILLS_PER_ORDER`).
pub const RECV_DEPTH: usize = 8;
pub const MAX_FILLS: usize = 1 << RECV_DEPTH;

pub const ANCHOR: usize = 0;
pub const RECV_ROOT: usize = 1;
pub const LEAF_INDEX: usize = 2;
pub const VALUE: usize = 3;
pub const PAYMENT_TAG: usize = 4;
pub const FILL_BINDING_HI: usize = 5;
pub const FILL_BINDING_LO: usize = 6;
pub const NUM_PUBLIC: usize = 7;

const DEPTH: usize = NOTE_COMMITMENT_TREE_DEPTH;

/// One level of the receiver-tree path: orders `(cur, sib)` by `bit` and accumulates the
/// leaf index. Single row, gated by `q`.
#[derive(Clone, Debug)]
pub struct RecvStepConfig {
    q: Selector,
    cur: Column<Advice>,
    sib: Column<Advice>,
    bit: Column<Advice>,
    left: Column<Advice>,
    right: Column<Advice>,
    acc_prev: Column<Advice>,
    acc_next: Column<Advice>,
    pow: Column<Fixed>,
}

impl RecvStepConfig {
    fn configure(meta: &mut ConstraintSystem<pallas::Base>, a: &[Column<Advice>; 10]) -> Self {
        let cfg = RecvStepConfig {
            q: meta.selector(),
            cur: a[0],
            sib: a[1],
            bit: a[2],
            left: a[3],
            right: a[4],
            acc_prev: a[5],
            acc_next: a[6],
            pow: meta.fixed_column(),
        };
        meta.create_gate("receiver path step", |meta| {
            let q = meta.query_selector(cfg.q);
            let cur = meta.query_advice(cfg.cur, Rotation::cur());
            let sib = meta.query_advice(cfg.sib, Rotation::cur());
            let bit = meta.query_advice(cfg.bit, Rotation::cur());
            let left = meta.query_advice(cfg.left, Rotation::cur());
            let right = meta.query_advice(cfg.right, Rotation::cur());
            let acc_prev = meta.query_advice(cfg.acc_prev, Rotation::cur());
            let acc_next = meta.query_advice(cfg.acc_next, Rotation::cur());
            let pow = meta.query_fixed(cfg.pow);
            let one = Expression::Constant(pallas::Base::ONE);
            Constraints::with_selector(
                q,
                [
                    ("bit is boolean", bit.clone() * (one - bit.clone())),
                    (
                        "left = bit ? sib : cur",
                        left - (cur.clone() + bit.clone() * (sib.clone() - cur.clone())),
                    ),
                    (
                        "right = bit ? cur : sib",
                        right - (sib.clone() + bit.clone() * (cur - sib)),
                    ),
                    (
                        "acc_next = acc_prev + bit·2^i",
                        acc_next - (acc_prev + bit * pow),
                    ),
                ],
            )
        });
        cfg
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    primary: Column<Instance>,
    advices: [Column<Advice>; 10],
    ecc_config: EccConfig<OrchardFixedBases>,
    poseidon_config: PoseidonConfig<pallas::Base, 3, 2>,
    merkle_config_1: MerkleConfig<OrchardHashDomains, OrchardCommitDomains, OrchardFixedBases>,
    merkle_config_2: MerkleConfig<OrchardHashDomains, OrchardCommitDomains, OrchardFixedBases>,
    sinsemilla_config_1:
        SinsemillaConfig<OrchardHashDomains, OrchardCommitDomains, OrchardFixedBases>,
    note_commit_config: NoteCommitConfig,
    recv_step: RecvStepConfig,
}

/// Private witness of the payment proof. `Default` = all unknown (used for keygen).
#[derive(Clone, Debug, Default)]
pub struct PaymentCircuit {
    pub path: Value<[pallas::Base; DEPTH]>,
    pub pos: Value<u32>,
    pub g_d: Value<pallas::Affine>,
    pub pk_d: Value<pallas::Affine>,
    pub v: Value<NoteValue>,
    pub rho: Value<pallas::Base>,
    pub psi: Value<pallas::Base>,
    pub rcm: Value<pallas::Scalar>,
    pub salt: Value<pallas::Base>,
    /// Siblings from the receiver leaf up to `recv_root`.
    pub recv_path: Value<[pallas::Base; RECV_DEPTH]>,
    /// The fill's leaf index (< 256).
    pub leaf_index: Value<u32>,
    /// `[hi, lo]` 128-bit halves of the fill binding.
    pub fill_binding: Value<[pallas::Base; 2]>,
}

type Poseidon<const L: usize> = PoseidonHash<
    pallas::Base,
    PoseidonChip<pallas::Base, 3, 2>,
    P128Pow5T3,
    ConstantLength<L>,
    3,
    2,
>;

impl plonk::Circuit<pallas::Base> for PaymentCircuit {
    type Config = Config;
    type FloorPlanner = floor_planner::V1;

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    // Column layout mirrors orchard::circuit::Config::configure (same column sharing),
    // minus the spend-side chips (CommitIvk, value commitment, nullifier, AddChip), plus the
    // receiver-tree step gate.
    fn configure(meta: &mut ConstraintSystem<pallas::Base>) -> Config {
        let advices: [Column<Advice>; 10] = core::array::from_fn(|_| meta.advice_column());

        let table_idx = meta.lookup_table_column();
        let lookup = (
            table_idx,
            meta.lookup_table_column(),
            meta.lookup_table_column(),
        );

        let primary = meta.instance_column();
        meta.enable_equality(primary);
        for advice in advices.iter() {
            meta.enable_equality(*advice);
        }

        let lagrange_coeffs: [Column<plonk::Fixed>; 8] =
            core::array::from_fn(|_| meta.fixed_column());
        let rc_a = lagrange_coeffs[2..5].try_into().unwrap();
        let rc_b = lagrange_coeffs[5..8].try_into().unwrap();
        meta.enable_constant(lagrange_coeffs[0]);

        let range_check = LookupRangeCheckConfig::configure(meta, advices[9], table_idx);

        let ecc_config =
            EccChip::<OrchardFixedBases>::configure(meta, advices, lagrange_coeffs, range_check);

        let poseidon_config = PoseidonChip::configure::<P128Pow5T3>(
            meta,
            advices[6..9].try_into().unwrap(),
            advices[5],
            rc_a,
            rc_b,
        );

        let sinsemilla_config_1 = SinsemillaChip::configure(
            meta,
            advices[..5].try_into().unwrap(),
            advices[6],
            lagrange_coeffs[0],
            lookup,
            range_check,
            false,
        );
        let merkle_config_1 = MerkleChip::configure(meta, sinsemilla_config_1.clone());

        let sinsemilla_config_2 = SinsemillaChip::configure(
            meta,
            advices[5..].try_into().unwrap(),
            advices[7],
            lagrange_coeffs[1],
            lookup,
            range_check,
            false,
        );
        let merkle_config_2 = MerkleChip::configure(meta, sinsemilla_config_2);

        let note_commit_config =
            NoteCommitChip::configure(meta, advices, sinsemilla_config_1.clone());

        let recv_step = RecvStepConfig::configure(meta, &advices);

        Config {
            primary,
            advices,
            ecc_config,
            poseidon_config,
            merkle_config_1,
            merkle_config_2,
            sinsemilla_config_1,
            note_commit_config,
            recv_step,
        }
    }

    fn synthesize(
        &self,
        config: Config,
        mut layouter: impl Layouter<pallas::Base>,
    ) -> Result<(), plonk::Error> {
        SinsemillaChip::load(config.sinsemilla_config_1.clone(), &mut layouter)?;
        // AnchoredBase = the post-NU6.2 (fixed) incomplete-addition base.
        let ecc_chip = EccChip::construct(config.ecc_config.clone(), CircuitVersion::AnchoredBase);
        let poseidon_chip = || PoseidonChip::construct(config.poseidon_config.clone());

        // --- Witness note fields ---------------------------------------------------------
        let g_d = NonIdentityPoint::new(ecc_chip.clone(), layouter.namespace(|| "g_d"), self.g_d)?;
        let pk_d =
            NonIdentityPoint::new(ecc_chip.clone(), layouter.namespace(|| "pk_d"), self.pk_d)?;
        let v = assign_free_advice(layouter.namespace(|| "v"), config.advices[0], self.v)?;
        let rho = assign_free_advice(layouter.namespace(|| "rho"), config.advices[0], self.rho)?;
        let psi = assign_free_advice(layouter.namespace(|| "psi"), config.advices[0], self.psi)?;
        // The tag hashes this same cell: NoteCommit copy-constrains it into cmx.
        let psi_for_tag = psi.clone();
        let rcm = ScalarFixed::new(ecc_chip.clone(), layouter.namespace(|| "rcm"), self.rcm)?;
        let salt = assign_free_advice(layouter.namespace(|| "salt"), config.advices[0], self.salt)?;

        // --- (1) note commitment ---------------------------------------------------------
        let cm = note_commit(
            layouter.namespace(|| "NoteCommit"),
            SinsemillaChip::construct(config.sinsemilla_config_1.clone()),
            ecc_chip.clone(),
            NoteCommitChip::construct(config.note_commit_config.clone()),
            g_d.inner(),
            pk_d.inner(),
            v.clone(),
            rho,
            psi,
            rcm,
        )?;
        let cmx = cm.extract_p().inner().clone();

        // --- (5) payment tag = Poseidon(TAG_DOMAIN, psi, cmx) ------------------------------
        let domain = layouter.assign_region(
            || "tag domain",
            |mut region| {
                region.assign_advice_from_constant(
                    || "TAG_DOMAIN",
                    config.advices[0],
                    0,
                    pallas::Base::from_u128(memo::TAG_DOMAIN),
                )
            },
        )?;
        let tag = Poseidon::<3>::init(poseidon_chip(), layouter.namespace(|| "tag init"))?.hash(
            layouter.namespace(|| "payment_tag"),
            [domain, psi_for_tag, cmx.clone()],
        )?;
        layouter.constrain_instance(tag.cell(), config.primary, PAYMENT_TAG)?;

        // --- (2) Merkle path to anchor ---------------------------------------------------
        let root = GadgetMerklePath::construct(
            [
                MerkleChip::construct(config.merkle_config_1.clone()),
                MerkleChip::construct(config.merkle_config_2.clone()),
            ],
            OrchardHashDomains::MerkleCrh,
            self.pos,
            self.path,
        )
        .calculate_root(layouter.namespace(|| "Merkle path"), cmx)?;
        layouter.constrain_instance(root.cell(), config.primary, ANCHOR)?;

        // --- (3) receiver leaf and its path to recv_root ---------------------------------
        let mut cur = Poseidon::<5>::init(poseidon_chip(), layouter.namespace(|| "leaf init"))?
            .hash(
                layouter.namespace(|| "receiver leaf"),
                [
                    g_d.inner().x(),
                    g_d.inner().y(),
                    pk_d.inner().x(),
                    pk_d.inner().y(),
                    salt,
                ],
            )?;
        let rs = &config.recv_step;
        let mut acc: Option<AssignedCell<pallas::Base, pallas::Base>> = None;
        for i in 0..RECV_DEPTH {
            let bit = self
                .leaf_index
                .map(|k| pallas::Base::from(((k >> i) & 1) as u64));
            let sib = self.recv_path.map(|p| p[i]);
            let pow = pallas::Base::from(1u64 << i);
            let (left, right, acc_next) = layouter.assign_region(
                || format!("receiver step {i}"),
                |mut region| {
                    rs.q.enable(&mut region, 0)?;
                    let c = cur.copy_advice(|| "cur", &mut region, rs.cur, 0)?;
                    region.assign_advice(|| "sib", rs.sib, 0, || sib)?;
                    region.assign_advice(|| "bit", rs.bit, 0, || bit)?;
                    let cv = c.value().copied();
                    let l = cv.zip(sib).zip(bit).map(|((c, s), b)| c + b * (s - c));
                    let r = cv.zip(sib).zip(bit).map(|((c, s), b)| s + b * (c - s));
                    let left = region.assign_advice(|| "left", rs.left, 0, || l)?;
                    let right = region.assign_advice(|| "right", rs.right, 0, || r)?;
                    let prev = match &acc {
                        None => region.assign_advice_from_constant(
                            || "acc = 0",
                            rs.acc_prev,
                            0,
                            pallas::Base::ZERO,
                        )?,
                        Some(a) => a.copy_advice(|| "acc_prev", &mut region, rs.acc_prev, 0)?,
                    };
                    region.assign_fixed(|| "2^i", rs.pow, 0, || Value::known(pow))?;
                    let next_v = prev.value().copied().zip(bit).map(|(a, b)| a + b * pow);
                    let next = region.assign_advice(|| "acc_next", rs.acc_next, 0, || next_v)?;
                    Ok((left, right, next))
                },
            )?;
            cur = Poseidon::<2>::init(poseidon_chip(), layouter.namespace(|| "node init"))?.hash(
                layouter.namespace(|| format!("receiver node {i}")),
                [left, right],
            )?;
            acc = Some(acc_next);
        }
        layouter.constrain_instance(cur.cell(), config.primary, RECV_ROOT)?;
        layouter.constrain_instance(
            acc.expect("RECV_DEPTH > 0").cell(),
            config.primary,
            LEAF_INDEX,
        )?;

        // --- (4) public value ------------------------------------------------------------
        layouter.constrain_instance(v.cell(), config.primary, VALUE)?;

        // --- (6) fill binding ------------------------------------------------------------
        for (j, idx) in [FILL_BINDING_HI, FILL_BINDING_LO].into_iter().enumerate() {
            let limb = assign_free_advice(
                layouter.namespace(|| "fill binding limb"),
                config.advices[0],
                self.fill_binding.map(|b| b[j]),
            )?;
            layouter.constrain_instance(limb.cell(), config.primary, idx)?;
        }

        Ok(())
    }
}

// ---------------------------------------------------------------------------------------
// Keys, proving, verification
// ---------------------------------------------------------------------------------------

pub struct Keys {
    pub params: Params<vesta::Affine>,
    pub pk: plonk::ProvingKey<vesta::Affine>,
}

impl Keys {
    /// Transparent setup (Halo2 IPA): no trusted ceremony; anyone can rebuild identical keys.
    pub fn build() -> Self {
        let params = Params::new(K);
        let empty = PaymentCircuit::default();
        let vk = plonk::keygen_vk(&params, &empty).expect("keygen_vk");
        let pk = plonk::keygen_pk(&params, vk, &empty).expect("keygen_pk");
        Keys { params, pk }
    }

    pub fn vk(&self) -> &plonk::VerifyingKey<vesta::Affine> {
        self.pk.get_vk()
    }
}

pub fn prove(
    keys: &Keys,
    circuit: PaymentCircuit,
    instance: &[pallas::Base; NUM_PUBLIC],
    rng: impl rand::CryptoRng,
) -> Result<Vec<u8>, plonk::Error> {
    let mut transcript = Blake2bWrite::<_, vesta::Affine, _>::init(vec![]);
    plonk::create_proof(
        &keys.params,
        &keys.pk,
        &[circuit],
        &[&[&instance[..]]],
        rng,
        &mut transcript,
    )?;
    Ok(transcript.finalize())
}

pub fn verify(
    params: &Params<vesta::Affine>,
    vk: &plonk::VerifyingKey<vesta::Affine>,
    proof: &[u8],
    instance: &[pallas::Base; NUM_PUBLIC],
) -> Result<(), plonk::Error> {
    let strategy = SingleVerifier::new(params);
    let mut transcript = Blake2bRead::init(proof);
    plonk::verify_proof(params, vk, strategy, &[&[&instance[..]]], &mut transcript)
}

// ---------------------------------------------------------------------------------------
// Native helpers (what the payer's wallet, the locker and watchers compute off-circuit)
// ---------------------------------------------------------------------------------------

/// Receiver leaf `Poseidon(x(g_d), y(g_d), x(pk_d), y(pk_d), salt)`; must match the circuit.
pub fn recv_leaf(g_d: &pallas::Affine, pk_d: &pallas::Affine, salt: pallas::Base) -> pallas::Base {
    let g = g_d.coordinates().unwrap();
    let p = pk_d.coordinates().unwrap();
    poseidon::Hash::<_, P128Pow5T3, ConstantLength<5>, 3, 2>::init().hash([
        *g.x(),
        *g.y(),
        *p.x(),
        *p.y(),
        salt,
    ])
}

/// Receiver-tree inner node `Poseidon(left, right)`.
pub fn recv_node(left: pallas::Base, right: pallas::Base) -> pallas::Base {
    poseidon::Hash::<_, P128Pow5T3, ConstantLength<2>, 3, 2>::init().hash([left, right])
}

/// The note's one-time tag `Poseidon(TAG_DOMAIN, ψ, cmx)` ([`memo::payment_tag_field`]); must
/// match the circuit. See [the payment tag](crate#the-payment-tag).
pub fn payment_tag(psi: pallas::Base, cmx: pallas::Base) -> pallas::Base {
    memo::payment_tag_field(psi, cmx)
}

/// [`payment_tag`] of a note (its sender or receiver computes this; nobody else can).
pub fn payment_tag_of(note: &Note) -> pallas::Base {
    payment_tag(
        note.rseed().psi(&note.rho()),
        ExtractedNoteCommitment::from(note.commitment()).inner(),
    )
}

/// The root reached from `leaf` at `index` with `path` (siblings bottom-up).
pub fn recv_root_from_path(
    leaf: pallas::Base,
    index: u32,
    path: &[pallas::Base; RECV_DEPTH],
) -> pallas::Base {
    path.iter().enumerate().fold(leaf, |cur, (i, sib)| {
        if (index >> i) & 1 == 1 {
            recv_node(*sib, cur)
        } else {
            recv_node(cur, *sib)
        }
    })
}

/// An order's full receiver tree: exactly [`MAX_FILLS`] leaves (the locker fills unused slots
/// with fresh receivers or random field elements).
pub struct RecvTree {
    levels: Vec<Vec<pallas::Base>>,
}

impl RecvTree {
    pub fn new(leaves: Vec<pallas::Base>) -> Self {
        assert_eq!(
            leaves.len(),
            MAX_FILLS,
            "a receiver tree has exactly 2^RECV_DEPTH leaves"
        );
        let mut levels = vec![leaves];
        while levels.last().unwrap().len() > 1 {
            let next = levels
                .last()
                .unwrap()
                .chunks(2)
                .map(|p| recv_node(p[0], p[1]))
                .collect();
            levels.push(next);
        }
        RecvTree { levels }
    }

    pub fn root(&self) -> pallas::Base {
        self.levels[RECV_DEPTH][0]
    }

    pub fn path(&self, index: u32) -> [pallas::Base; RECV_DEPTH] {
        core::array::from_fn(|i| self.levels[i][((index as usize) >> i) ^ 1])
    }
}

/// `bytes32(uint256(x))`: big-endian canonical encoding (the escrow's convention).
pub fn to_be_bytes(x: pallas::Base) -> [u8; 32] {
    let mut b = x.to_repr();
    b.reverse();
    b
}

/// Inverse of [`to_be_bytes`]; `None` unless canonical (`< p`).
pub fn from_be_bytes(b: &[u8; 32]) -> Option<pallas::Base> {
    let mut le = *b;
    le.reverse();
    pallas::Base::from_repr(le).into()
}

/// `[fillBinding >> 128, fillBinding mod 2^128]` as field elements (injective: each < 2^128).
pub fn fill_binding_limbs(fill_binding: &[u8; 32]) -> [pallas::Base; 2] {
    core::array::from_fn(|j| {
        let mut le = [0u8; 32];
        for (k, byte) in fill_binding[16 * j..16 * (j + 1)].iter().rev().enumerate() {
            le[k] = *byte;
        }
        pallas::Base::from_repr(le).unwrap()
    })
}

/// The public inputs of one Lane P proof, as the escrow's `PaymentStatement` carries them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicInputs {
    pub anchor: pallas::Base,
    pub recv_root: pallas::Base,
    pub leaf_index: u32,
    pub value: u64,
    pub payment_tag: pallas::Base,
    pub fill_binding: [u8; 32],
}

impl PublicInputs {
    /// From the statement's fields: `ironwood_root` as the light client stores it (little-endian
    /// Pallas encoding), `recv_root` and `payment_tag` as big-endian `bytes32`. `None` if any
    /// field element is non-canonical or the index is out of range: such a claim is false.
    pub fn from_statement(
        ironwood_root: &[u8; 32],
        recv_root: &[u8; 32],
        leaf_index: u32,
        amount: u64,
        payment_tag: &[u8; 32],
        fill_binding: &[u8; 32],
    ) -> Option<Self> {
        if leaf_index as usize >= MAX_FILLS {
            return None;
        }
        Some(PublicInputs {
            anchor: Option::from(pallas::Base::from_repr(*ironwood_root))?,
            recv_root: from_be_bytes(recv_root)?,
            leaf_index,
            value: amount,
            payment_tag: from_be_bytes(payment_tag)?,
            fill_binding: *fill_binding,
        })
    }

    pub fn to_instance(&self) -> [pallas::Base; NUM_PUBLIC] {
        let [hi, lo] = fill_binding_limbs(&self.fill_binding);
        let mut out = [pallas::Base::ZERO; NUM_PUBLIC];
        out[ANCHOR] = self.anchor;
        out[RECV_ROOT] = self.recv_root;
        out[LEAF_INDEX] = pallas::Base::from(self.leaf_index as u64);
        out[VALUE] = pallas::Base::from(self.value);
        out[PAYMENT_TAG] = self.payment_tag;
        out[FILL_BINDING_HI] = hi;
        out[FILL_BINDING_LO] = lo;
        out
    }
}

fn random_base(rng: &mut impl Rng) -> pallas::Base {
    let bytes: [u8; 64] = rng.random();
    pallas::Base::from_uniform_bytes(&bytes)
}

pub struct PaymentWitness {
    pub circuit: PaymentCircuit,
    pub public: PublicInputs,
    pub instance: [pallas::Base; NUM_PUBLIC],
    /// The note's extracted commitment (public on the Zcash chain).
    pub cmx: pallas::Base,
    /// The note's secret `ψ` (with `cmx`, it gives the tag).
    pub psi: pallas::Base,
    /// The note itself (what the dispute checker recovers from the opening).
    pub note: Note,
    /// The receiver leaf and its path to `recv_root`.
    pub leaf: pallas::Base,
    pub recv_path: [pallas::Base; RECV_DEPTH],
}

impl PaymentWitness {
    /// The payer's witness for a real note it created: `note` (an Ironwood `NoteVersion::V3`
    /// note, as recovered from its output), `merkle_path` from its `cmx` to the anchor (the
    /// Ironwood note-commitment tree at the claim's checkpoint), the receiver `salt` and the
    /// receiver-tree path of `leaf_index`, and the fill's binding. `None` for a non-V3 note.
    ///
    /// The public inputs are computed from the witness (anchor = `merkle_path.root(cmx)`,
    /// `recv_root` from the path), so a caller compares them with the onchain statement before
    /// proving: a mismatch is a wrong witness, not a proof that fails later.
    pub fn for_note(
        note: &Note,
        merkle_path: &MerklePath,
        salt: pallas::Base,
        leaf_index: u32,
        recv_path: [pallas::Base; RECV_DEPTH],
        fill_binding: [u8; 32],
    ) -> Option<PaymentWitness> {
        if note.version() != NoteVersion::V3 || leaf_index as usize >= MAX_FILLS {
            return None;
        }
        let recipient = note.recipient();
        let value = note.value().inner();
        let rho = note.rho();
        let g_d_pt = recipient.g_d();
        let pk_d_pt = recipient.pk_d().inner();
        let psi = note.rseed().psi(&rho);
        let rcm = note
            .rseed()
            .rcm_v3(&rho, &g_d_pt, &pk_d_pt, value, &psi)
            .inner();

        let cmx_nc = ExtractedNoteCommitment::from(note.commitment());
        let cmx = cmx_nc.inner();
        let anchor = Option::from(pallas::Base::from_repr(merkle_path.root(cmx_nc).to_bytes()))?;
        let path = merkle_path.auth_path().map(|n| n.inner());

        let g_d = (*g_d_pt).to_affine();
        let pk_d = (*pk_d_pt).to_affine();
        let leaf = recv_leaf(&g_d, &pk_d, salt);

        let public = PublicInputs {
            anchor,
            recv_root: recv_root_from_path(leaf, leaf_index, &recv_path),
            leaf_index,
            value,
            payment_tag: payment_tag(psi, cmx),
            fill_binding,
        };
        Some(PaymentWitness {
            circuit: PaymentCircuit {
                path: Value::known(path),
                pos: Value::known(merkle_path.position()),
                g_d: Value::known(g_d),
                pk_d: Value::known(pk_d),
                v: Value::known(NoteValue::from_raw(value)),
                rho: Value::known(rho.into_inner()),
                psi: Value::known(psi),
                rcm: Value::known(rcm),
                salt: Value::known(salt),
                recv_path: Value::known(recv_path),
                leaf_index: Value::known(leaf_index),
                fill_binding: Value::known(fill_binding_limbs(&fill_binding)),
            },
            instance: public.to_instance(),
            public,
            cmx,
            psi,
            note: *note,
            leaf,
            recv_path,
        })
    }
}

/// Receiver leaf of an Orchard/Ironwood payment address (its expanded receiver `(g_d, pk_d)`)
/// with `salt`: what a locker commits for one fill, and what the circuit recomputes.
pub fn recv_leaf_of(addr: &orchard::Address, salt: pallas::Base) -> pallas::Base {
    recv_leaf(
        &addr.g_d().to_affine(),
        &addr.pk_d().inner().to_affine(),
        salt,
    )
}

/// Verification only (watchers): the transparent parameters and the verifying key. Anyone
/// rebuilds the same key from the circuit; it is cheaper than [`Keys::build`] (no proving key).
pub struct Verifier {
    pub params: Params<vesta::Affine>,
    pub vk: plonk::VerifyingKey<vesta::Affine>,
}

impl Verifier {
    pub fn build() -> Self {
        let params = Params::new(K);
        let vk = plonk::keygen_vk(&params, &PaymentCircuit::default()).expect("keygen_vk");
        Verifier { params, vk }
    }

    /// Does `proof` verify for exactly these public inputs?
    pub fn verify(&self, proof: &[u8], public: &PublicInputs) -> bool {
        verify(&self.params, &self.vk, proof, &public.to_instance()).is_ok()
    }
}

/// Builds a real Ironwood (NoteVersion::V3, ZIP 2005) note to a fresh diversified receiver at
/// leaf `leaf_index` of a 256-leaf receiver tree (the other leaves random), a random 32-level
/// note-commitment path, and the given fill binding; returns the witness and public inputs.
pub fn example_witness(
    rng: &mut impl Rng,
    value: u64,
    leaf_index: u32,
    fill_binding: [u8; 32],
) -> PaymentWitness {
    assert!((leaf_index as usize) < MAX_FILLS);
    let sk = loop {
        let bytes: [u8; 32] = rng.random();
        let sk = SpendingKey::from_bytes(bytes);
        if bool::from(sk.is_some()) {
            break sk.unwrap();
        }
    };
    let fvk = FullViewingKey::from(&sk);
    // One diversified address per fill: the diversifier index is the leaf index here.
    let recipient = fvk.address_at(leaf_index, Scope::External);

    let rho = loop {
        let r = Rho::from_bytes(&random_base(rng).to_repr());
        if bool::from(r.is_some()) {
            break r.unwrap();
        }
    };
    let note = Note::new(
        recipient,
        NoteValue::from_raw(value),
        rho,
        NoteVersion::V3,
        &mut *rng,
    );
    let merkle_path = MerklePath::dummy(rng);
    let salt = random_base(rng);
    let leaf = recv_leaf_of(&recipient, salt);
    let mut leaves: Vec<pallas::Base> = (0..MAX_FILLS).map(|_| random_base(rng)).collect();
    leaves[leaf_index as usize] = leaf;
    let tree = RecvTree::new(leaves);
    let w = PaymentWitness::for_note(
        &note,
        &merkle_path,
        salt,
        leaf_index,
        tree.path(leaf_index),
        fill_binding,
    )
    .expect("a V3 note");
    debug_assert_eq!(w.public.recv_root, tree.root());
    w
}

#[cfg(test)]
mod tests {
    use super::*;
    use halo2_proofs::dev::MockProver;
    use rand::{rngs::StdRng, SeedableRng};

    const FB: [u8; 32] = [0xab; 32];

    fn ok(c: &PaymentCircuit, instance: [pallas::Base; NUM_PUBLIC]) -> bool {
        MockProver::run(K, c, vec![instance.to_vec()])
            .unwrap()
            .verify()
            .is_ok()
    }

    fn witness(seed: u64, leaf: u32) -> PaymentWitness {
        example_witness(&mut StdRng::seed_from_u64(seed), 1_000_000, leaf, FB)
    }

    #[test]
    fn honest_witness_satisfies() {
        for leaf in [0, 1, 77, 255] {
            let w = witness(leaf as u64 + 1, leaf);
            assert!(ok(&w.circuit, w.instance), "leaf {leaf}");
        }
    }

    #[test]
    fn every_public_input_is_bound() {
        let w = witness(2, 42);
        for idx in 0..NUM_PUBLIC {
            let mut bad = w.instance;
            bad[idx] += pallas::Base::ONE;
            assert!(
                !ok(&w.circuit, bad),
                "tampered public input {idx} must fail"
            );
        }
    }

    #[test]
    fn wrong_leaf_index_fails() {
        let w = witness(3, 42);
        // Claimed at another leaf of the same tree.
        let mut bad = w.instance;
        bad[LEAF_INDEX] = pallas::Base::from(43u64);
        assert!(!ok(&w.circuit, bad));
        // Witness walks the path as another index (root and index both change).
        let mut c = w.circuit.clone();
        c.leaf_index = Value::known(43);
        assert!(!ok(&c, w.instance));
        // Out of range: 8 boolean bits can never sum to 256.
        let mut bad = w.instance;
        bad[LEAF_INDEX] = pallas::Base::from(256u64 + 42);
        assert!(!ok(&w.circuit, bad));
    }

    #[test]
    fn wrong_leaf_fails() {
        let w = witness(4, 9);
        let mut c = w.circuit.clone();
        c.salt = w.circuit.salt.map(|s| s + pallas::Base::ONE); // another fill's receiver
        assert!(!ok(&c, w.instance));
    }

    #[test]
    fn wrong_receiver_path_fails() {
        let w = witness(5, 9);
        for level in [0, RECV_DEPTH - 1] {
            let mut c = w.circuit.clone();
            c.recv_path = w.circuit.recv_path.map(|mut p| {
                p[level] += pallas::Base::ONE;
                p
            });
            assert!(!ok(&c, w.instance), "level {level}");
        }
    }

    #[test]
    fn wrong_tag_fails() {
        let w = witness(6, 0);
        let other = witness(7, 0);
        let mut bad = w.instance;
        bad[PAYMENT_TAG] = other.public.payment_tag; // another note's tag
        assert!(!ok(&w.circuit, bad));
        let mut bad = w.instance;
        bad[PAYMENT_TAG] = w.cmx; // the raw cmx is not the tag
        assert!(!ok(&w.circuit, bad));
        let mut bad = w.instance;
        bad[PAYMENT_TAG] = legacy_tag(w.cmx); // nor the old public Poseidon(cmx)
        assert!(!ok(&w.circuit, bad));
        for (psi, cmx) in [
            (w.psi + pallas::Base::ONE, w.cmx), // this cmx with another ψ
            (other.psi, w.cmx),                 // another note's ψ
            (w.psi, other.cmx),                 // this ψ with another cmx
            (w.cmx, w.psi),                     // swapped inputs
        ] {
            let mut bad = w.instance;
            bad[PAYMENT_TAG] = payment_tag(psi, cmx);
            assert!(!ok(&w.circuit, bad));
        }
    }

    /// The old tag, `Poseidon(cmx)`: anyone could compute it from the Zcash chain.
    fn legacy_tag(cmx: pallas::Base) -> pallas::Base {
        poseidon::Hash::<_, P128Pow5T3, ConstantLength<1>, 3, 2>::init().hash([cmx])
    }

    /// Same note, same tag; different notes, different tags; and the tag is the note's, not a
    /// function of `cmx` alone.
    #[test]
    fn tag_is_deterministic_and_unique_per_note() {
        let a = witness(30, 5);
        let again = PaymentWitness::for_note(
            &a.note,
            &MerklePath::dummy(&mut StdRng::seed_from_u64(99)), // another tree, same note
            pallas::Base::ONE,
            9,
            [pallas::Base::ZERO; RECV_DEPTH],
            [0x11; 32],
        )
        .unwrap();
        assert_eq!(again.public.payment_tag, a.public.payment_tag);
        assert_eq!(payment_tag_of(&a.note), a.public.payment_tag);
        let tags: Vec<_> = (31..39).map(|s| witness(s, 5).public.payment_tag).collect();
        for (i, t) in tags.iter().enumerate() {
            assert_ne!(*t, a.public.payment_tag);
            assert!(!tags[i + 1..].contains(t), "two notes share a tag");
        }
        assert_ne!(a.public.payment_tag, legacy_tag(a.cmx));
    }

    /// The prover can't keep `cmx` and swap `ψ` to get another tag for the same note: the circuit
    /// recomputes `cmx` from the witnessed `ψ`, so another `ψ` moves `cmx` off the anchored leaf,
    /// even with the instance's tag recomputed to match.
    #[test]
    fn another_psi_for_the_same_cmx_fails() {
        let w = witness(40, 3);
        let psi = w.psi + pallas::Base::ONE;
        let mut c = w.circuit.clone();
        c.psi = Value::known(psi);
        assert!(!ok(&c, w.instance));
        let mut inst = w.instance;
        inst[PAYMENT_TAG] = payment_tag(psi, w.cmx);
        assert!(!ok(&c, inst));
        // Another rcm (the other rseed-derived value) with the same ψ also moves cmx.
        let mut c = w.circuit.clone();
        c.rcm = w.circuit.rcm.map(|r| r + pallas::Scalar::ONE);
        assert!(!ok(&c, w.instance));
    }

    #[test]
    fn wrong_fill_binding_fails() {
        let w = witness(8, 3);
        let mut other = FB;
        other[31] ^= 1;
        let mut bad = w.instance;
        bad[FILL_BINDING_LO] = fill_binding_limbs(&other)[1];
        assert!(!ok(&w.circuit, bad));
        // Swapped limbs are a different binding.
        let mut fb = [0u8; 32];
        fb[..16].fill(1);
        let w = example_witness(&mut StdRng::seed_from_u64(9), 5, 3, fb);
        let mut bad = w.instance;
        bad.swap(FILL_BINDING_HI, FILL_BINDING_LO);
        assert!(!ok(&w.circuit, bad));
    }

    #[test]
    fn wrong_note_witness_fails() {
        let w = witness(10, 7);
        let mut c = w.circuit.clone();
        c.v = Value::known(NoteValue::from_raw(999_999)); // pay less than claimed
        assert!(!ok(&c, w.instance));
        let mut c = w.circuit.clone();
        c.pos = w.circuit.pos.map(|p| p ^ 1); // wrong note-tree position
        assert!(!ok(&c, w.instance));
    }

    #[test]
    fn native_helpers_agree() {
        let w = witness(11, 200);
        assert_eq!(
            recv_root_from_path(w.leaf, 200, &w.recv_path),
            w.public.recv_root
        );
        assert_ne!(
            recv_root_from_path(w.leaf, 201, &w.recv_path),
            w.public.recv_root
        );
        // Statement round-trip: big-endian bytes32 for recvRoot/paymentTag.
        let mut anchor_le = w.public.anchor.to_repr();
        let back = PublicInputs::from_statement(
            &anchor_le,
            &to_be_bytes(w.public.recv_root),
            200,
            1_000_000,
            &to_be_bytes(w.public.payment_tag),
            &FB,
        )
        .unwrap();
        assert_eq!(back, w.public);
        assert_eq!(back.to_instance(), w.instance);
        // Non-canonical encodings and out-of-range indices are rejected.
        let p_be: [u8; 32] = {
            let mut b = (-pallas::Base::ONE).to_repr();
            b.reverse();
            b[31] = b[31].wrapping_add(1); // p itself
            b
        };
        assert!(from_be_bytes(&p_be).is_none());
        assert!(PublicInputs::from_statement(&anchor_le, &p_be, 0, 1, &p_be, &FB).is_none());
        anchor_le[31] = 0xff;
        assert!(PublicInputs::from_statement(
            &anchor_le,
            &to_be_bytes(w.public.recv_root),
            0,
            1,
            &to_be_bytes(w.public.payment_tag),
            &FB
        )
        .is_none());
        assert!(PublicInputs::from_statement(
            &w.public.anchor.to_repr(),
            &to_be_bytes(w.public.recv_root),
            256,
            1,
            &to_be_bytes(w.public.payment_tag),
            &FB
        )
        .is_none());
        // fill_binding_limbs is the big-endian 128-bit split.
        let mut fb = [0u8; 32];
        fb[15] = 2; // hi = 2
        fb[31] = 3; // lo = 3
        assert_eq!(
            fill_binding_limbs(&fb),
            [pallas::Base::from(2u64), pallas::Base::from(3u64)]
        );
    }

    /// The dispute checker's native tag (crate `p00r-memo`, from the note it recovers with the
    /// opening) is the tag this circuit exposes.
    #[test]
    fn memo_crate_tag_matches_circuit_tag() {
        for seed in 20..24 {
            let w = witness(seed, seed as u32);
            assert_eq!(
                memo::payment_tag(&w.note),
                to_be_bytes(w.public.payment_tag)
            );
        }
    }

    /// A real proof (not MockProver) fails if any public input changes, and the proof for one
    /// fill does not verify for another fill of the same note.
    #[test]
    fn real_proof_binds_every_public_input() {
        let keys = Keys::build();
        let mut rng = StdRng::seed_from_u64(12);
        let w = example_witness(&mut rng, 1_000_000, 17, FB);
        let proof = prove(&keys, w.circuit.clone(), &w.instance, &mut rng).expect("prove");
        verify(&keys.params, keys.vk(), &proof, &w.instance).expect("honest proof verifies");
        // A watcher's verifier (vk only, rebuilt independently) accepts the same proof.
        let v = Verifier::build();
        assert!(v.verify(&proof, &w.public));
        let mut other = w.public;
        other.leaf_index ^= 1;
        assert!(!v.verify(&proof, &other));
        assert!(!v.verify(&proof[1..], &w.public), "a truncated proof");
        for idx in 0..NUM_PUBLIC {
            let mut bad = w.instance;
            bad[idx] += pallas::Base::ONE;
            assert!(
                verify(&keys.params, keys.vk(), &proof, &bad).is_err(),
                "tampered public input {idx} verified"
            );
        }
        // A wrong tag fails verification: the old public Poseidon(cmx), or this cmx with
        // another ψ.
        for tag in [
            legacy_tag(w.cmx),
            payment_tag(w.psi + pallas::Base::ONE, w.cmx),
        ] {
            let mut bad = w.public;
            bad.payment_tag = tag;
            assert!(!v.verify(&proof, &bad), "a wrong tag verified");
        }
        // An honest prover cannot make a proof for the same note at another leaf.
        let mut c = w.circuit.clone();
        c.leaf_index = Value::known(18);
        let mut inst = w.instance;
        inst[LEAF_INDEX] = pallas::Base::from(18u64);
        assert!(MockProver::run(K, &c, vec![inst.to_vec()])
            .unwrap()
            .verify()
            .is_err());
    }
}
