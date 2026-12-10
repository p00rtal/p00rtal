//! Test vectors (feature `vectors`): real Ironwood outputs and a note-commitment tree around
//! them, for the tests and the SP1 host.
//!
//! Each paying output comes from `orchard`'s own bundle builder with the same calls as the sim
//! wallet's `build_ironwood` (`crates/p00r-worker/src/zwallet.rs`): `BundleType::DEFAULT`,
//! `BundleVersion::ironwood_v3()`, one output with our ovk and the fill memo, padded to two
//! actions. The builder draws `rseed` from its RNG and has no way to take a chosen one, so
//! [`ironwood_output`] builds twice from one seed: once to find which 32-byte draw became the
//! output's `rseed`, then again with [`derive_rseed`]'s value spliced into that draw. It checks
//! that the result carries the chosen seed. A real Lane Z wallet needs a builder that takes the
//! seed (R2-10's "custom note builder"); this is a stand-in for vectors only.
//!
//! The vectors are not mined: a mined regtest vector (fast local testing) is follow-up work,
//! and only adds the transaction around the same action fields.

use core::convert::Infallible;

use ff::{Field, FromUniformBytes, PrimeField};
use group::{Curve, GroupEncoding};
use incrementalmerkletree::{frontier::CommitmentTree, witness::IncrementalWitness};
use orchard::{
    builder::{Builder, BundleType},
    bundle::BundleVersion,
    keys::{FullViewingKey, OutgoingViewingKey, Scope, SpendingKey},
    note::{ExtractedNoteCommitment, Note},
    tree::{Anchor, MerkleHashOrchard},
    value::NoteValue,
    Address,
};
use pasta_curves::{
    arithmetic::{CurveAffine, CurveExt},
    pallas,
};
use rand::{rngs::StdRng, Rng, RngExt, SeedableRng, TryCryptoRng, TryRng};

use crate::{
    derive_rseed, recv_leaf, recv_node, to_be_bytes, Item, Witness, BURN_SALT, MAX_FILLS, NOTE_TREE_DEPTH,
    RECV_DEPTH,
};
use p00r_memo::{fill_memo, ActionFields, Opening};

/// An RNG that records every 32-byte fill and can replace fill number `k` with chosen bytes. The
/// inner stream advances the same either way, so every other draw is unchanged.
struct SpliceRng {
    inner: StdRng,
    fills: Vec<[u8; 32]>,
    splice: Option<(usize, [u8; 32])>,
}

impl SpliceRng {
    fn new(seed: u64, splice: Option<(usize, [u8; 32])>) -> Self {
        SpliceRng { inner: StdRng::seed_from_u64(seed), fills: vec![], splice }
    }
}

impl TryRng for SpliceRng {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(self.inner.next_u32())
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(self.inner.next_u64())
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.inner.fill_bytes(dst);
        if dst.len() == 32 {
            if let Some((k, b)) = self.splice {
                if self.fills.len() == k {
                    dst.copy_from_slice(&b);
                }
            }
            self.fills.push(dst.try_into().unwrap());
        }
        Ok(())
    }
}

impl TryCryptoRng for SpliceRng {}

/// One paying Ironwood output: the action fields as a v6 transaction carries them, and its note.
#[derive(Clone)]
pub struct Output {
    pub fields: ActionFields,
    pub note: Note,
    /// Index of the paying action in its two-action bundle.
    pub action_index: usize,
}

/// Builds an Ironwood bundle paying `value` to `to` with `memo` (ovk = `ovk`, so the payer can
/// recover the opening), whose output's seed is exactly `rseed`. Deterministic in `seed`.
pub fn ironwood_output(seed: u64, ovk: &OutgoingViewingKey, to: Address, value: u64, memo: &[u8; 512], rseed: [u8; 32]) -> Output {
    let build = |rng: &mut SpliceRng| {
        let version = BundleVersion::ironwood_v3();
        let mut b = Builder::new(BundleType::DEFAULT, version, version.default_flags(), Anchor::empty_tree()).expect("Ironwood builder");
        b.add_output(Some(ovk.clone()), to, NoteValue::from_raw(value), *memo).expect("output");
        // The PCZT form of the same bundle (no Halo2 needed): proving and signing later don't
        // change an action's nf, cmx, epk or ciphertexts.
        let (bundle, meta) = b.build_for_pczt(&mut *rng).expect("build");
        let k = meta.output_action_index(0).expect("output index");
        let act = &bundle.actions()[k];
        let o = act.output();
        let rho = orchard::note::Rho::from_bytes(&act.spend().nullifier().to_bytes()).unwrap();
        let note = Note::from_parts(o.recipient().unwrap(), o.value().unwrap(), rho, o.rseed().unwrap(), orchard::NoteVersion::V3).unwrap();
        let fields = ActionFields::from(act);
        let (opened, m) = p00r_memo::open_output(&fields, &Opening::for_note(&note)).expect("opens");
        assert!(opened == note && &m == memo);
        Output { fields, note, action_index: k }
    };
    let mut rec = SpliceRng::new(seed, None);
    let first = build(&mut rec);
    let k = rec.fills.iter().position(|f| f == first.note.rseed().as_bytes()).expect("rseed is one 32-byte draw");
    let mut sp = SpliceRng::new(seed, Some((k, rseed)));
    let out = build(&mut sp);
    assert_eq!(out.note.rseed().as_bytes(), &rseed, "the spliced seed is the output's rseed");
    out
}

/// The burn address of a mint's `burnDomain()`: the same derivation as `p00r-payment-circuit`'s
/// `burn::derive` (the tests check they agree), without the Halo2 dependency.
pub struct Burn {
    pub fvk: FullViewingKey,
    pub address: Address,
    /// `burnRecvRoot` (big-endian `bytes32`).
    pub recv_root: [u8; 32],
    /// Leaf 0's path in the burn receiver tree (all-zero subtrees), little-endian.
    pub recv_path: [[u8; 32]; RECV_DEPTH],
}

pub fn burn_address(domain: &[u8; 32]) -> Burn {
    for ctr in 0u8..=255 {
        let mut msg = [0u8; 33];
        msg[..32].copy_from_slice(domain);
        msg[32] = ctr;
        let mut ak = pallas::Point::hash_to_curve("p00rtal-burn-v1-ak")(&msg);
        if ak.to_affine().to_bytes()[31] >> 7 == 1 {
            ak = -ak;
        }
        let nk = *pallas::Point::hash_to_curve("p00rtal-burn-v1-nk")(&msg).to_affine().coordinates().unwrap().x();
        let r = pallas::Point::hash_to_curve("p00rtal-burn-v1-rivk")(&msg).to_affine();
        let rc = r.coordinates().unwrap();
        let mut wide = [0u8; 64];
        wide[..32].copy_from_slice(&rc.x().to_repr());
        wide[32..].copy_from_slice(&rc.y().to_repr());
        let rivk = pallas::Scalar::from_uniform_bytes(&wide);
        let mut raw = [0u8; 96];
        raw[..32].copy_from_slice(&ak.to_affine().to_bytes());
        raw[32..64].copy_from_slice(&nk.to_repr());
        raw[64..].copy_from_slice(&rivk.to_repr());
        let Some(fvk) = FullViewingKey::from_bytes(&raw) else { continue };
        let address = fvk.address_at(0u32, Scope::External);
        let mut leaves = vec![pallas::Base::ZERO; MAX_FILLS];
        leaves[0] = recv_leaf(&address, pallas::Base::ZERO);
        let (root, path) = recv_tree(&leaves, 0);
        return Burn { fvk, address, recv_root: to_be_bytes(root), recv_path: path };
    }
    unreachable!("no valid burn FVK in 256 counters")
}

/// Root and leaf `index`'s path (little-endian siblings) of a full 256-leaf receiver tree.
pub fn recv_tree(leaves: &[pallas::Base], index: usize) -> (pallas::Base, [[u8; 32]; RECV_DEPTH]) {
    assert_eq!(leaves.len(), MAX_FILLS);
    let mut level = leaves.to_vec();
    let mut path = [[0u8; 32]; RECV_DEPTH];
    for (i, p) in path.iter_mut().enumerate() {
        *p = level[(index >> i) ^ 1].to_repr();
        level = level.chunks(2).map(|c| recv_node(c[0], c[1])).collect();
    }
    (level[0], path)
}

fn random_base(rng: &mut impl Rng) -> pallas::Base {
    let b: [u8; 64] = rng.random();
    pallas::Base::from_uniform_bytes(&b)
}

/// A payment before it is placed in a tree: its output, binding and receiver opening.
#[derive(Clone)]
pub struct Payment {
    pub output: Output,
    pub binding: [u8; 32],
    pub rseed_salt: [u8; 32],
    pub recv_root: [u8; 32],
    pub leaf_index: u16,
    pub recv_salt: [u8; 32],
    pub recv_path: [[u8; 32]; RECV_DEPTH],
}

/// A burn of `amount` to `burn` whose memo and seed carry `binding` (a `mintBinding`).
pub fn burn_payment(seed: u64, burn: &Burn, amount: u64, binding: [u8; 32]) -> Payment {
    let burner = spending_key(seed ^ 0xb0b);
    let ovk = FullViewingKey::from(&burner).to_ovk(Scope::External);
    let rseed = derive_rseed(&binding, &BURN_SALT);
    let output = ironwood_output(seed, &ovk, burn.address, amount, &fill_memo(&binding), rseed);
    Payment { output, binding, rseed_salt: BURN_SALT, recv_root: burn.recv_root, leaf_index: 0, recv_salt: [0; 32], recv_path: burn.recv_path }
}

/// An LP's fill payment of `amount` to a locker's fresh receiver at leaf `leaf` of a 256-leaf
/// receiver tree (other leaves random), with a secret rseed salt.
pub fn fill_payment(seed: u64, amount: u64, leaf: u16, binding: [u8; 32]) -> Payment {
    let mut rng = StdRng::seed_from_u64(seed ^ 0xf111);
    let locker = FullViewingKey::from(&spending_key(seed ^ 0x10c));
    let to = locker.address_at(leaf as u32, Scope::External);
    let lp_ovk = FullViewingKey::from(&spending_key(seed ^ 0x1b)).to_ovk(Scope::External);
    let rseed_salt: [u8; 32] = rng.random();
    let recv_salt = random_base(&mut rng);
    let mut leaves: Vec<pallas::Base> = (0..MAX_FILLS).map(|_| random_base(&mut rng)).collect();
    leaves[leaf as usize] = recv_leaf(&to, recv_salt);
    let (root, path) = recv_tree(&leaves, leaf as usize);
    let rseed = derive_rseed(&binding, &rseed_salt);
    let output = ironwood_output(seed, &lp_ovk, to, amount, &fill_memo(&binding), rseed);
    Payment { output, binding, rseed_salt, recv_root: to_be_bytes(root), leaf_index: leaf, recv_salt: recv_salt.to_repr(), recv_path: path }
}

fn spending_key(seed: u64) -> SpendingKey {
    let mut rng = StdRng::seed_from_u64(seed);
    loop {
        let b: [u8; 32] = rng.random();
        if let Some(sk) = Option::from(SpendingKey::from_bytes(b)) {
            return sk;
        }
    }
}

/// Places the payments in one note-commitment tree, between `fillers` random leaves before and
/// after each (other users' notes), and returns each payment's item and witness at the final root.
pub fn assemble(seed: u64, payments: &[Payment], fillers: usize) -> Vec<(Item, Witness)> {
    let mut rng = StdRng::seed_from_u64(seed ^ 0x7ee);
    let mut tree = CommitmentTree::<MerkleHashOrchard, 32>::empty();
    let mut witnesses: Vec<IncrementalWitness<MerkleHashOrchard, 32>> = vec![];
    let append = |tree: &mut CommitmentTree<MerkleHashOrchard, 32>, ws: &mut Vec<IncrementalWitness<MerkleHashOrchard, 32>>, leaf: MerkleHashOrchard| {
        tree.append(leaf).expect("tree not full");
        for w in ws.iter_mut() {
            w.append(leaf).expect("witness not full");
        }
    };
    for p in payments {
        for _ in 0..fillers {
            let f = MerkleHashOrchard::from_bytes(&random_base(&mut rng).to_repr()).unwrap();
            append(&mut tree, &mut witnesses, f);
        }
        let cmx: ExtractedNoteCommitment = Option::from(ExtractedNoteCommitment::from_bytes(&p.output.fields.cmx)).unwrap();
        append(&mut tree, &mut witnesses, MerkleHashOrchard::from_cmx(&cmx));
        witnesses.push(IncrementalWitness::from_tree(tree.clone()).expect("non-empty tree"));
    }
    for _ in 0..fillers {
        let f = MerkleHashOrchard::from_bytes(&random_base(&mut rng).to_repr()).unwrap();
        append(&mut tree, &mut witnesses, f);
    }
    let root = tree.root().to_bytes();
    payments
        .iter()
        .zip(witnesses)
        .map(|(p, w)| {
            let path = orchard::tree::MerklePath::from(w.path().expect("path"));
            let cmx = Option::from(ExtractedNoteCommitment::from_bytes(&p.output.fields.cmx)).unwrap();
            assert_eq!(path.root(cmx).to_bytes(), root, "witness root = tree root");
            let auth: [[u8; 32]; NOTE_TREE_DEPTH] = core::array::from_fn(|i| path.auth_path()[i].to_bytes());
            let item = Item {
                ironwood_root: root,
                recv_root: p.recv_root,
                leaf_index: p.leaf_index,
                amount: p.output.note.value().inner(),
                binding: p.binding,
                payment_tag: p00r_memo::payment_tag(&p.output.note),
            };
            let witness = Witness {
                recipient: p.output.note.recipient().to_raw_address_bytes(),
                nf: p.output.fields.nf,
                cmx: p.output.fields.cmx,
                epk: p.output.fields.epk,
                enc_ciphertext: p.output.fields.enc_ciphertext,
                rseed_salt: p.rseed_salt,
                recv_salt: p.recv_salt,
                recv_path: p.recv_path,
                position: path.position(),
                auth_path: auth,
            };
            (item, witness)
        })
        .collect()
}

/// The anvil golden values (`p00r-payment-circuit` `burn::golden_vector`): chain 31337, the mint
/// at `0x5FbDB2315678afecb367f032d93F642f64180aa3`, pool 1.
pub const GOLDEN_BURN_DOMAIN: [u8; 32] = hex32("1d01b095fa4155eb9838a6b8eead4cb1f89d495c75bbc3a9a8e362d4731ad686");
/// `mintBinding(0x70997970C51812dc3A010C7d01b50e0d17dc79C8, 50_000_000, 1)` of that mint:
/// `cast keccak $(cast abi-encode "f(string,uint256,address,address,uint256,uint256)"
/// p00rtal-mint 31337 0x5FbDB2315678afecb367f032d93F642f64180aa3
/// 0x70997970C51812dc3A010C7d01b50e0d17dc79C8 50000000 1)`.
pub const GOLDEN_MINT_BINDING: [u8; 32] = hex32("b2014ce8fadad670331a06bb7fd5940456f662c59bae7d527698bd07f5eee0ef");
pub const GOLDEN_MINT_AMOUNT: u64 = 50_000_000;

pub const fn hex32(s: &str) -> [u8; 32] {
    const fn nib(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("lowercase hex"),
        }
    }
    let b = s.as_bytes();
    assert!(b.len() == 64);
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (nib(b[2 * i]) << 4) | nib(b[2 * i + 1]);
        i += 1;
    }
    out
}

/// A batch of `n` items in one tree: burns of the golden mint (distinct nonces, so distinct
/// bindings) alternating with fills. Bindings other than the golden one are synthetic.
pub fn batch(seed: u64, n: usize, fillers: usize) -> Vec<(Item, Witness)> {
    let burn = burn_address(&GOLDEN_BURN_DOMAIN);
    let payments: Vec<Payment> = (0..n)
        .map(|i| {
            let s = seed.wrapping_add(i as u64 * 1_000_003);
            if i == 0 {
                burn_payment(s, &burn, GOLDEN_MINT_AMOUNT, GOLDEN_MINT_BINDING)
            } else if i % 2 == 0 {
                let mut b = GOLDEN_MINT_BINDING;
                b[..8].copy_from_slice(&(i as u64).to_le_bytes());
                burn_payment(s, &burn, 1_000_000 + i as u64, b)
            } else {
                let mut b = [0xf1u8; 32];
                b[..8].copy_from_slice(&(i as u64).to_le_bytes());
                fill_payment(s, 2_500_000 + i as u64, (i % MAX_FILLS) as u16, b)
            }
        })
        .collect();
    assemble(seed, &payments, fillers)
}
