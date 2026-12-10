//! p00rtal **Lane Z** statement (spike, unaudited): what the SP1 payment guest proves, in plain
//! Rust, so the same code runs natively (tests, watchers, the host's pre-check) and inside the
//! guest (`guest/`, `riscv64im-succinct-zkvm-elf`). Design: `an internal record`.
//!
//! # The statement (one item; a proof covers a batch of 1..=[`MAX_BATCH`] items)
//!
//! Public (the [`Item`], committed as ABI public values, [`public_values`]):
//! `ironwoodRoot, recvRoot, leafIndex, amount, binding, paymentTag`.
//!
//! Private (the [`Witness`]): the receiver `(d, pk_d)`, the paying action's `nf` (= ρ), `cmx`,
//! `epk` and `encCiphertext`, the rseed salt, the receiver salt and depth-8 receiver path, and
//! the note's position and depth-32 Sinsemilla path.
//!
//! The guest accepts iff, for every item:
//!
//! 1. **Binding (rseed derivation).** `rseed = BLAKE2b-256("p00rtal_rseed_v1", binding ‖ salt)`
//!    ([`derive_rseed`]) and the Ironwood (V3, ZIP 2005) note
//!    `(d, pk_d, v = amount, ρ = nf, rseed)` commits to the action's `cmx`. So the note commitment
//!    itself names one binding: another fill or mint binding gives another `rseed`, so another
//!    `ψ` and `rcm`, so another `cmx`. Burns use `salt = 0` ([`BURN_SALT`]), so anyone can prove
//!    them; fills use a secret salt, so `esk` and `ψ` stay private to the payer.
//! 2. **Amount.** The note's value is exactly `amount` (it is an input of the commitment in 1).
//! 3. **Receiver.** `Poseidon(x(g_d), y(g_d), x(pk_d), y(pk_d), recvSalt)` is leaf `leafIndex`
//!    (< 256) of the depth-8 Poseidon tree `recvRoot` (the Lane P relation). For a mint
//!    `recvRoot = burnRecvRoot` and `leafIndex = 0`: the burn address.
//! 4. **Anchor.** `cmx` is at `position` in the Ironwood note-commitment tree whose root is
//!    `ironwoodRoot` (Sinsemilla `MerkleCRH`, depth 32), the light client's checkpointed root.
//! 5. **Payment tag.** `paymentTag = Poseidon(TAG_DOMAIN, ψ, cmx)` with `ψ` of that note, as the
//!    canonical big-endian `bytes32` (`< p`), exactly as Lane P and `p00r-memo`.
//! 6. **Memo.** The output decrypts under the note's own `pk_d ‖ esk` (ZIP 212: `esk` from
//!    `rseed`, `epk = [esk] g_d`, the note commits to `cmx`, a V3 plaintext) and its memo is
//!    exactly `fill_memo(binding)` (`p00r_memo::check_memo_binding`). **Not a binding check on
//!    its own in this version**: the ciphertext is a witness, not authenticated by the chain
//!    (that needs the transaction's inclusion: ZIP 244 txid, block, ZIP 221), and anyone who
//!    knows `rseed` can encrypt any memo for the same note. Rule 1 is what binds. The memo is
//!    checked so the proven memo is the one watchers and the burn scanner read, and so the check
//!    is already in place when inclusion lands (`DESIGN-lane-z-v0.1.md` §4).
//!
//! and the batch's payment tags are pairwise distinct (one note settles at most once per proof;
//! across proofs, the contracts' tag registries).
//!
//! Not proven here: the note's block height (`minHeight`, `maxHeight`), `anchorBlockHash` and
//! `dataHash`; the anchor's validity is the light client's (checkpoint guest, R2-01).

use blake2b_simd::Params as Blake2bParams;
use ff::PrimeField;
use group::Curve;
use halo2_poseidon::{ConstantLength, Hash as Poseidon, P128Pow5T3};
use orchard::{
    note::{ExtractedNoteCommitment, RandomSeed, Rho},
    note_encryption::ENC_CIPHERTEXT_SIZE,
    tree::{MerkleHashOrchard, MerklePath},
    value::NoteValue,
    Address, Note, NoteVersion,
};
use pasta_curves::{arithmetic::CurveAffine, pallas};

pub use p00r_memo as memo;
use p00r_memo::{ActionFields, MemoError, Opening};

#[cfg(feature = "vectors")]
pub mod vectors;

/// Depth of an order's receiver tree (the Lane P circuit's `RECV_DEPTH`, 256 fills per order).
pub const RECV_DEPTH: usize = 8;
/// Leaves of a receiver tree.
pub const MAX_FILLS: usize = 1 << RECV_DEPTH;
/// Depth of the Ironwood (Orchard-family) note-commitment tree.
pub const NOTE_TREE_DEPTH: usize = 32;
/// Most items in one proof (a bound on the guest's input, not on SP1).
pub const MAX_BATCH: usize = 256;
/// BLAKE2b personalization of [`derive_rseed`] (16 bytes).
pub const RSEED_PERSONALIZATION: &[u8; 16] = b"p00rtal_rseed_v1";
/// The rseed salt of a burn: public, so any prover can prove any burn (the burn FVK is public
/// anyway, so a burn's rseed is public from its ciphertext).
pub const BURN_SALT: [u8; 32] = [0u8; 32];
/// First word of the public values: `keccak256("p00rtal-lanez-v1")`. It names the encoding, so a
/// proof of another program layout can't be read as a Lane Z batch even under a reused vkey.
pub const PUBLIC_DOMAIN: [u8; 32] = [
    0x35, 0x56, 0xc6, 0xfa, 0xbd, 0x89, 0x62, 0x50, 0xa1, 0xcb, 0xc8, 0x5e, 0x59, 0xb9, 0x33, 0xdf,
    0x6a, 0x30, 0x05, 0x73, 0xa6, 0x01, 0xb1, 0xdb, 0xeb, 0x5c, 0xd8, 0x2e, 0xce, 0x97, 0xb6, 0x13,
];
/// Guest input header (format version 1).
pub const INPUT_MAGIC: [u8; 4] = *b"p0z1";

/// Bytes of one encoded [`Item`].
pub const ITEM_SIZE: usize = 32 + 32 + 2 + 8 + 32 + 32;
/// Bytes of one encoded [`Witness`].
pub const WITNESS_SIZE: usize =
    43 + 32 * 4 + ENC_CIPHERTEXT_SIZE + 32 + 32 * RECV_DEPTH + 4 + 32 * NOTE_TREE_DEPTH;

/// The public part of one Lane Z payment: exactly the `PaymentStatement` fields the guest proves,
/// in the contracts' encodings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Item {
    /// The light client's `ironwoodRoot`: the canonical little-endian Pallas encoding (Zcash's
    /// own serialization of an Orchard-family anchor), as stored.
    pub ironwood_root: [u8; 32],
    /// `bytes32(uint256(recvRoot))`: big-endian, canonical. `burnRecvRoot` for a mint.
    pub recv_root: [u8; 32],
    /// `leafIndex` (< 256). `BURN_LEAF` = 0 for a mint.
    pub leaf_index: u16,
    /// `amount` in zatoshi: the note's exact value.
    pub amount: u64,
    /// `fillBinding` (escrow) or `mintBinding(recipient, amount, nonce)` (BurnMint).
    pub binding: [u8; 32],
    /// `paymentTag`: `Poseidon(TAG_DOMAIN, ψ, cmx)`, big-endian, canonical.
    pub payment_tag: [u8; 32],
}

/// The private witness of one item. For a burn every field is public data: the burn address,
/// the action's fields, salt 0, the burn receiver tree's leaf-0 path and the chain's tree.
#[derive(Clone, PartialEq, Eq)]
pub struct Witness {
    /// The receiver's raw Ironwood address `d ‖ pk_d` (43 bytes).
    pub recipient: [u8; 43],
    /// The paying action's nullifier `nf`, which is the note's ρ.
    pub nf: [u8; 32],
    /// The paying action's `cmx`.
    pub cmx: [u8; 32],
    /// The paying action's `ephemeralKey`.
    pub epk: [u8; 32],
    /// The paying action's `encCiphertext` (580 bytes; the memo is inside).
    pub enc_ciphertext: [u8; ENC_CIPHERTEXT_SIZE],
    /// The rseed salt ([`BURN_SALT`] for burns; a payer secret for fills).
    pub rseed_salt: [u8; 32],
    /// The receiver-leaf salt, a little-endian Pallas base element (0 for the burn address).
    pub recv_salt: [u8; 32],
    /// Receiver-tree siblings, bottom-up, little-endian Pallas base elements.
    pub recv_path: [[u8; 32]; RECV_DEPTH],
    /// The note's position in the note-commitment tree.
    pub position: u32,
    /// Note-commitment tree siblings, bottom-up (`MerkleHashOrchard` encodings).
    pub auth_path: [[u8; 32]; NOTE_TREE_DEPTH],
}

impl core::fmt::Debug for Witness {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // A fill's salt and receiver are the payer's secrets: keep them out of logs.
        f.debug_struct("Witness").field("cmx", &self.cmx).field("position", &self.position).finish_non_exhaustive()
    }
}

/// Why a Lane Z statement is false (the guest panics with it: no proof exists).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Malformed guest input: magic, length, count.
    BadInput,
    /// No item, or more than [`MAX_BATCH`].
    BadBatchSize,
    /// A non-canonical field element or point (ρ, salts, paths, the address).
    BadEncoding,
    /// `leafIndex >= 256`.
    LeafIndexOutOfRange,
    /// The derived rseed is not a valid ZIP 212 seed for this ρ (`esk = 0`; negligible).
    BadRseed,
    /// The note rebuilt from `(receiver, amount, ρ, rseed(binding, salt))` does not commit to the
    /// action's `cmx`: a wrong binding, amount, receiver or salt.
    NoteMismatch,
    /// `paymentTag` is not this note's tag.
    WrongTag,
    /// The receiver is not leaf `leafIndex` of `recvRoot` (for a mint: not the burn address).
    WrongReceiver,
    /// `cmx` is not in the note-commitment tree at `ironwoodRoot`.
    NotInTree,
    /// The output does not decrypt to this note with memo `fill_memo(binding)`.
    Memo(MemoError),
    /// Two items of the batch carry the same payment tag (one note, two settlements).
    DuplicateTag,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Memo(e) => write!(f, "memo: {e}"),
            e => write!(f, "{e:?}"),
        }
    }
}

impl std::error::Error for Error {}

/// `rseed = BLAKE2b-256(personal "p00rtal_rseed_v1", binding ‖ salt)`: the payer's ZIP 212 seed
/// for the output that pays `binding`. It is a PRF of the secret salt for fills (uniform to anyone
/// without it, as ZIP 212 wants) and public for burns. ρ is not an input: the builder fixes ρ (the
/// dummy spend's nullifier) inside the bundle, and ψ, `rcm` and `esk` already mix ρ in.
pub fn derive_rseed(binding: &[u8; 32], salt: &[u8; 32]) -> [u8; 32] {
    let h = Blake2bParams::new().hash_length(32).personal(RSEED_PERSONALIZATION).to_state().update(binding).update(salt).finalize();
    h.as_bytes().try_into().expect("32-byte hash")
}

/// Receiver leaf `Poseidon(x(g_d), y(g_d), x(pk_d), y(pk_d), salt)` (Lane P's `recv_leaf`).
pub fn recv_leaf(addr: &Address, salt: pallas::Base) -> pallas::Base {
    let g = addr.g_d().to_affine();
    let p = addr.pk_d().inner().to_affine();
    let (g, p) = (g.coordinates().unwrap(), p.coordinates().unwrap());
    Poseidon::<_, P128Pow5T3, ConstantLength<5>, 3, 2>::init().hash([*g.x(), *g.y(), *p.x(), *p.y(), salt])
}

/// Receiver-tree node `Poseidon(left, right)` (Lane P's `recv_node`).
pub fn recv_node(left: pallas::Base, right: pallas::Base) -> pallas::Base {
    Poseidon::<_, P128Pow5T3, ConstantLength<2>, 3, 2>::init().hash([left, right])
}

/// The root reached from `leaf` at `index` with `path` (siblings bottom-up).
pub fn recv_root_from_path(leaf: pallas::Base, index: u32, path: &[pallas::Base; RECV_DEPTH]) -> pallas::Base {
    path.iter().enumerate().fold(leaf, |cur, (i, sib)| if (index >> i) & 1 == 1 { recv_node(*sib, cur) } else { recv_node(cur, *sib) })
}

/// `bytes32(uint256(x))`: big-endian canonical (the contracts' convention).
pub fn to_be_bytes(x: pallas::Base) -> [u8; 32] {
    let mut b = x.to_repr();
    b.reverse();
    b
}

fn base_le(b: &[u8; 32]) -> Result<pallas::Base, Error> {
    Option::from(pallas::Base::from_repr(*b)).ok_or(Error::BadEncoding)
}

/// A section marker for cycle accounting: `trace(label, true)` before a section of the check and
/// `trace(label, false)` after it. The guest maps it to SP1's cycle tracker; natively it's a no-op.
pub type Trace<'a> = &'a mut dyn FnMut(&'static str, bool);

/// Rule 3 on its own: `Poseidon(x(g_d), y(g_d), x(pk_d), y(pk_d), recvSalt)` is leaf
/// `leaf_index` of the depth-8 receiver tree `recv_root` (big-endian, as the escrow stores it),
/// with `recv_salt` and `recv_path` (siblings bottom-up) as little-endian Pallas base elements,
/// the [`Witness`] encoding. The guest runs it inside [`verify_item`]; the trusted dispute
/// verifier runs it natively on a Lane P dispute response (PQ15), where the receiver leaf is
/// otherwise only bound by the payer's Halo2 proof.
pub fn check_receiver(recv_root: &[u8; 32], leaf_index: u16, addr: &Address, recv_salt: &[u8; 32], recv_path: &[[u8; 32]; RECV_DEPTH]) -> Result<(), Error> {
    if leaf_index as usize >= MAX_FILLS {
        return Err(Error::LeafIndexOutOfRange);
    }
    let mut path = [pallas::Base::zero(); RECV_DEPTH];
    for (p, b) in path.iter_mut().zip(recv_path.iter()) {
        *p = base_le(b)?;
    }
    let root = recv_root_from_path(recv_leaf(addr, base_le(recv_salt)?), leaf_index as u32, &path);
    if to_be_bytes(root) != *recv_root {
        return Err(Error::WrongReceiver);
    }
    Ok(())
}

/// Checks one item against its witness. `Ok(())` iff rules 1–6 of the statement hold.
pub fn verify_item(item: &Item, w: &Witness) -> Result<(), Error> {
    verify_item_traced(item, w, &mut |_, _| {})
}

/// [`verify_item`] with section markers: `note` (rules 1–2), `tag` (5), `receiver` (3), `tree`
/// (4), `memo` (6).
pub fn verify_item_traced(item: &Item, w: &Witness, trace: Trace) -> Result<(), Error> {
    if item.leaf_index as usize >= MAX_FILLS {
        return Err(Error::LeafIndexOutOfRange);
    }
    // 1–2. The note from the receiver, the amount, ρ and the binding-derived seed commits to cmx.
    trace("note", true);
    let addr: Address = Option::from(Address::from_raw_address_bytes(&w.recipient)).ok_or(Error::BadEncoding)?;
    let rho: Rho = Option::from(Rho::from_bytes(&w.nf)).ok_or(Error::BadEncoding)?;
    let rseed = derive_rseed(&item.binding, &w.rseed_salt);
    let rseed: RandomSeed = Option::from(RandomSeed::from_bytes(rseed, &rho)).ok_or(Error::BadRseed)?;
    let note: Note = Option::from(Note::from_parts(addr, NoteValue::from_raw(item.amount), rho, rseed, NoteVersion::V3)).ok_or(Error::BadRseed)?;
    let cmx = ExtractedNoteCommitment::from(note.commitment());
    if cmx.to_bytes() != w.cmx {
        return Err(Error::NoteMismatch);
    }
    trace("note", false);
    // 5. The payment tag of exactly this note.
    trace("tag", true);
    let tag = p00r_memo::payment_tag_field(note.rseed().psi(&rho), cmx.inner());
    if to_be_bytes(tag) != item.payment_tag {
        return Err(Error::WrongTag);
    }
    trace("tag", false);
    // 3. The receiver is leaf `leafIndex` of `recvRoot`.
    trace("receiver", true);
    check_receiver(&item.recv_root, item.leaf_index, &addr, &w.recv_salt, &w.recv_path)?;
    trace("receiver", false);
    // 4. cmx is in the checkpointed note-commitment tree.
    trace("tree", true);
    let auth: Vec<MerkleHashOrchard> =
        w.auth_path.iter().map(|b| Option::from(MerkleHashOrchard::from_bytes(b)).ok_or(Error::BadEncoding)).collect::<Result<_, _>>()?;
    let auth: [MerkleHashOrchard; NOTE_TREE_DEPTH] = auth.try_into().map_err(|_| Error::BadEncoding)?;
    if MerklePath::from_parts(w.position, auth).root(cmx).to_bytes() != item.ironwood_root {
        return Err(Error::NotInTree);
    }
    trace("tree", false);
    // 6. The output decrypts (ZIP 212) to this note with the fill memo of this binding.
    trace("memo", true);
    let fields = ActionFields { nf: w.nf, cmx: w.cmx, epk: w.epk, enc_ciphertext: w.enc_ciphertext };
    p00r_memo::check_memo_binding(&fields, &Opening::for_note(&note), &item.binding).map_err(Error::Memo)?;
    trace("memo", false);
    Ok(())
}

/// Checks a batch and returns its ABI public values ([`public_values`]).
pub fn verify_batch(items: &[Item], witnesses: &[Witness]) -> Result<Vec<u8>, Error> {
    verify_batch_traced(items, witnesses, &mut |_, _| {})
}

/// [`verify_batch`] with section markers (see [`verify_item_traced`]).
pub fn verify_batch_traced(items: &[Item], witnesses: &[Witness], trace: Trace) -> Result<Vec<u8>, Error> {
    if items.is_empty() || items.len() > MAX_BATCH || items.len() != witnesses.len() {
        return Err(Error::BadBatchSize);
    }
    for (i, w) in items.iter().zip(witnesses) {
        verify_item_traced(i, w, &mut *trace)?;
    }
    let mut tags: Vec<[u8; 32]> = items.iter().map(|i| i.payment_tag).collect();
    tags.sort_unstable();
    if tags.windows(2).any(|p| p[0] == p[1]) {
        return Err(Error::DuplicateTag);
    }
    Ok(public_values(items))
}

/// The guest's whole job: decode its input, check the batch, return the public values to commit.
pub fn run(input: &[u8]) -> Result<Vec<u8>, Error> {
    run_traced(input, &mut |_, _| {})
}

/// [`run`] with section markers (see [`verify_item_traced`]).
pub fn run_traced(input: &[u8], trace: Trace) -> Result<Vec<u8>, Error> {
    let (items, witnesses) = decode_input(input)?;
    verify_batch_traced(&items, &witnesses, trace)
}

// ---------------------------------------------------------------------------------------------
// Public values: `abi.encode(bytes32 domain, Item[] items)`
// ---------------------------------------------------------------------------------------------

/// The ABI public values of a batch, `abi.encode(PUBLIC_DOMAIN, items)` with the Solidity type
///
/// ```solidity
/// struct LaneZItem { bytes32 ironwoodRoot; bytes32 recvRoot; uint16 leafIndex; uint256 amount;
///                    bytes32 binding; bytes32 paymentTag; }
/// bytes memory publicValues = abi.encode(LANEZ_DOMAIN, items); // LaneZItem[]
/// ```
///
/// Layout: `domain ‖ 0x40 ‖ N ‖ N × (6 words)`, so `96 + 192 N` bytes. The verifier adapter
/// rebuilds it from its `PaymentStatement`s and checks the SP1 proof against
/// `sha256(publicValues)`; the guest never sees the statement fields it doesn't prove.
pub fn public_values(items: &[Item]) -> Vec<u8> {
    let mut out = Vec::with_capacity(96 + 192 * items.len());
    out.extend_from_slice(&PUBLIC_DOMAIN);
    out.extend_from_slice(&word_u64(0x40));
    out.extend_from_slice(&word_u64(items.len() as u64));
    for i in items {
        out.extend_from_slice(&i.ironwood_root);
        out.extend_from_slice(&i.recv_root);
        out.extend_from_slice(&word_u64(i.leaf_index as u64));
        out.extend_from_slice(&word_u64(i.amount));
        out.extend_from_slice(&i.binding);
        out.extend_from_slice(&i.payment_tag);
    }
    out
}

fn word_u64(x: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&x.to_be_bytes());
    w
}

// ---------------------------------------------------------------------------------------------
// Guest input: `"p0z1" ‖ u32le N ‖ N × (item ‖ witness)`
// ---------------------------------------------------------------------------------------------

impl Item {
    pub fn to_bytes(&self) -> [u8; ITEM_SIZE] {
        let mut b = [0u8; ITEM_SIZE];
        b[0..32].copy_from_slice(&self.ironwood_root);
        b[32..64].copy_from_slice(&self.recv_root);
        b[64..66].copy_from_slice(&self.leaf_index.to_le_bytes());
        b[66..74].copy_from_slice(&self.amount.to_le_bytes());
        b[74..106].copy_from_slice(&self.binding);
        b[106..138].copy_from_slice(&self.payment_tag);
        b
    }

    pub fn from_bytes(b: &[u8; ITEM_SIZE]) -> Self {
        Item {
            ironwood_root: b[0..32].try_into().unwrap(),
            recv_root: b[32..64].try_into().unwrap(),
            leaf_index: u16::from_le_bytes(b[64..66].try_into().unwrap()),
            amount: u64::from_le_bytes(b[66..74].try_into().unwrap()),
            binding: b[74..106].try_into().unwrap(),
            payment_tag: b[106..138].try_into().unwrap(),
        }
    }
}

impl Witness {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(WITNESS_SIZE);
        b.extend_from_slice(&self.recipient);
        b.extend_from_slice(&self.nf);
        b.extend_from_slice(&self.cmx);
        b.extend_from_slice(&self.epk);
        b.extend_from_slice(&self.enc_ciphertext);
        b.extend_from_slice(&self.rseed_salt);
        b.extend_from_slice(&self.recv_salt);
        self.recv_path.iter().for_each(|n| b.extend_from_slice(n));
        b.extend_from_slice(&self.position.to_le_bytes());
        self.auth_path.iter().for_each(|n| b.extend_from_slice(n));
        debug_assert_eq!(b.len(), WITNESS_SIZE);
        b
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        if b.len() != WITNESS_SIZE {
            return Err(Error::BadInput);
        }
        let mut r = Reader(b);
        Ok(Witness {
            recipient: r.take(),
            nf: r.take(),
            cmx: r.take(),
            epk: r.take(),
            enc_ciphertext: r.take(),
            rseed_salt: r.take(),
            recv_salt: r.take(),
            recv_path: core::array::from_fn(|_| r.take()),
            position: u32::from_le_bytes(r.take()),
            auth_path: core::array::from_fn(|_| r.take()),
        })
    }
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    /// Callers check the total length first.
    fn take<const L: usize>(&mut self) -> [u8; L] {
        let (h, t) = self.0.split_at(L);
        self.0 = t;
        h.try_into().unwrap()
    }
}

/// Encodes a batch as the guest's input.
pub fn encode_input(items: &[Item], witnesses: &[Witness]) -> Vec<u8> {
    assert_eq!(items.len(), witnesses.len());
    let mut b = Vec::with_capacity(8 + items.len() * (ITEM_SIZE + WITNESS_SIZE));
    b.extend_from_slice(&INPUT_MAGIC);
    b.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for (i, w) in items.iter().zip(witnesses) {
        b.extend_from_slice(&i.to_bytes());
        b.extend_from_slice(&w.to_bytes());
    }
    b
}

/// Decodes the guest's input (exact length, no trailing bytes).
pub fn decode_input(b: &[u8]) -> Result<(Vec<Item>, Vec<Witness>), Error> {
    if b.len() < 8 || b[..4] != INPUT_MAGIC {
        return Err(Error::BadInput);
    }
    let n = u32::from_le_bytes(b[4..8].try_into().unwrap()) as usize;
    if n == 0 || n > MAX_BATCH {
        return Err(Error::BadBatchSize);
    }
    let rec = ITEM_SIZE + WITNESS_SIZE;
    if b.len() != 8 + n * rec {
        return Err(Error::BadInput);
    }
    let mut items = Vec::with_capacity(n);
    let mut witnesses = Vec::with_capacity(n);
    for c in b[8..].chunks_exact(rec) {
        items.push(Item::from_bytes(c[..ITEM_SIZE].try_into().unwrap()));
        witnesses.push(Witness::from_bytes(&c[ITEM_SIZE..])?);
    }
    Ok((items, witnesses))
}
