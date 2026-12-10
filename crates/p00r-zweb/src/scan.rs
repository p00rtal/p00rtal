//! **W3** (an internal record §4.1): the tab's scanner. Local testing, unaudited.
//!
//! Compact blocks in, the visitor's Ironwood notes out, all in memory: nothing here touches a
//! disk, a socket or a clock. The caller (a Web Worker in the tab, or a native tool) feeds it
//! chunks from the `/zc/` bridge (`infra/zcash-private/zcbridge`): each chunk is a run of
//! 4-byte big-endian lengths, each followed by a `CompactBlock` protobuf.
//!
//! - **Trial decryption** of every compact Ironwood action of a chunk, in one batch, against the
//!   account's external and internal incoming viewing keys (`zcash_note_encryption`'s batch
//!   API with `orchard`'s Ironwood domain, note plaintext version 3).
//! - **The note commitment tree** from the frontier the bridge gives for the chunk the scan starts
//!   in (`GetTreeState`), with every Ironwood `cmx` appended in chain order, and one incremental
//!   witness per unspent note, so a spend has its Merkle path and anchor at the scanned tip.
//! - **Spends**: every action's nullifier is checked against the notes found; a spent note keeps
//!   the id of the transaction that spent it (`CompactTx.hash`), so a tab reloaded after paying
//!   a fill can fetch that transaction and find its payment again (`ZWallet::recover_fill`).
//! - **Tracked outputs** (W5): a payment this tab sent to someone else (an LP's receiver) can't
//!   be decrypted with the tab's keys, so its `cmx` is tracked: once a block holds it, the scan
//!   keeps its Merkle path and the tree's root after each later block (the last
//!   [`SNAPSHOTS`]), so a Lane P proof can be anchored at whichever height a final checkpoint
//!   names.
//! - **The mempool, seen** ([`Scanner::mempool_seen`]): the same trial decryption over the
//!   compact transactions the light server holds unmined (`/zc/v1/mempool`, the same request
//!   from every visitor, so the bridge learns nothing of which payment is whose), read only: a
//!   note seen there is shown as "seen, confirming", never added to the notes or the balance.
//! - **Checks on the light server's data**: heights contiguous, each block's `prevHash` the hash
//!   of the block before, the Ironwood tree size the block's `chainMetadata` states, and, where
//!   the bridge gives the tree state at a chunk boundary, the root against it.
//!
//! Only the Ironwood pool is scanned: from NU6.3 (height 2 on our chain) every coinbase and every
//! payment our clients make is Ironwood, and the tab spends nothing else. Orchard and Sapling
//! outputs are counted, not decrypted.

use crate::Error;
use incrementalmerkletree::frontier::CommitmentTree;
use incrementalmerkletree::witness::IncrementalWitness;
use orchard::{
    Address, Anchor, Note,
    keys::{FullViewingKey, PreparedIncomingViewingKey, Scope},
    note::{ExtractedNoteCommitment, Nullifier},
    note_encryption::{CompactAction, IronwoodDomain},
    tree::{MerkleHashOrchard, MerklePath},
};
use zcash_note_encryption::EphemeralKeyBytes;

type Tree = CommitmentTree<MerkleHashOrchard, 32>;
type Witness = IncrementalWitness<MerkleHashOrchard, 32>;

/// Heights a tracked output keeps its path and root for (about 3.5 hours at 25 s blocks).
pub const SNAPSHOTS: usize = 512;

// ------------------------------------------------------------------ addresses

/// The account's unified address on our chain: one Orchard-family receiver (which receives
/// Ironwood notes from NU6.3), diversifier index 0, external scope, in the testnet encoding
/// (`utest1…`, ZIP 316 revision 0), since p00rpriv is a configured testnet. No Sapling receiver:
/// the tab doesn't scan Sapling, so a sender must not be offered one.
pub fn unified_address(fvk: &FullViewingKey) -> String {
    use zcash_address::unified::{Address as Ua, Encoding, Receiver, Revision, Uitem};
    let r = fvk.address_at(0u32, Scope::External).to_raw_address_bytes();
    let ua = Ua::try_from_items(Revision::R0, vec![Uitem::Data(Receiver::Orchard(r))]).expect("one shielded receiver is a valid UA");
    ua.encode(&zcash_protocol::consensus::NetworkType::Test)
}

/// The Orchard-family (Ironwood) receiver of a unified address in the testnet or regtest encoding.
pub fn ironwood_receiver(ua: &str) -> Result<Address, Error> {
    use zcash_address::unified::{Address as Ua, Container, Encoding, Receiver};
    use zcash_protocol::consensus::NetworkType;
    let (net, _, a) = Ua::decode(ua.trim()).map_err(|e| Error(format!("not a unified address: {e}")))?;
    if net == NetworkType::Main {
        return Err(Error("a mainnet address: this wallet is for our test chain only".into()));
    }
    for r in a.items() {
        if let Receiver::Orchard(b) = r {
            return Option::from(Address::from_raw_address_bytes(&b)).ok_or_else(|| Error("the Orchard receiver is not a valid point".into()));
        }
    }
    Err(Error("that unified address has no Orchard (Ironwood) receiver".into()))
}

// ------------------------------------------------------------------ viewing keys (roadmap X2)

/// The account's unified full viewing key (ZIP 316): the one Orchard-family item the address
/// has, in the testnet encoding (`uviewtest1…`, revision 0). It shows every note the account
/// receives (both scopes) and, through the nullifiers, every spend; it cannot spend.
pub fn unified_fvk(fvk: &FullViewingKey) -> String {
    use zcash_address::unified::{Encoding, Fvk, Revision, Ufvk, Uitem};
    let k = Ufvk::try_from_items(Revision::R0, vec![Uitem::Data(Fvk::Orchard(fvk.to_bytes()))]).expect("one shielded item is a valid UFVK");
    k.encode(&zcash_protocol::consensus::NetworkType::Test)
}

/// The account's unified incoming viewing key (`uivktest1…`): the external scope only, so it
/// sees what the account received, not its change or its spends.
pub fn unified_ivk(fvk: &FullViewingKey) -> String {
    use zcash_address::unified::{Encoding, Ivk, Revision, Uitem, Uivk};
    let ivk = fvk.to_ivk(Scope::External).to_bytes();
    let k = Uivk::try_from_items(Revision::R0, vec![Uitem::Data(Ivk::Orchard(ivk))]).expect("one shielded item is a valid UIVK");
    k.encode(&zcash_protocol::consensus::NetworkType::Test)
}

/// The Orchard-family (Ironwood) full viewing key in a unified full viewing key, testnet or
/// regtest encoding.
pub fn parse_ufvk(s: &str) -> Result<FullViewingKey, Error> {
    use zcash_address::unified::{Container, Encoding, Fvk, Ufvk};
    use zcash_protocol::consensus::NetworkType;
    let (net, _, k) = Ufvk::decode(s.trim()).map_err(|e| Error(format!("not a unified full viewing key: {e}")))?;
    if net == NetworkType::Main {
        return Err(Error("a mainnet viewing key: this check is for our test chain only".into()));
    }
    for f in k.items() {
        if let Fvk::Orchard(b) = f {
            return FullViewingKey::from_bytes(&b).ok_or_else(|| Error("the Orchard viewing key is not valid".into()));
        }
    }
    Err(Error("that viewing key has no Orchard (Ironwood) part".into()))
}

// ------------------------------------------------------------------ protobuf, by hand

/// The few fields of `CompactBlock`, `CompactTx` and `CompactOrchardAction` the scan reads
/// (lightwallet-protocol, `compact_formats.proto`). Unknown fields are skipped.
mod pb {
    pub fn varint(b: &mut &[u8]) -> Option<u64> {
        let mut v = 0u64;
        for i in 0..10 {
            let (&x, rest) = b.split_first()?;
            *b = rest;
            v |= ((x & 0x7f) as u64) << (7 * i);
            if x < 0x80 {
                return Some(v);
            }
        }
        None
    }

    pub enum Val<'a> {
        Int(u64),
        Bytes(&'a [u8]),
    }

    /// Calls `f(field, value)` for each field of a message; false if malformed.
    pub fn each<'a>(mut b: &'a [u8], mut f: impl FnMut(u32, Val<'a>) -> bool) -> bool {
        while !b.is_empty() {
            let Some(key) = varint(&mut b) else { return false };
            let field = (key >> 3) as u32;
            let v = match key & 7 {
                0 => match varint(&mut b) {
                    Some(x) => Val::Int(x),
                    None => return false,
                },
                2 => {
                    let Some(n) = varint(&mut b) else { return false };
                    let n = n as usize;
                    if n > b.len() {
                        return false;
                    }
                    let (x, rest) = b.split_at(n);
                    b = rest;
                    Val::Bytes(x)
                }
                1 if b.len() >= 8 => {
                    b = &b[8..];
                    continue;
                }
                5 if b.len() >= 4 => {
                    b = &b[4..];
                    continue;
                }
                _ => return false,
            };
            if !f(field, v) {
                return false;
            }
        }
        true
    }
}

/// One compact Ironwood action, as the light server sends it.
struct RawAction {
    nf: [u8; 32],
    cmx: [u8; 32],
    epk: [u8; 32],
    enc: [u8; 52],
}

struct Block {
    height: u32,
    hash: [u8; 32],
    prev: [u8; 32],
    /// Ironwood actions in chain order, with the index of their transaction in the block.
    actions: Vec<(u32, RawAction)>,
    /// Each transaction's id (`CompactTx.hash`, the txid's bytes in internal order), by index.
    txids: Vec<(u32, [u8; 32])>,
    /// `chainMetadata.ironwoodCommitmentTreeSize` (0 if the server leaves it out).
    ironwood_size: u32,
    orchard_actions: u32,
    sapling_outputs: u32,
}

fn arr<const N: usize>(b: &[u8]) -> Option<[u8; N]> {
    b.try_into().ok()
}

fn parse_action(b: &[u8]) -> Option<RawAction> {
    let (mut nf, mut cmx, mut epk, mut enc) = (None, None, None, None);
    let ok = pb::each(b, |f, v| {
        if let pb::Val::Bytes(x) = v {
            match f {
                1 => nf = arr(x),
                2 => cmx = arr(x),
                3 => epk = arr(x),
                // The compact ciphertext: the first 52 bytes of the note's (ZIP 307).
                4 => enc = x.get(..52).and_then(arr),
                _ => {}
            }
        }
        true
    });
    if !ok {
        return None;
    }
    Some(RawAction { nf: nf?, cmx: cmx?, epk: epk?, enc: enc? })
}

fn parse_block(b: &[u8]) -> Result<Block, Error> {
    let bad = |what: &str| Error(format!("malformed compact block: {what}"));
    let mut blk = Block { height: 0, hash: [0; 32], prev: [0; 32], actions: vec![], txids: vec![], ironwood_size: 0, orchard_actions: 0, sapling_outputs: 0 };
    let mut err = None;
    let ok = pb::each(b, |f, v| {
        match (f, v) {
            (2, pb::Val::Int(h)) => blk.height = h as u32,
            (3, pb::Val::Bytes(x)) => blk.hash = arr(x).unwrap_or([0; 32]),
            (4, pb::Val::Bytes(x)) => blk.prev = arr(x).unwrap_or([0; 32]),
            (7, pb::Val::Bytes(tx)) => {
                let mut index = 0u32;
                let mut txid = None;
                let mut acts = vec![];
                let ok = pb::each(tx, |f, v| {
                    match (f, v) {
                        (1, pb::Val::Int(i)) => index = i as u32,
                        (2, pb::Val::Bytes(h)) => txid = arr(h),
                        (9, pb::Val::Bytes(a)) => match parse_action(a) {
                            Some(a) => acts.push(a),
                            None => return false,
                        },
                        (6, pb::Val::Bytes(_)) => blk.orchard_actions += 1,
                        (5, pb::Val::Bytes(_)) => blk.sapling_outputs += 1,
                        _ => {}
                    }
                    true
                });
                if !ok {
                    err = Some(bad("transaction"));
                    return false;
                }
                if let Some(h) = txid {
                    blk.txids.push((index, h));
                }
                blk.actions.extend(acts.into_iter().map(|a| (index, a)));
            }
            (8, pb::Val::Bytes(m)) => {
                pb::each(m, |f, v| {
                    if let (3, pb::Val::Int(n)) = (f, v) {
                        blk.ironwood_size = n as u32;
                    }
                    true
                });
            }
            _ => {}
        }
        true
    });
    if let Some(e) = err {
        return Err(e);
    }
    if !ok {
        return Err(bad("block"));
    }
    Ok(blk)
}

/// The blocks of one bridge chunk: (length ‖ CompactBlock)*.
fn split_chunk(mut data: &[u8]) -> Result<Vec<&[u8]>, Error> {
    let mut out = vec![];
    while !data.is_empty() {
        if data.len() < 4 {
            return Err(Error("truncated chunk".into()));
        }
        let n = u32::from_be_bytes(data[..4].try_into().unwrap()) as usize;
        data = &data[4..];
        if n > data.len() {
            return Err(Error("truncated chunk".into()));
        }
        out.push(&data[..n]);
        data = &data[n..];
    }
    Ok(out)
}

/// The transactions of the bridge's `/zc/v1/mempool`: (length ‖ CompactTx)*, the chunk framing.
/// Each as (txid, its Ironwood actions); a transaction without a txid is skipped.
fn parse_mempool(data: &[u8]) -> Result<Vec<([u8; 32], Vec<RawAction>)>, Error> {
    let mut out = vec![];
    for tx in split_chunk(data)? {
        let mut txid = None;
        let mut acts = vec![];
        let ok = pb::each(tx, |f, v| {
            match (f, v) {
                (2, pb::Val::Bytes(h)) => txid = arr(h),
                (9, pb::Val::Bytes(a)) => match parse_action(a) {
                    Some(a) => acts.push(a),
                    None => return false,
                },
                _ => {}
            }
            true
        });
        if !ok {
            return Err(Error("malformed compact transaction in the mempool".into()));
        }
        if let Some(id) = txid {
            out.push((id, acts));
        }
    }
    Ok(out)
}

// ------------------------------------------------------------------ hex and trees

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex(s: &str) -> Result<Vec<u8>, Error> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err(Error("odd-length hex".into()));
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| Error("not hex".into()))).collect()
}

/// A light server's `ironwoodTree` (a legacy `CommitmentTree` serialization, as zcashd's
/// `finalState`); empty for a tree with no leaves.
pub fn parse_tree(tree_hex: &str) -> Result<Tree, Error> {
    match tree_hex.trim() {
        "" | "00" | "000000" => Ok(Tree::empty()),
        s => zcash_primitives::merkle_tree::read_commitment_tree::<MerkleHashOrchard, _, 32>(&unhex(s)?[..]).map_err(|e| Error(format!("Ironwood tree state: {e}"))),
    }
}

// ------------------------------------------------------------------ the wallet

/// A note the scan found.
pub struct Owned {
    pub height: u32,
    /// Index of its transaction in the block.
    pub tx_index: u32,
    pub value: u64,
    /// Change (internal scope) rather than a payment received.
    pub internal: bool,
    pub nf: [u8; 32],
    pub spent: Option<u32>,
    /// The id of the transaction that spent it (`CompactTx.hash`, internal byte order), once
    /// scanned: a restored tab finds its own payments by it (`ZWallet::recover_fill`).
    pub spent_tx: Option<[u8; 32]>,
    /// Spent by a payment this tab sent that isn't mined yet.
    pub pending: bool,
    pub note: Note,
    witness: Option<Witness>,
}

/// An output this tab paid to someone else, watched by its `cmx` (see the module docs).
pub struct Tracked {
    pub cmx: [u8; 32],
    /// The height of the block that holds it, once scanned.
    pub mined: Option<u32>,
    witness: Option<Witness>,
    /// height → (its path, the tree's root after that block), the last [`SNAPSHOTS`] blocks.
    snaps: std::collections::BTreeMap<u32, (MerklePath, [u8; 32])>,
}

/// A note to this account in a transaction the light server holds unmined (its mempool): seen,
/// not spendable. It has no place in the tree yet, and the transaction may still be dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// `CompactTx.txid`, the txid's bytes in internal order (as [`Owned::spent_tx`]).
    pub txid: [u8; 32],
    pub value: u64,
    /// Change (internal scope): this account's own payment, not one received.
    pub internal: bool,
}

/// What one look at the mempool found ([`Scanner::mempool_seen`]).
#[derive(Debug, Clone, Default)]
pub struct MempoolLook {
    pub txs: u32,
    pub ironwood_actions: u32,
    pub seen: Vec<Seen>,
}

/// What one chunk did.
#[derive(Default, Debug, Clone)]
pub struct ChunkStats {
    pub blocks: u32,
    /// Blocks below the scan's start that were skipped.
    pub skipped: u32,
    pub first: u32,
    pub last: u32,
    pub ironwood_actions: u32,
    pub orchard_actions: u32,
    pub sapling_outputs: u32,
    pub found: u32,
    pub spent: u32,
}

pub struct Scanner {
    fvk: FullViewingKey,
    ivks: [PreparedIncomingViewingKey; 2],
    tree: Tree,
    /// The next height to scan; None before `start`.
    next: Option<u32>,
    prev_hash: Option<[u8; 32]>,
    pub notes: Vec<Owned>,
    pub tracked: Vec<Tracked>,
    pub tip_hash: [u8; 32],
}

/// The balance, in zatoshi.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Balance {
    /// Every unspent note, pending or not.
    pub total: u64,
    /// Unspent, not pending, and at least `depth` blocks deep.
    pub spendable: u64,
    pub notes: u32,
}

impl Scanner {
    pub fn new(fvk: FullViewingKey) -> Self {
        let ivks = [PreparedIncomingViewingKey::new(&fvk.to_ivk(Scope::External)), PreparedIncomingViewingKey::new(&fvk.to_ivk(Scope::Internal))];
        Scanner { fvk, ivks, tree: Tree::empty(), next: None, prev_hash: None, notes: vec![], tracked: vec![], tip_hash: [0; 32] }
    }

    pub fn fvk(&self) -> &FullViewingKey {
        &self.fvk
    }

    /// Starts the scan after block `tree_height` (−1 for an empty chain), from the light
    /// server's Ironwood tree state at that height. Forgets anything scanned before.
    pub fn start(&mut self, tree_height: i64, ironwood_tree_hex: &str) -> Result<(), Error> {
        self.tree = parse_tree(ironwood_tree_hex)?;
        self.next = Some((tree_height + 1).max(0) as u32);
        self.prev_hash = None;
        self.notes.clear();
        // A rescan finds tracked outputs again from the chain.
        for t in &mut self.tracked {
            t.mined = None;
            t.witness = None;
            t.snaps.clear();
        }
        Ok(())
    }

    /// Watches an output this tab paid (its `cmx`), so its path can be had at later heights.
    /// It must be mined after the scan's next height (a payment sent now always is).
    pub fn track(&mut self, cmx: [u8; 32]) {
        if !self.tracked.iter().any(|t| t.cmx == cmx) {
            self.tracked.push(Tracked { cmx, mined: None, witness: None, snaps: Default::default() });
        }
    }

    /// The tracked output's block height, once scanned.
    pub fn tracked_mined(&self, cmx: &[u8; 32]) -> Option<u32> {
        self.tracked.iter().find(|t| &t.cmx == cmx)?.mined
    }

    /// The tracked output's Merkle path in the tree after block `height`, and that root
    /// (little-endian bytes, as zebrad and the light client hold it).
    pub fn tracked_path(&self, cmx: &[u8; 32], height: u32) -> Option<(MerklePath, [u8; 32])> {
        self.tracked.iter().find(|t| &t.cmx == cmx)?.snaps.get(&height).cloned()
    }

    /// The next height the scan needs (None before `start`).
    pub fn next_height(&self) -> Option<u32> {
        self.next
    }

    /// The last height scanned, if any.
    pub fn scanned(&self) -> Option<u32> {
        self.next.and_then(|n| n.checked_sub(1))
    }

    /// The Ironwood tree's leaf count after the last block scanned.
    pub fn tree_size(&self) -> u64 {
        self.tree.size() as u64
    }

    /// Scans one chunk from the bridge. Blocks below the next height are skipped (a chunk is
    /// fetched whole even when the scan starts in its middle or has done part of it).
    pub fn scan_chunk(&mut self, data: &[u8]) -> Result<ChunkStats, Error> {
        let next = self.next.ok_or_else(|| Error("start the scan first".into()))?;
        let mut st = ChunkStats::default();
        let mut blocks = vec![];
        for raw in split_chunk(data)? {
            let b = parse_block(raw)?;
            if b.height < next {
                st.skipped += 1;
                continue;
            }
            blocks.push(b);
        }
        // Contiguity and the hash chain, before anything changes.
        let mut expect = next;
        let mut prev = self.prev_hash;
        for b in &blocks {
            if b.height != expect {
                return Err(Error(format!("the light server skipped from {} to {}", expect, b.height)));
            }
            if let Some(p) = prev
                && p != b.prev
            {
                return Err(Error(format!("block {} does not follow the block before it (a reorganisation, or a bad light server): rescan", b.height)));
            }
            prev = Some(b.hash);
            expect += 1;
        }
        // Batch trial decryption over the whole chunk.
        let mut items = Vec::new();
        for b in &blocks {
            for (_, a) in &b.actions {
                let nf = Option::<Nullifier>::from(Nullifier::from_bytes(&a.nf)).ok_or_else(|| Error(format!("non-canonical nullifier in block {}", b.height)))?;
                let cmx = Option::<ExtractedNoteCommitment>::from(ExtractedNoteCommitment::from_bytes(&a.cmx)).ok_or_else(|| Error(format!("non-canonical cmx in block {}", b.height)))?;
                let ca = CompactAction::from_parts(nf, cmx, EphemeralKeyBytes(a.epk), a.enc);
                items.push((IronwoodDomain::for_compact_action(&ca), ca));
            }
        }
        let found = zcash_note_encryption::batch::try_compact_note_decryption(&self.ivks, &items);
        // In chain order: spends, the tree, witnesses, new notes.
        let mut k = 0usize;
        for b in &blocks {
            for (tx_index, a) in &b.actions {
                for n in self.notes.iter_mut().filter(|n| n.spent.is_none() && n.nf == a.nf) {
                    n.spent = Some(b.height);
                    n.spent_tx = b.txids.iter().find(|(i, _)| i == tx_index).map(|(_, h)| *h);
                    n.pending = false;
                    n.witness = None;
                    st.spent += 1;
                }
                let node = MerkleHashOrchard::from_cmx(&items[k].1.cmx());
                self.tree.append(node).map_err(|_| Error("the Ironwood tree is full".into()))?;
                for n in self.notes.iter_mut() {
                    if let Some(w) = n.witness.as_mut() {
                        w.append(node).map_err(|_| Error("the Ironwood tree is full".into()))?;
                    }
                }
                for t in self.tracked.iter_mut() {
                    match t.witness.as_mut() {
                        Some(w) => w.append(node).map_err(|_| Error("the Ironwood tree is full".into()))?,
                        None if t.cmx == a.cmx => {
                            t.witness = Some(Witness::from_tree(self.tree.clone()).ok_or_else(|| Error("witness of an empty tree".into()))?);
                            t.mined = Some(b.height);
                        }
                        None => {}
                    }
                }
                if let Some(((note, _addr), which)) = &found[k] {
                    let witness = Witness::from_tree(self.tree.clone()).ok_or_else(|| Error("witness of an empty tree".into()))?;
                    self.notes.push(Owned {
                        height: b.height,
                        tx_index: *tx_index,
                        value: note.value().inner(),
                        internal: *which == 1,
                        nf: note.nullifier(&self.fvk).to_bytes(),
                        spent: None,
                        spent_tx: None,
                        pending: false,
                        note: *note,
                        witness: Some(witness),
                    });
                    st.found += 1;
                }
                k += 1;
            }
            for t in self.tracked.iter_mut() {
                if let Some(w) = &t.witness {
                    let path = MerklePath::from(w.path().ok_or_else(|| Error("tracked witness path".into()))?);
                    t.snaps.insert(b.height, (path, w.root().to_bytes()));
                    while t.snaps.len() > SNAPSHOTS {
                        t.snaps.pop_first();
                    }
                }
            }
            if b.ironwood_size != 0 && b.ironwood_size as u64 != self.tree.size() as u64 {
                return Err(Error(format!("block {}: the light server says the Ironwood tree has {} leaves, the blocks it sent make {}", b.height, b.ironwood_size, self.tree.size())));
            }
            st.ironwood_actions += b.actions.len() as u32;
            st.orchard_actions += b.orchard_actions;
            st.sapling_outputs += b.sapling_outputs;
            if st.blocks == 0 {
                st.first = b.height;
            }
            st.last = b.height;
            st.blocks += 1;
        }
        if let Some(b) = blocks.last() {
            self.next = Some(b.height + 1);
            self.prev_hash = Some(b.hash);
            self.tip_hash = b.hash;
        }
        Ok(st)
    }

    /// **Read only** (MODEL-instant-bridging-liquidity §1.3): trial-decrypts the Ironwood actions
    /// of the light server's mempool (the bridge's `/zc/v1/mempool`, the same request from every
    /// visitor) with this account's incoming viewing keys, and returns the notes to it without
    /// changing the scan: no note, witness, tree leaf or nullifier is added, so the balance and
    /// what can be spent stay what the blocks show. A note the scan already holds (its
    /// transaction mined meanwhile) is left out. An action with a non-canonical nullifier or cmx
    /// is skipped (the mempool is unchecked data; a block with one is refused by the scan).
    pub fn mempool_seen(&self, data: &[u8]) -> Result<MempoolLook, Error> {
        let txs = parse_mempool(data)?;
        let mut look = MempoolLook { txs: txs.len() as u32, ..Default::default() };
        let mut items = Vec::new();
        let mut owner = Vec::new();
        for (txid, acts) in &txs {
            look.ironwood_actions += acts.len() as u32;
            for a in acts {
                let nf = Option::<Nullifier>::from(Nullifier::from_bytes(&a.nf));
                let cmx = Option::<ExtractedNoteCommitment>::from(ExtractedNoteCommitment::from_bytes(&a.cmx));
                let (Some(nf), Some(cmx)) = (nf, cmx) else { continue };
                let ca = CompactAction::from_parts(nf, cmx, EphemeralKeyBytes(a.epk), a.enc);
                items.push((IronwoodDomain::for_compact_action(&ca), ca));
                owner.push(*txid);
            }
        }
        let found = zcash_note_encryption::batch::try_compact_note_decryption(&self.ivks, &items);
        for (k, f) in found.into_iter().enumerate() {
            let Some(((note, _addr), which)) = f else { continue };
            let nf = note.nullifier(&self.fvk).to_bytes();
            if self.notes.iter().any(|n| n.nf == nf) {
                continue;
            }
            look.seen.push(Seen { txid: owner[k], value: note.value().inner(), internal: which == 1 });
        }
        Ok(look)
    }

    /// The Ironwood root after the last block scanned.
    pub fn root(&self) -> [u8; 32] {
        self.tree.root().to_bytes()
    }

    /// Whether the root after block `height` (which must be the last one scanned) equals the
    /// one in the light server's tree state for that height.
    pub fn check_root(&self, height: i64, ironwood_tree_hex: &str) -> Result<bool, Error> {
        if self.scanned().map(|s| s as i64) != Some(height) {
            return Err(Error(format!("scanned to {:?}, not {height}", self.scanned())));
        }
        Ok(parse_tree(ironwood_tree_hex)?.root().to_bytes() == self.root())
    }

    /// `depth`: a note counts as spendable once the scanned tip is `depth` blocks past it
    /// (1 = mined).
    pub fn balance(&self, depth: u32) -> Balance {
        let tip = self.scanned().unwrap_or(0);
        let mut b = Balance::default();
        for n in self.notes.iter().filter(|n| n.spent.is_none()) {
            b.total += n.value;
            b.notes += 1;
            if !n.pending && n.height + depth <= tip + 1 {
                b.spendable += n.value;
            }
        }
        b
    }

    /// The smallest unspent note worth at least `need` and `depth` deep, with its Merkle path at
    /// the scanned tip and that anchor (the root after the last block scanned).
    pub fn pick(&self, need: u64, depth: u32) -> Option<(usize, crate::Spendable, Anchor)> {
        let tip = self.scanned()?;
        let (i, n) = self.notes.iter().enumerate().filter(|(_, n)| n.spent.is_none() && !n.pending && n.value >= need && n.height + depth <= tip + 1).min_by_key(|(_, n)| n.value)?;
        let w = n.witness.as_ref()?;
        let path = MerklePath::from(w.path()?);
        let anchor = Option::<Anchor>::from(Anchor::from_bytes(w.root().to_bytes()))?;
        debug_assert_eq!(anchor.to_bytes(), self.root());
        Some((i, crate::Spendable { note: n.note, path }, anchor))
    }

    /// Marks note `i` as spent by a payment sent but not yet mined.
    pub fn mark_pending(&mut self, i: usize) {
        if let Some(n) = self.notes.get_mut(i) {
            n.pending = true;
        }
    }

    /// Bytes held for the tree and witnesses (an estimate: 32 bytes a node).
    pub fn memory_estimate(&self) -> usize {
        let nodes = |t: &Tree| t.parents().len() + 2;
        let mut n = nodes(&self.tree);
        for w in self.notes.iter().filter_map(|n| n.witness.as_ref()) {
            n += nodes(w.tree()) + w.filled().len() + w.cursor().as_ref().map_or(0, nodes);
        }
        n * 32 + self.notes.len() * core::mem::size_of::<Owned>()
    }
}
