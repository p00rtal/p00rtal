//! The pool wallet: finds the pool's **Ironwood coinbase notes**, keeps them spendable, and pays
//! shielded Ironwood outputs from them.
//!
//! The faucet's payout path (`p00r_faucet::server::payout::zec`) spends a transparent float.
//! The pool can't: zebrad pays the pool's UA a shielded Ironwood coinbase, so it must spend
//! shielded notes. Everything else is the faucet's: its JSON-RPC client (`Rpc`), consensus
//! parameters, UA parsing, the in-process librustzcash builder with its `NoSapling` prover and
//! `OsRng`, ZIP 317 fees, `nExpiryHeight`, `sendrawtransaction`. The witness is built as the
//! worker's Lane P payer builds it (`crates/p00r-worker/src/lanep.rs`): zebrad's Ironwood tree
//! state below the note, plus every later `cmx` in block order, checked against zebrad's root.
//!
//! - **Key**: a BIP39 mnemonic (`pool.mnemonic`, mode 0600, never printed) → ZIP 32 account 0
//!   (coin type 1) → a UA with Orchard and Sapling receivers, exactly as `p00r-zminer keygen`
//!   (zebrad 7 panics building a height-1 template for an Orchard-only UA). From NU6.3 zebrad
//!   routes the Orchard receiver to an Ironwood output. Block 1's coinbase goes to the Sapling
//!   receiver and is not tracked.
//! - **Scan**: every block, raw (`getblock h 0`): trial-decrypt each Ironwood action with the
//!   external and internal incoming viewing keys, record every `cmx` in order (for witnesses)
//!   and match nullifiers against our notes (spends). Reorgs are detected by block hash and
//!   rewound. On restart the wallet rescans from its oldest unspent note, so the state file
//!   holds no witnesses and no note plaintexts.
//! - **Spend**: notes at least `anchor_depth` below the tip (coinbase ones also
//!   `coinbase_maturity` deep, default 100), largest first, at most `max_inputs`;
//!   Ironwood outputs to the recipients and Ironwood change to the pool's internal address.

use p00r_faucet::heights::Heights;
use anyhow::{Context, Result, anyhow, bail, ensure};
use incrementalmerkletree::witness::IncrementalWitness;
use orchard::keys::{FullViewingKey, PreparedIncomingViewingKey, Scope, SpendAuthorizingKey, SpendingKey};
use orchard::note::ExtractedNoteCommitment;
use orchard::tree::{MerkleHashOrchard, MerklePath};
use p00r_faucet::server::payout::zec::{NoSapling, OsRng};
use p00r_faucet::server::payout::{Rpc, RpcError};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use zcash_primitives::transaction::{
    Transaction,
    builder::{BuildConfig, Builder, BundlePadding},
    fees::zip317::FeeRule,
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkType},
    local_consensus::LocalNetwork,
    memo::MemoBytes,
    value::Zatoshis,
};

// ------------------------------------------------------------------ keys

pub struct Keys {
    sk: SpendingKey,
    pub fvk: FullViewingKey,
    ivks: [PreparedIncomingViewingKey; 2],
    /// Where change goes (internal scope).
    change: orchard::Address,
    /// The pool's UA (zebrad's `[mining] miner_address`).
    pub ua: String,
}

fn ua_and_orchard(phrase: &str, net: NetworkType, params: &LocalNetwork) -> Result<(String, SpendingKey)> {
    use zcash_keys::keys::{
        ReceiverRequirement::{Omit, Require},
        ReceiverRequirements, UnifiedAddressRequest, UnifiedSpendingKey,
    };
    let m = bip39::Mnemonic::parse_normalized(phrase.trim()).map_err(|_| anyhow!("pool.mnemonic is not a BIP39 phrase"))?;
    let seed = m.to_seed_normalized("");
    // Coin type 1 on testnet and regtest alike: the Testnet parameters derive the same keys.
    let usk = UnifiedSpendingKey::from_seed(&zcash_protocol::consensus::Network::TestNetwork, &seed, zip32::AccountId::ZERO).map_err(|e| anyhow!("key derivation: {e:?}"))?;
    let ufvk = usk.to_unified_full_viewing_key();
    let req = UnifiedAddressRequest::Custom(ReceiverRequirements::new(Require, Require, Omit).map_err(|e| anyhow!("{e:?}"))?);
    let (ua, _) = ufvk.default_address(req).map_err(|e| anyhow!("address: {e:?}"))?;
    let ua = match net {
        NetworkType::Regtest => ua.encode(params),
        _ => ua.encode(&zcash_protocol::consensus::Network::TestNetwork),
    };
    Ok((ua, usk.orchard().clone()))
}

impl Keys {
    pub fn from_phrase(phrase: &str, net: NetworkType, params: &LocalNetwork) -> Result<Self> {
        let (ua, sk) = ua_and_orchard(phrase, net, params)?;
        let fvk = FullViewingKey::from(&sk);
        let ivks = [PreparedIncomingViewingKey::new(&fvk.to_ivk(Scope::External)), PreparedIncomingViewingKey::new(&fvk.to_ivk(Scope::Internal))];
        let change = fvk.address_at(0u32, Scope::Internal);
        Ok(Self { sk, fvk, ivks, change, ua })
    }

    pub fn from_file(path: &Path, net: NetworkType, params: &LocalNetwork) -> Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path).with_context(|| format!("{}", path.display()))?.permissions().mode();
            ensure!(mode & 0o077 == 0, "{} is readable by group or others; chmod 600 it", path.display());
        }
        let phrase = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        Self::from_phrase(&phrase, net, params)
    }

    /// A new 24-word mnemonic in `path` (0600, never overwritten). Returns the keys.
    pub fn generate_file(path: &Path, net: NetworkType, params: &LocalNetwork) -> Result<Self> {
        let mut entropy = [0u8; 32];
        getrandom::getrandom(&mut entropy).map_err(|e| anyhow!("os rng: {e}"))?;
        let phrase = bip39::Mnemonic::from_entropy(&entropy).map_err(|e| anyhow!("{e}"))?.to_string();
        entropy.fill(0);
        p00r_faucet::sig::write_new_private(path, format!("{phrase}\n").as_bytes())?;
        Self::from_phrase(&phrase, net, params)
    }

    fn decrypt<T>(&self, act: &orchard::Action<T>) -> Option<orchard::Note> {
        let d = orchard::note_encryption::IronwoodDomain::for_action(act);
        self.ivks.iter().find_map(|ivk| zcash_note_encryption::try_note_decryption(&d, ivk, act).map(|(n, _, _)| n))
    }
}

// ------------------------------------------------------------------ notes and blocks

#[derive(Clone, Debug)]
pub struct OwnNote {
    pub height: u32,
    pub txid: String,
    pub action: u32,
    /// Index of this note's `cmx` among all Ironwood `cmx` of its block.
    pub pos: u32,
    pub value: u64,
    pub nf: [u8; 32],
    pub coinbase: bool,
    pub spent: Option<u32>,
    pub spent_txid: Option<String>,
    /// Spent by a transaction we sent that isn't mined yet: (txid, expiry height).
    pub pending: Option<(String, u32)>,
    /// The plaintext, recovered by (re)scanning; never persisted.
    pub note: Option<orchard::Note>,
}

struct BlockInfo {
    hash: String,
    cmx: Vec<[u8; 32]>,
}

/// What a payment spends and pays.
pub struct Signed {
    pub raw: Vec<u8>,
    pub txid: String,
    pub fee: u64,
    pub inputs: Vec<(String, u32)>,
    pub change: u64,
}

pub struct Wallet {
    pub keys: Keys,
    rpc: Rpc,
    pub params: LocalNetwork,
    pub net: NetworkType,
    pub notes: BTreeMap<(String, u32), OwnNote>,
    /// Highest block processed.
    pub scanned: u32,
    birthday: u32,
    blocks: BTreeMap<u32, BlockInfo>,
    /// Coinbase notes are spent only this many blocks after they were mined (wallet policy,
    /// as zcashd's for shielded coinbase: consensus can't link a nullifier to its note).
    pub coinbase_maturity: u32,
}

pub fn network_type(s: &str) -> NetworkType {
    p00r_faucet::server::payout::zec::network_type(s)
}

pub fn params(h: &Heights) -> LocalNetwork {
    p00r_faucet::server::payout::zec::params(h)
}

fn rpc_err(e: RpcError) -> anyhow::Error {
    anyhow!("{e}")
}

impl Wallet {
    pub fn new(keys: Keys, rpc: Rpc, params: LocalNetwork, net: NetworkType, birthday: u32) -> Self {
        Self { keys, rpc, params, net, notes: BTreeMap::new(), scanned: birthday.saturating_sub(1), birthday: birthday.max(1), blocks: BTreeMap::new(), coinbase_maturity: 100 }
    }

    pub fn rpc(&self) -> &Rpc {
        &self.rpc
    }

    pub fn tip(&self) -> Result<u32> {
        Ok(self.rpc.call("getblockcount", json!([])).map_err(rpc_err)?.as_u64().context("getblockcount")? as u32)
    }

    fn block_hash(&self, h: u32) -> Result<String> {
        Ok(self.rpc.call("getblockhash", json!([h])).map_err(rpc_err)?.as_str().context("getblockhash")?.to_string())
    }

    /// Unspent notes not held by an unmined transaction.
    pub fn unspent(&self) -> impl Iterator<Item = &OwnNote> {
        self.notes.values().filter(|n| n.spent.is_none())
    }

    pub fn balance(&self) -> (u64, usize) {
        let v: Vec<&OwnNote> = self.unspent().filter(|n| n.pending.is_none()).collect();
        (v.iter().map(|n| n.value).sum(), v.len())
    }

    /// Processes blocks up to the tip (rewinding a reorg first). Returns the new tip.
    pub fn scan(&mut self) -> Result<u32> {
        let tip = self.tip()?;
        // Reorg: the last processed block is no longer on the best chain.
        let moved = match self.blocks.get(&self.scanned) {
            _ if self.scanned > tip => true,
            Some(b) => self.block_hash(self.scanned)? != b.hash,
            None => false,
        };
        if moved {
            self.rewind(tip)?;
        }
        while self.scanned < tip {
            let h = self.scanned + 1;
            self.process(h)?;
            self.scanned = h;
        }
        // Expired transactions release their notes.
        for n in self.notes.values_mut() {
            if n.spent.is_none() && n.pending.as_ref().is_some_and(|(_, exp)| *exp < tip) {
                n.pending = None;
            }
        }
        self.prune();
        Ok(tip)
    }

    fn rewind(&mut self, tip: u32) -> Result<()> {
        let mut fork = None;
        for (h, b) in self.blocks.iter().rev() {
            if *h <= tip && self.block_hash(*h)? == b.hash {
                fork = Some(*h);
                break;
            }
        }
        let fork = match fork {
            Some(f) => f,
            None => {
                super::log("wallet: reorg deeper than the block cache: full rescan");
                self.notes.clear();
                self.blocks.clear();
                self.scanned = self.birthday - 1;
                return Ok(());
            }
        };
        super::log(&format!("wallet: reorg, rewinding {} block(s) to {fork}", self.scanned - fork));
        self.notes.retain(|_, n| n.height <= fork);
        for n in self.notes.values_mut() {
            if n.spent.is_some_and(|s| s > fork) {
                n.spent = None;
                n.spent_txid = None;
            }
        }
        self.blocks.retain(|h, _| *h <= fork);
        self.scanned = fork;
        Ok(())
    }

    /// Keeps the cached `cmx` lists from the oldest unspent note on (witnesses need them), and
    /// the last 200 blocks (reorg detection).
    fn prune(&mut self) {
        let keep_from = self.unspent().map(|n| n.height).min().unwrap_or(u32::MAX).min(self.scanned.saturating_sub(200));
        self.blocks = self.blocks.split_off(&keep_from);
    }

    fn branch(&self, h: u32) -> BranchId {
        BranchId::for_height(&self.params, BlockHeight::from_u32(h))
    }

    /// Transactions of block `h` (raw), with their txids.
    fn block_txs(&self, h: u32) -> Result<(String, Vec<Transaction>)> {
        let hash = self.block_hash(h)?;
        let hex = self.rpc.call("getblock", json!([hash, 0])).map_err(rpc_err)?;
        let raw = p00r_faucet::hex::decode(hex.as_str().context("getblock raw")?).context("getblock hex")?;
        let mut r = &raw[..];
        zcash_primitives::block::BlockHeader::read(&mut r).context("block header")?;
        let n = read_compactsize(&mut r)?;
        let mut txs = Vec::with_capacity(n as usize);
        for _ in 0..n {
            txs.push(Transaction::read(&mut r, self.branch(h)).with_context(|| format!("transaction in block {h}"))?);
        }
        ensure!(r.is_empty(), "trailing bytes in block {h}");
        Ok((hash, txs))
    }

    fn process(&mut self, h: u32) -> Result<()> {
        let (hash, txs) = self.block_txs(h)?;
        let mut cmx = vec![];
        let by_nf: BTreeMap<[u8; 32], (String, u32)> = self.notes.iter().filter(|(_, n)| n.spent.is_none()).map(|(k, n)| (n.nf, k.clone())).collect();
        for (i, tx) in txs.iter().enumerate() {
            let Some(b) = tx.ironwood_bundle() else { continue };
            let txid = tx.txid().to_string();
            for (ai, act) in b.actions().iter().enumerate() {
                let nf = act.nullifier().to_bytes();
                if let Some(k) = by_nf.get(&nf)
                    && let Some(n) = self.notes.get_mut(k)
                {
                    n.spent = Some(h);
                    n.spent_txid = Some(txid.clone());
                }
                let pos = cmx.len() as u32;
                cmx.push(act.cmx().to_bytes());
                if let Some(note) = self.keys.decrypt(act) {
                    let key = (txid.clone(), ai as u32);
                    let nf = note.nullifier(&self.keys.fvk).to_bytes();
                    let e = self.notes.entry(key).or_insert(OwnNote { height: h, txid: txid.clone(), action: ai as u32, pos, value: note.value().inner(), nf, coinbase: i == 0, spent: None, spent_txid: None, pending: None, note: None });
                    e.height = h;
                    e.pos = pos;
                    e.nf = nf;
                    e.note = Some(note);
                }
            }
        }
        self.blocks.insert(h, BlockInfo { hash, cmx });
        Ok(())
    }

    /// The coinbase note of block `hash` at `height`, if it paid us.
    pub fn coinbase_value(&self, height: u32, hash: &str) -> Option<u64> {
        if self.blocks.get(&height).is_some_and(|b| b.hash != hash) {
            return None;
        }
        self.notes.values().filter(|n| n.height == height && n.coinbase).map(|n| n.value).reduce(|a, b| a + b)
    }

    pub fn is_on_chain(&self, height: u32, hash: &str) -> Result<bool> {
        if height > self.scanned {
            return Ok(false);
        }
        Ok(match self.blocks.get(&height) {
            Some(b) => b.hash == hash,
            None => self.block_hash(height)? == hash,
        })
    }

    /// zebrad's Ironwood tree after block `h`: (frontier, root hex).
    fn tree_state(&self, h: u32) -> Result<(incrementalmerkletree::frontier::CommitmentTree<MerkleHashOrchard, 32>, String)> {
        let v = self.rpc.call("z_gettreestate", json!([h.to_string()])).map_err(rpc_err)?;
        let c = &v["ironwood"]["commitments"];
        let root = c["finalRoot"].as_str().unwrap_or("").to_string();
        let tree = match c["finalState"].as_str() {
            None | Some("") | Some("000000") => incrementalmerkletree::frontier::CommitmentTree::empty(),
            Some(s) => {
                let raw = p00r_faucet::hex::decode(s).context("finalState hex")?;
                zcash_primitives::merkle_tree::read_commitment_tree::<MerkleHashOrchard, _, 32>(&raw[..]).context("Ironwood finalState")?
            }
        };
        Ok((tree, root))
    }

    /// Merkle paths of `chosen` notes at the tree after block `anchor_h`, and that anchor.
    fn witnesses(&self, chosen: &[&OwnNote], anchor_h: u32) -> Result<(Vec<MerklePath>, orchard::Anchor)> {
        let start = chosen.iter().map(|n| n.height).min().context("no notes")?;
        ensure!(chosen.iter().all(|n| n.height <= anchor_h), "a note above the anchor");
        let (mut tree, _) = self.tree_state(start - 1)?;
        let want: BTreeMap<(u32, u32), usize> = chosen.iter().enumerate().map(|(i, n)| ((n.height, n.pos), i)).collect();
        let mut wit: BTreeMap<usize, IncrementalWitness<MerkleHashOrchard, 32>> = BTreeMap::new();
        for h in start..=anchor_h {
            let b = self.blocks.get(&h).with_context(|| format!("block {h} not cached"))?;
            for (pos, c) in b.cmx.iter().enumerate() {
                let cmx = Option::<ExtractedNoteCommitment>::from(ExtractedNoteCommitment::from_bytes(c)).context("non-canonical cmx on chain")?;
                let node = MerkleHashOrchard::from_cmx(&cmx);
                for w in wit.values_mut() {
                    w.append(node).map_err(|_| anyhow!("Ironwood tree full"))?;
                }
                tree.append(node).map_err(|_| anyhow!("Ironwood tree full"))?;
                if let Some(i) = want.get(&(h, pos as u32)) {
                    wit.insert(*i, IncrementalWitness::from_tree(tree.clone()).context("witness")?);
                }
            }
        }
        ensure!(wit.len() == chosen.len(), "some notes were not found in their blocks");
        let (_, zebra_root) = self.tree_state(anchor_h)?;
        let mut paths = vec![];
        let mut anchor = None;
        for i in 0..chosen.len() {
            let w = &wit[&i];
            let root = w.root().to_bytes();
            let mut rev = root;
            rev.reverse();
            ensure!(crate::hex(&root) == zebra_root || crate::hex(&rev) == zebra_root, "witness root {} disagrees with zebrad's Ironwood root {zebra_root} at {anchor_h}", crate::hex(&root));
            anchor = Some(Option::<orchard::Anchor>::from(orchard::Anchor::from_bytes(root)).context("non-canonical root")?);
            paths.push(MerklePath::from(w.path().context("witness path")?));
        }
        Ok((paths, anchor.unwrap()))
    }

    /// Unspent, not in flight, below the anchor, and mature if coinbase.
    fn spendable(&self, n: &OwnNote, anchor_h: u32) -> bool {
        n.spent.is_none() && n.pending.is_none() && n.note.is_some() && n.height <= anchor_h && (!n.coinbase || n.height + self.coinbase_maturity <= self.scanned + 1)
    }

    /// Spendable notes at `anchor_h`, largest first, until `need` is covered (at most `max`).
    fn select(&self, need: u64, anchor_h: u32, max: usize) -> Vec<&OwnNote> {
        let mut c: Vec<&OwnNote> = self.unspent().filter(|n| self.spendable(n, anchor_h)).collect();
        c.sort_by_key(|n| std::cmp::Reverse(n.value));
        let mut out = vec![];
        let mut have = 0u64;
        for n in c {
            if have >= need || out.len() >= max {
                break;
            }
            have += n.value;
            out.push(n);
        }
        out
    }

    /// The `max` smallest spendable notes (consolidation).
    pub fn smallest(&self, anchor_h: u32, max: usize) -> Vec<(String, u32)> {
        let mut c: Vec<&OwnNote> = self.unspent().filter(|n| self.spendable(n, anchor_h)).collect();
        c.sort_by_key(|n| n.value);
        c.into_iter().take(max).map(|n| (n.txid.clone(), n.action)).collect()
    }

    /// Builds and proves a payment of `outs` (Ironwood) from our notes, for the block after
    /// `tip`. With `inputs`, spends exactly those notes (consolidation); else selects.
    pub fn build(&self, outs: &[(orchard::Address, u64)], tip: u32, anchor_depth: u32, expiry_delta: u32, max_inputs: usize, inputs: Option<&[(String, u32)]>) -> Result<Signed> {
        let anchor_h = tip.checked_sub(anchor_depth).context("chain too short for an anchor")?;
        let target = tip + 1;
        let branch = BranchId::for_height(&self.params, BlockHeight::from_u32(target));
        ensure!(zcash_primitives::transaction::TxVersion::suggested_for_branch(branch).has_ironwood(), "branch {branch:?} at {target} has no Ironwood pool");
        let pay: u64 = outs.iter().map(|(_, v)| v).sum();
        // Fee estimate for selection: ZIP 317 at the largest plausible action count.
        let chosen: Vec<&OwnNote> = match inputs {
            Some(ids) => ids.iter().filter_map(|k| self.notes.get(k)).filter(|n| self.spendable(n, anchor_h)).collect(),
            None => self.select(pay + 5_000 * (outs.len() as u64 + max_inputs as u64 + 2), anchor_h, max_inputs),
        };
        ensure!(!chosen.is_empty(), "no spendable notes at anchor height {anchor_h}");
        let (paths, anchor) = self.witnesses(&chosen, anchor_h)?;
        let spends: Vec<(orchard::Note, MerklePath)> = chosen.iter().zip(paths).map(|(n, p)| (n.note.unwrap(), p)).collect();
        let mut s = prove(&self.params, &self.keys, &spends, anchor, outs, target, target + expiry_delta)?;
        s.inputs = chosen.iter().map(|n| (n.txid.clone(), n.action)).collect();
        Ok(s)
    }

    /// Broadcasts and marks the inputs pending until `expiry`. `Ok(false)`: refused (nothing
    /// spent). An unknown outcome also keeps the inputs pending.
    pub fn send(&mut self, s: &Signed, expiry: u32) -> Result<bool> {
        let r = self.rpc.call("sendrawtransaction", json!([crate::hex(&s.raw)]));
        let held = match &r {
            Ok(_) => true,
            Err(RpcError::Refused(m)) => {
                super::log(&format!("wallet: payment refused by zebrad: {m}"));
                false
            }
            Err(RpcError::Unknown(m)) => {
                super::log(&format!("wallet: payment outcome unknown: {m}"));
                true
            }
        };
        if held {
            for k in &s.inputs {
                if let Some(n) = self.notes.get_mut(k) {
                    n.pending = Some((s.txid.clone(), expiry));
                }
            }
        }
        if let Err(RpcError::Unknown(m)) = r {
            bail!("send outcome unknown: {m}");
        }
        Ok(held)
    }

    /// True once a block spends one of our notes in `txid`.
    pub fn mined(&self, txid: &str) -> Option<u32> {
        self.notes.values().find(|n| n.spent_txid.as_deref() == Some(txid)).and_then(|n| n.spent)
    }

    // -------------------------------------------------------------- persistence

    pub fn to_json(&self) -> Value {
        let notes: Vec<Value> = self
            .notes
            .values()
            .map(|n| json!({"height": n.height, "txid": n.txid, "action": n.action, "pos": n.pos, "value": n.value, "nf": crate::hex(&n.nf), "coinbase": n.coinbase, "spent": n.spent, "spent_txid": n.spent_txid, "pending": n.pending.as_ref().map(|(t, e)| json!([t, e]))}))
            .collect();
        let (bal, count) = self.balance();
        json!({"scanned": self.scanned, "birthday": self.birthday, "notes": notes, "balance": bal, "spendable_notes": count})
    }

    /// Restores notes and rewinds `scanned` to just below the oldest unspent note, so the next
    /// scan recovers their plaintexts and rebuilds the `cmx` cache.
    pub fn restore(&mut self, v: &Value) -> Result<()> {
        if v.is_null() {
            return Ok(());
        }
        self.birthday = v["birthday"].as_u64().map(|b| b as u32).unwrap_or(self.birthday).max(1);
        let scanned = v["scanned"].as_u64().context("wallet.scanned")? as u32;
        for n in v["notes"].as_array().cloned().unwrap_or_default() {
            let txid = n["txid"].as_str().context("note txid")?.to_string();
            let action = n["action"].as_u64().context("note action")? as u32;
            let pending = n["pending"].as_array().and_then(|p| Some((p.first()?.as_str()?.to_string(), p.get(1)?.as_u64()? as u32)));
            let note = OwnNote {
                height: n["height"].as_u64().context("note height")? as u32,
                txid: txid.clone(),
                action,
                pos: n["pos"].as_u64().unwrap_or(0) as u32,
                value: n["value"].as_u64().context("note value")?,
                nf: n["nf"].as_str().and_then(p00r_faucet::hex::decode_fixed).context("note nf")?,
                coinbase: n["coinbase"].as_bool().unwrap_or(false),
                spent: n["spent"].as_u64().map(|s| s as u32),
                spent_txid: n["spent_txid"].as_str().map(str::to_string),
                pending,
                note: None,
            };
            self.notes.insert((txid, action), note);
        }
        let oldest = self.unspent().map(|n| n.height).min();
        self.scanned = match oldest {
            Some(h) => scanned.min(h - 1),
            None => scanned,
        };
        // Spent markers from above the rescan point are re-derived by the rescan.
        let from = self.scanned;
        for n in self.notes.values_mut() {
            if n.spent.is_some_and(|s| s > from) {
                n.spent = None;
                n.spent_txid = None;
            }
        }
        Ok(())
    }

    /// Notes to `self.keys` in blocks `[from, to]` (read-only scan, for `p00r-pool scan`).
    pub fn find(&mut self, from: u32, to: u32) -> Result<Vec<OwnNote>> {
        let mut out = vec![];
        for h in from..=to {
            let before: BTreeSet<(String, u32)> = self.notes.keys().cloned().collect();
            self.process(h)?;
            out.extend(self.notes.iter().filter(|(k, _)| !before.contains(*k)).map(|(_, n)| n.clone()));
            self.blocks.clear();
        }
        Ok(out)
    }
}

/// Builds and proves `spends → Ironwood(outs) + Ironwood change to the pool's internal address`
/// for a block at `target`, ZIP 317 fee. No I/O (the caller found the notes and their paths).
pub fn prove(params: &LocalNetwork, keys: &Keys, spends: &[(orchard::Note, MerklePath)], anchor: orchard::Anchor, outs: &[(orchard::Address, u64)], target: u32, expiry: u32) -> Result<Signed> {
    ensure!(!spends.is_empty(), "nothing to spend");
    let have: u64 = spends.iter().map(|(n, _)| n.value().inner()).sum();
    let pay: u64 = outs.iter().map(|(_, v)| v).sum();
    let ovk = keys.fvk.to_ovk(Scope::External);
    let assemble = |change: Option<u64>| -> Result<Builder<LocalNetwork, ()>> {
        let cfg = BuildConfig::Standard { sapling_anchor: None, orchard_anchor: None, ironwood_anchor: Some(anchor), orchard_padding: BundlePadding::DEFAULT, ironwood_padding: BundlePadding::DEFAULT };
        let mut b = Builder::new(*params, BlockHeight::from_u32(target), cfg).with_expiry_height(BlockHeight::from_u32(expiry));
        for (n, p) in spends {
            b.add_ironwood_spend::<std::convert::Infallible>(keys.fvk.clone(), *n, p.clone()).map_err(|e| anyhow!("ironwood spend: {e}"))?;
        }
        for (to, v) in outs {
            b.add_ironwood_output::<std::convert::Infallible>(Some(ovk.clone()), *to, Zatoshis::from_u64(*v)?, MemoBytes::empty()).map_err(|e| anyhow!("ironwood output: {e}"))?;
        }
        if let Some(c) = change {
            b.add_ironwood_output::<std::convert::Infallible>(Some(keys.fvk.to_ovk(Scope::Internal)), keys.change, Zatoshis::from_u64(c)?, MemoBytes::empty()).map_err(|e| anyhow!("ironwood change: {e}"))?;
        }
        Ok(b)
    };
    let fee = assemble(Some(1))?.get_fee(&FeeRule::standard()).map_err(|e| anyhow!("fee: {e:?}"))?.into_u64();
    let change = have.checked_sub(pay + fee).with_context(|| format!("wallet too small: {have} zat in {} notes for {pay} + fee {fee}", spends.len()))?;
    let b = assemble(if change == 0 { None } else { Some(change) })?;
    let fee = b.get_fee(&FeeRule::standard()).map_err(|e| anyhow!("fee: {e:?}"))?.into_u64();
    ensure!(have == pay + fee + change, "unbalanced payment");
    let ask = SpendAuthorizingKey::from(&keys.sk);
    let r = b.build(&zcash_transparent::builder::TransparentSigningSet::new(), &[], &[ask], OsRng, &NoSapling, &NoSapling, &FeeRule::standard()).map_err(|e| anyhow!("build: {e}"))?;
    let tx = r.transaction();
    let mut raw = vec![];
    tx.write(&mut raw)?;
    Ok(Signed { raw, txid: tx.txid().to_string(), fee, inputs: vec![], change })
}

fn read_compactsize(r: &mut &[u8]) -> Result<u64> {
    let take = |r: &mut &[u8], n: usize| -> Result<u64> {
        ensure!(r.len() >= n, "short block");
        let mut b = [0u8; 8];
        b[..n].copy_from_slice(&r[..n]);
        *r = &r[n..];
        Ok(u64::from_le_bytes(b))
    };
    Ok(match take(r, 1)? {
        0xfd => take(r, 2)?,
        0xfe => take(r, 4)?,
        0xff => take(r, 8)?,
        n => n,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn regtest() -> Heights {
        Heights { overwinter: 1, sapling: 1, blossom: 1, heartwood: 1, canopy: 1, nu5: 2, nu6: 2, nu6_1: 2, nu6_2: 2, nu6_3: 2, nu7: 2 }
    }

    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

    #[test]
    fn pool_key_matches_zminer_layout() {
        let p = params(&regtest());
        let k = Keys::from_phrase(PHRASE, NetworkType::Test, &p).unwrap();
        assert!(k.ua.starts_with("utest1"), "testnet encoding for zebrad");
        // The UA carries the Orchard receiver of our full viewing key (any diversifier).
        let to = p00r_faucet::server::payout::zec::parse_ua(&k.ua, NetworkType::Test).unwrap();
        assert!(k.fvk.scope_for_address(&to).is_some());
        let r = Keys::from_phrase(PHRASE, NetworkType::Regtest, &p).unwrap();
        assert!(r.ua.starts_with("uregtest1"));
        assert!(Keys::from_phrase("not a phrase", NetworkType::Test, &p).is_err());
    }

    /// A coinbase-like Ironwood note to the pool (made with the faucet's own payment builder),
    /// found by trial decryption, witnessed in a tree, then spent to a worker + change. Both
    /// outputs decrypt for their owners and the Halo2 proof verifies. Slow in debug builds.
    #[test]
    #[ignore = "Halo2 proving: run with `cargo test --release -- --ignored`"]
    fn spends_an_ironwood_note_to_a_worker_with_change() {
        use p00r_faucet::server::payout::zec::{Coin, FloatKey, build_payment, parse_ua};
        let p = params(&regtest());
        let pool = Keys::from_phrase(PHRASE, NetworkType::Test, &p).unwrap();
        let to_pool = parse_ua(&pool.ua, NetworkType::Test).unwrap();
        let float_path = std::env::temp_dir().join(format!("p00r-pool-test-{}.key", std::process::id()));
        let float = FloatKey::generate_file(&float_path).unwrap();
        let _ = std::fs::remove_file(&float_path); // a throwaway test key: don't leave it behind
        let coins = vec![Coin { txid: "11".repeat(32), n: 0, value: 300_000_000 }];
        let funding = build_payment(&p, &float, &coins, to_pool, 208_333_333, orchard::Anchor::empty_tree(), 100, 140, 1).unwrap();
        let ftx = Transaction::read(&funding.raw[..], BranchId::Nu7).unwrap();
        let mut tree = incrementalmerkletree::frontier::CommitmentTree::<MerkleHashOrchard, 32>::empty();
        let mut found = None;
        for act in ftx.ironwood_bundle().unwrap().actions() {
            tree.append(MerkleHashOrchard::from_cmx(act.cmx())).unwrap();
            if let Some(n) = pool.decrypt(act) {
                found = Some((n, IncrementalWitness::from_tree(tree.clone()).unwrap()));
            } else if let Some((_, w)) = found.as_mut() {
                w.append(MerkleHashOrchard::from_cmx(act.cmx())).unwrap();
            }
        }
        let (note, w) = found.expect("the pool decrypts its note");
        assert_eq!(note.value().inner(), 208_333_333);
        let anchor = orchard::Anchor::from_bytes(w.root().to_bytes()).unwrap();
        let path = MerklePath::from(w.path().unwrap());
        // the worker
        let worker = Keys::from_phrase("legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title", NetworkType::Test, &p).unwrap();
        let to_worker = parse_ua(&worker.ua, NetworkType::Test).unwrap();
        let s = prove(&p, &pool, &[(note, path)], anchor, &[(to_worker, 50_000_000)], 101, 141).unwrap();
        let tx = Transaction::read(&s.raw[..], BranchId::Nu7).unwrap();
        assert_eq!(tx.txid().to_string(), s.txid);
        assert_eq!(s.change + s.fee + 50_000_000, 208_333_333);
        let b = tx.ironwood_bundle().expect("Ironwood bundle");
        assert!(b.verify_proof(&orchard::circuit::VerifyingKey::build(orchard::circuit::OrchardCircuitVersion::PostNu6_3)).is_ok(), "Halo2 proof");
        let got: u64 = b.actions().iter().filter_map(|a| worker.decrypt(a)).map(|n| n.value().inner()).sum();
        assert_eq!(got, 50_000_000, "the worker decrypts its payout");
        let change: u64 = b.actions().iter().filter_map(|a| pool.decrypt(a)).map(|n| n.value().inner()).sum();
        assert_eq!(change, s.change, "the pool decrypts its change (internal scope)");
        assert!(b.actions().iter().any(|a| a.nullifier().to_bytes() == note.nullifier(&pool.fvk).to_bytes()), "spends the note");
    }

    #[test]
    fn compactsize() {
        let mut r: &[u8] = &[0xfd, 0x40, 0x05, 9];
        assert_eq!(read_compactsize(&mut r).unwrap(), 1344);
        assert_eq!(r, &[9]);
        let mut r: &[u8] = &[3];
        assert_eq!(read_compactsize(&mut r).unwrap(), 3);
        let mut r: &[u8] = &[0xfe, 1];
        assert!(read_compactsize(&mut r).is_err());
    }
}
