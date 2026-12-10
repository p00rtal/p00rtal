//! **Lane P** (shielded payments): claim data, the watchers' Halo2 check, and (feature
//! `zwallet`) the payer's side: per-fill Ironwood receivers, the note-commitment witness from
//! zebrad, and the proof.
//!
//! # Claim
//!
//! `claim(fillId, checkpointId, LANE_P, paymentTag, data)` with
//! - `paymentTag = Poseidon(DOMAIN, ψ, cmx)` as a canonical big-endian field element
//!   (`p00r_memo::payment_tag`). `ψ` is the note's secret, so only the LP, the locker and a
//!   dispute verifier with the opening can link the tag to its Zcash output;
//! - `data = abi.encode("p00rtal-laneP-v1", bytes proof)`: the payer's Halo2 proof
//!   (`p00r-payment-circuit`, ~4.6 KB) and nothing else. Every public input comes from chain
//!   state, so a claim cannot pick its own.
//!
//! # What a watcher checks ([`proof_holds`])
//!
//! The proof verifies for the public inputs read from the escrow's `paymentStatement`:
//! `anchor` = the anchor checkpoint's `ironwoodRoot` (the light client's own record; the watcher
//! separately checks that checkpoint against its zebrad), `recvRoot` of the order, the fill's
//! `leafIndex`, `value` = the fill amount, the claimed `paymentTag`, and `fillBinding(fillId)`.
//!
//! **Anchor byte order.** The light client stores `ironwoodRoot` as the bytes of zebrad's
//! `z_gettreestate … ironwood.commitments.finalRoot` hex, read as written (`rpc::display_hex_to_b256`).
//! For tree roots zebrad prints the canonical **little-endian** Pallas encoding (the same bytes
//! as `orchard::Anchor::to_bytes`), unlike block hashes, which it prints byte-reversed. The circuit
//! reads the anchor as little-endian (`PublicInputs::from_statement`), so both sides agree; the
//! regression test `anchor_matches_zebrad` pins a root and frontier taken from the sim's zebrad
//! after a real Lane P payment. (Recv roots and tags are big-endian: they are the escrow's
//! `bytes32(uint256(x))`.)
//!
//! The watcher can't read the memo (only the paying LP and the locker can), so the memo rule is
//! checked only in disputes; see [`crate::dispute`] and the duplicate-tag rule in `watcher`.

use crate::PaymentStatement;
use alloy_primitives::Bytes;
use alloy_sol_types::SolValue;
use p00r_payment_circuit as circuit;
use std::sync::OnceLock;

/// Domain tag of Lane P claim data, version 1.
pub const DATA_TAG: &str = "p00rtal-laneP-v1";

/// `abi.encode("p00rtal-laneP-v1", proof)`.
pub fn claim_data(proof: &[u8]) -> Vec<u8> {
    (DATA_TAG.to_string(), Bytes::copy_from_slice(proof)).abi_encode_params()
}

/// The proof in Lane P claim data, if it is well-formed.
pub fn decode_claim_data(data: &[u8]) -> Option<Vec<u8>> {
    let (tag, proof) = <(String, Bytes)>::abi_decode_params(data).ok()?;
    (tag == DATA_TAG).then(|| proof.to_vec())
}

/// The circuit's public inputs for a statement, from chain state only. `None` if a field is not
/// canonical or out of range (the claim is then false).
pub fn public_inputs(s: &PaymentStatement) -> Option<circuit::PublicInputs> {
    let amount = u64::try_from(s.amount).ok()?;
    circuit::PublicInputs::from_statement(&s.ironwoodRoot.0, &s.recvRoot.0, u32::from(s.leafIndex), amount, &s.paymentTag.0, &s.fillBinding.0)
}

/// The verifying key, rebuilt once per process (transparent setup: no ceremony, same key for
/// everyone). About a second on a laptop.
fn verifier() -> &'static circuit::Verifier {
    static V: OnceLock<circuit::Verifier> = OnceLock::new();
    V.get_or_init(circuit::Verifier::build)
}

/// The watcher half of a Lane P statement: the payer's Halo2 proof in `data` verifies for the
/// statement's public inputs.
pub fn proof_holds(s: &PaymentStatement, data: &[u8]) -> bool {
    match (decode_claim_data(data), public_inputs(s)) {
        (Some(proof), Some(public)) => verifier().verify(&proof, &public),
        _ => false,
    }
}

#[cfg(feature = "zwallet")]
pub use payer::*;

#[cfg(feature = "zwallet")]
mod payer {
    use super::*;
    use crate::rpc::Zcash;
    use crate::zwallet::Net;
    use alloy_primitives::{Address, B256, U256};
    use anyhow::{Context, Result, anyhow, bail, ensure};
    use incrementalmerkletree::witness::IncrementalWitness;
    use orchard::{
        keys::{FullViewingKey, PreparedIncomingViewingKey, Scope},
        note::ExtractedNoteCommitment,
        tree::{MerkleHashOrchard, MerklePath},
    };
    use pasta_curves::pallas;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    /// `bytes32(uint256(x))` of a field element.
    pub fn be(x: pallas::Base) -> B256 {
        B256::from(circuit::to_be_bytes(x))
    }

    // ---------------------------------------------------------------- receivers

    /// A locker's 256 one-time Lane P receivers: Ironwood addresses and salts, opened by
    /// `recvRoot` = the Poseidon receiver tree of `recv_leaf_of(addr, salt)` (as the circuit).
    ///
    /// Published by the sim's locker as `<RECEIVERS>/<recvRoot>.json` with `"lane": "P"`
    /// (raw 43-byte addresses, big-endian salts). On testnet the filler gets its own leaf, salt
    /// and path in the order's off-chain quote and checks them against `recvRoot` the same way.
    pub struct ShieldedReceivers {
        leaves: Vec<(orchard::Address, pallas::Base)>,
        tree: circuit::RecvTree,
    }

    impl ShieldedReceivers {
        pub fn new(leaves: Vec<(orchard::Address, pallas::Base)>) -> Self {
            let tree = circuit::RecvTree::new(leaves.iter().map(|(a, s)| circuit::recv_leaf_of(a, *s)).collect());
            Self { leaves, tree }
        }

        /// `recvRoot` as the escrow stores it (big-endian `bytes32`).
        pub fn root(&self) -> B256 {
            be(self.tree.root())
        }

        /// Receiver `k`: its address, salt and path to the root.
        pub fn leaf(&self, k: u16) -> Option<(orchard::Address, pallas::Base, [pallas::Base; circuit::RECV_DEPTH])> {
            let (a, s) = self.leaves.get(k as usize)?;
            Some((*a, *s, self.tree.path(u32::from(k))))
        }

        pub fn publish(&self) -> Result<B256> {
            self.publish_at(crate::receivers_path(self.root()))
        }

        /// C3: writes the file as `<dir>/<recvRoot>.json` (the executor's copy of a visitor's exit
        /// receivers, for the house LPs that read `dir` as RECEIVERS_ALSO).
        pub fn publish_in(&self, dir: &std::path::Path) -> Result<B256> {
            self.publish_at(dir.join(format!("{}.json", self.root())))
        }

        fn publish_at(&self, path: std::path::PathBuf) -> Result<B256> {
            let root = self.root();
            std::fs::create_dir_all(path.parent().context("receivers dir")?)?;
            let leaves: Vec<_> = self
                .leaves
                .iter()
                .map(|(a, s)| serde_json::json!({"addr": alloy_primitives::hex::encode(a.to_raw_address_bytes()), "salt": be(*s).to_string()}))
                .collect();
            let tmp = path.with_extension("tmp");
            std::fs::write(&tmp, serde_json::json!({"lane": "P", "leaves": leaves}).to_string())?;
            std::fs::rename(&tmp, &path).with_context(|| path.display().to_string())?;
            Ok(root)
        }

        /// A receivers file (`{"lane":"P","leaves":[…]}`, 256 leaves), or None.
        pub fn parse(v: &serde_json::Value) -> Option<Self> {
            if v["lane"].as_str() != Some("P") {
                return None;
            }
            let leaves = v["leaves"]
                .as_array()?
                .iter()
                .map(|l| {
                    let raw: [u8; 43] = alloy_primitives::hex::decode(l["addr"].as_str()?).ok()?.try_into().ok()?;
                    let addr = Option::from(orchard::Address::from_raw_address_bytes(&raw))?;
                    let salt = circuit::from_be_bytes(&l["salt"].as_str()?.parse::<B256>().ok()?.0)?;
                    Some((addr, salt))
                })
                .collect::<Option<Vec<_>>>()?;
            (leaves.len() == circuit::MAX_FILLS).then(|| Self::new(leaves))
        }

        /// The published receivers of `root`, if they are Lane P and open it: RECEIVERS first,
        /// then each directory of RECEIVERS_ALSO (C3: the executor's copies of visitors' exit
        /// receivers, read-only). Cached per root.
        pub fn load(root: B256) -> Option<Arc<Self>> {
            static CACHE: OnceLock<Mutex<BTreeMap<B256, Arc<ShieldedReceivers>>>> = OnceLock::new();
            let cache = CACHE.get_or_init(Default::default);
            if let Some(r) = cache.lock().ok()?.get(&root) {
                return Some(r.clone());
            }
            let r = Arc::new(Self::find(root, &std::env::var("RECEIVERS_ALSO").unwrap_or_default())?);
            cache.lock().ok()?.insert(root, r.clone());
            Some(r)
        }

        /// The receivers of `root` in RECEIVERS, else in the first of `also`'s directories
        /// (colon-separated) that holds a file opening it.
        pub fn find(root: B256, also: &str) -> Option<Self> {
            std::iter::once(crate::receivers_path(root))
                .chain(also.split(':').map(str::trim).filter(|d| !d.is_empty()).map(|d| std::path::Path::new(d).join(format!("{root}.json"))))
                .find_map(|p| Self::read(&p, root))
        }

        /// The receivers file at `path`, if it is Lane P and opens `root`.
        fn read(path: &std::path::Path, root: B256) -> Option<Self> {
            let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()?;
            Self::parse(&v).filter(|r| r.root() == root)
        }
    }

    /// The sim locker's Orchard key: a regtest fixture derived from a public label (chain and
    /// locker address), like every sim key. The sim adversary derives it too: it plays the
    /// **malicious locker** of the fresh-root replay, who can decrypt its own receivers' notes.
    pub fn sim_locker_fvk(chain: u64, locker: Address) -> FullViewingKey {
        let label = ("p00rtal-sim regtest lane P locker".to_string(), U256::from(chain), locker).abi_encode_params();
        FullViewingKey::from(&crate::zwallet::Key::derive(&label).orchard_sk())
    }

    /// 256 fresh receivers of `fvk` for one order: diversifier index `order_seq · 256 + j`
    /// (unlinkable without the viewing key), and a random salt per leaf.
    pub fn new_receivers(fvk: &FullViewingKey, order_seq: u64) -> ShieldedReceivers {
        let leaves = (0..circuit::MAX_FILLS as u64)
            .map(|j| {
                let addr = fvk.address_at((order_seq % (1 << 48)) << 8 | j, Scope::External);
                (addr, random_base())
            })
            .collect();
        ShieldedReceivers::new(leaves)
    }

    /// A uniformly random field element (salts, filler leaves).
    pub fn random_base() -> pallas::Base {
        let mut wide = [0u8; 64];
        wide[..32].copy_from_slice(B256::random().as_slice());
        wide[32..].copy_from_slice(B256::random().as_slice());
        <pallas::Base as ff::FromUniformBytes<64>>::from_uniform_bytes(&wide)
    }

    // ---------------------------------------------------------------- chain view

    /// One transaction's Ironwood actions, in bundle order.
    #[derive(Clone)]
    pub struct TxActions {
        pub txid: String,
        pub actions: Vec<p00r_memo::ActionFields>,
    }

    /// Ironwood actions per block, read through zebrad's JSON-RPC and cached by (height, hash).
    /// Enough for a payer to build its note-commitment witness from the tree state just before
    /// its block, and for the sim's malicious locker to find a note by trial decryption.
    #[derive(Default)]
    pub struct IronwoodChain {
        blocks: BTreeMap<u32, (B256, Vec<TxActions>)>,
    }

    /// A note found by trial decryption.
    pub struct Found {
        pub height: u32,
        pub txid: String,
        pub index: u32,
        pub note: orchard::Note,
    }

    impl IronwoodChain {
        pub fn block(&mut self, z: &Zcash, net: Net, h: u32) -> Result<&[TxActions]> {
            let hash = z.block_hash(h)?;
            if self.blocks.get(&h).is_none_or(|(have, _)| *have != hash) {
                let mut txs = vec![];
                for txid in z.block_txids(h)? {
                    let tx = z.raw_tx(&txid)?;
                    let raw = alloy_primitives::hex::decode(tx["hex"].as_str().context("getrawtransaction hex")?)?;
                    let parsed = zcash_primitives::transaction::Transaction::read(&raw[..], net.branch(h))?;
                    let actions = parsed.ironwood_bundle().map(|b| b.actions().iter().map(p00r_memo::ActionFields::from).collect()).unwrap_or_default();
                    txs.push(TxActions { txid, actions });
                }
                self.blocks.insert(h, (hash, txs));
            }
            Ok(&self.blocks[&h].1)
        }

        /// The authentication path of action `index` of `txid` (mined at `mined`) in the Ironwood
        /// note-commitment tree after block `anchor_h`, and that tree's root (little-endian, as
        /// zebrad prints it). Starts from zebrad's tree state after `mined - 1` and appends every
        /// later Ironwood `cmx` in block order. Errs if the result disagrees with zebrad's root.
        pub fn witness(&mut self, z: &Zcash, net: Net, mined: u32, txid: &str, index: u32, anchor_h: u32) -> Result<(MerklePath, [u8; 32])> {
            ensure!(mined >= 1 && anchor_h >= mined, "anchor {anchor_h} below the payment block {mined}");
            let (state, _) = z.ironwood_tree_state(mined - 1)?;
            let mut tree = zcash_primitives::merkle_tree::read_commitment_tree::<MerkleHashOrchard, _, 32>(&state[..]).context("Ironwood finalState")?;
            let mut wit: Option<IncrementalWitness<MerkleHashOrchard, 32>> = None;
            for h in mined..=anchor_h {
                for tx in self.block(z, net, h)?.to_vec() {
                    for (i, a) in tx.actions.iter().enumerate() {
                        let cmx = Option::<ExtractedNoteCommitment>::from(ExtractedNoteCommitment::from_bytes(&a.cmx)).context("non-canonical cmx on chain")?;
                        let node = MerkleHashOrchard::from_cmx(&cmx);
                        match wit.as_mut() {
                            Some(w) => w.append(node).map_err(|_| anyhow!("Ironwood tree full"))?,
                            None => {
                                tree.append(node).map_err(|_| anyhow!("Ironwood tree full"))?;
                                if h == mined && tx.txid == txid && i as u32 == index {
                                    wit = IncrementalWitness::from_tree(tree.clone());
                                }
                            }
                        }
                    }
                }
            }
            let w = wit.with_context(|| format!("action {index} of {txid} is not in block {mined}"))?;
            let root = w.root().to_bytes();
            let (_, zebra_root) = z.ironwood_tree_state(anchor_h)?;
            ensure!(alloy_primitives::hex::encode(root) == zebra_root, "witness root {} disagrees with zebrad's Ironwood root {zebra_root} at {anchor_h}", alloy_primitives::hex::encode(root));
            Ok((MerklePath::from(w.path().context("witness path")?), root))
        }

        /// The first note to `to` in blocks `[from, to_h]`, by trial decryption with `fvk`'s
        /// external incoming viewing key (compact decryption: note fields only, no memo).
        pub fn find_note(&mut self, z: &Zcash, net: Net, from: u32, to_h: u32, fvk: &FullViewingKey, to: &orchard::Address) -> Result<Option<Found>> {
            let ivk = PreparedIncomingViewingKey::new(&fvk.to_ivk(Scope::External));
            for h in from..=to_h {
                for tx in self.block(z, net, h)?.to_vec() {
                    for (i, a) in tx.actions.iter().enumerate() {
                        let (Some(nf), Some(cmx)) = (Option::from(orchard::note::Nullifier::from_bytes(&a.nf)), Option::from(ExtractedNoteCommitment::from_bytes(&a.cmx))) else { continue };
                        let compact = orchard::note_encryption::CompactAction::from_parts(nf, cmx, zcash_note_encryption::EphemeralKeyBytes(a.epk), a.enc_ciphertext[..52].try_into().unwrap());
                        let domain = orchard::note_encryption::IronwoodDomain::for_compact_action(&compact);
                        if let Some((note, addr)) = zcash_note_encryption::try_compact_note_decryption(&domain, &ivk, &compact)
                            && addr.to_raw_address_bytes() == to.to_raw_address_bytes()
                        {
                            return Ok(Some(Found { height: h, txid: tx.txid.clone(), index: i as u32, note }));
                        }
                    }
                }
            }
            Ok(None)
        }

        /// Forget blocks below `h` (they are no longer needed for witnesses).
        pub fn prune_below(&mut self, h: u32) {
            self.blocks = self.blocks.split_off(&h);
        }
    }

    // ---------------------------------------------------------------- proving

    /// The Lane P proving key, built once per process (~1 s).
    fn keys() -> &'static circuit::Keys {
        static K: OnceLock<circuit::Keys> = OnceLock::new();
        K.get_or_init(circuit::Keys::build)
    }

    /// What a Lane P claim needs: the proof's data and its tag.
    pub struct LanePClaim {
        pub data: Vec<u8>,
        pub tag: B256,
    }

    /// Proves that `note` (in action `index` of `txid`, mined at `mined`) pays `receiver`
    /// (address, salt, path) at leaf `leaf` of `recv_root`, for the statement fields
    /// `fill_binding` and `amount`, against the Ironwood tree
    /// after the anchor checkpoint at `anchor_h` whose root the light client holds as
    /// `anchor_root`. Every public input is checked against what the escrow will rebuild
    /// before proving.
    #[allow(clippy::too_many_arguments)]
    pub fn prove_claim(
        chain: &mut IronwoodChain,
        z: &Zcash,
        net: Net,
        note: &orchard::Note,
        mined: u32,
        txid: &str,
        index: u32,
        anchor_h: u32,
        anchor_root: B256,
        receiver: (orchard::Address, pallas::Base, [pallas::Base; circuit::RECV_DEPTH]),
        recv_root: B256,
        leaf: u16,
        amount: u64,
        fill_binding: B256,
    ) -> Result<LanePClaim> {
        let (path, root) = chain.witness(z, net, mined, txid, index, anchor_h)?;
        ensure!(root == anchor_root.0, "the checkpoint's ironwoodRoot {anchor_root} is not zebrad's root at {anchor_h}");
        let (addr, salt, recv_path) = receiver;
        ensure!(addr.to_raw_address_bytes() == note.recipient().to_raw_address_bytes(), "the note does not pay receiver {leaf}");
        let w = circuit::PaymentWitness::for_note(note, &path, salt, u32::from(leaf), recv_path, fill_binding.0).context("not an Ironwood (V3) note")?;
        let want = circuit::PublicInputs::from_statement(&anchor_root.0, &recv_root.0, u32::from(leaf), amount, &circuit::to_be_bytes(w.public.payment_tag), &fill_binding.0).context("statement not canonical")?;
        if w.public != want {
            bail!("witness public inputs disagree with the statement (anchor, recvRoot, leaf, value or binding)");
        }
        let mut rng = <rand::rngs::StdRng as rand::SeedableRng>::try_from_rng(&mut rand::rngs::SysRng).map_err(|e| anyhow!("os rng: {e}"))?;
        let proof = circuit::prove(keys(), w.circuit, &w.instance, &mut rng).map_err(|e| anyhow!("Lane P proof: {e:?}"))?;
        Ok(LanePClaim { data: claim_data(&proof), tag: be(w.public.payment_tag) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{B256, U256};
    use rand::{SeedableRng, rngs::StdRng};

    /// The statement the escrow would build for these public inputs: the anchor checkpoint's
    /// `ironwoodRoot` as the light client stores it (zebrad's root hex, little-endian), the
    /// other field elements big-endian.
    fn statement_for(p: &circuit::PublicInputs) -> PaymentStatement {
        let mut anchor_le = circuit::to_be_bytes(p.anchor);
        anchor_le.reverse();
        PaymentStatement {
            recvRoot: B256::from(circuit::to_be_bytes(p.recv_root)),
            leafIndex: p.leaf_index as u16,
            amount: U256::from(p.value),
            paymentTag: B256::from(circuit::to_be_bytes(p.payment_tag)),
            fillBinding: B256::from(p.fill_binding),
            ironwoodRoot: B256::from(anchor_le),
            lane: 1,
            ..Default::default()
        }
    }

    /// Writes the Lane P conformance fixture (watchers/vectors/lanep-fixture.json, read by
    /// make_vectors.py): a real proof for fill 7 of the vectors' escrow (chain 31337, escrow
    /// 0xe5…e5, filler 0xf1…f1, beneficiary 0xbe…be).
    ///   P00R_LANEP_FIXTURE=path cargo test --release --features simwallet gen_lane_p_fixture -- --ignored
    #[test]
    #[ignore]
    fn gen_lane_p_fixture() {
        use alloy_primitives::{Address, keccak256};
        let path = std::env::var("P00R_LANEP_FIXTURE").expect("P00R_LANEP_FIXTURE");
        let binding = keccak256(("p00rtal-fill".to_string(), U256::from(31337u64), Address::repeat_byte(0xe5), U256::from(7u64), Address::repeat_byte(0xf1), Address::repeat_byte(0xbe)).abi_encode_params());
        let keys = circuit::Keys::build();
        let mut rng = StdRng::seed_from_u64(0x7e57);
        let w = circuit::example_witness(&mut rng, 1_500_000, 11, binding.0);
        let proof = circuit::prove(&keys, w.circuit.clone(), &w.instance, &mut rng).unwrap();
        let s = statement_for(&w.public);
        assert!(proof_holds(&s, &claim_data(&proof)));
        let j = serde_json::json!({
            "note": "generated by p00r-worker's lanep::tests::gen_lane_p_fixture; do not edit",
            "ironwoodRoot": s.ironwoodRoot.to_string(), "recvRoot": s.recvRoot.to_string(), "leafIndex": s.leafIndex,
            "amount": 1_500_000u64, "paymentTag": s.paymentTag.to_string(), "fillBinding": s.fillBinding.to_string(),
            "proof": format!("0x{}", alloy_primitives::hex::encode(&proof)),
        });
        std::fs::write(path, serde_json::to_string_pretty(&j).unwrap() + "\n").unwrap();
    }

    #[test]
    fn claim_data_roundtrip() {
        let d = claim_data(&[1, 2, 3]);
        assert_eq!(decode_claim_data(&d), Some(vec![1, 2, 3]));
        let other = (String::from("p00rtal-laneP-v0"), Bytes::from(vec![1u8, 2, 3])).abi_encode_params();
        assert_eq!(decode_claim_data(&other), None, "another version tag");
        assert_eq!(decode_claim_data(&[0u8; 7]), None);
    }

    /// A watcher accepts a real proof for exactly the statement built from chain state, and
    /// rejects it if any field differs (another fill, leaf, amount, tag, binding or checkpoint).
    #[test]
    fn watcher_verifies_a_real_lane_p_proof() {
        let keys = circuit::Keys::build();
        let mut rng = StdRng::seed_from_u64(5);
        let w = circuit::example_witness(&mut rng, 2_500_000, 9, [0x5a; 32]);
        let proof = circuit::prove(&keys, w.circuit.clone(), &w.instance, &mut rng).unwrap();
        let data = claim_data(&proof);
        let s = statement_for(&w.public);
        assert!(proof_holds(&s, &data));

        let flip = |b: B256| {
            let mut b = b;
            b.0[31] ^= 1;
            b
        };
        let mut bad = s.clone();
        bad.recvRoot = flip(s.recvRoot);
        assert!(!proof_holds(&bad, &data), "another order's recvRoot");
        let mut bad = s.clone();
        bad.leafIndex = 10;
        assert!(!proof_holds(&bad, &data), "another leaf");
        let mut bad = s.clone();
        bad.amount = U256::from(2_500_001u64);
        assert!(!proof_holds(&bad, &data), "another amount");
        let mut bad = s.clone();
        bad.amount = U256::from(u64::MAX) + U256::from(1);
        assert!(!proof_holds(&bad, &data), "amount beyond u64");
        let mut bad = s.clone();
        bad.paymentTag = flip(s.paymentTag);
        assert!(!proof_holds(&bad, &data), "another tag");
        let mut bad = s.clone();
        bad.fillBinding = flip(s.fillBinding);
        assert!(!proof_holds(&bad, &data), "another fill (binding)");
        let mut bad = s.clone();
        bad.ironwoodRoot = flip(s.ironwoodRoot);
        assert!(!proof_holds(&bad, &data), "another checkpoint's root");
        // Anchor byte order: the same root read big-endian is not the anchor.
        let mut bad = s.clone();
        bad.ironwoodRoot.0.reverse();
        assert!(!proof_holds(&bad, &data), "big-endian anchor");
        assert!(!proof_holds(&s, &claim_data(&proof[..proof.len() - 1])), "truncated proof");
        assert!(!proof_holds(&s, &proof), "raw proof without the claim-data encoding");
        // T-8 (a): the posted claim data is the version tag and the zero-knowledge proof, and
        // nothing else: no output opening and no txid (those stay in the LP's dispute record).
        let padded = |n: usize| n.div_ceil(32) * 32;
        assert_eq!(data.len(), 2 * 32 + (32 + padded(DATA_TAG.len())) + (32 + padded(proof.len())), "tag + proof only");
        assert_eq!(decode_claim_data(&data), Some(proof.clone()));
    }
}

/// Anchor byte order against a real zebrad. Vectors from the sim's zebrad 7.0.0 (regtest, NU7 at
/// height 2), `z_gettreestate` after the first Lane P payments: height 135 has an empty Ironwood
/// tree, block 136 mines the LP's payment `ec886a2b…` (two Ironwood actions, `cmx` below),
/// block 137 another LP's payment.
#[cfg(all(test, feature = "zwallet"))]
mod zebrad_vectors {
    use super::*;
    use alloy_primitives::hex;
    use ff::PrimeField;
    use incrementalmerkletree::{Hashable, Level, witness::IncrementalWitness};
    use orchard::{note::ExtractedNoteCommitment, tree::MerkleHashOrchard};
    use pasta_curves::pallas;
    use zcash_primitives::merkle_tree::read_commitment_tree;

    const ROOT_135: &str = "ae2935f1dfd8a24aed7c70df7de3a668eb7a49b1319880dde2bbd9031ae5d82f";
    const ROOT_136: &str = "3781b73af180f4bfcda72911652c7bc9efda7b2e5f1533f9b7b224c0fb6d2e08";
    const STATE_136: &str = "01d85fe17f05c54099158f4d343e5c795ae3649335c74255a9ed4ba45c1e2cae21013ae9387b50904949cfa256ecd2e175be7b768ef6224ac643e4291887732cca141f00000000000000000000000000000000000000000000000000000000000000";
    const ROOT_137: &str = "632994166bb87c6fc918e6404f557786696d8f0087033487f77896829e35ee1b";
    const STATE_137: &str = "013300565d9fe41927f215f32f04b3ee1a278d31628826ede9d51c79815b3b9c1101e0d085c71b2423bb388a8fc2705d6e5b63612ebe334e1fbbd56c8e49bc2c5d091f01b51e4d9f92bc41a4803816435a4a18495cbcb229d9d81204fca180f23852a520000000000000000000000000000000000000000000000000000000000000";
    /// `getrawtransaction ec886a2b… 1` → `ironwood.actions[0].cmx`, `[1].cmx`.
    const CMX_136: [&str; 2] = [
        "d85fe17f05c54099158f4d343e5c795ae3649335c74255a9ed4ba45c1e2cae21",
        "3ae9387b50904949cfa256ecd2e175be7b768ef6224ac643e4291887732cca14",
    ];

    fn node(cmx_hex: &str) -> MerkleHashOrchard {
        let b: [u8; 32] = hex::decode(cmx_hex).unwrap().try_into().unwrap();
        MerkleHashOrchard::from_cmx(&ExtractedNoteCommitment::from_bytes(&b).unwrap())
    }
    fn tree(state_hex: &str) -> incrementalmerkletree::frontier::CommitmentTree<MerkleHashOrchard, 32> {
        read_commitment_tree::<MerkleHashOrchard, _, 32>(&hex::decode(state_hex).unwrap()[..]).unwrap()
    }
    /// The anchor the circuit reads from the light client's `ironwoodRoot` for this zebrad hex.
    fn circuit_anchor(root_hex: &str) -> Option<pallas::Base> {
        let stored = crate::rpc::display_hex_to_b256(root_hex).unwrap();
        public_inputs(&PaymentStatement { ironwoodRoot: stored, lane: 1, ..Default::default() }).map(|p| p.anchor)
    }

    #[test]
    fn anchor_matches_zebrad() {
        // zebrad's finalRoot hex is the root's own encoding (Anchor::to_bytes), not reversed.
        for (state, root) in [(STATE_136, ROOT_136), (STATE_137, ROOT_137)] {
            assert_eq!(hex::encode(tree(state).root().to_bytes()), root);
        }
        assert_eq!(hex::encode(MerkleHashOrchard::empty_root(Level::from(32)).to_bytes()), ROOT_135);

        // The LP's witness path (empty tree at 135 + block 136's actions in order) reaches
        // zebrad's root, and so does the frontier after block 137 from the one after 136.
        let mut t = tree("000000");
        t.append(node(CMX_136[0])).unwrap();
        let mut w = IncrementalWitness::from_tree(t).unwrap();
        w.append(node(CMX_136[1])).unwrap();
        assert_eq!(hex::encode(w.root().to_bytes()), ROOT_136);
        let path = orchard::tree::MerklePath::from(w.path().unwrap());
        let cmx = ExtractedNoteCommitment::from_bytes(&hex::decode(CMX_136[0]).unwrap().try_into().unwrap()).unwrap();
        let path_root = path.root(cmx).to_bytes();
        assert_eq!(hex::encode(path_root), ROOT_136, "the root PaymentWitness::for_note puts in the proof");

        // The circuit's anchor (from the escrow's ironwoodRoot = zebrad's hex as written) is that
        // same field element; the byte-reversed reading is not.
        let want = pallas::Base::from_repr(path_root).unwrap();
        for root in [ROOT_135, ROOT_136, ROOT_137] {
            let mut rev = hex::decode(root).unwrap();
            rev.reverse();
            assert_ne!(circuit_anchor(root), circuit_anchor(&hex::encode(rev)), "reversed reading of {root}");
        }
        assert_eq!(circuit_anchor(ROOT_136), Some(want));
    }
}
