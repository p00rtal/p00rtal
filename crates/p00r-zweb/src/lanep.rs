//! **W5** (an internal record §3, §4.3): the entry's Lane P side in the tab. Local
//! testing, unaudited.
//!
//! The visitor pays an LP's order: one Ironwood output to the fill's own receiver (leaf
//! `leafIndex` of the order's receiver tree) with the fill memo. To claim, it proves with the
//! payer's Halo2 circuit (`p00r-payment-circuit`, the same circuit and keys as the worker's
//! `lanep::prove_claim`) that its note is in the Ironwood tree at a final checkpoint's root and
//! pays that receiver, for the fill's binding and amount. This module holds the parts that do
//! not need a browser, so they are tested natively:
//!
//! - [`Receivers`]: the order's 256 receivers as the locker publishes them (`{"lane":"P",
//!   "leaves":[{"addr","salt"}]}`, raw 43-byte addresses and big-endian salts, the worker's
//!   `ShieldedReceivers::publish`), checked against the order's `recvRoot` before anything is
//!   paid: the file is evidence, never trusted;
//! - [`prove`]: the witness checked against the statement the escrow will rebuild, then the proof;
//! - [`claim_data`]: `abi.encode("p00rtal-laneP-v1", proof)`, the claim's `data`.

use crate::Error;
use orchard::{Address, Note, tree::MerklePath};
use p00r_payment_circuit as circuit;
use pasta_curves::pallas;
use std::sync::OnceLock;

/// Domain tag of Lane P claim data, version 1 (the worker's `lanep::DATA_TAG`).
pub const DATA_TAG: &str = "p00rtal-laneP-v1";

fn b32(hex: &str, what: &str) -> Result<[u8; 32], Error> {
    crate::scan::unhex(hex.trim().trim_start_matches("0x"))?.try_into().map_err(|_| Error(format!("{what}: 32 bytes")))
}

/// An order's receivers, opened against its `recvRoot`.
pub struct Receivers {
    leaves: Vec<(Address, pallas::Base)>,
    tree: circuit::RecvTree,
}

impl Receivers {
    /// Parses the locker's published file and refuses it unless its tree's root is `recv_root`
    /// (the order's, big-endian `bytes32` hex).
    pub fn parse(json: &str, recv_root: &str) -> Result<Self, Error> {
        let want = b32(recv_root, "recvRoot")?;
        // A tiny reader for exactly this shape: no JSON dependency in the tab's build.
        if !json.contains("\"lane\":\"P\"") && !json.contains("\"lane\": \"P\"") {
            return Err(Error("the receivers are not Lane P".into()));
        }
        let mut leaves = vec![];
        let mut rest = json;
        while let Some(i) = rest.find("\"addr\"") {
            rest = &rest[i + 6..];
            let addr = quoted(rest).ok_or_else(|| Error("receivers: addr".into()))?;
            let j = rest.find("\"salt\"").ok_or_else(|| Error("receivers: salt".into()))?;
            rest = &rest[j + 6..];
            let salt = quoted(rest).ok_or_else(|| Error("receivers: salt".into()))?;
            let raw: [u8; 43] = crate::scan::unhex(addr)?.try_into().map_err(|_| Error("receivers: an address is 43 bytes".into()))?;
            let a = Option::from(Address::from_raw_address_bytes(&raw)).ok_or_else(|| Error("receivers: not a valid Ironwood address".into()))?;
            let s = circuit::from_be_bytes(&b32(salt, "salt")?).ok_or_else(|| Error("receivers: a salt is not canonical".into()))?;
            leaves.push((a, s));
        }
        if leaves.len() != circuit::MAX_FILLS {
            return Err(Error(format!("receivers: {} leaves, not {}", leaves.len(), circuit::MAX_FILLS)));
        }
        let tree = circuit::RecvTree::new(leaves.iter().map(|(a, s)| circuit::recv_leaf_of(a, *s)).collect());
        if circuit::to_be_bytes(tree.root()) != want {
            return Err(Error("the receivers do not open the order's recvRoot: refused".into()));
        }
        Ok(Receivers { leaves, tree })
    }

    /// Receiver `leaf`: its address, salt and path to the root.
    pub fn leaf(&self, leaf: u16) -> Result<(Address, pallas::Base, [pallas::Base; circuit::RECV_DEPTH]), Error> {
        let (a, s) = self.leaves.get(leaf as usize).ok_or_else(|| Error("leaf out of range".into()))?;
        Ok((*a, *s, self.tree.path(u32::from(leaf))))
    }

    pub fn root_be(&self) -> [u8; 32] {
        circuit::to_be_bytes(self.tree.root())
    }

    /// PQ15: receiver `leaf`'s opening as a v2 dispute record carries it (the worker's
    /// `dispute::Paid`, `recvSalt` and `recvPath`): the salt and each path node as the field's
    /// little-endian encoding, hex without 0x. A fronter checks it against the order's
    /// `recvRoot` on chain, so it needs no copy of the LP's receivers file to buy the payout.
    pub fn leaf_opening_hex(&self, leaf: u16) -> Result<(String, Vec<String>), Error> {
        let (_, salt, path) = self.leaf(leaf)?;
        let le = |x: pallas::Base| {
            let mut b = circuit::to_be_bytes(x);
            b.reverse();
            crate::scan::hex(&b)
        };
        Ok((le(salt), path.iter().map(|x| le(*x)).collect()))
    }
}

/// **C3**: an exit's one-time receivers, made by the tab from its own account, in the file
/// format the house publishes (`{"lane":"P","leaves":[{"addr","salt"}]}`, what the worker's
/// `lanep::ShieldedReceivers` reads) and the order's `recvRoot` (big-endian `bytes32`).
pub struct ExitReceivers {
    pub file: String,
    pub root: [u8; 32],
}

/// The order sequence an exit's receivers use: never 0, whose leaf 0 is diversifier index 0, the
/// tab's own address. `raw` is random.
pub fn exit_seq(raw: u64) -> u64 {
    1 + raw % ((1 << 48) - 1)
}

/// 256 fresh receivers of `fvk` for one exit, as the house user makes its Lane P receivers
/// (`lanep::new_receivers` in the worker): diversifier index `(seq mod 2^48) · 256 + j`
/// (unlinkable without the viewing key), and salt `salt(j)` with its top two bits cleared, so it
/// is a canonical field element (below 2^254 < p). The tab's scan finds notes to any of them:
/// it trial-decrypts with the account's external incoming viewing key.
pub fn exit_receivers(fvk: &orchard::keys::FullViewingKey, seq: u64, mut salt: impl FnMut(usize) -> [u8; 32]) -> ExitReceivers {
    let leaves: Vec<(Address, pallas::Base)> = (0..circuit::MAX_FILLS)
        .map(|j| {
            let addr = fvk.address_at((seq % (1 << 48)) << 8 | j as u64, orchard::keys::Scope::External);
            let mut s = salt(j);
            s[0] &= 0x3f;
            (addr, circuit::from_be_bytes(&s).expect("below 2^254 is canonical"))
        })
        .collect();
    let tree = circuit::RecvTree::new(leaves.iter().map(|(a, s)| circuit::recv_leaf_of(a, *s)).collect());
    let items: Vec<String> = leaves
        .iter()
        .map(|(a, s)| format!("{{\"addr\":\"{}\",\"salt\":\"0x{}\"}}", crate::scan::hex(&a.to_raw_address_bytes()), crate::scan::hex(&circuit::to_be_bytes(*s))))
        .collect();
    ExitReceivers { file: format!("{{\"lane\":\"P\",\"leaves\":[{}]}}", items.join(",")), root: circuit::to_be_bytes(tree.root()) }
}

fn quoted(s: &str) -> Option<&str> {
    let a = s.find('"')? + 1;
    let b = a + s[a..].find('"')?;
    Some(&s[a..b])
}

/// The Lane P proving key, built once per instance (transparent setup: nothing downloaded).
pub fn keys() -> &'static circuit::Keys {
    static K: OnceLock<circuit::Keys> = OnceLock::new();
    K.get_or_init(circuit::Keys::build)
}

/// `abi.encode("p00rtal-laneP-v1", proof)`: (string, bytes), two dynamic members.
pub fn claim_data(proof: &[u8]) -> Vec<u8> {
    fn word(n: usize) -> [u8; 32] {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&(n as u64).to_be_bytes());
        w
    }
    fn padded(out: &mut Vec<u8>, b: &[u8]) {
        out.extend_from_slice(&word(b.len()));
        out.extend_from_slice(b);
        out.resize(out.len() + (32 - b.len() % 32) % 32, 0);
    }
    let tag = DATA_TAG.as_bytes();
    let tag_words = 1 + tag.len().div_ceil(32);
    let mut out = vec![];
    out.extend_from_slice(&word(64));
    out.extend_from_slice(&word(64 + 32 * tag_words));
    padded(&mut out, tag);
    padded(&mut out, proof);
    out
}

/// What a claim needs: its `data` and `paymentTag` (big-endian `bytes32`).
pub struct Claim {
    pub data: Vec<u8>,
    pub tag: [u8; 32],
    pub proof_bytes: usize,
}

/// Proves that `note` (with Merkle path `path` to the anchor) pays receiver `leaf` of
/// `receivers` for `amount` and `fill_binding`, against the anchor checkpoint's root
/// `anchor_root` (as the light client stores it: zebrad's little-endian bytes). Every public
/// input is compared with what the escrow will rebuild before proving, as the worker does.
#[allow(clippy::too_many_arguments)]
pub fn prove<R: rand::CryptoRng>(
    keys: &circuit::Keys,
    note: &Note,
    path: &MerklePath,
    anchor_root: [u8; 32],
    receivers: &Receivers,
    leaf: u16,
    amount: u64,
    fill_binding: [u8; 32],
    rng: R,
) -> Result<Claim, Error> {
    let (addr, salt, recv_path) = receivers.leaf(leaf)?;
    if addr.to_raw_address_bytes() != note.recipient().to_raw_address_bytes() {
        return Err(Error(format!("the note does not pay receiver {leaf}")));
    }
    let w = circuit::PaymentWitness::for_note(note, path, salt, u32::from(leaf), recv_path, fill_binding).ok_or_else(|| Error("not an Ironwood (V3) note".into()))?;
    let want = circuit::PublicInputs::from_statement(&anchor_root, &receivers.root_be(), u32::from(leaf), amount, &circuit::to_be_bytes(w.public.payment_tag), &fill_binding)
        .ok_or_else(|| Error("the statement is not canonical".into()))?;
    if w.public != want {
        return Err(Error("the witness disagrees with the statement (anchor, recvRoot, leaf, value or binding)".into()));
    }
    let proof = circuit::prove(keys, w.circuit, &w.instance, rng).map_err(|e| Error(format!("Lane P proof: {e:?}")))?;
    Ok(Claim { data: claim_data(&proof), tag: circuit::to_be_bytes(w.public.payment_tag), proof_bytes: proof.len() })
}

/// A fill payment found again in a transaction this account sent (a tab reloaded or restored
/// from its words after paying: nothing of the payment was kept, by design).
pub struct Recovered {
    /// Index of the paying action in the Ironwood bundle.
    pub action: u32,
    pub opening: p00r_memo::Opening,
    pub note: Note,
    pub cmx: [u8; 32],
    /// The txid as zcashd prints it (byte-reversed) and its bytes in internal order (as
    /// `CompactTx.hash` and the bridge's `/zc/v1/tx/<hex>` name it).
    pub txid: String,
    pub txid_raw: [u8; 32],
    pub expiry: u32,
}

/// Finds, in the raw transaction `raw` (mined at `height`), the output this account paid to
/// receiver `leaf` of `receivers` for `amount` zatoshi with the fill memo of `binding`: each
/// Ironwood action's opening is recovered with the account's external outgoing viewing key
/// (the one `build_unproven` gives the payment's output), then the output is opened and held to
/// the memo rule, the receiver and the amount. `Ok(None)` when no output of `raw` is that
/// payment (another payment of this account, say); an error only when `raw` does not parse.
pub fn recover_fill_payment(fvk: &orchard::keys::FullViewingKey, raw: &[u8], height: u32, receivers: &Receivers, leaf: u16, amount: u64, binding: [u8; 32]) -> Result<Option<Recovered>, Error> {
    let tx = zcash_primitives::transaction::Transaction::read(raw, crate::branch(height)).map_err(|e| Error(format!("not a transaction of our chain: {e}")))?;
    let Some(b) = tx.ironwood_bundle() else { return Ok(None) };
    let (to, _, _) = receivers.leaf(leaf)?;
    let ovk = fvk.to_ovk(orchard::keys::Scope::External);
    for (i, a) in b.actions().iter().enumerate() {
        let Some(opening) = p00r_memo::Opening::recover_with_ovk(&ovk, a) else { continue };
        let fields = p00r_memo::ActionFields::from(a);
        let Ok(note) = p00r_memo::check_memo_binding(&fields, &opening, &binding) else { continue };
        if note.recipient().to_raw_address_bytes() != to.to_raw_address_bytes() || note.value().inner() != amount {
            continue;
        }
        let txid = tx.txid();
        return Ok(Some(Recovered { action: i as u32, opening, note, cmx: fields.cmx, txid: txid.to_string(), txid_raw: *txid.as_ref(), expiry: u32::from(tx.expiry_height()) }));
    }
    Ok(None)
}

/// The bench's Lane P proof (W4): a random note in a random tree, like `p00r-payment-wasm`'s
/// `bench`. Returns the proof's length.
pub fn bench_proof<R: rand::Rng + rand::CryptoRng>(keys: &circuit::Keys, rng: &mut R) -> Result<usize, Error> {
    let mut binding = [0u8; 32];
    rng.fill_bytes(&mut binding);
    let w = circuit::example_witness(rng, 1_000_000, 7, binding);
    circuit::prove(keys, w.circuit, &w.instance, rng).map(|p| p.len()).map_err(|e| Error(format!("Lane P proof: {e:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use orchard::keys::{FullViewingKey, Scope, SpendingKey};
    use rand::{SeedableRng, rngs::StdRng};

    fn receivers_json(fvk: &FullViewingKey, rng: &mut StdRng) -> (String, [u8; 32]) {
        let leaves: Vec<(Address, pallas::Base)> = (0..circuit::MAX_FILLS as u32)
            .map(|j| {
                let mut wide = [0u8; 64];
                rand::Rng::fill_bytes(rng, &mut wide);
                (fvk.address_at(j, Scope::External), <pallas::Base as ff::FromUniformBytes<64>>::from_uniform_bytes(&wide))
            })
            .collect();
        let tree = circuit::RecvTree::new(leaves.iter().map(|(a, s)| circuit::recv_leaf_of(a, *s)).collect());
        let items: Vec<String> = leaves.iter().map(|(a, s)| format!("{{\"addr\":\"{}\",\"salt\":\"0x{}\"}}", crate::scan::hex(&a.to_raw_address_bytes()), crate::scan::hex(&circuit::to_be_bytes(*s)))).collect();
        (format!("{{\"lane\":\"P\",\"leaves\":[{}]}}", items.join(",")), circuit::to_be_bytes(tree.root()))
    }

    #[test]
    fn receivers_open_only_their_root() {
        let mut rng = StdRng::seed_from_u64(5);
        let fvk = FullViewingKey::from(&SpendingKey::from_bytes([9; 32]).unwrap());
        let (json, root) = receivers_json(&fvk, &mut rng);
        let r = Receivers::parse(&json, &crate::scan::hex(&root)).unwrap();
        assert_eq!(r.root_be(), root);
        assert_eq!(r.leaf(3).unwrap().0.to_raw_address_bytes(), fvk.address_at(3u32, Scope::External).to_raw_address_bytes());
        let mut other = root;
        other[31] ^= 1;
        assert!(Receivers::parse(&json, &crate::scan::hex(&other)).is_err());
        assert!(Receivers::parse(&json.replace("\"P\"", "\"T\""), &crate::scan::hex(&root)).is_err());
    }

    /// The receiver opening a front offer's v2 dispute record carries: little-endian hex that,
    /// decoded as the worker's `p00r_lanez::check_receiver` decodes it, rebuilds the order's root
    /// from the receiver's address, salt and path; another leaf's address does not.
    #[test]
    fn leaf_opening_rebuilds_the_root() {
        let e = fixture_exit();
        let r = Receivers::parse(&e.file, &crate::scan::hex(&e.root)).unwrap();
        let le = |h: &str| -> pallas::Base {
            let b: [u8; 32] = crate::scan::unhex(h).unwrap().try_into().unwrap();
            <pallas::Base as ff::PrimeField>::from_repr(b).unwrap()
        };
        for j in [0u16, 77, 255] {
            let (salt, path) = r.leaf_opening_hex(j).unwrap();
            assert_eq!((salt.len(), path.len()), (64, circuit::RECV_DEPTH));
            let path: [pallas::Base; circuit::RECV_DEPTH] = core::array::from_fn(|i| le(&path[i]));
            let addr = r.leaf(j).unwrap().0;
            assert_eq!(circuit::to_be_bytes(circuit::recv_root_from_path(circuit::recv_leaf_of(&addr, le(&salt)), u32::from(j), &path)), e.root, "leaf {j}");
            let other = r.leaf(j ^ 1).unwrap().0;
            assert_ne!(circuit::to_be_bytes(circuit::recv_root_from_path(circuit::recv_leaf_of(&other, le(&salt)), u32::from(j), &path)), e.root);
        }
        assert!(r.leaf_opening_hex(256).is_err());
    }

    /// The fixture's receivers (C3): a fixed key, sequence and salts, so the worker's test can
    /// read the same file (`crates/p00r-zweb/tests/data/exit-receivers.json`) and check that
    /// its `ShieldedReceivers` opens the same root.
    fn fixture_exit() -> ExitReceivers {
        let fvk = FullViewingKey::from(&SpendingKey::from_bytes([9; 32]).unwrap());
        exit_receivers(&fvk, exit_seq(7), |j| {
            let mut s = [0xff; 32];
            s[1..9].copy_from_slice(&(j as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15).to_be_bytes());
            s[31] = j as u8;
            s
        })
    }

    const FIXTURE: &str = include_str!("../tests/data/exit-receivers.json");

    /// C3: the tab's exit receivers are the house's kind: 256 diversified addresses of its own
    /// account at `seq · 256 + j`, canonical salts, and a file the order's root opens (the same
    /// reader the tab uses for an LP's receivers). Equal to the committed fixture byte for byte,
    /// root included, which the worker's test reads with its own reader.
    #[test]
    fn exit_receivers_are_the_houses_kind_and_open_their_root() {
        let e = fixture_exit();
        let fvk = FullViewingKey::from(&SpendingKey::from_bytes([9; 32]).unwrap());
        let r = Receivers::parse(&e.file, &crate::scan::hex(&e.root)).unwrap();
        assert_eq!(r.root_be(), e.root);
        for j in [0u16, 1, 77, 255] {
            let idx = (8u64 << 8) | u64::from(j);
            assert_eq!(r.leaf(j).unwrap().0.to_raw_address_bytes(), fvk.address_at(idx, Scope::External).to_raw_address_bytes());
        }
        assert_ne!(r.leaf(0).unwrap().0.to_raw_address_bytes(), fvk.address_at(0u32, Scope::External).to_raw_address_bytes(), "never the tab's own address");
        // Every salt had its top two bits set: cleared, so each is canonical.
        assert_eq!(e.file.matches("\"salt\":\"0x3f").count(), 256);
        let fixture = format!("{{\"root\":\"0x{}\",\"file\":{}}}\n", crate::scan::hex(&e.root), e.file);
        if std::env::var("ZWEB_WRITE_FIXTURE").is_ok() {
            std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/exit-receivers.json"), &fixture).unwrap();
        }
        assert_eq!(FIXTURE, fixture, "the committed fixture (ZWEB_WRITE_FIXTURE=1 rewrites it)");
        // The sequence is never 0, so leaf 0 is never diversifier index 0.
        assert_eq!(exit_seq(0), 1);
        assert_eq!(exit_seq((1 << 48) - 2), (1 << 48) - 1);
        assert_eq!(exit_seq((1 << 48) - 1), 1);
        // Two exits of one account: no receiver in common.
        let other = exit_receivers(&fvk, exit_seq(8), |_| [1; 32]);
        let a = Receivers::parse(&other.file, &crate::scan::hex(&other.root)).unwrap();
        assert!((0..256u16).all(|j| a.leaf(j).unwrap().0.to_raw_address_bytes() != r.leaf(j).unwrap().0.to_raw_address_bytes()));
    }

    #[test]
    fn claim_data_is_the_abi_encoding() {
        let d = claim_data(&[0xab; 33]);
        // head (2 words), the tag (length + 1 word), the proof (length + 2 words)
        assert_eq!(d.len(), 32 * (2 + 2 + 3));
        assert_eq!(d[31], 64);
        assert_eq!(d[63], 128);
        assert_eq!(d[95] as usize, DATA_TAG.len());
        assert_eq!(&d[96..96 + DATA_TAG.len()], DATA_TAG.as_bytes());
        assert_eq!(d[159], 33);
        assert_eq!(d[160], 0xab);
    }

    /// A payment from the tab's builder to receiver 5, its witness in a one-leaf tree, proven
    /// and verified with the watchers' verifier, and refused for a wrong amount or receiver.
    #[test]
    fn prove_a_payment_to_its_receiver() {
        let mut rng = StdRng::seed_from_u64(11);
        let lp = FullViewingKey::from(&SpendingKey::from_bytes([3; 32]).unwrap());
        let (json, root) = receivers_json(&lp, &mut rng);
        let r = Receivers::parse(&json, &crate::scan::hex(&root)).unwrap();
        let payer = SpendingKey::from_bytes([4; 32]).unwrap();
        let fvk = FullViewingKey::from(&payer);
        let input = crate::fixture_note(&fvk, 3_000_000, &mut rng).unwrap();
        let (anchor, path) = crate::single_leaf_witness(&input);
        let binding = [0x5a; 32];
        let req = crate::Request { to: r.leaf(5).unwrap().0, amount: 1_000_000, memo: p00r_memo::fill_memo(&binding), target_height: 100, expiry: 120 };
        let u = crate::build_unproven(&payer, crate::Spendable { note: input, path }, anchor, &req, &mut rng).unwrap();
        let p = crate::prove_and_sign(&crate::proving_key(), u, &mut rng).unwrap();
        assert_eq!(p.note.value().inner(), 1_000_000);
        // The paid note in a one-leaf tree: its own witness and root stand in for the chain's.
        let (out_anchor, out_path) = crate::single_leaf_witness(&p.note);
        let keys = keys();
        let c = prove(keys, &p.note, &out_path, out_anchor.to_bytes(), &r, 5, 1_000_000, binding, &mut rng).unwrap();
        assert_eq!(c.tag, p00r_memo::payment_tag(&p.note));
        let public = circuit::PublicInputs::from_statement(&out_anchor.to_bytes(), &root, 5, 1_000_000, &c.tag, &binding).unwrap();
        let proof = &c.data[32 * 4 + 32..32 * 4 + 32 + c.proof_bytes];
        assert!(circuit::Verifier::build().verify(proof, &public));
        assert!(prove(keys, &p.note, &out_path, out_anchor.to_bytes(), &r, 5, 999_999, binding, &mut rng).is_err());
        assert!(prove(keys, &p.note, &out_path, out_anchor.to_bytes(), &r, 6, 1_000_000, binding, &mut rng).is_err());
    }

    /// A restored tab finds its fill payment again from the raw transaction and its own keys
    /// only: the same note, opening and tag as when it paid; nothing for another fill's binding,
    /// another receiver, another amount, or another account's keys.
    #[test]
    fn a_restored_tab_recovers_its_fill_payment() {
        let mut rng = StdRng::seed_from_u64(12);
        let lp = FullViewingKey::from(&SpendingKey::from_bytes([3; 32]).unwrap());
        let (json, root) = receivers_json(&lp, &mut rng);
        let r = Receivers::parse(&json, &crate::scan::hex(&root)).unwrap();
        let payer = SpendingKey::from_bytes([4; 32]).unwrap();
        let fvk = FullViewingKey::from(&payer);
        let input = crate::fixture_note(&fvk, 3_000_000, &mut rng).unwrap();
        let (anchor, path) = crate::single_leaf_witness(&input);
        let binding = [0x5a; 32];
        let req = crate::Request { to: r.leaf(5).unwrap().0, amount: 1_000_000, memo: p00r_memo::fill_memo(&binding), target_height: 100, expiry: 120 };
        let u = crate::build_unproven(&payer, crate::Spendable { note: input, path }, anchor, &req, &mut rng).unwrap();
        let p = crate::prove_and_sign(&crate::proving_key(), u, &mut rng).unwrap();
        let got = recover_fill_payment(&fvk, &p.raw, 100, &r, 5, 1_000_000, binding).unwrap().expect("found");
        assert_eq!((got.action, got.cmx, got.txid.as_str(), got.expiry), (p.action_index, p.cmx, p.txid.as_str(), 120));
        assert_eq!(got.opening, p.opening);
        assert_eq!(p00r_memo::payment_tag(&got.note), p00r_memo::payment_tag(&p.note));
        let mut other = binding;
        other[0] ^= 1;
        assert!(recover_fill_payment(&fvk, &p.raw, 100, &r, 5, 1_000_000, other).unwrap().is_none(), "another fill's memo");
        assert!(recover_fill_payment(&fvk, &p.raw, 100, &r, 6, 1_000_000, binding).unwrap().is_none(), "another receiver");
        assert!(recover_fill_payment(&fvk, &p.raw, 100, &r, 5, 999_999, binding).unwrap().is_none(), "another amount");
        let stranger = FullViewingKey::from(&SpendingKey::from_bytes([8; 32]).unwrap());
        assert!(recover_fill_payment(&stranger, &p.raw, 100, &r, 5, 1_000_000, binding).unwrap().is_none(), "another account's ovk");
        assert!(recover_fill_payment(&fvk, &p.raw[..40], 100, &r, 5, 1_000_000, binding).is_err());
    }
}
