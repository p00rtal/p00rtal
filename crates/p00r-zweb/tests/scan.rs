//! W3: the scanner on hand-made compact blocks (the bridge's chunk format), natively.
//! `cargo test -j4 --release --test scan`.

use orchard::{
    Anchor,
    builder::{Builder, BundleType},
    bundle::BundleVersion,
    keys::{FullViewingKey, Scope, SpendingKey},
    note_encryption::CompactAction,
    value::NoteValue,
};
use p00r_zweb::scan::{Scanner, ironwood_receiver, unified_address};
use rand::{SeedableRng, rngs::StdRng};

fn varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}
fn bytes(out: &mut Vec<u8>, f: u32, b: &[u8]) {
    varint(out, ((f as u64) << 3) | 2);
    varint(out, b.len() as u64);
    out.extend_from_slice(b);
}
fn int(out: &mut Vec<u8>, f: u32, v: u64) {
    varint(out, (f as u64) << 3);
    varint(out, v);
}

/// `CompactOrchardAction` as lightwallet-protocol encodes it.
fn action(nf: [u8; 32], cmx: [u8; 32], epk: [u8; 32], enc: &[u8]) -> Vec<u8> {
    let mut a = vec![];
    bytes(&mut a, 1, &nf);
    bytes(&mut a, 2, &cmx);
    bytes(&mut a, 3, &epk);
    bytes(&mut a, 4, enc);
    a
}

/// A `CompactBlock` with one transaction holding `actions` as Ironwood actions (field 9).
fn block(height: u64, hash: u8, prev: u8, actions: &[Vec<u8>], tree_size: u64) -> Vec<u8> {
    let mut tx = vec![];
    int(&mut tx, 1, 0);
    bytes(&mut tx, 2, &[9; 32]);
    for a in actions {
        bytes(&mut tx, 9, a);
    }
    let mut meta = vec![];
    int(&mut meta, 3, tree_size);
    let mut b = vec![];
    int(&mut b, 2, height);
    bytes(&mut b, 3, &[hash; 32]);
    bytes(&mut b, 4, &[prev; 32]);
    bytes(&mut b, 7, &tx);
    bytes(&mut b, 8, &meta);
    b
}

fn chunk(blocks: &[Vec<u8>]) -> Vec<u8> {
    let mut c = vec![];
    for b in blocks {
        c.extend_from_slice(&(b.len() as u32).to_be_bytes());
        c.extend_from_slice(b);
    }
    c
}

/// Ironwood outputs as compact actions: (value, to) each.
fn outputs(outs: &[(u64, orchard::Address)], rng: &mut StdRng) -> Vec<CompactAction> {
    let v = BundleVersion::ironwood_v3();
    let mut b = Builder::new(BundleType::DEFAULT, v, v.default_flags(), Anchor::empty_tree()).unwrap();
    for (value, to) in outs {
        b.add_output(None, *to, NoteValue::from_raw(*value), [0xF6; 512]).unwrap();
    }
    let (bundle, _) = b.build::<i64>(&mut *rng).unwrap().unwrap();
    bundle.actions().iter().map(CompactAction::from).collect()
}

#[test]
fn finds_spends_and_witnesses_ironwood_notes() {
    let mut rng = StdRng::seed_from_u64(7);
    let seed = [3u8; 64];
    let sk = p00r_zweb::spending_key(&seed, 0).unwrap();
    let fvk = FullViewingKey::from(&sk);
    let other = FullViewingKey::from(&SpendingKey::from_bytes([7; 32]).unwrap());

    // The UA round trip: the receiver the house pays is the one the scan decrypts for.
    let ua = unified_address(&fvk);
    assert!(ua.starts_with("utest1"), "{ua}");
    assert_eq!(ironwood_receiver(&ua).unwrap(), fvk.address_at(0u32, Scope::External));

    // Block 1: a payment to us (diversifier 5), one to someone else, and change to us (internal),
    // in the light server's compact form: nf, cmx, epk and the first 52 ciphertext bytes.
    let v = BundleVersion::ironwood_v3();
    let mut b = Builder::new(BundleType::DEFAULT, v, v.default_flags(), Anchor::empty_tree()).unwrap();
    b.add_output(None, fvk.address_at(5u32, Scope::External), NoteValue::from_raw(250_000), [0xF6; 512]).unwrap();
    b.add_output(None, other.address_at(0u32, Scope::External), NoteValue::from_raw(1_000), [0xF6; 512]).unwrap();
    b.add_output(None, fvk.address_at(0u32, Scope::Internal), NoteValue::from_raw(40_000), [0xF6; 512]).unwrap();
    let (bundle, _) = b.build::<i64>(&mut rng).unwrap().unwrap();
    let wire1: Vec<Vec<u8>> = bundle.actions().iter().map(|a| action(a.nullifier().to_bytes(), a.cmx().to_bytes(), a.encrypted_note().epk_bytes, &a.encrypted_note().enc_ciphertext.0[..52])).collect();
    let n1 = wire1.len() as u64;

    let mut s = Scanner::new(fvk.clone());
    s.start(-1, "").unwrap();
    let st = s.scan_chunk(&chunk(&[block(0, 1, 0, &[], 0), block(1, 2, 1, &wire1, n1)])).unwrap();
    assert_eq!((st.blocks, st.found, st.ironwood_actions), (2, 2, n1 as u32));
    let bal = s.balance(1);
    assert_eq!((bal.total, bal.notes), (290_000, 2));
    assert!(s.notes.iter().any(|n| n.internal && n.value == 40_000));

    // The witness: its root is the tree's, and the Merkle path opens the note's commitment.
    let (i, sp, anchor) = s.pick(200_000, 1).unwrap();
    assert_eq!(anchor.to_bytes(), s.root());
    assert_eq!(sp.path.root(sp.note.commitment().into()), anchor);

    // Block 2: someone spends our note (its nullifier appears) and adds two leaves.
    let nf = s.notes[i].nf;
    let more = outputs(&[(5, other.address_at(1u32, Scope::External)), (6, other.address_at(2u32, Scope::External))], &mut rng);
    let mut w2: Vec<Vec<u8>> = more.iter().map(|a| action(a.nullifier().to_bytes(), a.cmx().to_bytes(), [1; 32], &[0; 52])).collect();
    w2[0][2..34].copy_from_slice(&nf);
    let st = s.scan_chunk(&chunk(&[block(2, 3, 2, &w2, n1 + 2)])).unwrap();
    assert_eq!((st.spent, st.found), (1, 0));
    assert_eq!(s.balance(1).total, 40_000);
    // The other note's witness kept up with the tree.
    let (_, sp, anchor) = s.pick(1, 1).unwrap();
    assert_eq!(sp.path.root(sp.note.commitment().into()), anchor);
    assert_eq!(anchor.to_bytes(), s.root());

    // A chunk re-fetched whole: blocks already scanned are skipped.
    let st = s.scan_chunk(&chunk(&[block(0, 1, 0, &[], 0), block(1, 2, 1, &wire1, n1), block(2, 3, 2, &w2, n1 + 2), block(3, 4, 3, &[], n1 + 2)])).unwrap();
    assert_eq!((st.skipped, st.blocks), (3, 1));

    // A block that doesn't follow ours (a reorganisation), a gap, and a wrong tree size are refused.
    assert!(s.scan_chunk(&chunk(&[block(4, 5, 9, &[], n1 + 2)])).unwrap_err().0.contains("reorganisation"));
    assert!(s.scan_chunk(&chunk(&[block(6, 5, 4, &[], n1 + 2)])).unwrap_err().0.contains("skipped"));
    assert!(s.scan_chunk(&chunk(&[block(4, 5, 4, &[], n1 + 3)])).unwrap_err().0.contains("leaves"));
}

/// W5: an output paid to someone else is tracked by its cmx; its path and the root are kept per
/// block from the one that holds it, and each path opens the leaf to that block's root.
#[test]
fn tracks_an_output_paid_to_someone_else() {
    let mut rng = StdRng::seed_from_u64(9);
    let fvk = FullViewingKey::from(&p00r_zweb::spending_key(&[5u8; 64], 0).unwrap());
    let lp = FullViewingKey::from(&SpendingKey::from_bytes([8; 32]).unwrap());
    let acts = outputs(&[(7, lp.address_at(1u32, Scope::External)), (8, lp.address_at(2u32, Scope::External))], &mut rng);
    let ours = acts[1].cmx().to_bytes();
    let wire: Vec<Vec<u8>> = acts.iter().map(|a| action(a.nullifier().to_bytes(), a.cmx().to_bytes(), [1; 32], &[0; 52])).collect();
    let later = outputs(&[(9, lp.address_at(3u32, Scope::External))], &mut rng);
    let wire2: Vec<Vec<u8>> = later.iter().map(|a| action(a.nullifier().to_bytes(), a.cmx().to_bytes(), [1; 32], &[0; 52])).collect();
    let n = wire.len() as u64;
    let n2 = n + wire2.len() as u64;

    let mut s = Scanner::new(fvk);
    s.start(-1, "").unwrap();
    s.track(ours);
    s.scan_chunk(&chunk(&[block(0, 1, 0, &[], 0), block(1, 2, 1, &wire, n)])).unwrap();
    assert_eq!(s.tracked_mined(&ours), Some(1));
    let root1 = s.root();
    s.scan_chunk(&chunk(&[block(2, 3, 2, &wire2, n2), block(3, 4, 3, &[], n2)])).unwrap();
    let leaf = orchard::note::ExtractedNoteCommitment::from_bytes(&ours).unwrap();
    for (h, want) in [(1u32, root1), (3, s.root())] {
        let (path, root) = s.tracked_path(&ours, h).unwrap();
        assert_eq!(root, want);
        assert_eq!(path.root(leaf).to_bytes(), root, "the path at {h} opens the leaf to that root");
    }
    assert!(s.tracked_path(&ours, 0).is_none());
    // A rescan from the start finds it again.
    s.start(-1, "").unwrap();
    assert_eq!(s.tracked_mined(&ours), None);
    s.scan_chunk(&chunk(&[block(0, 1, 0, &[], 0), block(1, 2, 1, &wire, n)])).unwrap();
    assert_eq!(s.tracked_mined(&ours), Some(1));
}

/// X2: the viewing keys handed to the visitor. The full key round-trips, scans to the same
/// notes, change and spends as the wallet's own key, and holds nothing that spends; the incoming
/// key and mainnet keys are what they say.
#[test]
fn the_full_viewing_key_sees_what_the_wallet_sees() {
    use p00r_zweb::scan::{parse_ufvk, unified_fvk, unified_ivk};
    use zcash_address::unified::{Encoding, Fvk, Revision, Ufvk, Uitem};
    use zcash_protocol::consensus::NetworkType;

    let mut rng = StdRng::seed_from_u64(11);
    let sk = p00r_zweb::spending_key(&[5u8; 64], 0).unwrap();
    let fvk = FullViewingKey::from(&sk);
    let other = FullViewingKey::from(&SpendingKey::from_bytes([7; 32]).unwrap());

    let k = unified_fvk(&fvk);
    assert!(k.starts_with("uviewtest1"), "{k}");
    let parsed = parse_ufvk(&format!("  {k}\n")).unwrap();
    assert_eq!(parsed.to_bytes(), fvk.to_bytes());
    assert_eq!(unified_address(&parsed), unified_address(&fvk), "the explorer names the wallet's own address");
    let i = unified_ivk(&fvk);
    assert!(i.starts_with("uivktest1"), "{i}");
    assert!(parse_ufvk(&i).is_err(), "an incoming key is not a full key");
    assert!(parse_ufvk(&unified_address(&fvk)).is_err(), "an address is not a key");
    let main = Ufvk::try_from_items(Revision::R0, vec![Uitem::Data(Fvk::Orchard(fvk.to_bytes()))]).unwrap().encode(&NetworkType::Main);
    assert!(parse_ufvk(&main).unwrap_err().0.contains("mainnet"));
    // Both QR sizes the page draws stay inside a version-10 (M) symbol's 213 bytes.
    assert!(k.len() <= 213 && i.len() <= 213, "{} {}", k.len(), i.len());

    // Block 1: a receipt and change to the account, a payment to someone else.
    let v = BundleVersion::ironwood_v3();
    let mut b = Builder::new(BundleType::DEFAULT, v, v.default_flags(), Anchor::empty_tree()).unwrap();
    b.add_output(None, fvk.address_at(0u32, Scope::External), NoteValue::from_raw(300_000), [0xF6; 512]).unwrap();
    b.add_output(None, other.address_at(0u32, Scope::External), NoteValue::from_raw(1_000), [0xF6; 512]).unwrap();
    b.add_output(None, fvk.address_at(0u32, Scope::Internal), NoteValue::from_raw(20_000), [0xF6; 512]).unwrap();
    let (bundle, _) = b.build::<i64>(&mut rng).unwrap().unwrap();
    let wire1: Vec<Vec<u8>> = bundle.actions().iter().map(|a| action(a.nullifier().to_bytes(), a.cmx().to_bytes(), a.encrypted_note().epk_bytes, &a.encrypted_note().enc_ciphertext.0[..52])).collect();
    let n1 = wire1.len() as u64;
    let c1 = chunk(&[block(0, 1, 0, &[], 0), block(1, 2, 1, &wire1, n1)]);

    let mut wallet = Scanner::new(fvk.clone());
    let mut view = Scanner::new(parsed);
    for s in [&mut wallet, &mut view] {
        s.start(-1, "").unwrap();
        s.scan_chunk(&c1).unwrap();
    }
    assert_eq!(view.balance(1), wallet.balance(1));
    assert_eq!(view.balance(1).total, 320_000);

    // Block 2: the 300,000 note is spent; the view sees the spend too.
    let nf = wallet.notes.iter().find(|n| n.value == 300_000).unwrap().nf;
    let more = outputs(&[(5, other.address_at(1u32, Scope::External))], &mut rng);
    let mut w2: Vec<Vec<u8>> = more.iter().map(|a| action(a.nullifier().to_bytes(), a.cmx().to_bytes(), [1; 32], &[0; 52])).collect();
    w2[0][2..34].copy_from_slice(&nf);
    let c2 = chunk(&[block(2, 3, 2, &w2, n1 + w2.len() as u64)]);
    assert_eq!(view.scan_chunk(&c2).unwrap().spent, 1);
    wallet.scan_chunk(&c2).unwrap();
    assert_eq!(view.balance(1), wallet.balance(1));
    assert_eq!(view.balance(1).total, 20_000);
}

/// A `CompactTx` as the bridge's `/zc/v1/mempool` sends it (no index: unmined).
fn mempool_tx(txid: u8, actions: &[Vec<u8>]) -> Vec<u8> {
    let mut tx = vec![];
    bytes(&mut tx, 2, &[txid; 32]);
    for a in actions {
        bytes(&mut tx, 9, a);
    }
    tx
}

/// Model §1.3 (founder decision 2026-12-09, 3c): the tab finds its own incoming note in the
/// mempool by trial decryption, read only. The notes, balance, tree and witnesses do not change;
/// a payment to someone else is not seen; change is told apart; a note already mined and scanned
/// is not seen twice; a malformed answer is refused and a non-canonical action skipped.
#[test]
fn sees_its_notes_in_the_mempool_without_changing_the_wallet() {
    let mut rng = StdRng::seed_from_u64(13);
    let sk = p00r_zweb::spending_key(&[6u8; 64], 0).unwrap();
    let fvk = FullViewingKey::from(&sk);
    let other = FullViewingKey::from(&SpendingKey::from_bytes([7; 32]).unwrap());
    let wire = |outs: &[(u64, orchard::Address)], rng: &mut StdRng| -> Vec<Vec<u8>> {
        let v = BundleVersion::ironwood_v3();
        let mut b = Builder::new(BundleType::DEFAULT, v, v.default_flags(), Anchor::empty_tree()).unwrap();
        for (value, to) in outs {
            b.add_output(None, *to, NoteValue::from_raw(*value), [0xF6; 512]).unwrap();
        }
        let (bundle, _) = b.build::<i64>(&mut *rng).unwrap().unwrap();
        bundle.actions().iter().map(|a| action(a.nullifier().to_bytes(), a.cmx().to_bytes(), a.encrypted_note().epk_bytes, &a.encrypted_note().enc_ciphertext.0[..52])).collect()
    };

    // The wallet holds one mined note (block 1).
    let mined = wire(&[(70_000, fvk.address_at(0u32, Scope::External))], &mut rng);
    let mut s = Scanner::new(fvk.clone());
    s.start(-1, "").unwrap();
    s.scan_chunk(&chunk(&[block(0, 1, 0, &[], 0), block(1, 2, 1, &mined, mined.len() as u64)])).unwrap();
    let (bal, size, root, notes) = (s.balance(1), s.tree_size(), s.root(), s.notes.len());

    // The mempool: the LP's payment to one of our exit receivers (diversifier 42), someone
    // else's payment, our own change, and the mined transaction again (a stale mempool).
    let lp = wire(&[(250_000, fvk.address_at(42u32, Scope::External)), (9_000, other.address_at(0u32, Scope::External))], &mut rng);
    let change = wire(&[(1_000, other.address_at(1u32, Scope::External)), (33_000, fvk.address_at(0u32, Scope::Internal))], &mut rng);
    let theirs = wire(&[(5_000, other.address_at(2u32, Scope::External))], &mut rng);
    let pool = chunk(&[mempool_tx(0xA1, &lp), mempool_tx(0xB2, &theirs), mempool_tx(0xC3, &change), mempool_tx(0xD4, &mined)]);
    let look = s.mempool_seen(&pool).unwrap();
    assert_eq!((look.txs, look.ironwood_actions), (4, (lp.len() + theirs.len() + change.len() + mined.len()) as u32));
    let mut seen: Vec<_> = look.seen.iter().map(|x| (x.txid[0], x.value, x.internal)).collect();
    seen.sort();
    assert_eq!(seen, vec![(0xA1, 250_000, false), (0xC3, 33_000, true)]);

    // Read only: nothing in the wallet moved.
    assert_eq!((s.balance(1), s.tree_size(), s.root(), s.notes.len()), (bal, size, root, notes));
    assert_eq!(s.balance(1).total, 70_000);

    // Once mined and scanned (block 2), the LP's note is a note, and the mempool look (stale:
    // the light server still lists it) does not see it again.
    s.scan_chunk(&chunk(&[block(2, 3, 2, &lp, (mined.len() + lp.len()) as u64)])).unwrap();
    assert_eq!(s.balance(1).total, 320_000);
    assert!(s.mempool_seen(&chunk(&[mempool_tx(0xA1, &lp)])).unwrap().seen.is_empty());

    // An empty mempool; a cut answer; an action with a non-canonical cmx is skipped, not fatal.
    assert_eq!(s.mempool_seen(&[]).unwrap().txs, 0);
    assert!(s.mempool_seen(&pool[..pool.len() - 1]).unwrap_err().0.contains("truncated"));
    let mut bad = lp.clone();
    bad[0][36..68].copy_from_slice(&[0xff; 32]);
    let look = s.mempool_seen(&chunk(&[mempool_tx(0xE5, &bad), mempool_tx(0xA2, &change)])).unwrap();
    assert_eq!(look.seen.len(), 1);
}
