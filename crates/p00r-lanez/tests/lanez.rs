//! Lane Z statement: positive vectors (a burn of the anvil golden mint, a fill, a batch of 10),
//! negative vectors (amount, recipient, anchor, memo, tag replay, binding), encodings, and golden
//! cross-checks against the Lane P circuit's helpers and burn address.
#![cfg(feature = "vectors")]

use ff::PrimeField;
use orchard::note_encryption::IronwoodNoteEncryption;
use p00r_lanez::{
    check_receiver, decode_input, encode_input, memo, public_values, recv_leaf, recv_node, run, to_be_bytes, verify_batch, verify_item,
    vectors::{self, burn_address, burn_payment, fill_payment, GOLDEN_BURN_DOMAIN, GOLDEN_MINT_AMOUNT, GOLDEN_MINT_BINDING},
    Error, Item, Witness, ITEM_SIZE, MAX_BATCH, PUBLIC_DOMAIN, WITNESS_SIZE,
};
use p00r_memo::MemoError;
use pasta_curves::pallas;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn golden_burn() -> (Item, Witness) {
    let burn = burn_address(&GOLDEN_BURN_DOMAIN);
    let p = burn_payment(7, &burn, GOLDEN_MINT_AMOUNT, GOLDEN_MINT_BINDING);
    vectors::assemble(7, &[p], 3).remove(0)
}

fn fill() -> (Item, Witness) {
    let p = fill_payment(11, 2_500_000, 37, [0x42; 32]);
    vectors::assemble(11, &[p], 3).remove(0)
}

// ------------------------------------------------------------------------------- golden values

#[test]
fn burn_address_matches_the_lane_p_crate_and_its_golden_vector() {
    let ours = burn_address(&GOLDEN_BURN_DOMAIN);
    let theirs = p00r_payment_circuit::burn::derive(&GOLDEN_BURN_DOMAIN);
    assert_eq!(ours.address.to_raw_address_bytes(), theirs.address.to_raw_address_bytes());
    assert_eq!(ours.fvk.to_bytes(), theirs.fvk.to_bytes());
    assert_eq!(ours.recv_root, theirs.recv_root_bytes32());
    // p00r-payment-circuit burn::golden_vector
    assert_eq!(hex(&ours.recv_root), "2f95abe2ec26b96289467e163d7d2837dced4ed5a942ca24ab9b8b1e774acef0");
    assert_eq!(
        hex(&ours.address.to_raw_address_bytes()),
        "6bf3f89a1aa1686e36665827135bfd916d11e30507e65fd55c7e69023591ba7fac52c6f3f2b5f826599981"
    );
}

#[test]
fn receiver_tree_and_tag_match_the_lane_p_circuit() {
    let (item, w) = fill();
    let addr = orchard::Address::from_raw_address_bytes(&w.recipient).unwrap();
    let salt = pallas::Base::from_repr(w.recv_salt).unwrap();
    assert_eq!(recv_leaf(&addr, salt), p00r_payment_circuit::recv_leaf_of(&addr, salt));
    let (a, b) = (pallas::Base::from(3u64), pallas::Base::from(5u64));
    assert_eq!(recv_node(a, b), p00r_payment_circuit::recv_node(a, b));
    // The tag the guest proves is the one the Lane P circuit and the memo crate compute.
    let rho = orchard::note::Rho::from_bytes(&w.nf).unwrap();
    let rseed = orchard::note::RandomSeed::from_bytes(p00r_lanez::derive_rseed(&item.binding, &w.rseed_salt), &rho).unwrap();
    let note =
        orchard::Note::from_parts(addr, orchard::value::NoteValue::from_raw(item.amount), rho, rseed, orchard::NoteVersion::V3).unwrap();
    assert_eq!(to_be_bytes(p00r_payment_circuit::payment_tag_of(&note)), item.payment_tag);
    assert_eq!(memo::payment_tag(&note), item.payment_tag);
}

#[test]
fn public_values_are_the_solidity_abi_encoding() {
    // `cast abi-encode "f(bytes32,(bytes32,bytes32,uint16,uint256,bytes32,bytes32)[])" <domain>
    //   "[(0x11..,0x22..,7,50000000,0x33..,0x0444..),(0x55..,0x0666..,0,1,0x77..,0x0888..)]"`
    let item = |r: u8, rr: u8, leaf: u16, amount: u64, b: u8, t: u8| {
        let mut rr32 = [rr; 32];
        rr32[0] &= 0x0f;
        let mut t32 = [t; 32];
        t32[0] &= 0x0f;
        Item { ironwood_root: [r; 32], recv_root: if rr == 0x22 { [rr; 32] } else { rr32 }, leaf_index: leaf, amount, binding: [b; 32], payment_tag: t32 }
    };
    let items = [item(0x11, 0x22, 7, 50_000_000, 0x33, 0x44), item(0x55, 0x66, 0, 1, 0x77, 0x88)];
    let expect = concat!(
        "3556c6fabd896250a1cbc85e59b933df6a300573a601b1dbeb5cd82ece97b613",
        "0000000000000000000000000000000000000000000000000000000000000040",
        "0000000000000000000000000000000000000000000000000000000000000002",
        "1111111111111111111111111111111111111111111111111111111111111111",
        "2222222222222222222222222222222222222222222222222222222222222222",
        "0000000000000000000000000000000000000000000000000000000000000007",
        "0000000000000000000000000000000000000000000000000000000002faf080",
        "3333333333333333333333333333333333333333333333333333333333333333",
        "0444444444444444444444444444444444444444444444444444444444444444",
        "5555555555555555555555555555555555555555555555555555555555555555",
        "0666666666666666666666666666666666666666666666666666666666666666",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000001",
        "7777777777777777777777777777777777777777777777777777777777777777",
        "0888888888888888888888888888888888888888888888888888888888888888",
    );
    assert_eq!(hex(&public_values(&items)), expect);
    // `cast keccak "p00rtal-lanez-v1"`
    assert_eq!(hex(&PUBLIC_DOMAIN), "3556c6fabd896250a1cbc85e59b933df6a300573a601b1dbeb5cd82ece97b613");
}

// --------------------------------------------------------------------------- positive vectors

#[test]
fn golden_burn_proves_and_commits_its_mint_statement() {
    let (item, w) = golden_burn();
    let burn = burn_address(&GOLDEN_BURN_DOMAIN);
    assert_eq!(item.recv_root, burn.recv_root, "recipient = the burn address (leaf 0 of burnRecvRoot)");
    assert_eq!((item.leaf_index, item.amount, item.binding), (0, GOLDEN_MINT_AMOUNT, GOLDEN_MINT_BINDING));
    verify_item(&item, &w).unwrap();
    let pv = run(&encode_input(&[item], &[w.clone()])).unwrap();
    assert_eq!(pv, public_values(&[item]));
    assert_eq!(pv.len(), 96 + 192);
    // Every witness field of a burn is public: the burn FVK decrypts the output, and the memo
    // gives the binding, so anyone (a GPU worker) can rebuild the witness.
    let ivk = orchard::keys::PreparedIncomingViewingKey::new(&burn.fvk.to_ivk(orchard::keys::Scope::External));
    let compact = orchard::note_encryption::CompactAction::from_parts(
        orchard::note::Nullifier::from_bytes(&w.nf).unwrap(),
        orchard::note::ExtractedNoteCommitment::from_bytes(&w.cmx).unwrap(),
        zcash_note_encryption::EphemeralKeyBytes(w.epk),
        w.enc_ciphertext[..52].try_into().unwrap(),
    );
    let domain = orchard::note_encryption::IronwoodDomain::for_compact_action(&compact);
    let full = FullOutput {
        epk: w.epk,
        cmx: orchard::note::ExtractedNoteCommitment::from_bytes(&w.cmx).unwrap(),
        enc: orchard::note_encryption::NoteBytesData(w.enc_ciphertext),
    };
    let (note, _, m) = zcash_note_encryption::try_note_decryption(&domain, &ivk, &full).expect("the public burn FVK decrypts");
    assert_eq!(memo::parse_fill_memo(&m).unwrap(), GOLDEN_MINT_BINDING);
    assert_eq!(*note.rseed().as_bytes(), p00r_lanez::derive_rseed(&GOLDEN_MINT_BINDING, &p00r_lanez::BURN_SALT));
}

#[test]
fn fill_payment_proves() {
    let (item, w) = fill();
    verify_item(&item, &w).unwrap();
    assert_eq!(item.leaf_index, 37);
}

#[test]
fn batch_of_ten_in_one_tree() {
    let b = vectors::batch(3, 10, 2);
    let (items, ws): (Vec<_>, Vec<_>) = b.into_iter().unzip();
    assert!(items.windows(2).all(|p| p[0].ironwood_root == p[1].ironwood_root), "one anchor");
    let pv = run(&encode_input(&items, &ws)).unwrap();
    assert_eq!(pv.len(), 96 + 192 * 10);
    assert_eq!(&pv[64..96], &{
        let mut w = [0u8; 32];
        w[31] = 10;
        w
    });
}

// --------------------------------------------------------------------------- negative vectors

#[test]
fn wrong_amount_fails() {
    let (mut item, w) = golden_burn();
    item.amount += 1;
    assert_eq!(verify_item(&item, &w), Err(Error::NoteMismatch));
    item.amount -= 2;
    assert_eq!(verify_item(&item, &w), Err(Error::NoteMismatch));
}

#[test]
fn wrong_recipient_fails() {
    // A claim naming another receiver tree (not the burn address): the receiver check fails.
    let (mut item, w) = golden_burn();
    item.recv_root = burn_address(&[0x5a; 32]).recv_root;
    assert_eq!(verify_item(&item, &w), Err(Error::WrongReceiver));
    // The burn note's own receiver at another leaf index.
    let (mut item, w) = golden_burn();
    item.leaf_index = 1;
    assert_eq!(verify_item(&item, &w), Err(Error::WrongReceiver));
    // A witness naming another receiver: that note doesn't commit to cmx.
    let (item, mut w) = golden_burn();
    w.recipient = burn_address(&[0x5a; 32]).address.to_raw_address_bytes();
    assert_eq!(verify_item(&item, &w), Err(Error::NoteMismatch));
    // A fill note proven against a mint's statement (the burn receiver tree).
    let (mut fitem, fw) = fill();
    fitem.recv_root = burn_address(&GOLDEN_BURN_DOMAIN).recv_root;
    fitem.leaf_index = 0;
    assert_eq!(verify_item(&fitem, &fw), Err(Error::WrongReceiver));
    let (mut item, w) = golden_burn();
    item.leaf_index = 256;
    assert_eq!(verify_item(&item, &w), Err(Error::LeafIndexOutOfRange));
}

/// PQ15: rule 3 on its own, as the trusted dispute verifier runs it on a Lane P response: the
/// fill's own receiver, salt and path open `recvRoot` at its leaf; another address, salt, path,
/// leaf or root does not.
#[test]
fn check_receiver_alone() {
    let (item, w) = fill();
    let addr = orchard::Address::from_raw_address_bytes(&w.recipient).unwrap();
    assert_eq!(check_receiver(&item.recv_root, item.leaf_index, &addr, &w.recv_salt, &w.recv_path), Ok(()));
    let other = burn_address(&[0x5a; 32]).address;
    assert_eq!(check_receiver(&item.recv_root, item.leaf_index, &other, &w.recv_salt, &w.recv_path), Err(Error::WrongReceiver), "another address");
    let mut salt = w.recv_salt;
    salt[0] ^= 1;
    assert_eq!(check_receiver(&item.recv_root, item.leaf_index, &addr, &salt, &w.recv_path), Err(Error::WrongReceiver), "another salt");
    let mut path = w.recv_path;
    path[3][0] ^= 1;
    assert_eq!(check_receiver(&item.recv_root, item.leaf_index, &addr, &w.recv_salt, &path), Err(Error::WrongReceiver), "another path");
    assert_eq!(check_receiver(&item.recv_root, item.leaf_index ^ 1, &addr, &w.recv_salt, &w.recv_path), Err(Error::WrongReceiver), "another leaf");
    assert_eq!(check_receiver(&item.recv_root, 256, &addr, &w.recv_salt, &w.recv_path), Err(Error::LeafIndexOutOfRange));
    assert_eq!(check_receiver(&item.recv_root, item.leaf_index, &addr, &[0xff; 32], &w.recv_path), Err(Error::BadEncoding), "a non-canonical salt");
}

#[test]
fn wrong_anchor_fails() {
    let (mut item, w) = golden_burn();
    // Another checkpoint's root (a different tree).
    item.ironwood_root = fill().0.ironwood_root;
    assert_eq!(verify_item(&item, &w), Err(Error::NotInTree));
    // A tampered path or position.
    let (item, mut w) = golden_burn();
    w.auth_path[5] = w.auth_path[6];
    assert_eq!(verify_item(&item, &w), Err(Error::NotInTree));
    let (item, mut w) = golden_burn();
    w.position ^= 1;
    assert_eq!(verify_item(&item, &w), Err(Error::NotInTree));
    let (item, mut w) = golden_burn();
    w.auth_path[0] = [0xff; 32]; // not a canonical node
    assert_eq!(verify_item(&item, &w), Err(Error::BadEncoding));
}

#[test]
fn tampered_memo_fails() {
    let (item, mut w) = golden_burn();
    w.enc_ciphertext[100] ^= 1; // inside the memo: the AEAD tag fails
    assert_eq!(verify_item(&item, &w), Err(Error::Memo(MemoError::NotOpened)));
    let (item, mut w) = golden_burn();
    w.epk[0] ^= 1;
    assert!(matches!(verify_item(&item, &w), Err(Error::Memo(_))));
    // A well-formed re-encryption of the same note with another memo (anyone who knows rseed can
    // make one: the memo alone is not a binding without the ciphertext's inclusion).
    let (item, mut w) = golden_burn();
    let note = note_of(&item, &w);
    let other = memo::fill_memo(&[0x99; 32]);
    let enc = IronwoodNoteEncryption::new(None, note, other);
    w.enc_ciphertext = enc.encrypt_note_plaintext().0;
    assert_eq!(verify_item(&item, &w), Err(Error::Memo(MemoError::WrongBinding)));
}

#[test]
fn a_forged_memo_cannot_move_a_burn_to_another_binding() {
    // The attack the rseed rule stops (N2-1): a front-runner re-encrypts the victim's burn note
    // with a memo naming itself and claims it. The memo check passes; the note doesn't commit to
    // the front-runner's binding, so the statement is false.
    let (mut item, mut w) = golden_burn();
    let note = note_of(&item, &w);
    let mut thief = GOLDEN_MINT_BINDING;
    thief[31] ^= 1;
    w.enc_ciphertext = IronwoodNoteEncryption::new(None, note, memo::fill_memo(&thief)).encrypt_note_plaintext().0;
    item.binding = thief;
    assert_eq!(verify_item(&item, &w), Err(Error::NoteMismatch));
}

#[test]
fn wrong_binding_fails() {
    let (mut item, w) = golden_burn();
    item.binding[0] ^= 1;
    assert_eq!(verify_item(&item, &w), Err(Error::NoteMismatch));
    // The fill's note replayed for another fill (fresh-root replay): another binding.
    let (mut fitem, fw) = fill();
    fitem.binding = [0x43; 32];
    assert_eq!(verify_item(&fitem, &fw), Err(Error::NoteMismatch));
    // A fill's secret salt is part of the binding rule.
    let (fitem, mut fw) = fill();
    fw.rseed_salt[0] ^= 1;
    assert_eq!(verify_item(&fitem, &fw), Err(Error::NoteMismatch));
}

#[test]
fn a_stock_wallet_burn_with_a_random_rseed_is_not_lane_z() {
    // A burn with the right memo but a builder-chosen rseed (Lane P style) can't use Lane Z.
    let burn = burn_address(&GOLDEN_BURN_DOMAIN);
    let mut p = burn_payment(21, &burn, GOLDEN_MINT_AMOUNT, GOLDEN_MINT_BINDING);
    let ovk = orchard::keys::FullViewingKey::from(&orchard::keys::SpendingKey::from_bytes([9; 32]).unwrap()).to_ovk(orchard::keys::Scope::External);
    p.output = vectors::ironwood_output(21, &ovk, burn.address, GOLDEN_MINT_AMOUNT, &memo::fill_memo(&GOLDEN_MINT_BINDING), [0x5e; 32]);
    let (item, w) = vectors::assemble(21, &[p], 1).remove(0);
    assert_eq!(verify_item(&item, &w), Err(Error::NoteMismatch));
}

#[test]
fn replayed_tag_fails() {
    // The same note twice in one batch.
    let (item, w) = golden_burn();
    assert_eq!(verify_batch(&[item, item], &[w.clone(), w.clone()]), Err(Error::DuplicateTag));
    // A tag that isn't this note's (e.g. another note's, already used on chain).
    let (mut item2, w2) = golden_burn();
    item2.payment_tag = fill().0.payment_tag;
    assert_eq!(verify_item(&item2, &w2), Err(Error::WrongTag));
    // A non-canonical encoding of the right tag (+p) is not accepted.
    let (mut item3, w3) = golden_burn();
    let canonical = item3.payment_tag;
    item3.payment_tag = big_add(&canonical, &modulus_be()).expect("tag + p < 2^256");
    assert_ne!(canonical, item3.payment_tag);
    assert_eq!(verify_item(&item3, &w3), Err(Error::WrongTag));
}

#[test]
fn input_decoding_is_strict() {
    let (item, w) = golden_burn();
    let good = encode_input(&[item], &[w.clone()]);
    assert_eq!(good.len(), 8 + ITEM_SIZE + WITNESS_SIZE);
    assert!(decode_input(&good).is_ok());
    let mut bad = good.clone();
    bad[0] ^= 1;
    assert_eq!(run(&bad), Err(Error::BadInput));
    let mut long = good.clone();
    long.push(0);
    assert_eq!(run(&long), Err(Error::BadInput));
    assert_eq!(run(&good[..good.len() - 1]), Err(Error::BadInput));
    let mut zero = good.clone();
    zero[4..8].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(run(&zero), Err(Error::BadBatchSize));
    let mut big = good;
    big[4..8].copy_from_slice(&(MAX_BATCH as u32 + 1).to_le_bytes());
    assert_eq!(run(&big), Err(Error::BadBatchSize));
    assert_eq!(verify_batch(&[], &[]), Err(Error::BadBatchSize));
}

// ------------------------------------------------------------------------------------ helpers

/// A full Ironwood output for `try_note_decryption` (the public-FVK view of a burn).
struct FullOutput {
    epk: [u8; 32],
    cmx: orchard::note::ExtractedNoteCommitment,
    enc: orchard::note_encryption::NoteBytesData<580>,
}

impl zcash_note_encryption::ShieldedOutput<orchard::note_encryption::IronwoodDomain> for FullOutput {
    fn ephemeral_key(&self) -> zcash_note_encryption::EphemeralKeyBytes {
        zcash_note_encryption::EphemeralKeyBytes(self.epk)
    }
    fn cmstar(&self) -> &orchard::note::ExtractedNoteCommitment {
        &self.cmx
    }
    fn enc_ciphertext(&self) -> Option<&orchard::note_encryption::NoteBytesData<580>> {
        Some(&self.enc)
    }
    fn enc_ciphertext_compact(&self) -> orchard::note_encryption::NoteBytesData<52> {
        orchard::note_encryption::NoteBytesData(self.enc.0[..52].try_into().unwrap())
    }
}

fn note_of(item: &Item, w: &Witness) -> orchard::Note {
    let addr = orchard::Address::from_raw_address_bytes(&w.recipient).unwrap();
    let rho = orchard::note::Rho::from_bytes(&w.nf).unwrap();
    let rseed = orchard::note::RandomSeed::from_bytes(p00r_lanez::derive_rseed(&item.binding, &w.rseed_salt), &rho).unwrap();
    orchard::Note::from_parts(addr, orchard::value::NoteValue::from_raw(item.amount), rho, rseed, orchard::NoteVersion::V3).unwrap()
}

fn modulus_be() -> [u8; 32] {
    vectors::hex32("40000000000000000000000000000000224698fc094cf91b992d30ed00000001")
}

/// Big-endian 256-bit add; `None` on overflow.
fn big_add(a: &[u8; 32], b: &[u8; 32]) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let s = a[i] as u16 + b[i] as u16 + carry;
        out[i] = s as u8;
        carry = s >> 8;
    }
    (carry == 0).then_some(out)
}
