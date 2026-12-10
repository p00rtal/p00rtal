//! Zcash pieces: network parameters (public testnet, or a regtest for the e2e), addresses,
//! trial decryption of compact and full actions with an incoming viewing key, and the
//! memo-carrying transaction both sides send (a transparent coin in, one Ironwood output with a
//! 512-byte memo out, transparent change). The builder is the faucet's code path
//! (`p00r_faucet::server::payout::zec::build_payment`) with a memo.
//!
//! Pools. Since NU6.3 (testnet height 4,134,000; librustzcash dc6e6a1 `zcash_protocol`
//! `consensus.rs`) the Orchard pool takes self-transfers only, so a wallet paying our UA's
//! Orchard receiver puts the output in the transaction's **Ironwood** bundle. The scanner
//! trial-decrypts both bundles anyway (`IronwoodDomain` accepts only V3 notes, `OrchardDomain`
//! only V2), so it does not depend on which one a wallet picks.

use anyhow::{Context, Result, anyhow, bail, ensure};
use orchard::keys::{FullViewingKey, IncomingViewingKey, PreparedIncomingViewingKey, Scope, SpendingKey};
use orchard::note::{ExtractedNoteCommitment, Nullifier};
use orchard::note_encryption::{CompactAction, IronwoodDomain, OrchardDomain};
use std::convert::Infallible;
use zcash_address::{ZcashAddress, unified::{self, Encoding}};
use zcash_note_encryption::{EphemeralKeyBytes, try_compact_note_decryption, try_note_decryption};
use zcash_primitives::transaction::{
    Transaction, TxId,
    builder::{BuildConfig, Builder, BundlePadding},
    fees::zip317::FeeRule,
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkType, NetworkUpgrade, Parameters, TestNetwork},
    local_consensus::LocalNetwork,
    memo::MemoBytes,
    value::Zatoshis,
};
use zcash_transparent::{address::TransparentAddress, builder::TransparentSigningSet, bundle::{OutPoint, TxOut}};

/// The chain the sign-up runs on. Mainnet is not representable.
#[derive(Clone, Copy, Debug)]
pub enum Net {
    /// Public Zcash testnet (TAZ).
    Test,
    /// A zebrad regtest (the e2e script), with every upgrade through NU7 at height 2.
    Regtest(LocalNetwork),
}

impl Net {
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "test" => Ok(Net::Test),
            "regtest" => Ok(Net::Regtest(p00r_faucet::server::payout::zec::params(&p00r_faucet::server::config::Heights {
                overwinter: 1,
                sapling: 1,
                blossom: 1,
                heartwood: 1,
                canopy: 1,
                nu5: 2,
                nu6: 2,
                nu6_1: 2,
                nu6_2: 2,
                nu6_3: 2,
                nu7: 2,
            }))),
            _ => bail!("network must be test or regtest (never mainnet)"),
        }
    }
    /// What lightwalletd's `GetLightdInfo.chainName` must say.
    pub fn lightd_chain(&self) -> &'static str {
        match self {
            Net::Test => "test",
            Net::Regtest(_) => "regtest",
        }
    }
}

impl Parameters for Net {
    fn network_type(&self) -> NetworkType {
        match self {
            Net::Test => NetworkType::Test,
            Net::Regtest(_) => NetworkType::Regtest,
        }
    }
    fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight> {
        match self {
            Net::Test => TestNetwork.activation_height(nu),
            Net::Regtest(l) => l.activation_height(nu),
        }
    }
}

/// The Orchard receiver of a UA on `net` (t-addrs, Sapling-only UAs and other networks refused).
pub fn parse_ua(s: &str, net: &Net) -> Result<orchard::Address> {
    p00r_faucet::server::payout::zec::parse_ua(s.trim(), net.network_type()).map_err(|e| anyhow!("{e}"))
}

/// An Orchard-only unified address (revision 0) for a raw receiver.
pub fn encode_ua(raw: &[u8; 43], net: &Net) -> String {
    let ua = unified::Address::try_from_items(unified::Revision::R0, vec![unified::Uitem::Data(unified::Receiver::Orchard(*raw))]).expect("one Orchard receiver is a valid UA");
    ua.encode(&net.network_type())
}

pub fn receiver_ok(raw: &[u8; 43]) -> bool {
    bool::from(orchard::Address::from_raw_address_bytes(raw).is_some())
}

/// The intake's viewing key (64 bytes `dk ‖ ivk`, hex in a 0600 file).
pub struct Ivk {
    pub prepared: PreparedIncomingViewingKey,
    pub ivk: IncomingViewingKey,
}

impl Ivk {
    pub fn from_bytes(b: &[u8; 64]) -> Result<Self> {
        let ivk = Option::from(IncomingViewingKey::from_bytes(b)).context("not an Orchard incoming viewing key")?;
        Ok(Self { prepared: PreparedIncomingViewingKey::new(&ivk), ivk })
    }
    pub fn from_file(path: &std::path::Path) -> Result<Self> {
        let raw = read_private(path)?;
        let b: [u8; 64] = p00r_faucet::hex::decode_fixed(raw.trim()).with_context(|| format!("{} must hold 128 hex characters", path.display()))?;
        Self::from_bytes(&b)
    }
    pub fn address(&self) -> orchard::Address {
        self.ivk.address_at(0u32)
    }
}

/// A fresh intake spending key: `(sk bytes, ivk bytes, default receiver)`.
pub fn new_intake_key() -> ([u8; 32], [u8; 64], [u8; 43]) {
    loop {
        let mut b = [0u8; 32];
        getrandom::getrandom(&mut b).expect("os rng");
        if let Some(sk) = Option::<SpendingKey>::from(SpendingKey::from_bytes(b)) {
            let fvk = FullViewingKey::from(&sk);
            let ivk = fvk.to_ivk(Scope::External);
            return (b, ivk.to_bytes(), fvk.address_at(0u32, Scope::External).to_raw_address_bytes());
        }
    }
}

/// Reads a secret file (refuses group/other-readable files; never quotes contents).
pub fn read_private(path: &std::path::Path) -> Result<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).with_context(|| format!("{}", path.display()))?.permissions().mode();
        ensure!(mode & 0o077 == 0, "{} is readable by group or others; chmod 600 it", path.display());
    }
    std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))
}

/// A note found for our key: its memo and where it was.
#[derive(Clone, Debug)]
pub struct Found {
    pub value: u64,
    pub memo: [u8; 512],
    pub pool: &'static str,
}

/// Trial-decrypts one compact action (52-byte ciphertext prefix). `ironwood` selects the domain.
pub fn compact_hit(ivk: &Ivk, a: &crate::lwd::CAction, ironwood: bool) -> bool {
    let (Some(nf), Some(cmx)) = (Option::from(Nullifier::from_bytes(&a.nf)), Option::from(ExtractedNoteCommitment::from_bytes(&a.cmx))) else { return false };
    let ca = CompactAction::from_parts(nf, cmx, EphemeralKeyBytes(a.epk), a.ct);
    if ironwood {
        try_compact_note_decryption(&IronwoodDomain::for_compact_action(&ca), &ivk.prepared, &ca).is_some()
    } else {
        try_compact_note_decryption(&OrchardDomain::for_compact_action(&ca), &ivk.prepared, &ca).is_some()
    }
}

/// Branch id for parsing a transaction mined at `height`.
pub fn branch(net: &Net, height: u64) -> BranchId {
    BranchId::for_height(net, BlockHeight::from_u32(height as u32))
}

/// Parses a raw transaction and checks it hashes to `txid` (internal order): a light server
/// cannot substitute another transaction.
pub fn parse_tx(net: &Net, raw: &[u8], height: u64, txid: Option<&[u8; 32]>) -> Result<Transaction> {
    let tx = Transaction::read(raw, branch(net, height)).context("unparseable transaction")?;
    if let Some(id) = txid {
        ensure!(tx.txid().as_ref() == id, "light server returned a transaction with another txid");
    }
    Ok(tx)
}

/// Decrypts every output of a full transaction to `ivk` (Ironwood and Orchard bundles).
pub fn decrypt_tx(ivk: &Ivk, tx: &Transaction) -> Vec<Found> {
    let mut out = vec![];
    if let Some(b) = tx.ironwood_bundle() {
        for a in b.actions() {
            if let Some((note, _, memo)) = try_note_decryption(&IronwoodDomain::for_action(a), &ivk.prepared, a) {
                out.push(Found { value: note.value().inner(), memo, pool: "ironwood" });
            }
        }
    }
    if let Some(b) = tx.orchard_bundle() {
        for a in b.actions() {
            if let Some((note, _, memo)) = try_note_decryption(&OrchardDomain::for_action(a), &ivk.prepared, a) {
                out.push(Found { value: note.value().inner(), memo, pool: "orchard" });
            }
        }
    }
    out
}

/// The Ironwood anchor from a lightwalletd tree state (legacy `CommitmentTree` hex).
pub fn anchor_from_tree(hex: &str) -> Result<orchard::Anchor> {
    if hex.is_empty() || hex == "000000" {
        return Ok(orchard::Anchor::empty_tree());
    }
    let b = p00r_faucet::hex::decode(hex).context("tree state is not hex")?;
    let t = zcash_primitives::merkle_tree::read_commitment_tree::<orchard::tree::MerkleHashOrchard, _, 32>(&b[..]).context("bad Ironwood tree state")?;
    Ok(orchard::Anchor::from(t.root()))
}

/// A transparent key (the worker's `ZCASH_KEY_FILE` format: 64 hex, 0600) or one derived from a
/// wallet seed at BIP 44 `m/44'/coin'/0'/0/0`.
pub struct TKey {
    sk: secp256k1::SecretKey,
    pk: secp256k1::PublicKey,
    pub addr: TransparentAddress,
}

impl TKey {
    pub fn from_secret(sk: secp256k1::SecretKey) -> Self {
        let pk = secp256k1::PublicKey::from_secret_key(&sk);
        Self { sk, pk, addr: TransparentAddress::from_pubkey(&pk) }
    }
    pub fn from_file(path: &std::path::Path) -> Result<Self> {
        let mut b = p00r_faucet::sig::read_secret_hex(path)?;
        let sk = secp256k1::SecretKey::from_secret_bytes(b);
        b.fill(0);
        Ok(Self::from_secret(sk.map_err(|_| anyhow!("{} does not hold a secp256k1 secret", path.display()))?))
    }
    pub fn from_seed(net: &Net, seed: &[u8]) -> Result<Self> {
        ensure!((32..=252).contains(&seed.len()), "a wallet seed is 32 to 252 bytes");
        let acct = zcash_transparent::keys::AccountPrivKey::from_seed(net, seed, zip32::AccountId::ZERO).map_err(|e| anyhow!("seed derivation: {e:?}"))?;
        let sk = acct.derive_external_secret_key(zcash_transparent::keys::NonHardenedChildIndex::ZERO).map_err(|e| anyhow!("seed derivation: {e:?}"))?;
        Ok(Self::from_secret(sk))
    }
    pub fn generate_file(path: &std::path::Path) -> Result<Self> {
        p00r_faucet::sig::LocalKey::generate_file(path)?;
        Self::from_file(path)
    }
    pub fn taddr(&self, net: &Net) -> String {
        use zcash_address::ToAddress;
        match self.addr {
            TransparentAddress::PublicKeyHash(h) => ZcashAddress::from_transparent_p2pkh(net.network_type(), h),
            TransparentAddress::ScriptHash(h) => ZcashAddress::from_transparent_p2sh(net.network_type(), h),
        }
        .encode()
    }
}

/// BIP 39: seed = PBKDF2-HMAC-SHA512(mnemonic, "mnemonic" ‖ passphrase, 2048). The words are
/// not checked against the wordlist (a typo derives an empty wallet, which then has no coins).
pub fn bip39_seed(mnemonic: &str, passphrase: &str) -> [u8; 64] {
    use hmac::{Hmac, Mac};
    let words = mnemonic.split_whitespace().collect::<Vec<_>>().join(" ");
    let mac = Hmac::<sha2::Sha512>::new_from_slice(words.as_bytes()).expect("any key length");
    let mut salt = b"mnemonic".to_vec();
    salt.extend_from_slice(passphrase.as_bytes());
    let mut m = mac.clone();
    m.update(&salt);
    m.update(&1u32.to_be_bytes());
    let mut u: [u8; 64] = m.finalize().into_bytes().into();
    let mut out = u;
    for _ in 1..2048 {
        let mut m = mac.clone();
        m.update(&u);
        u = m.finalize().into_bytes().into();
        for (o, x) in out.iter_mut().zip(u.iter()) {
            *o ^= x;
        }
    }
    out
}

/// The Sapling prover the builder's signature asks for; never called (no Sapling bundle).
struct NoSapling;
impl sapling_crypto::prover::SpendProver for NoSapling {
    type Proof = ();
    fn prepare_circuit(
        _: sapling_crypto::ProofGenerationKey,
        _: sapling_crypto::Diversifier,
        _: sapling_crypto::Rseed,
        _: sapling_crypto::value::NoteValue,
        _: jubjub::Fr,
        _: sapling_crypto::value::ValueCommitTrapdoor,
        _: bls12_381::Scalar,
        _: sapling_crypto::MerklePath,
    ) -> Option<sapling_crypto::circuit::Spend> {
        None
    }
    fn create_proof<R: rand_core::Rng>(&self, _: sapling_crypto::circuit::Spend, _: &mut R) {
        unreachable!("no Sapling spends are built")
    }
    fn encode_proof(_: ()) -> sapling_crypto::bundle::GrothProofBytes {
        unreachable!("no Sapling spends are built")
    }
}
impl sapling_crypto::prover::OutputProver for NoSapling {
    type Proof = ();
    fn prepare_circuit(
        _: &sapling_crypto::keys::EphemeralSecretKey,
        _: sapling_crypto::PaymentAddress,
        _: jubjub::Fr,
        _: sapling_crypto::value::NoteValue,
        _: sapling_crypto::value::ValueCommitTrapdoor,
    ) -> sapling_crypto::circuit::Output {
        unreachable!("no Sapling outputs are built")
    }
    fn create_proof<R: rand_core::Rng>(&self, _: sapling_crypto::circuit::Output, _: &mut R) {
        unreachable!("no Sapling outputs are built")
    }
    fn encode_proof(_: ()) -> sapling_crypto::bundle::GrothProofBytes {
        unreachable!("no Sapling outputs are built")
    }
}

struct OsRng;
impl rand_core::TryRng for OsRng {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        getrandom::getrandom(dst).expect("os rng");
        Ok(())
    }
}
impl rand_core::TryCryptoRng for OsRng {}

#[derive(Clone, Debug)]
pub struct Coin {
    /// Internal byte order.
    pub txid: [u8; 32],
    pub n: u32,
    pub value: u64,
}

pub struct Signed {
    pub raw: Vec<u8>,
    pub txid: TxId,
    pub fee: u64,
}

/// Change below this is not created (dust); it is added to the shielded output instead.
const MIN_CHANGE: u64 = 10_000;

/// Builds and proves `coins → Ironwood(to, amount, memo) + change` for a block at `target`.
/// No I/O. Uses no outgoing viewing key, so the sender cannot read the output back either.
#[allow(clippy::too_many_arguments)]
pub fn build_memo_tx(net: &Net, key: &TKey, coins: &[Coin], to: orchard::Address, amount: u64, memo: &[u8; 512], anchor: orchard::Anchor, target: u32, expiry: u32) -> Result<Signed> {
    let br = BranchId::for_height(net, BlockHeight::from_u32(target));
    ensure!(zcash_primitives::transaction::TxVersion::suggested_for_branch(br).has_ironwood(), "branch {br:?} at height {target} has no Ironwood pool");
    let memo = MemoBytes::from_bytes(memo).map_err(|e| anyhow!("memo: {e:?}"))?;
    let assemble = |chosen: &[Coin], out: u64, change: Option<u64>| -> Result<Builder<Net, ()>> {
        let cfg = BuildConfig::Standard { sapling_anchor: None, orchard_anchor: None, ironwood_anchor: Some(anchor), orchard_padding: BundlePadding::DEFAULT, ironwood_padding: BundlePadding::DEFAULT };
        let mut b = Builder::new(*net, BlockHeight::from_u32(target), cfg).with_expiry_height(BlockHeight::from_u32(expiry));
        for c in chosen {
            let coin = TxOut::new(Zatoshis::from_u64(c.value)?, key.addr.script().into());
            b.add_transparent_p2pkh_input(key.pk, OutPoint::new(c.txid, c.n), coin)?;
        }
        b.add_ironwood_output::<Infallible>(None, to, Zatoshis::from_u64(out)?, memo.clone()).map_err(|e| anyhow!("ironwood output: {e}"))?;
        if let Some(v) = change {
            b.add_transparent_output(&key.addr, Zatoshis::from_u64(v)?)?;
        }
        Ok(b)
    };
    let fee_of = |chosen: &[Coin], with_change: bool| -> Result<u64> {
        let b = assemble(chosen, amount, with_change.then_some(MIN_CHANGE))?;
        Ok(b.get_fee(&FeeRule::standard()).map_err(|e| anyhow!("fee: {e:?}"))?.into_u64())
    };
    let mut sorted = coins.to_vec();
    sorted.sort_by_key(|c| std::cmp::Reverse(c.value));
    for k in 1..=sorted.len() {
        let chosen = &sorted[..k];
        let have: u64 = chosen.iter().map(|c| c.value).sum();
        let fee = fee_of(chosen, true)?;
        let (out, change) = match have.checked_sub(amount + fee) {
            Some(ch) if ch >= MIN_CHANGE => (amount, Some(ch)),
            _ => {
                let fee0 = fee_of(chosen, false)?;
                match have.checked_sub(amount + fee0) {
                    Some(extra) => (amount + extra, None),
                    None => continue,
                }
            }
        };
        let fee = have - out - change.unwrap_or(0);
        let b = assemble(chosen, out, change)?;
        let mut signers = TransparentSigningSet::new();
        signers.add_key(key.sk);
        let r = b.build(&signers, &[], &[], OsRng, &NoSapling, &NoSapling, &FeeRule::standard()).map_err(|e| anyhow!("build: {e}"))?;
        let tx = r.transaction();
        let mut raw = vec![];
        tx.write(&mut raw)?;
        return Ok(Signed { raw, txid: tx.txid(), fee });
    }
    bail!("not enough coins: {} zat spendable, {amount} zat + fee needed", sorted.iter().map(|c| c.value).sum::<u64>())
}

/// Sends `memo` with `amount` zat to `to` from `key`'s transparent coins, through the light
/// servers (coins and anchor from the first, broadcast to all). Returns the txid (display order).
/// Coins need `min_conf` confirmations (1 for faucet coins; 101 for regtest coinbase).
#[allow(clippy::too_many_arguments)]
pub fn send_memo(net: &Net, servers: &[crate::h2::Endpoint], key: &TKey, to: orchard::Address, amount: u64, memo: &[u8; 512], min_conf: u64) -> Result<String> {
    let ep = servers.first().context("no light server configured")?;
    let i = crate::lwd::info(ep)?;
    ensure!(i.chain == net.lightd_chain(), "light server serves chain {:?}, not {:?}", i.chain, net.lightd_chain());
    let (tip, _) = crate::lwd::latest(ep)?;
    let coins: Vec<Coin> = crate::lwd::utxos(ep, &key.taddr(net))?.into_iter().filter(|u| u.height > 0 && u.height + min_conf <= tip + 1).map(|u| Coin { txid: u.txid, n: u.index, value: u.value }).collect();
    ensure!(!coins.is_empty(), "no confirmed coins at {} yet (fund it from a testnet faucet)", key.taddr(net));
    let anchor = anchor_from_tree(&crate::lwd::ironwood_tree(ep, tip)?)?;
    let s = build_memo_tx(net, key, &coins, to, amount, memo, anchor, tip as u32 + 1, tip as u32 + 1 + 40)?;
    let mut ok = 0;
    let mut last = None;
    for e in servers {
        match crate::lwd::send(e, &s.raw) {
            Ok(()) => ok += 1,
            Err(err) => last = Some(err),
        }
    }
    if ok == 0 {
        return Err(last.unwrap_or_else(|| anyhow!("broadcast failed")));
    }
    Ok(s.txid.to_string())
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn regtest() -> Net {
        Net::parse("regtest").unwrap()
    }

    #[test]
    fn ua_roundtrip_and_networks() {
        let (_, ivk, raw) = new_intake_key();
        let k = Ivk::from_bytes(&ivk).unwrap();
        assert_eq!(k.address().to_raw_address_bytes(), raw);
        let t = encode_ua(&raw, &Net::Test);
        assert!(t.starts_with("utest1"));
        assert_eq!(parse_ua(&t, &Net::Test).unwrap().to_raw_address_bytes(), raw);
        assert!(parse_ua(&t, &regtest()).is_err());
        assert!(Net::parse("main").is_err());
        assert!(receiver_ok(&raw));
    }

    #[test]
    fn bip39_vector() {
        // BIP 39 test vector (Trezor): "abandon … about" with passphrase "TREZOR".
        let m = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        assert_eq!(p00r_faucet::hex::encode(&bip39_seed(m, "TREZOR")), "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04");
    }

    #[test]
    fn empty_tree_anchor() {
        assert_eq!(anchor_from_tree("000000").unwrap(), orchard::Anchor::empty_tree());
        // A legacy tree with one leaf: root differs from the empty root.
        let mut t = incrementalmerkletree::frontier::CommitmentTree::<orchard::tree::MerkleHashOrchard, 32>::empty();
        t.append(orchard::tree::MerkleHashOrchard::from_bytes(&[0; 32]).unwrap()).unwrap();
        let mut b = vec![];
        zcash_primitives::merkle_tree::write_commitment_tree(&t, &mut b).unwrap();
        assert_ne!(anchor_from_tree(&p00r_faucet::hex::encode(&b)).unwrap(), orchard::Anchor::empty_tree());
    }
}
