//! Shielded ZEC payouts: a small **transparent float** (topped up by hand from the miners'
//! wallet) pays an **Ironwood** output to the worker's unified address.
//!
//! This is the worker's `zwallet` code path (P2PKH coins from `getaddressutxos`, ZIP 244
//! signing, ZIP 317 fee, `nExpiryHeight`, `sendrawtransaction`) with one change: the payment is
//! an Ironwood output built and proven in-process by librustzcash's transaction builder
//! (Halo2, no parameter files). Since NU6.3 the Orchard pool is self-transfer only, so a
//! payment to someone else's Orchard receiver goes in the Ironwood bundle (see `p00r-memo`).
//!
//! Why not a wallet daemon (zingo-cli, zcash-devtool) behind the light server: the faucet never
//! needs to scan or spend shielded notes, so a full wallet would add sync state, a seed at rest
//! and a child process for nothing. Nothing is shelled out.
//!
//! The endpoint is zcashd-compatible JSON-RPC: zebrad's own RPC, or a light server that
//! proxies it (Zaino). Methods: `getblockchaininfo`, `getblockcount`, `getaddressutxos`,
//! `z_gettreestate`, `sendrawtransaction`. The UA is never logged.

use super::{AddrCheck, PayOutcome, Payout, Rpc, RpcError};
use crate::proto::Kind;
use crate::server::config::{Heights, ZecConfig};
use crate::server::ledger::Amount;
use anyhow::{Context, Result, anyhow, bail, ensure};
use serde_json::json;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::path::Path;
use std::sync::Arc;
use zcash_address::{ConversionError, TryFromAddress, ZcashAddress, unified::{self, Container}};
use zcash_primitives::transaction::{
    TxId,
    builder::{BuildConfig, Builder, BundlePadding},
    fees::zip317::FeeRule,
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkType},
    local_consensus::LocalNetwork,
    memo::MemoBytes,
    value::Zatoshis,
};
use zcash_transparent::{
    address::TransparentAddress,
    builder::TransparentSigningSet,
    bundle::{OutPoint, TxOut},
};

/// Change outputs below this are not created (they would be dust to zebrad's mempool).
const MIN_CHANGE: u64 = 10_000;

pub fn network_type(name: &str) -> NetworkType {
    if name == "regtest" { NetworkType::Regtest } else { NetworkType::Test }
}

pub fn params(h: &Heights) -> LocalNetwork {
    let b = |n: u32| Some(BlockHeight::from_u32(n));
    LocalNetwork {
        overwinter: b(h.overwinter),
        sapling: b(h.sapling),
        blossom: b(h.blossom),
        heartwood: b(h.heartwood),
        canopy: b(h.canopy),
        nu5: b(h.nu5),
        nu6: b(h.nu6),
        nu6_1: b(h.nu6_1),
        nu6_2: b(h.nu6_2),
        nu6_3: b(h.nu6_3),
        nu7: b(h.nu7),
    }
}

struct OrchardReceiver([u8; 43]);

impl TryFromAddress for OrchardReceiver {
    type Error = &'static str;
    fn try_from_unified(_net: NetworkType, ua: unified::Address) -> Result<Self, ConversionError<Self::Error>> {
        ua.items()
            .into_iter()
            .find_map(|r| if let unified::Receiver::Orchard(b) = r { Some(OrchardReceiver(b)) } else { None })
            .ok_or(ConversionError::User("the unified address has no Orchard receiver"))
    }
}

/// The Orchard receiver of a unified address on `net`. Anything else (t-addr, Sapling-only,
/// another network, a UA without an Orchard receiver) is refused.
pub fn parse_ua(s: &str, net: NetworkType) -> Result<orchard::Address, &'static str> {
    if s.len() > 1024 {
        return Err("address too long");
    }
    let a = ZcashAddress::try_from_encoded(s).map_err(|_| "not a Zcash address")?;
    let OrchardReceiver(raw) = a.convert_if_network::<OrchardReceiver>(net).map_err(|_| "not a unified address with an Orchard receiver on this network")?;
    Option::from(orchard::Address::from_raw_address_bytes(&raw)).ok_or("invalid Orchard receiver")
}

pub fn ua_check(net: NetworkType) -> AddrCheck {
    Arc::new(move |s: &str| parse_ua(s, net).is_ok())
}

/// The float's transparent key (hex file in the state dir, like the worker's `ZCASH_KEY_FILE`).
pub struct FloatKey {
    sk: secp256k1::SecretKey,
    pk: secp256k1::PublicKey,
    pub addr: TransparentAddress,
}

impl FloatKey {
    pub fn from_file(path: &Path) -> Result<Self> {
        let mut b = crate::sig::read_secret_hex(path)?;
        let sk = secp256k1::SecretKey::from_secret_bytes(b);
        b.fill(0);
        let sk = sk.map_err(|_| anyhow!("key file {} does not hold a secp256k1 secret", path.display()))?;
        Ok(Self::from_secret(sk))
    }
    pub fn generate_file(path: &Path) -> Result<Self> {
        // Same file format as the EVM key; any valid secp256k1 scalar.
        crate::sig::LocalKey::generate_file(path)?;
        Self::from_file(path)
    }
    fn from_secret(sk: secp256k1::SecretKey) -> Self {
        let pk = secp256k1::PublicKey::from_secret_key(&sk);
        Self { sk, pk, addr: TransparentAddress::from_pubkey(&pk) }
    }
    pub fn taddr(&self, net: NetworkType) -> String {
        use zcash_address::ToAddress;
        match self.addr {
            TransparentAddress::PublicKeyHash(h) => ZcashAddress::from_transparent_p2pkh(net, h),
            TransparentAddress::ScriptHash(h) => ZcashAddress::from_transparent_p2sh(net, h),
        }
        .encode()
    }
}

#[derive(Clone, Debug)]
pub struct Coin {
    pub txid: String,
    pub n: u32,
    pub value: u64,
}

pub struct ZecPayout {
    rpc: Rpc,
    key: FloatKey,
    params: LocalNetwork,
    net: NetworkType,
    taddr: String,
    amount: u64,
    fee_reserve: u64,
    min_conf: u32,
    expiry_delta: u32,
    change_split: u32,
    /// outpoint → expiry height of the transaction that spends it.
    in_flight: BTreeMap<(String, u32), u32>,
    /// `z_gettreestate` roots are in internal byte order (checked at startup).
    root_reversed: bool,
}

/// The Sapling prover the builder's signature asks for. No Sapling bundle is ever configured
/// (`sapling_anchor: None`), so it is never called. Shared with `p00r-pool`'s Ironwood payouts.
pub struct NoSapling;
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

/// OS randomness for the builder (rand_core 0.10 traits over getrandom). Shared with `p00r-pool`.
pub struct OsRng;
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

/// A signed transaction, not yet broadcast.
pub struct Signed {
    pub raw: Vec<u8>,
    pub txid: String,
    pub inputs: Vec<Coin>,
    pub fee: u64,
}

/// Builds and proves `coins → Ironwood(to, amount) + change` for a block at `target`. No I/O.
#[allow(clippy::too_many_arguments)]
pub fn build_payment(params: &LocalNetwork, key: &FloatKey, coins: &[Coin], to: orchard::Address, amount: u64, anchor: orchard::Anchor, target: u32, expiry: u32, change_split: u32) -> Result<Signed> {
    ensure!(expiry >= target, "expiry below the next block");
    let branch = BranchId::for_height(params, BlockHeight::from_u32(target));
    ensure!(zcash_primitives::transaction::TxVersion::suggested_for_branch(branch).has_ironwood(), "branch {branch:?} at height {target} has no Ironwood pool");

    let assemble = |chosen: &[Coin], change: &[u64]| -> Result<Builder<LocalNetwork, ()>> {
        let cfg = BuildConfig::Standard { sapling_anchor: None, orchard_anchor: None, ironwood_anchor: Some(anchor), orchard_padding: BundlePadding::DEFAULT, ironwood_padding: BundlePadding::DEFAULT };
        let mut b = Builder::new(*params, BlockHeight::from_u32(target), cfg).with_expiry_height(BlockHeight::from_u32(expiry));
        for c in chosen {
            let txid = TxId::from_hex(&c.txid).ok_or_else(|| anyhow!("bad txid from getaddressutxos"))?;
            let coin = TxOut::new(Zatoshis::from_u64(c.value)?, key.addr.script().into());
            b.add_transparent_p2pkh_input(key.pk, OutPoint::new(*txid.as_ref(), c.n), coin)?;
        }
        b.add_ironwood_output::<Infallible>(None, to, Zatoshis::from_u64(amount)?, MemoBytes::empty()).map_err(|e| anyhow!("ironwood output: {e}"))?;
        for v in change {
            b.add_transparent_output(&key.addr, Zatoshis::from_u64(*v)?)?;
        }
        Ok(b)
    };
    let fee_of = |chosen: &[Coin], n_change: usize| -> Result<u64> {
        let b = assemble(chosen, &vec![MIN_CHANGE; n_change])?;
        Ok(b.get_fee(&FeeRule::standard()).map_err(|e| anyhow!("fee: {e:?}"))?.into_u64())
    };

    // Largest coins first, until amount + fee (+ change worth keeping) is covered.
    let mut sorted = coins.to_vec();
    sorted.sort_by_key(|c| std::cmp::Reverse(c.value));
    for k in 1..=sorted.len() {
        let chosen = &sorted[..k];
        let have: u64 = chosen.iter().map(|c| c.value).sum();
        // Prefer splitting change (more coins for the next payouts), then one change, then none.
        for n in [change_split.max(1) as usize, 1, 0] {
            let fee = fee_of(chosen, n)?;
            let Some(change) = have.checked_sub(amount + fee) else { continue };
            let parts: Vec<u64> = match n {
                0 if change == 0 => vec![],
                0 => continue,
                n if change / n as u64 >= MIN_CHANGE.max(amount + fee) || (n == 1 && change >= MIN_CHANGE) => {
                    let each = change / n as u64;
                    let mut p = vec![each; n];
                    p[0] += change - each * n as u64;
                    p
                }
                _ => continue,
            };
            let b = assemble(chosen, &parts)?;
            let mut signers = TransparentSigningSet::new();
            signers.add_key(key.sk);
            let r = b.build(&signers, &[], &[], OsRng, &NoSapling, &NoSapling, &FeeRule::standard()).map_err(|e| anyhow!("build: {e}"))?;
            let tx = r.transaction();
            let mut raw = vec![];
            tx.write(&mut raw)?;
            return Ok(Signed { raw, txid: tx.txid().to_string(), inputs: chosen.to_vec(), fee });
        }
    }
    bail!("float too small: {} zat spendable", sorted.iter().map(|c| c.value).sum::<u64>())
}

impl ZecPayout {
    pub fn new(cfg: &ZecConfig, key: FloatKey) -> Result<Self> {
        let rpc = Rpc::new(&cfg.rpc);
        let chain = rpc.call("getblockchaininfo", json!([]))?["chain"].as_str().context("getblockchaininfo.chain")?.to_string();
        ensure!(chain != "main", "the Zcash endpoint serves mainnet; refusing");
        ensure!(chain == cfg.expect_chain, "the Zcash endpoint serves chain {chain:?}, not {:?}", cfg.expect_chain);
        let net = network_type(&cfg.network);
        let taddr = key.taddr(net);
        let mut z = Self { rpc, key, params: params(&cfg.heights), net, taddr, amount: cfg.amount_zat, fee_reserve: cfg.fee_reserve_zat, min_conf: cfg.min_conf, expiry_delta: cfg.expiry_delta, change_split: cfg.change_split, in_flight: BTreeMap::new(), root_reversed: false };
        z.root_reversed = z.detect_root_order()?;
        Ok(z)
    }

    pub fn taddr(&self) -> &str {
        &self.taddr
    }

    /// Pins the byte order of `z_gettreestate` roots: at a height where the Ironwood tree is
    /// still empty, the root must equal `Anchor::empty_tree()` one way or the other.
    fn detect_root_order(&self) -> Result<bool> {
        let empty = orchard::Anchor::empty_tree().to_bytes();
        for h in [1u32, 2, 3] {
            let v = self.rpc.call("z_gettreestate", json!([h.to_string()]))?;
            let c = &v["ironwood"]["commitments"];
            if c["finalState"].as_str() != Some("000000") {
                continue;
            }
            let root: [u8; 32] = c["finalRoot"].as_str().and_then(crate::hex::decode_fixed).context("z_gettreestate ironwood finalRoot")?;
            if root == empty {
                return Ok(false);
            }
            let mut r = root;
            r.reverse();
            ensure!(r == empty, "z_gettreestate's empty Ironwood root matches neither byte order");
            return Ok(true);
        }
        // No empty-tree height to compare against: assume internal order (zebrad 7 does this).
        Ok(false)
    }

    fn anchor(&self, h: u32) -> Result<orchard::Anchor> {
        let v = self.rpc.call("z_gettreestate", json!([h.to_string()]))?;
        let c = &v["ironwood"]["commitments"];
        if c["finalState"].as_str() == Some("000000") {
            return Ok(orchard::Anchor::empty_tree());
        }
        let mut root: [u8; 32] = c["finalRoot"].as_str().and_then(crate::hex::decode_fixed).context("z_gettreestate has no ironwood finalRoot")?;
        if self.root_reversed {
            root.reverse();
        }
        Option::from(orchard::Anchor::from_bytes(root)).context("non-canonical Ironwood root")
    }

    fn tip(&self) -> Result<u32> {
        Ok(self.rpc.call("getblockcount", json!([]))?.as_u64().context("getblockcount")? as u32)
    }

    fn spendable(&mut self, tip: u32) -> Result<Vec<Coin>> {
        self.in_flight.retain(|_, expiry| *expiry >= tip);
        let v = self.rpc.call("getaddressutxos", json!([{"addresses": [self.taddr]}]))?;
        let mut out = vec![];
        for u in v.as_array().context("getaddressutxos")? {
            let c = Coin { txid: u["txid"].as_str().context("utxo txid")?.to_string(), n: u["outputIndex"].as_u64().context("utxo index")? as u32, value: u["satoshis"].as_u64().context("utxo value")? };
            let height = u["height"].as_u64().context("utxo height")? as u32;
            if height + self.min_conf <= tip + 1 && !self.in_flight.contains_key(&(c.txid.clone(), c.n)) {
                out.push(c);
            }
        }
        Ok(out)
    }
}

impl Payout for ZecPayout {
    fn kind(&self) -> Kind {
        Kind::Zec
    }
    fn amounts(&self) -> Vec<Amount> {
        vec![Amount { currency: "ZEC".into(), value: self.amount as u128, fee_reserve: self.fee_reserve as u128 }]
    }
    fn address_check(&self) -> AddrCheck {
        ua_check(self.net)
    }
    fn balances(&mut self) -> Result<Vec<(String, u128)>> {
        let tip = self.tip()?;
        Ok(vec![("ZEC".into(), self.spendable(tip)?.iter().map(|c| c.value as u128).sum())])
    }
    fn pay(&mut self, to: &str, items: &[Amount]) -> PayOutcome {
        let release = |e| PayOutcome { released: vec!["ZEC".into()], error: Some(e), ..Default::default() };
        // The reserved amount: the role's multiple of `amount_zat` (an LP key gets 10x).
        let Some(amount) = items.iter().find(|a| a.currency == "ZEC").and_then(|a| u64::try_from(a.value).ok()).filter(|v| *v > 0) else {
            return release("bad_amount");
        };
        let Ok(addr) = parse_ua(to, self.net) else { return release("bad_address") };
        let prep = (|| -> Result<Signed> {
            let tip = self.tip()?;
            let coins = self.spendable(tip)?;
            let anchor = self.anchor(tip)?;
            build_payment(&self.params, &self.key, &coins, addr, amount, anchor, tip + 1, tip + 1 + self.expiry_delta, self.change_split)
        })();
        let signed = match prep {
            Ok(s) => s,
            Err(e) => {
                crate::server::log(&format!("zec payout: not built: {e}"));
                return release("build_failed");
            }
        };
        let expiry_guess = u32::MAX; // kept until the coin disappears from the index or expires
        match self.rpc.call("sendrawtransaction", json!([crate::hex::encode(&signed.raw)])) {
            Ok(v) => {
                if v.as_str() != Some(signed.txid.as_str()) {
                    crate::server::log("zec payout: node returned a different txid");
                }
                let tip = self.tip().unwrap_or(0);
                for c in &signed.inputs {
                    self.in_flight.insert((c.txid.clone(), c.n), if tip > 0 { tip + 1 + self.expiry_delta } else { expiry_guess });
                }
                PayOutcome { txids: vec![signed.txid], ..Default::default() }
            }
            Err(RpcError::Refused(m)) => {
                crate::server::log(&format!("zec payout: refused by node: {m}"));
                release("send_refused")
            }
            Err(RpcError::Unknown(m)) => {
                crate::server::log(&format!("zec payout: outcome unknown: {m}"));
                for c in &signed.inputs {
                    self.in_flight.insert((c.txid.clone(), c.n), expiry_guess);
                }
                PayOutcome { txids: vec![signed.txid], error: Some("send_unknown"), ..Default::default() }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use orchard::keys::{FullViewingKey, PreparedIncomingViewingKey, Scope, SpendingKey};
    use zcash_primitives::transaction::Transaction;

    fn regtest() -> Heights {
        Heights { overwinter: 1, sapling: 1, blossom: 1, heartwood: 1, canopy: 1, nu5: 2, nu6: 2, nu6_1: 2, nu6_2: 2, nu6_3: 2, nu7: 2 }
    }

    fn recipient() -> (FullViewingKey, orchard::Address) {
        let sk: SpendingKey = (0u8..).find_map(|i| Option::<SpendingKey>::from(SpendingKey::from_bytes([i; 32]))).unwrap();
        let fvk = FullViewingKey::from(&sk);
        let a = fvk.address_at(0u32, Scope::External);
        (fvk, a)
    }

    pub fn encode_ua(a: &orchard::Address, net: NetworkType) -> String {
        use zcash_address::unified::Encoding;
        let ua = unified::Address::try_from_items(unified::Revision::R0, vec![unified::Uitem::Data(unified::Receiver::Orchard(a.to_raw_address_bytes()))]).unwrap();
        ua.encode(&net)
    }

    #[test]
    fn empty_root_matches_zebrad_encoding() {
        // zebrad 7 regtest, z_gettreestate at a height with no Ironwood notes.
        assert_eq!(crate::hex::encode(&orchard::Anchor::empty_tree().to_bytes()), "ae2935f1dfd8a24aed7c70df7de3a668eb7a49b1319880dde2bbd9031ae5d82f");
    }

    #[test]
    fn ua_parsing() {
        let (_, a) = recipient();
        let ua = encode_ua(&a, NetworkType::Regtest);
        assert!(ua.starts_with("uregtest1"));
        assert_eq!(parse_ua(&ua, NetworkType::Regtest).unwrap(), a);
        assert!(parse_ua(&ua, NetworkType::Test).is_err(), "other network");
        assert!(parse_ua(&encode_ua(&a, NetworkType::Main), NetworkType::Test).is_err(), "mainnet");
        let key = FloatKey::from_secret(secp256k1::SecretKey::from_secret_bytes([7; 32]).unwrap());
        assert!(parse_ua(&key.taddr(NetworkType::Regtest), NetworkType::Regtest).is_err(), "transparent refused");
        assert!(parse_ua("utest1notanaddress", NetworkType::Test).is_err());
    }

    /// Builds and proves a real payment (slow in debug builds: run with --release), parses it
    /// back under the right branch and trial-decrypts the Ironwood output with the recipient's key.
    #[test]
    #[ignore = "Halo2 proving: run with `cargo test --release -- --ignored`"]
    fn builds_a_proven_ironwood_payment() {
        let p = params(&regtest());
        let key = FloatKey::from_secret(secp256k1::SecretKey::from_secret_bytes([7; 32]).unwrap());
        let (fvk, to) = recipient();
        let coins = vec![Coin { txid: "11".repeat(32), n: 0, value: 6_250_000_000 }];
        let s = build_payment(&p, &key, &coins, to, 10_000_000, orchard::Anchor::empty_tree(), 200, 240, 4).unwrap();
        let tx = Transaction::read(&s.raw[..], BranchId::Nu7).unwrap();
        assert_eq!(tx.txid().to_string(), s.txid);
        assert_eq!(u32::from(tx.expiry_height()), 240);
        let t = tx.transparent_bundle().unwrap();
        assert_eq!(t.vin.len(), 1);
        assert_eq!(t.vout.len(), 4, "change split in 4");
        let change: u64 = t.vout.iter().map(|o| o.value().into_u64()).sum();
        assert_eq!(change + 10_000_000 + s.fee, 6_250_000_000);
        let b = tx.ironwood_bundle().expect("Ironwood bundle");
        let ivk = PreparedIncomingViewingKey::new(&fvk.to_ivk(Scope::External));
        let found = b.actions().iter().find_map(|act| {
            let d = orchard::note_encryption::IronwoodDomain::for_action(act);
            zcash_note_encryption::try_note_decryption(&d, &ivk, act)
        });
        let (note, addr, _memo) = found.expect("the recipient can decrypt its note");
        assert_eq!(note.value().inner(), 10_000_000);
        assert_eq!(addr, to);
    }

    #[test]
    fn float_too_small() {
        let p = params(&regtest());
        let key = FloatKey::from_secret(secp256k1::SecretKey::from_secret_bytes([7; 32]).unwrap());
        let (_, to) = recipient();
        let coins = vec![Coin { txid: "11".repeat(32), n: 0, value: 1_000 }];
        let e = build_payment(&p, &key, &coins, to, 10_000_000, orchard::Anchor::empty_tree(), 200, 240, 4).err().unwrap();
        assert!(e.to_string().contains("float too small"));
    }
}
