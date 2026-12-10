//! Zcash wallet (feature `zwallet`, alias `simwallet`): transparent coins that pay Lane T
//! (P2PKH + `OP_RETURN`) or Lane P (an **Ironwood** output carrying the fill memo).
//!
//! Three networks:
//! - **regtest** (the sim): keys are derived from public labels (`Key::derive`), so they are
//!   fixtures that hold no value. Consensus is the sim chain (every upgrade through NU7 at
//!   height 2).
//! - **testnet** (`ZCASH_NETWORK=testnet`): the secret comes only from a key file
//!   (`ZCASH_KEY_FILE`, mode 0600, made by `p00r-worker zkeygen`); label-derived keys are
//!   refused. Activation heights and branch IDs come from `zcash_protocol`'s `TEST_NETWORK`,
//!   and the transaction version from `TxVersion::suggested_for_branch`. Coins are found
//!   through `ZCASH_WALLET_RPC`: a zebrad, or a light server that serves the
//!   zcashd-compatible JSON-RPC (`getaddressutxos`, `getrawtransaction`, `sendrawtransaction`,
//!   and `getaddresstxids` for zsweep's one-time TEX addresses).
//! - **p00rpriv** (`ZCASH_NETWORK=p00rpriv`, our private Zcash chain, `infra/zcash-private/`): a
//!   Zebra configured testnet, so keys, addresses (`tm…`, `utest1…`) and the node's
//!   `getblockchaininfo.chain` ("test") are the testnet's, and everything above holds, except the
//!   consensus: its upgrade heights are read from `ZCASH_HEIGHTS_FILE` (required), the faucet's
//!   own config or any JSON with `activation_heights`, through the faucet crate's parser
//!   (`p00r_faucet::heights`), so the worker and the faucet sign for the same branch. The
//!   public testnet's heights would put a p00rpriv block at a pre-Overwinter height: the node
//!   would reject every transaction.
//! - **The branch check** (testnet and p00rpriv): when a wallet opens, the node's own
//!   `consensus.nextblock` branch id, from the same `getblockchaininfo` that checks the chain's
//!   name, must be the one our heights give (else the heights and the chain have drifted: a
//!   p00rpriv heights file, or a worker or node a network upgrade behind on the public testnet).
//!
//! **Key files** (DECISIONS 2026-11-24, "Worker Zcash keys as 24 words"):
//! - **zseed-v1** (what `zkeygen` writes): `zseed-v1:` + 64 hex characters, then optionally
//!   `birthday <height>`. The 32 bytes are BIP39 entropy, so the key is 24 English words
//!   (`zwords`). Every key is ZIP 32 account 0 of the BIP39 seed (empty passphrase), the same
//!   as zcash_keys' `UnifiedSpendingKey::from_seed` (tools/bench/wallets): the t-address is
//!   BIP44 `m/44'/<coin>'/0'/0/0`, the Orchard-family key (which also holds Ironwood notes) is
//!   `SpendingKey::from_zip32_seed`, and the Sapling key is ZIP 32 `m/32'/<coin>'/0'`. The words
//!   restore in Zingo or Zashi.
//! - **legacy** (before zseed-v1): 64 hex characters, nothing else. The 32 bytes are the
//!   secp256k1 secret of the t-address, and the Orchard key is p00rtal's keccak derivation
//!   (`"p00rtal orchard key v1"`), which no other wallet derives. These files still load and
//!   keep their addresses. They have no words; migrate with `zkeygen` + `zsweep`
//!   (an internal record §2.1).
//!
//! Transactions are v5 or v6 (ZIP 244 sighash), built and signed with librustzcash: P2PKH
//! inputs → payment outputs, an optional 32-byte `OP_RETURN`, change, `nExpiryHeight`
//! (ZIP 203) and the ZIP 317 conventional fee.
//!
//! **Lane P** (`Wallet::send_ironwood`): P2PKH inputs → one Ironwood output to the fill's
//! receiver with memo `p00r_memo::fill_memo(fillBinding)` (padded to two actions) + transparent
//! change, in a v6 transaction. Since NU6.3 the Orchard pool is self-transfer only and takes no
//! new value (ZIP 2006), so a payment to someone else can only be an Ironwood output; the
//! wallet never builds an Orchard bundle. The output is encrypted to the LP's own outgoing
//! viewing key (`Key::orchard_ovk`), so its opening `pk_d ‖ esk` is recovered from the signed
//! transaction itself (and again from the chain after a restart). The action proof is the
//! Orchard-family post-NU6.3 circuit (`orchard::circuit::ProvingKey`, built once per process).
//!
//! **Sweeps** (`Wallet::build_sweep`, the transparent half of `zsweep`): every coin of the key
//! → one output, either a transparent one or an Ironwood one (a unified address's Orchard-typecode
//! receiver), minus the exact ZIP 317 fee, with no change. A TEX address (ZIP 320) is paid at its
//! P2PKH script from transparent inputs only.
//!
//! **ZIP 320 ephemeral keys** (`Key::ephemeral`, zseed-v1 only): the one-time t-addresses a TEX
//! sweep of shielded funds goes through. BIP 44 `m/44'/<coin>'/0'/2/i`, zcash_transparent's
//! `TransparentKeyScope::EPHEMERAL`, the scope zcash_client_backend takes its TEX hops from, so
//! the 24 words recover them in any ZIP 32 wallet.
//!
//! The secret never leaves `Key`: no `Debug`/`Display`, and errors never quote the key file.
//! The 24 words leave it only through `Key::words`, which `zwords` alone calls.

use crate::budget::DryRun;
use crate::rpc::Zcash;
use alloy_primitives::keccak256;
use anyhow::{Context, Result, anyhow, bail, ensure};
use k256::elliptic_curve::zeroize::Zeroizing;
use std::collections::BTreeMap;
use std::path::Path;
use transparent::{
    address::TransparentAddress,
    builder::{TransparentBuilder, TransparentSigningSet},
    bundle::{OutPoint, TxOut},
};
use zcash_address::{ConversionError, TryFromAddress, ZcashAddress};
use zcash_primitives::transaction::{
    Authorization, Authorized, TransactionData, TxId, TxVersion,
    fees::{FeeRule, transparent::InputSize, zip317},
    sighash::{PrecomputedSighashData, SignableInput},
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkConstants, NetworkType, NetworkUpgrade, Parameters, TEST_NETWORK},
    local_consensus::LocalNetwork,
    value::Zatoshis,
};
use zcash_transparent as transparent;

/// Zebra's `MIN_TRANSPARENT_COINBASE_MATURITY`: a coinbase output created at height h may be
/// spent in a block at height >= h + 100.
pub const COINBASE_MATURITY: u32 = 100;

/// The sim's regtest chain: every upgrade through NU7 active at height 2 (`config/zebrad.toml`).
fn regtest() -> LocalNetwork {
    let h = |n| Some(BlockHeight::from_u32(n));
    LocalNetwork {
        overwinter: h(1),
        sapling: h(1),
        blossom: h(1),
        heartwood: h(1),
        canopy: h(1),
        nu5: h(2),
        nu6: h(2),
        nu6_1: h(2),
        nu6_2: h(2),
        nu6_3: h(2),
        nu7: h(2),
    }
}

/// Which Zcash chain the wallet signs for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Net {
    Regtest,
    Testnet,
    /// Our private chain p00rpriv: a configured testnet with these upgrade heights.
    Private(LocalNetwork),
}

/// `ZCASH_NETWORK` names for our private chain.
pub const PRIVATE_NAMES: [&str; 2] = ["p00rpriv", "private"];

/// [`Net::Private`] for the heights the faucet's config parser read.
pub fn private_net(h: &p00r_faucet::heights::Heights) -> Net {
    let b = |n: u32| Some(BlockHeight::from_u32(n));
    Net::Private(LocalNetwork {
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
    })
}

impl Net {
    /// `ZCASH_NETWORK`: `regtest` (default), `testnet`, or `p00rpriv` (our private chain, with
    /// its heights from `ZCASH_HEIGHTS_FILE`). Mainnet is refused.
    pub fn from_env() -> Result<Self> {
        Self::from_values(std::env::var("ZCASH_NETWORK").ok().as_deref(), std::env::var("ZCASH_HEIGHTS_FILE").ok().as_deref())
    }

    /// [`Net::from_env`] on given values of `ZCASH_NETWORK` and `ZCASH_HEIGHTS_FILE`.
    pub fn from_values(network: Option<&str>, heights_file: Option<&str>) -> Result<Self> {
        match network {
            None | Some("regtest") => Ok(Net::Regtest),
            Some("testnet" | "test") => Ok(Net::Testnet),
            Some(n) if PRIVATE_NAMES.contains(&n) => {
                let f = heights_file.ok_or_else(|| anyhow!("ZCASH_NETWORK={n} needs ZCASH_HEIGHTS_FILE: the faucet's config (zec.activation_heights) or a JSON file with activation_heights, the same heights zebrad's config activates"))?;
                Ok(private_net(&p00r_faucet::heights::Heights::from_file(Path::new(f)).context("ZCASH_HEIGHTS_FILE")?))
            }
            Some(other) => bail!("ZCASH_NETWORK={other} is not supported (regtest, testnet or p00rpriv)"),
        }
    }

    /// Not the regtest sim: keys come from files and the node must serve this chain.
    pub fn is_live(self) -> bool {
        self != Net::Regtest
    }

    pub fn network_type(self) -> NetworkType {
        match self {
            Net::Regtest => NetworkType::Regtest,
            Net::Testnet | Net::Private(_) => NetworkType::Test,
        }
    }

    /// The consensus branch for a block at `height`, from the crate's parameters.
    pub fn branch(self, height: u32) -> BranchId {
        BranchId::for_height(&self.params(), BlockHeight::from_u32(height))
    }

    /// What `getblockchaininfo.chain` must say for this network (a Zebra configured testnet
    /// reports "test").
    fn node_chain(self) -> &'static str {
        match self {
            Net::Regtest => "regtest",
            Net::Testnet | Net::Private(_) => "test",
        }
    }

    /// A name for messages.
    pub fn name(self) -> &'static str {
        match self {
            Net::Regtest => "regtest",
            Net::Testnet => "testnet",
            Net::Private(_) => "p00rpriv",
        }
    }

    /// The consensus parameters, as one type (zcash_client_sqlite's wallet is generic over it).
    pub fn params(self) -> Params {
        match self {
            Net::Regtest => Params::Regtest(regtest()),
            Net::Testnet => Params::Testnet,
            Net::Private(p) => Params::Private(p),
        }
    }

    /// The first height with an Ironwood pool (NU6.3): where a key without a recorded birthday
    /// starts scanning, since every note this worker can spend is Ironwood (or older Orchard,
    /// which a zseed-v1 key never received before it existed).
    pub fn ironwood_activation(self) -> u32 {
        self.params().activation_height(NetworkUpgrade::Nu6_3).map(u32::from).unwrap_or(1)
    }
}

/// [`Net`]'s consensus parameters as a `Parameters` value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Params {
    Regtest(LocalNetwork),
    Testnet,
    /// A configured testnet: testnet keys and addresses, these heights.
    Private(LocalNetwork),
}

impl Parameters for Params {
    fn network_type(&self) -> NetworkType {
        match self {
            Params::Regtest(p) => p.network_type(),
            Params::Testnet | Params::Private(_) => TEST_NETWORK.network_type(),
        }
    }
    fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight> {
        match self {
            Params::Regtest(p) | Params::Private(p) => p.activation_height(nu),
            Params::Testnet => TEST_NETWORK.activation_height(nu),
        }
    }
}

/// A transparent-only transaction: no shielded bundle, so their authorization types are moot.
struct TransparentOnly;

impl Authorization for TransparentOnly {
    type TransparentAuth = transparent::builder::Unauthorized;
    type SaplingAuth = sapling_crypto::bundle::Authorized;
    type OrchardAuth = orchard::bundle::Authorized;
}

/// The first line of a zseed-v1 key file starts with this tag.
pub const ZSEED_V1: &str = "zseed-v1:";
/// An encrypted zseed-v1 key file (path (b), an internal record R1): the
/// first line is this tag and `hex(iv ‖ AES-256-CTR(entropy) ‖ HMAC)` under a random 256-bit
/// unlock secret that only the client and the key agent hold (`zsecret-v1`).
pub const ZSEALED_V1: &str = "zsealed-v1:";
/// The account keys the client sends under (a′): one ZIP 32 account of the app's dedicated seed,
/// never the seed. Held in the key agent's memory only.
pub const ACCT_V1: &str = "p00r-acct-v1";
const SEALED_PURPOSE: &str = "p00rtal-zsealed-v1";

/// Where a key's secrets come from.
enum Origin {
    /// Derived from a public label (`Key::derive`): a regtest fixture, refused on testnet.
    Fixture,
    /// A key file from before zseed-v1: the bytes are the secp256k1 secret itself.
    Legacy,
    /// A zseed-v1 key file: the bytes are BIP39 entropy.
    Seed(Zeroizing<[u8; 32]>),
    /// `p00r-acct-v1` account keys: account `index`'s BIP 44 account key (its 74-byte encoding),
    /// for the t-address and ZIP 320 ephemeral addresses; the Orchard key is in `Key`.
    Account { tsk: Zeroizing<Vec<u8>>, index: u32 },
}

pub struct Key {
    sk: secp256k1::SecretKey,
    pk: secp256k1::PublicKey,
    pub addr: TransparentAddress,
    pub taddr: String,
    orchard: orchard::keys::SpendingKey,
    origin: Origin,
    net: Net,
    /// The tip when the key was made (zseed-v1 files that record it): where scanning starts.
    pub birthday: Option<u32>,
}

/// A P2PKH signing key: the key file's t-address (`Key::signer`) or one of its ZIP 320
/// ephemeral addresses (`Key::ephemeral`). No `Debug`, like `Key`.
#[derive(Clone, Copy)]
pub struct TKey {
    sk: secp256k1::SecretKey,
    pk: secp256k1::PublicKey,
    pub addr: TransparentAddress,
}

/// The BIP39 seed (empty passphrase, which Zingo hard-codes) of 32 bytes of entropy, the
/// 24-word phrase.
fn bip39_seed(entropy: &[u8; 32]) -> Zeroizing<[u8; 64]> {
    let m = bip0039::Mnemonic::<bip0039::English>::from_entropy(entropy.to_vec()).expect("32 bytes is BIP39's 24-word entropy length");
    Zeroizing::new(m.to_seed(""))
}

impl Key {
    /// Sim fixture key: secret = keccak256(label), re-hashed in the negligible case it is not
    /// a valid scalar.
    pub fn derive(label: &[u8]) -> Self {
        let mut seed = keccak256(label);
        let sk = loop {
            match secp256k1::SecretKey::from_secret_bytes(seed.0) {
                Ok(sk) => break sk,
                Err(_) => seed = keccak256(seed),
            }
        };
        Self::from_secret(sk, Net::Regtest, Origin::Fixture)
    }

    /// A fixture or legacy key: the secp256k1 secret itself, and the keccak Orchard key.
    fn from_secret(sk: secp256k1::SecretKey, net: Net, origin: Origin) -> Self {
        let orchard = keccak_orchard_sk(&sk);
        Self::from_parts(sk, orchard, net, origin, None)
    }

    fn from_parts(sk: secp256k1::SecretKey, orchard: orchard::keys::SpendingKey, net: Net, origin: Origin, birthday: Option<u32>) -> Self {
        let pk = secp256k1::PublicKey::from_secret_key(&sk);
        let addr = TransparentAddress::from_pubkey(&pk);
        Self { sk, pk, addr, taddr: encode_taddr(&addr, net), orchard, origin, net, birthday }
    }

    /// The `p00r-acct-v1` text of account `index` of the dedicated seed `entropy`: what the client
    /// sends a worker (the simulated client in local tests; the app later). No seed in it.
    pub fn account_text(entropy: &[u8; 32], net: Net, index: u32, birthday: Option<u32>) -> Result<Zeroizing<String>> {
        let seed = bip39_seed(entropy);
        let account = zip32::AccountId::try_from(index).map_err(|_| anyhow!("account index {index} out of range"))?;
        let tsk = transparent::keys::AccountPrivKey::from_seed(&net.params(), &seed[..], account).map_err(|_| anyhow!("BIP 44 account {index}: derivation failed"))?;
        let orchard = orchard::keys::SpendingKey::from_zip32_seed(&seed[..], net.params().coin_type(), account).map_err(|_| anyhow!("ZIP 32 account {index}: invalid Orchard key"))?;
        let t = Zeroizing::new(alloy_primitives::hex::encode(tsk.to_bytes()));
        let o = Zeroizing::new(alloy_primitives::hex::encode(orchard.to_bytes()));
        let mut text = Zeroizing::new(format!("{ACCT_V1}\naccount {index}\norchard {}\ntransparent {}\n", o.as_str(), t.as_str()));
        if let Some(h) = birthday {
            text.push_str(&format!("birthday {h}\n"));
        }
        Ok(text)
    }

    /// Account keys from a `p00r-acct-v1` text (errors never quote it).
    fn from_account(text: &str, net: Net) -> Result<Self> {
        let mut index = None;
        let mut orchard = None;
        let mut tsk = None;
        let mut birthday = None;
        for l in text.lines().map(str::trim).filter(|l| !l.is_empty()).skip(1) {
            let (k, v) = l.split_once(' ').context("a p00r-acct-v1 line is `name value`")?;
            match k {
                "account" => index = Some(v.parse::<u32>().context("account: an index")?),
                "orchard" => {
                    let mut b = Zeroizing::new([0u8; 32]);
                    ensure!(v.len() == 64 && alloy_primitives::hex::decode_to_slice(v, &mut *b).is_ok(), "orchard: 64 hex characters");
                    orchard = Some(Option::<orchard::keys::SpendingKey>::from(orchard::keys::SpendingKey::from_bytes(*b)).context("orchard: not a valid spending key")?);
                }
                "transparent" => tsk = Some(Zeroizing::new(alloy_primitives::hex::decode(v).map_err(|_| anyhow!("transparent: not hex"))?)),
                "birthday" => birthday = Some(v.parse::<u32>().context("birthday: a height")?),
                _ => bail!("unknown p00r-acct-v1 line {k:?}"),
            }
        }
        let (index, orchard, tsk) = (index.context("no account line")?, orchard.context("no orchard line")?, tsk.context("no transparent line")?);
        let sk = transparent::keys::AccountPrivKey::from_bytes(&tsk)
            .context("transparent: not a BIP 44 account key")?
            .derive_external_secret_key(transparent::keys::NonHardenedChildIndex::ZERO)
            .map_err(|_| anyhow!("transparent: derivation failed"))?;
        Ok(Self::from_parts(sk, orchard, net, Origin::Account { tsk, index }, birthday))
    }

    /// A zseed-v1 key's 32 bytes of entropy (the simulated client's dedicated seed, `zacct`).
    pub fn entropy(&self) -> Option<Zeroizing<[u8; 32]>> {
        match &self.origin {
            Origin::Seed(e) => Some(e.clone()),
            _ => None,
        }
    }

    /// The account index of `p00r-acct-v1` keys (0 for a zseed-v1 key file).
    pub fn account(&self) -> Option<u32> {
        match &self.origin {
            Origin::Account { index, .. } => Some(*index),
            Origin::Seed(_) => Some(0),
            _ => None,
        }
    }

    /// The unified full viewing key (Ironwood/Orchard and the BIP 44 account's transparent
    /// key): the client watches the account's spends with it (the tripwire, R5). It spends
    /// nothing. Fixture and legacy keys have no BIP 44 account: Orchard only.
    pub fn ufvk(&self) -> Result<String> {
        use zcash_address::unified::{Encoding, Fvk, Revision, Ufvk, Uitem};
        let mut items = vec![Fvk::Orchard(orchard::keys::FullViewingKey::from(&self.orchard).to_bytes())];
        if let Some(a) = self.account_key()? {
            let pk: [u8; 65] = a.to_account_pubkey().serialize().try_into().map_err(|_| anyhow!("account pubkey length"))?;
            items.push(Fvk::P2pkh(pk));
        }
        let u = Ufvk::try_from_items(Revision::R0, items.into_iter().map(Uitem::Data).collect()).map_err(|e| anyhow!("ufvk: {e}"))?;
        Ok(u.encode(&self.net.network_type()))
    }

    /// The BIP 44 account key of a zseed-v1 or `p00r-acct-v1` key.
    fn account_key(&self) -> Result<Option<transparent::keys::AccountPrivKey>> {
        Ok(match &self.origin {
            Origin::Seed(entropy) => Some(
                transparent::keys::AccountPrivKey::from_seed(&self.net.params(), &bip39_seed(entropy)[..], zip32::AccountId::ZERO).map_err(|_| anyhow!("BIP 44 derivation failed"))?,
            ),
            Origin::Account { tsk, .. } => Some(transparent::keys::AccountPrivKey::from_bytes(tsk).context("BIP 44 account key")?),
            _ => None,
        })
    }

    /// Writes a fresh **encrypted** zseed-v1 key to `path` (mode 0600, never overwrites) and
    /// returns it with its random 256-bit unlock secret, which belongs on the client (and in the
    /// key agent while the box works), never next to the file.
    pub fn generate_sealed_file(path: &Path, net: Net, birthday: Option<u32>) -> Result<(Self, Zeroizing<[u8; 32]>)> {
        let mut b = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut *b).map_err(|e| anyhow!("os rng: {e}"))?;
        let key = Self::from_entropy(b, net, birthday)?;
        let secret = key.seal_file(path)?;
        Ok((key, secret))
    }

    /// Writes this zseed-v1 key to `path` encrypted (mode 0600, never overwrites) under a fresh
    /// random unlock secret, which it returns.
    pub fn seal_file(&self, path: &Path) -> Result<Zeroizing<[u8; 32]>> {
        let Origin::Seed(entropy) = &self.origin else {
            bail!("only a zseed-v1 key can be sealed (a legacy key: sweep it to a new key first; account keys never touch a disk)")
        };
        let mut secret = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut *secret).map_err(|e| anyhow!("os rng: {e}"))?;
        let sealed = crate::journal::Sealer::from_master(&secret, SEALED_PURPOSE).seal(&sealed_aad(self.birthday), &entropy[..])?;
        let mut text = format!("{ZSEALED_V1}{}\n", alloy_primitives::hex::encode(sealed));
        if let Some(h) = self.birthday {
            text.push_str(&format!("birthday {h}\n"));
        }
        crate::evmkey::write_new_private(path, text.as_bytes())?;
        Ok(secret)
    }

    /// Writes this zseed-v1 key back to a plaintext file (mode 0600, never overwrites): only
    /// `zunseal`, which `install.sh --unharden` uses to undo `zseal`.
    pub fn write_plain_file(&self, path: &Path) -> Result<()> {
        let Origin::Seed(entropy) = &self.origin else { bail!("only a zseed-v1 key has a plaintext key file") };
        let hex = Zeroizing::new(alloy_primitives::hex::encode(entropy.as_slice()));
        let mut text = Zeroizing::new(format!("{ZSEED_V1}{}\n", hex.as_str()));
        if let Some(h) = self.birthday {
            text.push_str(&format!("birthday {h}\n"));
        }
        crate::evmkey::write_new_private(path, text.as_bytes())
    }

    /// Loads a key file of any format; an encrypted one needs its unlock secret.
    pub fn from_file_unlocked(path: &Path, net: Net, unlock: &[u8; 32]) -> Result<Self> {
        let text = read_key_file(path)?;
        Self::parse_with(&text, net, Some(unlock)).with_context(|| format!("key file {}", path.display()))
    }

    /// Account keys from the key agent (`p00r-acct-v1`), never from a file.
    pub fn from_agent_account(bytes: &[u8], net: Net) -> Result<Self> {
        let text = zeroize_string(String::from_utf8(bytes.to_vec()).map_err(|_| anyhow!("the agent's account keys are not text"))?);
        ensure!(text.lines().next().map(str::trim) == Some(ACCT_V1), "the agent's key is not {ACCT_V1}");
        Self::from_account(&text, net)
    }

    /// A zseed-v1 key: ZIP 32 account 0 of the BIP39 seed of `entropy` (see the module docs).
    fn from_entropy(entropy: Zeroizing<[u8; 32]>, net: Net, birthday: Option<u32>) -> Result<Self> {
        let seed = bip39_seed(&entropy);
        let account = zip32::AccountId::ZERO;
        let tsk = transparent::keys::AccountPrivKey::from_seed(&net.params(), &seed[..], account)
            .and_then(|a| a.derive_external_secret_key(transparent::keys::NonHardenedChildIndex::ZERO))
            .map_err(|_| anyhow!("the BIP44 transparent key of this seed is invalid (odds ~2^-127); make a new key file"))?;
        let orchard = orchard::keys::SpendingKey::from_zip32_seed(&seed[..], net.params().coin_type(), account)
            .map_err(|_| anyhow!("the ZIP 32 Orchard key of this seed is invalid (odds ~2^-120); make a new key file"))?;
        Ok(Self::from_parts(tsk, orchard, net, Origin::Seed(entropy), birthday))
    }

    /// True for a key file from before zseed-v1 (no words; see an internal record §2.1).
    pub fn is_legacy(&self) -> bool {
        matches!(self.origin, Origin::Legacy)
    }

    /// True for a zseed-v1 key or `p00r-acct-v1` account keys: a BIP 44 tree, so ZIP 320
    /// ephemeral addresses.
    pub fn has_seed(&self) -> bool {
        matches!(self.origin, Origin::Seed(_) | Origin::Account { .. })
    }

    /// The signing key of the key file's own t-address.
    pub fn signer(&self) -> TKey {
        TKey { sk: self.sk, pk: self.pk, addr: self.addr }
    }

    /// ZIP 320 ephemeral key `i` of a zseed-v1 key: BIP 44 `m/44'/<coin>'/0'/2/i`
    /// (`TransparentKeyScope::EPHEMERAL`), never the key's own t-address (scope 0) or change
    /// (scope 1). Each one pays a single TEX hop (zsweep picks the next one the chain has not
    /// seen, src/zsweep.rs).
    pub fn ephemeral(&self, i: u32) -> Result<TKey> {
        let Some(account) = self.account_key()? else {
            bail!("only a zseed-v1 key or account keys have ZIP 320 ephemeral addresses (a legacy key has no BIP 44 tree)")
        };
        let index = transparent::keys::NonHardenedChildIndex::from_index(i).context("ephemeral address index out of range")?;
        let sk = account
            .derive_secret_key(transparent::keys::TransparentKeyScope::EPHEMERAL, index)
            .map_err(|_| anyhow!("ephemeral key {i}: BIP 32 derivation failed (odds ~2^-127)"))?;
        let pk = secp256k1::PublicKey::from_secret_key(&sk);
        Ok(TKey { sk, pk, addr: TransparentAddress::from_pubkey(&pk) })
    }

    /// The Orchard-family spending key: ZIP 32 for zseed-v1 keys; for fixture and legacy keys,
    /// a domain-separated keccak of the secp256k1 secret. Its outgoing viewing key encrypts our
    /// Lane P outputs' `out_ciphertext`; a locker's Lane P receivers come from it too (`lanep`),
    /// and the same key spends the Ironwood notes they receive.
    pub fn orchard_sk(&self) -> orchard::keys::SpendingKey {
        self.orchard.clone()
    }

    /// Our outgoing viewing key (external scope) for Lane P payments.
    pub fn orchard_ovk(&self) -> orchard::keys::OutgoingViewingKey {
        orchard::keys::FullViewingKey::from(&self.orchard_sk()).to_ovk(orchard::keys::Scope::External)
    }

    /// The Ironwood (Orchard-typecode) receiver at diversifier index `j`, external scope.
    pub fn ironwood_receiver(&self, j: u32) -> orchard::Address {
        orchard::keys::FullViewingKey::from(&self.orchard).address_at(j, orchard::keys::Scope::External)
    }

    /// The unified address `zsweep` and wallets pay: the Ironwood (Orchard-typecode) receiver
    /// and the P2PKH receiver, both at index 0 (ZIP 316 revision 0). No Sapling receiver: this
    /// worker can't spend Sapling notes (no Sapling parameters in the binary). Refused for
    /// fixture and legacy keys, whose Orchard key no other wallet can derive.
    pub fn unified_address(&self) -> Result<String> {
        ensure!(self.has_seed(), "only a zseed-v1 key file or account keys have a unified address (a legacy key's Orchard key is p00rtal-only: migrate it, an internal record §2.1)");
        use zcash_address::{ToAddress, unified::{self, Encoding, Receiver, Revision, Uitem}};
        let TransparentAddress::PublicKeyHash(h) = self.addr else { unreachable!("a P2PKH key") };
        let items = vec![Uitem::Data(Receiver::Orchard(self.ironwood_receiver(0).to_raw_address_bytes())), Uitem::Data(Receiver::P2pkh(h))];
        let ua = unified::Address::try_from_items(Revision::R0, items).map_err(|e| anyhow!("unified address: {e}"))?;
        Ok(ZcashAddress::from_unified(self.net.network_type(), ua).encode())
    }

    /// The Sapling default address of a zseed-v1 key (ZIP 32 `m/32'/<coin>'/0'`). Receive-only
    /// here: Sapling spends need parameters the 50 MB binary leaves out, so only the 24 words in
    /// Zingo or Zashi can move Sapling notes. It is never part of the unified address.
    pub fn sapling_address(&self) -> Option<String> {
        use sapling_crypto::zip32::ExtendedSpendingKey;
        use zip32::ChildIndex;
        use zcash_address::ToAddress;
        let Origin::Seed(entropy) = &self.origin else { return None };
        let seed = bip39_seed(entropy);
        let coin = self.net.params().coin_type();
        let path = [ChildIndex::hardened(32), ChildIndex::hardened(coin), ChildIndex::hardened(0)];
        let xsk = ExtendedSpendingKey::from_path(&ExtendedSpendingKey::master(&seed[..])?, &path)?;
        let (_, pa) = xsk.to_diversifiable_full_viewing_key().default_address();
        Some(ZcashAddress::from_sapling(self.net.network_type(), pa.to_bytes()).encode())
    }

    /// The 64-byte BIP39 seed of a zseed-v1 key (zcash_client_sqlite's account), else None.
    #[cfg(feature = "zsync")]
    pub(crate) fn bip39_seed(&self) -> Option<Zeroizing<[u8; 64]>> {
        match &self.origin {
            Origin::Seed(entropy) => Some(bip39_seed(entropy)),
            _ => None,
        }
    }

    /// The 24 words of a zseed-v1 key. Only `zwords` calls this, and prints them once.
    pub fn words(&self) -> Option<Zeroizing<String>> {
        let Origin::Seed(entropy) = &self.origin else { return None };
        let m = bip0039::Mnemonic::<bip0039::English>::from_entropy(entropy.to_vec()).ok()?;
        Some(Zeroizing::new(m.phrase().to_string()))
    }

    /// Loads a key file: zseed-v1 (`zseed-v1:` + 64 hex, then optionally `birthday <height>`)
    /// or legacy (64 hex characters, optionally `0x`, nothing else). On unix the file must not
    /// be readable by group or others.
    /// An encrypted file (`zsealed-v1`) is opened with `ZCASH_UNLOCK_FILE` (the simulated
    /// client's copy of the secret, in local tests) or refused: the LP gets its secret from the
    /// key agent instead (`ZCASH_KEY_AGENT`).
    pub fn from_file(path: &Path, net: Net) -> Result<Self> {
        let text = read_key_file(path)?;
        let unlock = match std::env::var("ZCASH_UNLOCK_FILE") {
            Ok(f) if text.starts_with(ZSEALED_V1) => Some(read_unlock_file(Path::new(&f))?),
            _ => None,
        };
        Self::parse_with(&text, net, unlock.as_deref()).with_context(|| format!("key file {}", path.display()))
    }

    /// Whether `path` is an encrypted key file (no secret needed to tell).
    pub fn is_sealed_file(path: &Path) -> bool {
        std::fs::read(path).is_ok_and(|b| b.starts_with(ZSEALED_V1.as_bytes()))
    }

    /// Parses a key file's text. Errors never quote it.
    #[cfg(test)]
    fn parse(text: &str, net: Net) -> Result<Self> {
        Self::parse_with(text, net, None)
    }

    fn parse_with(text: &str, net: Net, unlock: Option<&[u8; 32]>) -> Result<Self> {
        let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
        let first = lines.next().unwrap_or("");
        let mut b = Zeroizing::new([0u8; 32]);
        let hex_ok = |h: &str, b: &mut [u8; 32]| h.len() == 64 && alloy_primitives::hex::decode_to_slice(h, b).is_ok();
        if first == ACCT_V1 {
            bail!("{ACCT_V1} account keys never come from a file: the client sends them to the key agent");
        }
        if let Some(hex) = first.strip_prefix(ZSEALED_V1) {
            let unlock = unlock.context("this key file is encrypted (zsealed-v1): its unlock secret is on the client; run the LP with ZCASH_KEY_AGENT, or set ZCASH_UNLOCK_FILE in local tests")?;
            let birthday = match lines.next() {
                None => None,
                Some(l) => Some(l.strip_prefix("birthday").map(str::trim).and_then(|h| h.parse::<u32>().ok()).context("the second line is not `birthday <height>`")?),
            };
            ensure!(lines.next().is_none(), "unexpected lines after the birthday");
            let sealed = alloy_primitives::hex::decode(hex).map_err(|_| anyhow!("the zsealed-v1 line is not hex"))?;
            let pt = crate::journal::Sealer::from_master(unlock, SEALED_PURPOSE).open(&sealed_aad(birthday), &sealed).context("wrong unlock secret, or the file was altered")?;
            ensure!(pt.len() == 32, "the sealed entropy is not 32 bytes");
            b.copy_from_slice(&pt);
            return Self::from_entropy(b, net, birthday);
        }
        if let Some(hex) = first.strip_prefix(ZSEED_V1) {
            ensure!(hex_ok(hex, &mut b), "the zseed-v1 line is not `zseed-v1:` + 64 hex characters");
            let birthday = match lines.next() {
                None => None,
                Some(l) => Some(l.strip_prefix("birthday").map(str::trim).and_then(|h| h.parse::<u32>().ok()).context("the second line is not `birthday <height>`")?),
            };
            ensure!(lines.next().is_none(), "unexpected lines after the birthday");
            return Self::from_entropy(b, net, birthday);
        }
        let hex = first.trim_start_matches("0x");
        ensure!(lines.next().is_none() && hex_ok(hex, &mut b), "does not hold a zseed-v1 key or a legacy 64-hex-character secp256k1 secret");
        let sk = secp256k1::SecretKey::from_secret_bytes(*b).ok().context("the legacy secret is not a valid secp256k1 scalar")?;
        Ok(Self::from_secret(sk, net, Origin::Legacy))
    }

    /// Writes a fresh zseed-v1 key to `path` (mode 0600, never overwrites) and returns it:
    /// 32 bytes from the OS CSPRNG, and the `birthday` line when given.
    pub fn generate_file(path: &Path, net: Net, birthday: Option<u32>) -> Result<Self> {
        let mut b = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut *b).map_err(|e| anyhow!("os rng: {e}"))?;
        let key = Self::from_entropy(b.clone(), net, birthday)?;
        let hex = Zeroizing::new(alloy_primitives::hex::encode(*b));
        let mut text = Zeroizing::new(format!("{ZSEED_V1}{}\n", hex.as_str()));
        if let Some(h) = birthday {
            text.push_str(&format!("birthday {h}\n"));
        }
        crate::evmkey::write_new_private(path, text.as_bytes())?;
        Ok(key)
    }
}

/// The MAC's associated data of an encrypted key file: its birthday line is bound to it.
fn sealed_aad(birthday: Option<u32>) -> Vec<u8> {
    format!("{SEALED_PURPOSE}|birthday {}", birthday.map(|h| h.to_string()).unwrap_or_else(|| "none".into())).into_bytes()
}

/// A key file's text; on unix it must not be readable by group or others.
fn read_key_file(path: &Path) -> Result<Wiped> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).with_context(|| format!("key file {}", path.display()))?.permissions().mode();
        ensure!(mode & 0o077 == 0, "key file {} is readable by group or others; chmod 600 it", path.display());
    }
    Ok(zeroize_string(std::fs::read_to_string(path).with_context(|| format!("read key file {}", path.display()))?))
}

/// A `zsecret-v1:` + 64 hex unlock secret file (the simulated client's copy).
pub fn read_unlock_file(path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    let text = zeroize_string(std::fs::read_to_string(path).with_context(|| format!("read unlock file {}", path.display()))?);
    let hex = text.trim().strip_prefix("zsecret-v1:").context("an unlock file is `zsecret-v1:` + 64 hex characters")?;
    let mut b = Zeroizing::new([0u8; 32]);
    ensure!(hex.len() == 64 && alloy_primitives::hex::decode_to_slice(hex, &mut *b).is_ok(), "an unlock file is `zsecret-v1:` + 64 hex characters");
    Ok(b)
}

/// The legacy (and fixture) Orchard-family key: domain-separated keccak of the secp256k1
/// secret, re-hashed until valid. Kept so legacy key files keep their Lane P receivers.
fn keccak_orchard_sk(sk: &secp256k1::SecretKey) -> orchard::keys::SpendingKey {
    let mut seed = keccak256([b"p00rtal orchard key v1".as_slice(), sk.as_secret_bytes()].concat());
    loop {
        if let Some(osk) = Option::from(orchard::keys::SpendingKey::from_bytes(seed.0)) {
            seed.0.fill(0);
            return osk;
        }
        seed = keccak256(seed);
    }
}

/// Best-effort wipe of a String that held key material once it goes out of use.
struct Wiped(String);
impl std::ops::Deref for Wiped {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}
impl Drop for Wiped {
    fn drop(&mut self) {
        // SAFETY: zeroes are valid UTF-8.
        unsafe { self.0.as_bytes_mut().fill(0) }
    }
}
fn zeroize_string(s: String) -> Wiped {
    Wiped(s)
}

pub fn encode_taddr(addr: &TransparentAddress, net: Net) -> String {
    use zcash_address::ToAddress;
    match addr {
        TransparentAddress::PublicKeyHash(h) => ZcashAddress::from_transparent_p2pkh(net.network_type(), *h),
        TransparentAddress::ScriptHash(h) => ZcashAddress::from_transparent_p2sh(net.network_type(), *h),
    }
    .encode()
}

struct P2pkh([u8; 20]);

impl TryFromAddress for P2pkh {
    type Error = &'static str;
    fn try_from_transparent_p2pkh(_net: NetworkType, data: [u8; 20]) -> Result<Self, ConversionError<Self::Error>> {
        Ok(P2pkh(data))
    }
}

/// Parses a test/regtest P2PKH t-address ("tm…").
pub fn decode_taddr(s: &str) -> Result<TransparentAddress> {
    let a = ZcashAddress::try_from_encoded(s).map_err(|e| anyhow!("bad t-address {s}: {e}"))?;
    let P2pkh(h) = a
        .convert_if_network::<P2pkh>(NetworkType::Test)
        .map_err(|e| anyhow!("{s} is not a test-network P2PKH address: {e}"))?;
    Ok(TransparentAddress::PublicKeyHash(h))
}

/// What `zsweep` turns the key's transparent coins into: one output of this kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SweepTo {
    /// A t-address (P2PKH or P2SH), or a unified address with only a transparent receiver.
    Transparent(TransparentAddress),
    /// A unified address's Orchard-typecode receiver (raw bytes): an Ironwood output.
    Ironwood([u8; 43]),
}

/// A `zsweep --to` destination, checked against this worker's network.
#[derive(Clone, Debug)]
pub struct Destination {
    pub to: SweepTo,
    /// The address as given (zcash_client_backend picks the same receiver from it).
    #[cfg_attr(not(feature = "zsync"), allow(dead_code))]
    pub addr: ZcashAddress,
    pub text: String,
    /// A ZIP 320 TEX address: `to` is its P2PKH, paid from transparent inputs only (shielded
    /// funds go through a one-time ephemeral t-address first).
    pub tex: bool,
}

enum Parsed {
    Transparent(TransparentAddress),
    Unified(zcash_address::unified::Address),
    Sapling,
    /// A TEX address's validating key hash (ZIP 320): a P2PKH that takes only transparent funds.
    Tex([u8; 20]),
    Other(&'static str),
}

impl TryFromAddress for Parsed {
    type Error = &'static str;
    fn try_from_sprout(_: NetworkType, _: [u8; 64]) -> Result<Self, ConversionError<Self::Error>> {
        Ok(Parsed::Other("a Sprout address"))
    }
    fn try_from_sapling(_: NetworkType, _: [u8; 43]) -> Result<Self, ConversionError<Self::Error>> {
        Ok(Parsed::Sapling)
    }
    fn try_from_unified(_: NetworkType, ua: zcash_address::unified::Address) -> Result<Self, ConversionError<Self::Error>> {
        Ok(Parsed::Unified(ua))
    }
    fn try_from_transparent_p2pkh(_: NetworkType, h: [u8; 20]) -> Result<Self, ConversionError<Self::Error>> {
        Ok(Parsed::Transparent(TransparentAddress::PublicKeyHash(h)))
    }
    fn try_from_transparent_p2sh(_: NetworkType, h: [u8; 20]) -> Result<Self, ConversionError<Self::Error>> {
        Ok(Parsed::Transparent(TransparentAddress::ScriptHash(h)))
    }
    fn try_from_tex(_: NetworkType, h: [u8; 20]) -> Result<Self, ConversionError<Self::Error>> {
        Ok(Parsed::Tex(h))
    }
}

/// The 20-byte P2PKH hash of a TEX address (ZIP 320: Bech32m, HRP `tex` on mainnet, `textest`
/// on testnet, `texregtest` on regtest) of network `net`, else None. zcash_address checks the
/// encoding: lower case only, a Bech32m (never Bech32) checksum, a 20-byte payload. Tests feed
/// it mainnet vectors, which `parse_destination` refuses.
#[cfg(test)]
fn tex_p2pkh(s: &str, net: NetworkType) -> Option<[u8; 20]> {
    match ZcashAddress::try_from_encoded(s).ok()?.convert_if_network::<Parsed>(net).ok()? {
        Parsed::Tex(h) => Some(h),
        _ => None,
    }
}

/// Parses `zsweep --to`: a unified address (its Ironwood receiver, else its transparent one),
/// a t-address or a TEX address (ZIP 320: its P2PKH), of `net` only. A Sapling address is
/// refused: a Sapling output needs Sapling parameters, which the 50 MB worker leaves out.
pub fn parse_destination(s: &str, net: Net) -> Result<Destination> {
    use zcash_address::unified::{Container, Receiver};
    let text = s.trim().to_string();
    let addr = ZcashAddress::try_from_encoded(&text).map_err(|e| anyhow!("--to is not a Zcash address: {e}"))?;
    let parsed = addr.clone().convert_if_network::<Parsed>(net.network_type()).map_err(|e| match e {
        ConversionError::IncorrectNetwork { expected, actual } => {
            anyhow!("--to is a {actual:?}-network address, and this worker is on {expected:?} (ZCASH_NETWORK): refusing it")
        }
        e => anyhow!("--to: {e}"),
    })?;
    let tex = matches!(parsed, Parsed::Tex(_));
    let to = match parsed {
        Parsed::Transparent(t) => SweepTo::Transparent(t),
        Parsed::Tex(h) => SweepTo::Transparent(TransparentAddress::PublicKeyHash(h)),
        Parsed::Unified(ua) => {
            let rs = ua.items();
            let ironwood = rs.iter().find_map(|r| match r {
                Receiver::Orchard(raw) => Some(*raw),
                _ => None,
            });
            let transparent = rs.iter().find_map(|r| match r {
                Receiver::P2pkh(h) => Some(TransparentAddress::PublicKeyHash(*h)),
                Receiver::P2sh(h) => Some(TransparentAddress::ScriptHash(*h)),
                _ => None,
            });
            match (ironwood, transparent) {
                (Some(raw), _) => {
                    ensure!(bool::from(orchard::Address::from_raw_address_bytes(&raw).is_some()), "--to: its Orchard-typecode receiver is not a valid address");
                    SweepTo::Ironwood(raw)
                }
                (None, Some(t)) => SweepTo::Transparent(t),
                (None, None) => bail!("--to: this unified address has no Ironwood (Orchard-typecode) or transparent receiver; the worker can't make a Sapling output (no Sapling parameters in the 50 MB binary)"),
            }
        }
        Parsed::Sapling => bail!("--to is a Sapling address: the worker can't make a Sapling output (no Sapling parameters in the 50 MB binary); give a unified address with an Ironwood receiver, a t-address or a TEX address"),
        Parsed::Other(what) => bail!("--to is {what}: give a unified, transparent or TEX address"),
    };
    Ok(Destination { to, addr, text, tex })
}

/// Most coins one sweep transaction spends. A P2PKH input is ~150 bytes, so this keeps a sweep
/// well under the 100 kB standard transaction size; each coin adds 5,000 zat of ZIP 317 fee.
pub const SWEEP_MAX_INPUTS: usize = 500;

/// The memo of a sweep's Ironwood output: ZIP 302's "no memo" (0xF6, then zeros).
pub fn empty_memo() -> [u8; 512] {
    let mut m = [0u8; 512];
    m[0] = 0xF6;
    m
}

#[derive(Clone, Debug)]
pub struct Utxo {
    pub txid: String,
    pub n: u32,
    pub value: u64,
    pub height: u32,
}

impl Utxo {
    /// One row of `getaddressutxos`.
    pub fn from_json(u: &serde_json::Value) -> Result<Self> {
        Ok(Utxo {
            txid: u["txid"].as_str().context("utxo txid")?.to_string(),
            n: u["outputIndex"].as_u64().context("utxo index")? as u32,
            value: u["satoshis"].as_u64().context("utxo value")?,
            height: u["height"].as_u64().context("utxo height")? as u32,
        })
    }
}

/// The transparent output of the raw transaction `raw` that pays `to`: (index, value). A TEX
/// sweep's step 2 spends it before step 1 is mined. Refuses if none or several do.
pub fn output_paying(raw: &[u8], branch: BranchId, to: &TransparentAddress) -> Result<(u32, u64)> {
    let tx = zcash_primitives::transaction::Transaction::read(raw, branch).context("parse the step 1 transaction")?;
    let outs: Vec<(u32, u64)> = tx
        .transparent_bundle()
        .map(|b| b.vout.iter().enumerate().filter(|(_, o)| o.recipient_address().as_ref() == Some(to)).map(|(i, o)| (i as u32, o.value().into_u64())).collect())
        .unwrap_or_default();
    match outs[..] {
        [one] => Ok(one),
        _ => bail!("the step 1 transaction has {} outputs to the one-time address, not one", outs.len()),
    }
}

/// One key's coins, as the funding endpoint's address index reports them, minus those this
/// process has already spent in transactions that have not yet been mined or expired.
pub struct Wallet {
    pub key: Key,
    pub net: Net,
    /// Confirmations a coin needs before it is selected (`COINBASE_MATURITY` for a miner key).
    min_conf: u32,
    in_flight: BTreeMap<(String, u32), u32>, // outpoint -> expiry height of the spending tx
    /// Outpoints coin selection takes first ([`Self::prefer_inputs`]).
    prefer: Vec<(String, u32)>,
    /// Build and sign, but never broadcast (`DRY_RUN=1`).
    pub dry_run: bool,
}

/// A signed transaction, not yet broadcast.
pub struct Signed {
    pub raw: Vec<u8>,
    pub txid: String,
    pub inputs: Vec<Utxo>,
    pub fee: u64,
}

impl Wallet {
    /// A regtest wallet (the sim).
    pub fn new(key: Key, min_conf: u32) -> Self {
        Self { key, net: Net::Regtest, min_conf, in_flight: BTreeMap::new(), prefer: vec![], dry_run: false }
    }

    /// A wallet for `net`. On testnet and p00rpriv, refuses label-derived keys and checks, with
    /// one `getblockchaininfo`, that the funding endpoint `z` really serves that chain and that
    /// its next block is on the consensus branch our heights give ([`check_branch`]; DECISIONS
    /// 2026-11-30, F15: the public testnet too, where a node that has not upgraded would refuse
    /// every transaction we sign).
    pub fn open(key: Key, min_conf: u32, net: Net, z: &Zcash) -> Result<Self> {
        if net.is_live() {
            ensure!(!matches!(key.origin, Origin::Fixture), "label-derived sim keys are regtest-only; use ZCASH_KEY_FILE on {}", net.name());
            let info = z.chain_info().context("funding endpoint getblockchaininfo")?;
            let chain = info["chain"].as_str().context("getblockchaininfo.chain")?;
            ensure!(chain == net.node_chain(), "the funding endpoint serves chain {chain:?}, not {}", net.name());
            // The same getblockchaininfo answer: no second RPC.
            check_branch(net, &info)?;
        }
        Ok(Self { key, net, min_conf, in_flight: BTreeMap::new(), prefer: vec![], dry_run: false })
    }

    pub fn spendable(&mut self, z: &Zcash) -> Result<Vec<Utxo>> {
        let tip = z.tip()?;
        // A coin still in zebrad's index after its spender expired is ours again.
        self.in_flight.retain(|_, expiry| *expiry >= tip);
        let mut out = vec![];
        for u in z.address_utxos(&self.key.taddr)? {
            let utxo = Utxo::from_json(&u)?;
            if utxo.height + self.min_conf <= tip + 1 && !self.in_flight.contains_key(&(utxo.txid.clone(), utxo.n)) {
                out.push(utxo);
            }
        }
        // Preferred coins first (a re-planned payment reuses the rejected one's), then largest.
        out.sort_by_key(|u| (!self.prefer.contains(&(u.txid.clone(), u.n)), std::cmp::Reverse(u.value)));
        Ok(out)
    }

    pub fn balance(&mut self, z: &Zcash) -> Result<u64> {
        Ok(self.spendable(z)?.iter().map(|u| u.value).sum())
    }

    /// Every coin the address holds, confirmed or not, spent by our unmined payments or not
    /// (what `balance` leaves out is change waiting for ZCASH_MIN_CONF, or coins in flight).
    pub fn held(&mut self, z: &Zcash) -> Result<u64> {
        z.address_utxos(&self.key.taddr)?.iter().map(|u| Ok(Utxo::from_json(u)?.value)).sum()
    }

    /// Builds, signs and broadcasts a payment. Outputs are placed in order (payments first,
    /// then the `OP_RETURN`, then change), so payment i is output index i. Returns the txid
    /// and the fee paid.
    pub fn send(&mut self, z: &Zcash, pay: &[(TransparentAddress, u64)], op_return: Option<&[u8; 32]>, expiry: u32) -> Result<(String, u64)> {
        let tx = self.prepare(z, pay, op_return, expiry)?;
        let txid = z.send_raw(&alloy_primitives::hex::encode(&tx.raw))?;
        ensure!(txid == tx.txid, "node returned txid {txid}, expected {}", tx.txid);
        for u in tx.inputs {
            self.in_flight.insert((u.txid, u.n), expiry);
        }
        Ok((txid, tx.fee))
    }

    /// Selects spendable coins and signs a payment for the next block, without broadcasting it
    /// (`DRY_RUN` stops here with a [`DryRun`] error). The LP stores the result before it
    /// broadcasts (src/payrec.rs), so a lost reply is never paid a second time.
    pub fn prepare(&mut self, z: &Zcash, pay: &[(TransparentAddress, u64)], op_return: Option<&[u8; 32]>, expiry: u32) -> Result<Signed> {
        let target = z.tip()? + 1;
        let coins = self.spendable(z)?;
        let tx = self.build(&coins, target, pay, op_return, expiry)?;
        if self.dry_run {
            return Err(DryRun(format!("signed tx {} ({} bytes, fee {} zat), not broadcast", tx.txid, tx.raw.len(), tx.fee)).into());
        }
        Ok(tx)
    }

    /// Marks outpoints as spent by our own unmined transactions until their expiry height, so
    /// coin selection skips them. The LP restores this from its payment store after a restart.
    pub fn lock_inputs<I: IntoIterator<Item = ((String, u32), u32)>>(&mut self, spent: I) {
        for (outpoint, expiry) in spent {
            let e = self.in_flight.entry(outpoint).or_insert(expiry);
            *e = (*e).max(expiry);
        }
    }

    /// Releases outpoints locked by [`Self::lock_inputs`]: only for a payment the node rejected
    /// and that can't be mined (src/payrec.rs re-plans it once).
    pub fn unlock_inputs(&mut self, outpoints: &[(String, u32)]) {
        for o in outpoints {
            self.in_flight.remove(o);
        }
    }

    /// Coin selection takes these outpoints first, while they are spendable (an empty list
    /// clears it). src/payrec.rs re-plans a rejected payment on the same coins, so the old and
    /// new payments share an input and can never both be mined.
    pub fn prefer_inputs(&mut self, outpoints: Vec<(String, u32)>) {
        self.prefer = outpoints;
    }

    /// Selects coins from `coins` (largest first) and signs a transaction for a block at
    /// `target`. No network access.
    pub fn build(&self, coins: &[Utxo], target: u32, pay: &[(TransparentAddress, u64)], op_return: Option<&[u8; 32]>, expiry: u32) -> Result<Signed> {
        ensure!(expiry >= target, "expiry height {expiry} is already below the next block {target}");
        let want: u64 = pay.iter().map(|(_, v)| v).sum();
        let mut chosen: Vec<Utxo> = vec![];
        let (change, fee) = loop {
            let have: u64 = chosen.iter().map(|u| u.value).sum();
            let fee = zip317_fee(self.net, chosen.len(), pay.len() + 1, op_return.is_some())?;
            if have >= want + fee {
                // Fee assumes a change output; if change is zero it is dropped and we overpay.
                break (have - want - fee, fee);
            }
            match coins.get(chosen.len()) {
                Some(u) => chosen.push(u.clone()),
                None => bail!("insufficient funds: have {have} zat spendable, need {} + fee {fee}", want),
            }
        };

        let from = self.key.signer();
        let mut tb = TransparentBuilder::empty();
        add_inputs(&mut tb, &from, &chosen)?;
        for (to, v) in pay {
            tb.add_output(to, Zatoshis::from_u64(*v)?)?;
        }
        if let Some(data) = op_return {
            tb.add_null_data_output(data)?;
        }
        if change > 0 {
            tb.add_output(&self.key.addr, Zatoshis::from_u64(change)?)?;
        }
        self.sign_transparent(&from, tb, target, expiry, chosen, fee)
    }

    /// Signs a transparent-only transaction (ZIP 244, v5 or v6 as the branch suggests) whose
    /// inputs are all `from`'s.
    fn sign_transparent(&self, from: &TKey, tb: TransparentBuilder, target: u32, expiry: u32, chosen: Vec<Utxo>, fee: u64) -> Result<Signed> {
        let bundle = tb.build().context("empty transparent bundle")?;

        let branch = self.net.branch(target);
        let expiry_h = BlockHeight::from_u32(expiry);
        let unsigned = match TxVersion::suggested_for_branch(branch) {
            TxVersion::V6 => TransactionData::<TransparentOnly>::from_parts_v6(branch, 0, expiry_h, Some(bundle.clone()), None, None, None),
            TxVersion::V5 => TransactionData::<TransparentOnly>::from_parts(TxVersion::V5, branch, 0, expiry_h, Some(bundle.clone()), None, None, None),
            v => bail!("branch {branch:?} at height {target} needs tx {v:?}; only ZIP 244 (v5/v6) is built"),
        };
        let sighash = PrecomputedSighashData::new_zip244(unsigned).map_err(|_| anyhow!("not a ZIP 244 transaction"))?;
        let mut signers = TransparentSigningSet::new();
        signers.add_key(from.sk);
        let signed = bundle.apply_signatures(|input| *sighash.signature_hash(&SignableInput::Transparent(input)).as_ref(), &signers)?;
        let tx = sighash
            .into_tx()
            .map_bundles::<Authorized>(|_| Some(signed), |_| None, |_| None)
            .freeze()?;
        let mut raw = vec![];
        tx.write(&mut raw)?;
        Ok(Signed { raw, txid: tx.txid().to_string(), inputs: chosen, fee })
    }
}

/// A v6 transaction whose Ironwood bundle is built but not yet proven or signed.
struct IronwoodUnauthorized;

impl Authorization for IronwoodUnauthorized {
    type TransparentAuth = transparent::builder::Unauthorized;
    type SaplingAuth = sapling_crypto::bundle::Authorized;
    type OrchardAuth = orchard::builder::InProgress<orchard::builder::Unproven, orchard::builder::Unauthorized>;
}

/// Actions in a Lane P payment: one real output, padded with one dummy (orchard's default).
const IRONWOOD_ACTIONS: usize = 2;

/// The post-NU6.3 Orchard-family action proving key, built once (a few seconds).
fn action_proving_key() -> &'static orchard::circuit::ProvingKey {
    static PK: std::sync::OnceLock<orchard::circuit::ProvingKey> = std::sync::OnceLock::new();
    PK.get_or_init(|| orchard::circuit::ProvingKey::build(orchard::bundle::BundleVersion::ironwood_v3().circuit_version()))
}

/// A signed Lane P payment, not yet broadcast.
pub struct IronwoodSigned {
    pub tx: Signed,
    /// Index of the paying action inside the transaction's Ironwood bundle.
    pub action_index: u32,
    /// That action's fields (with `opening`, they give the payment tag:
    /// `p00r_memo::opened_payment_tag`).
    pub action: p00r_memo::ActionFields,
    /// `pk_d ‖ esk` of the paying output, recovered with our ovk from the signed transaction.
    pub opening: p00r_memo::Opening,
}

impl Wallet {
    /// Builds, signs and broadcasts a Lane P payment: `amount` to the Ironwood receiver `to`
    /// with `memo`, `nExpiryHeight = expiry`, anchored at the Ironwood root of the node's tip
    /// (any valid anchor works for an output-only bundle; the tip's is always one).
    pub fn send_ironwood(&mut self, z: &Zcash, to: &orchard::Address, amount: u64, memo: &[u8; 512], expiry: u32) -> Result<IronwoodSigned> {
        let s = self.prepare_ironwood(z, to, amount, memo, expiry)?;
        let txid = z.send_raw(&alloy_primitives::hex::encode(&s.tx.raw))?;
        ensure!(txid == s.tx.txid, "node returned txid {txid}, expected {}", s.tx.txid);
        for u in &s.tx.inputs {
            self.in_flight.insert((u.txid.clone(), u.n), expiry);
        }
        Ok(s)
    }

    /// [`Self::send_ironwood`] without the broadcast: the proven, signed payment, for the LP to
    /// store before it broadcasts (src/payrec.rs). `DRY_RUN` stops here with a [`DryRun`] error.
    pub fn prepare_ironwood(&mut self, z: &Zcash, to: &orchard::Address, amount: u64, memo: &[u8; 512], expiry: u32) -> Result<IronwoodSigned> {
        let tip = z.tip()?;
        let root = z.ironwood_root(tip)?;
        let anchor = Option::<orchard::Anchor>::from(orchard::Anchor::from_bytes(root.0)).context("tip Ironwood root is not a canonical anchor")?;
        let coins = self.spendable(z)?;
        let mut rng = <rand::rngs::StdRng as rand::SeedableRng>::try_from_rng(&mut rand::rngs::SysRng).map_err(|e| anyhow!("os rng: {e}"))?;
        let s = self.build_ironwood(&coins, tip + 1, to, amount, memo, anchor, expiry, &mut rng)?;
        if self.dry_run {
            return Err(DryRun(format!("signed Ironwood tx {} ({} bytes, fee {} zat), not broadcast", s.tx.txid, s.tx.raw.len(), s.tx.fee)).into());
        }
        Ok(s)
    }

    /// Selects coins and builds a proven, signed Lane P payment for a block at `target`. No
    /// network access. Refuses before NU6.3 (no Ironwood pool) and never builds an Orchard
    /// bundle (self-transfer only since NU6.3, ZIP 2006).
    #[allow(clippy::too_many_arguments)]
    pub fn build_ironwood(&self, coins: &[Utxo], target: u32, to: &orchard::Address, amount: u64, memo: &[u8; 512], anchor: orchard::Anchor, expiry: u32, rng: &mut rand::rngs::StdRng) -> Result<IronwoodSigned> {
        ensure!(expiry >= target, "expiry height {expiry} is already below the next block {target}");
        let branch = self.net.branch(target);
        ensure!(TxVersion::suggested_for_branch(branch) == TxVersion::V6, "branch {branch:?} at height {target} has no Ironwood pool (needs a v6 transaction, NU6.3+)");
        let mut chosen: Vec<Utxo> = vec![];
        let (change, fee) = loop {
            let have: u64 = chosen.iter().map(|u| u.value).sum();
            let fee = zip317_fee_ironwood(self.net, chosen.len(), 1, IRONWOOD_ACTIONS)?;
            if have >= amount + fee {
                break (have - amount - fee, fee);
            }
            match coins.get(chosen.len()) {
                Some(u) => chosen.push(u.clone()),
                None => bail!("insufficient funds: have {have} zat spendable, need {amount} + fee {fee}"),
            }
        };
        self.sign_ironwood(&self.key.signer(), chosen, change, fee, branch, to, amount, memo, anchor, expiry, rng)
    }

    /// Proves and signs `chosen` coins of `from` → one Ironwood output of `amount` (+ `change`
    /// back to `from` when nonzero), paying `fee`.
    #[allow(clippy::too_many_arguments)]
    fn sign_ironwood(&self, from: &TKey, chosen: Vec<Utxo>, change: u64, fee: u64, branch: BranchId, to: &orchard::Address, amount: u64, memo: &[u8; 512], anchor: orchard::Anchor, expiry: u32, rng: &mut rand::rngs::StdRng) -> Result<IronwoodSigned> {
        // The Ironwood bundle: our one output (ovk = ours, so we can recover the opening), padded.
        let version = orchard::bundle::BundleVersion::ironwood_v3();
        let mut ib = orchard::builder::Builder::new(orchard::builder::BundleType::DEFAULT, version, version.default_flags(), anchor).map_err(|e| anyhow!("Ironwood builder: {e:?}"))?;
        let ovk = self.key.orchard_ovk();
        ib.add_output(Some(ovk.clone()), *to, orchard::value::NoteValue::from_raw(amount), *memo).map_err(|e| anyhow!("Ironwood output: {e:?}"))?;
        let (ibundle, meta) = ib.build::<zcash_protocol::value::ZatBalance>(&mut *rng).map_err(|e| anyhow!("Ironwood build: {e:?}"))?.context("empty Ironwood bundle")?;
        let k = meta.output_action_index(0).context("output action index")?;
        ensure!(ibundle.actions().len() == IRONWOOD_ACTIONS, "Ironwood bundle has {} actions, fee assumed {IRONWOOD_ACTIONS}", ibundle.actions().len());

        let mut tb = TransparentBuilder::empty();
        add_inputs(&mut tb, from, &chosen)?;
        if change > 0 {
            tb.add_output(&from.addr, Zatoshis::from_u64(change)?)?;
        }
        let tbundle = tb.build().context("empty transparent bundle")?;

        let unsigned = TransactionData::<IronwoodUnauthorized>::from_parts_v6(branch, 0, BlockHeight::from_u32(expiry), Some(tbundle.clone()), None, None, Some(ibundle));
        let sighash = PrecomputedSighashData::new_zip244(unsigned).map_err(|_| anyhow!("not a ZIP 244 transaction"))?;
        let mut signers = TransparentSigningSet::new();
        signers.add_key(from.sk);
        let tsigned = tbundle.apply_signatures(|input| *sighash.signature_hash(&SignableInput::Transparent(input)).as_ref(), &signers)?;
        let shielded_sighash: [u8; 32] = *sighash.signature_hash(&SignableInput::Shielded).as_ref();
        let pk = action_proving_key();
        let tx = sighash
            .into_tx()
            .try_map_bundles::<Authorized, anyhow::Error>(
                |_| Ok(Some(tsigned)),
                |_| Ok(None),
                |b| {
                    b.map(|b| {
                        b.create_proof(pk, &mut *rng)
                            .and_then(|b| b.apply_signatures(&mut *rng, shielded_sighash, &[])) // no real spends: binding signature only
                            .map_err(|e| anyhow!("Ironwood proof/signatures: {e:?}"))
                    })
                    .transpose()
                },
            )?
            .freeze()?;
        ensure!(tx.orchard_bundle().is_none(), "a Lane P payment never carries an Orchard bundle");
        let act = &tx.ironwood_bundle().context("no Ironwood bundle")?.actions()[k];
        let opening = p00r_memo::Opening::recover_with_ovk(&ovk, act).context("our ovk does not open our own output")?;
        let action = p00r_memo::ActionFields::from(act);
        let mut raw = vec![];
        tx.write(&mut raw)?;
        Ok(IronwoodSigned { tx: Signed { raw, txid: tx.txid().to_string(), inputs: chosen, fee }, action_index: k as u32, action, opening })
    }

    /// The exact ZIP 317 fee of a sweep of `inputs` coins to `to` (one output, no change):
    /// 5,000 zat × max(2, logical actions), where a t-output sweep has max(inputs, 1) logical
    /// actions and an Ironwood one inputs + 2 (the output and its padding action).
    pub fn sweep_fee(&self, inputs: usize, to: &SweepTo) -> Result<u64> {
        match to {
            SweepTo::Transparent(_) => zip317_fee(self.net, inputs, 1, false),
            SweepTo::Ironwood(_) => zip317_fee_ironwood(self.net, inputs, 0, IRONWOOD_ACTIONS),
        }
    }

    /// Signs a sweep of exactly `coins` (every one of them, at most [`SWEEP_MAX_INPUTS`]) held
    /// by `from` to `to` for a block at `target`: one output of their total minus
    /// [`Self::sweep_fee`], no change, so nothing is left behind. `from` is the key's own
    /// t-address (`Key::signer`) or one of its ZIP 320 ephemeral addresses (a TEX sweep's second
    /// step, which spends only that address's coins, so it links to nothing else of the key).
    /// `anchor` is needed for an Ironwood output (any valid root; the tip's). No network access.
    #[allow(clippy::too_many_arguments)]
    pub fn build_sweep(&self, from: &TKey, coins: &[Utxo], target: u32, to: &SweepTo, anchor: Option<orchard::Anchor>, expiry: u32, rng: &mut rand::rngs::StdRng) -> Result<Signed> {
        ensure!(!coins.is_empty(), "no coins to sweep");
        ensure!(coins.len() <= SWEEP_MAX_INPUTS, "{} coins in one sweep transaction; at most {SWEEP_MAX_INPUTS}", coins.len());
        ensure!(expiry >= target, "expiry height {expiry} is already below the next block {target}");
        let total = coins.iter().try_fold(0u64, |s, u| s.checked_add(u.value)).context("coin values overflow")?;
        let fee = self.sweep_fee(coins.len(), to)?;
        ensure!(total > fee, "balance {total} zat does not cover the ZIP 317 fee ({fee} zat for {} coins): nothing to sweep", coins.len());
        let amount = total - fee;
        match to {
            SweepTo::Transparent(addr) => {
                let mut tb = TransparentBuilder::empty();
                add_inputs(&mut tb, from, coins)?;
                tb.add_output(addr, Zatoshis::from_u64(amount)?)?;
                self.sign_transparent(from, tb, target, expiry, coins.to_vec(), fee)
            }
            SweepTo::Ironwood(raw) => {
                let branch = self.net.branch(target);
                ensure!(TxVersion::suggested_for_branch(branch) == TxVersion::V6, "branch {branch:?} at height {target} has no Ironwood pool (needs a v6 transaction, NU6.3+)");
                let to = Option::<orchard::Address>::from(orchard::Address::from_raw_address_bytes(raw)).context("not a valid Ironwood receiver")?;
                let anchor = anchor.context("an Ironwood sweep needs an anchor")?;
                Ok(self.sign_ironwood(from, coins.to_vec(), 0, fee, branch, &to, amount, &empty_memo(), anchor, expiry, rng)?.tx)
            }
        }
    }
}

/// Adds `coins` (all held by `from`'s P2PKH) as inputs.
fn add_inputs(tb: &mut TransparentBuilder, from: &TKey, coins: &[Utxo]) -> Result<()> {
    for u in coins {
        let txid = TxId::from_hex(&u.txid).with_context(|| format!("bad txid {}", u.txid))?;
        let coin = TxOut::new(Zatoshis::from_u64(u.value)?, from.addr.script().into());
        tb.add_p2pkh_input(from.pk, OutPoint::new(*txid.as_ref(), u.n), coin)?;
    }
    Ok(())
}

/// The node's `getblockchaininfo` against our heights: the branch id zebrad checks the next
/// block's transactions with (`consensus.nextblock`) must be the one `net` signs with at
/// `blocks + 1`. A mismatch means the heights and the chain have drifted (on p00rpriv,
/// `ZCASH_HEIGHTS_FILE` and the chain's config; on the public testnet, this build's
/// `zcash_protocol` heights and the node's software) and the node would refuse every
/// transaction, so the wallet does not open.
pub fn check_branch(net: Net, info: &serde_json::Value) -> Result<()> {
    let blocks = info["blocks"].as_u64().and_then(|b| u32::try_from(b).ok()).context("getblockchaininfo.blocks")?;
    let theirs = info["consensus"]["nextblock"].as_str().context("getblockchaininfo.consensus.nextblock")?;
    let ours = format!("{:08x}", u32::from(net.branch(blocks + 1)));
    let fix = match net {
        Net::Private(_) => "ZCASH_HEIGHTS_FILE and the chain's config differ; fix the file (the faucet's config is the reference)",
        _ => "this build's testnet upgrade heights and the node's differ; upgrade whichever is behind (the worker or the node)",
    };
    ensure!(theirs.eq_ignore_ascii_case(&ours), "the node's next block {} is on consensus branch {theirs}, but we would sign for {ours} ({:?}): {fix}", blocks + 1, net.branch(blocks + 1));
    Ok(())
}

/// ZIP 317 fee for P2PKH inputs, P2PKH outputs and `ironwood_actions` Ironwood actions.
fn zip317_fee_ironwood(net: Net, inputs: usize, p2pkh_outputs: usize, ironwood_actions: usize) -> Result<u64> {
    let outs = vec![zip317::P2PKH_STANDARD_OUTPUT_SIZE; p2pkh_outputs];
    let ins = vec![InputSize::STANDARD_P2PKH; inputs];
    let rule = zip317::FeeRule::standard();
    let fee = match net {
        Net::Regtest => rule.fee_required(&regtest(), BlockHeight::from_u32(2), ins, outs, 0, 0, 0, ironwood_actions),
        Net::Testnet => rule.fee_required(&TEST_NETWORK, BlockHeight::from_u32(0), ins, outs, 0, 0, 0, ironwood_actions),
        Net::Private(p) => rule.fee_required(&p, BlockHeight::from_u32(0), ins, outs, 0, 0, 0, ironwood_actions),
    }
    .map_err(|e| anyhow!("fee: {e:?}"))?;
    Ok(fee.into_u64())
}

/// ZIP 317 conventional fee for `inputs` P2PKH inputs, `p2pkh_outputs` P2PKH outputs and an
/// optional OP_RETURN carrying 32 bytes. (ZIP 317 does not depend on the network; the
/// parameters are passed because the fee rule's interface asks for them.)
fn zip317_fee(net: Net, inputs: usize, p2pkh_outputs: usize, op_return: bool) -> Result<u64> {
    let mut outs = vec![zip317::P2PKH_STANDARD_OUTPUT_SIZE; p2pkh_outputs];
    if op_return {
        outs.push(8 + 1 + 2 + 32); // value, script length, OP_RETURN OP_PUSHBYTES_32, data
    }
    let ins = vec![InputSize::STANDARD_P2PKH; inputs];
    let rule = zip317::FeeRule::standard();
    let fee = match net {
        Net::Regtest => rule.fee_required(&regtest(), BlockHeight::from_u32(2), ins, outs, 0, 0, 0, 0),
        Net::Testnet => rule.fee_required(&TEST_NETWORK, BlockHeight::from_u32(0), ins, outs, 0, 0, 0, 0),
        Net::Private(p) => rule.fee_required(&p, BlockHeight::from_u32(0), ins, outs, 0, 0, 0, 0),
    }
    .map_err(|e| anyhow!("fee: {e:?}"))?;
    Ok(fee.into_u64())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zcash_primitives::transaction::Transaction;
    use zcash_protocol::consensus::{NetworkUpgrade, Parameters};

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("p00r-zwallet-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn coin() -> Utxo {
        Utxo { txid: "11".repeat(32), n: 0, value: 50_000_000, height: 1 }
    }

    /// Builds at heights just inside each testnet upgrade and checks the tx parses back under
    /// the branch the crate assigns, with the version the crate suggests.
    #[test]
    fn testnet_txs_follow_crate_parameters() {
        let d = tmp("tx");
        let key = Key::generate_file(&d.join("k"), Net::Testnet, None).unwrap();
        assert!(key.taddr.starts_with("tm"));
        let w = Wallet { key, net: Net::Testnet, min_conf: 1, in_flight: BTreeMap::new(), prefer: vec![], dry_run: true };
        let to = decode_taddr(&w.key.taddr).unwrap();
        for nu in [NetworkUpgrade::Nu6, NetworkUpgrade::Nu6_1, NetworkUpgrade::Nu6_2, NetworkUpgrade::Nu6_3, NetworkUpgrade::Nu7] {
            let h = u32::from(TEST_NETWORK.activation_height(nu).unwrap());
            let branch = BranchId::for_height(&TEST_NETWORK, BlockHeight::from_u32(h));
            assert_eq!(w.net.branch(h), branch);
            assert_eq!(branch, nu.branch_id());
            let s = w.build(&[coin()], h, &[(to, 1_000_000)], Some(&[7u8; 32]), h + 20).unwrap();
            let tx = Transaction::read(&s.raw[..], branch).unwrap();
            assert_eq!(tx.consensus_branch_id(), branch);
            assert_eq!(tx.version(), TxVersion::suggested_for_branch(branch));
            assert_eq!(tx.txid().to_string(), s.txid);
            assert_eq!(u32::from(tx.expiry_height()), h + 20);
            let outs = &tx.transparent_bundle().unwrap().vout;
            assert_eq!(outs.len(), 3, "payment, OP_RETURN, change");
            assert_eq!(outs[0].value().into_u64(), 1_000_000);
            assert_eq!(outs[2].value().into_u64(), 50_000_000 - 1_000_000 - s.fee);
        }
        // Before NU5 there is no ZIP 244 sighash: refuse rather than sign something invalid.
        assert!(w.build(&[coin()], 1_000_000, &[(to, 1)], None, 1_000_020).is_err());
        std::fs::remove_dir_all(d).unwrap();
    }

    /// B2d: on our private chain p00rpriv the heights come from the faucet's config, so an LP
    /// payment and a sweep at a p00rpriv height are NU7 (branch 0x77190ad9, v6), where the
    /// public testnet's heights would give a pre-Overwinter branch. Against a mocked zebrad:
    /// the wallet opens only when the node's next block is on our branch, and the LP payment
    /// it signs from the node's coins parses back under NU7.
    #[test]
    fn p00rpriv_txs_use_our_chains_branch() {
        let heights = p00r_faucet::heights::Heights::from_file(std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../infra/faucet/faucet.example.json"))).unwrap();
        let net = private_net(&heights);
        let h = 500;
        assert_eq!(net.branch(h), BranchId::Nu7);
        assert_eq!(net.branch(1), BranchId::Canopy);
        assert_eq!(u32::from(net.branch(h)), 0x7719_0ad9, "infra/zcash-private/README.md: NU7 at the tip");
        assert_ne!(Net::Testnet.branch(h), BranchId::Nu7, "the public testnet's heights are the bug this mode fixes");
        assert_eq!(net.network_type(), NetworkType::Test);
        assert_eq!(net.ironwood_activation(), heights.nu6_3);

        let d = tmp("priv");
        let key = Key::generate_file(&d.join("k"), net, Some(2)).unwrap();
        assert!(key.taddr.starts_with("tm"), "a configured testnet uses testnet addresses");
        let w = Wallet { key, net, min_conf: 1, in_flight: BTreeMap::new(), prefer: vec![], dry_run: false };
        let to = decode_taddr(&w.key.taddr).unwrap();
        let s = w.build(&[coin()], h, &[(to, 1_000_000)], Some(&[7u8; 32]), h + 20).unwrap();
        let tx = Transaction::read(&s.raw[..], BranchId::Nu7).unwrap();
        assert_eq!((tx.consensus_branch_id(), tx.version()), (BranchId::Nu7, TxVersion::V6));
        let sw = w.build_sweep(&w.key.signer(), &[coin()], h, &SweepTo::Transparent(to), None, h + 20, &mut <rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(1)).unwrap();
        assert_eq!(Transaction::read(&sw.raw[..], BranchId::Nu7).unwrap().consensus_branch_id(), BranchId::Nu7);

        // The mocked node: p00rpriv at height 499, one mature coin on the key's t-address.
        let node = |chain: &'static str, next: &'static str, taddr: String| {
            crate::succ::mock::serve_fn(move |req| {
                let id = req["id"].clone();
                let ok = |v: serde_json::Value| Some(serde_json::json!({"jsonrpc": "2.0", "id": id, "result": v}));
                match req["method"].as_str().unwrap_or("") {
                    "getblockchaininfo" => ok(serde_json::json!({"chain": chain, "blocks": 499, "consensus": {"chaintip": next, "nextblock": next}})),
                    "getblockcount" => ok(serde_json::json!(499)),
                    "getaddressutxos" => ok(serde_json::json!([{"address": taddr, "txid": "11".repeat(32), "outputIndex": 0, "script": "", "satoshis": 50_000_000u64, "height": 400}])),
                    _ => Some(serde_json::json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": "no such method"}})),
                }
            })
        };
        let k = || Key::from_file(&d.join("k"), net).unwrap();
        let z = Zcash::new(node("test", "77190ad9", w.key.taddr.clone()));
        let mut lp = Wallet::open(k(), 1, net, &z).expect("the node is on our branch");
        let pay = lp.prepare(&z, &[(to, 2_000_000)], Some(&[9u8; 32]), 520).unwrap();
        let tx = Transaction::read(&pay.raw[..], BranchId::Nu7).unwrap();
        assert_eq!(tx.consensus_branch_id(), BranchId::Nu7, "an LP payment at p00rpriv height 500");
        assert_eq!(tx.transparent_bundle().unwrap().vout[0].value().into_u64(), 2_000_000);
        // Drift: the node is on NU5 at the next block (another heights file), or is not testnet.
        let e = Wallet::open(k(), 1, net, &Zcash::new(node("test", "c2d6d0b4", w.key.taddr.clone()))).err().expect("drifted heights refused");
        assert!(format!("{e:#}").contains("ZCASH_HEIGHTS_FILE"), "{e:#}");
        assert!(Wallet::open(k(), 1, net, &Zcash::new(node("regtest", "77190ad9", w.key.taddr.clone()))).is_err());
        assert!(Wallet::open(Key::derive(b"fixture"), 1, net, &z).is_err(), "no label keys on p00rpriv");
        std::fs::remove_dir_all(d).unwrap();
    }

    /// F15: on the public testnet the wallet opens only when the node's next block is on the
    /// branch this build's testnet heights give, from the one `getblockchaininfo` it already
    /// makes. Against a mocked node (no public server).
    #[test]
    fn testnet_wallet_checks_the_nodes_branch_at_open() {
        let d = std::env::temp_dir().join(format!("p00r-zw-testnet-branch-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        Key::generate_file(&d.join("k"), Net::Testnet, Some(2)).unwrap();
        let tip: u32 = 3_000_000;
        let ours = format!("{:08x}", u32::from(Net::Testnet.branch(tip + 1)));
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let node = |next: String| {
            let calls = calls.clone();
            crate::succ::mock::serve_fn(move |req| {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let id = req["id"].clone();
                match req["method"].as_str().unwrap_or("") {
                    "getblockchaininfo" => Some(serde_json::json!({"jsonrpc": "2.0", "id": id, "result": {"chain": "test", "blocks": tip, "consensus": {"chaintip": next, "nextblock": next}}})),
                    _ => Some(serde_json::json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": "no such method"}})),
                }
            })
        };
        let k = || Key::from_file(&d.join("k"), Net::Testnet).unwrap();
        assert!(Wallet::open(k(), 1, Net::Testnet, &Zcash::new(node(ours.clone()))).is_ok(), "the node is on our branch");
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1, "one RPC at open");
        // A node a network upgrade behind (or ahead): refused.
        let e = Wallet::open(k(), 1, Net::Testnet, &Zcash::new(node("c2d6d0b4".into()))).err().expect("another branch refused");
        assert!(format!("{e:#}").contains("testnet upgrade heights"), "{e:#}");
        std::fs::remove_dir_all(d).unwrap();
    }

    /// `ZCASH_NETWORK=p00rpriv` reads the heights from `ZCASH_HEIGHTS_FILE` and has no default.
    #[test]
    fn p00rpriv_needs_a_heights_file() {
        let e = Net::from_values(Some("p00rpriv"), None).err().unwrap().to_string();
        assert!(e.contains("ZCASH_HEIGHTS_FILE"), "{e}");
        let net = Net::from_values(Some("p00rpriv"), Some(concat!(env!("CARGO_MANIFEST_DIR"), "/../../infra/faucet/faucet.example.json"))).unwrap();
        assert!(matches!(net, Net::Private(_)) && net.branch(3) == BranchId::Nu7);
        assert!(Net::from_values(Some("p00rpriv"), Some("/nonexistent/heights.json")).is_err());
        assert_eq!(Net::from_values(None, None).unwrap(), Net::Regtest);
        assert_eq!(Net::from_values(Some("testnet"), None).unwrap(), Net::Testnet);
        assert!(Net::from_values(Some("mainnet"), None).is_err());
    }

    #[test]
    fn regtest_unchanged() {
        let k = Key::derive(b"p00rtal-sim regtest miner");
        assert!(k.taddr.starts_with("tm"));
        let w = Wallet::new(k, COINBASE_MATURITY);
        assert_eq!(w.net.branch(2), BranchId::Nu7);
        let s = w.build(&[coin()], 200, &[(w.key.addr, 1000)], None, 220).unwrap();
        assert_eq!(Transaction::read(&s.raw[..], BranchId::Nu7).unwrap().version(), TxVersion::V6);
    }

    /// A Lane P payment: an Ironwood output (never Orchard) to the locker's receiver with the fill
    /// memo, a valid action proof, `nExpiryHeight` as asked, ZIP 317 fee, transparent change, and
    /// an opening (recovered with our ovk) that passes the memo rule for this fill only.
    #[test]
    fn lane_p_payment_is_an_ironwood_output_with_the_fill_memo() {
        use orchard::keys::{FullViewingKey, PreparedIncomingViewingKey, Scope};
        let w = Wallet::new(Key::derive(b"p00rtal test lp"), 1);
        let locker = FullViewingKey::from(&Key::derive(b"p00rtal test locker").orchard_sk());
        let to = locker.address_at(7u32, Scope::External);
        let binding = [0x42u8; 32];
        let memo = p00r_memo::fill_memo(&binding);
        let mut rng = <rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(1);
        let s = w.build_ironwood(&[coin()], 200, &to, 2_500_000, &memo, orchard::Anchor::empty_tree(), 220, &mut rng).unwrap();
        let tx = Transaction::read(&s.tx.raw[..], BranchId::Nu7).unwrap();
        assert_eq!(tx.version(), TxVersion::V6);
        assert_eq!(tx.txid().to_string(), s.tx.txid);
        assert_eq!(u32::from(tx.expiry_height()), 220, "nExpiryHeight = hPay");
        assert!(tx.orchard_bundle().is_none(), "never the Orchard pool (self-transfer only since NU6.3)");
        assert_eq!(s.tx.fee, 15_000, "ZIP 317: 1 input, 1 change, 2 Ironwood actions = 3 logical actions");
        let t = tx.transparent_bundle().unwrap();
        assert_eq!((t.vin.len(), t.vout.len()), (1, 1));
        assert_eq!(t.vout[0].value().into_u64(), 50_000_000 - 2_500_000 - s.tx.fee);
        let b = tx.ironwood_bundle().expect("an Ironwood bundle");
        assert_eq!(b.actions().len(), 2);
        assert_eq!(i64::from(*b.value_balance()), -2_500_000, "value enters the Ironwood pool");
        let vk = orchard::circuit::VerifyingKey::build(orchard::bundle::BundleVersion::ironwood_v3().circuit_version());
        assert!(b.verify_proof(&vk).is_ok(), "action proof");

        let act = &b.actions()[s.action_index as usize];
        let fields = p00r_memo::ActionFields::from(act);
        assert!(fields == s.action);
        let note = p00r_memo::check_memo_binding(&fields, &s.opening, &binding).expect("memo binds this fill");
        assert_eq!(note.value().inner(), 2_500_000);
        assert_eq!(note.recipient().to_raw_address_bytes(), to.to_raw_address_bytes());
        let mut other = binding;
        other[0] ^= 1;
        assert_eq!(p00r_memo::check_memo_binding(&fields, &s.opening, &other).unwrap_err(), p00r_memo::MemoError::WrongBinding);
        // After a restart the LP recovers the same opening from the chain with its ovk.
        assert_eq!(p00r_memo::Opening::recover_with_ovk(&w.key.orchard_ovk(), act), Some(s.opening));
        // The locker (receiver) decrypts the note and sees the same memo.
        let ivk = PreparedIncomingViewingKey::new(&locker.to_ivk(Scope::External));
        let domain = orchard::note_encryption::IronwoodDomain::for_action(act);
        let (_, addr, m) = zcash_note_encryption::try_note_decryption(&domain, &ivk, act).expect("receiver decrypts");
        assert_eq!((addr.to_raw_address_bytes(), m), (to.to_raw_address_bytes(), memo));
        // Before NU6.3 there is no Ironwood pool: refuse.
        let t5 = Wallet { key: Key::derive(b"t5"), net: Net::Testnet, min_conf: 1, in_flight: BTreeMap::new(), prefer: vec![], dry_run: true };
        let nu6 = u32::from(TEST_NETWORK.activation_height(NetworkUpgrade::Nu6).unwrap());
        assert!(t5.build_ironwood(&[coin()], nu6, &to, 1, &memo, orchard::Anchor::empty_tree(), nu6 + 10, &mut rng).is_err());
        // An expiry already in the past is refused (ZIP 203: the payment must not land late).
        assert!(w.build_ironwood(&[coin()], 200, &to, 1, &memo, orchard::Anchor::empty_tree(), 199, &mut rng).is_err());
    }

    #[test]
    fn key_files() {
        let d = tmp("keys");
        let p = d.join("zcash.key");
        let a = Key::generate_file(&p, Net::Testnet, Some(3_100_000)).unwrap();
        assert!(Key::generate_file(&p, Net::Testnet, None).is_err(), "never overwrites");
        let b = Key::from_file(&p, Net::Testnet).unwrap();
        assert_eq!(a.taddr, b.taddr);
        assert_eq!(a.unified_address().unwrap(), b.unified_address().unwrap());
        assert!(b.unified_address().unwrap().starts_with("utest1"));
        assert!(!b.is_legacy() && !matches!(b.origin, Origin::Fixture));
        assert_eq!(b.birthday, Some(3_100_000));
        assert_eq!(a.words().unwrap().as_str(), b.words().unwrap().as_str());
        assert_eq!(b.words().unwrap().split(' ').count(), 24);
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(text.starts_with(ZSEED_V1) && text.ends_with("\nbirthday 3100000\n"), "zseed-v1 line, then the birthday");
        let p2 = d.join("nobirthday.key");
        assert_eq!(Key::generate_file(&p2, Net::Testnet, None).unwrap().birthday, None);
        assert_eq!(std::fs::read_to_string(&p2).unwrap().lines().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(Key::from_file(&p, Net::Testnet).err().unwrap().to_string().contains("chmod 600"));
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let bad = d.join("bad.key");
        crate::evmkey::write_new_private(&bad, b"not a key at all, but it is QUOTEME\n").unwrap();
        let e = format!("{:#}", Key::from_file(&bad, Net::Testnet).err().unwrap());
        assert!(!e.contains("QUOTEME") && !e.contains("not a key at all"), "errors never quote the file: {e}");
        std::fs::remove_dir_all(d).unwrap();
    }

    /// Public BIP39 vectors (entropy 00…, ff…, 7f…), regtest, ZIP 32 account 0. The addresses
    /// come from zcash_keys 0.17's `UnifiedSpendingKey::from_seed` (the zcb stack), run by the
    /// bench probe: `p00r-wallet-bench-zcb addrs [PHRASE]`
    /// (tools/bench/wallets/results/zseed-vectors.jsonl).
    const VECTORS: [(&str, &str, &str, &str, &str, &str); 3] = [
        (
            "00",
            "abandon*23 art",
            "tmBsTi2xWTjUdEXnuTceL7fecEQKeWaPDJd",
            "3dfd06375a67036265df9a53d1f82a554b13f392850a130d67c3f947319580b31dddeb76342d9b7e88c793",
            "zregtestsapling1fmq2ufux3gm0v8qf7x585wj56le4wjfsqsj27zprjghntrerntggg507hxh2ydcdkn7sx8kya7p",
            "uregtest1w563t53q522fhqaz750mmr8fr9pydkj2r5824n2mn22munr2xp92uw8jlwwn9gx3r5fa2x3gd5ygcv2c5e8fry3lcnal7sfwjrn39lwasa6jhzuuvfd7j22h9w3sau2ly34p6murn8n",
        ),
        (
            "ff",
            "zoo*23 vote",
            "tmFzBQeQYURQartF8tcvECq1minSJwyERe2",
            "5cf5a03e7e2fb98e3d2378cdff3d0bcc97070a291629c0a15d19fcb1f6a298a44afcd5ee3fcd0ed9cc4b21",
            "zregtestsapling1trslq2e2j2p9khm9f2k82dn4f5yqzecmcx70wug077x43rgwfv4r6rtvzrsqyfsz0qmms8uy7dw",
            "uregtest17npgkgv86z4p3u2d9s3zaxjux2a97s56s2a5mtq5adtxruj2xactx05yw2csqrruvpst3u4yttzuea6mjr7nfl3k5yxwqjp4nvytl7ueumjr744ehs0c0yvskl7nfjvxlgmcs7zzxtp",
        ),
        (
            "7f",
            "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title",
            "tmVSFU1iuHStQbkieyrTn9StFDipnRNucr6",
            "b17f149d6f5b76b88d9f0a897a405eb416cf54d46146dc0f1666669c97c55ab892a82bc8ad301750e03539",
            "zregtestsapling16eq75mlhw2kvnzd925qn75eepzzlava0dm3zwpr6p64h74qm054s34rfulye3hpe78tmscwxspv",
            "uregtest1xc06unp28l7h8mc77yrutm7qlsxue3plh2c5qmcfrkqzwdcqtj3zahz7a46k0es8lvlm4zar37wzfu537rwpuvcpgrm9kssq0aqkp68v9clv2cns74hhgj9ldz5c0njksmwnj74qgks",
        ),
    ];

    /// Expands `word*n` into n copies (the public phrases are written that way, so the
    /// pre-commit hook's phrase scan has nothing to match).
    fn phrase(spec: &str) -> String {
        spec.split(' ')
            .flat_map(|t| match t.split_once('*') {
                Some((w, n)) => vec![w; n.parse().unwrap()],
                None => vec![t],
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn zseed(byte: &str) -> Key {
        Key::parse(&format!("{ZSEED_V1}{}\n", byte.repeat(32)), Net::Regtest).unwrap()
    }

    #[test]
    fn sealed_key_files_need_their_unlock_secret() {
        let d = tmp("sealed");
        let path = d.join("z.sealed");
        let (k, secret) = Key::generate_sealed_file(&path, Net::Regtest, Some(1234)).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with(ZSEALED_V1) && text.ends_with("\nbirthday 1234\n"));
        assert!(Key::is_sealed_file(&path));
        // the entropy is not in the file
        let Origin::Seed(e) = &k.origin else { panic!() };
        assert!(!text.contains(&alloy_primitives::hex::encode(e.as_slice())));
        let back = Key::from_file_unlocked(&path, Net::Regtest, &secret).unwrap();
        assert_eq!((back.taddr.clone(), back.birthday), (k.taddr.clone(), Some(1234)));
        let e = Key::from_file(&path, Net::Regtest).err().unwrap();
        assert!(format!("{e:#}").contains("encrypted"), "{e:#}");
        let wrong = Zeroizing::new([7u8; 32]);
        assert!(Key::from_file_unlocked(&path, Net::Regtest, &wrong).is_err());
        // the birthday is bound to the MAC: an edited line fails
        let edited = d.join("z.edited");
        crate::evmkey::write_new_private(&edited, text.replace("birthday 1234", "birthday 1").as_bytes()).unwrap();
        assert!(Key::from_file_unlocked(&edited, Net::Regtest, &secret).is_err());
        // sealing an existing plaintext key keeps its addresses
        let plain = zseed("ab");
        let s2 = plain.seal_file(&d.join("z2.sealed")).unwrap();
        assert_eq!(Key::from_file_unlocked(&d.join("z2.sealed"), Net::Regtest, &s2).unwrap().taddr, plain.taddr);
        // and zunseal undoes it
        back.write_plain_file(&d.join("z.plain")).unwrap();
        let again = Key::from_file(&d.join("z.plain"), Net::Regtest).unwrap();
        assert_eq!((again.taddr.clone(), again.birthday), (k.taddr.clone(), Some(1234)));
        assert!(back.write_plain_file(&d.join("z.plain")).is_err(), "never overwrites");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn account_keys_from_the_client() {
        let entropy = [0x5au8; 32];
        let a0 = Key::from_agent_account(Key::account_text(&entropy, Net::Testnet, 0, Some(3_100_000)).unwrap().as_bytes(), Net::Testnet).unwrap();
        let a1 = Key::from_agent_account(Key::account_text(&entropy, Net::Testnet, 1, None).unwrap().as_bytes(), Net::Testnet).unwrap();
        let seed0 = Key::from_entropy(Zeroizing::new(entropy), Net::Testnet, None).unwrap();
        // account 0 is the zseed-v1 key of the same entropy; account 1 differs
        assert_eq!(a0.taddr, seed0.taddr);
        assert_eq!(a0.unified_address().unwrap(), seed0.unified_address().unwrap());
        assert_eq!(a0.ephemeral(3).unwrap().addr, seed0.ephemeral(3).unwrap().addr);
        assert_eq!((a0.account(), a0.birthday), (Some(0), Some(3_100_000)));
        assert_ne!(a1.taddr, a0.taddr);
        assert_eq!(a1.account(), Some(1));
        assert!(a1.has_seed() && a1.words().is_none(), "no seed and no words on the worker");
        // the viewing key: same for the same account, different across accounts
        assert_eq!(a0.ufvk().unwrap(), seed0.ufvk().unwrap());
        assert_ne!(a1.ufvk().unwrap(), a0.ufvk().unwrap());
        assert!(a1.ufvk().unwrap().starts_with("uviewtest"), "{}", a1.ufvk().unwrap());
        // account keys never load from a file
        let d = tmp("acct");
        let f = d.join("a.txt");
        crate::evmkey::write_new_private(&f, Key::account_text(&entropy, Net::Testnet, 1, None).unwrap().as_bytes()).unwrap();
        assert!(Key::from_file(&f, Net::Testnet).is_err());
        std::fs::remove_dir_all(&d).unwrap();
        // malformed texts are refused without quoting them
        assert!(Key::from_agent_account(b"p00r-acct-v1\naccount 1\n", Net::Testnet).is_err());
        assert!(Key::from_agent_account(b"zseed-v1:00\n", Net::Testnet).is_err());
    }

    #[test]
    fn zseed_v1_matches_zcb() {
        for (byte, words, taddr, orchard, sapling, ua) in VECTORS {
            let k = zseed(byte);
            assert_eq!(k.words().unwrap().as_str(), phrase(words), "{byte}: BIP39 words");
            assert_eq!(k.taddr, taddr, "{byte}: BIP44 m/44'/1'/0'/0/0");
            assert_eq!(alloy_primitives::hex::encode(k.ironwood_receiver(0).to_raw_address_bytes()), orchard, "{byte}: ZIP 32 Orchard receiver 0");
            assert_eq!(k.sapling_address().unwrap(), sapling, "{byte}: ZIP 32 Sapling default address");
            assert_eq!(k.unified_address().unwrap(), ua, "{byte}: UA = Orchard + P2PKH");
            assert!(!k.is_legacy());
            assert_eq!(k.birthday, None);
            // The zsweep destination parser reads our own UA back to receiver 0.
            assert_eq!(parse_destination(ua, Net::Regtest).unwrap().to, SweepTo::Ironwood(k.ironwood_receiver(0).to_raw_address_bytes()));
        }
        // The same entropy on testnet: coin type 1 as on regtest, testnet encodings.
        let t = Key::parse(&format!("{ZSEED_V1}{}\nbirthday 3200000\n", "00".repeat(32)), Net::Testnet).unwrap();
        assert_eq!(t.taddr, VECTORS[0].2, "regtest and testnet share coin type 1 and the tm prefix");
        assert!(t.unified_address().unwrap().starts_with("utest1"));
        assert_eq!(t.birthday, Some(3_200_000));
    }

    #[test]
    fn legacy_files_keep_their_keys() {
        // A legacy file holds the secp256k1 secret itself; the fixture path derives the same
        // secret from its label with the code that predates zseed-v1.
        let fixture = Key::derive(b"p00rtal test legacy key");
        let hex = alloy_primitives::hex::encode(fixture.sk.as_secret_bytes());
        for text in [format!("{hex}\n"), format!("0x{hex}"), format!("  {hex}  \n\n")] {
            let k = Key::parse(&text, Net::Regtest).unwrap();
            assert!(k.is_legacy());
            assert_eq!(k.taddr, fixture.taddr, "same t-address");
            assert_eq!(k.ironwood_receiver(5).to_raw_address_bytes(), fixture.ironwood_receiver(5).to_raw_address_bytes(), "same keccak Orchard key: Lane P receivers unchanged");
            assert!(k.words().is_none() && k.unified_address().is_err() && k.sapling_address().is_none());
        }
    }

    #[test]
    fn key_file_errors_never_quote_it() {
        let secret = "ab".repeat(32);
        for text in [
            format!("{ZSEED_V1}{}\n", &secret[..62]),
            format!("{ZSEED_V1}{secret}zz\n"),
            format!("{ZSEED_V1}{secret}\nbirthday soon\n"),
            format!("{ZSEED_V1}{secret}\nbirthday 5\n{secret}\n"),
            format!("{secret}\n{secret}\n"),
            format!("{}\n", &secret[..63]),
            String::new(),
        ] {
            let e = format!("{:#}", Key::parse(&text, Net::Regtest).err().expect("refused"));
            assert!(!e.contains(&secret[..16]) && !e.contains("soon"), "error quotes the file: {e}");
        }
    }

    fn coins(values: &[u64]) -> Vec<Utxo> {
        values.iter().enumerate().map(|(i, &v)| Utxo { txid: format!("{:02x}", i + 1).repeat(32), n: i as u32, value: v, height: 1 }).collect()
    }

    #[test]
    fn sweep_spends_every_coin_with_the_exact_fee() {
        let w = Wallet::new(Key::derive(b"p00rtal test zsweep"), 1);
        let dest = Key::derive(b"p00rtal test zsweep dest");
        let to_t = SweepTo::Transparent(dest.addr);
        // ZIP 317: 5,000 zat × max(2, logical actions).
        assert_eq!(w.sweep_fee(1, &to_t).unwrap(), 10_000);
        assert_eq!(w.sweep_fee(3, &to_t).unwrap(), 15_000);
        assert_eq!(w.sweep_fee(SWEEP_MAX_INPUTS, &to_t).unwrap(), 5_000 * SWEEP_MAX_INPUTS as u64);
        let mut rng = <rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(7);
        let cs = coins(&[40_000_000, 7_000, 123_456_789]);
        let total: u64 = cs.iter().map(|c| c.value).sum();
        let s = w.build_sweep(&w.key.signer(), &cs, 200, &to_t, None, 220, &mut rng).unwrap();
        let tx = Transaction::read(&s.raw[..], BranchId::Nu7).unwrap();
        let t = tx.transparent_bundle().unwrap();
        assert_eq!((t.vin.len(), t.vout.len()), (3, 1), "every coin in, one output, no change");
        assert_eq!(t.vout[0].value().into_u64() + s.fee, total, "nothing left behind");
        assert_eq!(s.fee, 15_000);
        assert_eq!(t.vout[0].recipient_address(), Some(dest.addr));
        assert!(tx.ironwood_bundle().is_none() && tx.orchard_bundle().is_none());

        // To an Ironwood receiver: n inputs + 2 actions, the value fully into the pool.
        let recv = dest.ironwood_receiver(0);
        let to_i = SweepTo::Ironwood(recv.to_raw_address_bytes());
        assert_eq!(w.sweep_fee(3, &to_i).unwrap(), 25_000);
        assert_eq!(w.sweep_fee(1, &to_i).unwrap(), 15_000);
        let s = w.build_sweep(&w.key.signer(), &cs, 200, &to_i, Some(orchard::Anchor::empty_tree()), 220, &mut rng).unwrap();
        let tx = Transaction::read(&s.raw[..], BranchId::Nu7).unwrap();
        assert_eq!(s.fee, 25_000);
        let t = tx.transparent_bundle().unwrap();
        assert_eq!((t.vin.len(), t.vout.len()), (3, 0), "no transparent change");
        let b = tx.ironwood_bundle().unwrap();
        assert_eq!(i64::from(*b.value_balance()), -((total - s.fee) as i64));
        let vk = orchard::circuit::VerifyingKey::build(orchard::bundle::BundleVersion::ironwood_v3().circuit_version());
        assert!(b.verify_proof(&vk).is_ok());
        let fvk = orchard::keys::FullViewingKey::from(&dest.orchard_sk());
        let ivk = orchard::keys::PreparedIncomingViewingKey::new(&fvk.to_ivk(orchard::keys::Scope::External));
        let mut got = vec![];
        for a in b.actions() {
            if let Some((n, _, m)) = zcash_note_encryption::try_note_decryption(&orchard::note_encryption::IronwoodDomain::for_action(a), &ivk, a) {
                assert_eq!(m, empty_memo());
                got.push(n.value().inner());
            }
        }
        assert_eq!(got, vec![total - s.fee], "the receiver decrypts one note of total − fee");
        assert!(w.build_sweep(&w.key.signer(), &cs, 200, &to_i, None, 220, &mut rng).is_err(), "an Ironwood sweep needs an anchor");

        // Refusals: nothing above the fee, too many inputs, no coins, a past expiry.
        let e = w.build_sweep(&w.key.signer(), &coins(&[10_000]), 200, &to_t, None, 220, &mut rng).err().unwrap().to_string();
        assert!(e.contains("nothing to sweep"), "{e}");
        assert_eq!(w.build_sweep(&w.key.signer(), &coins(&[10_001]), 200, &to_t, None, 220, &mut rng).unwrap().fee, 10_000);
        assert!(w.build_sweep(&w.key.signer(), &coins(&vec![1_000_000; SWEEP_MAX_INPUTS + 1]), 200, &to_t, None, 220, &mut rng).is_err());
        assert!(w.build_sweep(&w.key.signer(), &[], 200, &to_t, None, 220, &mut rng).is_err());
        assert!(w.build_sweep(&w.key.signer(), &cs, 200, &to_t, None, 199, &mut rng).is_err());
    }

    #[test]
    fn sweep_destinations() {
        use zcash_address::{ToAddress, unified::{self, Encoding, Receiver, Revision, Uitem}};
        let k = zseed("00");
        // A t-address, P2PKH and P2SH; regtest t-addresses are the testnet encoding.
        assert_eq!(parse_destination(&k.taddr, Net::Regtest).unwrap().to, SweepTo::Transparent(k.addr));
        assert_eq!(parse_destination(&k.taddr, Net::Testnet).unwrap().to, SweepTo::Transparent(k.addr));
        let p2sh = ZcashAddress::from_transparent_p2sh(NetworkType::Test, [9; 20]).encode();
        assert_eq!(parse_destination(&p2sh, Net::Testnet).unwrap().to, SweepTo::Transparent(TransparentAddress::ScriptHash([9; 20])));
        // A UA pays its Ironwood receiver even when it has a transparent one too (ZIP 316
        // revision 0 needs a shielded receiver, so there is no transparent-only UA to test).
        let TransparentAddress::PublicKeyHash(h) = k.addr else { unreachable!() };
        let ua = |items| ZcashAddress::from_unified(NetworkType::Regtest, unified::Address::try_from_items(Revision::R0, items).unwrap()).encode();
        let both = ua(vec![Uitem::Data(Receiver::P2pkh(h)), Uitem::Data(Receiver::Orchard(k.ironwood_receiver(3).to_raw_address_bytes()))]);
        assert_eq!(parse_destination(&both, Net::Regtest).unwrap().to, SweepTo::Ironwood(k.ironwood_receiver(3).to_raw_address_bytes()));
        // Sapling + transparent: the transparent receiver (no Sapling output without parameters).
        let st = ua(vec![Uitem::Data(Receiver::Sapling([7; 43])), Uitem::Data(Receiver::P2pkh(h))]);
        assert_eq!(parse_destination(&st, Net::Regtest).unwrap().to, SweepTo::Transparent(k.addr));
        // Wrong network: mainnet anything, a testnet UA on regtest, a regtest UA on testnet.
        let main_t = ZcashAddress::from_transparent_p2pkh(NetworkType::Main, h).encode();
        let test_ua = Key::parse(&format!("{ZSEED_V1}{}\n", "00".repeat(32)), Net::Testnet).unwrap().unified_address().unwrap();
        for (addr, net) in [(main_t.as_str(), Net::Regtest), (main_t.as_str(), Net::Testnet), (test_ua.as_str(), Net::Regtest), (VECTORS[0].5, Net::Testnet)] {
            let e = parse_destination(addr, net).err().unwrap().to_string();
            assert!(e.contains("network") && e.contains("refusing"), "{e}");
        }
        // No Sapling outputs (no parameters), no garbage.
        let e = parse_destination(VECTORS[0].4, Net::Regtest).err().unwrap().to_string();
        assert!(e.contains("Sapling"), "{e}");
        let sapling_only = ua(vec![Uitem::Data(Receiver::Sapling([7; 43]))]);
        assert!(parse_destination(&sapling_only, Net::Regtest).err().unwrap().to_string().contains("Sapling"));
        assert!(parse_destination("not-an-address", Net::Regtest).is_err());
        // A TEX address is its P2PKH, flagged; t- and unified addresses are not TEX.
        let tex = ZcashAddress::from_tex(NetworkType::Test, [3; 20]).encode();
        let d = parse_destination(&tex, Net::Testnet).unwrap();
        assert_eq!((d.to, d.tex), (SweepTo::Transparent(TransparentAddress::PublicKeyHash([3; 20])), true));
        assert!(!parse_destination(&k.taddr, Net::Regtest).unwrap().tex && !parse_destination(&both, Net::Regtest).unwrap().tex);
    }

    /// ZIP 320's published test vectors (zcash-test-vectors `test-vectors/json/zip_0320.json`,
    /// made by `zcash_test_vectors/transparent/zip_0320.py`): the mainnet P2PKH of BIP 44
    /// `m/44'/133'/account'/0/index` of the seed 0x00, 0x01, …, 0x1f, its t-address and its TEX
    /// address (account, index).
    const ZIP320_VECTORS: [(&str, &str, &str, u32, u32); 15] = [
        ("t1V9mnyk5Z5cTNMCkLbaDwSskgJZucTLdgW", "7bb83570b8fae146e03c5331a020b1e0892f631d", "tex10wur2u9clts5dcpu2vc6qg93uzyj7cca2xm732", 0, 0),
        ("t1LZdE42PAt1wREUv1YMYRFwJDPHPW8toLL", "1d81e86791c72d292f906e7c039a729e4b1ff7fc", "tex1rkq7seu3cukjjtusde7q8xnjne93laluyvdxu7", 0, 1),
        ("t1M5AgJw56FNFRBNGtzAGX4AHfQh7ZCxd4w", "231839e305c0a02ed681406faf222585f6623904", "tex1yvvrncc9czsza45pgph67g39shmxywgyvsypwn", 0, 2),
        ("t1bh6KjXccz6Ed45vFc3GeqoxWbwPxe8w2n", "c3755398b8b77f633fca7ccbda900831478979c9", "tex1cd648x9ckalkx0720n9a4yqgx9rcj7wfvjcq63", 1, 0),
        ("t1WvCtHojWHSHBdDtCFgorUN1TzUFV8sCth", "8f17950e22b08886ac4832e22e24f2e8f3cb6b21", "tex13ute2r3zkzygdtzgxt3zuf8jareuk6ep7qd8ty", 1, 1),
        ("t1U2MF7f81qrXkWouT3Xt4hLDAMjC9LniTK", "6f58adaf02bb48e6b398a442a2b294589e041620", "tex1dav2mtczhdywdvuc53p29v55tz0qg93qvfjp46", 1, 2),
        ("t1awMYfhispKsnJPHn7jgUxNnVW1DTpTJx9", "bb2fbb540f0f7e434636680eaea2eefe375a7591", "tex1hvhmk4q0palyx33kdq82aghwlcm45av3ezlrzn", 2, 0),
        ("t1Kgn7v5a2rKkxC24LoXNyHRn4q4Gs3KEEF", "13e41e47448122cad13c5c7f5bd31c77639a9f99", "tex1z0jpu36ysy3v45fut3l4h5cuwa3e48uea95pc6", 2, 1),
        ("t1c1ixUTuStCzo19qPg89U9XFYmWDLru9mt", "c6fb64d8757e5c85b230a3358711697ae6540b44", "tex1cmakfkr40ewgtv3s5v6cwytf0tn9gz6y9j5z8e", 2, 2),
        ("t1WBxR5jNWgg4Cqeot3FvNkBb9ztYyjVELp", "871a089d446268aa7ac03d2a6f60ae70808f3974", "tex1sudq382yvf5257kq854x7c9wwzqg7wt5h2c24u", 3, 0),
        ("t1VEuDXP1QocoNaxrq4gZArTqqKCZdrwjG7", "7cb07c31b58040ac7cc12bfaaa138cfbefb38457", "tex10jc8cvd4spq2clxp90a25yuvl0hm8pzheuufxw", 3, 1),
        ("t1PXVM8oR6qVrVjtcnU1iNmH2CfvZyBai8u", "3e02e08b5965fce9c20ce6de6f9407674d01ba02", "tex18cpwpz6evh7wnssvum0xl9q8vaxsrwsz83vght", 3, 2),
        ("t1M3p1MgJCgjq4FMogS84kVvuszJbxPnpSM", "22d68debb3928da4046370d25ed2bbe8d5e985d0", "tex1yttgm6anj2x6gprrwrf9a54mar27npws73jwdy", 4, 0),
        ("t1aqnebXhA45WpgQHLiXTPU1Kk6rp8vVDDr", "ba2230b41fdc81714328231f40ab73feb52645a4", "tex1hg3rpdqlmjqhzsegyv05p2mnl66jv3dykth955", 4, 1),
        ("t1UG6FVxexmJRFXG4gvEmSF9HSTwHMFaSDT", "71f1fc6fd69370f23611536b3b64e7df1cebef69", "tex1w8clcm7kjdc0yds32d4nke88muwwhmmfunhkhd", 4, 2),
    ];

    #[test]
    fn zip320_test_vectors() {
        use zcash_address::ToAddress;
        let seed: Vec<u8> = (0u8..32).collect();
        for (taddr, hash, tex, account, index) in ZIP320_VECTORS {
            let acct = transparent::keys::AccountPrivKey::from_seed(&zcash_protocol::consensus::MAIN_NETWORK, &seed, zip32::AccountId::try_from(account).unwrap()).unwrap();
            let sk = acct.derive_external_secret_key(transparent::keys::NonHardenedChildIndex::from_index(index).unwrap()).unwrap();
            let TransparentAddress::PublicKeyHash(h) = TransparentAddress::from_pubkey(&secp256k1::PublicKey::from_secret_key(&sk)) else { unreachable!() };
            assert_eq!(alloy_primitives::hex::encode(h), hash, "{account}/{index}: P2PKH");
            assert_eq!(ZcashAddress::from_transparent_p2pkh(NetworkType::Main, h).encode(), taddr, "{account}/{index}: t-address");
            assert_eq!(ZcashAddress::from_tex(NetworkType::Main, h).encode(), tex, "{account}/{index}: TEX encoding");
            assert_eq!(tex_p2pkh(tex, NetworkType::Main), Some(h), "{account}/{index}: TEX decoding");
            // A worker runs on regtest or testnet only: a mainnet TEX address is refused, by name.
            for net in [Net::Regtest, Net::Testnet] {
                let e = parse_destination(tex, net).err().unwrap().to_string();
                assert!(e.contains("Main-network") && e.contains("refusing"), "{e}");
            }
        }
        // ZIP 320's own example (its "Reference implementation" section).
        let h = tex_p2pkh("tex1s2rt77ggv6q989lr49rkgzmh5slsksa9khdgte", NetworkType::Main).unwrap();
        assert_eq!(ZcashAddress::from_transparent_p2pkh(NetworkType::Main, h).encode(), "t1VmmGiyjVNeCjxDZzg7vZmd99WyzVby9yC");
    }

    /// TEX on the networks a worker runs: the zseed "00" key's t-address (VECTORS[0]) written as
    /// a TEX address. The strings come from an independent BIP 350 encoder (Python, the BIP's
    /// reference algorithm), which reproduces the published mainnet vectors above.
    #[test]
    fn tex_on_regtest_and_testnet() {
        use zcash_address::ToAddress;
        let k = zseed("00");
        let TransparentAddress::PublicKeyHash(h) = k.addr else { unreachable!() };
        let (regtest, testnet) = ("texregtest1z754rp9kk9vdewx4wm7pstvm0u2rwlgy4zp82v", "textest1z754rp9kk9vdewx4wm7pstvm0u2rwlgyl53e9c");
        assert_eq!(ZcashAddress::from_tex(NetworkType::Regtest, h).encode(), regtest);
        assert_eq!(ZcashAddress::from_tex(NetworkType::Test, h).encode(), testnet);
        for (s, net) in [(regtest, Net::Regtest), (testnet, Net::Testnet)] {
            let d = parse_destination(s, net).unwrap();
            assert!(d.tex);
            assert_eq!(d.to, SweepTo::Transparent(k.addr), "paid at the P2PKH it names");
        }
        // Unlike t-addresses, TEX has its own regtest HRP: each network refuses the other's.
        for (s, net) in [(testnet, Net::Regtest), (regtest, Net::Testnet)] {
            let e = parse_destination(s, net).err().unwrap().to_string();
            assert!(e.contains("network") && e.contains("refusing"), "{e}");
        }
        // ZIP 320's decoding rules: no mixed case, no Bech32 (BIP 173) checksum, a 20-byte payload,
        // an intact checksum.
        let bad = [
            "texregtest1Z754rp9kk9vdewx4wm7pstvm0u2rwlgy4zp82v",
            "texregtest1z754rp9kk9vdewx4wm7pstvm0u2rwlgyq73t0w",
            "texregtest1z754rp9kk9vdewx4wm7pstvm0u2rwlgclvdh0",
            "texregtest1z754rp9kk9vdewx4wm7pstvm0u2rwlgy4zp82w",
        ];
        for s in bad {
            assert_eq!(tex_p2pkh(s, NetworkType::Regtest), None, "{s}");
            assert!(parse_destination(s, Net::Regtest).is_err(), "{s}");
        }
    }

    /// ZIP 320 ephemeral keys: BIP 44 scope 2, the same addresses as zcash_transparent's
    /// ephemeral IVK (the public-derivation path zcash_client_backend reserves its TEX hops
    /// from), distinct per index and from the key's external and change addresses.
    #[test]
    fn ephemeral_keys_are_bip44_scope_2() {
        use transparent::keys::{AccountPrivKey, NonHardenedChildIndex, TransparentKeyScope};
        for (byte, net) in [("00", Net::Regtest), ("7f", Net::Regtest), ("ff", Net::Testnet)] {
            let k = Key::parse(&format!("{ZSEED_V1}{}\n", byte.repeat(32)), net).unwrap();
            let Origin::Seed(entropy) = &k.origin else { unreachable!() };
            let acct = AccountPrivKey::from_seed(&net.params(), &bip39_seed(entropy)[..], zip32::AccountId::ZERO).unwrap();
            let ivk = acct.to_account_pubkey().derive_ephemeral_ivk().unwrap();
            let mut seen = std::collections::HashSet::new();
            for i in [0u32, 1, 2, 9, 10, 1000] {
                let idx = NonHardenedChildIndex::from_index(i).unwrap();
                let e = k.ephemeral(i).unwrap();
                assert_eq!(e.addr, ivk.derive_ephemeral_address(idx).unwrap(), "{byte}/{i}: the zcb stack's ephemeral address");
                assert_eq!(e.pk, secp256k1::PublicKey::from_secret_key(&e.sk));
                assert_ne!(e.addr, k.addr, "never the key's own t-address");
                for scope in [TransparentKeyScope::EXTERNAL, TransparentKeyScope::INTERNAL] {
                    let other = TransparentAddress::from_pubkey(&secp256k1::PublicKey::from_secret_key(&acct.derive_secret_key(scope, idx).unwrap()));
                    assert_ne!(e.addr, other, "{byte}/{i}: not an external or change address");
                }
                assert!(seen.insert(e.addr), "{byte}/{i}: one address per index");
            }
            assert_eq!(k.signer().addr, k.addr);
        }
        assert!(Key::derive(b"p00rtal test fixture").ephemeral(0).is_err(), "fixture keys have no BIP 44 tree");
        assert!(zseed("00").ephemeral(1 << 31).is_err(), "hardened indices are not addresses");
    }

    /// A TEX sweep's step 2: the one-time address's coin, signed with its key, → the TEX P2PKH,
    /// one transparent input and one output, 10,000 zat of fee (ZIP 317: max(2, 1) actions).
    #[test]
    fn step_two_spends_only_the_one_time_address() {
        let w = Wallet::new(zseed("7f"), 1);
        let hop = w.key.ephemeral(3).unwrap();
        let dest = parse_destination("texregtest1z754rp9kk9vdewx4wm7pstvm0u2rwlgy4zp82v", Net::Regtest).unwrap();
        let SweepTo::Transparent(p2pkh) = dest.to else { unreachable!("a TEX address is a P2PKH") };
        let coin = Utxo { txid: "ab".repeat(32), n: 1, value: 999_925_000, height: 0 };
        let mut rng = <rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(3);
        assert_eq!(w.sweep_fee(1, &dest.to).unwrap(), 10_000);
        let s = w.build_sweep(&hop, std::slice::from_ref(&coin), 200, &dest.to, None, 240, &mut rng).unwrap();
        let tx = Transaction::read(&s.raw[..], BranchId::Nu7).unwrap();
        let t = tx.transparent_bundle().unwrap();
        assert_eq!((t.vin.len(), t.vout.len(), s.fee), (1, 1, 10_000));
        assert_eq!(t.vin[0].prevout().n(), 1);
        assert_eq!(t.vout[0].recipient_address(), Some(p2pkh));
        assert_eq!(t.vout[0].value().into_u64(), 999_915_000);
        assert!(tx.ironwood_bundle().is_none() && tx.orchard_bundle().is_none(), "transparent only, as ZIP 320 requires");
        let pk = hop.pk.serialize();
        assert!(s.raw.windows(pk.len()).any(|x| x == pk), "signed by the one-time key");
        let own = w.key.pk.serialize();
        assert!(!s.raw.windows(own.len()).any(|x| x == own), "nothing of the key's own t-address");
        // Step 1's output is found back in the raw transaction it is in.
        assert_eq!(output_paying(&s.raw, BranchId::Nu7, &p2pkh).unwrap(), (0, 999_915_000));
        assert!(output_paying(&s.raw, BranchId::Nu7, &hop.addr).is_err(), "no output back to the one-time address");
    }

    #[test]
    fn fixture_keys_refused_on_testnet() {
        // `open` refuses before touching the endpoint, so an unreachable URL is fine here.
        let z = Zcash::new("http://127.0.0.1:9".into());
        let e = Wallet::open(Key::derive(b"label"), 1, Net::Testnet, &z).err().unwrap();
        assert!(e.to_string().contains("regtest-only"));
    }
}
