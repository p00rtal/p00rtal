//! Receive scanning and note spends (feature `zsync`): zcash_client_backend 0.25 +
//! zcash_client_sqlite 0.23 for a zseed-v1 key (src/zwallet.rs), so `zsweep` can also move the
//! key's Ironwood and Orchard notes (a locker's Lane P receipts). an internal record
//! comparison-v0.1.md §5.1–5.1.1.
//!
//! - **Two light servers that must agree** (§5.4: zingod + lightwalletd), `ZCASH_LIGHT_SERVERS`
//!   (comma-separated, at least two). The worker syncs one SQLite wallet per server, from the
//!   key's birthday (else Ironwood's activation height), and goes on only when every server
//!   reports the same tip, the same tree state at that tip, and the same balances per pool.
//!   Otherwise it refuses ("don't sign, alert").
//! - **Transport**: zcash_client_backend's tonic client over our own connector, which goes
//!   through the worker's read route (src/net.rs): the embedded Arti 0.48 bridge, or the
//!   operator's SOCKS_PROXY; local endpoints direct, as for every other read. zcb's `tor`
//!   feature is not used: it links a second Arti (0.43). `http://` only (plain h2c): a local
//!   server, or a `.onion` one, whose transport Tor encrypts. TLS to a public light server waits
//!   for a later stage.
//! - **Spends**: `propose_send_max_transfer` over the Ironwood and Orchard pools with
//!   `MaxSpendMode::Everything` (which fails rather than leave a note behind), the exact ZIP 317
//!   fee, `create_proposed_transactions`, then zsweep broadcasts the raw transaction through
//!   zebrad. The worker carries no Sapling parameters, so a proposal with a Sapling input or
//!   output is refused before anything is signed. A sweep to a TEX address (ZIP 320) uses the
//!   same send-max for its step 1, to a one-time t-address (src/zsweep.rs).
//! - **Files**: `ZSYNC_DIR` (default: `<key file>.zsync/`, mode 0700), one
//!   `light-<hash>.sqlite` per server URL. They hold viewing data and the wallet's notes, never
//!   the seed (zcash_client_sqlite keeps only the UFVK).
//!
//! Log lines never name a server: "light server 1", "light server 2".

use crate::zwallet::{Key, Net, Params};
use anyhow::{Context, Result, anyhow, bail, ensure};
use secrecy::SecretVec;
use std::future::Future;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tonic::transport::{Channel, Endpoint, Uri};
use zcash_client_backend::{
    data_api::{
        Account as _, AccountBalance, AccountBirthday, MaxSpendMode, WalletRead, WalletWrite,
        chain::{BlockCache, BlockSource, error},
        scanning::ScanRange,
        wallet::{ConfirmationsPolicy, SpendingKeys, create_proposed_transactions, input_selection::LockedInputPolicy, propose_send_max_transfer},
    },
    fees::StandardFeeRule,
    proto::{
        compact_formats::CompactBlock,
        service::{self, compact_tx_streamer_client::CompactTxStreamerClient},
    },
    wallet::OvkPolicy,
};
use zcash_client_sqlite::{AccountUuid, WalletDb, util::SystemClock, wallet::init::init_wallet_db};
use zcash_keys::keys::UnifiedSpendingKey;
use zcash_protocol::{PoolType, ShieldedPool, consensus::BlockHeight, value::Zatoshis};

/// The OS CSPRNG (stateless, so `Clone` as zcash_client_sqlite wants); panics if the OS fails.
type Rng = rand::rand_core::UnwrapErr<rand::rngs::SysRng>;
type Db = WalletDb<rusqlite::Connection, Params, SystemClock, Rng>;
type Client = CompactTxStreamerClient<Channel>;

fn log(msg: &str) {
    crate::log_line("zsync", msg);
}

// ------------------------------------------------------------------ light servers

/// `ZCASH_LIGHT_SERVERS`: at least two `http://host:port` gRPC endpoints (zingod and
/// lightwalletd), which must agree.
pub fn light_servers() -> Result<Vec<String>> {
    parse_light_servers(&std::env::var("ZCASH_LIGHT_SERVERS").context("zsync needs ZCASH_LIGHT_SERVERS: two light servers that must agree (zingod and lightwalletd), comma-separated")?)
}

/// The checks of [`light_servers`]. Errors name servers by position, never by URL.
fn parse_light_servers(list: &str) -> Result<Vec<String>> {
    let urls: Vec<String> = list.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    ensure!(urls.len() >= 2, "ZCASH_LIGHT_SERVERS has {} server(s): give at least two (zingod and lightwalletd), which must agree", urls.len());
    for (i, u) in urls.iter().enumerate() {
        let uri: Uri = u.parse().map_err(|_| anyhow!("light server {} is not a URL", i + 1))?;
        ensure!(uri.scheme_str() == Some("http"), "light server {}: only http:// (a local or .onion server) in this build; TLS to public servers comes later", i + 1);
        ensure!(uri.host().is_some(), "light server {} has no host", i + 1);
    }
    let mut seen = urls.clone();
    seen.sort();
    seen.dedup();
    ensure!(seen.len() == urls.len(), "ZCASH_LIGHT_SERVERS lists the same server twice");
    Ok(urls)
}

/// Opens a TCP stream to `host:port` the way every read goes (src/net.rs): through the read
/// route's SOCKS5 proxy (user/password auth when it has one, proxy-side DNS), else directly.
async fn dial(host: &str, port: u16) -> std::io::Result<TcpStream> {
    dial_via(crate::net::read_route_for(host), host, port).await
}

/// [`dial`] with an explicit route: SOCKS5 CONNECT by host name (the proxy resolves it), or a
/// direct connection when `route` is `None` (`Mode::Direct` only).
async fn dial_via(route: Option<&crate::net::SocksRoute>, host: &str, port: u16) -> std::io::Result<TcpStream> {
    let Some(r) = route else {
        return TcpStream::connect((host, port)).await;
    };
    let bad = |m: &str| std::io::Error::other(m.to_string());
    let mut s = TcpStream::connect((r.host.as_str(), r.port)).await?;
    let auth = r.user.is_some();
    s.write_all(if auth { &[5, 1, 2] } else { &[5, 1, 0] }).await?;
    let mut h = [0u8; 2];
    s.read_exact(&mut h).await?;
    match (h, auth) {
        ([5, 2], true) => {
            let (u, p) = (r.user.as_deref().unwrap_or(""), r.pass.as_deref().unwrap_or(""));
            if u.len() > 255 || p.len() > 255 {
                return Err(bad("proxy credentials too long"));
            }
            let mut req = vec![1, u.len() as u8];
            req.extend_from_slice(u.as_bytes());
            req.push(p.len() as u8);
            req.extend_from_slice(p.as_bytes());
            s.write_all(&req).await?;
            let mut a = [0u8; 2];
            s.read_exact(&mut a).await?;
            if a[1] != 0 {
                return Err(bad("the SOCKS proxy refused our credentials"));
            }
        }
        ([5, 0], false) => {}
        _ => return Err(bad("the SOCKS proxy refused the handshake")),
    }
    let hb = host.trim_start_matches('[').trim_end_matches(']').as_bytes();
    if hb.len() > 255 {
        return Err(bad("host name too long"));
    }
    let mut req = vec![5, 1, 0, 3, hb.len() as u8];
    req.extend_from_slice(hb);
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await?;
    let mut rep = [0u8; 4];
    s.read_exact(&mut rep).await?;
    if rep[1] != 0 {
        return Err(bad("no private route to the light server (the proxy refused the connection)"));
    }
    let skip = match rep[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut n = [0u8; 1];
            s.read_exact(&mut n).await?;
            n[0] as usize
        }
        _ => return Err(bad("bad reply from the SOCKS proxy")),
    };
    let mut rest = vec![0u8; skip + 2];
    s.read_exact(&mut rest).await?;
    Ok(s)
}

/// tonic's connector: every light-server connection goes through [`dial`].
#[derive(Clone, Copy)]
struct Connector;

impl tower_service::Service<Uri> for Connector {
    type Response = hyper_util::rt::TokioIo<TcpStream>;
    type Error = std::io::Error;
    type Future = Pin<Box<dyn Future<Output = std::io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        Box::pin(async move {
            let host = uri.host().ok_or_else(|| std::io::Error::other("light server URL has no host"))?.to_string();
            let port = uri.port_u16().unwrap_or(80);
            Ok(hyper_util::rt::TokioIo::new(dial(&host, port).await?))
        })
    }
}

async fn connect(url: &str, i: usize) -> Result<Client> {
    let ep = Endpoint::from_shared(url.to_string()).map_err(|_| anyhow!("light server {i} is not a valid endpoint"))?.connect_timeout(Duration::from_secs(60)).timeout(Duration::from_secs(300));
    let ch = ep.connect_with_connector(Connector).await.map_err(|e| anyhow!("light server {i}: connect: {}", crate::net::redact(&e.to_string())))?;
    Ok(CompactTxStreamerClient::new(ch).max_decoding_message_size(64 << 20))
}

/// A gRPC error's code and message, with any URL or IP literal in it replaced (src/net.rs).
fn status(e: &tonic::Status) -> String {
    crate::net::redact(&format!("{:?}: {}", e.code(), e.message()))
}

/// (height, hash) of each server's tip.
async fn tips(clients: &mut [Client]) -> Result<Vec<(u64, Vec<u8>)>> {
    let mut out = vec![];
    for (i, c) in clients.iter_mut().enumerate() {
        let b = c.get_latest_block(service::ChainSpec {}).await.map_err(|e| anyhow!("light server {}: latest block: {}", i + 1, status(&e)))?.into_inner();
        out.push((b.height, b.hash));
    }
    Ok(out)
}

/// Connects to every server and waits (up to `ZSYNC_AGREE_SECS`, default 60) until they all
/// report the same tip, at least `min_tip` (the node's tip: a server that lags it would hide the
/// newest notes). A server that is still starting, or a route still building, is retried.
async fn agreed_tip(urls: &[String], min_tip: u32) -> Result<(Vec<Client>, u64)> {
    let wait = Duration::from_secs(crate::env("ZSYNC_AGREE_SECS", "60").parse().context("ZSYNC_AGREE_SECS")?);
    let t0 = Instant::now();
    let mut clients: Vec<Client> = vec![];
    loop {
        let why: Result<std::result::Result<u64, String>> = async {
            if clients.len() < urls.len() {
                clients.clear();
                for (i, u) in urls.iter().enumerate() {
                    clients.push(connect(u, i + 1).await?);
                }
            }
            let t = tips(&mut clients).await?;
            if t.windows(2).all(|w| w[0] == w[1]) && t[0].0 >= u64::from(min_tip) {
                return Ok(Ok(t[0].0));
            }
            Ok(Err(t.iter().enumerate().map(|(i, (h, hash))| format!("light server {} at {h} ({})", i + 1, short_hash(hash))).collect::<Vec<_>>().join(", ")))
        }
        .await;
        let why = match why {
            Ok(Ok(tip)) => return Ok((clients, tip)),
            Ok(Err(tips)) => tips,
            Err(e) => {
                clients.clear();
                format!("{e:#}")
            }
        };
        if t0.elapsed() >= wait {
            bail!("after {} s the light servers do not agree at the node's tip {min_tip} or above ({why}); refusing to sign", wait.as_secs());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

fn short_hash(h: &[u8]) -> String {
    let mut r = h.to_vec();
    r.reverse();
    alloy_primitives::hex::encode(&r[..r.len().min(8)])
}

/// In-memory compact block cache (zcash_client_backend's `BlockCache` pattern, as the bench
/// probe): the scan keeps no block files.
#[derive(Default)]
struct MemCache(Mutex<Vec<CompactBlock>>);

impl BlockSource for MemCache {
    type Error = std::io::Error;
    fn with_blocks<F, WalletErrT>(&self, from: Option<BlockHeight>, limit: Option<usize>, mut with_block: F) -> Result<(), error::Error<WalletErrT, Self::Error>>
    where
        F: FnMut(CompactBlock) -> Result<(), error::Error<WalletErrT, Self::Error>>,
    {
        let mut blocks: Vec<CompactBlock> = self.0.lock().unwrap().iter().filter(|b| from.is_none_or(|f| b.height >= u64::from(u32::from(f)))).cloned().collect();
        blocks.sort_by_key(|b| b.height);
        for b in blocks.into_iter().take(limit.unwrap_or(usize::MAX)) {
            with_block(b)?;
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl BlockCache for MemCache {
    fn get_tip_height(&self, range: Option<&ScanRange>) -> Result<Option<BlockHeight>, Self::Error> {
        let c = self.0.lock().unwrap();
        Ok(c.iter().map(|b| BlockHeight::from_u32(b.height as u32)).filter(|h| range.is_none_or(|r| r.block_range().contains(h))).max())
    }
    async fn read(&self, range: &ScanRange) -> Result<Vec<CompactBlock>, Self::Error> {
        let mut v: Vec<CompactBlock> = self.0.lock().unwrap().iter().filter(|b| range.block_range().contains(&BlockHeight::from_u32(b.height as u32))).cloned().collect();
        v.sort_by_key(|b| b.height);
        Ok(v)
    }
    async fn insert(&self, mut blocks: Vec<CompactBlock>) -> Result<(), Self::Error> {
        self.0.lock().unwrap().append(&mut blocks);
        Ok(())
    }
    async fn delete(&self, range: ScanRange) -> Result<(), Self::Error> {
        self.0.lock().unwrap().retain(|b| !range.block_range().contains(&BlockHeight::from_u32(b.height as u32)));
        Ok(())
    }
}

// ------------------------------------------------------------------ the wallets

/// One server's synced wallet.
struct Synced {
    db: Db,
    account: AccountUuid,
    scanned: u32,
}

/// Balances per pool, in zatoshis, as one server's wallet sees them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Pools {
    pub ironwood: u64,
    pub orchard: u64,
    pub sapling: u64,
    /// Ironwood + Orchard value not yet spendable (too few confirmations, or a pending spend).
    pub pending: u64,
    /// Ironwood + Orchard value spendable now (what `--spendable` moves).
    pub spendable: u64,
}

impl Pools {
    fn of(b: &AccountBalance) -> Self {
        let both = [b.ironwood_balance(), b.orchard_balance()];
        let pending = both.iter().map(|p| p.value_pending_spendability().into_u64() + p.change_pending_confirmation().into_u64()).sum();
        let spendable = both.iter().map(|p| p.spendable_value().into_u64()).sum();
        Pools { ironwood: b.ironwood_balance().total().into_u64(), orchard: b.orchard_balance().total().into_u64(), sapling: b.sapling_balance().total().into_u64(), pending, spendable }
    }
    /// What zsweep can move: Ironwood + Orchard.
    pub fn sweepable(&self) -> u64 {
        self.ironwood + self.orchard
    }
}

/// Which notes a shielded sweep spends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notes {
    /// Every note, or nothing (retiring a key): refused while any is not yet spendable.
    All,
    /// The notes spendable now, leaving the rest (`zsweep --spendable`): a mining key's newest
    /// coinbase notes are always too young (ZIP 213: 100 blocks), so `All` never runs for it.
    Spendable,
}

/// What a sweep of `notes` must move in total (amount + fee), or why it can't run now.
pub fn sweep_target(p: &Pools, notes: Notes) -> Result<u64> {
    match notes {
        Notes::All => {
            ensure!(p.pending == 0, "{} zat of Ironwood/Orchard notes are not spendable yet (fewer than ZSYNC_MIN_CONF confirmations, immature coinbase, or a pending spend): sweep again later, or move only the spendable ones with --spendable", p.pending);
            Ok(p.sweepable())
        }
        Notes::Spendable => Ok(p.spendable),
    }
}

fn min_conf() -> Result<ConfirmationsPolicy> {
    let n: u32 = crate::env("ZSYNC_MIN_CONF", "10").parse().context("ZSYNC_MIN_CONF")?;
    Ok(ConfirmationsPolicy::new_symmetrical(NonZeroU32::new(n).context("ZSYNC_MIN_CONF must be at least 1")?))
}

/// The wallet directory: `ZSYNC_DIR`, else `<key file>.zsync`, created with mode 0700.
pub fn wallet_dir(key_file: &Path) -> Result<PathBuf> {
    let dir = match std::env::var("ZSYNC_DIR") {
        Ok(d) if !d.is_empty() => PathBuf::from(d),
        _ => PathBuf::from(format!("{}.zsync", key_file.display())),
    };
    std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

fn db_file(dir: &Path, url: &str) -> PathBuf {
    let h = alloy_primitives::keccak256(url.as_bytes());
    dir.join(format!("light-{}.sqlite", alloy_primitives::hex::encode(&h[..6])))
}

fn usk(seed: &[u8], p: &Params) -> Result<UnifiedSpendingKey> {
    UnifiedSpendingKey::from_seed(p, seed, zip32::AccountId::ZERO).map_err(|e| anyhow!("ZIP 32 keys of this seed: {e:?}"))
}

/// Opens (or creates) one server's wallet for `key` and scans it to that server's tip.
async fn sync_one(client: &mut Client, i: usize, key: &Key, net: Net, path: &Path) -> Result<Synced> {
    let seed = key.bip39_seed().context("zsync needs a zseed-v1 key file (a legacy key has no ZIP 32 keys: migrate it, an internal record §2.1)")?;
    let p = net.params();
    let mut db: Db = WalletDb::for_path(path, p, SystemClock, rand::rand_core::UnwrapErr(rand::rngs::SysRng)).map_err(|e| anyhow!("open the wallet database: {e}"))?;
    init_wallet_db(&mut db, Some(SecretVec::new(seed.to_vec()))).map_err(|e| anyhow!("wallet database migrations: {e:?}"))?;
    let ufvk = usk(&seed[..], &p)?.to_unified_full_viewing_key();
    let account = match db.get_account_for_ufvk(&ufvk).map_err(|e| anyhow!("wallet database: {e}"))? {
        Some(a) => a.id(),
        None => {
            let birthday = key.birthday.unwrap_or_else(|| net.ironwood_activation()).max(1);
            // The tree state *before* the birthday block. lightwalletd refuses height 0.
            let ts = client
                .get_tree_state(service::BlockId { height: u64::from(birthday.saturating_sub(1).max(1)), hash: vec![] })
                .await
                .map_err(|e| anyhow!("light server {}: tree state at the birthday: {}", i + 1, status(&e)))?
                .into_inner();
            let bd = AccountBirthday::from_treestate(ts, None).map_err(|e| anyhow!("birthday: {e:?}"))?;
            let (id, _) = db.create_account("p00r-worker", &SecretVec::new(seed.to_vec()), &bd, None).map_err(|e| anyhow!("create the wallet account: {e}"))?;
            log(&format!("light server {}: new wallet from birthday {birthday}", i + 1));
            id
        }
    };
    let t0 = Instant::now();
    let cache = MemCache::default();
    zcash_client_backend::sync::run(client, &p, &cache, &mut db, 1000).await.map_err(|e| anyhow!("light server {}: sync: {}", i + 1, crate::net::redact(&e.to_string())))?;
    let scanned = db.block_fully_scanned().map_err(|e| anyhow!("wallet database: {e}"))?.map(|m| u32::from(m.block_height())).unwrap_or(0);
    log(&format!("light server {}: scanned to {scanned} in {:.2} s", i + 1, t0.elapsed().as_secs_f64()));
    Ok(Synced { db, account, scanned })
}

/// Balances under the spend policy (`ZSYNC_MIN_CONF`), so "pending" is what the sweep can't
/// spend yet.
fn pools(s: &Synced) -> Result<Pools> {
    let summ = s.db.get_wallet_summary(min_conf()?).map_err(|e| anyhow!("wallet summary: {e}"))?.context("no wallet summary (not synced)")?;
    Ok(summ.account_balances().get(&s.account).map(Pools::of).unwrap_or_default())
}

/// The scan of every server, after they agreed.
pub struct Scan {
    first: Synced,
    pub tip: u32,
    pub pools: Pools,
    net: Net,
    seed: k256::elliptic_curve::zeroize::Zeroizing<[u8; 64]>,
}

/// Syncs `key`'s wallet from every light server and checks that they agree: the same tip,
/// the same tree state at it, the same scanned height and the same balances per pool.
pub fn scan(key: &Key, key_file: &Path, net: Net, node_tip: u32) -> Result<Scan> {
    let seed = key.bip39_seed().context("zsync needs a zseed-v1 key file (a legacy key has no ZIP 32 keys: migrate it, an internal record §2.1)")?;
    let urls = light_servers()?;
    let dir = wallet_dir(key_file)?;
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).thread_name("p00r-zsync").enable_all().build().context("start the zsync runtime")?;
    let (first, tip, pools0) = rt.block_on(async {
        let (mut clients, tip) = agreed_tip(&urls, node_tip).await?;
        let mut synced = vec![];
        for (i, c) in clients.iter_mut().enumerate() {
            synced.push(sync_one(c, i, key, net, &db_file(&dir, &urls[i])).await?);
        }
        // The same tree state at the tip from every server (the anchor a spend proves against).
        let mut states = vec![];
        for (i, c) in clients.iter_mut().enumerate() {
            let t = c.get_tree_state(service::BlockId { height: tip, hash: vec![] }).await.map_err(|e| anyhow!("light server {}: tree state: {}", i + 1, status(&e)))?.into_inner();
            states.push((t.height, t.hash, t.sapling_tree, t.orchard_tree, t.ironwood_tree));
        }
        ensure!(states.windows(2).all(|w| w[0] == w[1]), "the light servers disagree on the note commitment trees at {tip}; refusing to sign");
        let all: Vec<(u32, Pools)> = synced.iter().map(|s| Ok((s.scanned, pools(s)?))).collect::<Result<_>>()?;
        if !all.windows(2).all(|w| w[0] == w[1]) {
            let list: Vec<String> = all.iter().enumerate().map(|(i, (h, p))| format!("light server {}: scanned {h}, {p:?}", i + 1)).collect();
            bail!("the light servers' wallets disagree; refusing to sign:\n  {}", list.join("\n  "));
        }
        ensure!(all[0].0 as u64 >= tip, "the wallet scanned only to {} of the tip {tip}", all[0].0);
        Ok::<_, anyhow::Error>((synced.swap_remove(0), tip as u32, all[0].1))
    })?;
    Ok(Scan { first, tip, pools: pools0, net, seed })
}

/// A shielded sweep: `amount` (the notes' total minus the exact ZIP 317 `fee`) from `notes`
/// notes, and, unless it was a dry run, the signed transactions (txid, raw), not yet broadcast.
pub struct Sweep {
    pub txs: Vec<(String, Vec<u8>)>,
    pub amount: u64,
    pub fee: u64,
    pub notes: usize,
}

/// A Sapling prover that is never called: the worker carries no Sapling parameters, and
/// [`Scan::sweep`] refuses any proposal with a Sapling input or output before building it.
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
    fn create_proof<R: rand::Rng>(&self, _: sapling_crypto::circuit::Spend, _: &mut R) {
        unreachable!("no Sapling spends: refused before building")
    }
    fn encode_proof(_: ()) -> sapling_crypto::bundle::GrothProofBytes {
        unreachable!("no Sapling spends: refused before building")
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
        unreachable!("no Sapling outputs: refused before building")
    }
    fn create_proof<R: rand::Rng>(&self, _: sapling_crypto::circuit::Output, _: &mut R) {
        unreachable!("no Sapling outputs: refused before building")
    }
    fn encode_proof(_: ()) -> sapling_crypto::bundle::GrothProofBytes {
        unreachable!("no Sapling outputs: refused before building")
    }
}

impl Scan {
    /// Plans (and unless `dry_run`, signs) a send of every Ironwood and Orchard note to `to`:
    /// the total minus the exact ZIP 317 fee. `None` when there is nothing shielded to move.
    pub fn sweep(&mut self, to: &zcash_address::ZcashAddress, dry_run: bool, notes: Notes) -> Result<Option<Sweep>> {
        let which = notes;
        let target = sweep_target(&self.pools, which)?;
        if target == 0 {
            return Ok(None);
        }
        let mode = match notes {
            Notes::All => MaxSpendMode::Everything,
            Notes::Spendable => MaxSpendMode::MaxSpendable,
        };
        let p = self.net.params();
        let policy = min_conf()?;
        let account = self.first.account;
        let db = &mut self.first.db;
        let proposal = propose_send_max_transfer::<_, _, _, std::convert::Infallible>(db, &p, account, &[ShieldedPool::Ironwood, ShieldedPool::Orchard], &StandardFeeRule::Zip317, to.clone(), None, mode, policy, &LockedInputPolicy::Exclude, None)
            .map_err(|e| anyhow!("propose the shielded sweep: {e}"))?;
        let sapling = PoolType::Shielded(ShieldedPool::Sapling);
        let mut fee = 0u64;
        let mut amount = 0u64;
        let mut notes = 0usize;
        for step in proposal.steps() {
            ensure!(!step.involves(sapling), "the sweep would touch the Sapling pool, which this worker can't prove (no Sapling parameters): refusing");
            ensure!(step.balance().proposed_change().is_empty(), "the sweep proposal has change; a send-max should leave none");
            fee += step.balance().fee_required().into_u64();
            amount += step.transaction_request().payments().values().filter_map(|pm| pm.amount()).map(Zatoshis::into_u64).sum::<u64>();
            notes += step.shielded_inputs().map(|s| s.notes().len()).unwrap_or(0);
        }
        // All: exactly every note. Spendable: at most what is spendable now (a note below its
        // own fee is left, as the transparent sweep leaves dust).
        let fits = match which {
            Notes::All => amount + fee == target,
            Notes::Spendable => amount > 0 && amount + fee <= target,
        };
        ensure!(fits, "the proposal moves {amount} + fee {fee} zat, but the notes to sweep hold {target} zat");
        if dry_run {
            return Ok(Some(Sweep { txs: vec![], amount, fee, notes }));
        }
        let keys = SpendingKeys::from_unified_spending_key(usk(&self.seed[..], &p)?);
        let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
        let txids = create_proposed_transactions::<_, _, std::convert::Infallible, _, std::convert::Infallible, _>(db, &p, &SystemClock, &mut rng, &NoSapling, &NoSapling, &keys, OvkPolicy::Sender, &proposal, None).map_err(|e| anyhow!("build the shielded sweep: {e}"))?;
        let mut txs = vec![];
        for txid in txids {
            let tx = db.get_transaction(txid).map_err(|e| anyhow!("wallet database: {e}"))?.context("the sweep transaction is not in the wallet")?;
            let mut raw = vec![];
            tx.write(&mut raw)?;
            txs.push((txid.to_string(), raw));
        }
        Ok(Some(Sweep { txs, amount, fee, notes }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// zcash_client_sqlite's account (zcash_keys' `UnifiedSpendingKey::from_seed`) is the same
    /// ZIP 32 account as `zwallet::Key`'s: the wallet scans the receivers the worker hands out.
    #[test]
    fn wallet_account_is_the_key_files_account() {
        for (byte, net) in [("00", Net::Regtest), ("7f", Net::Regtest), ("ff", Net::Testnet)] {
            let dir = std::env::temp_dir().join(format!("p00r-zsync-{}-{byte}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("k");
            crate::evmkey::write_new_private(&path, format!("{}{}\n", crate::zwallet::ZSEED_V1, byte.repeat(32)).as_bytes()).unwrap();
            let k = Key::from_file(&path, net).unwrap();
            let ufvk = usk(&k.bip39_seed().unwrap()[..], &net.params()).unwrap().to_unified_full_viewing_key();
            for j in [0u32, 1, 1000] {
                let a = ufvk.orchard().unwrap().address_at(j, zip32::Scope::External);
                assert_eq!(a.to_raw_address_bytes(), k.ironwood_receiver(j).to_raw_address_bytes(), "{byte}: receiver {j}");
            }
            let (_, sapling) = ufvk.sapling().unwrap().default_address();
            assert_eq!(k.sapling_address().unwrap(), {
                use zcash_address::ToAddress;
                zcash_address::ZcashAddress::from_sapling(net.network_type(), sapling.to_bytes()).encode()
            });
            std::fs::remove_dir_all(dir).unwrap();
        }
        let legacy = Key::derive(b"p00rtal test zsync legacy");
        assert!(legacy.bip39_seed().is_none(), "no ZIP 32 account for fixture or legacy keys");
    }

    /// B2d: a mining key always has coinbase notes younger than 100 blocks, so the retire sweep
    /// (every note or nothing) never runs for it; `--spendable` moves what is spendable now.
    /// On p00rpriv the wallet's consensus is our heights (NU7 from 2), not the public testnet's.
    #[test]
    fn mined_notes_move_with_spendable() {
        // 3 mature coinbase notes (3 × 2.08333333 ZEC) and 2 immature ones.
        let p = Pools { ironwood: 5 * 208_333_333, orchard: 0, sapling: 0, pending: 2 * 208_333_333, spendable: 3 * 208_333_333 };
        assert!(sweep_target(&p, Notes::All).is_err(), "the retire sweep waits for every note");
        assert_eq!(sweep_target(&p, Notes::Spendable).unwrap(), 3 * 208_333_333);
        let none = Pools { pending: 5 * 208_333_333, spendable: 0, ..p };
        assert_eq!(sweep_target(&none, Notes::Spendable).unwrap(), 0, "nothing mature: nothing to do");
        let h = p00r_faucet::heights::Heights::from_json(&serde_json::json!({"canopy": 1, "nu5": 2})).unwrap();
        let net = crate::zwallet::private_net(&h);
        use zcash_protocol::consensus::{BranchId, Parameters};
        assert_eq!(BranchId::for_height(&net.params(), BlockHeight::from_u32(100)), BranchId::Nu7);
        assert_eq!(net.params().network_type(), zcash_protocol::consensus::NetworkType::Test);
        // The wallet's keys and addresses on p00rpriv are the testnet's (coin type 1).
        let dir = std::env::temp_dir().join(format!("p00r-zsync-priv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("k");
        crate::evmkey::write_new_private(&path, format!("{}{}\n", crate::zwallet::ZSEED_V1, "ff".repeat(32)).as_bytes()).unwrap();
        let ufvk = |n: Net| usk(&Key::from_file(&path, n).unwrap().bip39_seed().unwrap()[..], &n.params()).unwrap().to_unified_full_viewing_key().encode(&n.params());
        assert_eq!(ufvk(net), ufvk(Net::Testnet));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn light_server_list() {
        assert_eq!(parse_light_servers(" http://127.0.0.1:8137 , http://127.0.0.1:9067 ").unwrap(), vec!["http://127.0.0.1:8137", "http://127.0.0.1:9067"]);
        assert!(parse_light_servers("http://abc.onion:9067,http://def.onion:9067,http://127.0.0.1:8137").is_ok());
        for bad in ["", "http://127.0.0.1:8137", "http://a:1,http://a:1", "https://a:443,http://b:1", "a b,http://b:1", "http://a:1,"] {
            assert!(parse_light_servers(bad).is_err(), "{bad:?}");
        }
        let e = parse_light_servers("http://10.1.2.3:1,https://10.1.2.4:2").err().unwrap().to_string();
        assert!(!e.contains("10.1.2"), "errors never name a server: {e}");
    }

    /// The light-server channel never connects to the server itself when a route is set: it
    /// asks the SOCKS5 proxy (user/password auth, CONNECT by name) and the proxy dials.
    #[test]
    fn dials_through_the_socks_route() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = proxy.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                let (mut s, _) = proxy.accept().await.unwrap();
                let mut b = [0u8; 3];
                s.read_exact(&mut b).await.unwrap();
                assert_eq!(b, [5, 1, 2], "offers user/password auth only");
                s.write_all(&[5, 2]).await.unwrap();
                let mut h = [0u8; 2];
                s.read_exact(&mut h).await.unwrap();
                let mut u = vec![0u8; h[1] as usize];
                s.read_exact(&mut u).await.unwrap();
                let mut pl = [0u8; 1];
                s.read_exact(&mut pl).await.unwrap();
                let mut p = vec![0u8; pl[0] as usize];
                s.read_exact(&mut p).await.unwrap();
                s.write_all(&[1, 0]).await.unwrap();
                let mut c = [0u8; 5];
                s.read_exact(&mut c).await.unwrap();
                assert_eq!(&c[..4], &[5, 1, 0, 3], "CONNECT by domain name: the proxy resolves it");
                let mut name = vec![0u8; c[4] as usize + 2];
                s.read_exact(&mut name).await.unwrap();
                s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
                s.write_all(b"hello").await.unwrap();
                (String::from_utf8(u).unwrap(), String::from_utf8(p).unwrap(), name)
            });
            let route = crate::net::SocksRoute { host: "127.0.0.1".into(), port, user: Some("u1".into()), pass: Some("p2".into()) };
            let mut s = dial_via(Some(&route), "lightd.example.onion", 9067).await.unwrap();
            let mut hello = [0u8; 5];
            s.read_exact(&mut hello).await.unwrap();
            assert_eq!(&hello, b"hello");
            let (u, p, name) = server.await.unwrap();
            assert_eq!((u.as_str(), p.as_str()), ("u1", "p2"));
            assert_eq!(&name[..name.len() - 2], b"lightd.example.onion");
            assert_eq!(&name[name.len() - 2..], &9067u16.to_be_bytes());
        });
    }

    #[test]
    fn a_refused_route_fails_closed() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = proxy.local_addr().unwrap().port();
            tokio::spawn(async move {
                let (mut s, _) = proxy.accept().await.unwrap();
                let mut b = [0u8; 3];
                s.read_exact(&mut b).await.unwrap();
                s.write_all(&[5, 0]).await.unwrap();
                let mut c = [0u8; 64];
                let _ = s.read(&mut c).await;
                s.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
            });
            let route = crate::net::SocksRoute { host: "127.0.0.1".into(), port, user: None, pass: None };
            let e = dial_via(Some(&route), "lightd.example.onion", 9067).await.err().unwrap();
            assert!(e.to_string().contains("refused"), "{e}");
        });
    }
}
