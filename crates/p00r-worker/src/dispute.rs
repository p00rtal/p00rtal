//! What an LP keeps about each payment it made, and the **dispute response** it hands the
//! dispute verifier when one of its claims is challenged.
//!
//! - **Paid book** (`LP_DATA/paid.p00rs`, sealed; default `lp-<NAME>` next to STATE): one record per
//!   payment tag the LP paid, with the fill it paid and, for shielded lanes, the output's
//!   opening (`p00r_memo::Opening`, `pk_d ‖ esk`). It drives two duties:
//!   - challenge any claim that cites a tag we paid on a fill that is not the one we paid
//!     (a replay: under the memo rule its statement is false, and only we can tell for a
//!     shielded payment, because watchers can't read the memo);
//!   - answer a challenge on our own claim.
//! - **Dispute response** (`DISPUTES/<chain>-<escrow>-<fillId>.json`, default `disputes` next
//!   to STATE): published only once our claim is challenged, never with a claim. It is the
//!   input the trusted pre-beta verifier (the sim's oracle, `prover` role) needs to check the
//!   memo rule; the SP1 payment guest will take the same fields as private witnesses, so the
//!   opening never reaches the chain. Lane T needs no opening (the transaction is public).
//!   The verifier keeps it sealed under its own key (`…-<fillId>.p00rs`): the remote inbox
//!   seals on arrival, and a plain file an LP drops into a local inbox is sealed and removed
//!   on the verifier's next round. It goes once the fill is settled or released plus the 4-day
//!   buffer (src/prune.rs).
//!
//! - **Remote inbox** (remote LPs, a trusted verifier elsewhere): the verifier's `prover` sets
//!   `DISPUTE_LISTEN=127.0.0.1:8620` (put an onion service or a TLS terminator in front) and
//!   LPs set `DISPUTES=https://…/v1/dispute` (or `http://` to loopback or a `.onion`). The LP
//!   POSTs `{v, chain, escrow, response, sig}`: `sig` is the LP hot key's EIP-191 signature
//!   over [`submission_message`]. The inbox accepts it only if this chain and escrow match and
//!   the signer is the fill's `filler` on chain, so nobody else can plant or overwrite the
//!   response for a fill; then it writes the same file the local inbox holds. Bodies are capped
//!   at 16 KiB; nothing is logged but counts. The LP's POST takes the send route (the mixnet
//!   when the privacy layer is on). A remote inbox (any host but loopback, `.onion` included)
//!   takes only a sealed body: without `DISPUTE_SEAL_PUB` the LP refuses to start and refuses
//!   to send (PQ-G14a, W4); a loopback inbox may still take plain JSON.
//!
//! - **Audit view** (local testing only, `AUDIT_DIR`, src/auditview.rs): an LP with its own
//!   keystore key also writes each shielded payment's record there, so the rehearsal's report
//!   can rate unchallenged claims; refused off the local chain ids.
//!
//! Built with the `zwallet` feature (orchard, librustzcash), like the `lp` role.

use crate::journal::{Sealer, read_sealed, write_sealed};
use crate::{env, PaymentStatement};
use alloy_primitives::{Address, B256, U256};
use anyhow::{Context, Result};
use k256::elliptic_curve::zeroize::Zeroizing;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// PQ15: the fill's receiver-leaf opening, as the Lane Z witness carries it (`p00r_lanez`): the
/// leaf's salt and its depth-8 path (siblings bottom-up), little-endian Pallas base elements. With
/// it the trusted verifier checks natively that the paid address is leaf `leafIndex` of the
/// order's `recvRoot`, the half of a Lane P statement that only the Halo2 proof bound before.
/// The payer and the locker hold it already (the payer needs it to prove); 288 bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recv {
    pub salt: [u8; 32],
    pub path: [[u8; 32]; p00r_lanez::RECV_DEPTH],
}

/// One payment we made.
///
/// As a dispute response it has two versions. **v1** (no `v` key): `fillId, lane, tag, txid,
/// index, opening`, what Lane T and every record before PQ15 hold. **v2** (`"v": 2`): v1 plus
/// `recvSalt` and `recvPath` ([`Recv`]), which the verifier needs to decide a Lane P claim
/// without the Halo2 proof (PQ15); a Lane P claim answered with v1 is judged false.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paid {
    pub fill_id: U256,
    pub lane: u8,
    pub tag: B256,
    pub txid: String,
    /// Lane T: the output index (vout). Shielded lanes: the action index in the Ironwood bundle.
    pub index: u32,
    /// Shielded lanes: `pk_d ‖ esk` of the paying output (64 bytes, hex). Secret until a dispute.
    pub opening: Option<String>,
    /// Lane P (v2): the receiver leaf's salt and path (PQ15). Attached when a response is
    /// published or a claim kit is made ([`with_receiver`]); the paid book needn't hold it.
    pub recv: Option<Recv>,
}

impl Paid {
    pub fn to_json(&self) -> serde_json::Value {
        let mut v = serde_json::json!({
            "fillId": self.fill_id.to_string(),
            "lane": self.lane,
            "tag": self.tag.to_string(),
            "txid": self.txid,
            "index": self.index,
            "opening": self.opening,
        });
        if let Some(r) = &self.recv {
            v["v"] = 2.into();
            v["recvSalt"] = alloy_primitives::hex::encode(r.salt).into();
            v["recvPath"] = r.path.iter().map(alloy_primitives::hex::encode).collect::<Vec<_>>().into();
        }
        v
    }

    /// v1 (no `v`) or v2 (`"v": 2` with a well-formed `recvSalt` and `recvPath`); any other
    /// version is refused.
    pub fn from_json(v: &serde_json::Value) -> Option<Self> {
        let b32 = |x: &serde_json::Value| -> Option<[u8; 32]> { alloy_primitives::hex::decode(x.as_str()?).ok()?.try_into().ok() };
        let recv = match v.get("v") {
            None => None,
            Some(n) if n.as_u64() == Some(2) => {
                let path: Vec<[u8; 32]> = v["recvPath"].as_array()?.iter().map(b32).collect::<Option<_>>()?;
                Some(Recv { salt: b32(&v["recvSalt"])?, path: path.try_into().ok()? })
            }
            Some(_) => return None,
        };
        Some(Paid {
            fill_id: v["fillId"].as_str()?.parse().ok()?,
            lane: u8::try_from(v["lane"].as_u64()?).ok()?,
            tag: v["tag"].as_str()?.parse().ok()?,
            txid: v["txid"].as_str()?.to_string(),
            index: u32::try_from(v["index"].as_u64()?).ok()?,
            opening: v["opening"].as_str().map(str::to_string),
            recv,
        })
    }

    /// The 64-byte opening, if any.
    pub fn opening_bytes(&self) -> Option<[u8; 64]> {
        let v = alloy_primitives::hex::decode(self.opening.as_deref()?).ok()?;
        v.try_into().ok()
    }
}

/// PQ15: `p` as a v2 response for a Lane P fill at leaf `leaf` of `recv_root`, its receiver
/// opening taken from the order's published Lane P receivers (`lanep::ShieldedReceivers`, which
/// the payer used to pay and prove). Unchanged if it already has one, is not Lane P, or the
/// receivers are not here; the verifier then judges the Lane P claim false, never true.
pub fn with_receiver(p: &Paid, recv_root: B256, leaf: u16) -> Paid {
    use ff::PrimeField;
    let mut p = p.clone();
    if p.lane == crate::LANE_P
        && p.recv.is_none()
        && let Some((_, salt, path)) = crate::lanep::ShieldedReceivers::load(recv_root).and_then(|r| r.leaf(leaf))
    {
        p.recv = Some(Recv { salt: salt.to_repr(), path: path.map(|x| x.to_repr()) });
    }
    p
}

/// [`with_receiver`] for a claimant that holds a kit's record (the sponsor, the fronter): the
/// fill's `recvRoot` and leaf from the claim's statement on chain; `p` unchanged if the read fails.
pub fn response_for(ctx: &crate::Ctx, fill_id: U256, f: &crate::Fill, p: &Paid) -> Paid {
    match crate::statement(ctx, fill_id, f) {
        Ok(s) => with_receiver(p, s.recvRoot, s.leafIndex),
        Err(_) => p.clone(),
    }
}

fn write_atomic(path: &Path, body: &str) -> Result<()> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, body)?;
    std::fs::rename(&tmp, path).with_context(|| path.display().to_string())
}

fn next_to_state(name: &str) -> PathBuf {
    Path::new(&env("STATE", "sim/state/eth.json")).with_file_name(name)
}

const PAID_AAD: &[u8] = b"p00rtal-paid-v1";

/// Every payment tag this LP paid, persisted so a restart keeps its dispute duties.
///
/// At rest (BD1p): `LP_DATA/paid.p00rs`, one sealed JSON blob `{v, paid, stubs}` under the hot
/// key (src/journal.rs). Once a fill is settled or released plus the 4-day buffer
/// (src/prune.rs) its record becomes a **stub**: the fill, lane and payment tag, which a
/// replay challenge still needs (a replay can cite our tag at any time); the txid, index and
/// opening are dropped.
pub struct PaidBook {
    path: Option<PathBuf>,
    sealer: Option<Sealer>,
    by_tag: BTreeMap<B256, Paid>,
    /// Pruned records: tag -> (fill, lane).
    stubs: BTreeMap<B256, (U256, u8)>,
}

impl PaidBook {
    /// `LP_DATA/paid.p00rs` (default `lp-<NAME>/` next to STATE). A plain `paid.json` left from
    /// before BD1p is merged in, sealed, then removed. A book that doesn't open (another key,
    /// or altered) is an error: the LP must not run without its dispute duties.
    pub fn open(name: &str, sealer: Sealer) -> Result<Self> {
        let dir = crate::datalock::data_dir(name);
        Self::open_at(dir.join("paid.p00rs"), &dir.join("paid.json"), sealer)
    }

    pub fn open_at(path: PathBuf, plain: &Path, sealer: Sealer) -> Result<Self> {
        let mut b = Self::read(path, sealer)?;
        if b.sealer.as_ref().is_some_and(|s| s.take_legacy_used()) {
            b.save()?; // PQ5: re-sealed once under the new key
        }
        if let Ok(text) = std::fs::read_to_string(plain) {
            let legacy: serde_json::Value = serde_json::from_str(&text).with_context(|| plain.display().to_string())?;
            for p in legacy.as_array().into_iter().flatten().filter_map(Paid::from_json) {
                b.by_tag.entry(p.tag).or_insert(p);
            }
            b.save()?;
            crate::prune::remove_migrated(plain)?;
        }
        Ok(b)
    }

    /// Reads a sealed book without migrating anything (the sim report's audit).
    pub fn read(path: PathBuf, sealer: Sealer) -> Result<Self> {
        let mut b = Self { path: Some(path), sealer: Some(sealer), by_tag: BTreeMap::new(), stubs: BTreeMap::new() };
        if let Some(pt) = read_sealed(b.path.as_ref().expect("set"), b.sealer.as_ref().expect("set"), PAID_AAD)? {
            let v: serde_json::Value = serde_json::from_slice(&pt).context("paid book: not JSON")?;
            anyhow::ensure!(v["v"].as_u64() == Some(1), "paid book: unknown version");
            b.by_tag = v["paid"].as_array().into_iter().flatten().filter_map(Paid::from_json).map(|p| (p.tag, p)).collect();
            for s in v["stubs"].as_array().into_iter().flatten() {
                let (Some(fill), Some(lane), Some(tag)) = (s["fillId"].as_str().and_then(|f| f.parse().ok()), s["lane"].as_u64().and_then(|l| u8::try_from(l).ok()), s["tag"].as_str().and_then(|t| t.parse().ok())) else {
                    anyhow::bail!("paid book: a malformed stub");
                };
                b.stubs.insert(tag, (fill, lane));
            }
        }
        Ok(b)
    }

    fn save(&self) -> Result<()> {
        let (Some(path), Some(sealer)) = (&self.path, &self.sealer) else { return Ok(()) };
        let stubs: Vec<serde_json::Value> = self.stubs.iter().map(|(t, (f, l))| serde_json::json!({"fillId": f.to_string(), "lane": l, "tag": t.to_string()})).collect();
        let body = serde_json::json!({"v": 1, "paid": self.by_tag.values().map(Paid::to_json).collect::<Vec<_>>(), "stubs": stubs});
        write_sealed(path, sealer, PAID_AAD, &Zeroizing::new(body.to_string().into_bytes()))
    }

    /// Records a payment (idempotent). A failed write is returned, not hidden: losing an opening
    /// loses the ability to answer a dispute.
    pub fn record(&mut self, p: Paid) -> Result<()> {
        if self.by_tag.get(&p.tag) == Some(&p) {
            return Ok(());
        }
        self.stubs.remove(&p.tag);
        self.by_tag.insert(p.tag, p);
        self.save()
    }

    pub fn get(&self, tag: &B256) -> Option<&Paid> {
        self.by_tag.get(tag)
    }

    /// Our payment for `fill_id`, if we made one (a restarted LP must not pay twice).
    pub fn by_fill(&self, fill_id: U256) -> Option<&Paid> {
        self.by_tag.values().find(|p| p.fill_id == fill_id)
    }

    /// The fill we paid with `tag`, full record or stub.
    pub fn fill_of(&self, tag: &B256) -> Option<U256> {
        self.by_tag.get(tag).map(|p| p.fill_id).or_else(|| self.stubs.get(tag).map(|s| s.0))
    }

    /// Should we challenge a claim on `fill_id` citing `tag`? Yes iff we paid that tag for
    /// another fill: our own fill's claim is the only one that payment can make true.
    pub fn is_replay(&self, fill_id: U256, tag: &B256) -> bool {
        self.fill_of(tag).is_some_and(|f| f != fill_id)
    }
}

impl crate::prune::FillStore for PaidBook {
    fn fills(&self) -> Result<std::collections::BTreeSet<String>> {
        Ok(self.by_tag.values().map(|p| p.fill_id.to_string()).collect())
    }

    /// Full records of gone fills become stubs.
    fn drop_fills(&mut self, gone: &std::collections::BTreeSet<String>) -> Result<usize> {
        let tags: Vec<B256> = self.by_tag.values().filter(|p| gone.contains(&p.fill_id.to_string())).map(|p| p.tag).collect();
        for t in &tags {
            if let Some(p) = self.by_tag.remove(t) {
                self.stubs.insert(p.tag, (p.fill_id, p.lane));
            }
        }
        if !tags.is_empty() {
            self.save()?;
        }
        Ok(tags.len())
    }
}

/// The trusted verifier's inbox (`DISPUTES`, default `disputes` next to STATE).
pub fn responses_dir() -> PathBuf {
    std::env::var("DISPUTES").map(PathBuf::from).unwrap_or_else(|_| next_to_state("disputes"))
}

/// The dispute responses for this deployment as a prunable store (src/prune.rs).
pub fn response_files(chain: u64, escrow: Address) -> crate::prune::FillFiles {
    response_files_in(&responses_dir(), chain, escrow)
}

fn response_files_in(dir: &Path, chain: u64, escrow: Address) -> crate::prune::FillFiles {
    crate::prune::FillFiles { dir: dir.to_path_buf(), prefix: format!("{chain}-{escrow}-"), exts: &["p00rs", "json"] }
}

/// A response as the LP hands it to a local inbox (plain: the LP can't seal for the verifier;
/// the verifier seals it on its next round).
fn response_path(dir: &Path, chain: u64, escrow: Address, fill_id: U256) -> PathBuf {
    dir.join(format!("{chain}-{escrow}-{fill_id}.json"))
}

/// A response as the verifier keeps it: sealed under its own key.
fn sealed_response_path(dir: &Path, chain: u64, escrow: Address, fill_id: U256) -> PathBuf {
    dir.join(format!("{chain}-{escrow}-{fill_id}.p00rs"))
}

fn response_aad(chain: u64, escrow: Address, fill_id: U256) -> Vec<u8> {
    format!("p00rtal-dispute-response-v1/{chain}/{escrow}/{fill_id}").into_bytes()
}

fn store_response(dir: &Path, chain: u64, escrow: Address, p: &Paid, s: &Sealer) -> Result<()> {
    let pt = Zeroizing::new(p.to_json().to_string().into_bytes());
    write_sealed(&sealed_response_path(dir, chain, escrow, p.fill_id), s, &response_aad(chain, escrow, p.fill_id), &pt)
}

/// The verifier's round: seals every plain response an LP dropped into the local inbox, then
/// removes the plain file. Returns how many.
pub fn seal_responses(chain: u64, escrow: Address, s: &Sealer) -> usize {
    seal_responses_in(&responses_dir(), chain, escrow, s)
}

fn seal_responses_in(dir: &Path, chain: u64, escrow: Address, s: &Sealer) -> usize {
    let Ok(rd) = std::fs::read_dir(dir) else { return 0 };
    let prefix = format!("{chain}-{escrow}-");
    let ids: Vec<U256> = rd.flatten().filter_map(|e| e.file_name().to_str()?.strip_prefix(&prefix)?.strip_suffix(".json")?.parse().ok()).collect();
    ids.into_iter().filter(|id| load_response_in(dir, chain, escrow, *id, Some(s), true).is_some() && !response_path(dir, chain, escrow, *id).exists()).count()
}

/// `DISPUTES` names a remote inbox: `https://…`, or `http://` to loopback or a `.onion`.
fn remote_inbox() -> Option<String> {
    std::env::var("DISPUTES").ok().filter(|d| crate::inbox::acceptable_url(d))
}

/// PQ-G14a (W4): the rule for sending a response to a remote inbox. A non-loopback inbox
/// (`https://` to another host, or a `.onion`) takes only a sealed response, so the opening
/// never rests on the transport's classical key exchange; `None` (no `DISPUTE_SEAL_PUB`) is
/// refused there. A loopback inbox (`127.0.0.0/8`, `localhost`, `::1`) never leaves the box
/// and may still take a plain body.
pub fn sealing_rule(url: &str, key: Option<&crate::pqseal::PublicKey>) -> Result<()> {
    anyhow::ensure!(
        key.is_some() || crate::inbox::is_loopback_url(url),
        "DISPUTES names a remote inbox ({}) but DISPUTE_SEAL_PUB is unset: a remote inbox takes only a sealed response; set DISPUTE_SEAL_PUB to the verifier's key (`p00r-worker seal-key dispute` on the verifier)",
        crate::net::redact(url)
    );
    Ok(())
}

/// Start-up check (every long-running role): a remote `DISPUTES` needs a parseable
/// `DISPUTE_SEAL_PUB`, so a misconfigured LP stops here instead of at its first challenge.
pub fn check_remote_sealing() -> Result<()> {
    match remote_inbox() {
        Some(url) => sealing_rule(&url, crate::pqseal::dispute_public()?.as_ref()).context("refusing to start"),
        None => Ok(()),
    }
}

/// T-8 (c): a dispute response is published only once the claim is challenged, never with the
/// claim itself (the opening stays private unless a dispute needs it).
pub fn response_due(claim_status: u8) -> bool {
    claim_status == crate::CL_CHALLENGED
}

/// What the claimant signs (EIP-191) to hand its response to a remote inbox.
pub fn submission_message(chain: u64, escrow: Address, response: &str) -> String {
    format!("p00rtal dispute response v1\nchain: {chain}\nescrow: {escrow:#x}\nresponse: {response}")
}

/// Signs an EIP-191 prehash with the claimant's hot key (`r ‖ s ‖ v`).
pub type Sign<'a> = &'a dyn Fn(B256) -> Result<[u8; 65]>;

/// Answer a challenge on our claim: hand the verifier what it needs (and only for this fill).
/// Returns where it went (a path, or "remote inbox").
pub fn publish_response(chain: u64, escrow: Address, p: &Paid, sign: Sign) -> Result<String> {
    let key = if remote_inbox().is_some() { crate::pqseal::dispute_public()? } else { None };
    publish_response_with(remote_inbox().as_deref(), key, chain, escrow, p, sign)
}

/// [`publish_response`] with `DISPUTES` (when a URL) and `DISPUTE_SEAL_PUB` already read.
fn publish_response_with(remote: Option<&str>, key: Option<crate::pqseal::PublicKey>, chain: u64, escrow: Address, p: &Paid, sign: Sign) -> Result<String> {
    let body = p.to_json().to_string();
    if let Some(url) = remote {
        // A remote inbox without the key is refused before anything is signed or sent
        // (PQ-G14a, W4); only loopback may take plain JSON.
        sealing_rule(url, key.as_ref())?;
        let h = alloy_primitives::eip191_hash_message(submission_message(chain, escrow, &body));
        let sig = sign(h)?;
        let req = serde_json::json!({"v": 1, "chain": chain, "escrow": escrow, "response": body, "sig": alloy_primitives::Bytes::copy_from_slice(&sig)});
        // PQ4: sealed to the verifier's published hybrid key (DISPUTE_SEAL_PUB, src/pqseal.rs),
        // so the opening no longer rests on the transport's classical key exchange.
        match key {
            Some(pk) => crate::inbox::post_bytes(&url, "dispute inbox", "application/octet-stream", crate::pqseal::seal_to(&pk, crate::pqseal::Role::Dispute, chain, escrow, req.to_string().as_bytes())?)?,
            None => crate::inbox::post(&url, "dispute inbox", &req)?,
        }
        return Ok("remote inbox".into());
    }
    let path = response_path(&responses_dir(), chain, escrow, p.fill_id);
    write_atomic(&path, &body)?;
    Ok(path.display().to_string())
}

/// Checks one remote submission. `claimant(fill_id)` reads the fill's current claimant on chain
/// (`IEscrow.claimant`: the filler, or the fronter once the fill is fronted; C-4 / N-3), so a
/// fronter's response is accepted and the holder it bought from is refused. Ok is the accepted
/// response; Err is a short `[a-z_]` code for the reply.
pub fn accept_submission(body: &[u8], chain: u64, escrow: Address, claimant: &dyn Fn(U256) -> Result<Address>) -> std::result::Result<Paid, &'static str> {
    let v: serde_json::Value = serde_json::from_slice(body).map_err(|_| "bad_json")?;
    if v["v"].as_u64() != Some(1) {
        return Err("bad_version");
    }
    if v["chain"].as_u64() != Some(chain) || v["escrow"].as_str().and_then(|e| e.parse::<Address>().ok()) != Some(escrow) {
        return Err("wrong_deployment");
    }
    let resp = v["response"].as_str().ok_or("bad_response")?;
    let p = serde_json::from_str(resp).ok().and_then(|r| Paid::from_json(&r)).ok_or("bad_response")?;
    let sig: alloy_primitives::Bytes = v["sig"].as_str().and_then(|s| s.parse().ok()).ok_or("bad_signature")?;
    let h = alloy_primitives::eip191_hash_message(submission_message(chain, escrow, resp));
    // high-s twins and malformed signatures are refused
    let signer = crate::evmkey::recover(h, &sig).ok_or("bad_signature")?;
    match claimant(p.fill_id) {
        Ok(f) if f == signer && f != Address::ZERO => Ok(p),
        Ok(_) => Err("not_the_claimant"),
        Err(_) => Err("chain_unavailable"),
    }
}

/// Serves the remote inbox on `listen` (src/inbox.rs).
/// PQ4: with `DISPUTE_SEAL_KEY` published, only sealed submissions are taken (src/pqseal.rs).
pub fn serve_inbox(listen: &str, chain: u64, escrow: Address, claimant: Box<dyn Fn(U256) -> Result<Address> + Send>, sealer: Sealer) -> Result<()> {
    let role = crate::pqseal::Role::Dispute;
    let seal = crate::pqseal::Receiver::load(role, &role.key_path(), false, chain, escrow)?;
    crate::inbox::serve(
        listen,
        "dispute-inbox",
        "/v1/dispute",
        Box::new(move |body: &[u8]| {
            let body = crate::pqseal::open_body(seal.as_ref(), body, false)?;
            let p = accept_submission(&body, chain, escrow, &*claimant)?;
            store_response(&responses_dir(), chain, escrow, &p, &sealer).map_err(|_| "store_failed")
        }),
    )
}

/// The response to a challenge on `fill_id`, if its claimant published one: the verifier's
/// sealed copy, or a plain one an LP dropped into the local inbox (with `migrate`, sealed and
/// removed here).
pub fn load_response(chain: u64, escrow: Address, fill_id: U256, sealer: Option<&Sealer>, migrate: bool) -> Option<Paid> {
    load_response_in(&responses_dir(), chain, escrow, fill_id, sealer, migrate)
}

fn load_response_in(dir: &Path, chain: u64, escrow: Address, fill_id: U256, sealer: Option<&Sealer>, migrate: bool) -> Option<Paid> {
    if let Some(s) = sealer
        && let Ok(Some(pt)) = read_sealed(&sealed_response_path(dir, chain, escrow, fill_id), s, &response_aad(chain, escrow, fill_id))
    {
        let v: serde_json::Value = serde_json::from_slice(&pt).ok()?;
        let p = Paid::from_json(&v).filter(|p| p.fill_id == fill_id)?;
        if s.take_legacy_used() && migrate {
            let _ = store_response(dir, chain, escrow, &p, s); // PQ5: re-sealed once under the new key
        }
        return Some(p);
    }
    let plain = response_path(dir, chain, escrow, fill_id);
    let v = serde_json::from_str(&std::fs::read_to_string(&plain).ok()?).ok()?;
    let p = Paid::from_json(&v).filter(|p| p.fill_id == fill_id)?;
    if let Some(s) = sealer.filter(|_| migrate)
        && store_response(dir, chain, escrow, &p, s).is_ok()
    {
        let _ = crate::prune::remove_migrated(&plain);
    }
    Some(p)
}

/// The memo-rule half of a shielded statement, checked from one action: the opening opens the
/// output (so its note commits to `cmx`), its memo binds exactly this statement's fill, the
/// note's tag (recomputed from the opened note: `Poseidon(DOMAIN, ψ, cmx)`, which public data
/// can't give) is the claimed tag, and its value is the fill amount. (Receiver leaf, anchor and
/// block range are the other halves: [`check_lane_p_action`], [`memo_rule_with`].) `Err` says
/// why it fails. Since PQ15 the verifier runs it only inside [`check_lane_p_action`]; early
/// fronting (`early.rs`) also calls it and then checks the receiver leaf itself.
pub fn check_shielded_action(action: &p00r_memo::ActionFields, opening: &[u8; 64], s: &PaymentStatement) -> std::result::Result<(), String> {
    opened_note(action, opening, s).map(|_| ())
}

/// The memo-rule half: the opened note, if its memo, tag and value hold for `s`.
fn opened_note(action: &p00r_memo::ActionFields, opening: &[u8; 64], s: &PaymentStatement) -> std::result::Result<orchard::Note, String> {
    let note = p00r_memo::check_memo_binding(action, &p00r_memo::Opening(*opening), &s.fillBinding.0).map_err(|e| e.to_string())?;
    if B256::from(p00r_memo::payment_tag(&note)) != s.paymentTag {
        return Err("the opened note's payment tag is not the claimed tag".into());
    }
    if U256::from(note.value().inner()) != s.amount {
        return Err(format!("note value {} is not the fill amount {}", note.value().inner(), s.amount));
    }
    Ok(note)
}

/// PQ15: the Lane Z statement, run natively on one Lane P action, so the trusted verifier decides
/// the claim without trusting the payer's Halo2 proof. Rules 2, 5 and 6 (amount, tag, memo:
/// the memo-rule half, `p00r_memo` as in the guest) and rule 3, the receiver: the opened
/// note's address with the response's salt and path is leaf `leafIndex` of `recvRoot`
/// (`p00r_lanez::check_receiver`, the guest's own code). Rule 4 (the anchor) is
/// [`memo_rule_with`]'s: the action is in a transaction our node has mined at or below the anchor
/// checkpoint, whose root `claim_holds` checks against our node. Rule 1 (the rseed-derived
/// binding) is Lane Z's; Lane P's payer picks a random rseed, and the memo binds instead, read
/// here from the mined transaction, so the chain authenticates it. A v1 response (no receiver)
/// is false.
pub fn check_lane_p_action(action: &p00r_memo::ActionFields, opening: &[u8; 64], recv: Option<&Recv>, s: &PaymentStatement) -> std::result::Result<(), String> {
    let note = opened_note(action, opening, s)?;
    let r = recv.ok_or("a v1 response: no receiver salt and path")?;
    p00r_lanez::check_receiver(&s.recvRoot.0, s.leafIndex, &note.recipient(), &r.salt, &r.path).map_err(|e| format!("receiver leaf: {e}"))
}

/// Sim report only (ground truth): the record of whichever LP paid `tag`, from every LP's
/// private paid book under `LP_DATA_ROOT` (default `lp-data` next to STATE) that opens with
/// `sealer` (the sim's dev accounts share one fixture key, which hides nothing; a keystore
/// LP's book stays closed to it), then, on a local chain id, the test-only audit view
/// (`AUDIT_DIR`, src/auditview.rs) that keystore LPs write for the rehearsal. A replay's tag
/// names the LP's own payment, whose memo binds the LP's fill, so the replay stays false.
fn audit_record(chain: u64, tag: &B256, sealer: &dyn Fn() -> Sealer) -> Option<Paid> {
    let root = std::env::var("LP_DATA_ROOT").map(PathBuf::from).unwrap_or_else(|_| next_to_state("lp-data"));
    // Off a local chain id the report refuses to start with AUDIT_DIR (src/main.rs, `report`).
    let view = crate::auditview::dir(chain).ok().flatten();
    audit_record_in(&root, view.as_deref(), tag, sealer)
}

fn audit_record_in(root: &Path, view: Option<&Path>, tag: &B256, sealer: &dyn Fn() -> Sealer) -> Option<Paid> {
    for d in std::fs::read_dir(root).into_iter().flatten().flatten() {
        let found = match PaidBook::read(d.path().join("paid.p00rs"), sealer()) {
            Ok(b) => b.get(tag).cloned(),
            Err(_) => None,
        };
        // A book not yet migrated (its LP hasn't restarted since BD1p).
        let found = found.or_else(|| {
            let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(d.path().join("paid.json")).ok()?).ok()?;
            v.as_array()?.iter().filter_map(Paid::from_json).find(|p| p.tag == *tag)
        });
        if found.is_some() {
            return found;
        }
    }
    Paid::from_json(&crate::auditview::read(view?, tag)?).filter(|p| p.tag == *tag)
}

/// The test-only audit view (src/auditview.rs): a shielded payment's record, exactly as the
/// sealed book holds it, for the report. `dir` is `AUDIT_DIR`, checked against the chain id when
/// the LP starts; none: nothing is written. Lane T has no opening, so nothing is written for it.
pub fn audit_write(dir: Option<&Path>, p: &Paid) -> Result<()> {
    match dir {
        Some(d) if p.opening.is_some() => crate::auditview::write(d, &p.tag, &p.to_json()),
        _ => Ok(()),
    }
}

/// Which payment record of a claim kit (its `dispute`, the payer's opening) the audit view
/// takes for `fill_id`: a Lane P record of that fill only. None: nothing to write.
pub fn audit_paid_of_kit(fill_id: U256, dispute: Option<&serde_json::Value>) -> Option<Paid> {
    dispute.and_then(Paid::from_json).filter(|p| p.lane == crate::LANE_P && p.fill_id == fill_id && p.opening.is_some())
}

/// The test-only audit view (L-28b, checklist gap 15): the payer's record of a visitor's Lane P
/// payment, from the claim kit the tab handed over, with its receiver leaf. No LP paid it, so
/// no LP book holds it; the fronter writes it when it buys the payout and the executor when it
/// claims the fill it sponsors (a fill no one fronts). The report re-checks every record against
/// the transaction and the claim's statement, so a record never makes a false claim true.
/// Ok(false): no view, or nothing to write. Never logs the directory or the record.
pub fn audit_kit(ctx: &crate::Ctx, dir: Option<&Path>, fill_id: U256, dispute: Option<&serde_json::Value>) -> Result<bool> {
    let (Some(dir), Some(p)) = (dir, audit_paid_of_kit(fill_id, dispute)) else { return Ok(false) };
    let f = ctx.fill(fill_id)?;
    audit_write(Some(dir), &response_for(ctx, fill_id, &f, &p))?;
    Ok(true)
}

/// The trusted verifier's rule for a Lane P statement: fetch the response's transaction, check it
/// is mined in `[minHeight, maxHeight]` and at or below the anchor, take action `index` of its
/// **Ironwood** bundle and run [`check_lane_p_action`] (PQ15: the native statement, receiver
/// leaf included). False without a published response (`audit`: the sim report may also use the
/// LP books, see [`audit_record`], with the receiver from the order's receivers). `sealer` opens
/// the verifier's sealed responses (purpose `disputes`) and, for the audit, the LP books (`paid`).
pub fn lane_p_memo_rule(z: &crate::rpc::Zcash, chain: u64, escrow: Address, s: &PaymentStatement, audit: bool, sealer: &dyn Fn(&str) -> Sealer) -> Result<bool> {
    let Some(resp) = lane_p_record(chain, escrow, s, audit, sealer) else { return Ok(false) };
    memo_rule_with(z, s, &resp)
}

/// The record [`lane_p_memo_rule`] judges `s` with: the published dispute response, or (`audit`)
/// a paying LP's record. None: no opening to judge with; the report then tells "unjudged" from
/// "false" by whether the audit view is allowed on `chain` (src/main.rs, `claim_audit`).
pub fn lane_p_record(chain: u64, escrow: Address, s: &PaymentStatement, audit: bool, sealer: &dyn Fn(&str) -> Sealer) -> Option<Paid> {
    // The report (audit) only reads: the verifier is the one that seals what LPs drop in.
    load_response(chain, escrow, s.fillId, Some(&sealer("disputes")), !audit)
        .or_else(|| if audit { audit_record(chain, &s.paymentTag, &|| sealer("paid")).map(|p| with_receiver(&p, s.recvRoot, s.leafIndex)) } else { None })
}

/// The rule for `s` with a given dispute record (the verifier: the published response; a
/// fronter: the opening the payer handed it before the front, with [`with_receiver`]).
pub fn memo_rule_with(z: &crate::rpc::Zcash, s: &PaymentStatement, resp: &Paid) -> Result<bool> {
    let Some(opening) = resp.opening_bytes() else { return Ok(false) };
    // A9a, as B17: FALSE only on the node's own "no such transaction"; an RPC error waits.
    let Some(tx) = z.find_tx(&resp.txid)? else { return Ok(false) };
    let height = tx["height"].as_u64().unwrap_or(u64::MAX); // unmined: out of range
    if height < s.minHeight as u64 || height > s.maxHeight as u64 {
        return Ok(false);
    }
    // PQ15, rule 4: in the anchor's tree iff mined on our chain at or below the anchor height
    // (the checkpoint's root is our node's own at that height: `claim_holds`).
    if height > s.anchorHeight as u64 {
        return Ok(false);
    }
    let raw = alloy_primitives::hex::decode(tx["hex"].as_str().context("getrawtransaction hex")?)?;
    let branch = crate::zwallet::Net::from_env()?.branch(height as u32);
    let parsed = zcash_primitives::transaction::Transaction::read(&raw[..], branch)?;
    let Some(action) = parsed.ironwood_bundle().and_then(|b| b.actions().get(resp.index as usize)) else { return Ok(false) };
    Ok(check_lane_p_action(&p00r_memo::ActionFields::from(action), &opening, resp.recv.as_ref(), s).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_submission_needs_the_fillers_signature() {
        let k = crate::evmkey::HotKey::generate().unwrap();
        let other = crate::evmkey::HotKey::generate().unwrap();
        let escrow = Address::repeat_byte(0xe5);
        let p = Paid { fill_id: U256::from(7), lane: 1, tag: B256::repeat_byte(3), txid: "ab".repeat(32), index: 0, opening: Some("11".repeat(64)), recv: None };
        let body = p.to_json().to_string();
        let sub = |key: &crate::evmkey::HotKey, chain: u64| {
            let h = alloy_primitives::eip191_hash_message(submission_message(chain, escrow, &body));
            let sig = crate::ticket::sign(key, h).unwrap();
            serde_json::json!({"v": 1, "chain": chain, "escrow": escrow, "response": body, "sig": alloy_primitives::Bytes::copy_from_slice(&sig)}).to_string()
        };
        let filler = |id: U256| -> Result<Address> { Ok(if id == U256::from(7) { k.address } else { Address::ZERO }) };
        assert_eq!(accept_submission(sub(&k, 31337).as_bytes(), 31337, escrow, &filler).unwrap(), p);
        assert_eq!(accept_submission(sub(&other, 31337).as_bytes(), 31337, escrow, &filler).unwrap_err(), "not_the_claimant");
        assert_eq!(accept_submission(sub(&k, 1).as_bytes(), 31337, escrow, &filler).unwrap_err(), "wrong_deployment");
        // a tampered response no longer matches the signature
        let tampered = sub(&k, 31337).replace(&"11".repeat(64), &"22".repeat(64));
        assert_eq!(accept_submission(tampered.as_bytes(), 31337, escrow, &filler).unwrap_err(), "not_the_claimant");
        assert_eq!(accept_submission(b"{", 31337, escrow, &filler).unwrap_err(), "bad_json");
        // PQ4: the same submission sealed to the verifier's hybrid key opens and is accepted; no
        // byte of the opening is in the box.
        let r = crate::pqseal::Receiver::new(crate::pqseal::Role::Dispute, &[9u8; 32], 31337, escrow);
        let sealed = crate::pqseal::seal_to(r.public(), crate::pqseal::Role::Dispute, 31337, escrow, sub(&k, 31337).as_bytes()).unwrap();
        assert!(!alloy_primitives::hex::encode(&sealed).contains(&"11".repeat(64)));
        let opened = crate::pqseal::open_body(Some(&r), &sealed, false).unwrap();
        assert_eq!(accept_submission(&opened, 31337, escrow, &filler).unwrap(), p);
    }

    /// PQ-G14a (W4): a remote inbox (another host over https, or a .onion) gets nothing without
    /// DISPUTE_SEAL_PUB, not even a signature; a loopback inbox still takes a plain body, and
    /// with the key the body is sealed and opens at the inbox.
    #[test]
    fn a_remote_inbox_needs_the_seal_key_and_loopback_may_stay_plain() {
        let k = crate::evmkey::HotKey::generate().unwrap();
        let escrow = Address::repeat_byte(0xe5);
        let p = Paid { fill_id: U256::from(7), lane: 1, tag: B256::repeat_byte(3), txid: "ab".repeat(32), index: 0, opening: Some("11".repeat(64)), recv: None };
        let signed = std::cell::Cell::new(0);
        let sign = |h: B256| -> Result<[u8; 65]> {
            signed.set(signed.get() + 1);
            crate::ticket::sign(&k, h)
        };
        for url in ["https://verifier.example/v1/dispute", "http://verifierabc.onion/v1/dispute", "https://127.0.0.1.example/v1/dispute"] {
            let e = publish_response_with(Some(url), None, 31337, escrow, &p, &sign).unwrap_err().to_string();
            assert!(e.contains("DISPUTE_SEAL_PUB is unset"), "{url}: {e}");
            assert!(sealing_rule(url, None).is_err());
        }
        assert_eq!(signed.get(), 0, "refused before signing or sending");
        let r = std::sync::Arc::new(crate::pqseal::Receiver::new(crate::pqseal::Role::Dispute, &[9u8; 32], 31337, escrow));
        assert!(sealing_rule("https://verifier.example/v1/dispute", Some(r.public())).is_ok());
        assert!(sealing_rule("http://localhost:8620/v1/dispute", None).is_ok());
        // A loopback inbox: plain without a key, sealed with one; both accepted.
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{port}/v1/dispute");
        let (tx, rx) = std::sync::mpsc::channel::<(bool, Paid)>();
        let (key, tx, who) = (r.clone(), std::sync::Mutex::new(tx), k.address);
        crate::inbox::serve(
            &format!("127.0.0.1:{port}"),
            "test-w4-inbox",
            "/v1/dispute",
            Box::new(move |body: &[u8]| {
                let sealed = crate::pqseal::is_sealed(body);
                let body = crate::pqseal::open_body(Some(&key), body, true)?;
                let got = accept_submission(&body, 31337, escrow, &|_| Ok(who))?;
                let _ = tx.lock().unwrap().send((sealed, got));
                Ok(())
            }),
        )
        .unwrap();
        assert_eq!(publish_response_with(Some(&url), None, 31337, escrow, &p, &sign).unwrap(), "remote inbox");
        assert_eq!(rx.recv().unwrap(), (false, p.clone()), "loopback, no key: plain");
        assert_eq!(publish_response_with(Some(&url), Some(r.public().clone()), 31337, escrow, &p, &sign).unwrap(), "remote inbox");
        assert_eq!(rx.recv().unwrap(), (true, p.clone()), "with the key: sealed and opened");
        assert_eq!(signed.get(), 2);
    }

    /// T-9 (C-4 / N-3): once a fill is fronted the inbox takes the fronter's response (the
    /// fill's current `claimant`) and refuses the filler it bought from.
    #[test]
    fn remote_inbox_accepts_the_current_claimant() {
        let filler = crate::evmkey::HotKey::generate().unwrap();
        let fronter = crate::evmkey::HotKey::generate().unwrap();
        let escrow = Address::repeat_byte(0xe5);
        let p = Paid { fill_id: U256::from(7), lane: 1, tag: B256::repeat_byte(3), txid: "ab".repeat(32), index: 0, opening: Some("11".repeat(64)), recv: None };
        let body = p.to_json().to_string();
        let sub = |key: &crate::evmkey::HotKey| {
            let h = alloy_primitives::eip191_hash_message(submission_message(31337, escrow, &body));
            let sig = crate::ticket::sign(key, h).unwrap();
            serde_json::json!({"v": 1, "chain": 31337, "escrow": escrow, "response": body, "sig": alloy_primitives::Bytes::copy_from_slice(&sig)}).to_string()
        };
        let before = |_: U256| -> Result<Address> { Ok(filler.address) };
        let after = |_: U256| -> Result<Address> { Ok(fronter.address) };
        assert_eq!(accept_submission(sub(&filler).as_bytes(), 31337, escrow, &before).unwrap(), p, "before the front: the filler");
        assert_eq!(accept_submission(sub(&fronter).as_bytes(), 31337, escrow, &before).unwrap_err(), "not_the_claimant");
        assert_eq!(accept_submission(sub(&fronter).as_bytes(), 31337, escrow, &after).unwrap(), p, "after the front: the fronter");
        assert_eq!(accept_submission(sub(&filler).as_bytes(), 31337, escrow, &after).unwrap_err(), "not_the_claimant", "the former holder is refused");
        let down = |_: U256| -> Result<Address> { anyhow::bail!("rpc down") };
        assert_eq!(accept_submission(sub(&fronter).as_bytes(), 31337, escrow, &down).unwrap_err(), "chain_unavailable");
    }

    /// T-8 (b) and (d): the disclosure boundary of a dispute record.
    #[test]
    fn dispute_record_holds_exactly_its_fields() {
        let p = Paid { fill_id: U256::from(7), lane: 1, tag: B256::repeat_byte(3), txid: "ab".repeat(32), index: 2, opening: Some("11".repeat(64)), recv: None };
        let v = p.to_json();
        let keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["fillId", "index", "lane", "opening", "tag", "txid"]);
        assert_eq!(format!("{:?}", p00r_memo::Opening([0x11; 64])), "Opening(..)", "never in logs");
        assert_eq!(Paid::from_json(&v), Some(p));
    }

    /// PQ15: the v2 response adds exactly the receiver leaf's salt and path; v1 still reads; a
    /// malformed v2 or another version is refused, never read as v1.
    #[test]
    fn dispute_response_v2_adds_the_receiver_leaf() {
        let recv = Recv { salt: [0x21; 32], path: core::array::from_fn(|i| [i as u8; 32]) };
        let p = Paid { fill_id: U256::from(7), lane: 1, tag: B256::repeat_byte(3), txid: "ab".repeat(32), index: 2, opening: Some("11".repeat(64)), recv: Some(recv) };
        let v = p.to_json();
        let keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["fillId", "index", "lane", "opening", "recvPath", "recvSalt", "tag", "txid", "v"]);
        assert_eq!(v["v"], 2);
        assert_eq!(Paid::from_json(&v), Some(p.clone()));
        assert_eq!(v.to_string().len() - Paid { recv: None, ..p.clone() }.to_json().to_string().len(), 633, "JSON bytes v2 adds (288 raw)");
        let mut bad = v.clone();
        bad["recvPath"].as_array_mut().unwrap().pop();
        assert_eq!(Paid::from_json(&bad), None, "a 7-node path");
        let mut bad = v.clone();
        bad["recvSalt"] = "zz".into();
        assert_eq!(Paid::from_json(&bad), None);
        let mut bad = v.clone();
        bad["v"] = 3.into();
        assert_eq!(Paid::from_json(&bad), None, "an unknown version");
        // Sealed (PQ4) as a remote submission, v2 takes one more 1 KiB padding step.
        let sealed = |p: &Paid| {
            let env = serde_json::json!({"v": 1, "chain": 84532, "escrow": Address::repeat_byte(0xe5), "response": p.to_json().to_string(), "sig": alloy_primitives::Bytes::from(vec![0xaa; 65])});
            crate::pqseal::sealed_len(env.to_string().len())
        };
        assert_eq!((sealed(&Paid { recv: None, ..p.clone() }), sealed(&p)), (2169, 3193));
        assert!(sealed(&p) < crate::inbox::MAX_BODY);
        // An LP or a web payer's v1 record of a Lane P fill whose receivers are not here stays v1.
        let v1 = Paid { recv: None, ..p };
        assert_eq!(with_receiver(&v1, B256::repeat_byte(0x99), 0), v1);
    }

    /// T-8 (c): the LP publishes its response only for a challenged claim of its own.
    #[test]
    fn response_only_after_a_challenge() {
        for (st, due) in [(crate::CL_NONE, false), (crate::CL_PENDING, false), (crate::CL_CHALLENGED, true), (crate::CL_PROVEN, false)] {
            assert_eq!(response_due(st), due, "claim status {st}");
        }
    }

    /// A one-method zebrad stand-in: `getrawtransaction` from a fixed map (T-7).
    fn mock_zebrad(txs: Vec<(String, serde_json::Value)>) -> crate::rpc::Zcash {
        use std::io::{BufRead, BufReader, Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let mut r = BufReader::new(&s);
                let mut len = 0usize;
                let mut line = String::new();
                loop {
                    line.clear();
                    if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; len];
                let _ = r.read_exact(&mut body);
                let req: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
                let txid = req["params"][0].as_str().unwrap_or("").to_string();
                let reply = match txs.iter().find(|(t, _)| *t == txid) {
                    Some((_, v)) => serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": v}),
                    None => serde_json::json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -5, "message": "No such mempool or main chain transaction"}}),
                };
                let out = reply.to_string();
                let mut w = &s;
                let _ = write!(w, "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{out}", out.len());
            }
        });
        crate::rpc::Zcash::new(url)
    }

    /// T-7 (the cases that need no real Ironwood transaction): the memo rule is false for a
    /// response without an opening, for a transaction our node doesn't know (another tx), for an
    /// unmined one, and for one mined below `minHeight` or above `maxHeight`. The other T-7 cases
    /// (the change output, the dummy action, an Orchard-bundle action) need a real v6
    /// transaction and are covered at the action level by `check_shielded_action` and
    /// `p00r-memo`'s tests.
    #[test]
    fn memo_rule_against_a_mock_node() {
        let mined = |h: u64| serde_json::json!({"height": h, "hex": "00"});
        let z = mock_zebrad(vec![
            ("aa".repeat(32), serde_json::json!({"height": null, "hex": "00"})),
            ("bb".repeat(32), mined(99)),
            ("cc".repeat(32), mined(201)),
        ]);
        let s = PaymentStatement { fillId: U256::from(1), minHeight: 100, maxHeight: 200, lane: 1, ..Default::default() };
        let rec = |txid: &str, opening: Option<String>| Paid { fill_id: U256::from(1), lane: 1, tag: B256::ZERO, txid: txid.into(), index: 0, opening, recv: None };
        let op = Some("11".repeat(64));
        assert!(!memo_rule_with(&z, &s, &rec(&"aa".repeat(32), None)).unwrap(), "no opening");
        assert!(!memo_rule_with(&z, &s, &rec(&"dd".repeat(32), op.clone())).unwrap(), "a tx our node doesn't have");
        assert!(!memo_rule_with(&z, &s, &rec(&"aa".repeat(32), op.clone())).unwrap(), "unmined");
        assert!(!memo_rule_with(&z, &s, &rec(&"bb".repeat(32), op.clone())).unwrap(), "mined below minHeight");
        assert!(!memo_rule_with(&z, &s, &rec(&"cc".repeat(32), op)).unwrap(), "mined above maxHeight");
    }

    /// A9a (4), as B17: the memo rule is FALSE only on the node's own "no such transaction"
    /// (-5). A busy node (-28) or no answer is not absence: the verdict waits.
    #[test]
    fn memo_rule_waits_on_an_rpc_error() {
        let s = PaymentStatement { fillId: U256::from(1), minHeight: 100, maxHeight: 200, lane: 1, ..Default::default() };
        let rec = Paid { fill_id: U256::from(1), lane: 1, tag: B256::ZERO, txid: "ee".repeat(32), index: 0, opening: Some("11".repeat(64)), recv: None };
        let node = |mode: &'static str| {
            crate::rpc::Zcash::new(crate::succ::mock::serve_fn(move |req| {
                let id = req["id"].clone();
                match mode {
                    "busy" => Some(serde_json::json!({"jsonrpc": "2.0", "id": id, "error": {"code": -28, "message": "Loading block index"}})),
                    "missing" => Some(serde_json::json!({"jsonrpc": "2.0", "id": id, "error": {"code": -5, "message": "No such mempool or main chain transaction"}})),
                    _ => None,
                }
            }))
        };
        assert!(!memo_rule_with(&node("missing"), &s, &rec).unwrap(), "the node's own not-found: false");
        for mode in ["busy", "down"] {
            let e = memo_rule_with(&node(mode), &s, &rec).expect_err(mode);
            assert!(e.downcast_ref::<crate::rpc::Unavailable>().is_some(), "{mode}: {e:#}");
        }
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("p00r-dispute-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn sealer(p: &str) -> Sealer {
        Sealer::from_key(&crate::evmkey::HotKey::from_bytes(&[3u8; 32]), p)
    }

    #[test]
    fn paid_book_persists_and_flags_replays() {
        let d = tmp("book");
        let path = d.join("paid.p00rs");
        let tag = B256::repeat_byte(7);
        let mut b = PaidBook::open_at(path.clone(), &d.join("paid.json"), sealer("paid")).unwrap();
        b.record(Paid { fill_id: U256::from(3), lane: 1, tag, txid: "ab".repeat(32), index: 1, opening: Some("11".repeat(64)), recv: None }).unwrap();
        let b = PaidBook::open_at(path, &d.join("paid.json"), sealer("paid")).unwrap(); // after a restart
        assert!(!b.is_replay(U256::from(3), &tag), "our own fill");
        assert!(b.is_replay(U256::from(4), &tag), "another fill citing our payment");
        assert!(!b.is_replay(U256::from(4), &B256::repeat_byte(8)), "a tag we never paid");
        assert_eq!(b.get(&tag).unwrap().opening_bytes(), Some([0x11; 64]));
        assert_eq!(b.by_fill(U256::from(3)).map(|p| p.tag), Some(tag), "a restarted LP finds its payment by fill");
        assert!(b.by_fill(U256::from(4)).is_none());
        std::fs::remove_dir_all(d).unwrap();
    }

    /// Checklist gap 15: the audit view takes a kit's record only for a Lane P payment of the
    /// kit's own fill with its opening; a kit for another fill, a Lane T kit, or one without a
    /// record writes nothing (and the report then rates the claim false, as before).
    #[test]
    fn the_audit_view_takes_a_kit_record_of_its_own_lane_p_fill_only() {
        let p = Paid { fill_id: U256::from(9), lane: 1, tag: B256::repeat_byte(5), txid: "ab".repeat(32), index: 0, opening: Some("11".repeat(64)), recv: None };
        let j = p.to_json();
        assert_eq!(audit_paid_of_kit(U256::from(9), Some(&j)), Some(p.clone()));
        assert_eq!(audit_paid_of_kit(U256::from(10), Some(&j)), None, "another fill's record");
        assert_eq!(audit_paid_of_kit(U256::from(9), None), None, "a kit without a record");
        let t = Paid { lane: 0, opening: None, ..p.clone() };
        assert_eq!(audit_paid_of_kit(U256::from(9), Some(&t.to_json())), None, "Lane T: no opening, nothing to write");
        let bare = Paid { opening: None, ..p };
        assert_eq!(audit_paid_of_kit(U256::from(9), Some(&bare.to_json())), None, "no opening");
    }

    /// BD1p: the paid book is sealed at rest; a plain `paid.json` from before is merged, sealed
    /// and removed on open; another key can't open it (and the LP refuses to start on it).
    #[test]
    fn paid_book_is_sealed_and_migrates_the_plain_file() {
        let d = tmp("book-seal");
        std::fs::create_dir_all(&d).unwrap();
        let (txid, opening) = ("ab".repeat(32), "11".repeat(64));
        let old = Paid { fill_id: U256::from(3), lane: 1, tag: B256::repeat_byte(7), txid: txid.clone(), index: 1, opening: Some(opening.clone()), recv: None };
        std::fs::write(d.join("paid.json"), serde_json::json!([old.to_json()]).to_string()).unwrap();
        let mut b = PaidBook::open_at(d.join("paid.p00rs"), &d.join("paid.json"), sealer("paid")).unwrap();
        assert!(!d.join("paid.json").exists(), "the plain file is gone");
        assert_eq!(b.get(&old.tag), Some(&old));
        b.record(Paid { fill_id: U256::from(4), lane: 0, tag: B256::repeat_byte(8), txid: "cd".repeat(32), index: 0, opening: None, recv: None }).unwrap();
        let text = std::fs::read_to_string(d.join("paid.p00rs")).unwrap();
        assert!(!text.contains(&txid) && !text.contains(&opening) && !text.contains(&"cd".repeat(32)), "nothing in clear");
        let b = PaidBook::open_at(d.join("paid.p00rs"), &d.join("paid.json"), sealer("paid")).unwrap();
        assert_eq!(b.get(&old.tag), Some(&old), "the migrated record survives a restart");
        assert!(b.get(&B256::repeat_byte(8)).is_some());
        assert!(PaidBook::open_at(d.join("paid.p00rs"), &d.join("paid.json"), sealer("other")).is_err(), "another key: refused, never read as empty");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(d.join("paid.p00rs")).unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_dir_all(d).unwrap();
    }

    /// L-28b: the report can't open a keystore LP's sealed book; it finds the payment in the
    /// test-only audit view, which holds exactly the book's record, and only shielded ones.
    #[test]
    fn the_report_reads_the_audit_view_after_the_sealed_books() {
        let (root, view) = (tmp("audit-books"), tmp("audit-view"));
        let lp = root.join("house-lp");
        std::fs::create_dir_all(&lp).unwrap();
        let tag = B256::repeat_byte(7);
        let p = Paid { fill_id: U256::from(3), lane: 1, tag, txid: "ab".repeat(32), index: 1, opening: Some("11".repeat(64)), recv: None };
        let mut b = PaidBook::open_at(lp.join("paid.p00rs"), &lp.join("paid.json"), sealer("the LP's own key")).unwrap();
        b.record(p.clone()).unwrap();
        let report = || sealer("paid");
        assert_eq!(audit_record_in(&root, None, &tag, &report), None, "the report's key opens no keystore LP's book");
        assert_eq!(audit_record_in(&root, Some(&view), &tag, &report), None, "nothing in the view yet");
        audit_write(Some(&view), &p).unwrap();
        assert_eq!(audit_record_in(&root, Some(&view), &tag, &report), Some(p.clone()));
        assert_eq!(audit_record_in(&root, Some(&view), &B256::repeat_byte(8), &report), None, "a tag nobody paid");
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(view.join(format!("{tag}.json"))).unwrap()).unwrap();
        let keys: std::collections::BTreeSet<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys, ["fillId", "index", "lane", "opening", "tag", "txid"].into(), "the sealed book's fields, nothing more");
        assert_eq!(Paid::from_json(&v), Some(p.clone()));
        // Lane T has no opening: nothing to write. Unset: nothing written.
        let t = Paid { fill_id: U256::from(4), lane: 0, tag: B256::repeat_byte(9), txid: "cd".repeat(32), index: 0, opening: None, recv: None };
        audit_write(Some(&view), &t).unwrap();
        audit_write(None, &Paid { tag: B256::repeat_byte(10), ..p.clone() }).unwrap();
        assert_eq!(std::fs::read_dir(&view).unwrap().count(), 1, "only the shielded payment");
        std::fs::remove_dir_all(root).unwrap();
        std::fs::remove_dir_all(view).unwrap();
    }

    /// BD1p: a pruned fill keeps only its tag and fill (a replay of our tag is still caught);
    /// its txid, index and opening are gone, also after a restart.
    #[test]
    fn pruned_paid_records_keep_replay_detection_only() {
        use crate::prune::FillStore;
        let d = tmp("book-prune");
        let path = d.join("paid.p00rs");
        let open = || PaidBook::open_at(path.clone(), &d.join("paid.json"), sealer("paid")).unwrap();
        let (t3, t4) = (B256::repeat_byte(7), B256::repeat_byte(8));
        let mut b = open();
        b.record(Paid { fill_id: U256::from(3), lane: 1, tag: t3, txid: "ab".repeat(32), index: 1, opening: Some("11".repeat(64)), recv: None }).unwrap();
        b.record(Paid { fill_id: U256::from(4), lane: 1, tag: t4, txid: "cd".repeat(32), index: 0, opening: Some("22".repeat(64)), recv: None }).unwrap();
        assert_eq!(b.fills().unwrap(), ["3".to_string(), "4".to_string()].into());
        assert_eq!(b.drop_fills(&["3".to_string()].into()).unwrap(), 1);
        let b = open();
        assert!(b.get(&t3).is_none() && b.by_fill(U256::from(3)).is_none(), "no txid or opening left");
        assert!(b.is_replay(U256::from(9), &t3), "a replay of the pruned payment is still challenged");
        assert!(!b.is_replay(U256::from(3), &t3), "our own fill is not a replay");
        assert_eq!(b.fill_of(&t3), Some(U256::from(3)));
        assert_eq!(b.fills().unwrap(), ["4".to_string()].into(), "fill 4 keeps its details");
        assert!(b.get(&t4).is_some());
        std::fs::remove_dir_all(d).unwrap();
    }

    /// BD1p: the verifier seals what reaches its inbox (a plain local-inbox file is sealed and
    /// removed, the report's read migrates nothing), and drops it with its fill.
    #[test]
    fn dispute_responses_are_sealed_at_the_verifier_and_pruned() {
        use crate::prune::FillStore;
        let d = tmp("responses");
        std::fs::create_dir_all(&d).unwrap();
        let escrow = Address::repeat_byte(0xe5);
        let p = |id: u64| Paid { fill_id: U256::from(id), lane: 1, tag: B256::repeat_byte(id as u8), txid: "ab".repeat(32), index: 0, opening: Some("11".repeat(64)), recv: None };
        let verifier = sealer("disputes");
        // An LP's plain drop (local inbox), read by the report: left as it is.
        std::fs::write(response_path(&d, 31337, escrow, U256::from(5)), p(5).to_json().to_string()).unwrap();
        assert_eq!(load_response_in(&d, 31337, escrow, U256::from(5), Some(&verifier), false), Some(p(5)));
        assert!(response_path(&d, 31337, escrow, U256::from(5)).exists());
        // The verifier's round seals it and removes the plain file.
        assert_eq!(seal_responses_in(&d, 31337, escrow, &verifier), 1);
        assert!(!response_path(&d, 31337, escrow, U256::from(5)).exists());
        let text = std::fs::read_to_string(sealed_response_path(&d, 31337, escrow, U256::from(5))).unwrap();
        assert!(!text.contains(&"11".repeat(64)) && !text.contains(&"ab".repeat(32)));
        assert_eq!(load_response_in(&d, 31337, escrow, U256::from(5), Some(&verifier), true), Some(p(5)));
        assert_eq!(load_response_in(&d, 31337, escrow, U256::from(5), Some(&sealer("x")), true), None, "another key");
        // The remote inbox's path: sealed on arrival.
        store_response(&d, 31337, escrow, &p(6), &verifier).unwrap();
        assert_eq!(load_response_in(&d, 31337, escrow, U256::from(6), Some(&verifier), true), Some(p(6)));
        // Another deployment's files are not this store's.
        std::fs::write(d.join(format!("1-{escrow}-7.json")), "{}").unwrap();
        let mut files = response_files_in(&d, 31337, escrow);
        assert_eq!(files.fills().unwrap(), ["5".to_string(), "6".to_string()].into());
        assert_eq!(files.drop_fills(&["5".to_string()].into()).unwrap(), 1);
        assert_eq!(load_response_in(&d, 31337, escrow, U256::from(5), Some(&verifier), true), None);
        assert!(d.join(format!("1-{escrow}-7.json")).exists());
        std::fs::remove_dir_all(d).unwrap();
    }

    mod shielded {
        use super::*;
        use orchard::{
            builder::{Builder, BundleType},
            bundle::BundleVersion,
            keys::{FullViewingKey, Scope, SpendingKey},
            note::{NoteVersion, Rho},
            tree::Anchor,
            value::NoteValue,
            Note,
        };

        /// An Ironwood output to a fresh receiver, built by orchard's builder (no proof needed
        /// for the note encryption), with the LP's memo for `binding`.
        fn lp_payment(binding: B256, value: u64) -> (p00r_memo::ActionFields, [u8; 64]) {
            pay_to(fvk(0).address_at(5u32, Scope::External), binding, value)
        }

        fn fvk(from: u8) -> FullViewingKey {
            let sk: SpendingKey = (from..).find_map(|i| Option::<SpendingKey>::from(SpendingKey::from_bytes([i; 32]))).unwrap();
            FullViewingKey::from(&sk)
        }

        /// An Ironwood output paying `value` to `recipient` with the fill memo of `binding`.
        fn pay_to(recipient: orchard::Address, binding: B256, value: u64) -> (p00r_memo::ActionFields, [u8; 64]) {
            let v = BundleVersion::ironwood_v3();
            let mut b = Builder::new(BundleType::DEFAULT, v, v.default_flags(), Anchor::empty_tree()).unwrap();
            b.add_output(None, recipient, NoteValue::from_raw(value), p00r_memo::fill_memo(&binding.0)).unwrap();
            let mut rng = <rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(value);
            let (bundle, meta) = b.build_for_pczt(&mut rng).unwrap();
            let act = &bundle.actions()[meta.output_action_index(0).unwrap()];
            let fields = p00r_memo::ActionFields::from(act);
            let o = act.output();
            let note = Note::from_parts(o.recipient().unwrap(), o.value().unwrap(), Rho::from_bytes(&fields.nf).unwrap(), o.rseed().unwrap(), NoteVersion::V3).unwrap();
            (fields, p00r_memo::Opening::for_note(&note).0)
        }

        fn statement(fill_id: u64, binding: B256, tag: B256, amount: u64) -> PaymentStatement {
            PaymentStatement { fillId: U256::from(fill_id), fillBinding: binding, paymentTag: tag, amount: U256::from(amount), lane: 1, ..Default::default() }
        }

        /// The fresh-root replay under the memo rule: the LP's statement holds, the sybil's
        /// (same note, same tag, same value, another fill) does not.
        #[test]
        fn replay_fails_the_memo_rule() {
            let (lp_binding, sybil_binding) = (B256::repeat_byte(0xa1), B256::repeat_byte(0xb2));
            let (action, opening) = lp_payment(lp_binding, 5_000_000);
            // The verifier recomputes the tag from the opening; the action's public fields alone
            // don't give it.
            let tag = B256::from(p00r_memo::opened_payment_tag(&action, &p00r_memo::Opening(opening)).unwrap());
            assert_eq!(check_shielded_action(&action, &opening, &statement(1, lp_binding, tag, 5_000_000)), Ok(()));
            let err = check_shielded_action(&action, &opening, &statement(2, sybil_binding, tag, 5_000_000)).unwrap_err();
            assert!(err.contains("another fill"), "{err}");
            // Nor can the response point the verifier at another tag or amount.
            assert!(check_shielded_action(&action, &opening, &statement(1, lp_binding, B256::repeat_byte(1), 5_000_000)).is_err());
            assert!(check_shielded_action(&action, &opening, &statement(1, lp_binding, tag, 5_000_001)).is_err());
            let mut bad = opening;
            bad[40] ^= 1;
            assert!(check_shielded_action(&action, &bad, &statement(1, lp_binding, tag, 5_000_000)).is_err());
        }

        /// Gate PQ-G15: the trusted verifier decides a Lane P claim without the Halo2 proof. A
        /// payer pays the fill's exact amount with the fill's memo, but to an address of its own
        /// (or to another leaf of the order), and its Halo2 check is made to accept (a forged
        /// proof): the verdict is still false, because the oracle's verdict needs the native
        /// statement too (`claim_truth`, `Truth::Oracle`: `claim_holds` with the proof, then
        /// [`lane_p_memo_rule`] → [`check_lane_p_action`]), and its receiver rule fails. The honest
        /// payment to leaf `leafIndex` holds.
        #[test]
        fn pq15_a_claim_paid_to_another_address_is_false_even_if_halo2_accepts() {
            use ff::PrimeField;
            let locker = fvk(0);
            let set = crate::lanep::ShieldedReceivers::new((0..p00r_lanez::MAX_FILLS).map(|j| (locker.address_at(j as u32, Scope::External), pasta_curves::pallas::Base::from(1000 + j as u64))).collect());
            let recv_of = |k: u16| {
                let (addr, salt, path) = set.leaf(k).unwrap();
                (addr, Recv { salt: salt.to_repr(), path: path.map(|x| x.to_repr()) })
            };
            let (k, amount, binding) = (37u16, 2_500_000u64, B256::repeat_byte(0x42));
            let (addr, recv) = recv_of(k);
            let claim = |action: &p00r_memo::ActionFields, opening: &[u8; 64]| {
                let tag = B256::from(p00r_memo::opened_payment_tag(action, &p00r_memo::Opening(*opening)).unwrap());
                PaymentStatement { recvRoot: set.root(), leafIndex: k, ..statement(1, binding, tag, amount) }
            };
            // The honest payment: leaf 37's address, salt and path.
            let (action, opening) = pay_to(addr, binding, amount);
            let s = claim(&action, &opening);
            assert_eq!(check_lane_p_action(&action, &opening, Some(&recv), &s), Ok(()));
            // The same honest payment answered with a v1 response (no receiver): false.
            assert!(check_lane_p_action(&action, &opening, None, &s).unwrap_err().contains("v1"));
            // The forged claims: right amount, right memo, right tag for the note paid, Halo2 made
            // to accept.
            let halo2_accepts = true;
            let thief = fvk(1).address_at(0u32, Scope::External);
            let (other_leaf, other_recv) = recv_of(k + 1);
            for (what, to, r) in [
                ("the payer's own address, the fill's salt and path", thief, Some(&recv)),
                ("the payer's own address, the next leaf's salt and path", thief, Some(&other_recv)),
                ("another leaf of the same order, its own salt and path", other_leaf, Some(&other_recv)),
                ("another leaf of the same order, the fill's salt and path", other_leaf, Some(&recv)),
            ] {
                let (a, o) = pay_to(to, binding, amount);
                let s = claim(&a, &o);
                assert_eq!(check_shielded_action(&a, &o, &s), Ok(()), "{what}: binding, tag and value all hold (the gap PQ15 closes)");
                let native = check_lane_p_action(&a, &o, r, &s);
                assert!(native.as_ref().unwrap_err().contains("receiver leaf: WrongReceiver"), "{what}: {native:?}");
                assert!(!(halo2_accepts && native.is_ok()), "{what}: judged false");
            }
        }
    }
}
