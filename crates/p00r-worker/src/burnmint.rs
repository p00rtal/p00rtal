//! Proof-of-burn issuance, the worker side (`BurnMint`, contracts v0.09+; BLACKPAPER §5.7;
//! `sim/fast/GENESIS-SCENARIO.md`). One-shots for the fast local genesis scenario and for
//! anyone who burns, claims, watches or audits a mint. Each prints **one JSON object on the last
//! line of stdout**; progress goes to stderr. The mint is the STATE file's `burnMint`.
//!
//! - `burn-info`: the burn address derived from the mint's `burnDomain()`
//!   (`p00r_payment_circuit::burn::derive`), its public full viewing key, and whether the derived
//!   `burnRecvRoot` matches the mint's (R2-04).
//! - `burn AMOUNT_ZAT 0xRECIPIENT [NONCE]`: pays ONE Ironwood output of exactly `AMOUNT_ZAT` to
//!   the burn address from this worker's LP wallet (NAME, as `zfund` funds it), with memo
//!   `fill_memo(mintBinding(recipient, amount, nonce))`, expiry tip + 40.
//! - `mint-claim TXID AMOUNT_ZAT 0xRECIPIENT NONCE`: finds the burn note in TXID with the public
//!   FVK (anyone can: the claimer need not be the burner), waits for a final checkpoint
//!   `confirmations` above it, proves Lane P for `mintBinding(RECIPIENT, AMOUNT, NONCE)` and posts
//!   `claimMint` with `mintBond`. The Halo2 proof doesn't bind the memo, so a RECIPIENT other than
//!   the memo's makes a valid proof of a **false** claim (N2-1): that is the swapped-recipient
//!   attack a watcher must catch.
//! - `burn-scan [FROM_HEIGHT]`: every note at the burn address in `[FROM, zcash tip]` (default
//!   from `startHeight()`), by full trial decryption with the public FVK: value, memo binding,
//!   payment tag, nullifier, and whether that nullifier was ever spent (it never should be).
//!   `totalZat` is "ZEC at the burn address" for the supply check.
//! - `mint-check ID`: the watcher's check of a mint claim: the Lane P proof in its data verifies
//!   for `mintStatement(ID)`, the burn note with the claimed tag exists in the statement's height
//!   range, and its memo is `fill_memo(statement.fillBinding)` (possible for mints, unlike
//!   fills, because the burn FVK is public).

use crate::lanep::{self, IronwoodChain};
use crate::rpc::Zcash;
use crate::zwallet::{self, Net};
use crate::{Ctx, ILightClient, PaymentStatement, CP_FINAL};
use alloy_primitives::{Address, B256, U256, hex};
use alloy_sol_types::{SolCall, SolEvent, SolValue, sol};
use anyhow::{Context, Result, bail, ensure};
use ff::Field;
use orchard::keys::{FullViewingKey, PreparedIncomingViewingKey, Scope};
use orchard::note::{ExtractedNoteCommitment, Nullifier};
use orchard::note_encryption::{CompactAction, ENC_CIPHERTEXT_SIZE, IronwoodDomain, NoteBytesData};
use p00r_payment_circuit as circuit;
use p00r_payment_circuit::burn;
use pasta_curves::pallas;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::time::{Duration, Instant};
use zcash_note_encryption::{EphemeralKeyBytes, ShieldedOutput};

sol! {
    interface IBurnMint {
        function burnDomain() external view returns (bytes32);
        function burnRecvRoot() external view returns (bytes32);
        function mintBinding(address recipient, uint256 amount, uint256 nonce) external view returns (bytes32);
        function mintBond() external view returns (uint256);
        function confirmations() external view returns (uint32);
        function startHeight() external view returns (uint32);
        function lightClient() external view returns (address);
        function claimMint(uint64 checkpointId, uint8 lane, address recipient, uint256 amount, uint256 nonce, bytes32 paymentTag, bytes data) external payable returns (uint256 id);
        function mintStatement(uint256 id) external view returns (bytes32);
        event MintClaimed(uint256 indexed id, address indexed poster, address indexed recipient, uint256 amount, uint256 nonce, uint64 checkpointId, uint8 lane, bytes32 paymentTag, bytes data);
    }
}

/// `BurnMint.LANE_P`.
const MINT_LANE_P: u8 = 1;

fn say(msg: impl AsRef<str>) {
    eprintln!("[burnmint] {}", msg.as_ref());
}

fn out(v: Value) {
    println!("{v}");
}

/// The mint's address: STATE `burnMint`.
fn mint_address() -> Result<Address> {
    let path = crate::env("STATE", "sim/state/eth.json");
    let state: Value = serde_json::from_str(&std::fs::read_to_string(&path).with_context(|| path.clone())?)?;
    let a: Address = state["burnMint"].as_str().context("STATE has no burnMint (deploy with BURN_RECV_ROOT)")?.parse()?;
    ensure!(a != Address::ZERO, "STATE burnMint is the zero address: no burn mint in this deployment");
    Ok(a)
}

/// The path of leaf 0 in a receiver tree whose other leaves are zero: the all-zero subtree at
/// each level (the burn address's tree, `burn.rs`).
pub fn leaf_zero_path() -> [pallas::Base; circuit::RECV_DEPTH] {
    let mut path = [pallas::Base::ZERO; circuit::RECV_DEPTH];
    let mut zero = pallas::Base::ZERO;
    for sib in path.iter_mut() {
        *sib = zero;
        zero = circuit::recv_node(zero, zero);
    }
    path
}

/// The burn address of `domain` and its Lane P receiver (address, salt 0, the leaf-0 path).
pub fn burn_receiver(domain: &[u8; 32]) -> (burn::BurnAddress, (orchard::Address, pallas::Base, [pallas::Base; circuit::RECV_DEPTH])) {
    let b = burn::derive(domain);
    let r = (b.address, pallas::Base::ZERO, leaf_zero_path());
    (b, r)
}

/// The fill-memo binding in a memo, if it has the exact `fill_memo` layout.
pub fn memo_binding(memo: &[u8; p00r_memo::MEMO_SIZE]) -> Option<[u8; 32]> {
    p00r_memo::parse_fill_memo(memo).ok()
}

/// A full Ironwood output, for full note decryption (memo included).
struct FullOutput {
    cmx: ExtractedNoteCommitment,
    epk: [u8; 32],
    enc: NoteBytesData<ENC_CIPHERTEXT_SIZE>,
}

impl ShieldedOutput<IronwoodDomain> for FullOutput {
    fn ephemeral_key(&self) -> EphemeralKeyBytes {
        EphemeralKeyBytes(self.epk)
    }
    fn cmstar(&self) -> &ExtractedNoteCommitment {
        &self.cmx
    }
    fn enc_ciphertext(&self) -> Option<&NoteBytesData<ENC_CIPHERTEXT_SIZE>> {
        Some(&self.enc)
    }
    fn enc_ciphertext_compact(&self) -> NoteBytesData<52> {
        NoteBytesData(self.enc.0[..52].try_into().unwrap())
    }
}

/// Full trial decryption of one action with `ivk`: the note, its recipient and its memo.
fn decrypt(ivk: &PreparedIncomingViewingKey, a: &p00r_memo::ActionFields) -> Option<(orchard::Note, orchard::Address, [u8; p00r_memo::MEMO_SIZE])> {
    let nf = Option::<Nullifier>::from(Nullifier::from_bytes(&a.nf))?;
    let cmx = Option::<ExtractedNoteCommitment>::from(ExtractedNoteCommitment::from_bytes(&a.cmx))?;
    let compact = CompactAction::from_parts(nf, cmx, EphemeralKeyBytes(a.epk), a.enc_ciphertext[..52].try_into().unwrap());
    let domain = IronwoodDomain::for_compact_action(&compact);
    let o = FullOutput { cmx, epk: a.epk, enc: NoteBytesData(a.enc_ciphertext) };
    zcash_note_encryption::try_note_decryption(&domain, ivk, &o)
}

/// One note at the burn address.
pub struct BurnNote {
    pub txid: String,
    pub index: u32,
    pub height: u32,
    pub note: orchard::Note,
    pub memo: [u8; p00r_memo::MEMO_SIZE],
    pub tag: [u8; 32],
    pub nullifier: [u8; 32],
}

/// Every note to `addr` (decrypted with `fvk`) in blocks `[from, to]`, and every nullifier seen
/// there (for the spend alarm).
fn scan(chain: &mut IronwoodChain, z: &Zcash, net: Net, fvk: &FullViewingKey, addr: &orchard::Address, from: u32, to: u32) -> Result<(Vec<BurnNote>, BTreeSet<[u8; 32]>)> {
    let ivk = PreparedIncomingViewingKey::new(&fvk.to_ivk(Scope::External));
    let mut notes = vec![];
    let mut nfs = BTreeSet::new();
    for h in from..=to {
        for tx in chain.block(z, net, h)?.to_vec() {
            for (i, a) in tx.actions.iter().enumerate() {
                nfs.insert(a.nf);
                if let Some((note, to_addr, memo)) = decrypt(&ivk, a)
                    && to_addr.to_raw_address_bytes() == addr.to_raw_address_bytes()
                {
                    notes.push(BurnNote {
                        txid: tx.txid.clone(),
                        index: i as u32,
                        height: h,
                        tag: p00r_memo::payment_tag(&note),
                        nullifier: note.nullifier(fvk).to_bytes(),
                        note,
                        memo,
                    });
                }
            }
        }
    }
    Ok((notes, nfs))
}

/// What every command needs: the mint, its burn address and the Zcash view.
struct Mint {
    at: Address,
    domain: B256,
    root: B256,
    burn: burn::BurnAddress,
    receiver: (orchard::Address, pallas::Base, [pallas::Base; circuit::RECV_DEPTH]),
    net: Net,
}

impl Mint {
    fn load(ctx: &Ctx) -> Result<Self> {
        let at = mint_address()?;
        let domain = ctx.view(at, IBurnMint::burnDomainCall {})?;
        let root = ctx.view(at, IBurnMint::burnRecvRootCall {})?;
        let (burn, receiver) = burn_receiver(&domain.0);
        Ok(Self { at, domain, root, burn, receiver, net: Net::from_env()? })
    }

    fn statement(&self, ctx: &Ctx, id: U256) -> Result<PaymentStatement> {
        let raw = ctx.evm.call(self.at, IBurnMint::mintStatementCall { id }.abi_encode())?;
        Ok(<PaymentStatement as SolValue>::abi_decode(&raw)?)
    }
}

fn h32(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

pub fn cli(ctx: &Ctx, cmd: &str, args: &[String]) -> Result<()> {
    match cmd {
        "burn-info" => info(ctx),
        "burn" => burn_cmd(ctx, args),
        "mint-claim" => claim(ctx, args),
        "burn-scan" => scan_cmd(ctx, args),
        "mint-check" => check(ctx, args),
        _ => bail!("unknown burn command {cmd}"),
    }
}

fn info(ctx: &Ctx) -> Result<()> {
    let m = Mint::load(ctx)?;
    let derived = B256::from(m.burn.recv_root_bytes32());
    out(json!({
        "burnMint": format!("{:#x}", m.at),
        "burnDomain": m.domain.to_string(),
        "rawAddress": hex::encode(m.burn.address.to_raw_address_bytes()),
        "fullViewingKey": hex::encode(m.burn.fvk.to_bytes()),
        "burnRecvRoot": derived.to_string(),
        "rootOnChain": m.root.to_string(),
        "rootMatches": derived == m.root,
    }));
    Ok(())
}

fn parse_args(args: &[String], usage: &str, n: usize) -> Result<()> {
    ensure!(args.len() >= n, "usage: {usage}");
    Ok(())
}

fn burn_cmd(ctx: &Ctx, args: &[String]) -> Result<()> {
    let usage = "burn AMOUNT_ZAT 0xRECIPIENT [NONCE]";
    parse_args(args, usage, 2)?;
    let amount: u64 = args[0].parse().context("AMOUNT_ZAT")?;
    let recipient: Address = args[1].parse().context("RECIPIENT")?;
    let nonce: U256 = match args.get(2) {
        Some(n) => n.parse().context("NONCE")?,
        None => U256::from(u64::from_be_bytes(B256::random()[..8].try_into().unwrap())),
    };
    let m = Mint::load(ctx)?;
    ensure!(B256::from(m.burn.recv_root_bytes32()) == m.root, "the mint's burnRecvRoot {} is not the root derived from its burnDomain: refusing to burn to it (R2-04)", m.root);
    let binding = ctx.view(m.at, IBurnMint::mintBindingCall { recipient, amount: U256::from(amount), nonce })?;
    let (mut wallet, zsrc) = crate::lp_wallet(ctx)?;
    let tip = ctx.z.tip()?;
    say(format!("burning {amount} zat to the burn address of mint {:#x} for {recipient:#x} (nonce {nonce})", m.at));
    let s = wallet.send_ironwood(&zsrc, &m.burn.address, amount, &p00r_memo::fill_memo(&binding.0), tip + 40)?;
    // Wait for it to be mined (BURN_WAIT_SECS, 0 = don't): the next burn from this wallet, a
    // new process with no memory of its in-flight coins, then sees only unspent coins.
    let wait: u64 = crate::env("BURN_WAIT_SECS", "120").parse().context("BURN_WAIT_SECS")?;
    let deadline = Instant::now() + Duration::from_secs(wait);
    let mut height = None;
    while wait > 0 {
        if let Ok(tx) = ctx.z.raw_tx(&s.tx.txid)
            && let Some(h) = tx["height"].as_u64().filter(|h| *h > 0)
        {
            height = Some(h as u32);
            break;
        }
        ensure!(Instant::now() < deadline, "burn tx {} sent but not mined within {wait} s", s.tx.txid);
        std::thread::sleep(Duration::from_secs(1));
    }
    say(format!("burn tx {} {}", s.tx.txid, height.map_or("sent (not waiting)".into(), |h| format!("mined at height {h}"))));
    out(json!({
        "height": height,
        "txid": s.tx.txid,
        "action": s.action_index,
        "amount": amount,
        "recipient": format!("{recipient:#x}"),
        "nonce": nonce.to_string(),
        "binding": binding.to_string(),
        "fee": s.tx.fee,
    }));
    Ok(())
}

fn claim(ctx: &Ctx, args: &[String]) -> Result<()> {
    let usage = "mint-claim TXID AMOUNT_ZAT 0xRECIPIENT NONCE";
    parse_args(args, usage, 4)?;
    let txid = args[0].trim_start_matches("0x").to_string();
    let amount: u64 = args[1].parse().context("AMOUNT_ZAT")?;
    let recipient: Address = args[2].parse().context("RECIPIENT")?;
    let nonce: U256 = args[3].parse().context("NONCE")?;
    let m = Mint::load(ctx)?;
    let lc = ctx.view(m.at, IBurnMint::lightClientCall {})?;
    ensure!(lc == ctx.lc(), "the mint's light client {lc:#x} is not STATE's {:#x}", ctx.lc());
    let conf = ctx.view(m.at, IBurnMint::confirmationsCall {})?;
    let wait: u64 = crate::env("MINT_WAIT_SECS", "120").parse().context("MINT_WAIT_SECS")?;
    let start = Instant::now();
    let deadline = start + Duration::from_secs(wait);
    // The note: its block from zebrad, then trial decryption of that block with the public FVK.
    let mined = loop {
        let tx = ctx.z.raw_tx(&txid)?;
        if let Some(h) = tx["height"].as_u64().filter(|h| *h > 0) {
            break h as u32;
        }
        ensure!(Instant::now() < deadline, "burn tx {txid} not mined within {wait} s");
        std::thread::sleep(Duration::from_secs(1));
    };
    let mut chain = IronwoodChain::default();
    let (notes, _) = scan(&mut chain, &ctx.z, m.net, &m.burn.fvk, &m.burn.address, mined, mined)?;
    let n = notes.into_iter().find(|n| n.txid == txid && n.note.value().inner() == amount).with_context(|| format!("no note of {amount} zat to the burn address in tx {txid}"))?;
    say(format!("burn note: tx {txid} action {} at height {mined}, memo binding {}", n.index, memo_binding(&n.memo).map(|b| h32(&b)).unwrap_or_else(|| "none".into())));
    // A final checkpoint with `confirmations` on top of the burn.
    let (cp_id, anchor) = loop {
        let id = ctx.view(ctx.lc(), ILightClient::tipIdCall {})?;
        let cp = ctx.cp(id)?;
        if cp.status == CP_FINAL && cp.height >= mined + conf {
            break (id, cp);
        }
        ensure!(Instant::now() < deadline, "no final checkpoint at height >= {} within {wait} s (tip #{id} h={} status {})", mined + conf, cp.height, cp.status);
        std::thread::sleep(Duration::from_secs(1));
    };
    let binding = ctx.view(m.at, IBurnMint::mintBindingCall { recipient, amount: U256::from(amount), nonce })?;
    let t = Instant::now();
    let c = lanep::prove_claim(&mut chain, &ctx.z, m.net, &n.note, mined, &txid, n.index, anchor.height, anchor.ironwoodRoot, m.receiver, m.root, 0, amount, binding)?;
    let prove_secs = t.elapsed().as_secs_f64();
    ensure!(c.tag.0 == n.tag, "proved tag {} is not the note's tag {}", c.tag, h32(&n.tag));
    let bond = ctx.view(m.at, IBurnMint::mintBondCall {})?;
    let proof_bytes = c.data.len();
    say(format!("Lane P proof: {proof_bytes} bytes in {prove_secs:.2} s; claiming on checkpoint #{cp_id} (h={})", anchor.height));
    let hash = ctx.send(m.at, IBurnMint::claimMintCall { checkpointId: cp_id, lane: MINT_LANE_P, recipient, amount: U256::from(amount), nonce, paymentTag: c.tag, data: c.data.into() }, bond)?;
    let r = ctx.evm.receipt(hash)?;
    let gas = u64::from_str_radix(r["gasUsed"].as_str().unwrap_or("0x0").trim_start_matches("0x"), 16).unwrap_or(0);
    let mut id = None;
    for l in r["logs"].as_array().into_iter().flatten() {
        let topics: Vec<B256> = l["topics"].as_array().into_iter().flatten().filter_map(|t| t.as_str()?.parse().ok()).collect();
        if topics.first() == Some(&IBurnMint::MintClaimed::SIGNATURE_HASH) && topics.len() > 1 {
            id = Some(U256::from_be_bytes(topics[1].0));
        }
    }
    let id = id.context("no MintClaimed event in the receipt")?;
    out(json!({
        "id": id.to_string(),
        "tag": c.tag.to_string(),
        "checkpointId": cp_id,
        "anchorHeight": anchor.height,
        "gasUsed": gas,
        "proofBytes": proof_bytes,
        "proveSecs": (prove_secs * 100.0).round() / 100.0,
        "tx": hash.to_string(),
    }));
    Ok(())
}

fn scan_cmd(ctx: &Ctx, args: &[String]) -> Result<()> {
    let m = Mint::load(ctx)?;
    let from: u32 = match args.first() {
        Some(h) => h.parse().context("FROM_HEIGHT")?,
        None => ctx.view(m.at, IBurnMint::startHeightCall {})?,
    };
    let to = ctx.z.tip()?;
    let mut chain = IronwoodChain::default();
    let (notes, nfs) = scan(&mut chain, &ctx.z, m.net, &m.burn.fvk, &m.burn.address, from.max(1), to)?;
    let total: u64 = notes.iter().map(|n| n.note.value().inner()).sum();
    let spent = notes.iter().filter(|n| nfs.contains(&n.nullifier)).count();
    let list: Vec<Value> = notes
        .iter()
        .map(|n| {
            json!({
                "txid": n.txid, "index": n.index, "height": n.height, "value": n.note.value().inner(),
                "binding": memo_binding(&n.memo).map(|b| h32(&b)),
                "tag": h32(&n.tag), "nullifier": h32(&n.nullifier), "spent": nfs.contains(&n.nullifier),
            })
        })
        .collect();
    out(json!({"notes": list, "totalZat": total, "spentCount": spent, "fromHeight": from, "toHeight": to, "burnMint": format!("{:#x}", m.at)}));
    Ok(())
}

fn check(ctx: &Ctx, args: &[String]) -> Result<()> {
    parse_args(args, "mint-check ID", 1)?;
    let id: U256 = args[0].parse().context("ID")?;
    let m = Mint::load(ctx)?;
    let s = m.statement(ctx, id)?;
    // The claim's data, from its MintClaimed event.
    let head = ctx.evm.block_number()?;
    let mut data = None;
    for l in ctx.evm.logs(m.at, ctx.start_block, head)? {
        if l.topics.first() == Some(&IBurnMint::MintClaimed::SIGNATURE_HASH) && l.topics.get(1) == Some(&B256::from(id))
            && let Ok(e) = IBurnMint::MintClaimed::decode_raw_log(l.topics.iter().copied(), &l.data)
        {
            data = Some(e.data.to_vec());
        }
    }
    let data = data.with_context(|| format!("no MintClaimed event for mint #{id}"))?;
    let proof_ok = lanep::proof_holds(&s, &data);
    let mut chain = IronwoodChain::default();
    let tip = ctx.z.tip()?;
    let (notes, _) = scan(&mut chain, &ctx.z, m.net, &m.burn.fvk, &m.burn.address, s.minHeight.max(1), s.maxHeight.min(tip))?;
    let note = notes.iter().find(|n| n.tag == s.paymentTag.0 && U256::from(n.note.value().inner()) == s.amount);
    let memo_ok = note.is_some_and(|n| memo_binding(&n.memo) == Some(s.fillBinding.0));
    let verdict = proof_ok && note.is_some() && memo_ok;
    say(format!("mint #{id} verified: {} (proof {proof_ok}, note {}, memo {memo_ok})", if verdict { "TRUE" } else { "FALSE" }, note.is_some()));
    out(json!({
        "id": id.to_string(),
        "proofOk": proof_ok,
        "noteFound": note.is_some(),
        "memoOk": memo_ok,
        "memoBinding": note.and_then(|n| memo_binding(&n.memo)).map(|b| h32(&b)),
        "claimBinding": s.fillBinding.to_string(),
        "verdict": if verdict { "TRUE" } else { "FALSE" },
    }));
    Ok(())
}

/// The `burn-address` JSON (the circuit crate's `burn-address` bin: same fields and values, keys sorted).
pub fn burn_address_json(domain: &[u8; 32]) -> String {
    let b = burn::derive(domain);
    json!({
        "burnDomain": h32(&b.domain),
        "ctr": b.ctr,
        "rawAddress": hex::encode(b.address.to_raw_address_bytes()),
        "fullViewingKey": hex::encode(b.fvk.to_bytes()),
        "recvLeaf": h32(&circuit::to_be_bytes(b.recv_leaf)),
        "burnRecvRoot": h32(&b.recv_root_bytes32()),
    })
    .to_string()
}

/// Regtest-only guard for the burn and claim one-shots.
pub fn guard(cmd: &str) -> Result<()> {
    if matches!(cmd, "burn") {
        ensure!(zwallet::Net::from_env()? == Net::Regtest || std::env::var("ZCASH_KEY_FILE").is_ok(), "burn needs regtest (sim keys) or ZCASH_KEY_FILE");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaf_zero_path_opens_the_burn_root() {
        for i in 0..3u8 {
            let mut d = [0u8; 32];
            d[0] = i;
            d[31] = 0xa5;
            let (b, (addr, salt, path)) = burn_receiver(&d);
            assert_eq!(addr.to_raw_address_bytes(), b.address.to_raw_address_bytes());
            let leaf = circuit::recv_leaf_of(&addr, salt);
            assert_eq!(leaf, b.recv_leaf, "salt 0 gives the burn leaf");
            assert_eq!(circuit::recv_root_from_path(leaf, 0, &path), b.recv_root);
        }
    }

    #[test]
    fn golden_burn_root() {
        // burn.rs `golden_vector`: anvil, mint 0x5FbDB2315678afecb367f032d93F642f64180aa3, pool 1.
        let d: B256 = "0x1d01b095fa4155eb9838a6b8eead4cb1f89d495c75bbc3a9a8e362d4731ad686".parse().unwrap();
        let (b, _) = burn_receiver(&d.0);
        assert_eq!(h32(&b.recv_root_bytes32()), "0x2f95abe2ec26b96289467e163d7d2837dced4ed5a942ca24ab9b8b1e774acef0");
        let j: Value = serde_json::from_str(&burn_address_json(&d.0)).unwrap();
        assert_eq!(j["burnRecvRoot"], "0x2f95abe2ec26b96289467e163d7d2837dced4ed5a942ca24ab9b8b1e774acef0");
        assert_eq!(j["burnDomain"], d.to_string());
        assert_eq!(j["rawAddress"].as_str().unwrap().len(), 86);
    }

    #[test]
    fn memo_binding_round_trip() {
        let b = [7u8; 32];
        assert_eq!(memo_binding(&p00r_memo::fill_memo(&b)), Some(b));
        let mut bad = p00r_memo::fill_memo(&b);
        bad[100] = 1; // non-zero padding
        assert_eq!(memo_binding(&bad), None);
        assert_eq!(memo_binding(&[0u8; p00r_memo::MEMO_SIZE]), None);
    }

    #[test]
    fn full_decryption_reads_a_burn_memo() {
        use rand::SeedableRng;
        let d = [3u8; 32];
        let (b, _) = burn_receiver(&d);
        let binding = [9u8; 32];
        let mut rng = rand::rngs::StdRng::seed_from_u64(7);
        let version = orchard::bundle::BundleVersion::ironwood_v3();
        let mut ib = orchard::builder::Builder::new(orchard::builder::BundleType::DEFAULT, version, version.default_flags(), orchard::Anchor::empty_tree()).unwrap();
        ib.add_output(None, b.address, orchard::value::NoteValue::from_raw(123_456), p00r_memo::fill_memo(&binding)).unwrap();
        let (bundle, _) = ib.build::<i64>(&mut rng).unwrap().unwrap();
        let ivk = PreparedIncomingViewingKey::new(&b.fvk.to_ivk(Scope::External));
        let mut found = 0;
        for a in bundle.actions().iter() {
            if let Some((note, to, memo)) = decrypt(&ivk, &p00r_memo::ActionFields::from(a)) {
                assert_eq!(to.to_raw_address_bytes(), b.address.to_raw_address_bytes());
                assert_eq!(note.value().inner(), 123_456);
                assert_eq!(memo_binding(&memo), Some(binding));
                found += 1;
            }
        }
        assert_eq!(found, 1, "exactly the burn output decrypts with the public FVK");
    }
}
