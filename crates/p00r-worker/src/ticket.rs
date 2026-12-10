//! Claim tickets for the Sepolia `TesterRegistry` (`contracts/README.md` §"Tester registry").
//!
//! - `p00r-worker ticket new [--keep] [--replace] [--stdout]`: reads the mainnet **claim
//!   address** the user types in, draws a fresh 32-byte random **salt**, and prints the backup
//!   **claim ticket** (address + salt) to the terminal, once. Locally it stores only the
//!   commitment `keccak256(abi.encode(claimAddress, salt))` and the registry nonce to sign
//!   (`TICKET_FILE`, default `<KEYSTORE>.ticket.json`, mode 0600). With `--keep` it also
//!   stores `claimAddress ‖ salt` encrypted in the keystore scheme (scrypt + aes-128-ctr, the
//!   keystore password), for `ticket show`. Never in clear. `--replace` re-points an existing
//!   ticket (the next registration takes a higher nonce, so it wins). It refuses to print the
//!   ticket anywhere but a terminal unless `--stdout` is given.
//! - `p00r-worker ticket register [--submit] [--seal]`: signs EIP-712
//!   `Register(address workerKey,bytes32 claimCommitment,uint64 nonce,uint64 deadline)` in
//!   domain `("p00rtal-tester-registry", "1", chainId, registry)` with the hot key. Without
//!   `--submit` it prints the signed request as JSON for a relay (anyone may submit it, so the
//!   key needs no Sepolia ETH); with `--submit` it sends `register(...)` itself, over the send
//!   route (the mixnet when the privacy layer is on). `--seal` signs nonce 2^64 − 1: final.
//!   Env: `REGISTRY` (the registry address), `REGISTRY_RPC` (Sepolia RPC; needed for
//!   `--submit`, optional otherwise: it reads the chain id and the current record), or
//!   `REGISTRY_CHAIN_ID` offline (default 11155111), `TICKET_DEADLINE_SECS` (default 7 days).
//! - `p00r-worker ticket show`: decrypts a `--keep` ticket and prints it again.
//! - `p00r-worker ticket check`: reads a ticket typed back in and checks that it opens the
//!   stored commitment (test the written-down backup).
//!
//! The submitter of `register` is public: don't submit from an account linked to the claim
//! address. The salt is what hides the address; lose it and the reward is lost.

use crate::evmkey::{self, HotKey};
use crate::rpc::{Evm, Signer};
use alloy_primitives::{Address, B256, Bytes, U256, hex, keccak256};
use alloy_sol_types::{Eip712Domain, SolCall, SolStruct, SolValue, eip712_domain, sol};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

sol! {
    struct Register {
        address workerKey;
        bytes32 claimCommitment;
        uint64 nonce;
        uint64 deadline;
    }

    interface ITesterRegistry {
        function register(address workerKey, bytes32 claimCommitment, uint64 nonce, uint64 deadline, bytes calldata sig) external;
        function recordOf(address workerKey) external view returns (bytes32 claimCommitment, uint64 nonce);
        function freezeAt() external view returns (uint64);
    }
}

pub const SEPOLIA: u64 = 11_155_111;
/// The nonce that seals a record (no later update can beat it).
pub const SEAL: u64 = u64::MAX;

/// `ClaimCommitment.commit`: `keccak256(abi.encode(claimAddress, salt))`.
pub fn commitment(claim: Address, salt: B256) -> B256 {
    keccak256((claim, salt).abi_encode())
}

pub fn domain(chain_id: u64, registry: Address) -> Eip712Domain {
    eip712_domain! { name: "p00rtal-tester-registry", version: "1", chain_id: chain_id, verifying_contract: registry, }
}

/// The digest the worker key signs (`TesterRegistry.registerDigest`).
pub fn digest(chain_id: u64, registry: Address, key: Address, c: B256, nonce: u64, deadline: u64) -> B256 {
    Register { workerKey: key, claimCommitment: c, nonce, deadline }.eip712_signing_hash(&domain(chain_id, registry))
}

/// 65-byte `r ‖ s ‖ v` (v = 27/28), low-s: what OZ `ECDSA.tryRecover` accepts.
pub fn sign(key: &HotKey, h: B256) -> Result<[u8; 65]> {
    let (y, r, s) = key.sign_hash(h)?;
    let mut out = [0u8; 65];
    out[..32].copy_from_slice(&r.to_be_bytes::<32>());
    out[32..64].copy_from_slice(&s.to_be_bytes::<32>());
    out[64] = 27 + y as u8;
    Ok(out)
}

/// The printed backup: `p00r-ticket-v1:<claim address>:<salt>:<first 4 bytes of the
/// commitment>`; the last field catches a mistyped address or salt when it's restored.
pub fn ticket_line(claim: Address, salt: B256) -> String {
    let c = commitment(claim, salt);
    format!("p00r-ticket-v1:{}:{}:{}", claim.to_checksum(None), hex::encode(salt), hex::encode(&c[..4]))
}

pub fn parse_ticket(line: &str) -> Result<(Address, B256)> {
    let p: Vec<&str> = line.trim().split(':').collect();
    ensure!(p.len() == 4 && p[0] == "p00r-ticket-v1", "not a p00r claim ticket");
    let claim: Address = p[1].parse().context("ticket address")?;
    let salt: B256 = p[2].parse().context("ticket salt")?;
    ensure!(hex::encode(&commitment(claim, salt)[..4]) == p[3].to_ascii_lowercase(), "ticket checksum mismatch: a typo in the address or salt");
    Ok((claim, salt))
}

fn keystore_path() -> Result<String> {
    std::env::var("KEYSTORE").context("tickets belong to the worker's hot key: set KEYSTORE")
}

fn ticket_path() -> Result<PathBuf> {
    match std::env::var("TICKET_FILE") {
        Ok(p) if !p.is_empty() => Ok(p.into()),
        _ => Ok(format!("{}.ticket.json", keystore_path()?).into()),
    }
}

/// The local record: commitment and nonce (and, with `--keep`, the encrypted ticket).
#[derive(Debug, Clone, PartialEq)]
pub struct Local {
    pub worker_key: Address,
    pub commitment: B256,
    pub nonce: u64,
    pub kept: Option<Value>,
}

impl Local {
    fn to_json(&self) -> Value {
        let mut v = json!({"v": 1, "workerKey": self.worker_key, "commitment": self.commitment, "nonce": self.nonce});
        if let Some(k) = &self.kept {
            v["kept"] = k.clone();
        }
        v
    }

    fn from_json(v: &Value) -> Result<Self> {
        ensure!(v["v"].as_u64() == Some(1), "unknown ticket file version");
        Ok(Self {
            worker_key: v["workerKey"].as_str().context("workerKey")?.parse()?,
            commitment: v["commitment"].as_str().context("commitment")?.parse()?,
            nonce: v["nonce"].as_u64().context("nonce")?,
            kept: v.get("kept").cloned(),
        })
    }

    pub fn load(path: &Path) -> Result<Self> {
        let t = std::fs::read_to_string(path).with_context(|| format!("read {} (run `ticket new` first)", path.display()))?;
        Self::from_json(&serde_json::from_str(&t).context("ticket file is not JSON")?)
    }

    /// Writes mode 0600 via a temp file and rename.
    pub fn save(&self, path: &Path) -> Result<()> {
        let tmp = path.with_extension("tmp");
        let _ = std::fs::remove_file(&tmp);
        evmkey::write_new_private(&tmp, self.to_json().to_string().as_bytes())?;
        std::fs::rename(&tmp, path).with_context(|| path.display().to_string())
    }
}

/// Builds the new local record. `prev` is the record being replaced: the new one signs a
/// strictly higher nonce, so it wins over anything registered before.
pub fn new_local(key: Address, claim: Address, salt: B256, prev: Option<&Local>, keep: Option<Value>) -> Result<Local> {
    ensure!(claim != Address::ZERO, "the claim address can't be zero");
    let nonce = match prev {
        Some(p) => {
            ensure!(p.nonce != SEAL, "this key's record is sealed (nonce 2^64-1): it can't be re-pointed");
            p.nonce + 1
        }
        None => 1,
    };
    Ok(Local { worker_key: key, commitment: commitment(claim, salt), nonce, kept: keep })
}

fn read_claim_address(input: &mut dyn BufRead) -> Result<Address> {
    eprint!("Mainnet claim address (0x…, a fresh address not linked to you is best): ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    input.read_line(&mut line)?;
    let s = line.trim();
    let a: Address = s.parse().context("not a 0x address")?;
    // Mixed case means an EIP-55 checksum: it must verify.
    let hexpart = s.trim_start_matches("0x");
    if hexpart.chars().any(|c| c.is_ascii_uppercase()) && hexpart.chars().any(|c| c.is_ascii_lowercase()) {
        ensure!(a.to_checksum(None) == s, "EIP-55 checksum mismatch: check the address");
    }
    Ok(a)
}

pub fn run(args: &[String]) -> Result<()> {
    let flag = |f: &str| args.iter().any(|a| a == f);
    match args.first().map(String::as_str) {
        Some("new") => cmd_new(flag("--keep"), flag("--replace"), flag("--stdout")),
        Some("register") => cmd_register(flag("--submit"), flag("--seal")),
        Some("show") => cmd_show(flag("--stdout")),
        Some("check") => cmd_check(),
        _ => bail!("usage: ticket new [--keep] [--replace] [--stdout] | ticket register [--submit] [--seal] | ticket show | ticket check"),
    }
}

fn require_terminal(allow_stdout: bool) -> Result<()> {
    ensure!(allow_stdout || std::io::stdout().is_terminal(), "the claim ticket is printed to a terminal only (it would end up in a log); pass --stdout to print it anyway");
    Ok(())
}

fn cmd_new(keep: bool, replace: bool, allow_stdout: bool) -> Result<()> {
    require_terminal(allow_stdout)?;
    let ks = keystore_path()?;
    let pw = evmkey::password_path()?;
    let key = HotKey::load(ks.as_ref(), &pw)?;
    let path = ticket_path()?;
    let prev = if path.exists() {
        ensure!(replace, "{} exists: pass --replace to re-point this key to a new ticket", path.display());
        Some(Local::load(&path)?)
    } else {
        None
    };
    let claim = read_claim_address(&mut std::io::stdin().lock())?;
    let mut salt = [0u8; 32];
    getrandom::getrandom(&mut salt).map_err(|e| anyhow::anyhow!("os rng: {e}"))?;
    let salt = B256::from(salt);
    let kept = if keep {
        let mut secret = claim.to_vec();
        secret.extend_from_slice(salt.as_slice());
        let v = evmkey::encrypt_secret(&secret, &pw)?;
        secret.fill(0);
        Some(v)
    } else {
        None
    };
    let local = new_local(key.address, claim, salt, prev.as_ref(), kept)?;
    local.save(&path)?;
    println!("== CLAIM TICKET (shown once; write it down or store it offline) ==");
    println!("{}", ticket_line(claim, salt));
    println!("Whoever holds it can claim this worker's mainnet testnet reward to {claim}, and only to it.");
    println!("Lose it and the reward is lost{}.", if keep { " (a copy is kept encrypted: `ticket show`)" } else { "" });
    println!("commitment {} (nonce {}); next: `p00r-worker ticket register`", local.commitment, local.nonce);
    Ok(())
}

/// Reads a ticket the user types back in (stdin) and checks it opens the stored commitment:
/// a test of the written-down backup. Prints only the verdict.
fn cmd_check() -> Result<()> {
    let local = Local::load(&ticket_path()?)?;
    eprint!("Claim ticket (p00r-ticket-v1:…): ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    let (claim, salt) = parse_ticket(&line)?;
    ensure!(commitment(claim, salt) == local.commitment, "this ticket does not open this worker's commitment");
    println!("ok: the ticket opens commitment {}", local.commitment);
    Ok(())
}

fn cmd_show(allow_stdout: bool) -> Result<()> {
    require_terminal(allow_stdout)?;
    let local = Local::load(&ticket_path()?)?;
    let kept = local.kept.as_ref().context("this ticket wasn't kept (`ticket new --keep`); only the printed copy exists")?;
    let secret = evmkey::decrypt_secret(kept, &evmkey::password_path()?)?;
    ensure!(secret.len() == 52, "bad kept ticket");
    let claim = Address::from_slice(&secret[..20]);
    let salt = B256::from_slice(&secret[20..]);
    ensure!(commitment(claim, salt) == local.commitment, "kept ticket doesn't match the commitment");
    println!("{}", ticket_line(claim, salt));
    Ok(())
}

/// The signed request, as a relay takes it.
pub fn request_json(chain_id: u64, registry: Address, key: Address, c: B256, nonce: u64, deadline: u64, sig: &[u8; 65]) -> Value {
    let call = ITesterRegistry::registerCall { workerKey: key, claimCommitment: c, nonce, deadline, sig: Bytes::copy_from_slice(sig) };
    json!({
        "chainId": chain_id,
        "registry": registry,
        "workerKey": key,
        "claimCommitment": c,
        "nonce": nonce,
        "deadline": deadline,
        "sig": Bytes::copy_from_slice(sig),
        "calldata": Bytes::from(call.abi_encode()),
    })
}

fn cmd_register(submit: bool, seal: bool) -> Result<()> {
    let registry: Address = std::env::var("REGISTRY").context("set REGISTRY (the TesterRegistry address)")?.parse().context("REGISTRY must be a 0x address")?;
    let key = HotKey::load(keystore_path()?.as_ref(), &evmkey::password_path()?)?;
    let path = ticket_path()?;
    let mut local = Local::load(&path)?;
    ensure!(local.worker_key == key.address, "the ticket file belongs to another key");
    let rpc = std::env::var("REGISTRY_RPC").ok().filter(|s| !s.is_empty());
    ensure!(!submit || rpc.is_some(), "--submit needs REGISTRY_RPC");
    let evm = match &rpc {
        Some(u) => Some(Evm::new(u.clone(), Signer::ReadOnly(key.address))?),
        None => None,
    };
    let chain_id = match &evm {
        Some(e) => e.chain_id()?,
        None => std::env::var("REGISTRY_CHAIN_ID").ok().map(|c| c.parse()).transpose().context("REGISTRY_CHAIN_ID")?.unwrap_or(SEPOLIA),
    };
    ensure!(chain_id == SEPOLIA || chain_id == 31_337 || std::env::var("TICKET_ANY_CHAIN").is_ok_and(|v| v == "1"), "the tester registry lives on Sepolia (chain {SEPOLIA}), not chain {chain_id}");
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
    if let Some(e) = &evm {
        let read = |c: Vec<u8>| -> Result<Vec<u8>> { e.call(registry, c) };
        let freeze = ITesterRegistry::freezeAtCall::abi_decode_returns(&read(ITesterRegistry::freezeAtCall {}.abi_encode())?)?;
        ensure!(now < freeze, "the registry is frozen: records can't change any more");
        let r = ITesterRegistry::recordOfCall::abi_decode_returns(&read(ITesterRegistry::recordOfCall { workerKey: key.address }.abi_encode())?)?;
        if r.claimCommitment == local.commitment && r.nonce >= local.nonce && !seal {
            println!("already registered: commitment {} at nonce {}", r.claimCommitment, r.nonce);
            return Ok(());
        }
        ensure!(r.nonce != SEAL, "this key's record is sealed");
        if r.nonce >= local.nonce {
            // Another (older or relayed) signature landed with this nonce: go above it.
            local.nonce = r.nonce + 1;
            local.save(&path)?;
        }
    }
    let nonce = if seal { SEAL } else { local.nonce };
    let ttl: u64 = std::env::var("TICKET_DEADLINE_SECS").ok().map(|s| s.parse()).transpose().context("TICKET_DEADLINE_SECS")?.unwrap_or(7 * 86_400);
    let deadline = now + ttl;
    let h = digest(chain_id, registry, key.address, local.commitment, nonce, deadline);
    let sig = sign(&key, h)?;
    let req = request_json(chain_id, registry, key.address, local.commitment, nonce, deadline, &sig);
    if !submit {
        println!("{}", serde_json::to_string_pretty(&req)?);
        eprintln!("hand this to a relay (or `cast send {registry} <calldata>` from an account not linked to your claim address)");
        return Ok(());
    }
    let mut e = Evm::new(rpc.unwrap(), Signer::Key(key))?;
    e.dry_run = crate::budget::dry_run_from_env();
    let data = ITesterRegistry::registerCall { workerKey: local.worker_key, claimCommitment: local.commitment, nonce, deadline, sig: Bytes::copy_from_slice(&sig) }.abi_encode();
    let tx = e.send(registry, data, U256::ZERO)?;
    println!("registered: commitment {} nonce {nonce} (tx {tx})", local.commitment);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Vector from the contract itself (forge 1.x, solc 0.8.33, via-IR, as `contracts/`): a
    /// `TesterRegistry` deployed on chain 11155111 at `0x34A1…C316`, then `commitmentOf(0xaa,
    /// 0x11…11)`, `DOMAIN_SEPARATOR()` and `registerDigest(vm.addr(1), c, 7, 1900000000)`; the
    /// same test registered with `vm.sign(1, digest)`. 
    #[test]
    fn digest_matches_the_contract() {
        let registry: Address = "0x34A1D3fff3958843C43aD80F30b94c510645C316".parse().unwrap();
        let key: Address = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf".parse().unwrap(); // private key 1
        let c = commitment("0x00000000000000000000000000000000000000aa".parse().unwrap(), B256::repeat_byte(0x11));
        assert_eq!(c, CONTRACT_COMMITMENT.parse::<B256>().unwrap(), "commitmentOf");
        assert_eq!(domain(SEPOLIA, registry).separator(), CONTRACT_DOMAIN_SEPARATOR.parse::<B256>().unwrap(), "DOMAIN_SEPARATOR");
        assert_eq!(digest(SEPOLIA, registry, key, c, 7, 1_900_000_000), CONTRACT_DIGEST.parse::<B256>().unwrap(), "registerDigest");
    }

    const CONTRACT_COMMITMENT: &str = "0xef5cb546cac640baee42539553d7824bef1d6007efbe5b23cda0b12012e22441";
    const CONTRACT_DOMAIN_SEPARATOR: &str = "0xdaa6d85635b4dbe77d7f57c6f0aafb4e9d5a4ace1c53926f9e55e2682ae69fac";
    const CONTRACT_DIGEST: &str = "0x53f07ba38eb3069858567e914556f82c6892fe3ee8ff5c93454bf8d3bf536597";

    /// The same digest, computed by hand from EIP-712 (independent of alloy's derive).
    #[test]
    fn digest_matches_the_eip712_spec() {
        let registry = Address::repeat_byte(0x42);
        let key = Address::repeat_byte(0x07);
        let c = B256::repeat_byte(0x33);
        let dom_t = keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
        let sep = keccak256((dom_t, keccak256("p00rtal-tester-registry"), keccak256("1"), U256::from(SEPOLIA), registry).abi_encode());
        let ty = keccak256("Register(address workerKey,bytes32 claimCommitment,uint64 nonce,uint64 deadline)");
        let sh = keccak256((ty, key, c, U256::from(5u64), U256::from(99u64)).abi_encode());
        let want = keccak256([&[0x19u8, 0x01][..], sep.as_slice(), sh.as_slice()].concat());
        assert_eq!(digest(SEPOLIA, registry, key, c, 5, 99), want);
    }

    #[test]
    fn signature_recovers_to_the_worker_key() {
        let k = HotKey::generate().unwrap();
        let h = digest(SEPOLIA, Address::repeat_byte(1), k.address, B256::repeat_byte(2), 1, 2);
        let sig = sign(&k, h).unwrap();
        assert_eq!(evmkey::recover(h, &sig), Some(k.address));
        // low-s, as OZ ECDSA requires
        let s = U256::from_be_slice(&sig[32..64]);
        let half_n: U256 = "0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0".parse().unwrap();
        assert!(s <= half_n);
    }

    #[test]
    fn ticket_roundtrip_and_typo_detection() {
        let claim: Address = "0x52908400098527886E0F7030069857D2E4169EE7".parse().unwrap();
        let salt = B256::repeat_byte(0xab);
        let line = ticket_line(claim, salt);
        assert_eq!(parse_ticket(&line).unwrap(), (claim, salt));
        let typo = line.replacen("abab", "abac", 1);
        assert!(parse_ticket(&typo).is_err());
    }

    #[test]
    fn local_record_holds_no_salt_and_bumps_the_nonce() {
        let key = Address::repeat_byte(9);
        let claim = Address::repeat_byte(0xcc);
        let salt = B256::repeat_byte(0x5a);
        let a = new_local(key, claim, salt, None, None).unwrap();
        assert_eq!(a.nonce, 1);
        let text = a.to_json().to_string();
        assert!(!text.contains(&hex::encode(salt)) && !text.to_lowercase().contains(&hex::encode(claim)), "{text}");
        let b = new_local(key, claim, B256::repeat_byte(1), Some(&a), None).unwrap();
        assert_eq!(b.nonce, 2);
        let sealed = Local { nonce: SEAL, ..a.clone() };
        assert!(new_local(key, claim, salt, Some(&sealed), None).is_err());
        assert!(new_local(key, Address::ZERO, salt, None, None).is_err());
        // file roundtrip, mode 0600
        let dir = std::env::temp_dir().join(format!("p00r-ticket-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("t.json");
        a.save(&p).unwrap();
        b.save(&p).unwrap();
        assert_eq!(Local::load(&p).unwrap(), b);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn kept_ticket_is_encrypted_with_the_keystore_password() {
        let dir = std::env::temp_dir().join(format!("p00r-keep-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pw = dir.join("pw");
        std::fs::write(&pw, "hunter22\n").unwrap();
        let secret = [7u8; 52];
        let v = evmkey::encrypt_secret(&secret, &pw).unwrap();
        assert!(!v.to_string().contains(&hex::encode(secret)));
        assert_eq!(&evmkey::decrypt_secret(&v, &pw).unwrap()[..], &secret[..]);
        std::fs::write(&pw, "wrong").unwrap();
        assert!(evmkey::decrypt_secret(&v, &pw).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn claim_address_input() {
        let mut ok = std::io::Cursor::new(b"0x52908400098527886E0F7030069857D2E4169EE7\n".to_vec());
        assert!(read_claim_address(&mut ok).is_ok());
        let mut lower = std::io::Cursor::new(b"0x52908400098527886e0f7030069857d2e4169ee7\n".to_vec());
        assert!(read_claim_address(&mut lower).is_ok());
        let mut bad = std::io::Cursor::new(b"0x52908400098527886E0F7030069857D2E4169Ee7\n".to_vec());
        assert!(read_claim_address(&mut bad).is_err());
    }
}
