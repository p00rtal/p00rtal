//! The sign-up application: one signed payload for every channel (Zcash memo, onion form, CLI
//! POST), and the text reply an approved applicant reads in Zingo.
//!
//! # Payload v1 (`p0s`, version 1, type APPLY)
//!
//! | bytes | field |
//! |---|---|
//! | `[0..3]` | magic `"p0s"` (p00rtal sign-up; fill memos use `"p0f"`, the LP board `"p0b"`) |
//! | `[3]` | version `0x01` |
//! | `[4]` | type `0x01` APPLY |
//! | `[5..25]` | worker key: the 20-byte EVM address of the worker's hot key |
//! | `[25]` | wanted role: `0x01` lp, `0x02` light |
//! | `[26..30]` | `ts`, unix seconds, big-endian |
//! | `[30..38]` | proof-of-work nonce, big-endian |
//! | `[38]` | `S`, length of the sealed box (`93..=205`) |
//! | `[39..39+S]` | sealed box (see [`crate::seal`]): `epk(33) ‖ ChaCha20-Poly1305(plaintext) ‖ tag(16)` |
//! | `[39+S..104+S]` | signature `r ‖ s ‖ v` (65 bytes, low-s) |
//!
//! Sealed plaintext: `reply(43) ‖ has_code(1) ‖ code(16, if has_code = 1) ‖ contact(0..=96)`.
//! - `reply` is the raw Orchard receiver of the applicant's reply UA (the approval memo goes
//!   there; payments to it land in the Ironwood pool since NU6.3).
//! - `code` is an optional invite code (the 16 bytes behind `p00r-<32 hex>`), a bearer token.
//! - `contact` is free UTF-8 text (Session ID, Signal, email…), no control characters.
//!
//! Everything a third party could abuse (contact, reply address, code) is sealed to the intake
//! seal key, so the onion box, the scanner and the queue only ever hold ciphertext; only the
//! admin review tool opens it. The maximum payload is 309 bytes.
//!
//! # Payload v2 (version 2, PQ11): the onion and CLI channels
//!
//! As v1, but `[3]` is `0x02`, `[38..40]` is `S` as a big-endian `u16` (always 2,169), and the
//! sealed box is PQ4's hybrid box (X25519 + ML-KEM-768, [`crate::seal::seal_hybrid`]) over the
//! same plaintext, to the intake's published hybrid key (`seal_pk_v2`). So `[40..40+S]` is the
//! box and the signature follows: 2,274 bytes in all. The signed message names the version
//! (`"p00r-signup/v2 apply\n…"`); the proof of work is v1's, over v2's bytes.
//!
//! **The memo channel stays v1, classical, by decision** (2026-12-03): a v2 payload is 2,274
//! bytes against a memo's 511 bytes of room, and the memo is under Zcash's classical note
//! encryption anyway. The admin's review labels each application `classical` or `hybrid`.
//!
//! **Signature.** EIP-191 `personal_sign` by the worker key over [`sign_message`]:
//! `"p00r-signup/v1 apply\nsignup: <signup_id>\npayload: <hex of bytes [0..39+S]>"`, so
//! `cast wallet sign` or any Ethereum wallet can produce it. The signer must equal `key`.
//!
//! **Proof of work.** Argon2id (`p00r_faucet::pow`, 16 MiB, t=2, p=1) over
//! `seed = SHA-256("p00r-signup/v1 pow" ‖ len(signup_id) ‖ signup_id ‖ payload[0..39+S] with
//! the nonce zeroed)`, at least [`POW`]`.difficulty` leading zero bits (about 30 s on a laptop
//! core). It makes bulk spam on the free channels (onion POST) cost CPU, and binds to `ts`.
//!
//! # Encodings
//!
//! - **Binary memo** (ZIP 302 arbitrary data): `0xFF ‖ payload ‖ zero padding` to 512 bytes.
//! - **Text** (Zingo's memo field takes text only; also the onion form and the CLI POST):
//!   bech32m with HRP `p00r`, i.e. `p00r1…`, at most 4 + 1 + 495 + 6 = 506 characters, so it
//!   fits a 512-byte text memo. Readers find the first `p00r1` token in a text memo, so wallet
//!   additions such as a "Reply to:" line don't break it.
//! - **Text v2** (onion form and CLI POST only): `p00r2` followed by the payload in lowercase hex,
//!   4,553 characters (bech32m's checksum covers at most 1,023 characters). Its integrity is the
//!   signature's and the box's.

use anyhow::{Result, anyhow, bail, ensure};
use bech32::{Bech32m, Hrp};
use p00r_faucet::pow;
use p00r_faucet::sig::{Address, eip191_hash, recover};
use sha2::{Digest, Sha256};

pub const MAGIC: [u8; 3] = *b"p0s";
pub const VERSION: u8 = 0x01;
/// PQ11: the hybrid-sealed payload (onion and CLI channels).
pub const VERSION_HYBRID: u8 = 0x02;
/// The v2 text form's prefix.
pub const TEXT_V2: &str = "p00r2";
pub const TYPE_APPLY: u8 = 0x01;
pub const MEMO_SIZE: usize = 512;
pub const ARBITRARY_DATA: u8 = 0xFF;
/// The text form's human-readable part (`p00r1…`).
pub const HRP: &str = "p00r";
/// Contact text cap, bytes.
pub const MAX_CONTACT: usize = 96;
/// Orchard raw receiver.
pub const RECEIVER: usize = 43;
pub const SIG: usize = 65;
const HEADER: usize = 39;
/// v2's header: `S` takes two bytes.
const HEADER_V2: usize = 40;
/// Largest payload (all optional fields at their caps).
pub const MAX_PAYLOAD: usize = HEADER + crate::seal::OVERHEAD + RECEIVER + 1 + 16 + MAX_CONTACT + SIG;
/// The v2 payload (every v2 box has one size): 2,274 bytes.
pub const PAYLOAD_V2: usize = HEADER_V2 + crate::seal::HYBRID_BOX_LEN + SIG;
/// Proof of work for v1: 16 MiB, t=2, p=1, at least 10 bits. A deployment may only lower the
/// difficulty it *accepts* (`pow_difficulty`, for tests and the e2e); applicants always solve 10,
/// which meets any lower bar.
pub const POW: pow::Params = pow::DEFAULT;

fn pow_params(difficulty: u8) -> pow::Params {
    pow::Params { difficulty: difficulty.clamp(1, 16), ..POW }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Lp,
    Light,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Lp => "lp",
            Role::Light => "light",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "lp" => Some(Role::Lp),
            "light" => Some(Role::Light),
            _ => None,
        }
    }
    fn byte(self) -> u8 {
        match self {
            Role::Lp => 1,
            Role::Light => 2,
        }
    }
    fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Role::Lp),
            2 => Some(Role::Light),
            _ => None,
        }
    }
}

/// What the applicant seals to the intake key.
#[derive(Clone, PartialEq, Eq)]
pub struct Private {
    pub reply: [u8; RECEIVER],
    pub code: Option<[u8; 16]>,
    pub contact: String,
}

impl std::fmt::Debug for Private {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Private(..)") // contact, reply address and code stay out of logs
    }
}

/// Contact text: at most [`MAX_CONTACT`] bytes of UTF-8 without control characters.
pub fn check_contact(c: &str) -> Result<()> {
    ensure!(c.len() <= MAX_CONTACT, "contact is longer than {MAX_CONTACT} bytes");
    ensure!(!c.chars().any(char::is_control), "contact must not contain control characters");
    Ok(())
}

/// `p00r-<32 hex>` → 16 bytes.
pub fn parse_code(s: &str) -> Result<[u8; 16]> {
    let h = s.trim().strip_prefix("p00r-").ok_or_else(|| anyhow!("invite codes look like p00r-<32 hex>"))?;
    ensure!(h.len() == 32 && h.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()), "invite codes look like p00r-<32 lowercase hex>");
    p00r_faucet::hex::decode_fixed(h).ok_or_else(|| anyhow!("invite code is not hex"))
}

pub fn fmt_code(c: &[u8; 16]) -> String {
    format!("p00r-{}", p00r_faucet::hex::encode(c))
}

impl Private {
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        check_contact(&self.contact)?;
        let mut v = self.reply.to_vec();
        match &self.code {
            Some(c) => {
                v.push(1);
                v.extend_from_slice(c);
            }
            None => v.push(0),
        }
        v.extend_from_slice(self.contact.as_bytes());
        Ok(v)
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        ensure!(b.len() > RECEIVER, "sealed plaintext too short");
        let reply: [u8; RECEIVER] = b[..RECEIVER].try_into().unwrap();
        let (code, rest) = match b[RECEIVER] {
            0 => (None, &b[RECEIVER + 1..]),
            1 => {
                ensure!(b.len() >= RECEIVER + 17, "sealed plaintext too short");
                (Some(b[RECEIVER + 1..RECEIVER + 17].try_into().unwrap()), &b[RECEIVER + 17..])
            }
            _ => bail!("bad code flag"),
        };
        let contact = std::str::from_utf8(rest).map_err(|_| anyhow!("contact is not UTF-8"))?.to_string();
        check_contact(&contact)?;
        Ok(Self { reply, code, contact })
    }
}

/// Signs a 32-byte prehash with the worker key: `r ‖ s ‖ v`.
pub type Signer<'a> = &'a dyn Fn(&[u8; 32]) -> Result<[u8; 65], String>;

/// A parsed, not yet verified, application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Application {
    /// [`VERSION`] (classical box) or [`VERSION_HYBRID`].
    pub version: u8,
    pub key: Address,
    pub role: Role,
    pub ts: u32,
    pub nonce: u64,
    pub sealed: Vec<u8>,
    pub sig: [u8; SIG],
}

/// Why an application was refused. Codes are short `[a-z_]` words for HTTP replies and logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Malformed,
    Stale,
    BadSignature,
    BadPow,
}

impl Refusal {
    pub fn code(self) -> &'static str {
        match self {
            Refusal::Malformed => "malformed",
            Refusal::Stale => "stale_ts",
            Refusal::BadSignature => "bad_signature",
            Refusal::BadPow => "bad_pow",
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for Refusal {}

/// Everything before the signature.
fn unsigned(a: &Application) -> Vec<u8> {
    let mut v = Vec::with_capacity(HEADER_V2 + a.sealed.len());
    v.extend_from_slice(&MAGIC);
    v.push(a.version);
    v.push(TYPE_APPLY);
    v.extend_from_slice(&a.key);
    v.push(a.role.byte());
    v.extend_from_slice(&a.ts.to_be_bytes());
    v.extend_from_slice(&a.nonce.to_be_bytes());
    if a.version == VERSION_HYBRID {
        v.extend_from_slice(&(a.sealed.len() as u16).to_be_bytes());
    } else {
        v.push(a.sealed.len() as u8);
    }
    v.extend_from_slice(&a.sealed);
    v
}

/// The signed text; it names the payload's version (`unsigned[3]`): `p00r-signup/v1 apply` or
/// `p00r-signup/v2 apply`.
pub fn sign_message(signup_id: &str, unsigned: &[u8]) -> String {
    let v = unsigned.get(3).copied().unwrap_or(VERSION);
    format!("p00r-signup/v{v} apply\nsignup: {signup_id}\npayload: {}", p00r_faucet::hex::encode(unsigned))
}

pub fn pow_seed(signup_id: &str, a: &Application) -> [u8; 32] {
    let mut u = unsigned(a);
    u[30..38].fill(0);
    let mut h = Sha256::new();
    h.update(b"p00r-signup/v1 pow");
    h.update([signup_id.len() as u8]);
    h.update(signup_id.as_bytes());
    h.update(&u);
    h.finalize().into()
}

impl Application {
    /// Builds, solves the proof of work and signs an application. `sign` signs a 32-byte
    /// prehash with the worker key (`LocalKey::sign_prehash`, or the worker's own signer).
    /// Takes about 30 s (the proof of work).
    #[allow(clippy::too_many_arguments)]
    pub fn build(signup_id: &str, seal_pk: &[u8; 33], key: Address, role: Role, private: &Private, ts: u32, difficulty: u8, sign: Signer) -> Result<Self> {
        let sealed = crate::seal::seal(seal_pk, &private.to_bytes()?)?;
        Self::finish(signup_id, VERSION, sealed, key, role, ts, difficulty, sign)
    }

    /// PQ11: [`Application::build`] with the hybrid box (v2), for the onion and CLI channels.
    #[allow(clippy::too_many_arguments)]
    pub fn build_hybrid(signup_id: &str, seal_pk_v2: &crate::seal::HybridPublicKey, key: Address, role: Role, private: &Private, ts: u32, difficulty: u8, sign: Signer) -> Result<Self> {
        let sealed = crate::seal::seal_hybrid(seal_pk_v2, &private.to_bytes()?)?;
        Self::finish(signup_id, VERSION_HYBRID, sealed, key, role, ts, difficulty, sign)
    }

    #[allow(clippy::too_many_arguments)]
    fn finish(signup_id: &str, version: u8, sealed: Vec<u8>, key: Address, role: Role, ts: u32, difficulty: u8, sign: Signer) -> Result<Self> {
        let mut a = Application { version, key, role, ts, nonce: 0, sealed, sig: [0; SIG] };
        let seed = pow_seed(signup_id, &a);
        let mut h = pow::Hasher::new(pow_params(difficulty));
        a.nonce = (0u64..).find(|n| h.verify(&seed, *n)).unwrap();
        let msg = sign_message(signup_id, &unsigned(&a));
        a.sig = sign(&eip191_hash(msg.as_bytes())).map_err(|e| anyhow!("signing: {e}"))?;
        ensure!(recover(&eip191_hash(msg.as_bytes()), &a.sig) == Some(key), "the signer is not the worker key");
        Ok(a)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = unsigned(self);
        v.extend_from_slice(&self.sig);
        v
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, Refusal> {
        use Refusal::Malformed as M;
        if b.len() < HEADER_V2 || b[..3] != MAGIC || !(b[3] == VERSION || b[3] == VERSION_HYBRID) || b[4] != TYPE_APPLY {
            return Err(M);
        }
        let version = b[3];
        let (header, s, ok) = if version == VERSION {
            let s = b[38] as usize;
            (HEADER, s, (crate::seal::OVERHEAD + RECEIVER + 1..=crate::seal::OVERHEAD + RECEIVER + 17 + MAX_CONTACT).contains(&s))
        } else {
            let s = u16::from_be_bytes([b[38], b[39]]) as usize;
            (HEADER_V2, s, s == crate::seal::HYBRID_BOX_LEN)
        };
        if !ok || b.len() != header + s + SIG {
            return Err(M);
        }
        let key: Address = b[5..25].try_into().unwrap();
        if key == [0; 20] {
            return Err(M);
        }
        Ok(Application {
            version,
            key,
            role: Role::from_byte(b[25]).ok_or(M)?,
            ts: u32::from_be_bytes(b[26..30].try_into().unwrap()),
            nonce: u64::from_be_bytes(b[30..38].try_into().unwrap()),
            sealed: b[header..header + s].to_vec(),
            sig: b[header + s..].try_into().unwrap(),
        })
    }

    /// Checks `ts` (within `[now - max_age, now + 600]`), the signature, then one Argon2 hash.
    pub fn verify(&self, signup_id: &str, now: u64, max_age: u64, difficulty: u8) -> Result<(), Refusal> {
        let ts = self.ts as u64;
        if ts + max_age < now || ts > now + 600 {
            return Err(Refusal::Stale);
        }
        let msg = sign_message(signup_id, &unsigned(self));
        if recover(&eip191_hash(msg.as_bytes()), &self.sig) != Some(self.key) {
            return Err(Refusal::BadSignature);
        }
        if !pow::verify(pow_params(difficulty), &pow_seed(signup_id, self), self.nonce) {
            return Err(Refusal::BadPow);
        }
        Ok(())
    }

    /// Is the sealed box hybrid (v2) or classical (v1)?
    pub fn box_kind(&self) -> crate::seal::BoxKind {
        crate::seal::BoxKind::of(&self.sealed)
    }

    /// ZIP 302 arbitrary-data memo. v1 only: a v2 payload (2,274 bytes) does not fit, so the memo
    /// channel stays classical.
    pub fn to_memo(&self) -> Result<[u8; MEMO_SIZE]> {
        ensure!(self.version == VERSION, "a hybrid (v2) application does not fit a memo; the memo channel takes v1 (classical)");
        let p = self.to_bytes();
        let mut m = [0u8; MEMO_SIZE];
        m[0] = ARBITRARY_DATA;
        m[1..1 + p.len()].copy_from_slice(&p);
        Ok(m)
    }

    /// `p00r1…` (bech32m, v1) or `p00r2<hex>` (v2).
    pub fn to_text(&self) -> String {
        if self.version == VERSION_HYBRID {
            return format!("{TEXT_V2}{}", p00r_faucet::hex::encode(&self.to_bytes()));
        }
        bech32::encode::<Bech32m>(Hrp::parse(HRP).unwrap(), &self.to_bytes()).expect("payload fits bech32m")
    }

    pub fn from_text(s: &str) -> Result<Self, Refusal> {
        let s = s.trim().to_ascii_lowercase();
        if let Some(h) = s.strip_prefix(TEXT_V2) {
            if h.len() != 2 * PAYLOAD_V2 {
                return Err(Refusal::Malformed);
            }
            let b = p00r_faucet::hex::decode(h).ok_or(Refusal::Malformed)?;
            let a = Self::from_bytes(&b)?;
            return if a.version == VERSION_HYBRID { Ok(a) } else { Err(Refusal::Malformed) };
        }
        let (hrp, data) = bech32::decode(&s).map_err(|_| Refusal::Malformed)?;
        if hrp.as_str() != HRP {
            return Err(Refusal::Malformed);
        }
        // `decode` also accepts bech32 (BIP 173) checksums; only bech32m is ours.
        if bech32::encode::<Bech32m>(hrp, &data).map_err(|_| Refusal::Malformed)? != s {
            return Err(Refusal::Malformed);
        }
        // The bech32m form is v1's only.
        Self::from_bytes(&data).and_then(|a| if a.version == VERSION { Ok(a) } else { Err(Refusal::Malformed) })
    }

    /// From a decrypted Zcash memo: binary (`0xFF ‖ payload ‖ zeros`) or text containing a
    /// `p00r1…` token. `None` if the memo is not a sign-up at all (someone else's payment).
    pub fn from_memo(m: &[u8; MEMO_SIZE]) -> Option<Result<Self, Refusal>> {
        if m[0] == ARBITRARY_DATA {
            if m[1..4] != MAGIC {
                return None;
            }
            let body = &m[1..];
            // Memos carry v1 only (classical): a v2 payload can't fit.
            if body[3] != VERSION {
                return Some(Err(Refusal::Malformed));
            }
            let s = *body.get(38)? as usize;
            let n = HEADER + s + SIG;
            if n > body.len() || body[n..].iter().any(|b| *b != 0) {
                return Some(Err(Refusal::Malformed));
            }
            return Some(Self::from_bytes(&body[..n]));
        }
        if m[0] > 0xF4 {
            return None;
        }
        let end = m.iter().rposition(|b| *b != 0).map(|i| i + 1).unwrap_or(0);
        let text = std::str::from_utf8(&m[..end]).ok()?;
        let lower = text.to_ascii_lowercase();
        let start = lower.find("p00r1")?;
        const CHARSET: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
        let tok: String = lower[start + 5..].chars().take_while(|c| CHARSET.contains(*c)).collect();
        Some(Self::from_text(&format!("p00r1{tok}")))
    }
}

/// The approval (or rejection) notice, sent as a plain-text memo to the applicant's reply UA so
/// Zingo shows it as is. Line 1 is fixed; tools parse `code:` if present.
#[allow(clippy::type_complexity)]
pub fn reply_text(key: &Address, decision: Result<(&str, Option<(&str, &str)>), ()>, faucet_url: &str) -> String {
    let k = p00r_faucet::sig::checksum_address(key);
    let t = match decision {
        Ok((role, code)) => {
            let mut t = format!("p00rtal sign-up: APPROVED as {role}\nkey: {k}\n");
            if let Some((code, slots)) = code {
                t.push_str(&format!("code: {code}\nslots: {slots}\n"));
            }
            if !faucet_url.is_empty() {
                t.push_str(&format!("faucet: {faucet_url}\n"));
            }
            t
        }
        Err(()) => format!("p00rtal sign-up: not approved\nkey: {k}\n"),
    };
    t.chars().take(MEMO_SIZE).collect::<String>()
}

#[cfg(test)]
mod tests {
    use super::*;
    use p00r_faucet::sig::LocalKey;

    pub fn sample(contact: &str, code: Option<[u8; 16]>) -> (LocalKey, [u8; 32], Application) {
        let key = LocalKey::generate();
        let (sk, pk) = crate::seal::generate();
        let p = Private { reply: [7; 43], code, contact: contact.into() };
        let a = Application::build("test-1", &pk, key.address, Role::Light, &p, 1_800_000_000, 1, &|h| Ok(key.sign_prehash(h))).unwrap();
        (key, sk, a)
    }

    #[test]
    fn roundtrip_all_encodings() {
        let (key, sk, a) = sample(&"x".repeat(MAX_CONTACT), Some([9; 16]));
        let b = a.to_bytes();
        assert_eq!(b.len(), MAX_PAYLOAD, "caps give the maximum payload");
        assert_eq!(Application::from_bytes(&b).unwrap(), a);
        let t = a.to_text();
        assert!(t.starts_with("p00r1") && t.len() <= MEMO_SIZE, "text fits a memo: {}", t.len());
        assert_eq!(Application::from_text(&t).unwrap(), a);
        assert_eq!(Application::from_text(&t.to_uppercase()).unwrap(), a, "bech32m is case-insensitive");
        assert_eq!(Application::from_memo(&a.to_memo().unwrap()).unwrap().unwrap(), a);
        // A text memo with wallet decorations around the token.
        let mut m = [0u8; MEMO_SIZE];
        let s = t.clone();
        m[..s.len()].copy_from_slice(s.as_bytes());
        assert_eq!(Application::from_memo(&m).unwrap().unwrap(), a);
        let s = format!("hi {}\nReply to:", &t[..400]);
        let mut m2 = [0u8; MEMO_SIZE];
        m2[..s.len()].copy_from_slice(s.as_bytes());
        assert_eq!(Application::from_memo(&m2).unwrap(), Err(Refusal::Malformed), "a truncated token fails its checksum");
        a.verify("test-1", 1_800_000_100, 86_400, 1).unwrap();
        assert_eq!(a.key, key.address);
        let p = Private::from_bytes(&crate::seal::open(&sk, &a.sealed).unwrap()).unwrap();
        assert_eq!((p.reply, p.code, p.contact.len()), ([7; 43], Some([9; 16]), MAX_CONTACT));
        // Unrelated memos are not sign-ups.
        assert!(Application::from_memo(&[0u8; MEMO_SIZE]).is_none());
        let mut other = [0u8; MEMO_SIZE];
        other[..9].copy_from_slice(b"thank you");
        assert!(Application::from_memo(&other).is_none());
        let mut fill = [0u8; MEMO_SIZE];
        fill[0] = 0xFF;
        fill[1..4].copy_from_slice(b"p0f");
        assert!(Application::from_memo(&fill).is_none(), "fill memos are not ours");
    }

    #[test]
    fn bad_signature_pow_ts_and_tampering() {
        let (_, _, a) = sample("session 05abc", None);
        assert_eq!(a.verify("other-deployment", 1_800_000_000, 86_400, 1), Err(Refusal::BadSignature), "signup id is signed");
        assert_eq!(a.verify("test-1", 1_800_000_000 + 2 * 86_400, 86_400, 1), Err(Refusal::Stale));
        assert_eq!(a.verify("test-1", 1_800_000_000 - 3600, 86_400, 1), Err(Refusal::Stale), "from the future");
        let mut b = a.clone();
        b.role = Role::Lp;
        assert_eq!(b.verify("test-1", 1_800_000_000, 86_400, 1), Err(Refusal::BadSignature), "role is signed");
        let mut b = a.clone();
        b.sealed[50] ^= 1;
        assert_eq!(b.verify("test-1", 1_800_000_000, 86_400, 1), Err(Refusal::BadSignature), "sealed box is signed");
        let mut b = a.clone();
        b.sig[64] ^= 1;
        assert_eq!(b.verify("test-1", 1_800_000_000, 86_400, 1), Err(Refusal::BadSignature));
        // Another key re-signing someone else's payload: the signer must be `key`.
        let other = LocalKey::generate();
        let mut b = a.clone();
        b.sig = other.sign_prehash(&eip191_hash(sign_message("test-1", &unsigned(&b)).as_bytes()));
        assert_eq!(b.verify("test-1", 1_800_000_000, 86_400, 1), Err(Refusal::BadSignature));
        // A valid signature over a bad nonce: the PoW check catches it.
        let mut b = a.clone();
        let key = LocalKey::generate();
        b.key = key.address;
        let mut h = pow::Hasher::new(pow_params(1));
        let seed = pow_seed("test-1", &b);
        b.nonce = (0u64..).find(|n| !h.verify(&seed, *n)).unwrap();
        b.sig = key.sign_prehash(&eip191_hash(sign_message("test-1", &unsigned(&b)).as_bytes()));
        assert_eq!(b.verify("test-1", 1_800_000_000, 86_400, 1), Err(Refusal::BadPow));
    }

    #[test]
    fn oversize_contact_and_malformed() {
        let key = LocalKey::generate();
        let (_, pk) = crate::seal::generate();
        let p = Private { reply: [1; 43], code: None, contact: "y".repeat(MAX_CONTACT + 1) };
        let e = Application::build("t", &pk, key.address, Role::Lp, &p, 1, 1, &|h| Ok(key.sign_prehash(h))).unwrap_err();
        assert!(e.to_string().contains("longer than"));
        assert!(check_contact("a\nb").is_err(), "no control characters");
        // A forged oversize sealed box is refused at parse time.
        let (_, _, a) = sample("", None);
        let mut b = a.to_bytes();
        b[38] = 255;
        assert_eq!(Application::from_bytes(&b), Err(Refusal::Malformed));
        assert_eq!(Application::from_bytes(&b[..30]), Err(Refusal::Malformed));
        assert!(Application::from_text("p00r1qqqqqq").is_err());
        assert!(Application::from_text("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").is_err());
    }

    /// PQ11: a v2 application carries PQ4's hybrid box, round-trips through its text form, is
    /// signed as v2, opens with the one seal secret, and is refused by the memo channel.
    pub fn sample_v2(contact: &str, code: Option<[u8; 16]>) -> (LocalKey, [u8; 32], Application) {
        let key = LocalKey::generate();
        let (sk, _) = crate::seal::generate();
        let pk = crate::seal::parse_hybrid_pk(&crate::seal::hybrid_public_of(&sk)).unwrap();
        let p = Private { reply: [7; 43], code, contact: contact.into() };
        let a = Application::build_hybrid("test-1", &pk, key.address, Role::Light, &p, 1_800_000_000, 1, &|h| Ok(key.sign_prehash(h))).unwrap();
        (key, sk, a)
    }

    #[test]
    fn v2_hybrid_roundtrip_and_no_memo() {
        let (key, sk, a) = sample_v2(&"x".repeat(MAX_CONTACT), Some([9; 16]));
        assert_eq!((a.version, a.box_kind()), (VERSION_HYBRID, crate::seal::BoxKind::Hybrid));
        let b = a.to_bytes();
        assert_eq!(b.len(), PAYLOAD_V2);
        assert_eq!(PAYLOAD_V2, 2274);
        assert_eq!(Application::from_bytes(&b).unwrap(), a);
        let t = a.to_text();
        assert!(t.starts_with("p00r2") && t.len() == 5 + 2 * PAYLOAD_V2, "{}", t.len());
        assert_eq!(Application::from_text(&t).unwrap(), a);
        assert_eq!(Application::from_text(&format!("  {}\n", t.to_uppercase())).unwrap(), a);
        a.verify("test-1", 1_800_000_100, 86_400, 1).unwrap();
        assert!(sign_message("test-1", &unsigned(&a)).starts_with("p00r-signup/v2 apply\n"));
        assert_eq!(a.key, key.address);
        let p = Private::from_bytes(&crate::seal::open_any(&sk, &a.sealed).unwrap()).unwrap();
        assert_eq!((p.reply, p.code, p.contact.len()), ([7; 43], Some([9; 16]), MAX_CONTACT));
        // The memo channel stays classical: a v2 payload doesn't fit, and isn't read from one.
        assert!(a.to_memo().unwrap_err().to_string().contains("memo channel takes v1"));
        let mut m = [0u8; MEMO_SIZE];
        m[0] = ARBITRARY_DATA;
        m[1..1 + 500].copy_from_slice(&b[..500]);
        assert_eq!(Application::from_memo(&m).unwrap(), Err(Refusal::Malformed));
        // The version is signed: v2 bytes relabelled v1 (or the reverse) don't verify or parse.
        let mut r = b.clone();
        r[3] = VERSION;
        assert!(Application::from_bytes(&r).is_err());
        let mut x = a.clone();
        x.sealed[100] ^= 1;
        assert_eq!(x.verify("test-1", 1_800_000_000, 86_400, 1), Err(Refusal::BadSignature), "the box is signed");
        // Truncated or padded texts, and a v1 payload in the v2 text form, are refused.
        assert_eq!(Application::from_text(&t[..t.len() - 2]), Err(Refusal::Malformed));
        assert_eq!(Application::from_text(&format!("{t}00")), Err(Refusal::Malformed));
        let (_, _, v1) = sample("", None);
        assert_eq!(Application::from_text(&format!("p00r2{}", p00r_faucet::hex::encode(&v1.to_bytes()))), Err(Refusal::Malformed));
        // A short v2 box (S != 2,169) is refused at parse time.
        let mut short = b.clone();
        short[38..40].copy_from_slice(&2168u16.to_be_bytes());
        assert_eq!(Application::from_bytes(&short), Err(Refusal::Malformed));
    }

    #[test]
    fn codes() {
        let c = parse_code("p00r-00112233445566778899aabbccddeeff").unwrap();
        assert_eq!(fmt_code(&c), "p00r-00112233445566778899aabbccddeeff");
        assert!(parse_code("p00r-xyz").is_err());
        assert!(parse_code("00112233445566778899aabbccddeeff").is_err());
    }
}
