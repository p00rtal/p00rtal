// SPDX-License-Identifier: MIT OR Apache-2.0
//! The six test vectors of `pair` v2 (an internal record §5, gate
//! PQ-G10), computed from fixed seeds before any pairing code exists. Local testing, unaudited.
//!
//!     cargo run --locked --release > ../../crates/p00r-worker/vectors/pair-v2.json
//!     cargo run --locked --release -- --check ../../crates/p00r-worker/vectors/pair-v2.json
//!
//! The Noise handshakes (rev 34: `IKpsk2`, `KKpsk2`, `Kpsk1`, all `_25519_ChaChaPoly_BLAKE2s`)
//! are written out below over X25519, ChaCha20-Poly1305 and BLAKE2s, with HMAC-BLAKE2s and
//! Noise's HKDF, because `snow` is in no lockfile. Each side runs its own state, so a mismatch
//! shows as a refused message, as it would between two devices. The encodings the spec leaves
//! open (QR layout, payloads, the queued frame, the SAS digits) are fixed in the file's
//! `conventions` and in the spec's §5.

use blake2s_simd::Params;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use p00r_hybrid_kem::mlkem768;
use p00r_hybrid_kem::{ek_valid, mlkem_decaps, mlkem_encaps, x25519_public, CT_LEN, EK_LEN};

const PROLOGUE: &[u8] = b"p00rtal-pair-v2";
const IK: &str = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const KK: &str = "Noise_KKpsk2_25519_ChaChaPoly_BLAKE2s";
const K: &str = "Noise_Kpsk1_25519_ChaChaPoly_BLAKE2s";

// ------------------------------------------------------------------ primitives

fn b2s(parts: &[&[u8]]) -> [u8; 32] {
    let mut st = Params::new().hash_length(32).to_state();
    for p in parts {
        st.update(p);
    }
    st.finalize().as_bytes().try_into().unwrap()
}

/// HMAC-BLAKE2s (RFC 2104, block 64 bytes), as Noise's HMAC-HASH.
fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&b2s(&[key]));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let mut inner = vec![&ipad[..]];
    inner.extend_from_slice(parts);
    let ih = b2s(&inner);
    b2s(&[&opad, &ih])
}

/// Noise's HKDF (§4.3): 2 or 3 outputs.
fn noise_hkdf(ck: &[u8; 32], ikm: &[u8], n: usize) -> Vec<[u8; 32]> {
    let tk = hmac(ck, &[ikm]);
    let o1 = hmac(&tk, &[&[1]]);
    let o2 = hmac(&tk, &[&o1, &[2]]);
    let mut v = vec![o1, o2];
    if n == 3 {
        v.push(hmac(&tk, &[&o2, &[3]]));
    }
    v
}

/// The spec's PSK: RFC 5869 HKDF over HMAC-BLAKE2s, one 32-byte block.
fn pair_psk(salt: &[u8], ss: &[u8; 32], ct: &[u8], hk: &[u8; 32]) -> [u8; 32] {
    let prk = hmac(salt, &[ss, ct, hk]);
    hmac(&prk, &[b"p00rtal-pair-psk-v2", &[1]])
}

fn kem_hash(ek: &[u8]) -> [u8; 32] {
    b2s(&[b"p00rtal-pair-kemhash-v2", ek])
}

fn dh(sk: &[u8; 32], pk: &[u8; 32]) -> [u8; 32] {
    p00r_hybrid_kem::x25519_ss(*sk, *pk).expect("no low-order key in the vectors")
}

fn nonce(n: u64) -> Nonce {
    let mut b = [0u8; 12];
    b[4..].copy_from_slice(&n.to_le_bytes());
    Nonce::try_from(&b[..]).unwrap()
}

fn seal(k: &[u8; 32], n: u64, ad: &[u8], pt: &[u8]) -> Vec<u8> {
    let mut buf = pt.to_vec();
    let tag = ChaCha20Poly1305::new_from_slice(k).unwrap().encrypt_inout_detached(&nonce(n), ad, buf.as_mut_slice().into()).unwrap();
    buf.extend_from_slice(&tag);
    buf
}

fn open(k: &[u8; 32], n: u64, ad: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
    if ct.len() < 16 {
        return None;
    }
    let (body, tag) = ct.split_at(ct.len() - 16);
    let mut buf = body.to_vec();
    let tag = Tag::try_from(tag).ok()?;
    ChaCha20Poly1305::new_from_slice(k).unwrap().decrypt_inout_detached(&nonce(n), ad, buf.as_mut_slice().into(), &tag).ok()?;
    Some(buf)
}

/// A fixed test input: BLAKE2s("p00rtal-pair-v2-vectors" ‖ label), or 64 bytes from two.
fn fixed(label: &str) -> [u8; 32] {
    b2s(&[b"p00rtal-pair-v2-vectors/", label.as_bytes()])
}
fn fixed64(label: &str) -> [u8; 64] {
    let mut o = [0u8; 64];
    o[..32].copy_from_slice(&fixed(&format!("{label}/d")));
    o[32..].copy_from_slice(&fixed(&format!("{label}/z")));
    o
}

// ------------------------------------------------------------------ Noise

#[derive(Clone)]
struct Sym {
    ck: [u8; 32],
    h: [u8; 32],
    k: Option<[u8; 32]>,
    n: u64,
}

impl Sym {
    fn new(name: &str) -> Self {
        let h = if name.len() <= 32 {
            let mut h = [0u8; 32];
            h[..name.len()].copy_from_slice(name.as_bytes());
            h
        } else {
            b2s(&[name.as_bytes()])
        };
        Sym { ck: h, h, k: None, n: 0 }
    }
    fn mix_hash(&mut self, d: &[u8]) {
        self.h = b2s(&[&self.h, d]);
    }
    fn mix_key(&mut self, ikm: &[u8]) {
        let o = noise_hkdf(&self.ck, ikm, 2);
        self.ck = o[0];
        self.k = Some(o[1]);
        self.n = 0;
    }
    fn mix_key_and_hash(&mut self, ikm: &[u8]) {
        let o = noise_hkdf(&self.ck, ikm, 3);
        self.ck = o[0];
        self.mix_hash(&o[1]);
        self.k = Some(o[2]);
        self.n = 0;
    }
    fn enc(&mut self, pt: &[u8]) -> Vec<u8> {
        let ct = match self.k {
            Some(k) => {
                let c = seal(&k, self.n, &self.h, pt);
                self.n += 1;
                c
            }
            None => pt.to_vec(),
        };
        self.mix_hash(&ct);
        ct
    }
    fn dec(&mut self, ct: &[u8]) -> Option<Vec<u8>> {
        let pt = match self.k {
            Some(k) => {
                let p = open(&k, self.n, &self.h, ct)?;
                self.n += 1;
                p
            }
            None => ct.to_vec(),
        };
        self.mix_hash(ct);
        Some(pt)
    }
    fn split(&self) -> ([u8; 32], [u8; 32]) {
        let o = noise_hkdf(&self.ck, &[], 2);
        (o[0], o[1])
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Tok {
    E,
    S,
    EE,
    ES,
    SE,
    SS,
    Psk,
}
use Tok::*;

#[derive(Clone)]
struct Party {
    sym: Sym,
    initiator: bool,
    s: Option<[u8; 32]>,
    e: [u8; 32],
    rs: Option<[u8; 32]>,
    re: Option<[u8; 32]>,
    psk: Option<[u8; 32]>,
    /// Test only: a DH token whose result this side replaces (hybrid-needs-both).
    replace: Option<(Tok, [u8; 32])>,
}

impl Party {
    /// `pre`: the pre-message statics in order (initiator's first).
    fn new(name: &str, initiator: bool, s: Option<[u8; 32]>, e: [u8; 32], rs: Option<[u8; 32]>, pre: &[[u8; 32]]) -> Self {
        let mut sym = Sym::new(name);
        sym.mix_hash(PROLOGUE);
        for p in pre {
            sym.mix_hash(p);
        }
        Party { sym, initiator, s, e, rs, re: None, psk: None, replace: None }
    }
    fn dh_tok(&self, t: Tok) -> [u8; 32] {
        if let Some((rt, v)) = self.replace {
            if rt == t {
                return v;
            }
        }
        let s = || self.s.unwrap();
        let rs = || self.rs.unwrap();
        let re = || self.re.unwrap();
        match (t, self.initiator) {
            (EE, _) => dh(&self.e, &re()),
            (SS, _) => dh(&s(), &rs()),
            (ES, true) => dh(&self.e, &rs()),
            (ES, false) => dh(&s(), &re()),
            (SE, true) => dh(&s(), &re()),
            (SE, false) => dh(&self.e, &rs()),
            _ => unreachable!(),
        }
    }
    fn write(&mut self, toks: &[Tok], payload: &[u8]) -> Vec<u8> {
        let mut out = vec![];
        for &t in toks {
            match t {
                E => {
                    let p = x25519_public(self.e);
                    out.extend_from_slice(&p);
                    self.sym.mix_hash(&p);
                    self.sym.mix_key(&p); // a psk handshake (§9.2)
                }
                S => {
                    let p = x25519_public(self.s.unwrap());
                    out.extend(self.sym.enc(&p));
                }
                Psk => self.sym.mix_key_and_hash(&self.psk.expect("psk set")),
                _ => {
                    let d = self.dh_tok(t);
                    self.sym.mix_key(&d);
                }
            }
        }
        out.extend(self.sym.enc(payload));
        out
    }
    fn read(&mut self, toks: &[Tok], msg: &[u8]) -> Result<Vec<u8>, &'static str> {
        let mut at = 0;
        for &t in toks {
            match t {
                E => {
                    let p: [u8; 32] = msg[at..at + 32].try_into().unwrap();
                    at += 32;
                    self.re = Some(p);
                    self.sym.mix_hash(&p);
                    self.sym.mix_key(&p);
                }
                S => {
                    let n = if self.sym.k.is_some() { 48 } else { 32 };
                    let p = self.sym.dec(&msg[at..at + n]).ok_or("the static key does not decrypt")?;
                    at += n;
                    self.rs = Some(p.try_into().unwrap());
                }
                Psk => self.sym.mix_key_and_hash(&self.psk.expect("psk set")),
                _ => {
                    let d = self.dh_tok(t);
                    self.sym.mix_key(&d);
                }
            }
        }
        self.sym.dec(&msg[at..]).ok_or("the payload does not decrypt")
    }
}

// ------------------------------------------------------------------ JSON (ordered, by hand)

enum V {
    S(String),
    N(u64),
    B(bool),
    O(Vec<(&'static str, V)>),
}
fn h(b: &[u8]) -> V {
    V::S(b.iter().map(|x| format!("{x:02x}")).collect())
}
fn s(x: &str) -> V {
    V::S(x.to_string())
}
fn render(v: &V, ind: usize, out: &mut String) {
    match v {
        V::S(x) => {
            out.push('"');
            for c in x.chars() {
                match c {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    _ => out.push(c),
                }
            }
            out.push('"');
        }
        V::N(n) => out.push_str(&n.to_string()),
        V::B(b) => out.push_str(if *b { "true" } else { "false" }),
        V::O(kv) => {
            out.push_str("{\n");
            for (i, (k, x)) in kv.iter().enumerate() {
                out.push_str(&" ".repeat(ind + 2));
                out.push_str(&format!("\"{k}\": "));
                render(x, ind + 2, out);
                if i + 1 < kv.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&" ".repeat(ind));
            out.push('}');
        }
    }
}

// ------------------------------------------------------------------ the cases

struct Kem {
    seed: [u8; 64],
    ek: [u8; EK_LEN],
    kp: mlkem768::MlKem768KeyPair,
}
fn kem(label: &str) -> Kem {
    let seed = fixed64(label);
    let kp = mlkem768::generate_key_pair(seed);
    Kem { seed, ek: *kp.public_key().as_slice(), kp }
}

fn sas(hh: &[u8; 32]) -> String {
    let d = b2s(&[b"p00rtal-pair-sas-v1", hh]);
    format!("{:06}", u64::from_be_bytes(d[..8].try_into().unwrap()) % 1_000_000)
}

const ONION: &str = "p00rtalpairvectorsxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx.onion";
const EXPIRY: u64 = 1_796_256_000; // a fixed test value (Unix seconds)

fn qr(sw_pub: &[u8; 32], k: &[u8; 16], hk: &[u8; 32], pid: &[u8; 16]) -> Vec<u8> {
    let mut q = vec![2u8];
    q.extend_from_slice(sw_pub);
    q.extend_from_slice(k);
    q.extend_from_slice(hk);
    q.extend_from_slice(&EXPIRY.to_be_bytes());
    q.extend_from_slice(pid);
    q.push(1); // mailbox kind: a v3 onion
    q.push(ONION.len() as u8);
    q.extend_from_slice(ONION.as_bytes());
    q.push(0); // no Nym address
    q
}

/// The pairing's fixed inputs.
struct Pairing {
    s_w: [u8; 32],
    s_p: [u8; 32],
    e_w: [u8; 32],
    e_p: [u8; 32],
    k: [u8; 16],
    pid: [u8; 16],
    kw: Kem,
    m: [u8; 32],
}
fn pairing_inputs() -> Pairing {
    let k: [u8; 16] = fixed("pairing/k")[..16].try_into().unwrap();
    let pid: [u8; 16] = fixed("pairing/id")[..16].try_into().unwrap();
    Pairing { s_w: fixed("S_W"), s_p: fixed("S_P"), e_w: fixed("pairing/e_W"), e_p: fixed("pairing/e_P"), k, pid, kw: kem("K_W"), m: fixed("pairing/m") }
}

struct PairRun {
    ct: [u8; CT_LEN],
    ss: [u8; 32],
    psk_p: [u8; 32],
    psk_w: [u8; 32],
    msg1: Vec<u8>,
    msg1_open: Result<Vec<u8>, &'static str>,
    msg2: Option<Vec<u8>>,
    msg2_open: Option<Result<Vec<u8>, &'static str>>,
    p: Party,
    w: Party,
}

/// One pairing run. `ct_sent` replaces the ciphertext the phone puts in message 1 (refusals);
/// `ss_w` replaces the worker's ML-KEM secret; `rep_*` replace a DH result on one side.
fn run_pairing(i: &Pairing, ct_sent: Option<[u8; CT_LEN]>, ss_w: Option<[u8; 32]>, rep_p: Option<(Tok, [u8; 32])>, rep_w: Option<(Tok, [u8; 32])>, ss_p: Option<[u8; 32]>) -> PairRun {
    let sw_pub = x25519_public(i.s_w);
    let hk = kem_hash(&i.kw.ek);
    let (ct, ss) = mlkem_encaps(&i.kw.ek, i.m);
    let ct_sent = ct_sent.unwrap_or(ct);
    let ss_phone = ss_p.unwrap_or(ss);
    let psk_p = pair_psk(&i.k, &ss_phone, &ct, &hk);
    let mut p = Party::new(IK, true, Some(i.s_p), i.e_p, Some(sw_pub), &[sw_pub]);
    let mut w = Party::new(IK, false, Some(i.s_w), i.e_w, None, &[sw_pub]);
    p.replace = rep_p;
    w.replace = rep_w;
    p.psk = Some(psk_p);
    let mut pl1 = ct_sent.to_vec();
    pl1.extend_from_slice(&i.pid);
    let msg1 = p.write(&[E, ES, S, SS], &pl1);
    let msg1_open = w.read(&[E, ES, S, SS], &msg1);
    let (mut msg2, mut msg2_open, mut psk_w) = (None, None, [0u8; 32]);
    if let Ok(pl) = &msg1_open {
        let ct_got: [u8; CT_LEN] = pl[..CT_LEN].try_into().unwrap();
        let ss_got = ss_w.unwrap_or_else(|| mlkem_decaps(i.kw.kp.private_key(), &ct_got));
        psk_w = pair_psk(&i.k, &ss_got, &ct_got, &hk);
        w.psk = Some(psk_w);
        let m2 = w.write(&[E, EE, SE, Psk], &[]);
        msg2_open = Some(p.read(&[E, EE, SE, Psk], &m2));
        msg2 = Some(m2);
    }
    PairRun { ct, ss, psk_p, psk_w, msg1, msg1_open, msg2, msg2_open, p, w }
}

fn keys(p: &Party) -> V {
    let (a, b) = p.sym.split();
    V::O(vec![("initiatorToResponder", h(&a)), ("responderToInitiator", h(&b))])
}

fn case_pairing() -> (V, [u8; 32], [u8; 32]) {
    let i = pairing_inputs();
    let r = run_pairing(&i, None, None, None, None, None);
    assert!(r.msg1_open.is_ok() && matches!(r.msg2_open, Some(Ok(_))), "the honest pairing completes");
    assert_eq!(r.p.sym.h, r.w.sym.h);
    assert_eq!(r.p.sym.split(), r.w.sym.split());
    assert_eq!(r.psk_p, r.psk_w);
    let sw_pub = x25519_public(i.s_w);
    let hk = kem_hash(&i.kw.ek);
    let q = qr(&sw_pub, &i.k, &hk, &i.pid);
    let (k1, k2) = r.p.sym.split();
    let v = V::O(vec![
        ("pattern", s(IK)),
        ("prologue", h(PROLOGUE)),
        (
            "inputs",
            V::O(vec![
                ("S_W", h(&i.s_w)),
                ("S_P", h(&i.s_p)),
                ("e_W", h(&i.e_w)),
                ("e_P", h(&i.e_p)),
                ("k", h(&i.k)),
                ("pairingId", h(&i.pid)),
                ("expiry", V::N(EXPIRY)),
                ("mailbox", s(ONION)),
                ("K_W_seed", h(&i.kw.seed)),
                ("m", h(&i.m)),
            ]),
        ),
        (
            "outputs",
            V::O(vec![
                ("S_W_pub", h(&sw_pub)),
                ("S_P_pub", h(&x25519_public(i.s_p))),
                ("K_W_ek", h(&i.kw.ek)),
                ("H_K", h(&hk)),
                ("qr", h(&q)),
                ("qrBytes", V::N(q.len() as u64)),
                ("ct_W", h(&r.ct)),
                ("ss_W", h(&r.ss)),
                ("psk", h(&r.psk_p)),
                ("message1", h(&r.msg1)),
                ("message1Bytes", V::N(r.msg1.len() as u64)),
                ("message2", h(r.msg2.as_ref().unwrap())),
                ("message2Bytes", V::N(r.msg2.as_ref().unwrap().len() as u64)),
                ("h", h(&r.p.sym.h)),
                ("sas", s(&sas(&r.p.sym.h))),
                ("transportKeys", keys(&r.p)),
            ]),
        ),
    ]);
    (v, k1, k2)
}

/// A KKpsk2 session, the worker initiating to the phone's ML-KEM key `to` (a prekey, or `K_P`).
fn case_kk(label: &str, to: &Kem, index: u8, prekey: bool) -> V {
    let (s_w, s_p) = (fixed("S_W"), fixed("S_P"));
    let (e_w, e_p) = (fixed(&format!("{label}/e_W")), fixed(&format!("{label}/e_P")));
    let m = fixed(&format!("{label}/m"));
    let (sw, sp) = (x25519_public(s_w), x25519_public(s_p));
    let (ct, ss) = mlkem_encaps(&to.ek, m);
    let hk = kem_hash(&to.ek);
    let psk = pair_psk(&[0u8; 32], &ss, &ct, &hk);
    let mut w = Party::new(KK, true, Some(s_w), e_w, Some(sp), &[sw, sp]);
    let mut p = Party::new(KK, false, Some(s_p), e_p, Some(sw), &[sw, sp]);
    w.psk = Some(psk);
    let mut pl1 = vec![index];
    pl1.extend_from_slice(&ct);
    let m1 = w.write(&[E, ES, SS], &pl1);
    let got = p.read(&[E, ES, SS], &m1).expect("message 1 opens");
    assert_eq!(got[0], index);
    let ss_p = mlkem_decaps(to.kp.private_key(), &got[1..].try_into().unwrap());
    assert_eq!(ss_p, ss);
    p.psk = Some(pair_psk(&[0u8; 32], &ss_p, &got[1..], &hk));
    let m2 = p.write(&[E, EE, SE, Psk], &[]);
    w.read(&[E, EE, SE, Psk], &m2).expect("message 2 opens");
    assert_eq!(w.sym.split(), p.sym.split());
    V::O(vec![
        ("pattern", s(KK)),
        ("prologue", h(PROLOGUE)),
        (
            "inputs",
            V::O(vec![
                ("S_W", h(&s_w)),
                ("S_P", h(&s_p)),
                ("e_W", h(&e_w)),
                ("e_P", h(&e_p)),
                (if prekey { "F_P_seed" } else { "K_P_seed" }, h(&to.seed)),
                ("index", V::N(index as u64)),
                ("m", h(&m)),
            ]),
        ),
        (
            "outputs",
            V::O(vec![
                ("recipient", s(if prekey { "the phone's ML-KEM prekey F_P[index]" } else { "no prekey left: the phone's static K_P (index 0xff)" })),
                ("recipient_ek", h(&to.ek)),
                ("ct", h(&ct)),
                ("ss", h(&ss)),
                ("psk", h(&psk)),
                ("message1", h(&m1)),
                ("message2", h(&m2)),
                ("h", h(&w.sym.h)),
                ("transportKeys", keys(&w)),
            ]),
        ),
    ])
}

fn case_queued() -> V {
    let s_w = fixed("S_W");
    let e_p_i = fixed("queued/E_P[3]");
    let f = kem("queued/F_P[3]");
    let e = fixed("queued/e_W");
    let m = fixed("queued/m");
    let idx = 3u8;
    let (sw, epi) = (x25519_public(s_w), x25519_public(e_p_i));
    let body = br#"{"type":"Alert","event":"ClaimChallenged","chain":84532,"fill":7,"deadline":1796256960,"kit":"held"}"#;
    let counter = 41u64;
    let mut pt = counter.to_be_bytes().to_vec();
    pt.extend_from_slice(&(body.len() as u16).to_be_bytes());
    pt.extend_from_slice(body);
    pt.resize(1024, 0);
    let (ct, ss) = mlkem_encaps(&f.ek, m);
    let hk = kem_hash(&f.ek);
    let psk = pair_psk(&[0u8; 32], &ss, &ct, &hk);
    let mut w = Party::new(K, true, Some(s_w), e, Some(epi), &[sw, epi]);
    w.psk = Some(psk);
    let noise = w.write(&[E, ES, SS, Psk], &pt);
    let mut frame = vec![2u8, idx];
    frame.extend_from_slice(&ct);
    frame.extend_from_slice(&noise);
    // The phone: the prekey index, decapsulate, then the Noise message.
    let ct_r: [u8; CT_LEN] = frame[2..2 + CT_LEN].try_into().unwrap();
    let ss_r = mlkem_decaps(f.kp.private_key(), &ct_r);
    let mut p = Party::new(K, false, Some(e_p_i), [0u8; 32], Some(sw), &[sw, epi]);
    p.psk = Some(pair_psk(&[0u8; 32], &ss_r, &ct_r, &hk));
    let opened = p.read(&[E, ES, SS, Psk], &frame[2 + CT_LEN..]).expect("the phone opens the frame");
    assert_eq!(opened, pt);
    // Without the ML-KEM secret (the X25519 prekey alone) the frame stays closed.
    let mut q = Party::new(K, false, Some(e_p_i), [0u8; 32], Some(sw), &[sw, epi]);
    q.psk = Some(pair_psk(&[0u8; 32], &[0u8; 32], &ct_r, &hk));
    assert!(q.read(&[E, ES, SS, Psk], &frame[2 + CT_LEN..]).is_err());
    V::O(vec![
        ("pattern", s(K)),
        ("prologue", h(PROLOGUE)),
        (
            "inputs",
            V::O(vec![
                ("S_W", h(&s_w)),
                ("E_P_i", h(&e_p_i)),
                ("F_P_i_seed", h(&f.seed)),
                ("index", V::N(idx as u64)),
                ("e_W", h(&e)),
                ("m", h(&m)),
                ("counter", V::N(counter)),
                ("body", s(std::str::from_utf8(body).unwrap())),
            ]),
        ),
        (
            "outputs",
            V::O(vec![
                ("plaintext", h(&pt)),
                ("ct", h(&ct)),
                ("psk", h(&psk)),
                ("frame", h(&frame)),
                ("frameBytes", V::N(frame.len() as u64)),
                ("opened", h(&opened)),
                ("withoutTheMlKemSecret", s("refused: the payload does not decrypt")),
            ]),
        ),
    ])
}

fn verdict(r: &Result<Vec<u8>, &'static str>) -> V {
    match r {
        Ok(_) => s("opens"),
        Err(e) => s(&format!("refused: {e}")),
    }
}

fn case_hybrid(k1: [u8; 32], k2: [u8; 32]) -> V {
    let i = pairing_inputs();
    let other = fixed("hybrid/other");
    // (a) the ML-KEM secret replaced: on the worker only (a live mismatch), then on both sides.
    let a1 = run_pairing(&i, None, Some(other), None, None, None);
    assert!(a1.msg1_open.is_ok() && matches!(a1.msg2_open, Some(Err(_))));
    let a2 = run_pairing(&i, None, Some(other), None, None, Some(other));
    assert!(matches!(a2.msg2_open, Some(Ok(_))));
    let ka = a2.p.sym.split();
    assert!(ka.0 != k1 && ka.1 != k2);
    // (b) the X25519 `es` result replaced: on the worker only, then on both sides.
    let b1 = run_pairing(&i, None, None, None, Some((ES, other)), None);
    assert!(b1.msg1_open.is_err());
    let b2 = run_pairing(&i, None, None, Some((ES, other)), Some((ES, other)), None);
    assert!(matches!(b2.msg2_open, Some(Ok(_))));
    let kb = b2.p.sym.split();
    assert!(kb.0 != k1 && kb.1 != k2);
    V::O(vec![
        ("base", s("the pairing case")),
        ("replacement", h(&other)),
        (
            "a_ss_W_replaced",
            V::O(vec![
                ("workerOnly_psk", h(&a1.psk_w)),
                ("workerOnly_message2", h(a1.msg2.as_ref().unwrap())),
                ("workerOnly_phoneReadsMessage2", verdict(a1.msg2_open.as_ref().unwrap())),
                ("bothSides_transportKeys", keys(&a2.p)),
                ("bothSides_keysDifferFromPairing", V::B(true)),
            ]),
        ),
        (
            "b_es_replaced",
            V::O(vec![
                ("workerOnly_workerReadsMessage1", verdict(&b1.msg1_open)),
                ("bothSides_message1", h(&b2.msg1)),
                ("bothSides_message2", h(b2.msg2.as_ref().unwrap())),
                ("bothSides_transportKeys", keys(&b2.p)),
                ("bothSides_keysDifferFromPairing", V::B(true)),
            ]),
        ),
        ("result", s("the session keys depend on both the ML-KEM secret and the X25519 results")),
    ])
}

fn case_refusals() -> V {
    let i = pairing_inputs();
    let sw_pub = x25519_public(i.s_w);
    // 1. a K_W.ek whose hash is not the QR's: another key.
    let other = kem("refusals/other K_W");
    let q = qr(&sw_pub, &i.k, &kem_hash(&i.kw.ek), &i.pid);
    let hk_got = kem_hash(&other.ek);
    assert!(hk_got[..] != q[49..81]);
    // 2. an ek with a coefficient >= q: the first 12-bit coefficient set to 4095.
    let mut bad = i.kw.ek;
    bad[0] = 0xff;
    bad[1] |= 0x0f;
    assert!(!ek_valid(&bad));
    assert!(ek_valid(&i.kw.ek));
    // 3. the ciphertext altered at bytes 0, 500 and 1,087 (bit 0 flipped).
    let mut rows = vec![];
    for at in [0usize, 500, 1087] {
        let (ct, _) = mlkem_encaps(&i.kw.ek, i.m);
        let mut alt = ct;
        alt[at] ^= 1;
        let r = run_pairing(&i, Some(alt), None, None, None, None);
        assert!(r.msg1_open.is_ok() && matches!(r.msg2_open, Some(Err(_))));
        assert_ne!(r.psk_w, r.psk_p);
        let name: &'static str = match at {
            0 => "ct_byte_0",
            500 => "ct_byte_500",
            _ => "ct_byte_1087",
        };
        rows.push((
            name,
            V::O(vec![
                ("ct_sent", h(&alt)),
                ("worker_ss", h(&mlkem_decaps(i.kw.kp.private_key(), &alt))),
                ("worker_psk", h(&r.psk_w)),
                ("message2", h(r.msg2.as_ref().unwrap())),
                ("phoneReadsMessage2", verdict(r.msg2_open.as_ref().unwrap())),
            ]),
        ));
    }
    let mut v = vec![
        (
            "wrong_ek_hash",
            V::O(vec![
                ("other_K_W_seed", h(&other.seed)),
                ("H_K_in_qr", h(&q[49..81])),
                ("H_K_of_sent_ek", h(&hk_got)),
                ("phone", s("aborts before message 1: the hash is not the QR's")),
            ]),
        ),
        (
            "ek_coefficient_ge_q",
            V::O(vec![
                ("ek_first_bytes", h(&bad[..4])),
                ("ek", h(&bad)),
                ("fips203EncapsKeyCheck", V::B(false)),
                ("phone", s("aborts before message 1: FIPS 203's encapsulation-key check fails")),
            ]),
        ),
    ];
    v.extend(rows);
    V::O(v)
}

fn generate() -> String {
    let (pairing, k1, k2) = case_pairing();
    let fp = kem("session/F_P[7]");
    let kp = kem("K_P");
    let doc = V::O(vec![
        ("format", s("p00rtal-pair-v2-vectors/1")),
        ("spec", s("an internal record §5 (gate PQ-G10); local testing, unaudited")),
        ("generator", s("tools/pairvec (cargo run --locked --release)")),
        (
            "conventions",
            V::O(vec![
                ("hex", s("every byte string is lower-case hex")),
                ("fixedInputs", s("each secret is BLAKE2s-256(\"p00rtal-pair-v2-vectors/\" || label); a 64-byte ML-KEM seed (d || z) is two of them, labels <name>/d and <name>/z")),
                ("noise", s("Noise rev 34; prologue \"p00rtal-pair-v2\"; psk handshakes mix e into the key (§9.2); nonce = 4 zero bytes || 64-bit little-endian counter")),
                ("mlkem", s("FIPS 203 ML-KEM-768 (libcrux-ml-kem 0.0.10): KeyGen_internal(d, z) from the 64-byte seed; Encaps_internal(ek, m) with the listed m (tests only; the module uses fresh randomness)")),
                ("psk", s("HKDF-BLAKE2s (RFC 5869 over HMAC-BLAKE2s): PRK = HMAC(salt, ss || ct || H_K(ek)); psk = HMAC(PRK, \"p00rtal-pair-psk-v2\" || 0x01); salt = the QR's 16-byte k at pairing, 32 zero bytes in later sessions")),
                ("qr", s("0x02 || S_W.pub (32) || k (16) || H_K (32) || expiry (u64 BE) || pairing id (16) || 0x01 (a v3 onion) || len (1) || the onion's name || 0x00 (no Nym address)")),
                ("pairingMessage1Payload", s("ct_W (1,088) || pairing id (16); the alias moves to the first transport message")),
                ("sessionMessage1Payload", s("the recipient's prekey index (1 byte, 0xff = its static K_P) || ct (1,088)")),
                ("queuedFrame", s("0x02 || prekey index (1) || ct (1,088, in clear) || the Noise_Kpsk1 message (e 32 || the padded plaintext's AEAD); plaintext = counter (u64 BE) || body length (u16 BE) || body || zeros to 1,024")),
                ("sas", s("BLAKE2s-256(\"p00rtal-pair-sas-v1\" || h): the first 8 bytes as a big-endian u64, mod 1,000,000, six digits")),
                ("payload2", s("message 2 carries an empty payload in every case")),
            ]),
        ),
        ("pairing", pairing),
        ("session-kk", case_kk("session-kk", &fp, 7, true)),
        ("session-kk-static", case_kk("session-kk-static", &kp, 0xff, false)),
        ("queued-k", case_queued()),
        ("hybrid-needs-both", case_hybrid(k1, k2)),
        ("refusals", case_refusals()),
    ]);
    let mut out = String::new();
    render(&doc, 0, &mut out);
    out.push('\n');
    out
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let text = generate();
    if a.get(1).map(String::as_str) == Some("--check") {
        let path = a.get(2).expect("--check FILE");
        let have = std::fs::read_to_string(path).expect("read the committed vectors");
        if have != text {
            eprintln!("pair-v2 vectors: {path} differs from the generator's output");
            std::process::exit(1);
        }
        eprintln!("pair-v2 vectors: 6 cases, {path} matches byte for byte; every assertion held");
        return;
    }
    print!("{text}");
}
