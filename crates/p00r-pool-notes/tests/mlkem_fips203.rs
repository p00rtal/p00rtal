// SPDX-License-Identifier: MIT OR Apache-2.0
//! ML-KEM-768 as note encryption v2 uses it, checked against FIPS 203's own formulas with SHA3 and
//! SHAKE from another implementation (RustCrypto `sha3`), not against libcrux itself.
//!
//! libcrux-ml-kem 0.0.10 ships no known-answer files in its crate package, and this host has no
//! Tor client to fetch NIST's ACVP vectors (the network rule: reads only through Tor), so these are
//! **not** NIST's KATs. (Since 2026-12-08 the same libcrux calls also run every vector of
//! Wycheproof's three ML-KEM-768 files, copied offline: `crates/p00r-hybrid-kem/tests/wycheproof.rs`,
//! `an internal record`; NIST's ACVP files are still not run.)
//! They check what a wrong build or a swapped library would break:
//! - the decapsulation key's layout, `dk = dk_pke ‖ ek ‖ H(ek) ‖ z` (Algorithm 16, line 3), with
//!   `z` the second half of our seed and `H = SHA3-256`;
//! - `ek`'s last 32 bytes are `rho = G(d ‖ k)[..32]`, `G = SHA3-512`, `k = 3` (Algorithm 13, line 1);
//! - the shared secret of an honest encapsulation is `K = G(m ‖ H(ek))[..32]` (Algorithm 17,
//!   line 2), and decapsulation returns it;
//! - a ciphertext that does not re-encrypt gives the implicit-rejection key
//!   `J(z ‖ c) = SHAKE256(z ‖ c, 32)` (Algorithm 18, lines 7–11);
//! - sizes: ek 1,184, dk 2,400, ciphertext 1,088, shared secret 32 (§8, Table 3).

use libcrux_ml_kem::mlkem768::{self, MlKem768Ciphertext, MlKem768PublicKey};
use p00r_pool_notes::enc::{derive_kem_m, encapsulate, MLKEM_CT_LEN};
use p00r_pool_notes::keys::{SpendingKey, MLKEM_EK_LEN};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Digest, Sha3_256, Sha3_512, Shake256};

fn h(b: &[u8]) -> [u8; 32] {
    Sha3_256::digest(b).into()
}

fn g(parts: &[&[u8]]) -> [u8; 64] {
    let mut s = Sha3_512::new();
    for p in parts {
        Digest::update(&mut s, p);
    }
    s.finalize().into()
}

fn j(z: &[u8], c: &[u8]) -> [u8; 32] {
    let mut s = Shake256::default();
    s.update(z);
    s.update(c);
    let mut out = [0u8; 32];
    s.finalize_xof().read(&mut out);
    out
}

#[test]
fn keys_ciphertexts_and_secrets_follow_fips_203() {
    for (i, account) in [0u32, 1, 7].iter().enumerate() {
        let sk = SpendingKey::from_seed(&[0x11 * (i as u8 + 1); 64], *account).unwrap();
        let ivk = sk.ivk();
        let seed = ivk.mlkem_seed();
        let (d, z) = (&seed[..32], &seed[32..]);
        let scan = ivk.scan_key();
        let ek = scan.mlkem_ek();
        let dk = scan.mlkem_dk().as_slice();
        assert_eq!((ek.len(), dk.len()), (MLKEM_EK_LEN, 2400));
        assert_eq!(&dk[1152..2336], &ek[..], "dk holds ek");
        assert_eq!(&dk[2336..2368], &h(ek), "dk holds H(ek)");
        assert_eq!(&dk[2368..], z, "dk ends with z");
        assert_eq!(&ek[1152..], &g(&[d, &[3]])[..32], "rho = G(d || k)");

        let rseed = [0x40 + i as u8; 32];
        let (ct, ss) = encapsulate(ek, &rseed);
        assert_eq!(ct.len(), MLKEM_CT_LEN);
        let k = g(&[&derive_kem_m(&rseed), &h(ek)]);
        assert_eq!(ss, k[..32], "K = G(m || H(ek))");
        let got = mlkem768::decapsulate(scan.mlkem_dk(), &MlKem768Ciphertext::from(ct));
        assert_eq!(got, ss, "decaps(encaps) agrees");

        // Implicit rejection: a flipped bit anywhere gives J(z || c'), never an error.
        for at in [0usize, 500, MLKEM_CT_LEN - 1] {
            let mut bad = ct;
            bad[at] ^= 1;
            let got = mlkem768::decapsulate(scan.mlkem_dk(), &MlKem768Ciphertext::from(bad));
            assert_eq!(got, j(z, &bad), "implicit rejection at byte {at}");
            assert_ne!(got, ss);
        }
        assert!(mlkem768::validate_public_key(&MlKem768PublicKey::from(*ek)));
    }
}
