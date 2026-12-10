// SPDX-License-Identifier: MIT OR Apache-2.0
//! Scan-cost bench (local testing): what one pool output costs a wallet to trial-decrypt.
//!
//!     scanbench [--profile NAME] [--n N] [--rounds R]       # one JSON line per measurement
//!     cargo run --locked --release --features compare-curves --bin scanbench   # + other curves
//!
//! Measurements (single thread): the scan key (ML-KEM key generation, once a scan), an output for
//! another key (the common case), its parts (X25519, ML-KEM-768 decapsulation,
//! KDF, AEAD tag check, a 1-byte view tag's hash), an output for our key (epk, ML-KEM ciphertext and commitment
//! checks included), a 1,697-byte memo output, and the whole scan path (log decoding, trial
//! decryption, nullifier set) over a synthetic chain. With `compare-curves`: one ECDH on
//! secp256k1 (k256), BN254 G1 and Baby Jubjub (arkworks). Format `p00rtal-pool-scanbench/1`;
//! nothing identifying is written (no host name, paths or ids).

use ark_bn254::Fr;
use ark_std::rand::{rngs::StdRng, RngCore, SeedableRng};
use p00r_pool_notes::abi;
use p00r_pool_notes::enc::{self, encrypt, OutputRef, MEMO_LEN};
use p00r_pool_notes::keys::{blake2b, SpendingKey};
use p00r_pool_notes::scan::{PoolEvent, PoolWallet};
use std::hint::black_box;
use std::time::Instant;

const FORMAT: &str = "p00rtal-pool-scanbench/1";

fn arg(name: &str) -> Option<String> {
    let a: Vec<String> = std::env::args().collect();
    a.iter()
        .position(|x| x == name)
        .and_then(|i| a.get(i + 1).cloned())
}

fn maxrss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .and_then(|l| l.split_whitespace().nth(1)?.parse().ok())
        })
        .unwrap_or(0)
}

fn load1() -> f64 {
    std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse().ok())
        .unwrap_or(-1.0)
}

/// This thread's time on a CPU, in ns (/proc/thread-self/schedstat, field 1). Wall time on a
/// loaded host includes run-queue waits and cgroup throttling; on-CPU time does not.
fn cpu_ns() -> u64 {
    std::fs::read_to_string("/proc/thread-self/schedstat")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse().ok())
        .unwrap_or(0)
}

struct Stats {
    median: f64,
    p95: f64,
    min: f64,
    cpu_median: f64,
    cpu_min: f64,
}

fn stats(mut v: Vec<f64>, mut c: Vec<f64>) -> Stats {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    c.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let q = |v: &[f64], p: f64| v[((v.len() - 1) as f64 * p).round() as usize];
    Stats {
        median: q(&v, 0.5),
        p95: q(&v, 0.95),
        min: v[0],
        cpu_median: q(&c, 0.5),
        cpu_min: c[0],
    }
}

/// Runs `f` over `n` items `rounds` times; returns ns per item per round.
fn time<F: FnMut(usize)>(n: usize, rounds: usize, mut f: F) -> Stats {
    for i in 0..n.min(64) {
        f(i); // warm-up
    }
    let (mut per, mut cpu) = (vec![], vec![]);
    for _ in 0..rounds {
        let (t, c) = (Instant::now(), cpu_ns());
        for i in 0..n {
            f(i);
        }
        per.push(t.elapsed().as_nanos() as f64 / n as f64);
        cpu.push((cpu_ns() - c) as f64 / n as f64);
    }
    stats(per, cpu)
}

fn emit(profile: &str, kind: &str, n: usize, rounds: usize, s: &Stats, extra: &str) {
    println!(
        "{{\"format\":\"{FORMAT}\",\"profile\":\"{profile}\",\"kind\":\"{kind}\",\"n\":{n},\"rounds\":{rounds},\"ns_median\":{:.1},\"ns_p95\":{:.1},\"ns_min\":{:.1},\"cpu_ns_median\":{:.1},\"cpu_ns_min\":{:.1},\"maxrss_kib\":{},\"load1\":{:.2}{extra}}}",
        s.median,
        s.p95,
        s.min,
        s.cpu_median,
        s.cpu_min,
        maxrss_kib(),
        load1()
    );
}

fn main() {
    let profile = arg("--profile").unwrap_or_else(|| "pc-1t".into());
    let n: usize = arg("--n").map(|v| v.parse().unwrap()).unwrap_or(4_000);
    let rounds: usize = arg("--rounds").map(|v| v.parse().unwrap()).unwrap_or(7);
    let mut rng = StdRng::seed_from_u64(0x5ca7_0001);
    let mut seed = [0u8; 64];
    rng.fill_bytes(&mut seed);
    let me = SpendingKey::from_seed(&seed, 0).unwrap();
    let ivk = me.ivk().scan_key();
    let s = time(256, rounds, |_| {
        black_box(me.ivk().scan_key());
    });
    emit(&profile, "scan_key_mlkem_keygen", 256, rounds, &s, "");
    let others: Vec<SpendingKey> = (0..16)
        .map(|_| {
            rng.fill_bytes(&mut seed);
            SpendingKey::from_seed(&seed, 0).unwrap()
        })
        .collect();

    // Outputs for other keys (rho = index; the commitment is irrelevant: the tag fails first).
    let mut cts = Vec::with_capacity(n);
    let mut memo_cts = Vec::with_capacity(n);
    let memo = [7u8; MEMO_LEN];
    for i in 0..n {
        let mut r = [0u8; 32];
        rng.fill_bytes(&mut r);
        let to = others[i % others.len()].address();
        cts.push(
            encrypt(&to, 1, 1_000 + i as u128, &r, None)
                .unwrap()
                .ciphertext,
        );
        memo_cts.push(encrypt(&to, 1, 1, &r, Some(&memo)).unwrap().ciphertext);
    }
    // Outputs for our key, with their commitments.
    let own: Vec<(Fr, Fr, Vec<u8>)> = (0..n.min(2_000))
        .map(|i| {
            let mut r = [0u8; 32];
            rng.fill_bytes(&mut r);
            let e = encrypt(&me.address(), 1, 5 + i as u128, &r, None).unwrap();
            let rho = Fr::from(i as u64);
            let note = p00r_pool_circuit::note::Note {
                asset: 1,
                value: e.new_note.value,
                pk: e.new_note.pk,
                blinding: e.new_note.blinding,
                rho,
            };
            (note.cm(), rho, e.ciphertext)
        })
        .collect();

    let dummy_cm = Fr::from(1u64);
    let s = time(n, rounds, |i| {
        let o = OutputRef {
            cm: dummy_cm,
            rho: Fr::from(i as u64),
            ciphertext: &cts[i],
        };
        black_box(enc::try_decrypt(&ivk, black_box(&o)));
    });
    let ct_bytes = format!(",\"ct_bytes\":{}", enc::CT_LEN);
    emit(&profile, "trial_decrypt_other", n, rounds, &s, &ct_bytes);
    let s = time(n, rounds, |i| {
        black_box(enc::output_key(&ivk, black_box(&cts[i])));
    });
    emit(&profile, "output_key_x25519_mlkem_kdf", n, rounds, &s, "");
    let s = time(n, rounds, |i| {
        let epk: [u8; 32] = cts[i][..32].try_into().unwrap();
        black_box(x25519_dalek::x25519(ivk.x_sk(), black_box(epk)));
    });
    emit(&profile, "x25519_shared", n, rounds, &s, "");
    let s = time(n, rounds, |i| {
        let ct: [u8; enc::MLKEM_CT_LEN] = cts[i][32..enc::AEAD_AT].try_into().unwrap();
        let ct = libcrux_ml_kem::mlkem768::MlKem768Ciphertext::from(ct);
        black_box(libcrux_ml_kem::mlkem768::decapsulate(ivk.mlkem_dk(), black_box(&ct)));
    });
    emit(&profile, "mlkem768_decaps", n, rounds, &s, "");
    let keys: Vec<[u8; 32]> = cts
        .iter()
        .map(|c| enc::output_key(&ivk, c).unwrap())
        .collect();
    let s = time(n, rounds, |i| {
        let ct_m = &cts[i][32..enc::AEAD_AT];
        let epk: [u8; 32] = cts[i][..32].try_into().unwrap();
        black_box(enc::kdf(black_box(&keys[i]), &keys[i], &epk, ivk.kpk(), ct_m, ivk.mlkem_ek()));
    });
    emit(&profile, "kdf_blake2b", n, rounds, &s, "");
    let s = time(n, rounds, |i| {
        black_box(enc::open(black_box(&keys[i]), &cts[i]));
    });
    emit(&profile, "aead_fail", n, rounds, &s, &ct_bytes);
    let shared = &keys;
    let s = time(n, rounds, |i| {
        black_box(blake2b(b"p00rPool_ViewTag", 32, &[&shared[i]]).as_bytes()[0]);
    });
    emit(&profile, "view_tag_hash", n, rounds, &s, "");
    let s = time(n, rounds, |i| {
        let o = OutputRef {
            cm: dummy_cm,
            rho: Fr::from(i as u64),
            ciphertext: &memo_cts[i],
        };
        black_box(enc::try_decrypt(&ivk, black_box(&o)));
    });
    let memo_bytes = format!(",\"ct_bytes\":{}", enc::CT_LEN_MEMO);
    emit(&profile, "trial_decrypt_other_memo", n, rounds, &s, &memo_bytes);
    let s = time(own.len(), rounds, |i| {
        let (cm, rho, ct) = &own[i];
        let o = OutputRef {
            cm: *cm,
            rho: *rho,
            ciphertext: ct,
        };
        assert!(black_box(enc::try_decrypt(&ivk, &o)).is_some());
    });
    emit(
        &profile,
        "trial_decrypt_own",
        own.len(),
        rounds,
        &s,
        ",\"checks\":\"aead+cm+epk+ct_m\"",
    );
    let to = others[0].address();
    let s = time(n, rounds, |i| {
        let mut r = [0u8; 32];
        r[..8].copy_from_slice(&(i as u64).to_le_bytes());
        black_box(encrypt(&to, 1, 1, &r, None).unwrap());
    });
    emit(&profile, "encrypt_one_output", n, rounds, &s, "");

    // The whole path over a synthetic chain: raw logs -> decode -> trial decryption -> nullifiers.
    // One transact (2 outputs) a log; 1 in 100 outputs is ours.
    let txs = n / 2;
    let mut logs = Vec::with_capacity(txs);
    for t in 0..txs {
        let mut nf = [
            Fr::from(1_000_000 + 2 * t as u64),
            Fr::from(1_000_001 + 2 * t as u64),
        ];
        let mut cm = [Fr::from(3u64), Fr::from(4u64)];
        let c0 = if t % 50 == 0 {
            // Ours: output 0's rho is nf[0], so the note is found (all checks run).
            let (c, rho, ct) = &own[t / 50 % own.len()];
            nf[0] = *rho;
            cm[0] = *c;
            ct.clone()
        } else {
            cts[2 * t].clone()
        };
        let ev = PoolEvent::Transacted {
            block: t as u64,
            nf,
            cm,
            first_leaf: 2 * t as u64,
            ciphertext: [c0, cts[2 * t + 1].clone()],
        };
        logs.push(abi::encode(&ev));
    }
    let (mut per, mut cpu) = (vec![], vec![]);
    for _ in 0..rounds {
        let (t, c) = (Instant::now(), cpu_ns());
        let mut w = PoolWallet::new(me.fvk(), 0);
        let evs: Vec<PoolEvent> = logs.iter().filter_map(abi::decode).collect();
        w.scan(&evs);
        assert_eq!(w.notes.len(), txs.div_ceil(50));
        black_box(w.outputs_scanned);
        per.push(t.elapsed().as_nanos() as f64 / (2 * txs) as f64);
        cpu.push((cpu_ns() - c) as f64 / (2 * txs) as f64);
    }
    emit(
        &profile,
        "scan_logs_per_output",
        2 * txs,
        rounds,
        &stats(per, cpu),
        ",\"own_share\":0.01",
    );

    #[cfg(feature = "compare-curves")]
    curves::run(&profile, n.min(2_000), rounds);
}

#[cfg(feature = "compare-curves")]
mod curves {
    use super::*;
    use ark_ec::{AffineRepr, CurveGroup};
    use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
    use ark_std::UniformRand;

    pub fn run(profile: &str, n: usize, rounds: usize) {
        let mut rng = StdRng::seed_from_u64(0xc0ff_ee01);
        // secp256k1 (k256): decode a 33-byte compressed point, multiply by the scalar.
        {
            use k256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
            use k256::{AffinePoint, EncodedPoint, ProjectivePoint, Scalar};
            let sk = Scalar::generate_vartime(&mut rng_k(&mut rng));
            let pts: Vec<Vec<u8>> = (0..n)
                .map(|_| {
                    let e = Scalar::generate_vartime(&mut rng_k(&mut rng));
                    (ProjectivePoint::GENERATOR * e)
                        .to_affine()
                        .to_encoded_point(true)
                        .as_bytes()
                        .to_vec()
                })
                .collect();
            let s = time(n, rounds, |i| {
                let ep = EncodedPoint::from_bytes(&pts[i]).unwrap();
                let p = AffinePoint::from_encoded_point(&ep).unwrap();
                black_box((ProjectivePoint::from(p) * sk).to_affine());
            });
            emit(
                profile,
                "ecdh_secp256k1_k256",
                n,
                rounds,
                &s,
                ",\"epk_bytes\":33",
            );
        }
        // BN254 G1 (arkworks): decode a 32-byte compressed point, multiply.
        {
            use ark_bn254::{Fr as S, G1Affine, G1Projective};
            let sk = S::rand(&mut rng);
            let pts: Vec<Vec<u8>> = (0..n)
                .map(|_| {
                    let p = (G1Projective::rand(&mut rng)).into_affine();
                    let mut b = vec![];
                    p.serialize_compressed(&mut b).unwrap();
                    b
                })
                .collect();
            let s = time(n, rounds, |i| {
                let p = G1Affine::deserialize_compressed(&pts[i][..]).unwrap();
                let _ = black_box((p.into_group() * sk).into_affine());
            });
            emit(
                profile,
                "ecdh_bn254_g1_arkworks",
                n,
                rounds,
                &s,
                ",\"epk_bytes\":32",
            );
        }
        // Baby Jubjub over BN254's scalar field (arkworks ed_on_bn254): decode (with the subgroup
        // check), multiply.
        {
            use ark_ed_on_bn254::{EdwardsAffine, EdwardsProjective, Fr as S};
            let sk = S::rand(&mut rng);
            let pts: Vec<Vec<u8>> = (0..n)
                .map(|_| {
                    let p = EdwardsProjective::rand(&mut rng).into_affine();
                    let mut b = vec![];
                    p.serialize_compressed(&mut b).unwrap();
                    b
                })
                .collect();
            let s = time(n, rounds, |i| {
                let p = EdwardsAffine::deserialize_compressed(&pts[i][..]).unwrap();
                let _ = black_box((p.into_group() * sk).into_affine());
            });
            emit(
                profile,
                "ecdh_babyjubjub_arkworks",
                n,
                rounds,
                &s,
                ",\"epk_bytes\":32",
            );
        }
    }

    /// k256 takes rand_core 0.6's CryptoRngCore; ark-std's StdRng is rand 0.8 (rand_core 0.6).
    fn rng_k(r: &mut StdRng) -> StdRng {
        StdRng::seed_from_u64(r.next_u64())
    }
}
