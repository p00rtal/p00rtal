//! Host reference numbers for the dev-board study (an internal record): one Lane P
//! verification on one core, its peak heap, the size of the verifier's key material, and the time of
//! the field and curve operations the verifier is made of. The exact operation counts come from
//! tools/bench/devboards/opcount.sh; this bin times the uninstrumented code.
//!
//! One core (as on a microcontroller or one Pi core), with a counting allocator:
//!   cargo run --release --locked --no-default-features --bin boardcount -- [verify-iterations]
//! The same command on a Raspberry Pi or another aarch64 board gives that board's numbers.
//! Deterministic witness (seeded RNG); timings vary with machine load, so the 1-minute load average is
//! printed with them. Stage: local testing.

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Instant;

use group::{Curve, Group};
use halo2_proofs::dev::CircuitCost;
use p00r_payment_circuit::{example_witness, prove, verify, Keys, PaymentCircuit, Verifier, K};
use pasta_curves::{pallas, vesta};
use rand::{rngs::StdRng, SeedableRng};

struct Counting;
static CUR: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(l) };
        if !p.is_null() {
            let c = CUR.fetch_add(l.size(), Relaxed) + l.size();
            PEAK.fetch_max(c, Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) };
        CUR.fetch_sub(l.size(), Relaxed);
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        let q = unsafe { System.realloc(p, l, n) };
        if !q.is_null() {
            if n >= l.size() {
                let c = CUR.fetch_add(n - l.size(), Relaxed) + (n - l.size());
                PEAK.fetch_max(c, Relaxed);
            } else {
                CUR.fetch_sub(l.size() - n, Relaxed);
            }
        }
        q
    }
}

#[global_allocator]
static A: Counting = Counting;

fn mark() -> usize {
    let b = CUR.load(Relaxed);
    PEAK.store(b, Relaxed);
    b
}

fn load1() -> String {
    std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next().map(str::to_owned))
        .unwrap_or_else(|| "?".into())
}

/// Best of `reps` runs of `f` over `n` dependent iterations, in ns per iteration.
fn ns_per_op(n: u32, reps: u32, mut f: impl FnMut(u32)) -> f64 {
    (0..reps)
        .map(|_| {
            let t = Instant::now();
            f(n);
            t.elapsed().as_secs_f64() * 1e9 / n as f64
        })
        .fold(f64::INFINITY, f64::min)
}

fn main() {
    let iters: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(20);
    println!(
        "boardcount: K={K}, multicore={}, arch={}, verify iterations={iters}, load1 at start={}",
        cfg!(feature = "multicore"),
        std::env::consts::ARCH,
        load1()
    );
    let cost = CircuitCost::<vesta::Point, PaymentCircuit>::measure(K, &PaymentCircuit::default());
    println!("circuit cost: {cost:?}");

    let base = mark();
    let t = Instant::now();
    let ver = Verifier::build();
    let build_s = t.elapsed().as_secs_f64();
    let build_peak = PEAK.load(Relaxed) - base;
    let mut pbuf = Vec::new();
    ver.params.write(&mut pbuf).expect("params");
    println!(
        "verifier keys (params + vk, built once; a board would store them): {build_s:.2} s, heap peak {} KiB, \
         params serialized {} KiB (2^{K} generators for the MSM plus 2^{K} Lagrange-basis points), \
         live after build {} KiB",
        build_peak / 1024,
        pbuf.len() / 1024,
        (CUR.load(Relaxed) - base) / 1024
    );

    let mut rng = StdRng::seed_from_u64(20261125);
    let keys = Keys::build();
    let w = example_witness(&mut rng, 1_000_000, 7, [0x5a; 32]);
    let proof = prove(&keys, w.circuit, &w.instance, &mut rng).expect("prove");
    drop(keys);
    println!("proof: {} bytes", proof.len());

    let mut ms = Vec::with_capacity(iters);
    let mut peak = 0;
    for i in 0..iters {
        let b = mark();
        let t = Instant::now();
        verify(&ver.params, &ver.vk, &proof, &w.instance).expect("honest proof must verify");
        ms.push(t.elapsed().as_secs_f64() * 1e3);
        if i == 0 {
            peak = PEAK.load(Relaxed) - b;
        }
    }
    ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    println!(
        "verify (one core): min {:.2} ms, median {:.2} ms, max {:.2} ms; heap peak during verify {} KiB; load1 {}",
        ms[0],
        ms[ms.len() / 2],
        ms[ms.len() - 1],
        peak / 1024,
        load1()
    );

    // The operations the verifier is made of (best of 5 runs; dependent chains, so latency not throughput).
    let n = 200_000;
    let a = pallas::Base::from(0x9e37_79b9_7f4a_7c15u64).square();
    let b = vesta::Base::from(0x6a09_e667_f3bc_c908u64).square();
    let fp_mul = ns_per_op(n, 5, |n| {
        let mut x = a;
        for _ in 0..n {
            x *= a;
        }
        black_box(x);
    });
    let fq_mul = ns_per_op(n, 5, |n| {
        let mut x = b;
        for _ in 0..n {
            x *= b;
        }
        black_box(x);
    });
    let fq_sqr = ns_per_op(n, 5, |n| {
        let mut x = b;
        for _ in 0..n {
            x = ff::Field::square(&x);
        }
        black_box(x);
    });
    let g = vesta::Point::generator() * vesta::Scalar::from(123_456_789u64);
    let ga = g.to_affine();
    let n2 = 50_000;
    let madd = ns_per_op(n2, 5, |n| {
        let mut p = g;
        for _ in 0..n {
            p += ga;
        }
        black_box(p);
    });
    let add = ns_per_op(n2, 5, |n| {
        let mut p = g;
        let q = g.double();
        for _ in 0..n {
            p += q;
        }
        black_box(p);
    });
    let dbl = ns_per_op(n2, 5, |n| {
        let mut p = g;
        for _ in 0..n {
            p = p.double();
        }
        black_box(p);
    });
    println!(
        "ops (ns, best of 5): Fp mul {fp_mul:.1}, Fq mul {fq_mul:.1}, Fq square {fq_sqr:.1}, \
         Vesta mixed add {madd:.1}, full add {add:.1}, double {dbl:.1}; load1 {}",
        load1()
    );
}
