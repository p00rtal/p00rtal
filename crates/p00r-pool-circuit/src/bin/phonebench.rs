// SPDX-License-Identifier: MIT OR Apache-2.0
//! Phone proving bench for the private pool (local testing / LAN testing). One JSON object per
//! line on stdout; nothing else is printed there.
//!
//!     phonebench --series 100 --depth 24 --circuit transact     # 100 proofs back to back
//!     phonebench --series 20 --circuit p1 --per-proof            # the P1-shaped circuit
//!     phonebench --series 20 --depth 20 --circuit rln            # the RLN-shaped circuit (member: no share)
//!     phonebench --tree                                          # wallet path costs vs tree size
//!     phonebench --shapes                                        # constraints and domains per depth
//!     RAYON_NUM_THREADS=1 phonebench ...                         # one thread
//!
//! Per proof it records the wall time and, where the OS lets it read them, the battery
//! (`/sys/class/power_supply/*` of type Battery), CPU frequencies and thermal zones; on a PC
//! the RAPL package energy if readable. The summary line has the median/p95, the throttle
//! ratio (median of the last 10 proofs over the first 10: > 1 means slower at the end), the
//! peak RSS and the battery drain per 100 proofs when the device was discharging.
//!
//! **Privacy:** it never reads or prints serials, IMEIs, MAC or IP addresses, host names or
//! paths; sensor values are numbers and zone *counts* only. The host-side script
//! (`sim/devices/poolbench.py`) adds the salted device id.
//!
//! The Groth16 parameters are an INSECURE seeded dev setup (timing is the same as a real one).

use ark_bn254::Fr;
use ark_serialize::CanonicalSerialize;
use ark_std::rand::{rngs::StdRng, SeedableRng};
use ark_std::UniformRand;
use p00r_pool_circuit::hash::{h, TAG_NODE};
use p00r_pool_circuit::note::{ExtData, Keys, Note};
use p00r_pool_circuit::p1shape::{self, P1Extra, P1ShapeCircuit};
use p00r_pool_circuit::rlnshape::{self, Mode, RlnShapeCircuit, RlnWitness};
use p00r_pool_circuit::tree::{LeanImt, Path};
use p00r_pool_circuit::wallet::{build, Built, NewNote, Owned};
use p00r_pool_circuit::{prover, DEPTH};
use std::fs;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const FORMAT: &str = "p00rtal-pool-phonebench/1";

fn arg(name: &str) -> Option<String> {
    let a: Vec<String> = std::env::args().collect();
    a.iter()
        .position(|x| x == name)
        .and_then(|i| a.get(i + 1).cloned())
}

fn flag(name: &str) -> bool {
    std::env::args().any(|a| a == name)
}

fn now_unix() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn read_num(p: &str) -> Option<f64> {
    fs::read_to_string(p).ok()?.trim().parse::<f64>().ok()
}

fn peak_rss_mib() -> Option<f64> {
    let s = fs::read_to_string("/proc/self/status").ok()?;
    let l = s.lines().find(|l| l.starts_with("VmHWM:"))?;
    l.split_whitespace()
        .nth(1)?
        .parse::<f64>()
        .ok()
        .map(|k| k / 1024.0)
}

fn threads() -> usize {
    std::env::var("RAYON_NUM_THREADS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
        })
}

// ------------------------------------------------------------------ sensors

#[derive(Clone, Default)]
struct Sample {
    level: Option<f64>,
    charge_uah: Option<f64>,
    current_ua: Option<f64>,
    voltage_uv: Option<f64>,
    temp_c: Option<f64>,
    discharging: Option<bool>,
    cpu_mhz_max: Option<f64>,
    cpu_mhz_med: Option<f64>,
    zone_c_max: Option<f64>,
    rapl_uj: Option<f64>,
}

/// The first power supply of type Battery, if any is readable.
fn battery_dir() -> Option<String> {
    let rd = fs::read_dir("/sys/class/power_supply").ok()?;
    let mut dirs: Vec<String> = rd
        .filter_map(|e| e.ok())
        .map(|e| e.path().to_string_lossy().into_owned())
        .collect();
    dirs.sort();
    dirs.into_iter().find(|d| {
        fs::read_to_string(format!("{d}/type"))
            .map(|t| t.trim() == "Battery")
            .unwrap_or(false)
    })
}

fn cpu_freqs_mhz() -> Vec<f64> {
    let mut v = vec![];
    for i in 0..64 {
        if let Some(k) = read_num(&format!(
            "/sys/devices/system/cpu/cpu{i}/cpufreq/scaling_cur_freq"
        )) {
            v.push(k / 1000.0);
        }
    }
    v
}

fn zones_c() -> Vec<f64> {
    let mut v = vec![];
    for i in 0..128 {
        if let Some(m) = read_num(&format!("/sys/class/thermal/thermal_zone{i}/temp")) {
            // millidegrees on Linux/Android; a few drivers report degrees.
            let c = if m.abs() > 1000.0 { m / 1000.0 } else { m };
            if (-40.0..150.0).contains(&c) {
                v.push(c);
            }
        }
    }
    v
}

fn median(mut v: Vec<f64>) -> Option<f64> {
    if v.is_empty() {
        return None;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    Some(v[v.len() / 2])
}

fn pct(v: &[f64], q: f64) -> f64 {
    let mut s = v.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let i = ((s.len() as f64 - 1.0) * q).round() as usize;
    s[i.min(s.len() - 1)]
}

fn sample(bat: &Option<String>) -> Sample {
    let mut s = Sample::default();
    if let Some(d) = bat {
        s.level = read_num(&format!("{d}/capacity"));
        s.charge_uah = read_num(&format!("{d}/charge_counter"))
            .or_else(|| read_num(&format!("{d}/charge_now")));
        s.current_ua = read_num(&format!("{d}/current_now"));
        s.voltage_uv = read_num(&format!("{d}/voltage_now"));
        s.temp_c = read_num(&format!("{d}/temp")).map(|t| t / 10.0);
        s.discharging = fs::read_to_string(format!("{d}/status"))
            .ok()
            .map(|x| x.trim() == "Discharging");
    }
    let f = cpu_freqs_mhz();
    s.cpu_mhz_max = f.iter().cloned().fold(None, |a, x| Some(a.map_or(x, |y: f64| y.max(x))));
    s.cpu_mhz_med = median(f);
    let z = zones_c();
    s.zone_c_max = z.iter().cloned().fold(None, |a, x| Some(a.map_or(x, |y: f64| y.max(x))));
    s.rapl_uj = read_num("/sys/class/powercap/intel-rapl:0/energy_uj");
    s
}

fn j(v: Option<f64>, prec: usize) -> String {
    match v {
        Some(x) if x.is_finite() => format!("{x:.prec$}"),
        _ => "null".into(),
    }
}

// ------------------------------------------------------------------ the workload

struct Work {
    rng: StdRng,
    tree: LeanImt,
    owned: [Owned; 2],
    outs: [NewNote; 2],
    ext: ExtData,
}

/// The v0.1 bench's realistic transfer: two owned notes in a 1,000-leaf tree, a fee.
fn work() -> Work {
    let mut rng = StdRng::seed_from_u64(9);
    let alice = Keys::from_sk(Fr::rand(&mut rng));
    let bob = Keys::from_sk(Fr::rand(&mut rng));
    let mut tree = LeanImt::default();
    let mut owned = vec![];
    for i in 0..1_000u64 {
        let note = Note {
            asset: 1,
            value: 1_000 + i as u128,
            pk: alice.pk,
            blinding: Fr::rand(&mut rng),
            rho: Fr::from(i),
        };
        tree.insert(note.cm());
        if i == 123 || i == 777 {
            owned.push(Owned {
                keys: alice,
                note,
                leaf: i as usize,
            });
        }
    }
    let total = owned[0].note.value + owned[1].note.value;
    let outs = [
        NewNote {
            pk: bob.pk,
            blinding: Fr::rand(&mut rng),
            asset: 1,
            value: 1_000,
        },
        NewNote {
            pk: alice.pk,
            blinding: Fr::rand(&mut rng),
            asset: 1,
            value: total - 1_000 - 10,
        },
    ];
    Work {
        rng,
        tree,
        owned: [owned[0], owned[1]],
        outs,
        ext: ExtData {
            fee: 10,
            deadline: u64::MAX,
            ..Default::default()
        },
    }
}

fn build_tx(w: &mut Work, depth: usize) -> Built {
    build(
        &mut w.rng,
        depth,
        &w.tree,
        [1, 0],
        [Some(w.owned[0]), Some(w.owned[1])],
        w.outs,
        &w.ext,
        31337,
        &[0x22u8; 20],
    )
}

fn p1_extra(rng: &mut StdRng) -> P1Extra {
    let s = Fr::rand(rng);
    P1Extra {
        s,
        amount_out: 99_000_000,
        t1: 1_800_000_000,
        bridger_key: Fr::rand(rng),
        refund_key: Fr::rand(rng),
        release: false,
        reveal: Fr::rand(rng),
        t_pub: 1_799_990_000,
    }
}

/// An RLN member at leaf 321 of a 1,000-member set (one tree build; each proof signals a new x).
fn rln_member(rng: &mut StdRng, depth: usize, mode: Mode) -> RlnWitness {
    let mut tree = LeanImt::default();
    let mut mine = None;
    for i in 0..1_000u64 {
        let w = RlnWitness {
            a0: Fr::rand(rng),
            limit: 4,
            message_id: 1,
            path: Path::dummy(depth),
            x: Fr::rand(rng),
            ext: Fr::from(20_261_125u64),
        };
        tree.insert(w.leaf(mode));
        if i == 321 {
            mine = Some(w);
        }
    }
    let mut w = mine.unwrap();
    w.path = tree.path(321, depth);
    w
}

fn series() {
    let depth: usize = arg("--depth").map(|v| v.parse().unwrap()).unwrap_or(DEPTH);
    let n: usize = arg("--series").map(|v| v.parse().unwrap()).unwrap_or(100);
    let sleep_ms: u64 = arg("--sleep-ms").map(|v| v.parse().unwrap()).unwrap_or(0);
    let kind = arg("--circuit").unwrap_or_else(|| "transact".into());
    let per_proof = flag("--per-proof");
    let profile = arg("--profile").unwrap_or_default();
    assert!(n >= 1, "--series N >= 1");
    assert!(
        ["transact", "p1", "rln", "member"].contains(&kind.as_str()),
        "--circuit transact|p1|rln|member"
    );
    let p1 = kind == "p1";
    let rmode = match kind.as_str() {
        "rln" => Some(Mode::Rln),
        "member" => Some(Mode::Membership),
        _ => None,
    };
    let th = threads();
    let bat = battery_dir();
    let start_unix = now_unix();

    let t = Instant::now();
    let (constraints, instances, domain) = if let Some(m) = rmode {
        let (c, i, d, _) = rlnshape::shape(RlnShapeCircuit::blank(depth, m));
        (c, i, d)
    } else if p1 {
        let (c, i, d, _) = p1shape::shape(P1ShapeCircuit::blank(depth));
        (c, i, d)
    } else {
        let (c, _, i, _) = prover::shape(depth, None);
        (c, i, (c + i).next_power_of_two())
    };
    let (pk_r, vk_r) = match rmode {
        Some(m) => {
            let (pk, vk) = rlnshape::dev_setup(depth, m, 1);
            (Some(pk), Some(vk))
        }
        None => (None, None),
    };
    let (pk_t, vk_t, pk_p, vk_p) = if rmode.is_some() {
        (None, None, None, None)
    } else if p1 {
        let (pk, vk) = p1shape::dev_setup(depth, 1);
        (None, None, Some(pk), Some(vk))
    } else {
        let (pk, vk) = prover::dev_setup(depth, 1);
        (Some(pk), Some(vk), None, None)
    };
    let setup_s = t.elapsed().as_secs_f64();
    let pk_bytes = pk_t
        .as_ref()
        .map(|k| k.compressed_size())
        .or(pk_p.as_ref().map(|k| k.compressed_size()))
        .or(pk_r.as_ref().map(|k| k.compressed_size()))
        .unwrap();

    let mut w = work();
    let member = rmode.map(|m| rln_member(&mut w.rng, depth, m));
    let s0 = sample(&bat);
    let mut times = vec![];
    let mut wallet = vec![];
    let mut verify_times = vec![];
    let mut samples = vec![s0.clone()];
    let mut ok_all = true;
    for i in 0..n {
        let t = Instant::now();
        let (b, rw) = match (rmode, member.as_ref()) {
            (Some(m), Some(base)) => {
                let mut rw = base.clone();
                rw.x = Fr::rand(&mut w.rng);
                let public = rw.public(m);
                (None, Some((rw, public)))
            }
            _ => (Some(build_tx(&mut w, depth)), None),
        };
        wallet.push(t.elapsed().as_secs_f64());
        let t_unix = now_unix();
        let t = Instant::now();
        let ok = if let (Some(m), Some((rw, public))) = (rmode, rw) {
            let proof = rlnshape::prove(pk_r.as_ref().unwrap(), RlnShapeCircuit::honest(depth, m, rw), &mut w.rng);
            let dt = t.elapsed().as_secs_f64();
            times.push(dt);
            let tv = Instant::now();
            let ok = rlnshape::verify(vk_r.as_ref().unwrap(), &public, &proof);
            verify_times.push(tv.elapsed().as_secs_f64());
            ok
        } else if p1 {
            let b = b.unwrap();
            let x = p1_extra(&mut w.rng);
            let mut public = b.public.to_vec();
            public.extend(x.public());
            let c = P1ShapeCircuit {
                inner: b.circuit,
                extra: Some(x),
            };
            let proof = p1shape::prove(pk_p.as_ref().unwrap(), c, &mut w.rng);
            let dt = t.elapsed().as_secs_f64();
            times.push(dt);
            let tv = Instant::now();
            let ok = p1shape::verify(vk_p.as_ref().unwrap(), &public, &proof);
            verify_times.push(tv.elapsed().as_secs_f64());
            ok
        } else {
            let b = b.unwrap();
            let proof = prover::prove(pk_t.as_ref().unwrap(), b.circuit, &mut w.rng);
            let dt = t.elapsed().as_secs_f64();
            times.push(dt);
            let tv = Instant::now();
            let ok = prover::verify(vk_t.as_ref().unwrap(), &b.public, &proof);
            verify_times.push(tv.elapsed().as_secs_f64());
            ok
        };
        ok_all &= ok;
        let s = sample(&bat);
        if per_proof {
            println!(
                "{{\"format\":\"{FORMAT}\",\"kind\":\"proof\",\"i\":{i},\"t_unix\":{t_unix:.3},\"prove_s\":{:.4},\"verified\":{ok},\"level\":{},\"charge_uah\":{},\"current_ua\":{},\"voltage_uv\":{},\"battery_c\":{},\"cpu_mhz_max\":{},\"cpu_mhz_med\":{},\"zone_c_max\":{}}}",
                times[i],
                j(s.level, 0),
                j(s.charge_uah, 0),
                j(s.current_ua, 0),
                j(s.voltage_uv, 0),
                j(s.temp_c, 1),
                j(s.cpu_mhz_max, 0),
                j(s.cpu_mhz_med, 0),
                j(s.zone_c_max, 1),
            );
        }
        samples.push(s);
        if sleep_ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(sleep_ms));
        }
    }
    let end_unix = now_unix();
    let s1 = samples.last().unwrap().clone();
    let k = 10.min(n);
    let first = median(times[..k].to_vec()).unwrap();
    let last = median(times[n - k..].to_vec()).unwrap();
    let throttle = last / first;

    // Battery: only when it discharged the whole series (unplugged).
    let discharging = samples.iter().all(|s| s.discharging == Some(true));
    let battery = if bat.is_none() {
        "{\"measured\":false,\"reason\":\"no readable battery in /sys/class/power_supply (adb shell usually can read it; an app sandbox or Termux often cannot: use the host-side samples)\"}".to_string()
    } else if !discharging {
        "{\"measured\":false,\"reason\":\"the battery was not discharging for the whole series (on power): unplug and use adb over Wi-Fi\"}".to_string()
    } else {
        let mah = s0
            .charge_uah
            .zip(s1.charge_uah)
            .map(|(a, b)| (a - b) / 1000.0 * 100.0 / n as f64);
        let pct = s0
            .level
            .zip(s1.level)
            .map(|(a, b)| (a - b) * 100.0 / n as f64);
        let pw: Vec<f64> = samples
            .iter()
            .filter_map(|s| s.current_ua.zip(s.voltage_uv))
            .map(|(i, v)| (i.abs() * 1e-6) * (v * 1e-6))
            .collect();
        let pw_mean = if pw.is_empty() {
            None
        } else {
            Some(pw.iter().sum::<f64>() / pw.len() as f64)
        };
        let busy: f64 = times.iter().sum();
        let j_per_proof = pw_mean.map(|p| p * (end_unix - start_unix) / n as f64);
        format!(
            "{{\"measured\":true,\"mah_per_100_proofs\":{},\"pct_per_100_proofs\":{},\"power_w_mean\":{},\"j_per_proof_wall\":{},\"busy_fraction\":{:.3},\"level_start\":{},\"level_end\":{},\"note\":\"mAh from the charge counter; power = |current_now| x voltage_now sampled once per proof (sign conventions vary by phone)\"}}",
            j(mah, 2),
            j(pct, 3),
            j(pw_mean, 3),
            j(j_per_proof, 3),
            busy / (end_unix - start_unix),
            j(s0.level, 0),
            j(s1.level, 0)
        )
    };
    let rapl = match (s0.rapl_uj, s1.rapl_uj) {
        (Some(a), Some(b)) if b >= a => format!(
            "{{\"measured\":true,\"j_per_proof_package\":{:.3},\"note\":\"RAPL package energy, includes everything else running on the machine\"}}",
            (b - a) * 1e-6 / n as f64
        ),
        _ => "{\"measured\":false,\"reason\":\"RAPL energy not readable (root only on most Linux PCs; absent on phones)\"}".into(),
    };
    let temps: Vec<f64> = samples.iter().filter_map(|s| s.zone_c_max).collect();
    let btemps: Vec<f64> = samples.iter().filter_map(|s| s.temp_c).collect();
    let fmax: Vec<f64> = samples.iter().filter_map(|s| s.cpu_mhz_max).collect();
    let fk = 10.min(fmax.len());
    let f_first = if fk > 0 { median(fmax[..fk].to_vec()) } else { None };
    let f_last = if fk > 0 {
        median(fmax[fmax.len() - fk..].to_vec())
    } else {
        None
    };
    println!(
        "{{\"format\":\"{FORMAT}\",\"kind\":\"series\",\"profile\":\"{profile}\",\"circuit\":\"{}\",\"system\":\"groth16-bn254\",\"depth\":{depth},\"threads\":{th},\"constraints\":{constraints},\"instances\":{instances},\"domain\":{domain},\"proofs\":{n},\"sleep_ms\":{sleep_ms},\"all_verified\":{ok_all},\"setup_s\":{setup_s:.3},\"pk_bytes_compressed\":{pk_bytes},\"wallet_build_s_median\":{:.4},\"prove_s_median\":{:.4},\"prove_s_min\":{:.4},\"prove_s_max\":{:.4},\"prove_s_p95\":{:.4},\"verify_s_median\":{:.5},\"first10_median_s\":{first:.4},\"last10_median_s\":{last:.4},\"throttle_last_over_first\":{throttle:.3},\"wall_s\":{:.1},\"peak_rss_mib\":{},\"cpu_mhz_max_first10\":{},\"cpu_mhz_max_last10\":{},\"zone_c_start\":{},\"zone_c_max\":{},\"battery_c_start\":{},\"battery_c_max\":{},\"battery\":{battery},\"rapl\":{rapl},\"setup\":\"{}\"}}",
        match kind.as_str() {
            "p1" => "p1-shaped",
            "rln" => "rln-shaped",
            "member" => "member-shaped",
            _ => "transact",
        },
        median(wallet).unwrap(),
        median(times.clone()).unwrap(),
        times.iter().cloned().fold(f64::INFINITY, f64::min),
        times.iter().cloned().fold(0.0, f64::max),
        pct(&times, 0.95),
        median(verify_times).unwrap(),
        end_unix - start_unix,
        j(peak_rss_mib(), 1),
        j(f_first, 0),
        j(f_last, 0),
        j(temps.first().cloned(), 1),
        j(temps.iter().cloned().fold(None, |a, x| Some(a.map_or(x, |y: f64| y.max(x)))), 1),
        j(btemps.first().cloned(), 1),
        j(btemps.iter().cloned().fold(None, |a, x| Some(a.map_or(x, |y: f64| y.max(x)))), 1),
        if rmode.is_some() {
            rlnshape::LABEL
        } else if p1 {
            p1shape::LABEL
        } else {
            prover::DEV_SETUP_LABEL
        },
    );
}

// ------------------------------------------------------------------ the note store's tree costs

/// An incremental Merkle witness for one owned leaf of the LeanIMT: its left siblings are fixed
/// when it is inserted, its right siblings are recorded as the subtrees to its right complete,
/// and an incomplete right sibling is folded from the wallet's frontier when a path is needed.
/// This is what a phone's note store keeps instead of the whole leaf list.
struct IncWitness {
    index: u64,
    leaf: Fr,
    left: Vec<Option<Fr>>,
    right: Vec<Option<Fr>>,
}

/// The wallet's frontier plus the witnesses it maintains.
struct Store {
    side: Vec<Fr>,
    size: u64,
    wits: Vec<IncWitness>,
    hashes: u64,
}

impl Store {
    fn new(depth: usize) -> Self {
        Store {
            side: vec![Fr::from(0u64); depth + 1],
            size: 0,
            wits: vec![],
            hashes: 0,
        }
    }

    /// Appends a leaf; `own` starts a witness for it. The carry chain's nodes are exactly the
    /// complete subtrees that end at this leaf, so each one may be some witness's right sibling.
    fn insert(&mut self, leaf: Fr, own: bool, depth: usize) {
        let i = self.size;
        if own {
            let mut left = vec![None; depth];
            for (l, slot) in left.iter_mut().enumerate() {
                if (i >> l) & 1 == 1 {
                    *slot = Some(self.side[l]);
                }
            }
            self.wits.push(IncWitness {
                index: i,
                leaf,
                left,
                right: vec![None; depth],
            });
        }
        let mut node = leaf;
        let mut l = 0usize;
        loop {
            // `node` is the complete subtree of 2^l leaves ending at index i.
            let block = i >> l; // its index at level l
            if block % 2 == 1 {
                for w in self.wits.iter_mut() {
                    if l < w.right.len() && (w.index >> l) == block - 1 {
                        w.right[l] = Some(node);
                    }
                }
            }
            if (i >> l) & 1 == 1 {
                node = h(self.side[l], node, TAG_NODE);
                self.hashes += 1;
                l += 1;
            } else {
                break;
            }
        }
        self.side[l] = node;
        self.size += 1;
    }

    /// The fold of the frontier's subtrees below `level` (the root of an incomplete right block).
    fn fold_below(&mut self, level: usize) -> Fr {
        let n = self.size;
        let mut acc: Option<Fr> = None;
        for l in 0..level {
            if (n >> l) & 1 == 1 {
                acc = Some(match acc {
                    None => self.side[l],
                    Some(a) => {
                        self.hashes += 1;
                        h(self.side[l], a, TAG_NODE)
                    }
                });
            }
        }
        acc.expect("nonempty block")
    }

    fn path(&mut self, k: usize, depth: usize) -> Path {
        let n = self.size;
        let (index, left, right) = {
            let w = &self.wits[k];
            (w.index, w.left.clone(), w.right.clone())
        };
        let mut p = Path {
            siblings: vec![],
            empty: vec![],
            right: vec![],
        };
        for l in 0..depth {
            let jj = index >> l;
            let (sib, empty, is_right) = if jj % 2 == 1 {
                (left[l].expect("left sibling"), false, true)
            } else {
                let start = (jj + 1) << l;
                if start >= n {
                    (Fr::from(0u64), true, false)
                } else if ((jj + 2) << l) <= n {
                    (right[l].expect("complete right sibling"), false, false)
                } else {
                    (self.fold_below(l), false, false)
                }
            };
            p.siblings.push(sib);
            p.empty.push(empty);
            p.right.push(is_right);
        }
        p
    }
}

fn tree_mode() {
    let depth = DEPTH;
    let max_log: u32 = arg("--tree-max-log2").map(|v| v.parse().unwrap()).unwrap_or(18);
    let th = threads();
    let mut rng = StdRng::seed_from_u64(77);
    for lg in [10u32, 14, 16, 18, 20] {
        if lg > max_log {
            break;
        }
        let n = 1usize << lg;
        let leaves: Vec<Fr> = (0..n).map(|_| Fr::rand(&mut rng)).collect();
        // The full-list wallet: every path rebuilds all levels (n - 1 hashes).
        let mut tree = LeanImt::default();
        for x in &leaves {
            tree.insert(*x);
        }
        let own = [n / 3, (2 * n) / 3, n - 1];
        let t = Instant::now();
        let p_full = tree.path(own[0], depth);
        let full_s = t.elapsed().as_secs_f64();
        let root = tree.root();
        // The incremental store: frontier + 3 witnesses, updated leaf by leaf.
        let mut st = Store::new(depth);
        let t = Instant::now();
        for (i, x) in leaves.iter().enumerate() {
            st.insert(*x, own.contains(&i), depth);
        }
        let ins_s = t.elapsed().as_secs_f64();
        let ins_hashes = st.hashes;
        let t = Instant::now();
        let mut ok = true;
        for k in 0..own.len() {
            let p = st.path(k, depth);
            ok &= p.root_from(st.wits[k].leaf) == root;
        }
        let path_s = t.elapsed().as_secs_f64() / own.len() as f64;
        ok &= p_full.root_from(leaves[own[0]]) == root;
        // Per new leaf, once the store is current (what a phone pays as events arrive).
        let extra: Vec<Fr> = (0..256).map(|_| Fr::rand(&mut rng)).collect();
        let h0 = st.hashes;
        let t = Instant::now();
        for x in &extra {
            st.insert(*x, false, depth);
        }
        let per_leaf_us = t.elapsed().as_secs_f64() / extra.len() as f64 * 1e6;
        let per_leaf_hashes = (st.hashes - h0) as f64 / extra.len() as f64;
        let store_bytes = 32 * (depth + 1) + own.len() * (8 + 32 + 2 * 32 * depth);
        println!(
            "{{\"format\":\"{FORMAT}\",\"kind\":\"tree\",\"depth\":{depth},\"threads\":{th},\"leaves\":{n},\"full_list_bytes\":{},\"full_recompute_path_s\":{full_s:.4},\"incremental_build_s\":{ins_s:.4},\"incremental_build_hashes\":{ins_hashes},\"incremental_path_s\":{path_s:.6},\"per_new_leaf_us\":{per_leaf_us:.1},\"per_new_leaf_hashes\":{per_leaf_hashes:.2},\"store_bytes_3_notes\":{store_bytes},\"paths_match_root\":{ok}}}",
            32 * n,
        );
        assert!(ok, "incremental witness paths must match the full tree's root");
    }
}

/// Constraint counts and Groth16 domains per depth, transact vs P1-shaped (no proving).
fn shapes() {
    for d in [16usize, 20, 21, 22, 23, 24, 32] {
        let (ct, _, it, _) = prover::shape(d, None);
        let (cp, ip, dp, _) = p1shape::shape(P1ShapeCircuit::blank(d));
        println!(
            "{{\"format\":\"{FORMAT}\",\"kind\":\"shape\",\"depth\":{d},\"transact_constraints\":{ct},\"transact_instances\":{it},\"transact_domain\":{},\"p1_constraints\":{cp},\"p1_instances\":{ip},\"p1_domain\":{dp}}}",
            (ct + it).next_power_of_two()
        );
    }
    println!(
        "{{\"format\":\"{FORMAT}\",\"kind\":\"shape\",\"p1_deepest_depth_in_2_14\":{}}}",
        p1shape::deepest_2_14()
    );
}

fn main() {
    if flag("--tree") {
        tree_mode();
    } else if flag("--shapes") {
        shapes();
    } else {
        series();
    }
}
