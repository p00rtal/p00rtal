//! Caps ledger. Fixes audit §3.2 (the cap and the balance check ignored queued claims):
//!
//! - Every accepted claim **reserves** its amounts before it is queued. The daily cap is checked
//!   against `spent + reserved + amount`, and the float against `reserved (+ fee reserve)`, all
//!   under one lock, so parallel claims can never exceed either.
//! - The number of pending (reserved, unsettled) claims is capped.
//! - A reservation settles as spent (sent, or the outcome is unknown) or released (certainly
//!   not sent). Unknown counts as spent: the cap fails closed.
//! - After a restart, whatever was reserved counts as spent for the rest of the day.
//!
//! Per-key counts are keyed by daily HMAC tags ([`super::invite::day_tag`]); the ledger never
//! sees a key or an address.

use crate::proto::Kind;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Amount {
    /// "ETH", a token symbol, or "ZEC".
    pub currency: String,
    pub value: u128,
    /// Fees set aside when checking the float (not counted against the cap).
    pub fee_reserve: u128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// This key already claimed this kind today.
    KeyCap,
    /// The total daily outflow cap (spent + reserved) is reached.
    TotalCap,
    /// The hot float can't cover this claim on top of the reserved ones.
    FloatLow,
    /// The float balance hasn't been read yet (backend starting or unreachable).
    FloatUnknown,
    /// Too many claims pending.
    Pending,
}

impl Refusal {
    pub fn code(self) -> &'static str {
        match self {
            Refusal::KeyCap => "cap_reached",
            Refusal::TotalCap => "daily_cap_reached",
            Refusal::FloatLow => "float_low",
            Refusal::FloatUnknown => "float_unknown",
            Refusal::Pending => "busy",
        }
    }
}

#[derive(Default, Debug, Clone)]
struct Cur {
    cap: u128,
    spent: u128,
    reserved: u128,
    /// Sum of (value + fee_reserve) over reserved items.
    float_reserved: u128,
    balance: Option<u128>,
    /// Sent since `balance` was read (so a stale balance can't admit more).
    sent_since_refresh: u128,
}

#[derive(Debug)]
pub struct Reservation {
    pub id: u64,
    pub kind: Kind,
    day: u64,
    tag: [u8; 16],
    pub items: Vec<Amount>,
}

pub struct Ledger {
    day: u64,
    per_key: HashMap<[u8; 16], u32>,
    cur: BTreeMap<String, Cur>,
    pending: u32,
    max_pending: u32,
    next_id: u64,
    path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub spent: u128,
    pub reserved: u128,
    pub pending: u32,
}

pub fn today() -> u64 {
    crate::proto::now_unix() / 86_400
}

/// Seconds until the next UTC day (when per-key and total caps reset).
pub fn secs_to_tomorrow() -> u64 {
    86_400 - crate::proto::now_unix() % 86_400
}

impl Ledger {
    /// `caps`: daily cap per currency. Loads `path` if it holds today's ledger.
    pub fn new(caps: BTreeMap<String, u128>, max_pending: u32, path: Option<PathBuf>, day: u64) -> Self {
        let mut l = Ledger { day, per_key: HashMap::new(), cur: caps.into_iter().map(|(k, cap)| (k, Cur { cap, ..Default::default() })).collect(), pending: 0, max_pending, next_id: 1, path };
        l.load();
        l
    }

    fn load(&mut self) {
        let Some(p) = &self.path else { return };
        let Ok(text) = std::fs::read_to_string(p) else { return };
        let Ok(v) = serde_json::from_str::<Value>(&text) else {
            super::log("ledger file unreadable: counting today's caps as used (fail closed)");
            for c in self.cur.values_mut() {
                c.spent = c.cap;
            }
            return;
        };
        if v["day"].as_u64() != Some(self.day) {
            return;
        }
        if let Some(m) = v["keys"].as_object() {
            for (k, n) in m {
                if let (Some(t), Some(n)) = (crate::hex::decode_fixed::<16>(k), n.as_u64()) {
                    self.per_key.insert(t, n as u32);
                }
            }
        }
        for (name, c) in self.cur.iter_mut() {
            let num = |k: &str| v["cur"][name][k].as_str().and_then(|s| s.parse::<u128>().ok()).unwrap_or(0);
            // In flight at shutdown: assume it went out.
            c.spent = num("spent").saturating_add(num("reserved"));
        }
    }

    fn save(&self) {
        let Some(p) = &self.path else { return };
        let keys: serde_json::Map<String, Value> = self.per_key.iter().map(|(k, n)| (crate::hex::encode(k), json!(n))).collect();
        let cur: serde_json::Map<String, Value> = self.cur.iter().map(|(k, c)| (k.clone(), json!({"spent": c.spent.to_string(), "reserved": c.reserved.to_string()}))).collect();
        let v = json!({"day": self.day, "keys": keys, "cur": cur});
        let tmp = p.with_extension("json.tmp");
        let r = (|| -> std::io::Result<()> {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(v.to_string().as_bytes())?;
            f.sync_all()?;
            std::fs::rename(&tmp, p)
        })();
        if let Err(e) = r {
            super::log(&format!("ledger save failed: {e}"));
        }
    }

    fn roll(&mut self, day: u64) {
        if day != self.day {
            self.day = day;
            self.per_key.clear();
            for c in self.cur.values_mut() {
                // Reservations still in flight carry over and count against the new day.
                c.spent = 0;
            }
        }
    }

    fn admissible(&self, tag: &[u8; 16], per_key: u32, items: &[Amount]) -> Result<(), Refusal> {
        if self.per_key.get(tag).copied().unwrap_or(0) >= per_key {
            return Err(Refusal::KeyCap);
        }
        if self.pending >= self.max_pending {
            return Err(Refusal::Pending);
        }
        for a in items {
            let c = self.cur.get(&a.currency).expect("every currency has a cap");
            if c.spent.saturating_add(c.reserved).saturating_add(a.value) > c.cap {
                return Err(Refusal::TotalCap);
            }
            let bal = c.balance.ok_or(Refusal::FloatUnknown)?;
            let need = c.float_reserved.saturating_add(a.value).saturating_add(a.fee_reserve);
            if need > bal.saturating_sub(c.sent_since_refresh) {
                return Err(Refusal::FloatLow);
            }
        }
        Ok(())
    }

    /// Would this claim be admitted now? (Cheap pre-check before any proof of work.)
    pub fn check(&mut self, day: u64, tag: &[u8; 16], per_key: u32, items: &[Amount]) -> Result<(), Refusal> {
        self.roll(day);
        self.admissible(tag, per_key, items)
    }

    /// Atomically checks and reserves. The only way a claim gets queued.
    pub fn reserve(&mut self, day: u64, kind: Kind, tag: [u8; 16], per_key: u32, items: Vec<Amount>) -> Result<Reservation, Refusal> {
        self.roll(day);
        self.admissible(&tag, per_key, &items)?;
        *self.per_key.entry(tag).or_insert(0) += 1;
        for a in &items {
            let c = self.cur.get_mut(&a.currency).unwrap();
            c.reserved += a.value;
            c.float_reserved += a.value + a.fee_reserve;
        }
        self.pending += 1;
        let id = self.next_id;
        self.next_id += 1;
        self.save();
        Ok(Reservation { id, kind, day: self.day, tag, items })
    }

    /// Settles a reservation. Currencies in `released` certainly did not go out; everything
    /// else counts as spent. If nothing went out, the key's claim for the day is given back.
    pub fn settle(&mut self, r: Reservation, released: &[String]) {
        let mut all_released = true;
        for a in &r.items {
            let c = self.cur.get_mut(&a.currency).unwrap();
            c.reserved = c.reserved.saturating_sub(a.value);
            c.float_reserved = c.float_reserved.saturating_sub(a.value + a.fee_reserve);
            if released.contains(&a.currency) {
                continue;
            }
            all_released = false;
            c.sent_since_refresh += a.value + a.fee_reserve;
            // Reserved yesterday and sent today counts as today's outflow.
            c.spent = c.spent.saturating_add(a.value);
        }
        if all_released
            && r.day == self.day
            && let Some(n) = self.per_key.get_mut(&r.tag)
        {
            *n = n.saturating_sub(1);
        }
        self.pending = self.pending.saturating_sub(1);
        self.save();
    }

    /// A fresh float balance read by the payout thread (between payouts).
    pub fn set_balance(&mut self, currency: &str, v: u128) {
        if let Some(c) = self.cur.get_mut(currency) {
            c.balance = Some(v);
            c.sent_since_refresh = 0;
        }
    }

    pub fn snapshot(&self, currency: &str) -> Snapshot {
        let c = &self.cur[currency];
        Snapshot { spent: c.spent, reserved: c.reserved, pending: self.pending }
    }

    pub fn balance(&self, currency: &str) -> Option<u128> {
        self.cur.get(currency).and_then(|c| c.balance)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier, Mutex};

    fn amt(v: u128) -> Vec<Amount> {
        vec![Amount { currency: "ZEC".into(), value: v, fee_reserve: 10 }]
    }

    fn ledger(cap: u128, pending: u32) -> Ledger {
        let mut l = Ledger::new([("ZEC".to_string(), cap)].into(), pending, None, 100);
        l.set_balance("ZEC", 1_000_000);
        l
    }

    #[test]
    fn per_key_and_total_caps() {
        let mut l = ledger(250, 10);
        let r1 = l.reserve(100, Kind::Zec, [1; 16], 1, amt(100)).unwrap();
        assert_eq!(l.reserve(100, Kind::Zec, [1; 16], 1, amt(100)).unwrap_err(), Refusal::KeyCap);
        let _r2 = l.reserve(100, Kind::Zec, [2; 16], 1, amt(100)).unwrap();
        // 200 reserved (nothing sent yet): the third claim would exceed 250.
        assert_eq!(l.reserve(100, Kind::Zec, [3; 16], 1, amt(100)).unwrap_err(), Refusal::TotalCap);
        // Releasing r1 (never sent) gives the key its claim back and frees the cap.
        l.settle(r1, &["ZEC".into()]);
        assert_eq!(l.snapshot("ZEC"), Snapshot { spent: 0, reserved: 100, pending: 1 });
        assert!(l.reserve(100, Kind::Zec, [1; 16], 1, amt(100)).is_ok());
        // Next day: per-key and spent reset; in-flight reservations carry over.
        assert!(l.check(101, &[1; 16], 1, &amt(50)).is_ok());
        assert_eq!(l.snapshot("ZEC").reserved, 200);
    }

    #[test]
    fn float_counts_reserved_and_stale_balance() {
        let mut l = Ledger::new([("ZEC".to_string(), 10_000)].into(), 10, None, 100);
        assert_eq!(l.check(100, &[1; 16], 5, &amt(100)).unwrap_err(), Refusal::FloatUnknown);
        l.set_balance("ZEC", 230); // two claims of 100 + 10 fee reserve fit, not three
        let a = l.reserve(100, Kind::Zec, [1; 16], 5, amt(100)).unwrap();
        let _b = l.reserve(100, Kind::Zec, [1; 16], 5, amt(100)).unwrap();
        assert_eq!(l.reserve(100, Kind::Zec, [1; 16], 5, amt(100)).unwrap_err(), Refusal::FloatLow);
        // `a` is sent but the balance is not re-read yet: still no room.
        l.settle(a, &[]);
        assert_eq!(l.reserve(100, Kind::Zec, [1; 16], 5, amt(100)).unwrap_err(), Refusal::FloatLow);
        l.set_balance("ZEC", 120);
        assert_eq!(l.reserve(100, Kind::Zec, [1; 16], 5, amt(100)).unwrap_err(), Refusal::FloatLow, "b still reserved");
    }

    #[test]
    fn pending_cap() {
        let mut l = ledger(u128::MAX, 2);
        let _a = l.reserve(100, Kind::Zec, [1; 16], 1, amt(1)).unwrap();
        let _b = l.reserve(100, Kind::Zec, [2; 16], 1, amt(1)).unwrap();
        assert_eq!(l.reserve(100, Kind::Zec, [3; 16], 1, amt(1)).unwrap_err(), Refusal::Pending);
    }

    /// The audit's bug: many parallel claims must never reserve past the cap.
    #[test]
    fn concurrent_claims_never_exceed_cap() {
        let l = Arc::new(Mutex::new(ledger(1_000, 1_000)));
        let n = 64;
        let barrier = Arc::new(Barrier::new(n));
        let hs: Vec<_> = (0..n)
            .map(|i| {
                let (l, barrier) = (l.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    l.lock().unwrap().reserve(100, Kind::Zec, [i as u8; 16], 1, amt(100)).ok().map(|r| r.id)
                })
            })
            .collect();
        let ok = hs.into_iter().filter_map(|h| h.join().unwrap()).count();
        assert_eq!(ok, 10);
        assert_eq!(l.lock().unwrap().snapshot("ZEC").reserved, 1_000);
    }

    #[test]
    fn restart_counts_inflight_as_spent() {
        let d = std::env::temp_dir().join(format!("p00r-faucet-ledger-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("ledger.json");
        let _ = std::fs::remove_file(&p);
        {
            let mut l = Ledger::new([("ZEC".to_string(), 1_000)].into(), 10, Some(p.clone()), 100);
            l.set_balance("ZEC", 1_000_000);
            let a = l.reserve(100, Kind::Zec, [1; 16], 1, amt(300)).unwrap();
            l.settle(a, &[]);
            let _inflight = l.reserve(100, Kind::Zec, [2; 16], 1, amt(300)).unwrap();
            // crash here
        }
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(!text.contains("0x"), "no addresses in the ledger");
        let mut l = Ledger::new([("ZEC".to_string(), 1_000)].into(), 10, Some(p.clone()), 100);
        l.set_balance("ZEC", 1_000_000);
        assert_eq!(l.snapshot("ZEC"), Snapshot { spent: 600, reserved: 0, pending: 0 });
        assert_eq!(l.check(100, &[1; 16], 1, &amt(1)).unwrap_err(), Refusal::KeyCap, "per-key survives a restart");
        assert_eq!(l.check(100, &[3; 16], 1, &amt(500)).unwrap_err(), Refusal::TotalCap);
        // A new day starts clean.
        let l2 = Ledger::new([("ZEC".to_string(), 1_000)].into(), 10, Some(p.clone()), 101);
        assert_eq!(l2.snapshot("ZEC").spent, 0);
        std::fs::remove_dir_all(d).unwrap();
    }
}
