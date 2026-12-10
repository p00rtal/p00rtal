use super::*;
use std::cell::RefCell;

const E8: i128 = 100_000_000;
const NOW: u64 = 1_800_000_000;
const POOL: Address = Address::repeat_byte(0x77);
const ME: Address = Address::repeat_byte(0x44);
/// A pool address's shape: 2,014 characters (note encryption v2), version 4 (its second data
/// character is one of "s3jn").
const PAY_TO_BYTES: [u8; POOL_ADDRESS_CHARS] = {
    let mut b = [b'q'; POOL_ADDRESS_CHARS];
    let p = b"p00rpool1qs";
    let mut i = 0;
    while i < p.len() {
        b[i] = p[i];
        i += 1;
    }
    b
};
const PAY_TO: &str = match std::str::from_utf8(&PAY_TO_BYTES) {
    Ok(s) => s,
    Err(_) => panic!("ascii"),
};

fn feed_addr(i: u8) -> Address {
    Address::repeat_byte(i)
}

fn fresh(usd: i128, age: u64) -> FeedRead {
    FeedRead { decimals: 8, round: 7, answer: I256::try_from(usd * E8).unwrap(), updated_at: U256::from(NOW - age), answered_in: 7 }
}

struct FakeChain {
    now: u64,
    feeds: RefCell<HashMap<Address, FeedRead>>,
    mined: RefCell<HashMap<B256, Mined>>,
    sent: RefCell<Vec<(Address, Vec<u8>)>>,
    fail_send: bool,
    head: std::cell::Cell<u64>,
    /// The split pool: part 1s after which the head jumps past the lock (part 2 missed), part 2
    /// sends that fail, whether the nullifiers read spent, and the split sends tried (selector).
    jump_after_part1: std::cell::Cell<u32>,
    part2_fail: std::cell::Cell<u32>,
    spent: std::cell::Cell<bool>,
    tried: RefCell<Vec<[u8; 4]>>,
}

/// The state `part1State` answers in the fake.
fn split_state() -> Vec<u8> {
    (0..832u32).map(|i| (i * 7 % 251) as u8).collect()
}

impl FakeChain {
    fn new() -> Self {
        let feeds = HashMap::from([(feed_addr(1), fresh(828, 30)), (feed_addr(3), fresh(50_000, 30)), (feed_addr(4), fresh(2_000, 30))]);
        FakeChain {
            now: NOW,
            feeds: RefCell::new(feeds),
            mined: RefCell::new(HashMap::new()),
            sent: RefCell::new(vec![]),
            fail_send: false,
            head: std::cell::Cell::new(20),
            jump_after_part1: std::cell::Cell::new(0),
            part2_fail: std::cell::Cell::new(0),
            spent: std::cell::Cell::new(false),
            tried: RefCell::new(vec![]),
        }
    }
    /// A visitor's transfer whose two new leaves are `first` and `first + 1`, at chain time `time`.
    fn transfer(&self, tx: B256, first: u64, time: u64) {
        let mut data = vec![0u8; 256];
        data[128..160].copy_from_slice(&U256::from(first).to_be_bytes::<32>());
        self.mined.borrow_mut().insert(tx, Mined { ok: true, block: 10, time, logs: vec![(POOL, vec![transacted_topic()], data)] });
    }
}

impl DeskChain for FakeChain {
    fn me(&self) -> Address {
        ME
    }
    fn now(&self) -> Result<u64> {
        Ok(self.now)
    }
    fn feed(&self, addr: Address) -> Result<FeedRead> {
        self.feeds.borrow().get(&addr).copied().context("no contract")
    }
    fn mined(&self, tx: B256) -> Result<Option<Mined>> {
        Ok(self.mined.borrow().get(&tx).cloned())
    }
    fn head(&self) -> Result<u64> {
        // A block a read: every sync sees the wallet's latest notes.
        self.head.set(self.head.get() + 1);
        Ok(self.head.get())
    }
    fn pool_logs(&self, _: Address, _: u64, _: u64) -> Result<Vec<Value>> {
        Ok(vec![])
    }
    fn send(&self, to: Address, data: Vec<u8>) -> Result<B256> {
        anyhow::ensure!(!self.fail_send, "reverted");
        let sel: [u8; 4] = data[..4].try_into().unwrap();
        self.tried.borrow_mut().push(sel);
        let n = self.tried.borrow().len() as u8;
        if sel == IPrivatePoolV2Split::transactPart1Call::SELECTOR {
            // Mined with its TransactBegun: the lock lasts 30 blocks from this one.
            use alloy_sol_types::SolEvent;
            let c = IPrivatePoolV2Split::transactPart1Call::abi_decode(&data).unwrap();
            let block = self.head.get();
            let ev = ISplitPool::TransactBegun {
                key: alloy_primitives::keccak256(&c.t.proof),
                nullifier0: c.t.nullifiers[0],
                nullifier1: c.t.nullifiers[1],
                until: U256::from(block + 30),
                stateHash: alloy_primitives::keccak256(split_state()),
            };
            let log = ev.encode_log_data();
            let h = B256::repeat_byte(0xC0 + n);
            self.mined.borrow_mut().insert(h, Mined { ok: true, block, time: self.now, logs: vec![(POOL, log.topics().to_vec(), log.data.to_vec())] });
            if self.jump_after_part1.get() > 0 {
                self.jump_after_part1.set(self.jump_after_part1.get() - 1);
                self.head.set(block + 40);
            }
            self.sent.borrow_mut().push((to, data));
            return Ok(h);
        }
        if sel == IPrivatePoolV2Split::transactPart2Call::SELECTOR {
            if self.part2_fail.get() > 0 {
                self.part2_fail.set(self.part2_fail.get() - 1);
                anyhow::bail!("part 2 reverted");
            }
            self.sent.borrow_mut().push((to, data));
            return Ok(B256::repeat_byte(0xD0 + n));
        }
        self.sent.borrow_mut().push((to, data));
        Ok(B256::repeat_byte(0xAB))
    }
    fn call(&self, _: Address, data: Vec<u8>) -> Result<Vec<u8>> {
        let sel: [u8; 4] = data[..4].try_into().unwrap();
        if sel == IPrivatePoolV2Split::part1StateCall::SELECTOR {
            return Ok(IPrivatePoolV2Split::part1StateCall::abi_encode_returns(&split_state().into()));
        }
        if sel == ISplitPool::nullifierSpentCall::SELECTOR {
            return Ok(ISplitPool::nullifierSpentCall::abi_encode_returns(&self.spent.get()));
        }
        anyhow::bail!("not faked")
    }
    fn pause(&self) {}
}

/// The house's wallet: a list of notes `(asset, value, leaf, spendable)`; transfers recorded.
struct FakeWallet {
    notes: Vec<(u32, u128, u64, bool)>,
    asked: Vec<Value>,
}

impl HouseWallet for FakeWallet {
    fn address(&self) -> String {
        "p00rpool1house".into()
    }
    fn ingest(&mut self, _: Vec<Value>) -> Result<Value> {
        Ok(json!({"notes": self.notes.iter().map(|(a, v, l, s)| json!({"asset": a, "value": v.to_string(), "leaf": l, "spendable": s, "spent": false})).collect::<Vec<_>>()}))
    }
    fn transact(&mut self, request: Value, entropy: [u8; 96]) -> Result<Value> {
        self.asked.push(request.clone());
        let mut r = request;
        r["entropy0"] = json!(entropy[0]);
        Ok(sample_transact(&r))
    }
}

fn sample_transact(r: &Value) -> Value {
    let mut v = sample_one(r);
    if r["split"] == json!(true) {
        v["split"] = sample_split(r);
    }
    v
}

/// The split pool's two calls as `pool-house` gives them (part 2's state empty); the proof bytes
/// carry the request's first entropy byte, so a fresh proof differs.
fn sample_split(r: &Value) -> Value {
    let tag = r["entropy0"].as_u64().unwrap_or(0) as u8;
    let t = |part: u8| IPrivatePoolV2Split::TxArgs {
        proof: vec![part, tag, 1, 2, 3].into(),
        root: U256::from(0x1234),
        rootIndex: U256::from(3),
        nullifiers: [U256::from(1), U256::from(2)],
        commitments: [U256::from(3), U256::from(4)],
        slotAssets: [0, 0],
    };
    let executor: Address = r["executor"].as_str().unwrap().parse().unwrap();
    let deadline = r["deadline"].as_u64().unwrap();
    let e = IPrivatePoolV2Split::ExtData {
        recipient: Address::ZERO,
        executor,
        withdraw0: Default::default(),
        withdraw1: Default::default(),
        fee: Default::default(),
        feeSlot: 0,
        gasDrop: Default::default(),
        validAfter: 0,
        deadline,
        ciphertext0: vec![0xaa].into(),
        ciphertext1: vec![0xbb].into(),
    };
    let h = IPrivatePoolV2Split::ExtHead {
        recipient: e.recipient,
        executor,
        withdraw0: e.withdraw0,
        withdraw1: e.withdraw1,
        fee: e.fee,
        feeSlot: 0,
        gasDrop: e.gasDrop,
        validAfter: 0,
        deadline,
        ciphertextHash0: alloy_primitives::keccak256([0xaa]),
        ciphertextHash1: alloy_primitives::keccak256([0xbb]),
    };
    let c1 = IPrivatePoolV2Split::transactPart1Call { t: t(1), h }.abi_encode();
    let c2 = IPrivatePoolV2Split::transactPart2Call { t: t(2), e, state: Default::default() }.abi_encode();
    json!({"calldata1": format!("0x{}", alloy_primitives::hex::encode(c1)), "calldata2": format!("0x{}", alloy_primitives::hex::encode(c2)), "part1Bytes": 5, "part2Bytes": 5})
}

fn sample_one(r: &Value) -> Value {
    json!({
        "args": {"proof": (1..=8).map(|i| format!("0x{i:02x}")).collect::<Vec<_>>(), "root": "0x1234", "rootIndex": "3",
                 "nullifiers": ["0x01", "0x02"], "commitments": ["0x03", "0x04"], "slotAssets": [r["asset"].as_u64().unwrap_or(2), 0]},
        "ext": {"recipient": "0x0000000000000000000000000000000000000000", "executor": r["executor"], "withdraw0": "0", "withdraw1": "0",
                "fee": "0", "feeSlot": 0, "gasDrop": "0", "foldTip": "0", "validAfter": "0", "deadline": r["deadline"].to_string(),
                "ciphertext0": "0xaa", "ciphertext1": "0xbb"},
    })
}

fn house() -> FakeWallet {
    // The house's seed: two notes of each asset, folded.
    let mut notes = vec![];
    for (asset, v) in [(1u32, 5_000_000_000u128), (2, 100_000_000_000), (3, 100_000_000), (4, 20_000_000_000_000_000_000)] {
        notes.push((asset, v, 100 + asset as u64 * 2, true));
        notes.push((asset, v, 101 + asset as u64 * 2, true));
    }
    FakeWallet { notes, asked: vec![] }
}

fn cfg() -> Config {
    let sources = parse_sources(&format!("tzZEC=feed:{}:1500,pUSD=usd:1,pBTC=feed:{}:1500,pETH=feed:{}:1500", feed_addr(1), feed_addr(3), feed_addr(4))).unwrap();
    Config {
        pool: POOL,
        from_block: 1,
        assets: parse_assets("tzZEC:1:8,pUSD:2:6,pBTC:3:8,pETH:4:18", &sources).unwrap(),
        spread_bps: 50,
        wide_bps: 100,
        wide: HashSet::from(["tzZEC".to_string()]),
        asset_spreads: HashMap::new(),
        quote_secs: 120,
        limits: Limits::demo(),
        check_ids: parse_check_ids("pETH=ethereum,pBTC=bitcoin").unwrap(),
        feed_rpcs: vec![],
        feed_min_agree: 2,
    }
}

fn ask(from: &str, to: &str, amount: &str) -> Value {
    json!({"v": 1, "op": "quote", "from": from, "to": to, "amountIn": amount, "payTo": PAY_TO})
}

const CODE: [u8; 32] = [9u8; 32];

// ------------------------------------------------------------------ feeds

#[test]
fn a_fresh_feed_prices_at_18_decimals() {
    let (p, age) = check_feed(&fresh(2_000, 30), NOW, 1500).unwrap();
    assert_eq!(p, U256::from(2_000u128 * E18));
    assert_eq!(age, 30);
    let mut f = fresh(1, 0);
    f.decimals = 18;
    f.answer = I256::try_from(1_500_000_000_000_000_000i128).unwrap();
    assert_eq!(check_feed(&f, NOW, 1500).unwrap().0, U256::from(1_500_000_000_000_000_000u128));
}

#[test]
fn a_feed_past_its_age_limit_is_stale() {
    assert!(check_feed(&fresh(2_000, 1500), NOW, 1500).is_ok());
    assert_eq!(check_feed(&fresh(2_000, 1501), NOW, 1500), Err("stale_price"));
    let mut f = fresh(2_000, 10);
    f.answered_in = 6;
    assert_eq!(check_feed(&f, NOW, 1500), Err("stale_price"));
}

#[test]
fn a_missing_or_malformed_feed_refuses() {
    let mut f = fresh(2_000, 10);
    f.round = 0;
    assert_eq!(check_feed(&f, NOW, 1500), Err("no_price"));
    let mut f = fresh(2_000, 10);
    f.updated_at = U256::ZERO;
    assert_eq!(check_feed(&f, NOW, 1500), Err("no_price"));
    assert_eq!(check_feed(&fresh(0, 10), NOW, 1500), Err("bad_price"));
    assert_eq!(check_feed(&fresh(-5, 10), NOW, 1500), Err("bad_price"));
    let mut f = fresh(2_000, 0);
    f.updated_at = U256::from(NOW + FUTURE_SKEW + 1);
    assert_eq!(check_feed(&f, NOW, 1500), Err("bad_price"));
    let mut f = fresh(2_000, 10);
    f.decimals = 19;
    assert_eq!(check_feed(&f, NOW, 1500), Err("bad_price"));
}

#[test]
fn the_quote_formula_rounds_for_the_house() {
    let usd = |x: u128| U256::from(x * E18);
    // 100 pUSD -> pETH at 2,000, 0.5%: 0.04975 pETH.
    assert_eq!(amount_out(100_000_000, usd(1), 6, usd(2_000), 18, 50), U256::from(49_750_000_000_000_000u128));
    // 0.001 pBTC (50 USD) -> pETH at 2,000: 0.024875 pETH.
    assert_eq!(amount_out(100_000, usd(50_000), 8, usd(2_000), 18, 50), U256::from(24_875_000_000_000_000u128));
    // 1 base unit of pUSD -> pBTC: rounds down to 0.
    assert_eq!(amount_out(1, usd(1), 6, usd(50_000), 8, 50), U256::ZERO);
    assert_eq!(usd_value(100_000, usd(50_000), 8), usd(50));
}

#[test]
fn settings_parse() {
    let s = parse_sources("pUSD=usd:1, tzZEC=test:828.34 ,pETH=feed:0x4aDC67696bA383F43DD60A9e78F2C97Fbbfc7cb1:1500").unwrap();
    assert_eq!(s["pUSD"], Source::Fixed { usd_e18: U256::from(E18), test: false });
    assert_eq!(s["tzZEC"], Source::Fixed { usd_e18: U256::from(828_340_000_000_000_000_000u128), test: true });
    assert!(matches!(s["pETH"], Source::Feed { max_age: 1500, .. }));
    assert!(parse_sources("pETH=feed:0x4aDC67696bA383F43DD60A9e78F2C97Fbbfc7cb1:0").is_err());
    assert!(parse_sources("pETH=coingecko").is_err());
    assert!(parse_assets("pUSD:2:6,pETH:4:18", &s).is_ok());
    assert!(parse_assets("pUSD:2:6,pBTC:3:8", &s).is_err(), "pBTC has no source");
    let a = parse_assets("pUSD:2:6,pETH:4:18", &s).unwrap();
    assert_eq!(parse_amounts("pETH=120", &a, "x").unwrap()["pETH"], 120 * E18);
}

// ------------------------------------------------------------------ quotes

#[test]
fn a_quote_names_its_sources_spread_and_expiry() {
    let (c, mut w) = (FakeChain::new(), house());
    let mut d = Desk::new(cfg());
    let q = d.quote(&c, &mut w, CODE, &ask("pUSD", "pETH", "100000000"), NOW, "q1".into()).unwrap();
    assert_eq!(q.amount_out, 49_750_000_000_000_000);
    assert_eq!(q.spread_bps, 50);
    assert_eq!(q.expires, NOW + 120);
    let j = d.quote_json(&q, "p00rpool1house");
    assert_eq!(j["prices"][0]["source"], "1 USD by definition");
    assert_eq!(j["prices"][1]["ageSecs"], 30);
    assert_eq!(j["out"], "0.04975");
    assert_eq!(j["house"], "p00rpool1house");
}

#[test]
fn a_pair_with_test_zzec_takes_the_wide_spread() {
    let (c, mut w) = (FakeChain::new(), house());
    let mut d = Desk::new(cfg());
    let q = d.quote(&c, &mut w, CODE, &ask("pUSD", "tzZEC", "41400000"), NOW, "q".into()).unwrap();
    assert_eq!(q.spread_bps, 100);
    // 41.4 pUSD at 828 USD: 0.05 tzZEC less 1%.
    assert_eq!(q.amount_out, 4_950_000);
}

#[test]
fn a_stale_price_on_either_leg_refuses_to_quote() {
    let (c, mut w) = (FakeChain::new(), house());
    let mut d = Desk::new(cfg());
    c.feeds.borrow_mut().insert(feed_addr(4), fresh(2_000, 1_600));
    let e = d.quote(&c, &mut w, CODE, &ask("pUSD", "pETH", "100000000"), NOW, "a".into()).unwrap_err();
    assert_eq!(e, ("stale_price", "pETH".to_string()));
    let e = d.quote(&c, &mut w, [1; 32], &ask("pETH", "pBTC", "10000000000000000"), NOW, "b".into()).unwrap_err();
    assert_eq!(e, ("stale_price", "pETH".to_string()));
    // Fresh again: quotes.
    c.feeds.borrow_mut().insert(feed_addr(4), fresh(2_000, 5));
    assert!(d.quote(&c, &mut w, [2; 32], &ask("pUSD", "pETH", "100000000"), NOW, "c".into()).is_ok());
    // A feed that does not answer at all: no price.
    c.feeds.borrow_mut().remove(&feed_addr(3));
    assert_eq!(d.quote(&c, &mut w, [3; 32], &ask("pUSD", "pBTC", "100000000"), NOW, "d".into()).unwrap_err().0, "no_price");
}

#[test]
fn the_limits_hold() {
    let (c, mut w) = (FakeChain::new(), house());
    let mut d = Desk::new(cfg());
    let mut t = NOW;
    let mut q = |d: &mut Desk, w: &mut FakeWallet, v: Value| {
        t += 10;
        d.quote(&c, w, CODE, &v, t, format!("q{t}")).map_err(|e| e.0)
    };
    assert_eq!(q(&mut d, &mut w, ask("pUSD", "pETH", "1000000001")), Err("too_large"));
    assert_eq!(q(&mut d, &mut w, ask("pUSD", "pETH", "999999")), Err("too_small"));
    assert_eq!(q(&mut d, &mut w, ask("pUSD", "pUSD", "1000000")), Err("bad_pair"));
    assert_eq!(q(&mut d, &mut w, ask("pUSD", "DOGE", "1000000")), Err("bad_pair"));
    // 0.1 test zZEC a visitor a day: 100 pUSD buys about 0.12.
    assert_eq!(q(&mut d, &mut w, ask("pUSD", "tzZEC", "100000000")), Err("visitor_out_limit"));
    let mut bad = ask("pUSD", "pETH", "1000000");
    bad["payTo"] = json!("0xabc");
    assert_eq!(q(&mut d, &mut w, bad), Err("bad_pay_to"));
    // A v1 pool address (118 characters, before note encryption v2) is refused before payment.
    let mut bad = ask("pUSD", "pETH", "1000000");
    bad["payTo"] = json!(&PAY_TO[..118]);
    assert_eq!(q(&mut d, &mut w, bad), Err("bad_pay_to"));
    // A version-3 address (before P0-1's key-derivation fix: second data character in "vdw0"),
    // and a Groth16 pool's version 2 ("gf2t"), are refused before payment too.
    for c in ["v", "d", "w", "0", "g", "t"] {
        let mut bad = ask("pUSD", "pETH", "1000000");
        bad["payTo"] = json!(format!("p00rpool1q{c}{}", &PAY_TO[11..]));
        assert_eq!(q(&mut d, &mut w, bad), Err("bad_pay_to"), "{c}");
    }
    // A quote every 5 s: a second one a second later is refused.
    assert!(d.quote(&c, &mut w, [5; 32], &ask("pUSD", "pETH", "1000000"), NOW, "x".into()).is_ok());
    assert_eq!(d.quote(&c, &mut w, [5; 32], &ask("pUSD", "pETH", "1000000"), NOW + 1, "y".into()).unwrap_err().0, "quote_rate");
}

#[test]
fn the_house_quotes_only_what_it_can_pay() {
    let c = FakeChain::new();
    let mut w = house();
    w.notes.retain(|n| n.0 != 4 || n.2 % 2 == 0); // one pETH note: 20
    w.notes.push((4, 5 * E18, 300, false)); // not folded yet: not spendable
    let mut d = Desk::new(cfg());
    // 1,000 pUSD at 2,000: about 0.5 pETH, fine; then a second visitor's open quotes reserve.
    let mut l = cfg().limits;
    l.swap_max = U256::from(100_000u128 * E18);
    l.day_usd = l.swap_max;
    d.cfg.limits = l;
    assert!(d.quote(&c, &mut w, [1; 32], &ask("pUSD", "pETH", "30000000000"), NOW, "a".into()).is_ok()); // ~14.9 pETH
    assert_eq!(d.quote(&c, &mut w, [2; 32], &ask("pUSD", "pETH", "30000000000"), NOW, "b".into()).unwrap_err().0, "house_short");
}

// ------------------------------------------------------------------ settling

#[test]
fn a_payment_in_time_is_paid_in_b_by_a_private_transfer() {
    let (c, mut w) = (FakeChain::new(), house());
    let mut d = Desk::new(cfg());
    let q = d.quote(&c, &mut w, CODE, &ask("pUSD", "pETH", "100000000"), NOW, "q1".into()).unwrap();
    // The visitor's transfer lands: leaves 500 and 501, one a note of 100 pUSD to the house.
    let tx = B256::repeat_byte(1);
    c.transfer(tx, 500, NOW + 60);
    w.notes.push((2, 100_000_000, 501, false));
    let (payout, late, _) = d.settle(&c, &mut w, CODE, "q1", tx, NOW + 61, [7; 96]).unwrap();
    assert!(!late);
    assert_eq!(payout, B256::repeat_byte(0xAB));
    let r = &w.asked[0];
    assert_eq!((r["asset"].as_u64(), r["amount"].as_str(), r["to"].as_str(), r["fee"].as_str()), (Some(4), Some("49750000000000000"), Some(PAY_TO), Some("0")));
    assert_eq!(r["executor"].as_str().unwrap().parse::<Address>().unwrap(), ME);
    let sent = c.sent.borrow();
    assert_eq!(sent[0].0, POOL);
    let call = IPrivatePool::transactCall::abi_decode(&sent[0].1).unwrap();
    assert_eq!(call.e.executor, ME);
    assert_eq!(call.t.slotAssets, [4, 0]);
    // Shown as a demo swap; settled once only.
    assert_eq!(d.recent[0]["pair"], "pUSD -> pETH");
    assert_eq!(d.recent[0]["demo"], true);
    assert_eq!(d.settle(&c, &mut w, CODE, "q1", tx, NOW + 62, [7; 96]).unwrap_err(), "unknown_quote");
    assert_eq!(q.amount_out, 49_750_000_000_000_000);
}

#[test]
fn a_payment_after_the_expiry_is_paid_back_in_a() {
    let (c, mut w) = (FakeChain::new(), house());
    let mut d = Desk::new(cfg());
    d.quote(&c, &mut w, CODE, &ask("pUSD", "pETH", "100000000"), NOW, "q1".into()).unwrap();
    let tx = B256::repeat_byte(1);
    c.transfer(tx, 500, NOW + 121);
    w.notes.push((2, 100_000_000, 500, false));
    let (_, late, _) = d.settle(&c, &mut w, CODE, "q1", tx, NOW + 130, [7; 96]).unwrap();
    assert!(late);
    assert_eq!((w.asked[0]["asset"].as_u64(), w.asked[0]["amount"].as_str()), (Some(2), Some("100000000")));
}

#[test]
fn a_settle_without_the_payment_is_refused() {
    let (c, mut w) = (FakeChain::new(), house());
    let mut d = Desk::new(cfg());
    d.quote(&c, &mut w, CODE, &ask("pUSD", "pETH", "100000000"), NOW, "q1".into()).unwrap();
    let tx = B256::repeat_byte(1);
    assert_eq!(d.settle(&c, &mut w, CODE, "q1", tx, NOW, [0; 96]).unwrap_err(), "tx_not_found");
    c.transfer(tx, 500, NOW + 10);
    // No note to the house at those leaves; then one of the wrong asset; then too small.
    assert_eq!(d.settle(&c, &mut w, CODE, "q1", tx, NOW, [0; 96]).unwrap_err(), "payment_not_found");
    w.notes.push((4, 100_000_000, 500, false));
    assert_eq!(d.settle(&c, &mut w, CODE, "q1", tx, NOW, [0; 96]).unwrap_err(), "payment_not_found");
    w.notes.push((2, 99_999_999, 501, false));
    assert_eq!(d.settle(&c, &mut w, CODE, "q1", tx, NOW, [0; 96]).unwrap_err(), "payment_not_found");
    // Another visitor's code cannot settle this quote.
    assert_eq!(d.settle(&c, &mut w, [1; 32], "q1", tx, NOW, [0; 96]).unwrap_err(), "unknown_quote");
    assert!(c.sent.borrow().is_empty());
}

#[test]
fn one_payment_settles_one_quote() {
    let (c, mut w) = (FakeChain::new(), house());
    let mut d = Desk::new(cfg());
    let tx = B256::repeat_byte(1);
    c.transfer(tx, 500, NOW + 10);
    w.notes.push((2, 100_000_000, 500, false));
    d.quote(&c, &mut w, CODE, &ask("pUSD", "pETH", "100000000"), NOW, "q1".into()).unwrap();
    d.settle(&c, &mut w, CODE, "q1", tx, NOW + 11, [0; 96]).unwrap();
    d.quote(&c, &mut w, CODE, &ask("pUSD", "pETH", "100000000"), NOW + 20, "q2".into()).unwrap();
    assert_eq!(d.settle(&c, &mut w, CODE, "q2", tx, NOW + 21, [0; 96]).unwrap_err(), "payment_not_found");
}

#[test]
fn a_failed_payout_can_be_settled_again() {
    let (mut c, mut w) = (FakeChain::new(), house());
    let mut d = Desk::new(cfg());
    let tx = B256::repeat_byte(1);
    c.transfer(tx, 500, NOW + 10);
    w.notes.push((2, 100_000_000, 500, false));
    d.quote(&c, &mut w, CODE, &ask("pUSD", "pETH", "100000000"), NOW, "q1".into()).unwrap();
    c.fail_send = true;
    assert_eq!(d.settle(&c, &mut w, CODE, "q1", tx, NOW + 11, [0; 96]).unwrap_err(), "payout_failed");
    c.fail_send = false;
    assert!(d.settle(&c, &mut w, CODE, "q1", tx, NOW + 12, [0; 96]).is_ok());
}

#[test]
fn a_day_of_swaps_is_capped() {
    let (c, mut w) = (FakeChain::new(), house());
    let mut d = Desk::new(cfg());
    d.cfg.limits.swaps_day = 2;
    for i in 0..2u8 {
        let tx = B256::repeat_byte(10 + i);
        let leaf = 600 + 2 * i as u64;
        c.transfer(tx, leaf, NOW + 10);
        w.notes.push((2, 10_000_000, leaf, false));
        let id = format!("q{i}");
        d.quote(&c, &mut w, CODE, &ask("pUSD", "pBTC", "10000000"), NOW + 10 * i as u64, id.clone()).unwrap();
        d.settle(&c, &mut w, CODE, &id, tx, NOW + 10 * i as u64 + 1, [0; 96]).unwrap();
    }
    assert_eq!(d.quote(&c, &mut w, CODE, &ask("pUSD", "pBTC", "10000000"), NOW + 30, "q3".into()).unwrap_err().0, "swaps_limit");
    // The next UTC day starts afresh.
    assert!(d.quote(&c, &mut w, CODE, &ask("pUSD", "pBTC", "10000000"), NOW + 86_400, "q4".into()).is_ok());
}

// ------------------------------------------------------------------ requests

#[test]
fn requests_refuse_bad_codes_and_ops() {
    let (c, mut w) = (FakeChain::new(), house());
    let mut s = Server { desk: Desk::new(cfg()), codes: crate::poolrelay::CodeBook::new(120, 60, None) };
    let r = s.handle(&c, &mut w, br#"{"v":1,"op":"quote","code":"x"}"#, NOW, "t");
    assert!(r.body.contains("bad_code"), "{}", r.body);
    let r = s.handle(&c, &mut w, br#"{"v":1,"op":"buy","code":"gate-1234"}"#, NOW, "t");
    assert!(r.body.contains("bad_op"));
    let mut q = ask("pUSD", "pETH", "100000000");
    q["code"] = json!("gate-1234");
    let r = s.handle(&c, &mut w, q.to_string().as_bytes(), NOW, "t");
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(!r.log.contains("gate-1234") && !r.log.contains(PAY_TO), "the log holds no code and no address: {}", r.log);
    c.feeds.borrow_mut().insert(feed_addr(4), fresh(2_000, 3_000));
    let r = s.handle(&c, &mut w, q.to_string().as_bytes(), NOW + 10, "t");
    assert_eq!(r.status, 400);
    assert!(r.body.contains("\"stale_price\"") && r.log.contains("stale_price (pETH)"), "{} / {}", r.body, r.log);
}

#[test]
fn calldata_from_the_wallets_json() {
    let r = sample_transact(&json!({"asset": 3, "executor": ME.to_string(), "deadline": 99}));
    let call = IPrivatePool::transactCall::abi_decode(&transact_calldata(&r).unwrap()).unwrap();
    assert_eq!(call.t.proof[7], U256::from(8));
    assert_eq!(call.t.root, U256::from(0x1234));
    assert_eq!(call.t.rootIndex, U256::from(3));
    assert_eq!(call.e.deadline, 99);
    assert_eq!(call.e.ciphertext1.as_ref(), &[0xbb]);
}

// ------------------------------------------------------------------ the second source (B5f)

/// A local fake of the second source's endpoint (no public network): answers every request with
/// the current body (empty: HTTP 503), counts the requests and keeps the last request line.
struct FakeApi {
    url: String,
    hits: std::sync::Arc<std::sync::atomic::AtomicU32>,
    body: std::sync::Arc<std::sync::Mutex<String>>,
    line: std::sync::Arc<std::sync::Mutex<String>>,
}

impl FakeApi {
    fn start() -> Self {
        use std::io::{BufRead, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/api/v3/simple/price", l.local_addr().unwrap());
        let (hits, body, line) = (std::sync::Arc::default(), std::sync::Arc::new(std::sync::Mutex::new(String::new())), std::sync::Arc::default());
        let api = FakeApi { url, hits, body, line };
        let (hits, body, line) = (api.hits.clone(), api.body.clone(), api.line.clone());
        std::thread::spawn(move || {
            for c in l.incoming() {
                let Ok(mut c) = c else { break };
                let mut r = std::io::BufReader::new(c.try_clone().unwrap());
                let mut first = String::new();
                let _ = r.read_line(&mut first);
                let mut h = String::new();
                while r.read_line(&mut h).is_ok_and(|n| n > 2) {
                    h.clear();
                }
                hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                *line.lock().unwrap() = first;
                let b = body.lock().unwrap().clone();
                let _ = if b.is_empty() {
                    write!(c, "HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                } else {
                    write!(c, "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{b}", b.len())
                };
            }
        });
        api
    }
    /// ETH and BTC at these USD prices, updated `age` seconds before NOW.
    fn prices(&self, eth: &str, btc: &str, age: u64) {
        *self.body.lock().unwrap() = format!(r#"{{"ethereum":{{"usd":{eth},"last_updated_at":{t}}},"bitcoin":{{"usd":{btc},"last_updated_at":{t}}}}}"#, t = NOW - age);
    }
    fn down(&self) {
        self.body.lock().unwrap().clear();
    }
    fn hits(&self) -> u32 {
        self.hits.load(std::sync::atomic::Ordering::SeqCst)
    }
}

fn checked_desk(api: &FakeApi) -> Desk {
    let mut d = Desk::new(cfg());
    d.check = Some(Box::new(CoinGecko::new(&api.url, &["ethereum".to_string(), "bitcoin".to_string()])));
    d
}

#[test]
fn the_second_source_agrees_within_the_pairs_spread() {
    let api = FakeApi::start();
    api.prices("2009.9", "50000", 30); // 0.495% over the feed's 2,000: inside 0.5%
    let (c, mut w) = (FakeChain::new(), house());
    let mut d = checked_desk(&api);
    let q = d.quote(&c, &mut w, CODE, &ask("pUSD", "pETH", "100000000"), NOW, "q1".into()).unwrap();
    // The mid is the feed's, not the second source's.
    assert_eq!(q.amount_out, 49_750_000_000_000_000);
    assert_eq!(q.prices[1].check, Some(("CoinGecko".to_string(), 30)));
    let j = d.quote_json(&q, "p00rpool1house");
    assert_eq!(j["prices"][1]["check"], json!({"source": "CoinGecko", "ageSecs": 30}));
    assert_eq!(j["prices"][0]["check"], Value::Null, "pUSD has no second source");
    assert_eq!(j["attribution"], "Powered by CoinGecko");
    assert!(!j.to_string().contains("2009"), "the second source's number is never shown: {j}");
    // One request for all ids, keyless, nothing else in it.
    let line = api.line.lock().unwrap().clone();
    assert!(line.starts_with("GET /api/v3/simple/price?ids=bitcoin,ethereum&vs_currencies=usd&include_last_updated_at=true "), "{line}");
    assert!(!line.to_lowercase().contains("key"));
    assert_eq!(d.info("h")["check"]["assets"], json!(["pBTC", "pETH"]));
}

#[test]
fn sources_that_disagree_beyond_the_bound_refuse() {
    let api = FakeApi::start();
    api.prices("2010.2", "50000", 30); // 0.51% over the feed
    let (c, mut w) = (FakeChain::new(), house());
    let mut d = checked_desk(&api);
    let e = d.quote(&c, &mut w, CODE, &ask("pUSD", "pETH", "100000000"), NOW, "a".into()).unwrap_err();
    assert_eq!(e, ("sources_disagree", "pETH".to_string()));
    // The bound is the pair's spread: with test zZEC it is 1.0%, so 0.51% passes.
    let q = d.quote(&c, &mut w, [1; 32], &ask("pETH", "tzZEC", "10000000000000000"), NOW, "b".into()).unwrap();
    assert_eq!(q.spread_bps, 100);
    assert_eq!(q.prices[0].check.as_ref().map(|c| c.0.as_str()), Some("CoinGecko"));
    // Below the feed too: |2,000 - 1,989.9| / 1,989.9 = 0.508%.
    api.prices("2000", "49751", 30); // BTC 0.5005% under its feed of 50,000: refused
    assert_eq!(d.quote(&c, &mut w, [2; 32], &ask("pUSD", "pBTC", "100000000"), NOW + 60, "c".into()).unwrap_err(), ("sources_disagree", "pBTC".to_string()));
    api.prices("2000", "49752", 30); // 0.4985%: quoted
    assert!(d.quote(&c, &mut w, [3; 32], &ask("pUSD", "pBTC", "100000000"), NOW + 120, "d".into()).is_ok());
    assert!(agree(U256::from(10_000u64), U256::from(10_050u64), 50) && !agree(U256::from(10_000u64), U256::from(10_051u64), 50));
    assert!(agree(U256::from(10_050u64), U256::from(10_000u64), 50), "symmetric");
}

#[test]
fn a_stale_or_absent_second_source_leaves_the_leg_unchecked() {
    let api = FakeApi::start();
    api.prices("3000", "50000", 301); // past 300 s: not counted, even though it disagrees
    let (c, mut w) = (FakeChain::new(), house());
    let mut d = checked_desk(&api);
    let q = d.quote(&c, &mut w, [1; 32], &ask("pUSD", "pETH", "100000000"), NOW, "a".into()).unwrap();
    assert_eq!(q.prices[1].check, None);
    assert_eq!(d.quote_json(&q, "h")["prices"][1]["check"], "unchecked: the second source is down or stale");
    assert_eq!(d.quote_json(&q, "h")["attribution"], Value::Null);
    // Once a minute at most: the next quote 10 s later asks nothing.
    assert_eq!(api.hits(), 1);
    d.quote(&c, &mut w, [2; 32], &ask("pUSD", "pETH", "100000000"), NOW + 10, "b".into()).unwrap();
    assert_eq!(api.hits(), 1);
    // A fresh, agreeing read a minute later; then the source goes down: the read counts until
    // it was fetched 120 s ago, and the failed poll backs off (2 minutes).
    api.prices("2001", "50000", 0);
    let q = d.quote(&c, &mut w, [3; 32], &ask("pUSD", "pETH", "100000000"), NOW + 60, "c".into()).unwrap();
    assert_eq!((api.hits(), q.prices[1].check.as_ref().map(|c| c.1)), (2, Some(60)));
    api.down();
    let q = d.quote(&c, &mut w, [4; 32], &ask("pUSD", "pETH", "100000000"), NOW + 121, "d".into()).unwrap();
    assert_eq!(api.hits(), 3);
    assert!(q.prices[1].check.is_some(), "fetched 61 s ago: still counts");
    let q = d.quote(&c, &mut w, [5; 32], &ask("pUSD", "pETH", "100000000"), NOW + 181, "e".into()).unwrap();
    assert_eq!(api.hits(), 3, "backing off");
    assert_eq!(q.prices[1].check, None, "fetched 121 s ago: unchecked, the feed alone prices");
    // A stale feed still refuses whatever the second source says (design §3 rule 1).
    c.feeds.borrow_mut().insert(feed_addr(4), fresh(2_000, 1_600));
    assert_eq!(d.quote(&c, &mut w, [6; 32], &ask("pUSD", "pETH", "100000000"), NOW + 190, "f".into()).unwrap_err().0, "stale_price");
}

#[test]
fn the_second_sources_answer_is_parsed_exactly() {
    let m = parse_coingecko(r#"{"ethereum":{"usd":1657.5,"last_updated_at":1764548580},"bitcoin":{"usd":59379,"last_updated_at":1764548581},"zcash":{"usd":1e-7,"last_updated_at":1},"x":{"usd":5}}"#).unwrap();
    assert_eq!(m["ethereum"], (U256::from(1_657_500_000_000_000_000_000u128), 1_764_548_580));
    assert_eq!(m["bitcoin"].0, U256::from(59_379u128 * E18));
    assert!(!m.contains_key("zcash") && !m.contains_key("x"), "malformed entries are left out");
    assert!(parse_coingecko("<html>").is_err());
    assert_eq!(parse_check_ids("pETH=ethereum, pBTC=bitcoin").unwrap()["pBTC"], "bitcoin");
    assert!(parse_check_ids("pETH=Ethereum&x=1").is_err());
}

#[test]
fn the_second_source_is_read_on_84532_only() {
    assert_eq!(check_url(84532, None).unwrap().as_deref(), Some(COINGECKO_URL));
    assert!(check_url(84532, Some("http://api.coingecko.com/api/v3/simple/price")).is_err(), "https only");
    assert!(check_url(84532, Some("https://127.0.0.1:9/x")).is_err(), "no fake source on 84532");
    assert_eq!(check_url(31337, None).unwrap(), None);
    assert!(check_url(31337, Some("http://127.0.0.1:9/x")).unwrap().is_some(), "a local fake server on anvil");
    assert!(check_url(31337, Some(COINGECKO_URL)).is_err(), "no public network from a local chain");
    for chain in [11155111, 8453, 1] {
        assert_eq!(check_url(chain, None).unwrap(), None, "{chain}");
        assert!(check_url(chain, Some(COINGECKO_URL)).is_err(), "{chain}");
    }
}

// ------------------------------------------------------------------ the house's seed (B5f)

fn tmp(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("p00r-swapdesk-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn the_house_seed_is_encrypted_off_the_local_chains() {
    let d = tmp("seed");
    let seed: Vec<u8> = (0..64u8).collect();
    let hexed = format!("0x{}", alloy_primitives::hex::encode(&seed));
    std::fs::write(d.join("pw"), "a test password\n").unwrap();
    std::fs::write(d.join("wrong"), "another password").unwrap();
    let v = crate::evmkey::encrypt_secret(&seed, &d.join("pw")).unwrap();
    std::fs::write(d.join("seed.json"), v.to_string()).unwrap();
    std::fs::write(d.join("seed.hex"), format!("{hexed}\n")).unwrap();
    assert!(!std::fs::read_to_string(d.join("seed.json")).unwrap().contains(&hexed[2..]));
    let env = |pairs: Vec<(&'static str, std::path::PathBuf)>| move |k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, p)| p.display().to_string());
    let ks = env(vec![("SWAPDESK_SEED_KEYSTORE", d.join("seed.json")), ("KEYSTORE_PASSWORD_FILE", d.join("pw"))]);
    for chain in [84532, 11155111, 31337] {
        assert_eq!(*house_seed(chain, &ks).unwrap(), hexed, "{chain}");
    }
    let cred = env(vec![("SWAPDESK_SEED_KEYSTORE", d.join("seed.json")), ("CREDENTIALS_DIRECTORY", d.clone())]);
    std::fs::copy(d.join("pw"), d.join("keystore-password")).unwrap();
    assert_eq!(*house_seed(84532, &cred).unwrap(), hexed, "systemd's credential");
    let bad = env(vec![("SWAPDESK_SEED_KEYSTORE", d.join("seed.json")), ("KEYSTORE_PASSWORD_FILE", d.join("wrong"))]);
    assert!(house_seed(84532, &bad).is_err());
    let nopw = env(vec![("SWAPDESK_SEED_KEYSTORE", d.join("seed.json"))]);
    assert!(format!("{:#}", house_seed(84532, &nopw).unwrap_err()).contains("KEYSTORE_PASSWORD_FILE"));
    // A plain seed file: the local chains only.
    let plain = env(vec![("SWAPDESK_SEED_FILE", d.join("seed.hex"))]);
    assert_eq!(*house_seed(31337, &plain).unwrap(), hexed);
    assert_eq!(*house_seed(31338, &plain).unwrap(), hexed);
    for chain in [84532, 11155111, 8453] {
        let e = format!("{:#}", house_seed(chain, &plain).unwrap_err());
        assert!(e.contains("SWAPDESK_SEED_KEYSTORE"), "{chain}: {e}");
    }
    let both = env(vec![("SWAPDESK_SEED_KEYSTORE", d.join("seed.json")), ("SWAPDESK_SEED_FILE", d.join("seed.hex"))]);
    assert!(house_seed(31337, &both).is_err());
    assert!(house_seed(31337, &env(vec![])).is_err());
    std::fs::write(d.join("short.hex"), "0x1234").unwrap();
    assert!(house_seed(31337, &env(vec![("SWAPDESK_SEED_FILE", d.join("short.hex"))])).is_err());
    std::fs::remove_dir_all(&d).unwrap();
}

// ------------------------------------------------------------------ open quotes across a restart (B5f)

fn store(dir: &std::path::Path) -> Store {
    Store::new(dir.join("swapdesk.p00rs"), crate::journal::Sealer::sim_fixture(ME, "swapdesk"), 31337, POOL)
}

fn stored_desk(dir: &std::path::Path) -> Desk {
    let mut d = Desk::new(cfg());
    d.attach(store(dir)).unwrap();
    d
}

#[test]
fn an_open_quote_survives_a_restart_and_settles() {
    let dir = tmp("restart");
    let (c, mut w) = (FakeChain::new(), house());
    let mut d = stored_desk(&dir);
    let q = d.quote(&c, &mut w, CODE, &ask("pUSD", "pETH", "100000000"), NOW, "q1".into()).unwrap();
    drop(d); // the desk stops
    // The visitor's payment lands while it is down.
    let tx = B256::repeat_byte(1);
    c.transfer(tx, 500, NOW + 60);
    w.notes.push((2, 100_000_000, 501, false));
    let mut d = stored_desk(&dir);
    let (payout, late, got) = d.settle(&c, &mut w, CODE, "q1", tx, NOW + 70, [7; 96]).unwrap();
    assert!(!late, "paid in B at the quoted rate");
    assert_eq!(got, q);
    assert_eq!(payout, B256::repeat_byte(0xAB));
    assert_eq!((w.asked[0]["asset"].as_u64(), w.asked[0]["amount"].as_str(), w.asked[0]["to"].as_str()), (Some(4), Some("49750000000000000"), Some(PAY_TO)));
    drop(d);
    // Restarted again: the payment is used, the swap is counted and listed.
    let mut d = stored_desk(&dir);
    assert_eq!(d.recent.len(), 1);
    d.quote(&c, &mut w, CODE, &ask("pUSD", "pETH", "100000000"), NOW + 80, "q2".into()).unwrap();
    assert_eq!(d.settle(&c, &mut w, CODE, "q2", tx, NOW + 81, [7; 96]).unwrap_err(), "payment_not_found");
    assert_eq!(d.visitors[&CODE].swaps, 1);
    // Sealed: no quote id, address or amount in the file; another key does not open it.
    let raw = std::fs::read_to_string(dir.join("swapdesk.p00rs")).unwrap();
    assert!(!raw.contains("q2") && !raw.contains(PAY_TO) && !raw.contains("49750000000000000"));
    let mut other = Desk::new(cfg());
    let wrong = Store::new(dir.join("swapdesk.p00rs"), crate::journal::Sealer::sim_fixture(Address::repeat_byte(1), "swapdesk"), 31337, POOL);
    assert!(other.attach(wrong).is_err(), "another key");
    let other_pool = Store::new(dir.join("swapdesk.p00rs"), crate::journal::Sealer::sim_fixture(ME, "swapdesk"), 31337, Address::repeat_byte(2));
    assert!(Desk::new(cfg()).attach(other_pool).is_err(), "another pool");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_late_payment_after_a_restart_is_paid_back_in_a() {
    let dir = tmp("late");
    let (c, mut w) = (FakeChain::new(), house());
    stored_desk(&dir).quote(&c, &mut w, CODE, &ask("pUSD", "pETH", "100000000"), NOW, "q1".into()).unwrap();
    let tx = B256::repeat_byte(1);
    c.transfer(tx, 500, NOW + 3_600);
    w.notes.push((2, 100_000_000, 500, false));
    let (_, late, _) = stored_desk(&dir).settle(&c, &mut w, CODE, "q1", tx, NOW + 3_700, [7; 96]).unwrap();
    assert!(late);
    assert_eq!((w.asked[0]["asset"].as_u64(), w.asked[0]["amount"].as_str()), (Some(2), Some("100000000")));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_store_keeps_the_limits_and_drops_what_is_past_retention() {
    let dir = tmp("retain");
    let (c, mut w) = (FakeChain::new(), house());
    let mut d = stored_desk(&dir);
    d.cfg.limits.swaps_day = 1;
    let tx = B256::repeat_byte(1);
    c.transfer(tx, 500, NOW + 10);
    w.notes.push((2, 10_000_000, 500, false));
    d.quote(&c, &mut w, CODE, &ask("pUSD", "pBTC", "10000000"), NOW, "q1".into()).unwrap();
    d.settle(&c, &mut w, CODE, "q1", tx, NOW + 11, [0; 96]).unwrap();
    d.quote(&c, &mut w, [1; 32], &ask("pUSD", "pBTC", "10000000"), NOW + 20, "open".into()).unwrap();
    drop(d);
    let mut d = stored_desk(&dir);
    d.cfg.limits.swaps_day = 1;
    assert_eq!(d.quote(&c, &mut w, CODE, &ask("pUSD", "pBTC", "10000000"), NOW + 30, "q2".into()).unwrap_err().0, "swaps_limit", "a restart does not reset the day's limits");
    assert!(d.quotes.contains_key("open") && d.used.contains_key(&500));
    // Four days past the open quote's expiry (chain time NOW + 120), the next write drops it; the
    // used payment (block time NOW + 10) goes a quote's life later.
    d.save(NOW + 120 + RETAIN_SECS).unwrap();
    assert!(d.quotes.contains_key("open"), "at the edge: kept");
    d.save(NOW + 120 + RETAIN_SECS + 1).unwrap();
    assert!(!d.quotes.contains_key("open"));
    assert!(d.used.contains_key(&500), "a payment is kept a quote's life longer");
    d.save(NOW + 10 + RETAIN_SECS + 120 + 1).unwrap();
    assert!(d.used.is_empty() && d.visitors.is_empty());
    drop(d);
    let d = stored_desk(&dir);
    assert!(d.quotes.is_empty() && d.used.is_empty(), "compacted on disk too");
    assert_eq!(d.recent.len(), 1, "the explorer's demo swaps stay");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_payment_mined_before_the_quote_settles_nothing() {
    let (c, mut w) = (FakeChain::new(), house());
    let mut d = Desk::new(cfg());
    let tx = B256::repeat_byte(1);
    c.transfer(tx, 500, NOW - 1);
    w.notes.push((2, 100_000_000, 500, false));
    d.quote(&c, &mut w, CODE, &ask("pUSD", "pETH", "100000000"), NOW, "q1".into()).unwrap();
    assert_eq!(d.settle(&c, &mut w, CODE, "q1", tx, NOW + 1, [0; 96]).unwrap_err(), "payment_before_quote");
    assert!(c.sent.borrow().is_empty());
}

#[test]
fn a_quote_that_cannot_be_kept_is_not_given() {
    let dir = tmp("nostore");
    let (c, mut w) = (FakeChain::new(), house());
    let mut d = Desk::new(cfg());
    d.attach(Store::new(dir.join("sub").join("swapdesk.p00rs"), crate::journal::Sealer::sim_fixture(ME, "swapdesk"), 31337, POOL)).unwrap();
    // Then the store's directory turns out to be a file: every write fails.
    std::fs::write(dir.join("sub"), "x").unwrap();
    assert_eq!(d.quote(&c, &mut w, CODE, &ask("pUSD", "pETH", "100000000"), NOW, "q1".into()).unwrap_err().0, "store_failed");
    assert!(d.quotes.is_empty() && d.visitors[&CODE].open.is_none());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_payment_without_a_quote_is_refunded_by_hand() {
    let dir = tmp("refund");
    let (c, mut w) = (FakeChain::new(), house());
    let mut d = stored_desk(&dir);
    let tx = B256::repeat_byte(1);
    assert_eq!(d.refund(&c, &mut w, tx, PAY_TO, NOW, [0; 96]).unwrap_err(), "tx_not_found");
    c.transfer(tx, 500, NOW + 10);
    assert_eq!(d.refund(&c, &mut w, tx, PAY_TO, NOW, [0; 96]).unwrap_err(), "payment_not_found");
    w.notes.push((3, 123_456, 501, false));
    assert_eq!(d.refund(&c, &mut w, tx, "0xabc", NOW, [0; 96]).unwrap_err(), "bad_pay_to");
    let (_, sym, amount) = d.refund(&c, &mut w, tx, PAY_TO, NOW + 20, [0; 96]).unwrap();
    assert_eq!((sym.as_str(), amount), ("pBTC", 123_456));
    assert_eq!((w.asked[0]["asset"].as_u64(), w.asked[0]["amount"].as_str(), w.asked[0]["to"].as_str()), (Some(3), Some("123456"), Some(PAY_TO)));
    assert_eq!(d.recent[0]["refund"], true);
    drop(d);
    // Once only, across a restart; and the refunded payment settles no quote.
    let mut d = stored_desk(&dir);
    assert_eq!(d.refund(&c, &mut w, tx, PAY_TO, NOW + 30, [0; 96]).unwrap_err(), "already_used");
    d.quote(&c, &mut w, CODE, &ask("pBTC", "pUSD", "100000"), NOW, "q1".into()).unwrap();
    assert_eq!(d.settle(&c, &mut w, CODE, "q1", tx, NOW + 31, [0; 96]).unwrap_err(), "payment_not_found");
    // A payment a quote settled is not refunded.
    let tx2 = B256::repeat_byte(2);
    c.transfer(tx2, 600, NOW + 40);
    w.notes.push((3, 100_000, 600, false));
    d.settle(&c, &mut w, CODE, "q1", tx2, NOW + 41, [0; 96]).unwrap();
    assert_eq!(d.refund(&c, &mut w, tx2, PAY_TO, NOW + 50, [0; 96]).unwrap_err(), "already_used");
    std::fs::remove_dir_all(&dir).unwrap();
}

// ------------------------------------------------------------------ ZEC from Base mainnet (B5g)

/// Chainlink's ZEC/USD proxy on Base mainnet, as Chainlink's directory lists it
/// (https://reference-data-directory.vercel.app/feeds-ethereum-mainnet-base-1.json, read 2026-12-02).
const ZEC_FEED: &str = "0x69e5BC4988a9AF30Ec827C5609c0D41028446ec0";
/// Its heartbeat (24 h) plus 30 minutes.
const ZEC_MAX_AGE: u64 = 88_200;

fn zec_cfg(rpcs: &[&str]) -> Config {
    let mut c = cfg();
    let sources = parse_sources(&format!("tzZEC=mainnet-feed:{ZEC_FEED}:{ZEC_MAX_AGE}:ZEC,pUSD=usd:1,pBTC=feed:{}:1500,pETH=feed:{}:1500", feed_addr(3), feed_addr(4))).unwrap();
    c.assets = parse_assets("tzZEC:1:8,pUSD:2:6,pBTC:3:8,pETH:4:18", &sources).unwrap();
    c.feed_rpcs = rpcs.iter().map(|s| s.to_string()).collect();
    c
}

/// A fake of the mainnet feed (no network): ZEC/USD at 18 decimals as the directory lists it;
/// counts reads; `fail` makes the reads fail (as RPCs that are down, or that differ).
struct FakeRemote {
    desc: String,
    read: FeedRead,
    reads: std::rc::Rc<std::cell::Cell<u32>>,
    fail: std::rc::Rc<std::cell::Cell<u8>>,
}

const FAIL_DOWN: u8 = 1;
const FAIL_DISAGREE: u8 = 2;
const ROUND: u128 = 18_446_744_073_709_560_611;

fn zec_read(usd_milli: i128, updated: u64) -> FeedRead {
    FeedRead { decimals: 18, round: ROUND, answer: I256::try_from(usd_milli * 1_000_000_000_000_000).unwrap(), updated_at: U256::from(updated), answered_in: ROUND }
}

impl RemoteFeeds for FakeRemote {
    fn description(&mut self, _: Address) -> Result<String> {
        Ok(self.desc.clone())
    }
    fn read(&mut self, _: Address) -> Result<FeedRead> {
        self.reads.set(self.reads.get() + 1);
        match self.fail.get() {
            FAIL_DOWN => Err(crate::rpc::Unavailable("1 of 2 sources answered".into()).into()),
            FAIL_DISAGREE => Err(crate::rpc::Disagree("sources [1] differ from source 0".into()).into()),
            _ => Ok(self.read),
        }
    }
}

#[test]
fn a_mainnet_feed_parses_and_is_labelled() {
    let s = parse_sources(&format!("tzZEC=mainnet-feed:{ZEC_FEED}:{ZEC_MAX_AGE}:ZEC")).unwrap();
    assert_eq!(s["tzZEC"], Source::Mainnet { addr: ZEC_FEED.parse().unwrap(), max_age: ZEC_MAX_AGE, base: "ZEC".into() });
    assert!(parse_sources(&format!("tzZEC=mainnet-feed:{ZEC_FEED}:{ZEC_MAX_AGE}")).is_err(), "the base asset is named");
    assert!(parse_sources(&format!("tzZEC=mainnet-feed:{ZEC_FEED}:{ZEC_MAX_AGE}:zec")).is_err());
    assert!(parse_sources(&format!("tzZEC=mainnet-feed:{ZEC_FEED}:0:ZEC")).is_err());
    assert_eq!(Source::mainnet_label("ZEC"), "Chainlink ZEC/USD (Base mainnet)");
}

#[test]
fn a_test_price_is_for_the_local_chains_only() {
    let mut c = cfg();
    let s = parse_sources("tzZEC=test:828.34,pUSD=usd:1,pBTC=usd:1,pETH=usd:1").unwrap();
    c.assets = parse_assets("tzZEC:1:8,pUSD:2:6,pBTC:3:8,pETH:4:18", &s).unwrap();
    for chain in LOCAL_CHAINS {
        assert!(check_sources(chain, &c, false).is_ok());
    }
    for chain in [84532, 11155111] {
        let e = check_sources(chain, &c, true).unwrap_err().to_string();
        assert!(e.contains("local chains only"), "{e}");
    }
    assert!(check_sources(84532, &cfg(), false).is_ok(), "feeds and usd:1 on 84532");
}

#[test]
fn the_mainnet_feed_is_read_on_84532_only_from_two_https_rpcs_over_the_private_route() {
    let two = ["https://mainnet.base.org", "https://base-rpc.publicnode.com"];
    assert!(check_sources(84532, &zec_cfg(&two), true).is_ok());
    assert!(check_sources(84532, &zec_cfg(&two), false).is_err(), "never a direct route");
    assert!(check_sources(84532, &zec_cfg(&two[..1]), true).is_err(), "two RPCs at least");
    assert!(check_sources(84532, &zec_cfg(&[two[0], two[0]]), true).is_err(), "each RPC once");
    let mut c = zec_cfg(&two);
    c.feed_min_agree = 1;
    assert!(check_sources(84532, &c, true).is_err(), "two must agree");
    c.feed_min_agree = 3;
    assert!(check_sources(84532, &c, true).is_err(), "no more than the RPCs");
    assert!(check_sources(84532, &zec_cfg(&["http://mainnet.base.org", two[1]]), true).is_err(), "https only");
    assert!(check_sources(84532, &zec_cfg(&["https://127.0.0.1:9", two[1]]), true).is_err(), "no fake on 84532");
    for chain in [11155111, 8453, 1] {
        assert!(check_sources(chain, &zec_cfg(&two), true).is_err(), "{chain}");
    }
    assert!(check_sources(31337, &zec_cfg(&["http://127.0.0.1:9", "http://127.0.0.1:10"]), false).is_ok(), "a loopback fake on anvil");
    assert!(check_sources(31337, &zec_cfg(&two), true).is_err(), "no public network from a local chain");
}

type Counter<T> = std::rc::Rc<std::cell::Cell<T>>;

fn zec_desk(read: FeedRead) -> (Desk, Counter<u32>, Counter<u8>) {
    let mut d = Desk::new(zec_cfg(&["http://127.0.0.1:9", "http://127.0.0.1:10"]));
    let (reads, fail) = (Counter::default(), Counter::default());
    d.remote = Some(Box::new(FakeRemote { desc: "ZEC / USD".into(), read, reads: reads.clone(), fail: fail.clone() }));
    (d, reads, fail)
}

#[test]
fn a_fresh_mainnet_feed_quotes_zec_labelled_with_its_age() {
    // 791.973 USD, updated 1,818 s before host time (as read on 2026-12-02).
    let (mut d, reads, _) = zec_desk(zec_read(791_973, NOW - 1_818));
    let (c, mut w) = (FakeChain::new(), house());
    let q = d.quote(&c, &mut w, CODE, &ask("pUSD", "tzZEC", "50000000"), NOW, "z1".into()).unwrap();
    // 50 pUSD at 791.973 a ZEC, less 1.0%: floor(50 x 0.99 / 791.973 x 10^8) base units.
    assert_eq!(q.amount_out, 6_250_213);
    assert_eq!(q.spread_bps, 100);
    let j = d.quote_json(&q, "p00rpool1house");
    assert_eq!(j["prices"][1]["source"], "Chainlink ZEC/USD (Base mainnet)");
    assert_eq!(j["prices"][1]["ageSecs"], 1_818);
    assert_eq!(j["prices"][1]["usd"], "791.97");
    let info = d.info("h");
    assert!(info["assets"][0]["source"].as_str().unwrap().starts_with(&format!("Chainlink ZEC/USD (Base mainnet) {}", ZEC_FEED.parse::<Address>().unwrap())), "{info}");
    // One read serves the next 30 s; the age still counts from the round.
    let q = d.quote(&c, &mut w, [1; 32], &ask("tzZEC", "pUSD", "10000000"), NOW + 29, "z2".into()).unwrap();
    assert_eq!((reads.get(), q.prices[0].age), (1, Some(1_847)));
    d.quote(&c, &mut w, [2; 32], &ask("tzZEC", "pUSD", "10000000"), NOW + 30, "z3".into()).unwrap();
    assert_eq!(reads.get(), 2);
}

#[test]
fn a_mainnet_feed_past_its_heartbeat_and_margin_is_refused() {
    let (c, mut w) = (FakeChain::new(), house());
    let (mut d, _, _) = zec_desk(zec_read(791_973, NOW - ZEC_MAX_AGE));
    assert!(d.quote(&c, &mut w, CODE, &ask("pUSD", "tzZEC", "50000000"), NOW, "a".into()).is_ok());
    let (mut d, _, _) = zec_desk(zec_read(791_973, NOW - ZEC_MAX_AGE - 1));
    assert_eq!(d.quote(&c, &mut w, CODE, &ask("pUSD", "tzZEC", "50000000"), NOW, "b".into()).unwrap_err(), ("stale_price", "tzZEC".to_string()));
    // The existing round checks hold: an unfinished round, a zero answer, a time ahead of us.
    let mut f = zec_read(791_973, NOW - 10);
    f.answered_in = f.round - 1;
    let (mut d, _, _) = zec_desk(f);
    assert_eq!(d.quote(&c, &mut w, CODE, &ask("pUSD", "tzZEC", "50000000"), NOW, "c".into()).unwrap_err().0, "stale_price");
    let (mut d, _, _) = zec_desk(zec_read(0, NOW - 10));
    assert_eq!(d.quote(&c, &mut w, CODE, &ask("pUSD", "tzZEC", "50000000"), NOW, "d".into()).unwrap_err().0, "bad_price");
    let (mut d, _, _) = zec_desk(zec_read(791_973, NOW + FUTURE_SKEW + 1));
    assert_eq!(d.quote(&c, &mut w, CODE, &ask("pUSD", "tzZEC", "50000000"), NOW, "e".into()).unwrap_err().0, "bad_price");
}

#[test]
fn mainnet_rpcs_that_fail_or_disagree_refuse_and_back_off() {
    let (c, mut w) = (FakeChain::new(), house());
    let (mut d, reads, fail) = zec_desk(zec_read(791_973, NOW - 100));
    fail.set(FAIL_DISAGREE);
    assert_eq!(d.quote(&c, &mut w, CODE, &ask("pUSD", "tzZEC", "50000000"), NOW, "a".into()).unwrap_err(), ("sources_disagree", "tzZEC".to_string()));
    fail.set(FAIL_DOWN);
    assert_eq!(d.quote(&c, &mut w, [1; 32], &ask("pUSD", "tzZEC", "50000000"), NOW + 1, "b".into()).unwrap_err().0, "no_price");
    assert_eq!(reads.get(), 1, "a failed read waits 5 s before the next");
    fail.set(0);
    assert_eq!(d.quote(&c, &mut w, [2; 32], &ask("pUSD", "tzZEC", "50000000"), NOW + 4, "c".into()).unwrap_err().0, "no_price");
    assert!(d.quote(&c, &mut w, [3; 32], &ask("pUSD", "tzZEC", "50000000"), NOW + 5, "d".into()).is_ok());
    assert_eq!(reads.get(), 2);
    // Pairs without ZEC never read it.
    d.quote(&c, &mut w, [4; 32], &ask("pUSD", "pETH", "100000000"), NOW + 100, "e".into()).unwrap();
    assert_eq!(reads.get(), 2);
}

#[test]
fn the_start_checks_the_feeds_description() {
    let c = zec_cfg(&["http://127.0.0.1:9", "http://127.0.0.1:10"]);
    let mk = |desc: &str| FakeRemote { desc: desc.into(), read: zec_read(791_973, NOW - 1_818), reads: Counter::default(), fail: Counter::default() };
    let lines = verify_remote(&c, &mut mk("ZEC / USD"), NOW).unwrap();
    assert_eq!(lines, vec!["tzZEC Chainlink ZEC/USD (Base mainnet) (18 decimals, latest round 1818 s old)".to_string()]);
    assert!(verify_remote(&c, &mut mk("ETH / USD"), NOW).unwrap_err().to_string().contains("describes itself as \"ETH / USD\""));
    let mut bad = mk("ZEC / USD");
    bad.read.decimals = 19;
    assert!(verify_remote(&c, &mut bad, NOW).is_err());
    assert!(verify_remote(&cfg(), &mut mk("anything"), NOW).unwrap().is_empty(), "no mainnet feed: nothing to check");
}

type RpcState = std::sync::Arc<std::sync::Mutex<(u64, String, i128, u64)>>;

/// A fake Base mainnet JSON-RPC on loopback (no public network): `eth_chainId`, `eth_blockNumber`
/// and `eth_call` of the aggregator's `description()`, `decimals()` and `latestRoundData()`.
struct FakeRpc {
    url: String,
    state: RpcState,
}

fn fake_rpc_answer(q: &Value, st: &RpcState) -> Value {
    let (chain, desc, usd, updated) = st.lock().unwrap().clone();
    let word = |v: U256| alloy_primitives::hex::encode(v.to_be_bytes::<32>());
    match q["method"].as_str().unwrap_or("") {
        "eth_chainId" => json!(format!("{chain:#x}")),
        "eth_blockNumber" => json!("0x64"),
        "eth_call" => {
            let data = q["params"][0]["data"].as_str().or(q["params"][0]["input"].as_str()).unwrap_or("").to_string();
            match &data[..10.min(data.len())] {
                "0x7284e416" => {
                    let mut b = desc.as_bytes().to_vec();
                    b.resize(desc.len().div_ceil(32) * 32, 0);
                    json!(format!("0x{}{}{}", word(U256::from(32)), word(U256::from(desc.len())), alloy_primitives::hex::encode(b)))
                }
                "0x313ce567" => json!(format!("0x{}", word(U256::from(18)))),
                "0xfeaf968c" => {
                    let a = I256::try_from(usd * 1_000_000_000_000_000).unwrap().into_raw();
                    let r = U256::from(ROUND);
                    json!(format!("0x{}{}{}{}{}", word(r), word(a), word(U256::from(updated)), word(U256::from(updated)), word(r)))
                }
                _ => Value::Null,
            }
        }
        _ => Value::Null,
    }
}

impl FakeRpc {
    /// Chain id, description, answer (18 decimals, in thousandths of a USD) and `updatedAt`.
    fn start(chain: u64, desc: &str, usd_milli: i128, updated: u64) -> Self {
        use std::io::{BufRead, Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", l.local_addr().unwrap());
        let state: RpcState = std::sync::Arc::new(std::sync::Mutex::new((chain, desc.to_string(), usd_milli, updated)));
        let st = state.clone();
        std::thread::spawn(move || {
            for c in l.incoming() {
                let Ok(mut c) = c else { break };
                let mut r = std::io::BufReader::new(c.try_clone().unwrap());
                let (mut line, mut len) = (String::new(), 0usize);
                while r.read_line(&mut line).is_ok_and(|n| n > 2) {
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap_or(0);
                    }
                    line.clear();
                }
                let mut body = vec![0u8; len];
                if r.read_exact(&mut body).is_err() {
                    continue;
                }
                let q: Value = serde_json::from_slice(&body).unwrap_or_default();
                let b = json!({"jsonrpc": "2.0", "id": q["id"], "result": fake_rpc_answer(&q, &st)}).to_string();
                let _ = write!(c, "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{b}", b.len());
            }
        });
        FakeRpc { url, state }
    }
}

#[test]
fn two_fake_mainnet_rpcs_agree_or_the_read_is_refused() {
    let t = NOW - 1_818;
    let (a, b) = (FakeRpc::start(8453, "ZEC / USD", 791_973, t), FakeRpc::start(8453, "ZEC / USD", 791_973, t));
    let urls = vec![a.url.clone(), b.url.clone()];
    let mut r = MainnetRpc::connect(&urls, 2).unwrap();
    let c = zec_cfg(&[&a.url, &b.url]);
    assert!(check_sources(31337, &c, false).is_ok());
    assert_eq!(verify_remote(&c, &mut r, NOW).unwrap().len(), 1);
    let f = r.read(ZEC_FEED.parse().unwrap()).unwrap();
    assert_eq!((f.decimals, f.updated_at), (18, U256::from(t)));
    assert_eq!(check_feed(&f, NOW, ZEC_MAX_AGE).unwrap(), (U256::from(791_973_000_000_000_000_000u128), 1_818));
    // A quote through the real reader.
    let mut d = Desk::new(c.clone());
    d.remote = Some(Box::new(r));
    let (ch, mut w) = (FakeChain::new(), house());
    let q = d.quote(&ch, &mut w, CODE, &ask("pUSD", "tzZEC", "50000000"), NOW, "r1".into()).unwrap();
    assert_eq!(q.prices[1].source, "Chainlink ZEC/USD (Base mainnet)");
    // One RPC answers another price: no read, refused as a disagreement.
    b.state.lock().unwrap().2 = 792_000;
    let mut r = MainnetRpc::connect(&urls, 2).unwrap();
    assert!(r.read(ZEC_FEED.parse().unwrap()).unwrap_err().downcast_ref::<crate::rpc::Disagree>().is_some());
    d.remote = Some(Box::new(r));
    assert_eq!(d.quote(&ch, &mut w, [1; 32], &ask("pUSD", "tzZEC", "50000000"), NOW + 60, "r2".into()).unwrap_err(), ("sources_disagree", "tzZEC".to_string()));
    // Another description: the start refuses.
    b.state.lock().unwrap().2 = 791_973;
    a.state.lock().unwrap().1 = "ZEC / ETH".into();
    let mut r = MainnetRpc::connect(&urls, 2).unwrap();
    assert!(verify_remote(&c, &mut r, NOW).is_err());
    // An RPC of another chain (Base's test network): refused at connect.
    let s = FakeRpc::start(84532, "ZEC / USD", 791_973, t);
    assert!(MainnetRpc::connect(&[a.url.clone(), s.url.clone()], 2).err().unwrap().to_string().contains("another chain id"));
    assert!(MainnetRpc::connect(&urls[..1], 1).is_err());
}

#[test]
fn the_84532_settings_price_zec_from_the_mainnet_feed_and_have_no_test_price() {
    let text = include_str!("../../../../config/swapdesk/basetest.env");
    let get = |k: &str| text.lines().find_map(|l| l.strip_prefix(&format!("{k}="))).map(str::to_string);
    let sources = parse_sources(&get("SWAPDESK_PRICES").unwrap()).unwrap();
    assert_eq!(sources["tzZEC"], Source::Mainnet { addr: ZEC_FEED.parse().unwrap(), max_age: ZEC_MAX_AGE, base: "ZEC".into() });
    assert!(!sources.values().any(|s| matches!(s, Source::Fixed { test: true, .. })));
    let mut c = cfg();
    c.assets = parse_assets("tzZEC:1:8,pUSD:2:6,pBTC:3:8,pETH:4:18", &sources).unwrap();
    c.feed_rpcs = get("SWAPDESK_FEED_RPCS").unwrap().split(',').map(str::to_string).collect();
    c.feed_min_agree = get("SWAPDESK_FEED_MIN_AGREE").unwrap().parse().unwrap();
    assert!(check_sources(DEMO_CHAIN, &c, true).is_ok());
    assert!(c.feed_rpcs.len() >= 3, "one RPC down still leaves two to agree");
    // DECISIONS 2026-12-05 "Spreads, the feed bound and Chainlink for the test stages": from the
    // backfilled week, ZEC 1.5% (was 1.0% from the 30-day history), ETH 0.7%, BTC 0.8% (were 0.5%).
    c.asset_spreads = parse_asset_spreads(&get("SWAPDESK_ASSET_SPREADS").unwrap(), &c.assets).unwrap();
    c.wide_bps = get("SWAPDESK_WIDE_SPREAD_BPS").unwrap().parse().unwrap();
    assert_eq!(c.asset_spreads, HashMap::from([("tzZEC".into(), 150), ("pETH".into(), 70), ("pBTC".into(), 80)]));
    assert_eq!(c.wide_bps, 150, "the wide tier mirrors tzZEC's spread");
    let pairs = [("pUSD", "tzZEC", 150), ("pETH", "tzZEC", 150), ("pBTC", "tzZEC", 150), ("pUSD", "pETH", 70), ("pUSD", "pBTC", 80), ("pETH", "pBTC", 80)];
    for (a, b, s) in pairs {
        assert_eq!((c.pair_spread(a, b), c.pair_spread(b, a)), (s, s), "{a}/{b}");
    }
    // The reference price's voters: built (no network until asked), every voter a separate feed
    // contract from each other and from the assets' own feeds (the anchors).
    let r = crate::refprice::from_env(DEMO_CHAIN, &get, true).unwrap().unwrap();
    let names: Vec<&str> = r.sources.iter().map(|s| s.name()).collect();
    assert_eq!(names, ["coinbase", "kraken", "chainlink-arb", "chainlink-op", "chainlink-polygon", "chainlink-eth"]);
    assert_eq!(r.min_agree, 3);
    assert!(r.check_distinct(&anchor_feeds(DEMO_CHAIN, &c)).is_ok());
    let feeds: Vec<(u64, Address)> = r.sources.iter().flat_map(|s| s.feeds()).collect();
    assert_eq!(feeds.len(), 11, "3 assets on Arbitrum, OP and Polygon; ETH and BTC on Ethereum");
    assert_eq!(feeds.iter().collect::<HashSet<_>>().len(), feeds.len());
    // Age limits: exchanges 60 s; each feed its heartbeat + margin; no ZEC voter on Ethereum (2%).
    let ages = |b: &str| r.sources.iter().map(|s| s.max_age(b)).collect::<Vec<_>>();
    assert_eq!(ages("ZEC"), [60, 60, 88_200, 88_200, 88_200, 0]);
    assert_eq!(ages("ETH"), [60, 60, 2_055, 1_500, 327, 3_900]);
    assert_eq!(ages("BTC"), [60, 60, 2_055, 1_500, 327, 3_900]);
}

#[test]
fn per_asset_spreads_take_the_larger_leg_and_bound_the_checks() {
    let mut c = cfg();
    // Unset: the two tiers as before.
    assert_eq!((c.pair_spread("pUSD", "pETH"), c.pair_spread("pUSD", "tzZEC")), (50, 100));
    c.asset_spreads = parse_asset_spreads("tzZEC=150,pETH=70,pBTC=80", &c.assets).unwrap();
    assert_eq!((c.pair_spread("pUSD", "pETH"), c.pair_spread("pETH", "pBTC"), c.pair_spread("tzZEC", "pBTC")), (70, 80, 150));
    assert!(parse_asset_spreads("pXYZ=10", &c.assets).is_err(), "not an asset");
    assert!(parse_asset_spreads("pETH=10000", &c.assets).is_err());
    assert!(parse_asset_spreads("pETH=10,pETH=20", &c.assets).is_err());
    assert!(parse_asset_spreads("pETH", &c.assets).is_err());
    let (ch, mut w) = (FakeChain::new(), house());
    let mut d = Desk::new(c);
    let q = d.quote(&ch, &mut w, CODE, &ask("pUSD", "pETH", "100000000"), NOW, "q1".into()).unwrap();
    assert_eq!(q.spread_bps, 70);
    // 100 pUSD at the fake's ETH price, less 0.7% (the 50 bps quote above gives 0.04975).
    assert_eq!(q.amount_out, 49_650_000_000_000_000);
    assert_eq!(d.info("p00rpool1house")["assets"].as_array().unwrap().iter().find(|a| a["symbol"] == "pETH").unwrap()["spreadBps"], 70);
}

// ------------------------------------------------------------------ the reference price and the maker (src/refprice.rs, src/maker.rs)

/// An exchange source whose reading the test sets (one asset voted: tzZEC).
struct Voter(&'static str, std::rc::Rc<RefCell<Option<(U256, u64)>>>);
impl PriceCheck for Voter {
    fn name(&self) -> &'static str {
        self.0
    }
    fn usd(&mut self, _: &str, _: u64) -> Option<(U256, u64)> {
        *self.1.borrow()
    }
}

fn milli(usd_milli: u128) -> U256 {
    U256::from(usd_milli) * U256::from(E18 / 1000)
}

type Voters = Vec<std::rc::Rc<RefCell<Option<(U256, u64)>>>>;

/// Four voters (Coinbase, Kraken, Binance, CoinGecko) around ZEC's 828 feed, 3 of 5 + the feed.
fn panel() -> (crate::refprice::Panel, Voters) {
    let names = ["coinbase", "kraken", "binance", "coingecko"];
    let vals = [829_000u128, 827_500, 828_400, 828_200];
    let cells: Voters = vals.iter().map(|v| std::rc::Rc::new(RefCell::new(Some((milli(*v), 5))))).collect();
    let sources: Vec<Box<dyn PriceCheck>> = names.iter().zip(&cells).map(|(n, c)| Box::new(Voter(n, c.clone())) as Box<dyn PriceCheck>).collect();
    let panel = crate::refprice::Panel { sources, bases: HashMap::from([("tzZEC".to_string(), "ZEC".to_string())]), min_agree: 3, halts: HashMap::new(), given: 0 };
    (panel, cells)
}

fn maker_policy() -> crate::maker::Policy {
    let a = cfg().assets;
    let pairs: &[(&str, &str)] = &[("MAKER_ACCEPT", "tzZEC:1:40,pUSD:0:20000"), ("MAKER_SPREAD_BPS", "30"), ("MAKER_SKEW_BPS", "10"), ("MAKER_MAX_QUOTE_USD", "500")];
    crate::maker::Policy::from_env(&a, &|k: &str| pairs.iter().find(|(x, _)| *x == k).map(|(_, v)| v.to_string())).unwrap()
}

/// A second maker beside the house: its own wallet (20 tzZEC in two notes, pUSD as given), its
/// policy, 30 s quotes and the reference.
fn maker_desk(pusd_notes: &[u128]) -> (Desk, FakeWallet, Voters) {
    let mut c = cfg();
    c.quote_secs = crate::maker::QUOTE_SECS;
    let mut d = Desk::new(c);
    let (p, cells) = panel();
    d.reference = Some(p);
    d.maker = Some(maker_policy());
    let mut notes = vec![(1u32, 1_000_000_000u128, 900u64, true), (1, 1_000_000_000, 901, true)];
    for (i, v) in pusd_notes.iter().enumerate() {
        notes.push((2, *v, 910 + i as u64, true));
    }
    (d, FakeWallet { notes, asked: vec![] }, cells)
}

#[test]
fn a_maker_quotes_beside_the_house_around_the_reference() {
    let c = FakeChain::new();
    let (mut house_desk, mut hw) = (Desk::new(cfg()), house());
    let (mut m, mut mw, _) = maker_desk(&[5_000_000_000, 5_000_000_000]);
    let h = house_desk.quote(&c, &mut hw, CODE, &ask("pUSD", "tzZEC", "50000000"), NOW, "h1".into()).unwrap();
    let q = m.quote(&c, &mut mw, CODE, &ask("pUSD", "tzZEC", "50000000"), NOW, "m1".into()).unwrap();
    // The house: the feed alone (828), 100 bps, 120 s, as before.
    assert_eq!((h.spread_bps, h.expires, h.prices[1].usd_e18), (100, NOW + 120, U256::from(828u128 * E18)));
    // The maker: the median of the feed and four sources (828.2), 30 s, its 30 bps skewed: it
    // holds pUSD half-way (want 0) and tzZEC a little under half (want 0.013): 30.13 -> 31.
    assert_eq!(q.prices[1].usd_e18, milli(828_200));
    assert!(q.prices[1].source.starts_with("reference: median of 5 fresh of 5 sources, 5 agreeing within 100 bps"), "{}", q.prices[1].source);
    assert_eq!((q.spread_bps, q.expires), (31, NOW + 30));
    assert_eq!(U256::from(q.amount_out), amount_out(50_000_000, U256::from(E18), 6, milli(828_200), 8, 31));
    assert!(q.amount_out > h.amount_out, "the maker's tighter spread pays the taker more");
    let info = m.info("p00rpool1maker");
    assert_eq!(info["maker"]["accepts"], json!(["pUSD", "tzZEC"]));
    assert_eq!(info["reference"]["sources"], json!(["feed", "coinbase", "kraken", "binance", "coingecko"]));
    assert_eq!(house_desk.info("h")["reference"], Value::Null);
}

#[test]
fn the_maker_halts_with_the_reference_while_the_feed_only_desk_quotes() {
    let c = FakeChain::new();
    let (mut house_desk, mut hw) = (Desk::new(cfg()), house());
    let (mut m, mut mw, cells) = maker_desk(&[5_000_000_000]);
    // Three exchange prices stale (past 60 s): the feed and one source left, 2 of 5.
    for cell in &cells[..3] {
        cell.borrow_mut().as_mut().unwrap().1 = 61;
    }
    let e = m.quote(&c, &mut mw, CODE, &ask("pUSD", "tzZEC", "50000000"), NOW, "m1".into()).unwrap_err();
    assert_eq!(e, ("reference_halt", "tzZEC: 2 of 5 sources agree (2 fresh), 3 needed".to_string()));
    assert!(house_desk.quote(&c, &mut hw, CODE, &ask("pUSD", "tzZEC", "50000000"), NOW, "h1".into()).is_ok(), "the house desk on its feed alone keeps quoting");
    // Fresh again, but three exchanges share one wrong price: the feed vetoes it.
    for cell in &cells {
        *cell.borrow_mut() = Some((milli(870_000), 5));
    }
    *cells[3].borrow_mut() = Some((milli(828_100), 5));
    let e = m.quote(&c, &mut mw, [1; 32], &ask("pUSD", "tzZEC", "50000000"), NOW + 10, "m2".into()).unwrap_err();
    assert_eq!(e, ("reference_halt", "tzZEC: the on-chain feed disagrees with the median".to_string()));
    // The feed stale: halted too, with that reason.
    for (cell, v) in cells.iter().zip([828_000u128, 828_100, 828_300, 827_900]) {
        *cell.borrow_mut() = Some((milli(v), 5));
    }
    c.feeds.borrow_mut().insert(feed_addr(1), fresh(828, 1_600));
    let e = m.quote(&c, &mut mw, [2; 32], &ask("pUSD", "tzZEC", "50000000"), NOW + 20, "m3".into()).unwrap_err();
    assert_eq!(e.1, "tzZEC: the on-chain feed is stale or missing");
    // Everything fresh: quotes again.
    c.feeds.borrow_mut().insert(feed_addr(1), fresh(828, 30));
    assert!(m.quote(&c, &mut mw, [3; 32], &ask("pUSD", "tzZEC", "50000000"), NOW + 30, "m4".into()).is_ok());
    let r = m.reference.as_ref().unwrap();
    assert_eq!((r.halts.get("too_few_agree"), r.halts.get("anchor_disagrees"), r.halts.get("anchor_stale"), r.given), (Some(&1), Some(&1), Some(&1), 1));
}

#[test]
fn the_maker_reuses_what_it_earns() {
    let c = FakeChain::new();
    // No pUSD at all to start.
    let (mut m, mut mw, _) = maker_desk(&[]);
    // A taker asks to sell tzZEC for pUSD: the maker has none to pay.
    assert_eq!(m.quote(&c, &mut mw, [7; 32], &ask("tzZEC", "pUSD", "5000000"), NOW, "x".into()).unwrap_err().0, "house_short");
    // A first taker pays 50 pUSD for tzZEC; the maker pays tzZEC from its own notes.
    m.quote(&c, &mut mw, CODE, &ask("pUSD", "tzZEC", "50000000"), NOW, "m1".into()).unwrap();
    let tx = B256::repeat_byte(1);
    c.transfer(tx, 500, NOW + 10);
    mw.notes.push((2, 50_000_000, 501, true));
    let (_, late, _) = m.settle(&c, &mut mw, CODE, "m1", tx, NOW + 11, [7; 96]).unwrap();
    assert!(!late);
    assert_eq!(mw.asked[0]["asset"], 1);
    // The 50 pUSD it earned is inventory at once: a second taker sells it 0.05 tzZEC for pUSD.
    let q = m.quote(&c, &mut mw, [8; 32], &ask("tzZEC", "pUSD", "5000000"), NOW + 12, "m2".into()).unwrap();
    let tx2 = B256::repeat_byte(2);
    c.transfer(tx2, 502, NOW + 20);
    mw.notes.push((1, 5_000_000, 503, true));
    m.settle(&c, &mut mw, [8; 32], "m2", tx2, NOW + 21, [7; 96]).unwrap();
    assert_eq!((mw.asked[1]["asset"].as_u64(), mw.asked[1]["amount"].as_str()), (Some(2), Some(q.amount_out.to_string().as_str())));
    // Its skew: short of pUSD (it holds 50 of 0..20,000), it charges more to pay pUSD out.
    assert!(q.spread_bps > 30, "{}", q.spread_bps);
}

#[test]
fn the_maker_keeps_to_its_accept_list_bounds_and_largest_quote() {
    let c = FakeChain::new();
    let (mut m, mut mw, _) = maker_desk(&[5_000_000_000, 5_000_000_000]);
    let mut t = NOW;
    let mut q = |m: &mut Desk, w: &mut FakeWallet, v: Value| {
        t += 10;
        m.quote(&c, w, CODE, &v, t, format!("q{t}")).map_err(|e| e.0)
    };
    assert_eq!(q(&mut m, &mut mw, ask("pUSD", "pETH", "100000000")), Err("not_accepted"));
    assert_eq!(q(&mut m, &mut mw, ask("pETH", "tzZEC", "10000000000000000")), Err("not_accepted"));
    // 600 pUSD: over its 500 USD largest quote (the desk's own limit is 1,000).
    assert_eq!(q(&mut m, &mut mw, ask("pUSD", "tzZEC", "600000000")), Err("too_large"));
    // pUSD held 10,000, a maximum of 10,040: taking 50 more is past it.
    let mut full = maker_policy();
    full.accept.get_mut("pUSD").unwrap().max = 10_040_000_000;
    m.maker = Some(full);
    assert_eq!(q(&mut m, &mut mw, ask("pUSD", "tzZEC", "50000000")), Err("inventory_full"));
    // tzZEC held 20 with a minimum of 19.99: paying ~0.06 is below it.
    let mut low = maker_policy();
    low.accept.get_mut("tzZEC").unwrap().min = 1_999_000_000;
    m.maker = Some(low);
    assert_eq!(q(&mut m, &mut mw, ask("pUSD", "tzZEC", "50000000")), Err("inventory_low"));
    m.maker = Some(maker_policy());
    assert!(q(&mut m, &mut mw, ask("pUSD", "tzZEC", "50000000")).is_ok());
}

// ------------------------------------------------------------------ the P2 split pool

/// A desk on the split pool with one open quote (q1: 100 pUSD for pETH) and the visitor's
/// payment: part 2's receipt, whose Transacted names the leaves (500, 501).
fn split_desk() -> (FakeChain, FakeWallet, Desk, B256) {
    let (c, mut w) = (FakeChain::new(), house());
    let mut d = Desk::new(cfg());
    d.split = Some(30);
    d.quote(&c, &mut w, CODE, &ask("pUSD", "pETH", "100000000"), NOW, "q1".into()).unwrap();
    let tx = B256::repeat_byte(1);
    c.transfer(tx, 500, NOW + 60);
    w.notes.push((2, 100_000_000, 501, false));
    (c, w, d, tx)
}

fn sels(c: &FakeChain) -> Vec<&'static str> {
    c.tried
        .borrow()
        .iter()
        .map(|s| match *s {
            s if s == IPrivatePoolV2Split::transactPart1Call::SELECTOR => "part1",
            s if s == IPrivatePoolV2Split::transactPart2Call::SELECTOR => "part2",
            s if s == ISplitPool::clearExpiredCall::SELECTOR => "clearExpired",
            _ => "other",
        })
        .collect()
}

#[test]
fn split_mode_reads_the_pool_or_the_setting() {
    assert_eq!(split_mode(None, Some(30)).unwrap(), Some(30));
    assert_eq!(split_mode(None, None).unwrap(), None);
    assert_eq!(split_mode(Some(""), Some(30)).unwrap(), Some(30));
    assert_eq!(split_mode(Some("1"), Some(30)).unwrap(), Some(30));
    assert!(split_mode(Some("1"), None).is_err(), "SWAPDESK_SPLIT=1 on a pool without LOCK_BLOCKS");
    assert!(split_mode(Some("0"), Some(30)).is_err(), "one transact on the split pool would revert SplitOnly");
    assert_eq!(split_mode(Some("0"), None).unwrap(), None);
    assert!(split_mode(Some("yes"), None).is_err());
}

#[test]
fn a_split_payout_sends_part_1_then_part_2_with_its_state() {
    let (c, mut w, mut d, tx) = split_desk();
    let (payout, late, _) = d.settle(&c, &mut w, CODE, "q1", tx, NOW + 61, [7; 96]).unwrap();
    assert!(!late);
    assert_eq!(sels(&c), ["part1", "part2"]);
    assert_eq!(w.asked.len(), 1);
    assert_eq!(w.asked[0]["split"], true, "the wallet proves for the split pool");
    let sent = c.sent.borrow();
    let p1 = IPrivatePoolV2Split::transactPart1Call::abi_decode(&sent[0].1).unwrap();
    let p2 = IPrivatePoolV2Split::transactPart2Call::abi_decode(&sent[1].1).unwrap();
    assert_eq!((p1.h.executor, p2.e.executor), (ME, ME), "both parts from the desk's own key");
    assert_eq!(p2.state.to_vec(), split_state(), "part 2 carries part1State's answer");
    assert_eq!(p1.t.proof[0], 1);
    assert_eq!(p2.t.proof[0], 2);
    assert_eq!(payout, B256::repeat_byte(0xD2), "the payout is part 2 (the one that lands it)");
    assert_eq!(d.recent[0]["payout"], payout.to_string());
    assert_eq!(d.recent[0]["payoutPart1"], B256::repeat_byte(0xC1).to_string());
    assert_eq!(d.split_retries, 0);
}

#[test]
fn a_split_payout_that_missed_the_lock_clears_it_and_goes_again_with_a_fresh_proof() {
    let (c, mut w, mut d, tx) = split_desk();
    c.jump_after_part1.set(1); // the head passes the lock before part 2 is tried
    let (payout, _, _) = d.settle(&c, &mut w, CODE, "q1", tx, NOW + 61, [7; 96]).unwrap();
    assert_eq!(sels(&c), ["part1", "clearExpired", "part1", "part2"]);
    let sent = c.sent.borrow();
    // clearExpired names the first part 1's TransactBegun, after its last block.
    let first = IPrivatePoolV2Split::transactPart1Call::abi_decode(&sent[0].1).unwrap();
    let clear = ISplitPool::clearExpiredCall::abi_decode(&sent[1].1).unwrap();
    assert_eq!(clear.key, alloy_primitives::keccak256(&first.t.proof));
    assert_eq!((clear.nf0, clear.nf1), (U256::from(1), U256::from(2)));
    assert_eq!(clear.stateHash, alloy_primitives::keccak256(split_state()));
    assert!(c.head.get() > clear.until.to::<u64>());
    // A fresh proof: proved twice, with other entropy (the fake's proof carries its first byte).
    assert_eq!(w.asked.len(), 2);
    let again = IPrivatePoolV2Split::transactPart1Call::abi_decode(&sent[2].1).unwrap();
    assert_eq!(first.t.proof[1], 7);
    assert_ne!(again.t.proof, first.t.proof, "a fresh proof: a new key");
    assert_eq!(payout, B256::repeat_byte(0xD4));
    assert_eq!(d.split_retries, 1);
    assert_eq!(d.recent[0]["payoutPart1"], B256::repeat_byte(0xC3).to_string());
}

#[test]
fn a_part_2_that_fails_once_is_tried_again_within_the_lock() {
    let (c, mut w, mut d, tx) = split_desk();
    c.part2_fail.set(1);
    d.settle(&c, &mut w, CODE, "q1", tx, NOW + 61, [7; 96]).unwrap();
    assert_eq!(sels(&c), ["part1", "part2", "part2"]);
    assert_eq!(w.asked.len(), 1);
    assert_eq!(d.split_retries, 0);
}

#[test]
fn a_split_payout_that_misses_twice_pays_nothing_and_frees_the_payment() {
    let (c, mut w, mut d, tx) = split_desk();
    c.jump_after_part1.set(2);
    assert_eq!(d.settle(&c, &mut w, CODE, "q1", tx, NOW + 61, [7; 96]).unwrap_err(), "payout_failed");
    assert_eq!(sels(&c), ["part1", "clearExpired", "part1"], "one retry only");
    // The payment is free again: the visitor settles once more and is paid.
    d.settle(&c, &mut w, CODE, "q1", tx, NOW + 70, [8; 96]).unwrap();
    assert_eq!(sels(&c)[3..], ["part1", "part2"]);
}

#[test]
fn a_part_2_that_landed_without_a_reply_is_never_paid_again() {
    let (c, mut w, mut d, tx) = split_desk();
    c.part2_fail.set(2);
    c.spent.set(true); // the nullifiers read spent: part 2 landed after all
    assert_eq!(d.settle(&c, &mut w, CODE, "q1", tx, NOW + 61, [7; 96]).unwrap_err(), "payout_unconfirmed");
    assert_eq!(sels(&c), ["part1", "part2", "part2"], "no clearExpired, no second proof");
    // The payment stays used: no second payout for it.
    c.spent.set(false);
    assert_eq!(d.settle(&c, &mut w, CODE, "q1", tx, NOW + 62, [7; 96]).unwrap_err(), "payment_not_found");
    assert_eq!(w.asked.len(), 1);
}

#[test]
fn a_split_pool_payment_is_read_from_part_2s_receipt() {
    // The visitor's transfer on the split pool: its outputs (Transacted) are on part 2; part 1's
    // receipt has only TransactBegun, so it is not the payment.
    let (c, mut w, mut d, _) = split_desk();
    use alloy_sol_types::SolEvent;
    let ev = ISplitPool::TransactBegun { key: B256::repeat_byte(5), nullifier0: U256::from(8), nullifier1: U256::from(9), until: U256::from(60), stateHash: B256::ZERO }.encode_log_data();
    let part1 = B256::repeat_byte(2);
    c.mined.borrow_mut().insert(part1, Mined { ok: true, block: 9, time: NOW + 59, logs: vec![(POOL, ev.topics().to_vec(), ev.data.to_vec())] });
    assert_eq!(d.settle(&c, &mut w, CODE, "q1", part1, NOW + 61, [7; 96]).unwrap_err(), "not_a_transfer");
    assert!(c.tried.borrow().is_empty());
}
