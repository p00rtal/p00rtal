//! Synthetic feeds only: no network, no clock.
use super::*;

const E18: u128 = 1_000_000_000_000_000_000;

fn usd(x: f64) -> U256 {
    U256::from((x * 1e6).round() as u128) * U256::from(E18 / 1_000_000)
}

fn feed(p: Option<f64>) -> Obs {
    Obs { source: "feed".into(), anchor: true, usd_e18: p.map(usd), age: 30, max_age: u64::MAX }
}

fn ex(name: &str, p: Option<f64>, age: u64) -> Obs {
    Obs { source: name.into(), anchor: false, usd_e18: p.map(usd), age, max_age: EXCHANGE_MAX_AGE }
}

/// The model's five: the feed, Coinbase, Kraken, Binance, CoinGecko.
fn five(f: Option<f64>, cb: Option<f64>, kr: Option<f64>, bn: Option<f64>, cg: Option<f64>) -> Vec<Obs> {
    vec![feed(f), ex("coinbase", cb, 5), ex("kraken", kr, 5), ex("binance", bn, 5), ex("coingecko", cg, 40)]
}

/// 3 of 5 + A at ZEC's 100 bps.
const R: Rule = Rule { min_agree: 3, bound_bps: 100, anchor: true };

#[test]
fn five_fresh_sources_give_their_median() {
    let r = evaluate(&five(Some(400.0), Some(401.0), Some(399.5), Some(400.4), Some(400.2)), &R).unwrap();
    assert_eq!(r.usd_e18, usd(400.2));
    assert_eq!((r.agree, r.fresh, r.of), (5, 5, 5));
}

#[test]
fn an_even_count_takes_the_lower_middle() {
    let r = evaluate(&five(Some(400.0), Some(401.0), None, Some(400.4), Some(400.2)), &R).unwrap();
    assert_eq!(r.usd_e18, usd(400.2));
}

#[test]
fn a_stale_exchange_price_does_not_vote() {
    // Coinbase at 61 s: dropped; Kraken and Binance stale too: feed + CoinGecko = 2 < 3.
    let mut o = five(Some(400.0), Some(400.0), Some(400.0), Some(400.0), Some(400.0));
    o[1].age = 61;
    assert!(evaluate(&o, &R).is_ok(), "4 fresh still quote");
    o[2].age = 61;
    o[3].age = 600;
    assert_eq!(evaluate(&o, &R), Err(Halt::TooFewAgree { agree: 2, need: 3, fresh: 2, of: 5 }));
    // At exactly 60 s it is still fresh.
    o[1].age = 60;
    assert!(evaluate(&o, &R).is_ok());
}

#[test]
fn a_divergent_source_is_outvoted_and_two_divergent_still_leave_three() {
    let r = evaluate(&five(Some(400.0), Some(400.1), Some(399.9), Some(430.0), Some(400.0)), &R).unwrap();
    assert_eq!((r.agree, r.usd_e18), (4, usd(400.0)));
    let r = evaluate(&five(Some(400.0), Some(400.1), Some(399.9), Some(430.0), Some(371.0)), &R).unwrap();
    assert_eq!((r.agree, r.usd_e18), (3, usd(400.0)));
    // Three divergent (each its own wrong value): no three agree around the median.
    let h = evaluate(&five(Some(400.0), Some(415.0), Some(399.9), Some(430.0), Some(371.0)), &R).unwrap_err();
    assert!(matches!(h, Halt::TooFewAgree { agree: 2, .. }), "{h:?}");
}

#[test]
fn the_bound_is_the_pairs_spread() {
    // 0.8% apart: inside 100 bps (ZEC pairs), outside 50 bps (the other pairs).
    let o = five(Some(400.0), Some(403.2), Some(403.2), Some(403.2), None);
    assert!(evaluate(&o, &R).is_ok());
    assert_eq!(evaluate(&o, &Rule { bound_bps: 50, ..R }), Err(Halt::AnchorDisagrees));
}

#[test]
fn missing_and_malformed_sources_do_not_vote() {
    let mut o = five(Some(400.0), None, None, Some(400.0), Some(400.0));
    assert!(evaluate(&o, &R).is_ok(), "3 of 3 fresh");
    o[3].usd_e18 = Some(U256::ZERO);
    assert!(matches!(evaluate(&o, &R), Err(Halt::TooFewAgree { agree: 2, .. })));
    let none = five(None, None, None, None, None);
    assert_eq!(evaluate(&none, &R), Err(Halt::AnchorStale));
    assert_eq!(evaluate(&none, &Rule { anchor: false, ..R }), Err(Halt::NoFreshSource));
}

#[test]
fn the_anchor_must_be_fresh_and_agree() {
    // Four exchanges agree, the feed is missing: halt.
    assert_eq!(evaluate(&five(None, Some(400.0), Some(400.0), Some(400.0), Some(400.0)), &R), Err(Halt::AnchorStale));
    // A fault shared by every exchange and the aggregator: the feed vetoes it.
    assert_eq!(evaluate(&five(Some(400.0), Some(420.0), Some(420.0), Some(420.0), Some(420.0)), &R), Err(Halt::AnchorDisagrees));
    // Without the anchor the shared fault would price (the model's remaining bad case).
    assert_eq!(evaluate(&five(Some(400.0), Some(420.0), Some(420.0), Some(420.0), Some(420.0)), &Rule { anchor: false, ..R }).unwrap().usd_e18, usd(420.0));
}

#[test]
fn a_majority_is_required() {
    // 6 voters, 3 agree, 3 others agree among themselves elsewhere: 3 is not a majority of 6.
    let mut o = five(Some(400.0), Some(400.0), Some(400.0), Some(440.0), Some(440.0));
    o.push(ex("okx", Some(440.0), 5));
    let h = evaluate(&o, &R).unwrap_err();
    assert_eq!(h, Halt::NoMajority { agree: 3, fresh: 6 });
}

#[test]
fn binance_gone_leaves_three_of_five() {
    // Binance taken down (no answer at all).
    let r = evaluate(&five(Some(400.0), Some(400.2), Some(399.8), None, Some(400.1)), &R).unwrap();
    assert_eq!((r.agree, r.fresh), (4, 4));
    // Binance gone and Kraken stale: feed + Coinbase + CoinGecko, 3 of 3 fresh.
    let mut o = five(Some(400.0), Some(400.2), Some(399.8), None, Some(400.1));
    o[2].age = 120;
    assert!(evaluate(&o, &R).is_ok());
    // ... and CoinGecko down too: 2 left, halt.
    o[4].usd_e18 = None;
    assert!(matches!(evaluate(&o, &R), Err(Halt::TooFewAgree { agree: 2, need: 3, .. })));
}

#[test]
fn a_stablecoin_dislocation_does_not_misprice() {
    // Binance (USDT taken as USD) and CoinGecko read one wrong USD price: outvoted, priced right.
    let r = evaluate(&five(Some(400.0), Some(400.0), Some(400.0), Some(406.0), Some(406.0)), &R).unwrap();
    assert_eq!(r.usd_e18, usd(400.0));
}

#[test]
fn feed_only_is_todays_behaviour() {
    // No exchange source: 1 of 1 + anchor, the feed's price as is.
    let one = Rule { min_agree: 1, bound_bps: 100, anchor: true };
    assert_eq!(evaluate(&[feed(Some(828.34))], &one).unwrap().usd_e18, usd(828.34));
    assert_eq!(evaluate(&[feed(None)], &one), Err(Halt::AnchorStale));
}

#[test]
fn bodies_parse_exactly() {
    let (p, t) = parse(Shape::Coinbase, r#"{"ask":"1","bid":"1","volume":"9","trade_id":1,"price":"401.27","size":"1","time":"2026-12-05T10:00:00.123456Z"}"#).unwrap();
    assert_eq!(p, U256::from(401_270_000_000_000_000_000u128));
    assert_eq!(t, Some(1_796_464_800));
    let (p, t) = parse(Shape::Kraken, r#"{"error":[],"result":{"XZECZUSD":{"a":["1","1","1"],"c":["400.5","0.1"]}}}"#).unwrap();
    assert_eq!((p, t), (U256::from(400_500_000_000_000_000_000u128), None));
    assert!(parse(Shape::Kraken, r#"{"error":["EQuery:Unknown asset pair"],"result":{}}"#).is_err());
    let (p, _) = parse(Shape::Binance, r#"{"symbol":"ZECUSDT","price":"399.90000000"}"#).unwrap();
    assert_eq!(p, U256::from(399_900_000_000_000_000_000u128));
    assert!(parse(Shape::Binance, r#"{"symbol":"ZECUSDT","price":"0"}"#).is_err());
    assert!(parse(Shape::Binance, r#"{"symbol":"ZECUSDT","price":399.9}"#).is_err(), "a number, not text");
    assert!(parse(Shape::Coinbase, "<html>").is_err());
    assert_eq!(rfc3339("1970-01-01T00:00:00Z").unwrap(), 0);
    assert_eq!(rfc3339("2000-03-01T00:00:00Z").unwrap(), 951_868_800);
    assert!(rfc3339("2026-12-05 10:00:00").is_err());
}

#[test]
fn every_source_is_off_until_its_terms_are_accepted() {
    let env = |pairs: &'static [(&'static str, &'static str)]| move |k: &str| pairs.iter().find(|(a, _)| *a == k).map(|(_, v)| v.to_string());
    // Unset: no panel, the desk prices as before.
    assert!(from_env(84532, &env(&[]), true).unwrap().is_none());
    // A known source without the founder's acceptance: refused at start.
    let e = from_env(84532, &env(&[("REFPRICE_SOURCES", "coinbase,kraken")]), true).err().unwrap();
    assert!(format!("{e:#}").contains("terms"), "{e:#}");
    let e = from_env(84532, &env(&[("REFPRICE_SOURCES", "coinbase,kraken"), ("REFPRICE_TERMS_ACCEPTED", "coinbase")]), true).err().unwrap();
    assert!(format!("{e:#}").contains("kraken"), "{e:#}");
    // Accepted: built, nothing read yet (no network in this test: a panel reads only when asked).
    let p = from_env(84532, &env(&[("REFPRICE_SOURCES", "coinbase,kraken"), ("REFPRICE_TERMS_ACCEPTED", "coinbase,kraken")]), true).unwrap().unwrap();
    assert_eq!((p.sources.len(), p.min_agree), (2, 3));
    // Not over the private route on 84532; not on a mainnet; Binance Vision is no source.
    assert!(from_env(84532, &env(&[("REFPRICE_SOURCES", "coinbase,kraken"), ("REFPRICE_TERMS_ACCEPTED", "coinbase,kraken")]), false).is_err());
    assert!(from_env(8453, &env(&[("REFPRICE_SOURCES", "coinbase"), ("REFPRICE_TERMS_ACCEPTED", "coinbase")]), true).is_err());
    assert!(from_env(84532, &env(&[("REFPRICE_SOURCES", "binance-vision"), ("REFPRICE_TERMS_ACCEPTED", "binance-vision")]), true).is_err());
    // Too few voters for k: refused.
    assert!(from_env(84532, &env(&[("REFPRICE_SOURCES", "coinbase"), ("REFPRICE_TERMS_ACCEPTED", "coinbase")]), true).is_err());
    // Loopback fakes: local chains only, loopback URLs only.
    let fake: &'static [(&str, &str)] = &[("REFPRICE_SOURCES", "loopback-1,loopback-2"), ("REFPRICE_URL_LOOPBACK_1", "http://127.0.0.1:9/{base}"), ("REFPRICE_URL_LOOPBACK_2", "http://127.0.0.1:9/b/{base}")];
    assert!(from_env(31337, &env(fake), false).unwrap().is_some());
    assert!(from_env(84532, &env(fake), true).is_err());
    let remote: &'static [(&str, &str)] = &[("REFPRICE_SOURCES", "loopback-1,loopback-2"), ("REFPRICE_URL_LOOPBACK_1", "https://example.org/{base}"), ("REFPRICE_URL_LOOPBACK_2", "http://127.0.0.1:9/{base}")];
    assert!(from_env(31337, &env(remote), false).is_err());
}

/// A source answering a fixed reading.
struct Fixed(&'static str, Option<(U256, u64)>);
impl PriceCheck for Fixed {
    fn name(&self) -> &'static str {
        self.0
    }
    fn usd(&mut self, _: &str, _: u64) -> Option<(U256, u64)> {
        self.1
    }
}

#[test]
fn the_panel_prices_a_leg_and_counts_halts() {
    let p = |x: f64| Some((usd(x), 5));
    let mut panel = Panel {
        sources: vec![Box::new(Fixed("coinbase", p(400.0))), Box::new(Fixed("kraken", p(400.4))), Box::new(Fixed("binance", None)), Box::new(Fixed("coingecko", p(399.0)))],
        bases: HashMap::from([("tzZEC".to_string(), "ZEC".to_string())]),
        min_agree: 3,
        halts: HashMap::new(),
        given: 0,
    };
    let anchor = Price { usd_e18: usd(400.2), source: "feed".into(), age: Some(100), check: None };
    let got = panel.price("tzZEC", Some(&anchor), 0, 100).unwrap();
    assert_eq!(got.usd_e18, usd(400.0));
    assert!(got.source.starts_with("reference: median of 4 fresh of 5 sources, 4 agreeing"), "{}", got.source);
    assert_eq!(panel.price("tzZEC", None, 0, 100), Err(Halt::AnchorStale));
    assert_eq!(panel.halts.get("anchor_stale"), Some(&1));
    assert!(panel.covers("tzZEC") && !panel.covers("pUSD"));
}

// ------------------------------------------------------------------ on-chain voters (ChainFeed)

/// A fake feed reader: per address a description and a reading (8 decimals); counts reads.
struct FakeFeeds {
    desc: HashMap<Address, String>,
    read: std::rc::Rc<std::cell::RefCell<HashMap<Address, (i128, u64)>>>,
    reads: std::rc::Rc<std::cell::Cell<u32>>,
}

impl RemoteFeeds for FakeFeeds {
    fn description(&mut self, a: Address) -> Result<String> {
        self.desc.get(&a).cloned().context("no such feed")
    }
    fn read(&mut self, a: Address) -> Result<crate::swapdesk::FeedRead> {
        self.reads.set(self.reads.get() + 1);
        let (p, t) = *self.read.borrow().get(&a).context("no such feed")?;
        Ok(crate::swapdesk::FeedRead { decimals: 8, round: 7, answer: alloy_primitives::I256::try_from(p).unwrap(), updated_at: U256::from(t), answered_in: 7 })
    }
}

fn addr(n: u8) -> Address {
    Address::from([n; 20])
}

#[test]
fn a_chain_feed_votes_within_its_own_age_limit() {
    let read = std::rc::Rc::new(std::cell::RefCell::new(HashMap::from([(addr(1), (40_012_000_000i128, 1_000u64)), (addr(2), (300_000_000_000, 1_000))])));
    let reads = std::rc::Rc::new(std::cell::Cell::new(0));
    let connects = std::rc::Rc::new(std::cell::Cell::new(0u32));
    let (r2, n2, c2) = (read.clone(), reads.clone(), connects.clone());
    let fail_first = std::rc::Rc::new(std::cell::Cell::new(true));
    let f2 = fail_first.clone();
    let connect: Connect = Box::new(move || {
        c2.set(c2.get() + 1);
        anyhow::ensure!(!f2.replace(false), "RPCs down");
        Ok(Box::new(FakeFeeds { desc: HashMap::from([(addr(1), "ZEC / USD".to_string()), (addr(2), "ETH / USD".to_string())]), read: r2.clone(), reads: n2.clone() }) as Box<dyn RemoteFeeds>)
    });
    let feeds = HashMap::from([("ZEC".to_string(), FeedVoter { addr: addr(1), max_age: 88_200 }), ("BTC".to_string(), FeedVoter { addr: addr(2), max_age: 1_500 })]);
    let mut v = ChainFeed::new("chainlink-arb", 42161, feeds, connect);
    // The first connect fails: no reading, and no retry before CONNECT_RETRY_SECS.
    assert_eq!(v.usd("ZEC", 2_000), None);
    assert_eq!(v.usd("ZEC", 2_000 + POLL_SECS), None);
    assert_eq!(connects.get(), 1);
    // Connected: the price at 18 decimals and its age since updatedAt.
    assert_eq!(v.usd("ZEC", 2_000 + CONNECT_RETRY_SECS), Some((usd(400.12), 1_060)));
    assert_eq!(v.max_age("ZEC"), 88_200);
    assert_eq!(v.usd("ETH", 2_100), None, "no feed for ETH on this voter");
    // A feed whose description is another pair never votes (BTC's address answers "ETH / USD").
    assert_eq!(v.usd("BTC", 2_100), None);
    let before = reads.get();
    assert_eq!(v.usd("BTC", 2_200), None);
    assert_eq!(reads.get(), before, "never read once its description failed");
    // Polled at most every POLL_SECS; past its age limit it gives nothing.
    let n = reads.get();
    v.usd("ZEC", 2_061);
    assert_eq!(reads.get(), n, "within POLL_SECS of the last read");
    assert_eq!(v.usd("ZEC", 1_000 + 88_201), None, "past heartbeat + margin");
    // In a panel: the feed votes as a fresh source though its reading is 300 s old.
    let mut panel = Panel {
        sources: vec![Box::new(Fixed("coinbase", Some((usd(400.0), 5)))), Box::new(Fixed("kraken", Some((usd(400.4), 5)))), Box::new(v)],
        bases: HashMap::from([("tzZEC".to_string(), "ZEC".to_string())]),
        min_agree: 3,
        halts: HashMap::new(),
        given: 0,
    };
    read.borrow_mut().insert(addr(1), (40_012_000_000, 89_000));
    let anchor = Price { usd_e18: usd(400.2), source: "feed".into(), age: Some(100), check: None };
    let got = panel.price("tzZEC", Some(&anchor), 89_300, 150).unwrap();
    assert!(got.source.starts_with("reference: median of 4 fresh of 4 sources, 4 agreeing within 150 bps"), "{}", got.source);
    // One feed contract votes once: the anchor's own contract is refused.
    assert!(panel.check_distinct(&[(42161, addr(1))]).is_err());
    assert!(panel.check_distinct(&[(8453, addr(1)), (42161, addr(9))]).is_ok());
}

#[test]
fn chain_feed_voters_are_configured_and_refused_as_documented() {
    let env = |pairs: &'static [(&'static str, &'static str)]| move |k: &str| pairs.iter().find(|(a, _)| *a == k).map(|(_, v)| v.to_string());
    const OK: &[(&str, &str)] = &[
        ("REFPRICE_SOURCES", "coinbase,chainlink-arb"),
        ("REFPRICE_TERMS_ACCEPTED", "coinbase,chainlink"),
        ("REFPRICE_CHAIN_CHAINLINK_ARB", "42161"),
        ("REFPRICE_FEEDS_CHAINLINK_ARB", "ZEC=0x21082CA28570f0ccfb089465bFaEfDc77b00D367:88200"),
        ("REFPRICE_RPCS_CHAINLINK_ARB", "https://a.example/rpc,https://b.example/rpc"),
    ];
    let p = from_env(84532, &env(OK), true).unwrap().unwrap();
    assert_eq!(p.sources[1].name(), "chainlink-arb");
    assert_eq!(p.sources[1].feeds(), vec![(42161, "0x21082CA28570f0ccfb089465bFaEfDc77b00D367".parse().unwrap())]);
    let swap = |k: &'static str, v: &'static str| -> Vec<(&'static str, &'static str)> { OK.iter().map(|(a, b)| if *a == k { (*a, v) } else { (*a, *b) }).collect() };
    let bad = |pairs: Vec<(&'static str, &'static str)>| {
        let pairs: &'static [(&'static str, &'static str)] = Box::leak(pairs.into_boxed_slice());
        from_env(84532, &env(pairs), true).err().map(|e| format!("{e:#}")).unwrap_or_default()
    };
    assert!(bad(swap("REFPRICE_TERMS_ACCEPTED", "coinbase")).contains("Chainlink's terms"));
    assert!(bad(swap("REFPRICE_CHAIN_CHAINLINK_ARB", "84532")).contains("real Chainlink feeds"));
    assert!(bad(swap("REFPRICE_RPCS_CHAINLINK_ARB", "https://a.example/rpc")).contains("two RPCs"));
    assert!(bad(swap("REFPRICE_RPCS_CHAINLINK_ARB", "https://a.example/rpc,https://a.example/rpc")).contains("each RPC once"));
    assert!(bad(swap("REFPRICE_RPCS_CHAINLINK_ARB", "http://a.example/rpc,https://b.example/rpc")).contains("https"));
    assert!(bad(swap("REFPRICE_FEEDS_CHAINLINK_ARB", "DOGE=0x21082CA28570f0ccfb089465bFaEfDc77b00D367:600")).contains("no feed of a priced base asset"));
    assert!(bad(swap("REFPRICE_FEEDS_CHAINLINK_ARB", "ZEC=0x21082CA28570f0ccfb089465bFaEfDc77b00D367")).contains("MAXAGE"));
    assert!(bad(swap("REFPRICE_FEEDS_CHAINLINK_ARB", "ZEC=0x21082CA28570f0ccfb089465bFaEfDc77b00D367:0")).contains("age limit"));
    // The same contract named twice (two voters on one chain) is one voter: refused.
    let mut twice = OK.to_vec();
    twice[0] = ("REFPRICE_SOURCES", "coinbase,chainlink-arb,chainlink-arbtwo");
    twice.extend([("REFPRICE_CHAIN_CHAINLINK_ARBTWO", "42161"), ("REFPRICE_FEEDS_CHAINLINK_ARBTWO", "ZEC=0x21082CA28570f0ccfb089465bFaEfDc77b00D367:88200"), ("REFPRICE_RPCS_CHAINLINK_ARBTWO", "https://c.example/rpc,https://d.example/rpc")]);
    assert!(bad(twice).contains("votes once"));
}

// ------------------------------------------------------------------ the model's numbers, exactly

/// `tools/econ/p00ls.py` P5: per read P(down), P(bad) of each source.
const SRC: [(&str, f64, f64); 5] = [("chainlink-base", 0.003, 0.0002), ("coinbase", 0.005, 0.0005), ("kraken", 0.005, 0.0005), ("binance", 0.005, 0.0005), ("coingecko", 0.010, 0.0005)];
const P_TOR: f64 = 0.002;
const P_ECHO: f64 = 0.3;
const P_STABLE: f64 = 1e-4;
const P_EXWIDE: f64 = 2e-6;

/// The model's `kofn`, enumerated exactly, but deciding each state with this module's
/// [`evaluate`]: P(halt) and P(a price that is not the truth).
fn kofn(n: usize, k: usize, anchor: bool, scale: f64, binance_down: bool) -> (f64, f64) {
    let names: Vec<&str> = SRC[..n].iter().map(|s| s.0).collect();
    let probs: Vec<(f64, f64)> = SRC[..n]
        .iter()
        .map(|&(nm, d, b)| {
            let d = if binance_down && nm == "binance" { 1.0 } else { (d * scale).min(1.0) };
            (d, if d < 1.0 { (b * scale).min(1.0 - d) } else { 0.0 })
        })
        .collect();
    // The model's values: truth 0; source i's own bad (10 + i)(-1)^i; a shared fault 5; CoinGecko's
    // echo of a bad Binance print 10 + index(binance). As prices: 400 (1 + v/20), so distinct
    // values sit 5% apart and never agree within the 100 bps bound.
    let price = |v: f64| usd(400.0 * (1.0 + v / 20.0));
    let rule = Rule { min_agree: k, bound_bps: 100, anchor };
    let (pt, ps, pe) = ((P_TOR * scale).min(1.0), (P_STABLE * scale).min(1.0), (P_EXWIDE * scale).min(1.0));
    let (mut halt, mut bad) = (pt, 0.0);
    for (cm, pc) in [("none", 1.0 - pt - ps - pe), ("stable", ps), ("exwide", pe)] {
        for idx in 0..3usize.pow(n as u32) {
            let (mut st, mut p, mut t) = (vec![], pc, idx);
            for &(d, b) in &probs {
                let sx = t % 3;
                t /= 3;
                p *= [d, b, 1.0 - d - b][sx];
                st.push(["down", "bad", "good"][sx]);
            }
            if p == 0.0 {
                continue;
            }
            for (i, nm) in names.iter().enumerate() {
                if st[i] != "down" && ((cm == "stable" && *nm == "binance") || (cm == "exwide" && *nm != "chainlink-base")) {
                    st[i] = "common";
                }
            }
            let mut branches = vec![(st.clone(), 1.0)];
            if let Some(ci) = names.iter().position(|x| *x == "coingecko") {
                let bi = names.iter().position(|x| *x == "binance");
                let src = if cm == "stable" && st[ci] == "good" {
                    Some("common")
                } else if bi.is_some_and(|b| st[b] == "bad") && st[ci] == "good" {
                    Some("echo")
                } else {
                    None
                };
                if let Some(s) = src {
                    let mut st2 = st.clone();
                    st2[ci] = s;
                    branches = vec![(st, 1.0 - P_ECHO), (st2, P_ECHO)];
                }
            }
            for (sts, pb) in branches {
                let obs: Vec<Obs> = sts
                    .iter()
                    .enumerate()
                    .map(|(i, s)| {
                        let v = match *s {
                            "down" => None,
                            "good" => Some(0.0),
                            "common" => Some(5.0),
                            "echo" => Some(10.0 + names.iter().position(|x| *x == "binance").unwrap() as f64),
                            _ => Some((10.0 + i as f64) * if i % 2 == 0 { 1.0 } else { -1.0 }),
                        };
                        Obs { source: names[i].into(), anchor: i == 0, usd_e18: v.map(price), age: 0, max_age: 60 }
                    })
                    .collect();
                match evaluate(&obs, &rule) {
                    Err(_) => halt += p * pb,
                    Ok(r) if r.usd_e18 != price(0.0) => bad += p * pb,
                    Ok(_) => {}
                }
            }
        }
    }
    (halt, bad)
}

#[test]
fn the_rule_reproduces_the_models_halt_and_bad_price_rates() {
    // (case, n, k, anchor, scale, binance down, model P(halt), model P(bad)): p00ls.py `kofn`.
    let cases = [
        ("base, 1 of 1", 1, 1, false, 1.0, false, 0.004994, 0.0001996),
        ("base, 3 of 5", 5, 3, false, 1.0, false, 0.002004467257658448, 1.9995534925000007e-06),
        ("base, 3 of 5 + A", 5, 3, true, 1.0, false, 0.005198654972511569, 0.0),
        ("Binance gone, 3 of 5", 5, 3, false, 1.0, true, 0.002213016003585627, 1.9602495000000003e-06),
        ("Binance gone, 3 of 5 + A", 5, 3, true, 1.0, true, 0.005340278092626152, 0.0),
        ("all x5, 1 of 1", 1, 1, false, 5.0, false, 0.02485, 0.00099),
        ("all x5, 3 of 5", 5, 3, false, 5.0, false, 0.01029306207738539, 9.945914062499999e-06),
        ("all x5, 3 of 5 + A", 5, 3, true, 5.0, false, 0.02602911388760466, 0.0),
        ("x5 and Binance gone, 3 of 5 + A", 5, 3, true, 5.0, true, 0.029329526314719988, 0.0),
    ];
    for (label, n, k, a, s, bd, mh, mb) in cases {
        let (h, b) = kofn(n, k, a, s, bd);
        assert!((h - mh).abs() < 1e-12, "{label}: P(halt) {h} vs the model's {mh}");
        assert!((b - mb).abs() < 1e-15, "{label}: P(bad) {b} vs the model's {mb}");
    }
}
