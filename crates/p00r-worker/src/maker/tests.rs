use super::*;
use crate::swapdesk::{parse_assets, parse_sources};

fn assets() -> Vec<Asset> {
    let s = parse_sources("tzZEC=test:400,pUSD=usd:1,pBTC=test:60000,pETH=test:2000").unwrap();
    parse_assets("tzZEC:1:8,pUSD:2:6,pBTC:3:8,pETH:4:18", &s).unwrap()
}

fn env(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
    move |k: &str| pairs.iter().find(|(a, _)| *a == k).map(|(_, v)| v.to_string())
}

fn policy() -> Policy {
    Policy::from_env(&assets(), &env(&[("MAKER_ACCEPT", "tzZEC:1:21,pUSD:400:8400"), ("MAKER_SPREADS", "pUSD/tzZEC=40"), ("MAKER_SKEW_BPS", "20"), ("MAKER_MAX_QUOTE_USD", "250")])).unwrap()
}

#[test]
fn the_accept_list_is_the_configuration() {
    let p = policy();
    assert_eq!(p.accept["tzZEC"], Bounds { min: 100_000_000, max: 2_100_000_000 });
    assert_eq!(p.accept["pUSD"], Bounds { min: 400_000_000, max: 8_400_000_000 });
    assert!(p.accepts("tzZEC", "pUSD") && p.accepts("pUSD", "tzZEC"));
    assert!(!p.accepts("pUSD", "pETH"), "pETH is not on the list");
    assert!(!p.accepts("pUSD", "pUSD"));
    assert_eq!(p.spread("tzZEC", "pUSD"), 40);
    assert_eq!(p.spread("pUSD", "tzZEC"), 40, "a pair's spread is the same both ways");
    assert_eq!(p.max_quote_usd, U256::from(250u128 * 1_000_000_000_000_000_000));
    let d = p.describe();
    assert_eq!(d["accepts"], json!(["pUSD", "tzZEC"]));
    assert!(!d.to_string().contains("2100000000"), "the bounds (inventory) are not published");
}

#[test]
fn settings_are_checked() {
    let a = assets();
    assert!(Policy::from_env(&a, &env(&[])).is_err(), "no accept list");
    assert!(Policy::from_env(&a, &env(&[("MAKER_ACCEPT", "tzZEC:1:21")])).is_err(), "one asset");
    assert!(Policy::from_env(&a, &env(&[("MAKER_ACCEPT", "tzZEC:5:1,pUSD:1:2")])).is_err(), "MIN above MAX");
    assert!(Policy::from_env(&a, &env(&[("MAKER_ACCEPT", "DOGE:1:2,pUSD:1:2")])).is_err(), "not a p00l asset");
    assert!(Policy::from_env(&a, &env(&[("MAKER_ACCEPT", "tzZEC:1:2,pUSD:1:2"), ("MAKER_SPREADS", "pUSD/pETH=10")])).is_err(), "a spread for a pair it does not accept");
    assert!(Policy::from_env(&a, &env(&[("MAKER_ACCEPT", "tzZEC:1:2,pUSD:1:2"), ("MAKER_SPREAD_BPS", "9000")])).is_err());
}

#[test]
fn the_spread_skews_toward_the_inventory_it_wants() {
    let p = policy();
    let mid = (1_100_000_000u128, 4_400_000_000u128); // both half-way: no skew
    assert_eq!(p.quoted_spread("tzZEC", "pUSD", mid.0, mid.1), 40);
    // Short of tzZEC (at its minimum), long pUSD (at its maximum): taking tzZEC for pUSD is
    // cheaper, by the whole skew; the other way dearer.
    assert_eq!(p.quoted_spread("tzZEC", "pUSD", 100_000_000, 8_400_000_000), 20);
    assert_eq!(p.quoted_spread("pUSD", "tzZEC", 8_400_000_000, 100_000_000), 60);
    // Half the skew from one side alone.
    assert_eq!(p.quoted_spread("tzZEC", "pUSD", 100_000_000, mid.1), 30);
    // Never below 0, never above twice the spread.
    let wild = Policy { skew_bps: 500, ..p.clone() };
    assert_eq!(wild.quoted_spread("tzZEC", "pUSD", 0, u128::MAX), 0);
    assert_eq!(wild.quoted_spread("pUSD", "tzZEC", u128::MAX, 0), 80);
}

#[test]
fn inventory_bounds_refuse_a_fill_past_them() {
    let p = policy();
    // tzZEC held 20.5 (max 21): taking 1 more is past the maximum.
    assert_eq!(p.check_inventory("tzZEC", "pUSD", 2_050_000_000, 4_000_000_000, 100_000_000, 390_000_000), Err("inventory_full"));
    // pUSD held 600 (min 400): paying 250 leaves 350.
    assert_eq!(p.check_inventory("tzZEC", "pUSD", 1_000_000_000, 600_000_000, 62_500_000, 250_000_000), Err("inventory_low"));
    assert_eq!(p.check_inventory("tzZEC", "pUSD", 1_000_000_000, 600_000_000, 25_000_000, 99_000_000), Ok(()));
    assert_eq!(p.check_inventory("tzZEC", "pUSD", 0, 0, 1, 1), Err("inventory_low"));
}
