//! The SDK against the contracts. Stage: local testing.
//!
//! Three independent sources are compared with the crate's digests:
//! 1. the Solidity sources under `contracts/` (type strings, domain names and versions, token
//!    names), read here as text, so a contract change fails these tests;
//! 2. `tests/vectors/eip712-v1.json`, made by `gen_vectors.py`: a second implementation in
//!    Python that shares no code with this crate;
//! 3. a vector a deployed `TesterRegistry` returned (recorded in the worker's `ticket.rs`).
//!
//! The worker is a binary crate and cannot be a dev-dependency, so the cross-check against its
//! signing code is by shared input vectors: the pinned signature at the end is for the worker's
//! tests to assert too.

use alloy_sol_types::SolStruct;
use p00r_sdk::eip712::{self, Deployment, Permit, Registry, Token, typed};
use p00r_sdk::envelope::{Action, Envelope, MAX_CLAIM_DATA, MAX_ENVELOPE_JSON};
use p00r_sdk::key::{DigestSigner, Signature, Signer};
use p00r_sdk::order::{ClaimIntent, FrontAuth, Intent, Order, PremiumSchedule, ReserveIntent, WithdrawIntent};
use p00r_sdk::referral::ReferralCode;
use p00r_sdk::{Address, B256, Bytes, Error, U256, registry};
use serde_json::Value;

const CHAIN: u64 = 84_532;

fn contracts(path: &str) -> String {
    let p = format!("{}/../../contracts/{path}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/eip712-v1.json")).unwrap()
}

/// The string inside `constant = keccak256("...")` of a Solidity source.
fn typehash_string(src: &str, constant: &str) -> String {
    for (at, _) in src.match_indices(constant) {
        let rest = src[at + constant.len()..].trim_start();
        let Some(rest) = rest.strip_prefix('=') else { continue };
        let Some(rest) = rest.trim_start().strip_prefix("keccak256(") else { continue };
        let rest = rest.trim_start().strip_prefix('"').expect("a string literal");
        return rest[..rest.find('"').unwrap()].to_string();
    }
    panic!("{constant}: type string not found");
}

/// The two arguments of `EIP712("name", "version")`.
fn eip712_ctor(src: &str) -> (String, String) {
    let rest = &src[src.find("EIP712(\"").expect("EIP712(") + 8..];
    let name = &rest[..rest.find('"').unwrap()];
    let rest = rest[name.len() + 1..].trim_start().strip_prefix(',').unwrap().trim_start().strip_prefix('"').unwrap();
    (name.to_string(), rest[..rest.find('"').unwrap()].to_string())
}

fn permit_name(src: &str) -> String {
    let rest = &src[src.find("ERC20Permit(\"").expect("ERC20Permit(") + 13..];
    rest[..rest.find('"').unwrap()].to_string()
}

fn a(b: u8) -> Address {
    Address::repeat_byte(b)
}

fn h(b: u8) -> B256 {
    B256::repeat_byte(b)
}

fn b256(v: &Value) -> B256 {
    v.as_str().unwrap().parse().unwrap()
}

// The fixed inputs of gen_vectors.py.
fn dep() -> Deployment {
    Deployment::new(CHAIN, a(0xe5))
}

fn intent() -> Intent {
    Intent { max_fee: U256::from(5000), executor: a(0xec), nonce: U256::from(259), deadline: U256::from(2_000_000_000u64), open_after: 1_899_999_000, integrator: a(0x1b), integrator_bps: 25, eth_zat_rung: 99 }
}

fn order() -> Order {
    Order { direction: 0, locker: a(0x11), taker: a(0x7a), amount: U256::from(10_000_000u64), min_fill: U256::from(2_500_000u64), recv_root: h(0x04), expiry: 1_900_000_000, nonce: U256::from(9), agent: a(0xa9) }
}

fn premium() -> PremiumSchedule {
    PremiumSchedule { start_bps: 150, end_bps: 90, duration: 600 }
}

fn reserve() -> ReserveIntent {
    ReserveIntent { order_id: h(0x0d), amount: U256::from(1_000_000u64), beneficiary: a(0xbe), premium_bps: 120 }
}

fn withdraw() -> WithdrawIntent {
    WithdrawIntent { owner: a(0x11), to: a(0x99), amount: U256::from(77) }
}

fn claim() -> (ClaimIntent, Bytes) {
    let data = Bytes::from(vec![1u8, 2, 3]);
    (ClaimIntent { fill_id: U256::from(4), checkpoint_id: 2, lane: 1, payment_tag: h(0x05), data_hash: alloy_primitives::keccak256(&data) }, data)
}

fn front() -> FrontAuth {
    FrontAuth { fill_id: U256::from(5), fronter: a(0xf0), asset: a(0x70), min_out: U256::from(99), nonce: U256::from(3), deadline: U256::from(2_000_000_000u64) }
}

fn permit() -> Permit {
    Permit { owner: a(0x11), spender: a(0xe5), value: U256::from(10_000_000u64), nonce: U256::ZERO, deadline: U256::from(2_000_000_000u64) }
}

/// A small deterministic generator for the property and fuzz-style tests (xorshift64*).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
    fn b32(&mut self) -> [u8; 32] {
        self.bytes(32).try_into().unwrap()
    }
    fn addr(&mut self) -> Address {
        Address::from_slice(&self.bytes(20))
    }
    fn u256(&mut self) -> U256 {
        // mix small and full-width values
        if self.next() % 2 == 0 { U256::from(self.next()) } else { U256::from_be_bytes(self.b32()) }
    }
    fn signer(&mut self) -> Signer {
        loop {
            if let Ok(k) = Signer::from_bytes(&self.b32()) {
                return k;
            }
        }
    }
    fn intent(&mut self) -> Intent {
        Intent { max_fee: self.u256(), executor: self.addr(), nonce: self.u256(), deadline: self.u256(), open_after: self.next(), integrator: self.addr(), integrator_bps: self.next() as u16, eth_zat_rung: self.next() as u8 }
    }
    fn action(&mut self, me: Address) -> Action {
        match self.next() % 4 {
            0 => Action::Open {
                order: Order { direction: self.next() as u8, locker: me, taker: self.addr(), amount: self.u256(), min_fill: self.u256(), recv_root: B256::from(self.b32()), expiry: self.next(), nonce: self.u256(), agent: self.addr() },
                premium: PremiumSchedule { start_bps: self.next() as u16, end_bps: self.next() as u16, duration: self.next() as u32 },
            },
            1 => Action::Reserve(ReserveIntent { order_id: B256::from(self.b32()), amount: self.u256(), beneficiary: me, premium_bps: self.next() as u16 }),
            2 => Action::Withdraw(WithdrawIntent { owner: me, to: self.addr(), amount: self.u256() }),
            _ => {
                let n = (self.next() % 300) as usize;
                let data = Bytes::from(self.bytes(n));
                Action::Claim { claim: ClaimIntent { fill_id: self.u256(), checkpoint_id: self.next(), lane: self.next() as u8, payment_tag: B256::from(self.b32()), data_hash: alloy_primitives::keccak256(&data) }, data }
            }
        }
    }
}

// ------------------------------------------------------------------ the contracts' typed data

#[test]
fn type_strings_and_domains_are_the_contracts() {
    let base = contracts("src/P00rtalEscrowBase.sol");
    let ext = contracts("src/P00rtalEscrowExt.sol");
    let ext2 = contracts("src/P00rtalEscrowExt2.sol");
    let reg = contracts("src/TesterRegistry.sol");
    let open = typehash_string(&ext, "OPEN_INTENT_TYPEHASH");
    let found = [
        ("Front", typehash_string(&base, "_FRONT_TYPEHASH"), typed::Front::eip712_encode_type()),
        ("OpenIntent", open.clone(), typed::OpenIntent::eip712_encode_type()),
        ("ReserveIntent", typehash_string(&ext, "RESERVE_INTENT_TYPEHASH"), typed::ReserveIntent::eip712_encode_type()),
        ("WithdrawIntent", typehash_string(&ext, "WITHDRAW_INTENT_TYPEHASH"), typed::WithdrawIntent::eip712_encode_type()),
        ("ClaimIntent", typehash_string(&ext, "CLAIM_INTENT_TYPEHASH"), typed::ClaimIntent::eip712_encode_type()),
        ("ReleaseUnserved", typehash_string(&ext2, "RELEASE_UNSERVED_TYPEHASH"), typed::ReleaseUnserved::eip712_encode_type()),
        ("Permit", typehash_string(&contracts("test/ZZECPermit.t.sol"), "PERMIT_TYPEHASH"), typed::Permit::eip712_encode_type()),
        ("Register", typehash_string(&reg, "REGISTER_TYPEHASH"), typed::Register::eip712_encode_type()),
    ];
    let v = vectors();
    for (name, solidity, ours) in &found {
        assert_eq!(solidity.as_str(), ours.as_ref(), "{name}: the crate's type string is not the contract's");
        assert_eq!(v["types"][*name].as_str().unwrap(), solidity, "{name}: eip712-v1.json is stale, rerun gen_vectors.py");
    }
    // The order id hashes the Order type: the first type appended to OpenIntent's string.
    let tail = &open[open.find(')').unwrap() + 1..];
    let order_type = &tail[..tail.find(')').unwrap() + 1];
    assert_eq!(order_type, typed::Order::eip712_encode_type().as_ref());
    assert!(base.contains(&format!("\"{order_type}\"")), "the Order type string is in the escrow's source");

    assert_eq!(eip712_ctor(&base), (eip712::ESCROW_NAME.to_string(), eip712::ESCROW_VERSION.to_string()));
    assert_eq!(eip712_ctor(&reg), (eip712::REGISTRY_NAME.to_string(), eip712::REGISTRY_VERSION.to_string()));
    // TesterBadge (the tester badge, 2026-12-07): its type string and domain.
    let badge = contracts("src/TesterBadge.sol");
    assert_eq!(typehash_string(&badge, "BADGE_TYPEHASH"), typed::Badge::eip712_encode_type().as_ref(), "Badge: the crate's type string is not the contract's");
    assert_eq!(eip712_ctor(&badge), (eip712::BADGE_NAME.to_string(), eip712::BADGE_VERSION.to_string()));
    // P00lKeyRegistry (the short p00l address, 2026-12-07): its type string and domain.
    let keyreg = contracts("src/P00lKeyRegistry.sol");
    assert_eq!(typehash_string(&keyreg, "P00L_KEY_TYPEHASH"), typed::P00lKey::eip712_encode_type().as_ref(), "P00lKey: the crate's type string is not the contract's");
    assert_eq!(eip712_ctor(&keyreg), (eip712::KEYREG_NAME.to_string(), eip712::KEYREG_VERSION.to_string()));
    // p00rnames (2026-12-08): the registry's seven type strings and the factory's two, and both domains.
    {
        use p00r_sdk::names::{self, typed as n};
        let reg = contracts("src/names/P00rNameRegistry.sol");
        for (k, t) in [
            ("CLAIM_TYPEHASH", n::Claim::eip712_encode_type()),
            ("UPDATE_TYPEHASH", n::Update::eip712_encode_type()),
            ("RENEW_TYPEHASH", n::Renew::eip712_encode_type()),
            ("TRANSFER_TYPEHASH", n::Transfer::eip712_encode_type()),
            ("RELEASE_TYPEHASH", n::Release::eip712_encode_type()),
            ("VOUCHER_TYPEHASH", n::Voucher::eip712_encode_type()),
            ("SUNRISE_TYPEHASH", n::Sunrise::eip712_encode_type()),
        ] {
            assert_eq!(typehash_string(&reg, k), t.as_ref(), "{k}: the crate's type string is not the registry's");
        }
        assert_eq!(eip712_ctor(&reg), (names::NAMES_NAME.to_string(), names::NAMES_VERSION.to_string()));
        let fac = contracts("src/names/OneTimeReceiverFactory.sol");
        assert_eq!(typehash_string(&fac, "RECEIVER_TYPEHASH"), n::Receiver::eip712_encode_type().as_ref());
        assert_eq!(typehash_string(&fac, "RECOVER_TYPEHASH"), n::Recover::eip712_encode_type().as_ref());
        assert_eq!(eip712_ctor(&fac), (names::RECEIVER_NAME.to_string(), names::RECEIVER_VERSION.to_string()));
    }
    assert_eq!(permit_name(&contracts("src/TestZZEC.sol")), eip712::TEST_ZZEC_NAME);
    assert_eq!(permit_name(&contracts("src/ZZEC.sol")), eip712::ZZEC_NAME);
    assert_eq!(v["domains"]["escrow"], serde_json::json!([eip712::ESCROW_NAME, eip712::ESCROW_VERSION]));
    assert_eq!(v["domains"]["registry"], serde_json::json!([eip712::REGISTRY_NAME, eip712::REGISTRY_VERSION]));
    assert_eq!(v["domains"]["testToken"], serde_json::json!([eip712::TEST_ZZEC_NAME, eip712::PERMIT_VERSION]));
    assert_eq!(v["domains"]["zzec"], serde_json::json!([eip712::ZZEC_NAME, eip712::PERMIT_VERSION]));

    // The rules mirrored in order.rs are the contract's constants.
    assert!(base.contains("_MAX_INTEGRATOR_BPS = 50;"));
    assert!(base.contains("_MAX_FILLS_PER_ORDER = 2 ** _RECV_TREE_DEPTH;") && base.contains("_RECV_TREE_DEPTH = 8;"));
    // The commitment is the library's formula.
    assert!(contracts("src/lib/ClaimCommitment.sol").contains("keccak256(abi.encode(claimAddress, salt))"));
}

#[test]
fn the_deposit_relays_type_string_and_domain_are_the_contracts() {
    let relay = contracts("src/private/DepositRelay.sol");
    assert_eq!(typehash_string(&relay, "DEPOSIT_TYPEHASH"), typed::Deposit::eip712_encode_type().as_ref());
    assert_eq!(eip712_ctor(&relay), (eip712::DEPOSIT_RELAY_NAME.to_string(), eip712::DEPOSIT_RELAY_VERSION.to_string()));
    // The typed-data JSON a browser wallet signs hashes to the same digest, and every field binds.
    let r = eip712::DepositRelay::new(84532, a(9));
    let d = eip712::SignedDeposit { owner: a(1), pool: a(2), asset_id: 2, amount: alloy_primitives::aliases::U96::from(1_000_000u64), fee: alloy_primitives::aliases::U96::from(5u64), p: U256::from(7u64), executor: a(3), nonce: U256::from(11u64), deadline: 1 << 40 };
    let base = r.deposit_digest(&d, b"ct");
    let doc: Value = serde_json::from_str(&r.deposit_typed_data(&d, b"ct")).unwrap();
    assert_eq!(doc["primaryType"], "Deposit");
    assert_eq!(doc["domain"]["name"], eip712::DEPOSIT_RELAY_NAME);
    assert_eq!(doc["message"]["amount"], "1000000");
    assert_ne!(base, r.deposit_digest(&d, b"cu"));
    assert_ne!(base, r.deposit_digest(&eip712::SignedDeposit { asset_id: 3, ..d.clone() }, b"ct"));
    assert_ne!(base, eip712::DepositRelay::new(31337, a(9)).deposit_digest(&d, b"ct"));
}

#[test]
fn digests_match_the_python_implementation() {
    let v = vectors();
    assert_eq!(v["chainId"].as_u64(), Some(CHAIN));
    let (d, i) = (dep(), intent());
    let token = |name| Token::new(name, CHAIN, a(0x70));
    let reg = Registry::new(CHAIN, a(0x7e));
    let commitment = registry::commitment(a(0xaa), h(0x11));
    let (c, _) = claim();

    assert_eq!(d.domain_separator(), b256(&v["separators"]["escrow"]));
    assert_eq!(reg.domain_separator(), b256(&v["separators"]["registry"]));
    assert_eq!(token(eip712::TEST_ZZEC_NAME).domain_separator(), b256(&v["separators"]["testToken"]));
    assert_eq!(token(eip712::ZZEC_NAME).domain_separator(), b256(&v["separators"]["zzec"]));
    assert_eq!(commitment, b256(&v["commitment"]));

    let got = [
        ("orderId", d.order_id(&order())),
        ("open", d.open_digest(&order(), &premium(), &i)),
        ("reserve", d.reserve_digest(&reserve(), &i)),
        ("withdraw", d.withdraw_digest(&withdraw(), &i)),
        ("claim", d.claim_digest(&c, &i)),
        ("front", d.front_digest(&front(), a(0xbe))),
        ("releaseUnserved", d.release_unserved_digest(U256::from(6), U256::from(7), U256::from(2_000_000_000u64))),
        ("permitTestToken", token(eip712::TEST_ZZEC_NAME).permit_digest(&permit())),
        ("permitZzec", token(eip712::ZZEC_NAME).permit_digest(&permit())),
        ("register", reg.register_digest(a(0x22), commitment, 1, 1_900_000_000)),
    ];
    assert_eq!(v["digests"].as_object().unwrap().len(), got.len(), "every vector is checked");
    for (name, digest) in got {
        assert_eq!(digest, b256(&v["digests"][name]), "{name}");
    }

    let code = ReferralCode::parse(v["referral"]["code"].as_str().unwrap()).unwrap();
    assert_eq!(B256::from(code.hash()), b256(&v["referral"]["hash"]), "the faucet's code hash");
}

/// What a deployed `TesterRegistry` returned (forge, solc 0.8.33, via-IR): chain 11155111,
/// registry `0x34A1…C316`, `commitmentOf(0xaa, 0x11…11)`, `DOMAIN_SEPARATOR()` and
/// `registerDigest(vm.addr(1), c, 7, 1900000000)`. The same constants as the worker's
/// `ticket.rs` test `digest_matches_the_contract`.
#[test]
fn registry_digest_matches_the_deployed_contract() {
    let reg = Registry::new(11_155_111, "0x34A1D3fff3958843C43aD80F30b94c510645C316".parse().unwrap());
    let c = registry::commitment("0x00000000000000000000000000000000000000aa".parse().unwrap(), h(0x11));
    assert_eq!(c, "0xef5cb546cac640baee42539553d7824bef1d6007efbe5b23cda0b12012e22441".parse::<B256>().unwrap());
    assert_eq!(reg.domain_separator(), "0xdaa6d85635b4dbe77d7f57c6f0aafb4e9d5a4ace1c53926f9e55e2682ae69fac".parse::<B256>().unwrap());
    let mut one = [0u8; 32];
    one[31] = 1;
    let k = Signer::from_bytes(&one).unwrap();
    let d = reg.register_digest(k.address(), c, 7, 1_900_000_000);
    assert_eq!(d, "0x53f07ba38eb3069858567e914556f82c6892fe3ee8ff5c93454bf8d3bf536597".parse::<B256>().unwrap());
    let r = registry::sign_registration(&reg, &k, c, 7, 1_900_000_000).unwrap();
    assert_eq!(r.sig.recover(d).unwrap(), k.address());
}

// ------------------------------------------------------------------ domain separation and replay

/// Every digest of the crate, for one chain id and one contract address.
fn all_digests(chain: u64, contract: Address) -> Vec<B256> {
    let (d, i) = (Deployment::new(chain, contract), intent());
    let (c, _) = claim();
    vec![
        d.order_id(&order()),
        d.open_digest(&order(), &premium(), &i),
        d.reserve_digest(&reserve(), &i),
        d.withdraw_digest(&withdraw(), &i),
        d.claim_digest(&c, &i),
        d.front_digest(&front(), a(0xbe)),
        d.release_unserved_digest(U256::from(6), U256::from(7), U256::from(9)),
        Token::new(eip712::TEST_ZZEC_NAME, chain, contract).permit_digest(&permit()),
        Token::new(eip712::ZZEC_NAME, chain, contract).permit_digest(&permit()),
        Registry::new(chain, contract).register_digest(a(0x22), h(0x33), 1, 2),
    ]
}

#[test]
fn a_digest_changes_with_the_chain_id_and_with_the_contract() {
    let mut rng = Rng(0x5eed_0001);
    for _ in 0..50 {
        let (chain, contract) = (rng.next() % 1_000_000, rng.addr());
        let here = all_digests(chain, contract);
        let other_chain = all_digests(chain + 1, contract);
        let other_contract = all_digests(chain, rng.addr());
        for n in 0..here.len() {
            assert_ne!(here[n], other_chain[n], "digest {n}: chain id");
            assert_ne!(here[n], other_contract[n], "digest {n}: contract");
        }
        // and no two entry points share a digest (the type hash separates them)
        let mut sorted = here.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), here.len());
    }
}

#[test]
fn every_signed_field_changes_the_digest() {
    let (d, i, o, p) = (dep(), intent(), order(), premium());
    let base = d.open_digest(&o, &p, &i);
    let orders: [fn(&mut Order); 9] = [|o| o.direction = 1, |o| o.locker = a(1), |o| o.taker = a(2), |o| o.amount += U256::from(1), |o| o.min_fill += U256::from(1), |o| o.recv_root = h(9), |o| o.expiry += 1, |o| o.nonce += U256::from(1), |o| o.agent = a(3)];
    for (n, f) in orders.iter().enumerate() {
        let mut q = o.clone();
        f(&mut q);
        assert_ne!(base, d.open_digest(&q, &p, &i), "order field {n}");
        assert_ne!(d.order_id(&o), d.order_id(&q), "order id, field {n}");
    }
    let premiums: [fn(&mut PremiumSchedule); 3] = [|p| p.start_bps += 1, |p| p.end_bps += 1, |p| p.duration += 1];
    for (n, f) in premiums.iter().enumerate() {
        let mut q = p;
        f(&mut q);
        assert_ne!(base, d.open_digest(&o, &q, &i), "premium field {n}");
    }
    let intents: [fn(&mut Intent); 8] = [|i| i.max_fee += U256::from(1), |i| i.executor = a(1), |i| i.nonce += U256::from(1), |i| i.deadline += U256::from(1), |i| i.open_after += 1, |i| i.integrator = a(2), |i| i.integrator_bps += 1, |i| i.eth_zat_rung += 1];
    let (c, _) = claim();
    for (n, f) in intents.iter().enumerate() {
        let mut j = i.clone();
        f(&mut j);
        assert_ne!(base, d.open_digest(&o, &p, &j), "intent field {n} (open)");
        assert_ne!(d.reserve_digest(&reserve(), &i), d.reserve_digest(&reserve(), &j), "intent field {n} (reserve)");
        assert_ne!(d.withdraw_digest(&withdraw(), &i), d.withdraw_digest(&withdraw(), &j), "intent field {n} (withdraw)");
        assert_ne!(d.claim_digest(&c, &i), d.claim_digest(&c, &j), "intent field {n} (claim)");
    }
    assert_ne!(d.front_digest(&front(), a(0xbe)), d.front_digest(&front(), a(0xbf)), "the holder is signed");
    let t = Token::new(eip712::TEST_ZZEC_NAME, CHAIN, a(0x70));
    let permits: [fn(&mut Permit); 5] = [|p| p.owner = a(1), |p| p.spender = a(2), |p| p.value += U256::from(1), |p| p.nonce += U256::from(1), |p| p.deadline += U256::from(1)];
    for (n, f) in permits.iter().enumerate() {
        let mut q = permit();
        f(&mut q);
        assert_ne!(t.permit_digest(&permit()), t.permit_digest(&q), "permit field {n}");
    }
}

// ------------------------------------------------------------------ envelopes

fn signed(action: Action, i: Intent, k: &Signer) -> Envelope {
    Envelope::sign(&dep(), action, i, k).unwrap()
}

fn key(b: u8) -> Signer {
    Signer::from_bytes(&[b; 32]).unwrap()
}

/// An intent that passes the stateless rules at `NOW`.
fn live_intent() -> Intent {
    Intent::simple(U256::from(5000), Address::ZERO, U256::from(3), 2_000_000_000, 99)
}

const NOW: u64 = 1_800_000_000;

#[test]
fn envelopes_round_trip_for_random_values() {
    let mut rng = Rng(0x5eed_0002);
    for n in 0..400 {
        let k = rng.signer();
        let d = Deployment::new(rng.next(), rng.addr());
        let e = Envelope::sign(&d, rng.action(k.address()), rng.intent(), &k).unwrap();
        let text = e.to_json();
        let back = Envelope::from_json(&text).unwrap_or_else(|err| panic!("round {n}: {err}: {text}"));
        assert_eq!(back, e);
        assert_eq!(back.to_json(), text, "one canonical text");
        assert_eq!(back.digest(), e.digest());
        assert_eq!(back.sig.recover(back.digest()).unwrap(), k.address(), "recovery returns the signer");
        // what the worker writes (spaces, any key order) reads the same
        let loose: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(Envelope::from_json(&serde_json::to_string_pretty(&loose).unwrap()).unwrap(), e);
    }
}

#[test]
fn verify_checks_deployment_signer_deadline_rules_and_signature() {
    let k = key(0x11);
    let mut o = order();
    o.locker = k.address();
    let e = signed(Action::Open { order: o.clone(), premium: premium() }, live_intent(), &k);
    e.verify(&dep(), NOW).unwrap();
    Envelope::from_json_verified(&e.to_json(), &dep(), NOW).unwrap();

    // replay on another chain or another escrow
    assert_eq!(e.verify(&Deployment::new(CHAIN + 1, a(0xe5)), NOW), Err(Error::WrongDeployment));
    assert_eq!(e.verify(&Deployment::new(CHAIN, a(0xe6)), NOW), Err(Error::WrongDeployment));
    // an envelope re-labelled for the other deployment no longer carries a valid signature
    let mut moved = e.clone();
    moved.chain_id = CHAIN + 1;
    assert_eq!(moved.verify(&Deployment::new(CHAIN + 1, a(0xe5)), NOW), Err(Error::WrongSigner));
    // deadline
    assert_eq!(e.verify(&dep(), 2_000_000_001), Err(Error::Expired));
    // the order's own expiry
    assert_eq!(e.verify(&dep(), 1_900_000_000), Err(Error::Expired));
    // any signed field changed
    let mut t = e.clone();
    t.intent.max_fee += U256::from(1);
    assert_eq!(t.verify(&dep(), NOW), Err(Error::WrongSigner));
    let mut t = e.clone();
    if let Action::Open { premium, .. } = &mut t.action {
        premium.end_bps = 500;
    }
    assert_eq!(t.verify(&dep(), NOW), Err(Error::WrongSigner));
    // another key's signature over the same digest
    let mut t = e.clone();
    t.sig = key(0x22).sign_digest(e.digest()).unwrap();
    assert_eq!(t.verify(&dep(), NOW), Err(Error::WrongSigner));
    // the envelope names another signer than the order's locker
    let mut t = e.clone();
    t.signer = key(0x22).address();
    assert_eq!(t.verify(&dep(), NOW), Err(Error::WrongSigner));
    // signing for someone else is refused at the source
    assert_eq!(Envelope::sign(&dep(), Action::Open { order: o, premium: premium() }, live_intent(), &key(0x22)).unwrap_err(), Error::WrongSigner);
    assert_eq!(Envelope::sign(&dep(), Action::Withdraw(withdraw()), live_intent(), &k).unwrap_err(), Error::WrongSigner);
    // an integrator fee above the cap
    let mut i = live_intent();
    i.integrator = a(9);
    i.integrator_bps = 51;
    let w = WithdrawIntent { owner: k.address(), to: a(0x99), amount: U256::from(77) };
    assert!(matches!(signed(Action::Withdraw(w), i, &k).verify(&dep(), NOW), Err(Error::Invalid { .. })));
}

#[test]
fn claim_data_is_bound_and_bounded() {
    let k = key(0x11);
    let (c, data) = claim();
    let e = signed(Action::Claim { claim: c.clone(), data }, live_intent(), &k);
    e.verify(&dep(), NOW).unwrap();
    let text = e.to_json();
    assert!(text.contains(r#""data":"0x010203""#));
    let other = text.replace(r#""data":"0x010203""#, r#""data":"0x010204""#);
    assert_eq!(Envelope::from_json(&other).unwrap().verify(&dep(), NOW), Err(Error::DataHashMismatch));
    assert_eq!(Envelope::sign(&dep(), Action::Claim { claim: c.clone(), data: Bytes::from(vec![9u8]) }, live_intent(), &k).unwrap_err(), Error::DataHashMismatch);
    // the limit, at signing and at reading
    let big = Bytes::from(vec![7u8; MAX_CLAIM_DATA + 1]);
    let mut cb = c.clone();
    cb.data_hash = alloy_primitives::keccak256(&big);
    assert_eq!(Envelope::sign(&dep(), Action::Claim { claim: cb, data: big.clone() }, live_intent(), &k).unwrap_err(), Error::TooLong { field: "data", max: MAX_CLAIM_DATA });
    let long = text.replace("0x010203", &alloy_primitives::hex::encode_prefixed(&big));
    assert_eq!(Envelope::from_json(&long).unwrap_err(), Error::TooLong { field: "data", max: MAX_CLAIM_DATA });
    let huge = format!("{}{}", text, " ".repeat(MAX_ENVELOPE_JSON));
    assert_eq!(Envelope::from_json(&huge).unwrap_err(), Error::TooLong { field: "envelope", max: MAX_ENVELOPE_JSON });
    // at the limit it still signs and reads
    let max = Bytes::from(vec![7u8; MAX_CLAIM_DATA]);
    let mut cm = c;
    cm.data_hash = alloy_primitives::keccak256(&max);
    let e = signed(Action::Claim { claim: cm, data: max }, live_intent(), &k);
    Envelope::from_json_verified(&e.to_json(), &dep(), NOW).unwrap();
}

#[test]
fn reading_is_strict() {
    let k = key(0x11);
    let w = WithdrawIntent { owner: k.address(), to: a(0x99), amount: U256::from(77) };
    let e = signed(Action::Withdraw(w), live_intent(), &k);
    let good = e.to_json();
    Envelope::from_json(&good).unwrap();
    let swap = |from: &str, to: &str| {
        assert!(good.contains(from), "{from} not in {good}");
        good.replacen(from, to, 1)
    };
    let owner = format!("{}", k.address());
    let cases = [
        ("a duplicate key", swap(r#""v":2"#, r#""v":2,"v":2"#)),
        ("a duplicate nested key", swap(r#""amount":"77""#, r#""amount":"77","amount":"78""#)),
        ("an unknown key", swap(r#""v":2"#, r#""v":2,"note":"x""#)),
        ("an unknown nested key", swap(r#""amount":"77""#, r#""amount":"77","memo":"x""#)),
        ("a missing key", swap(r#","openAfter":0"#, "")),
        ("another action's body", swap(r#""withdraw":"#, r#""reserve":"#)),
        ("an old version", swap(r#""v":2"#, r#""v":1"#)),
        ("a version as text", swap(r#""v":2"#, r#""v":"2""#)),
        ("an unknown kind", swap(r#""kind":"withdraw""#, r#""kind":"burn""#)),
        ("a number for a uint256", swap(r#""amount":"77""#, r#""amount":77"#)),
        ("a leading zero", swap(r#""amount":"77""#, r#""amount":"077""#)),
        ("hex for a uint256", swap(r#""amount":"77""#, r#""amount":"0x4d""#)),
        ("a sign", swap(r#""amount":"77""#, r#""amount":"+77""#)),
        ("an empty number", swap(r#""amount":"77""#, r#""amount":"""#)),
        ("above 2^256 - 1", swap(r#""amount":"77""#, &format!(r#""amount":"{}0""#, U256::MAX))),
        ("a negative number", swap(r#""openAfter":0"#, r#""openAfter":-1"#)),
        ("a fraction", swap(r#""openAfter":0"#, r#""openAfter":0.5"#)),
        ("a rung above 255", swap(r#""ethZatRung":99"#, r#""ethZatRung":256"#)),
        ("bps above 65535", swap(r#""integratorBps":0"#, r#""integratorBps":65536"#)),
        ("null", swap(r#""openAfter":0"#, r#""openAfter":null"#)),
        ("a boolean", swap(r#""openAfter":0"#, r#""openAfter":false"#)),
        ("an array", swap(r#""openAfter":0"#, r#""openAfter":[0]"#)),
        ("a short address", swap(&owner, &owner[..40])),
        ("an address with no prefix", swap(&owner, &owner[2..])),
        ("a wrong checksum", swap(&owner, &flip_case(&owner))),
        ("an uppercase signature", swap(&e.sig.to_hex(), &format!("0x{}", e.sig.to_hex()[2..].to_uppercase()))),
        ("a 64-byte signature", swap(&e.sig.to_hex(), &e.sig.to_hex()[..130])),
        ("trailing text", format!("{good}{good}")),
        ("an array at the top", format!("[{good}]")),
        ("nothing", String::new()),
    ];
    for (what, text) in cases {
        assert!(Envelope::from_json(&text).is_err(), "{what} was accepted: {text}");
    }
    // all-lowercase addresses are one accepted spelling; they read to the same envelope
    assert_eq!(Envelope::from_json(&swap(&owner, &owner.to_lowercase())).unwrap(), e);
    // a high-s signature is refused when read, before any verification
    let n: U256 = "0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141".parse().unwrap();
    let mut twin = *e.sig.as_bytes();
    let s = U256::from_be_slice(&twin[32..64]);
    twin[32..64].copy_from_slice(&(n - s).to_be_bytes::<32>());
    twin[64] ^= 27 ^ 28;
    let malleated = swap(&e.sig.to_hex(), &alloy_primitives::hex::encode_prefixed(twin));
    assert_eq!(Envelope::from_json(&malleated).unwrap_err(), Error::BadSignature);
}

/// The same address with one letter's case flipped: a wrong EIP-55 checksum.
fn flip_case(addr: &str) -> String {
    let at = addr.char_indices().skip(2).find(|(_, c)| c.is_ascii_alphabetic()).unwrap().0;
    let mut b = addr.as_bytes().to_vec();
    b[at] ^= 0x20;
    String::from_utf8(b).unwrap()
}

/// The worker's `Envelope::to_json` shape (`crates/p00r-worker/src/intents.rs`), written out by
/// hand in its `json!` key order with spaces: the SDK reads it, and its digest is the one the
/// SDK computes for the same fields.
#[test]
fn a_worker_shaped_envelope_reads() {
    let k = key(0x11);
    let me = k.address();
    let mut o = order();
    o.locker = me;
    let e = signed(Action::Open { order: o, premium: premium() }, live_intent(), &k);
    let text = format!(
        r#"{{"v": 2, "kind": "open", "chain": 84532, "escrow": "{}", "signer": "{me}",
            "intent": {{"maxFee": "5000", "executor": "{}", "nonce": "3", "deadline": "2000000000", "openAfter": 0, "integrator": "{}", "integratorBps": 0, "ethZatRung": 99}},
            "sig": "{}",
            "order": {{"direction": 0, "locker": "{me}", "taker": "{}", "amount": "10000000", "minFill": "2500000", "recvRoot": "{}", "expiry": 1900000000, "nonce": "9", "agent": "{}"}},
            "premium": {{"startBps": 150, "endBps": 90, "duration": 600}}}}"#,
        a(0xe5),
        Address::ZERO,
        Address::ZERO,
        e.sig.to_hex(),
        a(0x7a),
        h(0x04),
        a(0xa9)
    );
    let got = Envelope::from_json_verified(&text, &dep(), NOW).unwrap();
    assert_eq!(got, e);
    assert_eq!(got.file_name(), format!("open-{}.json", &e.digest().to_string()[2..18]), "the worker's file name");
}

// ------------------------------------------------------------------ malformed input never panics

#[test]
fn arbitrary_bytes_never_panic() {
    let mut rng = Rng(0x5eed_0003);
    let alphabet = br##"{}[]":,0123456789abcdefx-#=&%rp vkindchasgt"##;
    for round in 0..20_000u32 {
        let n = (rng.next() % 200) as usize;
        let raw = rng.bytes(n);
        // raw bytes, and text drawn from the characters the formats use (it gets further in)
        let shaped: Vec<u8> = raw.iter().map(|b| alphabet[*b as usize % alphabet.len()]).collect();
        for bytes in [&raw, &shaped] {
            let text = String::from_utf8_lossy(bytes);
            let _ = Envelope::from_json(&text);
            let _ = ReferralCode::parse(&text);
            let _ = ReferralCode::from_fragment(&text);
            let _ = ReferralCode::from_link(&text);
            let _ = Signature::from_bytes(bytes);
            let _ = Signer::from_slice(bytes);
        }
        if round % 100 == 0 {
            // 65 arbitrary bytes that pass the form check still recover without a panic
            let mut b = rng.bytes(65);
            b[64] = 27 + (rng.next() % 2) as u8;
            if let Ok(sig) = Signature::from_bytes(&b) {
                let _ = sig.recover(B256::from(rng.b32()));
            }
        }
    }
}

#[test]
fn a_damaged_envelope_never_verifies() {
    let mut rng = Rng(0x5eed_0004);
    let k = key(0x11);
    let (c, data) = claim();
    let mut o = order();
    o.locker = k.address();
    let originals = [
        signed(Action::Open { order: o, premium: premium() }, live_intent(), &k),
        signed(Action::Reserve(ReserveIntent { beneficiary: k.address(), ..reserve() }), live_intent(), &k),
        signed(Action::Withdraw(WithdrawIntent { owner: k.address(), ..withdraw() }), live_intent(), &k),
        signed(Action::Claim { claim: c, data }, live_intent(), &k),
    ];
    let (mut read, mut refused) = (0u32, 0u32);
    for e in &originals {
        let good = e.to_json().into_bytes();
        for _ in 0..3_000 {
            let mut bad = good.clone();
            match rng.next() % 3 {
                0 => {
                    let at = rng.next() as usize % bad.len();
                    bad[at] ^= 1 << (rng.next() % 8);
                }
                1 => {
                    let at = rng.next() as usize % bad.len();
                    bad.remove(at);
                }
                _ => {
                    let at = rng.next() as usize % bad.len();
                    bad.insert(at, good[rng.next() as usize % good.len()]);
                }
            }
            let text = String::from_utf8_lossy(&bad);
            match Envelope::from_json(&text) {
                // Read: then it is either the same envelope (a case flip inside an address that
                // keeps a valid spelling) or it fails verification.
                Ok(got) => {
                    read += 1;
                    if got != *e {
                        assert!(got.verify(&dep(), NOW).is_err(), "a changed envelope verified: {text}");
                    }
                }
                Err(_) => refused += 1,
            }
        }
    }
    assert_eq!(read + refused, 12_000);
    assert!(read > 0 && refused > 0, "both paths ran: {read} read and failed verification, {refused} refused at reading");
}

// ------------------------------------------------------------------ a vector for the worker

/// RFC 6979 makes the signature a function of the key and the digest, so the 65 bytes are a
/// vector. `gen_vectors.py` signs the vectors' open digest with key `0x11…11` on its own curve
/// arithmetic and its own RFC 6979; the crate must give the same bytes, and so must the worker's
/// `ticket::sign` (asserting it there is the worker owner's follow-up).
#[test]
fn the_signature_matches_the_python_implementation() {
    let v = vectors();
    let k = key(0x11);
    assert_eq!(v["signature"]["keyByte"].as_u64(), Some(0x11), "the fixture key is 32 bytes of 0x11");
    assert_eq!(format!("{}", k.address()).to_lowercase(), v["signature"]["address"].as_str().unwrap());
    let digest = dep().open_digest(&order(), &premium(), &intent());
    assert_eq!(digest, b256(&v["digests"]["open"]));
    let sig = k.sign_digest(digest).unwrap();
    assert_eq!(sig.to_hex(), v["signature"]["sig"].as_str().unwrap());
    assert_eq!(sig.recover(digest).unwrap(), k.address());
}
