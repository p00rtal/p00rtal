//! Set B against the contracts. Stage: local testing.
//!
//! Three sources are compared with the crate:
//! 1. `tests/vectors/setb-v1.json`, made by `gen_vectors_b.py` with no Rust: Lane T by the
//!    watcher client's rules, the A15 fee arithmetic with constants read from the Solidity source,
//!    the event topics from the source's `event` declarations, the typed-data documents, the ticket;
//! 2. `tests/vectors/live-escrow-v1.json`, recorded by `tests/live/gate.sh --record`: the answers
//!    of contracts deployed on a local chain, and envelopes and signatures they accepted on chain;
//! 3. the Solidity sources themselves, read as text (as `contract.rs` does).

use alloy_sol_types::{SolCall, SolEvent};
use p00r_sdk::abi::{IEscrow, ILightClient, IRegistry, IToken};
use p00r_sdk::calldata::{self, view};
use p00r_sdk::eip712::{Deployment, Permit, Registry, TEST_ZZEC_NAME, Token};
use p00r_sdk::envelope::{Action, Envelope};
use p00r_sdk::fee::{self, FeeModel};
use p00r_sdk::key::{DigestSigner, Signature, Signer};
use p00r_sdk::lanet::{self, ReceiverTree};
use p00r_sdk::order::{ClaimIntent, FrontAuth, Intent, Order, PremiumSchedule, ReserveIntent, WithdrawIntent};
use p00r_sdk::state::{self, Event};
use p00r_sdk::{Address, B256, Bytes, U256, registry};
use serde_json::Value;

fn setb() -> Value {
    serde_json::from_str(include_str!("vectors/setb-v1.json")).unwrap()
}

fn live() -> Value {
    serde_json::from_str(include_str!("vectors/live-escrow-v1.json")).unwrap()
}

fn b(v: &Value) -> B256 {
    v.as_str().unwrap().parse().unwrap()
}

fn ad(v: &Value) -> Address {
    v.as_str().unwrap().parse().unwrap()
}

fn u(v: &Value) -> U256 {
    match v {
        Value::String(s) => s.parse().unwrap(),
        Value::Number(n) => U256::from(n.as_u64().unwrap()),
        _ => panic!("not a number: {v}"),
    }
}

fn a(x: u8) -> Address {
    Address::repeat_byte(x)
}

fn h(x: u8) -> B256 {
    B256::repeat_byte(x)
}

// ------------------------------------------------------------------ Lane T (the watcher's rules)

#[test]
fn lane_t_matches_the_watcher() {
    let v = &setb()["laneT"];
    let leaves = (0..256u64).map(|j| (format!("tmLeaf{j}"), alloy_primitives::keccak256(U256::from(j).to_be_bytes::<32>()))).collect();
    let t = ReceiverTree::new(leaves).unwrap();
    assert_eq!(t.root(), b(&v["fixedTree"]["root"]));
    for (k, path) in v["fixedTree"]["paths"].as_object().unwrap() {
        let r = t.receiver(k.parse().unwrap()).unwrap();
        let want: Vec<B256> = path.as_array().unwrap().iter().map(b).collect();
        assert_eq!(r.path.to_vec(), want, "path of leaf {k}");
        assert!(r.opens(t.root()));
    }
    let c = &v["claimData"];
    let r = t.receiver(c["leaf"].as_u64().unwrap() as u16).unwrap();
    let txid = c["txid"].as_str().unwrap();
    let data = r.claim_data(txid, c["vout"].as_u64().unwrap() as u32);
    assert_eq!(alloy_primitives::hex::encode_prefixed(&data), c["data"].as_str().unwrap(), "claim data bytes");
    assert_eq!(lanet::payment_tag(txid, 3), b(&c["tag"]));
    assert!(lanet::ClaimData::decode(&data).unwrap().opens(t.root(), 9, b(&c["tag"])));

    let o = &v["oneAddress"];
    let one = ReceiverTree::one_address(o["taddr"].as_str().unwrap(), b(&o["orderSalt"])).unwrap();
    assert_eq!(one.root(), b(&o["root"]));
    assert_eq!(one.receiver(7).unwrap().salt, b(&o["salt7"]));
    assert_eq!(lanet::leaf_salt(b(&o["orderSalt"]), 7), b(&o["salt7"]));

    let f = &v["fillBinding"];
    assert_eq!(lanet::fill_binding(f["chainId"].as_u64().unwrap(), ad(&f["escrow"]), u(&f["fillId"]), ad(&f["filler"]), ad(&f["beneficiary"])), b(&f["binding"]));
}

// ------------------------------------------------------------------ fees (A15)

#[test]
fn fees_match_the_contract_arithmetic() {
    let v = &setb()["fees"];
    let mant: Vec<u128> = v["mantissas"].as_array().unwrap().iter().map(|m| m.as_u64().unwrap() as u128).collect();
    assert_eq!(mant, fee::R10.to_vec(), "R10 is the contract's _R10");
    assert_eq!(v["m0Bps"].as_u64().unwrap() as u128, fee::FEE_CAP_M0_BPS);
    for c in v["rungFor"].as_array().unwrap() {
        assert_eq!(fee::rung_for(c[0].as_u64().unwrap() as u128), c[1].as_u64().unwrap() as u8, "rung_for({})", c[0]);
    }
    for c in v["feeCap"].as_array().unwrap() {
        let (g, p, r, s) = (c[0].as_u64().unwrap(), c[1].as_u64().unwrap() as u128, c[2].as_u64().unwrap() as u8, c[3].as_u64().unwrap() as u16);
        assert_eq!(fee::fee_cap(g, p, r, s), u(&c[4]), "fee_cap{c}");
    }
    let m = FeeModel::DEFAULT;
    for c in v["want"].as_array().unwrap() {
        let (g, p, s) = (c[0].as_u64().unwrap(), c[1].as_u64().unwrap() as u128, c[2].as_u64().unwrap() as u16);
        assert_eq!(U256::from(m.want(g, p, s)), u(&c[3]), "want{c}");
    }
    for c in v["suggest"].as_array().unwrap() {
        let (g, p, s) = (c[0].as_u64().unwrap(), c[1].as_u64().unwrap() as u128, c[2].as_u64().unwrap() as u16);
        let cap: u128 = c[3].as_str().unwrap().parse().unwrap();
        let want = c[4].as_str().map(|x| x.parse::<u128>().unwrap());
        assert_eq!(fee::suggest_max_fee(&m, g, p, s, fee::MAX_FEE_HEADROOM_BPS, cap), want, "suggest{c}");
    }
}

// ------------------------------------------------------------------ events and selectors

macro_rules! events {
    ($($i:ident :: $e:ident),* $(,)?) => { vec![$((stringify!($e), $i::$e::SIGNATURE_HASH)),*] };
}

#[test]
fn event_topics_are_the_contracts() {
    let v = setb();
    let src = &v["eventTopics"];
    let sdk = events![
        IEscrow::OrderOpened, IEscrow::OrderCancelled, IEscrow::OrderPremium, IEscrow::IntegratorPaid, IEscrow::LeafSent, IEscrow::ReleasedUnserved,
        IEscrow::FillReserved, IEscrow::ClaimPosted, IEscrow::ClaimChallenged, IEscrow::ClaimProven, IEscrow::ClaimQueued, IEscrow::ClaimSlashed,
        IEscrow::FillSettled, IEscrow::PremiumSettled, IEscrow::FillFronted, IEscrow::NoncesInvalidated, IEscrow::IntentExecuted, IEscrow::FrontSpreadShared,
        IEscrow::IntentFeeShared, IEscrow::FallbackClaimed, IEscrow::FillReleased, IEscrow::ClaimVoided, IEscrow::ClaimDropped, IEscrow::BondsForfeited,
        IEscrow::Withdrawn,
    ];
    for (name, topic) in &sdk {
        assert_eq!(*topic, b(&src[*name]), "{name}: the SDK's topic is not the source's");
    }
    // Every topic the decoder filters on is one of the escrow's.
    for t in state::escrow_topics() {
        assert!(sdk.iter().any(|(_, s)| *s == t));
    }
}

macro_rules! calls {
    ($($i:ident :: $c:ident),* $(,)?) => { vec![$(($i::$c::SIGNATURE, $i::$c::SELECTOR)),*] };
}

#[test]
fn every_call_is_a_function_of_the_compiled_contracts() {
    let v = live();
    let compiled = v["selectors"].as_object().unwrap();
    let all = calls![
        IEscrow::openCall, IEscrow::openWithPremiumCall, IEscrow::cancelCall, IEscrow::reclaimExpiredCall, IEscrow::withdrawZzecCall, IEscrow::withdrawEthCall,
        IEscrow::invalidateNoncesCall, IEscrow::reserveCall, IEscrow::reserveForCall, IEscrow::claimCall, IEscrow::finalizeClaimCall, IEscrow::expireFillCall,
        IEscrow::markLeafSentCall, IEscrow::openWithSigCall, IEscrow::reserveWithSigCall, IEscrow::withdrawZzecWithSigCall, IEscrow::claimWithSigCall,
        IEscrow::frontCall, IEscrow::releaseUnservedCall, IEscrow::getOrderCall, IEscrow::getFillCall, IEscrow::orderIdCall, IEscrow::frontDigestCall,
        IEscrow::domainSeparatorCall, IEscrow::nonceBitmapCall, IEscrow::frontNonceUsedCall, IEscrow::zzecCreditCall, IEscrow::ethCreditCall, IEscrow::zZECCall,
        IEscrow::lightClientCall, IEscrow::fillBondCall, IEscrow::fillZzecBondCall, IEscrow::fillCapCall, IEscrow::minPayLeadCall, IEscrow::maxPayWindowCall,
        IEscrow::maxPremiumBpsCall, IEscrow::premiumShareBpsCall, IEscrow::protocolFeeBpsCall, IEscrow::premiumAtCall, IEscrow::reservableCall,
        IEscrow::fallbackOpensAtCall, IEscrow::fillBindingCall, IEscrow::payoutHolderCall, IEscrow::feeCapForCall, IEscrow::feeCapParamsCall,
        IEscrow::settlementAmountsCall, IToken::approveCall, IToken::transferCall, IToken::permitCall, IToken::noncesCall, IToken::allowanceCall,
        IToken::balanceOfCall, IToken::nameCall, IToken::DOMAIN_SEPARATORCall, IRegistry::registerCall, IRegistry::recordOfCall, IRegistry::registerDigestCall,
        IRegistry::commitmentOfCall, IRegistry::DOMAIN_SEPARATORCall, ILightClient::tipHeightCall, ILightClient::firstFinalAboveCall,
    ];
    for (sig, sel) in all {
        let want = compiled.get(sig).unwrap_or_else(|| panic!("{sig}: no compiled function has this signature"));
        assert_eq!(alloy_primitives::hex::encode_prefixed(sel), want.as_str().unwrap(), "{sig}");
    }
}

// ------------------------------------------------------------------ typed data (the Python documents)

const CHAIN: u64 = 84_532;

fn dep() -> Deployment {
    Deployment::new(CHAIN, a(0xe5))
}

fn intent() -> Intent {
    Intent { max_fee: U256::from(5000), executor: a(0xec), nonce: U256::from(259), deadline: U256::from(2_000_000_000u64), open_after: 1_899_999_000, integrator: a(0x1b), integrator_bps: 25, eth_zat_rung: 99 }
}

fn order() -> Order {
    Order { direction: 0, locker: a(0x11), taker: a(0x7a), amount: U256::from(10_000_000u64), min_fill: U256::from(2_500_000u64), recv_root: h(0x04), expiry: 1_900_000_000, nonce: U256::from(9), agent: a(0xa9) }
}

#[test]
fn typed_data_is_the_python_documents() {
    let v = setb();
    let docs = &v["typedData"];
    let d = dep();
    let i = intent();
    let data = Bytes::from(vec![1u8, 2, 3]);
    let claim = ClaimIntent { fill_id: U256::from(4), checkpoint_id: 2, lane: 1, payment_tag: h(0x05), data_hash: alloy_primitives::keccak256(&data) };
    let front = FrontAuth { fill_id: U256::from(5), fronter: a(0xf0), asset: a(0x70), min_out: U256::from(99), nonce: U256::from(3), deadline: U256::from(2_000_000_000u64) };
    let permit = Permit { owner: a(0x11), spender: a(0xe5), value: U256::from(10_000_000u64), nonce: U256::ZERO, deadline: U256::from(2_000_000_000u64) };
    let token = Token::new(TEST_ZZEC_NAME, CHAIN, a(0x70));
    let reg = Registry::new(CHAIN, a(0x7e));
    let c = registry::commitment(a(0xaa), h(0x11));
    let ours = [
        ("open", d.open_typed_data(&order(), &PremiumSchedule { start_bps: 150, end_bps: 90, duration: 600 }, &i)),
        ("reserve", d.reserve_typed_data(&ReserveIntent { order_id: h(0x0d), amount: U256::from(1_000_000u64), beneficiary: a(0xbe), premium_bps: 120 }, &i)),
        ("withdraw", d.withdraw_typed_data(&WithdrawIntent { owner: a(0x11), to: a(0x99), amount: U256::from(77) }, &i)),
        ("claim", d.claim_typed_data(&claim, &i)),
        ("front", d.front_typed_data(&front, a(0xbe))),
        ("releaseUnserved", d.release_unserved_typed_data(U256::from(6), U256::from(7), U256::from(2_000_000_000u64))),
        ("permitTestToken", token.permit_typed_data(&permit)),
        ("register", reg.register_typed_data(a(0x22), c, 1, 1_900_000_000)),
    ];
    for (name, text) in ours {
        let got: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{name}: not JSON: {e}"));
        assert_eq!(got, docs[name], "{name}: the SDK's typed data is not the Python document");
    }
    // An envelope's typed data is the one of its action.
    let k = Signer::from_bytes(&[0x11; 32]).unwrap();
    let mut o = order();
    o.locker = k.address();
    let e = Envelope::sign(&d, Action::Open { order: o.clone(), premium: PremiumSchedule::fixed(0) }, i.clone(), &k).unwrap();
    assert_eq!(e.typed_data(), d.open_typed_data(&o, &PremiumSchedule::fixed(0), &i));
}

#[test]
fn the_ticket_is_the_python_line() {
    let v = setb();
    let t = &v["ticket"];
    let line = registry::ticket_line(ad(&t["claim"]), b(&t["salt"]));
    assert_eq!(line, t["line"].as_str().unwrap());
    assert_eq!(registry::parse_ticket(&line).unwrap(), (ad(&t["claim"]), b(&t["salt"])));
}

// ------------------------------------------------------------------ the live escrow's answers

fn envelope(v: &Value) -> Envelope {
    Envelope::from_json(&v.to_string()).unwrap()
}

#[test]
fn the_deployed_contracts_answers_are_reproduced() {
    let v = live();
    let chain = v["chainId"].as_u64().unwrap();
    let d = Deployment::new(chain, ad(&v["escrow"]));
    assert_eq!(d.domain_separator(), b(&v["domainSeparator"]), "escrow domainSeparator()");
    let token = Token::new(TEST_ZZEC_NAME, chain, ad(&v["token"]));
    assert_eq!(token.domain_separator(), b(&v["tokenDomainSeparator"]), "token DOMAIN_SEPARATOR()");
    let visitor = ad(&v["visitor"]);

    // Envelopes the escrow accepted (openWithSig, reserveWithSig, claimWithSig, withdrawZzecWithSig).
    for kind in ["open", "reserve", "claim", "withdraw"] {
        let e = envelope(&v[kind]["envelope"]);
        assert_eq!(e.deployment(), d, "{kind}");
        assert_eq!(e.signer, visitor, "{kind}");
        e.sig.verify(e.digest(), visitor).unwrap_or_else(|_| panic!("{kind}: the accepted signature does not verify over the SDK's digest"));
        // Re-signing with another key gives a signature that does not verify for the visitor.
        let other = Signer::from_bytes(&[0x42; 32]).unwrap().sign_digest(e.digest()).unwrap();
        assert!(other.verify(e.digest(), visitor).is_err());
    }
    let open = envelope(&v["open"]["envelope"]);
    let Action::Open { order, .. } = &open.action else { panic!("not an open") };
    assert_eq!(d.order_id(order), b(&v["open"]["orderId"]), "orderId(o)");

    let p = &v["permit"];
    let permit = Permit { owner: ad(&p["owner"]), spender: ad(&p["spender"]), value: u(&p["value"]), nonce: u(&p["nonce"]), deadline: u(&p["deadline"]) };
    Signature::from_bytes(&alloy_primitives::hex::decode(p["sig"].as_str().unwrap()).unwrap()).unwrap().verify(token.permit_digest(&permit), permit.owner).unwrap();

    let f = &v["front"];
    let a = FrontAuth { fill_id: u(&f["fillId"]), fronter: ad(&f["fronter"]), asset: ad(&f["asset"]), min_out: u(&f["minOut"]), nonce: u(&f["nonce"]), deadline: u(&f["deadline"]) };
    assert_eq!(d.front_digest(&a, ad(&f["holder"])), b(&f["digest"]), "frontDigest(a, holder)");
    Signature::from_bytes(&alloy_primitives::hex::decode(f["holderSig"].as_str().unwrap()).unwrap()).unwrap().verify(b(&f["digest"]), ad(&f["holder"])).unwrap();

    let r = &v["releaseUnserved"];
    let digest = d.release_unserved_digest(u(&r["fillId"]), u(&r["nonce"]), u(&r["deadline"]));
    Signature::from_bytes(&alloy_primitives::hex::decode(r["sig"].as_str().unwrap()).unwrap()).unwrap().verify(digest, ad(&r["signer"])).unwrap();

    let g = &v["register"];
    let reg = Registry::new(chain, ad(&g["registry"]));
    let rd = reg.register_digest(ad(&g["workerKey"]), b(&g["claimCommitment"]), g["nonce"].as_u64().unwrap(), g["deadline"].as_u64().unwrap());
    assert_eq!(rd, b(&g["digest"]), "registerDigest");
    Signature::from_bytes(&alloy_primitives::hex::decode(g["sig"].as_str().unwrap()).unwrap()).unwrap().verify(rd, ad(&g["workerKey"])).unwrap();
}

// ------------------------------------------------------------------ calldata and decoding

#[test]
fn calldata_decodes_back() {
    let o = order();
    let enc = calldata::open(&o);
    let back = IEscrow::openCall::abi_decode(&enc).unwrap();
    assert_eq!(back.o.recvRoot, o.recv_root);
    let cancel = calldata::cancel(h(9));
    assert_eq!(IEscrow::cancelCall::abi_decode(&cancel).unwrap().id, h(9));
    let k = Signer::from_bytes(&[0x11; 32]).unwrap();
    let sig = k.sign_digest(h(1)).unwrap();
    let p = Permit { owner: k.address(), spender: a(0xe5), value: U256::from(5), nonce: U256::ZERO, deadline: U256::from(9) };
    let pc = IToken::permitCall::abi_decode(&calldata::permit(&p, &sig)).unwrap();
    assert_eq!((pc.v, pc.r.as_slice(), pc.s.as_slice()), (sig.as_bytes()[64], &sig.as_bytes()[..32], &sig.as_bytes()[32..64]));
    // views
    assert_eq!(view::nonce_bitmap(a(1), U256::from(2))[..4], IEscrow::nonceBitmapCall::SELECTOR);
    assert_eq!(view::get_fill(U256::from(1))[..4], IEscrow::getFillCall::SELECTOR);
}

#[test]
fn submit_checks_the_fee_and_the_payment_height() {
    let d = dep();
    let k = Signer::from_bytes(&[0x11; 32]).unwrap();
    let mut o = order();
    o.locker = k.address();
    let open = Envelope::sign(&d, Action::Open { order: o, premium: PremiumSchedule::fixed(0) }, intent(), &k).unwrap();
    assert!(calldata::submit(&open, U256::from(5000), None).is_ok());
    assert!(calldata::submit(&open, U256::from(5001), None).is_err(), "a fee above maxFee");
    assert!(calldata::submit(&open, U256::ZERO, Some(10)).is_err(), "a payment height on an open");
    let r = Envelope::sign(&d, Action::Reserve(ReserveIntent { order_id: h(1), amount: U256::from(1), beneficiary: k.address(), premium_bps: 0 }), intent(), &k).unwrap();
    assert!(calldata::submit(&r, U256::ZERO, None).is_err(), "a reserve needs a payment height");
    let c = IEscrow::reserveWithSigCall::abi_decode(&calldata::submit(&r, U256::from(7), Some(1234)).unwrap()).unwrap();
    assert_eq!((c.hPay, c.fee, c.sig.as_ref()), (1234, U256::from(7), &r.sig.as_bytes()[..]));
}

#[test]
fn logs_decode_from_encoded_events() {
    use alloy_sol_types::SolEvent;
    let ev = IEscrow::FillReserved { fillId: U256::from(3), orderId: h(4), filler: a(1), beneficiary: a(2), amount: U256::from(5), leafIndex: 6, hPay: 7, hProof: 10 };
    let topics: Vec<B256> = ev.encode_topics().into_iter().map(|t| B256::from(t.0)).collect();
    let data = ev.encode_data();
    let got = state::decode_log(&topics, &data).unwrap().unwrap();
    assert_eq!(got, Event::FillReserved { fill_id: U256::from(3), order_id: h(4), filler: a(1), beneficiary: a(2), amount: U256::from(5), leaf_index: 6, h_pay: 7, h_proof: 10 });
    // a truncated log of a known kind is an error, not a guess
    assert!(state::decode_log(&topics, &data[..data.len() - 1]).is_err());
}
