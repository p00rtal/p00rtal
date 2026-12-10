//! Anvil integration test for the v0.08 worker pieces (ignored by default: it needs `anvil` and
//! `forge` on PATH and takes about a minute). It starts a private anvil on a free local port,
//! deploys the sim stack (`contracts/script/DeploySim.s.sol`, anvil only), and checks against the
//! real contracts:
//!
//! - the Rust EIP-712 domain and the `Front` digest are the contract's;
//! - a gasless `openWithSig`, signed by a hot key and submitted by an executor for a fee, opens
//!   the order and pays the executor `fee − share`;
//! - an `openWithPremium` order stores its premium;
//! - `withdrawZzecWithSig` pays the owner's credit out through an executor;
//! - `invalidateNonces` burns a nonce, and the nonce book then skips it;
//! - the v0.08 queue views (`queueEnds`, `capacityAt`) read as the queue module expects;
//! - the retire sweep's zZEC step (`sweep::sweep_token`) empties a hot key's token balance.
//!
//! `cargo test --locked -- --ignored anvil` (in a checkout without the contract submodules, set
//! `CONTRACTS_LIB` to another checkout's `contracts/lib`).

use crate::intents::{self, Action, Envelope, NonceBook};
use crate::rpc::{Evm, Signer};
use crate::{FrontAuth, IEscrow, IEscrowExt, IToken, Order, WithdrawIntent};
use alloy_primitives::{Address, B256, U256};
use alloy_sol_types::{SolCall, SolStruct};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Anvil(Child);
impl Drop for Anvil {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn view<C: SolCall>(evm: &Evm, to: Address, c: C) -> C::Return {
    C::abi_decode_returns(&evm.call(to, c.abi_encode()).unwrap()).unwrap()
}

fn send<C: SolCall>(evm: &Evm, to: Address, c: C) {
    evm.send(to, c.abi_encode(), U256::ZERO).unwrap_or_else(|e| panic!("send from {}: {e:#}", evm.from));
}

#[test]
#[ignore = "needs anvil + forge; run with --ignored anvil"]
fn anvil_v008_worker_flows() {
    // SAFETY of the environment: local endpoints only; the sim deploy refuses any other chain.
    unsafe {
        std::env::set_var("PRIVACY", "off");
        std::env::set_var("ALLOW_CLEARNET", "1");
    }
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let url = format!("http://127.0.0.1:{port}");
    let _anvil = Anvil(Command::new("anvil").args(["--port", &port.to_string(), "--silent", "--chain-id", "31337", "--prune-history", "4000"]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("anvil on PATH"));
    let t0 = Instant::now();
    let dev = loop {
        if let Ok(e) = Evm::new(url.clone(), Signer::Dev(0)) {
            break e;
        }
        assert!(t0.elapsed() < Duration::from_secs(30), "anvil didn't start");
        std::thread::sleep(Duration::from_millis(200));
    };
    let acct = |i| Evm::new(url.clone(), Signer::Dev(i)).unwrap().from;

    // Deploy the sim stack (fake genesis: no Zcash node needed for these flows).
    let contracts = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
    let out = contracts.join(format!("out/deploy/anvil-it-{}.json", std::process::id()));
    std::fs::create_dir_all(out.parent().unwrap()).unwrap();
    let mut forge = Command::new("forge");
    forge.current_dir(&contracts).args(["script", "script/DeploySim.s.sol", "--rpc-url", &url, "--broadcast", "--slow", "--unlocked", "--sender", &dev.from.to_string(), "-q"]);
    // A checkout without the submodules (a git worktree) can borrow another's: CONTRACTS_LIB=/…/contracts/lib.
    if let Ok(lib) = std::env::var("CONTRACTS_LIB") {
        forge.args(["--remappings", &format!("@openzeppelin/contracts/={lib}/openzeppelin-contracts/contracts/"), "--remappings", &format!("forge-std/={lib}/forge-std/src/")]);
    }
    let st = forge
        .env("ORACLE", acct(2).to_string())
        .env("TREASURY", acct(1).to_string())
        .env("GENESIS_HEIGHT", "100")
        .env("GENESIS_HASH", B256::repeat_byte(0x11).to_string())
        .env("GENESIS_ROOT", B256::repeat_byte(0x22).to_string())
        .env("GENESIS_CHAINWORK", "1000")
        .env("OUT", &out)
        .status()
        .expect("forge on PATH");
    assert!(st.success(), "sim deploy failed");
    let addrs: serde_json::Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    let _ = std::fs::remove_file(&out);
    let a = |k: &str| -> Address { addrs[k].as_str().unwrap().parse().unwrap() };
    let (escrow, zzec, lc) = (a("escrow"), a("zzec"), a("lightClient"));
    let chain = dev.chain_id().unwrap();

    // 1. EIP-712: the domain and the Front digest.
    let sep = view(&dev, escrow, IEscrowExt::domainSeparatorCall {});
    assert_eq!(sep, intents::domain(chain, escrow).separator(), "EIP-712 domain");
    let auth = FrontAuth { fillId: U256::from(9), fronter: acct(4), asset: zzec, minOut: U256::from(123_456u64), nonce: U256::from(257), deadline: U256::from(2_000_000_000u64) };
    let holder = acct(5);
    assert_eq!(view(&dev, escrow, IEscrowExt::frontDigestCall { a: auth.clone(), holder }), intents::front_digest(chain, escrow, &auth, holder), "Front digest");
    let _ = auth.eip712_hash_struct();

    // A hot-key user with ETH and zZEC.
    let user_key = crate::evmkey::HotKey::generate().unwrap();
    let user_addr = user_key.address;
    dev.send(user_addr, vec![], U256::from(10u128.pow(18))).unwrap();
    let user = Evm::new(url.clone(), Signer::Key(user_key)).unwrap();
    send(&user, zzec, IToken::faucetCall {});
    send(&user, zzec, IToken::approveCall { spender: escrow, amount: U256::MAX });
    let share_bps = view(&dev, escrow, IEscrow::premiumShareBpsCall {});
    let now = dev.timestamp().unwrap();
    let order = |amount: u64, root: u8| Order {
        direction: 0,
        locker: user_addr,
        taker: Address::ZERO,
        amount: U256::from(amount),
        minFill: U256::from(amount / 4),
        recvRoot: B256::repeat_byte(root),
        expiry: now + 3600,
        nonce: U256::from(root),
        agent: Address::ZERO,
    };

    // 2. Gasless open through an executor.
    let exec = Evm::new(url.clone(), Signer::Dev(3)).unwrap();
    let mut book = NonceBook::at(None);
    let nonce = book.next(|w| Ok(view(&dev, escrow, IEscrow::nonceBitmapCall { owner: user_addr, word: w }))).unwrap();
    let o = order(100_000_000, 0x31);
    let i = intents::intent(U256::from(50_000u64), exec.from, nonce, U256::from(now + 600), 99);
    let mut e = Envelope { chain, escrow, signer: user_addr, action: Action::Open { order: o.clone(), premium: intents::fixed(120) }, intent: i, sig: Default::default() };
    e.sig = user.sign_hash(e.digest()).unwrap().to_vec().into();
    e.verify().unwrap();
    let e = Envelope::from_json(&e.to_json()).unwrap(); // through the file format
    let fee = U256::from(40_000u64);
    let (data, value) = e.call(fee, U256::ZERO);
    assert!(exec.estimate(escrow, &data, value).unwrap() > 50_000, "eth_estimateGas from the executor");
    let before = view(&dev, zzec, IToken::balanceOfCall(exec.from));
    exec.send(escrow, data, value).unwrap();
    let got = view(&dev, zzec, IToken::balanceOfCall(exec.from)) - before;
    assert_eq!(got, U256::from(intents::net_of_share(40_000, share_bps)), "executor paid fee − share");
    let id = view(&dev, escrow, IEscrow::orderIdCall { o: o.clone() });
    assert_eq!(view(&dev, escrow, IEscrow::getOrderCall { id }).locker, user_addr, "order opened");
    assert_eq!(view(&dev, escrow, IEscrowExt::orderPremiumCall { id }).bps, 120, "premium stored");
    assert!(view(&dev, escrow, IEscrowExt::frontNonceUsedCall { holder: user_addr, nonce }), "intent nonce used");
    // replay refused
    assert!(exec.send(escrow, e.call(fee, U256::ZERO).0, U256::ZERO).is_err(), "replayed intent");

    // 3. openWithPremium directly, and the premium quote matches the contract's split.
    let o2 = order(40_000_000, 0x32);
    send(&user, escrow, IEscrowExt::openWithPremiumCall { o: o2.clone(), p: intents::fixed(300) });
    let id2 = view(&dev, escrow, IEscrow::orderIdCall { o: o2 });
    assert_eq!(view(&dev, escrow, IEscrowExt::orderPremiumCall { id: id2 }).bps, 300);
    let q = crate::premium::quote(40_000_000, 300, share_bps, 0, true, u16::MAX);
    assert_eq!(U256::from(q.premium), view(&dev, escrow, IEscrow::premiumForCall { amount: U256::from(40_000_000u64), bps: 300 }), "premium amount");

    // 4. invalidateNonces, then the nonce book skips the burnt bit.
    let burn = U256::from(nonce) + U256::from(1u8);
    for (w, mask) in intents::invalidate_masks(&[burn]) {
        send(&user, escrow, IEscrowExt::invalidateNoncesCall { wordPos: w, mask });
    }
    assert!(view(&dev, escrow, IEscrowExt::frontNonceUsedCall { holder: user_addr, nonce: burn }));
    let next = book.next(|w| Ok(view(&dev, escrow, IEscrow::nonceBitmapCall { owner: user_addr, word: w }))).unwrap();
    assert!(next != nonce && next != burn, "the book skips used and cancelled nonces");

    // 5. withdrawZzecWithSig: cancel order 2 to make an escrow credit, then withdraw it gaslessly.
    send(&user, escrow, IEscrow::cancelCall { id: id2 });
    let credit = view(&dev, escrow, IEscrow::zzecCreditCall(user_addr));
    assert!(!credit.is_zero(), "the cancelled order's zZEC is credited");
    let to = acct(6);
    let w = WithdrawIntent { owner: user_addr, to, amount: credit };
    let i = intents::intent(U256::from(10_000u64), Address::ZERO, next, U256::from(now + 600), 99);
    let mut e = Envelope { chain, escrow, signer: user_addr, action: Action::Withdraw(w), intent: i, sig: Default::default() };
    e.sig = user.sign_hash(e.digest()).unwrap().to_vec().into();
    let (data, _) = e.call(U256::from(10_000u64), U256::ZERO);
    exec.send(escrow, data, U256::ZERO).unwrap();
    assert_eq!(view(&dev, zzec, IToken::balanceOfCall(to)), credit - U256::from(10_000u64), "owner's credit less the fee to `to`");
    assert!(view(&dev, escrow, IEscrow::zzecCreditCall(user_addr)).is_zero());

    // 6. The v0.08 queue views.
    let ends = view(&dev, escrow, IEscrow::queueEndsCall {});
    let tip = view(&dev, lc, crate::ILightClient::tipHeightCall {});
    let depth = view(&dev, lc, crate::ILightClient::depthCall {});
    let cap = view(&dev, escrow, IEscrow::capacityAtCall { height: U256::from(tip) + U256::from(depth) });
    let cap1 = view(&dev, escrow, IEscrow::capacityAtCall { height: U256::from(tip) + U256::from(depth) + U256::from(1u8) });
    assert!(cap.is_zero() && cap1.is_zero(), "the sim deploys anchorCapBps = 0: no anchor queue");
    assert_eq!(crate::queue::wait(crate::queue::Slot { cap_end: U256::ZERO, not_before: 0 }, crate::queue::Capacity { now: cap, per_block: U256::ZERO }, 0), crate::queue::Wait::Open, "a claim without a capacity slot is never held");
    let bl = crate::queue::backlog(ends.capQueue, ends.slotEnd.saturating_to(), crate::queue::Capacity { now: cap, per_block: cap1 - cap }, dev.timestamp().unwrap());
    assert_eq!(bl.cap_ahead, ends.capQueue.saturating_sub(cap), "an empty queue");

    // 7. Retiring a hot key: `sweep-gas` moves the key's zZEC out before its ETH (src/sweep.rs).
    //    The executor's fee income makes sure the hot key holds some.
    send(&exec, zzec, IToken::transferCall { to: user_addr, amount: U256::from(1_000u64) });
    let owner = acct(7);
    let had = view(&dev, zzec, IToken::balanceOfCall(user_addr));
    let owner_had = view(&dev, zzec, IToken::balanceOfCall(owner));
    assert!(had >= U256::from(1_000u64), "the hot key holds zZEC before the sweep");
    assert!(crate::sweep::zzec_gate(had, false).is_err(), "with zZEC on the key the ETH sweep refuses");
    let (sent, left) = crate::sweep::sweep_token(&user, zzec, owner).unwrap();
    assert_eq!((sent, left), (had, U256::ZERO), "the whole balance leaves the hot key");
    assert!(view(&dev, zzec, IToken::balanceOfCall(user_addr)).is_zero(), "the token's own view: 0 on the hot key");
    assert_eq!(view(&dev, zzec, IToken::balanceOfCall(owner)) - owner_had, had, "the owner received all of it");
    crate::sweep::zzec_gate(left, false).unwrap();
    assert_eq!(crate::sweep::sweep_token(&user, zzec, owner).unwrap(), (U256::ZERO, U256::ZERO), "nothing left: no second transfer");
    assert!(crate::sweep::sweep_token(&user, zzec, user_addr).is_err(), "never to the key itself");
}

alloy_sol_types::sol! {
    interface IPreBeta {
        function votesFor(bytes32 key) external view returns (uint256);
    }
}

/// The prover's two attester keys against the real PreBetaAttestedVerifier (3 attesters,
/// threshold 2, as the 84532 deploy): `cast_votes` sends both votes from distinct keys and the
/// statement becomes true; one key casts one vote and leaves it pending. The contract comes from
/// forge's artifact (PREBETA_ARTIFACT, default contracts/out; a worktree without `out/` points
/// it at another checkout's) and is deployed with `cast`, so nothing is compiled here.
#[test]
#[ignore = "needs anvil + cast and the forge artifact; run with --ignored anvil"]
fn anvil_prebeta_two_key_attest() {
    unsafe {
        std::env::set_var("PRIVACY", "off");
        std::env::set_var("ALLOW_CLEARNET", "1");
    }
    let artifact = std::env::var("PREBETA_ARTIFACT").unwrap_or_else(|_| format!("{}/../../contracts/out/PreBetaAttestedVerifier.sol/PreBetaAttestedVerifier.json", env!("CARGO_MANIFEST_DIR")));
    let art: serde_json::Value = serde_json::from_slice(&std::fs::read(&artifact).unwrap_or_else(|e| panic!("{artifact}: {e}"))).unwrap();
    let code = art["bytecode"]["object"].as_str().unwrap().trim_start_matches("0x").to_string();
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let url = format!("http://127.0.0.1:{port}");
    let _anvil = Anvil(Command::new("anvil").args(["--port", &port.to_string(), "--silent", "--chain-id", "31337", "--prune-history", "400"]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("anvil on PATH"));
    let t0 = Instant::now();
    let dev = loop {
        if let Ok(e) = Evm::new(url.clone(), Signer::Dev(0)) {
            break e;
        }
        assert!(t0.elapsed() < Duration::from_secs(30), "anvil didn't start");
        std::thread::sleep(Duration::from_millis(200));
    };
    // Three hot keys, funded; the set strictly ascending.
    let keys: Vec<Evm> = (0..3)
        .map(|_| {
            let k = crate::evmkey::HotKey::generate().unwrap();
            dev.send(k.address, vec![], U256::from(10u128.pow(18))).unwrap();
            Evm::new(url.clone(), Signer::Key(k)).unwrap()
        })
        .collect();
    let mut set: Vec<Address> = keys.iter().map(|e| e.from).collect();
    set.sort();
    let expires = dev.timestamp().unwrap() + 86_400;
    let args = alloy_sol_types::SolValue::abi_encode_params(&(set.clone(), U256::from(2u8), U256::from(expires))); // uint8 and uint64 encode as one word each
    let out = Command::new("cast")
        .args(["send", "--rpc-url", &url, "--unlocked", "--from", &dev.from.to_string(), "--json", "--create", &format!("0x{code}{}", alloy_primitives::hex::encode(args))])
        .output()
        .expect("cast on PATH");
    assert!(out.status.success(), "deploy: {}", String::from_utf8_lossy(&out.stderr));
    let receipt: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let verifier: Address = receipt["contractAddress"].as_str().unwrap().parse().unwrap();
    assert_eq!(view(&dev, verifier, crate::ISimVerifier::thresholdCall {}), 2);

    let attest = |voters: &[&Evm], key: B256| {
        crate::cast_votes(voters.len(), || Ok(view(&dev, verifier, crate::ISimVerifier::isTrueCall { key })), |i| voters[i].send(verifier, crate::ISimVerifier::attestCall { key }.abi_encode(), U256::ZERO).is_ok()).unwrap()
    };
    // Two keys (KEYSTORE + KEYSTORE2): both vote, the statement is true.
    let k1 = B256::repeat_byte(0xa1);
    assert!(attest(&[&keys[0], &keys[1]], k1));
    assert!(view(&dev, verifier, crate::ISimVerifier::isTrueCall { key: k1 }), "threshold 2 reached by two distinct keys");
    // Already true (the caller checks first; here we don't): the first key's vote reverts
    // (AlreadyTrue) and the second key's is not sent.
    assert!(!attest(&[&keys[0], &keys[1]], k1));
    // One key: one vote, pending.
    let k2 = B256::repeat_byte(0xa2);
    assert!(attest(&[&keys[0]], k2));
    assert!(!view(&dev, verifier, crate::ISimVerifier::isTrueCall { key: k2 }));
    assert_eq!(view(&dev, verifier, IPreBeta::votesForCall { key: k2 }), U256::from(1u8));
    // That key's next round (now with the second key): its repeat reverts, the second's makes it true.
    assert!(attest(&[&keys[0], &keys[2]], k2));
    assert!(view(&dev, verifier, crate::ISimVerifier::isTrueCall { key: k2 }));
}
