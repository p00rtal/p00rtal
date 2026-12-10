//! p00rnames end to end on anvil (LOCAL TESTING; ignored by default: it needs `anvil`, `cast`,
//! the names contracts' forge artifacts and a release `pool-house`). Nothing is compiled here: the
//! contracts come from `contracts/out/names-build` (`FOUNDRY_PROFILE=names forge build`; a worktree
//! without `out/` points NAMES_ARTIFACTS at another checkout's) and are deployed with `cast`; the
//! p00l runs on `MockVerifierYes` (accepts every proof; no STARK verifier is compiled), while the
//! wallets still make real proofs. The run:
//!
//! 1. deploy pUSD, the hash p00l, `P00lKeyRegistry`, an `EnsOwnerStandIn` holding `ensdemo`,
//!    `P00rNameRegistry` (gate = the executor's key, a 90-day sunrise on the stand-in) and
//!    `OneTimeReceiverFactory`;
//! 2. the owner's wallet publishes its short p00l address; the executor sends the owner key's
//!    `Claim` with its own voucher (intent kind `name`, src/names.rs `send_queued`); then a
//!    `Renew` at the record's next nonce and generation (a nonce jump and an earlier generation
//!    are dropped first: audit N-01, N-04); then a sunrise claim of a label the ENS stand-in holds,
//!    with the ENS owner's `Sunrise` over the claim's nonce and the gate's voucher (a plain claim
//!    of it stays unsent; the same sunrise sent again is dropped: audit N-02, N-04);
//! 3. the resolver answers "pay alice" and the payer's wallet pays the name inside the p00l; the
//!    owner's wallet finds the note;
//! 4. the owner delegates; the resolver hands out a one-time 0x; a third party (an exchange)
//!    funds it with pUSD; the sweeper sweeps it for 25 bps; the owner's wallet finds the template
//!    note from the `Deposited` event.
//!
//! It prints one `NAMES_E2E {json}` line with the gas and times (docs/records/
//! RECORD-p00rnames-e2e-local-2026-12-08.md). `cargo test --locked -- --ignored names_e2e`;
//! NAMES_HELPER is the `pool-house` binary (default: crates/p00r-pool-wasm/target/release).

use crate::evmkey::HotKey;
use crate::nameresolver::{self, EvmNames, Handed, Resolver};
use crate::names::{self, IP00rNameRegistry, NameIntent, Op};
use crate::rpc::{Evm, Signer};
use crate::swapdesk::HouseWallet;
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_sol_types::{SolCall, SolValue, sol};
use serde_json::{Value, json};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

sol! {
    interface IE2e {
        function mint(address to, uint256 a) external;
        function approve(address s, uint256 a) external returns (bool);
        function transfer(address to, uint256 a) external returns (bool);
        function balanceOf(address who) external view returns (uint256);
        function deposit(uint32 assetId, uint96 amount, uint256 p, bytes ciphertext) external;
        function publish(bytes32 pk, bytes32 kpk, bytes32 ekHash, bytes ek) external returns (bytes32 addrHash);
        function publishedAt(bytes32 addrHash) external view returns (uint64);
    }
}

struct Anvil(Child);
impl Drop for Anvil {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn artifact(dir: &str, file: &str, name: &str) -> String {
    let p = format!("{dir}/{file}/{name}.json");
    let v: Value = serde_json::from_slice(&std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e} (FOUNDRY_PROFILE=names forge build)"))).unwrap();
    v["bytecode"]["object"].as_str().unwrap().trim_start_matches("0x").to_string()
}

fn deploy(url: &str, from: Address, code: &str, args: &[u8]) -> (Address, u64) {
    let out = Command::new("cast")
        .args(["send", "--rpc-url", url, "--unlocked", "--from", &from.to_string(), "--json", "--create", &format!("0x{code}{}", alloy_primitives::hex::encode(args))])
        .output()
        .expect("cast on PATH");
    assert!(out.status.success(), "deploy: {}", String::from_utf8_lossy(&out.stderr));
    let r: Value = serde_json::from_slice(&out.stdout).unwrap();
    (r["contractAddress"].as_str().unwrap().parse().unwrap(), u64::from_str_radix(r["gasUsed"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap())
}

fn gas_of(evm: &Evm, tx: B256) -> u64 {
    let r = evm.receipt(tx).unwrap();
    assert_eq!(r["status"].as_str(), Some("0x1"), "{tx} reverted");
    u64::from_str_radix(r["gasUsed"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

fn view<C: SolCall>(evm: &Evm, to: Address, c: C) -> C::Return {
    C::abi_decode_returns(&evm.call(to, c.abi_encode()).unwrap()).unwrap()
}

/// The p00l's logs from block `*from` to the head; `*from` moves past them (each log read once).
fn pool_logs(evm: &Evm, pool: Address, from: &mut u64) -> Vec<Value> {
    let head = evm.block_number().unwrap();
    let a = *from;
    *from = head + 1;
    evm.logs(pool, a, head)
        .unwrap()
        .into_iter()
        .map(|l| json!({"blockNumber": l.block, "topics": l.topics.iter().map(|t| t.to_string()).collect::<Vec<_>>(), "data": format!("0x{}", alloy_primitives::hex::encode(&l.data))}))
        .collect()
}

/// Runs `pool-house` for a few requests and returns its answers (each must be ok).
fn oneshot(bin: &str, cmds: &[Value]) -> Vec<Value> {
    use std::io::{BufRead, Write};
    let mut c = Command::new(bin).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("pool-house");
    let mut r = std::io::BufReader::new(c.stdout.take().unwrap());
    let mut out = vec![];
    for (i, cmd) in cmds.iter().enumerate() {
        let mut cmd = cmd.clone();
        cmd["id"] = json!(i + 1);
        writeln!(c.stdin.as_mut().unwrap(), "{cmd}").unwrap();
        let mut l = String::new();
        r.read_line(&mut l).unwrap();
        let v: Value = serde_json::from_str(&l).unwrap();
        assert_eq!(v["ok"], json!(true), "{v}");
        out.push(v);
    }
    let _ = c.kill();
    let _ = c.wait();
    out
}

fn balance_of(state: &Value, asset: u32) -> u128 {
    state["balance"][asset.to_string()].as_str().and_then(|s| s.parse().ok()).unwrap_or(0)
}

#[test]
#[ignore = "needs anvil + cast, the names artifacts and a release pool-house; run with --ignored names_e2e"]
fn names_e2e_claim_pay_and_sweep_on_anvil() {
    unsafe {
        std::env::set_var("PRIVACY", "off");
        std::env::set_var("ALLOW_CLEARNET", "1");
    }
    let root = format!("{}/../..", env!("CARGO_MANIFEST_DIR"));
    let arts = std::env::var("NAMES_ARTIFACTS").unwrap_or_else(|_| format!("{root}/contracts/out/names-build"));
    let helper_bin = std::env::var("NAMES_HELPER").unwrap_or_else(|_| format!("{root}/crates/p00r-pool-wasm/target/release/pool-house"));
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let url = format!("http://127.0.0.1:{port}");
    let _anvil = Anvil(Command::new("anvil").args(["--port", &port.to_string(), "--silent", "--chain-id", "31337", "--prune-history", "400", "--code-size-limit", "100000"]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("anvil on PATH"));
    let t0 = Instant::now();
    let dev = loop {
        if let Ok(e) = Evm::new(url.clone(), Signer::Dev(0)) {
            break e;
        }
        assert!(t0.elapsed() < Duration::from_secs(30), "anvil didn't start");
        std::thread::sleep(Duration::from_millis(200));
    };
    let funded = |k: HotKey| {
        dev.send(k.address, vec![], U256::from(10u128.pow(18))).unwrap();
        Evm::new(url.clone(), Signer::Key(k)).unwrap()
    };
    let executor = funded(HotKey::generate().unwrap());
    let sweeper_evm = funded(HotKey::generate().unwrap());
    let payer_eoa = Evm::new(url.clone(), Signer::Dev(5)).unwrap();
    let exchange = Evm::new(url.clone(), Signer::Dev(6)).unwrap();
    let owner_key = HotKey::generate().unwrap(); // stands in for the words' m/44'/60'/0'/0/2
    let mut out = json!({"stage": "local testing (anvil 31337)", "deploy": {}});

    // 1. Contracts.
    let (hasher, g) = deploy(&url, dev.from, &artifact(&arts, "Poseidon2BB24Hasher.sol", "Poseidon2BB24Hasher"), &[]);
    out["deploy"]["hasher"] = json!(g);
    let (usd, _) = deploy(&url, dev.from, &artifact(&arts, "NamesBase.sol", "TestToken"), &("pUSD".to_string(), U256::from(6u8)).abi_encode_params());
    let (verifier, _) = deploy(&url, dev.from, &artifact(&arts, "NamesBase.sol", "MockVerifierYes"), &[]);
    let (pool, g) = deploy(
        &url,
        dev.from,
        &artifact(&arts, "PrivatePoolV2.sol", "PrivatePoolV2"),
        &(verifier, hasher, vec![usd], vec![U256::from(10u128.pow(12))], vec![U256::from(10u128.pow(14))], vec![U256::from(10u128.pow(6))]).abi_encode_params(),
    );
    out["deploy"]["pool"] = json!(g);
    let (keys, g) = deploy(&url, dev.from, &artifact(&arts, "P00lKeyRegistry.sol", "P00lKeyRegistry"), &[]);
    out["deploy"]["keyRegistry"] = json!(g);
    // The 84532 shape (infra/names-84532/params.env): an ENS stand-in holding one label for a key
    // that signs `Sunrise`, a 90-day sunrise, the house executor as the gate.
    let ens_key = HotKey::generate().unwrap();
    let (stand_in, g) = deploy(&url, dev.from, &artifact(&arts, "EnsOwnerSource.sol", "EnsOwnerStandIn"), &(vec![keccak256(b"ensdemo")], vec![ens_key.address]).abi_encode_params());
    out["deploy"]["ensStandIn"] = json!(g);
    let (registry, g) = deploy(
        &url,
        dev.from,
        &artifact(&arts, "P00rNameRegistry.sol", "P00rNameRegistry"),
        &(keys, executor.from, Address::ZERO, stand_in, 90u64, vec!["p00r".to_string()], vec!["p00rtal".to_string()]).abi_encode_params(),
    );
    out["deploy"]["nameRegistry"] = json!(g);
    let (factory, g) = deploy(&url, dev.from, &artifact(&arts, "OneTimeReceiverFactory.sol", "OneTimeReceiverFactory"), &(Address::ZERO,).abi_encode_params());
    out["deploy"]["receiverFactory"] = json!(g);
    let chain_id = dev.chain_id().unwrap();

    // 2. The owner's wallet, its short address published; the claim through the executor.
    let birthday = dev.block_number().unwrap();
    let seed_hex = |b: u8| format!("0x{}", alloy_primitives::hex::encode([b; 64]));
    let mut owner = crate::swapdesk::Helper::start(&helper_bin, &seed_hex(0x0a), chain_id, pool, birthday).expect("pool-house (NAMES_HELPER)");
    let mut payer = crate::swapdesk::Helper::start(&helper_bin, &seed_hex(0x0b), chain_id, pool, birthday).unwrap();
    let mut tmpl = nameresolver::Helper::start(&helper_bin).unwrap();
    let owner_full = owner.address();
    let f = oneshot(&helper_bin, &[json!({"cmd": "registryFields", "address": owner_full})]).remove(0);
    {
        use nameresolver::Templates;
        assert_eq!(tmpl.addr_hash(&owner_full).unwrap(), f["addrHash"].as_str().unwrap().parse::<B256>().unwrap());
    }
    let addr_hash: B256 = f["addrHash"].as_str().unwrap().parse().unwrap();
    let b = |k: &str| -> B256 { f[k].as_str().unwrap().parse().unwrap() };
    let ek: Bytes = f["ek"].as_str().unwrap().parse().unwrap();
    let tx = dev.send(keys, IE2e::publishCall { pk: b("pk"), kpk: b("kpk"), ekHash: b("ekHash"), ek }.abi_encode(), U256::ZERO).unwrap();
    out["publishKeyGas"] = json!(gas_of(&dev, tx));

    let now = dev.timestamp().unwrap();
    let mut n = NameIntent {
        chain: chain_id,
        registry,
        op: Op::Claim,
        label: "alice".into(),
        owner: owner_key.address,
        p00l_addr_hash: addr_hash,
        zcash_shielded: Bytes::new(),
        resolver_ref: Bytes::new(),
        evm_opt_in: Address::ZERO,
        new_owner: Address::ZERO,
        nonce: 1,
        deadline: now + 1800,
        generation: 0,
        sig: Bytes::new(),
        invite_tag: names::invite_tag(&[0x5e; 32], &[0x11; 32]),
        ens_deadline: 0,
        ens_sig: Bytes::new(),
        erc1271: false,
        clear_sig: Bytes::new(),
    };
    n.sig = Bytes::from(crate::ticket::sign(&owner_key, n.digest().unwrap()).unwrap().to_vec());
    let dir = std::env::temp_dir().join(format!("p00r-names-e2e-{}", std::process::id()));
    let ndir = names::names_dir(&dir);
    std::fs::create_dir_all(&ndir).unwrap();
    std::fs::write(ndir.join(n.file_name().unwrap()), n.to_json().to_string()).unwrap();
    assert_eq!(names::check_gate(&executor, registry).unwrap(), executor.from);
    let mut done = std::collections::BTreeSet::new();
    let sent = names::send_queued(&executor, registry, executor.from, &ndir, &mut done, &|m| eprintln!("executor: {m}")).unwrap();
    assert!(matches!(sent.first().map(|s| &s.1), Some(names::Sent::Mined(_))), "{sent:?}");
    let lh = keccak256(b"alice");
    let rec = view(&dev, registry, IP00rNameRegistry::recordOfCall { lh });
    assert_eq!((rec.owner, rec.p00lAddrHash, rec.nonce), (owner_key.address, addr_hash, 1));
    if let Some((_, names::Sent::Mined(tx))) = sent.first() {
        out["claimGas"] = json!(gas_of(&dev, *tx));
    }
    // R6: a second voucher for the label within 24 h is refused by the executor.
    let mut n2 = n.clone();
    n2.invite_tag = names::invite_tag(&[0x5e; 32], &[0x22; 32]);
    n2.label = "alice".into();
    assert!(names::VouchLocks::load(&ndir).locked(lh, n2.invite_tag, dev.timestamp().unwrap()));

    // Audit N-01, N-04: an owner intent goes out only at the record's next nonce and under its
    // generation; a jump or an intent signed under an earlier claim is dropped, nothing sent.
    assert_eq!(rec.generation, 1, "the first claim");
    let signed = |nonce: u32, generation: u32| {
        let mut x = n.clone();
        (x.op, x.invite_tag, x.nonce, x.generation) = (Op::Renew, B256::ZERO, nonce, generation);
        x.sig = Bytes::from(crate::ticket::sign(&owner_key, x.digest().unwrap()).unwrap().to_vec());
        x
    };
    for x in [signed(3, 1), signed(2, 0)] {
        std::fs::write(ndir.join(x.file_name().unwrap()), x.to_json().to_string()).unwrap();
    }
    let sent = names::send_queued(&executor, registry, executor.from, &ndir, &mut done, &|m| eprintln!("executor: {m}")).unwrap();
    assert_eq!(sent.len(), 2);
    assert!(sent.iter().all(|s| matches!(s.1, names::Sent::Dropped(_))), "{sent:?}");
    let renew = signed(2, 1);
    std::fs::write(ndir.join(renew.file_name().unwrap()), renew.to_json().to_string()).unwrap();
    let sent = names::send_queued(&executor, registry, executor.from, &ndir, &mut done, &|m| eprintln!("executor: {m}")).unwrap();
    assert!(matches!(sent.first().map(|s| &s.1), Some(names::Sent::Mined(_))), "{sent:?}");
    if let Some((_, names::Sent::Mined(tx))) = sent.first() {
        out["renewGas"] = json!(gas_of(&dev, *tx));
    }
    let rec = view(&dev, registry, IP00rNameRegistry::recordOfCall { lh });
    assert_eq!((rec.nonce, rec.generation), (2, 1));

    // The sunrise (audit N-02, N-04): `ensdemo` is held for the stand-in's ENS owner. A plain claim
    // of it would revert (`ReservedForEns`): the executor keeps it unsent. The same invite code as
    // a sunrise claim, with the ENS owner's `Sunrise` over the claim's nonce, gets the gate's
    // voucher and spends the invite tag; sent again, it is dropped (its nonce is used).
    assert!(view(&dev, registry, IP00rNameRegistry::inSunriseCall {}));
    let slh = keccak256(b"ensdemo");
    let mut plain = n.clone();
    (plain.label, plain.invite_tag) = ("ensdemo".into(), names::invite_tag(&[0x5e; 32], &[0x33; 32]));
    plain.sig = Bytes::from(crate::ticket::sign(&owner_key, plain.digest().unwrap()).unwrap().to_vec());
    let plain_path = ndir.join(plain.file_name().unwrap());
    std::fs::write(&plain_path, plain.to_json().to_string()).unwrap();
    let sent = names::send_queued(&executor, registry, executor.from, &ndir, &mut done, &|m| eprintln!("executor: {m}")).unwrap();
    // The revert is ReservedForEns() (0x390928f8); the executor keeps the intent unsent.
    let reserved_sel = alloy_primitives::hex::encode(&keccak256(b"ReservedForEns()")[..4]);
    assert!(matches!(sent.first().map(|s| &s.1), Some(names::Sent::Kept(w)) if w.starts_with("would revert") && w.contains(&reserved_sel)), "{sent:?} ({reserved_sel})");
    assert_eq!(view(&dev, registry, IP00rNameRegistry::recordOfCall { lh: slh }).owner, Address::ZERO);
    std::fs::remove_file(&plain_path).unwrap(); // the endpoint refuses it (`reserved_for_ens`)
    let mut sun = plain.clone();
    sun.op = Op::Sunrise;
    sun.ens_deadline = dev.timestamp().unwrap() + 1800;
    sun.sig = Bytes::from(crate::ticket::sign(&owner_key, sun.digest().unwrap()).unwrap().to_vec());
    sun.ens_sig = Bytes::from(crate::ticket::sign(&ens_key, sun.sunrise_digest().unwrap()).unwrap().to_vec());
    let sun_file = sun.file_name().unwrap();
    std::fs::write(ndir.join(&sun_file), sun.to_json().to_string()).unwrap();
    let sent = names::send_queued(&executor, registry, executor.from, &ndir, &mut done, &|m| eprintln!("executor: {m}")).unwrap();
    assert!(matches!(sent.first().map(|s| &s.1), Some(names::Sent::Mined(_))), "{sent:?}");
    if let Some((_, names::Sent::Mined(tx))) = sent.first() {
        out["sunriseClaimGas"] = json!(gas_of(&dev, *tx));
    }
    let srec = view(&dev, registry, IP00rNameRegistry::recordOfCall { lh: slh });
    assert_eq!((srec.owner, srec.nonce, srec.generation), (owner_key.address, 1, 1));
    assert!(view(&dev, registry, IP00rNameRegistry::inviteUsedCall { inviteTag: sun.invite_tag }), "the sunrise spent its invite tag");
    done.remove(&sun.digest().unwrap());
    std::fs::write(ndir.join(&sun_file), sun.to_json().to_string()).unwrap();
    let sent = names::send_queued(&executor, registry, executor.from, &ndir, &mut done, &|m| eprintln!("executor: {m}")).unwrap();
    assert!(matches!(sent.first().map(|s| &s.1), Some(names::Sent::Dropped(_))), "the same sunrise again: {sent:?}");

    // 3. Pay by name inside the p00l.
    let cfg = nameresolver::Config {
        chain_id,
        registry,
        factory,
        pool,
        code_hash: view(&dev, factory, crate::names::IOneTimeReceiverFactory::RECEIVER_CODE_HASHCall {}),
        fee_bps: 25,
        receivers: dir.join("receivers"),
        name_day: 100,
        per_min: 1000,
        endings: vec!["p00r".into()],
    };
    let mut resolver = Resolver::new(cfg);
    let chain = EvmNames { evm: &dev, registry };
    let unix = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let answer = resolver.handle(&chain, &mut tmpl, json!({"v": 1, "op": "pay", "name": "alice.p00r"}).to_string().as_bytes(), unix()).unwrap();
    assert_eq!(answer["p00lAddrHash"].as_str().unwrap().parse::<B256>().unwrap(), addr_hash);
    assert!(answer["oneTime"].is_null(), "not delegated yet");
    assert_ne!(view(&dev, keys, IE2e::publishedAtCall { addrHash: addr_hash }), 0, "the key is in the key registry");

    let deposit_amount = 100_000_000u128; // 100 pUSD
    payer_eoa.send(usd, IE2e::mintCall { to: payer_eoa.from, a: U256::from(deposit_amount) }.abi_encode(), U256::ZERO).unwrap();
    payer_eoa.send(usd, IE2e::approveCall { s: pool, a: U256::from(deposit_amount) }.abi_encode(), U256::ZERO).unwrap();
    let mut rs = [0u8; 32];
    getrandom::getrandom(&mut rs).unwrap();
    // depositNote to the payer itself (`to` omitted), in a helper of its own.
    let dn = oneshot(
        &helper_bin,
        &[
            json!({"cmd": "open", "seed": seed_hex(0x0b), "account": 0, "chainId": chain_id, "pool": pool.to_string(), "birthday": birthday}),
            json!({"cmd": "depositNote", "asset": 1, "amount": deposit_amount.to_string(), "rseed": format!("0x{}", alloy_primitives::hex::encode(rs))}),
        ],
    )
    .remove(1);
    let tx = payer_eoa
        .send(
            pool,
            IE2e::depositCall { assetId: 1, amount: alloy_primitives::Uint::<96, 2>::from(deposit_amount), p: dn["p"].as_str().unwrap().parse().unwrap(), ciphertext: dn["ciphertext"].as_str().unwrap().parse().unwrap() }.abi_encode(),
            U256::ZERO,
        )
        .unwrap();
    out["depositGas"] = json!(gas_of(&dev, tx));
    let (mut payer_from, mut owner_from) = (0u64, 0u64);
    let st = payer.ingest(pool_logs(&dev, pool, &mut payer_from)).unwrap();
    assert_eq!(balance_of(&st, 1), deposit_amount, "{st}");
    let pay_amount = 40_000_000u128; // 40 pUSD to alice.p00r
    let mut entropy = [0u8; 96];
    getrandom::getrandom(&mut entropy).unwrap();
    let tp = Instant::now();
    let r = payer
        .transact(json!({"asset": 1, "amount": pay_amount.to_string(), "to": owner_full, "executor": executor.from.to_string(), "fee": "0", "validAfter": 0, "deadline": dev.timestamp().unwrap() + 600}), entropy)
        .unwrap();
    out["payProveMs"] = json!(r["proveMs"].as_u64().unwrap_or(tp.elapsed().as_millis() as u64));
    let tx = executor.send(pool, crate::swapdesk::transact_calldata(&r).unwrap(), U256::ZERO).unwrap();
    out["payTransactGas"] = json!(gas_of(&dev, tx));
    let st = owner.ingest(pool_logs(&dev, pool, &mut owner_from)).unwrap();
    assert_eq!(balance_of(&st, 1), pay_amount, "the owner's wallet finds the payment: {st}");

    // 4. One-time 0x: delegate, hand out, fund from an "exchange", sweep, find by the template rule.
    let (xk, xcc) = ([0x21u8; 32], [0x37u8; 32]);
    let xpub = nameresolver::tests::xpub_of(&xk, &xcc);
    let seed = [0x77u8; 32];
    let deadline = dev.timestamp().unwrap() + 600;
    let d = p00r_sdk::names::delegate_digest(chain_id, registry, lh, &owner_full, &seed, &xpub, 25, deadline);
    let sig = crate::ticket::sign(&owner_key, d).unwrap();
    let body = json!({"v": 1, "op": "delegate", "name": "alice.p00r", "address": owner_full, "seed": alloy_primitives::hex::encode(seed), "xpub": alloy_primitives::hex::encode(xpub), "feeBps": 25, "deadline": deadline, "sig": alloy_primitives::hex::encode(sig)});
    resolver.handle(&chain, &mut tmpl, body.to_string().as_bytes(), unix()).unwrap();
    let th = Instant::now();
    let a = resolver.handle(&chain, &mut tmpl, json!({"v": 1, "op": "receive", "name": "alice"}).to_string().as_bytes(), unix()).unwrap();
    out["handOutMs"] = json!(th.elapsed().as_millis() as u64);
    let h = Handed::from_json(&a["oneTime"]).unwrap();
    assert_eq!(view(&dev, factory, crate::names::IOneTimeReceiverFactory::addressOfCall { r: h.abi() }), h.address, "the factory agrees on the address");
    let paid = 250_000_000u128; // 250 pUSD from the exchange
    exchange.send(usd, IE2e::mintCall { to: exchange.from, a: U256::from(paid) }.abi_encode(), U256::ZERO).unwrap();
    let tx = exchange.send(usd, IE2e::transferCall { to: h.address, a: U256::from(paid) }.abi_encode(), U256::ZERO).unwrap();
    out["exchangeTransferGas"] = json!(gas_of(&dev, tx));
    let mut sw = crate::namesweep::Sweeper::new(crate::namesweep::Config { receivers: dir.join("receivers"), max_per_hour: 20, addr_gap: 600, watch_secs: 30 * 86_400 });
    let round = sw.round(&sweeper_evm, unix()).unwrap();
    assert_eq!(round.swept.len(), 1, "{round:?}");
    out["sweepGas"] = json!(gas_of(&dev, round.swept[0].2));
    let fee = paid * 25 / 10_000;
    assert_eq!(view(&dev, usd, IE2e::balanceOfCall { who: sweeper_evm.from }), U256::from(fee), "the sweeper's fee");
    assert_eq!(view(&dev, usd, IE2e::balanceOfCall { who: h.address }), U256::ZERO);
    // A second round finds nothing more (the gap, and an empty address).
    assert!(sw.round(&sweeper_evm, unix()).unwrap().swept.is_empty());
    let st = owner.ingest(pool_logs(&dev, pool, &mut owner_from)).unwrap();
    assert_eq!(balance_of(&st, 1), pay_amount + paid - fee, "the template note found from the Deposited event: {st}");
    out["oneTime"] = json!({"paid": paid.to_string(), "feeBps": 25, "fee": fee.to_string(), "net": (paid - fee).to_string()});
    out["payNameAmount"] = json!(pay_amount.to_string());
    out["wallMs"] = json!(t0.elapsed().as_millis() as u64);
    println!("NAMES_E2E {out}");
    let _ = std::fs::remove_dir_all(&dir);
}
