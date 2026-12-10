//! `p00r-sdk-cli`: a visitor's round trip on a local chain, with nothing but `p00r-sdk` on the EVM
//! side. **Stage: local testing.** Built only with `--features cli`; it talks to a node on
//! 127.0.0.1 and to nothing else.
//!
//! ```text
//! p00r-sdk-cli gate --rpc http://127.0.0.1:PORT --deployment STATE.json [--registry 0x…] [--report OUT.json]
//! ```
//!
//! `STATE.json` is what `contracts/script/Deploy.s.sol` writes to `OUT`. The node must be anvil
//! (the house roles use its unlocked dev accounts, `eth_signTypedData_v4` and its clock).
//!
//! What is real and what is a stand-in:
//! - **real**: every EVM call, on the deployed contracts; every digest, signature, calldata,
//!   decoded event and state read of the visitor's side comes from the SDK; the visitor's key
//!   signs in memory and its own transactions are raw EIP-1559 transactions signed here.
//! - **stand-in** (no Zcash chain): the ZEC payments are not made. A house light-client poster
//!   posts and finalizes a checkpoint whose block hash and note root are made up (the light
//!   client is optimistic: nobody challenges it here), and claims name a transaction id that
//!   does not exist. Nobody watches, so no claim is challenged. The clock is moved with anvil.

mod rpc;

use alloy_primitives::{hex, keccak256};
use alloy_sol_types::{SolCall, SolType};
use p00r_sdk::abi::IEscrow;
use p00r_sdk::calldata::{self, view};
use p00r_sdk::eip712::{Deployment, Permit, Registry, TEST_ZZEC_NAME, Token};
use p00r_sdk::envelope::{Action, Envelope};
use p00r_sdk::fee::{self, FeeModel};
use p00r_sdk::key::{DigestSigner, Signature, Signer};
use p00r_sdk::lanet::{self, ReceiverTree};
use p00r_sdk::order::{ClaimIntent, DIRECTION_ENTRY, DIRECTION_EXIT, FrontAuth, Intent, LANE_T, Order, PremiumSchedule, ReserveIntent, WithdrawIntent};
use p00r_sdk::state::{self, Event, FillStatus, OrderPhase};
use p00r_sdk::{Address, B256, U256, nonce, registry};
use rpc::{Receipt, Res, Rpc};
use serde_json::{Value, json};

alloy_sol_types::sol! {
    /// The house checkpoint poster's calls (a stand-in for the Zcash light-client workers).
    interface ILcHouse {
        function postCheckpoint(uint32 height, bytes32 blockHash, bytes32 ironwoodRoot, uint256 work) external payable returns (uint64 id);
        function finalizeCheckpoint(uint64 id) external;
        function postBond(uint256 work) external view returns (uint256);
        function chainWork(uint64 id) external view returns (uint256);
        function tipId() external view returns (uint64);
        function tipHeight() external view returns (uint32);
        function challengeWindow() external view returns (uint64);
    }
}

const ERRORS: &[&str] = &[
    "BadSignature()", "NonceUsed()", "SignatureExpired()", "NotExecutor()", "FeeTooHigh()", "BadIntegrator()", "BadOrder()", "BadPremium()", "BadAmount()", "BadStatus()",
    "BadPayHeight()", "BadBond()", "TooEarly()", "TooLate()", "OrderClosed()", "OrderExists()", "RecvRootUsed()", "NotLocker()", "NotFiller()", "NotFronter()", "BadAsset()",
    "BadData()", "PaymentTagUsed()", "NotAgent()", "EntriesPaused()", "AnchorCapReached()", "SettleCapReached()", "ZeroAddress()", "NotFinal()", "BadHeight()", "BadWork()",
    "ERC2612InvalidSigner(address,address)", "ERC2612ExpiredSignature(uint256)", "ERC20InsufficientAllowance(address,uint256,uint256)", "ERC20InsufficientBalance(address,uint256,uint256)",
    "StaleNonce()", "Expired()", "Frozen()",
];

fn error_name(data: &[u8]) -> String {
    if data.len() >= 4 {
        for e in ERRORS {
            if keccak256(e.as_bytes())[..4] == data[..4] {
                return (*e).into();
            }
        }
    }
    String::from_utf8(data.to_vec()).unwrap_or_else(|_| hex::encode_prefixed(data))
}

fn sdk<T>(r: p00r_sdk::Result<T>) -> Res<T> {
    r.map_err(|e| format!("sdk: {e}"))
}

/// One gate row.
struct Row {
    section: &'static str,
    check: String,
    how: String,
    ok: bool,
}

struct Gate {
    rpc: Rpc,
    dep: Deployment,
    token: Token,
    lc: Address,
    registry: Option<Registry>,
    rows: Vec<Row>,
    live: serde_json::Map<String, Value>,
    model: FeeModel,
    share: u16,
    // house roles (anvil dev accounts)
    faucet: Address,
    lp: Address,
    executor: Address,
    poster: Address,
    fronter: Address,
    wallet: Address,
    fallback_executor: Address,
    // the visitor
    visitor: Signer,
    pending: Vec<U256>,
    start_block: u64,
    /// Gas of every transaction sent, by action.
    gas: std::cell::RefCell<Vec<(String, u64)>>,
}

impl Gate {
    fn row(&mut self, section: &'static str, check: impl Into<String>, how: impl Into<String>, ok: bool) {
        let (check, how) = (check.into(), how.into());
        println!("{} | {section} | {check} | {how}", if ok { "PASS" } else { "FAIL" });
        self.rows.push(Row { section, check, how, ok });
    }

    fn view(&self, to: Address, data: &[u8]) -> Res<Vec<u8>> {
        self.rpc.call(to, data).map_err(|r| format!("view reverted: {}", error_name(&r.0)))
    }

    fn word(&self, to: Address, data: &[u8]) -> Res<U256> {
        sdk(state::decode_u256(&self.view(to, data)?))
    }

    /// A house transaction (unlocked dev account) that must succeed; the dry run names a revert.
    fn house(&self, from: Address, to: Address, data: &[u8], value: U256, what: &str) -> Res<Receipt> {
        if let Err(r) = self.rpc.call_from(from, to, data, value) {
            return Err(format!("{what}: reverts with {}", error_name(&r.0)));
        }
        let rc = self.rpc.send_unlocked(from, to, data, value)?;
        if !rc.ok {
            return Err(format!("{what}: transaction failed"));
        }
        self.gas.borrow_mut().push((what.to_string(), rc.gas_used));
        Ok(rc)
    }

    /// The visitor's own transaction (raw, signed with the SDK key).
    fn visitor_tx(&self, to: Address, data: &[u8], what: &str) -> Res<Receipt> {
        if let Err(r) = self.rpc.call_from(self.visitor.address(), to, data, U256::ZERO) {
            return Err(format!("{what}: reverts with {}", error_name(&r.0)));
        }
        let rc = self.rpc.send_signed(&self.visitor, to, data, U256::ZERO)?;
        if !rc.ok {
            return Err(format!("{what}: transaction failed"));
        }
        self.gas.borrow_mut().push((format!("{what} (visitor)"), rc.gas_used));
        Ok(rc)
    }

    /// The SDK's reading of a receipt's logs (escrow and token only).
    fn events(&self, rc: &Receipt) -> Res<Vec<Event>> {
        let mut out = Vec::new();
        for (addr, topics, data) in &rc.logs {
            if *addr == self.dep.escrow || *addr == self.token.address {
                if let Some(e) = sdk(state::decode_log(topics, data))? {
                    out.push(e);
                }
            }
        }
        Ok(out)
    }

    fn now(&self) -> Res<u64> {
        self.rpc.now()
    }

    fn intent_nonce(&mut self) -> Res<U256> {
        let me = self.visitor.address();
        for w in 0..4u64 {
            let word = self.word(self.dep.escrow, &view::nonce_bitmap(me, U256::from(w)))?;
            if let Some(n) = nonce::pick(U256::from(w), word, &self.pending) {
                self.pending.push(n);
                return Ok(n);
            }
        }
        Err("no free nonce".into())
    }

    fn intent(&mut self, max_fee: u128, executor: Address) -> Res<Intent> {
        let n = self.intent_nonce()?;
        Ok(Intent::simple(U256::from(max_fee), executor, n, self.now()? + 600, self.model.rung()))
    }

    /// The price the fee model uses: twice the latest base fee (an EIP-1559 sender's budget).
    /// Not `eth_gasPrice`: anvil adds a 1 gwei tip to it that the Base test network does not
    /// charge (its base fee here is 0.01 gwei, about Base's).
    fn gas_price(&self) -> Res<u128> {
        Ok(2 * self.rpc.base_fee()?)
    }

    /// The SDK's `maxFee` for `gas`, capped at `cap`.
    fn max_fee(&self, gas: u64, cap: u128) -> Res<u128> {
        fee::suggest_max_fee(&self.model, gas, self.gas_price()?, self.share, fee::MAX_FEE_HEADROOM_BPS, cap).ok_or_else(|| "no executor would take this intent at today's gas price".to_string())
    }

    /// What an executor asks: its want at today's price, at most `maxFee`.
    fn ask(&self, gas: u64, e: &Envelope) -> Res<U256> {
        Ok(U256::from(self.model.want(gas, self.gas_price()?, self.share)).min(e.intent.max_fee))
    }

    /// An envelope through its text and back, as it travels to an executor.
    fn travel(&self, e: &Envelope) -> Res<Envelope> {
        let text = e.to_json();
        sdk(Envelope::from_json_verified(&text, &self.dep, self.now()?))
    }

    fn record(&mut self, key: &str, v: Value) {
        self.live.insert(key.into(), v);
    }

    fn zzec_balance(&self, who: Address) -> Res<U256> {
        self.word(self.token.address, &view::balance_of(who))
    }

    fn give_zzec(&self, to: Address, amount: u64) -> Res<()> {
        self.house(self.faucet, self.token.address, &calldata::transfer(to, U256::from(amount)), U256::ZERO, "faucet transfer").map(|_| ())
    }

    fn approve(&self, from: Address, amount: U256) -> Res<()> {
        self.house(from, self.token.address, &calldata::approve(self.dep.escrow, amount), U256::ZERO, "approve").map(|_| ())
    }

    fn fill_bond(&self) -> Res<U256> {
        self.word(self.dep.escrow, &IEscrow::fillBondCall {}.abi_encode())
    }

    fn h_pay(&self) -> Res<u32> {
        let tip = sdk(state::decode_small(&self.view(self.lc, &view::tip_height())?, 32))? as u32;
        let lead = sdk(state::decode_small(&self.view(self.dep.escrow, &IEscrow::minPayLeadCall {}.abi_encode())?, 32))? as u32;
        Ok(tip + lead)
    }

    fn order_state(&self, id: B256) -> Res<state::OrderState> {
        sdk(state::decode_order(&self.view(self.dep.escrow, &view::get_order(id))?))
    }

    fn fill_state(&self, id: U256) -> Res<state::FillState> {
        sdk(state::decode_fill(&self.view(self.dep.escrow, &view::get_fill(id))?))
    }

    /// Stand-in for the light-client workers: posts a checkpoint at `height` with a made-up block
    /// hash and note root, waits out its challenge window, finalizes it. Returns its id.
    fn checkpoint(&self, height: u32) -> Res<u64> {
        let tip = ILcHouse::tipIdCall::abi_decode_returns(&self.view(self.lc, &ILcHouse::tipIdCall {}.abi_encode())?).map_err(|e| e.to_string())?;
        let parent_work = ILcHouse::chainWorkCall::abi_decode_returns(&self.view(self.lc, &ILcHouse::chainWorkCall { id: tip }.abi_encode())?).map_err(|e| e.to_string())?;
        let work = parent_work + U256::from(height);
        let bond = ILcHouse::postBondCall::abi_decode_returns(&self.view(self.lc, &ILcHouse::postBondCall { work }.abi_encode())?).map_err(|e| e.to_string())?;
        let post = ILcHouse::postCheckpointCall { height, blockHash: keccak256(format!("stand-in block {height}")), ironwoodRoot: keccak256(format!("stand-in root {height}")), work }.abi_encode();
        let id = ILcHouse::postCheckpointCall::abi_decode_returns(&self.rpc.call_from(self.poster, self.lc, &post, bond).map_err(|r| format!("postCheckpoint: {}", error_name(&r.0)))?).map_err(|e| e.to_string())?;
        self.house(self.poster, self.lc, &post, bond, "postCheckpoint")?;
        let window = ILcHouse::challengeWindowCall::abi_decode_returns(&self.view(self.lc, &ILcHouse::challengeWindowCall {}.abi_encode())?).map_err(|e| e.to_string())?;
        self.rpc.warp(window + 1)?;
        self.house(self.poster, self.lc, &ILcHouse::finalizeCheckpointCall { id }.abi_encode(), U256::ZERO, "finalizeCheckpoint")?;
        Ok(id)
    }

    /// The escrow's claim challenge window (the same selector as the light client's).
    fn challenge_window(&self) -> Res<u64> {
        ILcHouse::challengeWindowCall::abi_decode_returns(&self.view(self.dep.escrow, &ILcHouse::challengeWindowCall {}.abi_encode())?).map_err(|e| e.to_string())
    }
}

fn arg(args: &[String], k: &str) -> Option<String> {
    args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).cloned()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) != Some("gate") {
        eprintln!("usage: p00r-sdk-cli gate --rpc http://127.0.0.1:PORT --deployment STATE.json [--registry 0x…] [--report OUT.json]");
        std::process::exit(2);
    }
    match run(&args) {
        Ok(true) => {}
        Ok(false) => std::process::exit(1),
        Err(e) => {
            eprintln!("gate stopped: {e}");
            std::process::exit(1);
        }
    }
}

fn run(args: &[String]) -> Res<bool> {
    let rpc = Rpc::new(&arg(args, "--rpc").ok_or("--rpc is required")?)?;
    let st: Value = serde_json::from_str(&std::fs::read_to_string(arg(args, "--deployment").ok_or("--deployment is required")?).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let addr = |k: &str| -> Res<Address> { st[k].as_str().ok_or(format!("{k} missing"))?.parse().map_err(|_| format!("{k}: not an address")) };
    let chain = st["chainId"].as_u64().ok_or("chainId")?;
    if chain != rpc.chain_id {
        return Err(format!("the deployment is for chain {chain}, the node serves {}", rpc.chain_id));
    }
    let escrow = addr("escrow")?;
    let accts = rpc.accounts()?;
    if accts.len() < 10 {
        return Err("the node must be anvil with its dev accounts (unlocked)".into());
    }
    // The visitor's key: fixed for the gate, so the recorded answers are reproducible. Local testing only.
    let visitor = Signer::from_bytes(&keccak256("p00rtal c1a gate visitor (local testing only)").0).map_err(|e| e.to_string())?;
    let token_addr = addr("zzec")?;
    let mut g = Gate {
        dep: Deployment::new(chain, escrow),
        token: Token::new(TEST_ZZEC_NAME, chain, token_addr),
        lc: addr("lightClient")?,
        registry: arg(args, "--registry").map(|r| r.parse().map(|a| Registry::new(chain, a))).transpose().map_err(|_| "--registry: not an address")?,
        rows: Vec::new(),
        live: serde_json::Map::new(),
        model: FeeModel::DEFAULT,
        share: 0,
        faucet: addr("deployer")?,
        lp: accts[3],
        executor: accts[4],
        poster: accts[5],
        fronter: accts[6],
        wallet: accts[7],
        fallback_executor: accts[8],
        visitor,
        pending: Vec::new(),
        start_block: rpc.block_number()?,
        gas: Default::default(),
        rpc,
    };
    g.share = sdk(state::decode_small(&g.view(escrow, &view::premium_share_bps())?, 16))? as u16;
    g.record("chainId", json!(chain));
    g.record("escrow", json!(escrow.to_string()));
    g.record("token", json!(token_addr.to_string()));
    g.record("visitor", json!(g.visitor.address().to_string()));

    let steps: [(&str, fn(&mut Gate) -> Res<()>); 7] = [("views", views), ("typed data", typed_data_wallet), ("exit", exit_round_trip), ("entry", entry_round_trip), ("cancel", cancel_and_nonces), ("registry", registration), ("track", track)];
    for (name, step) in steps {
        if let Err(e) = step(&mut g) {
            g.row("stopped", name.to_string(), e, false);
            break;
        }
    }
    let ok = g.rows.iter().all(|r| r.ok);
    let n_ok = g.rows.iter().filter(|r| r.ok).count();
    println!("gate: {n_ok} of {} checks pass", g.rows.len());
    if let Some(p) = arg(args, "--report") {
        g.live.insert("gas".into(), Value::Array(g.gas.borrow().iter().map(|(w, n)| json!([w, n])).collect()));
        g.live.insert("rows".into(),Value::Array(g.rows.iter().map(|r| json!({"section": r.section, "check": r.check, "how": r.how, "ok": r.ok})).collect()));
        std::fs::write(&p, serde_json::to_string(&Value::Object(g.live.clone())).map_err(|e| e.to_string())? + "\n").map_err(|e| e.to_string())?;
    }
    Ok(ok)
}

// ------------------------------------------------------------------ views

fn views(g: &mut Gate) -> Res<()> {
    let ds = sdk(state::decode_b256(&g.view(g.dep.escrow, &view::domain_separator())?))?;
    g.row("views", "escrow domainSeparator()", format!("{ds}"), ds == g.dep.domain_separator());
    let name = alloy_sol_types::sol_data::String::abi_decode(&g.view(g.token.address, &p00r_sdk::abi::IToken::nameCall {}.abi_encode())?).map_err(|e| e.to_string())?;
    g.row("views", "token name()", name.clone(), name == TEST_ZZEC_NAME);
    let tds = sdk(state::decode_b256(&g.view(g.token.address, &view::token_domain_separator())?))?;
    g.row("views", "token DOMAIN_SEPARATOR()", format!("{tds}"), tds == g.token.domain_separator());
    let z = sdk(state::decode_address(&g.view(g.dep.escrow, &view::zzec())?))?;
    let lc = sdk(state::decode_address(&g.view(g.dep.escrow, &view::light_client())?))?;
    g.row("views", "escrow zZEC() and lightClient()", "decoded addresses equal the deployment's", z == g.token.address && lc == g.lc);
    let (on, tip) = IEscrow::feeCapParamsCall::abi_decode_returns(&g.view(g.dep.escrow, &view::fee_cap_params())?).map(|r| (r.on, r.tipWei)).map_err(|e| e.to_string())?;
    let cap = g.word(g.dep.escrow, &view::fee_cap_for(U256::from(300_000), U256::from(1_000_000_000u64), 100))?;
    g.row("views", "feeCapFor with the cap off (a rollup's role)", format!("on={on} tip={tip}; feeCapFor = 2^256-1"), !on && cap == U256::MAX);
    g.record("domainSeparator", json!(ds.to_string()));
    g.record("tokenDomainSeparator", json!(tds.to_string()));
    Ok(())
}

// ------------------------------------------------------------------ typed data, signed by a wallet

/// For every digest: anvil, as a wallet holding its own key, signs the SDK's typed-data JSON with
/// `eth_signTypedData_v4`, and the signer must recover from the SDK's own digest.
fn typed_data_wallet(g: &mut Gate) -> Res<()> {
    let w = g.wallet;
    let now = g.now()?;
    let i = Intent { max_fee: U256::from(5_000), executor: g.executor, nonce: U256::from(259), deadline: U256::from(now + 600), open_after: 0, integrator: Address::repeat_byte(0x1b), integrator_bps: 25, eth_zat_rung: 99 };
    let o = Order { direction: DIRECTION_EXIT, locker: w, taker: Address::ZERO, amount: U256::from(10_000_000u64), min_fill: U256::from(2_500_000u64), recv_root: B256::repeat_byte(4), expiry: now + 3_600, nonce: U256::from(u64::MAX) + U256::from(1), agent: Address::ZERO };
    let p = PremiumSchedule { start_bps: 150, end_bps: 90, duration: 600 };
    let r = ReserveIntent { order_id: B256::repeat_byte(0x0d), amount: U256::from(1_000_000u64), beneficiary: w, premium_bps: 120 };
    let wd = WithdrawIntent { owner: w, to: Address::repeat_byte(0x99), amount: U256::from(77) };
    let c = ClaimIntent { fill_id: U256::from(4), checkpoint_id: u64::MAX, lane: 1, payment_tag: B256::repeat_byte(5), data_hash: keccak256([1u8, 2, 3]) };
    let a = FrontAuth { fill_id: U256::from(5), fronter: Address::ZERO, asset: g.token.address, min_out: U256::from(99), nonce: U256::from(3), deadline: U256::from(now + 600) };
    let pm = Permit { owner: w, spender: g.dep.escrow, value: U256::MAX, nonce: U256::ZERO, deadline: U256::from(now + 600) };
    let reg = g.registry.unwrap_or(Registry::new(g.dep.chain_id, Address::repeat_byte(0x7e)));
    let d = g.dep;
    let docs: Vec<(&str, String, B256)> = vec![
        ("OpenIntent", d.open_typed_data(&o, &p, &i), d.open_digest(&o, &p, &i)),
        ("ReserveIntent", d.reserve_typed_data(&r, &i), d.reserve_digest(&r, &i)),
        ("WithdrawIntent", d.withdraw_typed_data(&wd, &i), d.withdraw_digest(&wd, &i)),
        ("ClaimIntent", d.claim_typed_data(&c, &i), d.claim_digest(&c, &i)),
        ("Front", d.front_typed_data(&a, w), d.front_digest(&a, w)),
        ("ReleaseUnserved", d.release_unserved_typed_data(U256::from(6), U256::from(7), U256::from(now + 600)), d.release_unserved_digest(U256::from(6), U256::from(7), U256::from(now + 600))),
        ("Permit", g.token.permit_typed_data(&pm), g.token.permit_digest(&pm)),
        ("Register", reg.register_typed_data(w, B256::repeat_byte(0x11), 1, now + 600), reg.register_digest(w, B256::repeat_byte(0x11), 1, now + 600)),
    ];
    for (name, json_text, digest) in docs {
        let sig = g.rpc.sign_typed_data(w, &json_text)?;
        let rec = Signature::from_bytes(&sig).and_then(|s| s.recover(digest));
        let ok = rec == Ok(w);
        g.row("typed data", format!("{name}: a wallet signs the SDK's JSON"), "anvil eth_signTypedData_v4; the signer recovers from the SDK's digest", ok);
    }
    // The front digest also has a view on the escrow: the SDK's must equal it.
    let live = sdk(state::decode_b256(&g.view(g.dep.escrow, &view::front_digest(&a, w))?))?;
    g.row("typed data", "Front: escrow frontDigest(a, holder)", format!("{live}"), live == d.front_digest(&a, w));
    Ok(())
}

// ------------------------------------------------------------------ the exit (visitor locks zZEC, gets ZEC)

fn exit_round_trip(g: &mut Gate) -> Res<()> {
    let me = g.visitor.address();
    let escrow = g.dep.escrow;
    g.give_zzec(me, 30_000_000)?;
    g.row("exit", "the visitor holds test zZEC (the faucet's stand-in: a transfer)", "balanceOf decoded", g.zzec_balance(me)? == U256::from(30_000_000u64));

    // Receivers: 256 one-time Lane T receivers at the visitor's t-address (a stand-in string).
    let tree = sdk(ReceiverTree::one_address("tmC1aVisitorStandInReceiverAddr00", keccak256("c1a exit order salt")))?;
    let now = g.now()?;
    let amount = U256::from(10_000_000u64);
    let o = Order { direction: DIRECTION_EXIT, locker: me, taker: Address::ZERO, amount, min_fill: U256::from(2_500_000u64), recv_root: tree.root(), expiry: now + 3_600, nonce: U256::from(now), agent: Address::ZERO };
    sdk(o.validate(now, escrow))?;
    let premium = PremiumSchedule::fixed(0);
    let max_premium = sdk(state::decode_small(&g.view(escrow, &view::max_premium_bps())?, 16))? as u16;
    sdk(premium.validate(max_premium))?;
    let balance = g.zzec_balance(me)?.to::<u128>();
    let max_fee = g.max_fee(fee::gas::OPEN, balance - amount.to::<u128>())?;
    let i = g.intent(max_fee, g.executor)?;
    // Permit for the order and the fee: the visitor needs no ETH.
    let pnonce = g.word(g.token.address, &view::permit_nonce(me))?;
    let permit = Permit { owner: me, spender: escrow, value: amount + i.max_fee, nonce: pnonce, deadline: i.deadline };
    let psig = sdk(g.visitor.sign_digest(g.token.permit_digest(&permit)))?;
    let env = sdk(Envelope::sign(&g.dep, Action::Open { order: o.clone(), premium }, i, &g.visitor))?;
    let env = g.travel(&env)?;

    // The executor (house) submits the permit, then the open.
    let rc = g.house(g.executor, g.token.address, &calldata::permit(&permit, &psig), U256::ZERO, "permit")?;
    let ev = g.events(&rc)?;
    let allowance = g.word(g.token.address, &view::allowance(me, escrow))?;
    g.row("exit", "permit digest: the token accepts the SDK's permit", format!("tx {}; Approval decoded; nonces {} -> {}", rc.hash, pnonce, pnonce + U256::from(1)), ev.iter().any(|e| matches!(e, Event::Approval { owner, .. } if *owner == me)) && allowance == permit.value);
    let fee = g.ask(fee::gas::OPEN, &env)?;
    let rc = g.house(g.executor, escrow, &sdk(calldata::submit(&env, fee, None))?, U256::ZERO, "openWithSig")?;
    let ev = g.events(&rc)?;
    let id = g.dep.order_id(&o);
    let executed = ev.iter().any(|e| matches!(e, Event::IntentExecuted { signer, nonce, .. } if *signer == me && *nonce == env.intent.nonce));
    let opened = ev.iter().any(|e| matches!(e, Event::OrderOpened { order_id, order } if *order_id == id && *order == o));
    g.row("exit", "open digest: the escrow accepts openWithSig", format!("tx {}; IntentExecuted(signer = visitor) and OrderOpened(id = SDK orderId) decoded; fee {fee} of maxFee {max_fee}", rc.hash), executed && opened);
    let live_id = sdk(state::decode_b256(&g.view(escrow, &view::order_id(&o))?))?;
    g.row("exit", "orderId(o) view", format!("{live_id}"), live_id == id);
    g.record("open", json!({"envelope": serde_json::from_str::<Value>(&env.to_json()).unwrap(), "tx": rc.hash.to_string(), "orderId": live_id.to_string()}));
    g.record("permit", json!({"owner": me.to_string(), "spender": escrow.to_string(), "value": permit.value.to_string(), "nonce": permit.nonce.to_string(), "deadline": permit.deadline.to_string(), "sig": psig.to_hex(), "tx": rc.hash.to_string()}));

    let os = g.order_state(id)?;
    g.row("exit", "the visitor tracks the order (getOrder decoded)", format!("{:?}, available {}", os.phase(g.now()?), os.available), os.phase(g.now()?) == OrderPhase::Open && os.available == amount && os.recv_root == tree.root());

    // A house LP fills half: it reserves (bonds), pays ZEC (stand-in), claims Lane T, settles.
    g.give_zzec(g.lp, 100_000_000)?;
    g.approve(g.lp, U256::MAX)?;
    let fill_amount = U256::from(5_000_000u64);
    let h_pay = g.h_pay()?;
    let rc = g.house(g.lp, escrow, &calldata::reserve(id, fill_amount, h_pay), g.fill_bond()?, "reserve")?;
    let ev = g.events(&rc)?;
    let Some((fill_id, leaf, h_proof)) = ev.iter().find_map(|e| match e {
        Event::FillReserved { fill_id, order_id, leaf_index, h_proof, .. } if *order_id == id => Some((*fill_id, *leaf_index, *h_proof)),
        _ => None,
    }) else {
        return Err("no FillReserved".into());
    };
    g.row("exit", "the LP's reservation (FillReserved decoded)", format!("fill {fill_id}, leaf {leaf}, hPay {h_pay}"), true);
    // The LP gets the receiver with its quote and checks it against the order's root.
    let recv = sdk(tree.receiver(leaf))?;
    let binding = sdk(state::decode_b256(&g.view(escrow, &view::fill_binding(fill_id))?))?;
    let f = g.fill_state(fill_id)?;
    g.row("exit", "fillBinding(fillId) view = the SDK's", format!("{binding}"), binding == lanet::fill_binding(g.dep.chain_id, escrow, fill_id, f.filler, f.beneficiary));
    g.row("exit", "the receiver opens the order's root", format!("leaf {leaf}"), recv.opens(os.recv_root));
    // STAND-IN: the ZEC payment. A made-up txid; no Zcash chain exists here.
    let txid = hex::encode(keccak256(format!("stand-in payment for fill {fill_id}")));
    let cp = g.checkpoint(h_proof + 1)?;
    let data = recv.claim_data(&txid, 0);
    let tag = lanet::payment_tag(&txid, 0);
    let rc = g.house(g.lp, escrow, &calldata::claim(fill_id, cp, LANE_T, tag, &data), U256::ZERO, "claim")?;
    let posted = g.events(&rc)?.into_iter().find_map(|e| match e {
        Event::ClaimPosted { fill_id: f, data, payment_tag, .. } if f == fill_id => Some((data, payment_tag)),
        _ => None,
    });
    let opens = posted.as_ref().is_some_and(|(d, t)| lanet::ClaimData::decode(d).map(|c| c.opens(tree.root(), leaf, *t)).unwrap_or(false));
    g.row("exit", "the visitor reads the LP's claim (ClaimPosted, Lane T data decoded)", "the claim names the visitor's receiver at its leaf", opens);
    g.rpc.warp(g.challenge_window()? + 1)?;
    let rc = g.house(g.lp, escrow, &calldata::finalize_claim(fill_id), U256::ZERO, "finalizeClaim")?;
    let settled = g.events(&rc)?.iter().any(|e| matches!(e, Event::FillSettled { fill_id: f, .. } if *f == fill_id));
    let f = g.fill_state(fill_id)?;
    g.row("exit", "the fill settles (FillSettled, getFill decoded)", format!("{:?}", f.status), settled && f.status == FillStatus::Settled);
    g.record("exitOrderId", json!(id.to_string()));
    Ok(())
}

// ------------------------------------------------------------------ the entry (visitor pays ZEC, gets zZEC)

fn entry_round_trip(g: &mut Gate) -> Res<()> {
    let me = g.visitor.address();
    let escrow = g.dep.escrow;
    // The house LP's entry order, with its own Lane T receivers; it is its own agent.
    let lp_tree = sdk(ReceiverTree::one_address("tmC1aHouseLpStandInReceiverAddr0", keccak256("c1a entry order salt")))?;
    let now = g.now()?;
    let o = Order { direction: DIRECTION_ENTRY, locker: g.lp, taker: Address::ZERO, amount: U256::from(10_000_000u64), min_fill: U256::from(1_000_000u64), recv_root: lp_tree.root(), expiry: now + 3_600, nonce: U256::from(now), agent: g.lp };
    let rc = g.house(g.lp, escrow, &calldata::open(&o), U256::ZERO, "open (LP)")?;
    let id = g.dep.order_id(&o);
    g.row("entry", "the LP's entry order (OrderOpened decoded)", format!("tx {}", rc.hash), g.events(&rc)?.iter().any(|e| matches!(e, Event::OrderOpened { order_id, .. } if *order_id == id)));

    // The sponsor (house executor) posts the bonds for the visitor's fills.
    g.give_zzec(g.executor, 20_000_000)?;
    g.approve(g.executor, U256::MAX)?;
    let protocol_fee = sdk(state::decode_small(&g.view(escrow, &IEscrow::protocolFeeBpsCall {}.abi_encode())?, 16))? as u128;
    let mut fills = Vec::new();
    for (label, amount) in [("A (fallback claim)", 3_000_000u64), ("C (fronted)", 2_000_000), ("B (released unserved)", 1_000_000)] {
        // The escrow refuses a fee above the fill's payout: cap maxFee there.
        let payout = amount as u128 - amount as u128 * protocol_fee / 10_000;
        let max_fee = g.max_fee(fee::gas::RESERVE_ALL, payout)?;
        let i = g.intent(max_fee, g.executor)?;
        let r = ReserveIntent { order_id: id, amount: U256::from(amount), beneficiary: me, premium_bps: 0 };
        let env = g.travel(&sdk(Envelope::sign(&g.dep, Action::Reserve(r), i, &g.visitor))?)?;
        let fee = g.ask(fee::gas::RESERVE_ALL, &env)?;
        let h_pay = g.h_pay()?;
        let rc = g.house(g.executor, escrow, &sdk(calldata::submit(&env, fee, Some(h_pay)))?, g.fill_bond()?, "reserveWithSig")?;
        let ev = g.events(&rc)?;
        let executed = ev.iter().any(|e| matches!(e, Event::IntentExecuted { signer, .. } if *signer == me));
        let Some((fill_id, leaf, h_proof)) = ev.iter().find_map(|e| match e {
            Event::FillReserved { fill_id, beneficiary, filler, leaf_index, h_proof, .. } if *beneficiary == me && *filler == g.executor => Some((*fill_id, *leaf_index, *h_proof)),
            _ => None,
        }) else {
            return Err("no FillReserved for the visitor".into());
        };
        g.row("entry", format!("reserve digest: reserveWithSig, fill {label}"), format!("tx {}; IntentExecuted(signer = visitor), FillReserved(beneficiary = visitor, filler = sponsor)", rc.hash), executed);
        if fills.is_empty() {
            g.record("reserve", json!({"envelope": serde_json::from_str::<Value>(&env.to_json()).unwrap(), "hPay": h_pay, "fee": fee.to_string(), "tx": rc.hash.to_string()}));
        }
        if !label.starts_with('B') {
            // The agent hands out the receiver at once (B: never, so it can be released).
            g.house(g.lp, escrow, &calldata::mark_leaf_sent(fill_id), U256::ZERO, "markLeafSent")?;
        }
        fills.push((fill_id, leaf, h_proof, amount));
    }
    let (fill_a, leaf_a, h_proof_a, _) = fills[0];
    let (fill_c, _, _, _) = fills[1];
    let (fill_b, _, _, _) = fills[2];

    // Front fill C: the visitor sells its payout now. The sponsor, still the claimant, signs the
    // same digest through its wallet (typed data); the fronter pays at least minOut.
    let now = g.now()?;
    let a = FrontAuth { fill_id: fill_c, fronter: g.fronter, asset: g.token.address, min_out: U256::ZERO, nonce: g.intent_nonce()?, deadline: U256::from(now + 600) };
    let amounts = IEscrow::settlementAmountsCall::abi_decode_returns(&g.view(escrow, &IEscrow::settlementAmountsCall { fillId: fill_c }.abi_encode())?).map_err(|e| e.to_string())?;
    let a = FrontAuth { min_out: amounts.toHolder, ..a };
    let holder_sig = sdk(g.visitor.sign_digest(g.dep.front_digest(&a, me)))?;
    let sponsor_sig = sdk(Signature::from_bytes(&g.rpc.sign_typed_data(g.executor, &g.dep.front_typed_data(&a, me))?))?;
    let live = sdk(state::decode_b256(&g.view(escrow, &view::front_digest(&a, me))?))?;
    g.give_zzec(g.fronter, 20_000_000)?;
    g.approve(g.fronter, U256::MAX)?;
    let before = g.zzec_balance(me)?;
    let rc = g.house(g.fronter, escrow, &calldata::front(&a, amounts.toHolder, &holder_sig, Some(&sponsor_sig)), U256::ZERO, "front")?;
    let fronted = g.events(&rc)?.iter().any(|e| matches!(e, Event::FillFronted { fill_id, fronter } if *fill_id == fill_c && *fronter == g.fronter));
    let paid = g.zzec_balance(me)? - before;
    g.row("entry", "front digest: the escrow accepts front (visitor's SDK signature, sponsor's wallet signature)", format!("tx {}; frontDigest view = SDK; FillFronted decoded; the visitor got {paid} now", rc.hash), fronted && live == g.dep.front_digest(&a, me) && paid == amounts.toHolder);
    g.record("front", json!({"fillId": fill_c.to_string(), "holder": me.to_string(), "fronter": a.fronter.to_string(), "asset": a.asset.to_string(), "minOut": a.min_out.to_string(), "nonce": a.nonce.to_string(), "deadline": a.deadline.to_string(), "digest": live.to_string(), "holderSig": holder_sig.to_hex(), "tx": rc.hash.to_string()}));

    // Release fill B: its agent never handed out the receiver; after leafWait the sponsor
    // releases it with the visitor's signature, and gets its bonds back.
    g.rpc.warp(5)?;
    let n = g.intent_nonce()?;
    let deadline = U256::from(g.now()? + 600);
    let rsig = sdk(g.visitor.sign_digest(g.dep.release_unserved_digest(fill_b, n, deadline)))?;
    let rc = g.house(g.executor, escrow, &calldata::release_unserved(fill_b, n, deadline, Some(&rsig)), U256::ZERO, "releaseUnserved")?;
    let released = g.events(&rc)?.iter().any(|e| matches!(e, Event::ReleasedUnserved { fill_id, by } if *fill_id == fill_b && *by == g.executor));
    let fb = g.fill_state(fill_b)?;
    g.row("entry", "releaseUnserved digest: the escrow accepts the sponsor's release with the visitor's signature", format!("tx {}; ReleasedUnserved decoded; fill {:?}", rc.hash, fb.status), released && fb.status == FillStatus::Released);
    g.record("releaseUnserved", json!({"fillId": fill_b.to_string(), "nonce": n.to_string(), "deadline": deadline.to_string(), "signer": me.to_string(), "sig": rsig.to_hex(), "tx": rc.hash.to_string()}));

    // Fill A: the visitor pays ZEC (STAND-IN), the sponsor goes silent, and the visitor claims
    // itself (claimWithSig) through another executor, which posts fresh bonds.
    let txid = hex::encode(keccak256(format!("stand-in payment for fill {fill_a}")));
    let recv = sdk(lp_tree.receiver(leaf_a))?;
    let cp = g.checkpoint(h_proof_a + 1)?;
    let head_start = sdk(state::decode_u256(&g.view(escrow, &IEscrow::fallbackOpensAtCall { fillId: fill_a }.abi_encode())?))?.to::<u64>();
    let wait = head_start.saturating_sub(g.now()?) + 1;
    g.rpc.warp(wait)?;
    let data = recv.claim_data(&txid, 0);
    let c = ClaimIntent { fill_id: fill_a, checkpoint_id: cp, lane: LANE_T, payment_tag: lanet::payment_tag(&txid, 0), data_hash: keccak256(&data) };
    let payout = 3_000_000u128 - 3_000_000 * protocol_fee / 10_000;
    let max_fee = g.max_fee(fee::gas::CLAIM_ALL, payout)?;
    let i = g.intent(max_fee, g.fallback_executor)?;
    let env = g.travel(&sdk(Envelope::sign(&g.dep, Action::Claim { claim: c, data: data.clone() }, i, &g.visitor))?)?;
    g.give_zzec(g.fallback_executor, 20_000_000)?;
    g.approve(g.fallback_executor, U256::MAX)?;
    let fee = g.ask(fee::gas::CLAIM_ALL, &env)?;
    let rc = g.house(g.fallback_executor, escrow, &sdk(calldata::submit(&env, fee, None))?, g.fill_bond()?, "claimWithSig")?;
    let ev = g.events(&rc)?;
    let ok = ev.iter().any(|e| matches!(e, Event::IntentExecuted { signer, .. } if *signer == me)) && ev.iter().any(|e| matches!(e, Event::FallbackClaimed { fill_id, executor } if *fill_id == fill_a && *executor == g.fallback_executor));
    g.row("entry", "claim digest: the escrow accepts claimWithSig (the visitor's fallback claim)", format!("tx {}; IntentExecuted(signer = visitor), FallbackClaimed decoded", rc.hash), ok);
    g.record("claim", json!({"envelope": serde_json::from_str::<Value>(&env.to_json()).unwrap(), "fee": fee.to_string(), "tx": rc.hash.to_string()}));
    g.rpc.warp(g.challenge_window()? + 1)?;
    let credit_before = g.word(escrow, &view::zzec_credit(me))?;
    let rc = g.house(g.poster, escrow, &calldata::finalize_claim(fill_a), U256::ZERO, "finalizeClaim")?;
    let to_holder = g.events(&rc)?.into_iter().find_map(|e| match e {
        Event::FillSettled { fill_id, to_holder } if fill_id == fill_a => Some(to_holder),
        _ => None,
    });
    let credit = g.word(escrow, &view::zzec_credit(me))?;
    g.row("entry", "the fill settles to the visitor (FillSettled decoded, zzecCredit read)", format!("payout {} tzat to the visitor's credit", credit - credit_before), to_holder.is_some_and(|t| t == credit - credit_before));

    // The visitor withdraws its credit without ETH: a withdraw intent.
    withdraw_all(g, "entry")
}

/// The visitor withdraws its whole credit through a withdraw intent.
fn withdraw_all(g: &mut Gate, section: &'static str) -> Res<()> {
    let me = g.visitor.address();
    let credit = g.word(g.dep.escrow, &view::zzec_credit(me))?;
    let max_fee = g.max_fee(fee::gas::WITHDRAW, credit.to::<u128>())?;
    let i = g.intent(max_fee, g.executor)?;
    let env = g.travel(&sdk(Envelope::sign(&g.dep, Action::Withdraw(WithdrawIntent { owner: me, to: me, amount: credit }), i, &g.visitor))?)?;
    let fee = g.ask(fee::gas::WITHDRAW, &env)?;
    let before = g.zzec_balance(me)?;
    let rc = g.house(g.executor, g.dep.escrow, &sdk(calldata::submit(&env, fee, None))?, U256::ZERO, "withdrawZzecWithSig")?;
    let ev = g.events(&rc)?;
    let got = g.zzec_balance(me)? - before;
    let ok = ev.iter().any(|e| matches!(e, Event::IntentExecuted { signer, .. } if *signer == me)) && ev.iter().any(|e| matches!(e, Event::Withdrawn { from, to, zzec, .. } if *from == me && *to == me && *zzec == got)) && got == credit - fee;
    g.row(section, "withdraw digest: the escrow accepts withdrawZzecWithSig", format!("tx {}; Withdrawn decoded; {got} tzat to the visitor = credit {credit} - fee {fee}", rc.hash), ok);
    if !g.live.contains_key("withdraw") {
        g.record("withdraw", json!({"envelope": serde_json::from_str::<Value>(&env.to_json()).unwrap(), "fee": fee.to_string(), "tx": rc.hash.to_string()}));
    }
    Ok(())
}

// ------------------------------------------------------------------ cancel, nonces, and the visitor's own gas

fn cancel_and_nonces(g: &mut Gate) -> Res<()> {
    let me = g.visitor.address();
    let escrow = g.dep.escrow;
    let id: B256 = g.live["exitOrderId"].as_str().ok_or("no exit order")?.parse().map_err(|_| "order id")?;
    // A drip: the visitor needs a little ETH for its own transactions.
    g.house(g.faucet, me, &[], U256::from(10_000_000_000_000_000u64), "drip")?;
    let rc = g.visitor_tx(escrow, &calldata::cancel(id), "cancel")?;
    let returned = g.events(&rc)?.into_iter().find_map(|e| match e {
        Event::OrderCancelled { order_id, returned } if order_id == id => Some(returned),
        _ => None,
    });
    let os = g.order_state(id)?;
    g.row("cancel", "the visitor cancels the rest of its exit order (its own signed transaction)", format!("tx {}; OrderCancelled returned {:?}; {:?}", rc.hash, returned, os.phase(g.now()?)), returned == Some(U256::from(5_000_000u64)) && os.phase(g.now()?) == OrderPhase::Cancelled);
    withdraw_all(g, "cancel")?;

    // A signed intent the visitor takes back: invalidateNonces, then the executor's try fails.
    let i = g.intent(1_000, g.executor)?;
    let env = sdk(Envelope::sign(&g.dep, Action::Withdraw(WithdrawIntent { owner: me, to: me, amount: U256::from(1) }), i, &g.visitor))?;
    let masks = nonce::invalidate_masks(&[env.intent.nonce]);
    let (word, mask) = masks[0];
    let rc = g.visitor_tx(escrow, &calldata::invalidate_nonces(word, mask), "invalidateNonces")?;
    let inv = g.events(&rc)?.iter().any(|e| matches!(e, Event::NoncesInvalidated { owner, word_pos, mask: m } if *owner == me && *word_pos == word && *m == mask));
    let refused = g.rpc.call_from(g.executor, escrow, &sdk(calldata::submit(&env, U256::ZERO, None))?, U256::ZERO).err().map(|r| error_name(&r.0));
    g.row("cancel", "a signed intent taken back (invalidateNonces), then refused", format!("NoncesInvalidated decoded; the executor's dry run: {refused:?}"), inv && refused.as_deref() == Some("NonceUsed()"));
    // A damaged signature is refused by the escrow (BadSignature), so the checks above can fail.
    let i = g.intent(1_000, g.executor)?;
    let mut env = sdk(Envelope::sign(&g.dep, Action::Withdraw(WithdrawIntent { owner: me, to: me, amount: U256::from(1) }), i, &g.visitor))?;
    env.intent.max_fee += U256::from(1);
    let refused = g.rpc.call_from(g.executor, escrow, &sdk(calldata::submit(&env, U256::ZERO, None))?, U256::ZERO).err().map(|r| error_name(&r.0));
    g.row("cancel", "control: a signature over other fields is refused", format!("{refused:?}"), refused.as_deref() == Some("BadSignature()"));
    Ok(())
}

// ------------------------------------------------------------------ the visitor's history from the logs

/// Every escrow and token log since the gate began, decoded by the SDK (`eth_getLogs`): what a
/// client reads to show a visitor its orders and fills after a restart.
fn track(g: &mut Gate) -> Res<()> {
    let me = g.visitor.address();
    let mut kinds = std::collections::BTreeMap::<&'static str, usize>::new();
    let (mut known, mut unknown) = (0usize, 0usize);
    for addr in [g.dep.escrow, g.token.address] {
        for (topics, data) in g.rpc.logs(addr, g.start_block)? {
            match sdk(state::decode_log(&topics, &data))? {
                Some(e) => {
                    known += 1;
                    let mine = match &e {
                        Event::OrderOpened { order, .. } => order.locker == me,
                        Event::FillReserved { beneficiary, .. } => *beneficiary == me,
                        Event::IntentExecuted { signer, .. } => *signer == me,
                        Event::Withdrawn { from, .. } => *from == me,
                        Event::NoncesInvalidated { owner, .. } => *owner == me,
                        _ => false,
                    };
                    if mine {
                        *kinds.entry(event_name(&e)).or_default() += 1;
                    }
                }
                None => unknown += 1,
            }
        }
    }
    let want = [("OrderOpened", 1), ("FillReserved", 3), ("IntentExecuted", 7), ("Withdrawn", 2), ("NoncesInvalidated", 1)];
    let ok = want.iter().all(|(k, n)| kinds.get(k).copied() == Some(*n));
    g.row("track", "the visitor's history from eth_getLogs, decoded", format!("{known} logs decoded, {unknown} of other kinds, none malformed; the visitor's: {kinds:?}"), ok);
    Ok(())
}

fn event_name(e: &Event) -> &'static str {
    match e {
        Event::OrderOpened { .. } => "OrderOpened",
        Event::FillReserved { .. } => "FillReserved",
        Event::IntentExecuted { .. } => "IntentExecuted",
        Event::Withdrawn { .. } => "Withdrawn",
        Event::NoncesInvalidated { .. } => "NoncesInvalidated",
        _ => "other",
    }
}

// ------------------------------------------------------------------ hidden registration

fn registration(g: &mut Gate) -> Res<()> {
    let Some(reg) = g.registry else {
        g.row("registry", "TesterRegistry", "not deployed for this run (--registry not given)", true);
        return Ok(());
    };
    let me = g.visitor.address();
    let claim_address = Address::repeat_byte(0xaa);
    let salt = keccak256("c1a registration salt (local testing only)");
    let commitment = registry::commitment(claim_address, salt);
    let ticket = registry::ticket_line(claim_address, salt);
    g.row("registry", "ticket line round trip", ticket.clone(), registry::parse_ticket(&ticket) == Ok((claim_address, salt)));
    let live_c = sdk(state::decode_b256(&g.view(reg.address, &p00r_sdk::abi::IRegistry::commitmentOfCall { claimAddress: claim_address, salt }.abi_encode())?))?;
    g.row("registry", "commitmentOf(address, salt) view", format!("{live_c}"), live_c == commitment);
    let ds = sdk(state::decode_b256(&g.view(reg.address, &p00r_sdk::abi::IRegistry::DOMAIN_SEPARATORCall {}.abi_encode())?))?;
    g.row("registry", "registry DOMAIN_SEPARATOR()", format!("{ds}"), ds == reg.domain_separator());
    let deadline = g.now()? + 600;
    let live_d = sdk(state::decode_b256(&g.view(reg.address, &p00r_sdk::abi::IRegistry::registerDigestCall { workerKey: me, claimCommitment: commitment, nonce: 1, deadline }.abi_encode())?))?;
    let r = sdk(registry::sign_registration(&reg, &g.visitor, commitment, 1, deadline))?;
    let rc = g.house(g.executor, reg.address, &calldata::register(&r), U256::ZERO, "register")?;
    let rec = p00r_sdk::abi::IRegistry::recordOfCall::abi_decode_returns(&g.view(reg.address, &view::record_of(me))?).map_err(|e| e.to_string())?;
    g.row("registry", "register digest: the registry accepts the SDK's registration", format!("tx {}; registerDigest view = SDK; recordOf = the commitment", rc.hash), live_d == reg.register_digest(me, commitment, 1, deadline) && rec.claimCommitment == commitment && rec.nonce == 1);
    g.record("register", json!({"registry": reg.address.to_string(), "workerKey": me.to_string(), "claimCommitment": commitment.to_string(), "nonce": 1, "deadline": deadline, "digest": live_d.to_string(), "sig": r.sig.to_hex(), "tx": rc.hash.to_string()}));
    Ok(())
}

