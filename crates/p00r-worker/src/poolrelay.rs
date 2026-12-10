//! The demo's **pool relayer** and **fold keeper** (`pool-relayer` role; spec v0.11.1 items
//! 122-123, DECISIONS 2026-11-30 F12 and F13). Local testing.
//!
//! Visitors of the demo hold no ETH for the shielded pool (`PrivatePoolLazyRoot` on the Base test
//! network), so the house sends their pool transactions and is paid in the pool's own asset, in
//! the same call:
//!
//! - **`transact`** (a spend, transfer or withdrawal): the visitor's proof and public inputs, with
//!   the relayer fee the proof binds (`ExtData.fee` of the asset in slot `feeSlot`, paid to
//!   `msg.sender` only if the call lands).
//! - **`DepositRelay.depositFor`** (a visitor's first deposit): the owner's EIP-712 `Deposit`
//!   signature and the token's EIP-2612 permit; the relay pays the relayer `fee` of the
//!   deposited token.
//!
//! **Endpoint.** One `POST /v1/pool/relay` with `{"v":1,"code":"…","to":"0x…","data":"0x…"}`:
//! `data` is the exact calldata of `transact` (to one of `POOLRELAY_POOLS`) or of `depositFor`
//! (to `POOLRELAY_DEPOSIT_RELAY`, naming one of those pools). It listens on loopback
//! (`POOLRELAY_LISTEN=127.0.0.1:PORT`) or a unix socket (`unix:/path`), never on a public
//! address: the web box proxies it. Answers: 200 `{"ok":true,"tx":"0x…","tag":"…"}`, 400
//! `{"error":"<code>","tag":"…"}`, 429 for a code over its limit.
//!
//! **The P2 split pool** (`PrivatePoolV2Split`, DECISIONS 2026-12-07): a P2 transact (144-150 KB)
//! is over the 131,072-byte transaction limit, so `data` is `transactPart1` and `data2` is
//! `transactPart2` with an empty `state`. The relayer checks them as one `transact`, reads the
//! state from the pool (`part1State`, which verifies part 1), checks part 2 against it
//! (`checkPart2`), fills it in, holds each signed transaction to [`SPLIT_TX_MAX`] bytes, prices
//! both, then sends part 1, waits for its receipt and sends part 2; the reply adds `"tx1"`. Extra
//! refusals: `split_mismatch`, `too_large`, `part2_failed` (after part 1: the notes are free again
//! after the pool's 30-block lock).
//!
//! **Checks before any send** (each a refusal code; nothing is sent on a refusal):
//! - the code: well formed, on the list when `POOLRELAY_CODES_FILE` is set, under its rate limit
//!   (`POOLRELAY_CODE_MAX` requests per `POOLRELAY_CODE_WINDOW` seconds), and, for a deposit,
//!   linked to that deposit's owner key (the first deposit links it). Codes, counts and links
//!   live in this process's memory only, never on disk or on chain (DECISIONS 2026-11-30, F12);
//! - the time window: `validAfter` reached and `deadline` at least `POOLRELAY_DEADLINE_LEAD`
//!   seconds ahead (`outside_window`);
//! - this relayer is the named one: `executor` is our address (`not_named_relayer`; an open
//!   `executor` = 0 is refused too, as anyone could land it first and our copy would revert);
//! - `transact`: the root is still in the pool's ring of recent roots (`stale_root`) and neither
//!   nullifier is spent (`nullifier_spent`); `depositFor`: the owner's signature over the
//!   relay's own digest (`bad_signature`) and the owner's nonce unused (`nonce_used`);
//! - the attached value (`gasDrop + foldTip`, wei we pay) at most `POOLRELAY_MAX_VALUE`;
//! - the hash-based pool (`PrivatePoolV2`): the fee is paid in the one shared fee asset
//!   (`POOLRELAY_FEE_ASSET`, default 1: test zZEC) from slot 1 (`fee_asset`), and no slot without
//!   an outflow names an asset (`asset_named`), so a wallet cannot name its transfer's asset by
//!   mistake (DECISIONS 2026-12-05, "The p00l wallet stops naming a transfer's asset");
//! - a simulated `eth_call` of the exact transaction from our address (`simulation_failed`);
//! - the fee covers the gas at the current price: `eth_estimateGas` x the max fee per gas we
//!   would pay, plus the attached value, converted with the token's `POOLRELAY_PRICES` entry
//!   (token base units per ETH) and `POOLRELAY_MARGIN_BPS` (`underpaid_fee`; `no_price` for a
//!   token without an entry).
//!
//! **Logs** hold a random request tag, the call's kind and the outcome code, never an address,
//! a note, a nullifier, a code or an IP.
//!
//! **Nonces.** One thread sends everything (relays and claims, in turn), and `Evm::send` waits
//! for each receipt, so transactions from each key go out one at a time with the node's
//! pending nonce. The role holds its data directory's lock (src/datalock.rs) like every
//! long-running role, so a second relayer on the same directory refuses to start; give the
//! relayer, the minter and the keeper keys no other process uses. The escrow's nonce book (src/intents.rs) is not used:
//! the relayer issues no signed nonces, and a deposit's nonce is the visitor's own, checked
//! on chain (`nonceUsed`).
//!
//! **The pUSD claim** (roadmap B4a; DECISIONS 2026-11-30, F12). The same endpoint takes
//! `{"v":1,"code":"…","claim":"0xKEY","sig":"0x…"}`: the demo key's EIP-191 signature over
//! [`claim_message`] (this relayer's address and the code's hash). The relayer reads the
//! escrow's events and sends `TestAsset.mint(KEY, POOLRELAY_CLAIM_AMOUNT)` from the **minter
//! key** (`POOLRELAY_MINTER_KEYSTORE`, never the relay key) once the key has completed a
//! **round trip**, read from the escrow's events at least `POOLRELAY_CLAIM_CONFS` blocks deep:
//! - an **exit**: a fill of an order the key opened (`OrderOpened.order.locker == KEY`, then
//!   `FillReserved(fillId, orderId, …)`) that settled (`FillSettled(fillId)`): an LP paid the
//!   key test ZEC and proved it;
//! - an **entry**: a fill whose beneficiary is the key (`FillReserved.beneficiary == KEY`, the
//!   house sponsor's `reserveFor` included, fronted or not) that settled: the key paid test ZEC
//!   with our client and was paid zZEC;
//! - two different fills (one fill of the key's own order with itself as beneficiary is not
//!   both legs). A fill released, voided or still pending counts for nothing.
//!
//! Once per code and once per key: a second claim is `already_claimed`, and so is any key that
//! ever received a mint of the claim token (read from its `Transfer` events, so a restart,
//! which forgets the codes, does not pay a key twice). The code-to-key link is the one the
//! deposits use, in memory only. Refusals: `claims_off`, `bad_claim`, `bad_signature`,
//! `already_claimed`, `code_key_mismatch`, `no_round_trip`.
//!
//! **Codes** come from the faucet's code service: `POOLRELAY_CODES_FILE` is the hash list it
//! writes (`p00r_faucet::relaycodes`, F18 #2), re-read when it changes. The relayer never
//! keeps a code, only the hash it compares.
//!
//! **Fold keeper** (DECISIONS 2026-11-30, F13 and F18 #5): its own role, `fold-keeper`, with its
//! own key, so its gas never competes with relaying. Every `FOLD_POLL_SECS` (default 3) it
//! reads `pendingLeaves()` of each pool and calls `foldRoot()` only where notes wait and a fold
//! is due (roadmap C2b): at once while the pool's fold credit lasts (one credit back every
//! `FOLD_EVERY_SECS`, default 180, at most `FOLD_BURST`, default 12, kept), or when the oldest
//! waiting note has waited `FOLD_EVERY_SECS`. A visitor alone waits one look per step, not a
//! period; a busy pool is folded at most once a period plus the burst. Under a daily gas budget
//! (`FOLD_BUDGET_ETH_DAY`, default 0.001). A fold it can't afford, or three failed folds in a
//! row, raise `ALARM` and the `FoldStalled` alert; either is tried again a period later.

use crate::rpc::Evm;
use alloy_primitives::{Address, B256, U256};
use alloy_sol_types::SolCall;
use anyhow::{Context, Result};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};

alloy_sol_types::sol! {
    interface IPrivatePool {
        struct TxArgs {
            uint256[8] proof;
            uint256 root;
            uint256 rootIndex;
            uint256[2] nullifiers;
            uint256[2] commitments;
            uint32[2] slotAssets;
        }
        struct ExtData {
            address recipient;
            address executor;
            uint96 withdraw0;
            uint96 withdraw1;
            uint96 fee;
            uint8 feeSlot;
            uint96 gasDrop;
            uint96 foldTip;
            uint64 validAfter;
            uint64 deadline;
            bytes ciphertext0;
            bytes ciphertext1;
        }
        function transact(TxArgs calldata t, ExtData calldata e) external payable;
        function roots(uint256 i) external view returns (uint256);
        function nullifierSpent(uint256 nf) external view returns (bool);
        function assetToken(uint256 assetId) external view returns (address);
        function pendingLeaves() external view returns (uint256);
        function foldRoot() external returns (uint256 seq, uint256 root);
        function currentRoot() external view returns (uint256 root, uint256 rootIndex);
    }

    /// The hash-based pool (`PrivatePoolV2`, PQ13): the proof is a STARK in PQ9's calldata format
    /// (~99 KB), roots are pushed eagerly (no fold, no fold tip).
    interface IPrivatePoolV2 {
        struct TxArgs {
            bytes proof;
            uint256 root;
            uint256 rootIndex;
            uint256[2] nullifiers;
            uint256[2] commitments;
            uint32[2] slotAssets;
        }
        struct ExtData {
            address recipient;
            address executor;
            uint96 withdraw0;
            uint96 withdraw1;
            uint96 fee;
            uint8 feeSlot;
            uint96 gasDrop;
            uint64 validAfter;
            uint64 deadline;
            bytes ciphertext0;
            bytes ciphertext1;
        }
        function transact(TxArgs calldata t, ExtData calldata e) external payable;
    }

    /// The P2 split pool (`PrivatePoolV2Split`, DECISIONS 2026-12-07): a P2 transact (144-150 KB)
    /// is over the 131,072-byte transaction limit, so it lands in two transactions, the proof cut
    /// at the median of its query indices. `TxArgs` and `ExtData` are `IPrivatePoolV2`'s.
    interface IPrivatePoolV2Split {
        struct TxArgs {
            bytes proof;
            uint256 root;
            uint256 rootIndex;
            uint256[2] nullifiers;
            uint256[2] commitments;
            uint32[2] slotAssets;
        }
        struct ExtData {
            address recipient;
            address executor;
            uint96 withdraw0;
            uint96 withdraw1;
            uint96 fee;
            uint8 feeSlot;
            uint96 gasDrop;
            uint64 validAfter;
            uint64 deadline;
            bytes ciphertext0;
            bytes ciphertext1;
        }
        struct ExtHead {
            address recipient;
            address executor;
            uint96 withdraw0;
            uint96 withdraw1;
            uint96 fee;
            uint8 feeSlot;
            uint96 gasDrop;
            uint64 validAfter;
            uint64 deadline;
            bytes32 ciphertextHash0;
            bytes32 ciphertextHash1;
        }
        function transactPart1(TxArgs calldata t, ExtHead calldata h) external returns (bytes32 key);
        function transactPart2(TxArgs calldata t, ExtData calldata e, bytes calldata state) external payable;
        function part1State(TxArgs calldata t, ExtHead calldata h) external view returns (bytes memory);
        function checkPart2(TxArgs calldata t, ExtData calldata e, bytes calldata state) external view;
    }

    interface IDepositRelay {
        struct SignedDeposit {
            address owner;
            address pool;
            uint32 assetId;
            uint96 amount;
            uint96 fee;
            uint256 p;
            address executor;
            uint256 nonce;
            uint64 deadline;
        }
        struct Permit {
            uint256 value;
            uint256 deadline;
            uint8 v;
            bytes32 r;
            bytes32 s;
        }
        function depositFor(SignedDeposit calldata d, bytes calldata ciphertext, bytes calldata sig, Permit calldata pm)
            external returns (uint256 commitment, uint256 leafIndex);
        function nonceUsed(address owner, uint256 nonce) external view returns (bool);
        function digestOf(SignedDeposit calldata d, bytes calldata ciphertext) external view returns (bytes32);
    }

    /// The escrow's events a round trip is read from (`P00rtalEscrowBase`).
    interface IEscrowLog {
        struct Order {
            uint8 direction;
            address locker;
            address taker;
            uint256 amount;
            uint256 minFill;
            bytes32 recvRoot;
            uint64 expiry;
            uint256 nonce;
            address agent;
        }
        event OrderOpened(bytes32 indexed orderId, Order order);
        event FillReserved(uint256 indexed fillId, bytes32 indexed orderId, address filler, address beneficiary, uint256 amount, uint16 leafIndex, uint32 hPay, uint32 hProof);
        event FillSettled(uint256 indexed fillId, uint256 toBeneficiary);
    }

    /// The claim token (`TestAsset`: pUSD).
    interface IClaimToken {
        function mint(address to, uint256 amount) external;
        function mintCap() external view returns (uint256);
        function minter() external view returns (address);
        event Transfer(address indexed from, address indexed to, uint256 value);
    }
}

/// `PrivatePool.ROOT_HISTORY`: how many recent roots a proof may use.
pub const ROOT_HISTORY: u64 = 256;
/// The request path.
pub const PATH: &str = "/v1/pool/relay";
/// The relay's body cap: a hash-based pool's `transact` is about 73 KB of calldata, 146 KB as
/// the request's hex (PQ13 after S3); under configuration P2 (ROADMAP-post-quantum-v0.3 §4,
/// `PoolStarkVerifierP2`) 143.8-150.1 KB, up to 300 KB as hex (2026-12-06), so the cap is 512 KiB; the other
/// inboxes keep `inbox::MAX_BODY` (16 KiB). The web box's proxy cap (infra/rehearsal/config/
/// Caddyfile, `handle @poolrelay`) is at or under this.
pub const MAX_BODY: usize = 512 * 1024;

/// The most a signed transaction of the split pool may be (calldata + [`TX_ENVELOPE`]): under the
/// 131,072-byte limit of Base's and Ethereum's transaction pools with room for the signature and
/// fields (an internal record §2).
pub const SPLIT_TX_MAX: usize = 120_000;
/// A signed EIP-1559 transaction's bytes around its calldata (nonce, fees, gas, to, value, chain
/// id, empty access list, signature, length prefixes): 116 B, measured on Base Sepolia
/// (RECORD-p2-local-rehearsal-2026-12-06, addendum).
pub const TX_ENVELOPE: usize = 116;
/// Gas of part 2 above `checkPart2` (its verification): the entry and lock reads and deletes,
/// the nullifiers, the two leaves and the root, the transfers: 482,532 measured on a transfer
/// 2026-12-07 (test/p2split/PrivatePoolV2Split.t.sol `test_checkPart2AndPart2Overhead`), plus a
/// withdrawal's two token transfers and headroom.
pub const SPLIT_PART2_OVERHEAD: u64 = 650_000;

/// What the relayer and the keeper read from and send to the chain. [`EvmChain`] is the real one;
/// the tests use a fake.
pub trait Chain {
    fn me(&self) -> Address;
    /// The latest block's timestamp.
    fn now(&self) -> Result<u64>;
    /// The max fee per gas a send would pay now (wei).
    fn gas_price(&self) -> Result<u128>;
    fn root_at(&self, pool: Address, ring_index: u64) -> Result<U256>;
    fn nullifier_spent(&self, pool: Address, nf: U256) -> Result<bool>;
    fn asset_token(&self, pool: Address, asset: u32) -> Result<Address>;
    fn pending_leaves(&self, pool: Address) -> Result<U256>;
    fn deposit_digest(&self, relay: Address, d: &IDepositRelay::SignedDeposit, ciphertext: &[u8]) -> Result<B256>;
    fn deposit_nonce_used(&self, relay: Address, owner: Address, nonce: U256) -> Result<bool>;
    /// `eth_call` of the exact transaction from our address: Err on a revert.
    fn simulate(&self, to: Address, data: &[u8], value: U256) -> Result<()>;
    /// `eth_call` from our address: the returned bytes (Err on a revert).
    fn call(&self, to: Address, data: &[u8]) -> Result<Vec<u8>>;
    fn estimate(&self, to: Address, data: &[u8], value: U256) -> Result<u64>;
    /// Sends and waits for the receipt.
    fn send(&self, to: Address, data: Vec<u8>, value: U256) -> Result<B256>;
    /// The latest block number.
    fn head(&self) -> Result<u64>;
    /// Every log `address` emitted in blocks `[from, to]`.
    fn logs(&self, address: Address, from: u64, to: u64) -> Result<Vec<crate::rpc::Log>>;
    /// Sends `token.mint(to, amount)` from the minter key (never the relay key) and waits for
    /// the receipt.
    fn mint(&self, token: Address, to: Address, amount: U256) -> Result<B256>;
}

/// The chain through the worker's EVM client: `evm` sends relays (or folds), `minter` the claims.
pub struct EvmChain<'a> {
    pub evm: &'a Evm,
    pub minter: Option<&'a Evm>,
}

impl<'a> EvmChain<'a> {
    pub fn new(evm: &'a Evm) -> Self {
        Self { evm, minter: None }
    }

    fn view<C: SolCall>(&self, to: Address, c: C) -> Result<C::Return> {
        Ok(C::abi_decode_returns(&self.evm.call(to, c.abi_encode())?)?)
    }
}

impl Chain for EvmChain<'_> {
    fn me(&self) -> Address {
        self.evm.from
    }
    fn head(&self) -> Result<u64> {
        self.evm.block_number()
    }
    fn logs(&self, address: Address, from: u64, to: u64) -> Result<Vec<crate::rpc::Log>> {
        let mut out = vec![];
        let mut a = from;
        while a <= to {
            let b = to.min(a.saturating_add(crate::log_chunk() - 1));
            out.extend(self.evm.logs(address, a, b)?);
            a = b + 1;
        }
        Ok(out)
    }
    fn mint(&self, token: Address, to: Address, amount: U256) -> Result<B256> {
        let m = self.minter.context("no minter key (POOLRELAY_MINTER_KEYSTORE)")?;
        m.send(token, IClaimToken::mintCall { to, amount }.abi_encode(), U256::ZERO)
    }
    fn now(&self) -> Result<u64> {
        self.evm.timestamp()
    }
    fn gas_price(&self) -> Result<u128> {
        Ok(self.evm.fees()?.1)
    }
    fn root_at(&self, pool: Address, ring_index: u64) -> Result<U256> {
        self.view(pool, IPrivatePool::rootsCall { i: U256::from(ring_index) })
    }
    fn nullifier_spent(&self, pool: Address, nf: U256) -> Result<bool> {
        self.view(pool, IPrivatePool::nullifierSpentCall { nf })
    }
    fn asset_token(&self, pool: Address, asset: u32) -> Result<Address> {
        self.view(pool, IPrivatePool::assetTokenCall { assetId: U256::from(asset) })
    }
    fn pending_leaves(&self, pool: Address) -> Result<U256> {
        self.view(pool, IPrivatePool::pendingLeavesCall {})
    }
    fn deposit_digest(&self, relay: Address, d: &IDepositRelay::SignedDeposit, ciphertext: &[u8]) -> Result<B256> {
        self.view(relay, IDepositRelay::digestOfCall { d: d.clone(), ciphertext: ciphertext.to_vec().into() })
    }
    fn deposit_nonce_used(&self, relay: Address, owner: Address, nonce: U256) -> Result<bool> {
        self.view(relay, IDepositRelay::nonceUsedCall { owner, nonce })
    }
    fn simulate(&self, to: Address, data: &[u8], value: U256) -> Result<()> {
        self.evm.call_value(to, data, value).map(|_| ())
    }
    fn call(&self, to: Address, data: &[u8]) -> Result<Vec<u8>> {
        self.evm.call(to, data.to_vec())
    }
    fn estimate(&self, to: Address, data: &[u8], value: U256) -> Result<u64> {
        self.evm.estimate(to, data, value)
    }
    fn send(&self, to: Address, data: Vec<u8>, value: U256) -> Result<B256> {
        self.evm.send(to, data, value)
    }
}

/// The relayer's settings (env, see the module docs and the README).
#[derive(Clone, Debug)]
pub struct Config {
    pub pools: Vec<Address>,
    pub deposit_relay: Option<Address>,
    /// Token -> its base units per 1 ETH (labels for the demo's assets, which have no value).
    pub prices: HashMap<Address, u128>,
    /// The one asset id a `PrivatePoolV2` transact may pay its fee in (from slot 1).
    pub fee_asset: u32,
    pub margin_bps: u32,
    /// The most wei a transaction may ask us to attach (gas drop + fold tip).
    pub max_value: u128,
    /// A deadline must be at least this many seconds after the latest block.
    pub deadline_lead: u64,
    pub code_max: u32,
    pub code_window: u64,
    /// The pUSD claim (None: claims are refused with `claims_off`).
    pub claim: Option<ClaimConfig>,
}

/// The pUSD claim's settings (roadmap B4a).
#[derive(Clone, Debug)]
pub struct ClaimConfig {
    /// The escrow whose events show a round trip.
    pub escrow: Address,
    /// The first block to read (the escrow's deploy block).
    pub from_block: u64,
    /// The token minted (pUSD, a `TestAsset` whose minter is the minter key).
    pub token: Address,
    /// Base units a claim mints (1,000 pUSD = 10^9 at 6 decimals).
    pub amount: U256,
    /// Events are read only this many blocks below the latest.
    pub confs: u64,
}

/// 1,000 pUSD in base units (6 decimals).
pub const CLAIM_AMOUNT: u64 = 1_000_000_000;

impl ClaimConfig {
    /// POOLRELAY_CLAIM_TOKEN turns claims on; then POOLRELAY_ESCROW is required.
    pub fn from_env() -> Result<Option<Self>> {
        let get = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        let Some(token) = get("POOLRELAY_CLAIM_TOKEN") else { return Ok(None) };
        let num = |k: &str, d: u64| -> Result<u64> { get(k).map(|v| v.trim().parse().with_context(|| format!("{k} must be a whole number"))).unwrap_or(Ok(d)) };
        let amount = num("POOLRELAY_CLAIM_AMOUNT", CLAIM_AMOUNT)?;
        anyhow::ensure!(amount > 0, "POOLRELAY_CLAIM_AMOUNT must be above 0");
        Ok(Some(Self {
            escrow: get("POOLRELAY_ESCROW").context("POOLRELAY_CLAIM_TOKEN needs POOLRELAY_ESCROW (the escrow whose events show a round trip)")?.trim().parse().context("POOLRELAY_ESCROW: not an address")?,
            from_block: num("POOLRELAY_ESCROW_FROM", 0)?,
            token: token.trim().parse().context("POOLRELAY_CLAIM_TOKEN: not an address")?,
            amount: U256::from(amount),
            confs: num("POOLRELAY_CLAIM_CONFS", 3)?,
        }))
    }
}

/// Checks the claim token at start: the minter key is the token's minter, not the relay key,
/// and a claim fits one `mint` call (`mintCap`).
pub fn check_claim_token(amount: U256, mint_cap: U256, token_minter: Address, minter: Address, relayer: Address) -> Result<()> {
    anyhow::ensure!(minter != relayer, "the minter key must not be the relay key: give POOLRELAY_MINTER_KEYSTORE its own key (one sender per key)");
    anyhow::ensure!(token_minter == minter, "POOLRELAY_CLAIM_TOKEN's minter is not the POOLRELAY_MINTER_KEYSTORE key");
    anyhow::ensure!(amount <= mint_cap, "POOLRELAY_CLAIM_AMOUNT ({amount}) is above the token's mintCap ({mint_cap}): check the decimals");
    Ok(())
}

/// The text a demo key signs (EIP-191 `personal_sign`) to claim: this relayer's address and the
/// code's hash ([`hash_code`], lowercase hex), never the code.
pub fn claim_message(relayer: Address, code_hash: &[u8; 32]) -> String {
    format!("p00rtal demo: claim test pUSD (no value)\nrelayer: {}\ncode: {}", alloy_primitives::hex::encode_prefixed(relayer), alloy_primitives::hex::encode(code_hash))
}

/// What the escrow's and the claim token's events show, read incrementally (memory only).
#[derive(Default)]
pub struct RoundTrips {
    /// The next block to read (None: start at `from_block`).
    next: Option<u64>,
    lockers: HashMap<B256, Address>,
    /// Reserved fills not settled yet: fillId -> (orderId, beneficiary).
    open: HashMap<U256, (B256, Address)>,
    /// Settled fills of orders each key opened.
    exits: HashMap<Address, Vec<U256>>,
    /// Settled fills each key was the beneficiary of.
    entries: HashMap<Address, Vec<U256>>,
    /// Keys that ever received a mint of the claim token.
    minted: HashSet<Address>,
}

impl RoundTrips {
    /// Reads `[next, head - confs]` of the escrow and the token; nothing is kept from a read
    /// that failed halfway.
    pub fn sync(&mut self, chain: &dyn Chain, c: &ClaimConfig) -> Result<()> {
        let to = chain.head()?.saturating_sub(c.confs);
        let from = self.next.unwrap_or(c.from_block);
        if to < from {
            return Ok(());
        }
        let mut escrow = chain.logs(c.escrow, from, to)?;
        let token = chain.logs(c.token, from, to)?;
        escrow.sort_by_key(|l| (l.block, l.index));
        self.ingest_escrow(&escrow);
        self.ingest_token(&token);
        self.next = Some(to + 1);
        Ok(())
    }

    pub fn ingest_escrow(&mut self, logs: &[crate::rpc::Log]) {
        use alloy_sol_types::SolEvent;
        for l in logs {
            let Some(t0) = l.topics.first() else { continue };
            let topics = l.topics.iter().copied();
            if *t0 == IEscrowLog::OrderOpened::SIGNATURE_HASH {
                if let Ok(e) = IEscrowLog::OrderOpened::decode_raw_log(topics, &l.data) {
                    self.lockers.insert(e.orderId, e.order.locker);
                }
            } else if *t0 == IEscrowLog::FillReserved::SIGNATURE_HASH {
                if let Ok(e) = IEscrowLog::FillReserved::decode_raw_log(topics, &l.data) {
                    self.open.insert(e.fillId, (e.orderId, e.beneficiary));
                }
            } else if *t0 == IEscrowLog::FillSettled::SIGNATURE_HASH {
                if let Ok(e) = IEscrowLog::FillSettled::decode_raw_log(topics, &l.data) {
                    if let Some((order, beneficiary)) = self.open.remove(&e.fillId) {
                        self.entries.entry(beneficiary).or_default().push(e.fillId);
                        if let Some(locker) = self.lockers.get(&order) {
                            self.exits.entry(*locker).or_default().push(e.fillId);
                        }
                    }
                }
            }
        }
    }

    pub fn ingest_token(&mut self, logs: &[crate::rpc::Log]) {
        use alloy_sol_types::SolEvent;
        for l in logs {
            if l.topics.first() == Some(&IClaimToken::Transfer::SIGNATURE_HASH)
                && let Ok(e) = IClaimToken::Transfer::decode_raw_log(l.topics.iter().copied(), &l.data)
                && e.from == Address::ZERO
            {
                self.minted.insert(e.to);
            }
        }
    }

    /// An exit and an entry of `key`, settled, on two different fills.
    pub fn completed(&self, key: Address) -> bool {
        let (Some(x), Some(n)) = (self.exits.get(&key), self.entries.get(&key)) else { return false };
        x.iter().any(|e| n.iter().any(|f| f != e))
    }

    /// Did `key` ever receive a mint of the claim token.
    pub fn minted(&self, key: Address) -> bool {
        self.minted.contains(&key)
    }
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let get = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        let addr = |s: &str, what: &str| -> Result<Address> { s.trim().parse().with_context(|| format!("{what}: not an address")) };
        let pools = get("POOLRELAY_POOLS").context("set POOLRELAY_POOLS (comma-separated pool addresses: the visitors' pool, then any comparison pools)")?;
        let pools: Vec<Address> = pools.split(',').filter(|s| !s.trim().is_empty()).map(|s| addr(s, "POOLRELAY_POOLS")).collect::<Result<_>>()?;
        anyhow::ensure!(!pools.is_empty(), "POOLRELAY_POOLS is empty");
        let deposit_relay = get("POOLRELAY_DEPOSIT_RELAY").map(|s| addr(&s, "POOLRELAY_DEPOSIT_RELAY")).transpose()?;
        let mut prices = HashMap::new();
        for e in get("POOLRELAY_PRICES").unwrap_or_default().split(',').filter(|s| !s.trim().is_empty()) {
            let (t, p) = e.split_once('=').context("POOLRELAY_PRICES: TOKEN=UNITS_PER_ETH,…")?;
            let p: u128 = p.trim().parse().context("POOLRELAY_PRICES: units per ETH must be a whole number")?;
            anyhow::ensure!(p > 0, "POOLRELAY_PRICES: a price of 0 would relay for free");
            prices.insert(addr(t, "POOLRELAY_PRICES")?, p);
        }
        let num = |k: &str, d: u64| -> Result<u64> { get(k).map(|v| v.trim().parse().with_context(|| format!("{k} must be a whole number"))).unwrap_or(Ok(d)) };
        let fee_asset = u32::try_from(num("POOLRELAY_FEE_ASSET", 1)?).ok().filter(|a| *a > 0).context("POOLRELAY_FEE_ASSET: a pool asset id, 1 or more")?;
        let max_value = match get("POOLRELAY_MAX_VALUE") {
            Some(v) => crate::budget::parse_units(&v, 18).context("POOLRELAY_MAX_VALUE (ETH)")?,
            None => 0,
        };
        Ok(Self {
            pools,
            deposit_relay,
            prices,
            fee_asset,
            margin_bps: num("POOLRELAY_MARGIN_BPS", 2_000)? as u32,
            max_value,
            deadline_lead: num("POOLRELAY_DEADLINE_LEAD", 30)?,
            code_max: num("POOLRELAY_CODE_MAX", 24)? as u32,
            code_window: num("POOLRELAY_CODE_WINDOW", 86_400)?.max(1),
            claim: ClaimConfig::from_env()?,
        })
    }
}

/// The codes this relayer has seen: request times and the demo key each is linked to. Memory only.
pub struct CodeBook {
    max: u32,
    window: u64,
    /// Hashes of the codes that may use the relayer (None: any well-formed code; local testing).
    allowed: Option<HashSet<[u8; 32]>>,
    /// The faucet's hash list and the (modified time, length) last read.
    file: Option<(std::path::PathBuf, Option<(std::time::SystemTime, u64)>)>,
    uses: HashMap<[u8; 32], VecDeque<u64>>,
    keys: HashMap<[u8; 32], Address>,
}

/// At most this many codes are tracked at once (without a list); beyond it the relayer is busy.
pub const MAX_CODES: usize = 20_000;

fn stamp(p: &std::path::Path) -> Option<(std::time::SystemTime, u64)> {
    std::fs::metadata(p).ok().and_then(|m| Some((m.modified().ok()?, m.len())))
}

impl CodeBook {
    pub fn new(max: u32, window: u64, allowed: Option<HashSet<[u8; 32]>>) -> Self {
        Self { max, window, allowed, file: None, uses: HashMap::new(), keys: HashMap::new() }
    }

    /// `POOLRELAY_CODES_FILE`: the hash list the faucet's code service writes
    /// (`p00r_faucet::relaycodes`, F18 #2). Read now (an unreadable or malformed list refuses
    /// the start), then again whenever it changes ([`CodeBook::refresh`]).
    pub fn watch(&mut self, path: std::path::PathBuf) -> Result<()> {
        let st = stamp(&path);
        let text = std::fs::read_to_string(&path).context("POOLRELAY_CODES_FILE: can't read the file")?;
        let set = p00r_faucet::relaycodes::parse(&text).context("POOLRELAY_CODES_FILE")?;
        self.allowed = Some(set.into_iter().collect());
        self.file = Some((path, st));
        Ok(())
    }

    /// Re-reads the list if it changed. On an error the last good list stays (the faucet
    /// replaces the file whole, so a reader never sees a part of it).
    pub fn refresh(&mut self) -> Result<bool> {
        let Some((path, last)) = &self.file else { return Ok(false) };
        let now = stamp(path);
        if now == *last {
            return Ok(false);
        }
        let path = path.clone();
        self.watch(path)?;
        Ok(true)
    }

    /// How many codes the list holds (None: no list).
    pub fn listed(&self) -> Option<usize> {
        self.allowed.as_ref().map(HashSet::len)
    }

    /// Admits one request of `code` at `now` (unix seconds), or refuses it.
    pub fn admit(&mut self, code: &str, now: u64) -> std::result::Result<[u8; 32], &'static str> {
        if code.len() < 4 || code.len() > 64 || !code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            return Err("bad_code");
        }
        let h = hash_code(code);
        if self.allowed.as_ref().is_some_and(|a| !a.contains(&h)) {
            return Err("bad_code");
        }
        let window = self.window;
        if self.uses.len() >= MAX_CODES && !self.uses.contains_key(&h) {
            self.uses.retain(|_, q| q.back().is_some_and(|t| now.saturating_sub(*t) < window));
            if self.uses.len() >= MAX_CODES {
                return Err("busy");
            }
        }
        let q = self.uses.entry(h).or_default();
        while q.front().is_some_and(|t| now.saturating_sub(*t) >= window) {
            q.pop_front();
        }
        if q.len() as u32 >= self.max {
            return Err("rate_limited");
        }
        q.push_back(now);
        Ok(h)
    }

    /// The key a code is linked to, if any.
    pub fn linked(&self, h: &[u8; 32]) -> Option<Address> {
        self.keys.get(h).copied()
    }

    /// Links the code to `owner` (its first deposit), or refuses a deposit for another key.
    pub fn link(&mut self, h: [u8; 32], owner: Address) -> std::result::Result<(), &'static str> {
        match self.keys.get(&h) {
            Some(k) if *k != owner => Err("code_key_mismatch"),
            Some(_) => Ok(()),
            None => {
                self.keys.insert(h, owner);
                Ok(())
            }
        }
    }
}

/// The faucet's code hash (`SHA-256("p00r-faucet/v1 code" ‖ code)`), so its list and our
/// lookups agree.
pub fn hash_code(code: &str) -> [u8; 32] {
    p00r_faucet::relaycodes::code_hash(code)
}

/// One request's answer: the HTTP status, the JSON body, and the log line (tag, kind, outcome;
/// never an address, a note, a nullifier, a code or an IP).
#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub body: String,
    pub log: String,
}

/// The relayer: its settings and the codes it has seen.
pub struct Relayer {
    pub cfg: Config,
    pub codes: CodeBook,
    /// The escrow's round trips and the claim token's mints, as read so far.
    pub trips: RoundTrips,
    /// Codes and keys that claimed in this process's life (memory only).
    claimed_codes: HashSet<[u8; 32]>,
    claimed_keys: HashSet<Address>,
    /// The split pool's part 1 sent by the request being handled (its reply names both).
    tx1: Option<B256>,
}

/// A refusal code (`[a-z_]`).
type Refusal = &'static str;

impl Relayer {
    pub fn new(cfg: Config, allowed: Option<HashSet<[u8; 32]>>) -> Self {
        let codes = CodeBook::new(cfg.code_max, cfg.code_window, allowed);
        Self { cfg, codes, trips: RoundTrips::default(), claimed_codes: HashSet::new(), claimed_keys: HashSet::new(), tx1: None }
    }

    /// The pUSD claim of code `h` (see the module docs): checked in this order, minted once.
    fn claim(&mut self, chain: &dyn Chain, h: [u8; 32], v: &serde_json::Value) -> std::result::Result<B256, Refusal> {
        let Some(c) = self.cfg.claim.clone() else { return Err("claims_off") };
        let Some(key) = v["claim"].as_str().and_then(|s| s.parse::<Address>().ok()) else { return Err("bad_claim") };
        let Some(sig) = v["sig"].as_str().and_then(|s| s.parse::<alloy_primitives::Bytes>().ok()) else { return Err("bad_claim") };
        let digest = alloy_primitives::eip191_hash_message(claim_message(chain.me(), &h));
        if key.is_zero() || crate::evmkey::recover(digest, &sig) != Some(key) {
            return Err("bad_signature");
        }
        if self.claimed_codes.contains(&h) || self.claimed_keys.contains(&key) {
            return Err("already_claimed");
        }
        if self.codes.linked(&h).is_some_and(|k| k != key) {
            return Err("code_key_mismatch");
        }
        self.trips.sync(chain, &c).map_err(|_| UNAVAILABLE)?;
        if self.trips.minted(key) {
            return Err("already_claimed");
        }
        if !self.trips.completed(key) {
            return Err("no_round_trip");
        }
        let tx = chain.mint(c.token, key, c.amount).map_err(|e| if crate::budget::is_dry_run(&e).is_some() { "dry_run" } else { "send_failed" })?;
        self.claimed_codes.insert(h);
        self.claimed_keys.insert(key);
        self.codes.link(h, key)?;
        Ok(tx)
    }

    /// Handles one request body; `unix_now` is the host clock (rate limits), `tag` the request tag.
    pub fn handle(&mut self, chain: &dyn Chain, body: &[u8], unix_now: u64, tag: &str) -> Reply {
        self.tx1 = None;
        let (kind, res) = self.dispatch(chain, body, unix_now);
        // The split pool: part 1's hash too ("tx" is the transaction that lands the spend).
        let tx1 = self.tx1.take().map(|h| format!("\"tx1\":\"{h}\",")).unwrap_or_default();
        match res {
            Ok(tx) => Reply { status: 200, body: format!("{{\"ok\":true,{tx1}\"tx\":\"{tx}\",\"tag\":\"{tag}\"}}"), log: format!("{tag} {kind} sent") },
            Err(code) => Reply {
                status: if code == "rate_limited" { 429 } else { 400 },
                body: format!("{{\"error\":\"{code}\",{tx1}\"tag\":\"{tag}\"}}"),
                log: format!("{tag} {kind} refused: {code}"),
            },
        }
    }

    fn dispatch(&mut self, chain: &dyn Chain, body: &[u8], unix_now: u64) -> (&'static str, std::result::Result<B256, Refusal>) {
        let v: serde_json::Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(_) => return ("request", Err("bad_json")),
        };
        if v["v"].as_u64() != Some(1) {
            return ("request", Err("bad_version"));
        }
        let h = match self.codes.admit(v["code"].as_str().unwrap_or(""), unix_now) {
            Ok(h) => h,
            Err(e) => return ("request", Err(e)),
        };
        if v.get("claim").is_some() {
            return ("claim", self.claim(chain, h, &v));
        }
        let Some(to) =v["to"].as_str().and_then(|s| s.parse::<Address>().ok()) else { return ("request", Err("bad_to")) };
        let Some(data) = v["data"].as_str().and_then(|s| s.parse::<alloy_primitives::Bytes>().ok()) else { return ("request", Err("bad_data")) };
        let sel: [u8; 4] = match data.get(..4).and_then(|s| s.try_into().ok()) {
            Some(s) => s,
            None => return ("request", Err("bad_data")),
        };
        if sel == IPrivatePool::transactCall::SELECTOR {
            if !self.cfg.pools.contains(&to) {
                return ("transact", Err("unknown_pool"));
            }
            let Ok(call) = IPrivatePool::transactCall::abi_decode(&data) else { return ("transact", Err("bad_data")) };
            let (t, e) = (&call.t, &call.e);
            let value = U256::from(e.gasDrop.to::<u128>()) + U256::from(e.foldTip.to::<u128>());
            let spend = Spend { valid_after: e.validAfter, deadline: e.deadline, executor: e.executor, root: t.root, root_index: t.rootIndex, nullifiers: t.nullifiers, fee_slot: e.feeSlot, value, slot_assets: t.slotAssets, fee: U256::from(e.fee.to::<u128>()), withdraw: [U256::from(e.withdraw0.to::<u128>()), U256::from(e.withdraw1.to::<u128>())], hash_based: false };
            return ("transact", self.transact(chain, to, &spend, call.abi_encode()));
        }
        if sel == IPrivatePoolV2::transactCall::SELECTOR {
            if !self.cfg.pools.contains(&to) {
                return ("transact", Err("unknown_pool"));
            }
            let Ok(call) = IPrivatePoolV2::transactCall::abi_decode(&data) else { return ("transact", Err("bad_data")) };
            let (t, e) = (&call.t, &call.e);
            let value = U256::from(e.gasDrop.to::<u128>());
            let spend = Spend { valid_after: e.validAfter, deadline: e.deadline, executor: e.executor, root: t.root, root_index: t.rootIndex, nullifiers: t.nullifiers, fee_slot: e.feeSlot, value, slot_assets: t.slotAssets, fee: U256::from(e.fee.to::<u128>()), withdraw: [U256::from(e.withdraw0.to::<u128>()), U256::from(e.withdraw1.to::<u128>())], hash_based: true };
            return ("transact", self.transact(chain, to, &spend, call.abi_encode()));
        }
        if sel == IPrivatePoolV2Split::transactPart1Call::SELECTOR {
            if !self.cfg.pools.contains(&to) {
                return ("split", Err("unknown_pool"));
            }
            let Some(data2) = v["data2"].as_str().and_then(|s| s.parse::<alloy_primitives::Bytes>().ok()) else { return ("split", Err("bad_data")) };
            let (Ok(c1), Ok(c2)) = (IPrivatePoolV2Split::transactPart1Call::abi_decode(&data), IPrivatePoolV2Split::transactPart2Call::abi_decode(&data2)) else {
                return ("split", Err("bad_data"));
            };
            return ("split", self.split(chain, to, c1, c2));
        }
        if sel == IDepositRelay::depositForCall::SELECTOR {
            if Some(to) != self.cfg.deposit_relay {
                return ("deposit", Err("unknown_relay"));
            }
            let Ok(call) = IDepositRelay::depositForCall::abi_decode(&data) else { return ("deposit", Err("bad_data")) };
            return ("deposit", self.deposit(chain, h, to, call));
        }
        ("request", Err("unknown_call"))
    }

    /// The window: `valid_after` reached and `deadline` at least the lead after the latest block.
    fn in_window(&self, chain: &dyn Chain, valid_after: u64, deadline: u64) -> std::result::Result<(), Refusal> {
        let now = chain.now().map_err(|_| UNAVAILABLE)?;
        if valid_after > now || deadline < now.saturating_add(self.cfg.deadline_lead) {
            return Err("outside_window");
        }
        Ok(())
    }

    fn transact(&self, chain: &dyn Chain, pool: Address, t: &Spend, data: Vec<u8>) -> std::result::Result<B256, Refusal> {
        let token = self.spend_checks(chain, pool, t)?;
        self.priced_send(chain, pool, data, t.value, token, t.fee)
    }

    /// The split pool's transfer or withdrawal (`PrivatePoolV2Split`): part 1 and part 2 come in
    /// one request (`data`, `data2`; part 2's `state` empty). Checked as one `transact`, plus:
    /// the two calls name the same spend (`split_mismatch`); part 1's proof verifies and gives the
    /// state (`part1State`), part 2's verifies against it (`checkPart2`), both before anything is
    /// sent (`simulation_failed`), so a note is never locked by a spend that cannot finish; each
    /// signed transaction is at most [`SPLIT_TX_MAX`] bytes (`too_large`); the fee covers both
    /// (`underpaid_fee`). Then part 1 is sent, its receipt awaited, and part 2 sent (tried twice).
    fn split(&mut self, chain: &dyn Chain, pool: Address, c1: IPrivatePoolV2Split::transactPart1Call, c2: IPrivatePoolV2Split::transactPart2Call) -> std::result::Result<B256, Refusal> {
        let (t1, h, t2, e) = (&c1.t, &c1.h, &c2.t, &c2.e);
        let same_args = t1.root == t2.root && t1.rootIndex == t2.rootIndex && t1.nullifiers == t2.nullifiers && t1.commitments == t2.commitments && t1.slotAssets == t2.slotAssets;
        let head = IPrivatePoolV2Split::ExtHead {
            recipient: e.recipient,
            executor: e.executor,
            withdraw0: e.withdraw0,
            withdraw1: e.withdraw1,
            fee: e.fee,
            feeSlot: e.feeSlot,
            gasDrop: e.gasDrop,
            validAfter: e.validAfter,
            deadline: e.deadline,
            ciphertextHash0: alloy_primitives::keccak256(&e.ciphertext0),
            ciphertextHash1: alloy_primitives::keccak256(&e.ciphertext1),
        };
        if !same_args || alloy_sol_types::SolValue::abi_encode(&head) != alloy_sol_types::SolValue::abi_encode(h) || !c2.state.is_empty() {
            return Err("split_mismatch");
        }
        let value = U256::from(e.gasDrop.to::<u128>());
        let spend = Spend { valid_after: e.validAfter, deadline: e.deadline, executor: e.executor, root: t1.root, root_index: t1.rootIndex, nullifiers: t1.nullifiers, fee_slot: e.feeSlot, value, slot_assets: t1.slotAssets, fee: U256::from(e.fee.to::<u128>()), withdraw: [U256::from(e.withdraw0.to::<u128>()), U256::from(e.withdraw1.to::<u128>())], hash_based: true };
        let token = self.spend_checks(chain, pool, &spend)?;
        let Some(&per_eth) = self.cfg.prices.get(&token) else { return Err("no_price") };
        // Part 1's proof, and the state part 2 presents.
        let st = IPrivatePoolV2Split::part1StateCall { t: t1.clone(), h: h.clone() };
        let state = chain.call(pool, &st.abi_encode()).map_err(|_| "simulation_failed")?;
        let state = IPrivatePoolV2Split::part1StateCall::abi_decode_returns(&state).map_err(|_| "simulation_failed")?;
        let data1 = c1.abi_encode();
        let data2 = IPrivatePoolV2Split::transactPart2Call { t: t2.clone(), e: e.clone(), state: state.clone() }.abi_encode();
        if data1.len() + TX_ENVELOPE > SPLIT_TX_MAX || data2.len() + TX_ENVELOPE > SPLIT_TX_MAX {
            return Err("too_large");
        }
        // Part 2's proof against that state, and its gas.
        let check = IPrivatePoolV2Split::checkPart2Call { t: t2.clone(), e: e.clone(), state }.abi_encode();
        let gas2 = chain.estimate(pool, &check, U256::ZERO).map_err(|_| "simulation_failed")?;
        chain.simulate(pool, &data1, U256::ZERO).map_err(|_| "simulation_failed")?;
        let gas1 = chain.estimate(pool, &data1, U256::ZERO).map_err(|_| "simulation_failed")?;
        let price = chain.gas_price().map_err(|_| UNAVAILABLE)?;
        if spend.fee < need_fee(gas1 + gas2 + SPLIT_PART2_OVERHEAD, price, value, per_eth, self.cfg.margin_bps) {
            return Err("underpaid_fee");
        }
        let sent = |e: anyhow::Error| if crate::budget::is_dry_run(&e).is_some() { "dry_run" } else { "send_failed" };
        let tx1 = chain.send(pool, data1, U256::ZERO).map_err(sent)?;
        self.tx1 = Some(tx1);
        // Part 1 is mined (`send` waits for its receipt): part 2 now finds its entry. A failed
        // try (a lost reply, a node behind) is tried once more; the lock lasts 30 blocks.
        let mut last = "part2_failed";
        for _ in 0..2 {
            if chain.simulate(pool, &data2, value).is_err() {
                last = "part2_failed";
                continue;
            }
            match chain.send(pool, data2.clone(), value) {
                Ok(tx) => return Ok(tx),
                Err(e) => last = if sent(e) == "dry_run" { "dry_run" } else { "part2_failed" },
            }
        }
        Err(last)
    }

    /// `transact`'s checks before pricing (see the module docs); the fee token.
    fn spend_checks(&self, chain: &dyn Chain, pool: Address, t: &Spend) -> std::result::Result<Address, Refusal> {
        self.in_window(chain, t.valid_after, t.deadline)?;
        if t.executor != chain.me() {
            return Err("not_named_relayer");
        }
        let ring = (t.root_index % U256::from(ROOT_HISTORY)).to::<u64>();
        if t.root.is_zero() || chain.root_at(pool, ring).map_err(|_| UNAVAILABLE)? != t.root {
            return Err("stale_root");
        }
        for nf in t.nullifiers {
            if chain.nullifier_spent(pool, nf).map_err(|_| UNAVAILABLE)? {
                return Err("nullifier_spent");
            }
        }
        if t.fee_slot > 1 {
            return Err("bad_data");
        }
        if t.hash_based {
            // One shared fee asset, from slot 1: the only asset a relayed transfer names.
            if t.fee_slot != 1 || t.slot_assets[1] != self.cfg.fee_asset {
                return Err("fee_asset");
            }
            // A slot with no outflow names no asset (naming it leaks; PrivatePoolV2 refuses it,
            // `AssetNamed`, audit v0.12 R-B-I1).
            for s in 0..2 {
                let out = t.withdraw[s] + if s == 1 { t.fee } else { U256::ZERO };
                if out.is_zero() && t.slot_assets[s] != 0 {
                    return Err("asset_named");
                }
            }
        }
        if t.value > U256::from(self.cfg.max_value) {
            return Err("value_too_high");
        }
        chain.asset_token(pool, t.slot_assets[t.fee_slot as usize]).map_err(|_| "no_price")
    }

    fn deposit(&mut self, chain: &dyn Chain, code: [u8; 32], relay: Address, call: IDepositRelay::depositForCall) -> std::result::Result<B256, Refusal> {
        let d = &call.d;
        if !self.cfg.pools.contains(&d.pool) {
            return Err("unknown_pool");
        }
        self.in_window(chain, 0, d.deadline)?;
        if d.executor != chain.me() {
            return Err("not_named_relayer");
        }
        let digest = chain.deposit_digest(relay, d, &call.ciphertext).map_err(|_| UNAVAILABLE)?;
        if crate::evmkey::recover(digest, &call.sig) != Some(d.owner) {
            return Err("bad_signature");
        }
        if chain.deposit_nonce_used(relay, d.owner, d.nonce).map_err(|_| UNAVAILABLE)? {
            return Err("nonce_used");
        }
        // Checked before the send, recorded after it: only a deposit that went out links a code.
        if self.codes.linked(&code).is_some_and(|k| k != d.owner) {
            return Err("code_key_mismatch");
        }
        let token = chain.asset_token(d.pool, d.assetId).map_err(|_| "no_price")?;
        let tx = self.priced_send(chain, relay, call.abi_encode(), U256::ZERO, token, U256::from(d.fee.to::<u128>()))?;
        self.codes.link(code, d.owner)?;
        Ok(tx)
    }

    /// Simulates, prices and sends: the fee (`token` base units) must cover the estimated gas at
    /// the max fee per gas plus `value`, with the margin.
    fn priced_send(&self, chain: &dyn Chain, to: Address, data: Vec<u8>, value: U256, token: Address, fee: U256) -> std::result::Result<B256, Refusal> {
        let Some(&per_eth) = self.cfg.prices.get(&token) else { return Err("no_price") };
        chain.simulate(to, &data, value).map_err(|_| "simulation_failed")?;
        let gas = chain.estimate(to, &data, value).map_err(|_| "simulation_failed")?;
        let price = chain.gas_price().map_err(|_| UNAVAILABLE)?;
        if fee < need_fee(gas, price, value, per_eth, self.cfg.margin_bps) {
            return Err("underpaid_fee");
        }
        chain.send(to, data, value).map_err(|e| if crate::budget::is_dry_run(&e).is_some() { "dry_run" } else { "send_failed" })
    }
}

/// What the relayer checks of a `transact`, from either pool's ABI (v0.1's Groth16 pools and the
/// hash-based `PrivatePoolV2`): the window, the named relayer, the root, the nullifiers, the
/// value we attach and the fee.
struct Spend {
    valid_after: u64,
    deadline: u64,
    executor: Address,
    root: U256,
    root_index: U256,
    nullifiers: [U256; 2],
    fee_slot: u8,
    /// Wei we attach: `gasDrop` (+ `foldTip` on a lazy-root pool).
    value: U256,
    slot_assets: [u32; 2],
    fee: U256,
    withdraw: [U256; 2],
    /// `PrivatePoolV2` (the fee-asset and asset-naming rules apply).
    hash_based: bool,
}

/// A chain read failed: nothing was decided, the caller may retry.
const UNAVAILABLE: Refusal = "chain_unavailable";

/// The least fee, in token base units, for `gas` at `price` wei plus `value` wei, at `per_eth`
/// units per ETH and `margin_bps` over: rounded up.
pub fn need_fee(gas: u64, price: u128, value: U256, per_eth: u128, margin_bps: u32) -> U256 {
    let wei = U256::from(gas) * U256::from(price) + value;
    let num = wei * U256::from(per_eth) * U256::from(10_000 + margin_bps as u64);
    let den = U256::from(10u128.pow(18)) * U256::from(10_000u64);
    num.div_ceil(den)
}

/// What one fold attempt did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fold {
    /// No note waits.
    Idle,
    /// Notes wait, but no fold is due yet (the polling keeper, [`Keeper::poll`]).
    Waiting,
    Folded { gas: u64 },
    /// The fold would cross the day's gas budget: not sent.
    OverBudget { need: u128, left: u128 },
    Failed(String),
}

/// The fold keeper: folds each pool where notes wait, under a daily gas budget.
pub struct Keeper {
    pub pools: Vec<Address>,
    /// Wei a UTC day.
    pub budget_day: u128,
    day: u64,
    spent: u128,
    fails: HashMap<Address, u32>,
    /// The period (s): one fold credit back per period ([`Keeper::poll`]).
    every: u64,
    /// Fold credits kept at most.
    burst: u64,
    sched: HashMap<Address, Due>,
}

/// One pool's fold schedule (a GCRA): a fold is allowed from `tat - (burst - 1) * every`, and
/// each fold moves `tat` a period on; `since` is when the keeper first saw the waiting notes;
/// no try before `hold` after a failed or unaffordable fold.
#[derive(Default)]
struct Due {
    tat: u64,
    since: Option<u64>,
    hold: u64,
}

/// The fold keeper's defaults (roadmap C2b): a look every 3 s (W7b, DECISIONS 2026-12-03; it was
/// 15: a fold wait of 2.0 to 3.0 s instead of 6 to 10, for 28,800 `pendingLeaves()` reads a day
/// per pool instead of 5,760, and no more folds), a period of 180 s, 12 credits.
pub const FOLD_POLL_SECS: u64 = 3;
pub const FOLD_BURST: u64 = 12;

/// `FOLD_POLL_SECS` and `FOLD_BURST` checked against the period `every`: (poll, burst).
pub fn keeper_schedule(every: u64, poll: Option<&str>, burst: Option<&str>) -> Result<(u64, u64)> {
    let poll: u64 = poll.map(|v| v.trim().parse().context("FOLD_POLL_SECS")).transpose()?.unwrap_or(FOLD_POLL_SECS);
    let burst: u64 = burst.map(|v| v.trim().parse().context("FOLD_BURST")).transpose()?.unwrap_or(FOLD_BURST);
    anyhow::ensure!(poll > 0 && poll <= every, "FOLD_POLL_SECS must be 1 to FOLD_EVERY_SECS ({every})");
    anyhow::ensure!(burst > 0, "FOLD_BURST must be 1 or more");
    Ok((poll, burst))
}

/// Failed folds in a row before the alert.
pub const FOLD_FAILS_ALERT: u32 = 3;

impl Keeper {
    pub fn new(pools: Vec<Address>, budget_day: u128) -> Self {
        Self { pools, budget_day, day: 0, spent: 0, fails: HashMap::new(), every: 180, burst: 1, sched: HashMap::new() }
    }

    /// The schedule [`Keeper::poll`] keeps: one fold credit back every `every` seconds, at most
    /// `burst` kept (1: at once only if the last fold is a period old).
    pub fn schedule(mut self, every: u64, burst: u64) -> Self {
        self.every = every.max(1);
        self.burst = burst.max(1);
        self
    }

    /// Wei spent today (the keeper's own estimate: gas x price at send time).
    pub fn spent_today(&self) -> u128 {
        self.spent
    }

    /// Failed folds in a row of pool `i`.
    pub fn fails(&self, i: usize) -> u32 {
        self.pools.get(i).and_then(|p| self.fails.get(p)).copied().unwrap_or(0)
    }

    fn new_day(&mut self, unix_now: u64) {
        let day = unix_now / 86_400;
        if day != self.day {
            self.day = day;
            self.spent = 0;
        }
    }

    fn count(&mut self, pool: Address, f: &Fold) {
        match f {
            Fold::Failed(_) => *self.fails.entry(pool).or_default() += 1,
            Fold::Idle | Fold::Folded { .. } => {
                self.fails.remove(&pool);
            }
            Fold::OverBudget { .. } | Fold::Waiting => {}
        }
    }

    /// One pass over the pools at `unix_now`: a fold wherever notes wait and the day's budget
    /// allows it, with no schedule (the keeper before C2b, every `FOLD_EVERY_SECS`).
    pub fn tick(&mut self, chain: &dyn Chain, unix_now: u64) -> Vec<(usize, Fold)> {
        self.new_day(unix_now);
        let data = IPrivatePool::foldRootCall {}.abi_encode();
        let mut out = vec![];
        for (i, pool) in self.pools.clone().into_iter().enumerate() {
            let f = match chain.pending_leaves(pool) {
                Ok(n) if n.is_zero() => Fold::Idle,
                Ok(_) => self.fold_one(chain, &data, pool),
                Err(e) => Fold::Failed(format!("pendingLeaves: {}", scrub(&e.to_string()))),
            };
            self.count(pool, &f);
            out.push((i, f));
        }
        out
    }

    /// One look at the pools at `unix_now` (every `FOLD_POLL_SECS`, roadmap C2b): where notes
    /// wait, a fold when one is due ([`Keeper::schedule`]) or when the oldest waiting note has
    /// waited a period; else [`Fold::Waiting`]. A failed or unaffordable fold holds the pool a
    /// period, as the keeper before C2b retried.
    pub fn poll(&mut self, chain: &dyn Chain, unix_now: u64) -> Vec<(usize, Fold)> {
        self.new_day(unix_now);
        let data = IPrivatePool::foldRootCall {}.abi_encode();
        let (every, burst) = (self.every, self.burst);
        let mut out = vec![];
        for (i, pool) in self.pools.clone().into_iter().enumerate() {
            let pending = chain.pending_leaves(pool);
            let d = self.sched.entry(pool).or_default();
            let f = match pending {
                Ok(n) if n.is_zero() => {
                    d.since = None;
                    Fold::Idle
                }
                _ if unix_now < d.hold => Fold::Waiting,
                Err(e) => {
                    d.hold = unix_now + every;
                    Fold::Failed(format!("pendingLeaves: {}", scrub(&e.to_string())))
                }
                Ok(_) => {
                    let since = *d.since.get_or_insert(unix_now);
                    let credit = unix_now >= d.tat.saturating_sub((burst - 1) * every);
                    if !credit && unix_now - since < every {
                        Fold::Waiting
                    } else {
                        let f = self.fold_one(chain, &data, pool);
                        let d = self.sched.entry(pool).or_default();
                        match f {
                            Fold::Folded { .. } => {
                                d.tat = d.tat.max(unix_now) + every;
                                d.since = None;
                            }
                            _ => d.hold = unix_now + every,
                        }
                        f
                    }
                }
            };
            self.count(pool, &f);
            out.push((i, f));
        }
        out
    }

    /// Estimates, prices and sends one fold of `pool` (notes wait there).
    fn fold_one(&mut self, chain: &dyn Chain, data: &[u8], pool: Address) -> Fold {
        let fail = |what: &str, e: anyhow::Error| Fold::Failed(format!("{what}: {}", scrub(&e.to_string())));
        // A fold someone else made first reverts NothingToFold here, at no cost.
        let gas = match chain.estimate(pool, data, U256::ZERO) {
            Ok(g) => g,
            Err(e) => return fail("estimate", e),
        };
        let price = match chain.gas_price() {
            Ok(p) => p,
            Err(e) => return fail("gas price", e),
        };
        let need = gas as u128 * price;
        let left = self.budget_day.saturating_sub(self.spent);
        if need > left {
            return Fold::OverBudget { need, left };
        }
        match chain.send(pool, data.to_vec(), U256::ZERO) {
            Ok(_) => {
                self.spent += need;
                Fold::Folded { gas }
            }
            Err(e) => fail("send", e),
        }
    }
}

/// An error text for the log: `0x` runs of 8 or more hex digits (addresses, hashes) cut, at most
/// 160 characters.
fn scrub(s: &str) -> String {
    let c: Vec<char> = s.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < c.len() {
        if c[i] == '0' && c.get(i + 1) == Some(&'x') {
            let n = c[i + 2..].iter().take_while(|d| d.is_ascii_hexdigit()).count();
            if n >= 8 {
                out.push_str("0x…");
                i += 2 + n;
                continue;
            }
        }
        out.push(c[i]);
        i += 1;
    }
    out.chars().take(160).collect()
}

// ------------------------------------------------------------------ listener and the role

/// A loopback TCP or unix-socket listener (never a public address).
pub enum Listener {
    Tcp(std::net::TcpListener),
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixListener),
}

pub(crate) trait Conn: Read + Write {}
impl<T: Read + Write> Conn for T {}

impl Listener {
    /// `127.0.0.1:PORT` / `[::1]:PORT`, or `unix:/path` (an old socket file is replaced; mode 0660).
    pub fn bind(spec: &str) -> Result<Self> {
        Self::bind_as(spec, "POOLRELAY_LISTEN", "the relayer")
    }

    /// [`Listener::bind`] for the setting `var` of `who` (the intent endpoint's `INTENT_LISTEN`).
    pub fn bind_as(spec: &str, var: &str, who: &str) -> Result<Self> {
        if let Some(p) = spec.strip_prefix("unix:") {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::remove_file(p);
                let l = std::os::unix::net::UnixListener::bind(p).with_context(|| format!("{var}: bind the unix socket"))?;
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o660))?;
                l.set_nonblocking(true)?;
                return Ok(Listener::Unix(l));
            }
            #[cfg(not(unix))]
            anyhow::bail!("{var}: unix sockets need a unix host");
        }
        let a: std::net::SocketAddr = spec.parse().with_context(|| format!("{var}: 127.0.0.1:PORT or unix:/path"))?;
        anyhow::ensure!(a.ip().is_loopback(), "{var} must be a loopback address or a unix socket: {who} never listens publicly (the web box proxies it)");
        let l = std::net::TcpListener::bind(a).with_context(|| format!("{var}: bind"))?;
        l.set_nonblocking(true)?;
        Ok(Listener::Tcp(l))
    }

    pub(crate) fn accept(&self) -> Option<Box<dyn Conn>> {
        let t = Some(std::time::Duration::from_secs(10));
        match self {
            Listener::Tcp(l) => {
                let (s, _) = l.accept().ok()?;
                s.set_nonblocking(false).ok()?;
                s.set_read_timeout(t).ok()?;
                Some(Box::new(s))
            }
            #[cfg(unix)]
            Listener::Unix(l) => {
                let (s, _) = l.accept().ok()?;
                s.set_nonblocking(false).ok()?;
                s.set_read_timeout(t).ok()?;
                Some(Box::new(s))
            }
        }
    }
}

fn tag() -> String {
    let mut b = [0u8; 6];
    getrandom::getrandom(&mut b).expect("os rng");
    alloy_primitives::hex::encode(b)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn serve_one(relayer: &mut Relayer, chain: &dyn Chain, mut c: Box<dyn Conn>, log: &dyn Fn(&str)) {
    use std::io::BufRead;
    let mut r = std::io::BufReader::new(&mut c);
    // A connection that asks nothing (a port probe, a health check that only connects) is
    // closed with no answer and no log line; `GET /health` answers 200 (roadmap C2b).
    let first = match r.fill_buf() {
        Ok(b) if !b.is_empty() => b.to_vec(),
        _ => return,
    };
    if first.starts_with(b"GET /health ") || first.starts_with(b"GET /v1/health ") {
        drop(r);
        let _ = write!(c, "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 11\r\nconnection: close\r\n\r\n{{\"ok\":true}}");
        return;
    }
    let t = tag();
    let got = crate::inbox::read_request_capped(&mut r, PATH, MAX_BODY);
    drop(r);
    let reply = match got {
        Ok(body) => relayer.handle(chain, &body, unix_now(), &t),
        Err(e) => Reply { status: 400, body: format!("{{\"error\":\"{e}\",\"tag\":\"{t}\"}}"), log: format!("{t} request refused: {e}") },
    };
    log(&reply.log);
    let reason = match reply.status {
        200 => "OK",
        429 => "Too Many Requests",
        _ => "Bad Request",
    };
    let _ = write!(c, "HTTP/1.1 {} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}", reply.status, reply.body.len(), reply.body);
}

/// Which of the two roles runs: `pool-relayer` (relays and claims) or `fold-keeper` (folds).
/// The keeper runs on its own key (DECISIONS 2026-11-30, F18 #5), so the relayer never folds
/// and the keeper never listens. Returns the fold interval (0 for the relayer).
pub fn check_mode(keeper: bool, listen: bool, fold_every: Option<&str>) -> Result<u64> {
    if keeper {
        anyhow::ensure!(!listen, "the fold keeper does not relay: unset POOLRELAY_LISTEN (the relay is `p00r-worker pool-relayer`, on its own key)");
        let every: u64 = fold_every.unwrap_or("180").trim().parse().context("FOLD_EVERY_SECS")?;
        anyhow::ensure!(every > 0, "FOLD_EVERY_SECS must be above 0 for the fold keeper");
        Ok(every)
    } else {
        anyhow::ensure!(listen, "set POOLRELAY_LISTEN (127.0.0.1:PORT or unix:/path)");
        anyhow::ensure!(
            fold_every.is_none_or(|v| v.trim() == "0"),
            "the pool relayer no longer folds: run `p00r-worker fold-keeper` with its own KEYSTORE (and NAME) so its gas never competes with relaying, and unset FOLD_EVERY_SECS here"
        );
        Ok(0)
    }
}

/// The minter key (`POOLRELAY_MINTER_KEYSTORE`, its password in `POOLRELAY_MINTER_PASSWORD_FILE`
/// or `KEYSTORE_PASSWORD_FILE`), or a dev account on anvil (`POOLRELAY_MINTER_ACCOUNT`).
fn minter_signer() -> Result<crate::rpc::Signer> {
    if let Ok(path) = std::env::var("POOLRELAY_MINTER_KEYSTORE") {
        let pw = match std::env::var("POOLRELAY_MINTER_PASSWORD_FILE") {
            Ok(p) => p.into(),
            Err(_) => crate::evmkey::password_path()?,
        };
        return Ok(crate::rpc::Signer::Key(crate::evmkey::HotKey::load(path.as_ref(), &pw)?));
    }
    let n = std::env::var("POOLRELAY_MINTER_ACCOUNT").context("claims need the minter key: set POOLRELAY_MINTER_KEYSTORE (or POOLRELAY_MINTER_ACCOUNT, a dev account on anvil)")?;
    Ok(crate::rpc::Signer::Dev(n.trim().parse().context("POOLRELAY_MINTER_ACCOUNT")?))
}

/// The `pool-relayer` role (`keeper` false: the relay endpoint and the pUSD claim) or the
/// `fold-keeper` role (`keeper` true: folds only), each on one thread and its own key.
pub fn run(keeper: bool) -> Result<()> {
    let role = if keeper { "fold-keeper" } else { "pool-relayer" };
    let name = crate::env("NAME", role);
    let log = |m: &str| crate::log_line(&name, m);
    let fold_env = std::env::var("FOLD_EVERY_SECS").ok().filter(|v| !v.trim().is_empty());
    let every = check_mode(keeper, std::env::var("POOLRELAY_LISTEN").is_ok(), fold_env.as_deref())?;
    crate::Access::current().take(&crate::datalock::data_dir(&name), |m| log(&m))?;
    let budget = crate::budget::Budget::from_env(false)?.map(std::sync::Arc::new);
    let dry_run = crate::budget::dry_run_from_env();
    // EVM_RPCS (the first is the primary) and EVM_MIN_AGREE, as the other roles read them
    // (main.rs Ctx::load); else EVM_RPC.
    let urls: Vec<String> = crate::env("EVM_RPCS", "").split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    let rpc = urls.first().cloned().unwrap_or_else(|| crate::env("EVM_RPC", "http://127.0.0.1:8545"));
    let mut evm = Evm::new(rpc.clone(), crate::signer_from_env(role)?)?;
    if urls.len() > 1 {
        evm.set_sources(urls[1..].to_vec(), crate::env("EVM_MIN_AGREE", "2").parse().context("EVM_MIN_AGREE")?);
    }
    evm.budget = budget.clone();
    evm.dry_run = dry_run;
    let chain_id = evm.chain_id()?;
    anyhow::ensure!(!crate::house::MAINNETS.contains(&chain_id), "the {role} refuses mainnet chain {chain_id}: the demo pool is an insecure dev setup");
    let cfg = Config::from_env()?;
    if keeper {
        let budget_day = crate::budget::parse_units(&crate::env("FOLD_BUDGET_ETH_DAY", "0.001"), 18).context("FOLD_BUDGET_ETH_DAY (ETH)")?;
        let get = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        let (poll, burst) = keeper_schedule(every, get("FOLD_POLL_SECS").as_deref(), get("FOLD_BURST").as_deref())?;
        let mut k = Keeper::new(cfg.pools.clone(), budget_day).schedule(every, burst);
        log(&format!(
            "fold keeper on chain {chain_id}: {} pool(s), a look every {poll} s, at most one fold every {every} s after a burst of {burst}, budget {budget_day} wei a day{}",
            cfg.pools.len(),
            if dry_run { ", DRY-RUN" } else { "" }
        ));
        let chain = EvmChain::new(&evm);
        loop {
            for (i, f) in k.poll(&chain, unix_now()) {
                report_fold(&log, i, &f, k.spent_today(), k.budget_day, k.fails(i));
            }
            std::thread::sleep(std::time::Duration::from_secs(poll));
        }
    }
    let listener = Listener::bind(&std::env::var("POOLRELAY_LISTEN")?)?;
    let minter = match &cfg.claim {
        None => None,
        Some(c) => {
            let mut m = Evm::new(rpc, minter_signer()?)?;
            m.budget = budget;
            m.dry_run = dry_run;
            let cap = IClaimToken::mintCapCall::abi_decode_returns(&evm.call(c.token, IClaimToken::mintCapCall {}.abi_encode())?)?;
            let token_minter = IClaimToken::minterCall::abi_decode_returns(&evm.call(c.token, IClaimToken::minterCall {}.abi_encode())?)?;
            check_claim_token(c.amount, cap, token_minter, m.from, evm.from)?;
            Some(m)
        }
    };
    let mut relayer = Relayer::new(cfg, None);
    if let Ok(p) = std::env::var("POOLRELAY_CODES_FILE") {
        relayer.codes.watch(p.into())?;
    }
    let chain = EvmChain { evm: &evm, minter: minter.as_ref() };
    if relayer.cfg.claim.is_some() {
        // The first read of the escrow's history now, not in a visitor's request.
        if let Err(e) = relayer.trips.sync(&chain, relayer.cfg.claim.as_ref().unwrap()) {
            log(&format!("the escrow's events: first read failed, retried at the first claim: {}", scrub(&e.to_string())));
        }
    }
    log(&format!(
        "pool relayer on chain {chain_id}: {} pool(s), listening (loopback or unix socket), codes {}, claims {}{}",
        relayer.cfg.pools.len(),
        relayer.codes.listed().map(|n| format!("from the faucet's list ({n})")).unwrap_or_else(|| "any well-formed".into()),
        if relayer.cfg.claim.is_some() { "on" } else { "off" },
        if dry_run { ", DRY-RUN" } else { "" }
    ));
    loop {
        match listener.accept() {
            Some(c) => {
                match relayer.codes.refresh() {
                    Ok(true) => log(&format!("code list re-read: {} codes", relayer.codes.listed().unwrap_or(0))),
                    Ok(false) => {}
                    Err(e) => log(&format!("code list re-read failed, keeping the last good one: {e:#}")),
                }
                serve_one(&mut relayer, &chain, c, &log);
            }
            None => std::thread::sleep(std::time::Duration::from_millis(100)),
        }
    }
}

fn report_fold(log: &dyn Fn(&str), i: usize, f: &Fold, spent: u128, budget: u128, fails: u32) {
    match f {
        Fold::Idle | Fold::Waiting => {}
        Fold::Folded { gas } => {
            log(&format!("fold pool #{i}: folded ({gas} gas; {spent} of {budget} wei today)"));
            crate::notify::forget(&format!("fold-fails-{i}"));
        }
        Fold::OverBudget { need, left } => {
            crate::rpc::alarm("fold budget", &format!("pool #{i}: notes wait but a fold needs {need} wei and {left} wei of today's budget is left"));
            crate::notify::alert(crate::notify::Event::FoldStalled, format!("fold-budget-{}", unix_now() / 86_400), None, None);
        }
        Fold::Failed(why) => {
            log(&format!("fold pool #{i}: failed ({fails} in a row): {why}"));
            if fails >= FOLD_FAILS_ALERT {
                crate::rpc::alarm("fold failing", &format!("pool #{i}: {fails} failed folds in a row while notes wait"));
                crate::notify::alert(crate::notify::Event::FoldStalled, format!("fold-fails-{i}"), None, None);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const NOW: u64 = 1_800_000_000;
    const GAS: u64 = 400_000;
    /// 1 gwei.
    const PRICE: u128 = 1_000_000_000;
    /// pUSD base units per ETH (the demo's label: 1 pETH = 1,680 pUSD).
    const PUSD_PER_ETH: u128 = 1_680_000_000;

    fn me() -> Address {
        Address::repeat_byte(0x11)
    }
    fn pool() -> Address {
        Address::repeat_byte(0x22)
    }
    fn relay() -> Address {
        Address::repeat_byte(0x33)
    }
    fn pusd() -> Address {
        Address::repeat_byte(0x44)
    }
    fn pbtc() -> Address {
        Address::repeat_byte(0x55)
    }
    fn root() -> U256 {
        U256::from(0xabcdefu64)
    }

    struct Fake {
        now: u64,
        roots: HashMap<u64, U256>,
        spent: HashSet<U256>,
        pending: RefCell<U256>,
        digest: B256,
        nonce_used: bool,
        sim_ok: bool,
        sent: RefCell<Vec<(Address, Vec<u8>, U256)>>,
        head: std::cell::Cell<u64>,
        logs: RefCell<Vec<crate::rpc::Log>>,
        /// (token, to, amount) of each mint sent.
        mints: RefCell<Vec<(Address, Address, U256)>>,
    }

    impl Fake {
        fn new() -> Self {
            Self {
                now: NOW,
                roots: HashMap::from([(5, root())]),
                spent: HashSet::new(),
                pending: RefCell::new(U256::ZERO),
                digest: B256::repeat_byte(0x77),
                nonce_used: false,
                sim_ok: true,
                sent: RefCell::new(vec![]),
                head: std::cell::Cell::new(100),
                logs: RefCell::new(vec![]),
                mints: RefCell::new(vec![]),
            }
        }
    }

    impl Chain for Fake {
        fn me(&self) -> Address {
            me()
        }
        fn now(&self) -> Result<u64> {
            Ok(self.now)
        }
        fn gas_price(&self) -> Result<u128> {
            Ok(PRICE)
        }
        fn root_at(&self, _pool: Address, i: u64) -> Result<U256> {
            Ok(self.roots.get(&i).copied().unwrap_or_default())
        }
        fn nullifier_spent(&self, _pool: Address, nf: U256) -> Result<bool> {
            Ok(self.spent.contains(&nf))
        }
        fn asset_token(&self, _pool: Address, asset: u32) -> Result<Address> {
            Ok(match asset {
                1 => pusd(),
                2 => pbtc(),
                _ => anyhow::bail!("UnknownAsset"),
            })
        }
        fn pending_leaves(&self, _pool: Address) -> Result<U256> {
            Ok(*self.pending.borrow())
        }
        fn deposit_digest(&self, _relay: Address, _d: &IDepositRelay::SignedDeposit, _ct: &[u8]) -> Result<B256> {
            Ok(self.digest)
        }
        fn deposit_nonce_used(&self, _relay: Address, _owner: Address, _nonce: U256) -> Result<bool> {
            Ok(self.nonce_used)
        }
        fn simulate(&self, _to: Address, _data: &[u8], _value: U256) -> Result<()> {
            anyhow::ensure!(self.sim_ok, "execution reverted: InvalidProof");
            Ok(())
        }
        fn call(&self, _to: Address, data: &[u8]) -> Result<Vec<u8>> {
            anyhow::ensure!(self.sim_ok, "execution reverted: InvalidProof");
            anyhow::ensure!(data[..4] == IPrivatePoolV2Split::part1StateCall::SELECTOR, "not faked");
            Ok(IPrivatePoolV2Split::part1StateCall::abi_encode_returns(&split_state().into()))
        }
        fn estimate(&self, _to: Address, _data: &[u8], _value: U256) -> Result<u64> {
            anyhow::ensure!(self.sim_ok, "execution reverted: InvalidProof");
            Ok(GAS)
        }
        fn send(&self, to: Address, data: Vec<u8>, value: U256) -> Result<B256> {
            if data[..4] == IPrivatePool::foldRootCall::SELECTOR {
                *self.pending.borrow_mut() = U256::ZERO;
            }
            self.sent.borrow_mut().push((to, data, value));
            Ok(B256::repeat_byte(0x99))
        }
        fn head(&self) -> Result<u64> {
            Ok(self.head.get())
        }
        fn logs(&self, address: Address, from: u64, to: u64) -> Result<Vec<crate::rpc::Log>> {
            Ok(self.logs.borrow().iter().filter(|l| l.address == address && (from..=to).contains(&l.block)).cloned().collect())
        }
        fn mint(&self, token: Address, to: Address, amount: U256) -> Result<B256> {
            self.mints.borrow_mut().push((token, to, amount));
            // The mint's Transfer from 0, as the token would log it.
            let block = self.head.get();
            self.logs.borrow_mut().push(log_of(token, &IClaimToken::Transfer { from: Address::ZERO, to, value: amount }, block));
            Ok(B256::repeat_byte(0x98))
        }
    }

    fn log_of<E: alloy_sol_types::SolEvent>(address: Address, e: &E, block: u64) -> crate::rpc::Log {
        let d = e.encode_log_data();
        crate::rpc::Log { address, topics: d.topics().to_vec(), data: d.data.to_vec(), block, tx: B256::repeat_byte(block as u8), index: 0 }
    }

    fn cfg() -> Config {
        Config {
            pools: vec![pool()],
            deposit_relay: Some(relay()),
            prices: HashMap::from([(pusd(), PUSD_PER_ETH)]),
            fee_asset: 1,
            margin_bps: 2_000,
            max_value: 0,
            deadline_lead: 30,
            code_max: 24,
            code_window: 86_400,
            claim: None,
        }
    }

    /// The least fee (pUSD base units) that covers GAS at PRICE with the 20% margin:
    /// 0.0004 ETH x 1,680 pUSD x 1.2 = 0.8064 pUSD.
    const NEED: u64 = 806_400;

    fn tx(fee: u64) -> IPrivatePool::transactCall {
        IPrivatePool::transactCall {
            t: IPrivatePool::TxArgs {
                proof: [U256::from(7); 8],
                root: root(),
                rootIndex: U256::from(5 + ROOT_HISTORY * 3),
                nullifiers: [U256::from(101), U256::from(102)],
                commitments: [U256::from(201), U256::from(202)],
                slotAssets: [1, 1],
            },
            e: IPrivatePool::ExtData {
                recipient: Address::repeat_byte(0xaa),
                executor: me(),
                withdraw0: alloy_primitives::Uint::from(100_000_000u64),
                withdraw1: Default::default(),
                fee: alloy_primitives::Uint::from(fee),
                feeSlot: 0,
                gasDrop: Default::default(),
                foldTip: Default::default(),
                validAfter: 0,
                deadline: NOW + 600,
                ciphertext0: vec![1u8; 97].into(),
                ciphertext1: vec![2u8; 97].into(),
            },
        }
    }

    fn body(code: &str, to: Address, data: &[u8]) -> Vec<u8> {
        serde_json::json!({"v": 1, "code": code, "to": to, "data": alloy_primitives::Bytes::copy_from_slice(data)}).to_string().into_bytes()
    }

    fn run(r: &mut Relayer, chain: &Fake, to: Address, data: &[u8]) -> Reply {
        r.handle(chain, &body("demo-code-1", to, data), NOW, "t0")
    }

    fn refused(rep: &Reply) -> Option<String> {
        let v: serde_json::Value = serde_json::from_str(&rep.body).unwrap();
        v["error"].as_str().map(String::from)
    }

    #[test]
    fn transact_paying_its_gas_is_sent_once_as_given() {
        let chain = Fake::new();
        let mut r = Relayer::new(cfg(), None);
        let call = tx(NEED);
        let rep = run(&mut r, &chain, pool(), &call.abi_encode());
        assert_eq!(rep.status, 200, "{rep:?}");
        let sent = chain.sent.borrow();
        assert_eq!(sent.len(), 1);
        assert_eq!((sent[0].0, &sent[0].1, sent[0].2), (pool(), &call.abi_encode(), U256::ZERO));
        assert!(!rep.log.contains("0x"), "no address or hash in the log: {}", rep.log);
    }

    #[test]
    fn refuses_a_stale_root() {
        let mut chain = Fake::new();
        let mut r = Relayer::new(cfg(), None);
        // The ring slot now holds a newer root: the proof's root rotated out.
        chain.roots.insert(5, U256::from(1));
        let rep = run(&mut r, &chain, pool(), &tx(NEED).abi_encode());
        assert_eq!(refused(&rep).as_deref(), Some("stale_root"));
        // A slot never written (root 0).
        let mut c = tx(NEED);
        c.t.rootIndex = U256::from(6);
        let rep = run(&mut r, &Fake::new(), pool(), &c.abi_encode());
        assert_eq!(refused(&rep).as_deref(), Some("stale_root"));
        assert!(chain.sent.borrow().is_empty());
    }

    #[test]
    fn refuses_a_spent_nullifier() {
        let mut chain = Fake::new();
        chain.spent.insert(U256::from(102));
        let mut r = Relayer::new(cfg(), None);
        assert_eq!(refused(&run(&mut r, &chain, pool(), &tx(NEED).abi_encode())).as_deref(), Some("nullifier_spent"));
        assert!(chain.sent.borrow().is_empty());
    }

    #[test]
    fn refuses_an_underpaid_fee() {
        let chain = Fake::new();
        let mut r = Relayer::new(cfg(), None);
        let rep = run(&mut r, &chain, pool(), &tx(NEED - 1).abi_encode());
        assert_eq!(refused(&rep).as_deref(), Some("underpaid_fee"));
        // A fee in an asset with no price entry.
        let mut c = tx(1_000_000);
        c.t.slotAssets = [2, 1];
        assert_eq!(refused(&run(&mut r, &chain, pool(), &c.abi_encode())).as_deref(), Some("no_price"));
        // A gas drop is wei we pay: refused above POOLRELAY_MAX_VALUE, priced in below it.
        let mut c = tx(NEED);
        c.e.gasDrop = alloy_primitives::Uint::from(1_000_000_000_000u64);
        assert_eq!(refused(&run(&mut r, &chain, pool(), &c.abi_encode())).as_deref(), Some("value_too_high"));
        r.cfg.max_value = 1_000_000_000_000;
        assert_eq!(refused(&run(&mut r, &chain, pool(), &c.abi_encode())).as_deref(), Some("underpaid_fee"));
        assert!(chain.sent.borrow().is_empty());
    }

    #[test]
    fn refuses_a_failing_simulation() {
        let mut chain = Fake::new();
        chain.sim_ok = false;
        let mut r = Relayer::new(cfg(), None);
        assert_eq!(refused(&run(&mut r, &chain, pool(), &tx(1_000_000).abi_encode())).as_deref(), Some("simulation_failed"));
        assert!(chain.sent.borrow().is_empty());
    }

    #[test]
    fn refuses_outside_the_window() {
        let chain = Fake::new();
        let mut r = Relayer::new(cfg(), None);
        for (after, deadline) in [(0, NOW - 1), (0, NOW + 29), (NOW + 60, NOW + 600)] {
            let mut c = tx(NEED);
            c.e.validAfter = after;
            c.e.deadline = deadline;
            assert_eq!(refused(&run(&mut r, &chain, pool(), &c.abi_encode())).as_deref(), Some("outside_window"), "validAfter {after} deadline {deadline}");
        }
        assert!(chain.sent.borrow().is_empty());
    }

    #[test]
    fn refuses_unless_it_is_the_named_relayer() {
        let chain = Fake::new();
        let mut r = Relayer::new(cfg(), None);
        for ex in [Address::ZERO, Address::repeat_byte(0x12)] {
            let mut c = tx(NEED);
            c.e.executor = ex;
            assert_eq!(refused(&run(&mut r, &chain, pool(), &c.abi_encode())).as_deref(), Some("not_named_relayer"));
        }
        assert_eq!(refused(&run(&mut r, &chain, Address::repeat_byte(0x23), &tx(NEED).abi_encode())).as_deref(), Some("unknown_pool"));
        assert!(chain.sent.borrow().is_empty());
    }

    #[test]
    fn codes_are_rate_limited_in_memory() {
        let chain = Fake::new();
        let mut c = cfg();
        c.code_max = 2;
        c.code_window = 3_600;
        let mut r = Relayer::new(c, None);
        let data = tx(NEED).abi_encode();
        for _ in 0..2 {
            assert_eq!(r.handle(&chain, &body("code-a", pool(), &data), NOW, "t").status, 200);
        }
        let rep = r.handle(&chain, &body("code-a", pool(), &data), NOW + 10, "t");
        assert_eq!((rep.status, refused(&rep).as_deref()), (429, Some("rate_limited")));
        assert_eq!(r.handle(&chain, &body("code-b", pool(), &data), NOW + 10, "t").status, 200, "another code has its own count");
        assert_eq!(r.handle(&chain, &body("code-a", pool(), &data), NOW + 3_600, "t").status, 200, "the window slides");
        assert_eq!(refused(&r.handle(&chain, &body("no", pool(), &data), NOW, "t")).as_deref(), Some("bad_code"));
        // With a list, only listed codes.
        let mut r = Relayer::new(cfg(), Some(HashSet::from([hash_code("listed-1")])));
        assert_eq!(r.handle(&chain, &body("listed-1", pool(), &data), NOW, "t").status, 200);
        assert_eq!(refused(&r.handle(&chain, &body("unlisted", pool(), &data), NOW, "t")).as_deref(), Some("bad_code"));
    }

    fn deposit(owner: &crate::evmkey::HotKey, digest: B256, fee: u64) -> IDepositRelay::depositForCall {
        let sig = crate::ticket::sign(owner, digest).unwrap();
        IDepositRelay::depositForCall {
            d: IDepositRelay::SignedDeposit {
                owner: owner.address,
                pool: pool(),
                assetId: 1,
                amount: alloy_primitives::Uint::from(1_000_000_000u64),
                fee: alloy_primitives::Uint::from(fee),
                p: U256::from(42),
                executor: me(),
                nonce: U256::from(3),
                deadline: NOW + 600,
            },
            ciphertext: vec![5u8; 97].into(),
            sig: sig.to_vec().into(),
            pm: IDepositRelay::Permit { value: U256::from(1_000_000_000u64 + fee), deadline: U256::from(NOW + 600), v: 27, r: B256::repeat_byte(1), s: B256::repeat_byte(2) },
        }
    }

    #[test]
    fn deposit_for_checks_the_signature_nonce_fee_window_and_code_link() {
        let owner = crate::evmkey::HotKey::from_bytes(&[0x51; 32]);
        let other = crate::evmkey::HotKey::from_bytes(&[0x52; 32]);
        let mut chain = Fake::new();
        let mut r = Relayer::new(cfg(), None);
        let d = chain.digest;
        let ok = deposit(&owner, d, NEED);
        let rep = r.handle(&chain, &body("code-d", relay(), &ok.abi_encode()), NOW, "t");
        assert_eq!(rep.status, 200, "{rep:?}");
        assert_eq!(chain.sent.borrow()[0], (relay(), ok.abi_encode(), U256::ZERO));
        assert!(!rep.log.contains("0x"));
        let cases: Vec<(&str, IDepositRelay::depositForCall)> = vec![
            ("underpaid_fee", deposit(&owner, d, NEED - 1)),
            ("bad_signature", deposit(&owner, B256::repeat_byte(0x78), NEED)),
            ("outside_window", {
                let mut c = deposit(&owner, d, NEED);
                c.d.deadline = NOW + 10;
                c
            }),
            ("not_named_relayer", {
                let mut c = deposit(&owner, d, NEED);
                c.d.executor = Address::ZERO;
                c
            }),
            ("unknown_pool", {
                let mut c = deposit(&owner, d, NEED);
                c.d.pool = Address::repeat_byte(0x23);
                c
            }),
            // The code is linked to the first deposit's key, in memory: another key is refused.
            ("code_key_mismatch", deposit(&other, d, NEED)),
        ];
        for (want, c) in cases {
            let rep = r.handle(&chain, &body("code-d", relay(), &c.abi_encode()), NOW, "t");
            assert_eq!(refused(&rep).as_deref(), Some(want));
        }
        chain.nonce_used = true;
        assert_eq!(refused(&r.handle(&chain, &body("code-d", relay(), &ok.abi_encode()), NOW, "t")).as_deref(), Some("nonce_used"));
        chain.nonce_used = false;
        chain.sim_ok = false;
        assert_eq!(refused(&r.handle(&chain, &body("code-d", relay(), &ok.abi_encode()), NOW, "t")).as_deref(), Some("simulation_failed"));
        assert_eq!(chain.sent.borrow().len(), 1, "only the first deposit was sent");
        assert_eq!(refused(&r.handle(&chain, &body("code-e", Address::repeat_byte(0x34), &ok.abi_encode()), NOW, "t")).as_deref(), Some("unknown_relay"));
    }

    #[test]
    fn the_keeper_folds_only_when_notes_wait_and_within_its_budget() {
        let chain = Fake::new();
        let mut k = Keeper::new(vec![pool()], 3 * GAS as u128 * PRICE);
        assert_eq!(k.tick(&chain, NOW), vec![(0, Fold::Idle)]);
        assert!(chain.sent.borrow().is_empty(), "nothing waits: no fold");
        *chain.pending.borrow_mut() = U256::from(3);
        assert_eq!(k.tick(&chain, NOW), vec![(0, Fold::Folded { gas: GAS })]);
        assert_eq!(chain.sent.borrow().len(), 1);
        assert_eq!(chain.sent.borrow()[0].1, IPrivatePool::foldRootCall {}.abi_encode());
        assert_eq!(k.tick(&chain, NOW + 180), vec![(0, Fold::Idle)], "folded: nothing waits");
        assert_eq!(chain.sent.borrow().len(), 1);
        // Two more folds fit the day's budget; the third does not.
        for _ in 0..2 {
            *chain.pending.borrow_mut() = U256::from(1);
            assert_eq!(k.tick(&chain, NOW + 360), vec![(0, Fold::Folded { gas: GAS })]);
        }
        *chain.pending.borrow_mut() = U256::from(1);
        assert_eq!(k.tick(&chain, NOW + 540), vec![(0, Fold::OverBudget { need: GAS as u128 * PRICE, left: 0 })]);
        assert_eq!(chain.sent.borrow().len(), 3);
        // A new UTC day has a new budget.
        assert_eq!(k.tick(&chain, NOW + 86_400), vec![(0, Fold::Folded { gas: GAS })]);
    }

    /// C2b: the keeper looks every FOLD_POLL_SECS and folds a lone visitor's note at once.
    #[test]
    fn the_polling_keeper_folds_a_lone_note_at_once_within_its_burst() {
        let chain = Fake::new();
        let mut k = Keeper::new(vec![pool()], u128::MAX).schedule(180, 12);
        assert_eq!(k.poll(&chain, NOW), vec![(0, Fold::Idle)]);
        // A visitor's 12 steps, each about 10 s after the last fold: each folded at the next look.
        for step in 1..=12u64 {
            *chain.pending.borrow_mut() = U256::from(1);
            assert_eq!(k.poll(&chain, NOW + 15 * step), vec![(0, Fold::Folded { gas: GAS })], "step {step}");
        }
        assert_eq!(chain.sent.borrow().len(), 12);
        // The burst is spent (one credit back so far): the 13th note waits for a credit.
        *chain.pending.borrow_mut() = U256::from(1);
        assert_eq!(k.poll(&chain, NOW + 195), vec![(0, Fold::Folded { gas: GAS })], "a credit came back at 180 s");
        *chain.pending.borrow_mut() = U256::from(1);
        assert_eq!(k.poll(&chain, NOW + 210), vec![(0, Fold::Waiting)]);
        assert_eq!(chain.sent.borrow().len(), 13, "a note that waits for its credit sends nothing");
    }

    /// FOLD_BURST = 1: at once if the last fold was more than FOLD_EVERY_SECS ago, else when the
    /// oldest note has waited FOLD_EVERY_SECS; never more than one fold a period.
    #[test]
    fn the_polling_keeper_with_burst_one_folds_at_most_once_a_period() {
        let chain = Fake::new();
        let mut k = Keeper::new(vec![pool()], u128::MAX).schedule(180, 1);
        *chain.pending.borrow_mut() = U256::from(1);
        assert_eq!(k.poll(&chain, NOW), vec![(0, Fold::Folded { gas: GAS })], "no fold yet: at once");
        *chain.pending.borrow_mut() = U256::from(1);
        for t in (15..180).step_by(15) {
            assert_eq!(k.poll(&chain, NOW + t), vec![(0, Fold::Waiting)], "at {t} s");
        }
        assert_eq!(k.poll(&chain, NOW + 180), vec![(0, Fold::Folded { gas: GAS })], "the last fold is 180 s old");
        // Quiet for longer than a period: the next note is folded at the first look.
        *chain.pending.borrow_mut() = U256::from(2);
        assert_eq!(k.poll(&chain, NOW + 1_000), vec![(0, Fold::Folded { gas: GAS })]);
        assert_eq!(chain.sent.borrow().len(), 3);
    }

    /// Under steady load the folds a day stay at 86,400 / FOLD_EVERY_SECS plus the burst.
    #[test]
    fn the_polling_keeper_keeps_the_periods_cap_under_load() {
        let chain = Fake::new();
        let mut k = Keeper::new(vec![pool()], u128::MAX).schedule(180, 12);
        let mut folds = 0;
        for t in (0..86_400u64).step_by(15) {
            *chain.pending.borrow_mut() = U256::from(1);
            folds += k.poll(&chain, NOW + t).iter().filter(|(_, f)| matches!(f, Fold::Folded { .. })).count();
        }
        assert_eq!(folds, 480 + 11, "one a period, plus the burst less the first period's own credit");
    }

    /// A failed or unaffordable fold is not retried at every look: the next try is a period later,
    /// as before C2b, so the alert after three failures still means about nine minutes.
    #[test]
    fn the_polling_keeper_retries_a_failed_fold_a_period_later() {
        let mut chain = Fake::new();
        *chain.pending.borrow_mut() = U256::from(1);
        chain.sim_ok = false;
        let mut k = Keeper::new(vec![pool()], u128::MAX).schedule(180, 12);
        assert!(matches!(&k.poll(&chain, NOW)[..], [(0, Fold::Failed(_))]));
        assert_eq!(k.poll(&chain, NOW + 15), vec![(0, Fold::Waiting)]);
        assert_eq!(k.fails(0), 1);
        assert!(matches!(&k.poll(&chain, NOW + 180)[..], [(0, Fold::Failed(_))]));
        assert_eq!(k.fails(0), 2);
        chain.sim_ok = true;
        assert_eq!(k.poll(&chain, NOW + 360), vec![(0, Fold::Folded { gas: GAS })]);
        assert_eq!(k.fails(0), 0);
        // Over the budget: held a period too.
        let mut k = Keeper::new(vec![pool()], 0).schedule(180, 12);
        *chain.pending.borrow_mut() = U256::from(1);
        assert!(matches!(&k.poll(&chain, NOW)[..], [(0, Fold::OverBudget { .. })]));
        assert_eq!(k.poll(&chain, NOW + 15), vec![(0, Fold::Waiting)]);
    }

    /// C2b #2: a connection that sends nothing is closed with no log line, and `GET /health`
    /// answers 200 without a refusal.
    #[test]
    fn an_empty_connection_is_silent_and_health_answers() {
        struct C(std::io::Cursor<Vec<u8>>, std::rc::Rc<RefCell<Vec<u8>>>);
        impl Read for C {
            fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                self.0.read(b)
            }
        }
        impl Write for C {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.1.borrow_mut().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let chain = Fake::new();
        let mut r = Relayer::new(cfg(), None);
        let ask = |r: &mut Relayer, req: &str| {
            let out = std::rc::Rc::new(RefCell::new(vec![]));
            let logs = RefCell::new(vec![]);
            serve_one(r, &chain, Box::new(C(std::io::Cursor::new(req.as_bytes().to_vec()), out.clone())), &|m: &str| logs.borrow_mut().push(m.to_string()));
            let o = String::from_utf8(out.borrow().clone()).unwrap();
            (o, logs.into_inner())
        };
        assert_eq!(ask(&mut r, ""), (String::new(), vec![]), "nothing asked: nothing written or logged");
        let (o, logs) = ask(&mut r, "GET /health HTTP/1.1\r\nhost: x\r\n\r\n");
        assert!(o.starts_with("HTTP/1.1 200 OK\r\n") && o.ends_with("{\"ok\":true}"), "{o}");
        assert!(logs.is_empty(), "{logs:?}");
        let (o, logs) = ask(&mut r, "GET /other HTTP/1.1\r\n\r\n");
        assert!(o.starts_with("HTTP/1.1 400"), "{o}");
        assert!(logs[0].contains("not_found"), "{logs:?}");
    }

    #[test]
    fn the_keepers_schedule_is_checked() {
        assert_eq!(keeper_schedule(180, None, None).unwrap(), (3, 12), "W7b: a look every 3 s by default");
        assert_eq!(keeper_schedule(180, Some("5"), Some("1")).unwrap(), (5, 1));
        assert!(keeper_schedule(180, Some("0"), None).is_err(), "a poll of 0 s spins");
        assert!(keeper_schedule(180, Some("200"), None).is_err(), "a poll longer than the period");
        assert!(keeper_schedule(180, None, Some("0")).is_err(), "a burst of 0 never folds");
    }

    #[test]
    fn failed_folds_are_counted_and_their_errors_scrubbed() {
        let mut chain = Fake::new();
        *chain.pending.borrow_mut() = U256::from(2);
        chain.sim_ok = false;
        let mut k = Keeper::new(vec![pool()], u128::MAX);
        for n in 1..=FOLD_FAILS_ALERT {
            assert!(matches!(&k.tick(&chain, NOW)[..], [(0, Fold::Failed(_))]));
            assert_eq!(k.fails(0), n);
        }
        chain.sim_ok = true;
        assert_eq!(k.tick(&chain, NOW), vec![(0, Fold::Folded { gas: GAS })]);
        assert_eq!(k.fails(0), 0, "a fold resets the count");
        let s = scrub(&format!("tx {} reverted from {}", B256::repeat_byte(0xab), Address::repeat_byte(0xcd)));
        assert_eq!(s, "tx 0x… reverted from 0x…");
        assert_eq!(scrub("gas 0x5208 ok"), "gas 0x5208 ok", "short hex numbers stay");
    }

    #[test]
    fn the_fee_is_rounded_up() {
        assert_eq!(need_fee(GAS, PRICE, U256::ZERO, PUSD_PER_ETH, 2_000), U256::from(NEED));
        assert_eq!(need_fee(GAS, PRICE, U256::ZERO, PUSD_PER_ETH, 0), U256::from(672_000));
        assert_eq!(need_fee(GAS, PRICE, U256::from(1), PUSD_PER_ETH, 0), U256::from(672_001), "a part of a unit rounds up");
        assert_eq!(need_fee(1, 1, U256::ZERO, 1, 0), U256::from(1), "any cost asks at least one unit");
    }

    #[test]
    fn listens_on_loopback_or_a_unix_socket_only() {
        assert!(Listener::bind("0.0.0.0:0").is_err());
        assert!(Listener::bind("192.168.1.10:0").is_err());
        assert!(Listener::bind("127.0.0.1:0").is_ok());
        let dir = std::env::temp_dir().join(format!("p00r-poolrelay-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("relay.sock");
        assert!(Listener::bind(&format!("unix:{}", sock.display())).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_round_trip_answers_with_the_tag_and_no_more() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let chain = Fake::new();
        let mut r = Relayer::new(cfg(), None);
        let ask = |r: &mut Relayer, req: String| -> String {
            let mut c = std::net::TcpStream::connect(addr).unwrap();
            c.write_all(req.as_bytes()).unwrap();
            let (s, _) = l.accept().unwrap();
            let lines = RefCell::new(vec![]);
            serve_one(r, &chain, Box::new(s), &|m: &str| lines.borrow_mut().push(m.to_string()));
            for m in lines.borrow().iter() {
                assert!(!m.contains("0x") && !m.contains("127.0.0.1") && !m.contains("code-h"), "log line {m}");
            }
            let mut out = String::new();
            let _ = c.read_to_string(&mut out);
            out
        };
        let b = String::from_utf8(body("code-h", pool(), &tx(NEED).abi_encode())).unwrap();
        let out = ask(&mut r, format!("POST {PATH} HTTP/1.1\r\ncontent-length: {}\r\n\r\n{b}", b.len()));
        assert!(out.starts_with("HTTP/1.1 200") && out.contains("\"tx\":\"0x") && out.contains("\"tag\":\""), "{out}");
        let b = String::from_utf8(body("code-h", pool(), &tx(1).abi_encode())).unwrap();
        let out = ask(&mut r, format!("POST {PATH} HTTP/1.1\r\ncontent-length: {}\r\n\r\n{b}", b.len()));
        assert!(out.starts_with("HTTP/1.1 400") && out.contains("\"error\":\"underpaid_fee\""), "{out}");
        assert!(ask(&mut r, "GET / HTTP/1.1\r\n\r\n".into()).contains("not_found"));
    }

    // ------------------------------------------------------------------ the hash-based pool (PQ13)

    /// A `PrivatePoolV2.transact` with a STARK-sized proof (99,161 B, PQ9's calldata format).
    fn tx2(fee: u64) -> IPrivatePoolV2::transactCall {
        let v1 = tx(fee);
        IPrivatePoolV2::transactCall {
            t: IPrivatePoolV2::TxArgs {
                proof: vec![0x5au8; 99_161].into(),
                root: v1.t.root,
                rootIndex: v1.t.rootIndex,
                nullifiers: v1.t.nullifiers,
                commitments: v1.t.commitments,
                slotAssets: v1.t.slotAssets,
            },
            e: IPrivatePoolV2::ExtData {
                recipient: v1.e.recipient,
                executor: v1.e.executor,
                withdraw0: v1.e.withdraw0,
                withdraw1: v1.e.withdraw1,
                fee: v1.e.fee,
                feeSlot: 1,
                gasDrop: Default::default(),
                validAfter: 0,
                deadline: NOW + 600,
                ciphertext0: vec![1u8; 1185].into(),
                ciphertext1: vec![2u8; 1185].into(),
            },
        }
    }

    #[test]
    fn the_hash_based_pools_transact_gets_the_same_checks() {
        let call = tx2(NEED);
        let data = call.abi_encode();
        assert_eq!(data.len(), 102_404, "a synthetic transact at the pre-multi-proof size (v2 proofs are about 73 kB, so this is the larger case)");
        let chain = Fake::new();
        let mut r = Relayer::new(cfg(), None);
        let rep = run(&mut r, &chain, pool(), &data);
        assert_eq!(rep.status, 200, "{rep:?}");
        assert_eq!(chain.sent.borrow()[0].1, data, "sent as given");
        assert_eq!(refused(&run(&mut r, &chain, pool(), &tx2(NEED - 1).abi_encode())).as_deref(), Some("underpaid_fee"));
        let mut stale = Fake::new();
        stale.roots.insert(5, U256::from(1));
        assert_eq!(refused(&run(&mut r, &stale, pool(), &data)).as_deref(), Some("stale_root"));
        let mut spent = Fake::new();
        spent.spent.insert(U256::from(101));
        assert_eq!(refused(&run(&mut r, &spent, pool(), &data)).as_deref(), Some("nullifier_spent"));
        let mut other = tx2(NEED);
        other.e.executor = Address::repeat_byte(0x99);
        assert_eq!(refused(&run(&mut r, &chain, pool(), &other.abi_encode())).as_deref(), Some("not_named_relayer"));
        assert_eq!(refused(&run(&mut r, &chain, Address::repeat_byte(0x23), &data)).as_deref(), Some("unknown_pool"));
        assert_eq!(chain.sent.borrow().len(), 1);
    }

    /// The state `part1State` returns in the fake (26 words, as P2's).
    fn split_state() -> Vec<u8> {
        vec![0x33u8; 26 * 32]
    }

    /// GAS for part 1, GAS for `checkPart2`, and the part 2 overhead, at PRICE with the margin.
    const NEED_SPLIT: u64 = 2_923_200;

    /// A split request: part 1 (`proof1` bytes of proof) and part 2 (`proof2`), from `tx2`.
    fn split_calls(fee: u64, proof1: usize, proof2: usize) -> (IPrivatePoolV2Split::transactPart1Call, IPrivatePoolV2Split::transactPart2Call) {
        let v = tx2(fee);
        let t = |n: usize| IPrivatePoolV2Split::TxArgs { proof: vec![0x5au8; n].into(), root: v.t.root, rootIndex: v.t.rootIndex, nullifiers: v.t.nullifiers, commitments: v.t.commitments, slotAssets: v.t.slotAssets };
        let e = &v.e;
        let e2 = IPrivatePoolV2Split::ExtData {
            recipient: e.recipient,
            executor: e.executor,
            withdraw0: e.withdraw0,
            withdraw1: e.withdraw1,
            fee: e.fee,
            feeSlot: e.feeSlot,
            gasDrop: e.gasDrop,
            validAfter: e.validAfter,
            deadline: e.deadline,
            ciphertext0: e.ciphertext0.clone(),
            ciphertext1: e.ciphertext1.clone(),
        };
        let h = IPrivatePoolV2Split::ExtHead {
            recipient: e.recipient,
            executor: e.executor,
            withdraw0: e.withdraw0,
            withdraw1: e.withdraw1,
            fee: e.fee,
            feeSlot: e.feeSlot,
            gasDrop: e.gasDrop,
            validAfter: e.validAfter,
            deadline: e.deadline,
            ciphertextHash0: alloy_primitives::keccak256(&e.ciphertext0),
            ciphertextHash1: alloy_primitives::keccak256(&e.ciphertext1),
        };
        (IPrivatePoolV2Split::transactPart1Call { t: t(proof1), h }, IPrivatePoolV2Split::transactPart2Call { t: t(proof2), e: e2, state: Default::default() })
    }

    fn split_body(c1: &IPrivatePoolV2Split::transactPart1Call, c2: &IPrivatePoolV2Split::transactPart2Call) -> Vec<u8> {
        let b = |d: Vec<u8>| alloy_primitives::Bytes::from(d);
        serde_json::json!({"v": 1, "code": "demo-code-1", "to": pool(), "data": b(c1.abi_encode()), "data2": b(c2.abi_encode())}).to_string().into_bytes()
    }

    /// The P2 split pool (DECISIONS 2026-12-07): part 1 sent as given, then part 2 with the state
    /// `part1State` returned filled in; the reply names both. Sizes of RECORD-p2-split-2026-12-07.
    #[test]
    fn a_split_spend_is_sent_in_two_parts() {
        let (c1, c2) = split_calls(NEED_SPLIT, 84_556, 77_070);
        let chain = Fake::new();
        let mut r = Relayer::new(cfg(), None);
        let rep = r.handle(&chain, &split_body(&c1, &c2), NOW, "t0");
        assert_eq!(rep.status, 200, "{rep:?}");
        let v: serde_json::Value = serde_json::from_str(&rep.body).unwrap();
        assert_eq!(v["tx1"], format!("{}", B256::repeat_byte(0x99)));
        let sent = chain.sent.borrow();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0].1, c1.abi_encode(), "part 1 as given");
        let mut full = c2.clone();
        full.state = split_state().into();
        assert_eq!(sent[1].1, full.abi_encode(), "part 2 with the state");
        for (_, d, _) in sent.iter() {
            assert!(d.len() + TX_ENVELOPE <= SPLIT_TX_MAX, "{} B", d.len());
        }
    }

    #[test]
    fn a_split_spend_is_refused_before_part_1() {
        let chain = Fake::new();
        let mut r = Relayer::new(cfg(), None);
        let go = |r: &mut Relayer, chain: &Fake, c1: &IPrivatePoolV2Split::transactPart1Call, c2: &IPrivatePoolV2Split::transactPart2Call| refused(&r.handle(chain, &split_body(c1, c2), NOW, "t"));
        let (c1, c2) = split_calls(NEED_SPLIT, 84_556, 77_070);
        // The fee of one part only.
        let (u1, u2) = split_calls(NEED_SPLIT - 1, 84_556, 77_070);
        assert_eq!(go(&mut r, &chain, &u1, &u2).as_deref(), Some("underpaid_fee"));
        // The two calls name different spends.
        let mut m = c2.clone();
        m.t.nullifiers[0] = U256::from(9);
        assert_eq!(go(&mut r, &chain, &c1, &m).as_deref(), Some("split_mismatch"));
        let mut m = c2.clone();
        m.e.ciphertext1 = vec![3u8; 1185].into();
        assert_eq!(go(&mut r, &chain, &c1, &m).as_deref(), Some("split_mismatch"));
        let mut m = c2.clone();
        m.e.fee = alloy_primitives::Uint::from(NEED_SPLIT + 1);
        assert_eq!(go(&mut r, &chain, &c1, &m).as_deref(), Some("split_mismatch"));
        let mut m = c2.clone();
        m.state = vec![1u8; 32].into();
        assert_eq!(go(&mut r, &chain, &c1, &m).as_deref(), Some("split_mismatch"), "the relayer fills the state");
        // A part over the size target.
        let (b1, b2) = split_calls(NEED_SPLIT, 119_500, 77_070);
        assert_eq!(go(&mut r, &chain, &b1, &b2).as_deref(), Some("too_large"));
        let (b1, b2) = split_calls(NEED_SPLIT, 84_556, 119_000);
        assert_eq!(go(&mut r, &chain, &b1, &b2).as_deref(), Some("too_large"));
        // Either half's proof refused by the chain: nothing sent (no note locked).
        let mut bad = Fake::new();
        bad.sim_ok = false;
        assert_eq!(go(&mut r, &bad, &c1, &c2).as_deref(), Some("simulation_failed"));
        // The one-transaction checks apply (here: a spent nullifier).
        let mut spent = Fake::new();
        spent.spent.insert(U256::from(101));
        assert_eq!(go(&mut r, &spent, &c1, &c2).as_deref(), Some("nullifier_spent"));
        // Part 2 missing or not part 2.
        let b = serde_json::json!({"v": 1, "code": "demo-code-1", "to": pool(), "data": alloy_primitives::Bytes::from(c1.abi_encode())}).to_string().into_bytes();
        assert_eq!(refused(&r.handle(&chain, &b, NOW, "t")).as_deref(), Some("bad_data"));
        assert!(chain.sent.borrow().is_empty() && bad.sent.borrow().is_empty() && spent.sent.borrow().is_empty());
    }

    /// DECISIONS 2026-12-05: on the hash-based pool the fee comes only in the shared fee asset
    /// (POOLRELAY_FEE_ASSET, here 1) from slot 1, and no slot without an outflow names an asset,
    /// so a wallet's mistake is refused before it lands and names its asset on chain.
    #[test]
    fn the_hash_based_pool_takes_fees_in_the_fee_asset_only_and_no_named_asset() {
        let chain = Fake::new();
        let mut r = Relayer::new(cfg(), None);
        let mut c = tx2(NEED);
        // A private transfer: nothing leaves slot 0, the fee leaves slot 1 in the fee asset.
        c.e.withdraw0 = Default::default();
        c.e.recipient = Address::ZERO;
        c.t.slotAssets = [0, 1];
        let rep = run(&mut r, &chain, pool(), &c.abi_encode());
        assert_eq!(rep.status, 200, "{rep:?}");
        // The fee from slot 0 (the old wallet's shape), even in the fee asset: refused.
        let mut s0 = c.clone();
        s0.e.feeSlot = 0;
        s0.t.slotAssets = [1, 0];
        assert_eq!(refused(&run(&mut r, &chain, pool(), &s0.abi_encode())).as_deref(), Some("fee_asset"));
        // The fee in another asset (2, priced or not): refused.
        let mut other = c.clone();
        other.t.slotAssets = [0, 2];
        assert_eq!(refused(&run(&mut r, &chain, pool(), &other.abi_encode())).as_deref(), Some("fee_asset"));
        // The transfer's own asset named in slot 0 with no outflow there: refused.
        let mut named = c.clone();
        named.t.slotAssets = [2, 1];
        assert_eq!(refused(&run(&mut r, &chain, pool(), &named.abi_encode())).as_deref(), Some("asset_named"));
        // A withdrawal names its asset in slot 0 (it leaves the pool): taken.
        let w = tx2(NEED);
        assert_eq!(w.t.slotAssets, [1, 1]);
        assert_eq!(run(&mut r, &Fake::new(), pool(), &w.abi_encode()).status, 200);
        assert_eq!(chain.sent.borrow().len(), 1, "only the private transfer went out on this chain");
    }

    #[test]
    fn a_stark_sized_request_passes_the_relays_body_cap_and_no_more() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let chain = Fake::new();
        let mut r = Relayer::new(cfg(), None);
        let mut ask = |req: String| -> String {
            let w = std::thread::spawn(move || {
                let mut c = std::net::TcpStream::connect(addr).unwrap();
                let _ = c.write_all(req.as_bytes());
                let mut out = String::new();
                let _ = c.read_to_string(&mut out);
                out
            });
            let (s, _) = l.accept().unwrap();
            serve_one(&mut r, &chain, Box::new(s), &|_: &str| {});
            w.join().unwrap()
        };
        let b = String::from_utf8(body("code-s", pool(), &tx2(NEED).abi_encode())).unwrap();
        assert!(b.len() > crate::inbox::MAX_BODY && b.len() < MAX_BODY, "{} bytes", b.len());
        let out = ask(format!("POST {PATH} HTTP/1.1\r\ncontent-length: {}\r\n\r\n{b}", b.len()));
        assert!(out.starts_with("HTTP/1.1 200"), "{}", &out[..out.len().min(200)]);
        let out = ask(format!("POST {PATH} HTTP/1.1\r\ncontent-length: {}\r\n\r\n", MAX_BODY + 1));
        assert!(out.contains("too_large"), "{out}");
    }

    // ------------------------------------------------------------------ the pUSD claim (B4a)

    fn escrow() -> Address {
        Address::repeat_byte(0x66)
    }
    fn lp() -> Address {
        Address::repeat_byte(0x77)
    }

    fn claim_cfg() -> Config {
        let mut c = cfg();
        c.claim = Some(ClaimConfig { escrow: escrow(), from_block: 1, token: pusd(), amount: U256::from(CLAIM_AMOUNT), confs: 3 });
        c
    }

    fn opened(order: u8, locker: Address, block: u64) -> crate::rpc::Log {
        let o = IEscrowLog::Order {
            direction: 0,
            locker,
            taker: Address::ZERO,
            amount: U256::from(10_000_000u64),
            minFill: U256::from(1u64),
            recvRoot: B256::repeat_byte(1),
            expiry: 0,
            nonce: U256::ZERO,
            agent: Address::ZERO,
        };
        log_of(escrow(), &IEscrowLog::OrderOpened { orderId: B256::repeat_byte(order), order: o }, block)
    }

    fn reserved(fill: u64, order: u8, beneficiary: Address, block: u64) -> crate::rpc::Log {
        let e = IEscrowLog::FillReserved { fillId: U256::from(fill), orderId: B256::repeat_byte(order), filler: lp(), beneficiary, amount: U256::from(10_000_000u64), leafIndex: 0, hPay: 0, hProof: 0 };
        log_of(escrow(), &e, block)
    }

    fn settled(fill: u64, block: u64) -> crate::rpc::Log {
        log_of(escrow(), &IEscrowLog::FillSettled { fillId: U256::from(fill), toBeneficiary: U256::from(9_990_000u64) }, block)
    }

    /// A claim request for `key`, signed by `signer` (the key itself when honest).
    fn claim_body(code: &str, key: Address, signer: &crate::evmkey::HotKey) -> Vec<u8> {
        let sig = crate::ticket::sign(signer, alloy_primitives::eip191_hash_message(claim_message(me(), &hash_code(code)))).unwrap();
        serde_json::json!({"v": 1, "code": code, "claim": key, "sig": alloy_primitives::Bytes::copy_from_slice(&sig)}).to_string().into_bytes()
    }

    #[test]
    fn claim_after_a_round_trip_once_per_code_and_key() {
        let visitor = crate::evmkey::HotKey::from_bytes(&[0x61; 32]);
        let k = visitor.address;
        let chain = Fake::new();
        // The exit: the visitor's order, filled by an LP and settled. The entry: reserved for the
        // visitor on an LP's order, not settled yet.
        chain.logs.borrow_mut().extend([opened(1, k, 10), reserved(1, 1, lp(), 11), settled(1, 12), opened(2, lp(), 13), reserved(2, 2, k, 14)]);
        let mut r = Relayer::new(claim_cfg(), None);
        let ask = |r: &mut Relayer, code: &str| r.handle(&chain, &claim_body(code, k, &visitor), NOW, "t");
        assert_eq!(refused(&ask(&mut r, "p00r-code-1")).as_deref(), Some("no_round_trip"), "an exit alone");
        // The entry settles, but not yet POOLRELAY_CLAIM_CONFS (3) blocks deep.
        chain.logs.borrow_mut().push(settled(2, 99));
        assert_eq!(refused(&ask(&mut r, "p00r-code-1")).as_deref(), Some("no_round_trip"), "too recent");
        assert!(chain.mints.borrow().is_empty());
        chain.head.set(102);
        let rep = ask(&mut r, "p00r-code-1");
        assert_eq!(rep.status, 200, "{rep:?}");
        assert_eq!(*chain.mints.borrow(), vec![(pusd(), k, U256::from(1_000_000_000u64))], "1,000 pUSD, once");
        assert!(chain.sent.borrow().is_empty(), "minted by the minter key, nothing from the relay key");
        assert!(!rep.log.contains("0x") && !rep.log.contains("code-1"), "log line {}", rep.log);
        assert_eq!(r.codes.linked(&hash_code("p00r-code-1")), Some(k), "the code is linked to the key, in memory");
        // A second claim: the same code, or another code for the same key.
        assert_eq!(refused(&ask(&mut r, "p00r-code-1")).as_deref(), Some("already_claimed"));
        assert_eq!(refused(&ask(&mut r, "p00r-code-2")).as_deref(), Some("already_claimed"));
        // A restart forgets the codes; the key's mint is on chain, so it is still refused.
        chain.head.set(110);
        let mut fresh = Relayer::new(claim_cfg(), None);
        assert_eq!(refused(&ask(&mut fresh, "p00r-code-3")).as_deref(), Some("already_claimed"));
        // A key with no round trip gets nothing; a signature by another key is refused.
        let other = crate::evmkey::HotKey::from_bytes(&[0x62; 32]);
        assert_eq!(refused(&r.handle(&chain, &claim_body("p00r-code-4", other.address, &other), NOW, "t")).as_deref(), Some("no_round_trip"));
        assert_eq!(refused(&r.handle(&chain, &claim_body("p00r-code-5", k, &other), NOW, "t")).as_deref(), Some("bad_signature"));
        // A code that claimed can't claim again for another key; a code linked to another key
        // (by its first deposit) can't claim for this one.
        assert_eq!(refused(&r.handle(&chain, &claim_body("p00r-code-1", other.address, &other), NOW, "t")).as_deref(), Some("already_claimed"));
        let mut c = Relayer::new(claim_cfg(), None);
        c.codes.link(hash_code("p00r-code-6"), other.address).unwrap();
        assert_eq!(refused(&ask(&mut c, "p00r-code-6")).as_deref(), Some("code_key_mismatch"));
        assert_eq!(chain.mints.borrow().len(), 1, "one mint in all");
    }

    /// "Completed" read from the escrow's events: an exit and an entry, both `FillSettled`, on two
    /// different fills. Pending, released and unknown fills count for nothing.
    #[test]
    fn a_round_trip_is_two_settled_fills() {
        let k = Address::repeat_byte(0x61);
        let mut t = RoundTrips::default();
        // The key's own order, filled with the key as beneficiary: one fill is not both legs.
        t.ingest_escrow(&[opened(1, k, 1), reserved(1, 1, k, 2), settled(1, 3)]);
        assert!(!t.completed(k));
        // An entry reserved but never settled (released or still pending), and a settle of an
        // unknown fill.
        t.ingest_escrow(&[opened(3, lp(), 4), reserved(3, 3, k, 5), settled(9, 6)]);
        assert!(!t.completed(k));
        t.ingest_escrow(&[settled(3, 7)]);
        assert!(t.completed(k), "exit fill 1, entry fill 3");
        // Two entries and no exit is not a round trip.
        let j = Address::repeat_byte(0x63);
        t.ingest_escrow(&[reserved(4, 3, j, 8), settled(4, 9), reserved(5, 3, j, 10), settled(5, 11)]);
        assert!(!t.completed(j));
        // Mints are Transfers from 0; any other transfer is not.
        t.ingest_token(&[log_of(pusd(), &IClaimToken::Transfer { from: lp(), to: j, value: U256::from(1) }, 12)]);
        assert!(!t.minted(j));
        t.ingest_token(&[log_of(pusd(), &IClaimToken::Transfer { from: Address::ZERO, to: j, value: U256::from(1) }, 13)]);
        assert!(t.minted(j));
    }

    #[test]
    fn claims_off_and_malformed_claims_are_refused() {
        let visitor = crate::evmkey::HotKey::from_bytes(&[0x61; 32]);
        let chain = Fake::new();
        let mut r = Relayer::new(cfg(), None);
        assert_eq!(refused(&r.handle(&chain, &claim_body("p00r-code-1", visitor.address, &visitor), NOW, "t")).as_deref(), Some("claims_off"));
        let mut r = Relayer::new(claim_cfg(), None);
        let bad = serde_json::json!({"v": 1, "code": "p00r-code-1", "claim": "0x12", "sig": "0x00"}).to_string().into_bytes();
        assert_eq!(refused(&r.handle(&chain, &bad, NOW, "t")).as_deref(), Some("bad_claim"));
        let bad = serde_json::json!({"v": 1, "code": "p00r-code-1", "claim": visitor.address}).to_string().into_bytes();
        assert_eq!(refused(&r.handle(&chain, &bad, NOW, "t")).as_deref(), Some("bad_claim"));
        assert!(chain.mints.borrow().is_empty());
    }

    #[test]
    fn the_claim_token_is_checked_at_start() {
        let (amount, cap) = (U256::from(CLAIM_AMOUNT), U256::from(1_000_000_000_000u64));
        let (minter, relayer) = (Address::repeat_byte(0x0d), me());
        assert!(check_claim_token(amount, cap, minter, minter, relayer).is_ok());
        assert!(check_claim_token(amount, cap, relayer, relayer, relayer).unwrap_err().to_string().contains("must not be the relay key"));
        assert!(check_claim_token(amount, cap, Address::repeat_byte(0x0e), minter, relayer).unwrap_err().to_string().contains("minter"));
        // 1,000 pUSD written for 18 decimals is over the cap.
        assert!(check_claim_token(U256::from(10u128.pow(21)), cap, minter, minter, relayer).unwrap_err().to_string().contains("mintCap"));
    }

    /// F18 #2: the list is the faucet's file of code hashes, re-read when it changes; a list of
    /// plain codes is refused; a bad rewrite keeps the last good list.
    #[test]
    fn the_code_list_is_the_faucets_hash_file() {
        let dir = std::env::temp_dir().join(format!("p00r-poolrelay-codes-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("codes.txt");
        p00r_faucet::relaycodes::add(&f, &[p00r_faucet::relaycodes::code_hash("p00r-listed-1")]).unwrap();
        let chain = Fake::new();
        let data = tx(NEED).abi_encode();
        let mut r = Relayer::new(cfg(), None);
        r.codes.watch(f.clone()).unwrap();
        assert_eq!(r.handle(&chain, &body("p00r-listed-1", pool(), &data), NOW, "t").status, 200);
        assert_eq!(refused(&r.handle(&chain, &body("p00r-later-2", pool(), &data), NOW, "t")).as_deref(), Some("bad_code"));
        assert!(!r.codes.refresh().unwrap(), "unchanged: not re-read");
        p00r_faucet::relaycodes::add(&f, &[p00r_faucet::relaycodes::code_hash("p00r-later-2")]).unwrap();
        assert!(r.codes.refresh().unwrap());
        assert_eq!(r.codes.listed(), Some(2));
        assert_eq!(r.handle(&chain, &body("p00r-later-2", pool(), &data), NOW, "t").status, 200);
        // A file of plain codes (the old format): refused at start, and a rewrite to it keeps the
        // last good list.
        std::fs::write(&f, "p00r-later-2\np00r-other-3\n").unwrap();
        assert!(r.codes.refresh().is_err());
        assert_eq!(r.codes.listed(), Some(2));
        assert!(CodeBook::new(1, 1, None).watch(f.clone()).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F18 #5: the keeper runs as its own role on its own key; the relayer never folds.
    #[test]
    fn the_fold_keeper_runs_apart_from_the_relayer() {
        assert_eq!(check_mode(false, true, None).unwrap(), 0);
        assert_eq!(check_mode(false, true, Some("0")).unwrap(), 0);
        assert!(check_mode(false, true, Some("180")).unwrap_err().to_string().contains("fold-keeper"));
        assert!(check_mode(false, false, None).is_err(), "the relayer needs its listener");
        assert_eq!(check_mode(true, false, None).unwrap(), 180);
        assert_eq!(check_mode(true, false, Some("60")).unwrap(), 60);
        assert!(check_mode(true, false, Some("0")).is_err());
        assert!(check_mode(true, true, None).is_err(), "the keeper never listens");
    }

    // ------------------------------------------------------------------ anvil

    alloy_sol_types::sol! {
        interface ITestAsset {
            function mint(address to, uint256 amount) external;
            function balanceOf(address who) external view returns (uint256);
            function nonces(address owner) external view returns (uint256);
            function DOMAIN_SEPARATOR() external view returns (bytes32);
        }
        interface IMockVerifier {
            function setAccept(bool a) external;
        }
        struct Permit {
            address owner;
            address spender;
            uint256 value;
            uint256 nonce;
            uint256 deadline;
        }
    }

    struct Anvil(std::process::Child);
    impl Drop for Anvil {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// `forge ARGS -j 2 [remappings] TAIL` (TAIL last: `--constructor-args` takes the rest).
    fn forge(contracts: &std::path::Path, args: &[&str], tail: &[&str]) -> std::process::Command {
        let mut c = std::process::Command::new("forge");
        c.current_dir(contracts).args(args).args(["-j", "2"]);
        if let Ok(lib) = std::env::var("CONTRACTS_LIB") {
            c.args(["--remappings", &format!("@openzeppelin/contracts/={lib}/openzeppelin-contracts/contracts/"), "--remappings", &format!("forge-std/={lib}/forge-std/src/")]);
        }
        c.args(tail);
        c
    }

    fn create(contracts: &std::path::Path, url: &str, from: Address, target: &str, ctor: &[&str]) -> Address {
        let from = from.to_string();
        let args = ["create", target, "--rpc-url", url, "--unlocked", "--from", &from, "--broadcast", "--json"];
        let mut tail = vec![];
        if !ctor.is_empty() {
            tail.push("--constructor-args");
            tail.extend_from_slice(ctor);
        }
        let out = forge(contracts, &args, &tail).output().expect("forge on PATH");
        assert!(out.status.success(), "forge create {target}: {}", String::from_utf8_lossy(&out.stderr));
        let text = String::from_utf8_lossy(&out.stdout);
        // The JSON may share its line with compiler output: take the address after the key.
        let at = text.rfind("\"deployedTo\"").unwrap_or_else(|| panic!("forge create {target}: {text}"));
        let rest = &text[at..];
        let start = rest.find("0x").unwrap_or_else(|| panic!("forge create {target}: {text}"));
        rest[start..start + 42].parse().unwrap()
    }

    /// The success path end to end on a private anvil, with the test-only mock verifier: a
    /// visitor with no ETH deposits through `DepositRelay` and spends with `transact`, both sent
    /// by the relayer for an in-pool fee; the keeper folds only while notes wait. Refusals on the
    /// real contracts too: underpaid, outside the window, a stale root, a spent nullifier and a
    /// failing simulation.
    /// `cargo test --locked -- --ignored anvil_pool` (needs anvil and forge; CONTRACTS_LIB in a
    /// checkout without the contract submodules).
    #[test]
    #[ignore = "needs anvil + forge; run with --ignored anvil_pool"]
    fn anvil_pool_relayer_and_fold_keeper() {
        use crate::rpc::Signer;
        use alloy_sol_types::SolStruct;
        // SAFETY of the environment: local endpoints only.
        unsafe {
            std::env::set_var("PRIVACY", "off");
            std::env::set_var("ALLOW_CLEARNET", "1");
        }
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{port}");
        let _anvil = Anvil(
            std::process::Command::new("anvil")
                .args(["--port", &port.to_string(), "--silent", "--chain-id", "31337", "--prune-history", "4000"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("anvil on PATH"),
        );
        let t0 = std::time::Instant::now();
        let dev = loop {
            if let Ok(e) = Evm::new(url.clone(), Signer::Dev(0)) {
                break e;
            }
            assert!(t0.elapsed() < std::time::Duration::from_secs(30), "anvil didn't start");
            std::thread::sleep(std::time::Duration::from_millis(200));
        };
        let contracts = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");

        // The test-only verifier, pUSD (minter: dev), then the demo pool script with them.
        let verifier = create(&contracts, &url, dev.from, "test/private/MockPoolVerifier.sol:MockPoolVerifier", &[]);
        let minter = dev.from.to_string();
        let pusd = create(&contracts, &url, dev.from, "src/TestAsset.sol:TestAsset", &["p00rtal test USD (no value)", "pUSD", "6", &minter, "1000000000000"]);
        let out = contracts.join(format!("out/deploy/poolrelay-it-{}.json", std::process::id()));
        std::fs::create_dir_all(out.parent().unwrap()).unwrap();
        let sender = dev.from.to_string();
        let st = forge(&contracts, &["script", "script/private/DeployDemoPool.s.sol", "--tc", "DeployDemoPool", "--rpc-url", &url, "--broadcast", "--slow", "--unlocked", "--sender", &sender, "-q"], &[])
            .env("DEMO_POOL_TOKENS", pusd.to_string())
            .env("DEMO_POOL_DEPOSIT_CAPS", "1000000000000")
            .env("DEMO_POOL_CAPS", "20000000000000")
            .env("DEMO_POOL_VERIFIER", verifier.to_string())
            .env("DEMO_COMPARE_TOKENS", "none")
            .env("DEMO_OUT", &out)
            .status()
            .expect("forge on PATH");
        assert!(st.success(), "demo pool deploy failed");
        let j: serde_json::Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
        let _ = std::fs::remove_file(&out);
        let visitors = match &j["visitorsPool"] {
            serde_json::Value::String(s) => serde_json::from_str::<serde_json::Value>(s).unwrap(),
            v => v.clone(),
        };
        let pool: Address = visitors["address"].as_str().unwrap().parse().unwrap();
        let relay: Address = j["depositRelay"].as_str().unwrap().parse().unwrap();

        // The house's relayer key (funded) and a visitor with no ETH and 1,000 pUSD.
        let house_key = crate::evmkey::HotKey::generate().unwrap();
        dev.send(house_key.address, vec![], U256::from(10u128.pow(18))).unwrap();
        let house = Evm::new(url.clone(), Signer::Key(house_key)).unwrap();
        let me = house.from;
        let visitor = crate::evmkey::HotKey::generate().unwrap();
        dev.send(pusd, ITestAsset::mintCall { to: visitor.address, amount: U256::from(1_000_000_000u64) }.abi_encode(), U256::ZERO).unwrap();
        let chain = EvmChain::new(&house);
        let bal = |who: Address| -> U256 { ITestAsset::balanceOfCall::abi_decode_returns(&dev.call(pusd, ITestAsset::balanceOfCall { who }.abi_encode()).unwrap()).unwrap() };
        let pending = || chain.pending_leaves(pool).unwrap();
        let mut r = Relayer::new(
            Config { pools: vec![pool], deposit_relay: Some(relay), prices: HashMap::from([(pusd, PUSD_PER_ETH)]), fee_asset: 1, margin_bps: 2_000, max_value: 0, deadline_lead: 30, code_max: 24, code_window: 86_400, claim: None },
            None,
        );
        let ask = |r: &mut Relayer, to: Address, data: Vec<u8>| r.handle(&chain, &body("anvil-code", to, &data), unix_now(), "t");
        let now = house.timestamp().unwrap();

        // 1. The first deposit through DepositRelay: 990 pUSD in, 10 pUSD to the relayer.
        let amount = 990_000_000u64;
        let deposit = |fee: u64, nonce: u64| -> IDepositRelay::depositForCall {
            let d = IDepositRelay::SignedDeposit {
                owner: visitor.address,
                pool,
                assetId: 1,
                amount: alloy_primitives::Uint::from(amount),
                fee: alloy_primitives::Uint::from(fee),
                p: U256::from(42),
                executor: me,
                nonce: U256::from(nonce),
                deadline: now + 600,
            };
            let ct = vec![9u8; 97];
            let sig = crate::ticket::sign(&visitor, chain.deposit_digest(relay, &d, &ct).unwrap()).unwrap();
            let pnonce = ITestAsset::noncesCall::abi_decode_returns(&dev.call(pusd, ITestAsset::noncesCall { owner: visitor.address }.abi_encode()).unwrap()).unwrap();
            let sep = ITestAsset::DOMAIN_SEPARATORCall::abi_decode_returns(&dev.call(pusd, ITestAsset::DOMAIN_SEPARATORCall {}.abi_encode()).unwrap()).unwrap();
            let value = U256::from(amount + fee);
            let pm = Permit { owner: visitor.address, spender: relay, value, nonce: pnonce, deadline: U256::from(now + 600) };
            let h = alloy_primitives::keccak256([&[0x19u8, 0x01][..], sep.as_slice(), pm.eip712_hash_struct().as_slice()].concat());
            let ps = crate::ticket::sign(&visitor, h).unwrap();
            IDepositRelay::depositForCall {
                d,
                ciphertext: ct.into(),
                sig: sig.to_vec().into(),
                pm: IDepositRelay::Permit { value, deadline: U256::from(now + 600), v: ps[64], r: B256::from_slice(&ps[..32]), s: B256::from_slice(&ps[32..64]) },
            }
        };
        assert_eq!(refused(&ask(&mut r, relay, deposit(1, 1).abi_encode())).as_deref(), Some("underpaid_fee"));
        let fee = 10_000_000u64;
        let rep = ask(&mut r, relay, deposit(fee, 1).abi_encode());
        assert_eq!(rep.status, 200, "{rep:?}");
        assert_eq!(bal(me), U256::from(fee), "the relayer is paid in pUSD");
        assert_eq!(bal(pool), U256::from(amount));
        assert_eq!(house.balance(visitor.address).unwrap(), U256::ZERO, "the visitor never held ETH");
        assert_eq!(refused(&ask(&mut r, relay, deposit(fee, 1).abi_encode())).as_deref(), Some("nonce_used"));

        // 2. The keeper folds once, then idles: nothing waits.
        let mut k = Keeper::new(vec![pool], 10u128.pow(16));
        assert_eq!(pending(), U256::from(1));
        assert!(matches!(k.tick(&chain, unix_now())[..], [(0, Fold::Folded { .. })]));
        assert_eq!(pending(), U256::ZERO);
        let nonce = house.nonces().unwrap().0;
        assert_eq!(k.tick(&chain, unix_now()), vec![(0, Fold::Idle)]);
        assert_eq!(house.nonces().unwrap().0, nonce, "no transaction while no note waits");

        // 3. A withdrawal of 100 pUSD with a 5 pUSD fee, relayed.
        let cr = IPrivatePool::currentRootCall::abi_decode_returns(&house.call(pool, IPrivatePool::currentRootCall {}.abi_encode()).unwrap()).unwrap();
        let to = Address::repeat_byte(0xab);
        let spend = |nf: u64, fee: u64| -> IPrivatePool::transactCall {
            let mut c = tx(fee);
            c.t.root = cr.root;
            c.t.rootIndex = cr.rootIndex;
            c.t.nullifiers = [U256::from(nf), U256::from(nf + 1)];
            c.e.recipient = to;
            c.e.executor = me;
            c.e.deadline = now + 600;
            c
        };
        let mut late = spend(1_001, 5_000_000);
        late.e.deadline = now + 5;
        assert_eq!(refused(&ask(&mut r, pool, late.abi_encode())).as_deref(), Some("outside_window"));
        let mut stale = spend(1_001, 5_000_000);
        stale.t.root = cr.root + U256::from(1);
        assert_eq!(refused(&ask(&mut r, pool, stale.abi_encode())).as_deref(), Some("stale_root"));
        assert_eq!(refused(&ask(&mut r, pool, spend(1_001, 1).abi_encode())).as_deref(), Some("underpaid_fee"));
        let rep = ask(&mut r, pool, spend(1_001, 5_000_000).abi_encode());
        assert_eq!(rep.status, 200, "{rep:?}");
        assert_eq!(bal(to), U256::from(100_000_000u64));
        assert_eq!(bal(me), U256::from(fee + 5_000_000));
        assert_eq!(refused(&ask(&mut r, pool, spend(1_001, 5_000_000).abi_encode())).as_deref(), Some("nullifier_spent"));
        dev.send(verifier, IMockVerifier::setAcceptCall { a: false }.abi_encode(), U256::ZERO).unwrap();
        assert_eq!(refused(&ask(&mut r, pool, spend(2_001, 5_000_000).abi_encode())).as_deref(), Some("simulation_failed"));

        // 4. Two notes wait again: the keeper folds them.
        assert_eq!(pending(), U256::from(2));
        assert!(matches!(k.tick(&chain, unix_now())[..], [(0, Fold::Folded { .. })]));
        assert_eq!(pending(), U256::ZERO);
    }
}
