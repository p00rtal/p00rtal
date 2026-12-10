//! The house's **front watcher** (`front-watcher` role; an internal record §15, the
//! audit fix RF-01 in an internal record). Local testing,
//! unaudited, for the **next** multichain version (`contracts/src/multichain/next/`): nothing of the
//! deployed pilot.
//!
//! A root a listed fronter fronts enters the destination p00l's ring flagged, and claims under it wait
//! `FRONTED_CLAIM_DELAY` (2 h). The p00l is safe from a forged fronted root only if something revokes
//! it within those 2 h: an honest conflicting proof (when the source pushed that count) or a listed
//! key's `writeOff` (when it never did). This role is that something. It holds the **watcher key**
//! (`watcher()` of each next-version inbox: since review 2 (RF2-02) a role of its own, never a
//! fronter; it cannot front) and, each round:
//!
//! - **(a) checks every fronted root against the source.** It reads the source outbox's L2 → L1
//!   messages itself (the OP `L2ToL1MessagePasser`'s `MessagePassed` events whose sender is the
//!   outbox, up to the source's `safe` head, on every source RPC it is given) and decodes each
//!   pushed `RootMsgF`. For each open segment of each route it compares the segment's content hash
//!   (`P00lLibF.contentHash`) with the source's message at that count:
//!   the same → left alone; another content with another root → `writeOff` at once (and, with
//!   `FRONT_WATCH_RELAY`, the honest message's proof relayed through the hub when a listed key
//!   proved it); no message at that count while the source's safe head is already past the moment
//!   the provisional root was stored → `writeOff` at once (the count was never pushed: no honest
//!   proof can ever conflict with it); the source not read that far yet → wait, and write it off
//!   anyway (fail-safe, `FRONT_WATCH_FAIL_SAFE`) once `at + 2 h − FRONT_WATCH_MARGIN` is reached
//!   unverified. Since review 2 (RF2-01) the watcher's write-off is a **kill**: final, the segment
//!   fails at once (its range goes to the p00l as the canonical sums cover it, and a latest segment
//!   gives the fronted count and sums back, so fronting goes on). A wrong kill costs the fronter its
//!   Δ (house money), so the fail-safe kills only what the watcher could not verify in time. The
//!   watcher also kills a segment a stranger **expired** after 14 days (not final) when the source
//!   contradicts it. Another content with the **same** root (only the sums differ) is the fronter's
//!   risk, not the p00l's, as the inbox itself rules: alarm only.
//! - **(a') proves and relays every pushed count itself** (RF2-05, the dual proof: a front needs the
//!   fronter's and the watcher's proofs of one content), each count the source backs, once. Off the
//!   local anvils it proves on the source's real OP portal (mc_live.py's prove step, ported:
//!   [`Watcher::prove_real`]): each round it reads the factory's `gameCount` and takes the newest
//!   game of the respected type whose L2 block is at or past the message's and that the registry
//!   calls `isGameProper` and `isGameRespected` and that has not lost (any unread answer is a no),
//!   reads `eth_getProof` of the passer's slot at that block (`FRONT_WATCH_PROOF_RPC_<id>`: a proof
//!   RPC serves only a window, ~1 min after each new game on sepolia.base.org: while a withdrawal
//!   waits, `gameCount` is polled every `FRONT_WATCH_GAME_POLL_SECS` between rounds and a new game's
//!   proof is fetched first, from every proof RPC at once, each call within
//!   `FRONT_WATCH_PROOF_TIMEOUT_SECS`; a game past the window is missed, not retried), checks the output root against the game's `rootClaim`, simulates
//!   `proveWithdrawalTransaction` and sends it; once the portal shows it proven by this key (against
//!   a game still proper), `relayProven` with itself as the prover. On the local anvils the mocked
//!   portal (`FRONT_WATCH_MOCK_GAME`). `--dry` reads only and prints every send.
//! - **(b) alarms**: `ALARM front-watch <kind>: …` lines (src/rpc.rs `alarm`, the form the gates and
//!   the notifier read) for a forged front, a provisional root the source does not back (stored but
//!   not fronted: with a listed proof of the honest message, relayed so the count is conflicted and
//!   cannot be fronted), a stranger's proof (`ProvisionalIgnored`), conflicts, suspended and failed
//!   segments, a segment unsettled past `FRONT_WATCH_SETTLE_STALL`, a pushed count not relayed within
//!   `FRONT_WATCH_RELAY_STALL`, a source whose safe head stops (`FRONT_WATCH_HEAD_STALL`, off on the
//!   local chains), the budget or the hourly send cap reached.
//! - **(c) sweeps** a failed segment's owed range (RF-02, `sweep(route, k)`, permissionless) when the
//!   canonical sums have passed part of it.
//! - **(d) spends within a budget**: the gas it pays is metered (`BUDGET_GAS_ETH`, `BUDGET_LEDGER`,
//!   src/budget.rs; required off the local chains), and at most `FRONT_WATCH_MAX_TX_HOUR` sends an
//!   hour. Its key comes from a keystore only (`KEYSTORE`, `KEYSTORE_PASSWORD_FILE`): no dev account.
//!
//! State (the scan cursors, the source messages, what it did and said) is a JSON file in its data
//! directory, so a watcher that was down catches up: it rescans from its cursors and re-reads every
//! segment that was still open. Logs carry routes, counts, segment indices and transaction hashes,
//! never an amount.
//!
//! **Not done here** (DESIGN-root-fronting §15.1): Arbitrum sources (no proven stage: never
//! fronted); a local check of the storage proof's Merkle path (the portal checks it, and the
//! `eth_call` before each send fails closed on it).

use crate::rpc::{Evm, Log, call_failover, call_within};
use alloy_primitives::{Address, B256, Bytes, U256, address, keccak256};
use alloy_sol_types::{SolCall, SolEvent, SolValue, sol};
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::time::Duration;

sol! {
    #[derive(Debug, PartialEq, Eq)]
    struct RootMsgF {
        uint256 srcChainId;
        address srcOutbox;
        uint256 destChainId;
        address destPool;
        uint256 homeChainId;
        uint256 root;
        uint64 leafCount;
        uint32[4] dstAssetIds;
        uint128[4] burnedOut;
        uint128[4] feesOut;
        uint128[4] frontFeesOut;
        address pusher;
        address forwarder;
    }

    #[derive(Debug, PartialEq, Eq)]
    struct HubSpoke {
        uint256 chainId;
        address outbox;
        address inbox;
        uint8 l2ToL1Kind;
        address l1Receiver;
        uint8 l1ToL2Kind;
        address l1ToL2Messenger;
        uint64 minGas;
    }

    #[derive(Debug, PartialEq, Eq)]
    struct InSegment {
        uint64 leafCount;
        uint64 at;
        uint8 status;
        bool suspended;
        address fronter;
        uint64 prevCount;
        bytes32 content;
        uint256 root;
        uint128[4] base;
        uint128[4] delta;
        uint128[4] feeDelta;
    }

    #[derive(Debug, PartialEq, Eq)]
    struct InRouteState {
        uint64 leafCount;
        uint64 acceptedAt;
        uint32 accepted;
        uint64 frontedCount;
        uint128[4] burnedOut;
        uint128[4] feesOut;
        uint128[4] frontFeesOut;
        uint128[4] frontedIn;
        uint128[4] frontedFees;
    }

    interface IFrontHub {
        function spokeOf(uint256 chainId) external view returns (HubSpoke memory);
        function receiveFromL2(RootMsgF m) external;
        function relayProven(RootMsgF m, uint256 nonce, uint256 withdrawalGasLimit, address prover, uint64 gasLimit, uint256 maxSubmissionCost, uint256 maxFeePerGas) external payable;
    }

    interface IFrontInbox {
        function routeOf(uint256 srcChainId) external view returns (uint8 route, address srcOutbox, address sender);
        function fronter0() external view returns (address);
        function fronter1() external view returns (address);
        function watcher() external view returns (address);
        function frontable(uint8 route, uint64 leafCount) external view returns (bool);
        function canonicalRoot(uint256 route, uint256 root) external view returns (bool);
        function isFronter(address a) external view returns (bool);
        function pool() external view returns (address);
        function segmentCount(uint8 route) external view returns (uint256);
        function segment(uint8 route, uint256 k) external view returns (InSegment memory);
        function stateOf(uint8 route) external view returns (InRouteState memory);
        function provisional(uint256 route, uint64 leafCount) external view returns (bytes32 content, uint64 at, bool conflicted, bool byFronter, bool byWatcher);
        function owedOf(uint8 route, uint256 k) external view returns (uint128[4] memory);
        function mintedIn(uint8 route, uint256 i) external view returns (uint128);
        function receiveProvisional(RootMsgF m, address prover) external;
        function writeOff(uint8 route, uint256 k) external;
        function sweep(uint8 route, uint256 k) external;

        event ProvisionalStored(uint8 indexed route, uint64 leafCount, bytes32 content);
        event ProvisionalConflict(uint8 indexed route, uint64 leafCount, bytes32 stored, bytes32 received);
        event ProvisionalIgnored(uint8 indexed route, uint64 leafCount, bytes32 content, address prover);
        event ProvisionalProven(uint8 indexed route, uint64 leafCount, bytes32 content, address prover, bool byWatcher);
        event Fronted(uint8 indexed route, uint256 indexed segment, uint64 leafCount, address fronter, uint128[4] delta);
        event SegmentSettled(uint8 indexed route, uint256 indexed segment, address fronter, uint128[4] repaid, uint128[4] fees);
        event SegmentFailed(uint8 indexed route, uint256 indexed segment, bool writtenOff, uint128[4] mintedToPool);
        event SegmentSuspended(uint8 indexed route, uint256 indexed segment, bytes32 conflicting);
        event SegmentWrittenOff(uint8 indexed route, uint256 indexed segment, address by);
    }

    interface IFrontPortal {
        function provenWithdrawals(bytes32 withdrawalHash, address proofSubmitter) external view returns (address disputeGameProxy, uint64 timestamp);
    }

    interface IArbInboxFee {
        function calculateRetryableSubmissionFee(uint256 dataLength, uint256 baseFee) external view returns (uint256);
    }

    /// The rest of the next version's surface the local test drives (src/front_watch_it.rs): the
    /// fronter's front, the mocked portal's prove and finalize, the hub's forward, the p00l's ring.
    interface IFrontLocal {
        function front(RootMsgF m) external returns (uint256 k);
        function prove(uint256 nonce, address sender, address target, uint256 gasLimit, bytes data, address game) external returns (bytes32);
        function finalize(uint256 nonce, address sender, address target, uint256 gasLimit, bytes data) external returns (bool);
        function forward(RootMsgF m, address forwarder, uint64 gasLimit, uint256 maxSubmissionCost, uint256 maxFeePerGas) external payable;
        function receiveRoot(RootMsgF m) external;
        function segmentStatus(uint8 route, uint256 k) external view returns (uint8);
        function currentForeignRoot(uint8 route) external view returns (uint256 root, uint256 rootIndex, uint64 at);
        function claimableAt(uint8 route, uint256 slot) external view returns (uint256);
        function foreignRootState(uint256 route, uint256 root) external view returns (uint8);
        function approve(address s, uint256 a) external returns (bool);
    }

    /// The OP Stack's `Types.WithdrawalTransaction`.
    #[derive(Debug, PartialEq, Eq)]
    struct WithdrawalTransaction {
        uint256 nonce;
        address sender;
        address target;
        uint256 value;
        uint256 gasLimit;
        bytes data;
    }

    /// The OP Stack's `Types.OutputRootProof` (version 0).
    #[derive(Debug, PartialEq, Eq)]
    struct OutputRootProof {
        bytes32 version;
        bytes32 stateRoot;
        bytes32 messagePasserStorageRoot;
        bytes32 latestBlockhash;
    }

    /// The real `OptimismPortal` (6.0.0 on Base Sepolia, RECORD-base-sepolia-portal-reads-2026-12-08).
    interface IOpPortal {
        function proveWithdrawalTransaction(WithdrawalTransaction _tx, uint256 _disputeGameIndex, OutputRootProof _outputRootProof, bytes[] _withdrawalProof) external;
        function anchorStateRegistry() external view returns (address);
        function disputeGameFactory() external view returns (address);
        function respectedGameType() external view returns (uint32);
    }

    /// `AnchorStateRegistry` (3.7.0).
    interface IAnchorStateRegistry {
        function isGameProper(address game) external view returns (bool);
        function isGameRespected(address game) external view returns (bool);
        function respectedGameType() external view returns (uint32);
        function disputeGameFactory() external view returns (address);
    }

    interface IDisputeGameFactory {
        function gameCount() external view returns (uint256);
        function gameAtIndex(uint256 index) external view returns (uint32 gameType, uint64 timestamp, address proxy);
    }

    interface IDisputeGame {
        function rootClaim() external view returns (bytes32);
        function l2BlockNumber() external view returns (uint256);
        function l2SequenceNumber() external view returns (uint256);
        function extraData() external view returns (bytes);
        function status() external view returns (uint8);
    }

    /// OP Stack `L2ToL1MessagePasser` (0x4200…0016).
    event MessagePassed(uint256 indexed nonce, address indexed sender, address indexed target, uint256 value, uint256 gasLimit, bytes data, bytes32 withdrawalHash);
}

mod mock {
    alloy_sol_types::sol! {
        /// The local anvils' `MockL2ToL1MessagePasser` (src/multichain/P00lMocks.sol): no value, no hash.
        event MessagePassed(uint256 indexed nonce, address indexed sender, address indexed target, uint256 gasLimit, bytes data);
    }
}

/// Every transaction the watcher sends, in one place (review 2 of the next version: the roles split,
/// the dual proof, a kill that resets the fronted high-water; see [`decide`]). Calldata only: the
/// role sends it within its caps.
pub mod calls {
    use super::{IFrontHub, IFrontInbox, IFrontLocal, IOpPortal, OutputRootProof, RootMsgF, WithdrawalTransaction};
    use alloy_primitives::{Address, Bytes, U256};
    use alloy_sol_types::SolCall;

    /// The watcher's **kill** of a fronted segment (RF2-01/RF2-02: any open or expired segment, at any
    /// time): its root revoked, the segment failed at once (final), the fronted count and sums back.
    pub fn write_off(route: u8, k: u64) -> Vec<u8> {
        IFrontInbox::writeOffCall { route, k: U256::from(k) }.abi_encode()
    }

    /// RF-02: mint a failed segment's owed range the canonical sums now cover (anyone).
    pub fn sweep(route: u8, k: u64) -> Vec<u8> {
        IFrontInbox::sweepCall { route, k: U256::from(k) }.abi_encode()
    }

    /// The hub's relay of a message `prover` proved on the source's portal, to the destination inbox.
    #[allow(clippy::too_many_arguments)]
    pub fn relay_proven(m: RootMsgF, nonce: U256, withdrawal_gas: U256, prover: Address, l2_gas: u64, sub: U256, fee: U256) -> Vec<u8> {
        IFrontHub::relayProvenCall { m, nonce, withdrawalGasLimit: withdrawal_gas, prover, gasLimit: l2_gas, maxSubmissionCost: sub, maxFeePerGas: fee }.abi_encode()
    }

    /// What the destination inbox receives from a relay (its length prices a retryable).
    pub fn receive_provisional(m: RootMsgF, prover: Address) -> Vec<u8> {
        IFrontInbox::receiveProvisionalCall { m, prover }.abi_encode()
    }

    /// The real OP portal's prove step (mc_live.py's, ported): withdrawal `tx` against dispute game
    /// `game_index`, whose root claim is the hash of `orp` ([`super::output_root`]), with the
    /// passer's storage proof of the withdrawal's slot.
    pub fn prove_withdrawal(tx: WithdrawalTransaction, game_index: u64, orp: OutputRootProof, proof: Vec<Bytes>) -> Vec<u8> {
        IOpPortal::proveWithdrawalTransactionCall { _tx: tx, _disputeGameIndex: U256::from(game_index), _outputRootProof: orp, _withdrawalProof: proof }.abi_encode()
    }

    /// LOCAL ONLY: the mocked portal's prove step (the anvils' `MockOpPortalProven`, no proofs).
    pub fn prove_mock(nonce: U256, sender: Address, target: Address, gas: U256, data: Vec<u8>, game: Address) -> Vec<u8> {
        IFrontLocal::proveCall { nonce, sender, target, gasLimit: gas, data: data.into(), game }.abi_encode()
    }
}

/// `PrivatePoolV2XF.FRONTED_CLAIM_DELAY`: a claim under a fronted root waits this long (RF-01).
pub const FRONTED_CLAIM_DELAY: u64 = 2 * 3600;
/// `P00lLib.L2_OP`: an OP spoke (its pushes are OP withdrawals, relayable once proven).
pub const L2_OP: u8 = 11;
/// `L1ToL2.ARB_INBOX`: the destination takes retryable tickets (a relay pays their cost).
pub const L1L2_ARB_INBOX: u8 = 2;
/// The OP Stack's `L2ToL1MessagePasser` predeploy.
pub const OP_PASSER: Address = address!("4200000000000000000000000000000000000016");
/// The next version's local-fast chain ids (hub, OP-like A, Arbitrum-like B): no budget needed.
pub const LOCAL_CHAINS: [u64; 3] = [31337, 31338, 3133731];

/// `P00lInboxF.Status`.
pub const ST_OPEN: u8 = 1;
#[cfg_attr(not(test), allow(dead_code))]
pub const ST_SETTLED: u8 = 2;
pub const ST_FAILED: u8 = 3;
pub const ST_WRITTEN_OFF: u8 = 4;

// ------------------------------------------------------------------ pure parts (unit-tested)

/// `P00lLibF.contentHash`: keccak of every field but `pusher` and `forwarder`, `abi.encode`d.
pub fn content_hash(m: &RootMsgF) -> B256 {
    keccak256(
        (m.srcChainId, m.srcOutbox, m.destChainId, m.destPool, m.homeChainId, m.root, m.leafCount, m.dstAssetIds, m.burnedOut, m.feesOut, m.frontFeesOut)
            .abi_encode_params(),
    )
}

/// The OP Stack withdrawal hash (`Hashing.hashWithdrawal`).
pub fn withdrawal_hash(nonce: U256, sender: Address, target: Address, value: U256, gas_limit: U256, data: &[u8]) -> B256 {
    keccak256((nonce, sender, target, value, gas_limit, Bytes::copy_from_slice(data)).abi_encode_params())
}

/// The passer's `sentMessages[withdrawalHash]` slot (the mapping at slot 0 of
/// `L2ToL1MessagePasser`): `keccak256(abi.encode(wh, 0))`.
pub fn passer_slot(wh: B256) -> B256 {
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(wh.as_slice());
    keccak256(b)
}

/// `Hashing.hashOutputRootProof`: keccak of the four words (version 0, the L2 state root, the
/// passer's storage root, the L2 block hash). A dispute game's `rootClaim` is this hash.
pub fn output_root(orp: &OutputRootProof) -> B256 {
    keccak256([orp.version, orp.stateRoot, orp.messagePasserStorageRoot, orp.latestBlockhash].concat())
}

/// `GameStatus.CHALLENGER_WINS`.
pub const CHALLENGER_WINS: u8 = 1;

/// One dispute game as the watcher read it (`None`: the read failed, which fails closed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GameView {
    pub index: u64,
    pub game_type: u32,
    pub created: u64,
    pub proxy: Address,
    pub l2_block: Option<u64>,
    pub proper: Option<bool>,
    pub respected: Option<bool>,
    pub status: Option<u8>,
    pub root_claim: Option<B256>,
}

/// What the newest-first game walk does with one game.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GamePick {
    /// Prove against it.
    Use,
    /// Not this one; an older one may do.
    Skip(&'static str),
    /// Its L2 block is below the message's: no older game covers the message either.
    Stop,
}

/// The portal's own checks of a game, read before spending gas (fail-closed: an unread answer is a
/// no): of the respected type, an L2 block at or past the message's, `isGameProper` and
/// `isGameRespected` on the registry, not `CHALLENGER_WINS`, a readable root claim.
pub fn pick_game(g: &GameView, want_type: u32, msg_block: u64) -> GamePick {
    if g.game_type != want_type {
        return GamePick::Skip("not the respected game type");
    }
    let Some(b) = g.l2_block else { return GamePick::Skip("its L2 block did not read") };
    if b < msg_block {
        return GamePick::Stop;
    }
    if g.proper != Some(true) {
        return GamePick::Skip("not isGameProper (blacklisted, retired, unregistered, paused) or unread");
    }
    if g.respected != Some(true) {
        return GamePick::Skip("not isGameRespected or unread");
    }
    if g.status.is_none_or(|s| s == CHALLENGER_WINS) {
        return GamePick::Skip("CHALLENGER_WINS or its status did not read");
    }
    if g.root_claim.is_none() {
        return GamePick::Skip("its root claim did not read");
    }
    GamePick::Use
}

/// The L2 state half of a prove, from `eth_getBlockByNumber` and `eth_getProof` at the game's L2
/// block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofParts {
    pub orp: OutputRootProof,
    /// The slot's value (1 once the message was passed).
    pub value: U256,
    pub proof: Vec<Bytes>,
}

/// A checked prove: the game, the output root (equal to its root claim) and the calldata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvePlan {
    pub game: GameView,
    pub output_root: B256,
    pub calldata: Vec<u8>,
}

/// Builds `proveWithdrawalTransaction` after the two checks mc_live.py makes: the slot holds 1 at
/// the game's L2 block, and the output root of the proof equals the game's root claim (else
/// nothing is sent: a lying proof RPC, or a game for another chain).
pub fn plan_prove(tx: &WithdrawalTransaction, game: &GameView, parts: ProofParts) -> Result<ProvePlan> {
    anyhow::ensure!(parts.value == U256::from(1), "game #{}: the passer's slot holds {} at L2 block {:?}, not 1", game.index, parts.value, game.l2_block);
    let root = output_root(&parts.orp);
    let claim = game.root_claim.context("no root claim")?;
    anyhow::ensure!(root == claim, "root mismatch: game #{}: the output root {root} of the proof at L2 block {:?} is not its root claim {claim}", game.index, game.l2_block);
    let calldata = calls::prove_withdrawal(tx.clone(), game.index, parts.orp, parts.proof);
    Ok(ProvePlan { game: game.clone(), output_root: root, calldata })
}

/// The portal's dispute-game wiring (read once per portal).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortalInfo {
    pub portal: Address,
    pub asr: Address,
    pub factory: Address,
    pub game_type: u32,
}

/// Reads the registry, the factory and the respected game type, as mc_live.py's `portal_reads`
/// (the factory from the portal or else the registry; the type from the registry or else the
/// portal). Any missing answer is an error.
pub fn portal_info(l1: &Evm, portal: Address) -> Result<PortalInfo> {
    let asr = view(l1, portal, IOpPortal::anchorStateRegistryCall {}).context("portal.anchorStateRegistry()")?;
    anyhow::ensure!(asr != Address::ZERO, "the portal names no AnchorStateRegistry");
    let factory = view(l1, portal, IOpPortal::disputeGameFactoryCall {})
        .or_else(|_| view(l1, asr, IAnchorStateRegistry::disputeGameFactoryCall {}))
        .context("disputeGameFactory() on the portal and the registry")?;
    anyhow::ensure!(factory != Address::ZERO, "no dispute game factory");
    let game_type = view(l1, asr, IAnchorStateRegistry::respectedGameTypeCall {})
        .or_else(|_| view(l1, portal, IOpPortal::respectedGameTypeCall {}))
        .context("respectedGameType() on the registry and the portal")?;
    Ok(PortalInfo { portal, asr, factory, game_type })
}

/// A game's L2 block: `l2BlockNumber()`, `l2SequenceNumber()`, or the first word of `extraData()`.
fn game_l2_block(l1: &Evm, game: Address) -> Option<u64> {
    if let Ok(b) = view(l1, game, IDisputeGame::l2BlockNumberCall {}) {
        return b.try_into().ok();
    }
    if let Ok(b) = view(l1, game, IDisputeGame::l2SequenceNumberCall {}) {
        return b.try_into().ok();
    }
    let x = view(l1, game, IDisputeGame::extraDataCall {}).ok()?;
    if x.len() < 32 {
        return None;
    }
    U256::from_be_slice(&x[..32]).try_into().ok()
}

/// Game `i` of the factory with what a proof needs (its type, creation time, proxy, L2 block and
/// root claim), not yet the registry's checks ([`read_game_checks`]): the proof RPC's window is
/// short, the checks can wait until the proof is in.
pub fn read_game_head(l1: &Evm, p: &PortalInfo, i: u64) -> Result<GameView> {
    let g = view(l1, p.factory, IDisputeGameFactory::gameAtIndexCall { index: U256::from(i) }).with_context(|| format!("gameAtIndex({i})"))?;
    let mut v = GameView { index: i, game_type: g.gameType, created: g.timestamp, proxy: g.proxy, l2_block: None, proper: None, respected: None, status: None, root_claim: None };
    if v.game_type != p.game_type {
        return Ok(v);
    }
    v.l2_block = game_l2_block(l1, g.proxy);
    v.root_claim = view(l1, g.proxy, IDisputeGame::rootClaimCall {}).ok();
    Ok(v)
}

/// The registry's checks of a game and its status (an unread answer stays `None`: a no).
pub fn read_game_checks(l1: &Evm, p: &PortalInfo, v: &mut GameView) {
    v.proper = view(l1, p.asr, IAnchorStateRegistry::isGameProperCall { game: v.proxy }).ok();
    v.respected = view(l1, p.asr, IAnchorStateRegistry::isGameRespectedCall { game: v.proxy }).ok();
    v.status = view(l1, v.proxy, IDisputeGame::statusCall {}).ok();
}

/// Game `i` of the factory with every read the portal's checks need.
pub fn read_game(l1: &Evm, p: &PortalInfo, i: u64) -> Result<GameView> {
    let mut v = read_game_head(l1, p, i)?;
    if v.game_type == p.game_type {
        read_game_checks(l1, p, &mut v);
    }
    Ok(v)
}

/// The newest game of the respected type among those created since the factory held `seen` games
/// (head reads only: [`read_game_head`]).
pub fn newest_new_game(l1: &Evm, p: &PortalInfo, seen: u64, count: u64) -> Result<Option<GameView>> {
    for i in (seen..count).rev() {
        let g = read_game_head(l1, p, i)?;
        if g.game_type == p.game_type {
            return Ok(Some(g));
        }
    }
    Ok(None)
}

/// The newest game (of the last `scan` of `count`) the message at L2 block `msg_block` can be
/// proven against, and why the newer ones were passed over.
pub fn find_game(l1: &Evm, p: &PortalInfo, msg_block: u64, count: u64, scan: u64) -> Result<(Option<GameView>, Vec<String>)> {
    let mut notes = vec![];
    for i in (count.saturating_sub(scan.max(1))..count).rev() {
        let g = read_game(l1, p, i)?;
        match pick_game(&g, p.game_type, msg_block) {
            GamePick::Use => return Ok((Some(g), notes)),
            GamePick::Stop => {
                notes.push(format!("game #{i} is at L2 block {:?}, below the message's {msg_block}", g.l2_block));
                break;
            }
            GamePick::Skip(why) if g.game_type == p.game_type => notes.push(format!("game #{i}: {why}")),
            GamePick::Skip(_) => {}
        }
    }
    Ok((None, notes))
}

/// How one proof attempt for one game ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofOutcome {
    Ok,
    /// No proof RPC answered within the proof calls' limit: the same game may be tried again.
    Timeout,
    /// The proof RPC no longer serves the game's L2 block ("eth_getProof is limited to a 10,000
    /// range" on sepolia.base.org): the game is missed, wait for the next one.
    Range,
    /// Anything else (a wrong root, another block, a bad reply, a game the portal would refuse).
    Error,
}

impl ProofOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Timeout => "timeout",
            Self::Range => "range",
            Self::Error => "error",
        }
    }
}

/// A proof fetch no proof RPC served: the outcome of all of them together ([`combine_outcomes`]).
#[derive(Debug)]
pub struct ProofMiss {
    pub outcome: ProofOutcome,
    pub text: String,
}

impl std::fmt::Display for ProofMiss {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for ProofMiss {}

/// One proof call's failure, by its text: a state window the RPC no longer serves ("limited to a
/// 10,000 range", "missing trie node", "historical state … not available", "distance to target
/// block exceeds"), a timeout (the request limit, a Tor exit that timed out), or anything else.
pub fn classify_proof_err(e: &anyhow::Error) -> ProofOutcome {
    if let Some(m) = e.downcast_ref::<ProofMiss>() {
        return m.outcome;
    }
    let t = format!("{e:#}").to_ascii_lowercase();
    let range = (t.contains("range") && (t.contains("limited") || t.contains("exceed")))
        || t.contains("missing trie node")
        || (t.contains("historical state") && t.contains("not available"))
        || t.contains("distance to target block exceeds");
    if range {
        ProofOutcome::Range
    } else if t.contains("timeout") || t.contains("timed out") {
        ProofOutcome::Timeout
    } else {
        ProofOutcome::Error
    }
}

/// Several proof RPCs' failures as one: a timeout anywhere may still be beaten by another try (a
/// source with a deeper window that was slow), so it wins; else a range answer (the block is gone
/// where it was asked); else an error.
pub fn combine_outcomes(each: &[ProofOutcome]) -> ProofOutcome {
    if each.contains(&ProofOutcome::Timeout) {
        ProofOutcome::Timeout
    } else if each.contains(&ProofOutcome::Range) {
        ProofOutcome::Range
    } else {
        ProofOutcome::Error
    }
}

/// `eth_getBlockByNumber` and `eth_getProof(passer, [slot])` at L2 block `block`, from every one of
/// `urls` at once (a proof RPC keeps only a window of state: sepolia.base.org 10,000 blocks,
/// RECORD-multichain-pilot-deploy-2026-12-08), each call within `t`. The first valid answer wins:
/// with `claim`, one whose output root is the game's root claim (a wrong one is that source's
/// error, and the others are still waited for). The sources still running when one wins finish in
/// the background, each within `t`. All failing: a [`ProofMiss`].
pub fn fetch_proof(urls: &[String], passer: Address, slot: B256, block: u64, claim: Option<B256>, t: Duration) -> Result<ProofParts> {
    let check = move |i: usize, r: Result<ProofParts>| -> Result<ProofParts> {
        let p = r.with_context(|| format!("proof[{i}]"))?;
        if let Some(c) = claim {
            let root = output_root(&p.orp);
            anyhow::ensure!(root == c, "proof[{i}]: root mismatch: the output root {root} at L2 block {block} is not the game's root claim {c}");
        }
        Ok(p)
    };
    let mut errs = vec![];
    if urls.len() <= 1 {
        let u = urls.first().map(String::as_str).unwrap_or_default();
        match check(0, fetch_proof_one(u, passer, slot, block, t)) {
            Ok(p) => return Ok(p),
            Err(e) => errs.push(e),
        }
    } else {
        let (tx, rx) = std::sync::mpsc::channel();
        for (i, u) in urls.iter().enumerate() {
            let (tx, u) = (tx.clone(), u.clone());
            std::thread::spawn(move || {
                let _ = tx.send((i, fetch_proof_one(&u, passer, slot, block, t)));
            });
        }
        drop(tx);
        for (i, r) in rx {
            match check(i, r) {
                Ok(p) => return Ok(p),
                Err(e) => errs.push(e),
            }
        }
    }
    let outcome = combine_outcomes(&errs.iter().map(classify_proof_err).collect::<Vec<_>>());
    let text = format!("no proof RPC served L2 block {block} ({}): {}", outcome.as_str(), errs.iter().map(|e| short(e)).collect::<Vec<_>>().join("; "));
    Err(ProofMiss { outcome, text }.into())
}

fn fetch_proof_one(url: &str, passer: Address, slot: B256, block: u64, t: Duration) -> Result<ProofParts> {
    let hb = format!("{block:#x}");
    let b = call_within(url, "eth_getBlockByNumber", json!([hb, false]), t)?;
    anyhow::ensure!(!b.is_null(), "eth_getBlockByNumber: no block {block}");
    anyhow::ensure!(hex_u64(&b["number"]).ok() == Some(block), "the RPC answered another block");
    let state_root: B256 = b["stateRoot"].as_str().context("stateRoot")?.parse()?;
    let hash: B256 = b["hash"].as_str().context("hash")?.parse()?;
    let pr = call_within(url, "eth_getProof", json!([passer, [slot], hb]), t)?;
    let storage_root: B256 = pr["storageHash"].as_str().context("storageHash")?.parse()?;
    let sp = pr["storageProof"].get(0).context("no storage proof")?;
    let key: U256 = sp["key"].as_str().context("key")?.parse()?;
    anyhow::ensure!(key == U256::from_be_bytes(slot.0), "the proof is of another slot");
    let value: U256 = sp["value"].as_str().context("value")?.parse()?;
    let proof = sp["proof"].as_array().context("proof")?.iter().map(|x| x.as_str().unwrap_or_default().parse::<Bytes>()).collect::<Result<Vec<_>, _>>()?;
    Ok(ProofParts { orp: OutputRootProof { version: B256::ZERO, stateRoot: state_root, messagePasserStorageRoot: storage_root, latestBlockhash: hash }, value, proof })
}

/// Proves withdrawal `tx` (passed at L2 block `msg_block`) against game `g` read by
/// [`read_game_head`]: the proof first, from every proof RPC at once, checked against the root
/// claim; then the registry's checks ([`pick_game`], read only if `g` lacks them) and the plan
/// ([`plan_prove`]).
#[allow(clippy::too_many_arguments)]
pub fn prove_game(l1: &Evm, p: &PortalInfo, mut g: GameView, tx: &WithdrawalTransaction, msg_block: u64, urls: &[String], passer: Address, t: Duration) -> Result<ProvePlan> {
    let b = g.l2_block.with_context(|| format!("game #{}: its L2 block did not read", g.index))?;
    anyhow::ensure!(b >= msg_block, "game #{} is at L2 block {b}, below the message's {msg_block}", g.index);
    let claim = g.root_claim.with_context(|| format!("game #{}: its root claim did not read", g.index))?;
    let wh = withdrawal_hash(tx.nonce, tx.sender, tx.target, tx.value, tx.gasLimit, &tx.data);
    let parts = fetch_proof(urls, passer, passer_slot(wh), b, Some(claim), t)?;
    if g.proper.is_none() {
        read_game_checks(l1, p, &mut g);
    }
    if let GamePick::Skip(why) = pick_game(&g, p.game_type, msg_block) {
        bail!("game #{}: {why}", g.index);
    }
    plan_prove(tx, &g, parts)
}

// ------------------------------------------------------------------ prefetch at predicted game blocks

/// The proposer's cadence: every game of the respected type is at an L2 block `≡ offset (mod
/// period)` (Base Sepolia, type 621, read 2026-12-08 over games #32067–#32090: period 6,000,
/// offset 5,063; a game every ~1,150 s; at ~0.19 s a block each game is ~8,400 blocks (~27 min)
/// behind the head when created, past the public RPCs' `eth_getProof` windows (< 100 blocks ≈
/// 20 s; onfinality ~450 ≈ 85 s), so the proof is fetched within seconds of the head passing the
/// predicted block instead, and kept until the game comes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cadence {
    pub period: u64,
    pub offset: u64,
}

impl Cadence {
    pub fn fits(&self, block: u64) -> bool {
        block % self.period == self.offset
    }

    /// The first `n` proposal blocks at or past `from`.
    pub fn next(&self, from: u64, n: usize) -> Vec<u64> {
        let k = from.saturating_sub(self.offset).div_ceil(self.period);
        let first = k * self.period + self.offset;
        (0..n as u64).map(|i| first + i * self.period).collect()
    }
}

/// The fewest games a cadence is learned from.
pub const CADENCE_MIN_GAMES: usize = 3;

/// The cadence of games at L2 blocks `blocks` (oldest first): the blocks strictly increase, the
/// period is the smallest gap, every gap is a whole number of periods (a skipped proposal is
/// fine), so all share one offset. Anything else is a broken pattern (`Err`, why).
pub fn learn_cadence(blocks: &[u64]) -> std::result::Result<Cadence, String> {
    if blocks.len() < CADENCE_MIN_GAMES {
        return Err(format!("{} game(s) of the respected type, {CADENCE_MIN_GAMES} needed", blocks.len()));
    }
    if let Some(i) = blocks.windows(2).position(|w| w[1] <= w[0]) {
        return Err(format!("L2 blocks not increasing: {} then {}", blocks[i], blocks[i + 1]));
    }
    let gaps: Vec<u64> = blocks.windows(2).map(|w| w[1] - w[0]).collect();
    let period = gaps.iter().copied().min().unwrap_or(0);
    if period < 2 {
        return Err(format!("a gap of {period} block(s)"));
    }
    if let Some(g) = gaps.iter().find(|g| *g % period != 0) {
        return Err(format!("a gap of {g} blocks is not a multiple of the period {period}"));
    }
    Ok(Cadence { period, offset: blocks[0] % period })
}

/// The proposal blocks to prefetch now for a withdrawal passed at L2 block `msg_block`: of the
/// first `ahead` predicted blocks past both the message and the newest game, those the head is at
/// least `depth` blocks past (a little depth spares an unsafe-head reorg).
pub fn prefetch_targets(c: &Cadence, msg_block: u64, newest_game: Option<u64>, head: u64, ahead: usize, depth: u64) -> Vec<u64> {
    let base = msg_block.max(newest_game.map_or(0, |b| b + 1));
    c.next(base, ahead).into_iter().filter(|n| n.saturating_add(depth) <= head).collect()
}

/// A proof fetched ahead of its game: the L2 state at a predicted proposal block, whose output root
/// a game there must claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prefetched {
    pub output_root: B256,
    pub parts: ProofParts,
    /// How many proof RPCs answered with this output root.
    pub sources: u32,
    pub at: u64,
}

impl Prefetched {
    fn to_json(&self) -> Value {
        json!({"outputRoot": self.output_root, "stateRoot": self.parts.orp.stateRoot, "storageHash": self.parts.orp.messagePasserStorageRoot,
               "blockHash": self.parts.orp.latestBlockhash, "value": self.parts.value, "proof": self.parts.proof, "sources": self.sources, "at": self.at})
    }

    /// `None` for an entry that does not parse or whose output root is not the hash of its parts.
    fn from_json(v: &Value) -> Option<Self> {
        let h = |k: &str| v[k].as_str()?.parse::<B256>().ok();
        let orp = OutputRootProof { version: B256::ZERO, stateRoot: h("stateRoot")?, messagePasserStorageRoot: h("storageHash")?, latestBlockhash: h("blockHash")? };
        let proof = v["proof"].as_array()?.iter().map(|x| x.as_str()?.parse::<Bytes>().ok()).collect::<Option<Vec<_>>>()?;
        let value: U256 = serde_json::from_value(v["value"].clone()).ok()?;
        let p = Self { output_root: output_root(&orp), parts: ProofParts { orp, value, proof }, sources: v["sources"].as_u64()? as u32, at: v["at"].as_u64()? };
        (Some(p.output_root) == h("outputRoot")).then_some(p)
    }
}

/// A game against what was prefetched at its L2 block.
#[derive(Debug, PartialEq, Eq)]
pub enum StoredMatch<'a> {
    /// Nothing stored there: the fetch at the game is the only path.
    None,
    /// A stored proof's output root is the game's root claim.
    Hit(&'a Prefetched),
    /// Stored, but no output root is the claim: alarm, never send it.
    Mismatch(Vec<B256>),
}

pub fn match_stored(at: Option<&Vec<Prefetched>>, claim: B256) -> StoredMatch<'_> {
    match at {
        Some(v) if !v.is_empty() => match v.iter().find(|p| p.output_root == claim) {
            Some(p) => StoredMatch::Hit(p),
            None => StoredMatch::Mismatch(v.iter().map(|p| p.output_root).collect()),
        },
        _ => StoredMatch::None,
    }
}

/// `eth_getBlockByNumber` + `eth_getProof` at a predicted block from every proof RPC at once (each
/// call within `t`). Unlike [`fetch_proof`] there is no root claim yet to check, so the answers are
/// grouped by output root (RPCs that disagree are all kept; the game's claim picks one later), and
/// the slot must hold 1. Ends when every RPC answered, or `grace` after the first good answer (the
/// slow ones finish in the background, each within `t`). None good: a [`ProofMiss`].
pub fn prefetch_proof(urls: &[String], passer: Address, slot: B256, block: u64, t: Duration, grace: Duration) -> Result<Vec<Prefetched>> {
    let (tx, rx) = std::sync::mpsc::channel();
    for (i, u) in urls.iter().enumerate() {
        let (tx, u) = (tx.clone(), u.clone());
        std::thread::spawn(move || {
            let _ = tx.send((i, fetch_proof_one(&u, passer, slot, block, t)));
        });
    }
    drop(tx);
    let now = wall();
    let mut good: Vec<Prefetched> = vec![];
    let mut errs = vec![];
    let mut deadline = std::time::Instant::now() + 2 * t + Duration::from_secs(1);
    for _ in 0..urls.len() {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        let Ok((i, r)) = rx.recv_timeout(left) else { break };
        let r = r.and_then(|p| {
            anyhow::ensure!(p.value == U256::from(1), "the passer's slot holds {} at L2 block {block}, not 1", p.value);
            Ok(p)
        });
        match r {
            Ok(p) => {
                let root = output_root(&p.orp);
                match good.iter_mut().find(|g| g.output_root == root) {
                    Some(g) => g.sources += 1,
                    None => good.push(Prefetched { output_root: root, parts: p, sources: 1, at: now }),
                }
                deadline = deadline.min(std::time::Instant::now() + grace);
            }
            Err(e) => errs.push(e.context(format!("proof[{i}]"))),
        }
    }
    if good.is_empty() {
        if errs.is_empty() {
            errs.push(anyhow::anyhow!("timeout: no proof RPC answered"));
        }
        let outcome = combine_outcomes(&errs.iter().map(classify_proof_err).collect::<Vec<_>>());
        let text = format!("no proof RPC served L2 block {block} ahead of its game ({}): {}", outcome.as_str(), errs.iter().map(short).collect::<Vec<_>>().join("; "));
        return Err(ProofMiss { outcome, text }.into());
    }
    good.sort_by(|a, b| b.sources.cmp(&a.sources));
    Ok(good)
}

/// What the cadence check found when the factory's game count moved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CadenceNews {
    /// Unchanged.
    Same,
    Learned(Cadence),
    /// A game broke the learned cadence and the last games fit another: prefetch follows the new
    /// one (alarm).
    Changed(Cadence, Cadence),
    /// A game broke the pattern: no prefetch until it holds again, the fetch at each game only
    /// (alarm).
    Broken(String),
    /// Not learned (too few games of the respected type, or no pattern).
    Unknown(String),
}

/// What one prefetch pass did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrefetchNews {
    /// The proof at `block` for withdrawal `wh` is stored: its output roots (one, unless the RPCs
    /// disagreed) and how many RPCs answered.
    Stored { wh: B256, block: u64, roots: Vec<B256>, sources: u32 },
    /// The head is more than `max_age` past it: not tried again.
    Missed { wh: B256, block: u64, why: String },
    /// No RPC served it this pass (lagging, past its window, a timeout): tried again next pass.
    Failed { wh: B256, block: u64, why: String },
}

impl PrefetchNews {
    pub fn to_json(&self) -> Value {
        match self {
            Self::Stored { wh, block, roots, sources } => json!({"prefetch": "stored", "withdrawalHash": wh, "block": block, "outputRoots": roots, "sources": sources}),
            Self::Missed { wh, block, why } => json!({"prefetch": "missed", "withdrawalHash": wh, "block": block, "why": why}),
            Self::Failed { wh, block, why } => json!({"prefetch": "failed", "withdrawalHash": wh, "block": block, "why": why}),
        }
    }
}

/// Prefetch settings (`FRONT_WATCH_PREFETCH_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrefetchCfg {
    /// Off: the fetch at each game only.
    pub on: bool,
    /// How many predicted blocks past the newest game are fetched and kept per withdrawal.
    pub ahead: usize,
    /// How many of the last games of the respected type the cadence is learned from.
    pub games: usize,
    /// Fetch a predicted block once the head is this many blocks past it (5: ~1 s at ~0.19 s a
    /// block).
    pub depth: u64,
    /// Retry a predicted block on every pass until the head is this far past it, then give it up
    /// (600 blocks ≈ 2 min: the deepest public window measured over Tor is onfinality's ~451–458
    /// blocks ≈ 85 s; sepolia.base.org's 10,000 ≈ 32 min when it answers: raise it with that).
    pub max_age: u64,
    /// After the first good answer, how long the other proof RPCs are waited for, seconds.
    pub grace: u64,
    /// Seconds between L2 head reads while a withdrawal waits for a proof.
    pub poll: u64,
}

impl Default for PrefetchCfg {
    fn default() -> Self {
        Self { on: true, ahead: 6, games: 8, depth: 5, max_age: 600, grace: 10, poll: 1 }
    }
}

/// The prefetcher of one OP source: the cadence learned from the factory's games and, by
/// withdrawal hash, the proofs fetched at predicted proposal blocks (persisted in the watcher's
/// state file; the games' cache and the missed blocks are not).
#[derive(Clone, Debug, Default)]
pub struct Prefetcher {
    pub cadence: Option<Cadence>,
    /// Game index → its L2 block, `None` for a game of another type (each read once).
    games: BTreeMap<u64, Option<u64>>,
    /// The `gameCount` of the last cadence check.
    pub checked: u64,
    pub stored: BTreeMap<B256, BTreeMap<u64, Vec<Prefetched>>>,
    missed: BTreeSet<(B256, u64)>,
}

impl Prefetcher {
    /// The L2 block of the newest game of the respected type read.
    pub fn newest_game(&self) -> Option<u64> {
        self.games.values().rev().flatten().next().copied()
    }

    /// Reads the games created since the last check (type and L2 block, each once) and re-learns
    /// the cadence from the last `k` of the respected type ([`Prefetcher::relearn`]).
    pub fn observe(&mut self, l1: &Evm, p: &PortalInfo, count: u64, k: usize) -> Result<CadenceNews> {
        if count == self.checked && self.checked > 0 {
            return Ok(CadenceNews::Same);
        }
        let mut blocks = vec![];
        let floor = count.saturating_sub((k as u64).saturating_mul(8).max(64));
        for i in (floor..count).rev() {
            if blocks.len() >= k {
                break;
            }
            let b = match self.games.get(&i) {
                Some(b) => *b,
                None => {
                    let g = view(l1, p.factory, IDisputeGameFactory::gameAtIndexCall { index: U256::from(i) }).with_context(|| format!("gameAtIndex({i})"))?;
                    let b = if g.gameType == p.game_type { Some(game_l2_block(l1, g.proxy).with_context(|| format!("game #{i}: its L2 block did not read"))?) } else { None };
                    self.games.insert(i, b);
                    b
                }
            };
            blocks.extend(b);
        }
        blocks.reverse();
        self.checked = count;
        Ok(self.relearn(&blocks))
    }

    /// The cadence of `blocks` (the last games of the respected type, oldest first) against the
    /// one held.
    pub fn relearn(&mut self, blocks: &[u64]) -> CadenceNews {
        match (learn_cadence(blocks), self.cadence) {
            (Ok(c), Some(old)) if c == old => CadenceNews::Same,
            (Ok(c), Some(old)) => {
                self.cadence = Some(c);
                CadenceNews::Changed(old, c)
            }
            (Ok(c), None) => {
                self.cadence = Some(c);
                CadenceNews::Learned(c)
            }
            (Err(why), Some(_)) => {
                self.cadence = None;
                CadenceNews::Broken(why)
            }
            (Err(why), None) => CadenceNews::Unknown(why),
        }
    }

    /// The predicted blocks due for `wh` (passed at `msg_block`) at L2 head `head`, not yet stored
    /// or missed.
    pub fn targets(&self, wh: B256, msg_block: u64, head: u64, c: &PrefetchCfg) -> Vec<u64> {
        let Some(cad) = self.cadence else { return vec![] };
        let have = self.stored.get(&wh);
        prefetch_targets(&cad, msg_block, self.newest_game(), head, c.ahead, c.depth)
            .into_iter()
            .filter(|n| !have.is_some_and(|h| h.contains_key(n)) && !self.missed.contains(&(wh, *n)))
            .collect()
    }

    /// One pass for the withdrawals `wds` (hash, L2 block) at L2 head `head`: each predicted block
    /// due is fetched from every proof RPC and stored; then what is more than two periods under the
    /// newest game is dropped (its game came, or never will), and at most `ahead` kept each.
    pub fn fetch(&mut self, wds: &[(B256, u64)], head: u64, urls: &[String], passer: Address, t: Duration, c: &PrefetchCfg) -> Vec<PrefetchNews> {
        let mut out = vec![];
        for &(wh, msg_block) in wds {
            for n in self.targets(wh, msg_block, head, c) {
                if head.saturating_sub(n) > c.max_age {
                    self.missed.insert((wh, n));
                    out.push(PrefetchNews::Missed { wh, block: n, why: format!("the head is {} blocks past it", head - n) });
                    continue;
                }
                match prefetch_proof(urls, passer, passer_slot(wh), n, t, Duration::from_secs(c.grace)) {
                    Ok(v) => {
                        out.push(PrefetchNews::Stored { wh, block: n, roots: v.iter().map(|p| p.output_root).collect(), sources: v.iter().map(|p| p.sources).sum() });
                        self.stored.entry(wh).or_default().insert(n, v);
                    }
                    // Any failure is tried again on the next pass until `max_age`: a load-balanced
                    // public RPC's backends lag the head, so one may refuse a block (as too new, or
                    // as past its window) that another serves a few seconds later (2026-12-08: at
                    // head = N four of five RPCs missed N, onfinality served it).
                    Err(e) => out.push(PrefetchNews::Failed { wh, block: n, why: short(&e) }),
                }
            }
        }
        self.prune(c);
        out
    }

    fn prune(&mut self, c: &PrefetchCfg) {
        let floor = match (self.newest_game(), self.cadence) {
            (Some(b), Some(cad)) => b.saturating_sub(2 * cad.period),
            _ => 0,
        };
        for m in self.stored.values_mut() {
            m.retain(|n, _| *n >= floor);
            while m.len() > c.ahead.max(1) {
                m.pop_first();
            }
        }
        self.stored.retain(|_, m| !m.is_empty());
        self.missed.retain(|(_, n)| *n >= floor);
    }

    pub fn lookup(&self, wh: B256, block: u64, claim: B256) -> StoredMatch<'_> {
        match_stored(self.stored.get(&wh).and_then(|m| m.get(&block)), claim)
    }

    /// Drops what was stored at `block` for `wh` (its game claimed another root).
    pub fn drop_at(&mut self, wh: B256, block: u64) {
        if let Some(m) = self.stored.get_mut(&wh) {
            m.remove(&block);
            if m.is_empty() {
                self.stored.remove(&wh);
            }
        }
    }

    /// Forgets `wh` (proven and relayed).
    pub fn forget(&mut self, wh: B256) {
        self.stored.remove(&wh);
        self.missed.retain(|(w, _)| *w != wh);
    }

    fn to_json(&self) -> Value {
        let s: serde_json::Map<String, Value> = self
            .stored
            .iter()
            .map(|(wh, m)| (wh.to_string(), Value::Object(m.iter().map(|(n, v)| (n.to_string(), Value::Array(v.iter().map(Prefetched::to_json).collect()))).collect())))
            .collect();
        json!({"stored": s})
    }

    fn from_json(v: &Value) -> Self {
        let mut p = Self::default();
        for (wh, m) in v["stored"].as_object().into_iter().flatten() {
            let Ok(wh) = wh.parse::<B256>() else { continue };
            for (n, cands) in m.as_object().into_iter().flatten() {
                let Ok(n) = n.parse::<u64>() else { continue };
                let c: Vec<Prefetched> = cands.as_array().into_iter().flatten().filter_map(Prefetched::from_json).collect();
                if !c.is_empty() {
                    p.stored.entry(wh).or_default().insert(n, c);
                }
            }
        }
        p
    }
}

/// The stored-proof path at game `g` (head read, as [`read_game_head`]): the proof prefetched at
/// its L2 block, checked against its root claim, then the registry's checks ([`pick_game`]) and the
/// plan ([`plan_prove`]). `Ok(None)`: nothing stored there. A stored proof the game does not claim
/// is an error starting `prefetch mismatch` (alarm; never sent).
pub fn prove_stored(l1: &Evm, p: &PortalInfo, mut g: GameView, tx: &WithdrawalTransaction, msg_block: u64, pf: &Prefetcher) -> Result<Option<ProvePlan>> {
    let (Some(b), Some(claim)) = (g.l2_block, g.root_claim) else { return Ok(None) };
    if b < msg_block || g.game_type != p.game_type {
        return Ok(None);
    }
    let wh = withdrawal_hash(tx.nonce, tx.sender, tx.target, tx.value, tx.gasLimit, &tx.data);
    let parts = match pf.lookup(wh, b, claim) {
        StoredMatch::None => return Ok(None),
        StoredMatch::Mismatch(roots) => bail!("prefetch mismatch: game #{} at L2 block {b} claims {claim}; the proof stored there has output root(s) {roots:?}: not sent", g.index),
        StoredMatch::Hit(s) => s.parts.clone(),
    };
    if g.proper.is_none() {
        read_game_checks(l1, p, &mut g);
    }
    if let GamePick::Skip(why) = pick_game(&g, p.game_type, msg_block) {
        bail!("game #{}: {why}", g.index);
    }
    plan_prove(tx, &g, parts).map(Some)
}

/// One root message the source outbox pushed, as the watcher read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SrcMsg {
    pub count: u64,
    pub dest: u64,
    pub content: B256,
    pub root: U256,
    pub nonce: U256,
    pub gas_limit: U256,
    /// `receiveFromL2(m)` calldata (what was proven and what `relayProven` re-sends).
    pub data: Vec<u8>,
    pub block: u64,
    pub ts: u64,
    /// How many of the source RPCs reported it.
    pub seen: u32,
}

impl SrcMsg {
    fn to_json(&self) -> Value {
        json!({"count": self.count, "dest": self.dest, "content": self.content.to_string(), "root": self.root.to_string(),
               "nonce": self.nonce.to_string(), "gasLimit": self.gas_limit.to_string(),
               "data": format!("0x{}", alloy_primitives::hex::encode(&self.data)), "block": self.block, "ts": self.ts, "seen": self.seen})
    }
    fn from_json(v: &Value) -> Option<Self> {
        Some(Self {
            count: v["count"].as_u64()?,
            dest: v["dest"].as_u64()?,
            content: v["content"].as_str()?.parse().ok()?,
            root: v["root"].as_str()?.parse().ok()?,
            nonce: v["nonce"].as_str()?.parse().ok()?,
            gas_limit: v["gasLimit"].as_str()?.parse().ok()?,
            data: v["data"].as_str()?.parse::<Bytes>().ok()?.to_vec(),
            block: v["block"].as_u64()?,
            ts: v["ts"].as_u64()?,
            seen: v["seen"].as_u64()? as u32,
        })
    }
    /// The message itself.
    pub fn msg(&self) -> Option<RootMsgF> {
        IFrontHub::receiveFromL2Call::abi_decode(&self.data).ok().map(|c| c.m)
    }
}

/// A pushed message out of one passer log, if the log is one from `outbox` to `hub` (the real
/// passer's event, or the local mock's). The real event's `withdrawalHash` must match its fields.
pub fn parse_passed(l: &Log, outbox: Address, hub: Address) -> Option<(U256, U256, Vec<u8>)> {
    let (nonce, sender, target, gas_limit, data) = if l.topics.first() == Some(&MessagePassed::SIGNATURE_HASH) {
        let e = MessagePassed::decode_raw_log(l.topics.iter().copied(), &l.data).ok()?;
        if withdrawal_hash(e.nonce, e.sender, e.target, e.value, e.gasLimit, &e.data) != e.withdrawalHash || !e.value.is_zero() {
            return None;
        }
        (e.nonce, e.sender, e.target, e.gasLimit, e.data.to_vec())
    } else if l.topics.first() == Some(&mock::MessagePassed::SIGNATURE_HASH) {
        let e = mock::MessagePassed::decode_raw_log(l.topics.iter().copied(), &l.data).ok()?;
        (e.nonce, e.sender, e.target, e.gasLimit, e.data.to_vec())
    } else {
        return None;
    };
    (sender == outbox && target == hub).then_some((nonce, gas_limit, data))
}

/// What the source says about a fronted (or stored) root at one count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The source pushed this content at this count (seen by enough sources).
    Honest,
    /// The source pushed another content with the same root: only the sums differ (the fronter's
    /// risk; the inbox does not suspend it either).
    SameRoot,
    /// The source pushed another content at this count.
    Conflict,
    /// The source's safe head is past the moment the provisional root was stored and no message at
    /// this count exists: never pushed.
    Missing,
    /// The source has not been read far enough (or not by enough sources) to say.
    Unknown,
}

/// The verdict on `content` (root `root`) at one count, from the messages the source pushed at that
/// count, the source's scanned safe head time `safe_ts`, and `since`, when the provisional root was
/// stored on the destination (an honest push came before its proof, so before that).
pub fn judge(msgs: &[SrcMsg], content: B256, root: U256, safe_ts: u64, since: u64, min_agree: u32) -> Verdict {
    if msgs.iter().any(|m| m.content != content) {
        if msgs.iter().all(|m| m.content != content) && msgs.iter().any(|m| m.root == root) {
            return Verdict::SameRoot;
        }
        return Verdict::Conflict;
    }
    if msgs.iter().any(|m| m.seen >= min_agree) {
        return Verdict::Honest;
    }
    if msgs.is_empty() && safe_ts >= since {
        return Verdict::Missing;
    }
    Verdict::Unknown
}

/// What to do with one segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    Leave,
    Wait,
    WriteOff(&'static str),
}

/// The decision on segment (`status`, `suspended`, fronted `at`) at destination time `now`. Since
/// review 2 a write-off by the watcher is a kill (final: the segment fails, the fronted count and sums
/// go back). An expired (stranger's write-off after 14 days, not final) or suspended segment is
/// already revoked: killed only when the source contradicts it (that resolves it and frees
/// fronting), else left for its canonical root.
pub fn decide(v: Verdict, status: u8, suspended: bool, at: u64, now: u64, margin: u64, fail_safe: bool) -> Act {
    if status != ST_OPEN && status != ST_WRITTEN_OFF {
        // Settled or failed: nothing to revoke.
        return Act::Leave;
    }
    if status == ST_WRITTEN_OFF || suspended {
        return match v {
            Verdict::Conflict => Act::WriteOff("revoked, and the source pushed another root at its count"),
            Verdict::Missing => Act::WriteOff("revoked, and the source never pushed its count"),
            _ => Act::Leave,
        };
    }
    match v {
        Verdict::Honest | Verdict::SameRoot => Act::Leave,
        Verdict::Conflict => Act::WriteOff("the source pushed another root at its count"),
        Verdict::Missing => Act::WriteOff("the source never pushed its count"),
        Verdict::Unknown if fail_safe && now.saturating_add(margin) >= at.saturating_add(FRONTED_CLAIM_DELAY) => Act::WriteOff("unverified at its deadline (fail-safe)"),
        Verdict::Unknown => Act::Wait,
    }
}

/// RF-02: whether `sweep(route, k)` would mint now: some slot's owed range starts below the
/// canonical sums (`top - left < minted`).
pub fn sweep_due(base: &[u128; 4], delta: &[u128; 4], left: &[u128; 4], minted: &[u128; 4]) -> bool {
    (0..4).any(|i| left[i] != 0 && minted[i] > (base[i] + delta[i]).saturating_sub(left[i]))
}

/// The highest block `min_agree` of the answering sources have reached: `heads` sorted high to low,
/// its `min_agree`-th entry (None while fewer answered).
pub fn agreed_head(mut heads: Vec<(u64, u64)>, min_agree: usize) -> Option<(u64, u64)> {
    heads.sort_by(|a, b| b.0.cmp(&a.0));
    heads.get(min_agree.max(1) - 1).copied()
}

/// A topic of an address.
fn topic_of(a: Address) -> B256 {
    B256::left_padding_from(a.as_slice())
}

fn hex_u64(v: &Value) -> Result<u64> {
    let s = v.as_str().context("not a hex string")?;
    Ok(u64::from_str_radix(s.trim_start_matches("0x"), 16)?)
}

fn short(e: &anyhow::Error) -> String {
    e.to_string().chars().take(160).collect()
}

// ------------------------------------------------------------------ settings

/// The watcher's settings (env `FRONT_WATCH_*`).
#[derive(Clone, Debug)]
pub struct Config {
    /// Seconds between rounds.
    pub interval: u64,
    /// An unverified fronted root is written off this long before its claims open (fail-safe).
    pub margin: u64,
    pub fail_safe: bool,
    /// Relay a listed key's proof of the honest message when the source contradicts a stored root.
    pub relay: bool,
    /// Alarm when a pushed count has no provisional root this long after its push (0: off).
    pub relay_stall: u64,
    /// Alarm when a fronted segment is still open this long after its front.
    pub settle_stall: u64,
    /// Alarm when a source's safe head has not moved for this long (0: off; never on local chains).
    pub head_stall: u64,
    pub max_tx_hour: usize,
    /// eth_getLogs span (blocks).
    pub log_span: u64,
    /// How many source RPCs must report a pushed message before it counts as honest.
    pub min_agree: u32,
    /// The L2 gas of a relayed provisional message (at least the spoke's `minGas`).
    pub relay_l2_gas: u64,
    /// A retryable's max fee per L2 gas (0: twice the destination's base fee).
    pub arb_max_fee: u128,
    /// Only alarm: never send (the key need not be listed).
    pub alert_only: bool,
    /// Relay the watcher's own proof of every pushed count it backs (review 2's dual proof: a front
    /// will need the fronter's and the watcher's proofs of one content).
    pub relay_own: bool,
    /// LOCAL ONLY: prove each pushed count on the mocked portal against this game first (the local
    /// anvils; refused elsewhere). Unset: the real portal's prove step ([`plan_prove`]).
    pub mock_game: Option<Address>,
    /// How many of the newest dispute games the prove step walks back through.
    pub game_scan: u64,
    /// After a prove was sent, how long to wait for the portal to show it before proving again.
    pub prove_retry: u64,
    /// The request limit of each proof call (`eth_getBlockByNumber`, `eth_getProof`), seconds: longer
    /// than the 8 s of cross-checked reads (`SOURCE_TIMEOUT_SECS`), a proof over Tor takes tens of
    /// seconds (RECORD-front-watcher-dry-prove-2026-12-08).
    pub proof_timeout: u64,
    /// While a withdrawal awaits a proof, how often `gameCount` is read between rounds, seconds: a
    /// new game is provable only for about a minute on sepolia.base.org.
    pub game_poll: u64,
    /// Prefetch at predicted game blocks ([`Prefetcher`]): while a withdrawal waits for a proof, the
    /// L2 head is read on each game poll and the proof fetched when the head passes each predicted
    /// proposal block, then used when the game there claims its output root.
    pub prefetch: PrefetchCfg,
    /// `--dry`: read only; every send is printed (`DRY send …`), the state file is not written.
    pub dry: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            interval: 15,
            margin: 1800,
            fail_safe: true,
            relay: true,
            relay_stall: 5400,
            settle_stall: 6 * 86_400,
            head_stall: 600,
            max_tx_hour: 12,
            log_span: 2000,
            min_agree: 1,
            relay_l2_gas: 300_000,
            arb_max_fee: 0,
            alert_only: false,
            relay_own: true,
            mock_game: None,
            game_scan: 32,
            prove_retry: 900,
            proof_timeout: 60,
            game_poll: 5,
            prefetch: PrefetchCfg::default(),
            dry: false,
        }
    }
}

impl Config {
    pub fn from_env() -> Result<Self> {
        Self::from_vars(|k| std::env::var(k).ok())
    }

    pub fn from_vars(var: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let d = Self::default();
        let n = |k: &str, v: u64| -> Result<u64> {
            match var(k) {
                Some(s) if !s.trim().is_empty() => s.trim().parse::<u64>().with_context(|| format!("{k}: a whole number")),
                _ => Ok(v),
            }
        };
        let b = |k: &str, v: bool| -> bool {
            match var(k).as_deref().map(str::trim) {
                Some("1" | "true" | "yes") => true,
                Some("0" | "false" | "no") => false,
                _ => v,
            }
        };
        let c = Self {
            interval: n("FRONT_WATCH_INTERVAL", d.interval)?.max(1),
            margin: n("FRONT_WATCH_MARGIN", d.margin)?,
            fail_safe: b("FRONT_WATCH_FAIL_SAFE", d.fail_safe),
            relay: b("FRONT_WATCH_RELAY", d.relay),
            relay_stall: n("FRONT_WATCH_RELAY_STALL", d.relay_stall)?,
            settle_stall: n("FRONT_WATCH_SETTLE_STALL", d.settle_stall)?,
            head_stall: n("FRONT_WATCH_HEAD_STALL", d.head_stall)?,
            max_tx_hour: n("FRONT_WATCH_MAX_TX_HOUR", d.max_tx_hour as u64)? as usize,
            log_span: n("FRONT_WATCH_LOG_SPAN", d.log_span)?.max(1),
            min_agree: n("FRONT_WATCH_MIN_AGREE", d.min_agree as u64)?.max(1) as u32,
            relay_l2_gas: n("FRONT_WATCH_RELAY_L2_GAS", d.relay_l2_gas)?,
            arb_max_fee: n("FRONT_WATCH_ARB_MAX_FEE_WEI", 0)? as u128,
            alert_only: b("FRONT_WATCH_ALERT_ONLY", d.alert_only),
            relay_own: b("FRONT_WATCH_RELAY_OWN", d.relay_own),
            mock_game: match var("FRONT_WATCH_MOCK_GAME") {
                Some(g) if !g.trim().is_empty() => Some(g.trim().parse().context("FRONT_WATCH_MOCK_GAME")?),
                _ => None,
            },
            game_scan: n("FRONT_WATCH_GAME_SCAN", d.game_scan)?.max(1),
            prove_retry: n("FRONT_WATCH_PROVE_RETRY", d.prove_retry)?,
            proof_timeout: n("FRONT_WATCH_PROOF_TIMEOUT_SECS", d.proof_timeout)?,
            game_poll: n("FRONT_WATCH_GAME_POLL_SECS", d.game_poll)?,
            prefetch: PrefetchCfg {
                on: b("FRONT_WATCH_PREFETCH", d.prefetch.on),
                ahead: n("FRONT_WATCH_PREFETCH_AHEAD", d.prefetch.ahead as u64)?.max(1) as usize,
                games: n("FRONT_WATCH_PREFETCH_GAMES", d.prefetch.games as u64)?.max(CADENCE_MIN_GAMES as u64) as usize,
                depth: n("FRONT_WATCH_PREFETCH_DEPTH", d.prefetch.depth)?,
                max_age: n("FRONT_WATCH_PREFETCH_MAX_AGE", d.prefetch.max_age)?,
                grace: n("FRONT_WATCH_PREFETCH_GRACE_SECS", d.prefetch.grace)?,
                poll: n("FRONT_WATCH_PREFETCH_POLL_SECS", d.prefetch.poll)?.max(1),
            },
            dry: false,
        };
        anyhow::ensure!(c.margin < FRONTED_CLAIM_DELAY, "FRONT_WATCH_MARGIN must be under the 2 h claim age ({FRONTED_CLAIM_DELAY} s)");
        anyhow::ensure!(c.interval < FRONTED_CLAIM_DELAY - c.margin, "FRONT_WATCH_INTERVAL must leave time to act before the margin");
        anyhow::ensure!(c.proof_timeout > 0, "FRONT_WATCH_PROOF_TIMEOUT_SECS must be over 0");
        anyhow::ensure!(c.game_poll > 0, "FRONT_WATCH_GAME_POLL_SECS must be over 0");
        Ok(c)
    }
}

/// One spoke: its chain's handle (dest reads and sends) and its source RPCs (agreement reads).
pub struct Chain {
    pub id: u64,
    pub evm: Evm,
    /// Every RPC of this chain, the first is `evm`'s (source logs are read from each).
    pub urls: Vec<String>,
    /// The L2 → L1 message passer (the OP predeploy; the local mock's address on the anvils).
    pub passer: Address,
    /// The RPCs that serve `eth_getProof` at a dispute game's L2 block (`FRONT_WATCH_PROOF_RPC_<id>`,
    /// `|`-separated; default `urls`).
    pub proof_urls: Vec<String>,
    /// The first block to scan (the next version's deployment block).
    pub from_block: u64,
}

/// One inbound route of a destination inbox.
#[derive(Clone, Debug)]
pub struct Route {
    pub dst: u64,
    pub route: u8,
    pub src: u64,
    pub inbox: Address,
}

impl Route {
    fn key(&self) -> String {
        format!("{}/{}", self.dst, self.route)
    }
}

// ------------------------------------------------------------------ the saved state

#[derive(Default, Debug)]
struct SrcScan {
    next: u64,
    safe_ts: u64,
    /// The safe head and when (wall clock) it last moved: the head-stall alarm.
    head: u64,
    head_moved: u64,
    msgs: BTreeMap<u64, Vec<SrcMsg>>,
}

#[derive(Default, Debug)]
struct DstScan {
    next: u64,
    first_open: u64,
    owed: BTreeSet<u64>,
}

#[derive(Default, Debug)]
struct Saved {
    src: BTreeMap<u64, SrcScan>,
    dst: BTreeMap<String, DstScan>,
    /// One-time events and the last time a standing condition was said (unix seconds).
    said: BTreeMap<String, u64>,
    /// The prove step's progress, by `src/count/withdrawalHash`: the game proven against, the
    /// transaction, when it was sent.
    proves: BTreeMap<String, ProveRec>,
    /// Each OP source's prefetcher (its stored proofs persist; the cadence is re-learned at start).
    prefetch: BTreeMap<u64, Prefetcher>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ProveRec {
    game: u64,
    tx: B256,
    at: u64,
}

impl Saved {
    fn to_json(&self) -> Value {
        let src: serde_json::Map<String, Value> = self
            .src
            .iter()
            .map(|(c, s)| {
                (c.to_string(), json!({"next": s.next, "safeTs": s.safe_ts, "head": s.head, "headMoved": s.head_moved,
                    "msgs": s.msgs.values().flatten().map(SrcMsg::to_json).collect::<Vec<_>>()}))
            })
            .collect();
        let dst: serde_json::Map<String, Value> =
            self.dst.iter().map(|(k, d)| (k.clone(), json!({"next": d.next, "firstOpen": d.first_open, "owed": d.owed.iter().collect::<Vec<_>>()}))).collect();
        let proves: serde_json::Map<String, Value> =
            self.proves.iter().map(|(k, p)| (k.clone(), json!({"game": p.game, "tx": p.tx.to_string(), "at": p.at}))).collect();
        let prefetch: serde_json::Map<String, Value> = self.prefetch.iter().filter(|(_, p)| !p.stored.is_empty()).map(|(c, p)| (c.to_string(), p.to_json())).collect();
        json!({"version": 1, "src": src, "dst": dst, "said": self.said, "proves": proves, "prefetch": prefetch})
    }

    fn from_json(v: &Value) -> Result<Self> {
        anyhow::ensure!(v["version"].as_u64() == Some(1), "unknown state version");
        let mut s = Saved::default();
        for (c, x) in v["src"].as_object().into_iter().flatten() {
            let mut sc = SrcScan {
                next: x["next"].as_u64().unwrap_or(0),
                safe_ts: x["safeTs"].as_u64().unwrap_or(0),
                head: x["head"].as_u64().unwrap_or(0),
                head_moved: x["headMoved"].as_u64().unwrap_or(0),
                msgs: BTreeMap::new(),
            };
            for m in x["msgs"].as_array().into_iter().flatten().filter_map(SrcMsg::from_json) {
                sc.msgs.entry(m.count).or_default().push(m);
            }
            s.src.insert(c.parse().context("state: chain id")?, sc);
        }
        for (k, x) in v["dst"].as_object().into_iter().flatten() {
            s.dst.insert(
                k.clone(),
                DstScan {
                    next: x["next"].as_u64().unwrap_or(0),
                    first_open: x["firstOpen"].as_u64().unwrap_or(0),
                    owed: x["owed"].as_array().into_iter().flatten().filter_map(Value::as_u64).collect(),
                },
            );
        }
        for (k, t) in v["said"].as_object().into_iter().flatten() {
            s.said.insert(k.clone(), t.as_u64().unwrap_or(0));
        }
        for (k, p) in v["proves"].as_object().into_iter().flatten() {
            let tx = p["tx"].as_str().and_then(|t| t.parse().ok()).unwrap_or_default();
            s.proves.insert(k.clone(), ProveRec { game: p["game"].as_u64().unwrap_or(0), tx, at: p["at"].as_u64().unwrap_or(0) });
        }
        for (c, p) in v["prefetch"].as_object().into_iter().flatten() {
            s.prefetch.insert(c.parse().context("state: prefetch chain id")?, Prefetcher::from_json(p));
        }
        Ok(s)
    }
}

// ------------------------------------------------------------------ the watcher

/// What a round did (counts; the IT reads them).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Round {
    pub checked: usize,
    pub honest: usize,
    pub waiting: usize,
    pub written_off: Vec<(u64, u8, u64, B256)>,
    pub relayed: usize,
    /// The watcher's own proofs relayed: (destination, count, push time on the source, tx).
    pub own_relayed: Vec<(u64, u64, u64, B256)>,
    pub swept: usize,
    pub alarms: usize,
    pub failed: usize,
}

pub struct Watcher {
    pub cfg: Config,
    pub l1: Evm,
    pub hub: Address,
    pub chains: Vec<Chain>,
    spokes: BTreeMap<u64, HubSpoke>,
    routes: Vec<Route>,
    /// The listed keys of each destination inbox (fronter0, fronter1, watcher).
    listed: BTreeMap<u64, [Address; 3]>,
    me: Address,
    state_path: PathBuf,
    saved: Saved,
    sent: VecDeque<u64>,
    name: String,
    /// Each OP source's portal wiring (read once).
    portals: BTreeMap<u64, PortalInfo>,
    /// The factory's game count at the last prove attempt of (source, count) that found nothing to
    /// prove against: the next attempt waits for a new game.
    game_tried: BTreeMap<(u64, u64), u64>,
    /// The withdrawals the last round left waiting for a proof, by (route key, count): the fast
    /// game poll ([`Watcher::prove_poll`]) tries them the moment a new game appears.
    awaiting: BTreeMap<(String, u64), (Route, SrcMsg, B256)>,
    /// Each OP source's `gameCount` at the last fast poll.
    polled: BTreeMap<u64, u64>,
}

/// The watcher's own proof of a withdrawal on the source's portal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OwnProof {
    None,
    /// Proven against a game the registry still calls proper and respected, not lost.
    Good,
    /// Proven against a game that is no longer proper or respected, or lost: prove again.
    BadGame,
    /// A read failed: neither relay nor prove this round (fail-closed).
    Unknown,
}

fn view<C: SolCall>(evm: &Evm, to: Address, c: C) -> Result<C::Return> {
    Ok(C::abi_decode_returns(&evm.call(to, c.abi_encode())?)?)
}

fn wall() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl Watcher {
    /// Reads the spokes from the hub and the routes from each inbox; loads the saved state.
    pub fn new(cfg: Config, l1: Evm, hub: Address, chains: Vec<Chain>, state_path: PathBuf, name: &str) -> Result<Self> {
        let me = chains.first().map(|c| c.evm.from).context("no spoke chain")?;
        let mut spokes = BTreeMap::new();
        for c in &chains {
            let got = c.evm.chain_id()?;
            anyhow::ensure!(got == c.id, "the RPC of chain {} answers chain {got}", c.id);
            anyhow::ensure!(c.evm.from == me, "one watcher key on every chain");
            let s = view(&l1, hub, IFrontHub::spokeOfCall { chainId: U256::from(c.id) }).with_context(|| format!("hub.spokeOf({})", c.id))?;
            anyhow::ensure!(s.chainId == U256::from(c.id), "the hub has no spoke {}", c.id);
            spokes.insert(c.id, s);
        }
        let mut routes = vec![];
        let mut listed = BTreeMap::new();
        for d in &chains {
            let inbox = spokes[&d.id].inbox;
            let f0 = view(&d.evm, inbox, IFrontInbox::fronter0Call {})?;
            let f1 = view(&d.evm, inbox, IFrontInbox::fronter1Call {})?;
            let wk = view(&d.evm, inbox, IFrontInbox::watcherCall {})?;
            listed.insert(d.id, [f0, f1, wk]);
            for s in &chains {
                if s.id == d.id {
                    continue;
                }
                let Ok(r) = view(&d.evm, inbox, IFrontInbox::routeOfCall { srcChainId: U256::from(s.id) }) else { continue };
                anyhow::ensure!(r.srcOutbox == spokes[&s.id].outbox, "chain {}'s inbox names another outbox for chain {}", d.id, s.id);
                routes.push(Route { dst: d.id, route: r.route, src: s.id, inbox });
            }
        }
        let saved = match std::fs::read(&state_path) {
            Ok(b) => Saved::from_json(&serde_json::from_slice(&b).context("the watcher's state file")?)?,
            Err(_) => Saved::default(),
        };
        Ok(Self { cfg, l1, hub, chains, spokes, routes, listed, me, state_path, saved, sent: VecDeque::new(), name: name.into(), portals: BTreeMap::new(), game_tried: BTreeMap::new(), awaiting: BTreeMap::new(), polled: BTreeMap::new() })
    }

    pub fn routes(&self) -> &[Route] {
        &self.routes
    }

    pub fn me(&self) -> Address {
        self.me
    }

    /// Whether this key is the watcher (`watcher()`) of every destination inbox (else it can only
    /// alarm: neither its kill nor its proof would count).
    pub fn listed_everywhere(&self) -> bool {
        self.routes.iter().all(|r| self.listed[&r.dst][2] == self.me)
    }

    /// Whether this key is also a fronter of some inbox (the inbox refuses that since RF2-02).
    pub fn is_a_fronter(&self) -> bool {
        self.listed.values().any(|l| l[0] == self.me || l[1] == self.me)
    }

    fn log(&self, m: &str) {
        crate::log_line(&self.name, m);
    }

    fn alarm(&mut self, kind: &str, detail: &str, out: &mut Round) {
        crate::rpc::alarm(&format!("front-watch {kind}"), detail);
        out.alarms += 1;
    }

    /// Says a one-time event once (kept across restarts).
    fn once(&mut self, key: String) -> bool {
        if self.saved.said.contains_key(&key) {
            return false;
        }
        self.saved.said.insert(key, wall());
        true
    }

    /// Says a standing condition at most once per `every` seconds.
    fn every(&mut self, key: String, every: u64) -> bool {
        let now = wall();
        if self.saved.said.get(&key).is_some_and(|t| now.saturating_sub(*t) < every) {
            return false;
        }
        self.saved.said.insert(key, now);
        true
    }

    fn chain(&self, id: u64) -> &Chain {
        self.chains.iter().find(|c| c.id == id).expect("a configured chain")
    }

    /// A send within the hourly cap (the budget is the Evm's).
    fn send(&mut self, on: Option<u64>, to: Address, data: Vec<u8>, value: U256, out: &mut Round) -> Result<B256> {
        if self.cfg.dry {
            let chain = match on {
                Some(id) => id,
                None => self.l1.chain_id().unwrap_or(0),
            };
            println!("DRY send on chain {chain} to {to:#x} value {value} wei: 0x{}", alloy_primitives::hex::encode(&data));
            bail!("dry: not sent");
        }
        if self.cfg.alert_only {
            bail!("alert-only: not sent");
        }
        let now = wall();
        while self.sent.front().is_some_and(|t| now.saturating_sub(*t) >= 3600) {
            self.sent.pop_front();
        }
        if self.sent.len() >= self.cfg.max_tx_hour {
            self.alarm("tx-cap", &format!("{} sends in the last hour: not sending more (FRONT_WATCH_MAX_TX_HOUR)", self.sent.len()), out);
            bail!("hourly send cap reached");
        }
        self.sent.push_back(now);
        let evm = match on {
            Some(id) => &self.chain(id).evm,
            None => &self.l1,
        };
        let r = evm.send(to, data, value);
        if let Err(e) = &r
            && e.to_string().contains("budget ceiling")
        {
            self.alarm("budget", &format!("a send was refused: {}", short(e)), out);
        }
        r
    }

    /// One pass: read every source, then judge every route's segments and provisional roots.
    pub fn round(&mut self) -> Round {
        let mut out = Round::default();
        // A new game first: its proof window is about a minute, the rest of the round can wait.
        self.prove_poll_into(&mut out);
        self.awaiting.clear();
        let ids: Vec<u64> = self.chains.iter().map(|c| c.id).collect();
        for id in ids {
            if self.spokes[&id].l2ToL1Kind != L2_OP {
                continue; // an Arbitrum source has no proven stage: never fronted
            }
            if let Err(e) = self.scan_source(id, &mut out) {
                out.failed += 1;
                if self.every(format!("source-down/{id}"), 300) {
                    self.alarm("source-down", &format!("chain {id}: {}", short(&e)), &mut out);
                }
            }
        }
        for r in self.routes.clone() {
            if let Err(e) = self.round_route(&r, &mut out) {
                out.failed += 1;
                self.log(&format!("route {} round failed: {}", r.key(), short(&e)));
            }
        }
        if !self.cfg.dry
            && let Err(e) = self.save()
        {
            self.log(&format!("WARNING could not save the state: {}", short(&e)));
        }
        out
    }

    /// Whether a withdrawal waits for a proof (the run loop then polls `gameCount` every
    /// `FRONT_WATCH_GAME_POLL_SECS` between rounds).
    pub fn awaiting_proof(&self) -> bool {
        !self.awaiting.is_empty()
    }

    /// The head poll of the prefetch (every `FRONT_WATCH_PREFETCH_POLL_SECS`, 1 s, while a
    /// withdrawal waits for a proof): Base Sepolia makes a block every ~0.19 s and the public RPCs
    /// serve `eth_getProof` < 100 blocks (< 20 s) back, onfinality ~450 (~85 s), so the proof at a
    /// predicted block is fetched within seconds of the head passing it ([`Watcher::prefetch_src`]).
    pub fn prefetch_poll(&mut self) -> Round {
        let mut out = Round::default();
        let srcs: BTreeSet<u64> = self.awaiting.values().map(|(r, _, _)| r.src).collect();
        for src in srcs {
            self.prefetch_src(src, &mut out);
        }
        out
    }

    /// The fast game poll: for each source with a withdrawal waiting for a proof, one `gameCount`
    /// read; when it moved, the proof of every waiting withdrawal of that source at once
    /// ([`Watcher::prove_real`] on the new game), then, once proven, the relay of its own proof.
    pub fn prove_poll(&mut self) -> Round {
        let mut out = Round::default();
        self.prove_poll_into(&mut out);
        if !self.cfg.dry
            && out != Round::default()
            && let Err(e) = self.save()
        {
            self.log(&format!("WARNING could not save the state: {}", short(&e)));
        }
        out
    }

    fn prove_poll_into(&mut self, out: &mut Round) {
        let srcs: BTreeSet<u64> = self.awaiting.values().map(|(r, _, _)| r.src).collect();
        for src in srcs {
            let Ok(info) = self.portal(src) else { continue };
            let count: u64 = match view(&self.l1, info.factory, IDisputeGameFactory::gameCountCall {}) {
                Ok(c) => c.saturating_to(),
                Err(_) => continue,
            };
            if self.polled.insert(src, count) != Some(count) {
                let todo: Vec<(String, u64)> = self.awaiting.iter().filter(|(_, (r, _, _))| r.src == src).map(|(k, _)| k.clone()).collect();
                for k in todo {
                    let Some((r, h, wh)) = self.awaiting.get(&k).cloned() else { continue };
                    match self.prove_real(&r, &h, wh, Some(count), out) {
                        Ok(true) => {
                            self.awaiting.remove(&k);
                            if !self.cfg.dry {
                                self.relay_own(&r, &h, out);
                            }
                        }
                        Ok(false) => {}
                        Err(e) => {
                            out.failed += 1;
                            self.log(&format!("prove of route {} count {} on the new game not sent: {}", r.key(), h.count, short(&e)));
                        }
                    }
                }
                self.cadence_check(src, &info, count, out);
            }
            self.prefetch_src(src, out);
        }
    }

    /// Re-learns `src`'s proposal cadence from its last games when `gameCount` moved; a game that
    /// breaks it is an alarm (prefetch stops until the pattern holds again; the fetch at each game
    /// goes on).
    fn cadence_check(&mut self, src: u64, info: &PortalInfo, count: u64, out: &mut Round) {
        if !self.cfg.prefetch.on {
            return;
        }
        let k = self.cfg.prefetch.games;
        let news = self.saved.prefetch.entry(src).or_default().observe(&self.l1, info, count, k);
        match news {
            Ok(CadenceNews::Same) => {}
            Ok(CadenceNews::Learned(c)) => self.log(&format!("chain {src}: games of type {} every {} L2 blocks at offset {} (last {k} games): prefetching each predicted block", info.game_type, c.period, c.offset)),
            Ok(CadenceNews::Changed(a, b)) => self.alarm("cadence-changed", &format!("chain {src}: the games' cadence moved from every {} at offset {} to every {} at offset {} (game count {count}): prefetching the new one", a.period, a.offset, b.period, b.offset), out),
            Ok(CadenceNews::Broken(why)) => self.alarm("cadence-broken", &format!("chain {src}: a game broke the proposal cadence ({why}; game count {count}): no prefetch, the proof is fetched at each game only"), out),
            Ok(CadenceNews::Unknown(why)) => {
                if self.every(format!("cadence-unknown/{src}"), 3600) {
                    self.log(&format!("chain {src}: no proposal cadence ({why}): the proof is fetched at each game only"));
                }
            }
            Err(e) => {
                if self.every(format!("cadence-read/{src}"), 300) {
                    self.log(&format!("chain {src}: the games did not read for the cadence: {}", short(&e)));
                }
            }
        }
    }

    /// The prefetch pass of `src`: one L2 head read; every withdrawal waiting for a proof gets the
    /// proof at each predicted proposal block the head has passed ([`Prefetcher::fetch`]), stored.
    fn prefetch_src(&mut self, src: u64, out: &mut Round) {
        if !self.cfg.prefetch.on || self.saved.prefetch.get(&src).is_none_or(|p| p.cadence.is_none()) {
            return;
        }
        let wds: Vec<(B256, u64)> = self.awaiting.values().filter(|(r, _, _)| r.src == src).map(|(_, h, wh)| (*wh, h.block)).collect::<BTreeSet<_>>().into_iter().collect();
        if wds.is_empty() {
            return;
        }
        let (head, urls, passer) = {
            let c = self.chain(src);
            (c.evm.block_number(), c.proof_urls.clone(), c.passer)
        };
        let head = match head {
            Ok(h) => h,
            Err(e) => {
                if self.every(format!("prefetch-head/{src}"), 300) {
                    self.log(&format!("chain {src}: the L2 head did not read for the prefetch: {}", short(&e)));
                }
                return;
            }
        };
        let (t, pc) = (Duration::from_secs(self.cfg.proof_timeout), self.cfg.prefetch);
        let news = match self.saved.prefetch.get_mut(&src) {
            Some(p) => p.fetch(&wds, head, &urls, passer, t, &pc),
            None => return,
        };
        let mut stored = false;
        for n in news {
            match n {
                PrefetchNews::Stored { wh, block, roots, sources } => {
                    stored = true;
                    if roots.len() > 1 && self.once(format!("prefetch-split/{src}/{wh}/{block}")) {
                        self.alarm("prefetch-split", &format!("chain {src}: the proof RPCs gave {} output roots at L2 block {block}: {roots:?} (the game's claim picks one)", roots.len()), out);
                    }
                    self.log(&format!("chain {src}: prefetched the proof of withdrawal {wh} at predicted block {block} ({} blocks under the head, {sources} RPC(s), output root {})", head.saturating_sub(block), roots[0]));
                }
                PrefetchNews::Missed { wh, block, why } => self.log(&format!("chain {src}: the proof of withdrawal {wh} at predicted block {block} is missed: {why}")),
                PrefetchNews::Failed { wh, block, why } => {
                    if self.every(format!("prefetch-failed/{src}/{wh}/{block}"), 60) {
                        self.log(&format!("chain {src}: the proof of withdrawal {wh} at predicted block {block} not fetched yet: {why}"));
                    }
                }
            }
        }
        if stored
            && !self.cfg.dry
            && let Err(e) = self.save()
        {
            self.log(&format!("WARNING could not save the state: {}", short(&e)));
        }
    }

    /// The stored-proof path of [`Watcher::prove_real`]: the games created since `seen` (else the
    /// newest `FRONT_WATCH_GAME_SCAN`), newest first, against what was prefetched for `wh` at
    /// their L2 blocks ([`prove_stored`]). A game that claims another root than the one stored
    /// there: alarm, that entry dropped, never sent.
    #[allow(clippy::too_many_arguments)]
    fn stored_plan(&mut self, r: &Route, info: &PortalInfo, tx: &WithdrawalTransaction, h: &SrcMsg, wh: B256, seen: Option<u64>, count: u64, out: &mut Round) -> Option<ProvePlan> {
        if !self.saved.prefetch.get(&r.src).is_some_and(|p| p.stored.contains_key(&wh)) {
            return None;
        }
        let from = match seen {
            Some(s) if s < count => s,
            _ => count.saturating_sub(self.cfg.game_scan),
        };
        for i in (from..count).rev() {
            let Ok(g) = read_game_head(&self.l1, info, i) else { continue };
            if g.game_type != info.game_type {
                continue;
            }
            let Some(b) = g.l2_block else { continue };
            if b < h.block {
                break;
            }
            let res = prove_stored(&self.l1, info, g, tx, h.block, &self.saved.prefetch[&r.src]);
            match res {
                Ok(Some(plan)) => return Some(plan),
                Ok(None) => {}
                Err(e) if e.to_string().starts_with("prefetch mismatch") => {
                    if self.once(format!("prefetch-mismatch/{}/{wh}/{b}", r.src)) {
                        self.alarm("prefetch-mismatch", &format!("route {} count {}: {}", r.key(), h.count, e), out);
                    }
                    if let Some(p) = self.saved.prefetch.get_mut(&r.src) {
                        p.drop_at(wh, b);
                    }
                }
                Err(e) => {
                    if self.every(format!("prefetch-use/{}/{i}", r.src), 300) {
                        self.log(&format!("route {} count {}: the stored proof for game #{i} not usable: {}", r.key(), h.count, short(&e)));
                    }
                }
            }
        }
        None
    }

    fn save(&self) -> Result<()> {
        if let Some(d) = self.state_path.parent() {
            std::fs::create_dir_all(d)?;
        }
        let tmp = self.state_path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec(&self.saved.to_json())?)?;
        std::fs::rename(&tmp, &self.state_path)?;
        Ok(())
    }

    /// Reads the source's pushes up to the head enough of its RPCs have made safe.
    fn scan_source(&mut self, id: u64, out: &mut Round) -> Result<()> {
        let (urls, passer, from_block, outbox) = {
            let c = self.chain(id);
            (c.urls.clone(), c.passer, c.from_block, self.spokes[&id].outbox)
        };
        let need = (self.cfg.min_agree as usize).min(urls.len()).max(1);
        let mut heads = vec![];
        for u in &urls {
            let b = call_failover(&[u.as_str()], "eth_getBlockByNumber", json!(["safe", false])).or_else(|_| call_failover(&[u.as_str()], "eth_getBlockByNumber", json!(["latest", false])));
            if let Ok(b) = b
                && let (Ok(n), Ok(t)) = (hex_u64(&b["number"]), hex_u64(&b["timestamp"]))
            {
                heads.push((n, t));
            }
        }
        let (end, end_ts) = agreed_head(heads, need).with_context(|| format!("fewer than {need} source RPCs answered"))?;
        let now = wall();
        let hub = self.hub;
        let span = self.cfg.log_span;
        let scan = self.saved.src.entry(id).or_insert_with(|| SrcScan { next: from_block, ..Default::default() });
        if end != scan.head {
            scan.head = end;
            scan.head_moved = now;
        }
        let stalled = self.cfg.head_stall > 0 && !LOCAL_CHAINS.contains(&id) && scan.head_moved > 0 && now.saturating_sub(scan.head_moved) > self.cfg.head_stall;
        let mut from = scan.next.max(from_block);
        let mut found: Vec<SrcMsg> = vec![];
        while from <= end {
            let to = (from + span - 1).min(end);
            // Each source's logs; a message counts once per source that reported it.
            let mut per: BTreeMap<(B256, u64), (SrcMsg, u32)> = BTreeMap::new();
            let mut answered = 0;
            for u in &urls {
                let Ok(logs) = get_logs(u, passer, &[None, None, Some(topic_of(outbox))], from, to) else { continue };
                answered += 1;
                for l in logs {
                    let Some((nonce, gas_limit, data)) = parse_passed(&l, outbox, hub) else { continue };
                    let Ok(c) = IFrontHub::receiveFromL2Call::abi_decode(&data) else { continue };
                    let m = c.m;
                    if m.srcOutbox != outbox || m.srcChainId != U256::from(id) {
                        continue;
                    }
                    let content = content_hash(&m);
                    let e = per.entry((content, m.leafCount)).or_insert_with(|| {
                        (
                            SrcMsg { count: m.leafCount, dest: m.destChainId.saturating_to(), content, root: m.root, nonce, gas_limit, data: data.clone(), block: l.block, ts: 0, seen: 0 },
                            0,
                        )
                    });
                    e.1 += 1;
                }
            }
            anyhow::ensure!(answered >= need, "logs {from}..={to}: {answered} of {need} source RPCs answered");
            for (_, (mut m, seen)) in per {
                m.seen = seen;
                found.push(m);
            }
            from = to + 1;
        }
        // Block times of the new messages (the relay-stall alarm).
        for m in &mut found {
            m.ts = call_failover(&urls.iter().map(String::as_str).collect::<Vec<_>>(), "eth_getBlockByNumber", json!([format!("{:#x}", m.block), false]))
                .ok()
                .and_then(|b| hex_u64(&b["timestamp"]).ok())
                .unwrap_or(end_ts);
        }
        let scan = self.saved.src.get_mut(&id).expect("inserted");
        for m in found {
            let v = scan.msgs.entry(m.count).or_default();
            match v.iter_mut().find(|x| x.content == m.content) {
                Some(x) => x.seen = x.seen.max(m.seen),
                None => v.push(m),
            }
        }
        scan.next = end + 1;
        scan.safe_ts = end_ts;
        if stalled && self.every(format!("head-stall/{id}"), 3600) {
            self.alarm("head-stall", &format!("chain {id}: the safe head has not moved for over {} s", self.cfg.head_stall), out);
        }
        Ok(())
    }

    fn src_msgs(&self, src: u64, dest: u64, count: u64) -> Vec<SrcMsg> {
        self.saved.src.get(&src).and_then(|s| s.msgs.get(&count)).map(|v| v.iter().filter(|m| m.dest == dest).cloned().collect()).unwrap_or_default()
    }

    fn src_safe_ts(&self, src: u64) -> u64 {
        self.saved.src.get(&src).map_or(0, |s| s.safe_ts)
    }

    fn round_route(&mut self, r: &Route, out: &mut Round) -> Result<()> {
        let key = r.key();
        let (head, now) = {
            let evm = &self.chain(r.dst).evm;
            let b = call_failover(&[evm.url.as_str()], "eth_getBlockByNumber", json!(["latest", false]))?;
            (hex_u64(&b["number"])?, hex_u64(&b["timestamp"])?)
        };
        let from_block = self.chain(r.dst).from_block;
        let scan = self.saved.dst.entry(key.clone()).or_insert_with(|| DstScan { next: from_block, ..Default::default() });
        let (mut from, first_open) = (scan.next.max(from_block), scan.first_open);

        // 1. The inbox's events: what to alarm on, provisional roots to check, failed segments.
        while from <= head {
            let to = (from + self.cfg.log_span - 1).min(head);
            let logs = self.chain(r.dst).evm.logs(r.inbox, from, to)?;
            for l in logs {
                if l.topics.get(1) != Some(&B256::from(U256::from(r.route))) {
                    continue;
                }
                self.on_inbox_log(r, &l, out);
            }
            from = to + 1;
            self.saved.dst.get_mut(&key).expect("inserted").next = from;
        }

        // 2. Every segment from the first one still open: judge and act.
        let evm_count = view(&self.chain(r.dst).evm, r.inbox, IFrontInbox::segmentCountCall { route: r.route })?.saturating_to::<u64>();
        let mut new_first = None;
        for k in first_open..evm_count {
            let s = view(&self.chain(r.dst).evm, r.inbox, IFrontInbox::segmentCall { route: r.route, k: U256::from(k) })?;
            if s.status == ST_OPEN || s.status == ST_WRITTEN_OFF {
                new_first.get_or_insert(k);
            }
            if s.status == ST_FAILED {
                self.saved.dst.get_mut(&key).expect("inserted").owed.insert(k);
            }
            if s.status != ST_OPEN && s.status != ST_WRITTEN_OFF {
                continue;
            }
            out.checked += 1;
            let prov = view(&self.chain(r.dst).evm, r.inbox, IFrontInbox::provisionalCall { route: U256::from(r.route), leafCount: s.leafCount })?;
            let since = if prov.at == 0 { s.at } else { prov.at.min(s.at) };
            let msgs = self.src_msgs(r.src, r.dst, s.leafCount);
            let v = judge(&msgs, s.content, s.root, self.src_safe_ts(r.src), since, self.cfg.min_agree);
            if v == Verdict::SameRoot && self.once(format!("same-root/{key}/{k}")) {
                self.alarm("sums-differ", &format!("route {key} segment {k} at count {}: the source pushed the same root with other sums (the fronter's loss, not the p00l's)", s.leafCount), out);
            }
            if now.saturating_sub(s.at) > self.cfg.settle_stall && self.every(format!("settle-stall/{key}/{k}"), 86_400) {
                self.alarm("settle-stall", &format!("route {key} segment {k} at count {} unsettled {} h after its front", s.leafCount, now.saturating_sub(s.at) / 3600), out);
            }
            match decide(v, s.status, s.suspended, s.at, now, self.cfg.margin, self.cfg.fail_safe) {
                Act::Leave => out.honest += 1,
                Act::Wait => out.waiting += 1,
                Act::WriteOff(why) => {
                    if self.once(format!("forged-front/{key}/{k}")) {
                        self.alarm("forged-front", &format!("route {key} segment {k} at count {}: {why}; claims under it open at {}", s.leafCount, s.at + FRONTED_CLAIM_DELAY), out);
                    }
                    let data = calls::write_off(r.route, k);
                    match self.send(Some(r.dst), r.inbox, data, U256::ZERO, out) {
                        Ok(tx) => {
                            self.log(&format!("REVOKED route {key} segment {k} at count {}: written off ({why}), {} s after its front, {} s before its claims open; tx {tx}", s.leafCount, now.saturating_sub(s.at), (s.at + FRONTED_CLAIM_DELAY).saturating_sub(now)));
                            out.written_off.push((r.dst, r.route, k, tx));
                        }
                        Err(e) => {
                            out.failed += 1;
                            self.log(&format!("write-off of route {key} segment {k} failed: {}", short(&e)));
                        }
                    }
                    if v == Verdict::Conflict {
                        self.relay_honest(r, s.leafCount, out);
                    }
                }
            }
        }
        self.saved.dst.get_mut(&key).expect("inserted").first_open = new_first.unwrap_or(evm_count.max(first_open));

        // 3. RF-02: sweep failed segments' owed ranges as the canonical sums pass them.
        let owed: Vec<u64> = self.saved.dst[&key].owed.iter().copied().collect();
        if !owed.is_empty() {
            let mut minted = [0u128; 4];
            for (i, m) in minted.iter_mut().enumerate() {
                *m = view(&self.chain(r.dst).evm, r.inbox, IFrontInbox::mintedInCall { route: r.route, i: U256::from(i) })?;
            }
            for k in owed {
                let left = view(&self.chain(r.dst).evm, r.inbox, IFrontInbox::owedOfCall { route: r.route, k: U256::from(k) })?;
                if left.iter().all(|x| *x == 0) {
                    self.saved.dst.get_mut(&key).expect("inserted").owed.remove(&k);
                    continue;
                }
                let s = view(&self.chain(r.dst).evm, r.inbox, IFrontInbox::segmentCall { route: r.route, k: U256::from(k) })?;
                if !sweep_due(&s.base, &s.delta, &left, &minted) {
                    continue;
                }
                let data = calls::sweep(r.route, k);
                match self.send(Some(r.dst), r.inbox, data, U256::ZERO, out) {
                    Ok(tx) => {
                        out.swept += 1;
                        self.log(&format!("swept route {key} failed segment {k}'s owed range to the p00l; tx {tx}"));
                    }
                    Err(e) => self.log(&format!("sweep of route {key} segment {k} failed: {}", short(&e))),
                }
            }
        }

        // 4. Pushed counts: the watcher's own proof relayed (dual proof), then the ones not relayed in
        //    time (OP sources only).
        if self.spokes[&r.src].l2ToL1Kind == L2_OP {
            let st = view(&self.chain(r.dst).evm, r.inbox, IFrontInbox::stateOfCall { route: r.route })?;
            let fresh: Vec<SrcMsg> = self.saved.src.get(&r.src).map(|s| s.msgs.values().flatten().filter(|m| m.dest == r.dst && m.count > st.leafCount).cloned().collect()).unwrap_or_default();
            for h in &fresh {
                // Only a count the source backs with one content (a second one is a conflict to judge).
                if self.src_msgs(r.src, r.dst, h.count).iter().all(|x| x.content == h.content) {
                    self.relay_own(r, h, out);
                }
            }
            let pending: Vec<(u64, u64)> = self
                .saved
                .src
                .get(&r.src)
                .map(|s| s.msgs.values().flatten().filter(|m| m.dest == r.dst && m.count > st.leafCount && m.count > st.frontedCount).map(|m| (m.count, m.ts)).collect())
                .unwrap_or_default();
            for (count, ts) in pending {
                if self.cfg.relay_stall == 0 || now.saturating_sub(ts) <= self.cfg.relay_stall || self.saved.said.contains_key(&format!("relay-stall/{key}/{count}")) {
                    continue;
                }
                let p = view(&self.chain(r.dst).evm, r.inbox, IFrontInbox::provisionalCall { route: U256::from(r.route), leafCount: count })?;
                if p.at == 0 && self.once(format!("relay-stall/{key}/{count}")) {
                    self.alarm("relay-stall", &format!("route {key}: count {count} pushed {} min ago has no provisional root (prove and relay it)", now.saturating_sub(ts) / 60), out);
                }
            }
            // The source messages below the accepted count are settled history: drop their calldata.
            if let Some(s) = self.saved.src.get_mut(&r.src) {
                for v in s.msgs.range_mut(..=st.leafCount).map(|(_, v)| v) {
                    for m in v.iter_mut().filter(|m| m.dest == r.dst) {
                        m.data.clear();
                    }
                }
            }
        }
        Ok(())
    }

    fn on_inbox_log(&mut self, r: &Route, l: &Log, out: &mut Round) {
        let key = r.key();
        let t = l.topics.iter().copied();
        let Some(t0) = l.topics.first() else { return };
        match *t0 {
            IFrontInbox::ProvisionalStored::SIGNATURE_HASH => {
                let Ok(e) = IFrontInbox::ProvisionalStored::decode_raw_log(t, &l.data) else { return };
                // The root is not in the event: a stored provisional that the source contradicts is
                // judged on its content alone (a same-root case shows as a conflict here, and is
                // judged again by root once fronted).
                let msgs = self.src_msgs(r.src, r.dst, e.leafCount);
                let v = judge(&msgs, e.content, U256::MAX, self.src_safe_ts(r.src), 0, self.cfg.min_agree);
                if matches!(v, Verdict::Conflict) && self.once(format!("forged-provisional/{key}/{}", e.leafCount)) {
                    self.alarm("forged-provisional", &format!("route {key}: a listed prover's provisional root at count {} is not the source's (stored, not fronted yet)", e.leafCount), out);
                    self.relay_honest(r, e.leafCount, out);
                }
            }
            IFrontInbox::ProvisionalConflict::SIGNATURE_HASH => {
                if let Ok(e) = IFrontInbox::ProvisionalConflict::decode_raw_log(t, &l.data)
                    && self.once(format!("conflict/{key}/{}", e.leafCount))
                {
                    self.alarm("conflict", &format!("route {key}: two contents at count {} (the count cannot be fronted)", e.leafCount), out);
                }
            }
            IFrontInbox::ProvisionalIgnored::SIGNATURE_HASH => {
                if let Ok(e) = IFrontInbox::ProvisionalIgnored::decode_raw_log(t, &l.data)
                    && self.once(format!("stranger/{key}/{}/{}", e.leafCount, l.tx))
                {
                    self.alarm("stranger-proof", &format!("route {key}: an unlisted prover's root at count {} was relayed (ignored by the inbox)", e.leafCount), out);
                }
            }
            IFrontInbox::SegmentSuspended::SIGNATURE_HASH => {
                if let Ok(e) = IFrontInbox::SegmentSuspended::decode_raw_log(t, &l.data)
                    && self.once(format!("suspended/{key}/{}", e.segment))
                {
                    self.alarm("suspended", &format!("route {key} segment {}: a conflicting proof suspended it (root revoked)", e.segment), out);
                }
            }
            IFrontInbox::SegmentFailed::SIGNATURE_HASH => {
                if let Ok(e) = IFrontInbox::SegmentFailed::decode_raw_log(t, &l.data) {
                    let k: u64 = e.segment.saturating_to();
                    self.saved.dst.entry(key.clone()).or_default().owed.insert(k);
                    if self.once(format!("failed/{key}/{k}")) {
                        self.alarm("segment-failed", &format!("route {key} segment {k}: failed (the canonical root differs or contradicts it, or a kill; the fronter's loss; its range goes to the p00l)"), out);
                    }
                }
            }
            IFrontInbox::SegmentWrittenOff::SIGNATURE_HASH => {
                if let Ok(e) = IFrontInbox::SegmentWrittenOff::decode_raw_log(t, &l.data)
                    && self.once(format!("written-off/{key}/{}", e.segment))
                {
                    let by = if e.by == self.me { "this watcher" } else if self.listed[&r.dst].contains(&e.by) { "a listed key" } else { "anyone after 14 days" };
                    self.log(&format!("route {key} segment {} written off by {by}", e.segment));
                }
            }
            IFrontInbox::Fronted::SIGNATURE_HASH => {
                if let Ok(e) = IFrontInbox::Fronted::decode_raw_log(t, &l.data) {
                    self.log(&format!("route {key} segment {} fronted at count {}: checking it against the source", e.segment, e.leafCount));
                }
            }
            _ => {}
        }
    }

    /// Relays the source's message at `count` through the hub when a listed key proved it on the
    /// source's portal (it records a conflict at that count: a stored forged root cannot be fronted,
    /// a fronted one is suspended). Once per count.
    fn relay_honest(&mut self, r: &Route, count: u64, out: &mut Round) {
        let key = r.key();
        if !self.cfg.relay || !self.once(format!("relay/{key}/{count}")) {
            return;
        }
        let Some(h) = self.src_msgs(r.src, r.dst, count).into_iter().find(|m| m.seen >= self.cfg.min_agree && !m.data.is_empty()) else {
            self.log(&format!("route {key} count {count}: no source message to relay"));
            return;
        };
        let mut provers = vec![self.me];
        provers.extend(self.listed[&r.dst].iter().copied().filter(|a| *a != Address::ZERO && *a != self.me));
        let wh = withdrawal_hash(h.nonce, self.spokes[&r.src].outbox, self.hub, U256::ZERO, h.gas_limit, &h.data);
        let Some(prover) = provers.into_iter().find(|p| self.proven_by(r.src, wh, *p)) else {
            self.alarm("no-proof", &format!("route {key} count {count}: no listed key has proven the source's message; the write-off is the only revocation"), out);
            return;
        };
        if let Ok(tx) = self.relay_proof(r, &h, prover, out) {
            out.relayed += 1;
            self.log(&format!("relayed the source's root at count {count} for route {key} (proven by a listed key): tx {tx}"));
        }
    }

    /// Whether `prover` proved withdrawal `wh` on `src`'s portal.
    fn proven_by(&self, src: u64, wh: B256, prover: Address) -> bool {
        view(&self.l1, self.spokes[&src].l1Receiver, IFrontPortal::provenWithdrawalsCall { withdrawalHash: wh, proofSubmitter: prover }).is_ok_and(|x| x.disputeGameProxy != Address::ZERO)
    }

    /// Review 2's dual proof: the watcher relays its own proof of every pushed count the source
    /// backs (each once). It proves the count first: on the local mocked portal with
    /// `FRONT_WATCH_MOCK_GAME`, else on the source's real OP portal ([`Watcher::prove_real`]); a count
    /// with no game to prove against yet waits (and the relay-stall alarm says so).
    fn relay_own(&mut self, r: &Route, h: &SrcMsg, out: &mut Round) {
        let key = r.key();
        let done = format!("own-relay/{key}/{}", h.count);
        if !self.cfg.relay_own || self.saved.said.contains_key(&done) || h.seen < self.cfg.min_agree || h.data.is_empty() {
            return;
        }
        let src = self.spokes[&r.src].clone();
        let wh = withdrawal_hash(h.nonce, src.outbox, self.hub, U256::ZERO, h.gas_limit, &h.data);
        if let Some(game) = self.cfg.mock_game {
            if !self.proven_by(r.src, wh, self.me) {
                let data = calls::prove_mock(h.nonce, src.outbox, self.hub, h.gas_limit, h.data.clone(), game);
                if let Err(e) = self.send(None, src.l1Receiver, data, U256::ZERO, out) {
                    self.log(&format!("mock prove of route {key} count {} failed: {}", h.count, short(&e)));
                    return;
                }
            }
        } else {
            match self.own_proof(r.src, wh) {
                OwnProof::Good => {}
                OwnProof::Unknown => return,
                p => {
                    if p == OwnProof::BadGame && self.once(format!("bad-game/{key}/{}/{wh}", h.count)) {
                        self.alarm("bad-game", &format!("route {key} count {}: the game the watcher proved against is no longer proper or respected, or lost: proving again", h.count), out);
                        self.saved.proves.remove(&format!("{}/{}/{wh}", r.src, h.count));
                    }
                    let res = self.prove_real(r, h, wh, None, out);
                    // Not proven and no prove of ours in flight: the fast game poll takes it.
                    let pkey = format!("{}/{}/{wh}", r.src, h.count);
                    let in_flight = self.saved.proves.get(&pkey).is_some_and(|p| wall().saturating_sub(p.at) < self.cfg.prove_retry);
                    if !matches!(res, Ok(true)) && !in_flight {
                        self.awaiting.insert((key.clone(), h.count), (r.clone(), h.clone(), wh));
                    }
                    match res {
                        Ok(true) if self.cfg.dry || self.own_proof(r.src, wh) == OwnProof::Good => {}
                        Ok(_) => return,
                        Err(e) => {
                            if self.every(format!("prove-err/{key}/{}", h.count), 300) {
                                self.log(&format!("prove of route {key} count {} not sent: {}", h.count, short(&e)));
                            }
                            return;
                        }
                    }
                }
            }
        }
        match self.relay_proof(r, h, self.me, out) {
            Ok(tx) => {
                self.saved.said.insert(done, wall());
                if let Some(p) = self.saved.prefetch.get_mut(&r.src) {
                    p.forget(wh);
                }
                out.own_relayed.push((r.dst, h.count, h.ts, tx));
                self.log(&format!("relayed the watcher's own proof of route {key} count {} ({} s after its push): tx {tx}", h.count, wall().saturating_sub(h.ts)));
            }
            Err(e) => self.log(&format!("own relay of route {key} count {} failed: {}", h.count, short(&e))),
        }
    }

    /// The source's portal wiring, read once.
    fn portal(&mut self, src: u64) -> Result<PortalInfo> {
        if let Some(p) = self.portals.get(&src) {
            return Ok(*p);
        }
        let p = portal_info(&self.l1, self.spokes[&src].l1Receiver)?;
        self.log(&format!("chain {src}'s portal {:#x}: registry {:#x}, factory {:#x}, respected game type {}", p.portal, p.asr, p.factory, p.game_type));
        self.portals.insert(src, p);
        Ok(p)
    }

    /// Whether the watcher proved `wh` on `src`'s portal, against a game the portal would still take
    /// (the hub's `relayProven` makes the same checks; reading them first spares a reverted relay).
    fn own_proof(&mut self, src: u64, wh: B256) -> OwnProof {
        let portal = self.spokes[&src].l1Receiver;
        let Ok(p) = view(&self.l1, portal, IFrontPortal::provenWithdrawalsCall { withdrawalHash: wh, proofSubmitter: self.me }) else { return OwnProof::Unknown };
        if p.disputeGameProxy == Address::ZERO {
            return OwnProof::None;
        }
        let Ok(info) = self.portal(src) else { return OwnProof::Unknown };
        let g = p.disputeGameProxy;
        let proper = view(&self.l1, info.asr, IAnchorStateRegistry::isGameProperCall { game: g });
        let respected = view(&self.l1, info.asr, IAnchorStateRegistry::isGameRespectedCall { game: g });
        let status = view(&self.l1, g, IDisputeGame::statusCall {});
        match (proper, respected, status) {
            (Ok(true), Ok(true), Ok(s)) if s != CHALLENGER_WINS => OwnProof::Good,
            (Ok(_), Ok(_), Ok(_)) => OwnProof::BadGame,
            _ => OwnProof::Unknown,
        }
    }

    /// The real OP portal's prove step (mc_live.py's `s_prove`, ported): the newest game of the
    /// respected type covering the message's L2 block that the registry calls proper and respected
    /// and that has not lost; `eth_getProof` of the passer's slot at its L2 block (on
    /// `FRONT_WATCH_PROOF_RPC_<id>`, every one at once, each call within
    /// `FRONT_WATCH_PROOF_TIMEOUT_SECS`: a proof RPC keeps a short window of state, so each new game
    /// is tried the moment it appears, [`Watcher::prove_poll`]); the output root checked against the
    /// game's root claim; the call simulated from the watcher's key; then sent, within the hourly cap
    /// and the budget. The first attempt walks the newest `FRONT_WATCH_GAME_SCAN` games; later ones
    /// only the games created since (head reads, the proof, then the registry's checks). A game the
    /// proof RPC no longer serves (range), or that fails otherwise, is missed: the next attempt waits
    /// for a new game; a timeout may be tried again. `count`: the `gameCount` just read, if any.
    /// `Ok(true)`: sent (or printed, dry); `Ok(false)`: nothing to do yet.
    fn prove_real(&mut self, r: &Route, h: &SrcMsg, wh: B256, count: Option<u64>, out: &mut Round) -> Result<bool> {
        let key = r.key();
        let pkey = format!("{}/{}/{wh}", r.src, h.count);
        let now = wall();
        if let Some(p) = self.saved.proves.get(&pkey)
            && now.saturating_sub(p.at) < self.cfg.prove_retry
        {
            return Ok(false); // sent: waiting for the portal to show it
        }
        let info = self.portal(r.src)?;
        let count: u64 = match count {
            Some(c) => c,
            None => view(&self.l1, info.factory, IDisputeGameFactory::gameCountCall {})?.saturating_to(),
        };
        let tkey = (r.src, h.count);
        let seen = self.game_tried.get(&tkey).copied();
        if seen == Some(count) {
            return Ok(false); // no new game since the last missed one
        }
        let tx = WithdrawalTransaction { nonce: h.nonce, sender: self.spokes[&r.src].outbox, target: self.hub, value: U256::ZERO, gasLimit: h.gas_limit, data: h.data.clone().into() };
        if let Some(plan) = self.stored_plan(r, &info, &tx, h, wh, seen, count, out) {
            return self.send_prove(r, h, &info, plan, "the proof prefetched at its predicted block", tkey, count, pkey, now, out);
        }
        let (game, notes) = match seen {
            Some(s) if s < count => (newest_new_game(&self.l1, &info, s, count)?, vec![]),
            _ => find_game(&self.l1, &info, h.block, count, self.cfg.game_scan)?,
        };
        let Some(game) = game else {
            self.game_tried.insert(tkey, count);
            if self.every(format!("no-game/{key}/{}", h.count), 1800) {
                self.log(&format!("route {key} count {} (L2 block {}): no game to prove against yet ({} games; {})", h.count, h.block, count, notes.join("; ")));
            }
            return Ok(false);
        };
        let (proof_urls, passer) = {
            let c = self.chain(r.src);
            (c.proof_urls.clone(), c.passer)
        };
        let index = game.index;
        let plan = match prove_game(&self.l1, &info, game, &tx, h.block, &proof_urls, passer, Duration::from_secs(self.cfg.proof_timeout)) {
            Ok(p) => p,
            Err(e) => {
                let o = classify_proof_err(&e);
                if o != ProofOutcome::Timeout {
                    self.game_tried.insert(tkey, count); // missed: wait for the next game
                }
                if format!("{e:#}").contains("root mismatch") && self.once(format!("root-mismatch/{}/{index}", r.src)) {
                    self.alarm("root-mismatch", &format!("chain {}: {}", r.src, short(&e)), out);
                }
                return Err(e.context(format!("game #{index}: {}", o.as_str())));
            }
        };
        self.send_prove(r, h, &info, plan, "the proof fetched at the game", tkey, count, pkey, now, out)
    }

    /// The end of [`Watcher::prove_real`]: the portal's `eth_call` of the exact prove from the
    /// watcher's key, then the send (printed, dry) and its record.
    #[allow(clippy::too_many_arguments)]
    fn send_prove(&mut self, r: &Route, h: &SrcMsg, info: &PortalInfo, plan: ProvePlan, via: &str, tkey: (u64, u64), count: u64, pkey: String, now: u64, out: &mut Round) -> Result<bool> {
        let key = r.key();
        let index = plan.game.index;
        let fetched = wall().saturating_sub(plan.game.created);
        // The portal's own verdict on the exact call, from the watcher's key.
        if let Err(e) = self.l1.call(info.portal, plan.calldata.clone()) {
            self.game_tried.insert(tkey, count);
            bail!("game #{index}: proveWithdrawalTransaction reverts in eth_call: {}", short(&e));
        }
        let l2_block = plan.game.l2_block.unwrap_or_default();
        self.log(&format!("proving route {key} count {} on chain {}'s portal against game #{index} (L2 block {l2_block}, root claim checked; {via}, ready {fetched} s after the game's creation)", h.count, r.src));
        let sent = self.send(None, info.portal, plan.calldata, U256::ZERO, out);
        if self.cfg.dry {
            return Ok(true);
        }
        let tx = sent?;
        self.saved.proves.insert(pkey, ProveRec { game: index, tx, at: now });
        self.log(&format!("proved route {key} count {} against game #{index} ({} s after its push): tx {tx}", h.count, now.saturating_sub(h.ts)));
        Ok(true)
    }

    /// `relayProven` of source message `h`, proven by `prover`, with the destination's L1 → L2 value.
    fn relay_proof(&mut self, r: &Route, h: &SrcMsg, prover: Address, out: &mut Round) -> Result<B256> {
        let key = r.key();
        let count = h.count;
        let m = h.msg().context("undecodable source message")?;
        let dst = self.spokes[&r.dst].clone();
        let gas = self.cfg.relay_l2_gas.max(dst.minGas);
        let (mut sub, mut fee, mut value) = (U256::ZERO, U256::ZERO, U256::ZERO);
        if dst.l1ToL2Kind == L1L2_ARB_INBOX {
            let inner = calls::receive_provisional(m.clone(), prover);
            let l1_base = self.l1.base_fee().unwrap_or(1_000_000_000);
            let s = view(&self.l1, dst.l1ToL2Messenger, IArbInboxFee::calculateRetryableSubmissionFeeCall { dataLength: U256::from(inner.len()), baseFee: U256::from(3 * l1_base) })
                .with_context(|| format!("route {key} count {count}: the retryable's submission fee"))?;
            let l2_base = self.chain(r.dst).evm.base_fee().unwrap_or(100_000_000);
            sub = s;
            fee = U256::from(self.cfg.arb_max_fee.max(2 * l2_base));
            value = sub + U256::from(gas) * fee;
        }
        let data = calls::relay_proven(m, h.nonce, h.gas_limit, prover, gas, sub, fee);
        let hub = self.hub;
        let r = self.send(None, hub, data, value, out);
        if let Err(e) = &r {
            self.log(&format!("relay of route {key} count {count} failed: {}", short(e)));
        }
        r
    }
}

/// `eth_getLogs` with topics (null = any), on one RPC.
pub(crate) fn get_logs(url: &str, address: Address, topics: &[Option<B256>], from: u64, to: u64) -> Result<Vec<Log>> {
    let t: Vec<Value> = topics.iter().map(|x| x.map_or(Value::Null, |b| json!(b))).collect();
    let v = call_failover(&[url], "eth_getLogs", json!([{"address": address, "topics": t, "fromBlock": format!("{from:#x}"), "toBlock": format!("{to:#x}")}]))?;
    let mut out = vec![];
    for l in v.as_array().context("logs")? {
        out.push(Log {
            address: l["address"].as_str().context("addr")?.parse()?,
            topics: l["topics"].as_array().context("topics")?.iter().map(|t| t.as_str().unwrap_or_default().parse()).collect::<Result<_, _>>()?,
            data: l["data"].as_str().context("data")?.parse::<Bytes>()?.to_vec(),
            block: hex_u64(&l["blockNumber"])?,
            tx: l["transactionHash"].as_str().unwrap_or_default().parse().unwrap_or_default(),
            index: hex_u64(&l["logIndex"]).unwrap_or(0),
        });
    }
    Ok(out)
}

// ------------------------------------------------------------------ the role

/// `FRONT_WATCH_CHAINS` = `ID=URL[|URL…],ID=URL…`: each spoke chain and its RPCs (the first sends).
pub fn parse_chains(s: &str) -> Result<Vec<(u64, Vec<String>)>> {
    let mut v = vec![];
    for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (id, urls) = part.split_once('=').with_context(|| format!("FRONT_WATCH_CHAINS: {part:?} is not ID=URL"))?;
        let urls: Vec<String> = urls.split('|').map(|u| u.trim().to_string()).filter(|u| !u.is_empty()).collect();
        anyhow::ensure!(!urls.is_empty(), "FRONT_WATCH_CHAINS: chain {id} has no RPC");
        v.push((id.trim().parse().with_context(|| format!("FRONT_WATCH_CHAINS: chain id {id:?}"))?, urls));
    }
    anyhow::ensure!(v.len() >= 2, "FRONT_WATCH_CHAINS: name both spokes");
    Ok(v)
}

/// The state file in the role's data directory.
pub fn state_path(dir: &Path) -> PathBuf {
    dir.join("front-watch.json")
}

/// The `front-watcher` role.
pub fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(2).collect();
    let dry = args.iter().any(|a| a == "--dry");
    if let Some(i) = args.iter().position(|a| a == "prove-watch") {
        anyhow::ensure!(dry, "`front-watcher prove-watch TX` is read-only: run it with --dry");
        let tx: B256 = args.get(i + 1).context("front-watcher --dry prove-watch L2_PUSH_TX [--games N]")?.parse().context("L2_PUSH_TX: a transaction hash")?;
        let games: u64 = match args.iter().position(|a| a == "--games") {
            Some(j) => args.get(j + 1).context("--games N")?.parse().context("--games: a whole number")?,
            None => 20,
        };
        anyhow::ensure!(games > 0, "--games must be over 0");
        return dry_prove_watch(tx, games);
    }
    if let Some(i) = args.iter().position(|a| a == "prove") {
        anyhow::ensure!(dry, "`front-watcher prove TX` is read-only: run it with --dry");
        let tx: B256 = args.get(i + 1).context("front-watcher --dry prove L2_PUSH_TX")?.parse().context("L2_PUSH_TX: a transaction hash")?;
        return dry_prove(tx);
    }
    let name = crate::env("NAME", "front-watcher");
    let dir = crate::datalock::data_dir(&name);
    let dry_from = dry_from()?;
    if !dry {
        crate::Access::current().take(&dir, |m| crate::log_line(&name, &m))?;
        std::env::var("KEYSTORE").ok().filter(|k| !k.trim().is_empty()).context("the front watcher signs with its own keystore only: set KEYSTORE (and KEYSTORE_PASSWORD_FILE); no dev account")?;
    }
    let mut cfg = Config::from_env()?;
    cfg.dry = dry;
    let budget = if dry { None } else { crate::budget::Budget::from_env(false)?.map(std::sync::Arc::new) };
    let signer = || -> Result<crate::rpc::Signer> {
        if dry {
            return Ok(crate::rpc::Signer::ReadOnly(dry_from));
        }
        match crate::signer_from_env("front-watcher")? {
            s @ crate::rpc::Signer::Key(_) => Ok(s),
            _ => bail!("KEYSTORE: not a keystore signer"),
        }
    };
    let l1_url = std::env::var("FRONT_WATCH_L1_RPC").context("set FRONT_WATCH_L1_RPC (the hub chain)")?;
    let hub: Address = std::env::var("FRONT_WATCH_HUB").context("set FRONT_WATCH_HUB (the next version's P00lHubL1F)")?.trim().parse().context("FRONT_WATCH_HUB")?;
    let mut l1 = Evm::new(l1_url, signer()?)?;
    l1.budget = budget.clone();
    let mut chains = vec![];
    let all_local = LOCAL_CHAINS.contains(&l1.chain_id()?);
    let mut local = all_local;
    for (id, urls) in parse_chains(&std::env::var("FRONT_WATCH_CHAINS").context("set FRONT_WATCH_CHAINS (ID=URL[|URL],ID=URL)")?)? {
        local &= LOCAL_CHAINS.contains(&id);
        let mut evm = Evm::new(urls[0].clone(), signer()?)?;
        evm.budget = budget.clone();
        let passer = match std::env::var(format!("FRONT_WATCH_PASSER_{id}")) {
            Ok(p) if !p.trim().is_empty() => p.trim().parse().with_context(|| format!("FRONT_WATCH_PASSER_{id}"))?,
            _ => OP_PASSER,
        };
        let from_block = match std::env::var(format!("FRONT_WATCH_FROM_{id}")) {
            Ok(b) if !b.trim().is_empty() => b.trim().parse().with_context(|| format!("FRONT_WATCH_FROM_{id}"))?,
            _ if LOCAL_CHAINS.contains(&id) => 0,
            _ => bail!("set FRONT_WATCH_FROM_{id}: the next version's deployment block on chain {id} (every push since must be read)"),
        };
        let proof_urls = match std::env::var(format!("FRONT_WATCH_PROOF_RPC_{id}")) {
            Ok(p) if !p.trim().is_empty() => p.split('|').map(|u| u.trim().to_string()).filter(|u| !u.is_empty()).collect(),
            _ => urls.clone(),
        };
        chains.push(Chain { id, evm, urls, passer, proof_urls, from_block });
    }
    anyhow::ensure!(dry || budget.is_some() || local, "the front watcher pays gas: set its spend budget (BUDGET_GAS_ETH, BUDGET_TZZEC=0, BUDGET_TAZ=0 and BUDGET_LEDGER) off the local chains");
    anyhow::ensure!(cfg.mock_game.is_none() || local, "FRONT_WATCH_MOCK_GAME proves on a mocked portal: local anvils only");
    let mut w = Watcher::new(cfg, l1, hub, chains, state_path(&dir), &name)?;
    if dry {
        // One read-only round: every send it would make is printed, the state file is untouched.
        crate::log_line(&name, &format!("front watcher DRY round as {:#x} (listed as the watcher everywhere: {}): reads only", w.me(), w.listed_everywhere()));
        let r = w.round();
        println!("FRONT_WATCH_DRY {}", json!({"checked": r.checked, "honest": r.honest, "waiting": r.waiting, "failed": r.failed, "alarms": r.alarms}));
        return Ok(());
    }
    if !w.listed_everywhere() && !w.cfg.alert_only {
        bail!("the watcher key {:#x} is not the watcher (`watcher()`) of every inbox: its proofs and kills would not count; deploy with it, or set FRONT_WATCH_ALERT_ONLY=1", w.me());
    }
    if w.is_a_fronter() {
        crate::log_line(&name, "WARNING the watcher key is also a fronter's: the next inbox refuses that (RF2-02); the watcher must be independent of the fronter (DESIGN-root-fronting §15)");
    }
    crate::log_line(
        &name,
        &format!(
            "front watcher: {} route(s) on {} chain(s), a round every {} s, write-off margin {} s before the 2 h claim age, fail-safe {}, relay {}, at most {} sends an hour{}{}",
            w.routes().len(),
            w.chains.len(),
            w.cfg.interval,
            w.cfg.margin,
            if w.cfg.fail_safe { "on" } else { "off" },
            if w.cfg.relay { "on" } else { "off" },
            w.cfg.max_tx_hour,
            if w.cfg.alert_only { "; ALERT ONLY" } else { "" },
            budget.as_ref().map(|b| format!("; budget {}", b.summary())).unwrap_or_default()
        ),
    );
    loop {
        if crate::stop::requested() {
            return Ok(());
        }
        let r = w.round();
        if !r.written_off.is_empty() || r.relayed > 0 || r.swept > 0 || r.failed > 0 || r.alarms > 0 {
            crate::log_line(
                &name,
                &format!(
                    "round: {} open checked ({} backed by the source, {} waiting), {} written off, {} relayed, {} swept, {} alarms, {} failed{}",
                    r.checked,
                    r.honest,
                    r.waiting,
                    r.written_off.len(),
                    r.relayed,
                    r.swept,
                    r.alarms,
                    r.failed,
                    budget.as_ref().map(|b| format!("; budget {}", b.summary())).unwrap_or_default()
                ),
            );
        }
        let poll = Duration::from_secs(w.cfg.game_poll);
        let mut next_poll = std::time::Instant::now() + poll;
        let head_poll = Duration::from_secs(w.cfg.prefetch.poll);
        let mut next_head = std::time::Instant::now() + head_poll;
        for _ in 0..w.cfg.interval * 10 {
            if crate::stop::requested() {
                return Ok(());
            }
            if w.awaiting_proof() && std::time::Instant::now() >= next_poll {
                let p = w.prove_poll();
                if !p.own_relayed.is_empty() || p.failed > 0 || p.alarms > 0 {
                    crate::log_line(&name, &format!("fast game poll: {} own proof(s) relayed, {} alarms, {} failed", p.own_relayed.len(), p.alarms, p.failed));
                }
                next_poll = std::time::Instant::now() + poll;
            }
            if w.awaiting_proof() && std::time::Instant::now() >= next_head {
                let p = w.prefetch_poll();
                if p.alarms > 0 {
                    crate::log_line(&name, &format!("prefetch: {} alarms", p.alarms));
                }
                next_head = std::time::Instant::now() + head_poll;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// The address a dry run reads and simulates as (`FRONT_WATCH_FROM`; default 0x…dEaD: a prove
/// simulates the same from any sender, a relay of the watcher's own proof needs the watcher's).
fn dry_from() -> Result<Address> {
    match std::env::var("FRONT_WATCH_FROM") {
        Ok(a) if !a.trim().is_empty() => a.trim().parse().context("FRONT_WATCH_FROM"),
        _ => Ok(address!("000000000000000000000000000000000000dEaD")),
    }
}

/// What the read-only prove modes read first: the L1 handle, the portal's wiring, the withdrawals
/// the L2 transaction passed and their L2 block, the proof RPCs and the limits.
struct DrySetup {
    l1: Evm,
    portal: Address,
    info: PortalInfo,
    block: u64,
    wds: Vec<(B256, WithdrawalTransaction)>,
    proof_urls: Vec<String>,
    scan: u64,
    proof_timeout: Duration,
    game_poll: u64,
    /// The L2 RPC (its head paces the prefetch).
    l2_url: String,
    prefetch: PrefetchCfg,
}

/// Settings: FRONT_WATCH_L1_RPC, FRONT_WATCH_SRC_RPC (the L2), FRONT_WATCH_PROOF_RPC (`|`-separated;
/// default the L2's), FRONT_WATCH_PORTAL, FRONT_WATCH_FROM, FRONT_WATCH_GAME_SCAN,
/// FRONT_WATCH_PROOF_TIMEOUT_SECS, FRONT_WATCH_GAME_POLL_SECS, FRONT_WATCH_PREFETCH_*.
fn dry_setup(tx: B256) -> Result<DrySetup> {
    let var = |k: &str| std::env::var(k).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    let d = Config::default();
    let num = |k: &str, v: u64| -> Result<u64> { var(k).map(|w| w.parse::<u64>()).transpose().with_context(|| format!("{k}: a whole number")).map(|x| x.unwrap_or(v)) };
    let l1_url = var("FRONT_WATCH_L1_RPC").context("set FRONT_WATCH_L1_RPC (the portal's chain)")?;
    let l2_url = var("FRONT_WATCH_SRC_RPC").context("set FRONT_WATCH_SRC_RPC (the OP L2 that pushed)")?;
    let proof_urls: Vec<String> = var("FRONT_WATCH_PROOF_RPC").map(|p| p.split('|').map(|u| u.trim().to_string()).filter(|u| !u.is_empty()).collect()).unwrap_or_else(|| vec![l2_url.clone()]);
    let portal: Address = var("FRONT_WATCH_PORTAL").context("set FRONT_WATCH_PORTAL (the source's OptimismPortal proxy)")?.parse().context("FRONT_WATCH_PORTAL")?;
    let scan = num("FRONT_WATCH_GAME_SCAN", d.game_scan)?.max(1);
    let proof_timeout = Duration::from_secs(num("FRONT_WATCH_PROOF_TIMEOUT_SECS", d.proof_timeout)?.max(1));
    let game_poll = num("FRONT_WATCH_GAME_POLL_SECS", d.game_poll)?.max(1);
    let prefetch = Config::from_env()?.prefetch;
    let l1 = Evm::new(l1_url, crate::rpc::Signer::ReadOnly(dry_from()?))?;
    let rc = call_failover(&[l2_url.as_str()], "eth_getTransactionReceipt", json!([tx]))?;
    anyhow::ensure!(!rc.is_null(), "no receipt for {tx} on FRONT_WATCH_SRC_RPC");
    let block = hex_u64(&rc["blockNumber"])?;
    let mut wds = vec![];
    for l in rc["logs"].as_array().context("receipt logs")? {
        let addr: Address = l["address"].as_str().unwrap_or_default().parse().unwrap_or_default();
        let topics: Vec<B256> = l["topics"].as_array().into_iter().flatten().filter_map(|t| t.as_str()?.parse().ok()).collect();
        if addr != OP_PASSER || topics.first() != Some(&MessagePassed::SIGNATURE_HASH) {
            continue;
        }
        let data = l["data"].as_str().unwrap_or_default().parse::<Bytes>()?;
        let e = MessagePassed::decode_raw_log(topics.iter().copied(), &data)?;
        let wh = withdrawal_hash(e.nonce, e.sender, e.target, e.value, e.gasLimit, &e.data);
        anyhow::ensure!(wh == e.withdrawalHash, "the passer's withdrawal hash {} is not the hash of its fields {wh}", e.withdrawalHash);
        wds.push((wh, WithdrawalTransaction { nonce: e.nonce, sender: e.sender, target: e.target, value: e.value, gasLimit: e.gasLimit, data: e.data }));
    }
    anyhow::ensure!(!wds.is_empty(), "no MessagePassed of the passer in {tx}");
    let info = portal_info(&l1, portal)?;
    Ok(DrySetup { l1, portal, info, block, wds, proof_urls, scan, proof_timeout, game_poll, l2_url, prefetch })
}

/// Sleeps `secs`, waking for a stop request (`true`: stop).
fn nap(secs: u64) -> bool {
    for _ in 0..secs * 10 {
        if crate::stop::requested() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

/// `front-watcher --dry prove L2_PUSH_TX`: the prove step alone, read only, for any OP withdrawal
/// (no next-version hub needed, so it runs against the deployed pilot's pushes). Reads the
/// passer's `MessagePassed` in the L2 receipt, the portal's wiring, then polls `gameCount` every
/// `FRONT_WATCH_GAME_POLL_SECS` (default 5) for up to `FRONT_WATCH_DRY_WAIT` s (default 0: one try)
/// until a game takes a proof the proof RPC still serves; prints the game, the output root, the
/// `eth_call` verdict and the calldata (`FRONT_WATCH_DRY {json}`), sends nothing. Settings: [`dry_setup`].
fn dry_prove(tx: B256) -> Result<()> {
    let DrySetup { l1, portal, info, block, wds, proof_urls, scan, proof_timeout, game_poll, .. } = dry_setup(tx)?;
    let wait: u64 = std::env::var("FRONT_WATCH_DRY_WAIT").ok().filter(|w| !w.trim().is_empty()).map(|w| w.trim().parse()).transpose().context("FRONT_WATCH_DRY_WAIT: seconds")?.unwrap_or(0);
    println!("FRONT_WATCH_DRY {}", json!({"portal": portal, "registry": info.asr, "factory": info.factory, "respectedGameType": info.game_type, "l2Block": block, "withdrawals": wds.len()}));
    let deadline = wall() + wait;
    let mut left: Vec<(B256, WithdrawalTransaction)> = wds;
    let mut last = None;
    loop {
        let count: u64 = view(&l1, info.factory, IDisputeGameFactory::gameCountCall {})?.saturating_to();
        if last != Some(count) {
            last = Some(count);
            let mut still = vec![];
            for (wh, wd) in left {
                let attempt = (|| -> Result<ProvePlan> {
                    let (game, notes) = find_game(&l1, &info, block, count, scan)?;
                    let game = game.with_context(|| format!("no game to prove against among the newest {scan} of {count}: {}", notes.join("; ")))?;
                    prove_game(&l1, &info, game, &wd, block, &proof_urls, OP_PASSER, proof_timeout)
                })();
                match attempt {
                    Ok(plan) => {
                        let sim = match l1.call(portal, plan.calldata.clone()) {
                            Ok(_) => "ok".to_string(),
                            Err(e) => format!("reverts: {}", short(&e)),
                        };
                        println!(
                            "FRONT_WATCH_DRY {}",
                            json!({"withdrawalHash": wh, "slot": passer_slot(wh), "game": {"index": plan.game.index, "proxy": plan.game.proxy, "l2Block": plan.game.l2_block,
                                   "createdAt": plan.game.created, "rootClaim": plan.game.root_claim}, "outputRoot": plan.output_root, "ethCall": sim,
                                   "to": portal, "calldata": format!("0x{}", alloy_primitives::hex::encode(&plan.calldata))})
                        );
                    }
                    Err(e) => {
                        println!("FRONT_WATCH_DRY {}", json!({"withdrawalHash": wh, "gameCount": count, "outcome": classify_proof_err(&e).as_str(), "notYet": short(&e)}));
                        still.push((wh, wd));
                    }
                }
            }
            left = still;
            if left.is_empty() {
                return Ok(());
            }
        }
        if wall() >= deadline {
            bail!("{} withdrawal(s) without a proof by the deadline (a new game's L2 block is ~8,400 blocks (~27 min) behind the head: set FRONT_WATCH_DRY_WAIT to wait for the next game)", left.len());
        }
        if nap(game_poll) {
            return Ok(());
        }
    }
}

/// One game of a `prove-watch`: when it was created and seen, when its proof attempt ended, and how.
#[derive(Clone, Debug, PartialEq)]
pub struct WatchRow {
    pub game: u64,
    pub created_at: u64,
    pub seen_at: u64,
    pub fetched_at: u64,
    pub outcome: ProofOutcome,
    /// The portal's `eth_call` verdict on the proof (ok only).
    pub eth_call: Option<String>,
    pub why: Option<String>,
    /// What was prefetched at the game's L2 block: `hit` (a stored proof's output root is its
    /// claim: proven from it, no fetch at the game), `mismatch` (stored, another root: alarm, not
    /// used), `none` (nothing stored: the fetch at the game), `error` (stored and matching, but
    /// refused by a check).
    pub prefetch: &'static str,
}

impl WatchRow {
    pub fn secs_after_create(&self) -> u64 {
        self.fetched_at.saturating_sub(self.created_at)
    }

    pub fn to_json(&self) -> Value {
        json!({"game": self.game, "createdAt": self.created_at, "seenAt": self.seen_at, "fetchedAt": self.fetched_at,
               "secsAfterCreate": self.secs_after_create(), "outcome": self.outcome.as_str(), "ethCall": self.eth_call, "why": self.why,
               "prefetch": self.prefetch, "via": if self.prefetch == "hit" { "prefetch" } else { "game" }})
    }
}

/// The nearest-rank percentile `p` (0–100) of `v` (sorted here); `None` when empty.
pub fn percentile(v: &[u64], p: u64) -> Option<u64> {
    if v.is_empty() {
        return None;
    }
    let mut s = v.to_vec();
    s.sort_unstable();
    let rank = (p * s.len() as u64).div_ceil(100).max(1) as usize;
    Some(s[rank.min(s.len()) - 1])
}

/// A `prove-watch`'s summary line: games tried, proofs built, the hit rate, and the 50th and 90th
/// percentiles of `secsAfterCreate` over the games whose proof was built (the time the window
/// left), plus how the others ended.
pub fn watch_summary(rows: &[WatchRow]) -> Value {
    let ok: Vec<u64> = rows.iter().filter(|r| r.outcome == ProofOutcome::Ok).map(WatchRow::secs_after_create).collect();
    let n = |o: ProofOutcome| rows.iter().filter(|r| r.outcome == o).count();
    let hit = if rows.is_empty() { 0.0 } else { (ok.len() as f64 / rows.len() as f64 * 1000.0).round() / 1000.0 };
    let pre = |k: &str| rows.iter().filter(|r| r.prefetch == k).count();
    let pre_hit = if rows.is_empty() { 0.0 } else { (pre("hit") as f64 / rows.len() as f64 * 1000.0).round() / 1000.0 };
    json!({"games": rows.len(), "ok": ok.len(), "hitRate": hit, "p50SecsAfterCreate": percentile(&ok, 50), "p90SecsAfterCreate": percentile(&ok, 90),
           "timeout": n(ProofOutcome::Timeout), "range": n(ProofOutcome::Range), "error": n(ProofOutcome::Error),
           "prefetchHit": pre("hit"), "prefetchMismatch": pre("mismatch"), "prefetchNone": pre("none"), "prefetchError": pre("error"), "prefetchHitRate": pre_hit})
}

/// `front-watcher --dry prove-watch L2_PUSH_TX --games N`: the hit-rate measurement. At start
/// the proposal cadence is learned from the last `FRONT_WATCH_PREFETCH_GAMES` games; then, every
/// `FRONT_WATCH_GAME_POLL_SECS`, the L2 head is read and the proof fetched at each predicted block
/// it has passed (the watcher's prefetch, [`Prefetcher`]; one `{"prefetch": …}` line each), and
/// `gameCount` is read. For each of the next `N` games of the respected type (default 20), the
/// moment it shows: the stored proof at its L2 block if one matches its root claim (`prefetch:
/// hit`, the checks and the portal's `eth_call`, no fetch), else the fetch at the game (head
/// reads, the proof from every proof RPC at once checked against the claim, the checks, the
/// `eth_call`). A stored proof the game does not claim is an alarm (`prefetch: mismatch`, never
/// used). One JSON line a game, then a summary line ([`watch_summary`]); a game that breaks the
/// cadence is an alarm and stops the prefetch until the pattern holds. Read only: no key, no state
/// file, nothing sent. The first withdrawal of the transaction is the one proven. Settings:
/// [`dry_setup`].
fn dry_prove_watch(tx: B256, games: u64) -> Result<()> {
    let DrySetup { l1, portal, info, block, wds, proof_urls, proof_timeout, game_poll, l2_url, prefetch: pc, .. } = dry_setup(tx)?;
    let (wh, wd) = wds[0].clone();
    let count_now = || -> Result<u64> { Ok(view(&l1, info.factory, IDisputeGameFactory::gameCountCall {})?.saturating_to()) };
    let mut seen = count_now()?;
    println!(
        "{}",
        json!({"proveWatch": {"withdrawalHash": wh, "withdrawals": wds.len(), "l2Block": block, "portal": portal, "factory": info.factory, "respectedGameType": info.game_type,
               "gameCount": seen, "games": games, "pollSecs": game_poll, "proofTimeoutSecs": proof_timeout.as_secs(), "proofRpcs": proof_urls.len(),
               "prefetch": pc.on, "prefetchAhead": pc.ahead, "prefetchDepth": pc.depth}})
    );
    let mut pf = Prefetcher::default();
    let say_cadence = |news: Result<CadenceNews>, count: u64| match news {
        Ok(CadenceNews::Same) => {}
        Ok(CadenceNews::Learned(c)) => println!("{}", json!({"cadence": "learned", "period": c.period, "offset": c.offset, "gameCount": count})),
        Ok(CadenceNews::Changed(a, b)) => {
            crate::rpc::alarm("front-watch cadence-changed", &format!("every {} at offset {} -> every {} at offset {} (game count {count})", a.period, a.offset, b.period, b.offset));
            println!("{}", json!({"cadence": "changed", "period": b.period, "offset": b.offset, "was": {"period": a.period, "offset": a.offset}, "gameCount": count}));
        }
        Ok(CadenceNews::Broken(why)) => {
            crate::rpc::alarm("front-watch cadence-broken", &format!("{why} (game count {count}): no prefetch, the fetch at each game only"));
            println!("{}", json!({"cadence": "broken", "why": why, "gameCount": count}));
        }
        Ok(CadenceNews::Unknown(why)) => println!("{}", json!({"cadence": "unknown", "why": why, "gameCount": count})),
        Err(e) => eprintln!("prove-watch: the games did not read for the cadence: {}", short(&e)),
    };
    if pc.on {
        say_cadence(pf.observe(&l1, &info, seen, pc.games), seen);
    }
    let mut rows: Vec<WatchRow> = vec![];
    let mut next_count = std::time::Instant::now();
    while (rows.len() as u64) < games {
        if nap(if pc.on && pf.cadence.is_some() { pc.poll.min(game_poll) } else { game_poll }) {
            break;
        }
        if pc.on && pf.cadence.is_some() {
            match call_failover(&[l2_url.as_str()], "eth_blockNumber", json!([])).and_then(|v| hex_u64(&v)) {
                Ok(head) => {
                    for n in pf.fetch(&[(wh, block)], head, &proof_urls, OP_PASSER, proof_timeout, &pc) {
                        let mut j = n.to_json();
                        j["head"] = json!(head);
                        j["at"] = json!(wall());
                        println!("{j}");
                    }
                }
                Err(e) => eprintln!("prove-watch: the L2 head did not read: {}", short(&e)),
            }
        }
        if std::time::Instant::now() < next_count {
            continue;
        }
        next_count = std::time::Instant::now() + Duration::from_secs(game_poll);
        let count = match count_now() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("prove-watch: gameCount did not read: {}", short(&e));
                continue;
            }
        };
        if count <= seen {
            continue;
        }
        let seen_at = wall();
        // Newest first: the window of the older ones closes first, but they cannot outrun a newer
        // one's (and two games within one poll are rare).
        for i in (seen..count).rev() {
            if rows.len() as u64 >= games {
                break;
            }
            let head = match read_game_head(&l1, &info, i) {
                Ok(g) => g,
                Err(e) => {
                    eprintln!("prove-watch: game #{i} did not read: {}", short(&e));
                    continue;
                }
            };
            if head.game_type != info.game_type {
                continue;
            }
            let created_at = head.created;
            let stored = if pc.on { prove_stored(&l1, &info, head.clone(), &wd, block, &pf) } else { Ok(None) };
            let (pre, res) = match stored {
                Ok(Some(plan)) => ("hit", Ok(plan)),
                Ok(None) => ("none", prove_game(&l1, &info, head, &wd, block, &proof_urls, OP_PASSER, proof_timeout)),
                Err(e) if e.to_string().starts_with("prefetch mismatch") => {
                    crate::rpc::alarm("front-watch prefetch-mismatch", &format!("game #{i}: {e}"));
                    ("mismatch", prove_game(&l1, &info, head, &wd, block, &proof_urls, OP_PASSER, proof_timeout))
                }
                Err(e) => ("error", Err(e)),
            };
            let fetched_at = wall();
            let row = match res {
                Ok(plan) => {
                    let eth_call = match l1.call(portal, plan.calldata) {
                        Ok(_) => "ok".to_string(),
                        Err(e) => format!("reverts: {}", short(&e)),
                    };
                    WatchRow { game: i, created_at, seen_at, fetched_at, outcome: ProofOutcome::Ok, eth_call: Some(eth_call), why: None, prefetch: pre }
                }
                Err(e) => WatchRow { game: i, created_at, seen_at, fetched_at, outcome: classify_proof_err(&e), eth_call: None, why: Some(format!("{e:#}").chars().take(400).collect()), prefetch: pre },
            };
            println!("{}", row.to_json());
            rows.push(row);
        }
        seen = count;
        if pc.on {
            say_cadence(pf.observe(&l1, &info, count, pc.games), count);
        }
    }
    println!("{}", watch_summary(&rows));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(count: u64, root: u64, burned: u128) -> RootMsgF {
        RootMsgF {
            srcChainId: U256::from(31338),
            srcOutbox: address!("00000000000000000000000000000000000000a1"),
            destChainId: U256::from(3133731),
            destPool: address!("00000000000000000000000000000000000000b2"),
            homeChainId: U256::from(31338),
            root: U256::from(root),
            leafCount: count,
            dstAssetIds: [1, 2, 0, 0],
            burnedOut: [burned, 0, 0, 0],
            feesOut: [1000, 0, 0, 0],
            frontFeesOut: [280_000, 0, 0, 0],
            pusher: address!("00000000000000000000000000000000000000c3"),
            forwarder: Address::ZERO,
        }
    }

    fn src(m: &RootMsgF, seen: u32) -> SrcMsg {
        SrcMsg {
            count: m.leafCount,
            dest: m.destChainId.saturating_to(),
            content: content_hash(m),
            root: m.root,
            nonce: U256::from(7),
            gas_limit: U256::from(200_000),
            data: IFrontHub::receiveFromL2Call { m: m.clone() }.abi_encode(),
            block: 10,
            ts: 1000,
            seen,
        }
    }

    #[test]
    fn content_hash_ignores_pusher_and_forwarder_only() {
        let a = msg(4, 9, 100);
        let mut b = a.clone();
        b.pusher = address!("00000000000000000000000000000000000000d4");
        b.forwarder = address!("00000000000000000000000000000000000000e5");
        assert_eq!(content_hash(&a), content_hash(&b));
        let mut c = a.clone();
        c.burnedOut[0] += 1;
        assert_ne!(content_hash(&a), content_hash(&c));
        let mut d = a.clone();
        d.frontFeesOut[0] += 1;
        assert_ne!(content_hash(&a), content_hash(&d));
        // abi.encode of 11 static fields: 7 words + 4 arrays of 4 words = 23 words.
        let enc = (a.srcChainId, a.srcOutbox, a.destChainId, a.destPool, a.homeChainId, a.root, a.leafCount, a.dstAssetIds, a.burnedOut, a.feesOut, a.frontFeesOut).abi_encode_params();
        assert_eq!(enc.len(), 23 * 32);
        assert_eq!(&enc[6 * 32..7 * 32], B256::from(U256::from(4u64)).as_slice());
    }

    #[test]
    fn withdrawal_hash_is_abi_encode_of_six_fields() {
        let data = vec![0xab; 3];
        let h = withdrawal_hash(U256::from(1), Address::ZERO, Address::ZERO, U256::ZERO, U256::from(2), &data);
        // abi.encode(1, 0, 0, 0, 2, 0xababab): 6 head words, the length, one padded word.
        let mut enc = vec![];
        for w in [1u64, 0, 0, 0, 2, 6 * 32, 3] {
            enc.extend_from_slice(B256::from(U256::from(w)).as_slice());
        }
        let mut last = [0u8; 32];
        last[..3].copy_from_slice(&data);
        enc.extend_from_slice(&last);
        assert_eq!(h, keccak256(&enc));
    }

    #[test]
    fn verdicts() {
        let honest = msg(5, 9, 100);
        let forged = msg(5, 77, 150);
        let same_root = msg(5, 9, 150);
        let s = [src(&honest, 1)];
        assert_eq!(judge(&s, content_hash(&honest), honest.root, 0, 100, 1), Verdict::Honest);
        // Agreement: one source of two required.
        assert_eq!(judge(&s, content_hash(&honest), honest.root, 2000, 100, 2), Verdict::Unknown);
        assert_eq!(judge(&s, content_hash(&forged), forged.root, 2000, 100, 1), Verdict::Conflict);
        assert_eq!(judge(&s, content_hash(&same_root), same_root.root, 2000, 100, 1), Verdict::SameRoot);
        // Nothing at the count: missing once the source's safe head is past the provisional root.
        assert_eq!(judge(&[], content_hash(&forged), forged.root, 2000, 2000, 1), Verdict::Missing);
        assert_eq!(judge(&[], content_hash(&forged), forged.root, 1999, 2000, 1), Verdict::Unknown);
        // A lying source adding a second content: a conflict (a write-off is not final).
        assert_eq!(judge(&[src(&honest, 2), src(&forged, 1)], content_hash(&honest), honest.root, 0, 0, 1), Verdict::Conflict);
    }

    #[test]
    fn decisions() {
        let (at, m) = (10_000u64, 1800u64);
        assert_eq!(decide(Verdict::Honest, ST_OPEN, false, at, at + 5, m, true), Act::Leave);
        assert_eq!(decide(Verdict::SameRoot, ST_OPEN, false, at, at + 5, m, true), Act::Leave);
        assert!(matches!(decide(Verdict::Conflict, ST_OPEN, false, at, at + 5, m, true), Act::WriteOff(_)));
        assert!(matches!(decide(Verdict::Missing, ST_OPEN, false, at, at + 5, m, true), Act::WriteOff(_)));
        // Unknown: wait until 2 h − margin after the front, then write off (fail-safe) or keep waiting.
        assert_eq!(decide(Verdict::Unknown, ST_OPEN, false, at, at + 7200 - m - 1, m, true), Act::Wait);
        assert!(matches!(decide(Verdict::Unknown, ST_OPEN, false, at, at + 7200 - m, m, true), Act::WriteOff(_)));
        assert_eq!(decide(Verdict::Unknown, ST_OPEN, false, at, at + 7200, m, false), Act::Wait);
        // Resolved: nothing to do.
        for st in [ST_SETTLED, ST_FAILED] {
            assert_eq!(decide(Verdict::Missing, st, false, at, at, m, true), Act::Leave);
        }
        // RF2-01: an expired or suspended segment (revoked, unresolved) is killed when the source
        // contradicts it (final: fronting freed), else left for its canonical root (no fail-safe).
        for (st, sus) in [(ST_WRITTEN_OFF, false), (ST_OPEN, true)] {
            assert!(matches!(decide(Verdict::Conflict, st, sus, at, at, m, true), Act::WriteOff(_)));
            assert!(matches!(decide(Verdict::Missing, st, sus, at, at, m, true), Act::WriteOff(_)));
            assert_eq!(decide(Verdict::Honest, st, sus, at, at, m, true), Act::Leave);
            assert_eq!(decide(Verdict::Unknown, st, sus, at, at + 7200, m, true), Act::Leave);
        }
    }

    #[test]
    fn sweep_when_the_canonical_sums_pass_the_owed_range() {
        // A failed segment [100, 150) of slot 0, 30 still owed: its range from 120 up.
        let (base, delta, left) = ([100, 0, 0, 0], [50, 0, 0, 0], [30, 0, 0, 0]);
        assert!(!sweep_due(&base, &delta, &left, &[120, 0, 0, 0]));
        assert!(sweep_due(&base, &delta, &left, &[121, 0, 0, 0]));
        assert!(!sweep_due(&base, &delta, &[0; 4], &[1000, 0, 0, 0]));
    }

    #[test]
    fn agreed_head_needs_enough_sources() {
        assert_eq!(agreed_head(vec![(10, 100), (12, 120), (11, 110)], 2), Some((11, 110)));
        assert_eq!(agreed_head(vec![(10, 100)], 2), None);
        assert_eq!(agreed_head(vec![(10, 100)], 1), Some((10, 100)));
    }

    #[test]
    fn passer_logs_real_and_mock() {
        let (outbox, hub) = (address!("00000000000000000000000000000000000000a1"), address!("00000000000000000000000000000000000000f0"));
        let m = msg(3, 9, 100);
        let data = IFrontHub::receiveFromL2Call { m }.abi_encode();
        let real = MessagePassed {
            nonce: U256::from(1) << 240 | U256::from(42),
            sender: outbox,
            target: hub,
            value: U256::ZERO,
            gasLimit: U256::from(200_000),
            data: data.clone().into(),
            withdrawalHash: withdrawal_hash(U256::from(1) << 240 | U256::from(42), outbox, hub, U256::ZERO, U256::from(200_000), &data),
        };
        let le = real.encode_log_data();
        let log = |topics: Vec<B256>, d: Vec<u8>| Log { address: OP_PASSER, topics, data: d, block: 1, tx: B256::ZERO, index: 0 };
        let got = parse_passed(&log(le.topics().to_vec(), le.data.to_vec()), outbox, hub).unwrap();
        assert_eq!(got, (U256::from(1) << 240 | U256::from(42), U256::from(200_000), data.clone()));
        // A wrong withdrawal hash, another sender or another target: not ours.
        let mut bad = real.clone();
        bad.withdrawalHash = B256::ZERO;
        let be = bad.encode_log_data();
        assert!(parse_passed(&log(be.topics().to_vec(), be.data.to_vec()), outbox, hub).is_none());
        assert!(parse_passed(&log(le.topics().to_vec(), le.data.to_vec()), hub, hub).is_none());
        let mk = mock::MessagePassed { nonce: U256::from(0), sender: outbox, target: hub, gasLimit: U256::from(200_000), data: data.clone().into() };
        let me = mk.encode_log_data();
        assert_eq!(parse_passed(&log(me.topics().to_vec(), me.data.to_vec()), outbox, hub).unwrap().2, data);
    }

    #[test]
    fn saved_state_round_trips() {
        let mut s = Saved::default();
        let m = msg(3, 9, 100);
        s.src.insert(31338, SrcScan { next: 7, safe_ts: 99, head: 6, head_moved: 5, msgs: BTreeMap::from([(3, vec![src(&m, 2)])]) });
        s.dst.insert("3133731/0".into(), DstScan { next: 12, first_open: 2, owed: BTreeSet::from([1]) });
        s.said.insert("forged-front/3133731/0/2".into(), 1234);
        let back = Saved::from_json(&s.to_json()).unwrap();
        assert_eq!(back.src[&31338].msgs[&3][0], src(&m, 2));
        assert_eq!(back.src[&31338].next, 7);
        assert_eq!(back.dst["3133731/0"].owed, BTreeSet::from([1]));
        assert_eq!(back.said["forged-front/3133731/0/2"], 1234);
        assert_eq!(src(&m, 1).msg().unwrap(), m);
    }

    /// vectors/front-prove-b2a.json: the b2a run's real withdrawal (proven against game #32051) and a
    /// self-consistent anvil state proof of its slot; the expected root claim and calldata are
    /// `cast keccak` and `cast calldata`'s.
    fn b2a() -> Value {
        serde_json::from_str(include_str!("../vectors/front-prove-b2a.json")).unwrap()
    }

    fn b2a_tx(f: &Value) -> WithdrawalTransaction {
        let w = &f["withdrawal"];
        WithdrawalTransaction {
            nonce: w["nonce"].as_str().unwrap().parse().unwrap(),
            sender: w["sender"].as_str().unwrap().parse().unwrap(),
            target: w["target"].as_str().unwrap().parse().unwrap(),
            value: w["value"].as_str().unwrap().parse().unwrap(),
            gasLimit: w["gasLimit"].as_str().unwrap().parse().unwrap(),
            data: w["data"].as_str().unwrap().parse().unwrap(),
        }
    }

    fn b2a_parts(f: &Value) -> ProofParts {
        let a = &f["anvil"];
        let h = |k: &str| a[k].as_str().unwrap().parse::<B256>().unwrap();
        ProofParts {
            orp: OutputRootProof { version: B256::ZERO, stateRoot: h("stateRoot"), messagePasserStorageRoot: h("storageHash"), latestBlockhash: h("blockHash") },
            value: a["value"].as_str().unwrap().parse().unwrap(),
            proof: a["proof"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().parse().unwrap()).collect(),
        }
    }

    fn b2a_game(f: &Value, claim: B256) -> GameView {
        GameView {
            index: f["game"]["index"].as_u64().unwrap(),
            game_type: 621,
            created: 0,
            proxy: f["game"]["proxy"].as_str().unwrap().parse().unwrap(),
            l2_block: f["game"]["l2Block"].as_u64(),
            proper: Some(true),
            respected: Some(true),
            status: Some(0),
            root_claim: Some(claim),
        }
    }

    #[test]
    fn b2a_withdrawal_hash_slot_and_output_root() {
        let f = b2a();
        let tx = b2a_tx(&f);
        let wh = withdrawal_hash(tx.nonce, tx.sender, tx.target, tx.value, tx.gasLimit, &tx.data);
        assert_eq!(wh, f["withdrawalHash"].as_str().unwrap().parse::<B256>().unwrap(), "the hash the passer emitted on Base Sepolia");
        assert_eq!(passer_slot(wh), f["slot"].as_str().unwrap().parse::<B256>().unwrap());
        let claim: B256 = f["anvil"]["rootClaim"].as_str().unwrap().parse().unwrap();
        assert_eq!(output_root(&b2a_parts(&f).orp), claim);
    }

    #[test]
    fn b2a_prove_calldata_matches_cast() {
        let f = b2a();
        let claim: B256 = f["anvil"]["rootClaim"].as_str().unwrap().parse().unwrap();
        let plan = plan_prove(&b2a_tx(&f), &b2a_game(&f, claim), b2a_parts(&f)).unwrap();
        let want: Bytes = f["calldata"].as_str().unwrap().parse().unwrap();
        assert_eq!(plan.output_root, claim);
        assert_eq!(&plan.calldata[..4], &[0x48, 0x70, 0x49, 0x6f], "proveWithdrawalTransaction((uint256,address,address,uint256,uint256,bytes),uint256,(bytes32,bytes32,bytes32,bytes32),bytes[])");
        assert_eq!(Bytes::from(plan.calldata), want);
    }

    #[test]
    fn prove_refused_on_a_wrong_root_or_an_unset_slot() {
        let f = b2a();
        let claim: B256 = f["anvil"]["rootClaim"].as_str().unwrap().parse().unwrap();
        // Another root claim (a lying proof RPC, or another chain's game): nothing to send.
        let mut bad = claim;
        bad.0[31] ^= 1;
        let e = plan_prove(&b2a_tx(&f), &b2a_game(&f, bad), b2a_parts(&f)).unwrap_err();
        assert!(e.to_string().starts_with("root mismatch"), "{e}");
        // The slot not set at the game's block (the message not passed yet there).
        let mut p = b2a_parts(&f);
        p.value = U256::ZERO;
        assert!(plan_prove(&b2a_tx(&f), &b2a_game(&f, claim), p).is_err());
    }

    #[test]
    fn game_choice_fails_closed() {
        let g = |l2: Option<u64>, proper: Option<bool>, respected: Option<bool>, status: Option<u8>| GameView {
            index: 9,
            game_type: 621,
            created: 0,
            proxy: Address::ZERO,
            l2_block: l2,
            proper,
            respected,
            status,
            root_claim: Some(B256::ZERO),
        };
        let ok = g(Some(100), Some(true), Some(true), Some(0));
        assert_eq!(pick_game(&ok, 621, 100), GamePick::Use);
        assert_eq!(pick_game(&ok, 621, 101), GamePick::Stop);
        assert!(matches!(pick_game(&ok, 1, 100), GamePick::Skip(_)));
        // Every check the portal makes, and an unread answer, is a no.
        for bad in [
            g(None, Some(true), Some(true), Some(0)),
            g(Some(100), Some(false), Some(true), Some(0)),
            g(Some(100), None, Some(true), Some(0)),
            g(Some(100), Some(true), Some(false), Some(0)),
            g(Some(100), Some(true), None, Some(0)),
            g(Some(100), Some(true), Some(true), Some(CHALLENGER_WINS)),
            g(Some(100), Some(true), Some(true), None),
            GameView { root_claim: None, ..ok.clone() },
        ] {
            assert!(matches!(pick_game(&bad, 621, 100), GamePick::Skip(_)), "{bad:?}");
        }
        // DEFENDER_WINS (2) is fine: proving against a resolved game is allowed.
        assert_eq!(pick_game(&g(Some(100), Some(true), Some(true), Some(2)), 621, 50), GamePick::Use);
    }

    #[test]
    fn prove_progress_survives_a_restart() {
        let mut s = Saved::default();
        s.proves.insert("31338/4/0xab".into(), ProveRec { game: 32051, tx: B256::repeat_byte(7), at: 99 });
        let back = Saved::from_json(&s.to_json()).unwrap();
        assert_eq!(back.proves["31338/4/0xab"], ProveRec { game: 32051, tx: B256::repeat_byte(7), at: 99 });
        // A state file from before the prove step still loads.
        let old = json!({"version": 1, "src": {}, "dst": {}, "said": {}});
        assert!(Saved::from_json(&old).unwrap().proves.is_empty());
    }

    /// The prove step's L2 reads against a real node: an anvil whose passer predeploy holds the b2a
    /// withdrawal's slot; `fetch_proof` must return value 1, the node's block hash and state root,
    /// and a storage root whose output root `plan_prove` accepts. Needs `anvil` only (no forge).
    #[test]
    #[ignore = "needs anvil; run with --ignored front_prove_anvil"]
    fn front_prove_anvil() {
        use std::process::{Command, Stdio};
        struct Kill(std::process::Child);
        impl Drop for Kill {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let _a = Kill(Command::new("anvil").args(["--port", &port.to_string(), "--silent", "--chain-id", "84532", "--prune-history", "100"]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("anvil on PATH"));
        let url = format!("http://127.0.0.1:{port}");
        let t0 = std::time::Instant::now();
        while call_failover(&[url.as_str()], "eth_chainId", json!([])).is_err() {
            assert!(t0.elapsed().as_secs() < 30, "anvil didn't start");
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        let f = b2a();
        let tx = b2a_tx(&f);
        let wh = withdrawal_hash(tx.nonce, tx.sender, tx.target, tx.value, tx.gasLimit, &tx.data);
        let one = B256::from(U256::from(1));
        call_failover(&[url.as_str()], "anvil_setCode", json!([OP_PASSER, "0x00"])).unwrap();
        call_failover(&[url.as_str()], "anvil_setStorageAt", json!([OP_PASSER, one, one])).unwrap();
        call_failover(&[url.as_str()], "anvil_setStorageAt", json!([OP_PASSER, passer_slot(wh), one])).unwrap();
        call_failover(&[url.as_str()], "evm_mine", json!([])).unwrap();
        let parts = fetch_proof(std::slice::from_ref(&url), OP_PASSER, passer_slot(wh), 1, None, std::time::Duration::from_secs(60)).unwrap();
        assert_eq!(parts.value, U256::from(1));
        let b = call_failover(&[url.as_str()], "eth_getBlockByNumber", json!(["0x1", false])).unwrap();
        assert_eq!(parts.orp.latestBlockhash, b["hash"].as_str().unwrap().parse::<B256>().unwrap());
        assert_eq!(parts.orp.stateRoot, b["stateRoot"].as_str().unwrap().parse::<B256>().unwrap());
        assert!(!parts.proof.is_empty());
        let plan = plan_prove(&tx, &b2a_game(&f, output_root(&parts.orp)), parts.clone()).unwrap();
        assert_eq!(&plan.calldata[..4], &[0x48, 0x70, 0x49, 0x6f]);
        // An unset slot of the same account: value 0, refused.
        let other = fetch_proof(std::slice::from_ref(&url), OP_PASSER, passer_slot(B256::repeat_byte(1)), 1, None, std::time::Duration::from_secs(60)).unwrap();
        assert_eq!(other.value, U256::ZERO);
        assert_eq!(other.orp, parts.orp);
        // A block outside what the node serves: an error, not a proof.
        assert!(fetch_proof(std::slice::from_ref(&url), OP_PASSER, passer_slot(wh), 99, None, std::time::Duration::from_secs(60)).is_err());
        // With the root claim: the node's proof is checked against it (another claim: refused).
        let claim = output_root(&parts.orp);
        assert_eq!(fetch_proof(std::slice::from_ref(&url), OP_PASSER, passer_slot(wh), 1, Some(claim), std::time::Duration::from_secs(60)).unwrap(), parts);
        let e = fetch_proof(std::slice::from_ref(&url), OP_PASSER, passer_slot(wh), 1, Some(B256::repeat_byte(9)), std::time::Duration::from_secs(60)).unwrap_err();
        assert!(format!("{e:#}").contains("root mismatch"), "{e:#}");
    }


    #[test]
    fn proof_call_settings() {
        let none = |_: &str| None;
        let c = Config::from_vars(none).unwrap();
        assert_eq!((c.proof_timeout, c.game_poll), (60, 5), "60 s for a proof call, not the 8 s of SOURCE_TIMEOUT_SECS; a 5 s game poll");
        let set = |k: &str| match k {
            "FRONT_WATCH_PROOF_TIMEOUT_SECS" => Some("90".to_string()),
            "FRONT_WATCH_GAME_POLL_SECS" => Some(" 2 ".to_string()),
            "SOURCE_TIMEOUT_SECS" => Some("3".to_string()),
            _ => None,
        };
        let c = Config::from_vars(set).unwrap();
        assert_eq!((c.proof_timeout, c.game_poll), (90, 2));
        for (k, v) in [("FRONT_WATCH_PROOF_TIMEOUT_SECS", "0"), ("FRONT_WATCH_GAME_POLL_SECS", "0"), ("FRONT_WATCH_PROOF_TIMEOUT_SECS", "1m")] {
            assert!(Config::from_vars(|x: &str| (x == k).then(|| v.to_string())).is_err(), "{k}={v}");
        }
    }

    #[test]
    fn proof_errors_classified() {
        let range = anyhow::Error::msg(r#"eth_getProof: {"code":-32000,"message":"eth_getProof is limited to a 10,000 range"}"#);
        assert_eq!(classify_proof_err(&range), ProofOutcome::Range);
        assert_eq!(classify_proof_err(&range.context("proof[1]")), ProofOutcome::Range, "through a context");
        for t in ["eth_getProof: missing trie node 0xab (path )", "eth_getProof: historical state 0x12 is not available", "eth_getProof: distance to target block exceeds maximum proof window"] {
            assert_eq!(classify_proof_err(&anyhow::anyhow!("{t}")), ProofOutcome::Range, "{t}");
        }
        for t in ["eth_getProof: timeout: global", "eth_getBlockByNumber: io: connection timed out"] {
            assert_eq!(classify_proof_err(&anyhow::anyhow!("{t}")), ProofOutcome::Timeout, "{t}");
        }
        for t in ["the RPC answered another block", "proof[0]: root mismatch: the output root 0x1 at L2 block 5 is not the game's root claim 0x2", "eth_getProof: HTTP 403"] {
            assert_eq!(classify_proof_err(&anyhow::anyhow!("{t}")), ProofOutcome::Error, "{t}");
        }
        // Several sources: a timeout may still be beaten by another try, a range answer is a miss.
        use ProofOutcome::*;
        assert_eq!(combine_outcomes(&[Range, Timeout, Error]), Timeout);
        assert_eq!(combine_outcomes(&[Range, Error]), Range);
        assert_eq!(combine_outcomes(&[Error]), Error);
        let miss: anyhow::Error = ProofMiss { outcome: Range, text: "x".into() }.into();
        assert_eq!(classify_proof_err(&miss.context("game #3")), Range, "a ProofMiss keeps its outcome");
    }

    /// A proof RPC for the b2a vector's block, answering after `delay`; `bad` changes the state root
    /// (a lying or wrong RPC), `range` refuses as sepolia.base.org does past its window.
    fn proof_rpc(delay: std::time::Duration, bad: bool, range: bool) -> String {
        let f = b2a();
        let block = f["game"]["l2Block"].as_u64().unwrap();
        let a = f["anvil"].clone();
        let slot = f["slot"].clone();
        let mut state = a["stateRoot"].as_str().unwrap().parse::<B256>().unwrap();
        if bad {
            state.0[0] ^= 1;
        }
        crate::succ::mock::serve_fn(move |req| {
            std::thread::sleep(delay);
            let ok = |v: Value| Some(json!({"jsonrpc": "2.0", "id": req["id"], "result": v}));
            if range {
                return Some(json!({"jsonrpc": "2.0", "id": req["id"], "error": {"code": -32000, "message": "eth_getProof is limited to a 10,000 range"}}));
            }
            match req["method"].as_str()? {
                "eth_getBlockByNumber" => ok(json!({"number": format!("{block:#x}"), "stateRoot": state, "hash": a["blockHash"]})),
                "eth_getProof" => ok(json!({"storageHash": a["storageHash"], "storageProof": [{"key": slot, "value": a["value"], "proof": a["proof"]}]})),
                _ => None,
            }
        })
    }

    /// Every proof RPC at once: the first answer whose output root is the game's root claim wins (a
    /// faster wrong one is passed over, a hung one is not waited for); all refusing past their
    /// window is a range miss; all too slow is a timeout.
    #[test]
    fn parallel_proof_first_valid_wins() {
        use std::time::{Duration, Instant};
        let f = b2a();
        let block = f["game"]["l2Block"].as_u64().unwrap();
        let slot: B256 = f["slot"].as_str().unwrap().parse().unwrap();
        let claim: B256 = f["anvil"]["rootClaim"].as_str().unwrap().parse().unwrap();
        let wrong = proof_rpc(Duration::ZERO, true, false);
        let right = proof_rpc(Duration::from_millis(300), false, false);
        let hung = proof_rpc(Duration::from_secs(30), false, false);
        let urls = vec![hung.clone(), wrong.clone(), right.clone()];
        let t = Instant::now();
        let p = fetch_proof(&urls, OP_PASSER, slot, block, Some(claim), Duration::from_secs(20)).unwrap();
        assert!(t.elapsed() < Duration::from_secs(5), "not waiting for the hung one: {:?}", t.elapsed());
        assert_eq!(output_root(&p.orp), claim);
        assert_eq!(p, b2a_parts(&f));
        // Without a claim to check, the fastest answer is taken (the wrong one here): the claim check
        // is what keeps a lying RPC out.
        let p = fetch_proof(&urls, OP_PASSER, slot, block, None, Duration::from_secs(20)).unwrap();
        assert_ne!(output_root(&p.orp), claim);
        // Only wrong answers: an error naming the mismatch, not a proof.
        let e = fetch_proof(&[wrong.clone(), wrong], OP_PASSER, slot, block, Some(claim), Duration::from_secs(5)).unwrap_err();
        assert_eq!(classify_proof_err(&e), ProofOutcome::Error);
        assert!(format!("{e:#}").contains("root mismatch"), "{e:#}");
        // Past every source's window: a range miss (the watcher waits for the next game).
        let gone = proof_rpc(Duration::ZERO, false, true);
        let e = fetch_proof(&[gone.clone(), gone], OP_PASSER, slot, block, Some(claim), Duration::from_secs(5)).unwrap_err();
        assert_eq!(classify_proof_err(&e), ProofOutcome::Range, "{e:#}");
        // Slower than the proof calls' limit: a timeout, paid once (in parallel), not per source.
        let slow = proof_rpc(Duration::from_secs(4), false, false);
        let t = Instant::now();
        let e = fetch_proof(&[slow.clone(), slow], OP_PASSER, slot, block, Some(claim), Duration::from_secs(1)).unwrap_err();
        assert_eq!(classify_proof_err(&e), ProofOutcome::Timeout, "{e:#}");
        assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
        // One source: the same checks, on this thread.
        assert!(fetch_proof(std::slice::from_ref(&right), OP_PASSER, slot, block, Some(claim), Duration::from_secs(5)).is_ok());
    }

    #[test]
    fn prove_watch_summary_maths() {
        assert_eq!(percentile(&[], 50), None);
        assert_eq!(percentile(&[7], 90), Some(7));
        let ten: Vec<u64> = (1..=10).rev().collect();
        assert_eq!((percentile(&ten, 50), percentile(&ten, 90), percentile(&ten, 100), percentile(&ten, 0)), (Some(5), Some(9), Some(10), Some(1)));
        let row = |game: u64, after: u64, outcome: ProofOutcome| WatchRow {
            game,
            created_at: 1000,
            seen_at: 1003,
            fetched_at: 1000 + after,
            outcome,
            eth_call: (outcome == ProofOutcome::Ok).then(|| "ok".to_string()),
            why: None,
            prefetch: "none",
        };
        let mut rows: Vec<WatchRow> = [50, 10, 40, 20, 30].iter().enumerate().map(|(i, s)| row(i as u64, *s, ProofOutcome::Ok)).collect();
        rows.push(row(5, 70, ProofOutcome::Range));
        rows.push(row(6, 64, ProofOutcome::Range));
        rows.push(row(7, 61, ProofOutcome::Timeout));
        rows[0].prefetch = "hit";
        rows[1].prefetch = "hit";
        rows[5].prefetch = "mismatch";
        let s = watch_summary(&rows);
        assert_eq!(
            s,
            json!({"games": 8, "ok": 5, "hitRate": 0.625, "p50SecsAfterCreate": 30, "p90SecsAfterCreate": 50, "timeout": 1, "range": 2, "error": 0,
                   "prefetchHit": 2, "prefetchMismatch": 1, "prefetchNone": 5, "prefetchError": 0, "prefetchHitRate": 0.25})
        );
        assert_eq!((rows[0].to_json()["via"].as_str(), rows[2].to_json()["via"].as_str()), (Some("prefetch"), Some("game")));
        let one = rows[0].to_json();
        assert_eq!((one["secsAfterCreate"].as_u64(), one["outcome"].as_str(), one["ethCall"].as_str()), (Some(50), Some("ok"), Some("ok")));
        assert_eq!(rows[5].to_json()["ethCall"], Value::Null);
        assert_eq!(watch_summary(&[])["hitRate"], json!(0.0));
        // 2 of 3, as in the record: 0.667.
        let s = watch_summary(&[row(0, 40, ProofOutcome::Ok), row(1, 45, ProofOutcome::Ok), row(2, 80, ProofOutcome::Range)]);
        assert_eq!(s["hitRate"], json!(0.667));
    }

    #[test]
    fn chains_setting() {
        let v = parse_chains("31338=http://a|http://a2, 3133731=http://b").unwrap();
        assert_eq!(v, vec![(31338, vec!["http://a".to_string(), "http://a2".to_string()]), (3133731, vec!["http://b".to_string()])]);
        assert!(parse_chains("31338=http://a").is_err());
        assert!(parse_chains("x=http://a,1=http://b").is_err());
    }

    // ---------------------------------------------------------------- prefetch

    /// Games #32067–#32090 of type 621 on Base Sepolia (read 2026-12-08): #32085 at L2 block
    /// 69,137,063 (RECORD-front-watcher-dry-prove-2026-12-08), every game 6,000 blocks after the
    /// one before, all ≡ 5,063 (mod 6,000).
    fn base_games() -> Vec<u64> {
        (32067u64..=32090).map(|i| 69_137_063 + i * 6000 - 32085 * 6000).collect()
    }

    #[test]
    fn cadence_learned_from_the_base_sepolia_games() {
        let b = base_games();
        assert_eq!(b.len(), 24);
        assert!(b.iter().all(|x| x % 6000 == 5063));
        let c = learn_cadence(&b).unwrap();
        assert_eq!(c, Cadence { period: 6000, offset: 5063 });
        assert!(c.fits(69_137_063) && !c.fits(69_137_064));
        // The last 8, as the watcher reads them; a skipped proposal (a 12,000 gap) still fits.
        assert_eq!(learn_cadence(&b[16..]).unwrap(), c);
        let skip: Vec<u64> = b.iter().copied().filter(|x| *x != b[20]).collect();
        assert_eq!(learn_cadence(&skip).unwrap(), c);
    }

    #[test]
    fn cadence_broken_patterns() {
        let b = base_games();
        let last8 = &b[16..];
        // A game off the grid (3,000 blocks after the one before it): the gaps 6,000 and 3,000 fit a
        // 3,000 period only if every gap is a multiple; 2,500 is not.
        let mut odd = last8.to_vec();
        odd.push(odd[7] + 2500);
        assert!(learn_cadence(&odd).unwrap_err().contains("not a multiple"), "{:?}", learn_cadence(&odd));
        // Out of order, or two games at one block.
        let mut back = last8.to_vec();
        back.push(last8[3]);
        assert!(learn_cadence(&back).unwrap_err().contains("not increasing"));
        let mut dup = last8.to_vec();
        dup.push(last8[7]);
        assert!(learn_cadence(&dup).is_err());
        // Too few games.
        assert!(learn_cadence(&last8[..2]).is_err());
        assert!(learn_cadence(&[]).is_err());
        // The prefetcher's view: learned, the same, broken (prefetch stops), unknown while broken,
        // learned again; then moved to another grid (changed, followed).
        let mut pf = Prefetcher::default();
        assert_eq!(pf.relearn(&last8[..2]), CadenceNews::Unknown("2 game(s) of the respected type, 3 needed".into()));
        assert_eq!(pf.relearn(last8), CadenceNews::Learned(Cadence { period: 6000, offset: 5063 }));
        assert_eq!(pf.relearn(&b[15..23]), CadenceNews::Same);
        assert!(matches!(pf.relearn(&odd[1..]), CadenceNews::Broken(_)));
        assert_eq!(pf.cadence, None);
        assert!(pf.targets(B256::ZERO, 0, u64::MAX / 2, &PrefetchCfg::default()).is_empty(), "no cadence, no prefetch");
        assert!(matches!(pf.relearn(&odd[1..]), CadenceNews::Unknown(_)));
        assert!(matches!(pf.relearn(last8), CadenceNews::Learned(_)));
        let moved: Vec<u64> = (0..8).map(|i| 69_200_000 + i * 3600).collect();
        assert_eq!(pf.relearn(&moved), CadenceNews::Changed(Cadence { period: 6000, offset: 5063 }, Cadence { period: 3600, offset: 69_200_000 % 3600 }));
    }

    #[test]
    fn predicted_proposal_blocks() {
        let c = Cadence { period: 6000, offset: 5063 };
        // At, just past and just before a proposal block.
        assert_eq!(c.next(69_137_063, 3), vec![69_137_063, 69_143_063, 69_149_063]);
        assert_eq!(c.next(69_137_064, 1), vec![69_143_063]);
        assert_eq!(c.next(69_137_062, 1), vec![69_137_063]);
        // Under the offset, and block 0.
        assert_eq!(c.next(10, 2), vec![5063, 11_063]);
        assert_eq!(c.next(0, 1), vec![5063]);
        // What is due: past the message and the newest game, `depth` under the head.
        let msg = 69_140_000;
        assert_eq!(prefetch_targets(&c, msg, Some(69_137_063), 69_143_067, 6, 5), Vec::<u64>::new(), "4 blocks past: not yet at depth 5");
        assert_eq!(prefetch_targets(&c, msg, Some(69_137_063), 69_143_068, 6, 5), vec![69_143_063]);
        assert_eq!(prefetch_targets(&c, msg, Some(69_137_063), 69_155_100, 6, 5), vec![69_143_063, 69_149_063, 69_155_063]);
        // A game already at 69,143,063: the next one is what is left to fetch.
        assert_eq!(prefetch_targets(&c, msg, Some(69_143_063), 69_155_100, 6, 5), vec![69_149_063, 69_155_063]);
        // A message older than the newest game: from the game on.
        assert_eq!(prefetch_targets(&c, 69_000_000, Some(69_137_063), 69_143_100, 6, 0), vec![69_143_063]);
        // Bounded by `ahead`.
        assert_eq!(prefetch_targets(&c, msg, None, u64::MAX / 2, 2, 0), vec![69_143_063, 69_149_063]);
    }

    fn cand(root_byte: u8, sources: u32) -> Prefetched {
        let orp = OutputRootProof { version: B256::ZERO, stateRoot: B256::repeat_byte(root_byte), messagePasserStorageRoot: B256::repeat_byte(2), latestBlockhash: B256::repeat_byte(3) };
        Prefetched { output_root: output_root(&orp), parts: ProofParts { orp, value: U256::from(1), proof: vec![Bytes::from(vec![0xf8, root_byte])] }, sources, at: 1_765_000_000 }
    }

    #[test]
    fn stored_roots_matched_to_games() {
        let (a, b) = (cand(1, 4), cand(9, 1));
        assert_eq!(match_stored(None, a.output_root), StoredMatch::None);
        assert_eq!(match_stored(Some(&vec![]), a.output_root), StoredMatch::None);
        assert_eq!(match_stored(Some(&vec![a.clone()]), a.output_root), StoredMatch::Hit(&a));
        // The RPCs disagreed: both kept, the game's claim picks the right one, whichever it is.
        let both = vec![a.clone(), b.clone()];
        assert_eq!(match_stored(Some(&both), b.output_root), StoredMatch::Hit(&b));
        assert_eq!(match_stored(Some(&both), B256::repeat_byte(7)), StoredMatch::Mismatch(vec![a.output_root, b.output_root]));
        let mut pf = Prefetcher::default();
        let wh = B256::repeat_byte(0xaa);
        pf.stored.entry(wh).or_default().insert(69_143_063, both);
        assert!(matches!(pf.lookup(wh, 69_143_063, a.output_root), StoredMatch::Hit(_)));
        assert_eq!(pf.lookup(wh, 69_149_063, a.output_root), StoredMatch::None, "another block");
        assert_eq!(pf.lookup(B256::ZERO, 69_143_063, a.output_root), StoredMatch::None, "another withdrawal");
        pf.drop_at(wh, 69_143_063);
        assert!(pf.stored.is_empty());
    }

    #[test]
    fn prefetched_proofs_survive_a_restart() {
        let mut s = Saved::default();
        let wh = B256::repeat_byte(0xaa);
        let mut pf = Prefetcher { cadence: Some(Cadence { period: 6000, offset: 5063 }), ..Prefetcher::default() };
        pf.stored.entry(wh).or_default().insert(69_143_063, vec![cand(1, 4), cand(9, 1)]);
        pf.stored.entry(wh).or_default().insert(69_149_063, vec![cand(5, 5)]);
        s.prefetch.insert(84532, pf.clone());
        let j = s.to_json();
        let back = Saved::from_json(&serde_json::from_slice(&serde_json::to_vec(&j).unwrap()).unwrap()).unwrap();
        assert_eq!(back.prefetch[&84532].stored, pf.stored, "every proof back, byte for byte");
        assert!(matches!(back.prefetch[&84532].lookup(wh, 69_143_063, cand(9, 1).output_root), StoredMatch::Hit(_)));
        // The cadence is not kept: re-learned from the games at start.
        assert_eq!(back.prefetch[&84532].cadence, None);
        // A tampered entry (its output root is not the hash of its parts) is dropped on load.
        let mut t = j.clone();
        t["prefetch"]["84532"]["stored"][wh.to_string()]["69149063"][0]["stateRoot"] = json!(B256::repeat_byte(6));
        let back = Saved::from_json(&t).unwrap();
        assert!(!back.prefetch[&84532].stored[&wh].contains_key(&69_149_063));
        assert_eq!(back.prefetch[&84532].stored[&wh][&69_143_063].len(), 2);
        // A state file from before the prefetch still loads.
        assert!(Saved::from_json(&json!({"version": 1, "src": {}, "dst": {}, "said": {}, "proves": {}})).unwrap().prefetch.is_empty());
        // Forgotten once relayed.
        let mut p = pf.clone();
        p.forget(wh);
        assert!(p.stored.is_empty());
    }

    #[test]
    fn prefetch_settings() {
        let c = Config::from_vars(|_: &str| None).unwrap();
        assert_eq!(c.prefetch, PrefetchCfg { on: true, ahead: 6, games: 8, depth: 5, max_age: 600, grace: 10, poll: 1 });
        let set = |k: &str| match k {
            "FRONT_WATCH_PREFETCH" => Some("0".to_string()),
            "FRONT_WATCH_PREFETCH_AHEAD" => Some("3".to_string()),
            "FRONT_WATCH_PREFETCH_GAMES" => Some("1".to_string()),
            "FRONT_WATCH_PREFETCH_DEPTH" => Some("0".to_string()),
            "FRONT_WATCH_PREFETCH_MAX_AGE" => Some("500".to_string()),
            "FRONT_WATCH_PREFETCH_GRACE_SECS" => Some("2".to_string()),
            "FRONT_WATCH_PREFETCH_POLL_SECS" => Some("0".to_string()),
            _ => None,
        };
        let c = Config::from_vars(set).unwrap();
        assert_eq!(c.prefetch, PrefetchCfg { on: false, ahead: 3, games: CADENCE_MIN_GAMES, depth: 0, max_age: 500, grace: 2, poll: 1 });
        assert!(Config::from_vars(|k: &str| (k == "FRONT_WATCH_PREFETCH_AHEAD").then(|| "six".to_string())).is_err());
    }

    /// A mock L1 for the prefetch test: a portal, its registry (every game proper and respected)
    /// and a factory whose games (L2 block, root claim) the test adds; the portal's prove call
    /// succeeds.
    fn mock_l1(games: std::sync::Arc<std::sync::Mutex<Vec<(u64, B256)>>>) -> (String, Address) {
        let portal = Address::repeat_byte(0x50);
        let asr = Address::repeat_byte(0x51);
        let factory = Address::repeat_byte(0x52);
        let proxy = |i: usize| Address::left_padding_from(&[0x60, i as u8]);
        let url = crate::succ::mock::serve_fn(move |req| {
            let ok = |v: Vec<u8>| Some(json!({"jsonrpc": "2.0", "id": req["id"], "result": Bytes::from(v)}));
            let fail = || Some(json!({"jsonrpc": "2.0", "id": req["id"], "error": {"code": 3, "message": "execution reverted"}}));
            match req["method"].as_str()? {
                "eth_chainId" => return Some(json!({"jsonrpc": "2.0", "id": req["id"], "result": "0xaa36a7"})),
                "eth_call" => {}
                _ => return fail(),
            }
            let to: Address = req["params"][0]["to"].as_str()?.parse().ok()?;
            let data: Bytes = req["params"][0]["data"].as_str()?.parse().ok()?;
            let sel: [u8; 4] = data.get(..4)?.try_into().ok()?;
            let gs = games.lock().unwrap().clone();
            if to == portal {
                return match sel {
                    s if s == IOpPortal::anchorStateRegistryCall::SELECTOR => ok(asr.abi_encode()),
                    s if s == IOpPortal::disputeGameFactoryCall::SELECTOR => ok(factory.abi_encode()),
                    s if s == IOpPortal::proveWithdrawalTransactionCall::SELECTOR => ok(vec![]),
                    _ => fail(),
                };
            }
            if to == asr {
                return match sel {
                    s if s == IAnchorStateRegistry::respectedGameTypeCall::SELECTOR => ok(U256::from(621).abi_encode()),
                    s if s == IAnchorStateRegistry::isGameProperCall::SELECTOR || s == IAnchorStateRegistry::isGameRespectedCall::SELECTOR => ok(true.abi_encode()),
                    _ => fail(),
                };
            }
            if to == factory {
                return match sel {
                    s if s == IDisputeGameFactory::gameCountCall::SELECTOR => ok(U256::from(gs.len()).abi_encode()),
                    s if s == IDisputeGameFactory::gameAtIndexCall::SELECTOR => {
                        let i = U256::from_be_slice(&data[4..36]).to::<usize>();
                        if i >= gs.len() {
                            return fail();
                        }
                        ok((U256::from(621), U256::from(1_765_000_000 + i as u64), proxy(i)).abi_encode_params())
                    }
                    _ => fail(),
                };
            }
            let i = (0..gs.len()).find(|i| proxy(*i) == to)?;
            match sel {
                s if s == IDisputeGame::l2BlockNumberCall::SELECTOR => ok(U256::from(gs[i].0).abi_encode()),
                s if s == IDisputeGame::rootClaimCall::SELECTOR => ok(gs[i].1.abi_encode()),
                s if s == IDisputeGame::statusCall::SELECTOR => ok(U256::ZERO.abi_encode()),
                _ => fail(),
            }
        });
        (url, portal)
    }

    /// A proof RPC in front of `node` that serves `eth_getBlockByNumber` and `eth_getProof` only
    /// `window` blocks back from the head, as the public Base Sepolia RPCs do (~100–450 blocks).
    fn windowed_rpc(node: String, window: u64) -> String {
        crate::succ::mock::serve_fn(move |req| {
            let m = req["method"].as_str()?.to_string();
            let at = match m.as_str() {
                "eth_getBlockByNumber" => req["params"][0].as_str().map(str::to_string),
                "eth_getProof" => req["params"][2].as_str().map(str::to_string),
                _ => None,
            };
            if let Some(at) = at.filter(|a| a.starts_with("0x")) {
                let b = u64::from_str_radix(at.trim_start_matches("0x"), 16).ok()?;
                let head = hex_u64(&call_failover(&[node.as_str()], "eth_blockNumber", json!([])).ok()?).ok()?;
                if head.saturating_sub(b) > window {
                    return Some(json!({"jsonrpc": "2.0", "id": req["id"], "error": {"code": -32000, "message": format!("distance to target block exceeds maximum proof window ({window})")}}));
                }
            }
            match call_failover(&[node.as_str()], &m, req["params"].clone()) {
                Ok(v) => Some(json!({"jsonrpc": "2.0", "id": req["id"], "result": v})),
                Err(e) => Some(json!({"jsonrpc": "2.0", "id": req["id"], "error": {"code": -32000, "message": e.to_string()}})),
            }
        })
    }

    /// The prefetch end to end on an anvil L2: games every 10 blocks at offset 3, a proof RPC that
    /// serves only 5 blocks back. The cadence is learned from three games; the proof at the
    /// predicted block 33 is fetched when the head passes it; the head then moves 40 blocks on (the
    /// RPC no longer serves 33) and only then does the game at 33 appear. The fetch at the game
    /// fails (range); the stored proof matches its claim, passes the checks and the portal's
    /// `eth_call`, and survives a restart. A game claiming another root than the one stored is
    /// refused; a game off the grid breaks the cadence and stops the prefetch. Needs `anvil` only.
    #[test]
    #[ignore = "needs anvil; run with --ignored front_prefetch_anvil"]
    fn front_prefetch_anvil() {
        use std::process::{Command, Stdio};
        use std::sync::{Arc, Mutex};
        struct Kill(std::process::Child);
        impl Drop for Kill {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let _a = Kill(Command::new("anvil").args(["--port", &port.to_string(), "--silent", "--chain-id", "84532", "--prune-history", "200"]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("anvil on PATH"));
        let node = format!("http://127.0.0.1:{port}");
        let t0 = std::time::Instant::now();
        while call_failover(&[node.as_str()], "eth_chainId", json!([])).is_err() {
            assert!(t0.elapsed().as_secs() < 30, "anvil didn't start");
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        let rpc = |m: &str, p: Value| call_failover(&[node.as_str()], m, p).unwrap();
        let head = || hex_u64(&rpc("eth_blockNumber", json!([]))).unwrap();
        let mine = |n: u64| {
            rpc("anvil_mine", json!([format!("{n:#x}")]));
        };
        // The withdrawal passed at block 26.
        let f = b2a();
        let tx = b2a_tx(&f);
        let wh = withdrawal_hash(tx.nonce, tx.sender, tx.target, tx.value, tx.gasLimit, &tx.data);
        let one = B256::from(U256::from(1));
        mine(25);
        rpc("anvil_setCode", json!([OP_PASSER, "0x00"]));
        rpc("anvil_setStorageAt", json!([OP_PASSER, passer_slot(wh), one]));
        rpc("evm_mine", json!([]));
        let msg_block = head();
        assert_eq!(msg_block, 26);
        let proof_rpc = windowed_rpc(node.clone(), 5);
        let games = Arc::new(Mutex::new(vec![(3, B256::repeat_byte(1)), (13, B256::repeat_byte(2)), (23, B256::repeat_byte(3))]));
        let (l1_url, portal) = mock_l1(games.clone());
        let l1 = Evm::new(l1_url, crate::rpc::Signer::ReadOnly(Address::repeat_byte(0xde))).unwrap();
        let info = portal_info(&l1, portal).unwrap();
        assert_eq!(info.game_type, 621);
        let cfg = PrefetchCfg { on: true, ahead: 6, games: 8, depth: 2, max_age: 10, grace: 1, poll: 1 };
        let t = std::time::Duration::from_secs(10);
        let urls = vec![proof_rpc.clone()];
        let mut pf = Prefetcher::default();
        assert_eq!(pf.observe(&l1, &info, 3, cfg.games).unwrap(), CadenceNews::Learned(Cadence { period: 10, offset: 3 }));
        assert_eq!(pf.newest_game(), Some(23));
        // Nothing due yet: 33 is ahead of the head.
        assert!(pf.fetch(&[(wh, msg_block)], head(), &urls, OP_PASSER, t, &cfg).is_empty());
        mine(35 - head());
        let news = pf.fetch(&[(wh, msg_block)], head(), &urls, OP_PASSER, t, &cfg);
        assert!(matches!(&news[..], [PrefetchNews::Stored { block: 33, sources: 1, .. }]), "{news:?}");
        // A pass while the RPC cannot serve it (a lagging backend, or past its window): failed,
        // tried again on the next pass while within `max_age`.
        let pf_before = pf.clone();
        mine(6);
        let mut late = pf_before.clone();
        late.stored.clear();
        let news = late.fetch(&[(wh, msg_block)], head(), &urls, OP_PASSER, t, &cfg);
        assert!(matches!(&news[..], [PrefetchNews::Failed { block: 33, .. }]), "{news:?}");
        assert!(late.targets(wh, msg_block, head(), &cfg).contains(&33), "retried");
        // The head moves far past 33 (and past 43, 53, 63, beyond max_age): those are given up, 73 is stored.
        mine(34);
        let news = pf.fetch(&[(wh, msg_block)], head(), &urls, OP_PASSER, t, &cfg);
        let missed: Vec<u64> = news.iter().filter_map(|n| if let PrefetchNews::Missed { block, .. } = n { Some(*block) } else { None }).collect();
        assert_eq!(missed, vec![43, 53, 63], "{news:?}");
        assert!(news.iter().any(|n| matches!(n, PrefetchNews::Stored { block: 73, .. })), "{news:?}");
        assert!(pf.fetch(&[(wh, msg_block)], head(), &urls, OP_PASSER, t, &cfg).is_empty(), "a missed block is not tried again");
        // The game at 33 appears now, claiming the node's real output root there.
        let truth = fetch_proof(std::slice::from_ref(&node), OP_PASSER, passer_slot(wh), 33, None, t).unwrap();
        let claim = output_root(&truth.orp);
        games.lock().unwrap().push((33, claim));
        let g = read_game_head(&l1, &info, 3).unwrap();
        assert_eq!((g.l2_block, g.root_claim), (Some(33), Some(claim)));
        // The fetch at the game: past the RPC's window.
        let e = prove_game(&l1, &info, g.clone(), &tx, msg_block, &urls, OP_PASSER, t).unwrap_err();
        assert_eq!(classify_proof_err(&e), ProofOutcome::Range, "{e:#}");
        // The stored proof: its output root is the claim; the checks and the portal's eth_call pass.
        let plan = prove_stored(&l1, &info, g.clone(), &tx, msg_block, &pf).unwrap().expect("a stored proof at 33");
        assert_eq!(plan.output_root, claim);
        assert_eq!(&plan.calldata[..4], &[0x48, 0x70, 0x49, 0x6f]);
        assert!(l1.call(portal, plan.calldata.clone()).is_ok());
        // Restart: the stored proofs come back from the state file and still prove the game.
        let mut saved = Saved::default();
        saved.prefetch.insert(84532, pf.clone());
        let back = Saved::from_json(&saved.to_json()).unwrap().prefetch.remove(&84532).unwrap();
        assert_eq!(prove_stored(&l1, &info, g.clone(), &tx, msg_block, &back).unwrap().unwrap().calldata, plan.calldata);
        // A game at 73 claiming another root than the stored one: refused, never sent.
        games.lock().unwrap().push((73, B256::repeat_byte(0x77)));
        let g73 = read_game_head(&l1, &info, 4).unwrap();
        let e = prove_stored(&l1, &info, g73, &tx, msg_block, &pf).unwrap_err();
        assert!(e.to_string().starts_with("prefetch mismatch"), "{e}");
        // The cadence holds over 3, 13, 23, 33, 73 (a skipped proposal is fine) ...
        assert_eq!(pf.observe(&l1, &info, 5, cfg.games).unwrap(), CadenceNews::Same);
        // ... until a game off the grid: broken, no more prefetch.
        games.lock().unwrap().push((77, B256::repeat_byte(0x78)));
        assert!(matches!(pf.observe(&l1, &info, 6, cfg.games).unwrap(), CadenceNews::Broken(_)));
        mine(20);
        assert!(pf.fetch(&[(wh, msg_block)], head(), &urls, OP_PASSER, t, &cfg).is_empty());
    }

}
