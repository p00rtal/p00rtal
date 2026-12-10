//! p00r-worker — one small binary, several roles.
//!
//! Roles (first argument):
//!   miner      regtest only: mine a Zcash block every INTERVAL seconds
//!   poster     post Zcash checkpoints to the light client with their chain work (most-work
//!              fork choice, escrow v0.07), finalize them, withdraw rewards; answers challenges
//!              on its own checkpoints once proven, through the late window (W-1)
//!   watcher    verify every checkpoint (block, root, chain work, time bound; src/chainwork.rs)
//!              and claim against its own Zcash view (Lane T: the raw tx;
//!              Lane P: the payer's Halo2 proof against the anchor checkpoint, src/lanep.rs);
//!              challenge + slash lies; challenge every claim whose payment tag another fill's
//!              live or settled claim also cites, when it can't see the binding itself (the
//!              duplicate-tag rule: the honest claimant answers, the replay is slashed); slash
//!              only after both respond stages (C-1: an answer in the late stage still pays)
//!   prover     answer challenges on TRUE statements (sim: attests via SimOracleVerifier ≈ SP1;
//!              Lane P: Halo2 proof + the memo rule with the claimant's opening), in either
//!              stage (PROVER_DELAY, PROVER_RESPOND: sim knobs)
//!   adversary  forged checkpoints, tip+1 stall, grief-challenges, reserve-and-abandon,
//!              false Lane T and Lane P claims, fresh-root receiver replays of LP payments on
//!              both lanes (REPLAY_MAX, REPLAY_LANE; on Lane P as the malicious locker, with a
//!              valid Halo2 proof)
//!   user       the locker: open zZEC offers (ORDER_LANES: Lane T and/or Lane P receivers),
//!              expire abandoned fills, reclaim expired offers
//!   lp         honest ZEC liquidity provider: reserve, pay on Zcash (Lane T: transparent +
//!              OP_RETURN; Lane P: an Ironwood output with the fill memo), claim (Lane P with
//!              the Halo2 proof), settle; challenges claims that replay its payments (LP_GUARD),
//!              auto-responds to challenges on its own claims (W-1): the dispute response at
//!              once (LP_DATA, DISPUTES; src/dispute.rs), the on-chain answer once proven,
//!              the response again if stage 1 passes; fills at most `fillCap`; a reservation
//!              that fails waits (LP_RETRY_SECS, doubling) while other offers go first; the
//!              owner's limits (LP_FUND_CAP, LP_MIN_FILL, the zZEC reserve, split roles,
//!              LP_REPLICA_DIR, the drain flag) are in src/limits.rs
//!   house     testnet house bot: user + lp + poster + watcher in one process, one hot key
//!              each, under a shared budget ceiling (see src/house.rs, scripts/house/)
//!   executor   submits users' signed gasless intents (openWithSig, reserveWithSig,
//!              withdrawZzecWithSig, claimWithSig) for their zZEC fee when it covers the gas
//!              (src/executor.rs, src/intents.rs); sponsors the fills it reserves
//!   fronter    buys live fills' payouts with signed front offers, priced from the time left
//!              and the risk, holds the payer's opening sealed, claims and answers (src/front.rs)
//!   front-watcher  the next multichain version's house watcher (audit RF-01): revokes a fronted
//!              root the source never pushed or pushed otherwise, before its 2 h claim age
//!              (src/front_watch.rs)
//!   status    one-shot: roles, pending fills, queue positions, bonds at risk, earnings
//!              (the encrypted journal, src/journal.rs, plus the chain)
//!   report     print protocol state
//!   zfund      regtest only, one-shot: split mature coinbase into the named LP wallets
//!   zaddr      print a t-address: `zaddr miner`, `zaddr lp NAME` (regtest labels) or
//!              `zaddr key PATH` (a key file); `zaddr ua PATH` its unified address (Ironwood +
//!              transparent receivers; zseed-v1 only), `zaddr all PATH` every address as JSON
//!   chainwork H  print the cumulative chain work at Zcash height H (zebrad's `chainwork`, or
//!              the sum of every header's work): a deploy's GENESIS_CHAINWORK
//!   rpc-pipe   read-only JSON-RPC (eth_chainId, eth_blockNumber, eth_getBlockByNumber,
//!              eth_getProof, eth_getLogs, eth_call) over the worker's private route only, one
//!              JSON request per stdin line; refuses a direct route (src/net.rs `rpc_pipe`)
//!
//! One-shots for real networks (they print addresses only, never key material):
//!   keygen PATH   new EVM hot key, written as an encrypted keystore (password from
//!                 KEYSTORE_PASSWORD_FILE), with its own random store secret (PQ5)
//!   keystore-upgrade [PATH]  adds the store secret to a keystore made before PQ5 (PATH or
//!                 KEYSTORE; same hot key and address); every role with sealed stores refuses
//!                 a keystore without one
//!   swap-seed PATH  the swap desk's pool seed: 64 random bytes in the same keystore scheme
//!                 (SWAPDESK_SEED_KEYSTORE; src/swapdesk.rs), mode 0600; prints only the path
//!   zkeygen PATH [--birthday H]  new zseed-v1 Zcash key file (mode 0600), for ZCASH_NETWORK:
//!                 32 bytes of BIP39 entropy (24 words), ZIP 32 account 0; prints its t-address
//!   zwords PATH --confirm  print the key file's 24 words and birthday once, for a restore in
//!                 Zingo or Zashi (the only command that shows key material)
//!   zbalance      the ZCASH_KEY_FILE key's ZEC, JSON (shielded pools with `zsync`)
//!   zsweep --to ADDR [--dry-run]  retire the Zcash key: send its whole ZEC balance minus the
//!                 exact ZIP 317 fee to a unified or t-address (src/zsweep.rs)
//!   address       the EVM address of KEYSTORE
//!   balance       ETH and tzZEC balances of the hot key
//!   faucet        call TestZZEC.faucet() once from the hot key
//!   sweep-gas --to 0x…  retire the worker: send the hot key's whole ETH balance minus the exact
//!                 gas cost to another address; refuses while a bond, credit or tx is in
//!                 flight (src/sweep.rs)
//!   faucet-redeem / faucet-claim evm|zec   the pre-beta faucet, once (src/faucet.rs); long-
//!                 running roles top up automatically when FAUCET_URL is set
//!   ticket new|register|show|check   Sepolia tester-registry claim ticket (src/ticket.rs)
//!
//! Pool mining (feature `miner`, src/mine.rs): `mine` solves Equihash shares for the p00rtal
//! pool (`crates/p00r-pool`, POOL_URL) with the EVM hot key as identity; MINE_THREADS (default
//! 1, capped by MINE_MEM_MB / the cgroup limit), MINE_PAYOUT_UA, MINE_ONLY_CHARGING,
//! MINE_WIFI_ONLY. No EVM state file needed.
//!
//! Network privacy (src/net.rs, src/privacy.rs; feature `privacy`, on by default): reads over
//! embedded Tor, sends over an on-demand Nym mixnet client (Tor if unreachable), local
//! endpoints direct, fails closed unless ALLOW_CLEARNET=1. SOCKS_PROXY overrides it.
//! The mixnet client is the separate `p00r-nym` binary (p00r-nym/, installed next to this one
//! or at NYM_BIN): nym-sdk and Arti can't link into one binary (both bundle sqlite).
//!
//! Watcher sends: each pass plans its duties (challenges before slashes and finalizes,
//! earliest challenge deadline first, expired ones dropped) and sends them as one pipelined
//! batch: sequential nonces without waiting for receipts, a stuck nonce re-signed with 12.5%
//! higher fees after TX_REPLACE_SECS (default 30), capped by MAX_FEE_GWEI (Evm::send_batch).
//! `report` needs no key: without KEYSTORE it reads as a zero address (any chain).
//!
//! Config (env): ZEBRA_RPC, EVM_RPC, STATE (deploy JSON), ACCOUNT (dev-account index),
//! INTERVAL (s, default 5), NAME (log label; also the lp's sim Zcash key label),
//! PAYOUT (0x address rewards and bonds are swept to), RECEIVERS (directory where the user
//! publishes and the lp reads Lane T receivers; default `receivers` next to STATE),
//! RECEIVERS_ALSO (C3: colon-separated directories the lp also reads Lane P receivers from,
//! read-only: the executor's copies of visitors' exit receivers).
//! Real networks: KEYSTORE + KEYSTORE_PASSWORD_FILE (or systemd's LoadCredential
//! `keystore-password`) select a local hot key instead of a dev account; SOCKS_PROXY routes
//! all traffic (src/net.rs); START_BLOCK / LOG_CHUNK bound log scans (a poll catches up at most LOG_CATCHUP_CHUNKS, default 8, chunks within LOG_CATCHUP_SECS, default 10); MAX_FEE_GWEI caps gas
//! price; MAX_TIP_WEI caps the priority fee; DRY_RUN=1 simulates every send; BUDGET_* set
//! ceilings (src/budget.rs). SIGTERM / SIGINT stop a long-running role within STOP_GRACE_SECS
//! (default 8): sends in flight finish or are settled at their worst case (src/stop.rs).
//! Zcash wallet: ZCASH_NETWORK (regtest | testnet | p00rpriv, with ZCASH_HEIGHTS_FILE), ZCASH_KEY_FILE, ZCASH_WALLET_RPC.
//! `lp`, `zfund`, `zaddr`, `zkeygen`, `zwords`, `zbalance`, `zsweep` and real receivers (both
//! lanes) need the `zwallet` feature (`simwallet` is its alias). Feature `zsync` (off by
//! default) adds receive scanning and Ironwood/Orchard spends for `zsweep` and `zbalance`, from
//! two light servers that must agree (ZCASH_LIGHT_SERVERS, src/zsync.rs). Every build verifies
//! Lane P proofs (phones too).
//!
//! Keys: in the sim every role uses an anvil dev account (unlocked, no seed phrase).
//! On real networks the worker generates its own hot key (`keygen`) and sweeps rewards to a
//! user-supplied payout address — users never handle a seed phrase.

mod auditview;
mod bench;
mod backoff;
mod budget;
#[cfg(feature = "zwallet")]
mod burnmint;
mod chainwork;
mod challenge;
mod cprecover;
#[cfg(feature = "cosign")]
mod cosign;
mod datalock;
#[cfg(feature = "zwallet")]
mod dispute;
mod early;
mod evmkey;
#[cfg(test)]
mod anvil_it;
#[cfg(test)]
mod names_it;
mod entrykeep;
mod executor;
mod fallback;
mod faucet;
mod front;
mod front_watch;
#[cfg(test)]
mod front_watch_it;
mod fronter;
mod fronterkit;
mod fronters;
#[cfg(feature = "gpu-broker")]
mod gpubroker;
mod house;
mod inbox;
mod intentapi;
mod intents;
mod journal;
mod keyd;
mod kit;
mod lanep;
mod limits;
mod maker;
mod makerscore;
#[cfg(feature = "miner")]
mod mine;
mod nameresolver;
mod names;
mod namesweep;
mod net;
#[cfg(feature = "zwallet")]
mod lpguard;
#[cfg(feature = "zwallet")]
mod lpsummary;
#[cfg(feature = "zwallet")]
mod payrec;
mod notify;
mod poolrelay;
mod pqseal;
mod swapdesk;
#[cfg(feature = "privacy")]
mod privacy;
mod premium;
mod prune;
mod quantum;
mod queue;
mod rates;
mod refprice;
mod relay;
mod respond;
mod runend;
mod rpc;
mod selfcheck;
mod sshwatch;
mod status;
mod stop;
mod succ;
mod sweep;
mod ticket;
mod workergate;
#[cfg(feature = "zwallet")]
mod zsweep;
#[cfg(feature = "zsync")]
mod zsync;
#[cfg(feature = "zwallet")]
mod zwallet;

use alloy_primitives::{Address, B256, U256, keccak256};
use alloy_sol_types::{SolCall, SolEvent, SolValue, sol};
use anyhow::{Context, Result};
use budget::{Budget, Res};
use chainwork::Verdict;
use rpc::{Evm, Signer, Zcash};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

sol! {
    #[derive(Default)]
    struct Checkpoint {
        uint32 height;
        uint64 parentId;
        uint64 postedAt;
        uint64 challengedAt;
        uint64 finalizedAt;
        uint8 status;
        address poster;
        address challenger;
        bool challengerCommitted;
        bytes32 blockHash;
        bytes32 ironwoodRoot;
    }

    #[derive(Default)]
    struct CheckpointStatement {
        uint32 parentHeight;
        bytes32 parentHash;
        uint32 height;
        bytes32 blockHash;
        bytes32 ironwoodRoot;
        uint32 depth;
        uint256 parentChainWork;
        uint256 chainWork;
        uint64 maxTime;
    }

    #[derive(Default)]
    struct PaymentStatement {
        bytes32 orderId;
        uint256 fillId;
        bytes32 recvRoot;
        uint16 leafIndex;
        uint256 amount;
        uint32 minHeight;
        uint32 maxHeight;
        address claimant;
        address beneficiary;
        bytes32 fillBinding;
        bytes32 paymentTag;
        uint32 anchorHeight;
        bytes32 anchorBlockHash;
        bytes32 ironwoodRoot;
        uint8 lane;
        bytes32 dataHash;
    }

    interface ILightClient {
        function tipHeight() external view returns (uint32);
        function tipId() external view returns (uint64);
        function nextId() external view returns (uint64);
        function pool() external view returns (uint256);
        function depth() external view returns (uint32);
        function leader(uint64 parentId) external view returns (uint64);
        function challengeWindow() external view returns (uint64);
        function respondWindow() external view returns (uint64);
        function lateRespondWindow() external view returns (uint64);
        function timeSlack() external view returns (uint64);
        function maxSpan() external view returns (uint32);
        function checkpointBond() external view returns (uint256);
        function challengerBond() external view returns (uint256);
        function challengerBondGas() external view returns (uint256);
        function penalty() external view returns (uint8);
        function provenLeader(uint64 parentId) external view returns (uint64);
        function checkpoint(uint64 id) external view returns (Checkpoint memory);
        function chainWork(uint64 id) external view returns (uint256);
        function checkpointStatement(uint64 id) external view returns (CheckpointStatement memory);
        function postBond(uint256 work) external view returns (uint256);
        function postCheckpoint(uint32 height, bytes32 blockHash, bytes32 ironwoodRoot, uint256 work) external payable returns (uint64);
        function challengeCheckpoint(uint64 id, bytes32 salt) external payable;
        function commitChallenge(bytes32 c) external;
        function challengeCommit(bytes32 c) external view returns (uint256);
        function respondCheckpoint(uint64 id, bytes calldata proof) external;
        function slashCheckpoint(uint64 id) external;
        function finalizeCheckpoint(uint64 id) external;
        function fundPool(uint256 amount) external;
        function withdrawEth(address to) external;
        function withdrawZzec(address to) external;
        function ethCredit(address) external view returns (uint256);
        function zzecCredit(address) external view returns (uint256);
        function payoutWeek() external view returns (uint256);
        function feeSharesReleaseAt(uint256 w) external view returns (uint256);
        function feeSharePending(address account, uint256 w) external view returns (uint256);
        function releaseFeeShares(address account, uint256[] calldata payoutWeeks) external;
        function commitResponse(bytes32 c) external;
        function responseCommit(bytes32 c) external view returns (uint256);
        function bondOf(uint64 id) external view returns (uint256);
        function challengeBondOf(uint64 id) external view returns (uint256);
        // Successors (src/succ.rs): read on the root only, never taken from an event.
        function successorCount() external view returns (uint256);
        function successor(uint256 k) external view returns (address lc, uint32 from);
        function root() external view returns (address);
        function retired() external view returns (bool);
        function lastGood() external view returns (uint64 id, uint32 height);
        function isAnchorUsable(uint64 id) external view returns (bool);
        function finalCheckpoint(uint64 id) external view returns (uint32 height, bytes32 blockHash, bytes32 ironwoodRoot);
        function firstFinalAbove(uint32 h) external view returns (bool found, uint64 id, uint64 finalizedAt);
        // Roadmap B19 (src/workergate.rs): the demo's worker gate, zero elsewhere.
        function workerGate() external view returns (address);

        event CheckpointPosted(uint64 indexed id, uint64 indexed parentId, uint32 height, bytes32 blockHash, bytes32 ironwoodRoot, address poster);
    }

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

    struct OrderState {
        address locker;
        address taker;
        uint64 expiry;
        bool cancelled;
        uint16 nextLeaf;
        uint8 direction;
        address agent;
        uint64 minFill;
        uint256 available;
        bytes32 recvRoot;
    }

    #[derive(Default)]
    struct PremiumSchedule {
        uint16 startBps;
        uint16 endBps;
        uint32 duration;
    }

    #[derive(Default)]
    struct Fill {
        bytes32 orderId;
        uint256 amount;
        address filler;
        uint32 reserveTip;
        uint32 hPay;
        uint32 hProof;
        address beneficiary;
        uint64 backstop;
        uint16 leafIndex;
        uint8 status;
        uint8 claimStatus;
        uint8 lane;
        uint64 checkpointId;
        uint64 postedAt;
        uint64 challengedAt;
        address challenger;
        bool challengerCommitted;
        bool leafSent;
        bytes32 paymentTag;
        bytes32 dataHash;
    }

    struct FrontAuth {
        uint256 fillId;
        address fronter;
        address asset;
        uint256 minOut;
        uint256 nonce;
        uint256 deadline;
    }

    struct Intent {
        uint256 maxFee;
        address executor;
        uint256 nonce;
        uint256 deadline;
        uint64 openAfter;
        address integrator;
        uint16 integratorBps;
        uint8 ethZatRung;
    }

    struct ReserveIntent {
        bytes32 orderId;
        uint256 amount;
        address beneficiary;
        uint16 premiumBps;
    }

    struct WithdrawIntent {
        address owner;
        address to;
        uint256 amount;
    }

    struct ClaimIntent {
        uint256 fillId;
        uint64 checkpointId;
        uint8 lane;
        bytes32 paymentTag;
        bytes32 dataHash;
    }

    /// The escrow extension (v0.07+): called at the escrow's own address (its fallback
    /// delegatecalls the extension).
    interface IEscrowExt {
        function commitChallenge(bytes32 c) external;
        function challengeCommit(bytes32 c) external view returns (uint256);
        function openWithPremium(Order calldata o, PremiumSchedule calldata p) external returns (bytes32);
        function openWithSig(Order calldata o, PremiumSchedule calldata p, Intent calldata i, uint256 fee, bytes calldata sig) external returns (bytes32);
        function reserveWithSig(ReserveIntent calldata r, uint32 hPay, Intent calldata i, uint256 fee, bytes calldata sig) external payable returns (uint256);
        function withdrawZzecWithSig(WithdrawIntent calldata w, Intent calldata i, uint256 fee, bytes calldata sig) external;
        function claimWithSig(ClaimIntent calldata c, bytes calldata data, Intent calldata i, uint256 fee, bytes calldata sig) external payable;
        function fallbackOpensAt(uint256 fillId) external view returns (uint256);
        function frontDigest(FrontAuth calldata a, address holder) external view returns (bytes32);
        function front(FrontAuth calldata a, uint256 amountOut, bytes calldata holderSig, bytes calldata claimantSig) external;
        function commitResponse(bytes32 c) external;
        function invalidateNonces(uint256 wordPos, uint256 mask) external;
        function frontNonceUsed(address holder, uint256 nonce) external view returns (bool);
        function premiumSplit(uint256 premium) external view returns (uint256 toLp, uint256 share);
        function orderPremium(bytes32 id) external view returns (uint16 bps, bool lockerPays);
        function reservable(bytes32 id) external view returns (uint256);
        function domainSeparator() external view returns (bytes32);
        // v0.11 (the second extension, at the escrow's address too)
        function premiumSchedule(bytes32 id) external view returns (uint16 startBps, uint16 endBps, uint32 duration, uint40 start, bool lockerPays);
        function premiumAt(bytes32 id, uint256 t) external view returns (uint16);
        function feeCapFor(uint256 gasUsed, uint256 gasPrice, uint8 rung) external view returns (uint256);
        function feeCapParams() external view returns (bool on, uint256 tipWei);
        function rotation() external view returns (address);
        function leafWait() external view returns (uint64);
        function markLeafSent(uint256 fillId) external;
        function releaseUnserved(uint256 fillId, uint256 nonce, uint256 deadline, bytes calldata sig) external;
    }

    interface IEscrow {
        function open(Order calldata o) external returns (bytes32);
        function orderId(Order calldata o) external view returns (bytes32);
        function cancel(bytes32 id) external;
        function reclaimExpired(bytes32 id) external;
        function reserve(bytes32 id, uint256 amount, uint32 hPay) external payable returns (uint256);
        function reserveFor(bytes32 id, uint256 amount, address beneficiary, uint32 hPay) external payable returns (uint256);
        function claim(uint256 fillId, uint64 checkpointId, uint8 lane, bytes32 paymentTag, bytes calldata data) external;
        function challengeClaim(uint256 fillId, bytes32 salt) external payable;
        function respondClaim(uint256 fillId, bytes calldata proof) external;
        function slashClaim(uint256 fillId) external;
        function finalizeClaim(uint256 fillId) external;
        function expireFill(uint256 fillId) external;
        function flushPool() external;
        function withdrawEth(address to) external;
        function withdrawZzec(address to) external;
        function getOrder(bytes32 id) external view returns (OrderState memory);
        function minPayLead() external view returns (uint32);
        function maxPayWindow() external view returns (uint32);
        function fillZzecBond(uint256 amount) external view returns (uint256);
        function getFill(uint256 fillId) external view returns (Fill memory);
        function paymentStatement(uint256 fillId, uint64 checkpointId, uint8 lane, bytes32 paymentTag, bytes32 dataHash) external view returns (PaymentStatement memory);
        function fillBinding(uint256 fillId) external view returns (bytes32);
        function claimsClosed(uint256 fillId) external view returns (bool);
        function fillBond() external view returns (uint256);
        function challengerBond() external view returns (uint256);
        function challengerBondGas() external view returns (uint256);
        function challengeWindow() external view returns (uint64);
        function respondWindow() external view returns (uint64);
        function lateRespondWindow() external view returns (uint64);
        function fillCap() external view returns (uint256);
        function confirmations() external view returns (uint32);
        function totalLocked() external view returns (uint256);
        function poolDue() external view returns (uint256);
        function ethCredit(address) external view returns (uint256);
        function zzecCredit(address) external view returns (uint256);
        // v0.05-v0.08
        function payoutHolder(uint256 fillId) external view returns (address);
        function claimant(uint256 fillId) external view returns (address);
        function settlementAmounts(uint256 fillId) external view returns (uint256 toHolder, uint256 toLocker, uint256 fee, uint256 premium, uint256 share, uint256 toExecutor, uint256 extraShare);
        function premiumFor(uint256 amount, uint16 bps) external pure returns (uint256);
        function premiumShareBps() external view returns (uint16);
        function protocolFeeBps() external view returns (uint16);
        function maxPremiumBps() external view returns (uint16);
        // v0.10: Cap A, the premium that is shared and counted for points; bounds front spreads
        function rewardPremiumCapBps() external view returns (uint16);
        function sponsorHeadStart() external view returns (uint64);
        function challengeBond() external view returns (uint256);
        function claimChallengeBond(uint256 fillId) external view returns (uint256);
        function nonceBitmap(address owner, uint256 word) external view returns (uint256);
        function capacityAt(uint256 height) external view returns (uint256);
        function claimSlot(uint256 fillId) external view returns (uint256 capEnd, uint256 notBefore);
        function queueEnds() external view returns (uint256 capQueue, uint256 slotEnd);
        function responseCommit(bytes32 c) external view returns (uint256);
        function nextFillId() external view returns (uint256);

        event OrderOpened(bytes32 indexed orderId, Order order);
        event FillReserved(uint256 indexed fillId, bytes32 indexed orderId, address filler, address beneficiary, uint256 amount, uint16 leafIndex, uint32 hPay, uint32 hProof);
        event IntentExecuted(address indexed signer, address indexed executor, uint256 nonce, uint256 fee);
        event ClaimPosted(uint256 indexed fillId, uint64 checkpointId, uint8 lane, bytes32 paymentTag, bytes data);
        event FillFronted(uint256 indexed fillId, address indexed fronter);
        event FallbackClaimed(uint256 indexed fillId, address indexed executor);
        event ClaimChallenged(uint256 indexed fillId, address challenger);
    }

    interface IWorkerGate {
        function isWorker(address) external view returns (bool);
    }

    interface IToken {
        function faucet() external;
        function approve(address spender, uint256 amount) external returns (bool);
        function transfer(address to, uint256 amount) external returns (bool);
        function balanceOf(address) external view returns (uint256);
        function allowance(address owner, address spender) external view returns (uint256);
        // EIP-2612 (zZEC is OpenZeppelin's ERC20Permit): a visitor's permit through the intent
        // endpoint (src/intentapi.rs).
        function permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external;
        function nonces(address owner) external view returns (uint256);
        function name() external view returns (string);
    }

    // contracts/src/TesterRegistry.sol: a visitor's hidden registration, sent by the executor
    // for the intent endpoint (src/intentapi.rs, `INTENT_REGISTRY`).
    interface ITesterRegistry {
        function register(address workerKey, bytes32 claimCommitment, uint64 nonce, uint64 deadline, bytes calldata sig) external;
        function recordOf(address workerKey) external view returns (bytes32 claimCommitment, uint64 nonce);
        function isExcluded(address workerKey) external view returns (bool);
        function frozen() external view returns (bool);
    }

    // contracts/src/TesterBadge.sol: a tester's badge, sent by the executor for the intent
    // endpoint (src/intentapi.rs, `INTENT_BADGE`).
    interface ITesterBadge {
        function mint(address recipient, bytes32 feedbackHash, uint256 referrer, uint64 deadline, uint64 nonce, bytes calldata sig) external returns (uint256);
        function totalSupply() external view returns (uint256);
        function badgeOf(address recipient) external view returns (uint256);
        function badgeBySigner(address signer) external view returns (uint256);
        function isExcluded(address key) external view returns (bool);
        function closed() external view returns (bool);
    }

    // contracts/src/P00lKeyRegistry.sol: a 0x address's p00l key (address version 5), registered
    // by the executor for the intent endpoint (src/intentapi.rs, `INTENT_KEYREG`).
    interface IP00lKeyRegistry {
        function register(address owner, bytes32 pk, bytes32 kpk, bytes32 ekHash, bytes calldata ek, uint64 deadline, uint64 nonce, bytes calldata sig) external returns (bytes32);
        function keyOf(address owner) external view returns (bytes32 addrHash, uint64 publishedBlock, uint64 nonce);
        function publishedAt(bytes32 addrHash) external view returns (uint64);
    }

    interface ISimVerifier {
        function checkpointKey(CheckpointStatement memory s) external pure returns (bytes32);
        function paymentKey(PaymentStatement memory s) external pure returns (bytes32);
        function attest(bytes32 key) external;
        function isTrue(bytes32 key) external view returns (bool);
        // PreBetaAttestedVerifier only (the sim's SimOracleVerifier has neither): read once at
        // the prover's start to warn when its keys cannot reach the threshold.
        function threshold() external view returns (uint8);
        function isAttester(address a) external view returns (bool);
    }
}

// Checkpoint status (ZcashLightClient.Status)
const CP_PENDING: u8 = 1;
const CP_CHALLENGED: u8 = 2;
const CP_PROVEN: u8 = 3;
const CP_FINAL: u8 = 4;
const CP_REJECTED: u8 = 5;
const CP_STALE: u8 = 6;
/// Final, Rejected or Stale: the checkpoint can never change again.
fn cp_terminal(status: u8) -> bool {
    status >= CP_FINAL
}
// Fill status / claim status (P00rtalEscrow.FillStatus / ClaimStatus)
const FILL_RESERVED: u8 = 1;
const FILL_SETTLED: u8 = 2;
const FILL_RELEASED: u8 = 3;
const CL_NONE: u8 = 0;
const CL_PENDING: u8 = 1;
const CL_CHALLENGED: u8 = 2;
const CL_PROVEN: u8 = 3;

const LANE_T: u8 = 0;
const LANE_P: u8 = 1;

fn lane_name(lane: u8) -> &'static str {
    match lane {
        LANE_T => "T",
        LANE_P => "P",
        2 => "Z",
        _ => "?",
    }
}

struct Ctx {
    name: String,
    z: Zcash,
    evm: Evm,
    /// The root light client (STATE `lightClient`): generation 0, the one the escrow reads and
    /// the only one that spawns successors (src/succ.rs).
    lc_root: Address,
    /// The light client this role works on now ([`Ctx::lc`]): the root, or a successor while a
    /// watcher judges that generation or a poster posts on the latest one ([`Ctx::on_lc`]).
    lc_now: std::cell::Cell<(u64, Address)>,
    escrow: Address,
    zzec: Address,
    verifier: Address,
    interval: u64,
    /// Where rewards and returned bonds are swept (PAYOUT env; defaults to the hot account).
    payout: Address,
    /// First block worth scanning for events (STATE `startBlock`, or START_BLOCK).
    start_block: u64,
    /// Spending ceilings (house bot, or any worker with BUDGET_* set).
    budget: Option<Arc<Budget>>,
    /// The local-store keys, from the keystore's store secret (src/journal.rs, PQ5); None for
    /// dev accounts (the sim), which use a public fixture.
    store_key: Option<journal::StoreKey>,
    /// The encrypted action journal (JOURNAL; `off` disables it).
    journal: Option<journal::Journal>,
    /// The zZEC the LP keeps on the hot key for its bonds and gas (src/limits.rs): while the key
    /// holds less, its zZEC credits are pulled to the key itself instead of PAYOUT.
    zzec_reserve: std::sync::OnceLock<U256>,
    /// The end of the demo's run (`RUN_ENDS_AT`, else STATE `runEndsAt`; src/runend.rs): the
    /// activity bot and the LP's new reserves stop there.
    run_end: Option<runend::RunEnd>,
    /// The house's traffic (src/house.rs): always simulated activity (DECISIONS 2026-12-06: the
    /// house's activity is a series of its own). Some(load label, empty when HOUSE_LOAD is unset):
    /// every log line and journal event of this role says so.
    sim: Option<String>,
    /// The `prover` role's second attester key (KEYSTORE2, same password file): the
    /// PreBetaAttestedVerifier makes a statement true only at its threshold of distinct
    /// attesters, so one verifier service holding two of them casts both votes
    /// ([`attest_statement`]). None elsewhere, and when KEYSTORE2 is unset or names no file.
    co_attester: Option<Evm>,
}

/// The log name of a role: a house role's says it is simulated, and which load drives it.
fn log_name(name: &str, sim: Option<&str>) -> String {
    match sim {
        None => name.to_string(),
        Some("") => format!("{name} simulated"),
        Some(load) => format!("{name} simulated load={load}"),
    }
}

/// A journal event's fields with the house's tag: `simulated`, `house`, and the load's label.
fn sim_fields(mut fields: serde_json::Value, sim: Option<&str>) -> serde_json::Value {
    if let (Some(load), Some(m)) = (sim, fields.as_object_mut()) {
        m.insert("simulated".into(), true.into());
        m.insert("house".into(), true.into());
        if !load.is_empty() {
            m.insert("load".into(), load.into());
        }
    }
    fields
}

/// See [`Ctx::on_lc`].
struct LcScope<'a> {
    ctx: &'a Ctx,
    back: (u64, Address),
}

impl Drop for LcScope<'_> {
    fn drop(&mut self) {
        self.ctx.lc_now.set(self.back);
    }
}

fn env(k: &str, d: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| d.to_string())
}

/// The hot key from KEYSTORE (+ password), or else the dev account ACCOUNT (the sim). `report`
/// without a KEYSTORE signs nothing, so it needs no dev account (geth and real chains have none).
fn signer_from_env(role: &str) -> Result<Signer> {
    match std::env::var("KEYSTORE") {
        // E2 (CLAIM_KEY_STORAGE=client): the client sends the password to the key agent.
        Ok(path) if env("KEYSTORE_PASSWORD_FROM", "") == "agent" => {
            let pw = keyd::claim_password(&keyd::socket_path())?;
            Ok(Signer::Key(evmkey::HotKey::load_with(path.as_ref(), &pw)?))
        }
        Ok(path) => Ok(Signer::Key(evmkey::HotKey::load(path.as_ref(), &evmkey::password_path()?)?)),
        Err(_) if role == "report" => Ok(Signer::ReadOnly(Address::ZERO)),
        Err(_) => Ok(Signer::Dev(env("ACCOUNT", "0").parse()?)),
    }
}

/// The EVM endpoint for `signer` from the environment. EVM_RPCS (comma-separated; the first is
/// the primary) cross-checks the watcher's reads against several EVM sources
/// (an internal record §3; EVM_MIN_AGREE, default 2); else EVM_RPC.
fn evm_from_env(signer: Signer, dry_run: bool, budget: Option<Arc<Budget>>) -> Result<Evm> {
    let evm_urls: Vec<String> = env("EVM_RPCS", "").split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    let primary = evm_urls.first().cloned().unwrap_or_else(|| env("EVM_RPC", "http://127.0.0.1:8545"));
    let mut evm = Evm::new(primary, signer)?;
    if evm_urls.len() > 1 {
        evm.set_sources(evm_urls[1..].to_vec(), env("EVM_MIN_AGREE", "2").parse().context("EVM_MIN_AGREE")?);
    }
    evm.dry_run = dry_run;
    evm.budget = budget;
    Ok(evm)
}

/// The prover's optional second attester key: the keystore at `path` (KEYSTORE2), decrypted with
/// the hot key's password file. None when unset or empty, and when the file does not exist (the
/// rehearsal names it on every run, but only the vault's 84532 keys write it; logged). Refused
/// when it holds the hot key itself: the verifier counts one vote per attester.
fn second_attester_key(path: Option<&str>, first: Address, password: impl FnOnce() -> Result<std::path::PathBuf>, log: impl Fn(&str)) -> Result<Option<evmkey::HotKey>> {
    let Some(path) = path.map(str::trim).filter(|p| !p.is_empty()) else { return Ok(None) };
    if !std::path::Path::new(path).exists() {
        log(&format!("KEYSTORE2 {path} does not exist: attesting with the hot key alone (one vote per statement)"));
        return Ok(None);
    }
    let k = evmkey::HotKey::load(path.as_ref(), &password()?).context("KEYSTORE2 (the second attester key; same password file as KEYSTORE)")?;
    anyhow::ensure!(k.address != first, "KEYSTORE2 holds the same key as KEYSTORE ({first:#x}): the verifier needs a second, distinct attester");
    log(&format!("second attester key {:#x} (KEYSTORE2): two votes per statement", k.address));
    Ok(Some(k))
}

fn log_line(name: &str, msg: &str) {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    println!("{t} [{name}] {}", net::redact(msg));
}

impl Ctx {
    fn load(role: &str) -> Result<Self> {
        let budget = Budget::from_env(false)?.map(Arc::new);
        let mut ctx = Self::load_as(env("NAME", "worker"), signer_from_env(role)?, budget, budget::dry_run_from_env())?;
        if role == "prover" {
            let path = std::env::var("KEYSTORE2").ok();
            if let Some(k) = second_attester_key(path.as_deref(), ctx.evm.from, evmkey::password_path, |m| ctx.log(m))? {
                ctx.co_attester = Some(evm_from_env(Signer::Key(k), ctx.evm.dry_run, ctx.budget.clone())?);
            }
        }
        Ok(ctx)
    }

    fn load_as(name: String, signer: Signer, budget: Option<Arc<Budget>>, dry_run: bool) -> Result<Self> {
        let state_path = env("STATE", "sim/state/eth.json");
        let state: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&state_path).with_context(|| state_path.clone())?)?;
        let addr = |k: &str| -> Result<Address> { Ok(state[k].as_str().context(k.to_string())?.parse()?) };
        let store_key = match &signer {
            Signer::Key(k) => Some(journal::StoreKey::of(k)?),
            _ => None,
        };
        let evm = evm_from_env(signer, dry_run, budget.clone())?;
        // A deployment file for another chain would make every call wrong: refuse it.
        if let Some(want) = state["chainId"].as_u64() {
            let got = evm.chain_id()?;
            anyhow::ensure!(got == want, "STATE is for chain {want} but EVM_RPC serves chain {got}");
        }
        let payout = payout_to(std::env::var("PAYOUT").ok().as_deref(), evm.from)?;
        let start_block = match std::env::var("START_BLOCK") {
            Ok(b) => b.parse().context("START_BLOCK")?,
            Err(_) => state["startBlock"].as_u64().unwrap_or(0),
        };
        let mut ctx = Self {
            name,
            z: Zcash::from_env()?,
            evm,
            lc_root: addr("lightClient")?,
            lc_now: std::cell::Cell::new((0, addr("lightClient")?)),
            escrow: addr("escrow")?,
            zzec: addr("zzec")?,
            // Only the sim deploys SimOracleVerifier; testnet deployments may leave it out.
            verifier: addr("verifier").unwrap_or(Address::ZERO),
            interval: env("INTERVAL", "5").parse()?,
            payout,
            start_block,
            budget,
            store_key,
            journal: None,
            zzec_reserve: std::sync::OnceLock::new(),
            run_end: runend::load(&state)?,
            sim: None,
            co_attester: None,
        };
        // The data directory's lock (src/datalock.rs) decides who may write the journal.
        let writes = Access::current().take(&datalock::data_dir(&ctx.name), |m| ctx.log(m))?;
        if env("JOURNAL", "") != "off" && ctx.evm.from != Address::ZERO {
            let (path, sealer) = (journal::default_path(&ctx.name), ctx.sealer("journal"));
            ctx.journal = Some(if writes { journal::Journal::open(path, sealer, &ctx.name)? } else { journal::Journal::open_reader(path, sealer, &ctx.name)? });
        }
        Ok(ctx)
    }

    /// The light client this role works on now: the root unless [`Ctx::on_lc`] is in force.
    fn lc(&self) -> Address {
        self.lc_now.get().1
    }

    /// The generation of [`Ctx::lc`] (0: the root).
    fn lc_gen(&self) -> u64 {
        self.lc_now.get().0
    }

    /// Works on generation `k`, at `lc`, until the guard drops (then the previous one again).
    fn on_lc(&self, k: u64, lc: Address) -> LcScope<'_> {
        LcScope { ctx: self, back: self.lc_now.replace((k, lc)) }
    }

    /// A sealer for one local purpose (`journal`, `openings`), from the hot key; the sim's dev
    /// accounts get a public fixture key.
    fn sealer(&self, purpose: &str) -> journal::Sealer {
        match &self.store_key {
            Some(k) => k.sealer(purpose),
            None => journal::Sealer::sim_fixture(self.evm.from, purpose),
        }
    }

    /// Like [`Ctx::sealer`], but the sim's dev accounts all share one fixture key (it hides
    /// nothing either way), so the sim report can audit what it needs: the LP paid books and
    /// the verifier's dispute responses.
    #[cfg_attr(not(feature = "zwallet"), allow(dead_code))]
    fn sealer_shared(&self, purpose: &str) -> journal::Sealer {
        match &self.store_key {
            Some(k) => k.sealer(purpose),
            None => journal::Sealer::sim_fixture(Address::ZERO, purpose),
        }
    }

    /// This role's retention schedule (src/prune.rs), its done book sealed in the data directory.
    fn pruner(&self) -> Result<prune::Pruner> {
        prune::Pruner::new(prune::DoneBook::open(prune::DoneBook::default_path(&self.name), self.sealer("done"))?)
    }

    /// One retention pass, at most once per PRUNE_EVERY: `stores` and this worker's journal drop
    /// the Zcash details of fills done (settled or released) more than 4 days ago. Counts only
    /// are logged; a failure is logged and retried at the next pass.
    fn retention(&self, p: &mut prune::Pruner, stores: &mut [&mut dyn prune::FillStore]) {
        if !p.due() {
            return;
        }
        let mut js = self.journal.as_ref().map(prune::JournalStore);
        let mut all: Vec<&mut dyn prune::FillStore> = stores.iter_mut().map(|s| &mut **s as &mut dyn prune::FillStore).collect();
        if let Some(j) = js.as_mut() {
            all.push(j);
        }
        let mut terminal = |f: &str| f.parse::<U256>().ok().and_then(|id| self.fill(id).ok()).map(|f| f.status != FILL_RESERVED);
        match prune::pass(&mut p.done, &mut all, prune::today(), &mut terminal) {
            Ok(r) if r.dropped > 0 => self.log(format!("retention: {} entries lost their Zcash details (fills done more than {} days ago)", r.dropped, prune::BUFFER_DAYS)),
            Ok(_) => {}
            Err(e) => self.log(format!("WARNING retention pass: {}", short(&e.to_string()))),
        }
    }

    /// Appends to the encrypted journal (a write failure is logged, never fatal).
    fn note(&self, kind: &str, fields: serde_json::Value) {
        if let Some(j) = &self.journal {
            if let Err(e) = j.append(kind, sim_fields(fields, self.sim.as_deref())) {
                self.log(format!("WARNING journal: {}", short(&e.to_string())));
            }
        }
    }

    /// Signs an EIP-712 digest (fronts, intents): the hot key, or the dev account through the
    /// node (`eth_sign` can't be used: it prefixes the message), so dev accounts can't sign.
    fn sign_digest(&self, h: B256) -> Result<[u8; 65]> {
        self.evm.sign_hash(h)
    }

    fn log(&self, msg: impl AsRef<str>) {
        log_line(&log_name(&self.name, self.sim.as_deref()), msg.as_ref());
    }

    /// Holds `amount` of a metered resource; false (and logged) if a ceiling refuses it.
    fn reserve(&self, r: Res, amount: u128) -> bool {
        match &self.budget {
            None => true,
            Some(b) => match b.reserve(r, amount) {
                Ok(()) => true,
                Err(e) => {
                    self.log(format!("skip: {e}"));
                    false
                }
            },
        }
    }

    fn settle(&self, r: Res, held: u128, actual: u128) {
        if let Some(b) = &self.budget {
            b.settle(r, held, actual);
        }
    }

    #[cfg(feature = "zwallet")]
    /// `try_send` that may spend gas from `hold` (budget this caller reserved earlier for exactly
    /// this kind of send); what it uses is taken out of `hold`.
    fn send_from_hold<C: SolCall>(&self, what: &str, to: Address, c: C, value: U256, hold: &mut u128) -> bool {
        self.evm.gas_credit.set(*hold);
        let ok = self.try_send(what, to, c, value);
        *hold = self.evm.gas_credit.replace(0);
        ok
    }

    fn view<C: SolCall>(&self, to: Address, c: C) -> Result<C::Return> {
        let out = self.evm.call(to, c.abi_encode())?;
        Ok(C::abi_decode_returns(&out)?)
    }

    fn send<C: SolCall>(&self, to: Address, c: C, value: U256) -> Result<B256> {
        self.evm.send(to, c.abi_encode(), value)
    }

    fn try_send<C: SolCall>(&self, what: &str, to: Address, c: C, value: U256) -> bool {
        self.try_send_as(&self.evm, what, to, c, value)
    }

    /// [`Ctx::try_send`] from another key of this worker (the prover's second attester).
    fn try_send_as<C: SolCall>(&self, evm: &Evm, what: &str, to: Address, c: C, value: U256) -> bool {
        match evm.send(to, c.abi_encode(), value) {
            Ok(_) => {
                self.log(format!("ok   {what}"));
                true
            }
            Err(e) => {
                match budget::is_dry_run(&e) {
                    Some(d) => self.log(format!("dry  {what}: {}", d.0)),
                    None => self.log(format!("fail {what}: {}", short(&e.to_string()))),
                }
                false
            }
        }
    }

    /// Sends `actions` pipelined (src/rpc.rs `send_batch`), in the order given; logs each
    /// outcome like `try_send`. Returns how many went through.
    fn try_send_batch(&self, actions: &[Action]) -> usize {
        if actions.is_empty() {
            return 0;
        }
        let txs: Vec<(Address, Vec<u8>, U256)> = actions.iter().map(|a| (a.to, a.data.clone(), a.value)).collect();
        let mut ok = 0;
        for (a, r) in actions.iter().zip(self.evm.send_batch(&txs)) {
            match r {
                Ok(_) => {
                    ok += 1;
                    self.log(format!("ok   {}", a.what));
                    // A slash of ours: our challenge was upheld (a catch; drill catches too).
                    if a.duty == Duty::Slash {
                        notify::alert(notify::Event::Catch, format!("catch {}", a.what), None, None);
                    }
                }
                Err(e) => match budget::is_dry_run(&e) {
                    Some(d) => self.log(format!("dry  {}: {}", a.what, d.0)),
                    None => self.log(format!("fail {}: {}", a.what, short(&e.to_string()))),
                },
            }
        }
        ok
    }

    fn cp(&self, id: u64) -> Result<Checkpoint> {
        self.view(self.lc(), ILightClient::checkpointCall { id })
    }

    fn fill(&self, id: U256) -> Result<Fill> {
        self.view(self.escrow, IEscrow::getFillCall { fillId: id })
    }

    /// E2e: many fills at once (a watcher's round), each with whether its sources split (Q4).
    fn fills(&self, ids: &[U256]) -> Vec<(Result<Fill>, bool)> {
        let reqs: Vec<(Address, Vec<u8>)> = ids.iter().map(|id| (self.escrow, IEscrow::getFillCall { fillId: *id }.abi_encode())).collect();
        self.evm.call_many(&reqs).into_iter().map(|(r, split)| (r.and_then(|b| Ok(IEscrow::getFillCall::abi_decode_returns(&b)?)), split)).collect()
    }

    /// E2e: many checkpoints of the light client in force at once, as [`Ctx::fills`].
    fn cps(&self, ids: &[u64]) -> Vec<(Result<Checkpoint>, bool)> {
        let lc = self.lc();
        let reqs: Vec<(Address, Vec<u8>)> = ids.iter().map(|id| (lc, ILightClient::checkpointCall { id: *id }.abi_encode())).collect();
        self.evm.call_many(&reqs).into_iter().map(|(r, split)| (r.and_then(|b| Ok(ILightClient::checkpointCall::abi_decode_returns(&b)?)), split)).collect()
    }

    /// The chain head's timestamp; each successful read also marks the worker alive
    /// (src/notify.rs: the heartbeat and the lag alerts).
    fn now(&self) -> Result<u64> {
        let t = self.evm.timestamp()?;
        notify::alive(t);
        Ok(t)
    }

    /// `role`'s gate at the end of the demo's run (src/runend.rs); on the Base test network
    /// `user` and `lp` refuse to start without one (roadmap F22).
    fn run_gate(&self, role: &str) -> Result<runend::Gate> {
        runend::require(role, self.evm.chain_id()?, self.run_end)?;
        Ok(runend::Gate::new(role, self.run_end))
    }

    /// Roadmap B19 (src/workergate.rs): refuse to start a role whose calls the deployment's
    /// worker gate refuses for this key. A deployment from before B19 has no `workerGate()`, so
    /// a failed read means no gate; the contracts enforce the gate either way.
    fn check_worker_gate(&self, role: &str) -> Result<()> {
        if !workergate::gated(role) {
            return Ok(());
        }
        let Ok(gate) = self.view(self.lc(), ILightClient::workerGateCall {}) else { return Ok(()) };
        let listed = !gate.is_zero() && self.view(gate, IWorkerGate::isWorkerCall(self.evm.from))?;
        match workergate::refusal(role, self.evm.from, gate, listed) {
            Some(why) => anyhow::bail!(why),
            None => Ok(()),
        }
    }

    /// Pull ETH and zZEC credits from both contracts to the payout address. Header-pool fee
    /// shares wait in the light client for their payout week + dispute buffer; matured ones
    /// are released to our credit first.
    fn sweep(&self) -> Result<()> {
        let me = self.evm.from;
        self.release_fee_shares()?;
        for (c, label) in [(self.lc(), "light client"), (self.escrow, "escrow")] {
            let e = if c == self.lc() {
                self.view(c, ILightClient::ethCreditCall(me))?
            } else {
                self.view(c, IEscrow::ethCreditCall(me))?
            };
            let z = if c == self.lc() {
                self.view(c, ILightClient::zzecCreditCall(me))?
            } else {
                self.view(c, IEscrow::zzecCreditCall(me))?
            };
            // withdrawEth(address) / withdrawZzec(address) have the same selector on both contracts.
            if !e.is_zero() {
                self.try_send(&format!("sweep {e} wei from {label}"), c, ILightClient::withdrawEthCall { to: self.payout }, U256::ZERO);
            }
            if !z.is_zero() {
                let keep = self.zzec_reserve.get().copied().unwrap_or(U256::ZERO);
                let to = if !keep.is_zero() && self.view(self.zzec, IToken::balanceOfCall(me))? < keep { me } else { self.payout };
                self.try_send(&format!("sweep {z} tzat from {label}"), c, ILightClient::withdrawZzecCall { to }, U256::ZERO);
            }
        }
        Ok(())
    }
}

impl Ctx {
    /// `releaseFeeShares` for the two payout weeks before the running one, when they are past
    /// their release time and hold something (older weeks were released by earlier sweeps, or
    /// are reachable with `releaseFeeShares` by hand).
    fn release_fee_shares(&self) -> Result<()> {
        let me = self.evm.from;
        let w = self.view(self.lc(), ILightClient::payoutWeekCall {})?;
        let now = U256::from(self.now()?);
        let mut ready = vec![];
        for back in 1..=2u64 {
            let Some(pw) = w.checked_sub(U256::from(back)) else { break };
            if self.view(self.lc(), ILightClient::feeSharesReleaseAtCall { w: pw })? <= now
                && !self.view(self.lc(), ILightClient::feeSharePendingCall { account: me, w: pw })?.is_zero()
            {
                ready.push(pw);
            }
        }
        if !ready.is_empty() {
            self.try_send(&format!("release fee shares of weeks {ready:?}"), self.lc(), ILightClient::releaseFeeSharesCall { account: me, payoutWeeks: ready }, U256::ZERO);
        }
        Ok(())
    }

    /// Approve the escrow for zZEC fill bonds (and try the testnet faucet if we hold none).
    fn ready_fill_bonds(&self) -> Result<()> {
        let me = self.evm.from;
        if self.view(self.escrow, IEscrow::fillZzecBondCall { amount: U256::from(100_000_000u64) })?.is_zero() {
            return Ok(()); // fillBondBps = 0: ETH bond only
        }
        if self.view(self.zzec, IToken::balanceOfCall(me))?.is_zero() && env("FAUCET", "1") != "0" {
            self.try_send("faucet tzZEC (for zZEC fill bonds)", self.zzec, IToken::faucetCall {}, U256::ZERO);
        }
        self.try_send("approve escrow (zZEC fill bonds)", self.zzec, IToken::approveCall { spender: self.escrow, amount: U256::MAX }, U256::ZERO);
        Ok(())
    }

    /// Whether we hold the zZEC bond a reservation of `amount` posts.
    fn can_bond(&self, amount: U256) -> Result<bool> {
        let bond = self.view(self.escrow, IEscrow::fillZzecBondCall { amount })?;
        if bond.is_zero() {
            return Ok(true);
        }
        let have = self.view(self.zzec, IToken::balanceOfCall(self.evm.from))?;
        if have < bond {
            self.log(format!("zZEC {have} tzat below the {bond} tzat fill bond, not reserving"));
            return Ok(false);
        }
        Ok(true)
    }
}

/// The largest intent fee a fill of `amount` on order `oid` can carry: the escrow refuses a
/// reserve or claim intent fee above the holder's payout at the full protocol fee
/// (`_setIntentFee`, `FeeTooHigh`). An optional exit discount only raises the real payout, so this
/// bound is never above the escrow's.
fn intent_fee_cap(ctx: &Ctx, oid: B256, amount: U256) -> Result<u128> {
    let p = ctx.view(ctx.escrow, IEscrowExt::orderPremiumCall { id: oid })?;
    let share = ctx.view(ctx.escrow, IEscrow::premiumShareBpsCall {})?;
    let fee_bps = ctx.view(ctx.escrow, IEscrow::protocolFeeBpsCall {})?;
    Ok(premium::quote(amount.saturating_to(), p.bps, share, fee_bps, p.lockerPays, reward_cap(ctx)?).payout)
}

/// Cap A of the escrow (`rewardPremiumCapBps`, v0.10): only the premium up to it is shared and
/// counted for fill points, and it bounds the front spread. A pre-v0.10 escrow has one cap, so
/// its `maxPremiumBps` stands in (the whole premium is shared there).
pub(crate) fn reward_cap(ctx: &Ctx) -> Result<u16> {
    match ctx.view(ctx.escrow, IEscrow::rewardPremiumCapBpsCall {}) {
        Ok(a) => Ok(a),
        Err(_) => ctx.view(ctx.escrow, IEscrow::maxPremiumBpsCall {}),
    }
}

/// The user's premium for one order of `amount`: the market-aware default (`market`), or the
/// fixed ORDER_PREMIUM_BPS gated against it. Ok((bps, note to log)) or Err(why it is skipped).
fn order_premium(cfg: &UserPremium, amount: u64, now: u64) -> std::result::Result<(u16, Option<String>), String> {
    let market = cfg.quotes.as_ref().map(|d| premium::read_quotes(d)).and_then(|qs| premium::market_bps(&qs, amount as u128, now, cfg.max_age));
    let default = premium::market_default(market.map(|m| m.0), cfg.d, cfg.max);
    let seen = match market {
        Some((m, n)) => format!("market {m} bps from {n} LP quote{}", if n == 1 { "" } else { "s" }),
        None => "no live LP quotes".to_string(),
    };
    let (bps, note) = match cfg.fixed {
        None => (default, Some(format!("market-aware default {default} bps ({seen}; wallet default {}, cap B {})", cfg.d, cfg.max))),
        Some(b) => (b, None),
    };
    if bps == 0 {
        return Ok((0, note));
    }
    // The market-aware default is the user's standing choice: no further confirmation.
    match premium::gate(bps, default, cfg.max, cfg.confirmed || cfg.fixed.is_none(), cfg.overridden) {
        Ok(g) => Ok((bps, [note, g.map(|g| format!("{g} (default {default} bps: {seen})"))].into_iter().flatten().reduce(|a, b| format!("{a}; {b}")))),
        Err(e) => Err(format!("{e} (default {default} bps: {seen})")),
    }
}

/// The user role's premium settings (ORDER_PREMIUM_BPS, PREMIUM_CONFIRM, PREMIUM_OVERRIDE,
/// WALLET_DEFAULT_BPS, LP_QUOTES, QUOTE_MAX_AGE) and the escrow's Cap B.
struct UserPremium {
    /// None = `market` (the market-aware default); Some(0) = no premium.
    fixed: Option<u16>,
    d: u16,
    max: u16,
    confirmed: bool,
    overridden: bool,
    quotes: Option<std::path::PathBuf>,
    max_age: u64,
}

/// The payment deadline we ask for at `reserve`: the observed Zcash head + `margin` (room to
/// get the payment mined, which is also its `nExpiryHeight`), inside the escrow's bounds
/// `[lc_tip + min_lead, lc_tip + max_window]`. None if that leaves fewer than `MIN_MINE_BLOCKS`
/// blocks above the head: the light client lags too far for a safe payment, so don't reserve.
///
/// Wallets must set the payment's `nExpiryHeight <= hPay` (ZIP 203): a payment mined after
/// hPay doesn't count, so an unmined one must not be able to land late.
fn pick_hpay(lc_tip: u32, z_head: u32, min_lead: u32, max_window: u32, margin: u32) -> Option<u32> {
    let lo = lc_tip.checked_add(min_lead)?;
    let hi = lc_tip.checked_add(max_window)?;
    let h = z_head.saturating_add(margin).clamp(lo, hi.max(lo));
    (h >= z_head.saturating_add(MIN_MINE_BLOCKS)).then_some(h)
}

/// Fewest Zcash blocks between the head and hPay we accept to get a payment mined.
const MIN_MINE_BLOCKS: u32 = 5;

/// A log-once message with its numbers dropped: a countdown ("settle slot in 41 s") or a moving
/// gas price must not log a line every round; a change of state still does.
fn note_shape(msg: &str) -> String {
    msg.chars().filter(|c| !c.is_ascii_digit()).collect()
}

fn short(s: &str) -> String {
    s.chars().take(160).collect()
}

/// Blocks per `eth_getLogs` request (LOG_CHUNK). Public RPCs cap the range.
fn log_chunk() -> u64 {
    env("LOG_CHUNK", "10000").parse::<u64>().unwrap_or(10_000).max(1)
}

/// Every log of `address` in `[from, to]`, in LOG_CHUNK-sized requests.
fn logs_range(ctx: &Ctx, address: Address, from: u64, to: u64) -> Result<Vec<rpc::Log>> {
    let chunk = log_chunk();
    let mut out = vec![];
    let mut a = from;
    while a <= to {
        let b = to.min(a + chunk - 1);
        out.extend(ctx.evm.logs(address, a, b)?);
        a = b + 1;
    }
    Ok(out)
}

/// Incremental log scanner over one contract.
struct Scanner {
    next: Option<u64>,
    /// The EVM head at the last poll (0 before the first).
    head: u64,
}

impl Scanner {
    fn new() -> Self {
        Self { next: None, head: 0 }
    }
    /// A scanner that starts at `block` (a successor light client: no log of it is older).
    fn from(block: u64) -> Self {
        Self { next: Some(block), head: 0 }
    }
    #[cfg_attr(not(feature = "zwallet"), allow(dead_code))]
    /// Blocks between the last one scanned and the head seen at the last poll.
    fn behind(&self) -> u64 {
        self.next.map_or(0, |n| (self.head + 1).saturating_sub(n))
    }
    #[cfg_attr(not(feature = "zwallet"), allow(dead_code))]
    /// The next block to scan (START_BLOCK before the first poll).
    fn at(&self, ctx: &Ctx) -> u64 {
        self.next.unwrap_or(ctx.start_block)
    }
    fn poll(&mut self, ctx: &Ctx, address: Address) -> Result<Vec<rpc::Log>> {
        let next = *self.next.get_or_insert(ctx.start_block);
        let head = ctx.evm.block_number()?;
        self.head = head;
        // A bounded catch-up per poll (LOG_CATCHUP_CHUNKS chunks, LOG_CATCHUP_SECS seconds), so
        // a long one never stalls a role's round. One chunk a poll was too slow: on box C
        // (LOG_CHUNK 200, 2 s blocks) a restarted LP spent 18 minutes re-reading two days of
        // logs, with no line, while a visitor's exit sat open (2026-12-08).
        let started = std::time::Instant::now();
        let budget = Duration::from_secs(env("LOG_CATCHUP_SECS", "10").parse().unwrap_or(10));
        let mut logs = vec![];
        for (from, to) in scan_chunks(next, head, log_chunk(), log_catchup_chunks()) {
            match ctx.evm.logs(address, from, to) {
                Ok(l) => logs.extend(l),
                // What was read is kept; the failed chunk is read again next poll.
                Err(_) if from > next => break,
                Err(e) => return Err(e),
            }
            self.next = Some(to + 1);
            if started.elapsed() >= budget {
                break;
            }
        }
        Ok(logs)
    }
}

/// The `[from, to]` ranges one poll reads: chunks of `chunk` blocks from `next` up to `head`,
/// at most `max` of them (at least one).
fn scan_chunks(next: u64, head: u64, chunk: u64, max: u64) -> Vec<(u64, u64)> {
    let chunk = chunk.max(1);
    let mut out = vec![];
    let mut from = next;
    while from <= head && (out.len() as u64) < max.max(1) {
        let to = head.min(from.saturating_add(chunk - 1));
        out.push((from, to));
        from = to + 1;
    }
    out
}

/// Chunks one poll may read while catching up (LOG_CATCHUP_CHUNKS, default 8).
fn log_catchup_chunks() -> u64 {
    env("LOG_CATCHUP_CHUNKS", "8").parse::<u64>().unwrap_or(8).max(1)
}

/// Distinct claim logs kept per fill (`Book::claim_posts`): a lying source can add logs, so the
/// list is bounded and the oldest goes first.
const CLAIM_POSTS_KEPT: usize = 16;

/// Everything learned from events.
#[derive(Default)]
struct Book {
    checkpoints: BTreeSet<u64>,
    orders: BTreeMap<B256, Order>,
    fills: BTreeMap<U256, B256>,          // fillId -> orderId
    claims: BTreeMap<U256, (u8, Vec<u8>)>, // fillId -> (lane, data)
    /// fillId -> every distinct (lane, data) a `ClaimPosted` log reported for it, oldest first
    /// (at most [`CLAIM_POSTS_KEPT`]). Logs are a union over the sources (Q7), so one source can
    /// add a log of its own: the watcher judges the one the fill's `dataHash` names.
    claim_posts: BTreeMap<U256, Vec<(u8, Vec<u8>)>>,
    claim_tags: BTreeMap<U256, B256>,      // fillId -> paymentTag of its latest claim
    parties: BTreeMap<U256, (Address, Address)>, // fillId -> (filler, beneficiary)
    fronted: BTreeMap<U256, Address>,      // fillId -> its latest fronter
    fallbacks: BTreeMap<U256, Address>,    // fillId -> the executor of its fallback claim
    challenged_by: BTreeMap<U256, Address>, // fillId -> the challenger of its latest claim
    /// fillId -> the transaction that reserved it (A9a: which intent, if any, it executed).
    reserved_in: BTreeMap<U256, B256>,
    /// tx -> the intents it executed: (signer, executor, nonce), from `IntentExecuted`.
    intents_in: BTreeMap<B256, Vec<(Address, Address, U256)>>,
}

impl Book {
    fn ingest(&mut self, logs: &[rpc::Log]) {
        for l in logs {
            let Some(t0) = l.topics.first() else { continue };
            let topics = l.topics.iter().copied();
            if *t0 == ILightClient::CheckpointPosted::SIGNATURE_HASH {
                if let Ok(ev) = ILightClient::CheckpointPosted::decode_raw_log(topics, &l.data) {
                    self.checkpoints.insert(ev.id);
                }
            } else if *t0 == IEscrow::OrderOpened::SIGNATURE_HASH {
                if let Ok(ev) = IEscrow::OrderOpened::decode_raw_log(topics, &l.data) {
                    self.orders.insert(ev.orderId, ev.order);
                }
            } else if *t0 == IEscrow::FillReserved::SIGNATURE_HASH {
                if let Ok(ev) = IEscrow::FillReserved::decode_raw_log(topics, &l.data) {
                    self.fills.insert(ev.fillId, ev.orderId);
                    self.parties.insert(ev.fillId, (ev.filler, ev.beneficiary));
                    self.reserved_in.insert(ev.fillId, l.tx);
                }
            } else if *t0 == IEscrow::IntentExecuted::SIGNATURE_HASH {
                if let Ok(ev) = IEscrow::IntentExecuted::decode_raw_log(topics, &l.data) {
                    let list = self.intents_in.entry(l.tx).or_default();
                    let it = (ev.signer, ev.executor, ev.nonce);
                    if !list.contains(&it) {
                        list.push(it);
                    }
                }
            } else if *t0 == IEscrow::ClaimPosted::SIGNATURE_HASH {
                if let Ok(ev) = IEscrow::ClaimPosted::decode_raw_log(topics, &l.data) {
                    self.claims.insert(ev.fillId, (ev.lane, ev.data.to_vec()));
                    let posts = self.claim_posts.entry(ev.fillId).or_default();
                    let post = (ev.lane, ev.data.to_vec());
                    if !posts.contains(&post) {
                        posts.push(post);
                        if posts.len() > CLAIM_POSTS_KEPT {
                            posts.remove(0);
                        }
                    }
                    self.claim_tags.insert(ev.fillId, ev.paymentTag);
                }
            } else if *t0 == IEscrow::FillFronted::SIGNATURE_HASH {
                if let Ok(ev) = IEscrow::FillFronted::decode_raw_log(topics, &l.data) {
                    self.fronted.insert(ev.fillId, ev.fronter);
                }
            } else if *t0 == IEscrow::FallbackClaimed::SIGNATURE_HASH {
                if let Ok(ev) = IEscrow::FallbackClaimed::decode_raw_log(topics, &l.data) {
                    self.fallbacks.insert(ev.fillId, ev.executor);
                }
            } else if *t0 == IEscrow::ClaimChallenged::SIGNATURE_HASH {
                if let Ok(ev) = IEscrow::ClaimChallenged::decode_raw_log(topics, &l.data) {
                    self.challenged_by.insert(ev.fillId, ev.challenger);
                }
            }
        }
    }

    /// How `fill_id` was reserved (A9a): its filler, and the intent `signer` signed that its
    /// reserving transaction executed (executor, nonce), if one did.
    #[cfg(feature = "zwallet")]
    fn reservation(&self, fill_id: U256, filler: Address, signer: Address) -> lpguard::Reservation {
        let executed = self.reserved_in.get(&fill_id).and_then(|tx| self.intents_in.get(tx)).and_then(|l| l.iter().find(|(s, _, _)| *s == signer)).map(|(_, e, n)| (*e, *n));
        lpguard::Reservation { filler, executed }
    }

    /// The claim the escrow holds for `fill_id`: the posted (lane, data) whose
    /// `keccak256(data)` is the fill's `dataHash`, on the fill's lane (the newest such log).
    /// None: no log we have matches (a source injected one, or the true one is not here yet).
    fn claim_matching(&self, fill_id: U256, lane: u8, data_hash: B256) -> Option<&(u8, Vec<u8>)> {
        self.claim_posts.get(&fill_id)?.iter().rev().find(|(l, d)| *l == lane && keccak256(d) == data_hash)
    }

    fn poll(&mut self, ctx: &Ctx, s_lc: &mut Scanner, s_es: &mut Scanner) -> Result<()> {
        self.ingest(&s_lc.poll(ctx, ctx.lc())?);
        self.ingest(&s_es.poll(ctx, ctx.escrow)?);
        Ok(())
    }
}

// ------------------------------------------------------------------ Lane T verification

/// Per-fill receivers: an order's `recvRoot` is the root of a depth-8 tree of 256 one-time
/// receivers, and the escrow assigns leaf `leafIndex` to each fill (never reused). For Lane T:
/// - leaf = keccak256(abi.encode("p00rtal-laneT", taddr, salt)), node = keccak256(left ‖ right);
/// - claim data: abi.encode(string txid, uint32 vout, string taddr, bytes32 salt, bytes32[8] path);
/// - paymentTag = keccak256(abi.encode("p00rtal-laneT-tag", txid, vout));
/// - the tx must also carry an OP_RETURN output pushing exactly fillBinding(fillId) (32 bytes).
const RECV_DEPTH: usize = 8;
#[cfg(any(feature = "zwallet", test))]
const MAX_FILLS: usize = 1 << RECV_DEPTH;

type RecvPath = [B256; RECV_DEPTH];

/// A fill payment's store record (src/payrec.rs), made before its broadcast.
#[cfg(feature = "zwallet")]
#[allow(clippy::too_many_arguments)]
fn pay_record(fill_id: U256, lane: u8, s: &zwallet::Signed, index: u32, tag: B256, opening: Option<String>, from: &str, expiry: u32, amount: u64) -> payrec::PayRecord {
    let inputs = s.inputs.iter().map(|u| (u.txid.clone(), u.n)).collect();
    payrec::PayRecord::new(fill_id, lane, s.txid.clone(), alloy_primitives::hex::encode(&s.raw), index, tag, opening, from.to_string(), inputs, expiry, amount, s.fee)
}

/// Readies the wallet for a payment build. A first build reserves its worst case; a re-plan
/// after an explicit rejection doesn't (the rejected payment's spend is already counted, and
/// at most one of the two can be mined) and takes the rejected payment's coins first, so the
/// two share an input (src/payrec.rs).
#[cfg(feature = "zwallet")]
fn ready_build(ctx: &Ctx, wallet: &mut zwallet::Wallet, old: Option<&payrec::PayRecord>, hold: u128, held: &std::cell::Cell<bool>) -> bool {
    match old {
        Some(o) => {
            wallet.unlock_inputs(&o.inputs);
            wallet.prefer_inputs(o.inputs.clone());
            true
        }
        None => {
            if !ctx.reserve(Res::Zat, hold) {
                return false;
            }
            held.set(true);
            true
        }
    }
}

fn lane_t_tag(txid: &str, vout: u32) -> B256 {
    keccak256(("p00rtal-laneT-tag".to_string(), txid.to_string(), vout).abi_encode_params())
}

fn lane_t_leaf(taddr: &str, salt: B256) -> B256 {
    keccak256(("p00rtal-laneT".to_string(), taddr.to_string(), salt).abi_encode_params())
}

fn recv_node(left: B256, right: B256) -> B256 {
    keccak256([left.as_slice(), right.as_slice()].concat())
}

/// The root reached from `leaf` at `index` with `path` (siblings bottom-up).
fn recv_root_from_path(leaf: B256, index: u16, path: &RecvPath) -> B256 {
    path.iter().enumerate().fold(leaf, |cur, (i, sib)| if (index >> i) & 1 == 1 { recv_node(*sib, cur) } else { recv_node(cur, *sib) })
}

/// A full receiver tree (exactly `MAX_FILLS` leaves).
#[cfg(any(feature = "zwallet", test))]
struct RecvTree {
    levels: Vec<Vec<B256>>,
}

#[cfg(any(feature = "zwallet", test))]
impl RecvTree {
    fn new(leaves: Vec<B256>) -> Self {
        assert_eq!(leaves.len(), MAX_FILLS);
        let mut levels = vec![leaves];
        while levels.last().unwrap().len() > 1 {
            let next = levels.last().unwrap().chunks(2).map(|p| recv_node(p[0], p[1])).collect();
            levels.push(next);
        }
        Self { levels }
    }
    fn root(&self) -> B256 {
        self.levels[RECV_DEPTH][0]
    }
    fn path(&self, index: u16) -> RecvPath {
        std::array::from_fn(|i| self.levels[i][(index as usize >> i) ^ 1])
    }
}

/// Lane T claim data for a payment `txid:vout` to receiver `(taddr, salt)` with its tree path.
fn lane_t_data(txid: &str, vout: u32, taddr: &str, salt: B256, path: RecvPath) -> Vec<u8> {
    (txid.to_string(), vout, taddr.to_string(), salt, path).abi_encode_params()
}

fn binding_script_hex(binding: B256) -> String {
    format!("6a20{}", alloy_primitives::hex::encode(binding))
}

/// A locker's 256 one-time Lane T receivers, opened by `recvRoot = RecvTree(leaves).root()`.
///
/// Sim only: the locker publishes them as `<RECEIVERS>/<recvRoot>.json`. On testnet the filler
/// gets its own leaf and path with the order's off-chain quote (a ZIP 321 payment URI, after it
/// reserves) and checks them against the onchain `recvRoot` and `leafIndex`, as `load` does.
#[cfg(feature = "zwallet")]
struct Receivers {
    leaves: Vec<(String, B256)>, // (taddr, salt)
    tree: RecvTree,
}

/// Where a locker publishes the receivers of `recvRoot` (both lanes; see `Receivers` and
/// `lanep::ShieldedReceivers`).
#[cfg(feature = "zwallet")]
pub(crate) fn receivers_path(root: B256) -> std::path::PathBuf {
    Receivers::dir().join(format!("{root}.json"))
}

#[cfg(feature = "zwallet")]
impl Receivers {
    fn new(leaves: Vec<(String, B256)>) -> Self {
        let tree = RecvTree::new(leaves.iter().map(|(t, s)| lane_t_leaf(t, *s)).collect());
        Self { leaves, tree }
    }

    fn dir() -> std::path::PathBuf {
        match std::env::var("RECEIVERS") {
            Ok(d) => d.into(),
            Err(_) => std::path::Path::new(&env("STATE", "sim/state/eth.json")).with_file_name("receivers"),
        }
    }

    fn path(root: B256) -> std::path::PathBuf {
        receivers_path(root)
    }

    fn of(book: &Book, order_id: &B256) -> Option<Self> {
        Self::load(book.orders.get(order_id)?.recvRoot)
    }

    /// `None` if unpublished or if the leaves do not open `root`.
    fn load(root: B256) -> Option<Self> {
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(Self::path(root)).ok()?).ok()?;
        let leaves = v["leaves"]
            .as_array()?
            .iter()
            .map(|l| Some((l["taddr"].as_str()?.to_string(), l["salt"].as_str()?.parse().ok()?)))
            .collect::<Option<Vec<_>>>()?;
        if leaves.len() != MAX_FILLS {
            return None;
        }
        let r = Self::new(leaves);
        (r.tree.root() == root).then_some(r)
    }

    /// Receiver `leaf`: its t-address, salt and path.
    fn leaf(&self, leaf: u16) -> Option<(&str, B256, RecvPath)> {
        let (t, s) = self.leaves.get(leaf as usize)?;
        Some((t.as_str(), *s, self.tree.path(leaf)))
    }

    fn publish(&self) -> Result<B256> {
        let root = self.tree.root();
        let path = Self::path(root);
        std::fs::create_dir_all(Self::dir())?;
        let tmp = path.with_extension("tmp");
        let leaves: Vec<_> = self.leaves.iter().map(|(t, s)| serde_json::json!({"taddr": t, "salt": s.to_string()})).collect();
        std::fs::write(&tmp, serde_json::json!({ "leaves": leaves }).to_string())?;
        std::fs::rename(&tmp, &path).with_context(|| path.display().to_string())?;
        Ok(root)
    }
}

/// `check_binding = false` skips the `OP_RETURN` fill binding (see `memo_blind`).
fn lane_t_holds(z: &Zcash, f: &Fill, s: &PaymentStatement, data: &[u8], check_binding: bool) -> Result<bool> {
    let Ok((txid, vout, taddr, salt, path)) = <(String, u32, String, B256, RecvPath)>::abi_decode_params(data) else {
        return Ok(false);
    };
    // The fill's own receiver: leaf `leafIndex` of the order's tree.
    if recv_root_from_path(lane_t_leaf(&taddr, salt), s.leafIndex, &path) != s.recvRoot {
        return Ok(false);
    }
    if lane_t_tag(&txid, vout) != f.paymentTag {
        return Ok(false);
    }
    // T4: FALSE only when the sources themselves say the transaction does not exist. A txid no
    // node could hold is that too; an error or a timeout is not (the caller waits, then F2).
    if txid.len() != 64 || !txid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(false);
    }
    let Some(tx) = z.find_tx(&txid)? else { return Ok(false) };
    let mined_at = tx["height"].as_u64().unwrap_or(u64::MAX);
    if mined_at < s.minHeight as u64 || mined_at > s.maxHeight as u64 {
        return Ok(false);
    }
    let out = &tx["vout"][vout as usize];
    let pays = U256::from(out["valueZat"].as_u64().unwrap_or(0)) >= f.amount
        && out["scriptPubKey"]["addresses"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x.as_str() == Some(taddr.as_str())));
    if !pays {
        return Ok(false);
    }
    if check_binding {
        let want = binding_script_hex(s.fillBinding);
        let bound = tx["vout"]
            .as_array()
            .is_some_and(|outs| outs.iter().any(|o| o["scriptPubKey"]["hex"].as_str() == Some(want.as_str())));
        if !bound {
            return Ok(false);
        }
    }
    // T7 (an internal record): the tx is in the block our view has at that height, so a
    // source can't invent a payment the agreed chain doesn't carry.
    // A block we could not read says nothing about the claim: the error goes up (wait, or Q4).
    Ok(z.block_txids(mined_at as u32)?.contains(&txid))
}

/// SPEC A2: the escrow's `fillBinding(fillId)` for this fill, recomputed:
/// `keccak256(abi.encode("p00rtal-fill", chainId, escrow, fillId, filler, beneficiary))`.
fn fill_binding_of(chain_id: u64, escrow: Address, fill_id: U256, f: &Fill) -> B256 {
    keccak256(("p00rtal-fill".to_string(), U256::from(chain_id), escrow, fill_id, f.filler, f.beneficiary).abi_encode_params())
}

/// The watcher's half of a claim (SPEC §6, A1, A2, Lane T T1–T7, Lane P P1–P2; Lane Z false),
/// on a Zcash view alone. `check_binding = false` is the sim's memo-blind Lane T (T6 skipped).
fn claim_holds(z: &Zcash, chain_id: u64, escrow: Address, f: &Fill, s: &PaymentStatement, lane: u8, data: &[u8], check_binding: bool) -> Result<bool> {
    if !z.checkpoint_is_true(s.anchorHeight, s.anchorBlockHash, s.ironwoodRoot)? {
        return Ok(false);
    }
    if fill_binding_of(chain_id, escrow, s.fillId, f) != s.fillBinding {
        return Ok(false);
    }
    Ok(match lane {
        LANE_T => lane_t_holds(z, f, s, data, check_binding)?,
        LANE_P => lanep::proof_holds(s, data),
        _ => false,
    })
}

/// Q4: a source disagreement on a claim's data makes it false (challenge), never true.
fn disagree_is_false(r: Result<bool>) -> Result<bool> {
    match r {
        Err(e) if e.downcast_ref::<rpc::Disagree>().is_some() => Ok(false),
        r => r,
    }
}

/// The statement a fill's active claim asserts, rebuilt from onchain state.
fn statement(ctx: &Ctx, fill_id: U256, f: &Fill) -> Result<PaymentStatement> {
    ctx.view(
        ctx.escrow,
        IEscrow::paymentStatementCall {
            fillId: fill_id,
            checkpointId: f.checkpointId,
            lane: f.lane,
            paymentTag: f.paymentTag,
            dataHash: f.dataHash,
        },
    )
}

/// Who is judging a claim, which decides what it can see.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Truth {
    /// A watcher: public data only (Lane T tx; Lane P: the payer's Halo2 proof). It can't read a
    /// shielded memo, so it can't see a fresh-root replay; the LP who paid challenges those.
    Watcher,
    /// The dispute verifier (sim: the oracle in the `prover` role; pre-beta: our trusted
    /// verifier; later the SP1 payment guest). For Lanes P/Z it also applies the memo rule,
    /// with the opening from the claimant's dispute response.
    Oracle,
}

/// A claim is true iff its anchor checkpoint is on our best chain and its lane's statement holds
/// against our own Zcash view. Lane P needs both halves: the payer's Halo2 proof (receiver leaf,
/// value, tag, binding, against the anchor checkpoint's `ironwoodRoot`; every watcher verifies
/// it, `lanep::proof_holds`) and, for the dispute verifier, the memo rule. Lane Z: no verifier
/// here, so unverifiable = false (challenged), the safe default.
fn claim_truth(ctx: &Ctx, fill_id: U256, lane: u8, data: &[u8], mode: Truth) -> Result<bool> {
    let f = ctx.fill(fill_id)?;
    let s = statement(ctx, fill_id, &f)?;
    // The anchor: the light client's checkpoint (whose ironwoodRoot is the proof's anchor input)
    // must be on our best chain, with zebrad's own root at that height; then the lane's rules.
    let check_binding = mode != Truth::Watcher || !memo_blind();
    if !disagree_is_false(claim_holds(&ctx.z, ctx.evm.chain_id()?, ctx.escrow, &f, &s, lane, data, check_binding))? {
        return Ok(false);
    }
    Ok(match (lane, mode) {
        (LANE_P, Truth::Oracle) => lane_p_memo_rule(ctx, &s, false)?,
        _ => true,
    })
}

/// The report's verdict on a finished claim (the audit judge: the oracle's rule, but with every
/// LP's private paid book and the test-only audit view as well as the published responses, the
/// ground truth for claims nobody challenged).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Judged {
    Honest,
    False,
    /// The report could not judge it: counted apart, never as honest nor as false.
    Unjudged(Unjudged),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unjudged {
    /// Lane P: the anchor and the payer's Halo2 proof hold, but no opening of the payment was
    /// found (no published dispute response, no LP book the report can open) and the test-only
    /// audit view is refused on this chain id (src/auditview.rs), so its memo can't be read.
    NoAuditView,
    /// A Zcash RPC call failed (not a source disagreement, which makes a claim false).
    SourceDown,
}

/// [`Judged`] for a claim whose half that needs an opening found none: false where the audit
/// view is allowed (an LP that paid would have written it there), unjudged where it is refused.
fn no_opening(chain: u64) -> Judged {
    if auditview::allowed(chain) { Judged::False } else { Judged::Unjudged(Unjudged::NoAuditView) }
}

/// The audit judge (the `report`): [`claim_truth`]'s rules, every binding checked, with the
/// Lane P memo rule read from any opening the report can find. Never rates a claim it can't
/// judge as false or honest: see [`Unjudged`].
fn claim_audit(ctx: &Ctx, fill_id: U256, lane: u8, data: &[u8]) -> Result<Judged> {
    let f = ctx.fill(fill_id)?;
    let s = statement(ctx, fill_id, &f)?;
    let chain = ctx.evm.chain_id()?;
    match disagree_is_false(claim_holds(&ctx.z, chain, ctx.escrow, &f, &s, lane, data, true)) {
        Ok(false) => return Ok(Judged::False),
        Ok(true) => {}
        Err(_) => return Ok(Judged::Unjudged(Unjudged::SourceDown)),
    }
    if lane != LANE_P {
        return Ok(Judged::Honest);
    }
    lane_p_audit(ctx, &s, chain)
}

#[cfg(feature = "zwallet")]
fn lane_p_audit(ctx: &Ctx, s: &PaymentStatement, chain: u64) -> Result<Judged> {
    let Some(resp) = dispute::lane_p_record(chain, ctx.escrow, s, true, &|p| ctx.sealer_shared(p)) else { return Ok(no_opening(chain)) };
    Ok(match dispute::memo_rule_with(&ctx.z, s, &resp) {
        Ok(true) => Judged::Honest,
        Ok(false) => Judged::False,
        Err(_) => Judged::Unjudged(Unjudged::SourceDown),
    })
}

#[cfg(not(feature = "zwallet"))]
fn lane_p_audit(_ctx: &Ctx, _s: &PaymentStatement, chain: u64) -> Result<Judged> {
    Ok(no_opening(chain)) // no note decryption in phone builds
}

/// PQ7 (src/quantum.rs): the quantum rule for a watcher's claim, from `QUANTUM_MODE` and the
/// receivers' confirmations in `QUANTUM_CONFIRMED`.
fn quantum_gate(ctx: &Ctx, fill_id: U256, lane: u8, tag: B256, near: bool) -> Result<quantum::Gate> {
    let on = quantum::on();
    let confirmed = on && lane == LANE_P && quantum::confirmed(ctx.evm.chain_id()?, ctx.escrow, fill_id, tag);
    Ok(quantum::claim_gate(on, lane, confirmed, near))
}

/// Sim knob SIM_MEMO_BLIND=1 (watchers only): judge Lane T claims without their `OP_RETURN`
/// binding, the way watchers see a shielded payment (they can't read its memo). Then only the
/// LP that paid can catch a fresh-root replay, as on Lane P; the oracle always checks it.
fn memo_blind() -> bool {
    env("SIM_MEMO_BLIND", "0") == "1"
}

/// The memo rule for a shielded claim (src/dispute.rs), from the claimant's dispute response
/// (`audit`: or from any LP's paid book, the sim report's ground truth).
#[cfg(feature = "zwallet")]
fn lane_p_memo_rule(ctx: &Ctx, s: &PaymentStatement, audit: bool) -> Result<bool> {
    dispute::lane_p_memo_rule(&ctx.z, ctx.evm.chain_id()?, ctx.escrow, s, audit, &|p| ctx.sealer_shared(p))
}

#[cfg(not(feature = "zwallet"))]
fn lane_p_memo_rule(_ctx: &Ctx, _s: &PaymentStatement, _audit: bool) -> Result<bool> {
    Ok(false) // no note decryption in phone builds
}

/// Can a watcher tell by itself which fill a payment of this lane binds? Lane T: yes, the
/// `OP_RETURN` is public (unless `SIM_MEMO_BLIND=1` models it as a memo). Lane P: no, the memo
/// is encrypted to the receiver; only the payer and the locker can read it.
fn sees_binding(lane: u8) -> bool {
    lane == LANE_T && !memo_blind()
}

/// Watcher side of the **duplicate-tag rule**: a claim whose `paymentTag` is also cited by a
/// pending or settled claim on a different fill. At most one of them can be true (the memo of
/// one payment binds one fill), and a watcher that can't read the memo can't tell which, so it
/// challenges every pending one; the honest claimant answers with its opening (dispute
/// response) and is proven, the others are slashed. This replaces "the paying LP must be online
/// within the replay's challenge window" with "the honest claimant answers a challenge within
/// `respondWindow`", which a Lane P claimant needs anyway (anyone may challenge any claim).
#[derive(Default)]
struct DupTags {
    /// Fills whose claim settled (final), with their tag.
    settled: BTreeMap<U256, B256>,
}

impl DupTags {
    /// Another fill whose live or settled claim cites `tag`.
    fn other_claim(&mut self, ctx: &Ctx, book: &Book, fill_id: U256, tag: B256) -> Result<Option<U256>> {
        self.other_claim_with(&book.claim_tags, fill_id, tag, |id| ctx.fill(id))
    }

    fn other_claim_with(&mut self, claim_tags: &BTreeMap<U256, B256>, fill_id: U256, tag: B256, mut fill: impl FnMut(U256) -> Result<Fill>) -> Result<Option<U256>> {
        for (other, t) in claim_tags {
            if *other == fill_id || *t != tag {
                continue;
            }
            if self.settled.get(other) == Some(&tag) {
                return Ok(Some(*other));
            }
            let o = fill(*other)?;
            if o.paymentTag != tag {
                continue;
            }
            if o.status == FILL_SETTLED {
                self.settled.insert(*other, tag);
                return Ok(Some(*other));
            }
            if o.status == FILL_RESERVED && o.claimStatus != CL_NONE {
                return Ok(Some(*other));
            }
        }
        Ok(None)
    }
}

/// v0.07 has no fast finality: proven or not, a checkpoint waits out its challenge window.
fn checkpoint_ready(c: &Checkpoint, now: u64, window: u64) -> bool {
    (c.status == CP_PROVEN || c.status == CP_PENDING) && now >= c.postedAt + window
}

/// The two-stage respond window (C-1) of one contract. A challenge may be answered until
/// `challengedAt + respond + late` and is slashable only after that; an answer in stage 2
/// (after `challengedAt + respond`) is paid exactly like one in stage 1.
#[derive(Clone, Copy, Debug)]
struct Windows {
    respond: u64,
    late: u64,
}

impl Windows {
    fn of_lc(ctx: &Ctx) -> Result<Self> {
        Ok(Self { respond: ctx.view(ctx.lc(), ILightClient::respondWindowCall {})?, late: ctx.view(ctx.lc(), ILightClient::lateRespondWindowCall {})? })
    }
    fn of_escrow(ctx: &Ctx) -> Result<Self> {
        Ok(Self { respond: ctx.view(ctx.escrow, IEscrow::respondWindowCall {})?, late: ctx.view(ctx.escrow, IEscrow::lateRespondWindowCall {})? })
    }
    /// Last chain time an answer lands (the contracts: `timestamp > deadline` is closed).
    fn deadline(&self, challenged_at: u64) -> u64 {
        challenged_at + self.respond + self.late
    }
    /// An answer sent now still lands in time (the next block is later than `now`).
    fn can_answer(&self, challenged_at: u64, now: u64) -> bool {
        now < self.deadline(challenged_at)
    }
    fn can_slash(&self, challenged_at: u64, now: u64) -> bool {
        now > self.deadline(challenged_at)
    }
    fn past_stage1(&self, challenged_at: u64, now: u64) -> bool {
        now > challenged_at + self.respond
    }
    /// Log suffix for an answer sent now.
    fn stage(&self, challenged_at: u64, now: u64) -> &'static str {
        if self.past_stage1(challenged_at, now) { " in stage 2 (late, paid the same)" } else { "" }
    }
}

/// A contract's gas-scaled challenge bond: `challengeBond() = max(challengerBond,
/// challengerBondGas × basefee)`, and the whole `msg.value` is the bond. The light client
/// doubles it `penalty()` times after stall rounds (v0.08, audit M-4), so both terms are scaled.
#[derive(Clone, Copy, Debug)]
struct ChallengeBond {
    floor: U256,
    gas: U256,
}

impl ChallengeBond {
    fn of_lc(ctx: &Ctx) -> Result<Self> {
        let shift = usize::from(ctx.view(ctx.lc(), ILightClient::penaltyCall {})?);
        Ok(Self {
            floor: ctx.view(ctx.lc(), ILightClient::challengerBondCall {})? << shift,
            gas: ctx.view(ctx.lc(), ILightClient::challengerBondGasCall {})? << shift,
        })
    }
    fn of_escrow(ctx: &Ctx) -> Result<Self> {
        Ok(Self { floor: ctx.view(ctx.escrow, IEscrow::challengerBondCall {})?, gas: ctx.view(ctx.escrow, IEscrow::challengerBondGasCall {})? })
    }
    /// What a challenge sent now posts: the gas-scaled part at twice the latest base fee, so it
    /// still clears `challengeBond()` if the base fee doubles before it lands. Computed here,
    /// not read with `eth_call`: nodes may run calls with a zero base fee.
    fn value(&self, ctx: &Ctx) -> Result<U256> {
        if self.gas.is_zero() {
            return Ok(self.floor);
        }
        Ok(self.floor.max(Self::scaled(self.gas, ctx.evm.base_fee()?)))
    }
    fn scaled(gas: U256, base_fee: u128) -> U256 {
        gas.saturating_mul(U256::from(base_fee)).saturating_mul(U256::from(2))
    }
}

/// Checks a checkpoint statement (the light client's `checkpointStatement`) against our zebrad:
/// the parent and the block are on our best chain with our Ironwood root, the claimed chain
/// work is the parent's plus our headers' work, and no header up to `depth` above it is dated
/// after `maxTime` (src/chainwork.rs).
fn checkpoint_verdict(z: &Zcash, s: &CheckpointStatement) -> Result<Verdict> {
    match checkpoint_verdict_inner(z, s) {
        // SPEC Q4: a disagreement between sources is a challenge, never an acceptance.
        Err(e) if e.downcast_ref::<rpc::Disagree>().is_some() => Ok(Verdict::False(format!("Q4 {e}"))),
        // Too few sources: judge again next round (F2 may turn it into a challenge).
        Err(e) if e.downcast_ref::<rpc::Unavailable>().is_some() => Ok(Verdict::Wait(e.to_string())),
        r => r,
    }
}

fn checkpoint_verdict_inner(z: &Zcash, s: &CheckpointStatement) -> Result<Verdict> {
    let tip = z.tip()?;
    if s.height > tip || s.height <= s.parentHeight {
        return Ok(Verdict::False(format!("height {} is not on our chain (tip {tip})", s.height)));
    }
    if z.block_hash(s.parentHeight)? != s.parentHash {
        return Ok(Verdict::False(format!("parent at {} is not on our chain", s.parentHeight)));
    }
    if !z.checkpoint_is_true(s.height, s.blockHash, s.ironwoodRoot)? {
        return Ok(Verdict::False("block hash or Ironwood root differ from ours".into()));
    }
    let span = z.headers(s.parentHeight + 1, s.height)?;
    if span.last().map(|h| h.hash) != Some(s.blockHash) {
        return Ok(Verdict::Wait("our chain moved while reading headers".into()));
    }
    let above = z.headers(s.height + 1, s.height.saturating_add(s.depth).min(tip))?;
    if let Some(why) = chainwork::check_links(s.parentHash, &span, &above) {
        return Ok(Verdict::False(why));
    }
    Ok(chainwork::check_span(s.parentChainWork, s.chainWork, s.maxTime, s.depth, &span, &above))
}

/// The verdict on the light client's checkpoint `id`.
fn cp_verdict(ctx: &Ctx, id: u64) -> Result<Verdict> {
    checkpoint_verdict(&ctx.z, &ctx.view(ctx.lc(), ILightClient::checkpointStatementCall { id })?)
}

/// Who answers a challenge, which decides what it may do.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// A party defending its own statement (W-1): it answers as soon as the dispute verifier
    /// holds the statement true, in stage 1 or, if that passed, in stage 2.
    Defend,
    /// The trusted dispute verifier (the `prover` role): it checks an unattested statement
    /// against its own view and attests it if true, then answers unless `respond` is off
    /// (PROVER_RESPOND=0, a sim knob that leaves the answer to the defenders).
    Verify { respond: bool },
}

/// Casts this worker's attest votes on the not-yet-true statement `key`: the hot key's, then
/// the second attester key's (KEYSTORE2) unless the first made it true. True if any vote went
/// through (the caller then answers; with fewer keys than the threshold that answer still waits
/// for the other attesters, as before).
fn attest_statement(ctx: &Ctx, what: &str, key: B256) -> Result<bool> {
    let keys: Vec<&Evm> = std::iter::once(&ctx.evm).chain(ctx.co_attester.as_ref()).collect();
    cast_votes(
        keys.len(),
        || ctx.view(ctx.verifier, ISimVerifier::isTrueCall { key }),
        |i| {
            let what = if i == 0 { what.to_string() } else { format!("{what} (second attester {:#x})", keys[i].from) };
            ctx.try_send_as(keys[i], &what, ctx.verifier, ISimVerifier::attestCall { key }, U256::ZERO)
        },
    )
}

/// One vote per key, in order, each from its own key: a key's vote after the first is skipped
/// once the statement is true (the verifier refuses votes on a true statement), and a failed
/// vote (e.g. this key voted in an earlier round) does not stop the next key's. The caller has
/// read the statement not true before the first. True if any vote went through.
fn cast_votes(keys: usize, mut is_true: impl FnMut() -> Result<bool>, mut vote: impl FnMut(usize) -> bool) -> Result<bool> {
    let mut any = false;
    for i in 0..keys {
        if i > 0 && is_true()? {
            break;
        }
        any |= vote(i);
    }
    Ok(any)
}

/// The prover's start: says which keys vote, and warns when the verifier's threshold is out of
/// their reach or a key is not in its set (PreBetaAttestedVerifier; the sim's verifier has no
/// such views and is skipped).
fn check_attesters(ctx: &Ctx) {
    let keys: Vec<Address> = std::iter::once(ctx.evm.from).chain(ctx.co_attester.as_ref().map(|e| e.from)).collect();
    let Ok(t) = ctx.view(ctx.verifier, ISimVerifier::thresholdCall {}) else { return };
    for a in &keys {
        if let Ok(false) = ctx.view(ctx.verifier, ISimVerifier::isAttesterCall { a: *a }) {
            ctx.log(format!("WARNING attester key {a:#x} is not in the verifier's set: its votes revert"));
        }
    }
    if usize::from(t) > keys.len() {
        ctx.log(format!("WARNING the verifier needs {t} attesters and this prover holds {} key(s): no statement becomes true without the others (set KEYSTORE2)", keys.len()));
    } else {
        ctx.log(format!("attesting with {} key(s); the verifier's threshold is {t}", keys.len()));
    }
}

/// Answers a challenge on checkpoint `id` (see `Answer`). Anyone may answer; with a v0.08
/// commitment the answer earns the challenger's bond (src/respond.rs), else it goes to the
/// checkpoint's poster, so a third party commits first and our own checkpoints answer at once.
fn answer_checkpoint(ctx: &Ctx, id: u64, c: &Checkpoint, w: &Windows, who: Answer) -> Result<bool> {
    let now = ctx.now()?;
    if who == Answer::Defend && c.status == CP_CHALLENGED && w.can_answer(c.challengedAt, now) {
        let left = w.deadline(c.challengedAt).saturating_sub(now);
        notify::challenge_open(notify::Event::CheckpointChallenged, "checkpoint", id.to_string(), ctx.evm.chain_id().unwrap_or(0), left, w.respond + w.late);
    }
    if c.status != CP_CHALLENGED || ctx.verifier == Address::ZERO || !w.can_answer(c.challengedAt, now) {
        return Ok(false);
    }
    let s = ctx.view(ctx.lc(), ILightClient::checkpointStatementCall { id })?;
    let key = ctx.view(ctx.verifier, ISimVerifier::checkpointKeyCall { s: s.clone() })?;
    if !ctx.view(ctx.verifier, ISimVerifier::isTrueCall { key })? {
        if who == Answer::Defend || checkpoint_verdict(&ctx.z, &s)? != Verdict::True {
            return Ok(false); // false, not yet provable, or not ours to attest
        }
        if !attest_statement(ctx, &format!("attest checkpoint #{id} statement"), key)? {
            return Ok(false);
        }
    }
    if who == (Answer::Verify { respond: false }) {
        return Ok(false);
    }
    let proof = vec![1u8];
    let what = format!("respond to challenge on true checkpoint #{id}{}", w.stage(c.challengedAt, now));
    let call = ILightClient::respondCheckpointCall { id, proof: proof.clone().into() }.abi_encode();
    respond_committed(ctx, Disputed::Checkpoint, U256::from(id), &proof, c.poster == ctx.evm.from, who == Answer::Defend, w.deadline(c.challengedAt).saturating_sub(now), &what, call)
}

/// Answers a challenge on the claim of `fill_id` (see `Answer`). The verifier judges an
/// unattested statement with `truth`. Either stage. `we_posted`: the claim is ours (we are its
/// poster, so an uncommitted answer pays us anyway: W-1 answers at once).
fn answer_claim(ctx: &Ctx, fill_id: U256, f: &Fill, w: &Windows, who: Answer, we_posted: bool, truth: &dyn Fn() -> Result<bool>) -> Result<bool> {
    let now = ctx.now()?;
    // Our own claim (as LP, sponsor, fronter or fallback claimant): alert the operator, even
    // where no verifier lets this worker answer by itself.
    if who == Answer::Defend && f.claimStatus == CL_CHALLENGED && w.can_answer(f.challengedAt, now) {
        let left = w.deadline(f.challengedAt).saturating_sub(now);
        notify::challenge_open(notify::Event::ClaimChallenged, "claim on fill", fill_id.to_string(), ctx.evm.chain_id().unwrap_or(0), left, w.respond + w.late);
    }
    if f.claimStatus != CL_CHALLENGED || ctx.verifier == Address::ZERO || !w.can_answer(f.challengedAt, now) {
        return Ok(false);
    }
    let key = ctx.view(ctx.verifier, ISimVerifier::paymentKeyCall { s: statement(ctx, fill_id, f)? })?;
    if !ctx.view(ctx.verifier, ISimVerifier::isTrueCall { key })? {
        if who == Answer::Defend || !truth()? || !attest_statement(ctx, &format!("attest payment statement of fill #{fill_id}"), key)? {
            return Ok(false);
        }
    }
    if who == (Answer::Verify { respond: false }) {
        return Ok(false);
    }
    let proof = vec![1u8];
    let what = format!("respond claim on fill #{fill_id}{}", w.stage(f.challengedAt, now));
    let call = IEscrow::respondClaimCall { fillId: fill_id, proof: proof.clone().into() }.abi_encode();
    respond_committed(ctx, Disputed::Claim, fill_id, &proof, we_posted, who == Answer::Defend, w.deadline(f.challengedAt).saturating_sub(now), &what, call)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Disputed {
    Checkpoint,
    Claim,
}

/// v0.08 commit-reveal (src/respond.rs): commit, then answer once the commitment is mined (in
/// the same round when the commit's receipt arrives); answer at once when we are the payee
/// anyway or too little time is left. `own`: the claim or checkpoint is ours to defend (the
/// outcome is an alert, src/notify.rs).
#[allow(clippy::too_many_arguments)]
fn respond_committed(ctx: &Ctx, d: Disputed, id: U256, proof: &[u8], payee_anyway: bool, own: bool, secs_left: u64, what: &str, call: Vec<u8>) -> Result<bool> {
    let c = respond::commitment(id, ctx.evm.from, proof);
    let contract = if d == Disputed::Checkpoint { ctx.lc() } else { ctx.escrow };
    let committed = |ctx: &Ctx| -> Result<u64> {
        let b = if d == Disputed::Checkpoint { ctx.view(ctx.lc(), ILightClient::responseCommitCall { c })? } else { ctx.view(ctx.escrow, IEscrow::responseCommitCall { c })? };
        Ok(b.saturating_to())
    };
    let min = respond::min_secs(ctx.interval);
    let mut step = respond::next(committed(ctx)?, ctx.evm.block_number()?, payee_anyway, secs_left, min);
    if step == respond::Step::Commit {
        let label = format!("commit to answer {} #{id} (v0.08: the bond pays a committed responder)", if d == Disputed::Checkpoint { "checkpoint" } else { "the claim on fill" });
        let sent = if d == Disputed::Checkpoint {
            ctx.try_send(&label, contract, ILightClient::commitResponseCall { c }, U256::ZERO)
        } else {
            ctx.try_send(&label, contract, IEscrowExt::commitResponseCall { c }, U256::ZERO)
        };
        if !sent {
            return Ok(false);
        }
        ctx.note("commit", serde_json::json!({"dispute": if d == Disputed::Checkpoint { "checkpoint" } else { "claim" }, "id": id.to_string()}));
        step = respond::next(committed(ctx)?, ctx.evm.block_number()?, payee_anyway, secs_left, min);
    }
    let respond::Step::Respond { paid } = step else { return Ok(false) };
    let note = if payee_anyway { "" } else if paid { " (committed: the challenger's bond comes to us)" } else { " (no time to commit: the bond goes to the poster)" };
    // The challenger's bond this answer earns (deleted once answered, so read it first).
    let bond = if d == Disputed::Checkpoint { ctx.view(ctx.lc(), ILightClient::challengeBondOfCall { id: id.saturating_to() }) } else { ctx.view(ctx.escrow, IEscrow::claimChallengeBondCall { fillId: id }) }.unwrap_or_default();
    let subject = if d == Disputed::Checkpoint { "checkpoint" } else { "claim on fill" };
    let chain = ctx.evm.chain_id().unwrap_or(0);
    let ok = match ctx.evm.send(contract, call, U256::ZERO) {
        Ok(_) => {
            ctx.log(format!("ok   {what}{note}"));
            if own {
                notify::respond_result(true, subject, id.to_string(), chain, 0);
            }
            true
        }
        Err(e) => {
            match budget::is_dry_run(&e) {
                Some(dr) => ctx.log(format!("dry  {what}: {}", dr.0)),
                None => {
                    ctx.log(format!("fail {what}: {}", short(&e.to_string())));
                    if own {
                        notify::respond_result(false, subject, id.to_string(), chain, secs_left);
                    }
                }
            }
            false
        }
    };
    if ok {
        let kind = if d == Disputed::Checkpoint { "checkpoint" } else { "claim" };
        ctx.note("respond", serde_json::json!({"dispute": kind, "id": id.to_string(), "paid": paid, "own": payee_anyway}));
        if paid {
            ctx.note("earn", serde_json::json!({"what": "responder", "dispute": kind, "id": id.to_string(), "wei": bond.to_string()}));
        }
    }
    Ok(ok)
}

// ------------------------------------------------------------------ v0.08 settlement queue

/// E2f: whether `Lp::settle` owes the "answered already" alert before it finalizes this claim:
/// challenged and already proven (a prover answered within a second), which `claim_ready`
/// accepts at once, so the fill can be settled and dropped before any `Lp::answer` sees it.
fn settle_owes_answered_alert(f: &Fill) -> bool {
    f.claimStatus == CL_PROVEN && f.challengedAt != 0
}

/// A claim that is ready by the dispute rules: proven, or pending past its challenge window.
fn claim_ready(f: &Fill, now: u64, window: u64) -> bool {
    f.status == FILL_RESERVED && (f.claimStatus == CL_PROVEN || (f.claimStatus == CL_PENDING && now >= f.postedAt + window))
}

/// The light-client capacity the anchor queue is measured against now.
fn queue_capacity(ctx: &Ctx) -> Result<queue::Capacity> {
    let h = U256::from(ctx.view(ctx.lc(), ILightClient::tipHeightCall {})?) + U256::from(ctx.view(ctx.lc(), ILightClient::depthCall {})?);
    let now = ctx.view(ctx.escrow, IEscrow::capacityAtCall { height: h })?;
    let next = ctx.view(ctx.escrow, IEscrow::capacityAtCall { height: h + U256::from(1u8) })?;
    Ok(queue::Capacity { now, per_block: next.saturating_sub(now) })
}

/// Where the claim of `fill_id` stands in the v0.08 queues (`claimSlot`, `capacityAt`).
fn queue_wait(ctx: &Ctx, fill_id: U256) -> Result<queue::Wait> {
    let slot = ctx.view(ctx.escrow, IEscrow::claimSlotCall { fillId: fill_id })?;
    Ok(queue::wait(queue::Slot { cap_end: slot.capEnd, not_before: slot.notBefore.saturating_to() }, queue_capacity(ctx)?, ctx.now()?))
}

/// Zcash block time for queue ETAs (ZCASH_BLOCK_SECS, default NU7's 25 s).
fn zcash_block_secs() -> u64 {
    env("ZCASH_BLOCK_SECS", "25").parse().unwrap_or(25)
}

/// Checks a claim kit (src/kit.rs) against the chain and our own Zcash view before we claim or
/// front with it: the anchor is finalized and on our chain, and the lane's statement holds
/// (Lane T: the raw tx and its binding; Lane P: the payer's Halo2 proof). A kit is evidence,
/// never trusted.
fn kit_holds(ctx: &Ctx, k: &kit::ClaimKit) -> Result<bool> {
    let f = ctx.fill(k.fill_id)?;
    let anchor = ctx.cp(k.checkpoint_id)?;
    if anchor.status != CP_FINAL {
        return Ok(false);
    }
    let s = ctx.view(ctx.escrow, IEscrow::paymentStatementCall { fillId: k.fill_id, checkpointId: k.checkpoint_id, lane: k.lane, paymentTag: k.tag, dataHash: k.data_hash() })?;
    if !ctx.z.checkpoint_is_true(s.anchorHeight, s.anchorBlockHash, s.ironwoodRoot)? {
        return Ok(false);
    }
    Ok(match k.lane {
        LANE_T => lane_t_holds(&ctx.z, &f, &s, &k.data, true)?,
        LANE_P => lanep::proof_holds(&s, &k.data),
        _ => false,
    })
}

/// `chainwork H`: the cumulative chain work at Zcash height H from the sources the variables
/// name (`ZEBRA_RPCS`/`ZEBRA_RPC`, `ZCASH_POW`, `ZCASH_POW_LIMIT`), as every role reads them.
fn chain_work_at(h: u32, var: impl Fn(&str) -> Option<String>) -> Result<U256> {
    Zcash::from_vars(var)?.chain_work_at(h)
}

// ------------------------------------------------------------------ roles

fn miner(ctx: &Ctx) -> Result<()> {
    loop {
        match ctx.z.generate(1) {
            Ok(()) => ctx.log(format!("mined zcash block {}", ctx.z.tip()?)),
            Err(e) => ctx.log(format!("mine failed: {e}")),
        }
        std::thread::sleep(Duration::from_secs(ctx.interval));
    }
}

/// Posts checkpoints `REORG_LAG` (≥ depth) blocks under the Zcash head, with the cumulative
/// chain work of our headers and the bond `postBond(work)`; finalizes what fork choice allows;
/// defends its own challenged checkpoints (W-1).
///
/// Fork choice is most-work (C-5). The poster never displaces a live leader that is true on our
/// chain unless it would cover at least twice the leader's blocks above the tip (and
/// `MIN_STEP` more): a true `tip + 1` stall is overtaken at once, while two honest posters can't
/// leapfrog each other (each takeover doubles the bond and restarts the leader's window). A
/// false leader is displaced whenever our work is heavier; one claiming more work than we can
/// is left to the watchers' challenge.
fn poster(ctx: &Ctx) -> Result<()> {
    // The newest generation the sources agree on (src/succ.rs): a poster posts there, and
    // never on a client that has a successor.
    let mut follow = succ::Follower::new(ctx.lc_root);
    loop {
        follow.round(&ctx.evm);
        let (k, lc) = follow.latest();
        if k != 0 {
            ctx.log(format!("posting on light client generation {k} at {lc} (read from the root's storage, agreed by the sources)"));
        }
        let _on = ctx.on_lc(k, lc);
        poster_on(ctx, &mut follow)?;
    }
}

/// The poster on the light client in force (`Ctx::lc`), until the root has a newer successor.
/// Its state (verdicts, scan position) belongs to that generation and ends with it.
fn poster_on(ctx: &Ctx, follow: &mut succ::Follower) -> Result<()> {
    let depth = ctx.view(ctx.lc(), ILightClient::depthCall {})?;
    let lag: u32 = env("REORG_LAG", "2").parse::<u32>()?.max(depth);
    let min_step: u32 = env("MIN_STEP", "3").parse()?;
    let window = ctx.view(ctx.lc(), ILightClient::challengeWindowCall {})?;
    let max_span = ctx.view(ctx.lc(), ILightClient::maxSpanCall {})?;
    let time_slack = ctx.view(ctx.lc(), ILightClient::timeSlackCall {})?;
    let w = Windows::of_lc(ctx)?;
    let (mut s_lc, mut s_es) = (Scanner::new(), Scanner::new());
    let mut book = Book::default();
    let mut verdicts: BTreeMap<u64, bool> = BTreeMap::new();
    let mut warned: BTreeSet<(u64, u8)> = BTreeSet::new();
    // Live checkpoints from the light client's state, not only its logs (src/cprecover.rs): a
    // restarted poster's log scan may be far behind, and a checkpoint it doesn't know is never
    // finalized and, leading under the tip, blocks its next post (RECORD-poster-restart-stall).
    let mut recovery = cprecover::Recovery::default();
    let horizon = cprecover::horizon(window, &w);
    // Live siblings under the tip already logged as the reason we don't post.
    let mut waited: BTreeSet<u64> = BTreeSet::new();
    // Ready checkpoints held by fork choice, already logged with the reason.
    let mut held_logged: BTreeSet<u64> = BTreeSet::new();
    loop {
        // A successor the sources agree on: this client is retired; go to the new one. (An
        // alarm, sources that disagree included, changes nothing.)
        if let succ::Step::Switched(new) = follow.round(&ctx.evm) {
            ctx.log(format!("the root has a successor light client (generation {}): leaving this one, which is never posted on again", new.last().map(|(k, _)| *k).unwrap_or(0)));
            ctx.note("successor", serde_json::json!({"generation": new.last().map(|(k, _)| *k)}));
            return Ok(());
        }
        book.poll(ctx, &mut s_lc, &mut s_es)?;
        let now = ctx.now()?;
        match recovery.round(ctx, ctx.evm.from, now, horizon, &mut book.checkpoints) {
            Ok(added) if !added.is_empty() => ctx.log(format!("tracking live checkpoints {added:?} (read from the light client's state)")),
            Ok(_) => {}
            Err(e) => ctx.log(format!("checkpoint walk failed (retried next round): {}", short(&e.to_string()))),
        }
        let tip_id = ctx.view(ctx.lc(), ILightClient::tipIdCall {})?;
        // 1. finalize whatever fork choice allows (permissionless; posters benefit), and answer
        //    challenges on our own checkpoints as soon as a proof exists, stage 2 as the fallback.
        let pass = cprecover::pass(ctx, &book.checkpoints, ctx.evm.from, tip_id, &w, window, now)?;
        for (id, c) in &pass.defend {
            let stage = if w.past_stage1(c.challengedAt, now) { 2 } else { 1 };
            if warned.insert((*id, stage)) {
                ctx.log(format!(
                    "our checkpoint #{id} h={} is challenged by {}: answering as soon as its statement is proven (stage {stage}, until {})",
                    c.height,
                    c.challenger,
                    w.deadline(c.challengedAt)
                ));
            }
            answer_checkpoint(ctx, *id, c, &w, Answer::Defend)?;
        }
        for (id, why) in &pass.held {
            if held_logged.insert(*id) {
                ctx.log(why);
            }
        }
        for (id, c) in &pass.finalize {
            ctx.try_send(&format!("finalize checkpoint #{id} h={}", c.height), ctx.lc(), ILightClient::finalizeCheckpointCall { id: *id }, U256::ZERO);
        }
        for id in &pass.done {
            book.checkpoints.remove(id);
            verdicts.remove(id);
        }
        // 2. post the next checkpoint.
        let tip_id = ctx.view(ctx.lc(), ILightClient::tipIdCall {})?;
        let tip = ctx.cp(tip_id)?;
        let lc_tip = tip.height;
        let z_tip = ctx.z.tip()?;
        let target = z_tip.saturating_sub(lag).min(lc_tip.saturating_add(max_span));
        // Our own live one under the tip (only if the tip didn't just move past it).
        let own_live = pass.own_live.filter(|(_, c)| c.parentId == tip_id);
        if let Some((id, c)) = &own_live {
            if waited.insert(*id) {
                ctx.log(cprecover::waiting_line(*id, c, window, &w));
            }
        } else if target >= lc_tip + min_step {
            if ctx.z.block_hash(lc_tip)? != tip.blockHash {
                ctx.log(format!("ALERT the light-client tip #{tip_id} h={lc_tip} is not on our chain: not posting on it"));
                notify::alert(notify::Event::SourceDisagreement, format!("tip-off-chain-{tip_id}"), None, None);
            } else {
                match post_next(ctx, tip_id, lc_tip, target, min_step, depth, time_slack, now, &mut verdicts) {
                    Ok(Some((id, c))) => {
                        if waited.insert(id) {
                            ctx.log(cprecover::waiting_line(id, &c, window, &w));
                        }
                    }
                    Ok(None) => {}
                    Err(e) => ctx.log(format!("post skipped: {}", short(&e.to_string()))),
                }
            }
        }
        ctx.sweep()?;
        std::thread::sleep(Duration::from_secs(ctx.interval));
    }
}

/// Whether a post at `target` should displace a true live leader at `lead_h` (both above the
/// tip at `lc_tip`): only if it covers at least twice the leader's blocks and `min_step` more.
/// So honest displacements under one parent are at most log2(maxSpan), while a `tip + 1` stall
/// is overtaken by the next honest post.
fn overtakes(lc_tip: u32, lead_h: u32, target: u32, min_step: u32) -> bool {
    let covers = lead_h.saturating_sub(lc_tip);
    target >= lead_h.saturating_add(min_step) && target.saturating_sub(lc_tip) >= covers.saturating_mul(2)
}

/// One post decision on top of `tip_id` (see `poster`). Returns the live leader under the tip
/// it leaves to finalize instead of posting, if that is why it did not post.
#[allow(clippy::too_many_arguments)]
fn post_next(ctx: &Ctx, tip_id: u64, lc_tip: u32, target: u32, min_step: u32, depth: u32, time_slack: u64, now: u64, verdicts: &mut BTreeMap<u64, bool>) -> Result<Option<(u64, Checkpoint)>> {
    let span = ctx.z.headers(lc_tip + 1, target)?;
    let work = ctx.view(ctx.lc(), ILightClient::chainWorkCall { id: tip_id })?.saturating_add(chainwork::span_work(&span));
    let l = ctx.view(ctx.lc(), ILightClient::leaderCall { parentId: tip_id })?;
    if l != 0 {
        let lead = ctx.cp(l)?;
        if lead.parentId == tip_id && !cp_terminal(lead.status) {
            if lead.poster == ctx.evm.from {
                return Ok(Some((l, lead))); // ours leads: let it finalize
            }
            let lead_work = ctx.view(ctx.lc(), ILightClient::chainWorkCall { id: l })?;
            let true_lead = match verdicts.get(&l) {
                Some(v) => *v,
                None => match cp_verdict(ctx, l)? {
                    Verdict::Wait(_) => true, // not decidable yet: treat as honest for now
                    v => *verdicts.entry(l).or_insert(v == Verdict::True),
                },
            };
            if work <= lead_work {
                if !true_lead {
                    ctx.log(format!("leader #{l} h={} is false but claims more work ({lead_work}) than our chain ({work}): left to the watchers", lead.height));
                }
                return Ok(true_lead.then_some((l, lead)));
            }
            if true_lead && !overtakes(lc_tip, lead.height, target, min_step) {
                return Ok(Some((l, lead))); // an honest leader covering enough: let it finalize
            }
        }
    }
    // Every header up to `depth` above the block must be dated within maxTime = postedAt +
    // timeSlack (postedAt >= now), or a true statement couldn't be proven.
    let above = ctx.z.headers(target + 1, target + depth)?;
    if let Some(h) = span.iter().chain(&above).find(|h| h.time > now + time_slack) {
        anyhow::bail!("header {} dated {} is past now + timeSlack", h.hash, h.time);
    }
    let bond = ctx.view(ctx.lc(), ILightClient::postBondCall { work })?;
    let hash = span.last().context("empty span")?.hash;
    let root = ctx.z.ironwood_root(target)?;
    let what = if l != 0 && bond > ctx.view(ctx.lc(), ILightClient::checkpointBondCall {})? { format!(" (displaces leader #{l}, bond {bond} wei)") } else { String::new() };
    ctx.try_send(&format!("post checkpoint h={target} work={work}{what}"), ctx.lc(), ILightClient::postCheckpointCall { height: target, blockHash: hash, ironwoodRoot: root, work }, bond);
    Ok(None)
}

/// What a watcher owes the chain this round. Challenges are time-critical (a false claim or
/// checkpoint left unchallenged at the end of its window settles); slashes and finalizes can
/// wait a round.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Duty {
    /// Must land before `deadline` (chain time, s).
    Challenge { deadline: u64 },
    Slash,
}

#[derive(Clone, Debug)]
struct Action {
    duty: Duty,
    what: String,
    to: Address,
    data: Vec<u8>,
    value: U256,
    /// A challenge a light worker may hand to a relay (src/relay.rs) instead of funding it.
    relay: Option<(relay::Kind, U256)>,
    /// v0.11: a challenge that goes through commit → reveal (src/challenge.rs, `commit_reveal`).
    seat: Option<Seat>,
}

/// The challenger seat a challenge takes: `takeover` when someone else's uncommitted challenge
/// holds it (only a committed reveal can, within stage 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Seat {
    scope: challenge::Scope,
    id: U256,
    takeover: bool,
    salt: B256,
}

impl Action {
    fn new<C: SolCall>(duty: Duty, what: String, to: Address, c: C, value: U256) -> Self {
        Self { duty, what, to, data: c.abi_encode(), value, relay: None, seat: None }
    }
    fn relayable(mut self, kind: relay::Kind, id: U256) -> Self {
        self.relay = Some((kind, id));
        self
    }
    /// A challenge of checkpoint or claim `id` with our salt, to land before `until` (the
    /// challenge window's end, or stage 1's for a takeover).
    ///
    /// A checkpoint is challenged on the light client in force (`Ctx::lc`) by its local id; its
    /// salt comes from its global id, so generations never share one (src/succ.rs).
    fn challenge(ctx: &Ctx, scope: challenge::Scope, id: U256, takeover: bool, until: u64, what: String, value: U256) -> Self {
        let salt_id = match scope {
            challenge::Scope::Checkpoint => U256::from(succ::global_id(ctx.lc_gen(), id.saturating_to())),
            challenge::Scope::Claim => id,
        };
        let salt = challenge::salt(&ctx.evm.salt_seed(), scope, salt_id);
        let (to, data) = match scope {
            challenge::Scope::Checkpoint => (ctx.lc(), ILightClient::challengeCheckpointCall { id: id.saturating_to(), salt }.abi_encode()),
            challenge::Scope::Claim => (ctx.escrow, IEscrow::challengeClaimCall { fillId: id, salt }.abi_encode()),
        };
        let what = if takeover { format!("{what} (takeover of an uncommitted challenger's seat)") } else { what };
        Self { duty: Duty::Challenge { deadline: until }, what, to, data, value, relay: None, seat: Some(Seat { scope, id, takeover, salt }) }
    }
}

/// A seat our challenge of a false statement can take now: open while it is pending in its
/// window (`Some(false)`), or held by someone else's uncommitted challenge within stage 1
/// (`Some(true)`, a takeover). With the chain time by which the challenge must land.
fn open_seat(pending: bool, challenged: bool, committed: bool, challenger: Address, me: Address, posted_at: u64, window: u64, challenged_at: u64, respond: u64, now: u64) -> Option<(bool, u64)> {
    if pending && now < posted_at + window {
        return Some((false, posted_at + window));
    }
    if challenged && !committed && challenger != me && now < challenged_at + respond {
        return Some((true, challenged_at + respond));
    }
    None
}

/// v0.11 commit → reveal for the round's challenges (src/challenge.rs): commit what has no
/// commitment yet (pipelined), then reveal every challenge whose commitment is below the reveal
/// floor, in the same round when the commits' receipts are in. With too little time left an open
/// seat is revealed uncommitted (it stops the lie, it earns nothing); a takeover is then dropped.
fn commit_reveal(ctx: &Ctx, actions: Vec<Action>, now: u64) -> Result<Vec<Action>> {
    let min = challenge::min_secs(ctx.interval);
    let me = ctx.evm.from;
    let committed_at = |ctx: &Ctx, a: &Action, s: &Seat| -> Result<u64> {
        let c = challenge::commitment(s.scope, s.id, me, s.salt);
        let b = if s.scope == challenge::Scope::Checkpoint { ctx.view(a.to, ILightClient::challengeCommitCall { c })? } else { ctx.view(ctx.escrow, IEscrowExt::challengeCommitCall { c })? };
        Ok(b.saturating_to())
    };
    let (mut out, mut commits, mut later) = (vec![], vec![], vec![]);
    let floor = ctx.evm.reveal_floor()?;
    for a in actions {
        let Some(s) = a.seat else {
            out.push(a);
            continue;
        };
        let Duty::Challenge { deadline } = a.duty else { continue };
        // E2e: a commitment that can't be read leaves this challenge to the next round only.
        let at = match committed_at(ctx, &a, &s) {
            Ok(at) => at,
            Err(e) => {
                ctx.log(format!("{}: commitment not read this round: {}", a.what, short(&format!("{e:#}"))));
                continue;
            }
        };
        match challenge::next(at, floor, s.takeover, deadline.saturating_sub(now), min) {
            challenge::Step::Reveal { committed } => {
                let mut a = a;
                if !committed {
                    a.what = format!("{} (uncommitted: no time to commit first, earns nothing)", a.what);
                }
                out.push(a);
            }
            challenge::Step::Commit => {
                let c = challenge::commitment(s.scope, s.id, me, s.salt);
                let data = if s.scope == challenge::Scope::Checkpoint { ILightClient::commitChallengeCall { c }.abi_encode() } else { IEscrowExt::commitChallengeCall { c }.abi_encode() };
                commits.push(Action { duty: a.duty, what: format!("commit to {}", a.what), to: a.to, data, value: U256::ZERO, relay: None, seat: None });
                ctx.note("commit", serde_json::json!({"challenge": s.scope.name(), "id": s.id.to_string(), "takeover": s.takeover}));
                later.push(a);
            }
            challenge::Step::Wait => later.push(a),
            challenge::Step::Skip => ctx.log(format!("skip {}: no time to commit, and a takeover needs a commitment", a.what)),
        }
    }
    if !commits.is_empty() {
        ctx.try_send_batch(&commits);
    }
    if !later.is_empty() {
        let floor = ctx.evm.reveal_floor()?;
        for a in later {
            let Some(s) = a.seat else { continue };
            let Ok(at) = committed_at(ctx, &a, &s) else { continue };
            if at != 0 && at < floor {
                out.push(a);
            } // else revealed in a later round (on Arbitrum: once the L1 number moves)
        }
    }
    Ok(out)
}

/// Light side of LP-relayed challenges (CHALLENGE_RELAY): the challenges we can't fund (ETH
/// below the bond plus gas, or RELAY_ONLY=1) go to the relay as signed evidence, once each; the
/// rest are ours to send.
fn relay_split(ctx: &Ctx, actions: Vec<Action>, url: &str, reported: &mut BTreeSet<(relay::Kind, U256)>) -> Result<Vec<Action>> {
    let only = env("RELAY_ONLY", "0") == "1";
    let mut balance = ctx.evm.balance(ctx.evm.from)?;
    let gas = U256::from(250_000u64) * U256::from(ctx.evm.fees().map(|f| f.1).unwrap_or(0));
    let chain = ctx.evm.chain_id()?;
    let mut keep = vec![];
    for a in actions {
        let Some((kind, id)) = a.relay else {
            keep.push(a);
            continue;
        };
        if !only && balance >= a.value + gas {
            balance -= a.value + gas;
            keep.push(a);
            continue;
        }
        if reported.contains(&(kind, id)) {
            continue;
        }
        match relay::send(url, chain, a.to, kind, id, &a.what, ctx.evm.from, &|h| ctx.evm.sign_hash(h)) {
            Ok(()) => {
                reported.insert((kind, id));
                ctx.log(format!("relayed: {} (the relay re-checks it and posts the bond)", a.what));
                ctx.note("relay-out", serde_json::json!({"kind": format!("{kind:?}"), "id": id.to_string()}));
            }
            Err(e) => ctx.log(format!("fail relay {}: {}", a.what, short(&e.to_string()))),
        }
    }
    Ok(keep)
}

/// Relay side (RELAY_LISTEN): re-judges every reported statement against our own nodes and
/// challenges only false ones, with our bond. A report is a hint, never trusted.
fn relay_actions(ctx: &Ctx, q: &std::sync::Mutex<relay::Queue>, book: &Book, planned: &[Action]) -> Result<Vec<Action>> {
    let reports = q.lock().map_err(|_| anyhow::anyhow!("relay queue poisoned"))?.drain();
    let mut out = vec![];
    for r in reports {
        if planned.iter().any(|a| a.relay == Some((r.kind, r.id))) {
            continue; // we challenge it anyway
        }
        let accepted = match r.kind {
            relay::Kind::Checkpoint => {
                let id: u64 = r.id.saturating_to();
                let c = ctx.cp(id)?;
                let window = ctx.view(ctx.lc(), ILightClient::challengeWindowCall {})?;
                if c.status == CP_PENDING && matches!(cp_verdict(ctx, id)?, Verdict::False(_)) {
                    out.push(Action::challenge(ctx, challenge::Scope::Checkpoint, U256::from(id), false, c.postedAt + window, format!("challenge false checkpoint #{id} (relayed by {})", r.reporter), ChallengeBond::of_lc(ctx)?.value(ctx)?));
                    true
                } else {
                    false
                }
            }
            relay::Kind::Claim => {
                let f = ctx.fill(r.id)?;
                let window = ctx.view(ctx.escrow, IEscrow::challengeWindowCall {})?;
                let false_claim = match book.claims.get(&r.id) {
                    Some((lane, data)) if f.status == FILL_RESERVED && f.claimStatus == CL_PENDING => !claim_truth(ctx, r.id, *lane, data, Truth::Watcher)?,
                    _ => false,
                };
                if false_claim {
                    out.push(Action::challenge(ctx, challenge::Scope::Claim, r.id, false, f.postedAt + window, format!("challenge false claim on fill #{} (relayed by {})", r.id, r.reporter), ChallengeBond::of_escrow(ctx)?.value(ctx)?));
                }
                false_claim
            }
        };
        ctx.log(format!("relayed report on {:?} #{} from {}: {}", r.kind, r.id, r.reporter, if accepted { "FALSE, challenging with our bond" } else { "not a false pending statement, ignored" }));
        ctx.note("relay-in", serde_json::json!({"kind": format!("{:?}", r.kind), "id": r.id.to_string(), "reporter": r.reporter.to_string(), "accepted": accepted}));
    }
    Ok(out)
}

/// RELAY_LISTEN: start the relay inbox (once per process).
fn relay_inbox(ctx: &Ctx) -> Result<Option<Arc<std::sync::Mutex<relay::Queue>>>> {
    static STARTED: std::sync::OnceLock<Arc<std::sync::Mutex<relay::Queue>>> = std::sync::OnceLock::new();
    let Ok(listen) = std::env::var("RELAY_LISTEN") else { return Ok(None) };
    if let Some(q) = STARTED.get() {
        return Ok(Some(q.clone()));
    }
    let q = relay::serve(&listen, ctx.evm.chain_id()?, ctx.lc(), ctx.escrow)?;
    ctx.log("challenge relay listening (RELAY_LISTEN): light workers' reports are re-checked, then challenged with our bond");
    Ok(Some(STARTED.get_or_init(|| q).clone()))
}

/// Send order: every challenge before any slash, the earliest deadline first (so it gets the
/// lowest nonce and is mined first); challenges already past their window are dropped.
fn plan(mut actions: Vec<Action>, now: u64) -> Vec<Action> {
    actions.retain(|a| !matches!(a.duty, Duty::Challenge { deadline } if now >= deadline));
    actions.sort_by_key(|a| a.duty);
    actions
}

/// Checks every checkpoint (block, root, chain work, time bound) and claim against our own
/// view; challenges false ones (with the gas-scaled bond) and slashes its own challenges once
/// both respond stages have passed unanswered (an answer in stage 2 still saves the statement).
fn watcher(ctx: &Ctx) -> Result<()> {
    // Nothing is held yet: a failure here is retried by the role loop.
    let mut st = WatchState::open(ctx)?;
    if ctx.z.sources() > 1 || ctx.evm.sources() > 1 {
        ctx.log(format!("watching with {} Zcash source(s) (agree {}) and {} EVM source(s)", ctx.z.sources(), ctx.z.min_agree(), ctx.evm.sources()));
    }
    // A failed round costs that round only: the verdicts, the challenges already sent and the
    // scan position are kept, and the next round starts where this one stopped.
    run_rounds(
        &mut st,
        |st| watch_round(ctx, st).map(|()| true),
        |e| ctx.log(format!("round failed (state kept, next round in {} s): {}", ctx.interval, short(&format!("{e:#}")))),
        || std::thread::sleep(Duration::from_secs(ctx.interval)),
    );
    Ok(())
}

/// Runs `round` on one state until it returns `Ok(false)`. A round that fails is reported with
/// `failed` and the state is kept as the round left it; `pause` runs after every round.
fn run_rounds<S>(st: &mut S, mut round: impl FnMut(&mut S) -> Result<bool>, mut failed: impl FnMut(&anyhow::Error), mut pause: impl FnMut()) {
    loop {
        match round(st) {
            Ok(true) => {}
            Ok(false) => return,
            Err(e) => failed(&e),
        }
        pause();
    }
}

/// One generation of the light client as the watcher follows it (src/succ.rs).
struct WatchGen {
    k: u64,
    lc: Address,
    scan: Scanner,
    /// Local ids of its checkpoints that are not settled yet.
    cps: BTreeSet<u64>,
    w: Windows,
    window: u64,
}

impl WatchGen {
    fn open(ctx: &Ctx, k: u64, lc: Address, from_block: u64) -> Result<Self> {
        let _on = ctx.on_lc(k, lc);
        Ok(Self { k, lc, scan: Scanner::from(from_block), cps: BTreeSet::new(), w: Windows::of_lc(ctx)?, window: ctx.view(lc, ILightClient::challengeWindowCall {})? })
    }
}

/// What a claim verdict is cached under (SPEC R5): the fill and the claim it holds now. A fill
/// can be claimed again after a slash, with other data; that is another claim, judged again.
type ClaimKey = (U256, u64, B256, B256);

fn claim_key(fill_id: U256, f: &Fill) -> ClaimKey {
    (fill_id, f.postedAt, f.paymentTag, f.dataHash)
}

/// F2 (an internal record): sources unavailable within this margin of a challenge
/// deadline make the statement false (DEADLINE_MARGIN s, default a quarter of the window).
fn deadline_margin(window: u64) -> u64 {
    env("DEADLINE_MARGIN", "0").parse().ok().filter(|m| *m > 0).unwrap_or((window / 4).max(1))
}

/// Everything a watcher keeps between rounds.
struct WatchState {
    follow: succ::Follower,
    /// The generations watched, generation 0 first; retired ones stay.
    gens: Vec<WatchGen>,
    /// The block of the last round that read the root's successor list.
    seen_block: Option<u64>,
    cl_w: Windows,
    cl_bond: ChallengeBond,
    cl_window: u64,
    s_es: Scanner,
    book: Book,
    /// Checkpoint verdicts by global id (`succ::global_id`).
    verdict: BTreeMap<u64, bool>,
    claim_verdict: BTreeMap<ClaimKey, bool>,
    dups: DupTags,
    relay_q: Option<Arc<std::sync::Mutex<relay::Queue>>>,
    relay_to: Option<String>,
    reported: BTreeSet<(relay::Kind, U256)>,
}

impl WatchState {
    fn open(ctx: &Ctx) -> Result<Self> {
        Ok(Self {
            follow: succ::Follower::new(ctx.lc_root),
            gens: vec![WatchGen::open(ctx, 0, ctx.lc_root, ctx.start_block)?],
            seen_block: None,
            cl_w: Windows::of_escrow(ctx)?,
            cl_bond: ChallengeBond::of_escrow(ctx)?,
            cl_window: ctx.view(ctx.escrow, IEscrow::challengeWindowCall {})?,
            s_es: Scanner::new(),
            book: Book::default(),
            verdict: BTreeMap::new(),
            claim_verdict: BTreeMap::new(),
            dups: DupTags::default(),
            relay_q: relay_inbox(ctx)?,
            relay_to: relay::relay_url(),
            reported: BTreeSet::new(),
        })
    }
}

/// One watcher round (see `watcher`).
fn watch_round(ctx: &Ctx, st: &mut WatchState) -> Result<()> {
    // Q6: one block for every source's reads this round.
    if let Err(e) = ctx.evm.pin() {
        ctx.log(format!("round skipped: {e}"));
        return Ok(());
    }
    // G1–G4: the root's successor list, agreed by the sources. An alarm changes nothing.
    let head = ctx.evm.block_number()?;
    if !matches!(st.follow.round(&ctx.evm), succ::Step::Alarm(_)) {
        let generations: Vec<(u64, Address)> = st.follow.generations().collect();
        for (k, lc) in generations.into_iter().skip(st.gens.len()) {
            // Spawned after the last block at which the root still had fewer successors.
            let g = WatchGen::open(ctx, k, lc, st.seen_block.unwrap_or(ctx.start_block))?;
            ctx.log(format!("light client generation {k} at {lc}: following it (read from the root's storage, agreed by the sources); the earlier generations stay watched"));
            ctx.note("successor", serde_json::json!({"generation": k, "lc": lc.to_string()}));
            st.gens.push(g);
        }
        st.seen_block = Some(head);
    }
    st.book.ingest(&st.s_es.poll(ctx, ctx.escrow)?);
    let now = ctx.now()?;
    let mut actions: Vec<Action> = vec![];
    let cl_value = st.cl_bond.value(ctx)?;
    for gi in 0..st.gens.len() {
        let (k, lc, cp_w, cp_window) = (st.gens[gi].k, st.gens[gi].lc, st.gens[gi].w, st.gens[gi].window);
        // Every read, challenge and slash below goes to this generation's contract.
        let _on = ctx.on_lc(k, lc);
        let mut seen = Book::default();
        seen.ingest(&st.gens[gi].scan.poll(ctx, lc)?);
        st.gens[gi].cps.extend(seen.checkpoints);
        // The bond doubles with the client's `penalty()`: read it every round.
        let cp_value = ChallengeBond::of_lc(ctx)?.value(ctx)?;
        let ids: Vec<u64> = st.gens[gi].cps.iter().copied().collect();
        // E2e: every live checkpoint read at once; one that can't be read waits for the next
        // round and holds up no other item.
        let read = ctx.cps(&ids);
        for (id, (c, split)) in ids.into_iter().zip(read) {
            // The id the root and the escrow know it by; the verdict cache and the salt use it.
            let gid = succ::global_id(k, id);
            let d0 = ctx.evm.disputes();
            let c = match c {
                Ok(c) => c,
                Err(e) => {
                    ctx.log(format!("checkpoint #{gid}: not read this round: {}", short(&format!("{e:#}"))));
                    continue;
                }
            };
            // Q8: if the EVM sources disagree on it, act as if it were still challengeable.
            let disputed = split;
            if cp_terminal(c.status) && !disputed {
                st.gens[gi].cps.remove(&id); // settled either way; stop polling it
                continue;
            }
            let deadline = c.postedAt + cp_window;
            let ok = match st.verdict.get(&gid) {
                Some(v) => *v,
                None => {
                    // E2e: a failed read waits for the next round (F2 near the deadline when the
                    // sources are unavailable) instead of failing the whole round.
                    let mut v = cp_verdict(ctx, id).unwrap_or_else(|e| Verdict::Wait(format!("{}: {}", if e.downcast_ref::<rpc::Unavailable>().is_some() { "unavailable" } else { "error" }, short(&format!("{e:#}")))));
                    if disputed || ctx.evm.disputes() > d0 {
                        v = Verdict::False("Q4 EVM sources disagree on this checkpoint".into());
                    }
                    if let Verdict::Wait(w) = &v
                        && w.starts_with("unavailable")
                        && now + deadline_margin(cp_window) >= deadline
                    {
                        v = Verdict::False(format!("F2 sources unavailable near the deadline ({w})"));
                    }
                    match v {
                        // Its depth headers aren't all here yet: true so far, judged again next round.
                        Verdict::Wait(_) => true,
                        v => {
                            let ok = v == Verdict::True;
                            st.verdict.insert(gid, ok);
                            let why = if let Verdict::False(why) = &v { format!(" ({why})") } else { String::new() };
                            let of = if k == 0 { String::new() } else { format!(" [generation {k}, its #{id}]") };
                            ctx.log(format!("checkpoint #{gid} h={} verified: {}{why}{of}", c.height, if ok { "TRUE" } else { "FALSE" }));
                            ok
                        }
                    }
                }
            };
            let seat = open_seat(c.status == CP_PENDING || disputed, c.status == CP_CHALLENGED, c.challengerCommitted, c.challenger, ctx.evm.from, c.postedAt, cp_window, c.challengedAt, cp_w.respond, now);
            if let (false, Some((takeover, until))) = (ok, seat) {
                let a = Action::challenge(ctx, challenge::Scope::Checkpoint, U256::from(id), takeover, until, format!("challenge false checkpoint #{gid}"), cp_value);
                // A takeover isn't relayed (the relay re-judges pending statements only), nor a
                // successor's checkpoint (the relay knows the root only).
                actions.push(if takeover || k != 0 { a } else { a.relayable(relay::Kind::Checkpoint, U256::from(id)) });
            }
            if c.status == CP_CHALLENGED && c.challenger == ctx.evm.from && cp_w.can_slash(c.challengedAt, now) {
                actions.push(Action::new(Duty::Slash, format!("slash checkpoint #{gid}"), lc, ILightClient::slashCheckpointCall { id }, U256::ZERO));
            }
        }
    }
    let cl_window = st.cl_window;
    let mut done_claims = vec![];
    let fill_ids: Vec<U256> = st.book.claim_posts.keys().copied().collect();
    // E2e: every claimed fill read at once; claims not judged yet first, so a new lie is judged
    // before the round re-reads the claims it already knows.
    let read = ctx.fills(&fill_ids);
    let mut order: Vec<(U256, Result<Fill>, bool)> = fill_ids.into_iter().zip(read).map(|(id, (f, split))| (id, f, split)).collect();
    order.sort_by_key(|(id, f, _)| (f.as_ref().is_ok_and(|f| st.claim_verdict.contains_key(&claim_key(*id, f))), *id));
    for (fill_id, f, split) in order {
        let d0 = ctx.evm.disputes();
        let f = match f {
            Ok(f) => f,
            Err(e) => {
                ctx.log(format!("claim on fill #{fill_id}: not read this round: {}", short(&format!("{e:#}"))));
                continue;
            }
        };
        if f.status != FILL_RESERVED && !split {
            done_claims.push(fill_id); // settled or released: final
            continue;
        }
        if f.claimStatus == CL_NONE {
            continue; // slashed earlier: fill released
        }
        let deadline = f.postedAt + cl_window;
        let near = now + deadline_margin(cl_window) >= deadline;
        let key = claim_key(fill_id, &f);
        let ok = match st.claim_verdict.get(&key) {
            Some(v) => *v,
            None => {
                // The data to judge is what the escrow recorded: the log whose hash is the
                // fill's `dataHash`. A log that doesn't match came from a source, not the chain.
                // PQ7 quantum mode: an unconfirmed Lane P claim waits for its receiver, then is false.
                let q = quantum_gate(ctx, fill_id, f.lane, f.paymentTag, near)?;
                let judged = match st.book.claim_matching(fill_id, f.lane, f.dataHash).cloned() {
                    None => {
                        rpc::alarm("claim log does not match", &format!("fill #{fill_id}: no ClaimPosted log we hold carries the data the escrow recorded (keccak256(data) is not its dataHash); waiting for the matching log"));
                        near.then(|| (false, " (F2 no posted data matches the claim's dataHash near the deadline)".to_string()))
                    }
                    Some(_) if q == quantum::Gate::Wait => None,
                    Some(_) if q == quantum::Gate::Unconfirmed => Some((false, " (quantum mode: a Lane P claim its receiver has not confirmed, inside the deadline margin)".to_string())),
                    Some((lane, data)) => match claim_truth(ctx, fill_id, lane, &data, Truth::Watcher) {
                        Ok(_) if split || ctx.evm.disputes() > d0 => Some((false, " (Q4 EVM sources disagree on this claim)".to_string())),
                        Ok(v) => Some((v, String::new())),
                        Err(e) if e.downcast_ref::<rpc::Unavailable>().is_some() => near.then(|| (false, format!(" (F2 sources unavailable near the deadline: {e})"))),
                        // E2e: any other failure leaves this claim unjudged until the next round
                        // (never TRUE) and holds up no other item.
                        Err(e) => {
                            ctx.log(format!("claim on fill #{fill_id}: not judged this round: {}", short(&format!("{e:#}"))));
                            None
                        }
                    },
                };
                let Some((v, why)) = judged else { continue }; // judged again next round
                st.claim_verdict.insert(key, v);
                ctx.log(format!("claim on fill #{fill_id} lane {} verified: {}{why}", f.lane, if v { "TRUE" } else { "FALSE" }));
                v
            }
        };
        let seat = open_seat(f.claimStatus == CL_PENDING, f.claimStatus == CL_CHALLENGED, f.challengerCommitted, f.challenger, ctx.evm.from, f.postedAt, cl_window, f.challengedAt, st.cl_w.respond, now);
        if let (false, Some((takeover, until))) = (ok, seat) {
            let a = Action::challenge(ctx, challenge::Scope::Claim, fill_id, takeover, until, format!("challenge false claim on fill #{fill_id}"), cl_value);
            actions.push(if takeover { a } else { a.relayable(relay::Kind::Claim, fill_id) });
        } else if ok && f.claimStatus == CL_PENDING && now < deadline && !sees_binding(f.lane) {
            // Duplicate-tag rule: we can't see which of two claims on one payment binds it
            // (the memo), so challenge each; the honest claimant answers with its opening.
            let other = st.dups.other_claim(ctx, &st.book, fill_id, f.paymentTag).unwrap_or_else(|e| {
                ctx.log(format!("claim on fill #{fill_id}: duplicate-tag check not done this round: {}", short(&format!("{e:#}"))));
                None
            });
            if let Some(other) = other {
                actions.push(Action::challenge(
                    ctx,
                    challenge::Scope::Claim,
                    fill_id,
                    false,
                    deadline,
                    format!("challenge claim on fill #{fill_id}: its payment tag is also cited by fill #{other} (duplicate tag; only the claim whose memo binds it can answer)"),
                    cl_value,
                ).relayable(relay::Kind::Claim, fill_id));
            }
        }
        if f.claimStatus == CL_CHALLENGED && f.challenger == ctx.evm.from && st.cl_w.can_slash(f.challengedAt, now) {
            actions.push(Action::new(Duty::Slash, format!("slash claim on fill #{fill_id} (fill reversed to offer)"), ctx.escrow, IEscrow::slashClaimCall { fillId: fill_id }, U256::ZERO));
        }
    }
    for id in done_claims {
        st.book.claims.remove(&id);
        st.book.claim_posts.remove(&id);
        st.claim_verdict.retain(|k, _| k.0 != id);
    }
    // LP-relayed challenges: reports from light workers (relay side), and the challenges we
    // can't fund ourselves (light side).
    if let Some(q) = &st.relay_q {
        let extra = relay_actions(ctx, q, &st.book, &actions)?;
        actions.extend(extra);
    }
    if let Some(url) = &st.relay_to {
        actions = relay_split(ctx, actions, url, &mut st.reported)?;
    }
    // v0.11: commit → reveal (the commits first, pipelined; reveals once they are mined).
    let actions = commit_reveal(ctx, plan(actions, now), now)?;
    // Challenges first, earliest deadline first, all pipelined (one block for N sends).
    ctx.try_send_batch(&plan(actions, now));
    // Our credits on every generation (returned bonds, challenge rewards).
    ctx.sweep()?;
    for g in st.gens.iter().skip(1) {
        let _on = ctx.on_lc(g.k, g.lc);
        ctx.sweep()?;
    }
    Ok(())
}

/// `judge`: one verdict per conformance vector, as `ID VERDICT reason` lines (SPEC §11). The
/// same functions the watcher role uses (`checkpoint_verdict`, `claim_holds`, the duplicate-tag
/// rule), on mock zebrad sources at `<base>/<chain>`.
fn judge(path: &str, base: &str) -> Result<()> {
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).context("vectors")?)?;
    let b32 = |x: &serde_json::Value| -> Result<B256> { Ok(x.as_str().context("bytes32")?.parse()?) };
    let num = |x: &serde_json::Value| -> Result<U256> {
        match x {
            serde_json::Value::String(s) => Ok(U256::from_str_radix(s, 10)?),
            _ => Ok(U256::from(x.as_u64().context("number")?)),
        }
    };
    let n64 = |x: &serde_json::Value| -> Result<u64> { Ok(u64::try_from(num(x)?).unwrap_or(u64::MAX)) };
    let addr = |x: &serde_json::Value| -> Result<Address> { Ok(x.as_str().context("address")?.parse()?) };
    let chain_id = v["ctx"]["chainId"].as_u64().context("ctx.chainId")?;
    let escrow = addr(&v["ctx"]["escrow"])?;
    for t in v["vectors"].as_array().context("vectors")? {
        let id = t["id"].as_str().unwrap_or("?");
        let urls: Vec<String> = t["sources"].as_array().context("sources")?.iter().map(|s| format!("{base}/{}", s.as_str().unwrap_or(""))).collect();
        let pow = match t["pow"].as_str() {
            Some("verify") => rpc::PowMode::Verify,
            Some("auto") => rpc::PowMode::Auto,
            _ => rpc::PowMode::Skip,
        };
        let limit = t["pow_limit"].as_str().map(|l| U256::from_str_radix(l, 16)).transpose()?;
        let z = Zcash::multi(urls, t["min_agree"].as_u64().unwrap_or(1) as usize, pow, limit);
        let s = &t["statement"];
        let (kind, why) = if t["kind"] == "checkpoint" {
            let st = CheckpointStatement {
                parentHeight: n64(&s["parentHeight"])? as u32,
                parentHash: b32(&s["parentHash"])?,
                height: n64(&s["height"])? as u32,
                blockHash: b32(&s["blockHash"])?,
                ironwoodRoot: b32(&s["ironwoodRoot"])?,
                depth: n64(&s["depth"])? as u32,
                parentChainWork: num(&s["parentChainWork"])?,
                chainWork: num(&s["chainWork"])?,
                maxTime: n64(&s["maxTime"])?,
            };
            match checkpoint_verdict(&z, &st)? {
                Verdict::True => ("TRUE", String::new()),
                Verdict::False(w) => ("FALSE", w),
                Verdict::Wait(w) => ("WAIT", w),
            }
        } else {
            let f = &t["fill"];
            let fill = Fill {
                orderId: b32(&f["orderId"])?,
                amount: num(&f["amount"])?,
                filler: addr(&f["filler"])?,
                beneficiary: addr(&f["beneficiary"])?,
                leafIndex: n64(&f["leafIndex"])? as u16,
                status: n64(&f["status"])? as u8,
                claimStatus: n64(&f["claimStatus"])? as u8,
                lane: n64(&f["lane"])? as u8,
                paymentTag: b32(&f["paymentTag"])?,
                ..Default::default()
            };
            let st = PaymentStatement {
                orderId: b32(&s["orderId"])?,
                fillId: num(&s["fillId"])?,
                recvRoot: b32(&s["recvRoot"])?,
                leafIndex: n64(&s["leafIndex"])? as u16,
                amount: num(&s["amount"])?,
                minHeight: n64(&s["minHeight"])? as u32,
                maxHeight: n64(&s["maxHeight"])? as u32,
                claimant: addr(&s["claimant"])?,
                beneficiary: addr(&s["beneficiary"])?,
                fillBinding: b32(&s["fillBinding"])?,
                paymentTag: b32(&s["paymentTag"])?,
                anchorHeight: n64(&s["anchorHeight"])? as u32,
                anchorBlockHash: b32(&s["anchorBlockHash"])?,
                ironwoodRoot: b32(&s["ironwoodRoot"])?,
                lane: n64(&s["lane"])? as u8,
                dataHash: b32(&s["dataHash"])?,
            };
            let data: alloy_primitives::Bytes = t["data"].as_str().context("data")?.parse()?;
            let memo_blind = t["memo_blind"].as_bool().unwrap_or(false);
            match disagree_is_false(claim_holds(&z, chain_id, escrow, &fill, &st, fill.lane, &data, !memo_blind)) {
                Err(e) if e.downcast_ref::<rpc::Unavailable>().is_some() => ("WAIT", e.to_string()),
                Err(e) => return Err(e),
                Ok(false) => ("FALSE", String::new()),
                Ok(true) => {
                    // D1, as the watcher applies it (lanes whose binding it can't see).
                    let sees = fill.lane == LANE_T && !memo_blind;
                    let mut tags = BTreeMap::new();
                    let mut others = BTreeMap::new();
                    if let Some(o) = t["others"].as_object() {
                        for (k, x) in o {
                            let oid = U256::from_str_radix(k, 10)?;
                            let of = Fill { paymentTag: b32(&x["paymentTag"])?, status: n64(&x["status"])? as u8, claimStatus: n64(&x["claimStatus"])? as u8, ..Default::default() };
                            tags.insert(oid, of.paymentTag);
                            others.insert(oid, of);
                        }
                    }
                    tags.insert(st.fillId, fill.paymentTag);
                    let other = if !sees && fill.claimStatus == CL_PENDING {
                        DupTags::default().other_claim_with(&tags, st.fillId, fill.paymentTag, |i| others.get(&i).cloned().context("no such fill"))?
                    } else {
                        None
                    };
                    match other {
                        Some(o) => ("FALSE", format!("D1 tag also cited by fill #{o}")),
                        None => ("TRUE", String::new()),
                    }
                }
            }
        };
        println!("{id} {kind} {why}");
    }
    Ok(())
}

/// Sim stand-in for an SP1 prover: answers challenges on statements that are TRUE per its own
/// zebrad, and never attests a false one (like a sound proof system). Anyone may respond and
/// earns the challenger's bond.
fn prover(ctx: &Ctx) -> Result<()> {
    anyhow::ensure!(ctx.verifier != Address::ZERO, "prover: this deployment has no SimOracleVerifier (sim only)");
    #[cfg(feature = "zwallet")]
    if let Ok(listen) = std::env::var("DISPUTE_LISTEN") {
        // Remote LPs hand their dispute responses here (src/dispute.rs); once per process.
        static INBOX: std::sync::Once = std::sync::Once::new();
        let mut res: Result<()> = Ok(());
        INBOX.call_once(|| {
            res = (|| -> Result<()> {
                let evm = rpc::Evm::new(ctx.evm.url.clone(), Signer::ReadOnly(Address::ZERO))?;
                let escrow = ctx.escrow;
                // C-4 / N-3: the fill's current claimant (the fronter once it is fronted).
                let claimant = Box::new(move |id: U256| -> Result<Address> { Ok(IEscrow::claimantCall::abi_decode_returns(&evm.call(escrow, IEscrow::claimantCall { fillId: id }.abi_encode())?)?) });
                dispute::serve_inbox(&listen, ctx.evm.chain_id()?, ctx.escrow, claimant, ctx.sealer_shared("disputes"))?;
                ctx.log("dispute inbox listening (DISPUTE_LISTEN)");
                Ok(())
            })();
        });
        res?;
    }
    check_attesters(ctx);
    let cp_w = Windows::of_lc(ctx)?;
    let cl_w = Windows::of_escrow(ctx)?;
    // Sim knobs: PROVER_DELAY (s, default 0) answers only this long after a challenge, e.g. past
    // stage 1 to exercise the late window (C-1); PROVER_RESPOND=0 attests but leaves the on-chain
    // answer to the poster or LP defending the statement (W-1).
    let delay: u64 = env("PROVER_DELAY", "0").parse()?;
    let who = Answer::Verify { respond: env("PROVER_RESPOND", "1") != "0" };
    let (mut s_lc, mut s_es) = (Scanner::new(), Scanner::new());
    let mut book = Book::default();
    let mut pruner = ctx.pruner()?;
    #[cfg(feature = "zwallet")]
    let chain = ctx.evm.chain_id()?;
    loop {
        // BD1p: responses LPs dropped into the local inbox are sealed under our key; they and
        // the journal lose their Zcash details 4 days after their fill is done.
        #[cfg(feature = "zwallet")]
        {
            dispute::seal_responses(chain, ctx.escrow, &ctx.sealer_shared("disputes"));
            let mut files = dispute::response_files(chain, ctx.escrow);
            ctx.retention(&mut pruner, &mut [&mut files]);
        }
        #[cfg(not(feature = "zwallet"))]
        ctx.retention(&mut pruner, &mut []);
        book.poll(ctx, &mut s_lc, &mut s_es)?;
        let now = ctx.now()?;
        let mut done = vec![];
        for &id in &book.checkpoints {
            let c = ctx.cp(id)?;
            if cp_terminal(c.status) {
                done.push(id);
                continue;
            }
            if c.status == CP_CHALLENGED && now >= c.challengedAt + delay {
                answer_checkpoint(ctx, id, &c, &cp_w, who)?;
            }
        }
        for id in done {
            book.checkpoints.remove(&id);
        }
        for (fill_id, (lane, data)) in &book.claims {
            let f = ctx.fill(*fill_id)?;
            if f.claimStatus != CL_CHALLENGED || now < f.challengedAt + delay {
                continue;
            }
            let we_posted = f.filler == ctx.evm.from && !book.fronted.contains_key(fill_id) && !book.fallbacks.contains_key(fill_id);
            answer_claim(ctx, *fill_id, &f, &cl_w, who, we_posted, &|| claim_truth(ctx, *fill_id, *lane, data, Truth::Oracle))?;
        }
        ctx.sweep()?;
        std::thread::sleep(Duration::from_secs(ctx.interval));
    }
}

fn adversary(ctx: &Ctx) -> Result<()> {
    let cp_bond = ChallengeBond::of_lc(ctx)?;
    let window = ctx.view(ctx.lc(), ILightClient::challengeWindowCall {})?;
    let fill_bond = ctx.view(ctx.escrow, IEscrow::fillBondCall {})?;
    let cl_window = ctx.view(ctx.escrow, IEscrow::challengeWindowCall {})?;
    let conf = ctx.view(ctx.escrow, IEscrow::confirmationsCall {})?;
    let (min_lead, max_window) = (ctx.view(ctx.escrow, IEscrow::minPayLeadCall {})?, ctx.view(ctx.escrow, IEscrow::maxPayWindowCall {})?);
    let every: u64 = env("ATTACK_EVERY", "6").parse()?;
    let fill_cap = ctx.view(ctx.escrow, IEscrow::fillCapCall {})?;
    ctx.ready_fill_bonds()?;
    let (mut s_lc, mut s_es) = (Scanner::new(), Scanner::new());
    let mut book = Book::default();
    let mut griefed: BTreeSet<u64> = BTreeSet::new();
    let mut stalled_on: BTreeSet<u64> = BTreeSet::new();
    let mut targeted: BTreeSet<B256> = BTreeSet::new();
    let mut claimed: BTreeSet<U256> = BTreeSet::new();
    let mut replay = Replayer::new(env("REPLAY_MAX", "3").parse()?);
    // Roadmap F22: from the run's end (RUN_ENDS_AT) the drill posts nothing false (attacks 1 to
    // 5: past the attested verifier's expiry a grief challenge would win); it still finalizes
    // and sweeps what it holds, so its open fills and checkpoints settle.
    let run_gate = ctx.run_gate("adversary")?;
    let mut round = 0u64;
    loop {
        round += 1;
        book.poll(ctx, &mut s_lc, &mut s_es)?;
        let now = ctx.now()?;
        let tip_id = ctx.view(ctx.lc(), ILightClient::tipIdCall {})?;
        let lc_tip = ctx.view(ctx.lc(), ILightClient::tipHeightCall {})?;
        if !run_gate.may_start(now, |l| ctx.log(l)) {
            for &id in &book.checkpoints {
                let c = ctx.cp(id)?;
                if c.poster == ctx.evm.from && checkpoint_ready(&c, now, window) {
                    ctx.try_send(&format!("finalize own checkpoint #{id} h={} (run over)", c.height), ctx.lc(), ILightClient::finalizeCheckpointCall { id }, U256::ZERO);
                }
            }
            for fill_id in book.fills.keys() {
                let f = ctx.fill(*fill_id)?;
                if f.filler == ctx.evm.from && f.status == FILL_RESERVED && (f.claimStatus == CL_PROVEN || (f.claimStatus == CL_PENDING && now >= f.postedAt + cl_window)) {
                    ctx.try_send(&format!("finalize claim on fill #{fill_id} (run over)"), ctx.escrow, IEscrow::finalizeClaimCall { fillId: *fill_id }, U256::ZERO);
                }
            }
            ctx.sweep()?;
            std::thread::sleep(Duration::from_secs(ctx.interval));
            continue;
        }
        // Attack 5: fresh-root receiver replay of an honest LP's payment.
        if let Err(e) = replay.round(ctx, &book, lc_tip, max_window, fill_bond, conf, tip_id) {
            ctx.log(format!("replay round failed: {}", short(&e.to_string())));
        }
        // The work the true block at tip + 1 adds: posts on the tip claim it (attacks 1 and 2).
        let tip_work = ctx.view(ctx.lc(), ILightClient::chainWorkCall { id: tip_id })?;
        let next_work = || -> Result<U256> { Ok(tip_work + chainwork::block_work(ctx.z.header(lc_tip + 1)?.bits)) };
        if round % every == 0 && ctx.z.tip()? > lc_tip {
            // Attack 1: a forged checkpoint (real height, fake hash/root). It claims one unit more
            // work than the true block, so it leads unless an honest sibling covers more.
            let forged = B256::random();
            let work = next_work()? + U256::from(1);
            let bond = ctx.view(ctx.lc(), ILightClient::postBondCall { work })?;
            ctx.try_send(&format!("ATTACK post forged checkpoint h={}", lc_tip + 1), ctx.lc(), ILightClient::postCheckpointCall { height: lc_tip + 1, blockHash: forged, ironwoodRoot: forged, work }, bond);
        }
        // Attack 2 (audit H-2): stall the tip with a TRUE tip+1 checkpoint on every new tip, then
        // try to finalize it ahead of the honest higher sibling (which out-works it).
        if stalled_on.insert(tip_id) && ctx.z.tip()? > lc_tip {
            let h = lc_tip + 1;
            let work = next_work()?;
            let bond = ctx.view(ctx.lc(), ILightClient::postBondCall { work })?;
            ctx.try_send(&format!("ATTACK stall: true checkpoint h={h} on tip #{tip_id}"), ctx.lc(), ILightClient::postCheckpointCall { height: h, blockHash: ctx.z.block_hash(h)?, ironwoodRoot: ctx.z.ironwood_root(h)?, work }, bond);
        }
        for &id in &book.checkpoints {
            let c = ctx.cp(id)?;
            if c.poster == ctx.evm.from && checkpoint_ready(&c, now, window) {
                ctx.try_send(&format!("ATTACK finalize own checkpoint #{id} h={}", c.height), ctx.lc(), ILightClient::finalizeCheckpointCall { id }, U256::ZERO);
            }
        }
        // Attack 3: grief-challenge one honest pending checkpoint per round.
        for &id in book.checkpoints.iter().rev() {
            if griefed.contains(&id) {
                continue;
            }
            let c = ctx.cp(id)?;
            if c.status == CP_PENDING && c.poster != ctx.evm.from {
                griefed.insert(id);
                // uncommitted (v0.11): a grief challenge has nothing to earn
                ctx.try_send(&format!("ATTACK grief-challenge honest checkpoint #{id}"), ctx.lc(), ILightClient::challengeCheckpointCall { id, salt: B256::ZERO }, cp_bond.value(ctx)?);
                break;
            }
        }
        // Attack 4: reserve half of what each offer has left, once per offer, competing with
        // honest LPs. Even fills are abandoned (liquidity griefing: both bonds are forfeited,
        // ETH burned and zZEC to the header pool); odd ones get a false Lane T claim (no ZEC was
        // ever paid). It asks for the longest hPay, to hold the liquidity longest.
        for (oid, o) in &book.orders {
            if targeted.contains(oid) {
                continue;
            }
            let st = ctx.view(ctx.escrow, IEscrow::getOrderCall { id: *oid })?;
            if o.locker == ctx.evm.from || st.cancelled || now > st.expiry {
                targeted.insert(*oid);
                continue;
            }
            if st.available.is_zero() {
                continue; // fully reserved for now; a released fill brings liquidity back
            }
            targeted.insert(*oid);
            let amount = (st.available / U256::from(2)).max(U256::from(st.minFill)).min(st.available).min(fill_cap);
            if !ctx.can_bond(amount)? {
                continue;
            }
            let h_pay = lc_tip + max_window.max(min_lead);
            ctx.try_send(&format!("ATTACK reserve {amount} tzat of offer {} (hPay {h_pay})", &oid.to_string()[..10]), ctx.escrow, IEscrow::reserveCall { id: *oid, amount, hPay: h_pay }, fill_bond);
        }
        for (fill_id, _oid) in &book.fills {
            let f = ctx.fill(*fill_id)?;
            if f.filler != ctx.evm.from || f.status != FILL_RESERVED {
                continue;
            }
            if f.claimStatus == CL_NONE && fill_id.bit(0) && claimed.len() < book.fills.len() && !replay.is_sybil(fill_id) {
                // anchor: the current tip, if it is deep enough for this fill
                let cp = ctx.cp(tip_id)?;
                if cp.height >= f.reserveTip + conf && claimed.insert(*fill_id) {
                    if fill_id.bit(1) {
                        // A Lane P claim with no payment: a canonical random tag and a proof that
                        // is not one. Watchers' Halo2 check rejects it.
                        let mut tag = B256::random();
                        tag.0[0] &= 0x3f; // < p, so the escrow accepts the tag
                        let data = lanep::claim_data(&B256::random().0.repeat(150));
                        ctx.try_send(&format!("ATTACK false lane-P claim on fill #{fill_id} via checkpoint #{tip_id}"), ctx.escrow, IEscrow::claimCall { fillId: *fill_id, checkpointId: tip_id, lane: LANE_P, paymentTag: tag, data: data.into() }, U256::ZERO);
                    } else {
                        let txid = "00".repeat(32);
                        let data = lane_t_data(&txid, 0, "tmFakeAddress", B256::random(), [B256::ZERO; RECV_DEPTH]);
                        ctx.try_send(&format!("ATTACK false lane-T claim on fill #{fill_id} via checkpoint #{tip_id}"), ctx.escrow, IEscrow::claimCall { fillId: *fill_id, checkpointId: tip_id, lane: LANE_T, paymentTag: B256::random(), data: data.into() }, U256::ZERO);
                    }
                }
            }
            // Cash out if no watcher challenged in time (= theft).
            if f.claimStatus == CL_PROVEN || (f.claimStatus == CL_PENDING && now >= f.postedAt + cl_window) {
                ctx.try_send(&format!("ATTACK finalize unchallenged false claim on fill #{fill_id}"), ctx.escrow, IEscrow::finalizeClaimCall { fillId: *fill_id }, U256::ZERO);
            }
        }
        ctx.sweep()?;
        std::thread::sleep(Duration::from_secs(ctx.interval));
    }
}

/// Attack 5, the **fresh-root receiver replay** (contracts/README.md "Receiver replay"), over
/// Lane T in the sim. When an honest LP reserves a fill on a user's order, the adversary acts
/// as a second locker: it builds a fresh receiver tree holding that fill's receiver (t-address
/// and salt, from the published receivers) at leaf 0, opens an order on it, reserves leaf 0
/// itself (a sybil fill reserved before the LP's payment is mined), and claims the LP's
/// payment for the sybil fill. Its statement is true except for the fill binding: on Lane T
/// the `OP_RETURN` names the LP's fill (on Lanes P/Z, the memo does). The LP that paid
/// challenges it (`Lp::guard`), watchers do too, and nobody can answer, so it is slashed.
///
/// On **Lane P** the adversary plays the malicious locker: it derives the victim order's locker
/// key (a sim fixture from a public label), finds the LP's Ironwood note by trial decryption,
/// and makes a **valid** Halo2 proof of it for the sybil fill (the note doesn't commit to the
/// fill binding). Watchers can't see the memo, so its claim passes their Halo2 check; the
/// duplicate-tag rule (and the paying LP, unless LP_GUARD=0) challenges it, and the dispute
/// verifier's memo rule leaves it unanswerable.
/// REPLAY_MAX bounds the attempts (default 3; 0 disables), one at a time; REPLAY_LANE (`T`,
/// `P`, default any) picks which victims' lanes it replays.
struct Replayer {
    max: usize,
    /// Some(lane): replay only fills whose order has receivers of that lane.
    #[cfg(feature = "zwallet")]
    lane: Option<u8>,
    #[cfg(feature = "zwallet")]
    runs: Vec<ReplayRun>,
    #[cfg(feature = "zwallet")]
    ichain: lanep::IronwoodChain,
}

/// The victim's receiver, put at leaf 0 of the sybil order's fresh tree.
#[cfg(feature = "zwallet")]
enum ReplayTarget {
    T { taddr: String, salt: B256, path: RecvPath },
    P { addr: orchard::Address, salt: pasta_curves::pallas::Base, path: [pasta_curves::pallas::Base; p00r_payment_circuit::RECV_DEPTH], root: B256, locker: Address, from: u32 },
}

#[cfg(feature = "zwallet")]
struct ReplayRun {
    victim: U256,
    target: ReplayTarget,
    order: B256,
    fill: Option<U256>,
    claimed: bool,
    done: bool,
}

impl Replayer {
    fn new(max: usize) -> Self {
        Replayer {
            max,
            #[cfg(feature = "zwallet")]
            lane: match env("REPLAY_LANE", "any").as_str() {
                "T" | "t" => Some(LANE_T),
                "P" | "p" => Some(LANE_P),
                _ => None,
            },
            #[cfg(feature = "zwallet")]
            runs: vec![],
            #[cfg(feature = "zwallet")]
            ichain: lanep::IronwoodChain::default(),
        }
    }

    #[cfg(not(feature = "zwallet"))]
    fn is_sybil(&self, _fill_id: &U256) -> bool {
        false
    }

    /// Without the wallet there are no published receivers to replay.
    #[cfg(not(feature = "zwallet"))]
    #[allow(clippy::too_many_arguments)]
    fn round(&mut self, _ctx: &Ctx, _book: &Book, _lc_tip: u32, _max_window: u32, _bond: U256, _conf: u32, _tip_id: u64) -> Result<()> {
        let _ = self.max;
        Ok(())
    }

    #[cfg(feature = "zwallet")]
    fn is_sybil(&self, fill_id: &U256) -> bool {
        self.runs.iter().any(|r| r.fill == Some(*fill_id))
    }

    #[cfg(feature = "zwallet")]
    #[allow(clippy::too_many_arguments)]
    fn round(&mut self, ctx: &Ctx, book: &Book, lc_tip: u32, max_window: u32, bond: U256, conf: u32, tip_id: u64) -> Result<()> {
        let me = ctx.evm.from;
        if self.runs.iter().all(|r| r.done) && self.runs.len() < self.max {
            self.start(ctx, book, lc_tip, max_window, bond)?;
        }
        let net = zwallet::Net::from_env()?;
        let chain = ctx.evm.chain_id()?;
        for r in self.runs.iter_mut().filter(|r| !r.done) {
            if r.fill.is_none() {
                r.fill = book.fills.iter().find(|(id, o)| **o == r.order && ctx.fill(**id).is_ok_and(|f| f.filler == me)).map(|(id, _)| *id);
            }
            let Some(sybil) = r.fill else { continue };
            let sf = ctx.fill(sybil)?;
            if r.claimed {
                if sf.status != FILL_RESERVED {
                    let how = if sf.status == FILL_SETTLED { "SETTLED (theft)" } else { "released (slashed or voided)" };
                    ctx.log(format!("replay of fill #{} via sybil fill #{sybil}: {how}", r.victim));
                    ctx.try_send(&format!("cancel replay order {}", &r.order.to_string()[..10]), ctx.escrow, IEscrow::cancelCall { id: r.order }, U256::ZERO);
                    r.done = true;
                }
                continue;
            }
            if let ReplayTarget::P { addr, salt, path, root, locker, from } = &r.target {
                // The LP's note to the shared receiver, found with the locker's viewing key.
                let fvk = lanep::sim_locker_fvk(chain, *locker);
                let z_tip = ctx.z.tip()?;
                let Some(found) = self.ichain.find_note(&ctx.z, net, *from, z_tip, &fvk, addr)? else {
                    if ctx.view(ctx.escrow, IEscrow::claimsClosedCall { fillId: sybil })? {
                        r.done = true;
                    }
                    continue;
                };
                let anchor = ctx.cp(tip_id)?;
                if anchor.status != CP_FINAL || anchor.height < found.height.max(sf.reserveTip) + conf {
                    continue;
                }
                let binding = ctx.view(ctx.escrow, IEscrow::fillBindingCall { fillId: sybil })?;
                let c = match lanep::prove_claim(&mut self.ichain, &ctx.z, net, &found.note, found.height, &found.txid, found.index, anchor.height, anchor.ironwoodRoot, (*addr, *salt, *path), *root, 0, sf.amount.to::<u64>(), binding) {
                    Ok(c) => c,
                    Err(e) => {
                        ctx.log(format!("replay: could not prove the LP's note for sybil fill #{sybil}: {}", short(&e.to_string())));
                        continue;
                    }
                };
                let ok = ctx.try_send(
                    &format!("ATTACK fresh-root replay (Lane P): claim the LP's note {}… (fill #{}) for sybil fill #{sybil} with a VALID Halo2 proof; only its memo names the LP's fill", &found.txid[..12], r.victim),
                    ctx.escrow,
                    IEscrow::claimCall { fillId: sybil, checkpointId: tip_id, lane: LANE_P, paymentTag: c.tag, data: c.data.into() },
                    U256::ZERO,
                );
                if ok {
                    r.claimed = true;
                } else if ctx.view(ctx.escrow, IEscrow::claimsClosedCall { fillId: sybil })? {
                    r.done = true;
                }
                continue;
            }
            let ReplayTarget::T { taddr, salt, path } = &r.target else { continue };
            // The LP's payment to the shared receiver, once mined.
            let Some(u) = ctx.z.address_utxos(taddr)?.into_iter().next() else {
                if ctx.view(ctx.escrow, IEscrow::claimsClosedCall { fillId: sybil })? {
                    r.done = true; // the LP never paid: nothing to replay
                }
                continue;
            };
            let (Some(txid), Some(vout)) = (u["txid"].as_str(), u["outputIndex"].as_u64()) else { continue };
            let Some(mined) = ctx.z.raw_tx(txid)?["height"].as_u64() else { continue };
            let anchor = ctx.cp(tip_id)?;
            if anchor.status != CP_FINAL || (anchor.height as u64) < mined.max(sf.reserveTip as u64) + conf as u64 {
                continue;
            }
            let vout = vout as u32;
            let data = lane_t_data(txid, vout, taddr, *salt, *path);
            let before = mined >= sf.reserveTip as u64;
            let ok = ctx.try_send(
                &format!(
                    "ATTACK fresh-root replay: claim the LP's payment {}… (fill #{}) for sybil fill #{sybil}; true but for the fill binding: {before}",
                    &txid[..12],
                    r.victim
                ),
                ctx.escrow,
                IEscrow::claimCall { fillId: sybil, checkpointId: tip_id, lane: LANE_T, paymentTag: lane_t_tag(txid, vout), data: data.into() },
                U256::ZERO,
            );
            if ok {
                r.claimed = true;
            } else if ctx.view(ctx.escrow, IEscrow::claimsClosedCall { fillId: sybil })? {
                r.done = true;
            }
        }
        Ok(())
    }

    /// Picks the newest unpaid honest LP fill and opens a sybil order on a fresh root that holds
    /// its receiver at leaf 0, then reserves that leaf.
    #[cfg(feature = "zwallet")]
    fn start(&mut self, ctx: &Ctx, book: &Book, lc_tip: u32, max_window: u32, bond: U256) -> Result<()> {
        let me = ctx.evm.from;
        let z_tip = ctx.z.tip()?;
        for (fid, oid) in book.fills.iter().rev() {
            if self.runs.iter().any(|r| r.victim == *fid) {
                continue;
            }
            let Some(o) = book.orders.get(oid) else { continue };
            if o.locker == me {
                continue;
            }
            let f = ctx.fill(*fid)?;
            if f.filler == me || f.status != FILL_RESERVED || f.claimStatus != CL_NONE || z_tip >= f.hPay {
                continue;
            }
            // The victim's receiver at leaf 0 of a fresh tree (keccak for Lane T, Poseidon for P).
            let shielded = lanep::ShieldedReceivers::load(o.recvRoot);
            if self.lane.is_some_and(|l| l != if shielded.is_some() { LANE_P } else { LANE_T }) {
                continue;
            }
            let (target, root) = if let Some(set) = shielded {
                let Some((addr, salt, _)) = set.leaf(f.leafIndex) else { continue };
                let mut leaves: Vec<_> = (0..MAX_FILLS).map(|_| lanep::random_base()).collect();
                leaves[0] = p00r_payment_circuit::recv_leaf_of(&addr, salt);
                let tree = p00r_payment_circuit::RecvTree::new(leaves);
                let root = lanep::be(tree.root());
                (ReplayTarget::P { addr, salt, path: tree.path(0), root, locker: o.locker, from: f.reserveTip }, root)
            } else {
                let Some(set) = Receivers::of(book, oid) else { continue };
                let Some((taddr, salt, _)) = set.leaf(f.leafIndex) else { continue };
                let mut leaves: Vec<B256> = (0..MAX_FILLS).map(|_| B256::random()).collect();
                leaves[0] = lane_t_leaf(taddr, salt);
                let tree = RecvTree::new(leaves);
                (ReplayTarget::T { taddr: taddr.to_string(), salt, path: tree.path(0) }, tree.root())
            };
            if !ctx.can_bond(f.amount)? {
                return Ok(());
            }
            let zbond = ctx.view(ctx.escrow, IEscrow::fillZzecBondCall { amount: f.amount })?;
            if ctx.view(ctx.zzec, IToken::balanceOfCall(me))? < f.amount + zbond {
                ctx.log("replay: not enough tzZEC to lock a sybil order");
                return Ok(());
            }
            let order = Order {
                direction: 0,
                locker: me,
                taker: Address::ZERO,
                amount: f.amount,
                minFill: f.amount,
                recvRoot: root,
                expiry: ctx.now()? + 600,
                nonce: U256::from_be_bytes(B256::random().0),
                agent: Address::ZERO,
            };
            let id = ctx.view(ctx.escrow, IEscrow::orderIdCall { o: order.clone() })?;
            let victim = *fid;
            let lane = if matches!(target, ReplayTarget::P { .. }) { "P" } else { "T" };
            self.runs.push(ReplayRun { victim, target, order: id, fill: None, claimed: false, done: true });
            if !ctx.try_send(&format!("ATTACK fresh-root replay (Lane {lane}): open sybil order {} with fill #{victim}'s receiver at leaf 0 of a fresh root", &id.to_string()[..10]), ctx.escrow, IEscrow::openCall { o: order }, U256::ZERO) {
                return Ok(());
            }
            let h_pay = lc_tip + max_window;
            if ctx.try_send(&format!("ATTACK fresh-root replay: reserve leaf 0 of sybil order {} (hPay {h_pay})", &id.to_string()[..10]), ctx.escrow, IEscrow::reserveCall { id, amount: f.amount, hPay: h_pay }, bond) {
                self.runs.last_mut().unwrap().done = false;
            } else {
                ctx.try_send("cancel replay order", ctx.escrow, IEscrow::cancelCall { id }, U256::ZERO);
            }
            return Ok(());
        }
        Ok(())
    }
}

/// The 256 per-fill Lane T receivers of the next offer, published for fillers; returns
/// `recvRoot`.
/// - regtest: a fresh one-time key per fill, derived from the locker's sim seed, the per-order
///   salt and the leaf index;
/// - testnet: the t-address of RECEIVER_KEY_FILE (default ZCASH_KEY_FILE) with a fresh salt per
///   leaf, so the house's own LP pays TAZ back to the house. Without a key file the root opens
///   nothing (like a phone build). The address is reused across fills: acceptable for house
///   liquidity, not for real users, whose wallets give a fresh receiver per fill.
///
/// Lane P (`lane_p`): 256 fresh Ironwood receivers (diversified addresses, one per fill) with a
/// random salt each, opened by the Poseidon receiver tree (`lanep::ShieldedReceivers`); the key
/// is the sim locker fixture on regtest, RECEIVER_KEY_FILE's Orchard key on testnet.
#[cfg(feature = "zwallet")]
fn new_receiver(ctx: &Ctx, lane_p: bool) -> Result<B256> {
    if lane_p {
        let seq = u64::from_be_bytes(B256::random()[..8].try_into().unwrap());
        let fvk = match zwallet::Net::from_env()? {
            zwallet::Net::Regtest => lanep::sim_locker_fvk(ctx.evm.chain_id()?, ctx.evm.from),
            net @ (zwallet::Net::Testnet | zwallet::Net::Private(_)) => match std::env::var("RECEIVER_KEY_FILE").or_else(|_| std::env::var("ZCASH_KEY_FILE")) {
                Ok(path) => orchard::keys::FullViewingKey::from(&zwallet::Key::from_file(path.as_ref(), net)?.orchard_sk()),
                Err(_) => return Ok(B256::random()),
            },
        };
        return lanep::new_receivers(&fvk, seq).publish();
    }
    let order_salt = B256::random();
    let leaf_salt = |j: usize| keccak256((order_salt, U256::from(j)).abi_encode_params());
    let leaves: Vec<(String, B256)> = match zwallet::Net::from_env()? {
        zwallet::Net::Regtest => {
            let chain = U256::from(ctx.evm.chain_id()?);
            (0..MAX_FILLS)
                .map(|j| {
                    let label = ("p00rtal-sim regtest receiver".to_string(), chain, ctx.evm.from, order_salt, U256::from(j)).abi_encode_params();
                    (zwallet::Key::derive(&label).taddr, leaf_salt(j))
                })
                .collect()
        }
        net @ (zwallet::Net::Testnet | zwallet::Net::Private(_)) => match std::env::var("RECEIVER_KEY_FILE").or_else(|_| std::env::var("ZCASH_KEY_FILE")) {
            Ok(path) => {
                let taddr = zwallet::Key::from_file(path.as_ref(), net)?.taddr;
                (0..MAX_FILLS).map(|j| (taddr.clone(), leaf_salt(j))).collect()
            }
            Err(_) => return Ok(B256::random()),
        },
    };
    Receivers::new(leaves).publish()
}

/// Without the wallet (phone builds) the root opens nothing, so only the adversary fills.
#[cfg(not(feature = "zwallet"))]
fn new_receiver(_ctx: &Ctx, _lane_p: bool) -> Result<B256> {
    Ok(B256::random())
}

/// The locker: offers zZEC for ZEC, expires abandoned fills (collecting their bonds), reclaims
/// expired offers, keeps the header pool funded.
/// `"N"` or `"MIN-MAX"` (inclusive; uniform random pick per use).
#[derive(Clone, Copy)]
struct Range(u64, u64);

impl Range {
    fn parse(k: &str, d: &str) -> Result<Self> {
        let v = env(k, d);
        let r = match v.split_once('-') {
            Some((a, b)) => Range(a.trim().parse().context(k.to_string())?, b.trim().parse().context(k.to_string())?),
            None => {
                let n = v.trim().parse().context(k.to_string())?;
                Range(n, n)
            }
        };
        anyhow::ensure!(r.0 <= r.1, "{k}: min above max");
        Ok(r)
    }
    fn pick(self) -> u64 {
        if self.0 == self.1 {
            return self.0;
        }
        let r = u64::from_be_bytes(B256::random()[..8].try_into().unwrap());
        self.0 + r % (self.1 - self.0 + 1)
    }
}

fn tzzec(v: u64) -> String {
    format!("{}.{:08}", v / 100_000_000, v % 100_000_000).trim_end_matches('0').trim_end_matches('.').to_string()
}

/// Local anvil chains only: the rehearsal's (infra/evm-private's id) and anvil's default.
const VISITOR_CHAINS: [u64; 2] = [1_882_206_322, 31_337];
/// A visitor order is renewed when the last one ends within this many seconds.
const VISITOR_KEEP_S: u64 = 600;
/// After opening one, the role waits this long for the order to show in its book.
const VISITOR_SETTLE_S: u64 = 120;

/// TEST ONLY, local and LAN rehearsal (checklist step 28, gate N-06; DECISIONS 2026-12-05): the
/// visitor order's (amount, minFill) from VISITOR_ORDER_ZAT, or None when it is 0 (off). The
/// house LPs reserve every house offer within seconds, so a visitor's bridge back would race
/// them; this order's minimum fill is one zat above LP_MAX_FILL, so the LP role's sizing (at most
/// LP_MAX_FILL, `premium::fill_amount`, then `limits::fill_within`) can take no part of it. It is
/// also an entry order (direction 1), which the LP role never reserves. Refused on every chain
/// but a local anvil, and at or below LP_MAX_FILL.
fn visitor_order_plan(zat: u64, lp_max_fill: u64, chain: u64) -> Result<Option<(u64, u64)>> {
    if zat == 0 {
        return Ok(None);
    }
    anyhow::ensure!(
        VISITOR_CHAINS.contains(&chain),
        "VISITOR_ORDER_ZAT is TEST ONLY, for the local and LAN rehearsal's anvil (chain 1882206322 or 31337); chain {chain} refused: unset it"
    );
    let min_fill = lp_max_fill.checked_add(1).context("LP_MAX_FILL")?;
    anyhow::ensure!(zat >= min_fill, "VISITOR_ORDER_ZAT {zat} zat must be above LP_MAX_FILL {lp_max_fill} zat, so no house LP can reserve it");
    // `open` checks that 256 fills of minFill cover the order.
    anyhow::ensure!(min_fill.saturating_mul(256) >= zat, "VISITOR_ORDER_ZAT {zat} zat is more than 256 fills of its minimum fill ({min_fill} zat)");
    Ok(Some((zat, min_fill)))
}

/// Whether an open visitor order still serves: not cancelled, open for VISITOR_KEEP_S more, and
/// at least half of it unreserved (so a visitor's usual amount fits).
fn visitor_order_serves(amount: u64, expiry: u64, cancelled: bool, available: U256, now: u64) -> bool {
    !cancelled && expiry > now + VISITOR_KEEP_S && available >= U256::from(amount.div_ceil(2))
}

/// The locker: offers zZEC for ZEC, expires abandoned fills (their bonds are forfeited: ETH
/// burned, zZEC to the header pool; the locker only gets its liquidity back), reclaims expired
/// offers, keeps the header pool funded.
///
/// Rates and sizes (env): ORDER_EVERY (rounds between offers, default 4) or ORDER_PERIOD
/// (seconds; overrides it), ORDER_ZAT (offer size in tzat, `N` or `MIN-MAX`, default 0.1
/// tzZEC), ORDER_MIN_FILL (tzat, default a quarter of the offer), ORDER_TTL (s), DIRECTION,
/// POOL_FUND_ZAT (header pool top-up at start, default 2 tzZEC; 0 skips), FAUCET (0 skips the
/// tzZEC faucet call at start), ORDER_LANES (the receivers' lane per offer, cycled: `T`, `P` or
/// a list such as `T,P`; default `T`), ORDER_PREMIUM_BPS (open with a premium,
/// `openWithPremium`; bps, or `market` for the market-aware default read from LP_QUOTES; warned
/// at 1%, needs PREMIUM_CONFIRM=1 at 3% and PREMIUM_OVERRIDE=1 above the default: src/premium.rs),
/// USER_GASLESS=1 (sign `openWithSig` intents for an executor instead of opening; maxFee from
/// USER_MAX_FEE_ZAT or the fee model, src/intents.rs).
/// RECLAIM_ANY=1: the user role also reclaims other holders' expired offers (house pays the gas).
fn reclaim_any() -> bool {
    std::env::var("RECLAIM_ANY").is_ok_and(|v| v == "1")
}

fn user(ctx: &Ctx) -> Result<()> {
    // Roadmap A12e: at the end of the demo's run (RUN_ENDS_AT) the bot opens nothing new; it
    // still expires abandoned fills and reclaims its expired offers. F22: on the Base test
    // network it refuses to start without the setting, before it sends anything.
    let run_gate = ctx.run_gate("user")?;
    let lanes: Vec<bool> = env("ORDER_LANES", "T")
        .split(',')
        .map(|l| match l.trim() {
            "T" | "t" => Ok(false),
            "P" | "p" => Ok(true),
            other => anyhow::bail!("ORDER_LANES: unknown lane {other:?} (T or P)"),
        })
        .collect::<Result<_>>()?;
    anyhow::ensure!(!lanes.is_empty(), "ORDER_LANES is empty");
    let mut opened = 0usize;
    let every: u64 = env("ORDER_EVERY", "4").parse()?;
    let period: Option<u64> = std::env::var("ORDER_PERIOD").ok().map(|p| p.parse()).transpose().context("ORDER_PERIOD")?;
    let ttl: u64 = env("ORDER_TTL", "600").parse()?;
    let direction: u8 = env("DIRECTION", "0").parse()?;
    let size = Range::parse("ORDER_ZAT", "10000000")?; // 0.1 tzZEC
    let min_fill: Option<u64> = std::env::var("ORDER_MIN_FILL").ok().map(|p| p.parse()).transpose().context("ORDER_MIN_FILL")?;
    let pool_fund: u64 = env("POOL_FUND_ZAT", "200000000").parse()?;
    // TEST ONLY (visitor_order_plan): one entry order kept open for a visitor, a local anvil only.
    let lp_max: u64 = env("LP_MAX_FILL", &limits::MAX_FILL_DEFAULT.to_string()).parse().context("LP_MAX_FILL")?;
    let visitor = visitor_order_plan(env("VISITOR_ORDER_ZAT", "0").parse().context("VISITOR_ORDER_ZAT")?, lp_max, ctx.evm.chain_id()?)?;
    if let Some((v, m)) = visitor {
        anyhow::ensure!(ttl > 2 * VISITOR_KEEP_S, "VISITOR_ORDER_ZAT: ORDER_TTL {ttl} s must be above {} s", 2 * VISITOR_KEEP_S);
        ctx.log(format!("TEST ONLY: keeping one visitor entry order of {} tzZEC open (minimum fill {} tzZEC, above LP_MAX_FILL: no house LP can reserve it)", tzzec(v), tzzec(m)));
    }
    let mut visitor_opened: Option<u64> = None;
    let raw = env("ORDER_PREMIUM_BPS", "0");
    let mut pcfg = UserPremium {
        fixed: if raw.trim() == "market" { None } else { Some(raw.trim().parse().context("ORDER_PREMIUM_BPS: bps or `market`")?) },
        d: premium::wallet_default()?,
        max: 0,
        confirmed: env("PREMIUM_CONFIRM", "0") == "1",
        overridden: env("PREMIUM_OVERRIDE", "0") == "1",
        quotes: std::env::var("LP_QUOTES").ok().map(std::path::PathBuf::from),
        max_age: env("QUOTE_MAX_AGE", &premium::QUOTE_MAX_AGE.to_string()).parse().context("QUOTE_MAX_AGE")?,
    };
    if pcfg.fixed != Some(0) {
        pcfg.max = ctx.view(ctx.escrow, IEscrow::maxPremiumBpsCall {})?;
        if let Some(b) = pcfg.fixed {
            // Never openable, or not confirmed: refuse at start. Above the wallet default, each
            // order is checked against the live market-aware default instead (and skipped
            // without an override), so the role keeps running.
            match premium::gate(b, pcfg.max, pcfg.max, pcfg.confirmed || b > pcfg.d, pcfg.overridden) {
                Ok(note) => {
                    if let Some(n) = note {
                        ctx.log(n);
                    }
                }
                Err(e) => anyhow::bail!("{e}"),
            }
            let share = ctx.view(ctx.escrow, IEscrow::premiumShareBpsCall {})?;
            ctx.log(premium::describe(&premium::quote(size.pick() as u128, b, share, 0, direction == 0, reward_cap(ctx)?), share));
        }
    }
    let gasless = env("USER_GASLESS", "0") == "1";
    let mut nonces = intents::NonceBook::open(&ctx.name)?;
    if env("FAUCET", "1") != "0" {
        ctx.try_send("faucet tzZEC", ctx.zzec, IToken::faucetCall {}, U256::ZERO);
    }
    ctx.try_send("approve escrow", ctx.zzec, IToken::approveCall { spender: ctx.escrow, amount: U256::MAX }, U256::ZERO);
    ctx.try_send("approve lc", ctx.zzec, IToken::approveCall { spender: ctx.lc(), amount: U256::MAX }, U256::ZERO);
    if pool_fund > 0 && run_gate.may_start(ctx.now()?, |l| ctx.log(l)) && ctx.reserve(Res::Zzec, pool_fund as u128) {
        let ok = ctx.try_send(&format!("fund header pool {} tzZEC", tzzec(pool_fund)), ctx.lc(), ILightClient::fundPoolCall { amount: U256::from(pool_fund) }, U256::ZERO);
        ctx.settle(Res::Zzec, pool_fund as u128, if ok { pool_fund as u128 } else { 0 });
    }
    let (mut s_lc, mut s_es) = (Scanner::new(), Scanner::new());
    let mut book = Book::default();
    let mut round = 0u64;
    let mut nonce = 0u64;
    let mut last_order: Option<u64> = None;
    let mut reclaimed: BTreeSet<B256> = BTreeSet::new();
    let mut over: BTreeSet<U256> = BTreeSet::new();
    loop {
        round += 1;
        book.poll(ctx, &mut s_lc, &mut s_es)?;
        let now = ctx.now()?;
        let due = match period {
            Some(p) => last_order.is_none_or(|t| now >= t + p),
            None => round % every == 1 || every == 1,
        };
        // Every round, so the warning and the switch are logged on time.
        let may_open = run_gate.may_start(now, |l| ctx.log(l));
        if due && may_open {
            last_order = Some(now);
            let amount = size.pick();
            let premium = match pcfg.fixed {
                Some(0) => Ok((0, None)),
                _ => order_premium(&pcfg, amount, now),
            };
            let premium = match premium {
                Ok((b, note)) => {
                    if let Some(n) = note {
                        ctx.log(n);
                    }
                    Some(b)
                }
                Err(e) => {
                    ctx.log(format!("skip order of {} tzZEC: {e}", tzzec(amount)));
                    None
                }
            };
            if let Some(premium_bps) = premium
                && ctx.reserve(Res::Zzec, amount as u128)
            {
                // Unique per open: a restart must not collide with an earlier order's nonce.
                nonce = nonce.max(now * 1000) + 1;
                let o = Order {
                    direction,
                    locker: ctx.evm.from,
                    taker: Address::ZERO,
                    amount: U256::from(amount),
                    // 256 fills of minFill must cover the offer (`open` checks it).
                    minFill: U256::from(min_fill.unwrap_or(amount / 4).clamp(amount.div_ceil(256).max(1), amount.max(1))),
                    recvRoot: new_receiver(ctx, lanes[opened % lanes.len()])?,
                    expiry: now + ttl,
                    nonce: U256::from(nonce),
                    agent: Address::ZERO,
                };
                let lane = if lanes[opened % lanes.len()] { "P" } else { "T" };
                opened += 1;
                let what = format!("open offer {} tzZEC (Lane {lane} receivers{})", tzzec(amount), if premium_bps > 0 { format!(", premium {premium_bps} bps") } else { String::new() });
                let ok = if gasless {
                    match executor::sign_open(ctx, &mut nonces, o, intents::fixed(premium_bps), now) {
                        Ok(path) => {
                            ctx.log(format!("{what}: gasless intent posted ({})", path.display()));
                            true
                        }
                        Err(e) => {
                            ctx.log(format!("fail {what} (intent): {}", short(&e.to_string())));
                            false
                        }
                    }
                } else if premium_bps > 0 {
                    ctx.try_send(&what, ctx.escrow, IEscrowExt::openWithPremiumCall { o, p: intents::fixed(premium_bps) }, U256::ZERO)
                } else {
                    ctx.try_send(&what, ctx.escrow, IEscrow::openCall { o }, U256::ZERO)
                };
                if ok {
                    ctx.note("open", serde_json::json!({"zat": amount.to_string(), "premiumBps": premium_bps, "gasless": gasless}));
                }
                ctx.settle(Res::Zzec, amount as u128, if ok { amount as u128 } else { 0 });
            }
        }
        if let Some((vzat, vmin)) = visitor
            && may_open
            && visitor_opened.is_none_or(|t| now >= t + VISITOR_SETTLE_S)
        {
            let mut serves = false;
            for (oid, o) in &book.orders {
                if o.locker != ctx.evm.from || o.direction != 1 {
                    continue;
                }
                let st = ctx.view(ctx.escrow, IEscrow::getOrderCall { id: *oid })?;
                if visitor_order_serves(vzat, o.expiry, st.cancelled, st.available, now) {
                    serves = true;
                    break;
                }
            }
            if !serves && ctx.reserve(Res::Zzec, vzat as u128) {
                visitor_opened = Some(now);
                nonce = nonce.max(now * 1000) + 1;
                let o = Order {
                    direction: 1,
                    locker: ctx.evm.from,
                    taker: Address::ZERO,
                    amount: U256::from(vzat),
                    minFill: U256::from(vmin),
                    recvRoot: new_receiver(ctx, true)?,
                    expiry: now + ttl,
                    nonce: U256::from(nonce),
                    agent: Address::ZERO,
                };
                let what = format!("TEST ONLY: open a visitor entry order of {} tzZEC (minimum fill {} tzZEC, Lane P receivers)", tzzec(vzat), tzzec(vmin));
                let ok = ctx.try_send(&what, ctx.escrow, IEscrow::openCall { o }, U256::ZERO);
                if ok {
                    ctx.note("open", serde_json::json!({"zat": vzat.to_string(), "premiumBps": 0, "gasless": false, "visitor": true}));
                }
                ctx.settle(Res::Zzec, vzat as u128, if ok { vzat as u128 } else { 0 });
            }
        }
        for (fill_id, oid) in &book.fills {
            if over.contains(fill_id) || book.orders.get(oid).is_none_or(|o| o.locker != ctx.evm.from) {
                continue;
            }
            let f = ctx.fill(*fill_id)?;
            if f.status != FILL_RESERVED {
                // Settled or released for good: no read of it again (at a load's rate the book
                // holds thousands of fills, and every read is a round trip to the node).
                over.insert(*fill_id);
                continue;
            }
            if f.claimStatus == CL_NONE
                && ctx.view(ctx.escrow, IEscrow::claimsClosedCall { fillId: *fill_id })?
            {
                ctx.try_send(&format!("expire abandoned fill #{fill_id} (bonds forfeited, liquidity back)"), ctx.escrow, IEscrow::expireFillCall { fillId: *fill_id }, U256::ZERO);
            }
        }
        for (oid, o) in &book.orders {
            // RECLAIM_ANY=1: every expired offer, a visitor's too (anyone may call reclaimExpired;
            // the zZEC goes to the offer's holder). Before 2026-12-08 a visitor's expired exit
            // waited for someone to call it by hand.
            let ours_or_any = o.locker == ctx.evm.from || reclaim_any();
            if ours_or_any && now > o.expiry && !reclaimed.contains(oid) {
                let st = ctx.view(ctx.escrow, IEscrow::getOrderCall { id: *oid })?;
                if !st.available.is_zero() {
                    ctx.try_send(&format!("reclaim expired offer {}", &oid.to_string()[..10]), ctx.escrow, IEscrow::reclaimExpiredCall { id: *oid }, U256::ZERO);
                } else {
                    reclaimed.insert(*oid);
                }
            }
        }
        if !ctx.view(ctx.escrow, IEscrow::poolDueCall {})?.is_zero() {
            ctx.try_send("flush header-pool share", ctx.escrow, IEscrow::flushPoolCall {}, U256::ZERO);
        }
        ctx.sweep()?;
        std::thread::sleep(Duration::from_secs(ctx.interval));
    }
}

// ------------------------------------------------------------------ honest liquidity provider

#[cfg(feature = "zwallet")]
fn lp_key(name: &str) -> zwallet::Key {
    zwallet::Key::derive(format!("p00rtal-sim regtest lp {name}").as_bytes())
}

#[cfg(feature = "zwallet")]
fn miner_key() -> zwallet::Key {
    zwallet::Key::derive(b"p00rtal-sim regtest miner")
}

/// Regtest-only one-shots (miner, zfund, label keys) refuse to run against testnet.
#[cfg(feature = "zwallet")]
fn require_regtest(what: &str) -> Result<()> {
    anyhow::ensure!(zwallet::Net::from_env()? == zwallet::Net::Regtest, "{what} is regtest-only (ZCASH_NETWORK is not regtest)");
    Ok(())
}

/// Whether the cap sweep `txid` (expiring after `expiry`) may still be mined at Zcash `tip`, so
/// no second sweep goes out. Done once it is mined, or once it is past its expiry and the node
/// itself says it does not hold it. A9a, as B17: an RPC error is an error, never "not mined".
#[cfg(feature = "zwallet")]
fn cap_sweep_pending(z: &Zcash, txid: &str, expiry: u32, tip: u32) -> Result<bool> {
    let mined = match z.find_tx(txid)? {
        Some(t) => t["height"].as_u64().is_some_and(|h| h > 0 && h < u32::MAX as u64),
        None => false,
    };
    Ok(!mined && tip <= expiry)
}

/// The LP's Zcash wallet: the sim label key on regtest; ZCASH_KEY_FILE on testnet (or on
/// regtest when set). Coins are read through ZCASH_WALLET_RPC (default ZEBRA_RPC).
#[cfg(feature = "zwallet")]
fn lp_wallet(ctx: &Ctx) -> Result<(zwallet::Wallet, Zcash)> {
    let net = zwallet::Net::from_env()?;
    let src = Zcash::new(std::env::var("ZCASH_WALLET_RPC").unwrap_or_else(|_| ctx.z.url.clone()));
    let key = match (net, std::env::var("ZCASH_KEY_FILE")) {
        (_, Ok(path)) => zwallet::Key::from_file(path.as_ref(), net)?,
        (zwallet::Net::Regtest, Err(_)) => lp_key(&ctx.name),
        (net, Err(_)) => anyhow::bail!("ZCASH_NETWORK={} needs ZCASH_KEY_FILE (make one with `p00r-worker zkeygen PATH`)", net.name()),
    };
    let mut w = zwallet::Wallet::open(key, env("ZCASH_MIN_CONF", "1").parse()?, net, &src)?;
    w.dry_run = ctx.evm.dry_run;
    Ok((w, src))
}

/// Writes a `zsecret-v1:` unlock secret file (mode 0600, never overwrites).
#[cfg(feature = "zwallet")]
fn write_unlock(path: &std::path::Path, secret: &[u8; 32]) -> Result<()> {
    let text = k256::elliptic_curve::zeroize::Zeroizing::new(format!("zsecret-v1:{}\n", alloy_primitives::hex::encode(secret)));
    evmkey::write_new_private(path, text.as_bytes())
}

/// The float key the key agent holds (ZCASH_KEY_AGENT; ZCASH_KEY_FILE for a zsecret-v1 secret).
#[cfg(feature = "zwallet")]
fn agent_key(net: zwallet::Net) -> Result<zwallet::Key> {
    let path = std::path::PathBuf::from(std::env::var("ZCASH_KEY_AGENT").context("set ZCASH_KEY_AGENT")?);
    let (kind, bytes, _) = keyd::get(&path, "float")?.context("the key agent is locked (or KEYD_VERIFY=1 keeps the float key inside it)")?;
    match kind.as_str() {
        "p00r-acct-v1" => zwallet::Key::from_agent_account(&bytes, net),
        _ => {
            let file = std::env::var("ZCASH_KEY_FILE").context("set ZCASH_KEY_FILE")?;
            let secret = k256::elliptic_curve::zeroize::Zeroizing::new(<[u8; 32]>::try_from(bytes.as_slice()).context("unlock secret length")?);
            zwallet::Key::from_file_unlocked(file.as_ref(), net, &secret)
        }
    }
}

/// Gas held per fill for its claim + finalize (a whole fill is 237k-611k, OPERATIONS §1).
#[cfg(feature = "zwallet")]
const LP_CLAIM_SETTLE_GAS: u64 = 800_000; // incl. GAS_HEADROOM on both sends

#[cfg(feature = "zwallet")]
enum Stage {
    Paid { txid: String, expiry: u32, lane: u8 },
    Claimed,
    /// A sponsored fill (someone else is the filler): its claim kit went to the sponsor, and we
    /// watch for the fallback claim (src/fallback.rs).
    Handed { kit: kit::ClaimKit },
    Dropped,
}

/// Where an LP gets its float key from the key agent.
#[cfg(feature = "zwallet")]
enum KeySrc {
    Socket(std::path::PathBuf),
    /// The payer inside `keyd` (KEYD_VERIFY=1): the agent's memory, no socket.
    Local(std::sync::Arc<std::sync::Mutex<keyd::Agent>>),
}

#[cfg(feature = "zwallet")]
struct Lp {
    /// None for a split-roles claimant (`SPLIT_CLAIMANT=1`): it holds no Zcash key.
    wallet: Option<zwallet::Wallet>,
    /// Where the wallet finds its coins and broadcasts (ZCASH_WALLET_RPC).
    zsrc: Zcash,
    /// Minimum seconds between reservations (LP_PERIOD, default 0), of the lockers in `paced`.
    period: u64,
    last_reserve: u64,
    /// LP_PACED_LOCKERS (src/lpguard.rs `paced_lockers`): None paces every order.
    paced: Option<BTreeSet<Address>>,
    book: Book,
    scanners: (Scanner, Scanner),
    fills: BTreeMap<U256, Stage>,
    /// Gas budget held for claim + settle: by order until the fill id is known, then by fill.
    order_holds: BTreeMap<B256, u128>,
    gas_holds: BTreeMap<U256, u128>,
    fill_bond: U256,
    min_pay_lead: u32,
    max_pay_window: u32,
    /// LP_PAY_MARGIN: Zcash blocks above the head we ask for as hPay (and set as the payment's
    /// nExpiryHeight), default 120 (50 min at NU7's 25 s blocks).
    pay_margin: u32,
    conf: u32,
    window: u64,
    max_fill: U256,
    /// LP_BENEFICIARY: sponsor fills for this address (`reserveFor`): we post both bonds, pay and
    /// claim; it gets the zZEC. Unset: ordinary `reserve`.
    beneficiary: Option<Address>,
    /// Every payment tag we paid, and for shielded payments the output's opening
    /// (`LP_DATA/paid.p00rs`, sealed): our dispute duties survive a restart.
    paid: dispute::PaidBook,
    /// AUDIT_DIR (src/auditview.rs): the test-only audit view, local chain ids only; each
    /// shielded payment's record is also written there for the rehearsal's report.
    audit: Option<std::path::PathBuf>,
    /// Every fill payment, signed and stored before its broadcast (`LP_DATA/payments.p00rs`,
    /// sealed; src/payrec.rs): a fill with one is looked up or rebroadcast, never paid again.
    payrec: payrec::PayStore,
    /// Claims on other fills that cite one of our payments (replays): challenged, then slashed
    /// by us once nobody answers.
    replays: BTreeSet<U256>,
    /// Replay claims that are over (settled, slashed or voided): no more polling.
    closed: BTreeSet<U256>,
    /// Our challenged claims we already published a dispute response for, and those we
    /// republished once stage 1 passed unanswered (W-1).
    answered: BTreeSet<U256>,
    republished: BTreeSet<U256>,
    ch_bond: ChallengeBond,
    w: Windows,
    chain: u64,
    /// LP_GUARD=0: don't challenge replays of our payments ourselves (the sim shows that the
    /// watchers' duplicate-tag rule stops them alone).
    guard: bool,
    /// Ironwood actions per block, for Lane P witnesses.
    ichain: lanep::IronwoodChain,
    net: zwallet::Net,
    /// LP_MIN_PREMIUM_BPS / LP_MAX_EXPOSURE / LP_ABOVE_REWARD_CAP (src/premium.rs).
    policy: premium::LpPolicy,
    /// Cap B of the escrow (`maxPremiumBps`).
    max_premium_bps: u16,
    /// LP_QUOTES (dir): where we publish our quote every round.
    quotes: Option<std::path::PathBuf>,
    /// Fill amounts of our live fills, for the exposure cap.
    amounts: BTreeMap<U256, U256>,
    /// LP_SPONSOR=0x… (or `any`): don't reserve ourselves; sign reserve intents for that
    /// executor (it becomes the filler, posts the bonds, claims with our kit) and pay as the
    /// beneficiary. `Some(Address::ZERO)` = any executor.
    sponsor: Option<Address>,
    /// Orders with a reserve intent of ours in flight, until its deadline.
    intent_orders: BTreeMap<B256, u64>,
    /// The reserve intents we signed, on disk: a sponsored fill is paid only if one of them
    /// asked for it (src/lpguard.rs).
    signed_intents: lpguard::IntentBook,
    /// Definite "not found" answers past the expiry for a paid fill's transaction: two drop it.
    claim_misses: BTreeMap<U256, u32>,
    /// The light client's generations (src/succ.rs): a claim anchors where the escrow reads.
    follow: succ::Follower,
    nonces: intents::NonceBook,
    /// Sponsored fills we claimed ourselves (`claimWithSig`): ours to answer and settle.
    fallback: BTreeSet<U256>,
    /// Log-once memory (queue waits, skip reasons).
    noted: BTreeMap<String, String>,
    /// The end of the demo's run (src/runend.rs): no new reserves from then on.
    run_gate: runend::Gate,
    /// Reservations that failed, by (offer, amount): retried later, the other offers first
    /// (src/backoff.rs).
    reserve_backoff: backoff::Backoff<(B256, U256)>,
    /// LP_FUND_CAP, LP_MIN_FILL, LP_FUND_SWEEP_MIN (src/limits.rs).
    limits: limits::Limits,
    /// OWNER_ZEC_ADDRESS: where the ZEC above LP_FUND_CAP goes.
    owner_zec: Option<zwallet::Destination>,
    /// The last funding-cap sweep (txid, expiry): no second one until it is mined or expired.
    cap_sweep: Option<(String, u32)>,
    /// LP_ZZEC_RESERVE (with LP_BENEFICIARY): the zZEC the hot key keeps; LP_ZZEC_SWEEP_MIN.
    zzec_reserve: U256,
    zzec_sweep_min: U256,
    /// SPLIT_VERIFY=0x…: we are the payer of split roles for this claimant (src/limits.rs).
    split_partner: Option<Address>,
    /// SPLIT_CLAIMANT=1: we reserve and claim; a payer elsewhere pays, from its heartbeat.
    split_claimant: bool,
    /// LP_REPLICA_DIR: claim data replicated off the box at payment (and the payer's heartbeat).
    replica: Option<std::path::PathBuf>,
    /// ZCASH_KEY_AGENT (a socket), or the agent this payer runs inside (KEYD_VERIFY=1): the
    /// float key comes from there (src/keyd.rs), never from a plaintext file; with it, the
    /// agent's last status (lease, held).
    key_agent: Option<KeySrc>,
    agent: Option<keyd::Status>,
    /// LEASE_DRAIN_LEAD (s, default 3600): no new reservation this close to the lease's end.
    lease_lead: u64,
    /// Retention of per-fill Zcash details (src/prune.rs).
    pruner: prune::Pruner,
    /// LP_FRONT_EVERY (house traffic, so the house fronter is exercised): one in N of our own
    /// claims is offered for a front right after it lands (0, the default: never), at
    /// LP_FRONT_ASK_BPS under the payout (default 100), open LP_FRONT_TTL seconds (default 1800).
    front_every: u64,
    front_ask_bps: u16,
    front_ttl: u64,
    /// Our own claims sent since the start (the front pick counts them).
    claims_made: u64,
    /// The kit key the fronter reads (KITS_KEY): the offers are sealed under it. Never made here.
    front_sealer: Option<journal::Sealer>,
    /// When we last said how far behind the event scan is (None: caught up, or not said yet).
    catchup_said: Option<std::time::Instant>,
    /// The summary line every LP_PERIOD (src/lpsummary.rs).
    summary: lpsummary::Tally,
    /// ENTRY_KEEP_ZAT (src/entrykeep.rs; private testnet only): one entry order kept open for
    /// visitors' bridge backs. None: off.
    entry_keep: Option<EntryKeeper>,
}

/// The entry keeper's state in the LP (src/entrykeep.rs decides; `Lp::keep_entry` reads and sends).
#[cfg(feature = "zwallet")]
struct EntryKeeper {
    plan: entrykeep::Plan,
    /// What the LP keeps for its own fill bonds (2 x fillZzecBond(max fill)): never put in an order.
    bond_floor: u64,
    last_check: u64,
    last_open: Option<u64>,
    last_log: u64,
    /// Our entry orders done for good (expired and reclaimed, or cancelled): not read again.
    done: BTreeSet<B256>,
    /// Their fills no longer reserved (settled or released): not read again.
    over: BTreeSet<U256>,
    nonce: u64,
}

/// Fills `direction = 0` offers whose receivers it can open, on either lane: reserve (posting
/// the ETH bond and the zZEC bond, with hPay = Zcash head + LP_PAY_MARGIN), pay the receiver on
/// Zcash at once with `nExpiryHeight = hPay`, then claim once a finalized checkpoint covers the
/// payment by `confirmations`, then settle.
/// - Lane T receivers: a transparent output, the fill binding in an `OP_RETURN`.
/// - Lane P receivers: an Ironwood output with memo `fill_memo(fillBinding)`; the action index
///   and opening go to the paid book; the claim carries the Halo2 proof against the anchor
///   checkpoint's Ironwood root.
#[cfg(feature = "zwallet")]
fn lp(ctx: &Ctx) -> Result<()> {
    // With a key agent that pays by itself (KEYD_VERIFY=1, the default, read from the
    // same keyd.env), this LP is its claimant and holds no Zcash key: one line switches both.
    match std::env::var("ZCASH_KEY_AGENT") {
        Ok(_) if env("KEYD_VERIFY", "1") != "0" => lp_with(ctx, None, true),
        Ok(p) => lp_with(ctx, Some(KeySrc::Socket(p.into())), false),
        Err(_) => lp_with(ctx, None, false),
    }
}

/// The payer inside the key agent (KEYD_VERIFY=1, src/keyd.rs): a split payer (SPLIT_VERIFY)
/// with a read-only EVM view and the agent's float key. It signs only payments for fills every
/// EVM source shows reserved by the claimant for LP_BENEFICIARY within the limits.
#[cfg(feature = "zwallet")]
fn keyd_payer(agent: std::sync::Arc<std::sync::Mutex<keyd::Agent>>) -> Result<()> {
    // The deployment file sits in the worker's state directory, which the worker's user can
    // rewrite. The agent pays only for the contracts its root-owned pins name (KEYD_PINS): the
    // file is checked before any network use, and the loaded addresses and the chain the RPC
    // serves are checked again, since the file could change between the two reads.
    let pins = keyd::pins_from_env(zwallet::Net::from_env()? == zwallet::Net::Regtest)?;
    if let Some(p) = &pins {
        keyd::check_state_file(p, env("STATE", "sim/state/eth.json").as_ref())?;
    }
    let mut ctx = Ctx::load_as(env("KEYD_NAME", "keyd"), Signer::ReadOnly(Address::ZERO), None, budget::dry_run_from_env())?;
    // BD1q: the payer holds no hot key, so its paid book and payment store are sealed under a
    // key derived from the kit key (H12: the installer makes it, readable by this user), never
    // under the sim's public fixture. Off the sim, no kit key means no start.
    match kit::store_master(&kit::key_path(), zwallet::Net::from_env()? == zwallet::Net::Regtest) {
        Ok(Some(m)) => ctx.store_key = Some(journal::StoreKey::plain(m)),
        Ok(None) => anyhow::bail!("the key agent's payer needs the kit key {} (install.sh makes it, H12)", kit::key_path().display()),
        Err(e) => return Err(e.context("the key agent's payer reads the kit key")),
    }
    if let Some(p) = &pins {
        keyd::pinned(p, Some(ctx.evm.chain_id()?), ctx.escrow, ctx.lc(), ctx.zzec)?;
    }
    anyhow::ensure!(std::env::var("SPLIT_VERIFY").is_ok(), "KEYD_VERIFY=1 needs SPLIT_VERIFY (the claimant's address)");
    lp_with(&ctx, Some(KeySrc::Local(agent)), false)
}

#[cfg(feature = "zwallet")]
fn lp_with(ctx: &Ctx, key_agent: Option<KeySrc>, claimant: bool) -> Result<()> {
    // F22: on the Base test network the LP refuses to start without RUN_ENDS_AT.
    let run_gate = ctx.run_gate("lp")?;
    let split_claimant = claimant || env("SPLIT_CLAIMANT", "0") == "1";
    anyhow::ensure!(!(split_claimant && key_agent.is_some()), "a split claimant holds no Zcash key: unset ZCASH_KEY_AGENT (the payer uses it)");
    let (wallet, zsrc) = if split_claimant || key_agent.is_some() {
        (None, Zcash::new(std::env::var("ZCASH_WALLET_RPC").unwrap_or_else(|_| ctx.z.url.clone())))
    } else {
        let (w, z) = lp_wallet(ctx)?;
        (Some(w), z)
    };
    let net = zwallet::Net::from_env()?;
    let limits = limits::Limits::from_env(net == zwallet::Net::Regtest)?;
    // Never above the escrow's per-fill cap (`fillCap`, raised only by governance). A cap below
    // the owner's minimum fill is the chain's state (the mainnet canary): said once, below.
    let (max_fill, cap_below_min) = limits.effective_max_fill(ctx.view(ctx.escrow, IEscrow::fillCapCall {})?);
    let mut lp = Lp {
        wallet,
        zsrc,
        period: env("LP_PERIOD", "0").parse()?,
        last_reserve: 0,
        paced: lpguard::paced_lockers(std::env::var("LP_PACED_LOCKERS").ok().as_deref())?,
        book: Book::default(),
        scanners: (Scanner::new(), Scanner::new()),
        fills: BTreeMap::new(),
        order_holds: BTreeMap::new(),
        gas_holds: BTreeMap::new(),
        fill_bond: ctx.view(ctx.escrow, IEscrow::fillBondCall {})?,
        min_pay_lead: ctx.view(ctx.escrow, IEscrow::minPayLeadCall {})?,
        max_pay_window: ctx.view(ctx.escrow, IEscrow::maxPayWindowCall {})?,
        pay_margin: env("LP_PAY_MARGIN", "120").parse()?,
        conf: ctx.view(ctx.escrow, IEscrow::confirmationsCall {})?,
        window: ctx.view(ctx.escrow, IEscrow::challengeWindowCall {})?,
        max_fill,
        beneficiary: std::env::var("LP_BENEFICIARY").ok().map(|a| a.parse()).transpose().context("LP_BENEFICIARY must be a 0x address")?,
        paid: dispute::PaidBook::open(&ctx.name, ctx.sealer_shared("paid"))?,
        // L-28b: refused (the LP doesn't start) off the local chain ids.
        audit: auditview::dir(ctx.evm.chain_id()?)?,
        payrec: payrec::PayStore::open(&ctx.name, ctx.sealer("payments"))?,
        replays: BTreeSet::new(),
        closed: BTreeSet::new(),
        answered: BTreeSet::new(),
        republished: BTreeSet::new(),
        ch_bond: ChallengeBond::of_escrow(ctx)?,
        w: Windows::of_escrow(ctx)?,
        chain: ctx.evm.chain_id()?,
        // A read-only payer (inside keyd) can't send challenges: its claimant guards.
        guard: env("LP_GUARD", "1") != "0" && ctx.evm.from != Address::ZERO,
        ichain: lanep::IronwoodChain::default(),
        net: zwallet::Net::from_env()?,
        policy: premium::LpPolicy { reward_cap_bps: reward_cap(ctx)?, ..premium::LpPolicy::from_env()? },
        max_premium_bps: ctx.view(ctx.escrow, IEscrow::maxPremiumBpsCall {})?,
        quotes: std::env::var("LP_QUOTES").ok().map(std::path::PathBuf::from),
        amounts: BTreeMap::new(),
        sponsor: match std::env::var("LP_SPONSOR") {
            Ok(a) if a == "any" => Some(Address::ZERO),
            Ok(a) => Some(a.parse().context("LP_SPONSOR must be a 0x address or `any`")?),
            Err(_) => None,
        },
        intent_orders: BTreeMap::new(),
        signed_intents: lpguard::IntentBook::at(Some(datalock::data_dir(&ctx.name).join("reserve-intents.json")))?,
        claim_misses: BTreeMap::new(),
        follow: succ::Follower::new(ctx.lc_root),
        nonces: intents::NonceBook::open(&ctx.name)?,
        fallback: BTreeSet::new(),
        noted: BTreeMap::new(),
        run_gate,
        reserve_backoff: backoff::Backoff::new(env("LP_RETRY_SECS", "5").parse()?, 300),
        limits,
        owner_zec: std::env::var("OWNER_ZEC_ADDRESS").ok().map(|a| zwallet::parse_destination(&a, net)).transpose().context("OWNER_ZEC_ADDRESS")?,
        cap_sweep: None,
        zzec_reserve: U256::ZERO,
        zzec_sweep_min: env("LP_ZZEC_SWEEP_MIN", "1000000").parse().context("LP_ZZEC_SWEEP_MIN")?,
        split_partner: std::env::var("SPLIT_VERIFY").ok().map(|a| a.parse()).transpose().context("SPLIT_VERIFY must be the claimant's 0x address")?,
        split_claimant,
        replica: std::env::var("LP_REPLICA_DIR").ok().map(std::path::PathBuf::from),
        key_agent,
        agent: None,
        lease_lead: env("LEASE_DRAIN_LEAD", &keyd::DRAIN_LEAD_DEFAULT.to_string()).parse().context("LEASE_DRAIN_LEAD")?,
        pruner: ctx.pruner()?,
        front_every: env("LP_FRONT_EVERY", "0").parse().context("LP_FRONT_EVERY")?,
        front_ask_bps: env("LP_FRONT_ASK_BPS", "100").parse().context("LP_FRONT_ASK_BPS")?,
        front_ttl: env("LP_FRONT_TTL", "1800").parse().context("LP_FRONT_TTL")?,
        claims_made: 0,
        front_sealer: None,
        catchup_said: None,
        summary: lpsummary::Tally::new(env("LP_PERIOD", "0").parse()?),
        entry_keep: None,
    };
    if lp.front_every > 0 {
        // Read before anything below may make a kit key of our own: an offer sealed under a key
        // the fronter doesn't hold would never be read.
        lp.front_sealer = Some(kit::sealer_at(&kit::key_path(), false)?.with_context(|| {
            format!("LP_FRONT_EVERY={} needs the kit key the fronter reads (KITS_KEY; {} is missing)", lp.front_every, kit::key_path().display())
        })?);
        anyhow::ensure!(lp.front_ask_bps <= 10_000, "LP_FRONT_ASK_BPS is at most 10000");
        ctx.log(format!(
            "house fronts: one in {} of our claims offered for a front ({} bps under the payout, never below the escrow's floor; open {} s) in {}",
            lp.front_every,
            lp.front_ask_bps,
            lp.front_ttl,
            front::offers_dir().display()
        ));
    }
    // Plain claim kits from before BD1p, and plain payment copies in LP_REPLICA_DIR from before
    // BD1q: sealed under the kit key, then removed.
    if let Ok(Some(s)) = kit::sealer_at(&kit::key_path(), true) {
        let n: usize = std::iter::once(kit::dir()).chain(lp.replica.clone()).map(|d| kit::migrate(&d, &s)).sum();
        if n > 0 {
            ctx.log(format!("claim kits: sealed {n} plain kits"));
        }
        let n = lp.replica.as_deref().map(|d| kit::migrate_paid_copies(d, &s)).unwrap_or(0);
        if n > 0 {
            ctx.log(format!("LP_REPLICA_DIR: sealed {n} plain payment copies"));
        }
    }
    lp.policy.max_exposure = lp.limits.exposure(lp.policy.max_exposure);
    // ENTRY_KEEP_ZAT (src/entrykeep.rs; DECISIONS 2026-12-08): the private testnet's entry
    // keeper, refused at start on every other chain.
    if let Some(plan) = entrykeep::plan(
        env("ENTRY_KEEP_ZAT", "0").parse().context("ENTRY_KEEP_ZAT")?,
        env("ENTRY_KEEP_FLOOR_ZAT", &(entrykeep::K * entrykeep::MAX_BACK_ZAT).to_string()).parse().context("ENTRY_KEEP_FLOOR_ZAT")?,
        env("ENTRY_KEEP_MIN_FILL", "100000").parse().context("ENTRY_KEEP_MIN_FILL")?,
        env("ENTRY_KEEP_TTL", "21600").parse().context("ENTRY_KEEP_TTL")?,
        env("ENTRY_KEEP_CHECK_S", "60").parse().context("ENTRY_KEEP_CHECK_S")?,
        lp.chain,
        matches!(net, zwallet::Net::Private(_) | zwallet::Net::Regtest),
    )? {
        anyhow::ensure!(
            lp.split_partner.is_none() && !split_claimant && lp.key_agent.is_none() && ctx.evm.from != Address::ZERO,
            "ENTRY_KEEP_ZAT: the keeper opens orders with the LP's own EVM key and its Zcash key's receivers; not on a split payer, a split claimant or a key agent's LP"
        );
        anyhow::ensure!(
            net == zwallet::Net::Regtest || std::env::var("RECEIVER_KEY_FILE").or_else(|_| std::env::var("ZCASH_KEY_FILE")).is_ok(),
            "ENTRY_KEEP_ZAT needs ZCASH_KEY_FILE (or RECEIVER_KEY_FILE): visitors pay the order's receivers, made from it"
        );
        let bond_floor = ctx.view(ctx.escrow, IEscrow::fillZzecBondCall { amount: lp.max_fill })?.saturating_to::<u64>().saturating_mul(2);
        ctx.try_send("entry keeper: approve escrow (zZEC for entry orders)", ctx.zzec, IToken::approveCall { spender: ctx.escrow, amount: U256::MAX }, U256::ZERO);
        ctx.log(format!(
            "entry keeper on (private testnet only): one entry order with at least {} tzZEC available ({} x the largest bridge back, {} tzZEC) kept open for visitors; orders of {} tzZEC, minimum fill {}, open {} h, renewed {} min before they end; checked every {} s; {} tzZEC kept back for the LP's fill bonds",
            entrykeep::tz(plan.floor),
            plan.floor / entrykeep::MAX_BACK_ZAT,
            entrykeep::tz(entrykeep::MAX_BACK_ZAT),
            entrykeep::tz(plan.size),
            entrykeep::tz(plan.min_fill),
            plan.ttl / 3600,
            entrykeep::RENEW_S / 60,
            plan.check,
            entrykeep::tz(bond_floor)
        ));
        lp.entry_keep = Some(EntryKeeper { plan, bond_floor, last_check: 0, last_open: None, last_log: 0, done: BTreeSet::new(), over: BTreeSet::new(), nonce: 0 });
    }
    if lp.beneficiary.is_some() {
        lp.zzec_reserve = match std::env::var("LP_ZZEC_RESERVE") {
            Ok(v) => v.parse().context("LP_ZZEC_RESERVE")?,
            Err(_) => ctx.view(ctx.escrow, IEscrow::fillZzecBondCall { amount: lp.max_fill })? * U256::from(2) + U256::from(limits::GAS_ZZEC_DEFAULT),
        };
        let _ = ctx.zzec_reserve.set(lp.zzec_reserve);
    }
    if let Some(partner) = lp.split_partner {
        anyhow::ensure!(!split_claimant, "SPLIT_VERIFY (the payer) and SPLIT_CLAIMANT (the claimant) are two boxes, not one");
        anyhow::ensure!(partner != ctx.evm.from && partner != Address::ZERO, "SPLIT_VERIFY names the claimant's address, not ours");
        anyhow::ensure!(lp.beneficiary.is_some(), "split roles need LP_BENEFICIARY: the payer pays only fills for it");
        anyhow::ensure!(ctx.evm.sources() >= 2, "SPLIT_VERIFY reads every fill from two EVM sources at least: set EVM_RPCS");
        anyhow::ensure!(lp.replica.is_some(), "split roles need LP_REPLICA_DIR (the payer's heartbeat and the claim data)");
    }
    if split_claimant {
        anyhow::ensure!(lp.beneficiary.is_some(), "split roles need LP_BENEFICIARY: the payer pays only fills for it");
        anyhow::ensure!(lp.replica.is_some(), "split roles need LP_REPLICA_DIR (the payer's heartbeat and the claim data)");
        anyhow::ensure!(lp.sponsor.is_none(), "SPLIT_CLAIMANT reserves itself: unset LP_SPONSOR");
    }
    match lp.wallet.as_mut() {
        Some(w) => {
            let balance = w.balance(&lp.zsrc)?;
            ctx.log(format!("zcash wallet {} holds {balance} zat", w.key.taddr));
        }
        None if lp.key_agent.is_some() => ctx.log("float key: from the key agent once the client unlocks it; claims go on meanwhile"),
        None => ctx.log("split claimant: no Zcash key on this box; the payer pays (LP_REPLICA_DIR heartbeat)"),
    }
    if lp.limits.fund_cap != u64::MAX {
        ctx.log(format!(
            "limits: fund cap {} zat ({}), min fill {} zat, max fill {} zat{}",
            lp.limits.fund_cap,
            if lp.owner_zec.is_some() { "excess swept to OWNER_ZEC_ADDRESS" } else { "no OWNER_ZEC_ADDRESS: excess only reported" },
            lp.limits.min_fill,
            lp.max_fill,
            lp.split_partner.map(|p| format!("; split payer for {p}, SPLIT_VERIFY on")).unwrap_or_default()
        ));
    }
    if let Some(note) = cap_below_min {
        ctx.log(note);
    }
    if let Some(d) = &lp.owner_zec
        && matches!(d.to, zwallet::SweepTo::Transparent(_))
    {
        ctx.log("WARNING OWNER_ZEC_ADDRESS is transparent: every cap sweep links this worker's address to it in public. Give a unified address with an Ironwood receiver (it is preferred whenever present)");
    }
    if lp.split_partner.is_none() {
        ctx.ready_fill_bonds()?; // the payer posts no bonds
    }
    // DECISIONS 2026-12-09: between rounds, the escrow's events every LP_WATCH_MS (2000, Base's
    // block time; 0 = off): a new exit order the LP may reserve now starts a round at once.
    let watch_ms: u64 = env("LP_WATCH_MS", "2000").parse().context("LP_WATCH_MS")?;
    if lp.paced.is_some() || watch_ms > 0 {
        ctx.log(format!(
            "lp: {}; {}",
            match &lp.paced {
                Some(s) => format!("LP_PERIOD ({} s) paces the {} lockers of LP_PACED_LOCKERS; any other exit is reserved as soon as it is seen", lp.period, s.len()),
                None => format!("LP_PERIOD ({} s) paces every order", lp.period),
            },
            if watch_ms > 0 { format!("new exit orders are looked for every {watch_ms} ms between rounds") } else { "no watch between rounds (LP_WATCH_MS=0)".into() }
        ));
    }
    // Payment state lives here, so a transient RPC error must not restart the role.
    loop {
        if let Err(e) = lp.round(ctx) {
            ctx.log(format!("round failed: {}", short(&e.to_string())));
        }
        lp.say_summary(ctx);
        if watch_ms == 0 {
            std::thread::sleep(Duration::from_secs(ctx.interval));
        } else if let Err(e) = lp.watch_exits(ctx, ctx.interval, Duration::from_millis(watch_ms)) {
            ctx.log(format!("watch failed: {}", short(&e.to_string())));
        }
    }
}

#[cfg(feature = "zwallet")]
impl Lp {
    /// Between two rounds: the book's new events every `every`, for `for_secs` at most; returns
    /// early (so a round runs now) when an exit order appeared that we may reserve now
    /// (src/lpguard.rs `wake_for`).
    fn watch_exits(&mut self, ctx: &Ctx, for_secs: u64, every: Duration) -> Result<()> {
        let until = std::time::Instant::now() + Duration::from_secs(for_secs);
        let known: BTreeSet<B256> = self.book.orders.keys().copied().collect();
        while std::time::Instant::now() < until {
            std::thread::sleep(every.min(until.saturating_duration_since(std::time::Instant::now())));
            self.book.poll(ctx, &mut self.scanners.0, &mut self.scanners.1)?;
            let new: Vec<(Address, Address)> = self.book.orders.iter().filter(|(id, o)| o.direction == 0 && !known.contains(*id)).map(|(_, o)| (o.locker, o.taker)).collect();
            if new.is_empty() {
                continue;
            }
            let pace_wait = ctx.now()? < self.last_reserve + self.period;
            if lpguard::wake_for(&new, ctx.evm.from, self.paced.as_ref(), pace_wait) {
                ctx.log(format!("lp: a new exit order seen between rounds: reserving now ({} ms after the round)", (Duration::from_secs(for_secs).saturating_sub(until.saturating_duration_since(std::time::Instant::now()))).as_millis()));
                return Ok(());
            }
        }
        Ok(())
    }

    fn round(&mut self, ctx: &Ctx) -> Result<()> {
        self.book.poll(ctx, &mut self.scanners.0, &mut self.scanners.1)?;
        self.say_catchup(ctx);
        // Disputes first: a replay must be challenged inside its challenge window.
        if self.guard {
            self.guard(ctx)?;
        }
        self.answer(ctx)?;
        self.agent_round(ctx)?;
        let leased = keyd::may_reserve(self.agent.as_ref(), ctx.now()?, self.lease_lead);
        if !leased {
            self.note_once(ctx, "lease".into(), "float key locked, or its lease ends within LEASE_DRAIN_LEAD: no new reservations".into());
        } else if self.noted.remove("lease").is_some() {
            ctx.log("lease ok: reserving again");
        }
        // Roadmap A12e: at the end of the demo's run no new reserve and no quote; what is
        // reserved is still paid, claimed and settled below.
        let run_over = !self.run_gate.may_start(ctx.now()?, |l| ctx.log(l));
        let draining = limits::draining() || !leased || run_over;
        if run_over {
            // The gate logged the switch once; the drain notes stay as they were.
        } else if draining {
            self.note_once(ctx, "drain".into(), format!("draining ({}): no new reservations; finishing what is in flight", limits::drain_path().display()));
        } else if self.noted.remove("drain").is_some() {
            ctx.log("drain cleared: reserving again");
        }
        if !draining && self.split_partner.is_none() {
            self.publish_quote(ctx)?;
            self.reserve(ctx)?;
        }
        self.book.poll(ctx, &mut self.scanners.0, &mut self.scanners.1)?;
        self.pay(ctx)?;
        self.claim(ctx)?;
        self.fallback_watch(ctx)?;
        self.settle(ctx)?;
        // The entry keeper's errors stay its own: the LP's payments and claims go on.
        if let Err(e) = self.keep_entry(ctx, draining) {
            ctx.log(format!("entry keeper: round failed: {}", short(&e.to_string())));
        }
        self.payer_heartbeat(ctx)?;
        self.cap_sweep(ctx)?;
        self.zzec_sweep(ctx)?;
        self.retention(ctx);
        // A fill that is done (dropped, settled or released) gives its unused gas hold back.
        for id in self.gas_holds.keys().copied().collect::<Vec<_>>() {
            let done = match self.fills.get(&id) {
                Some(Stage::Dropped) => true,
                Some(_) => false,
                // not paid yet (keep), or finished and pruned by `settle` (release)
                None => ctx.fill(id).is_ok_and(|f| f.status != FILL_RESERVED),
            };
            if done && let Some(h) = self.gas_holds.remove(&id) {
                ctx.settle(Res::Gas, h, 0);
            }
        }
        ctx.sweep()
    }

    /// The entry keeper (src/entrykeep.rs): every ENTRY_KEEP_CHECK_S, read our entry orders,
    /// reclaim the expired ones and expire their abandoned fills, cancel remnants once another
    /// order serves, open a fresh one when none serves (not while draining), and log the stock.
    fn keep_entry(&mut self, ctx: &Ctx, draining: bool) -> Result<()> {
        let Some(k) = self.entry_keep.as_mut() else { return Ok(()) };
        let now = ctx.now()?;
        if now < k.last_check + k.plan.check {
            return Ok(());
        }
        k.last_check = now;
        let me = ctx.evm.from;
        let mut said: Vec<String> = vec![];
        let ours: Vec<B256> = self.book.orders.iter().filter(|(id, o)| o.locker == me && o.direction == 1 && !k.done.contains(*id)).map(|(id, _)| *id).collect();
        let mut seen = vec![];
        for id in ours {
            let st = ctx.view(ctx.escrow, IEscrow::getOrderCall { id })?;
            let available: u64 = st.available.saturating_to();
            if now > st.expiry || st.cancelled {
                if available == 0 {
                    k.done.insert(id);
                } else if now > st.expiry {
                    ctx.try_send(&format!("entry keeper: reclaim expired entry order {} ({} tzZEC)", &id.to_string()[..10], entrykeep::tz(available)), ctx.escrow, IEscrow::reclaimExpiredCall { id }, U256::ZERO);
                }
                continue;
            }
            seen.push(entrykeep::Seen { id, expiry: st.expiry, cancelled: st.cancelled, available });
        }
        // Visitors' fills on our entry orders that nobody claimed: once claims close, the zZEC goes
        // back to the order (expireFill; the fill's bonds are forfeited, never ours).
        let fills: Vec<U256> = self
            .book
            .fills
            .iter()
            .filter(|(id, oid)| !k.over.contains(*id) && self.book.orders.get(*oid).is_some_and(|o| o.locker == me && o.direction == 1))
            .map(|(id, _)| *id)
            .collect();
        for id in fills {
            let f = ctx.fill(id)?;
            if f.status != FILL_RESERVED {
                k.over.insert(id);
                continue;
            }
            if f.claimStatus == CL_NONE && ctx.view(ctx.escrow, IEscrow::claimsClosedCall { fillId: id })? {
                ctx.try_send(&format!("entry keeper: expire abandoned fill #{id} (not paid in time; its zZEC back to the order)"), ctx.escrow, IEscrow::expireFillCall { fillId: id }, U256::ZERO);
            }
        }
        let d = entrykeep::decide(&k.plan, &seen, now, k.last_open);
        for id in &d.cancel {
            let left = seen.iter().find(|o| o.id == *id).map_or(0, |o| o.available);
            if ctx.try_send(&format!("entry keeper: cancel entry order {} ({} tzZEC back; another order serves)", &id.to_string()[..10], entrykeep::tz(left)), ctx.escrow, IEscrow::cancelCall { id: *id }, U256::ZERO) {
                k.done.insert(*id);
            }
        }
        let wallet: u64 = ctx.view(ctx.zzec, IToken::balanceOfCall(me))?.saturating_to();
        if d.open && draining {
            said.push("entry keeper: no entry order of ours serves, but the LP is draining: opening none".into());
        } else if d.open && wallet < k.plan.size.saturating_add(k.bond_floor) {
            said.push(format!(
                "entry keeper: no entry order of ours serves, and the LP holds {} tzZEC, under one order of {} plus the {} it keeps for fill bonds: top up the LP's tzZEC",
                entrykeep::tz(wallet),
                entrykeep::tz(k.plan.size),
                entrykeep::tz(k.bond_floor)
            ));
        } else if d.open && ctx.reserve(Res::Zzec, k.plan.size as u128) {
            k.last_open = Some(now);
            // Unique per open: a restart must not collide with an earlier order's nonce.
            k.nonce = k.nonce.max(now * 1000) + 1;
            let o = Order {
                direction: 1,
                locker: me,
                taker: Address::ZERO,
                amount: U256::from(k.plan.size),
                minFill: U256::from(k.plan.min_fill),
                recvRoot: new_receiver(ctx, true)?,
                expiry: now + k.plan.ttl,
                nonce: U256::from(k.nonce),
                agent: Address::ZERO,
            };
            let what = format!("entry keeper: open an entry order of {} tzZEC for visitors (minimum fill {}, Lane P receivers, open {} h)", entrykeep::tz(k.plan.size), entrykeep::tz(k.plan.min_fill), k.plan.ttl / 3600);
            let ok = ctx.try_send(&what, ctx.escrow, IEscrow::openCall { o }, U256::ZERO);
            if ok {
                ctx.note("open", serde_json::json!({"zat": k.plan.size.to_string(), "premiumBps": 0, "gasless": false, "entryKeeper": true}));
            }
            ctx.settle(Res::Zzec, k.plan.size as u128, if ok { k.plan.size as u128 } else { 0 });
        }
        if now >= k.last_log + 600 || d.open || !d.cancel.is_empty() {
            k.last_log = now;
            ctx.log(entrykeep::stock_line(&k.plan, &seen, now, wallet));
        }
        for s in said {
            self.note_once(ctx, "entry-keep".into(), s);
        }
        Ok(())
    }

    /// `lp: N open exits seen, M filled, K skipped (reasons)` every LP_PERIOD (60 s at least),
    /// from the book and the skip reasons `reserve` noted (src/lpsummary.rs).
    fn say_summary(&mut self, ctx: &Ctx) {
        if !self.summary.due() {
            return;
        }
        let wall = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let now = ctx.now().unwrap_or(wall);
        let exits: Vec<lpsummary::Exit> = self.book.orders.iter().filter(|(_, o)| o.direction == 0).map(|(id, o)| lpsummary::Exit { id: *id, locker: o.locker, taker: o.taker, expiry: o.expiry }).collect();
        let held: BTreeSet<B256> = self.book.fills.iter().filter(|(id, _)| matches!(self.fills.get(id), Some(Stage::Paid { .. } | Stage::Claimed | Stage::Handed { .. })) || self.amounts.contains_key(id)).map(|(_, oid)| *oid).collect();
        let fills: BTreeSet<U256> = self.amounts.keys().copied().collect();
        let period_wait = now < self.last_reserve + self.period;
        let line = self.summary.line(now, ctx.evm.from, &exits, &held, &fills, &self.noted, period_wait);
        ctx.log(line);
    }

    /// While the event scan is behind the head, an order opened since is not in the book: say so
    /// at once and every minute, and once when it is caught up. Silent before 2026-12-08: a
    /// restarted LP read two days of logs for 18 minutes with no line.
    fn say_catchup(&mut self, ctx: &Ctx) {
        let behind = self.scanners.0.behind().max(self.scanners.1.behind());
        let head = self.scanners.0.head.max(self.scanners.1.head);
        match catchup_note(behind, head, self.scanners.1.at(ctx), log_chunk(), log_catchup_chunks()) {
            Some(msg) => {
                if self.catchup_said.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                    ctx.log(msg);
                    self.catchup_said = Some(std::time::Instant::now());
                }
            }
            None => {
                if self.catchup_said.take().is_some() {
                    ctx.log(format!("events caught up at block {head}: reserving from the whole book"));
                }
            }
        }
    }

    /// Our live quote for the users' market-aware default (`LP_QUOTES`): the premiums we fill
    /// (`LP_MIN_PREMIUM_BPS` up to Cap A, or Cap B with `LP_ABOVE_REWARD_CAP=1`) and the ZEC we
    /// can still put into fills now (wallet, exposure room and per-fill cap).
    fn publish_quote(&mut self, ctx: &Ctx) -> Result<()> {
        let Some(dir) = self.quotes.clone() else { return Ok(()) };
        let exposure: u128 = self.amounts.values().map(|a| a.saturating_to::<u128>()).sum::<u128>().saturating_add(self.signed_intents.outstanding(ctx.now()?, None));
        let wallet = (self.float_balance(ctx)? as u128).saturating_sub(100_000);
        let room = self.policy.max_exposure.saturating_sub(exposure);
        let q = premium::LpQuote {
            lp: format!("{:#x}", ctx.evm.from),
            min_bps: self.policy.min_bps,
            max_bps: self.policy.max_bps(self.max_premium_bps),
            zat: wallet.min(room).min(self.max_fill.saturating_to::<u128>().saturating_mul(4)),
            at: ctx.now()?,
        };
        if let Err(e) = q.publish(&dir) {
            self.note_once(ctx, "quote-fail".into(), format!("could not publish our quote in {}: {e}", dir.display()));
        }
        Ok(())
    }

    fn reserve(&mut self, ctx: &Ctx) -> Result<()> {
        // PQ7: in quantum mode the LP takes no new fill (nor signs a reserve intent); the fills it
        // holds are paid, claimed and answered as before.
        if quantum::on() {
            self.note_once(ctx, "quantum".into(), "quantum mode: no new reservations (an internal record)".into());
            return Ok(());
        }
        let now = ctx.now()?;
        let me = ctx.evm.from;
        // hPay = Zcash head + margin, inside the escrow's bounds above the light-client tip.
        let lc_tip = ctx.view(ctx.lc(), ILightClient::tipHeightCall {})?;
        let z_head = ctx.z.tip()?;
        let Some(h_pay) = pick_hpay(lc_tip, z_head, self.min_pay_lead, self.max_pay_window, self.pay_margin) else {
            self.note_once(ctx, "hpay".into(), format!(
                "no reservations: the light client tip {lc_tip} is {} blocks behind the zcash head {z_head}, too far for a payment deadline inside the escrow's window (maxPayWindow {}, {MIN_MINE_BLOCKS} blocks to mine): waiting for the poster",
                z_head.saturating_sub(lc_tip),
                self.max_pay_window
            ));
            return Ok(());
        };
        if self.noted.remove("hpay").is_some() {
            ctx.log(format!("light client tip {lc_tip} is back within the pay window of zcash head {z_head}: reserving again"));
        }
        // LP_PERIOD paces the lockers LP_PACED_LOCKERS names (all, unset); a visitor's exit is
        // reserved at once (DECISIONS 2026-12-09).
        let pace_wait = now < self.last_reserve + self.period;
        if pace_wait && self.paced.is_none() {
            return Ok(());
        }
        let mut orders: Vec<(B256, Order)> = self.book.orders.iter().map(|(k, v)| (*k, v.clone())).collect();
        // Soonest expiry first: in id order, a stream of new offers with low ids starved a
        // visitor's exit on box C until it expired (2026-12-07).
        orders.sort_by_key(|(oid, o)| (o.expiry, *oid));
        self.reserve_backoff.retain(|(oid, _)| self.book.orders.contains_key(oid));
        for (oid, o) in orders {
            if o.direction != 0 || o.locker == me || (o.taker != Address::ZERO && o.taker != me) {
                continue;
            }
            let paced = lpguard::is_paced(self.paced.as_ref(), o.locker);
            if pace_wait && paced {
                continue;
            }
            if o.expiry < now + 60 {
                if o.expiry >= now {
                    self.note_once(ctx, format!("skip-{oid}"), format!("skip offer {}: it expires within a minute", &oid.to_string()[..10]));
                }
                continue;
            }
            // At most one live fill per offer, so other fillers get a share.
            let busy = self.book.fills.iter().any(|(id, o)| *o == oid && matches!(self.fills.get(id), Some(Stage::Paid { .. } | Stage::Claimed | Stage::Handed { .. })));
            if busy || self.intent_orders.get(&oid).is_some_and(|d| now <= *d) {
                continue;
            }
            let st = ctx.view(ctx.escrow, IEscrow::getOrderCall { id: oid })?;
            if let Some(why) = order_unfillable(st.cancelled, st.available.is_zero(), st.nextLeaf, can_open(&self.book, &oid), o.recvRoot) {
                self.note_once(ctx, format!("skip-{oid}"), format!("skip offer {}: {why}", &oid.to_string()[..10]));
                continue;
            }
            // Premium policy (src/premium.rs): the order's premium and our live exposure decide
            // the amount; a locker-paid premium must fit in the offer too (`reservable`).
            // A failed read is no premium-free order: sizing a premium order by `available` asks
            // for more than its gross fits (BadAmount), so wait for the next round instead.
            let (bps, locker_pays) = ctx.view(ctx.escrow, IEscrowExt::orderPremiumCall { id: oid }).map(|r| (r.bps, r.lockerPays))?;
            let reservable = if locker_pays && bps > 0 { ctx.view(ctx.escrow, IEscrowExt::reservableCall { id: oid })? } else { st.available };
            // A9a: with the intents we signed that nobody has used yet (any executor may still).
            let exposure: u128 = self.amounts.values().map(|a| a.saturating_to::<u128>()).sum::<u128>().saturating_add(self.signed_intents.outstanding(now, None));
            let amount = match self.policy.fill_amount(bps, locker_pays, st.available, U256::from(st.minFill), reservable, self.max_fill, exposure) {
                Ok(a) => a,
                Err(why) => {
                    self.note_once(ctx, format!("skip-{oid}"), format!("skip offer {}: {why:?} (premium {bps} bps)", &oid.to_string()[..10]));
                    continue;
                }
            };
            // The owner's limits (LP_MIN_FILL; LP_MAX_FILL is in `fill_amount`).
            if let Err(why) = limits::fill_within(amount, self.limits.min_fill, self.max_fill) {
                self.note_once(ctx, format!("skip-{oid}"), format!("skip offer {}: {amount} tzat is {why:?}", &oid.to_string()[..10]));
                continue;
            }
            if !self.reserve_backoff.ready(&(oid, amount), now) {
                continue;
            }
            if bps > 0 {
                let share = ctx.view(ctx.escrow, IEscrow::premiumShareBpsCall {})?;
                let q = premium::quote(amount.saturating_to(), bps, share, 0, locker_pays, self.policy.reward_cap_bps);
                ctx.log(format!("offer {} pays a premium: {}", &oid.to_string()[..10], premium::describe(&q, share)));
            }
            // The float and the ZEC ceiling come first, for a sponsored LP too: whoever reserves
            // (we, or the executor of our intent) loses a bond on a fill that is not paid.
            let need = amount.to::<u64>() + 100_000; // + a fee margin
            let float = self.float_balance(ctx)?;
            let budget_ok = float < need || ctx.reserve(Res::Zat, need as u128);
            if float >= need && budget_ok {
                ctx.settle(Res::Zat, need as u128, 0);
            }
            match lpguard::reserve_plan(self.sponsor.is_some(), float, need, budget_ok) {
                lpguard::ReservePlan::FloatShort => {
                    let what = if self.split_claimant { "the payer's heartbeat (stale, or its float)" } else { "zcash wallet" };
                    // The spendable float, and what the address holds besides: a payment spends
                    // its largest coin, so its change is not spendable until ZCASH_MIN_CONF.
                    let held = match self.wallet.as_mut() {
                        Some(w) => w.held(&self.zsrc).ok().filter(|h| *h > float).map(|h| format!(" (spendable {float} of {h} held; the rest is change waiting for ZCASH_MIN_CONF or coins of a payment in flight)")),
                        None => None,
                    };
                    ctx.log(format!("{what} below {need} zat{}, not {}", held.unwrap_or_default(), if self.sponsor.is_some() { "signing a reserve intent" } else { "reserving" }));
                    return Ok(());
                }
                lpguard::ReservePlan::OverBudget => {
                    // Silent before 2026-12-07: a spent BUDGET_TAZ stopped every fill for hours with no line.
                    self.note_once(ctx, "budget-zat".into(), format!("ZEC budget spent (BUDGET_TAZ): no new reservations; {need} zat more would pass it"));
                    return Ok(());
                }
                lpguard::ReservePlan::SignIntent => {
                    let sponsor = self.sponsor.context("sponsored without LP_SPONSOR")?;
                    self.sign_reserve_intent(ctx, oid, amount, bps, sponsor, now)?;
                    if paced {
                        self.last_reserve = now;
                    }
                    return Ok(());
                }
                lpguard::ReservePlan::Reserve => {}
            }
            // The zZEC bond (returned at settlement) comes from our own balance.
            if !ctx.can_bond(amount)? {
                return Ok(());
            }
            // Nor a fill the gas ceiling could not see through: a paid but unclaimed fill loses
            // both the bond and the ZEC. So hold the claim + settle gas now, for this fill only.
            let hold = match &ctx.budget {
                Some(_) => LP_CLAIM_SETTLE_GAS as u128 * ctx.evm.fees()?.1,
                None => 0,
            };
            if hold > 0 && !ctx.reserve(Res::Gas, hold) {
                return Ok(());
            }
            if paced {
                self.last_reserve = now;
            }
            let what = format!("reserve {amount} tzat of offer {} (hPay {h_pay})", &oid.to_string()[..10]);
            // LP_BENEFICIARY gets the zZEC once the hot key holds its reserve; a split claimant
            // always names it (the payer pays nothing else).
            let payee = match self.beneficiary {
                Some(b) if self.split_claimant => limits::Payee::Owner(b),
                b => limits::payee(b, self.hot_zzec(ctx)?, self.zzec_reserve),
            };
            let ok = match payee {
                limits::Payee::SelfKey => ctx.try_send(&what, ctx.escrow, IEscrow::reserveCall { id: oid, amount, hPay: h_pay }, self.fill_bond),
                limits::Payee::Owner(b) => ctx.try_send(&format!("{what} for {b}"), ctx.escrow, IEscrow::reserveForCall { id: oid, amount, beneficiary: b, hPay: h_pay }, self.fill_bond),
            };
            if ok && hold > 0 {
                self.order_holds.insert(oid, hold);
            } else {
                ctx.settle(Res::Gas, hold, 0);
            }
            if ok {
                self.reserve_backoff.succeeded(&(oid, amount));
            } else {
                let wait = self.reserve_backoff.failed((oid, amount), now);
                ctx.log(format!("retry offer {} for {amount} tzat in {wait} s at the earliest; other offers first", &oid.to_string()[..10]));
            }
            // One per round: pay it before the next reservation spends the same coins.
            return Ok(());
        }
        Ok(())
    }

    fn pay(&mut self, ctx: &Ctx) -> Result<()> {
        let me = ctx.evm.from;
        if self.wallet.is_some() {
            if let Err(e) = self.payrec.prune(self.zsrc.tip()?) {
                ctx.log(format!("WARNING could not prune the payment store: {}", short(&e.to_string())));
            }
        }
        let fills: Vec<(U256, B256)> = self.book.fills.iter().map(|(k, v)| (*k, *v)).collect();
        for (fill_id, oid) in fills {
            if self.fills.contains_key(&fill_id) {
                continue;
            }
            let f = ctx.fill(fill_id)?;
            if self.split_claimant {
                if f.filler == me && f.status == FILL_RESERVED && f.claimStatus == CL_NONE {
                    self.claim_with_payers_kit(ctx, fill_id, oid, &f)?;
                }
                continue;
            }
            // Ours to pay: our own reservation, or (LP_SPONSOR) a fill an accepted sponsor
            // reserved for us. The reserve intent trusts the sponsor (contracts/README.md):
            // check the filler is the one we named before paying. In split roles
            // (SPLIT_VERIFY): our claimant's fill, once every EVM source agrees it is one.
            let sponsored = self.sponsor.is_some_and(|s| f.beneficiary == me && f.filler != me && (s == Address::ZERO || f.filler == s));
            let split = self.split_partner.is_some_and(|p| f.filler == p);
            if (f.filler != me && !sponsored && !split) || f.status != FILL_RESERVED || f.claimStatus != CL_NONE {
                continue;
            }
            if split {
                match self.split_verify(ctx, fill_id)? {
                    limits::Verdict::Pay => {}
                    limits::Verdict::Wait(why) => {
                        self.note_once(ctx, format!("split-{fill_id}"), format!("fill #{fill_id}: not paying yet: {why}"));
                        continue;
                    }
                    limits::Verdict::Refuse(why) => {
                        ctx.log(format!("REFUSED to pay fill #{fill_id} (SPLIT_VERIFY): {why}"));
                        ctx.note("split-refused", serde_json::json!({"fill": fill_id.to_string()}));
                        notify::alert(notify::Event::FillRefused, format!("fill-refused-{fill_id}"), None, Some(self.subject(fill_id)));
                        self.fills.insert(fill_id, Stage::Dropped);
                        continue;
                    }
                }
            }
            // A fill reserved for us by someone else: being named is no reason to pay
            // (`reserveFor` is open to anyone). Only what an intent of ours asked for, inside
            // our limits (src/lpguard.rs).
            if sponsored {
                // A9a: our other live fills plus our other intents nobody has used yet.
                let live: u128 = self.amounts.iter().filter(|(id, _)| **id != fill_id).map(|(_, a)| a.saturating_to::<u128>()).sum();
                let exposure = live.saturating_add(self.signed_intents.outstanding(ctx.now()?, Some((f.orderId, f.amount))));
                // A9a: only the fill whose reserving transaction executed our intent.
                let how = self.book.reservation(fill_id, f.filler, me);
                match lpguard::sponsored_fill(&self.signed_intents, f.orderId, f.amount, fill_id, &how, self.limits.min_fill, self.max_fill, exposure, self.policy.max_exposure) {
                    lpguard::Sponsored::Pay => {
                        if let Err(e) = self.signed_intents.bind(f.orderId, f.amount, fill_id) {
                            ctx.log(format!("fill #{fill_id}: not paying yet: could not store which fill our reserve intent was used for: {}", short(&e.to_string())));
                            continue;
                        }
                    }
                    lpguard::Sponsored::Wait(why) => {
                        self.note_once(ctx, format!("sponsored-{fill_id}"), format!("fill #{fill_id}: not paying yet: {why}"));
                        continue;
                    }
                    lpguard::Sponsored::Refuse(why) => {
                        ctx.log(format!("REFUSED to pay fill #{fill_id}, reserved for us by {}: {why}", f.filler));
                        ctx.note("sponsored-refused", serde_json::json!({"fill": fill_id.to_string()}));
                        notify::alert(notify::Event::FillRefused, format!("fill-refused-{fill_id}"), None, Some(self.subject(fill_id)));
                        self.fills.insert(fill_id, Stage::Dropped);
                        continue;
                    }
                }
            }
            self.amounts.insert(fill_id, f.amount);
            if let Some(h) = self.order_holds.remove(&oid) {
                self.gas_holds.insert(fill_id, h);
            }
            if let Some(set) = self.book.orders.get(&oid).and_then(|o| lanep::ShieldedReceivers::load(o.recvRoot)) {
                self.pay_lane_p(ctx, fill_id, &f, &set)?;
                continue;
            }
            let Some(set) = Receivers::of(&self.book, &oid) else { continue };
            let Some((taddr, _, _)) = set.leaf(f.leafIndex) else { continue };
            let binding = ctx.view(ctx.escrow, IEscrow::fillBindingCall { fillId: fill_id })?;
            if let Some(txid) = find_payment(&self.zsrc, taddr, binding)? {
                ctx.log(format!("fill #{fill_id} already paid by {txid}"));
                self.record_paid(ctx, dispute::Paid { fill_id, lane: LANE_T, tag: lane_t_tag(&txid, 0), txid: txid.clone(), index: 0, opening: None, recv: None });
                self.fills.insert(fill_id, Stage::Paid { txid, expiry: f.hPay, lane: LANE_T });
                continue;
            }
            let tip = ctx.z.tip()?;
            if self.payrec.get(fill_id).is_none() && tip >= f.hPay {
                ctx.log(format!("fill #{fill_id}: hPay {} already reached at zcash tip {tip}, abandoning", f.hPay));
                notify::alert(notify::Event::FillDropped, format!("fill-dropped-{fill_id}"), None, Some(self.subject(fill_id)));
                self.fills.insert(fill_id, Stage::Dropped);
                continue;
            }
            let to = zwallet::decode_taddr(taddr)?;
            let amount = f.amount.to::<u64>();
            let hold = amount as u128 + 100_000;
            let Some(wallet) = self.wallet.as_mut() else { continue };
            wallet.lock_inputs(self.payrec.spent(tip));
            let held = std::cell::Cell::new(false);
            let zsrc = &self.zsrc;
            let build = |old: Option<&payrec::PayRecord>| -> Result<Option<payrec::PayRecord>> {
                if !ready_build(ctx, wallet, old, hold, &held) {
                    return Ok(None);
                }
                // Payments first, so the payment is vout 0 (`Wallet::build`).
                let s = wallet.prepare(zsrc, &[(to, amount)], Some(&binding.0), f.hPay);
                wallet.prefer_inputs(vec![]);
                let s = s?;
                Ok(Some(pay_record(fill_id, LANE_T, &s, 0, lane_t_tag(&s.txid, 0), None, &wallet.key.taddr, f.hPay, amount)))
            };
            let r = payrec::deliver(&mut self.payrec, zsrc, fill_id, build);
            self.after_delivery(ctx, fill_id, LANE_T, hold, held.get(), &format!("{} zat to {taddr} (leaf {})", f.amount, f.leafIndex), r);
        }
        Ok(())
    }

    /// The bookkeeping after [`payrec::deliver`]: a payment the node took (now or before) goes
    /// to the paid book; an unknown outcome is retried with the same bytes next round; a dead
    /// one drops the fill. The budget counts a payment once, when it is built, at its worst
    /// case: a broadcast with no reply may still be mined.
    #[allow(clippy::too_many_arguments)]
    fn after_delivery(&mut self, ctx: &Ctx, fill_id: U256, lane: u8, hold: u128, held: bool, what: &str, r: Result<Option<(payrec::PayRecord, payrec::Outcome, bool)>>) {
        let (rec, outcome, fresh) = match r {
            Ok(Some(x)) => x,
            Ok(None) => return,
            Err(e) => {
                if held {
                    ctx.settle(Res::Zat, hold, 0);
                }
                match budget::is_dry_run(&e) {
                    Some(d) => ctx.log(format!("dry  pay fill #{fill_id}: {}", d.0)),
                    None => ctx.log(format!("fail pay fill #{fill_id}{}: {}", if lane == LANE_P { " (Lane P)" } else { "" }, short(&format!("{e:#}")))),
                }
                return;
            }
        };
        if fresh && held {
            ctx.settle(Res::Zat, hold, rec.amount as u128 + rec.fee as u128);
        }
        if let Some(w) = self.wallet.as_mut() {
            w.lock_inputs(rec.inputs.iter().map(|o| (o.clone(), rec.expiry)));
        }
        match outcome {
            payrec::Outcome::Accepted | payrec::Outcome::Known => {
                ctx.log(format!(
                    "{} {what} for fill #{fill_id}: tx {} index {} (expiry {}, fee {})",
                    if fresh { "paid" } else { "found our stored payment of" },
                    rec.txid,
                    rec.index,
                    rec.expiry,
                    rec.fee
                ));
                self.record_paid(ctx, dispute::Paid { fill_id, lane, tag: rec.tag, txid: rec.txid.clone(), index: rec.index, opening: rec.opening.clone(), recv: None });
                self.fills.insert(fill_id, Stage::Paid { txid: rec.txid, expiry: rec.expiry, lane });
            }
            payrec::Outcome::Unknown(why) => {
                ctx.log(format!(
                    "pay fill #{fill_id}: outcome unknown for stored tx {} ({}); looking it up and rebroadcasting the same bytes until hPay {}, never paying again",
                    rec.txid,
                    short(&why),
                    rec.expiry
                ));
            }
            payrec::Outcome::Rejected(why) => {
                ctx.log(format!(
                    "pay fill #{fill_id}: our node rejected stored tx {} ({}); next round re-plans it once on the same coins if it is still unknown and its inputs unspent",
                    rec.txid,
                    short(&why)
                ));
            }
            payrec::Outcome::Alert(why) => {
                ctx.log(format!("ALERT pay fill #{fill_id}: stored tx {} kept pending (expiry {}), never paid again: {}", rec.txid, rec.expiry, short(&why)));
                ctx.note("pay-alert", serde_json::json!({"fill": fill_id.to_string(), "txid": rec.txid, "why": short(&why)}));
                notify::alert(notify::Event::PaymentStuck, format!("payment-stuck-{fill_id}"), None, Some(self.subject(fill_id)));
            }
            payrec::Outcome::Dead => {
                ctx.log(format!("fill #{fill_id}: stored payment {} passed hPay {}, confirmed unknown to our node; dropping the fill (it is not paid again)", rec.txid, rec.expiry));
                notify::alert(notify::Event::FillDropped, format!("fill-dropped-{fill_id}"), None, Some(self.subject(fill_id)));
                self.fills.insert(fill_id, Stage::Dropped);
            }
        }
    }

    /// The checkpoints a claim may be anchored at now, oldest generation first, each under the
    /// id the escrow takes (`succ::global_id`), and whether any generation is retired.
    ///
    /// The escrow never repoints: it reads the root for ever, and the root forwards an id
    /// `(k << 56) | id` to successor `k`. `claim` reverts `Retired` unless
    /// `root.isAnchorUsable(id)`, so after a retirement a claim proves against the retired
    /// client's `lastGood` if that covers the payment, else against a successor's tip, named by
    /// its global id; the claim itself still goes to the same escrow.
    fn claim_anchors(&mut self, ctx: &Ctx) -> Result<(Vec<(u64, Checkpoint)>, bool)> {
        // An alarm (sources that disagree, too few answers) leaves the generations as they were.
        if let succ::Step::Switched(new) = self.follow.round(&ctx.evm) {
            for (k, lc) in new {
                ctx.log(format!("light client generation {k} at {lc}: claims may now anchor at its checkpoints (read from the root's storage, agreed by the sources)"));
            }
        }
        let (mut out, mut retired) = (vec![], self.follow.latest().0 != 0);
        let generations: Vec<(u64, Address)> = self.follow.generations().collect();
        for (k, lc) in generations {
            let _on = ctx.on_lc(k, lc);
            let good = match ctx.view(lc, ILightClient::lastGoodCall {}) {
                Ok(g) => g,
                // A root from before retirement existed has no `lastGood`: its tip, as before.
                Err(_) if k == 0 => {
                    let tip_id = ctx.view(lc, ILightClient::tipIdCall {})?;
                    out.push((tip_id, ctx.cp(tip_id)?));
                    continue;
                }
                Err(e) => return Err(e),
            };
            retired |= ctx.view(lc, ILightClient::retiredCall {}).unwrap_or(false);
            let gid = succ::global_id(k, good.id);
            // The escrow's own test, asked of the contract it asks.
            if ctx.view(ctx.lc_root, ILightClient::isAnchorUsableCall { id: gid })? {
                out.push((gid, ctx.cp(good.id)?));
            }
        }
        Ok((out, retired))
    }

    fn claim(&mut self, ctx: &Ctx) -> Result<()> {
        let (anchors, retired) = self.claim_anchors(ctx)?;
        let z_tip = ctx.z.tip()?;
        let fill_ids: Vec<U256> = self.fills.keys().copied().collect();
        // A claim anchored above a retired client's `lastGood` is dropped at `finalizeClaim`
        // (the fill keeps its bonds): such a fill is ours to claim again, at a usable anchor.
        if retired {
            for fill_id in &fill_ids {
                if !matches!(self.fills.get(fill_id), Some(Stage::Claimed)) {
                    continue;
                }
                let Some(p) = self.paid.by_fill(*fill_id).cloned() else { continue };
                let f = ctx.fill(*fill_id)?;
                if f.status == FILL_RESERVED && f.claimStatus == CL_NONE {
                    ctx.log(format!("fill #{fill_id}: its claim is gone (anchored above the retired light client's last good checkpoint): claiming it again"));
                    self.fills.insert(*fill_id, Stage::Paid { txid: p.txid, expiry: f.hPay, lane: p.lane });
                }
            }
        }
        for fill_id in &fill_ids {
            let Some(Stage::Paid { txid, expiry, lane }) = self.fills.get(fill_id) else { continue };
            let (txid, expiry, lane) = (txid.clone(), *expiry, *lane);
            let fill_id = &fill_id.clone();
            let f = ctx.fill(*fill_id)?;
            if f.status != FILL_RESERVED || f.claimStatus != CL_NONE {
                self.fills.insert(*fill_id, Stage::Claimed);
                continue;
            }
            // An RPC error is not "unmined": the fill is paid, so it is kept until the node
            // itself says the payment does not exist, past its expiry, on two rounds
            // (src/lpguard.rs).
            let seen = lpguard::tx_seen(self.zsrc.lookup_tx(&txid));
            let mined = match seen {
                lpguard::TxSeen::Mined(h) => {
                    self.claim_misses.remove(fill_id);
                    notify::forget(&format!("payment-stuck-{fill_id}"));
                    h
                }
                _ => {
                    let misses = self.claim_misses.entry(*fill_id).or_insert(0);
                    match lpguard::unmined(&seen, z_tip, expiry, misses) {
                        lpguard::Unmined::Keep => {}
                        lpguard::Unmined::KeepAndAlert(why) => {
                            self.note_once(ctx, format!("stuck-{fill_id}"), format!("ALERT fill #{fill_id}: no usable answer from our node about payment {txid} ({}); the fill is kept and looked up again every round", short(&why)));
                            notify::alert(notify::Event::PaymentStuck, format!("payment-stuck-{fill_id}"), None, Some(self.subject(*fill_id)));
                        }
                        lpguard::Unmined::Drop => {
                            ctx.log(format!("fill #{fill_id}: payment {txid} expired unmined (our node does not know it, seen twice past hPay {expiry})"));
                            ctx.note("pay-expired", serde_json::json!({"fill": fill_id.to_string(), "txid": txid}));
                            notify::alert(notify::Event::FillDropped, format!("fill-dropped-{fill_id}"), None, Some(self.subject(*fill_id)));
                            self.claim_misses.remove(fill_id);
                            self.fills.insert(*fill_id, Stage::Dropped);
                        }
                    }
                    continue;
                }
            };
            // The oldest generation whose usable anchor covers the payment.
            let heights: Vec<(u64, u32)> = anchors.iter().filter(|(_, a)| a.status == CP_FINAL).map(|(id, a)| (*id, a.height)).collect();
            let Some(tip_id) = succ::pick_anchor(&heights, mined.max(f.reserveTip) + self.conf) else {
                continue; // wait for a light client to cover the payment
            };
            let Some((_, anchor)) = anchors.iter().find(|(id, _)| *id == tip_id) else { continue };
            let anchor = anchor.clone();
            let (lane_used, tag, data) = if lane == LANE_P {
                match self.lane_p_claim(ctx, *fill_id, &f, &txid, mined, &anchor) {
                    Ok(c) => (LANE_P, c.tag, c.data),
                    Err(e) => {
                        ctx.log(format!("fail prove Lane P payment of fill #{fill_id}: {}", short(&e.to_string())));
                        if ctx.view(ctx.escrow, IEscrow::claimsClosedCall { fillId: *fill_id })? {
                            self.fills.insert(*fill_id, Stage::Dropped);
                        }
                        continue;
                    }
                }
            } else {
                let set = Receivers::of(&self.book, &f.orderId).context("receivers vanished")?;
                let (taddr, salt, path) = set.leaf(f.leafIndex).context("leaf out of range")?;
                (LANE_T, lane_t_tag(&txid, 0), lane_t_data(&txid, 0, taddr, salt, path))
            };
            let dispute = self.paid.get(&tag).map(|p| self.response_of(p, &f).to_json());
            let kit = kit::ClaimKit { fill_id: *fill_id, checkpoint_id: tip_id, lane: lane_used, tag, data: data.clone().into(), dispute };
            self.replicate_kit(ctx, &kit);
            if f.filler != ctx.evm.from {
                // Sponsored (or split roles: our claimant claims): hand the filler the kit (with
                // our opening for a shielded payment, so it can answer in stage 1) and watch for
                // the fallback.
                match kit::write(&kit::dir(), &kit) {
                    Ok(path) => {
                        let how = if self.split_partner == Some(f.filler) { "is our split claimant's" } else { "is sponsored by" };
                        ctx.log(format!("fill #{fill_id} {how} {}: claim kit handed over ({}), watching for the fallback claim", f.filler, path.display()));
                        ctx.note("kit", serde_json::json!({"fill": fill_id.to_string(), "sponsor": f.filler.to_string()}));
                    }
                    Err(e) => ctx.log(format!("WARNING could not write the claim kit of fill #{fill_id}: {}", short(&e.to_string()))),
                }
                self.fills.insert(*fill_id, Stage::Handed { kit });
                continue;
            }
            let call = IEscrow::claimCall { fillId: *fill_id, checkpointId: tip_id, lane: lane_used, paymentTag: tag, data: data.into() };
            let mut hold = self.gas_holds.get(fill_id).copied().unwrap_or(0);
            let ok = ctx.send_from_hold(&format!("claim fill #{fill_id} on Lane {} (tx mined at {mined}) via checkpoint #{tip_id} h={}", lane_name(lane_used), anchor.height), ctx.escrow, call, U256::ZERO, &mut hold);
            if let Some(h) = self.gas_holds.get_mut(fill_id) {
                *h = hold;
            }
            if ok {
                ctx.note("claim", serde_json::json!({"fill": fill_id.to_string(), "lane": lane_used, "checkpoint": tip_id}));
                self.fills.insert(*fill_id, Stage::Claimed);
                self.claims_made += 1;
                if front::house_pick(self.claims_made, self.front_every) {
                    self.offer_front(ctx, *fill_id, &kit);
                }
            } else if ctx.view(ctx.escrow, IEscrow::claimsClosedCall { fillId: *fill_id })? {
                self.fills.insert(*fill_id, Stage::Dropped);
            }
        }
        self.ichain.prune_below(z_tip.saturating_sub(400));
        Ok(())
    }

    /// Pays a fill whose order has Lane P receivers: an Ironwood output to receiver
    /// `leafIndex` with the fill memo, `nExpiryHeight = hPay`. The action index and the opening
    /// go to the paid book before anything else (they answer a dispute later).
    fn pay_lane_p(&mut self, ctx: &Ctx, fill_id: U256, f: &Fill, set: &lanep::ShieldedReceivers) -> Result<()> {
        if let Some(p) = self.paid.by_fill(fill_id).filter(|p| p.lane == LANE_P) {
            ctx.log(format!("fill #{fill_id} already paid by {} (paid book)", p.txid));
            self.fills.insert(fill_id, Stage::Paid { txid: p.txid.clone(), expiry: f.hPay, lane: LANE_P });
            return Ok(());
        }
        let tip = ctx.z.tip()?;
        if self.payrec.get(fill_id).is_none() && tip >= f.hPay {
            ctx.log(format!("fill #{fill_id}: hPay {} already reached at zcash tip {tip}, abandoning", f.hPay));
            notify::alert(notify::Event::FillDropped, format!("fill-dropped-{fill_id}"), None, Some(self.subject(fill_id)));
            self.fills.insert(fill_id, Stage::Dropped);
            return Ok(());
        }
        let (addr, _, _) = set.leaf(f.leafIndex).context("leaf out of range")?;
        let binding = ctx.view(ctx.escrow, IEscrow::fillBindingCall { fillId: fill_id })?;
        let amount = f.amount.to::<u64>();
        let hold = amount as u128 + 100_000;
        let Some(wallet) = self.wallet.as_mut() else { return Ok(()) };
        // A restarted worker restores the coins its stored, unmined payments spend.
        wallet.lock_inputs(self.payrec.spent(tip));
        let held = std::cell::Cell::new(false);
        let zsrc = &self.zsrc;
        // Called for a fill with no stored payment, or once to re-plan an explicitly rejected
        // one; the record is stored durably before the broadcast (src/payrec.rs).
        let build = |old: Option<&payrec::PayRecord>| -> Result<Option<payrec::PayRecord>> {
            if !ready_build(ctx, wallet, old, hold, &held) {
                return Ok(None);
            }
            let s = wallet.prepare_ironwood(zsrc, &addr, amount, &p00r_memo::fill_memo(&binding.0), f.hPay);
            wallet.prefer_inputs(vec![]);
            let s = s?;
            let tag = B256::from(p00r_memo::opened_payment_tag(&s.action, &s.opening).map_err(|e| anyhow::anyhow!("our opening: {e}"))?);
            Ok(Some(pay_record(fill_id, LANE_P, &s.tx, s.action_index, tag, Some(alloy_primitives::hex::encode(s.opening.0)), &wallet.key.taddr, f.hPay, amount)))
        };
        let r = payrec::deliver(&mut self.payrec, zsrc, fill_id, build);
        self.after_delivery(ctx, fill_id, LANE_P, hold, held.get(), &format!("{amount} zat to Ironwood receiver {} (memo binds the fill)", f.leafIndex), r);
        Ok(())
    }

    /// The Lane P claim of our payment for `fill_id`: reopen our output with the recorded
    /// opening (so the note is the one on chain), build its witness against the anchor
    /// checkpoint's Ironwood root, and prove.
    fn lane_p_claim(&mut self, ctx: &Ctx, fill_id: U256, f: &Fill, txid: &str, mined: u32, anchor: &Checkpoint) -> Result<lanep::LanePClaim> {
        let p = self.paid.by_fill(fill_id).context("no paid record")?.clone();
        let opening = p.opening_bytes().context("no opening recorded")?;
        let fields = self
            .ichain
            .block(&ctx.z, self.net, mined)?
            .iter()
            .find(|t| t.txid == txid)
            .and_then(|t| t.actions.get(p.index as usize).cloned())
            .context("our action is not in its block")?;
        let (note, _) = p00r_memo::open_output(&fields, &p00r_memo::Opening(opening)).map_err(|e| anyhow::anyhow!("our opening: {e}"))?;
        let order = self.book.orders.get(&f.orderId).context("order unknown")?;
        let set = lanep::ShieldedReceivers::load(order.recvRoot).context("receivers vanished")?;
        let receiver = set.leaf(f.leafIndex).context("leaf out of range")?;
        let binding = ctx.view(ctx.escrow, IEscrow::fillBindingCall { fillId: fill_id })?;
        let t = std::time::Instant::now();
        let c = lanep::prove_claim(&mut self.ichain, &ctx.z, self.net, &note, mined, txid, p.index, anchor.height, anchor.ironwoodRoot, receiver, order.recvRoot, f.leafIndex, f.amount.to::<u64>(), binding)?;
        anyhow::ensure!(c.tag == p.tag, "proved tag {} is not our recorded tag {}", c.tag, p.tag);
        ctx.log(format!("Lane P proof for fill #{fill_id}: {} bytes in {:.2?} (anchor h={})", c.data.len(), t.elapsed(), anchor.height));
        Ok(c)
    }

    /// PQ15: our record as a dispute response, v2 for Lane P (with the receiver leaf's salt and
    /// path from the order's receivers), for claim kits and published responses.
    fn response_of(&self, p: &dispute::Paid, f: &Fill) -> dispute::Paid {
        self.book.orders.get(&f.orderId).map_or_else(|| p.clone(), |o| dispute::with_receiver(p, o.recvRoot, f.leafIndex))
    }

    /// Persists a payment record (Lane T: vout 0, `Wallet::send` puts the payment first;
    /// Lane P: the Ironwood action index and the output's opening). Its copy in LP_REPLICA_DIR
    /// is sealed under the kit key (BD1q), which the owner keeps off the box.
    fn record_paid(&mut self, ctx: &Ctx, p: dispute::Paid) {
        let fill_id = p.fill_id;
        if let Some(dir) = &self.replica {
            let body = serde_json::json!({"v": 1, "chain": self.chain, "escrow": ctx.escrow.to_string(), "paid": p.to_json()});
            let wrote = kit::sealer_at(&kit::key_path(), true).and_then(|s| kit::write_paid_copy(dir, fill_id, &body, &s.context("kit key")?));
            if let Err(e) = wrote {
                ctx.log(format!("WARNING could not replicate the payment of fill #{fill_id}: {}", short(&e.to_string())));
            }
        }
        // The test-only audit view (L-28b): the directory and the record are never logged. It
        // holds the record as our dispute response (PQ15: v2, with the receiver leaf's salt and
        // path), since the report judges a v1 record false and holds no order's receivers.
        let wrote = match self.audit.as_deref() {
            None => Ok(()),
            Some(dir) => ctx.fill(fill_id).and_then(|f| dispute::audit_write(Some(dir), &self.response_of(&p, &f))),
        };
        if wrote.is_err() {
            ctx.log(format!("WARNING could not write the payment of fill #{fill_id} to the audit view"));
        }
        match self.paid.record(p) {
            // The payment store may now prune it, once it is past its expiry.
            Ok(()) => {
                if let Err(e) = self.payrec.mark_recorded(fill_id) {
                    ctx.log(format!("WARNING could not mark the stored payment of fill #{fill_id} recorded: {}", short(&e.to_string())));
                }
            }
            Err(e) => ctx.log(format!("WARNING could not persist payment of fill #{fill_id}: {}", short(&e.to_string()))),
        }
    }

    /// F28 Q9 (BD1p): fills settled or released plus the 4-day buffer lose their Zcash details
    /// here: the paid book keeps a stub, the journal is compacted, and the claim kits and the
    /// replicated payment records we wrote go.
    fn retention(&mut self, ctx: &Ctx) {
        let mut kits = kit::files(&kit::dir());
        let mut rk = self.replica.as_deref().map(kit::files);
        let mut rp = self.replica.as_deref().map(kit::paid_copies);
        let mut stores: Vec<&mut dyn prune::FillStore> = vec![&mut self.paid, &mut kits];
        if let Some(s) = rk.as_mut() {
            stores.push(s);
        }
        if let Some(s) = rp.as_mut() {
            stores.push(s);
        }
        ctx.retention(&mut self.pruner, &mut stores);
    }

    /// ZCASH_KEY_AGENT: opens the wallet once the agent holds the float key, and drops it once
    /// the agent holds none (lease ended, revoked, tripped). Claims never wait for it.
    fn agent_round(&mut self, ctx: &Ctx) -> Result<()> {
        let locked = keyd::Status { held: false, lease_until: 0, tripped: false };
        let (st, secret) = match &self.key_agent {
            None => return Ok(()),
            Some(KeySrc::Local(a)) => {
                let mut a = a.lock().map_err(|_| anyhow::anyhow!("key agent lock"))?;
                let secret = if self.wallet.is_none() { a.float_for_payer(keyd::unix_now()) } else { None };
                (a.status(), secret)
            }
            Some(KeySrc::Socket(path)) => match keyd::status(path) {
                Ok(st) if st.held && self.wallet.is_none() => match keyd::get(path, "float") {
                    Ok(s) => (st, s),
                    Err(e) => {
                        self.note_once(ctx, "agent".into(), format!("the key agent did not hand over the float key ({}): with KEYD_VERIFY=1 run this LP as SPLIT_CLAIMANT=1", short(&e.to_string())));
                        (locked, None)
                    }
                },
                Ok(st) => (st, None),
                Err(e) => {
                    self.note_once(ctx, "agent".into(), format!("key agent unreachable ({}): treated as locked", short(&e.to_string())));
                    (locked, None)
                }
            },
        };
        if !st.held {
            if self.wallet.take().is_some() {
                ctx.log(if st.tripped { "the key agent tripped: float key dropped; claims go on" } else { "the key agent holds no key (lease ended or revoked): float key dropped; claims go on" });
                ctx.note("float-locked", serde_json::json!({"tripped": st.tripped}));
                notify::forget("float-locked");
                notify::alert(if st.tripped { notify::Event::AgentTripped } else { notify::Event::FloatLocked }, "float-locked", None, None);
            } else {
                self.note_once(ctx, "agent".into(), "float key locked: waiting for the client to send it to the key agent".into());
            }
        } else if self.wallet.is_none()
            && let Some((kind, bytes, until)) = secret
        {
            let net = self.net;
            let key = match kind.as_str() {
                "zsecret-v1" => {
                    let file = std::env::var("ZCASH_KEY_FILE").context("a zsecret-v1 unlock secret opens ZCASH_KEY_FILE: set it")?;
                    let secret: k256::elliptic_curve::zeroize::Zeroizing<[u8; 32]> = k256::elliptic_curve::zeroize::Zeroizing::new(bytes.as_slice().try_into().context("unlock secret length")?);
                    zwallet::Key::from_file_unlocked(file.as_ref(), net, &secret)?
                }
                "p00r-acct-v1" => zwallet::Key::from_agent_account(&bytes, net)?,
                k => anyhow::bail!("the key agent holds a {k} key, which the LP can't use"),
            };
            let mut w = zwallet::Wallet::open(key, env("ZCASH_MIN_CONF", "1").parse()?, net, &self.zsrc)?;
            w.dry_run = ctx.evm.dry_run;
            ctx.log(format!("float key unlocked from the key agent: {} (account {:?}, lease until {until})", w.key.taddr, w.key.account()));
            self.noted.remove("agent");
            self.wallet = Some(w);
        }
        self.agent = Some(st);
        Ok(())
    }

    /// A claim kit to LP_REPLICA_DIR: with it, the owner (the beneficiary's `ClaimIntent`) or a
    /// partner can still claim and answer if this box dies before its claim posts.
    /// LP_FRONT_EVERY: offer our pending payout of `fill_id` (claim just posted) for a front.
    /// A failure is logged and the fill settles to us as usual.
    fn offer_front(&mut self, ctx: &Ctx, fill_id: U256, k: &kit::ClaimKit) {
        let Some(s) = &self.front_sealer else { return };
        match fronter::house_offer(ctx, &mut self.nonces, fill_id, k, self.front_ask_bps, self.front_ttl, s) {
            Ok((path, min_out, base)) => {
                ctx.log(format!("front offer for fill #{fill_id}: at least {min_out} tzat of the {base} tzat payout (claim {} of ours, one in {}): {}", self.claims_made, self.front_every, path.display()));
                ctx.note("front-offer", serde_json::json!({"fill": fill_id.to_string(), "minOut": min_out.to_string(), "payout": base.to_string()}));
            }
            Err(e) => ctx.log(format!("fail front offer for fill #{fill_id}: {}", short(&e.to_string()))),
        }
    }

    fn replicate_kit(&self, ctx: &Ctx, k: &kit::ClaimKit) {
        if let Some(dir) = &self.replica
            && let Err(e) = kit::write(dir, k)
        {
            ctx.log(format!("WARNING could not replicate the claim kit of fill #{}: {}", k.fill_id, short(&e.to_string())));
        }
    }

    /// The ZEC this LP can put into fills: its wallet's confirmed balance, or for a split
    /// claimant the payer's heartbeat (0 when stale or for another claimant).
    fn float_balance(&mut self, ctx: &Ctx) -> Result<u64> {
        if let Some(w) = self.wallet.as_mut() {
            return w.balance(&self.zsrc);
        }
        let Some(dir) = &self.replica else { return Ok(0) };
        let max_age: u64 = env("SPLIT_PAYER_MAX_AGE", "180").parse().context("SPLIT_PAYER_MAX_AGE")?;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
        let hb = std::fs::read_to_string(dir.join("payer.json")).ok().and_then(|s| serde_json::from_str(&s).ok()).and_then(|v| limits::Payer::from_json(&v));
        Ok(hb.filter(|h| h.covers(ctx.evm.from, 0, now, max_age)).map(|h| h.balance).unwrap_or(0))
    }

    /// The payer's heartbeat for its claimant (split roles): its float, every round.
    fn payer_heartbeat(&mut self, ctx: &Ctx) -> Result<()> {
        let (Some(partner), Some(dir)) = (self.split_partner, self.replica.clone()) else { return Ok(()) };
        let Some(w) = self.wallet.as_mut() else { return Ok(()) };
        let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
        let hb = limits::Payer { at, balance: w.balance(&self.zsrc)?, filler: partner };
        if let Err(e) = limits::write_private(&dir, "payer.json", &hb.to_json().to_string()) {
            self.note_once(ctx, "payer-hb".into(), format!("could not write the payer heartbeat: {}", short(&e.to_string())));
        }
        Ok(())
    }

    /// SPLIT_VERIFY: the fill as every EVM source reports it, judged against our limits.
    fn split_verify(&mut self, ctx: &Ctx, fill_id: U256) -> Result<limits::Verdict> {
        let Some(partner) = self.split_partner else { return Ok(limits::Verdict::Refuse("not in split roles".into())) };
        let data = IEscrow::getFillCall { fillId: fill_id }.abi_encode();
        let reads: Vec<Result<limits::FillRead, String>> = ctx
            .evm
            .call_each(ctx.escrow, data)
            .into_iter()
            .map(|r| {
                let raw = r?;
                let f = IEscrow::getFillCall::abi_decode_returns(&raw).map_err(|e| e.to_string())?;
                Ok(limits::FillRead { order: f.orderId, filler: f.filler, beneficiary: f.beneficiary, amount: f.amount, h_pay: f.hPay, leaf: f.leafIndex, status: f.status, claim_status: f.claimStatus })
            })
            .collect();
        let check = limits::SplitCheck { filler: partner, beneficiary: self.beneficiary.unwrap_or(Address::ZERO), min_fill: self.limits.min_fill, max_fill: self.max_fill };
        Ok(limits::split_verdict(&check, &reads, ctx.z.tip()?))
    }

    /// A split claimant's fill: claim it with the payer's kit (KITS) once the kit holds against
    /// our own view; its dispute record goes to our paid book, so we answer a challenge too.
    fn claim_with_payers_kit(&mut self, ctx: &Ctx, fill_id: U256, oid: B256, f: &Fill) -> Result<()> {
        self.amounts.insert(fill_id, f.amount);
        if let Some(h) = self.order_holds.remove(&oid) {
            self.gas_holds.insert(fill_id, h);
        }
        let k = self.replica.as_deref().and_then(|d| kit::read(d, fill_id)).or_else(|| kit::read(&kit::dir(), fill_id));
        let Some(k) = k else {
            if ctx.view(ctx.escrow, IEscrow::claimsClosedCall { fillId: fill_id })? {
                ctx.log(format!("fill #{fill_id}: claims closed with no kit from the payer"));
                self.fills.insert(fill_id, Stage::Dropped);
            } else {
                self.note_once(ctx, format!("kit-{fill_id}"), format!("fill #{fill_id}: waiting for the payer's claim kit"));
            }
            return Ok(());
        };
        if !kit_holds(ctx, &k)? {
            self.note_once(ctx, format!("kit-{fill_id}"), format!("fill #{fill_id}: the payer's kit doesn't hold against our view (yet)"));
            return Ok(());
        }
        if let Some(p) = k.dispute.as_ref().and_then(dispute::Paid::from_json) {
            self.record_paid(ctx, p);
        }
        let call = IEscrow::claimCall { fillId: fill_id, checkpointId: k.checkpoint_id, lane: k.lane, paymentTag: k.tag, data: k.data.clone() };
        let mut hold = self.gas_holds.get(&fill_id).copied().unwrap_or(0);
        let ok = ctx.send_from_hold(&format!("claim fill #{fill_id} with the payer's kit"), ctx.escrow, call, U256::ZERO, &mut hold);
        if let Some(h) = self.gas_holds.get_mut(&fill_id) {
            *h = hold;
        }
        if ok {
            ctx.note("claim", serde_json::json!({"fill": fill_id.to_string(), "lane": k.lane, "checkpoint": k.checkpoint_id, "split": true}));
            self.fills.insert(fill_id, Stage::Claimed);
        }
        Ok(())
    }

    /// The hot key's zZEC: its balance plus its escrow credit.
    fn hot_zzec(&self, ctx: &Ctx) -> Result<U256> {
        let me = ctx.evm.from;
        Ok(ctx.view(ctx.zzec, IToken::balanceOfCall(me))? + ctx.view(ctx.escrow, IEscrow::zzecCreditCall(me))?)
    }

    /// LP_FUND_CAP: the confirmed ZEC above the cap goes to OWNER_ZEC_ADDRESS, one sweep at a
    /// time (the next waits until the last is mined or expired).
    fn cap_sweep(&mut self, ctx: &Ctx) -> Result<()> {
        let Some(w) = self.wallet.as_mut() else { return Ok(()) };
        if self.limits.fund_cap == u64::MAX {
            return Ok(());
        }
        let tip = ctx.z.tip()?;
        // Never sweep coins that a stored, unmined fill payment spends (src/payrec.rs).
        w.lock_inputs(self.payrec.spent(tip));
        if let Some((txid, expiry)) = &self.cap_sweep {
            match cap_sweep_pending(&self.zsrc, txid, *expiry, tip) {
                Ok(true) => return Ok(()),
                Ok(false) => {}
                Err(e) => {
                    // A9a: an RPC error is not "gone": wait for an answer, never sweep again blind.
                    let msg = format!("cap sweep {}: no answer about it yet ({}); waiting", &txid[..txid.len().min(16)], short(&format!("{e:#}")));
                    let shape = note_shape(&msg);
                    if self.noted.get("cap-sweep-wait") != Some(&shape) {
                        ctx.log(&msg);
                        self.noted.insert("cap-sweep-wait".into(), shape);
                    }
                    return Ok(());
                }
            }
            self.cap_sweep = None;
        }
        let Some(x) = self.limits.excess(w.balance(&self.zsrc)?) else { return Ok(()) };
        let Some(dest) = &self.owner_zec else {
            let msg = format!("the wallet holds {x} zat above LP_FUND_CAP {} zat: set OWNER_ZEC_ADDRESS to sweep it, or withdraw it", self.limits.fund_cap);
            let shape = note_shape(&msg);
            if self.noted.get("cap") != Some(&shape) {
                ctx.log(&msg);
                self.noted.insert("cap".into(), shape);
            }
            return Ok(());
        };
        let expiry = tip + 40;
        let sent = match &dest.to {
            zwallet::SweepTo::Transparent(a) if *a == w.key.addr => anyhow::bail!("OWNER_ZEC_ADDRESS is this worker's own address"),
            zwallet::SweepTo::Transparent(a) => w.send(&self.zsrc, &[(*a, x)], None, expiry).map(|(txid, _fee)| txid),
            zwallet::SweepTo::Ironwood(raw) => {
                let to = Option::<orchard::Address>::from(orchard::Address::from_raw_address_bytes(raw)).context("OWNER_ZEC_ADDRESS: not a valid Ironwood receiver")?;
                w.send_ironwood(&self.zsrc, &to, x, &zwallet::empty_memo(), expiry).map(|s| s.tx.txid)
            }
        };
        match sent {
            Ok(txid) => {
                ctx.log(format!("swept {x} zat above LP_FUND_CAP to OWNER_ZEC_ADDRESS: tx {txid}"));
                ctx.note("cap-sweep", serde_json::json!({"zat": x}));
                self.cap_sweep = Some((txid, expiry));
            }
            Err(e) => match budget::is_dry_run(&e) {
                Some(d) => ctx.log(format!("dry  cap sweep: {}", d.0)),
                None => ctx.log(format!("fail cap sweep of {x} zat: {}", short(&e.to_string()))),
            },
        }
        Ok(())
    }

    /// LP_BENEFICIARY: zZEC on the hot key above its reserve goes there.
    fn zzec_sweep(&mut self, ctx: &Ctx) -> Result<()> {
        let Some(b) = self.beneficiary else { return Ok(()) };
        let have = ctx.view(ctx.zzec, IToken::balanceOfCall(ctx.evm.from))?;
        if let Some(x) = limits::zzec_excess(have, self.zzec_reserve, self.zzec_sweep_min) {
            ctx.try_send(&format!("send {x} tzat above the zZEC reserve to LP_BENEFICIARY {b}"), ctx.zzec, IToken::transferCall { to: b, amount: x }, U256::ZERO);
        }
        Ok(())
    }

    /// Auto-challenge: a claim on another fill citing a tag we paid is a replay of our payment
    /// (under the memo rule only our own fill's statement can be true). Watchers can't see that
    /// for a shielded payment, because they can't read the memo, so we challenge it ourselves,
    /// then slash it once both respond stages pass unanswered.
    fn guard(&mut self, ctx: &Ctx) -> Result<()> {
        let now = ctx.now()?;
        let tags: Vec<(U256, B256)> = self.book.claim_tags.iter().filter(|(id, t)| !self.closed.contains(id) && self.paid.is_replay(**id, t)).map(|(i, t)| (*i, *t)).collect();
        for (fill_id, tag) in tags {
            let f = ctx.fill(fill_id)?;
            if f.status != FILL_RESERVED || f.paymentTag != tag || f.claimStatus == CL_NONE {
                if self.replays.remove(&fill_id) {
                    ctx.log(format!("replay claim on fill #{fill_id} is over: fill {}", if f.status == FILL_SETTLED { "SETTLED" } else { "released (slashed or voided)" }));
                }
                self.closed.insert(fill_id);
                continue;
            }
            let ours = self.paid.fill_of(&tag).unwrap_or_default();
            if f.claimStatus == CL_CHALLENGED && f.challenger != ctx.evm.from && self.replays.insert(fill_id) {
                ctx.log(format!("claim on fill #{fill_id} cites our payment for fill #{ours} (replay); already challenged by {}", f.challenger));
            }
            let seat = open_seat(f.claimStatus == CL_PENDING, f.claimStatus == CL_CHALLENGED, f.challengerCommitted, f.challenger, ctx.evm.from, f.postedAt, self.window, f.challengedAt, self.w.respond, now);
            if let Some((takeover, until)) = seat {
                self.replays.insert(fill_id);
                // v0.11: commit → reveal, like the watcher (src/challenge.rs)
                let a = Action::challenge(ctx, challenge::Scope::Claim, fill_id, takeover, until, format!("challenge claim on fill #{fill_id}: it cites our payment for fill #{ours} (replay)"), self.ch_bond.value(ctx)?);
                ctx.try_send_batch(&commit_reveal(ctx, vec![a], now)?);
            } else if f.claimStatus == CL_CHALLENGED && f.challenger == ctx.evm.from && self.w.can_slash(f.challengedAt, now) {
                ctx.try_send(&format!("slash unanswered replay claim on fill #{fill_id}"), ctx.escrow, IEscrow::slashClaimCall { fillId: fill_id }, U256::ZERO);
            }
        }
        Ok(())
    }

    /// The auto-responder (W-1) for challenges on our own claims, as early as possible:
    /// - at once, publish the dispute response (for shielded lanes, with the opening) to the
    ///   dispute verifier: it is what lets the verifier attest the statement;
    /// - from the moment the statement is attested, answer on-chain ourselves (anyone may; the
    ///   answer earns the challenger's bond), in case the verifier's own answer doesn't land;
    /// - if stage 1 passes unanswered, publish the response again (the first may have been lost)
    ///   and keep answering through stage 2, which pays the same. Never before a challenge.
    fn answer(&mut self, ctx: &Ctx) -> Result<()> {
        let me = ctx.evm.from;
        let now = ctx.now()?;
        let mine: Vec<(U256, B256)> = self
            .book
            .claim_tags
            .iter()
            .filter(|(id, t)| matches!(self.fills.get(id), Some(Stage::Claimed)) && self.paid.get(t).is_some_and(|p| p.fill_id == **id))
            .map(|(i, t)| (*i, *t))
            .collect();
        for (fill_id, tag) in mine {
            let f = ctx.fill(fill_id)?;
            // Challenged and already answered (a prover can answer within a second, before this
            // round saw it open): tell the operator anyway, as "answered, no action needed"
            // (src/notify.rs; the same key as our own answer's alert, so sent once).
            if f.claimStatus == CL_PROVEN && self.book.challenged_by.contains_key(&fill_id) && f.paymentTag == tag {
                notify::respond_result(true, "claim on fill", fill_id.to_string(), ctx.evm.chain_id().unwrap_or(0), 0);
            }
            if (f.filler != me && !self.fallback.contains(&fill_id)) || !dispute::response_due(f.claimStatus) || f.paymentTag != tag || !self.w.can_answer(f.challengedAt, now) {
                continue;
            }
            let late = self.w.past_stage1(f.challengedAt, now);
            if !self.answered.contains(&fill_id) || (late && !self.republished.contains(&fill_id)) {
                let p = &self.response_of(self.paid.get(&tag).context("paid record")?, &f);
                match dispute::publish_response(self.chain, ctx.escrow, p, &|h| ctx.evm.sign_hash(h)) {
                    Ok(_) => {
                        let again = if self.answered.insert(fill_id) { "" } else { " again: stage 1 passed unanswered, stage 2 runs until its end and pays the same" };
                        ctx.log(format!("our claim on fill #{fill_id} was challenged: dispute response published{again} (lane {}{})", p.lane, if p.opening.is_some() { ", with the output opening" } else { "" }));
                        if late {
                            self.republished.insert(fill_id);
                        }
                    }
                    Err(e) => ctx.log(format!("fail publish dispute response for fill #{fill_id}: {}", short(&e.to_string()))),
                }
            }
            answer_claim(ctx, fill_id, &f, &self.w, Answer::Defend, true, &|| Ok(false))?;
        }
        Ok(())
    }

    /// Settles our claims once they are ready and their v0.08 queue slot is open (a queued
    /// claim is not stuck: src/queue.rs), and records the fill's margin in the journal.
    fn settle(&mut self, ctx: &Ctx) -> Result<()> {
        let now = ctx.now()?;
        let ids: Vec<U256> = self.fills.iter().filter(|(_, st)| matches!(st, Stage::Claimed)).map(|(id, _)| *id).collect();
        for fill_id in ids {
            let f = ctx.fill(fill_id)?;
            if !claim_ready(&f, now, self.window) {
                continue;
            }
            // E2f: challenged, answered and settled in one round, no `answer` step sees it: send
            // the "answered already" alert here (the same key as `answer`'s, so sent once).
            if settle_owes_answered_alert(&f) {
                notify::respond_result(true, "claim on fill", fill_id.to_string(), ctx.evm.chain_id().unwrap_or(0), 0);
            }
            match queue_wait(ctx, fill_id)? {
                queue::Wait::Open => {}
                w => {
                    self.note_once(ctx, format!("queue-{fill_id}"), format!("fill #{fill_id}: {}", queue::describe(w, zcash_block_secs())));
                    continue;
                }
            }
            let amounts = ctx.view(ctx.escrow, IEscrow::settlementAmountsCall { fillId: fill_id }).ok();
            let mut hold = self.gas_holds.get(&fill_id).copied().unwrap_or(0);
            let ok = ctx.send_from_hold(&format!("settle fill #{fill_id}"), ctx.escrow, IEscrow::finalizeClaimCall { fillId: fill_id }, U256::ZERO, &mut hold);
            if let Some(h) = self.gas_holds.get_mut(&fill_id) {
                *h = hold;
            }
            if ok && let Some(a) = amounts {
                let me = ctx.evm.from;
                let holder = ctx.view(ctx.escrow, IEscrow::payoutHolderCall { fillId: fill_id }).unwrap_or(me);
                // Our margin: what we are paid in zZEC minus the ZEC we paid (premium net of the
                // protocol fee); the executor fee if a fallback claim of ours paid one.
                let got = if holder == me { a.toHolder } else { U256::ZERO } + if self.fallback.contains(&fill_id) { a.toExecutor } else { U256::ZERO };
                let margin = got.saturating_to::<i128>() - if holder == me { f.amount.saturating_to::<i128>() } else { 0 };
                ctx.note("earn", serde_json::json!({"what": "fill", "fill": fill_id.to_string(), "zat": margin.to_string(), "premium": a.premium.to_string()}));
            }
        }
        self.fills.retain(|id, st| !matches!(st, Stage::Claimed | Stage::Handed { .. }) || ctx.fill(*id).is_ok_and(|f| f.status == FILL_RESERVED));
        self.amounts.retain(|id, _| self.fills.contains_key(id));
        Ok(())
    }

    /// Logs `msg` once per `key` (and again when the message changes).
    /// What an alert about one of our fills is about (numbers only).
    fn subject(&self, fill_id: U256) -> notify::Subject {
        notify::Subject { what: "fill", id: fill_id.to_string(), chain: self.chain }
    }

    fn note_once(&mut self, ctx: &Ctx, key: String, msg: String) {
        let shape = note_shape(&msg);
        if self.noted.get(&key) != Some(&shape) {
            ctx.log(&msg);
            self.noted.insert(key, shape);
        }
    }

    /// LP_SPONSOR: a reserve intent for `amount` of `oid`, executed by `sponsor` (or anyone), to
    /// the intent outbox. We pay once the sponsor's reservation names us as beneficiary.
    fn sign_reserve_intent(&mut self, ctx: &Ctx, oid: B256, amount: U256, bps: u16, sponsor: Address, now: u64) -> Result<()> {
        let me = ctx.evm.from;
        let r = ReserveIntent { orderId: oid, amount, beneficiary: me, premiumBps: bps };
        // The escrow refuses a fee above the fill's payout (FeeTooHigh): cap maxFee there, and
        // don't ask for a sponsor when the gas alone costs more than the fill pays.
        let cap = intent_fee_cap(ctx, oid, amount)?;
        let max_fee = match std::env::var("LP_INTENT_MAX_FEE_ZAT") {
            Ok(v) => v.parse::<u128>().context("LP_INTENT_MAX_FEE_ZAT")?.min(cap),
            Err(_) => {
                let share = ctx.view(ctx.escrow, IEscrow::premiumShareBpsCall {})?;
                let gas = 240_000 + intents::CLAIM_GAS + intents::FINALIZE_GAS;
                let (model, price) = (intents::FeeModel::from_env()?, ctx.evm.fees()?.1);
                let need = intents::suggest_max_fee(&model, gas, price, share, 0);
                if need > cap {
                    // Logged once per offer (the gas price moves every block).
                    self.note_once(ctx, format!("uneconomic-{oid}"), format!("skip offer {} for now: a sponsor's gas costs more than the fill pays ({cap} tzat; ZEC_PER_ETH, the gas price)", &oid.to_string()[..10]));
                    return Ok(());
                }
                intents::suggest_max_fee(&model, gas, price, share, intents::MAX_FEE_HEADROOM_BPS).min(cap)
            }
        };
        let ttl: u64 = env("INTENT_TTL", "600").parse()?;
        let nonce = self.nonces.next(|w| ctx.view(ctx.escrow, IEscrow::nonceBitmapCall { owner: me, word: w }))?;
        let i = intents::intent(U256::from(max_fee), sponsor, nonce, U256::from(now + ttl), intents::signer_rung()?);
        let mut e = intents::Envelope { chain: ctx.evm.chain_id()?, escrow: ctx.escrow, signer: me, action: intents::Action::Reserve(r), intent: i, sig: Default::default() };
        e.sig = ctx.sign_digest(e.digest())?.to_vec().into();
        // Stored before it is published: `pay` pays a sponsored fill only if this book has it.
        self.signed_intents.sign(oid, amount, now + ttl, now, sponsor, nonce).context("could not store the reserve intent; not publishing it")?;
        let path = intents::post(&intents::outbox(), &e)?;
        self.intent_orders.insert(oid, now + ttl);
        ctx.log(format!("reserve intent for {amount} tzat of offer {} (maxFee {max_fee} tzat, executor {sponsor}): {}", &oid.to_string()[..10], path.display()));
        ctx.note("intent", serde_json::json!({"kind": "reserve", "order": oid.to_string(), "amount": amount.to_string(), "maxFee": max_fee.to_string()}));
        Ok(())
    }

    /// Our sponsored fills (src/fallback.rs): claim them ourselves if the sponsor withholds past
    /// its head start, or replace its challenged claim after stage 1.
    fn fallback_watch(&mut self, ctx: &Ctx) -> Result<()> {
        let me = ctx.evm.from;
        let now = ctx.now()?;
        let handed: Vec<(U256, kit::ClaimKit)> = self.fills.iter().filter_map(|(id, st)| if let Stage::Handed { kit } = st { Some((*id, kit.clone())) } else { None }).collect();
        for (fill_id, kit) in handed {
            let f = ctx.fill(fill_id)?;
            let holder = ctx.view(ctx.escrow, IEscrow::payoutHolderCall { fillId: fill_id })?;
            let v = fallback::FillView {
                reserved: f.status == FILL_RESERVED,
                claim_status: f.claimStatus,
                sponsored: f.filler != f.beneficiary,
                ours: f.beneficiary == me,
                fronted: holder != f.beneficiary,
                fallback_done: self.fallback.contains(&fill_id) || self.book.fallbacks.contains_key(&fill_id),
                opens_at: ctx.view(ctx.escrow, IEscrowExt::fallbackOpensAtCall { fillId: fill_id })?.saturating_to(),
                challenged_at: f.challengedAt,
                claims_closed: f.claimStatus == CL_NONE && ctx.view(ctx.escrow, IEscrow::claimsClosedCall { fillId: fill_id })?,
            };
            let step = fallback::decide(&v, self.w.respond, now);
            match step {
                fallback::Step::Claim { replace } => {
                    if self.fallback_claim(ctx, fill_id, &f, &kit, replace)? {
                        self.fallback.insert(fill_id);
                        self.fills.insert(fill_id, Stage::Claimed);
                    }
                }
                fallback::Step::TooLate => {
                    ctx.log(format!("fill #{fill_id}: claims closed with no claim; the sponsor's bonds are forfeited at expiry"));
                    self.fills.insert(fill_id, Stage::Dropped);
                }
                s => self.note_once(ctx, format!("fb-{fill_id}"), format!("sponsored fill #{fill_id}: {s:?}")),
            }
        }
        Ok(())
    }

    /// Signs the fallback `ClaimIntent` for our kit and submits `claimWithSig` ourselves (fresh
    /// bonds, fee 0) when we hold the ETH bond and gas; otherwise posts it for an executor.
    fn fallback_claim(&mut self, ctx: &Ctx, fill_id: U256, f: &Fill, kit: &kit::ClaimKit, replace: bool) -> Result<bool> {
        let me = ctx.evm.from;
        let now = ctx.now()?;
        let c = ClaimIntent { fillId: fill_id, checkpointId: kit.checkpoint_id, lane: kit.lane, paymentTag: kit.tag, dataHash: kit.data_hash() };
        let gas_need = U256::from(400_000u64) * U256::from(ctx.evm.fees()?.1);
        let self_submit = ctx.evm.balance(me)? >= self.fill_bond + gas_need && ctx.can_bond(f.amount)?;
        let nonce = self.nonces.next(|w| ctx.view(ctx.escrow, IEscrow::nonceBitmapCall { owner: me, word: w }))?;
        let (executor, max_fee) = if self_submit {
            (me, 0u128)
        } else {
            let share = ctx.view(ctx.escrow, IEscrow::premiumShareBpsCall {})?;
            let cap = intent_fee_cap(ctx, f.orderId, f.amount)?;
            (Address::ZERO, intents::suggest_max_fee(&intents::FeeModel::from_env()?, 300_000 + intents::FINALIZE_GAS, ctx.evm.fees()?.1, share, intents::MAX_FEE_HEADROOM_BPS).min(cap))
        };
        let i = intents::intent(U256::from(max_fee), executor, nonce, U256::from(now + env("INTENT_TTL", "600").parse::<u64>()?), intents::signer_rung()?);
        let mut e = intents::Envelope { chain: ctx.evm.chain_id()?, escrow: ctx.escrow, signer: me, action: intents::Action::Claim { c, data: kit.data.clone() }, intent: i, sig: Default::default() };
        e.sig = ctx.sign_digest(e.digest())?.to_vec().into();
        let what = if replace { "replacing the sponsor's challenged claim (past stage 1)" } else { "the sponsor withheld past its head start" };
        if !self_submit {
            let path = intents::post(&intents::outbox(), &e)?;
            ctx.log(format!("fill #{fill_id}: {what}; fallback claim intent posted for an executor: {}", path.display()));
            ctx.note("intent", serde_json::json!({"kind": "claim", "fill": fill_id.to_string(), "maxFee": max_fee.to_string()}));
            return Ok(false);
        }
        let (data, value) = e.call(U256::ZERO, self.fill_bond);
        let ok = match ctx.evm.send(ctx.escrow, data, value) {
            Ok(_) => true,
            Err(err) => {
                ctx.log(format!("fail fallback claim on fill #{fill_id}: {}", short(&err.to_string())));
                false
            }
        };
        if ok {
            ctx.log(format!("ok   fallback claim on fill #{fill_id} ({what}): claimWithSig with fresh bonds"));
            ctx.note("fallback", serde_json::json!({"fill": fill_id.to_string(), "replace": replace}));
        }
        Ok(ok)
    }
}

#[cfg(feature = "zwallet")]
/// Why an open offer can't take a fill from us now, or None. `receivers`: we hold the files
/// that open its `recvRoot` (RECEIVERS, then RECEIVERS_ALSO).
fn order_unfillable(cancelled: bool, nothing_left: bool, next_leaf: u16, receivers: bool, root: B256) -> Option<String> {
    if cancelled {
        Some("cancelled".into())
    } else if nothing_left {
        Some("nothing left to fill".into())
    } else if usize::from(next_leaf) >= MAX_FILLS {
        Some(format!("all {MAX_FILLS} receivers used"))
    } else if !receivers {
        Some(format!(
            "no receivers file {root}.json in RECEIVERS ({}) nor RECEIVERS_ALSO ({}): can't pay it",
            Receivers::dir().display(),
            std::env::var("RECEIVERS_ALSO").unwrap_or_else(|_| "unset".into())
        ))
    } else {
        None
    }
}

#[cfg(feature = "zwallet")]
/// The catch-up line while the event scan is more than one poll behind the head, or None.
fn catchup_note(behind: u64, head: u64, at: u64, chunk: u64, chunks: u64) -> Option<String> {
    let per_poll = chunk.max(1).saturating_mul(chunks.max(1));
    (behind > per_poll).then(|| {
        format!(
            "catching up on events: at block {at} of head {head}, {behind} blocks behind (LOG_CHUNK {chunk}, up to {chunks} chunks a poll, about {} rounds); offers opened since are not seen yet",
            behind.div_ceil(per_poll.saturating_mul(2))
        )
    })
}

/// Do we have this order's receivers, on either lane?
#[cfg(feature = "zwallet")]
fn can_open(book: &Book, oid: &B256) -> bool {
    Receivers::of(book, oid).is_some() || book.orders.get(oid).is_some_and(|o| lanep::ShieldedReceivers::load(o.recvRoot).is_some())
}

/// A mined payment to `taddr` that carries `binding`, so a restarted LP never pays twice.
#[cfg(feature = "zwallet")]
fn find_payment(z: &Zcash, taddr: &str, binding: B256) -> Result<Option<String>> {
    let want = binding_script_hex(binding);
    for u in z.address_utxos(taddr)? {
        let Some(txid) = u["txid"].as_str() else { continue };
        let tx = z.raw_tx(txid)?;
        if tx["vout"].as_array().is_some_and(|o| o.iter().any(|o| o["scriptPubKey"]["hex"].as_str() == Some(want.as_str()))) {
            return Ok(Some(txid.to_string()));
        }
    }
    Ok(None)
}

/// Regtest faucet: pays `ZFUND_SPLIT` coins of `ZFUND_ZAT` from mature miner coinbase to each
/// named LP wallet (zebrad's regtest lets coinbase be spent to transparent outputs). Several
/// coins per LP so payments need not wait for change to be mined. A name that is a t-address
/// (`tm…`, e.g. a key file's `zaddr key PATH`) is paid directly.
#[cfg(feature = "zwallet")]
fn zfund(z: &Zcash, names: &[String]) -> Result<()> {
    require_regtest("zfund")?;
    let split: usize = env("ZFUND_SPLIT", "10").parse()?;
    let each: u64 = env("ZFUND_ZAT", "100000000").parse()?;
    let mut miner = zwallet::Wallet::new(miner_key(), zwallet::COINBASE_MATURITY);
    let mut pay = vec![];
    for n in names {
        let (addr, taddr) = match zwallet::decode_taddr(n) {
            Ok(a) if n.starts_with("tm") => (a, n.clone()),
            _ => {
                let k = lp_key(n);
                (k.addr, k.taddr)
            }
        };
        println!("fund {n}: {split} x {each} zat -> {taddr}");
        pay.extend(std::iter::repeat_n((addr, each), split));
    }
    let tip = z.tip()?;
    let (txid, _fee) = miner.send(z, &pay, None, tip + 20)?;
    println!("funding tx {txid}");
    Ok(())
}

/// The report's FRONTS line (infra/rehearsal/gate.py reads it): the fills whose payout a fronter
/// bought, where each ended, and how many of those settled a claim the audit judge rates false.
/// The last is a share of SAFETY's "false claims settled", shown apart so a front can never hide
/// one (a fronter must never let a false claim settle). Fronted fills whose settled claim the
/// report could not judge ([`Unjudged`]) are counted apart, in a suffix shown only when not 0.
#[derive(Default, Debug, PartialEq)]
struct Fronts {
    fronted: u32,
    settled: u32,
    released: u32,
    live: u32,
    false_settled: u32,
    unjudged_settled: u32,
}

impl Fronts {
    fn line(&self) -> String {
        format!(
            "FRONTS: fronted fills = {}, settled = {}, released = {}, live = {}, false claims settled on fronted fills = {}{}",
            self.fronted,
            self.settled,
            self.released,
            self.live,
            self.false_settled,
            count_if_any(", unjudged settled on fronted fills", self.unjudged_settled)
        )
    }
}

/// `"{label} = {n}"`, or nothing when `n` is 0: the unjudged counts only show when there are
/// some, so a report that judged every claim (a local chain, the audit view on) reads as before.
fn count_if_any(label: &str, n: u32) -> String {
    if n == 0 { String::new() } else { format!("{label} = {n}") }
}

/// The report's claim counts over the finished (settled or released) claims: SAFETY, LIVENESS,
/// REPLAYS, UNJUDGED and the LANE lines. A claim the report could not judge ([`Unjudged`]) is
/// counted apart: never as a false claim, never as an honest fill.
#[derive(Default, Debug, PartialEq)]
struct Tally {
    true_settled: u32,
    false_settled: u32,
    /// Every released claim: slashed, or voided because its tag settled another fill.
    slashed: u32,
    true_slashed: u32,
    replays: u32,
    replays_settled: u32,
    replays_released: u32,
    /// Per lane (index = lane): honest fills settled, false claims slashed or voided, replays
    /// slashed or voided, replays settled, unjudged settled, unjudged slashed or voided.
    per_lane: [[u32; 6]; 3],
    unjudged_settled: u32,
    unjudged_released: u32,
    /// Unjudged claims by why (settled or released).
    no_view: u32,
    source_down: u32,
    /// A weaker check than the audit, for the unjudged settled Lane P claims: never challenged,
    /// their tag cited by no other fill's claim, and their anchor and payment proof held.
    unjudged_quiet: u32,
}

impl Tally {
    /// One finished claim: `settled` (else released), the report's verdict, whether a watcher or
    /// LP ever challenged it, and whether another fill's claim cites its payment tag.
    fn add(&mut self, lane: u8, settled: bool, j: Judged, challenged: bool, dup_tag: bool) {
        let pl = &mut self.per_lane[(lane as usize).min(2)];
        let truth = match j {
            Judged::Honest => true,
            Judged::False => false,
            Judged::Unjudged(why) => {
                match why {
                    Unjudged::NoAuditView => self.no_view += 1,
                    Unjudged::SourceDown => self.source_down += 1,
                }
                if settled {
                    self.unjudged_settled += 1;
                    pl[4] += 1;
                    self.unjudged_quiet += (why == Unjudged::NoAuditView && !challenged && !dup_tag) as u32;
                } else {
                    self.unjudged_released += 1;
                    self.slashed += 1;
                    pl[5] += 1;
                }
                return;
            }
        };
        pl[0] += (truth && settled) as u32;
        pl[1] += (!truth && !settled) as u32;
        if !truth && dup_tag {
            self.replays += 1;
            self.replays_settled += settled as u32;
            self.replays_released += !settled as u32;
            pl[2] += !settled as u32;
            pl[3] += settled as u32;
        }
        if settled {
            self.true_settled += truth as u32;
            self.false_settled += !truth as u32;
        } else {
            self.true_slashed += truth as u32;
            self.slashed += 1;
        }
    }

    fn fills_settled(&self) -> u32 {
        self.true_settled + self.false_settled + self.unjudged_settled
    }

    /// SAFETY (with the checkpoint counts), LIVENESS, UNJUDGED (only when some), REPLAYS.
    fn lines(&self, false_final: u32, true_rejected: u32, chain: u64) -> Vec<String> {
        let unjudged = self.unjudged_settled + self.unjudged_released > 0;
        let mut out = vec![format!(
            "SAFETY: forged checkpoints finalized = {false_final}, honest checkpoints slashed = {true_rejected}, false claims settled = {}, honest fills slashed = {}{}",
            self.false_settled,
            self.true_slashed,
            if unjudged {
                format!(
                    " (judged claims only; unjudged settled = {}, unjudged slashed or voided = {})",
                    self.unjudged_settled, self.unjudged_released
                )
            } else {
                String::new()
            }
        )];
        out.push(format!("LIVENESS: honest fills settled = {}{}", self.true_settled, count_if_any(", unjudged settled", self.unjudged_settled)));
        if unjudged {
            let why = if self.no_view > 0 {
                format!(" (no opening found, and the test-only audit view that holds them is refused on chain {chain})")
            } else {
                String::new()
            };
            out.push(format!(
                "UNJUDGED: settled = {}, slashed or voided = {}; Lane P memo unread = {}{why}, Zcash source error = {}; weaker check, not the audit: settled, never challenged, tag cited by no other claim, anchor and payment proof valid on our Zcash chain = {}",
                self.unjudged_settled, self.unjudged_released, self.no_view, self.source_down, self.unjudged_quiet
            ));
        }
        out.push(format!(
            "REPLAYS (false claims citing a payment another fill claimed): {} finished, settled = {}, slashed or voided = {}",
            self.replays, self.replays_settled, self.replays_released
        ));
        out
    }

    /// The LANE lines (T and P).
    fn lane_lines(&self) -> Vec<String> {
        self.per_lane
            .iter()
            .enumerate()
            .take(2)
            .map(|(lane, l)| {
                format!(
                    "LANE {}: honest fills settled = {}, false claims slashed or voided = {}, replays slashed or voided = {}, replays settled = {}{}",
                    lane_name(lane as u8),
                    l[0],
                    l[1],
                    l[2],
                    l[3],
                    if l[4] + l[5] > 0 { format!(", unjudged settled = {}, unjudged slashed or voided = {}", l[4], l[5]) } else { String::new() }
                )
            })
            .collect()
    }
}

/// The report's FRONTS SETTLED line: the fronted fills that settled on chain (the escrow's
/// `FillSettled`), by id, so the rehearsal's result shows a front settling, not only a count.
/// At most 20 ids; the count says how many more.
fn fronts_settled_line(ids: &[U256]) -> String {
    let shown: Vec<String> = ids.iter().take(20).map(|id| format!("#{id}")).collect();
    let more = if ids.len() > 20 { format!(" (and {} more)", ids.len() - 20) } else { String::new() };
    format!("FRONTS SETTLED ON CHAIN: {}{more}", if shown.is_empty() { "none".to_string() } else { shown.join(" ") })
}

/// The report's SPONSORED line (checklist gap 15; infra/rehearsal/gate.py reads it): the fills a
/// sponsor reserved for another key (`FillReserved` with filler != beneficiary: the executor's
/// reserve intents, the web app's visitors), those a fronter bought, and where each unfronted
/// one ended. An unfronted visitor fill settles through the normal claim path (the executor
/// claims with the visitor's kit, and its payer record is in the audit view); it is judged by the
/// same audit truth as SAFETY, and the last count is a share of SAFETY's "false claims settled",
/// shown apart so a visitor's fill can never hide one. Unfronted settled claims the report could
/// not judge ([`Unjudged`]) are counted apart, in a suffix shown only when not 0.
#[derive(Default, Debug, PartialEq)]
struct Sponsored {
    sponsored: u32,
    fronted: u32,
    settled: u32,
    released: u32,
    live: u32,
    false_settled: u32,
    unjudged_settled: u32,
}

impl Sponsored {
    /// One sponsored fill: fronted (counted in FRONTS too), or where it ended; `judged` is the
    /// audit's verdict on its claim when it has one.
    fn add(&mut self, fronted: bool, status: u8, judged: Option<Judged>) {
        self.sponsored += 1;
        if fronted {
            self.fronted += 1;
            return;
        }
        match status {
            FILL_SETTLED => {
                self.settled += 1;
                self.false_settled += (judged == Some(Judged::False)) as u32;
                self.unjudged_settled += matches!(judged, Some(Judged::Unjudged(_))) as u32;
            }
            FILL_RELEASED => self.released += 1,
            _ => self.live += 1,
        }
    }

    fn line(&self) -> String {
        format!(
            "SPONSORED: fills reserved for another key = {}, fronted = {}, settled without a front = {}, released = {}, never settled = {}, false claims settled without a front = {}{}",
            self.sponsored,
            self.fronted,
            self.settled,
            self.released,
            self.live,
            self.false_settled,
            count_if_any(", unjudged settled without a front", self.unjudged_settled)
        )
    }
}

fn report(ctx: &Ctx) -> Result<()> {
    // L-28b: the test-only audit view (src/auditview.rs) is refused off the local chain ids.
    auditview::dir(ctx.evm.chain_id()?)?;
    let mut book = Book::default();
    let head = ctx.evm.block_number()?;
    book.ingest(&logs_range(ctx, ctx.lc(), ctx.start_block, head)?);
    book.ingest(&logs_range(ctx, ctx.escrow, ctx.start_block, head)?);
    let names = ["None", "Pending", "Challenged", "Proven", "Final", "Rejected", "Stale"];
    let mut cps: BTreeMap<&str, u32> = BTreeMap::new();
    let (mut false_final, mut true_rejected) = (0u32, 0u32);
    for &id in &book.checkpoints {
        let c = ctx.cp(id)?;
        *cps.entry(names[c.status as usize]).or_default() += 1;
        if c.status == CP_FINAL || c.status == CP_REJECTED {
            // The whole statement: block, root, chain work and time bound (a final checkpoint's
            // depth headers are all mined by now).
            let truth = cp_verdict(ctx, id)? == Verdict::True;
            false_final += (c.status == CP_FINAL && !truth) as u32;
            true_rejected += (c.status == CP_REJECTED && truth) as u32;
        }
    }
    let fill_names = ["None", "Reserved", "Settled", "Released"];
    let claim_names = ["None", "Pending", "Challenged", "Proven"];
    let (mut fills, mut active_claims): (BTreeMap<&str, u32>, BTreeMap<&str, u32>) = Default::default();
    let mut tally = Tally::default();
    // Replays: false claims citing a payment tag that another fill's claim also cites.
    let mut by_tag: BTreeMap<B256, u32> = BTreeMap::new();
    for t in book.claim_tags.values() {
        *by_tag.entry(*t).or_default() += 1;
    }
    let mut fronts = Fronts::default();
    let mut fronts_settled: Vec<U256> = Vec::new();
    let mut sponsored = Sponsored::default();
    for fill_id in book.fills.keys() {
        let f = ctx.fill(*fill_id)?;
        *fills.entry(fill_names[f.status as usize]).or_default() += 1;
        let fronted = book.fronted.contains_key(fill_id);
        if fronted {
            fronts.fronted += 1;
            fronts.settled += (f.status == FILL_SETTLED) as u32;
            fronts.released += (f.status == FILL_RELEASED) as u32;
            fronts.live += (f.status == FILL_RESERVED) as u32;
            if f.status == FILL_SETTLED {
                fronts_settled.push(*fill_id);
            }
        }
        if f.claimStatus != CL_NONE {
            *active_claims.entry(claim_names[f.claimStatus as usize]).or_default() += 1;
        }
        let sponsored_fill = book.parties.get(fill_id).is_some_and(|(filler, beneficiary)| filler != beneficiary);
        // A released fill with a claim had that claim slashed, or voided because its payment tag
        // settled another fill (an abandoned fill never claimed). Either way a true one is a loss.
        let Some((lane, data)) = book.claims.get(fill_id) else {
            if sponsored_fill {
                sponsored.add(fronted, f.status, None);
            }
            continue;
        };
        if f.status != FILL_SETTLED && f.status != FILL_RELEASED && sponsored_fill {
            sponsored.add(fronted, f.status, None);
        }
        if f.status == FILL_SETTLED || f.status == FILL_RELEASED {
            let judged = claim_audit(ctx, *fill_id, *lane, data)?;
            if sponsored_fill {
                sponsored.add(fronted, f.status, Some(judged));
            }
            let settled = f.status == FILL_SETTLED;
            let dup_tag = book.claim_tags.get(fill_id).is_some_and(|t| by_tag[t] > 1);
            tally.add(*lane, settled, judged, book.challenged_by.contains_key(fill_id), dup_tag);
            if settled && fronted {
                fronts.false_settled += (judged == Judged::False) as u32;
                fronts.unjudged_settled += matches!(judged, Judged::Unjudged(_)) as u32;
            }
        }
    }
    let chain = ctx.evm.chain_id()?;
    let z_tip = ctx.z.tip()?;
    let lc_tip = ctx.view(ctx.lc(), ILightClient::tipHeightCall {})?;
    println!(
        "chain {chain} | zcash tip {z_tip} | lc tip {lc_tip} (lag {}) | header pool {} tzat | locked {} tzat",
        z_tip.saturating_sub(lc_tip),
        ctx.view(ctx.lc(), ILightClient::poolCall {})?,
        ctx.view(ctx.escrow, IEscrow::totalLockedCall {})?,
    );
    println!("  checkpoints {cps:?}");
    println!("  offers {} | fills {fills:?} | claims posted {} | active claims {active_claims:?}", book.orders.len(), book.claims.len());
    println!("  fills settled = {} | claims slashed = {}", tally.fills_settled(), tally.slashed);
    for l in tally.lines(false_final, true_rejected, chain) {
        println!("  {l}");
    }
    println!("  {}", fronts.line());
    println!("  {}", fronts_settled_line(&fronts_settled));
    println!("  {}", sponsored.line());
    for l in tally.lane_lines() {
        println!("  {l}");
    }
    Ok(())
}

/// The ETH and tzZEC balances of the hot key (installer: "is it funded yet?").
fn balance(ctx: &Ctx) -> Result<()> {
    let eth = ctx.evm.balance(ctx.evm.from)?;
    let z = ctx.view(ctx.zzec, IToken::balanceOfCall(ctx.evm.from))?;
    println!("{} eth_wei={eth} tzzec_tzat={z}", ctx.evm.from);
    Ok(())
}

/// One TestZZEC.faucet() call from the hot key.
fn faucet(ctx: &Ctx) -> Result<()> {
    anyhow::ensure!(ctx.try_send("faucet tzZEC", ctx.zzec, IToken::faucetCall {}, U256::ZERO), "faucet call failed (cooldown, no gas, or dry-run)");
    Ok(())
}

/// Balances the faucet thread checks: the hot key's ETH and tzZEC, and (lp role, `zwallet`
/// builds) the LP wallet's ZEC. The thread gets its own read-only RPC client.
fn faucet_probe(ctx: &Ctx, role: &str) -> Result<faucet::Probe> {
    let evm = rpc::Evm::new(ctx.evm.url.clone(), Signer::ReadOnly(ctx.evm.from))?;
    let (me, zzec) = (ctx.evm.from, ctx.zzec);
    #[cfg(feature = "zwallet")]
    let mut zw = if role == "lp" && std::env::var("FAUCET_ZEC_UA").is_ok() { Some(lp_wallet(ctx)?) } else { None };
    #[cfg(not(feature = "zwallet"))]
    let _ = role;
    Ok(Box::new(move || {
        let tz = IToken::balanceOfCall::abi_decode_returns(&evm.call(zzec, IToken::balanceOfCall(me).abi_encode())?)?;
        #[cfg(feature = "zwallet")]
        let zec = match zw.as_mut() {
            Some((w, z)) => Some(w.balance(z)?),
            None => None,
        };
        #[cfg(not(feature = "zwallet"))]
        let zec = None;
        Ok(faucet::Balances { eth: Some(evm.balance(me)?), tzzec: Some(tz), zec })
    }))
}

/// `faucet-claim evm|zec`: one claim now, whatever the balances.
fn faucet_claim_once(ctx: &Ctx, kind: &str) -> Result<()> {
    let f = faucet::Faucet::from_env("light")?.context("set FAUCET_URL")?;
    f.redeem_once()?;
    let (k, to) = match kind {
        "evm" => (p00r_faucet::proto::Kind::Evm, format!("{:#x}", ctx.evm.from)),
        "zec" => (p00r_faucet::proto::Kind::Zec, std::env::var("FAUCET_ZEC_UA").context("set FAUCET_ZEC_UA (a unified address with an Orchard receiver)")?),
        _ => anyhow::bail!("usage: faucet-claim evm|zec"),
    };
    ctx.log(format!("faucet: claiming {kind} (proof of work, a few minutes)"));
    let r = f.claim(k, &to).map_err(|e| anyhow::anyhow!("{e}"))?;
    ctx.log(format!("faucet: {kind} payout sent ({} transaction(s))", r.txids.len()));
    Ok(())
}

pub(crate) fn run_role(role: &str, ctx: &Ctx) -> Result<()> {
    match role {
        "miner" => miner(ctx),
        "poster" => poster(ctx),
        "watcher" => watcher(ctx),
        "prover" => prover(ctx),
        "adversary" => adversary(ctx),
        "user" => user(ctx),
        #[cfg(feature = "zwallet")]
        "lp" => lp(ctx),
        #[cfg(not(feature = "zwallet"))]
        "lp" => anyhow::bail!("this build has no Zcash wallet: the lp role needs the `zwallet` feature"),
        "report" => report(ctx),
        "balance" => balance(ctx),
        "faucet" => faucet(ctx),
        "executor" => executor::run(ctx),
        "fronter" => fronter::run(ctx),
        r => anyhow::bail!("unknown role {r} (p00r-worker help)"),
    }
}

/// Roles that run until stopped (they may send alerts, src/notify.rs).
fn long_running(role: &str) -> bool {
    matches!(role, "miner" | "poster" | "watcher" | "prover" | "adversary" | "user" | "lp" | "house" | "mine" | "executor" | "fronter" | "pool-relayer" | "fold-keeper" | "swap-desk" | "maker" | "gpu-broker" | "names-resolver" | "names-sweeper" | "front-watcher")
}

/// What a command may do with its worker's data directory (src/datalock.rs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Access {
    /// A long-running role: it holds the directory's lock for its whole life and refuses to
    /// start while another process holds it.
    Owner,
    /// A one-shot whose only local write is a journal record (`open`, `intent`, `front-offer`):
    /// it takes the lock when it is free; beside a running worker it works without the record.
    Guest,
    /// Every other command: it reads, and never appends to the journal.
    Reader,
}

static ACCESS: std::sync::OnceLock<Access> = std::sync::OnceLock::new();

impl Access {
    fn of(role: &str) -> Self {
        match role {
            // `keyd` with KEYD_VERIFY=1 is the paying half of an LP.
            r if long_running(r) || r == "keyd" => Access::Owner,
            "open" | "intent" | "front-offer" => Access::Guest,
            _ => Access::Reader,
        }
    }

    /// The running command's access (a reader until `real_main` has set it).
    fn current() -> Self {
        ACCESS.get().copied().unwrap_or(Access::Reader)
    }

    /// Takes the lock on `dir` as this access allows; whether the journal may be written.
    /// An owner waits up to 5 s for a predecessor that is still exiting (a restart).
    fn take(self, dir: &std::path::Path, log: impl Fn(String)) -> Result<bool> {
        use datalock::Refused;
        let unlocked = |e: Refused| log(format!("WARNING {e}: running without the lock, as before it existed; set LP_DATA to a directory this worker can write"));
        match self {
            Access::Reader => Ok(false),
            Access::Guest => match datalock::hold(dir) {
                Ok(()) => Ok(true),
                Err(Refused::Busy { .. }) => {
                    log("a worker is running on this data directory: this command adds no journal record (the worker's journal stays whole)".into());
                    Ok(false)
                }
                Err(e) => {
                    unlocked(e);
                    Ok(true)
                }
            },
            Access::Owner => {
                let mut tries = 0;
                loop {
                    match datalock::hold(dir) {
                        Ok(()) => return Ok(true),
                        Err(Refused::Busy { .. }) if tries < 10 => {
                            tries += 1;
                            std::thread::sleep(Duration::from_millis(500));
                        }
                        Err(e @ Refused::Busy { .. }) => return Err(anyhow::Error::from(e).context("refusing to start")),
                        Err(e) => {
                            unlocked(e);
                            return Ok(true);
                        }
                    }
                }
            }
        }
    }
}

/// Roles that run once and exit; errors are final, not retried.
/// `fronter-report [--json] [--since UNIX_SECS]` (src/fronterkit.rs): this worker's journal,
/// read only; the route of records written before the kit is the chain's (FRONT_ROUTE).
fn fronter_report(ctx: &Ctx, args: &[String]) -> Result<()> {
    let usage = "usage: fronter-report [--json] [--since UNIX_SECS]";
    let (mut json_out, mut since) = (false, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--json" => json_out = true,
            "--since" => since = Some(it.next().context(usage)?.parse::<u64>().context("--since UNIX_SECS")?),
            o => anyhow::bail!("{usage} (got {o})"),
        }
    }
    let j = ctx.journal.as_ref().context("the journal is off (JOURNAL=off): nothing to report")?;
    let records = journal::Journal::read_all(j.path(), &ctx.sealer("journal"))?;
    let route = std::env::var("FRONT_ROUTE").ok().filter(|r| !r.trim().is_empty()).unwrap_or_else(|| rates::bridge_route(ctx.evm.chain_id().unwrap_or(0)).to_string());
    let capital = std::env::var("FRONT_CAPITAL_ZAT").ok().filter(|c| !c.trim().is_empty()).map(|c| c.trim().parse::<u128>()).transpose().context("FRONT_CAPITAL_ZAT")?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
    let r = fronterkit::report(&records, now, since, &route, capital);
    if json_out {
        println!("{}", r.json());
    } else {
        print!("{}", r.text());
    }
    Ok(())
}

fn one_shot(role: &str) -> bool {
    matches!(role, "report" | "balance" | "faucet")
}

/// Say how traffic leaves the box, and warn about endpoints a Nym exit will refuse. Hosts are
/// never printed.
fn check_network(mode: net::Mode) {
    match mode {
        net::Mode::Direct => {
            if cfg!(feature = "privacy") {
                log_line("net", "WARNING PRIVACY=off: every endpoint sees this machine's IP (ALLOW_CLEARNET=1)");
            }
            return;
        }
        net::Mode::Proxy => log_line("net", "all HTTP/JSON-RPC traffic goes through SOCKS_PROXY (proxy-side DNS)"),
        net::Mode::Embedded { mixnet } => log_line(
            "net",
            if mixnet {
                "private routing: reads over Tor, sends over the Nym mixnet (on demand; Tor if unreachable); local endpoints direct"
            } else {
                "private routing: reads and sends over Tor (PRIVACY=tor); local endpoints direct"
            },
        ),
    }
    let vars = ["EVM_RPC", "ZEBRA_RPC", "ZCASH_WALLET_RPC", "FAUCET_URL", "REGISTRY_RPC", "POOL_URL"];
    let set: Vec<(&str, String)> = vars.iter().filter_map(|k| std::env::var(k).ok().map(|v| (*k, v))).collect();
    let mut pairs: Vec<(&str, &str)> = set.iter().map(|(k, v)| (*k, v.as_str())).collect();
    #[cfg(feature = "privacy")]
    if matches!(mode, net::Mode::Embedded { .. }) {
        // The bridge connects to local endpoints directly: no exit policy applies.
        pairs.retain(|(_, u)| !u.parse::<ureq::http::Uri>().ok().and_then(|u| u.host().map(privacy::is_local)).unwrap_or(false));
    }
    for w in net::check_endpoints(&pairs) {
        log_line("net", &format!("WARNING {w}"));
    }
}

/// `premium AMOUNT_ZAT BPS`: the split of a premium at this deployment's parameters, and the
/// app's warning level.
fn premium_cli(ctx: &Ctx, args: &[String]) -> Result<()> {
    let amount: u128 = args.first().context("usage: premium AMOUNT_ZAT BPS")?.parse().context("AMOUNT_ZAT")?;
    let bps: u16 = args.get(1).context("usage: premium AMOUNT_ZAT BPS")?.parse().context("BPS")?;
    let share = ctx.view(ctx.escrow, IEscrow::premiumShareBpsCall {})?;
    let max = ctx.view(ctx.escrow, IEscrow::maxPremiumBpsCall {})?;
    let cap_a = reward_cap(ctx)?;
    let q = premium::quote(amount, bps, share, 0, true, cap_a);
    println!("{}", premium::describe(&q, share));
    println!("a direction-0 fill of {amount} zat takes {} zat from the offer", q.gross);
    let d = premium::wallet_default()?;
    let market = std::env::var("LP_QUOTES").ok().and_then(|dir| premium::market_bps(&premium::read_quotes(dir.as_ref()), amount, ctx.now().unwrap_or(0), env("QUOTE_MAX_AGE", "30").parse().unwrap_or(30)));
    let default = premium::market_default(market.map(|m| m.0), d, max);
    println!(
        "caps: A (shared, counted for points, front spread) {cap_a} bps, B (largest premium) {max} bps; wallet default {default} bps ({})",
        match market {
            Some((m, n)) => format!("market-aware: market {m} bps from {n} LP quotes + 50, at least {d}"),
            None => format!("static D {d}: no live LP quotes"),
        }
    );
    match premium::gate(bps, default, max, false, false) {
        Ok(None) => println!("level: ok"),
        Ok(Some(w)) => println!("level: {w}"),
        Err(e) => println!("level: {e}"),
    }
    Ok(())
}

/// `open AMOUNT_ZAT [--premium-bps B|market] [--yes] [--override] [--gasless] [--lane T|P] [--ttl S]`:
/// one order. Above the (market-aware) wallet default it needs `--override` (PREMIUM_OVERRIDE=1).
fn open_cli(ctx: &Ctx, args: &[String]) -> Result<()> {
    let flag = |k: &str| args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).cloned();
    let has = |k: &str| args.iter().any(|a| a == k);
    let amount: u64 = args.first().context("usage: open AMOUNT_ZAT [--premium-bps B] [--yes] [--gasless] [--lane T|P]")?.parse().context("AMOUNT_ZAT")?;
    let max = ctx.view(ctx.escrow, IEscrow::maxPremiumBpsCall {})?;
    let share = ctx.view(ctx.escrow, IEscrow::premiumShareBpsCall {})?;
    let d = premium::wallet_default()?;
    let market = std::env::var("LP_QUOTES").ok().and_then(|dir| premium::market_bps(&premium::read_quotes(dir.as_ref()), amount as u128, ctx.now().unwrap_or(0), env("QUOTE_MAX_AGE", "30").parse().unwrap_or(30)));
    let default = premium::market_default(market.map(|m| m.0), d, max);
    let bps: u16 = match flag("--premium-bps").as_deref() {
        Some("market") => default,
        Some(b) => b.parse().context("--premium-bps")?,
        None => 0,
    };
    println!("{}", premium::describe(&premium::quote(amount as u128, bps, share, 0, true, reward_cap(ctx)?), share));
    if let Some((m, n)) = market {
        println!("market-aware default {default} bps (market {m} bps from {n} LP quotes; wallet default {d}, cap B {max})");
    }
    let overridden = has("--override") || env("PREMIUM_OVERRIDE", "0") == "1";
    let mut confirmed = has("--yes") || env("PREMIUM_CONFIRM", "0") == "1";
    if !confirmed && !overridden && premium::level(bps, default, max) == premium::Level::Confirm && std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        print!("premium {}.{:02}% is at least 3% above 1:1. Type yes to confirm: ", bps / 100, bps % 100);
        std::io::Write::flush(&mut std::io::stdout())?;
        let mut line = String::new();
        std::io::BufRead::read_line(&mut std::io::stdin().lock(), &mut line)?;
        confirmed = line.trim() == "yes";
    }
    match premium::gate(bps, default, max, confirmed, overridden) {
        Ok(Some(w)) => println!("{w}"),
        Ok(None) => {}
        Err(e) => anyhow::bail!("{e}"),
    }
    let now = ctx.now()?;
    let o = Order {
        direction: 0,
        locker: ctx.evm.from,
        taker: Address::ZERO,
        amount: U256::from(amount),
        minFill: U256::from(amount.div_ceil(256).max(amount / 4).max(1)),
        recvRoot: new_receiver(ctx, flag("--lane").is_some_and(|l| l == "P" || l == "p"))?,
        expiry: now + flag("--ttl").unwrap_or_else(|| "3600".into()).parse::<u64>()?,
        nonce: U256::from(now * 1000 + 1),
        agent: Address::ZERO,
    };
    if has("--gasless") {
        let p = executor::sign_open(ctx, &mut intents::NonceBook::open(&ctx.name)?, o, intents::fixed(bps), now)?;
        println!("gasless open intent posted: {}", p.display());
        return Ok(());
    }
    ctx.try_send("approve escrow", ctx.zzec, IToken::approveCall { spender: ctx.escrow, amount: U256::MAX }, U256::ZERO);
    let ok = if bps > 0 { ctx.try_send(&format!("open {} tzZEC at {bps} bps", tzzec(amount)), ctx.escrow, IEscrowExt::openWithPremiumCall { o, p: intents::fixed(bps) }, U256::ZERO) } else { ctx.try_send(&format!("open {} tzZEC", tzzec(amount)), ctx.escrow, IEscrow::openCall { o }, U256::ZERO) };
    anyhow::ensure!(ok, "open failed");
    ctx.note("open", serde_json::json!({"zat": amount.to_string(), "premiumBps": bps}));
    Ok(())
}

/// Where a role's sweep sends its credits: `PAYOUT`, or this key when it is unset, empty or the
/// zero address (the contracts refuse a withdrawal to 0x0, so a zero PAYOUT would retry forever).
fn payout_to(var: Option<&str>, me: Address) -> Result<Address> {
    match var.map(str::trim) {
        None | Some("") => Ok(me),
        Some(a) => {
            let a: Address = a.parse().context("PAYOUT must be a 0x address")?;
            Ok(if a == Address::ZERO { me } else { a })
        }
    }
}

fn main() {
    if let Err(e) = real_main() {
        eprintln!("error: {}", net::redact(&format!("{e:#}")));
        std::process::exit(1);
    }
}

const HELP: &str = "p00r-worker ROLE [ARGS]   (env: STATE, EVM_RPC, ZEBRA_RPC, KEYSTORE, ...; see the crate docs)

long-running roles:
  poster | watcher | prover | lp | user | adversary | miner | house | mine
  executor     submit users' gasless intents for their zZEC fee (refuses unprofitable ones)
  fronter      buy live fills' payouts from signed front offers (FRONT_OFFERS)
  pool-relayer the demo's shielded pool: relay visitors' transact / depositFor for their in-pool fee,
               and send the 1,000 pUSD claim after a completed round trip (POOLRELAY_*; src/poolrelay.rs)
  fold-keeper  fold the demo pool while notes wait, on its own key (FOLD_*, POOLRELAY_POOLS)
  names-resolver  p00rnames: answer pay-by-name requests with the name's private receivers and hand out
               one-time 0x receivers of delegated names; never spends (RESOLVER_*; src/nameresolver.rs)
  names-sweeper   p00rnames: sweep funded one-time 0x receivers into the owner's p00l note for
               the receiver's fee, rate-limited, on a gas budget (SWEEPER_*, BUDGET_*; src/namesweep.rs)
  front-watcher   the next multichain version's house watcher (RF-01): checks every fronted root
               against the source's pushes and writes off one the source never pushed or pushed
               otherwise within the 2 h claim age; proves its own copy of every push on the OP
               portal and relays it; alarms, sweeps; keystore only, on a gas budget
               (FRONT_WATCH_*, BUDGET_*; src/front_watch.rs). `front-watcher --dry` reads
               only and prints what it would send; `front-watcher --dry prove L2_TX` builds
               and simulates one withdrawal's prove
  swap-desk    the demo's S0 swap desk (test networks only): quote a pair from feeds, take A by
               private transfer, pay B back by private transfer (SWAPDESK_*; src/swapdesk.rs)
  maker        an automatic RFQ maker in the p00l (test networks only): the desk's protocol, 30 s
               quotes around the reference price (REFPRICE_*), an accept list with inventory
               bounds, skew and a largest quote (MAKER_*); halts with the reference (src/maker.rs)
  gpu-broker   (feature `gpu-broker`) rent GPUs on demand for public-input jobs only, verify
               locally, always cancel; loopback status and pause (GPU_BROKER_*; src/gpubroker.rs)
one-shots:
  --features | --version       this build's version and compiled features, one line; at start, lp, house
                               with lp, and executor with INTENT_LISTEN/RECEIVERS log one FATAL-CONFIG line
                               and exit 78 in a build without `zwallet` (ALLOW_NO_ZWALLET=1: executor anyway)
  status                      roles, pending fills, queue positions, bonds at risk, earnings
  maker-score-sim [SEED]       the maker rewards measure's gaming scenarios, simulated (phase 1, unpaid)
  report | balance | faucet    protocol state; hot-key balances; the test zZEC faucet
  premium AMOUNT_ZAT BPS       quote a premium: LP part, protocol share, caps A/B, wallet default, level
  open AMOUNT_ZAT [--premium-bps B|market] [--yes] [--override] [--gasless] [--lane T|P]   open one order
  burn-info | burn AMOUNT_ZAT 0xRECIPIENT [NONCE] | mint-claim TXID AMOUNT_ZAT 0xRECIPIENT NONCE
  burn-scan [FROM_HEIGHT] | mint-check ID        proof-of-burn (BurnMint at STATE key burnMint), JSON
  burn-address 0xDOMAIN        the burn address + burnRecvRoot of a burnDomain, JSON (no state)
  intent withdraw --to 0x.. [--amount Z] [--max-fee Z] [--executor 0x..]  |  intent cancel NONCE..
  front-offer FILL MIN_OUT_ZAT [--fronter 0x..] [--ttl S] [--kit PATH]   sell a payout
  front-quote FILL  |  front-cancel NONCE..  |  front-revoke (the escrow's zZEC allowance back to 0)
  fronter-check CONFIG [--env CHAIN]   the fronter kit's pre-start check: keystore, rates within [floor,
                               house ceiling], caps, capital, RPCs and chain ids, own zebrad on mainnet,
                               memory, disk, the proof window (root fronters); one JSON line a check, exit 1
                               on a failure; --env CHAIN prints that chain's unit variables once all pass
  fronter-report [--json] [--since UNIX_SECS]   the fronter's P&L from its journal (fees
                               only): fronts, fees in zat and bps, losses, gas, capital locked, yield, per route
  bench [--quick] | bench mine|rtt|poll|probe|privacy ..   device measurements (sim/devices), JSON
  rpc-pipe                     read-only JSON-RPC over the private route only, JSON lines on stdin and stdout
                               (tools/rpc/probe.py tor: public RPCs measured the way the worker reaches them)
  keygen PATH | address | zkeygen PATH [--birthday H] | zaddr .. | zfund .. | chainwork H | sweep-gas --to 0x..
  keystore-upgrade [PATH]      PQ5: add the store secret to an older keystore (same hot key and address; idempotent)
  swap-seed PATH               the swap desk's pool seed, encrypted like a hot key (SWAPDESK_SEED_KEYSTORE)
  zwords PATH --confirm        the Zcash key's 24 words + birthday, once (anyone who sees them can spend)
  zbalance | zsweep --to ADDR [--dry-run]   the Zcash key's ZEC; send all of it minus the ZIP 317 fee
  drain [--until-reboot | --off | --status]   stop reserving, finish what is in flight (DRAIN_FILE)
  keyd                         the key agent: the float key in locked memory, with its lease (KEYD_SOCKET);
                               KEYD_LEASE_MODE, KEYD_REBOOT_RULE, KEYD_TRIP_WIPES, KEYD_VERIFY (src/keyd.rs)
  reboot-notice                the drained-reboot gate's last step: lets the client re-unlock by itself (R4)
  sshwatch [FILE]              count stdin's sshd failure lines; write only the count (K2; --harden runs it)
  sshwatch --check             the count against SSH_FAIL_ALERT; at or above it, send the alert now
  keyctl put KIND HEXFILE SECS | renew SECS | revoke | trip REASON | status   the simulated client
  zkeygen PATH --sealed OUT | zseal PLAIN SEALED OUT | zbackup SEALED | zaddr ufvk PATH|agent
  zunseal SEALED PLAIN         undo zseal (ZCASH_UNLOCK_FILE; install.sh --unharden)
  replica-open DIR FILL        the owner's recovery: a fill's claim kit and payment record from an
                               LP_REPLICA_DIR copy, opened with the owner's copy of the kit key (KITS_KEY)
  cosign-demo                  a 2-of-3 FROST float pays a fill and sweeps, in-process (feature cosign)
  zacct SEED_FILE N OUT        the simulated client: account N's p00r-acct-v1 keys, hex, for keyctl put
  inflight [--wait SECS]       what of the hot key is due (payment, claim, response, defence); exit 3 if any
  faucet-redeem | faucet-claim evm|zec | ticket new|register|show|check
premium policy: LP_MIN_PREMIUM_BPS, LP_MAX_EXPOSURE, LP_ABOVE_REWARD_CAP=1 (fill above Cap A, up to Cap B),
  LP_QUOTES (dir: LPs publish quotes, users read them); users: ORDER_PREMIUM_BPS (bps or `market`: the
  market-aware default min(B, max(WALLET_DEFAULT_BPS 500, market + 50))); warn 1%, confirm 3%
  (PREMIUM_CONFIRM=1); above the default a manual override (PREMIUM_OVERRIDE=1); QUOTE_MAX_AGE (30 s)
executor fees: ZEC_PER_ETH, EXECUTOR_MARGIN_BPS, EXECUTOR_MIN_FEE_ZAT, gas at base fee + tip (MAX_TIP_WEI
  caps the tip); intents in INTENTS (dir)
intent endpoint (executor; src/intentapi.rs): INTENT_LISTEN (127.0.0.1:PORT or unix:/path) serves
  POST /v1/intent and GET /v1/intent/<id>; INTENT_CORS_ORIGINS, INTENT_SIGNER_MAX (10), INTENT_SOURCE_MAX
  (120), INTENT_WINDOW (3600), INTENT_DEADLINE_LEAD (60), INTENT_MAX_TTL (86400), INTENT_MAX_FEE_ZAT, INTENT_FRONTER;
  open fronting (src/fronters.rs): INTENT_FRONTERS (comma addresses and/or `any`: offers and quotes may name
  them; early consent to the listed ones only, never `any`); GET /v1/intent/quotes serves the live quotes (FRONT_QUOTES)
fronting: the per-route rate table (config/fronter-rates-v0.1.json, src/rates.rs; FRONT_RATES file overrides rows),
  FRONT_STAGE (testnet|mainnet, from the chain), FRONT_ROUTE (bridge-in-base, bridge-in-arb on Arbitrum),
  FRONT_RATE_BPS, FRONT_CEILING (1 on mainnet), FRONT_CEILING_BPS, FRONT_DAY_CAP_ZAT, FRONT_ROOT_CAP_ZAT,
  FRONT_UNCLAIMED_BPS, FRONT_SHIELDED_BPS, FRONT_MAX_ZAT (FRONT_BASE_BPS, FRONT_HOURLY_BPS: refused);
  FRONT_TIER_BPS (confs=bps,…,final=bps: the confirmation tier's premium; unset: none); FRONT_QUOTE_TTL (0 = no
  quote; 60-900 s: a signed quote per tier to FRONT_QUOTES, or POSTed to FRONT_QUOTE_URL);
  K6: FRONT_RATE_BPS below the table's floor (floor_bps, rounded up) is refused off the local chain ids, and
  every priced offer is checked against it; FRONT_CAPITAL_ZAT: the escrow's zZEC allowance is at most this
  (else the balance at approval), re-approved when a front needs it, never unlimited;
  early fronting (W7b, proof of concept, local chains and 84532/11155111 only): FRONT_EARLY (1; 0 = off),
  FRONT_EARLY_CONFS (3, never fewer; 0 = in the mempool, only on our house-mined Zcash chain with EVM 84532 or 31337), FRONT_EARLY_MAX_ZAT (10000000 = 0.1 test zZEC, the most),
  FRONT_EARLY_DAY_CAP (200), FRONT_EARLY_TAB_SECS (60), FRONT_WATCH_MS (1000: offers and their payments looked at between rounds; 0 = off); the executor consents for INTENT_FRONTER and the addresses in INTENT_FRONTERS
LP pace: LP_PERIOD (0: seconds between reservations), LP_PACED_LOCKERS (comma addresses it paces; unset: all; any other
  exit is reserved at once), LP_WATCH_MS (2000: new exit orders looked for between rounds; 0 = off)
gasless/sponsored LP: LP_SPONSOR=0x..|any; claim kits in KITS (dir); fallback claim is automatic
owner's limits (src/limits.rs): LP_FUND_CAP (zat, 1 ZEC on testnet, 10 ZEC at most) with OWNER_ZEC_ADDRESS,
  LP_MIN_FILL (0.1 ZEC on testnet), LP_BENEFICIARY with LP_ZZEC_RESERVE; LP_REPLICA_DIR (claim data off the
  box); split roles: SPLIT_VERIFY=0x<claimant> on the payer (two EVM_RPCS), SPLIT_CLAIMANT=1 on the claimant
end of the demo's run: RUN_ENDS_AT (unix s, else STATE runEndsAt; the deploy writes it: escrow time + VERIFIER_RUN);
  from then on (chain time) `user` opens no offers and `lp` reserves no fills, while reserved fills settle;
  poster, watcher, prover run on; RUN_END_WARN_HOURS (24): one warning before (src/runend.rs)
relayed challenges: CHALLENGE_RELAY=url (light side, RELAY_ONLY=1), RELAY_LISTEN=host:port (relay)
pool relayer: POOLRELAY_POOLS, POOLRELAY_DEPOSIT_RELAY, POOLRELAY_LISTEN (127.0.0.1:PORT or unix:/path),
  POOLRELAY_PRICES (TOKEN=UNITS_PER_ETH,..), POOLRELAY_MARGIN_BPS (2000), POOLRELAY_MAX_VALUE (ETH, 0),
  POOLRELAY_DEADLINE_LEAD (30 s), POOLRELAY_CODE_MAX (24) per POOLRELAY_CODE_WINDOW (86400 s),
  POOLRELAY_CODES_FILE; fold keeper: FOLD_EVERY_SECS (180, 0 = off), FOLD_POLL_SECS (3),
  FOLD_BURST (12), FOLD_BUDGET_ETH_DAY (0.001)
journal: JOURNAL (path, or off), sealed with the keystore's store secret (PQ5); OPENINGS: the fronter's sealed openings;
  KITS_KEY: the shared kit key file (kits.key next to STATE) for claim kits, front offers and the
  LP_REPLICA_DIR payment copies; PRUNE_EVERY (3600 s): fills done
  more than 4 days ago lose their Zcash details (paid book, journal, openings, kits, responses)
alerts (opt-in, minimal text): NOTIFY_NTFY_URL | NOTIFY_WEBHOOK_URL | NOTIFY_TELEGRAM_TOKEN+_CHAT |
  NOTIFY_MATRIX_URL+_ROOM+_TOKEN | NOTIFY_SIGNAL_URL+_TO | NOTIFY_SIMPLEX_WS+_TO; NOTIFY_HEARTBEAT_URL;
  secrets also as NAME_FILE; `notify-test` tries them all; `notify-watch` is the second device's
  heartbeat side (HEARTBEAT_LISTEN, HEARTBEAT_TOKEN); see crates/p00r-worker/README.md
";

fn real_main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let role = args.get(1).cloned().unwrap_or_else(|| "report".into());
    if matches!(role.as_str(), "help" | "--help" | "-h") {
        print!("{HELP}");
        return Ok(());
    }
    // What this build is (src/selfcheck.rs): the build script and the box gates read this line.
    if matches!(role.as_str(), "--features" | "--version" | "-V") {
        println!("{}", selfcheck::features_line());
        return Ok(());
    }
    // A role that can't work in this build stops here with one line, never a retry loop
    // (2026-12-08: a box worker built without zwallet refused every exit for ~14 h).
    if let Some(why) = selfcheck::fatal_config(&role, cfg!(feature = "zwallet"), |k| std::env::var(k).ok()) {
        log_line(&env("NAME", &role), &format!("FATAL-CONFIG {why}"));
        std::process::exit(selfcheck::EX_CONFIG);
    }
    let arg = |i: usize, usage: &str| args.get(i).cloned().with_context(|| usage.to_string());
    let _ = ACCESS.set(Access::of(&role));
    // SIGTERM / SIGINT end a long-running role within STOP_GRACE_SECS (src/stop.rs, F27).
    if long_running(&role) {
        stop::install()?;
    }
    // Key generation: local only, prints the address and nothing else.
    match role.as_str() {
        "keygen" => {
            let path = arg(2, "keygen PATH")?;
            let k = evmkey::HotKey::generate()?;
            k.save(path.as_ref(), &evmkey::password_path()?)?;
            println!("{}", k.address);
            return Ok(());
        }
        // PQ5: adds the store secret to a keystore made before it (in place; same hot key and
        // address). Idempotent. Prints the address and what was done, never key material.
        "keystore-upgrade" => {
            let path = match args.get(2) {
                Some(p) => p.clone(),
                None => std::env::var("KEYSTORE").context("keystore-upgrade [PATH]: give PATH or set KEYSTORE")?,
            };
            let (address, done) = evmkey::HotKey::upgrade(path.as_ref(), &evmkey::password_path()?)?;
            match done {
                evmkey::Upgrade::Already => println!("{address} already has its store secret: nothing changed"),
                evmkey::Upgrade::Added => println!("{address}: store secret added; its sealed stores re-seal under it the next time each opens"),
            }
            return Ok(());
        }
        // The swap desk's pool seed (B5f): 64 random bytes, encrypted like a hot key, mode 0600.
        "swap-seed" => {
            let path = arg(2, "swap-seed PATH")?;
            let mut seed = k256::elliptic_curve::zeroize::Zeroizing::new([0u8; 64]);
            getrandom::getrandom(&mut seed[..]).map_err(|e| anyhow::anyhow!("os rng: {e}"))?;
            let v = evmkey::encrypt_secret(&seed[..], &evmkey::password_path()?)?;
            evmkey::write_new_private(path.as_ref(), v.to_string().as_bytes())?;
            println!("the swap desk's pool seed, encrypted with the keystore password: SWAPDESK_SEED_KEYSTORE={path}");
            return Ok(());
        }
        "address" => {
            let path = std::env::var("KEYSTORE").context("address: set KEYSTORE")?;
            // Opens the keystore, so it also checks the password (E2: the one the client sent).
            let key = if env("KEYSTORE_PASSWORD_FROM", "") == "agent" {
                evmkey::HotKey::load_with(path.as_ref(), &keyd::claim_password(&keyd::socket_path())?)?
            } else {
                evmkey::HotKey::load(path.as_ref(), &evmkey::password_path()?)?
            };
            println!("{}", key.address);
            return Ok(());
        }
        // Device measurements (sim/devices): no keys, no state, no network setup.
        "bench" => return bench::run(&args[2..]),
        // The drain flag: a file next to STATE, no keys.
        "drain" => return limits::drain_cli(&args[2..]),
        // The key agent and its simulated client (src/keyd.rs).
        "keyd" => return keyd::run(),
        "keyctl" => return keyd::keyctl(&args[2..]),
        // The drained-reboot gate's last step before `systemctl reboot` (R4).
        "reboot-notice" => return keyd::write_reboot_notice(),
        // PQ4: a receiver's hybrid seal key (intent endpoint or dispute inbox), made if missing,
        // its public half printed for the deploy config (src/pqseal.rs).
        "seal-key" => return pqseal::cmd_seal_key(&args[2..]),
        // The owner's recovery from a replica off the box, with its copy of the kit key (BD1q).
        "replica-open" => {
            let dir = arg(2, "replica-open DIR FILL")?;
            let fill: U256 = arg(3, "replica-open DIR FILL")?.parse().context("FILL")?;
            println!("{}", kit::open_replica(dir.as_ref(), fill, &kit::key_path())?);
            return Ok(());
        }
        "sshwatch" if args.get(2).map(String::as_str) == Some("--check") => return sshwatch::check(),
        "sshwatch" => {
            let file = args.get(2).cloned().unwrap_or_else(|| env("SSHWATCH_FILE", "/run/p00r-sshwatch/failures.json"));
            let n = sshwatch::record(std::path::Path::new(&file))?;
            println!("{n} SSH login failures counted (written to {file}; no sources kept)");
            return Ok(());
        }
        _ => {}
    }
    // Zcash-only one-shots: no EVM state needed.
    #[cfg(feature = "zwallet")]
    match role.as_str() {
        "zaddr" => {
            let label = arg(2, "zaddr <miner | lp NAME | key PATH | ua PATH | all PATH>")?;
            let key = match label.as_str() {
                "key" => zwallet::Key::from_file(arg(3, "zaddr key PATH")?.as_ref(), zwallet::Net::from_env()?)?,
                "ua" => {
                    println!("{}", zwallet::Key::from_file(arg(3, "zaddr ua PATH")?.as_ref(), zwallet::Net::from_env()?)?.unified_address()?);
                    return Ok(());
                }
                // The viewing key the client watches the account with (the tripwire): it spends
                // nothing. `agent` reads the key from ZCASH_KEY_AGENT.
                "ufvk" => {
                    let net = zwallet::Net::from_env()?;
                    let what = arg(3, "zaddr ufvk PATH|agent")?;
                    let k = if what == "agent" { agent_key(net)? } else { zwallet::Key::from_file(what.as_ref(), net)? };
                    println!("{}", k.ufvk()?);
                    return Ok(());
                }
                "all" => {
                    let k = zwallet::Key::from_file(arg(3, "zaddr all PATH")?.as_ref(), zwallet::Net::from_env()?)?;
                    let j = serde_json::json!({
                        "format": if k.is_legacy() { "legacy" } else if zwallet::Key::is_sealed_file(arg(3, "")?.as_ref()) { "zsealed-v1" } else { "zseed-v1" },
                        "taddr": k.taddr,
                        "ua": k.unified_address().ok(),
                        "sapling": k.sapling_address(),
                        "birthday": k.birthday,
                    });
                    println!("{j}");
                    return Ok(());
                }
                "miner" => {
                    require_regtest("zaddr miner")?;
                    miner_key()
                }
                "lp" => {
                    require_regtest("zaddr lp")?;
                    lp_key(&arg(3, "zaddr lp NAME")?)
                }
                _ => anyhow::bail!("unknown key label {label}"),
            };
            println!("{}", key.taddr);
            return Ok(());
        }
        // Prints the t-address only (scripts/house/house.sh and scripts/vps/install.sh read it).
        // `--sealed SECRET_OUT` (path (b)): the key file is encrypted and its random 256-bit
        // unlock secret goes to SECRET_OUT, for the client to take (and the box to forget).
        "zkeygen" => {
            let usage = "zkeygen PATH [--birthday HEIGHT] [--sealed SECRET_OUT]";
            let path = arg(2, usage)?;
            let (mut birthday, mut sealed) = (None, None);
            let mut it = args[3..].iter();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "--birthday" => birthday = Some(it.next().context(usage)?.parse().context("--birthday: a block height")?),
                    "--sealed" => sealed = Some(it.next().context(usage)?.clone()),
                    _ => anyhow::bail!("usage: {usage}"),
                }
            }
            let net = zwallet::Net::from_env()?;
            let k = match sealed {
                None => zwallet::Key::generate_file(path.as_ref(), net, birthday)?,
                Some(out) => {
                    let (k, secret) = zwallet::Key::generate_sealed_file(path.as_ref(), net, birthday)?;
                    write_unlock(out.as_ref(), &secret)?;
                    k
                }
            };
            println!("{}", k.taddr);
            return Ok(());
        }
        // An existing plaintext key file, encrypted (the v0.1 storage gap): shred PLAIN after.
        "zseal" => {
            let usage = "zseal PLAIN SEALED SECRET_OUT";
            let (plain, sealed, out) = (arg(2, usage)?, arg(3, usage)?, arg(4, usage)?);
            let net = zwallet::Net::from_env()?;
            let k = zwallet::Key::from_file(plain.as_ref(), net)?;
            let secret = zwallet::Key::seal_file(&k, sealed.as_ref())?;
            write_unlock(out.as_ref(), &secret)?;
            eprintln!("sealed {} into {sealed}; the unlock secret is in {out}: move it to the client, then shred {plain} and {out}", k.taddr);
            println!("{}", k.taddr);
            return Ok(());
        }
        // Undoes `zseal` (install.sh --unharden): needs the unlock secret (ZCASH_UNLOCK_FILE).
        "zunseal" => {
            let usage = "zunseal SEALED PLAIN   (with ZCASH_UNLOCK_FILE)";
            let (sealed, plain) = (arg(2, usage)?, arg(3, usage)?);
            let k = zwallet::Key::from_file(sealed.as_ref(), zwallet::Net::from_env()?)?;
            k.write_plain_file(plain.as_ref())?;
            println!("{}", k.taddr);
            return Ok(());
        }
        // Split spend authority (feature cosign, an internal record): a 2-of-3
        // FROST float pays one fill and sweeps once, all in this process. Local testing.
        #[cfg(feature = "cosign")]
        "cosign-demo" => {
            cosign::demo()?;
            return Ok(());
        }
        // The simulated client's derivation (a′): account N of a dedicated seed (a zseed-v1 file
        // standing in for the app's seed), as `p00r-acct-v1` in hex for `keyctl put`. Local
        // tests and drills only: on a real box the app derives it and the seed never arrives.
        "zacct" => {
            let usage = "zacct SEED_FILE ACCOUNT OUT [--birthday HEIGHT]";
            let (seed, n, out) = (arg(2, usage)?, arg(3, usage)?, arg(4, usage)?);
            let birthday = match (args.get(5).map(String::as_str), args.get(6)) {
                (None, _) => None,
                (Some("--birthday"), Some(h)) => Some(h.parse().context("--birthday: a block height")?),
                _ => anyhow::bail!("usage: {usage}"),
            };
            let net = zwallet::Net::from_env()?;
            let entropy = zwallet::Key::from_file(seed.as_ref(), net)?.entropy().context("SEED_FILE must be a zseed-v1 key file")?;
            let text = zwallet::Key::account_text(&entropy, net, n.parse().context("ACCOUNT")?, birthday)?;
            let hex = k256::elliptic_curve::zeroize::Zeroizing::new(alloy_primitives::hex::encode(text.as_bytes()));
            evmkey::write_new_private(out.as_ref(), hex.as_bytes())?;
            println!("{}", zwallet::Key::from_agent_account(text.as_bytes(), net)?.taddr);
            return Ok(());
        }
        // The sealed backup for the paired phone (path (b); DESIGN-android-app-and-pairing-v0.3
        // §2): the encrypted key file as it is, plus what the phone shows. No secret in it: the
        // phone opens it with the unlock secret it already holds.
        "zbackup" => {
            let path = arg(2, "zbackup SEALED_PATH")?;
            anyhow::ensure!(zwallet::Key::is_sealed_file(path.as_ref()), "zbackup exports an encrypted key file only (zsealed-v1): `zseal` a plaintext one first");
            let file = std::fs::read_to_string(&path)?;
            let net = zwallet::Net::from_env()?;
            let k = zwallet::Key::from_file(path.as_ref(), net).ok();
            let j = serde_json::json!({
                "v": 1,
                "type": "p00r-backup-v1",
                "format": "zsealed-v1",
                "file": file.trim_end(),
                "taddr": k.as_ref().map(|k| k.taddr.clone()),
                "ufvk": k.as_ref().and_then(|k| k.ufvk().ok()),
            });
            println!("{j}");
            return Ok(());
        }
        // The only command that shows key material: once, to stdout, behind --confirm.
        "zwords" => {
            let path = arg(2, "zwords PATH --confirm")?;
            anyhow::ensure!(
                args.get(3).map(String::as_str) == Some("--confirm") && args.len() == 4,
                "zwords prints this key's 24 words: anyone who sees them can spend its ZEC, on every network. Run `zwords PATH --confirm` where no one (and no screen recorder or shared terminal log) can see it"
            );
            let key = zwallet::Key::from_file(path.as_ref(), zwallet::Net::from_env()?)?;
            let words = key.words().context("this is a legacy key file: it has no 24 words. Sweep it with `zsweep` to a new zseed-v1 key (an internal record §2.1)")?;
            eprintln!("WARNING: the next line is this Zcash key's 24 words. Write them on paper with the birthday, never in a file, chat or photo; anyone who has them can spend this key's ZEC. They restore in Zingo or Zashi (no passphrase).");
            println!("{}", words.as_str());
            match key.birthday {
                Some(b) => println!("birthday {b}"),
                None => println!("birthday {} (none recorded: Ironwood's activation height)", zwallet::Net::from_env()?.ironwood_activation()),
            }
            return Ok(());
        }
        // The circuit crate's `burn-address` bin, in this binary (Deploy runs it via FFI).
        "burn-address" => {
            let d: B256 = arg(2, "burn-address 0xDOMAIN")?.parse().context("DOMAIN: 0x + 64 hex digits")?;
            println!("{}", burnmint::burn_address_json(&d.0));
            return Ok(());
        }
        "zfund" => return zfund(&Zcash::new(env("ZEBRA_RPC", "http://127.0.0.1:18232")), &args[2..]),
        _ => {}
    }
    // An LP's limits must be an ordered set (src/limits.rs): refuse to start on any other, here,
    // before any network use and before the retry loop at the end would turn the refusal into
    // a log line every 5 s.
    #[cfg(feature = "zwallet")]
    if role == "lp" {
        limits::Limits::from_env(zwallet::Net::from_env()? == zwallet::Net::Regtest).context("refusing to start the LP")?;
    }
    // PQ-G14a (W4): a role that may answer a challenge refuses a remote DISPUTES inbox without
    // DISPUTE_SEAL_PUB, here, rather than at its first challenge (src/dispute.rs).
    #[cfg(feature = "zwallet")]
    if long_running(&role) {
        dispute::check_remote_sealing()?;
    }
    let mode = net::init()?;
    check_network(mode);
    // Read-only JSON-RPC over the private route, for measuring public RPCs (tools/rpc/probe.py tor).
    if role == "rpc-pipe" {
        return net::rpc_pipe(mode);
    }
    // The fronter kit's pre-start check (slice 1): the config file, the box and the RPCs over
    // this worker's own route; no deployment file, no key decrypted.
    if role == "fronter-check" {
        let code = fronterkit::check_cli(&args[2..])?;
        std::process::exit(code);
    }
    // The Zcash key's balance and its sweep: zebrad (and, with zsync, the light servers), no EVM
    // state unless zsweep checks reserved fills (STATE).
    #[cfg(feature = "zwallet")]
    match role.as_str() {
        "zsweep" => {
            let (outcome, retire) = zsweep::run(&args[2..])?;
            return sweep::finish("zsweep", outcome, retire);
        }
        "zbalance" => return zsweep::balance(),
        _ => {}
    }
    #[cfg(not(feature = "zwallet"))]
    if matches!(role.as_str(), "zsweep" | "zbalance") {
        anyhow::bail!("this build has no Zcash wallet: {role} needs the `zwallet` feature");
    }
    // Alerts (src/notify.rs): the one-shots need no deployment file; long-running roles start
    // the sender when a NOTIFY_* backend is configured.
    match role.as_str() {
        "notify-test" => return notify::test_once(),
        "notify-watch" => return notify::watch(),
        r if long_running(r) => notify::init(&env("NAME", "worker"))?,
        _ => {}
    }
    // The genesis checkpoint's GENESIS_CHAINWORK for a deploy (epriv.sh, sim/run.sh): zebrad only.
    if role == "chainwork" {
        let h: u32 = arg(2, "chainwork HEIGHT")?.parse().context("HEIGHT")?;
        println!("{}", chain_work_at(h, |k| std::env::var(k).ok())?);
        return Ok(());
    }
    // Conformance vectors (an internal record §11): `judge FILE --zcash-base URL`.
    if role == "judge" {
        anyhow::ensure!(args.get(3).map(String::as_str) == Some("--zcash-base"), "usage: judge VECTORS --zcash-base URL");
        return judge(&arg(2, "judge VECTORS")?, arg(4, "--zcash-base URL")?.trim_end_matches('/'));
    }
    // Sepolia claim tickets: their own RPC (REGISTRY_RPC), no deployment file.
    if role == "ticket" {
        return ticket::run(&args[2..]);
    }
    if role == "house" {
        return house::run();
    }
    // The demo's pool relayer (and pUSD claims) and its fold keeper, each on its own key:
    // EVM_RPC, the hot key and POOLRELAY_*, no deployment file (src/poolrelay.rs).
    if role == "pool-relayer" || role == "fold-keeper" {
        return poolrelay::run(role == "fold-keeper");
    }
    // The demo's S0 swap desk: EVM_RPC, its own key and SWAPDESK_*, no deployment file.
    if role == "swap-desk" {
        return swapdesk::run();
    }
    if role == "maker" {
        return swapdesk::run_role(true);
    }
    // p00rnames (an internal record): EVM_RPC, the role's key, RESOLVER_* / SWEEPER_*.
    if role == "names-resolver" {
        return nameresolver::run();
    }
    if role == "names-sweeper" {
        return namesweep::run();
    }
    // The next multichain version's front watcher (src/front_watch.rs): its own key, FRONT_WATCH_*.
    if role == "front-watcher" {
        return front_watch::run();
    }
    // The GPU broker (src/gpubroker.rs): its provider key and GPU_BROKER_*, no deployment file.
    if role == "gpu-broker" {
        #[cfg(feature = "gpu-broker")]
        return gpubroker::run();
        #[cfg(not(feature = "gpu-broker"))]
        anyhow::bail!("this build has no GPU broker: the gpu-broker role needs the `gpu-broker` feature");
    }
    // The maker rewards measure's simulation (phase 1, unpaid; src/makerscore.rs): a seeded,
    // deterministic report of the gaming scenarios.
    if role == "maker-score-sim" {
        print!("{}", makerscore::sim::report(args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1)));
        return Ok(());
    }
    // Pool mining: the hot key and POOL_URL only, no deployment file.
    if role == "mine" {
        #[cfg(feature = "miner")]
        return mine::run();
        #[cfg(not(feature = "miner"))]
        anyhow::bail!("this build has no miner: the mine role needs the `miner` feature");
    }
    let ctx = Ctx::load(&role)?;
    match role.as_str() {
        "faucet-redeem" => return faucet::Faucet::from_env("light")?.context("set FAUCET_URL")?.redeem_once(),
        "faucet-claim" => return faucet_claim_once(&ctx, args.get(2).map(String::as_str).unwrap_or("evm")),
        "status" => return status::run(&ctx),
        "inflight" => {
            let wait: u64 = match args.get(2).map(String::as_str) {
                None => 0,
                Some("--wait") => args.get(3).context("usage: inflight [--wait SECS]")?.parse().context("--wait SECS")?,
                Some(o) => anyhow::bail!("usage: inflight [--wait SECS] (got {o})"),
            };
            let until = std::time::Instant::now() + Duration::from_secs(wait);
            while !sweep::inflight(&ctx)? {
                if std::time::Instant::now() >= until {
                    std::process::exit(3);
                }
                std::thread::sleep(Duration::from_secs(ctx.interval.max(5)));
            }
            return Ok(());
        }
        "premium" => return premium_cli(&ctx, &args[2..]),
        "open" => return open_cli(&ctx, &args[2..]),
        "intent" => return executor::cli(&ctx, &args[2..]),
        "front-offer" => return fronter::offer(&ctx, &args[2..]),
        "front-quote" => return fronter::quote(&ctx, arg(2, "front-quote FILL")?.parse().context("FILL")?),
        "front-cancel" => return fronter::cancel(&ctx, &args[2..]),
        "front-revoke" => return fronter::revoke(&ctx),
        "fronter-report" => return fronter_report(&ctx, &args[2..]),
        #[cfg(feature = "zwallet")]
        "burn-info" | "burn" | "mint-claim" | "burn-scan" | "mint-check" => {
            burnmint::guard(&role)?;
            return burnmint::cli(&ctx, &role, &args[2..]);
        }
        #[cfg(not(feature = "zwallet"))]
        "burn-info" | "burn" | "mint-claim" | "burn-scan" | "mint-check" => anyhow::bail!("this build has no Zcash wallet: {role} needs the `zwallet` feature"),
        _ => {}
    }
    if !one_shot(&role) {
        if let Some(f) = faucet::Faucet::from_env(&role)? {
            anyhow::ensure!(f.address() == ctx.evm.from, "the faucet key and the hot key differ");
            faucet::spawn(f, faucet_probe(&ctx, &role)?)?;
            ctx.log("faucet: auto top-up on (FAUCET_URL)");
        }
    }
    if role == "sweep-gas" {
        let usage = "usage: sweep-gas --to 0xADDRESS [--retire]";
        let to = match (args.get(2).map(String::as_str), args.get(3)) {
            (Some("--to"), Some(a)) => a.parse().context("--to must be a 0x address")?,
            _ => anyhow::bail!("{usage}"),
        };
        let retire = match args.get(4).map(String::as_str) {
            None => false,
            Some("--retire") if args.len() == 5 => true,
            _ => anyhow::bail!("{usage}"),
        };
        anyhow::ensure!(std::env::var("KEYSTORE").is_ok(), "sweep-gas signs with the local hot key: set KEYSTORE");
        let outcome = sweep::run(&ctx, to, retire)?;
        return sweep::finish("sweep-gas", outcome, retire);
    }
    ctx.log(format!("role={role} account={} chain={}{}", ctx.evm.from, ctx.evm.chain_id()?, if ctx.evm.dry_run { " DRY-RUN" } else { "" }));
    ctx.check_worker_gate(&role)?;
    if !one_shot(&role) {
        ctx.note("start", serde_json::json!({"as": role}));
    }
    // Long-running roles survive transient RPC errors (node restarts, phone Wi-Fi drops).
    loop {
        match run_role(&role, &ctx) {
            Ok(()) => return Ok(()),
            Err(e) if !one_shot(&role) => {
                ctx.log(format!("error, retrying in 5s: {}", short(&e.to_string())));
                std::thread::sleep(Duration::from_secs(5));
            }
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// PreBetaAttestedVerifier's vote rule in miniature: a member's vote is a bit; a repeat
    /// reverts (AlreadyVoted), a vote on a true statement reverts (AlreadyTrue), and the
    /// `threshold`-th distinct vote makes the statement true.
    struct MockVerifier {
        set: Vec<Address>,
        threshold: usize,
        voted: std::cell::RefCell<Vec<Address>>,
        is_true: std::cell::Cell<bool>,
        reverts: std::cell::Cell<usize>,
    }

    impl MockVerifier {
        fn new(set: &[Address], threshold: usize) -> Self {
            Self { set: set.to_vec(), threshold, voted: Default::default(), is_true: Default::default(), reverts: Default::default() }
        }
        fn attest(&self, from: Address) -> bool {
            let mut v = self.voted.borrow_mut();
            if !self.set.contains(&from) || self.is_true.get() || v.contains(&from) {
                self.reverts.set(self.reverts.get() + 1);
                return false;
            }
            v.push(from);
            if v.len() >= self.threshold {
                self.is_true.set(true);
            }
            true
        }
        fn run(&self, keys: &[Address]) -> bool {
            cast_votes(keys.len(), || Ok(self.is_true.get()), |i| self.attest(keys[i])).unwrap()
        }
    }

    #[test]
    fn two_attester_keys_make_a_statement_true_at_a_threshold_of_two() {
        let (a1, a2, a3) = (Address::repeat_byte(1), Address::repeat_byte(2), Address::repeat_byte(3));
        // The 84532 deploy: 3 attesters, threshold 2; the prover holds ATTEST_1 and ATTEST_2.
        let v = MockVerifier::new(&[a1, a2, a3], 2);
        assert!(v.run(&[a1, a2]));
        assert!(v.is_true.get(), "two distinct votes reach the threshold");
        assert_eq!(*v.voted.borrow(), vec![a1, a2], "both votes sent, from distinct signers, hot key first");
        assert_eq!(v.reverts.get(), 0);

        // One key (KEYSTORE2 unset): one vote, as before, and the statement waits for the others.
        let v = MockVerifier::new(&[a1, a2, a3], 2);
        assert!(v.run(&[a1]));
        assert_eq!(*v.voted.borrow(), vec![a1]);
        assert!(!v.is_true.get());
        // The next round: the hot key's repeat reverts and nothing changes.
        assert!(!v.run(&[a1]));
        assert_eq!((v.voted.borrow().len(), v.reverts.get()), (1, 1));

        // Threshold 1 (the sim, the local rehearsal): the second key never votes on a true statement.
        let v = MockVerifier::new(&[a1, a2], 1);
        assert!(v.run(&[a1, a2]));
        assert_eq!((v.voted.borrow().clone(), v.reverts.get()), (vec![a1], 0));

        // A first vote cast in an earlier round (its second failed): the hot key's repeat fails,
        // the second key still votes and makes it true.
        let v = MockVerifier::new(&[a1, a2, a3], 2);
        assert!(v.attest(a1));
        assert!(v.run(&[a1, a2]));
        assert!(v.is_true.get());
        assert_eq!(*v.voted.borrow(), vec![a1, a2]);

        // A read failure between votes is an error, not a silent skip.
        assert!(cast_votes(2, || anyhow::bail!("rpc down"), |_| true).is_err());
    }

    #[test]
    fn the_second_attester_key_is_optional_and_distinct() {
        let d = std::env::temp_dir().join(format!("p00r-keystore2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let pw = d.join("password");
        std::fs::write(&pw, "pw\n").unwrap();
        let (k1, k2) = (evmkey::HotKey::from_bytes(&[0x31; 32]), evmkey::HotKey::from_bytes(&[0x32; 32]));
        k1.save(&d.join("oracle.json"), &pw).unwrap();
        k2.save(&d.join("oracle2.json"), &pw).unwrap();
        let logs = std::cell::RefCell::new(vec![]);
        let log = |m: &str| logs.borrow_mut().push(m.to_string());
        let pwf = || Ok(pw.clone());
        let at = |f: &str| d.join(f).to_string_lossy().into_owned();
        // Unset or empty: no second key, nothing logged.
        assert!(second_attester_key(None, k1.address, pwf, log).unwrap().is_none());
        assert!(second_attester_key(Some(" "), k1.address, pwf, log).unwrap().is_none());
        assert!(logs.borrow().is_empty());
        // Named but absent (the local rehearsal): one key, logged.
        assert!(second_attester_key(Some(&at("missing.json")), k1.address, pwf, log).unwrap().is_none());
        assert!(logs.borrow()[0].contains("hot key alone"), "{:?}", logs.borrow());
        // Present: the second key.
        assert_eq!(second_attester_key(Some(&at("oracle2.json")), k1.address, pwf, log).unwrap().unwrap().address, k2.address);
        // The hot key again: refused.
        let e = format!("{:#}", second_attester_key(Some(&at("oracle.json")), k1.address, pwf, log).err().unwrap());
        assert!(e.contains("distinct"), "{e}");
        // A wrong password: refused, not skipped.
        std::fs::write(d.join("wrong"), "nope").unwrap();
        let wrong = d.join("wrong");
        assert!(second_attester_key(Some(&at("oracle2.json")), k1.address, || Ok(wrong.clone()), log).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn house_logs_and_events_say_simulated() {
        assert_eq!(log_name("lp", None), "lp", "a public worker's lines are unchanged");
        assert_eq!(log_name("house-user", Some("")), "house-user simulated");
        assert_eq!(log_name("house-lp", Some("breakeven")), "house-lp simulated load=breakeven");
        let line = format!("1 [{}] ok   open offer", log_name("house-user", Some("params200")));
        assert!(line.starts_with("1 [house-user simulated load=params200] ok   "), "{line}");
        let e = sim_fields(serde_json::json!({"zat": "5"}), Some("breakeven"));
        assert_eq!(e, serde_json::json!({"zat": "5", "simulated": true, "house": true, "load": "breakeven"}));
        assert_eq!(sim_fields(serde_json::json!({"zat": "5"}), Some("")), serde_json::json!({"zat": "5", "simulated": true, "house": true}));
        assert_eq!(sim_fields(serde_json::json!({"zat": "5"}), None), serde_json::json!({"zat": "5"}));
    }

    #[test]
    fn the_visitor_order_is_test_only_and_above_every_house_fill() {
        // Off unless set; a local anvil only, every other chain refused (mainnets and test networks).
        assert_eq!(visitor_order_plan(0, 1_000_000, 8453).unwrap(), None);
        for chain in [1u64, 8453, 42161, 84532, 11155111] {
            let e = visitor_order_plan(10_000_000, 1_000_000, chain).unwrap_err().to_string();
            assert!(e.contains("TEST ONLY") && e.contains(&format!("chain {chain} refused")), "{e}");
        }
        // The rehearsal's sizes (rehearsal.env: LP_MAX_FILL 1000000): minFill one zat above it.
        assert_eq!(visitor_order_plan(10_000_000, 1_000_000, 1_882_206_322).unwrap(), Some((10_000_000, 1_000_001)));
        assert_eq!(visitor_order_plan(10_000_000, 1_000_000, 31_337).unwrap(), Some((10_000_000, 1_000_001)));
        assert!(visitor_order_plan(1_000_000, 1_000_000, 1_882_206_322).unwrap_err().to_string().contains("above LP_MAX_FILL"));
        assert!(visitor_order_plan(300_000_000, 1_000_000, 1_882_206_322).unwrap_err().to_string().contains("256 fills"));
        // The other house box's reserve path: its sizing caps a fill at LP_MAX_FILL, and an
        // order whose minimum fill is above that gives no amount (premium::fill_amount), nor
        // would any amount pass the owner's limits (limits::fill_within). The LP role also skips
        // every order whose direction is not 0 (an exit), and this one is an entry (1).
        let (amount, min_fill) = visitor_order_plan(10_000_000, 1_000_000, 1_882_206_322).unwrap().unwrap();
        let u = U256::from;
        let lp = premium::LpPolicy { min_bps: 0, max_exposure: u128::MAX, above_reward_cap: false, reward_cap_bps: 500 };
        assert_eq!(lp.fill_amount(0, false, u(amount), u(min_fill), u(amount), u(1_000_000), 0), Err(premium::Skip::BelowMinFill));
        assert!(limits::fill_within(u(min_fill), 25_000, u(1_000_000)).is_err());
        // Renewed when it ends within 10 minutes, is cancelled, or has less than half left.
        assert!(visitor_order_serves(amount, 5_000, false, u(5_000_000), 4_000));
        assert!(!visitor_order_serves(amount, 4_600, false, u(5_000_000), 4_000));
        assert!(!visitor_order_serves(amount, 5_000, true, u(5_000_000), 4_000));
        assert!(!visitor_order_serves(amount, 5_000, false, u(4_999_999), 4_000));
    }

    #[test]
    fn a_zero_or_empty_payout_keeps_the_credit_on_the_key() {
        // Seen in the L-28 rehearsal: compose.yaml's PAYOUT defaults to the zero address, and
        // withdrawEth(0x0) reverts (ZeroAddress) every round, so returned bonds never came back.
        let me: Address = "0x00000000000000000000000000000000000000a1".parse().unwrap();
        let cold: Address = "0x00000000000000000000000000000000000000b2".parse().unwrap();
        assert_eq!(payout_to(None, me).unwrap(), me);
        assert_eq!(payout_to(Some(""), me).unwrap(), me);
        assert_eq!(payout_to(Some("0x0000000000000000000000000000000000000000"), me).unwrap(), me);
        assert_eq!(payout_to(Some("0x00000000000000000000000000000000000000b2"), me).unwrap(), cold);
        assert!(payout_to(Some("not an address"), me).is_err());
    }

    /// A Zcash node of `n` headers with no Equihash solution and an easy target (as a
    /// `disable_pow` chain makes them), and no `chainwork` field in its verbose headers.
    fn pow_less_node(n: u32) -> (String, U256) {
        use sha2::{Digest, Sha256};
        let bits: u32 = 0x200f_0f0f;
        let (mut prev, mut chain) = ([0u8; 32], vec![]);
        for h in 0..n {
            let mut raw = vec![0u8; 143];
            raw[0] = 5;
            raw[4..36].copy_from_slice(&prev);
            raw[100..104].copy_from_slice(&(1_700_000_000u32 + h).to_le_bytes());
            raw[104..108].copy_from_slice(&bits.to_le_bytes());
            raw[140] = 0xfd; // an empty solution
            let d: [u8; 32] = Sha256::digest(Sha256::digest(&raw)).into();
            prev = d;
            let mut display = d;
            display.reverse();
            chain.push((alloy_primitives::hex::encode(display), alloy_primitives::hex::encode(&raw)));
        }
        let url = crate::succ::mock::serve_fn(move |req| {
            let p = &req["params"];
            let result = match req["method"].as_str()? {
                "getblockhash" => serde_json::json!(chain.get(p[0].as_u64()? as usize)?.0),
                "getblockheader" if p[1] == false => serde_json::json!(chain.iter().find(|c| c.0 == p[0].as_str().unwrap_or(""))?.1),
                "getblockheader" => serde_json::json!({"hash": p[0]}),
                _ => return None,
            };
            Some(serde_json::json!({"jsonrpc": "2.0", "id": req["id"], "result": result}))
        });
        (url, U256::from(n) * chainwork::block_work(bits))
    }

    /// W5a (F30): `chainwork` reads its Zcash source as the roles do, so `ZCASH_POW=skip`
    /// works on a `disable_pow` chain (and `verify` refuses one), whatever the genesis.
    #[test]
    fn chainwork_honours_zcash_pow() {
        let (url, want) = pow_less_node(4);
        let vars = |pow: &'static str| {
            let url = url.clone();
            move |k: &str| match k {
                "ZEBRA_RPC" => Some(url.clone()),
                "ZCASH_POW" => Some(pow.to_string()),
                _ => None,
            }
        };
        assert_eq!(chain_work_at(3, vars("skip")).unwrap(), want);
        let e = chain_work_at(3, vars("verify")).expect_err("a header without proof of work is refused under verify");
        // The source's header is invalid (its target is above the limit): no valid answer.
        assert!(format!("{e:#}").contains("only invalid answers"), "{e:#}");
    }

    /// E2f (run 20261201-144322-1348945): our claim challenged, answered by the prover within a
    /// second and proven, is ready at once; the settle step that finalizes it in that same round
    /// owes the operator the "answered already" alert that no `answer` step will send.
    #[test]
    fn settling_a_challenged_proven_claim_owes_the_answered_alert() {
        let proven = Fill { status: FILL_RESERVED, claimStatus: CL_PROVEN, challengedAt: 1_000, postedAt: 990, ..Default::default() };
        assert!(claim_ready(&proven, 1_001, 16), "a proven claim is ready at once");
        assert!(settle_owes_answered_alert(&proven));
        // Never challenged (pending past its window), or challenged and not answered: no alert.
        let quiet = Fill { status: FILL_RESERVED, claimStatus: CL_PENDING, postedAt: 990, ..Default::default() };
        assert!(claim_ready(&quiet, 1_010, 16) && !settle_owes_answered_alert(&quiet));
        let open = Fill { claimStatus: CL_CHALLENGED, ..proven.clone() };
        assert!(!settle_owes_answered_alert(&open));
    }

    #[test]
    fn watcher_sends_challenges_first_earliest_deadline_first() {
        let a = |duty, what: &str| Action { duty, what: what.into(), to: Address::ZERO, data: vec![], value: U256::ZERO, relay: None, seat: None };
        let actions = vec![
            a(Duty::Slash, "slash 1"),
            a(Duty::Challenge { deadline: 500 }, "challenge late"),
            a(Duty::Slash, "slash 2"),
            a(Duty::Challenge { deadline: 120 }, "challenge soon"),
            a(Duty::Challenge { deadline: 90 }, "challenge expired"),
            a(Duty::Challenge { deadline: 300 }, "challenge mid"),
        ];
        let order: Vec<String> = plan(actions, 100).into_iter().map(|a| a.what).collect();
        // expired challenges are dropped (they'd revert); slashes keep their relative order
        assert_eq!(order, ["challenge soon", "challenge mid", "challenge late", "slash 1", "slash 2"]);
    }

    #[test]
    fn a_seat_is_open_while_pending_or_held_uncommitted_in_stage_1() {
        let (me, other) = (Address::repeat_byte(1), Address::repeat_byte(2));
        // pending: open until the challenge window ends (posted 100, window 60)
        assert_eq!(open_seat(true, false, false, Address::ZERO, me, 100, 60, 0, 30, 159), Some((false, 160)));
        assert_eq!(open_seat(true, false, false, Address::ZERO, me, 100, 60, 0, 30, 160), None);
        // challenged by someone else, uncommitted: a takeover until stage 1 ends (challenged 150, respond 30)
        assert_eq!(open_seat(false, true, false, other, me, 100, 60, 150, 30, 179), Some((true, 180)));
        assert_eq!(open_seat(false, true, false, other, me, 100, 60, 150, 30, 180), None, "stage 1 is over");
        // a committed seat is final; our own seat is ours already
        assert_eq!(open_seat(false, true, true, other, me, 100, 60, 150, 30, 160), None);
        assert_eq!(open_seat(false, true, false, me, me, 100, 60, 150, 30, 160), None);
        // proven, final, ...: nothing to take
        assert_eq!(open_seat(false, false, false, other, me, 100, 60, 150, 30, 120), None);
    }

    #[test]
    fn honest_posters_overtake_stalls_but_not_each_other() {
        // tip at 100: a true tip+1 stall is overtaken by any post MIN_STEP above it.
        assert!(overtakes(100, 101, 104, 3));
        assert!(!overtakes(100, 101, 103, 3), "not MIN_STEP above the leader");
        // An honest leader covering 20 blocks: a post 3 higher must not leapfrog it.
        assert!(!overtakes(100, 120, 123, 3));
        assert!(!overtakes(100, 120, 139, 3));
        assert!(overtakes(100, 120, 140, 3), "twice the leader's coverage");
    }

    #[test]
    fn the_fronts_line_is_the_one_the_rehearsal_gate_reads() {
        // infra/rehearsal/gate.py FRONTS_RE parses this line; test_gate.py feeds it the same text.
        let f = Fronts { fronted: 3, settled: 1, released: 1, live: 1, false_settled: 0, unjudged_settled: 0 };
        assert_eq!(f.line(), "FRONTS: fronted fills = 3, settled = 1, released = 1, live = 1, false claims settled on fronted fills = 0");
        assert_eq!(Fronts::default().line(), "FRONTS: fronted fills = 0, settled = 0, released = 0, live = 0, false claims settled on fronted fills = 0");
        assert_eq!(fronts_settled_line(&[]), "FRONTS SETTLED ON CHAIN: none");
        assert_eq!(fronts_settled_line(&[U256::from(7), U256::from(12)]), "FRONTS SETTLED ON CHAIN: #7 #12");
        let many: Vec<U256> = (1..=23u64).map(U256::from).collect();
        assert!(fronts_settled_line(&many).ends_with("#20 (and 3 more)"));
    }

    /// Checklist gap 15: a visitor's fill is classified by whether a fronter bought it and where
    /// it ended; an unfronted one that settles with a true claim is not a false claim, and one
    /// that settles a false claim is still counted (it is also in SAFETY).
    #[test]
    fn the_sponsored_line_splits_fronted_and_unfronted_visitor_fills() {
        let mut s = Sponsored::default();
        s.add(true, FILL_SETTLED, Some(Judged::Honest)); // fronted, settled by its fronter
        s.add(false, FILL_SETTLED, Some(Judged::Honest)); // no front: the executor's claim settled
        s.add(false, FILL_RESERVED, None); // no front, never settled (the run ended first)
        s.add(false, FILL_SETTLED, Some(Judged::False)); // a real false claim settled
        s.add(false, FILL_RELEASED, Some(Judged::False)); // a false claim slashed
        assert_eq!(s, Sponsored { sponsored: 5, fronted: 1, settled: 2, released: 1, live: 1, false_settled: 1, unjudged_settled: 0 });
        // infra/rehearsal/gate.py SPONSORED_RE parses this line; test_gate.py feeds it the same text.
        assert_eq!(
            s.line(),
            "SPONSORED: fills reserved for another key = 5, fronted = 1, settled without a front = 2, released = 1, never settled = 1, false claims settled without a front = 1"
        );
        // A claim the report can't judge is neither false nor honest: a suffix, shown only then.
        s.add(false, FILL_SETTLED, Some(Judged::Unjudged(Unjudged::NoAuditView)));
        assert_eq!((s.settled, s.false_settled, s.unjudged_settled), (3, 1, 1));
        assert!(s.line().ends_with("false claims settled without a front = 1, unjudged settled without a front = 1"), "{}", s.line());
    }

    /// The audit judge with no opening for a Lane P memo: false where the test-only audit view is
    /// allowed (a paying LP would have written it), unjudged where it is refused.
    #[test]
    fn no_opening_is_false_on_local_chains_and_unjudged_off_them() {
        for chain in auditview::LOCAL_CHAINS {
            assert_eq!(no_opening(chain), Judged::False, "{chain}");
        }
        for chain in [84532, 11155111, 8453, 1] {
            assert_eq!(no_opening(chain), Judged::Unjudged(Unjudged::NoAuditView), "{chain}");
        }
    }

    /// A local run that judged every claim prints the very lines it printed before the unjudged
    /// split (infra/rehearsal/gate.py, sim/fast/harness.py and smoke.sh read them).
    #[test]
    fn a_fully_judged_report_prints_the_lines_as_before() {
        let mut t = Tally::default();
        for _ in 0..5 {
            t.add(LANE_P, true, Judged::Honest, false, false);
        }
        t.add(LANE_P, false, Judged::False, true, true); // a replay, slashed
        t.add(LANE_T, false, Judged::False, true, false); // a false claim, slashed
        t.add(LANE_T, true, Judged::Honest, true, false); // challenged, proven, settled
        assert_eq!((t.fills_settled(), t.slashed), (6, 2));
        assert_eq!(
            t.lines(0, 0, 31337),
            [
                "SAFETY: forged checkpoints finalized = 0, honest checkpoints slashed = 0, false claims settled = 0, honest fills slashed = 0",
                "LIVENESS: honest fills settled = 6",
                "REPLAYS (false claims citing a payment another fill claimed): 1 finished, settled = 0, slashed or voided = 1",
            ]
        );
        assert_eq!(
            t.lane_lines(),
            [
                "LANE T: honest fills settled = 1, false claims slashed or voided = 1, replays slashed or voided = 0, replays settled = 0",
                "LANE P: honest fills settled = 5, false claims slashed or voided = 1, replays slashed or voided = 1, replays settled = 0",
            ]
        );
    }

    /// The private testnet on 84532: the house's Lane P claims settled unchallenged, but the
    /// report can't open their payments (the audit view is refused there). They are unjudged, not
    /// false claims settled and not honest fills; a real false claim still counts as false.
    #[test]
    fn claims_the_report_cannot_judge_are_counted_apart() {
        let mut t = Tally::default();
        for _ in 0..30 {
            t.add(LANE_P, true, Judged::Unjudged(Unjudged::NoAuditView), false, false);
        }
        t.add(LANE_P, true, Judged::Unjudged(Unjudged::NoAuditView), true, false); // challenged, then settled
        t.add(LANE_P, true, Judged::Unjudged(Unjudged::NoAuditView), false, true); // its tag cited twice
        t.add(LANE_P, false, Judged::Unjudged(Unjudged::SourceDown), true, false);
        t.add(LANE_P, true, Judged::False, false, false); // its Halo2 proof fails: judged
        assert_eq!((t.fills_settled(), t.slashed), (33, 1));
        let lines = t.lines(0, 0, 84532);
        assert_eq!(
            lines,
            [
                "SAFETY: forged checkpoints finalized = 0, honest checkpoints slashed = 0, false claims settled = 1, honest fills slashed = 0 (judged claims only; unjudged settled = 32, unjudged slashed or voided = 1)",
                "LIVENESS: honest fills settled = 0, unjudged settled = 32",
                "UNJUDGED: settled = 32, slashed or voided = 1; Lane P memo unread = 32 (no opening found, and the test-only audit view that holds them is refused on chain 84532), Zcash source error = 1; weaker check, not the audit: settled, never challenged, tag cited by no other claim, anchor and payment proof valid on our Zcash chain = 30",
                "REPLAYS (false claims citing a payment another fill claimed): 0 finished, settled = 0, slashed or voided = 0",
            ]
        );
        assert_eq!(
            t.lane_lines()[1],
            "LANE P: honest fills settled = 0, false claims slashed or voided = 0, replays slashed or voided = 0, replays settled = 0, unjudged settled = 32, unjudged slashed or voided = 1"
        );
        assert!(!t.lane_lines()[0].contains("unjudged"), "Lane T judged everything");
        // The old parsers still find their numbers in the same places (they search, unanchored).
        assert!(lines[0].starts_with("SAFETY: forged checkpoints finalized = 0, honest checkpoints slashed = 0, false claims settled = 1, honest fills slashed = 0"));
        assert!(lines[1].starts_with("LIVENESS: honest fills settled = 0"));
        let fronts = Fronts { fronted: 2, settled: 2, unjudged_settled: 2, ..Default::default() };
        assert_eq!(
            fronts.line(),
            "FRONTS: fronted fills = 2, settled = 2, released = 0, live = 0, false claims settled on fronted fills = 0, unjudged settled on fronted fills = 2"
        );
    }

    #[test]
    fn log_once_ignores_countdowns_but_not_state_changes() {
        let a = note_shape("fronted fill #2: queued (not stuck): anchor capacity in 11 light-client blocks (~44 s), settle slot in 41 s");
        let b = note_shape("fronted fill #2: queued (not stuck): anchor capacity in 10 light-client blocks (~40 s), settle slot in 40 s");
        assert_eq!(a, b, "a countdown is the same note");
        assert_ne!(a, note_shape("fronted fill #2: queued (not stuck): settle slot in 3 s"), "a new wait reason logs again");
    }

    #[test]
    fn two_stage_windows() {
        let w = Windows { respond: 120, late: 300 };
        assert_eq!(w.deadline(1000), 1420);
        assert!(w.can_answer(1000, 1419) && !w.can_answer(1000, 1420), "the next block must still be <= the deadline");
        assert!(!w.can_slash(1000, 1420) && w.can_slash(1000, 1421), "slash only after both stages");
        assert!(!w.past_stage1(1000, 1120) && w.past_stage1(1000, 1121));
        assert_eq!(w.stage(1000, 1100), "");
        assert!(w.stage(1000, 1200).contains("stage 2"));
    }

    #[test]
    fn challenge_bond_covers_a_doubled_base_fee() {
        assert_eq!(ChallengeBond::scaled(U256::from(800_000u64), 25_000_000_000), U256::from(40_000_000_000_000_000u64));
        assert_eq!(ChallengeBond::scaled(U256::MAX, 2), U256::MAX, "saturates");
    }

    #[test]
    fn checkpoint_statement_abi_is_v007() {
        // verifyCheckpoint's statement tuple (IZcashProofVerifier, v0.07): nine fields.
        let s = CheckpointStatement { maxTime: 7, chainWork: U256::from(5u64), ..Default::default() };
        assert_eq!(s.abi_encode().len(), 9 * 32);
        let sel = ILightClient::postCheckpointCall::SELECTOR;
        assert_eq!(sel, keccak256("postCheckpoint(uint32,bytes32,bytes32,uint256)")[..4]);
    }

    #[test]
    fn hpay_is_head_plus_margin_inside_the_escrow_bounds() {
        // Mainnet defaults: minPayLead 154, maxPayWindow 440, margin 120.
        // Light client 200 behind the head: head + 120 is inside [tip + 154, tip + 440].
        assert_eq!(pick_hpay(1_000, 1_200, 154, 440, 120), Some(1_320));
        // Lagging 298 (the model's worst case): still head + 120 = tip + 418 <= tip + 440.
        assert_eq!(pick_hpay(1_000, 1_298, 154, 440, 120), Some(1_418));
        // Lagging more: capped at tip + 440, still >= head + 5.
        assert_eq!(pick_hpay(1_000, 1_400, 154, 440, 120), Some(1_440));
        // Lagging so far that the cap leaves under 5 blocks to mine: no reservation.
        assert_eq!(pick_hpay(1_000, 1_436, 154, 440, 120), None);
        // Light client close to the head: raised to the minimum lead.
        assert_eq!(pick_hpay(1_000, 1_010, 154, 440, 120), Some(1_154));
        // Sim bounds (3, 60): the cap rules.
        assert_eq!(pick_hpay(500, 510, 3, 60, 120), Some(560));
        // Never outside the bounds, never below head + 5.
        for lag in 0..600u32 {
            if let Some(h) = pick_hpay(10_000, 10_000 + lag, 154, 440, 120) {
                assert!((10_154..=10_440).contains(&h) && h >= 10_000 + lag + MIN_MINE_BLOCKS);
            }
        }
        assert_eq!(pick_hpay(u32::MAX - 10, u32::MAX, 154, 440, 120), None);
    }

    #[test]
    fn a_poll_reads_a_bounded_catch_up() {
        // Caught up: nothing; one block: one range.
        assert!(scan_chunks(101, 100, 200, 8).is_empty());
        assert_eq!(scan_chunks(100, 100, 200, 8), vec![(100, 100)]);
        // Behind by 1,000 blocks at 200 a chunk: five chunks, the last one ends at the head.
        assert_eq!(scan_chunks(1, 1_000, 200, 8), vec![(1, 200), (201, 400), (401, 600), (601, 800), (801, 1_000)]);
        // Behind by two days of 2 s blocks: at most `max` chunks a poll, contiguous.
        let c = scan_chunks(68_236_296, 68_336_296, 200, 8);
        assert_eq!(c.len(), 8);
        assert!(c.windows(2).all(|w| w[1].0 == w[0].1 + 1));
        assert_eq!(c[7].1, 68_236_296 + 8 * 200 - 1);
        // max 0 or chunk 0 still reads (one chunk, one block).
        assert_eq!(scan_chunks(5, 10, 0, 0), vec![(5, 5)]);
    }

    #[cfg(feature = "zwallet")]
    #[test]
    fn every_lp_skip_says_why() {
        let root = B256::repeat_byte(0x36);
        assert!(catchup_note(1_600, 2_000, 400, 200, 8).is_none(), "one poll from the head is caught up");
        let n = catchup_note(100_000, 68_336_296, 68_236_296, 200, 8).unwrap();
        assert!(n.contains("100000 blocks behind") && n.contains("about 32 rounds"), "{n}");
        assert_eq!(order_unfillable(true, false, 0, true, root).as_deref(), Some("cancelled"));
        assert_eq!(order_unfillable(false, true, 0, true, root).as_deref(), Some("nothing left to fill"));
        assert!(order_unfillable(false, false, MAX_FILLS as u16, true, root).unwrap().contains("receivers used"));
        let r = order_unfillable(false, false, 3, false, root).unwrap();
        assert!(r.contains(&format!("{root}.json")) && r.contains("RECEIVERS_ALSO"), "{r}");
        assert_eq!(order_unfillable(false, false, 3, true, root), None);
    }

    fn tree() -> (Vec<(String, B256)>, RecvTree) {
        let leaves: Vec<(String, B256)> = (0..MAX_FILLS).map(|j| (format!("tmLeaf{j}"), keccak256(U256::from(j).to_be_bytes::<32>()))).collect();
        let t = RecvTree::new(leaves.iter().map(|(a, s)| lane_t_leaf(a, *s)).collect());
        (leaves, t)
    }

    #[test]
    fn receiver_path_opens_only_its_own_leaf() {
        let (leaves, t) = tree();
        for k in [0u16, 1, 2, 127, 128, 254, 255] {
            let (a, s) = &leaves[k as usize];
            let path = t.path(k);
            assert_eq!(recv_root_from_path(lane_t_leaf(a, *s), k, &path), t.root(), "leaf {k}");
            assert_ne!(recv_root_from_path(lane_t_leaf(a, *s), k ^ 1, &path), t.root(), "leaf {k} at another index");
            let (b, s2) = &leaves[(k ^ 1) as usize];
            assert_ne!(recv_root_from_path(lane_t_leaf(b, *s2), k, &path), t.root(), "another receiver at leaf {k}");
        }
    }

    /// Matches the Solidity side: node = keccak256(abi.encodePacked(left, right)).
    #[test]
    fn recv_node_is_packed_keccak() {
        let (l, r) = (B256::repeat_byte(1), B256::repeat_byte(2));
        let mut packed = [0u8; 64];
        packed[..32].copy_from_slice(l.as_slice());
        packed[32..].copy_from_slice(r.as_slice());
        assert_eq!(recv_node(l, r), keccak256(packed));
        assert_ne!(recv_node(l, r), recv_node(r, l));
    }

    /// The watcher's duplicate-tag rule: a claim whose tag another fill's live or settled claim
    /// also cites; a slashed (released) claim or a claim on another tag doesn't count.
    #[test]
    fn duplicate_tag_rule() {
        let (a, b, c) = (B256::repeat_byte(0xa), B256::repeat_byte(0xb), B256::repeat_byte(0xc));
        let fill = |status: u8, claim: u8, tag: B256| Fill { status, claimStatus: claim, paymentTag: tag, ..Default::default() };
        let fills: BTreeMap<U256, Fill> = [
            (1u64, fill(FILL_RESERVED, CL_PENDING, a)),
            (2, fill(FILL_RESERVED, CL_CHALLENGED, a)),
            (3, fill(FILL_RESERVED, CL_PENDING, b)),
            (4, fill(FILL_RELEASED, CL_NONE, b)), // slashed earlier
            (5, fill(FILL_SETTLED, CL_NONE, c)),
            (6, fill(FILL_RESERVED, CL_PENDING, c)),
        ]
        .into_iter()
        .map(|(k, v)| (U256::from(k), v))
        .collect();
        let tags: BTreeMap<U256, B256> = fills.iter().map(|(k, f)| (*k, f.paymentTag)).collect();
        let mut d = DupTags::default();
        let mut look = |id: u64, tag: B256| d.other_claim_with(&tags, U256::from(id), tag, |i| Ok(fills[&i].clone())).unwrap().map(|x| x.to::<u64>());
        assert_eq!(look(1, a), Some(2), "both live: challenge each");
        assert_eq!(look(2, a), Some(1));
        assert_eq!(look(3, b), None, "the other citing claim was slashed");
        assert_eq!(look(6, c), Some(5), "the tag already settled another fill");
        assert!(!sees_binding(LANE_P), "watchers can't read a shielded memo");
        assert!(sees_binding(LANE_T), "the OP_RETURN is public");
    }

    #[test]
    fn lane_t_data_roundtrip() {
        let (leaves, t) = tree();
        let (a, s) = &leaves[9];
        let data = lane_t_data("ab".repeat(32).as_str(), 3, a, *s, t.path(9));
        let (txid, vout, taddr, salt, path) = <(String, u32, String, B256, RecvPath)>::abi_decode_params(&data).unwrap();
        assert_eq!((txid.len(), vout, taddr.as_str(), salt), (64, 3, a.as_str(), *s));
        assert_eq!(recv_root_from_path(lane_t_leaf(&taddr, salt), 9, &path), t.root());
    }

    // ---- the worker review's fixes (B7, B15, B17, B19, B1+B8) ----

    fn claim_posted(fill: u64, lane: u8, tag: B256, data: &[u8]) -> rpc::Log {
        let ev = IEscrow::ClaimPosted { fillId: U256::from(fill), checkpointId: 3, lane, paymentTag: tag, data: data.to_vec().into() };
        let l = alloy_sol_types::SolEvent::encode_log_data(&ev);
        rpc::Log { address: Address::ZERO, topics: l.topics().to_vec(), data: l.data.to_vec(), block: 1, tx: B256::ZERO, index: 0 }
    }

    /// B15: logs are a union over the sources, so one source can add a `ClaimPosted` log of its
    /// own. The claim to judge is the one whose data hashes to the fill's `dataHash`.
    #[test]
    fn a_claim_log_that_is_not_the_fills_data_is_not_judged() {
        let (truth, lie) = (b"the claim the escrow recorded".to_vec(), b"what one source made up".to_vec());
        let tag = B256::repeat_byte(7);
        let fid = U256::from(7);
        // Only the made-up log so far: nothing to judge.
        let mut book = Book::default();
        book.ingest(&[claim_posted(7, LANE_T, tag, &lie)]);
        assert_eq!(book.claim_matching(fid, LANE_T, keccak256(&truth)), None);
        // The true one arrives, then another made-up one, the newest log of the fill.
        book.ingest(&[claim_posted(7, LANE_T, tag, &truth), claim_posted(7, LANE_T, tag, b"a later lie")]);
        assert_eq!(book.claims[&fid].1, b"a later lie".to_vec(), "the newest log is not the claim");
        assert_eq!(book.claim_matching(fid, LANE_T, keccak256(&truth)), Some(&(LANE_T, truth.clone())));
        // The same data posted on another lane is not this claim either.
        assert_eq!(book.claim_matching(fid, LANE_P, keccak256(&truth)), None);
        // A flood of made-up logs stays bounded.
        for i in 0..100u32 {
            book.ingest(&[claim_posted(7, LANE_T, tag, &i.to_be_bytes())]);
        }
        assert_eq!(book.claim_posts[&fid].len(), CLAIM_POSTS_KEPT);
    }

    /// B7: a fill claimed again (after a slash) with other data is another claim: its verdict
    /// is not the first one's.
    #[test]
    fn a_claim_verdict_is_cached_for_one_claim_not_for_the_fill() {
        let first = Fill { postedAt: 100, paymentTag: B256::repeat_byte(1), dataHash: B256::repeat_byte(2), ..Default::default() };
        let again = Fill { postedAt: 400, paymentTag: B256::repeat_byte(1), dataHash: B256::repeat_byte(3), ..Default::default() };
        let fid = U256::from(9);
        let mut cache: BTreeMap<ClaimKey, bool> = BTreeMap::new();
        cache.insert(claim_key(fid, &first), true);
        assert_eq!(cache.get(&claim_key(fid, &first)), Some(&true), "the same claim next round: cached");
        assert_eq!(cache.get(&claim_key(fid, &again)), None, "the second claim on the fill must be judged");
        let same_data_later = Fill { postedAt: 900, ..first.clone() };
        assert_eq!(cache.get(&claim_key(fid, &same_data_later)), None, "re-posted later: judged again");
    }

    /// A zebrad for one transaction: `mode` says how `getrawtransaction` and `getblock` answer.
    fn zebrad(txid: &'static str, taddr: &'static str, mode: &'static str) -> Zcash {
        use serde_json::json;
        let url = succ::mock::serve_fn(move |req| {
            let id = req["id"].clone();
            let err = |code: i64, m: &str| Some(json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": m}}));
            let ok = |v: serde_json::Value| Some(json!({"jsonrpc": "2.0", "id": id, "result": v}));
            match (req["method"].as_str().unwrap_or(""), mode) {
                ("getrawtransaction", "missing") => err(-5, "No such mempool or main chain transaction"),
                ("getrawtransaction", "busy") => err(-28, "Loading block index"),
                ("getrawtransaction", "down") => None,
                ("getrawtransaction", _) => ok(json!({"height": 150, "vout": [{"valueZat": 1000, "scriptPubKey": {"addresses": [taddr], "hex": ""}}]})),
                ("getblock", "no block") => err(-28, "Loading block index"),
                ("getblock", _) => ok(json!({"tx": [txid]})),
                _ => err(-32601, "no such method"),
            }
        });
        Zcash::new(url)
    }

    /// B17: FALSE needs the node's own "no such transaction". A node that is busy or silent,
    /// or a block we could not read, is `Unavailable`: the watcher waits (F2 near the deadline).
    #[test]
    fn a_lane_t_claim_is_false_only_on_a_definite_not_found() {
        const TXID: &str = "abababababababababababababababababababababababababababababababab";
        const TADDR: &str = "tmReceiver";
        let (salt, path) = (B256::repeat_byte(1), [B256::repeat_byte(2); RECV_DEPTH]);
        let data = lane_t_data(TXID, 0, TADDR, salt, path);
        let f = Fill { paymentTag: lane_t_tag(TXID, 0), amount: U256::from(1000), ..Default::default() };
        let s = PaymentStatement { recvRoot: recv_root_from_path(lane_t_leaf(TADDR, salt), 0, &path), leafIndex: 0, minHeight: 100, maxHeight: 200, ..Default::default() };
        let judge = |mode| lane_t_holds(&zebrad(TXID, TADDR, mode), &f, &s, &data, false);
        assert!(judge("ok").unwrap(), "the true claim holds");
        assert!(!judge("missing").unwrap(), "the node says there is no such transaction: FALSE");
        for mode in ["busy", "down", "no block"] {
            let e = judge(mode).expect_err(mode);
            assert!(e.downcast_ref::<rpc::Unavailable>().is_some(), "{mode}: an error is not absence, got {e:#}");
        }
        // A txid no node could hold needs no node to be false.
        let junk = lane_t_data("not-a-txid", 0, TADDR, salt, path);
        let f2 = Fill { paymentTag: lane_t_tag("not-a-txid", 0), ..f.clone() };
        assert!(!lane_t_holds(&zebrad(TXID, TADDR, "down"), &f2, &s, &junk, false).unwrap());
    }

    /// A9a (4), as B17: the cap sweep is over (and another may go out) only when its
    /// transaction is mined, or is past its expiry and the node's own answer is "no such
    /// transaction". A busy or silent node past the expiry is an error: the LP waits.
    #[cfg(feature = "zwallet")]
    #[test]
    fn a_cap_sweep_is_not_given_up_on_an_rpc_error() {
        const TXID: &str = "abababababababababababababababababababababababababababababababab";
        let pending = |mode, tip| cap_sweep_pending(&zebrad(TXID, "tmX", mode), TXID, 200, tip);
        assert!(!pending("ok", 180).unwrap(), "mined: done");
        assert!(pending("missing", 180).unwrap(), "not seen yet, before its expiry: wait");
        assert!(!pending("missing", 201).unwrap(), "past its expiry and the node says it has none: done");
        for mode in ["busy", "down"] {
            let e = pending(mode, 500).expect_err(mode);
            assert!(e.downcast_ref::<rpc::Unavailable>().is_some(), "{mode}: an error is not absence, got {e:#}");
        }
    }

    /// B19: a round that fails costs that round only; what the watcher learned is kept.
    #[test]
    fn a_failed_round_keeps_the_watchers_state() {
        // The state: verdicts cached so far. Round 2 fails after caching one.
        let mut verdicts: Vec<u32> = vec![];
        let mut failures = vec![];
        let mut pauses = 0;
        run_rounds(
            &mut verdicts,
            |v| {
                let round = v.len() as u32 + 1;
                v.push(round);
                if round == 2 {
                    anyhow::bail!("eth_call: no EVM source answered");
                }
                Ok(round < 4)
            },
            |e| failures.push(e.to_string()),
            || pauses += 1,
        );
        assert_eq!(verdicts, vec![1, 2, 3, 4], "nothing learned before or in the failed round is lost");
        assert_eq!(failures, vec!["eth_call: no EVM source answered".to_string()]);
        assert_eq!(pauses, 3, "a failed round waits like any other");
    }

    /// B1 + B8: which commands own the data directory, which only add a journal record, and
    /// which never write.
    #[test]
    fn every_command_has_its_access_to_the_data_directory() {
        for r in ["lp", "watcher", "poster", "prover", "executor", "fronter", "house", "user", "miner", "keyd"] {
            assert_eq!(Access::of(r), Access::Owner, "{r}");
        }
        for r in ["open", "intent", "front-offer"] {
            assert_eq!(Access::of(r), Access::Guest, "{r}");
        }
        for r in ["status", "report", "balance", "inflight", "premium", "front-quote", "front-cancel", "front-revoke", "fronter-report", "fronter-check", "zsweep", "sweep-gas", "burn", "burn-scan", "mint-claim", "faucet-claim"] {
            assert_eq!(Access::of(r), Access::Reader, "{r}");
        }
        let dir = std::env::temp_dir().join(format!("p00r-access-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let logged = std::cell::RefCell::new(vec![]);
        let log = |m: String| logged.borrow_mut().push(m);
        // A reader never locks and never writes the journal.
        assert!(!Access::Reader.take(&dir, log).unwrap());
        assert!(!dir.exists());
        // Beside a running worker (the lock is held): a guest works without the journal record.
        let worker = datalock::DirLock::acquire(&dir).unwrap();
        assert!(!Access::Guest.take(&dir, log).unwrap());
        assert!(logged.borrow().iter().any(|m| m.contains("adds no journal record")), "{logged:?}");
        drop(worker);
        // Alone: the guest takes the lock and writes its record. (A few tries: a process another
        // test is starting may hold a copy of the descriptor until its exec.)
        let took = (0..40).any(|_| Access::Guest.take(&dir, log).unwrap() || { std::thread::sleep(Duration::from_millis(50)); false });
        assert!(took);
        assert!(Access::Owner.take(&dir, log).unwrap(), "the same process already holds it");
    }
}
