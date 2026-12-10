//! The multichain p00ls pilot, the user's side (**stage: private testnet**: Base Sepolia 84532 and
//! Arbitrum Sepolia 421614 p00ls, the hub on Sepolia 11155111; test assets with no value; a
//! stand-in verifier, so spends are the pilot operator's only). Pure, like the rest of the core:
//! the caller reads the chains and sends what this returns.
//!
//! An inter-EVM transfer through the pilot, and who does each step (`infra/multichain-pilot/mc_live.py`
//! is the house relayer's driver):
//!
//! | Step | Who | Here |
//! |---|---|---|
//! | deposit on the source p00l | you | [`calldata::deposit`] (after [`calldata::approve`]) |
//! | exit to the destination chain (two parts) | you | [`plan_spend`] with an [`ExitTo`] |
//! | push the route root (L2 → L1) | the house, or you | [`calldata::push`] |
//! | Base: prove (~1.3 h), finalize (~5 days) | the house; finalize also you | [`calldata::op_finalize_external`] |
//! | Arbitrum: execute after the assertion confirms (~20–52 min) | the house, or you | [`calldata::arb_execute`] |
//! | forward from the hub (L1 → L2) | the house, or you | [`calldata::forward`] |
//! | the destination inbox accepts | the rollup | — |
//! | claim on the destination p00l | you | [`plan_spend`] naming the foreign root |
//!
//! [`assess`] turns what the caller read into one status: the phase, who acts next, and the
//! earliest time with its source (the measured waits in [`timing`]).
//!
//! **The stand-in verifier.** The deployed pilot p00ls take spends from `PilotSplitVerifier`,
//! which checks the split protocol's two halves against each other but not the statement, and
//! accepts part 1 only from its operator (`tx.origin`). So a spend here carries a stand-in
//! proof ([`standin_state`]), its nullifiers and commitments are derived from a journey seed
//! ([`derive`]), and only the operator's key can send it. The extHash preimages ([`ext_hash`],
//! [`exit_hash`]) and the public values are the p00l's own, so a real P2 proof slots in later.

use crate::error::{Error, Result, invalid, malformed};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use alloy_primitives::aliases::U96;
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
pub use alloy_sol_types::{SolCall, SolEvent, SolValue};
/// keccak256 (re-exported for clients that link no alloy crate of their own).
pub use alloy_primitives::keccak256 as keccak;
use serde_json::Value;

/// The contracts' ABI as the pilot uses it (`contracts/src/multichain`, the deployed pilot).
#[allow(missing_docs)]
pub mod abi {
    alloy_sol_types::sol! {
        #![sol(all_derives)]
        /// `P00lLib.RootMsg`: a route root as it travels (L2 → hub → L2).
        struct RootMsg {
            uint256 srcChainId;
            address srcOutbox;
            uint256 destChainId;
            address destPool;
            uint256 root;
            uint64 leafCount;
            uint32[4] dstAssetIds;
            uint128[4] burnedOut;
            uint128[4] feesOut;
            address pusher;
            address forwarder;
        }

        /// `PrivatePoolV2X`.
        interface IP00lX {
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
            struct Exit {
                uint256 destChainId;
                address destPool;
                uint256 pB;
                uint96 carryFee;
            }
            function deposit(uint32 assetId, uint96 amount, uint256 p, bytes ciphertext) external returns (uint256 commitment, uint256 leafIndex);
            function transactPart1(TxArgs t, ExtHead h) external returns (bytes32 key);
            function transactPart2(TxArgs t, ExtData e, bytes state) external payable;
            function transactPart1Exit(TxArgs t, ExtHead h, Exit x) external returns (bytes32 key);
            function transactPart2Exit(TxArgs t, ExtData e, Exit x, bytes state) external;
            function currentRoot() external view returns (uint256 root, uint256 rootIndex);
            function currentForeignRoot(uint8 route) external view returns (uint256 root, uint256 rootIndex, uint64 at);
            function assetIds() external view returns (uint32[4] ids);
            function minDeposit(uint256 assetId) external view returns (uint256 m);
            function claimDelay() external view returns (uint256 d);
            function ringStep() external view returns (uint256 s);
            function lockSeconds() external view returns (uint256 s);
            function verifier() external view returns (address v);
            function nullifierSpent(uint256 nullifier) external view returns (bool spent);
            function extHashHead(ExtHead h) external view returns (uint256 d);
            function exitHashHead(ExtHead h, Exit x) external view returns (uint256 d);
            function part1State(TxArgs t, ExtHead h, uint256 ext) external view returns (bytes state);
            event Deposited(uint256 indexed assetId, uint256 amount, uint256 commitment, uint256 leafIndex, uint256 rootSeq, bytes ciphertext);
            event TransactBegun(bytes32 indexed key, uint256 nullifier0, uint256 nullifier1, uint256 until, bytes32 stateHash);
            event ForeignRoot(uint256 indexed route, uint256 seq, uint256 root, uint64 leafCount);
        }

        /// `PilotSplitVerifier` (the stand-in).
        interface IStandIn {
            function operator() external view returns (address op);
            function WHAT() external view returns (string what);
        }

        /// `PoolStarkVerifierP2` (the real verifier of the visitor profile): what the CLI reads to tell it from the stand-in.
        interface IP2 {
            function NUM_PUBLIC_VALUES() external view returns (uint256 n);
            function CONFIG_NUM_QUERIES() external view returns (uint256 q);
            function POOL_TRANSACT_AIR_ID() external view returns (uint256 id);
        }

        /// `P00lOutbox`.
        interface IOutbox {
            struct RouteInfo {
                uint256 destChainId;
                address destPool;
                address destInbox;
                uint8 kind;
                address messenger;
                uint64 minGas;
                uint32[4] dstAssetIds;
            }
            function push(uint256 destChainId, address beneficiary, uint64 gasLimit, uint256 maxSubmissionCost, uint256 maxFeePerGas) external payable;
            function leafCountOf(uint256 destChainId) external view returns (uint64 n);
            function routeOf(uint256 destChainId) external view returns (RouteInfo r);
            function denominations(uint256 assetIndex) external view returns (uint256[3] d);
            function exitsOpen() external view returns (bool open);
            event Exited(uint256 indexed destChainId, uint64 leafIndex, uint256 commitment, uint32 dstAssetId, uint256 value, uint256 carryFee, bytes ciphertext);
            event RootPushed(uint256 indexed destChainId, uint256 root, uint64 leafCount, address pusher);
        }

        /// `P00lInbox`.
        interface IInbox {
            struct RouteState {
                uint64 leafCount;
                uint64 acceptedAt;
                uint32 accepted;
                uint128[4] burnedOut;
                uint128[4] feesOut;
            }
            function routeOf(uint256 srcChainId) external view returns (uint8 route, address srcOutbox, address sender);
            function stateOf(uint8 route) external view returns (RouteState s);
            event RootAccepted(uint8 indexed route, uint256 root, uint64 leafCount, address pusher, address forwarder, uint64 acceptedAt);
        }

        /// `P00lHubL1`.
        interface IHub {
            struct Spoke {
                uint256 chainId;
                address outbox;
                address inbox;
                uint8 l2ToL1Kind;
                address l1Receiver;
                uint8 l1ToL2Kind;
                address l1ToL2Messenger;
                uint64 minGas;
            }
            function receiveFromL2(RootMsg m) external;
            function forward(RootMsg m, address forwarder, uint64 gasLimit, uint256 maxSubmissionCost, uint256 maxFeePerGas) external payable;
            function arrivedAt(bytes32 msgHash) external view returns (uint64 at);
            function spokeOf(uint256 chainId) external view returns (Spoke s);
            event Forwarded(bytes32 indexed msgHash, uint256 indexed destChainId, address forwarder);
        }

        /// The OP Stack portal on Sepolia (Base Sepolia's `OptimismPortal2`).
        interface IOpPortal {
            struct WithdrawalTransaction {
                uint256 nonce;
                address sender;
                address target;
                uint256 value;
                uint256 gasLimit;
                bytes data;
            }
            function finalizeWithdrawalTransactionExternalProof(WithdrawalTransaction _tx, address _proofSubmitter) external;
            function provenWithdrawals(bytes32 withdrawalHash, address submitter) external view returns (address disputeGameProxy, uint64 timestamp);
            function finalizedWithdrawals(bytes32 withdrawalHash) external view returns (bool done);
            function proofMaturityDelaySeconds() external view returns (uint256 s);
            function checkWithdrawal(bytes32 withdrawalHash, address proofSubmitter) external view;
        }

        /// A dispute game (status 0 IN_PROGRESS, 1 CHALLENGER_WINS, 2 DEFENDER_WINS).
        interface IGame {
            function status() external view returns (uint8 s);
            function createdAt() external view returns (uint64 t);
            function resolvedAt() external view returns (uint64 t);
        }

        /// OP's `L2ToL1MessagePasser` (0x4200…0016).
        interface IPasser {
            event MessagePassed(uint256 indexed nonce, address indexed sender, address indexed target, uint256 value, uint256 gasLimit, bytes data, bytes32 withdrawalHash);
        }

        /// The local anvils' `MockL2ToL1MessagePasser` (`P00lMocks.sol`).
        interface IMockPasser {
            event MessagePassed(uint256 indexed nonce, address indexed sender, address indexed target, uint256 gasLimit, bytes data);
        }

        /// Arbitrum's `ArbSys` (0x…64).
        interface IArbSys {
            event L2ToL1Tx(address caller, address indexed destination, uint256 indexed hash, uint256 indexed position, uint256 arbBlockNum, uint256 ethBlockNum, uint256 timestamp, uint256 callvalue, bytes data);
        }

        /// The local anvils' `MockArbSys`.
        interface IMockArbSys {
            event L2ToL1Tx(uint256 indexed position, address indexed caller, address indexed destination, bytes data);
        }

        /// Arbitrum's L1 `Outbox` and its `NodeInterface` (0x…C8 on the L2).
        interface IArbOutbox {
            function executeTransaction(bytes32[] proof, uint256 index, address l2Sender, address to, uint256 l2Block, uint256 l1Block, uint256 l2Timestamp, uint256 value, bytes data) external;
            function isSpent(uint256 index) external view returns (bool spent);
            function constructOutboxProof(uint64 size, uint64 leaf) external view returns (bytes32 send, bytes32 root, bytes32[] proof);
        }

        /// Arbitrum's L1 side: the delayed inbox (a retryable's submission fee), the bridge, the rollup.
        interface IArbL1 {
            function calculateRetryableSubmissionFee(uint256 dataLength, uint256 baseFee) external view returns (uint256 fee);
            function rollup() external view returns (address r);
            function outbox() external view returns (address o);
            event AssertionConfirmed(bytes32 indexed assertionHash, bytes32 blockHash, bytes32 sendRoot);
        }

        /// The OP portal's delays (on the portal or its anchor-state registry, by version).
        interface IOpDelays {
            function anchorStateRegistry() external view returns (address a);
            function disputeGameFinalityDelaySeconds() external view returns (uint256 s);
        }

        /// The pilot's test assets (`MultichainTestAsset`, an ERC-20).
        interface IAsset {
            function approve(address spender, uint256 value) external returns (bool ok);
            function balanceOf(address who) external view returns (uint256 b);
            function allowance(address owner, address spender) external view returns (uint256 a);
            function decimals() external view returns (uint8 d);
        }
    }
}

use abi::{IArbOutbox, IHub, IOpPortal, IOutbox, IP00lX, RootMsg};

// ------------------------------------------------------------------ chains and the deployment

/// Sepolia: the hub.
pub const HUB_CHAIN: u64 = 11_155_111;
/// Base Sepolia: an OP Stack spoke.
pub const BASE_CHAIN: u64 = 84_532;
/// Arbitrum Sepolia: an Arbitrum spoke.
pub const ARB_CHAIN: u64 = 421_614;
/// The local anvils of `mc-pilot.sh local` (hub only on 31337; OP-like 31338; Arbitrum-like 3133731).
pub const LOCAL_HUB_CHAIN: u64 = 31_337;
pub const LOCAL_OP_CHAIN: u64 = 31_338;
pub const LOCAL_ARB_CHAIN: u64 = 3_133_731;

/// `P00lLib.L2_OP` and `P00lLib.L2_ARB`: how a spoke's messages reach the hub.
pub const KIND_OP: u8 = 11;
pub const KIND_ARB: u8 = 12;
/// `L1ToL2.ARB_INBOX`: the hub reaches the spoke with a retryable ticket (ETH attached).
pub const L1L2_ARB_INBOX: u8 = 2;
/// `P00lHubL1.FORWARD_EXCLUSIVE`: for this long after a root reaches the hub, only its pusher forwards it.
pub const FORWARD_EXCLUSIVE: u64 = 3600;
/// `PrivatePoolV2X.FOREIGN_FLAG`: a spend's `rootIndex` naming an inbound route's carried root.
pub fn foreign_flag() -> U256 {
    U256::from(1) << 255
}
/// `PrivatePoolV2X.CT_LEN`: a note ciphertext's length (the pilot's are zero bytes).
pub const CT_LEN: usize = 1185;
/// The pilot's asset symbols in the p00l's order (asset index 0, 1, 2).
pub const ASSETS: [&str; 3] = ["mUSD", "mBTC", "mETH"];
/// BabyBear's p (a canonical digest has eight 32-bit lanes below it).
pub const P: u32 = 2_013_265_921;

/// The pilot as deployed (`mc-pilot.json`, a copy of the deploy record's address files).
pub const PILOT_JSON: &str = include_str!("mc-pilot.json");

/// How a spoke reaches the hub.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum L2Kind {
    /// OP Stack: an L2 → L1 withdrawal, proven against a dispute game, finalized after ~5 days.
    Op,
    /// Arbitrum: an L2 → L1 message, executed once its assertion is confirmed.
    Arb,
}

impl L2Kind {
    pub fn of_chain(id: u64) -> Option<L2Kind> {
        match id {
            BASE_CHAIN | LOCAL_OP_CHAIN => Some(L2Kind::Op),
            ARB_CHAIN | LOCAL_ARB_CHAIN => Some(L2Kind::Arb),
            _ => None,
        }
    }

    pub fn code(self) -> u8 {
        match self {
            L2Kind::Op => KIND_OP,
            L2Kind::Arb => KIND_ARB,
        }
    }
}

/// One spoke: its p00l, outbox, inbox and assets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spoke {
    pub chain_id: u64,
    pub kind: L2Kind,
    pub pool: Address,
    pub outbox: Address,
    pub inbox: Address,
    pub verifier: Address,
    /// mUSD, mBTC, mETH.
    pub tokens: [Address; 3],
    /// Where a wallet's scan of the p00l and the outbox starts (`fromBlockL2`, else `fromBlock`
    /// in the deploy JSON, at or before the deploy; 0 when absent: the deployed pilot, whose
    /// spends are stand-ins). On Arbitrum the deploy script's `fromBlock` is `block.number`, an
    /// L1 block number: `fromBlockL2` (from the deploy's receipts) is the chain's own.
    pub from_block: u64,
    /// The p00l verifies real P2 proofs (the visitor profile, `"proofs": "p2"`); false: the
    /// pilot's stand-in.
    pub p2: bool,
}

/// The deployment: the hub and its two spokes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pilot {
    pub hub_chain: u64,
    pub hub: Address,
    pub operator: Address,
    /// The OP Stack spoke (Base Sepolia, or the OP-like anvil).
    pub base: Spoke,
    /// The Arbitrum spoke (Arbitrum Sepolia, or the Arbitrum-like anvil).
    pub arb: Spoke,
}

fn jaddr(o: &Value, k: &'static str) -> Result<Address> {
    o.get(k).and_then(Value::as_str).and_then(|s| s.parse().ok()).ok_or(Error::Malformed { field: k, why: "not an address" })
}

fn jchain(o: &Value) -> Result<u64> {
    o.get("chainId").and_then(Value::as_u64).ok_or(Error::Malformed { field: "chainId", why: "not a number" })
}

fn spoke_of(o: &Value) -> Result<Spoke> {
    let chain_id = jchain(o)?;
    let kind = L2Kind::of_chain(chain_id).ok_or(Error::Invalid { field: "chainId", why: "not a pilot spoke" })?;
    Ok(Spoke {
        chain_id,
        kind,
        pool: jaddr(o, "PrivatePoolV2X")?,
        outbox: jaddr(o, "P00lOutbox")?,
        inbox: jaddr(o, "P00lInbox")?,
        // The visitor profile names the P2 verifier; the pilot its stand-in.
        verifier: jaddr(o, "PoolStarkVerifierP2").or_else(|_| jaddr(o, "PilotSplitVerifier"))?,
        tokens: [jaddr(o, "mUSD")?, jaddr(o, "mBTC")?, jaddr(o, "mETH")?],
        from_block: o.get("fromBlockL2").or_else(|| o.get("fromBlock")).and_then(Value::as_u64).unwrap_or(0),
        p2: o.get("PoolStarkVerifierP2").is_some(),
    })
}

impl Pilot {
    /// The deployed pilot (Sepolia hub, Base Sepolia and Arbitrum Sepolia p00ls).
    pub fn deployed() -> Pilot {
        let v: Value = serde_json::from_str(PILOT_JSON).expect("mc-pilot.json");
        let c = &v["chains"];
        Pilot::from_chains(&c["11155111"], &c["84532"], &c["421614"]).expect("mc-pilot.json")
    }

    /// From the three `addresses-<chain>.json` files the deploy script writes (the hub's, then
    /// the two spokes' in any order): the deployed set, or a local run's.
    pub fn from_chains(hub: &Value, a: &Value, b: &Value) -> Result<Pilot> {
        let (sa, sb) = (spoke_of(a)?, spoke_of(b)?);
        let (base, arb) = match (sa.kind, sb.kind) {
            (L2Kind::Op, L2Kind::Arb) => (sa, sb),
            (L2Kind::Arb, L2Kind::Op) => (sb, sa),
            _ => return invalid("chainId", "one OP and one Arbitrum spoke"),
        };
        let hub_chain = jchain(hub)?;
        if L2Kind::of_chain(hub_chain).is_some() {
            return invalid("chainId", "the hub is not a spoke");
        }
        Ok(Pilot { hub_chain, hub: jaddr(hub, "P00lHubL1")?, operator: jaddr(hub, "operator")?, base, arb })
    }

    /// A spoke by name (`base`, `arb`, also `op`, `arbitrum`) or chain id.
    pub fn spoke(&self, name: &str) -> Option<&Spoke> {
        match name.trim().to_ascii_lowercase().as_str() {
            "base" | "op" | "base-sepolia" => Some(&self.base),
            "arb" | "arbitrum" | "arbitrum-sepolia" => Some(&self.arb),
            s => {
                let id: u64 = s.parse().ok()?;
                [&self.base, &self.arb].into_iter().find(|x| x.chain_id == id)
            }
        }
    }

    /// The other spoke.
    pub fn other(&self, chain_id: u64) -> Option<&Spoke> {
        if chain_id == self.base.chain_id {
            Some(&self.arb)
        } else if chain_id == self.arb.chain_id {
            Some(&self.base)
        } else {
            None
        }
    }
}

/// An asset index by symbol (`mUSD` 0, `mBTC` 1, `mETH` 2; any case).
pub fn asset_index(symbol: &str) -> Option<usize> {
    ASSETS.iter().position(|a| a.eq_ignore_ascii_case(symbol.trim()))
}

/// A chain's short name.
pub fn chain_name(id: u64) -> &'static str {
    match id {
        HUB_CHAIN => "sepolia",
        BASE_CHAIN => "base-sepolia",
        ARB_CHAIN => "arbitrum-sepolia",
        LOCAL_HUB_CHAIN => "local-hub",
        LOCAL_OP_CHAIN => "local-op",
        LOCAL_ARB_CHAIN => "local-arb",
        _ => "?",
    }
}

// ------------------------------------------------------------------ digests

/// `PrivatePoolV2X._digest`: big-endian 32-bit word i of `h`, mod p, in lane i.
pub fn digest(h: B256) -> U256 {
    let mut d = U256::ZERO;
    for i in 0..8 {
        let w = u32::from_be_bytes(h[4 * i..4 * i + 4].try_into().unwrap()) % P;
        d |= U256::from(w) << (32 * i);
    }
    d
}

/// `PrivatePoolV2X._canonical`: every 32-bit lane below p.
pub fn is_canonical(d: U256) -> bool {
    (0..8).all(|i| ((d >> (32 * i)) & U256::from(u32::MAX)) < U256::from(P))
}

/// A journey's derived digest: `digest(keccak256("p00rtal-mc-pilot-v1" ‖ seed ‖ label ‖ index as 4 bytes))`.
/// The pilot's nullifiers, commitments, deposit `p` and route-note `pB` (stand-ins: the stand-in
/// verifier does not check that they belong to a note).
pub fn derive(seed: &B256, label: &str, index: u32) -> U256 {
    digest(derive_bytes(seed, label, index))
}

fn derive_bytes(seed: &B256, label: &str, index: u32) -> B256 {
    let mut b = Vec::with_capacity(19 + 32 + label.len() + 4);
    b.extend_from_slice(b"p00rtal-mc-pilot-v1");
    b.extend_from_slice(seed.as_slice());
    b.extend_from_slice(label.as_bytes());
    b.extend_from_slice(&index.to_be_bytes());
    keccak256(&b)
}

/// The zero ciphertext the pilot's spends and deposits carry, and its keccak256.
pub fn zero_ciphertext() -> (Bytes, B256) {
    let ct = Bytes::from(alloc::vec![0u8; CT_LEN]);
    let h = keccak256(&ct);
    (ct, h)
}

fn u96(v: u128, field: &'static str) -> Result<U96> {
    if v >> 96 != 0 {
        return invalid(field, "above 2^96");
    }
    Ok(U96::from(v))
}

/// `PrivatePoolV2X._preimage`: the 13 words of an extHash.
pub fn ext_preimage(chain_id: u64, pool: Address, h: &IP00lX::ExtHead) -> Vec<u8> {
    // Two halves (static words, so the concatenation is abi.encode of the 13).
    let mut b = (U256::from(chain_id), pool, h.recipient, h.executor, h.withdraw0, h.withdraw1, h.fee).abi_encode_params();
    b.extend((U256::from(h.feeSlot), h.gasDrop, h.validAfter, h.deadline, h.ciphertextHash0, h.ciphertextHash1).abi_encode_params());
    b
}

/// `extHashHead(h)` of the p00l at `pool` on `chain_id`.
pub fn ext_hash(chain_id: u64, pool: Address, h: &IP00lX::ExtHead) -> U256 {
    digest(keccak256(ext_preimage(chain_id, pool, h)))
}

/// `exitHashHead(h, x)`: the 13 words, then `(EXIT_TAG, destChainId, destPool, pB, carryFee)`.
pub fn exit_hash(chain_id: u64, pool: Address, h: &IP00lX::ExtHead, x: &IP00lX::Exit) -> U256 {
    let mut b = ext_preimage(chain_id, pool, h);
    b.extend((keccak256("p00rtal-p00l-exit-v1"), x.destChainId, x.destPool, x.pB, x.carryFee).abi_encode_params());
    digest(keccak256(b))
}

/// `PrivatePoolV2X.publicValues(t, out0, out1, ext)`: the 58 public values.
pub fn public_values(t: &IP00lX::TxArgs, out0: U256, out1: U256, ext: U256) -> Vec<U256> {
    let mut v = alloc::vec![U256::ZERO; 58];
    let lanes = |v: &mut Vec<U256>, at: usize, d: U256| {
        for i in 0..8 {
            v[at + i] = (d >> (32 * i)) & U256::from(u32::MAX);
        }
    };
    let limbs = |v: &mut Vec<U256>, at: usize, x: U256| {
        for q in 0..4 {
            v[at + q] = (x >> (24 * q)) & U256::from(0xff_ffffu32);
        }
    };
    lanes(&mut v, 0, t.root);
    lanes(&mut v, 8, t.nullifiers[0]);
    lanes(&mut v, 16, t.nullifiers[1]);
    lanes(&mut v, 24, t.commitments[0]);
    lanes(&mut v, 32, t.commitments[1]);
    v[40] = if out0.is_zero() { U256::ZERO } else { U256::from(t.slotAssets[0]) };
    limbs(&mut v, 41, out0);
    v[45] = if out1.is_zero() { U256::ZERO } else { U256::from(t.slotAssets[1]) };
    limbs(&mut v, 46, out1);
    lanes(&mut v, 50, ext);
    v
}

/// What `PilotSplitVerifier.verifyPart1` returns for `part1` and the public values:
/// `abi.encode(keccak256(part1), keccak256(abi.encode(pv)))` (the stand-in's state).
pub fn standin_state(part1: &[u8], pv: &[U256]) -> Bytes {
    let pvh = keccak256(pv.to_vec().abi_encode());
    Bytes::from((keccak256(part1), pvh).abi_encode_params())
}

/// The stand-in's part 2 for `part1`: `abi.encode(keccak256(part1))`.
pub fn standin_part2(part1: &[u8]) -> Bytes {
    Bytes::from(keccak256(part1).abi_encode())
}

/// `P00lLib.msgHash`: keccak256 of the message with `forwarder` zero (the hub's `arrivedAt` key).
pub fn msg_hash(m: &RootMsg) -> B256 {
    let mut f = m.clone();
    f.forwarder = Address::ZERO;
    keccak256(f.abi_encode())
}

/// An OP withdrawal's hash (`Hashing.hashWithdrawal`).
pub fn op_withdrawal_hash(w: &IOpPortal::WithdrawalTransaction) -> B256 {
    keccak256((w.nonce, w.sender, w.target, w.value, w.gasLimit, w.data.clone()).abi_encode_params())
}

// ------------------------------------------------------------------ spends

/// A spend's derived parts (one attempt: a part 1 that lapsed before its part 2 leaves its
/// pending entry behind, so a retry needs another part 1 and a new attempt number).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendKeys {
    pub nullifiers: [U256; 2],
    pub commitments: [U256; 2],
    /// The stand-in proof's part 1 (32 bytes).
    pub part1: Bytes,
}

/// The parts of spend `what` (`exit`, `claim`, …) at `attempt`.
pub fn spend_keys(seed: &B256, what: &str, attempt: u32) -> SpendKeys {
    let l = |s: &str| format!("{what}/{s}");
    SpendKeys {
        nullifiers: [derive(seed, &l("nf0"), attempt), derive(seed, &l("nf1"), attempt)],
        commitments: [derive(seed, &l("cm0"), attempt), derive(seed, &l("cm1"), attempt)],
        part1: Bytes::from(derive_bytes(seed, &l("part1"), attempt).to_vec()),
    }
}

/// An exit's route: where the value goes and the destination note's recipient part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitTo {
    pub dest_chain_id: u64,
    pub dest_pool: Address,
    pub p_b: U256,
    pub carry_fee: u128,
}

/// One spend on a pilot p00l: an exit (with [`ExitTo`]) or a transfer, withdrawal or claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendParams {
    pub chain_id: u64,
    pub pool: Address,
    /// The sender of both parts (the p00l's executor check; with the stand-in, the operator).
    pub executor: Address,
    pub root: U256,
    /// The p00l's ring index, or [`foreign_flag`] | route << 128 | slot for a claim.
    pub root_index: U256,
    /// The asset id of slot 0 (0 when nothing leaves the p00l).
    pub asset_id: u32,
    /// The public recipient (the outbox for an exit; 0 for a private spend).
    pub recipient: Address,
    /// What leaves the p00l to `recipient` (an exit: value + carry fee).
    pub withdraw0: u128,
    /// The relayer's fee to the sender (slot 0).
    pub fee: u128,
    pub deadline: u64,
    pub exit: Option<ExitTo>,
    pub keys: SpendKeys,
}

/// A spend ready to send: both parts' calldata, and what they bind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendPlan {
    pub part1: Bytes,
    pub part2: Bytes,
    pub ext_hash: U256,
    pub state: Bytes,
    pub public_values: Vec<U256>,
}

/// Both parts of a spend with the stand-in proof (`PilotSplitVerifier`).
pub fn plan_spend(p: &SpendParams) -> Result<SpendPlan> {
    for (d, f) in [(p.keys.nullifiers[0], "nullifier"), (p.keys.nullifiers[1], "nullifier"), (p.keys.commitments[0], "commitment"), (p.keys.commitments[1], "commitment"), (p.root, "root")] {
        if !is_canonical(d) {
            return malformed(f, "not a canonical digest");
        }
    }
    if p.keys.nullifiers[0] == p.keys.nullifiers[1] {
        return invalid("nullifier", "the two are equal");
    }
    if p.executor == Address::ZERO {
        return invalid("executor", "zero");
    }
    if p.recipient == Address::ZERO && p.withdraw0 != 0 {
        return invalid("recipient", "zero with a withdrawal");
    }
    let (ct, cth) = zero_ciphertext();
    let out0 = p.withdraw0 + p.fee;
    if out0 != 0 && p.asset_id == 0 {
        return invalid("asset_id", "zero with an outflow");
    }
    let slot0 = if out0 == 0 { 0 } else { p.asset_id };
    let head = IP00lX::ExtHead {
        recipient: p.recipient,
        executor: p.executor,
        withdraw0: u96(p.withdraw0, "withdraw0")?,
        withdraw1: U96::ZERO,
        fee: u96(p.fee, "fee")?,
        feeSlot: 0,
        gasDrop: U96::ZERO,
        validAfter: 0,
        deadline: p.deadline,
        ciphertextHash0: cth,
        ciphertextHash1: cth,
    };
    let ext = IP00lX::ExtData {
        recipient: p.recipient,
        executor: p.executor,
        withdraw0: head.withdraw0,
        withdraw1: U96::ZERO,
        fee: head.fee,
        feeSlot: 0,
        gasDrop: U96::ZERO,
        validAfter: 0,
        deadline: p.deadline,
        ciphertext0: ct.clone(),
        ciphertext1: ct,
    };
    let mut t = IP00lX::TxArgs {
        proof: p.keys.part1.clone(),
        root: p.root,
        rootIndex: p.root_index,
        nullifiers: p.keys.nullifiers,
        commitments: p.keys.commitments,
        slotAssets: [slot0, 0],
    };
    let x = match &p.exit {
        Some(e) => {
            if !is_canonical(e.p_b) {
                return malformed("pB", "not a canonical digest");
            }
            if p.withdraw0 <= e.carry_fee {
                return invalid("withdraw0", "not above the carry fee");
            }
            Some(IP00lX::Exit { destChainId: U256::from(e.dest_chain_id), destPool: e.dest_pool, pB: e.p_b, carryFee: u96(e.carry_fee, "carryFee")? })
        }
        None => None,
    };
    let ext_hash = match &x {
        Some(x) => exit_hash(p.chain_id, p.pool, &head, x),
        None => ext_hash(p.chain_id, p.pool, &head),
    };
    let pv = public_values(&t, U256::from(out0), U256::ZERO, ext_hash);
    let state = standin_state(&p.keys.part1, &pv);
    let part1 = match &x {
        Some(x) => IP00lX::transactPart1ExitCall { t: t.clone(), h: head.clone(), x: x.clone() }.abi_encode(),
        None => IP00lX::transactPart1Call { t: t.clone(), h: head.clone() }.abi_encode(),
    };
    t.proof = standin_part2(&p.keys.part1);
    let part2 = match x {
        Some(x) => IP00lX::transactPart2ExitCall { t, e: ext, x, state: state.clone() }.abi_encode(),
        None => IP00lX::transactPart2Call { t, e: ext, state: state.clone() }.abi_encode(),
    };
    Ok(SpendPlan { part1: part1.into(), part2: part2.into(), ext_hash, state, public_values: pv })
}

/// A claim's `rootIndex`: [`foreign_flag`] | route << 128 | slot (`currentForeignRoot` returns it).
pub fn foreign_root_index(route: u8, slot: u64) -> U256 {
    foreign_flag() | (U256::from(route) << 128) | U256::from(slot)
}

/// The carry fee of an exit of `value` at `permille` (the live driver's MCL_FEE_PERMILLE, 1).
pub fn carry_fee(value: u128, permille: u128) -> u128 {
    value * permille / 1000
}

// ------------------------------------------------------------------ calldata

/// Encoders for every call of a journey.
pub mod calldata {
    use super::*;

    /// ERC-20 `approve` (the p00l takes the deposit with `transferFrom`).
    pub fn approve(spender: Address, value: U256) -> Bytes {
        abi::IAsset::approveCall { spender, value }.abi_encode().into()
    }

    /// `deposit(assetId, amount, p, ciphertext)`: the commitment is computed on chain from `p`.
    pub fn deposit(asset_id: u32, amount: u128, p: U256, ciphertext: &[u8]) -> Result<Bytes> {
        if !is_canonical(p) {
            return malformed("p", "not a canonical digest");
        }
        Ok(IP00lX::depositCall { assetId: asset_id, amount: u96(amount, "amount")?, p, ciphertext: Bytes::copy_from_slice(ciphertext) }.abi_encode().into())
    }

    /// The outbox's `push`: route `dest`'s cumulative root over the L2's own withdrawal path
    /// (permissionless; `beneficiary` is paid the push share of the carry fee on the destination,
    /// and is the only forwarder for [`FORWARD_EXCLUSIVE`] after the root reaches the hub).
    pub fn push(dest_chain_id: u64, beneficiary: Address, gas_limit: u64) -> Bytes {
        IOutbox::pushCall { destChainId: U256::from(dest_chain_id), beneficiary, gasLimit: gas_limit, maxSubmissionCost: U256::ZERO, maxFeePerGas: U256::ZERO }.abi_encode().into()
    }

    /// The hub's `forward` of a message that arrived (the value: `max_submission_cost +
    /// gas_limit × max_fee_per_gas` for an Arbitrum destination, 0 for OP).
    pub fn forward(m: &RootMsg, forwarder: Address, gas_limit: u64, max_submission_cost: U256, max_fee_per_gas: U256) -> Bytes {
        let mut m = m.clone();
        m.forwarder = Address::ZERO;
        IHub::forwardCall { m, forwarder, gasLimit: gas_limit, maxSubmissionCost: max_submission_cost, maxFeePerGas: max_fee_per_gas }.abi_encode().into()
    }

    /// The OP portal's `finalizeWithdrawalTransactionExternalProof`: anyone finalizes a withdrawal
    /// someone else proved, once its game resolved and the delays passed.
    pub fn op_finalize_external(w: &IOpPortal::WithdrawalTransaction, proof_submitter: Address) -> Bytes {
        IOpPortal::finalizeWithdrawalTransactionExternalProofCall { _tx: w.clone(), _proofSubmitter: proof_submitter }.abi_encode().into()
    }

    /// Arbitrum's `Outbox.executeTransaction` of an L2 → L1 message (the proof from
    /// `NodeInterface.constructOutboxProof` at a confirmed send count).
    pub fn arb_execute(proof: &[B256], m: &ArbMessage) -> Bytes {
        IArbOutbox::executeTransactionCall {
            proof: proof.to_vec(),
            index: U256::from(m.position),
            l2Sender: m.caller,
            to: m.destination,
            l2Block: m.arb_block,
            l1Block: m.eth_block,
            l2Timestamp: m.timestamp,
            value: m.callvalue,
            data: m.data.clone(),
        }
        .abi_encode()
        .into()
    }
}

// ------------------------------------------------------------------ logs

/// An exit's route leaf (`P00lOutbox.Exited`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exited {
    pub dest_chain_id: u64,
    pub leaf_index: u64,
    pub commitment: U256,
    pub dst_asset_id: u32,
    pub value: U256,
    pub carry_fee: U256,
}

/// An OP L2 → L1 withdrawal (the passer's `MessagePassed`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpMessage {
    pub tx: IOpPortal::WithdrawalTransaction,
    pub withdrawal_hash: B256,
}

/// An Arbitrum L2 → L1 message (`ArbSys.L2ToL1Tx`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArbMessage {
    pub position: u64,
    pub caller: Address,
    pub destination: Address,
    pub arb_block: U256,
    pub eth_block: U256,
    pub timestamp: U256,
    pub callvalue: U256,
    pub data: Bytes,
}

/// A push's L2 → L1 message, from the real messengers or the local anvils' mocks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum L2ToL1 {
    Op(OpMessage),
    Arb(ArbMessage),
}

impl L2ToL1 {
    /// The calldata the hub receives (`receiveFromL2(m)`).
    pub fn data(&self) -> &Bytes {
        match self {
            L2ToL1::Op(m) => &m.tx.data,
            L2ToL1::Arb(m) => &m.data,
        }
    }

    /// The route root message inside.
    pub fn root_msg(&self) -> Result<RootMsg> {
        decode_root_msg(self.data())
    }
}

fn bad_log<T>() -> Result<T> {
    malformed("log", "does not decode as its event")
}

fn small(v: U256, field: &'static str) -> Result<u64> {
    u64::try_from(v).map_err(|_| Error::Malformed { field, why: "too large" })
}

/// `Exited` of an outbox, or None for another event.
pub fn decode_exited(topics: &[B256], data: &[u8]) -> Result<Option<Exited>> {
    if topics.first() != Some(&IOutbox::Exited::SIGNATURE_HASH) {
        return Ok(None);
    }
    let e = IOutbox::Exited::decode_raw_log_validate(topics.iter().copied(), data).or_else(|_| bad_log())?;
    Ok(Some(Exited { dest_chain_id: small(e.destChainId, "destChainId")?, leaf_index: e.leafIndex, commitment: e.commitment, dst_asset_id: e.dstAssetId, value: e.value, carry_fee: e.carryFee }))
}

/// `RootPushed` of an outbox: (destChainId, root, leafCount, pusher).
pub fn decode_root_pushed(topics: &[B256], data: &[u8]) -> Result<Option<(u64, U256, u64, Address)>> {
    if topics.first() != Some(&IOutbox::RootPushed::SIGNATURE_HASH) {
        return Ok(None);
    }
    let e = IOutbox::RootPushed::decode_raw_log_validate(topics.iter().copied(), data).or_else(|_| bad_log())?;
    Ok(Some((small(e.destChainId, "destChainId")?, e.root, e.leafCount, e.pusher)))
}

/// A push receipt's L2 → L1 message: OP's `MessagePassed` (its hash checked) or Arbitrum's
/// `L2ToL1Tx`, real or the local mocks'. None for another event.
pub fn decode_l2l1(topics: &[B256], data: &[u8]) -> Result<Option<L2ToL1>> {
    let Some(t0) = topics.first() else { return Ok(None) };
    if *t0 == abi::IPasser::MessagePassed::SIGNATURE_HASH {
        let e = abi::IPasser::MessagePassed::decode_raw_log_validate(topics.iter().copied(), data).or_else(|_| bad_log())?;
        let tx = IOpPortal::WithdrawalTransaction { nonce: e.nonce, sender: e.sender, target: e.target, value: e.value, gasLimit: e.gasLimit, data: e.data };
        let h = op_withdrawal_hash(&tx);
        if h != e.withdrawalHash {
            return invalid("withdrawalHash", "not the hash of the withdrawal");
        }
        return Ok(Some(L2ToL1::Op(OpMessage { tx, withdrawal_hash: h })));
    }
    if *t0 == abi::IMockPasser::MessagePassed::SIGNATURE_HASH {
        let e = abi::IMockPasser::MessagePassed::decode_raw_log_validate(topics.iter().copied(), data).or_else(|_| bad_log())?;
        let tx = IOpPortal::WithdrawalTransaction { nonce: e.nonce, sender: e.sender, target: e.target, value: U256::ZERO, gasLimit: e.gasLimit, data: e.data };
        let h = op_withdrawal_hash(&tx);
        return Ok(Some(L2ToL1::Op(OpMessage { tx, withdrawal_hash: h })));
    }
    if *t0 == abi::IArbSys::L2ToL1Tx::SIGNATURE_HASH {
        let e = abi::IArbSys::L2ToL1Tx::decode_raw_log_validate(topics.iter().copied(), data).or_else(|_| bad_log())?;
        return Ok(Some(L2ToL1::Arb(ArbMessage {
            position: small(e.position, "position")?,
            caller: e.caller,
            destination: e.destination,
            arb_block: e.arbBlockNum,
            eth_block: e.ethBlockNum,
            timestamp: e.timestamp,
            callvalue: e.callvalue,
            data: e.data,
        })));
    }
    if *t0 == abi::IMockArbSys::L2ToL1Tx::SIGNATURE_HASH {
        let e = abi::IMockArbSys::L2ToL1Tx::decode_raw_log_validate(topics.iter().copied(), data).or_else(|_| bad_log())?;
        return Ok(Some(L2ToL1::Arb(ArbMessage {
            position: small(e.position, "position")?,
            caller: e.caller,
            destination: e.destination,
            arb_block: U256::ZERO,
            eth_block: U256::ZERO,
            timestamp: U256::ZERO,
            callvalue: U256::ZERO,
            data: e.data,
        })));
    }
    Ok(None)
}

/// The `RootMsg` in a hub call's calldata (`receiveFromL2(m)`).
pub fn decode_root_msg(calldata: &[u8]) -> Result<RootMsg> {
    IHub::receiveFromL2Call::abi_decode_validate(calldata).map(|c| c.m).or_else(|_| malformed("data", "not receiveFromL2(RootMsg)"))
}

/// `ForeignRoot` of a destination p00l: (route, seq, root, leafCount).
pub fn decode_foreign_root(topics: &[B256], data: &[u8]) -> Result<Option<(u8, u64, U256, u64)>> {
    if topics.first() != Some(&IP00lX::ForeignRoot::SIGNATURE_HASH) {
        return Ok(None);
    }
    let e = IP00lX::ForeignRoot::decode_raw_log_validate(topics.iter().copied(), data).or_else(|_| bad_log())?;
    Ok(Some((small(e.route, "route")? as u8, small(e.seq, "seq")?, e.root, e.leafCount)))
}

/// `Deposited`: (assetId, amount, commitment, leafIndex).
pub fn decode_deposited(topics: &[B256], data: &[u8]) -> Result<Option<(u32, U256, U256, u64)>> {
    if topics.first() != Some(&IP00lX::Deposited::SIGNATURE_HASH) {
        return Ok(None);
    }
    let e = IP00lX::Deposited::decode_raw_log_validate(topics.iter().copied(), data).or_else(|_| bad_log())?;
    let id = u32::try_from(e.assetId).map_err(|_| Error::Malformed { field: "assetId", why: "too large" })?;
    Ok(Some((id, e.amount, e.commitment, small(e.leafIndex, "leafIndex")?)))
}

/// `TransactBegun`: (key, until).
pub fn decode_transact_begun(topics: &[B256], data: &[u8]) -> Result<Option<(B256, u64)>> {
    if topics.first() != Some(&IP00lX::TransactBegun::SIGNATURE_HASH) {
        return Ok(None);
    }
    let e = IP00lX::TransactBegun::decode_raw_log_validate(topics.iter().copied(), data).or_else(|_| bad_log())?;
    Ok(Some((e.key, small(e.until, "until")?)))
}

/// The topics a client filters on.
pub mod topics {
    use super::*;
    pub fn exited() -> B256 {
        IOutbox::Exited::SIGNATURE_HASH
    }
    pub fn root_pushed() -> B256 {
        IOutbox::RootPushed::SIGNATURE_HASH
    }
    pub fn forwarded() -> B256 {
        IHub::Forwarded::SIGNATURE_HASH
    }
    pub fn foreign_root() -> B256 {
        IP00lX::ForeignRoot::SIGNATURE_HASH
    }
    pub fn root_accepted() -> B256 {
        abi::IInbox::RootAccepted::SIGNATURE_HASH
    }
}

// ------------------------------------------------------------------ status

/// The measured waits (each with where it was measured or read).
pub mod timing {
    /// Base Sepolia: the first dispute game covering a push, and the prove (the pilot's b2a run,
    /// 2026-12-08: game created 4,303 s and proven 4,711 s after the push; games every ~1,200 s).
    pub const OP_PROVE_AFTER_PUSH: u64 = 4_711;
    pub const OP_PROVE_SRC: &str = "the pilot's b2a run 2026-12-08 (infra/multichain-pilot/state/live): game 4,303 s, proven 4,711 s after the push; games every ~1,200 s (DESIGN-multichain-p00ls-v0.1 §3.4)";
    /// Base Sepolia games resolved 432,060–432,444 s (5.00 days) after creation, all DEFENDER_WINS.
    pub const OP_GAME_RESOLVE: u64 = 432_444;
    pub const OP_FINALIZE_SRC: &str = "DESIGN-multichain-p00ls-v0.1 §3.4 [read 2026-12-07]: 7 Base Sepolia games resolved 432,060-432,444 s (5.00 d) after creation; plus the finality delay and proof maturity read on chain";
    /// Arbitrum Sepolia: assertions every ~1,921 s, confirmed ~1,212 s after creation.
    pub const ARB_CONFIRM_AFTER_PUSH: u64 = 1_921 + 1_212;
    pub const ARB_CONFIRM_SRC: &str = "DESIGN-multichain-p00ls-v0.1 §3.4 [read 2026-12-07]: Arbitrum Sepolia assertions every ~1,921 s, confirmed ~1,212 s after creation (20-52 min + batch posting)";
    /// L1 → L2 delivery after the hub's forward (RECORD-r3-pilot-2026-12-07, the maxima).
    pub const L1L2_BASE: u64 = 365;
    pub const L1L2_ARB: u64 = 764;
    pub const L1L2_SRC: &str = "RECORD-r3-pilot-2026-12-07: L1 -> Base Sepolia 111-365 s (8 messages), L1 -> Arbitrum Sepolia 607-764 s (7 messages)";
    pub const CLAIM_SRC: &str = "the destination p00l's claimDelay + ringStep (read on chain)";
}

/// Where a journey stands, earliest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Phase {
    /// The exit is not on chain yet.
    Started,
    /// The route leaf is in the source outbox; no push covers it yet.
    Exited,
    /// A push covering the leaf is on its way to the hub.
    Pushed,
    /// Base: the withdrawal is proven against a dispute game (finalize waits for it to resolve).
    Proven,
    /// The hub received the root (Base: finalized; Arbitrum: executed).
    AtHub,
    /// The hub forwarded it; the destination rollup delivers it.
    Forwarded,
    /// The destination inbox accepted a root covering the leaf; the claim delay runs.
    Delivered,
    /// The claim can be sent.
    Claimable,
    /// Claimed.
    Claimed,
}

impl Phase {
    pub fn name(self) -> &'static str {
        match self {
            Phase::Started => "started",
            Phase::Exited => "exited",
            Phase::Pushed => "pushed",
            Phase::Proven => "proven",
            Phase::AtHub => "at-hub",
            Phase::Forwarded => "forwarded", // no-ip-ok: the hub's Forwarded message phase, not an HTTP header
            Phase::Delivered => "delivered",
            Phase::Claimable => "claimable",
            Phase::Claimed => "claimed",
        }
    }
}

/// Who acts next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Actor {
    You,
    House,
    Rollup,
    Nobody,
}

impl Actor {
    pub fn name(self) -> &'static str {
        match self {
            Actor::You => "you",
            Actor::House => "house",
            Actor::Rollup => "rollup",
            Actor::Nobody => "nobody",
        }
    }
}

/// What a client read for one journey (times in seconds, the chains' block times; `None`: not
/// seen yet). The caller reads only up to the first `None`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reads {
    /// The source's kind (`KIND_OP` or `KIND_ARB`) and the destination's chain id.
    pub src_kind: u8,
    pub dst_chain_id: u64,
    pub now: u64,
    pub exited_at: Option<u64>,
    pub pushed_at: Option<u64>,
    /// Base: when a prove of the push's withdrawal landed, and its game (created, resolved at 0
    /// while in progress, status), the portal's delays.
    pub proven_at: Option<u64>,
    pub game_created_at: Option<u64>,
    pub game_resolved_at: Option<u64>,
    pub game_status: Option<u8>,
    pub finality_delay: u64,
    pub maturity_delay: u64,
    /// The hub's `arrivedAt` of the push's message.
    pub hub_arrived_at: Option<u64>,
    /// The hub's `Forwarded` block time. (no-ip-ok: the hub's Forwarded message phase, not an HTTP header)
    pub forwarded_at: Option<u64>,
    /// The destination inbox's route leaf count covers the leaf.
    pub delivered: bool,
    /// The carried root's arrival (`currentForeignRoot.at`), `claimDelay`, `ringStep`.
    pub foreign_at: Option<u64>,
    pub claim_delay: u64,
    pub ring_step: u64,
    pub claimed: bool,
}

/// One journey's status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    pub phase: Phase,
    /// Who acts next, and what.
    pub actor: Actor,
    pub next: String,
    /// The earliest the next action is possible (unix seconds), if known, and where that comes from.
    pub eta: Option<u64>,
    pub source: &'static str,
    /// Steps anyone may do now instead of waiting for the house relayer (`push`, `finalize`, `execute`, `forward`).
    pub do_it_myself: Vec<&'static str>,
}

fn st(phase: Phase, actor: Actor, next: &str, eta: Option<u64>, source: &'static str, mine: &[&'static str]) -> Status {
    Status { phase, actor, next: next.to_string(), eta, source, do_it_myself: mine.to_vec() }
}

/// The status of a journey from what was read (no network: the caller reads, this decides).
pub fn assess(r: &Reads) -> Status {
    let op = r.src_kind == KIND_OP;
    if r.claimed {
        return st(Phase::Claimed, Actor::Nobody, "done", None, "", &[]);
    }
    if r.delivered {
        if let Some(at) = r.foreign_at {
            let ready = at + r.claim_delay + r.ring_step;
            if r.now >= ready {
                return st(Phase::Claimable, Actor::You, "claim on the destination p00l (p00r mc claim)", Some(ready), timing::CLAIM_SRC, &[]);
            }
            return st(Phase::Delivered, Actor::You, "claim once the carried root is old enough (p00r mc claim --wait)", Some(ready), timing::CLAIM_SRC, &[]);
        }
        return st(Phase::Delivered, Actor::You, "claim (the carried root's time not read)", None, timing::CLAIM_SRC, &[]);
    }
    if let Some(fw) = r.forwarded_at {
        let d = if L2Kind::of_chain(r.dst_chain_id) == Some(L2Kind::Arb) { timing::L1L2_ARB } else { timing::L1L2_BASE };
        return st(Phase::Forwarded, Actor::Rollup, "the destination rollup delivers the forwarded root to the inbox", Some(fw + d), timing::L1L2_SRC, &[]);
    }
    if let Some(at) = r.hub_arrived_at {
        return st(
            Phase::AtHub,
            Actor::House,
            "the house relayer forwards the root from the hub (anyone after the pusher's hour: p00r mc forward)",
            None,
            "no schedule: the house relayer's next run; P00lHubL1.FORWARD_EXCLUSIVE 3,600 s for anyone but the pusher",
            if r.now >= at + FORWARD_EXCLUSIVE { &["forward"] } else { &[] },
        );
    }
    let Some(pushed) = r.pushed_at else {
        if r.exited_at.is_some() {
            return st(Phase::Exited, Actor::House, "a push of the route root (the house relayer, or p00r mc push)", None, "no schedule: the house relayer's next run", &["push"]);
        }
        return st(Phase::Started, Actor::You, "the exit (p00r mc send)", None, "", &[]);
    };
    if !op {
        let eta = pushed + timing::ARB_CONFIRM_AFTER_PUSH;
        return st(
            Phase::Pushed,
            Actor::House,
            "Arbitrum confirms the assertion covering the push, then the house executes it on L1 (or p00r mc execute)",
            Some(eta),
            timing::ARB_CONFIRM_SRC,
            if r.now >= eta { &["execute"] } else { &[] },
        );
    }
    let Some(proven) = r.proven_at else {
        return st(Phase::Pushed, Actor::House, "a dispute game covering the push, then the house proves the withdrawal on L1", Some(pushed + timing::OP_PROVE_AFTER_PUSH), timing::OP_PROVE_SRC, &[]);
    };
    let mature = proven + r.maturity_delay;
    let (eta, next) = match (r.game_status, r.game_created_at, r.game_resolved_at) {
        (Some(1), _, _) => return st(Phase::Proven, Actor::House, "the game resolved CHALLENGER_WINS: the house proves again against another game", None, timing::OP_FINALIZE_SRC, &[]),
        (Some(2), _, Some(res)) if res > 0 => (core::cmp::max(res + r.finality_delay, mature), "finalize the withdrawal (the house, or p00r mc finalize)"),
        (_, Some(c), _) => (core::cmp::max(c + timing::OP_GAME_RESOLVE + r.finality_delay, mature), "the dispute game resolves (~5 days), then the withdrawal is finalized (the house, or p00r mc finalize)"),
        _ => (core::cmp::max(proven + timing::OP_GAME_RESOLVE + r.finality_delay, mature), "the dispute game resolves (~5 days), then the withdrawal is finalized (the house, or p00r mc finalize)"),
    };
    st(Phase::Proven, Actor::House, next, Some(eta), timing::OP_FINALIZE_SRC, if r.now >= eta { &["finalize"] } else { &[] })
}

/// A journey's route root as the outbox would push it now is covered when `leaf_count > leaf_index`.
pub fn covers(leaf_count: u64, leaf_index: u64) -> bool {
    leaf_count > leaf_index
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digests() {
        assert!(is_canonical(U256::ZERO));
        assert!(!is_canonical(U256::from(P)));
        let d = digest(B256::repeat_byte(0xff));
        assert!(is_canonical(d));
        let seed = B256::repeat_byte(7);
        assert_ne!(derive(&seed, "a", 0), derive(&seed, "a", 1));
        assert!(is_canonical(derive(&seed, "exit/nf0", 3)));
    }

    #[test]
    fn deployed() {
        let p = Pilot::deployed();
        assert_eq!(p.hub_chain, HUB_CHAIN);
        assert_eq!(p.base.chain_id, BASE_CHAIN);
        assert_eq!(p.arb.chain_id, ARB_CHAIN);
        assert_eq!(p.base.pool, p.arb.pool);
        assert_eq!(p.spoke("arb").unwrap().kind, L2Kind::Arb);
        assert_eq!(p.spoke("84532").unwrap().kind, L2Kind::Op);
        assert_eq!(p.other(BASE_CHAIN).unwrap().chain_id, ARB_CHAIN);
        assert_eq!(asset_index("musd"), Some(0));
    }

    /// An Arbitrum spoke's scan starts at `fromBlockL2` (its own block), not the L1 number the
    /// deploy script records as `fromBlock` there; without it, `fromBlock`.
    #[test]
    fn from_block_l2() {
        let c: Value = serde_json::from_str(PILOT_JSON).unwrap();
        let c = &c["chains"];
        let mut arb = c["421614"].clone();
        arb["fromBlock"] = serde_json::json!(12_297_491u64);
        let p = Pilot::from_chains(&c["11155111"], &c["84532"], &arb).unwrap();
        assert_eq!(p.arb.from_block, 12_297_491);
        arb["fromBlockL2"] = serde_json::json!(336_108_282u64);
        let p = Pilot::from_chains(&c["11155111"], &c["84532"], &arb).unwrap();
        assert_eq!(p.arb.from_block, 336_108_282);
        assert_eq!(p.base.from_block, 0);
    }

    #[test]
    fn spend_refuses() {
        let k = spend_keys(&B256::repeat_byte(1), "exit", 0);
        let mut p = SpendParams {
            chain_id: BASE_CHAIN,
            pool: Address::repeat_byte(2),
            executor: Address::repeat_byte(3),
            root: U256::from(5),
            root_index: U256::from(1),
            asset_id: 9,
            recipient: Address::repeat_byte(4),
            withdraw0: 100,
            fee: 0,
            deadline: 10,
            exit: Some(ExitTo { dest_chain_id: ARB_CHAIN, dest_pool: Address::repeat_byte(2), p_b: U256::from(6), carry_fee: 100 }),
            keys: k,
        };
        assert!(plan_spend(&p).is_err());
        p.exit.as_mut().unwrap().carry_fee = 1;
        assert!(plan_spend(&p).is_ok());
        p.root = U256::from(P);
        assert!(plan_spend(&p).is_err());
    }
}
