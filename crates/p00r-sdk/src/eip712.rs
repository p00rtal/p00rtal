//! EIP-712 digests, each bound to one chain id and one contract address.
//!
//! A digest is `keccak256(0x19 0x01 ‖ domainSeparator ‖ structHash)`. The domain separator
//! holds the contract's name, its version, the chain id and the contract's address, so a
//! signature made for one deployment is a different digest on any other chain or contract: it
//! cannot be replayed there. The struct types are the contracts' own strings; the tests read
//! them from `contracts/src` and fail when a contract changes.
//!
//! | Contract | Domain name | Version | Signed here |
//! |---|---|---|---|
//! | the escrow | `p00rtal-escrow` | `0.0.11` | open, reserve, withdraw and claim intents; `Front`; `ReleaseUnserved`; the order id |
//! | zZEC and the test token (OpenZeppelin `ERC20Permit`) | the token's name | `1` | `Permit` |
//! | `TesterRegistry` | `p00rtal-tester-registry` | `1` | `Register` |
//! | `TesterBadge` | `p00rtal-tester-badge` | `1` | `Badge` |
//! | `P00lKeyRegistry` | `p00rtal-p00l-key-registry` | `1` | `P00lKey` |
//! | the private pool's `DepositRelay` | `p00rtal-deposit-relay` | `0.0.11` | `Deposit` |

use crate::order::{ClaimIntent, FrontAuth, Intent, Order, PremiumSchedule, ReserveIntent, WithdrawIntent};
use alloc::borrow::Cow;
use alloc::string::String;
use alloy_primitives::{Address, B256, U256};
use alloy_sol_types::{Eip712Domain, SolStruct};

pub const ESCROW_NAME: &str = "p00rtal-escrow";
pub const ESCROW_VERSION: &str = "0.0.11";
pub const REGISTRY_NAME: &str = "p00rtal-tester-registry";
pub const REGISTRY_VERSION: &str = "1";
pub const BADGE_NAME: &str = "p00rtal-tester-badge";
pub const BADGE_VERSION: &str = "1";
pub const KEYREG_NAME: &str = "p00rtal-p00l-key-registry";
pub const KEYREG_VERSION: &str = "1";
pub const DEPOSIT_RELAY_NAME: &str = "p00rtal-deposit-relay";
pub const DEPOSIT_RELAY_VERSION: &str = "0.0.11";
/// OpenZeppelin's `ERC20Permit` fixes the version at "1"; the domain name is the token's name.
pub const PERMIT_VERSION: &str = "1";
/// The ERC-20 name of the unbacked test token (`contracts/src/TestZZEC.sol`).
pub const TEST_ZZEC_NAME: &str = "Test zZEC (unbacked testnet)";
/// The ERC-20 name of zZEC (`contracts/src/ZZEC.sol`).
pub const ZZEC_NAME: &str = "zZEC";

/// The structs exactly as the contracts hash them (the same encoding as `eth_signTypedData_v4`).
pub mod typed {
    alloy_sol_types::sol! {
        struct Front {
            uint256 fillId;
            address holder;
            address fronter;
            address asset;
            uint256 minOut;
            uint256 nonce;
            uint256 deadline;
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

        struct PremiumSchedule {
            uint16 startBps;
            uint16 endBps;
            uint32 duration;
        }

        struct OpenIntent {
            Order order;
            PremiumSchedule premium;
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
            uint256 maxFee;
            address executor;
            uint256 nonce;
            uint256 deadline;
            uint64 openAfter;
            address integrator;
            uint16 integratorBps;
            uint8 ethZatRung;
        }

        struct WithdrawIntent {
            address owner;
            address to;
            uint256 amount;
            uint256 maxFee;
            address executor;
            uint256 nonce;
            uint256 deadline;
            uint64 openAfter;
            address integrator;
            uint16 integratorBps;
            uint8 ethZatRung;
        }

        struct ClaimIntent {
            uint256 fillId;
            uint64 checkpointId;
            uint8 lane;
            bytes32 paymentTag;
            bytes32 dataHash;
            uint256 maxFee;
            address executor;
            uint256 nonce;
            uint256 deadline;
            uint64 openAfter;
            address integrator;
            uint16 integratorBps;
            uint8 ethZatRung;
        }

        struct ReleaseUnserved {
            uint256 fillId;
            uint256 nonce;
            uint256 deadline;
        }

        struct Permit {
            address owner;
            address spender;
            uint256 value;
            uint256 nonce;
            uint256 deadline;
        }

        struct Register {
            address workerKey;
            bytes32 claimCommitment;
            uint64 nonce;
            uint64 deadline;
        }

        struct Badge {
            address recipient;
            bytes32 feedbackHash;
            uint256 referrer;
            uint64 deadline;
            uint64 nonce;
        }

        struct P00lKey {
            address owner;
            bytes32 pk;
            bytes32 kpk;
            bytes32 ekHash;
            uint64 nonce;
            uint64 deadline;
        }

        struct Deposit {
            address owner;
            address pool;
            uint32 assetId;
            uint96 amount;
            uint96 fee;
            uint256 p;
            bytes32 ciphertext;
            address executor;
            uint256 nonce;
            uint64 deadline;
        }
    }
}

fn domain(name: Cow<'static, str>, version: &'static str, chain_id: u64, contract: Address) -> Eip712Domain {
    Eip712Domain::new(Some(name), Some(Cow::Borrowed(version)), Some(U256::from(chain_id)), Some(contract), None)
}

/// One escrow: a chain id and the escrow's address. Every escrow digest is made through it, so
/// there is no way to compute one without naming the deployment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deployment {
    pub chain_id: u64,
    pub escrow: Address,
}

impl Deployment {
    pub fn new(chain_id: u64, escrow: Address) -> Self {
        Self { chain_id, escrow }
    }

    fn domain(&self) -> Eip712Domain {
        domain(Cow::Borrowed(ESCROW_NAME), ESCROW_VERSION, self.chain_id, self.escrow)
    }

    /// The escrow's `domainSeparator()`.
    pub fn domain_separator(&self) -> B256 {
        self.domain().separator()
    }

    /// `orderId(o)`: the order's EIP-712 hash in this domain.
    pub fn order_id(&self, o: &Order) -> B256 {
        typed_order(o).eip712_signing_hash(&self.domain())
    }

    /// What the locker signs for `openWithSig`.
    pub fn open_digest(&self, o: &Order, p: &PremiumSchedule, i: &Intent) -> B256 {
        let premium = typed::PremiumSchedule { startBps: p.start_bps, endBps: p.end_bps, duration: p.duration };
        typed::OpenIntent { order: typed_order(o), premium, maxFee: i.max_fee, executor: i.executor, nonce: i.nonce, deadline: i.deadline, openAfter: i.open_after, integrator: i.integrator, integratorBps: i.integrator_bps, ethZatRung: i.eth_zat_rung }
            .eip712_signing_hash(&self.domain())
    }

    /// What the beneficiary signs for `reserveWithSig`.
    pub fn reserve_digest(&self, r: &ReserveIntent, i: &Intent) -> B256 {
        typed::ReserveIntent { orderId: r.order_id, amount: r.amount, beneficiary: r.beneficiary, premiumBps: r.premium_bps, maxFee: i.max_fee, executor: i.executor, nonce: i.nonce, deadline: i.deadline, openAfter: i.open_after, integrator: i.integrator, integratorBps: i.integrator_bps, ethZatRung: i.eth_zat_rung }
            .eip712_signing_hash(&self.domain())
    }

    /// What the credit's owner signs for `withdrawZzecWithSig`.
    pub fn withdraw_digest(&self, w: &WithdrawIntent, i: &Intent) -> B256 {
        typed::WithdrawIntent { owner: w.owner, to: w.to, amount: w.amount, maxFee: i.max_fee, executor: i.executor, nonce: i.nonce, deadline: i.deadline, openAfter: i.open_after, integrator: i.integrator, integratorBps: i.integrator_bps, ethZatRung: i.eth_zat_rung }
            .eip712_signing_hash(&self.domain())
    }

    /// What the fill's beneficiary signs for `claimWithSig`.
    pub fn claim_digest(&self, c: &ClaimIntent, i: &Intent) -> B256 {
        typed::ClaimIntent { fillId: c.fill_id, checkpointId: c.checkpoint_id, lane: c.lane, paymentTag: c.payment_tag, dataHash: c.data_hash, maxFee: i.max_fee, executor: i.executor, nonce: i.nonce, deadline: i.deadline, openAfter: i.open_after, integrator: i.integrator, integratorBps: i.integrator_bps, ethZatRung: i.eth_zat_rung }
            .eip712_signing_hash(&self.domain())
    }

    /// What the payout holder signs for `front` (`frontDigest(a, holder)`).
    pub fn front_digest(&self, a: &FrontAuth, holder: Address) -> B256 {
        typed::Front { fillId: a.fill_id, holder, fronter: a.fronter, asset: a.asset, minOut: a.min_out, nonce: a.nonce, deadline: a.deadline }.eip712_signing_hash(&self.domain())
    }

    /// What a fill's beneficiary signs so its sponsor may release an unserved fill.
    pub fn release_unserved_digest(&self, fill_id: U256, nonce: U256, deadline: U256) -> B256 {
        typed::ReleaseUnserved { fillId: fill_id, nonce, deadline }.eip712_signing_hash(&self.domain())
    }
}

fn typed_order(o: &Order) -> typed::Order {
    typed::Order { direction: o.direction, locker: o.locker, taker: o.taker, amount: o.amount, minFill: o.min_fill, recvRoot: o.recv_root, expiry: o.expiry, nonce: o.nonce, agent: o.agent }
}

/// One ERC-20 with OpenZeppelin's `ERC20Permit`: its name, a chain id and its address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    pub name: String,
    pub chain_id: u64,
    pub address: Address,
}

/// An EIP-2612 permit: `owner` lets `spender` move `value`. `nonce` is the token's
/// `nonces(owner)` (sequential; read from the chain by the caller).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Permit {
    pub owner: Address,
    pub spender: Address,
    pub value: U256,
    pub nonce: U256,
    pub deadline: U256,
}

impl Token {
    pub fn new(name: &str, chain_id: u64, address: Address) -> Self {
        Self { name: String::from(name), chain_id, address }
    }

    fn domain(&self) -> Eip712Domain {
        domain(Cow::Owned(self.name.clone()), PERMIT_VERSION, self.chain_id, self.address)
    }

    /// The token's `DOMAIN_SEPARATOR()`.
    pub fn domain_separator(&self) -> B256 {
        self.domain().separator()
    }

    /// What `owner` signs for `permit(owner, spender, value, deadline, v, r, s)`.
    pub fn permit_digest(&self, p: &Permit) -> B256 {
        typed::Permit { owner: p.owner, spender: p.spender, value: p.value, nonce: p.nonce, deadline: p.deadline }.eip712_signing_hash(&self.domain())
    }
}

/// One `TesterRegistry`: a chain id and its address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registry {
    pub chain_id: u64,
    pub address: Address,
}

impl Registry {
    pub fn new(chain_id: u64, address: Address) -> Self {
        Self { chain_id, address }
    }

    fn domain(&self) -> Eip712Domain {
        domain(Cow::Borrowed(REGISTRY_NAME), REGISTRY_VERSION, self.chain_id, self.address)
    }

    /// The registry's `DOMAIN_SEPARATOR()`.
    pub fn domain_separator(&self) -> B256 {
        self.domain().separator()
    }

    /// `registerDigest(workerKey, claimCommitment, nonce, deadline)`: what `worker_key` signs.
    pub fn register_digest(&self, worker_key: Address, claim_commitment: B256, nonce: u64, deadline: u64) -> B256 {
        typed::Register { workerKey: worker_key, claimCommitment: claim_commitment, nonce, deadline }.eip712_signing_hash(&self.domain())
    }
}

/// One `TesterBadge`: a chain id and its address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadgeContract {
    pub chain_id: u64,
    pub address: Address,
}

impl BadgeContract {
    pub fn new(chain_id: u64, address: Address) -> Self {
        Self { chain_id, address }
    }

    fn domain(&self) -> Eip712Domain {
        domain(Cow::Borrowed(BADGE_NAME), BADGE_VERSION, self.chain_id, self.address)
    }

    /// The badge contract's `DOMAIN_SEPARATOR()`.
    pub fn domain_separator(&self) -> B256 {
        self.domain().separator()
    }

    /// `badgeDigest(recipient, feedbackHash, referrer, deadline, nonce)`: what the trip key signs.
    /// The message names no signer: the contract takes the key the signature recovers to.
    /// `referrer` is the inviting badge's id (0: none).
    pub fn badge_digest(&self, recipient: Address, feedback_hash: B256, referrer: U256, deadline: u64, nonce: u64) -> B256 {
        typed::Badge { recipient, feedbackHash: feedback_hash, referrer, deadline, nonce }.eip712_signing_hash(&self.domain())
    }
}

/// One `P00lKeyRegistry`: a chain id and its address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyRegistry {
    pub chain_id: u64,
    pub address: Address,
}

impl KeyRegistry {
    pub fn new(chain_id: u64, address: Address) -> Self {
        Self { chain_id, address }
    }

    fn domain(&self) -> Eip712Domain {
        domain(Cow::Borrowed(KEYREG_NAME), KEYREG_VERSION, self.chain_id, self.address)
    }

    /// The registry's `DOMAIN_SEPARATOR()`.
    pub fn domain_separator(&self) -> B256 {
        self.domain().separator()
    }

    /// `p00lKeyDigest(owner, pk, kpk, ekHash, nonce, deadline)`: what `owner` signs so that its
    /// 0x address receives at the p00l address version 5 `(pk, kpk, ekHash)`. `nonce` must be
    /// above the registry's stored one (newest wins).
    pub fn p00l_key_digest(&self, owner: Address, pk: B256, kpk: B256, ek_hash: B256, nonce: u64, deadline: u64) -> B256 {
        typed::P00lKey { owner, pk, kpk, ekHash: ek_hash, nonce, deadline }.eip712_signing_hash(&self.domain())
    }
}

/// One private pool `DepositRelay`: a chain id and its address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DepositRelay {
    pub chain_id: u64,
    pub address: Address,
}

/// A relayed deposit: `owner` deposits `amount` of the pool's asset `asset_id` as the note whose
/// recipient part is `p` (a field element, from the pool module), and pays `fee` of the same
/// asset to the relayer. `nonce` is a bit in the owner's bitmap (any order); `executor` is the
/// one relayer that may send it (zero: any). `amount` and `fee` are `uint96`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedDeposit {
    pub owner: Address,
    pub pool: Address,
    pub asset_id: u32,
    pub amount: alloy_primitives::aliases::U96,
    pub fee: alloy_primitives::aliases::U96,
    pub p: U256,
    pub executor: Address,
    pub nonce: U256,
    pub deadline: u64,
}

impl SignedDeposit {
    pub(crate) fn typed(&self, ciphertext: &[u8]) -> typed::Deposit {
        typed::Deposit {
            owner: self.owner,
            pool: self.pool,
            assetId: self.asset_id,
            amount: self.amount,
            fee: self.fee,
            p: self.p,
            ciphertext: alloy_primitives::keccak256(ciphertext),
            executor: self.executor,
            nonce: self.nonce,
            deadline: self.deadline,
        }
    }
}

impl DepositRelay {
    pub fn new(chain_id: u64, address: Address) -> Self {
        Self { chain_id, address }
    }

    pub(crate) fn domain(&self) -> Eip712Domain {
        domain(Cow::Borrowed(DEPOSIT_RELAY_NAME), DEPOSIT_RELAY_VERSION, self.chain_id, self.address)
    }

    /// The relay's EIP-712 domain separator.
    pub fn domain_separator(&self) -> B256 {
        self.domain().separator()
    }

    /// What the owner signs for `depositFor(d, ciphertext, sig, permit)` (the relay's `digestOf`).
    pub fn deposit_digest(&self, d: &SignedDeposit, ciphertext: &[u8]) -> B256 {
        d.typed(ciphertext).eip712_signing_hash(&self.domain())
    }
}
