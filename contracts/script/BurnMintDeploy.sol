// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {StdUtils} from "forge-std/StdUtils.sol";
import {BurnMint} from "../src/BurnMint.sol";
import {ZZEC} from "../src/ZZEC.sol";
import {ZcashLightClient} from "../src/ZcashLightClient.sol";
import {IZcashProofVerifier} from "../src/interfaces/IZcashProofVerifier.sol";
import {IEntrySwitch} from "../src/interfaces/IEntrySwitch.sol";
import {KnownChains} from "../src/lib/KnownChains.sol";
import {PowBudget} from "../src/lib/PowBudget.sol";

/// @notice The proof-of-burn mint in a deploy: the chain-class rules and the two transactions.
/// `Deploy` reads `MintConfig` from env; the tests call these functions directly (the env is
/// process-wide, so only one test may drive it).
///
/// The real zZEC (`ZZEC`) names its minter in its constructor and the minter checks it, so the
/// token is created first with the mint's predicted address: the token at nonce n, the stack at
/// n + 1 .. n + STACK_CREATES, the mint at n + 1 + STACK_CREATES. A misprediction reverts the
/// mint's deployment, so the deploy fails before anything can mint.
abstract contract BurnMintDeploy is StdUtils {
    /// Contracts `P00rStack._deployStack` creates (light client, escrow extension and core,
    /// schedule, worker rewards, three streams, cold rewards, testnet claim, $p00r).
    uint256 internal constant STACK_CREATES = 11;
    /// The least mint challenge window on mainnet: the ~1-day mint confirmation (LAUNCH-PLAN §8.5).
    uint256 internal constant MAINNET_MIN_MINT_WINDOW = 1 days;
    /// v0.10 (R2-03): Ethereum mainnet mints only by validity proof, Lane Z (`MINT_LANES` = 4).
    uint8 internal constant MAINNET_MINT_LANES = 4;
    /// v0.10 (R2-04): the golden vector of `crates/p00r-payment-circuit/src/burn.rs`
    /// (`golden_vector`): anvil 31337, a mint at 0x5FbDB2315678afecb367f032d93F642f64180aa3, pool 1.
    /// The deploy runs its `burn-address` tool on it first, so a wrong tool or version can't
    /// vouch for a root.
    bytes32 internal constant GOLDEN_BURN_DOMAIN = 0x1d01b095fa4155eb9838a6b8eead4cb1f89d495c75bbc3a9a8e362d4731ad686;
    bytes32 internal constant GOLDEN_BURN_ROOT = 0x2f95abe2ec26b96289467e163d7d2837dced4ed5a942ca24ab9b8b1e774acef0;

    struct MintConfig {
        bytes32 burnRecvRoot; // 0 = no burn mint
        bytes32 burnDomain; // the domain the root was derived from (0 = unchecked; required on mainnet)
        bytes32 verifierCodehash; // the audited SP1 wrapper's code hash (0 = unchecked; required on mainnet)
        uint8 allowedLanes;
        uint256 mintBond;
        uint256 challengerBond;
        uint256 challengerBondGas;
        uint64 challengeWindow;
        uint64 respondWindow;
        uint64 lateRespondWindow;
        uint256 maxMint;
        uint16 anchorCapBps; // the mint's PoW slice (v0.11 `PowBudget`)
        uint64 subsidyZat; // the v0.11 schedule (the escrow's): s0, next halving, interval
        uint32 nextHalvingHeight;
        uint32 halvingInterval;
        uint256 zcashBlockSeconds; // sizes a day of blocks for the slice check (3,456 at 25 s)
        uint256 initialDailyMintCap;
        uint256 maxDailyMintCap;
        address governance;
        uint64 mintCapDelay;
        address entrySwitch; // v0.11: the chain's EntrySwitch (0 = none: local tests only)
        address predecessor; // v0.11: the BurnMint this generation migrates from (0 = none)
        uint32 predecessorEpoch;
        address batchLeader; // v0.11.1 item 32 (h): BATCH_LEADER (0 = anyone lands batches, always)
        uint64 leaderSilence; // LEADER_SILENCE: others land once the tag set is this old (default 1 day)
        // v0.10 (R2-04): how the deploy checks `burnRecvRoot` against `burnDomain`.
        bool rootTool; // BURN_ADDRESS_BIN is set: derive the root with it (FFI) and compare
        bool rootUnchecked; // BURN_ROOT_UNCHECKED=1: skip the derivation (local and private chains only)
    }

    /// `burn-address <domain>`'s `burnRecvRoot` (`Deploy`: FFI to BURN_ADDRESS_BIN; tests: a table).
    function _deriveBurnRoot(bytes32 domain) internal virtual returns (bytes32);

    /// The burn mint's chain rules (fail closed), before any broadcast:
    /// - zZEC is minted only on L1: refused on the L2 mainnets and their testnets;
    /// - a burn mint creates its own zZEC, so `ZZEC` must be unset;
    /// - on Ethereum L1 it needs the verifier's pinned code hash (the SP1 wrapper with the D-1
    ///   header guest), the burn domain the root was derived from, a mint challenge window of at
    ///   least a day;
    /// - v0.11 §4.1: κ_escrow and κ_mint are the chain's PoW budget row (Ethereum and Sepolia: 3,624
    ///   and 501, M3; local and private chains: any split with Σ <= 6,000), so the queues across all
    ///   chains can't anchor more than 0.6 of the subsidy a forged fork's blocks cost; and the top
    ///   daily cap fits the mint's slice: MAX_DAILY_MINT_CAP <= κ_mint × SUBSIDY_ZAT × blocks a day;
    /// - on Ethereum L1 it mints by validity proof only: `MINT_LANES` must be 4 (Lane Z, R2-03);
    ///   Lane P stays allowed on testnets, local and private chains;
    /// - without a burn mint, L1 still needs `ZZEC` (the existing rule: no TestZZEC on mainnet).
    function _checkBurnMint(
        uint256 chainId,
        MintConfig memory c,
        bool zzecGiven,
        address verifierAddr,
        uint16 escrowAnchorCapBps
    ) internal view {
        if (c.burnRecvRoot == 0) return;
        require(
            !(KnownChains.isArbitrum(chainId) || KnownChains.isBase(chainId) || KnownChains.isOptimism(chainId)
                    || chainId == 421614 || chainId == 84532
                    || chainId == 11155420),
            "BURN_RECV_ROOT: zZEC is minted only on L1 (L2s hold bridged zZEC)"
        );
        require(!zzecGiven, "BURN_RECV_ROOT with ZZEC: a burn mint creates its own zZEC");
        require(
            c.initialDailyMintCap > 0 && c.initialDailyMintCap <= c.maxDailyMintCap,
            "INITIAL_DAILY_MINT_CAP: 1..MAX_DAILY_MINT_CAP"
        );
        require(c.maxMint > 0 && c.anchorCapBps > 0, "MAX_MINT > 0, MINT_ANCHOR_CAP_BPS > 0");
        // v0.11 §4.1: both slices are the chain's budget row (local and private: Σ <= 6000).
        require(
            _budgetOk(chainId, escrowAnchorCapBps, c.anchorCapBps),
            "ANCHOR_CAP_BPS / MINT_ANCHOR_CAP_BPS: not this chain's PoW budget row (PowBudget; local and private: sum <= 6000)"
        );
        // v0.11 §2.1: the slice carries the top daily cap: maxDailyMintCap <= κ_mint × s0 × blocks a day.
        require(c.zcashBlockSeconds > 0, "ZCASH_BLOCK_SECONDS: at least 1");
        require(
            c.maxDailyMintCap * 10_000 <= uint256(c.anchorCapBps) * c.subsidyZat * (1 days / c.zcashBlockSeconds),
            "MAX_DAILY_MINT_CAP above the mint's PoW slice a day (MINT_ANCHOR_CAP_BPS x SUBSIDY_ZAT x blocks a day)"
        );
        if (KnownChains.isL1(chainId)) {
            require(c.verifierCodehash != 0, "MINT_VERIFIER_CODEHASH is required on mainnet (the SP1 verifier, D-1)");
            require(verifierAddr.codehash == c.verifierCodehash, "VERIFIER code hash != MINT_VERIFIER_CODEHASH");
            require(
                c.burnDomain != 0, "BURN_DOMAIN is required on mainnet (the domain BURN_RECV_ROOT was derived from)"
            );
            require(c.challengeWindow >= MAINNET_MIN_MINT_WINDOW, "MINT_CHALLENGE_WINDOW: at least 1 day on mainnet");
            require(c.allowedLanes == MAINNET_MINT_LANES, "MINT_LANES: Lane Z only (4) on Ethereum mainnet (R2-03)");
            // v0.11.1 item 113: the decided challenger bond (DECISIONS 2026-11-23; the mint takes the claims' bonds).
            require(c.challengerBond >= 0.02 ether, "MINT_CHALLENGER_BOND: at least 0.02 ETH on mainnet");
        } else if (c.verifierCodehash != 0) {
            require(verifierAddr.codehash == c.verifierCodehash, "VERIFIER code hash != MINT_VERIFIER_CODEHASH");
        }
    }

    /// BURN_DOMAIN against the mint's predicted address, before the broadcast: the root must have
    /// been derived for this chain, this deployer and this nonce.
    function _checkBurnDomain(MintConfig memory c, address deployer, uint256 nonce) internal view {
        if (c.burnRecvRoot == 0 || c.burnDomain == 0) return;
        address mintAt = computeCreateAddress(deployer, nonce + 1 + STACK_CREATES);
        require(
            keccak256(abi.encode("p00rtal-burn-v1", block.chainid, mintAt, uint8(1))) == c.burnDomain,
            "BURN_DOMAIN != burnDomain() (wrong chain, deployer or nonce)"
        );
    }

    /// The burn domain of the mint `deployer` creates at `nonce + 1 + STACK_CREATES` on this chain.
    function _predictedBurnDomain(address deployer, uint256 nonce) internal view returns (bytes32) {
        address mintAt = computeCreateAddress(deployer, nonce + 1 + STACK_CREATES);
        return keccak256(abi.encode("p00rtal-burn-v1", block.chainid, mintAt, uint8(1)));
    }

    /// R2-04: `BURN_RECV_ROOT` must be the derivation of the mint's own domain, before the
    /// broadcast. The contract can't compute Poseidon or hash-to-curve, so a root taken from
    /// another domain would otherwise deploy (its burns would then be accepted at the Halo2 level,
    /// rejected only by a challenged memo). The deploy runs `burn-address` (BURN_ADDRESS_BIN, by
    /// FFI) on the golden vector, then on the predicted domain, and refuses a mismatch. Only a
    /// local or private chain may skip it, explicitly (`BURN_ROOT_UNCHECKED=1`).
    function _checkBurnRoot(uint256 chainId, MintConfig memory c, bytes32 domain) internal {
        if (c.burnRecvRoot == 0) return;
        if (!c.rootTool) {
            bool testOnly = KnownChains.isLocal(chainId)
                || !(KnownChains.isKnownMainnet(chainId) || KnownChains.isPublicTestnet(chainId));
            require(
                c.rootUnchecked && testOnly,
                "BURN_ADDRESS_BIN is required (R2-04: the deploy derives burnRecvRoot from burnDomain; only local and private chains may skip it with BURN_ROOT_UNCHECKED=1)"
            );
            return;
        }
        require(
            _deriveBurnRoot(GOLDEN_BURN_DOMAIN) == GOLDEN_BURN_ROOT,
            "BURN_ADDRESS_BIN fails the golden vector (wrong tool or version)"
        );
        require(_deriveBurnRoot(domain) == c.burnRecvRoot, "BURN_RECV_ROOT != burn-address(burnDomain) (R2-04)");
    }

    /// v0.11 §4.1: the escrow's and the mint's slices together against `PowBudget`'s row (exact on the
    /// public chains; Σ <= 6000 on local and private ones; no row elsewhere).
    function _budgetOk(uint256 chainId, uint256 escrowBps, uint256 mintBps) internal pure returns (bool) {
        (uint16 e, uint16 m, bool known) = PowBudget.row(chainId);
        if (known) return escrowBps == e && mintBps == m;
        return PowBudget.isLocalOrPrivate(chainId) && escrowBps + mintBps <= PowBudget.TOTAL_BPS;
    }

    /// The token, created first (nonce n) with the mint's predicted address as its minter.
    function _deployZzec(address deployer, uint256 nonce) internal returns (ZZEC) {
        return new ZZEC(computeCreateAddress(deployer, nonce + 1 + STACK_CREATES));
    }

    /// The mint, created right after the stack. It checks it is the token's minter; the domain
    /// is checked against the one the root was derived from.
    function _deployBurnMint(MintConfig memory c, ZZEC token, ZcashLightClient lc, uint32 confirmations)
        internal
        returns (BurnMint m)
    {
        m = new BurnMint(_mintParams(c, token, lc, confirmations));
        require(token.minter() == address(m), "BurnMint: address mismatch (zZEC minter)");
        require(
            c.burnDomain == 0 || m.burnDomain() == c.burnDomain,
            "BURN_DOMAIN != burnDomain() (wrong chain, deployer or nonce)"
        );
    }

    function _mintParams(MintConfig memory c, ZZEC token, ZcashLightClient lc, uint32 confirmations)
        internal
        view
        returns (BurnMint.Params memory)
    {
        return BurnMint.Params({
            zZEC: token,
            lightClient: lc,
            verifier: IZcashProofVerifier(lc.verifier()),
            pool: 1, // Ironwood (BurnMint.POOL_IRONWOOD)
            burnRecvRoot: c.burnRecvRoot,
            allowedLanes: c.allowedLanes,
            confirmations: confirmations,
            mintBond: c.mintBond,
            challengerBond: c.challengerBond,
            challengerBondGas: c.challengerBondGas,
            challengeWindow: c.challengeWindow,
            respondWindow: c.respondWindow,
            lateRespondWindow: c.lateRespondWindow,
            maxMint: c.maxMint,
            anchorCapBps: c.anchorCapBps,
            subsidyZat: c.subsidyZat,
            nextHalvingHeight: c.nextHalvingHeight,
            halvingInterval: c.halvingInterval,
            initialDailyMintCap: c.initialDailyMintCap,
            maxDailyMintCap: c.maxDailyMintCap,
            governance: c.governance,
            mintCapDelay: c.mintCapDelay,
            entrySwitch: IEntrySwitch(c.entrySwitch),
            predecessor: BurnMint(c.predecessor),
            predecessorEpoch: c.predecessorEpoch,
            batchLeader: c.batchLeader,
            leaderSilence: c.leaderSilence
        });
    }
}
