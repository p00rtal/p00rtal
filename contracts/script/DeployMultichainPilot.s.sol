// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Script, console2} from "forge-std/Script.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {EntrySwitch} from "../src/EntrySwitch.sol";
import {IWorkRoot} from "../src/interfaces/IEntrySwitch.sol";
import {R3Lib} from "../src/registry/R3Lib.sol";
import {L1ToL2} from "../src/registry/L1ToL2.sol";
import {PrivatePoolV2X, IPoolStarkVerifier} from "../src/multichain/PrivatePoolV2X.sol";
import {P00lOutbox} from "../src/multichain/P00lOutbox.sol";
import {P00lInbox} from "../src/multichain/P00lInbox.sol";
import {P00lHubL1} from "../src/multichain/P00lHubL1.sol";
import {MultichainTestAsset} from "../src/multichain/MultichainTestAsset.sol";
import {P00lLib, IArbInboxBridge} from "../src/multichain/P00lLib.sol";
import {PilotWorkRoot} from "./r3pilot/PilotStandIns.sol";
import {PilotSplitVerifier} from "./mcpilot/PilotSplitVerifier.sol";
import {R3MockMessenger} from "../src/registry/R3MockMessenger.sol";
import {
    MockL2ToL1MessagePasser, MockOpPortal, MockArbSys, MockArbBridge, MockArbOutbox
} from "../src/multichain/P00lMocks.sol";

/// @notice THE MULTICHAIN P00LS PILOT (an internal record). Stage of this script:
/// local testing; the pilot itself (a measurement run on Sepolia 11155111, Base Sepolia 84532 and
/// Arbitrum Sepolia 421614, inside the private testnet stage, DESIGN-multichain-p00ls-v0.1 §4.4) runs
/// only after the founder's separate yes. The same script runs on the local-fast anvils (31337 hub,
/// 31338 OP-like spoke, 3133731 Arbitrum-like spoke) with the rollups' messengers mocked.
///
/// **Sepolia is a hub only** (DESIGN-multichain-p00ls-v0.1, "v0.1 amendment: Sepolia as hub only
/// (2026-12-08)"; DECISIONS 2026-12-08). A create on Sepolia costs about 1,555 gas per runtime byte
/// against about 205 on Base Sepolia and Arbitrum Sepolia (`mc-pilot.sh probe`, read only, through
/// Tor, 2026-12-08), so the p00l (16,610 B) would need 25,830,750 gas there, above EIP-7825's
/// 16,777,216 per transaction. By default (`MCP_L1_POOL=0`) the p00ls (PrivatePoolV2X, outbox,
/// inbox, the test assets, the hasher and the verifier stand-in) live on the two L2s only; Sepolia
/// runs `P00lHubL1` with what it strictly needs (the `EntrySwitch` it reads for the spokes' pause,
/// and the switch's `PilotWorkRoot`), and every route is Base <-> Arbitrum through the hub
/// (L2 -> L1 -> L2 over the rollups' messengers). The test assets' fixed supply is minted once, on
/// Base Sepolia. `MCP_L1_POOL=1` restores v0.1's L1 p00l, on the local anvils only (it cannot be
/// created on Sepolia).
///
/// **One address per contract** (DECISIONS 2026-12-08, multichain item 2; audit R1-07): one fresh
/// deployer key, the same starting nonce on each chain, CREATE, the same order. So every multichain
/// address is equal on the chains that have it whatever the constructor arguments, as the
/// constructors require on the public test chains, and no address names two different contracts on
/// two chains. From the common nonce N:
///
///   N+0 PilotWorkRoot   N+1 EntrySwitch (the deployer stands in for its Safe)   N+2 P00lHubL1
///       (hub chain; on each spoke these three nonces are zero-value transfers to itself, the padding
///       that keeps the sequences equal)
///   N+3 Poseidon2BB24Hasher   N+4 PilotSplitVerifier (stand-in)   N+5..N+7 MultichainTestAsset mUSD, mBTC, mETH
///   N+8 PrivatePoolV2X        N+9 P00lOutbox                      N+10 P00lInbox
///       (each spoke; the hub chain only with MCP_L1_POOL=1)
///
/// Transactions: hub only, 3 on Sepolia and 11 on each spoke; with an L1 p00l, 11 on each chain.
/// The spokes name the hub at its predicted address. Order: both spokes, then the hub (it reads both
/// spokes back through their RPCs before sending, as the R3 pilot). Every nonce is checked before a
/// step; a moved nonce, a public chain whose deployer or nonce differs from the others', an L1 p00l
/// on Sepolia, or code already at a predicted address refuses.
///
/// **Proofs:** `PilotSplitVerifier`, a labelled stand-in (its NatSpec says why: no wallet can prove a
/// multichain p00l spend yet, and the P2 verifier lives on Base Sepolia only). Spends are the pilot
/// operator's only. **The visitor profile** (DESIGN-multichain-visitor-p00ls-v0.1, set by giving
/// MCP_P2_VERIFIER_<id> for both spokes): the p00ls take an EXISTING `PoolStarkVerifierP2` (the
/// 84532 one, 0x6a591040…c87c, and one deployed on 421614 beforehand from another key), so any
/// visitor's wallet-module proof spends; N+4 becomes a padding transfer, so the layout and the
/// transaction count stay as above. Before anything is sent each verifier is checked: P2's
/// parameters, not the stand-in, its data contract's code hash (public chains), and the honest P2
/// fixture verifies while a changed public value is refused. **Messengers:** on the public chains the R3 rails pinned in `L1ToL2` (Base
/// Sepolia's `OptimismPortal`, Arbitrum Sepolia's delayed inbox, address + code hash), the hub's L1
/// receivers (the same portal; the bridge read from the pinned inbox) and the L2 → L1 predeploys in
/// `P00lLib` (`0x4200…0016`, `ArbSys` `0x64`). No address is typed here. Locally: the mocks of
/// `R3MockMessenger` and `P00lMocks`, deployed by `localMocks()` from another key so the deployer's
/// nonces stay equal.
///
/// Environment (set by infra/multichain-pilot/mc-pilot.sh from params.env):
///   MCP_DEPLOYER, MCP_NONCE            the deployer and the common starting nonce
///   MCP_L1_POOL                        0 (default): the hub chain runs the hub only; 1: v0.1's L1 p00l
///                                      (local profile only)
///   MCP_DEPLOYER_<id>, MCP_NONCE_<id>  local profile only: per-chain overrides (the in-process test,
///                                      where three chains share one EVM); refused on public chains
///   MCP_OPERATOR                       the pilot relayer: holds the fixed supply on its home chain, and the
///                                      stand-in verifier accepts only its spends
///   MCP_LOCK_HUB, MCP_LOCK_OP, MCP_LOCK_ARB, MCP_CLAIM_DELAY, MCP_MIN_GAS_TO_L2, MCP_MIN_GAS_TO_L1
///   MCP_LOCAL_R3, MCP_LOCAL_PORTAL, MCP_LOCAL_ARB_OUTBOX, MCP_LOCAL_ARB_BRIDGE (hub), MCP_LOCAL_PASSER,
///   MCP_LOCAL_ARBSYS                   local profile only: the mocks
///   MCP_RPC_<id>                       (hub step, optional) where each spoke is read back first
///   MCP_OUT_DIR                        where addresses-<id>.json is written (default out/mcpilot)
///   MCP_P2_VERIFIER_<id>               the visitor profile: each spoke's existing PoolStarkVerifierP2
///   MCP_P2_FIXTURE                     the P2 fixture's path without .bin/.pv (default
///                                      test/fixtures/stark/differential-p2/base-0); `none` skips the
///                                      check, local profile only (the in-process tests' mock)
contract DeployMultichainPilot is Script {
    uint256 internal constant N_ASSETS = 3;
    /// Offsets from the common nonce: the hub set first (padding on the spokes), then the p00l set.
    uint256 internal constant O_WORKROOT = 0;
    uint256 internal constant O_SWITCH = 1;
    uint256 internal constant O_HUB = 2;
    uint256 internal constant O_HASHER = 3;
    uint256 internal constant O_VERIFIER = 4;
    uint256 internal constant O_TOKEN = 5;
    uint256 internal constant O_POOL = 8;
    uint256 internal constant O_OUTBOX = 9;
    uint256 internal constant O_INBOX = 10;
    /// The hub set (PilotWorkRoot, EntrySwitch, P00lHubL1), or the spokes' padding of as many nonces.
    uint256 internal constant HUB_SET = 3;
    /// The p00l set (hasher, verifier stand-in, three assets, p00l, outbox, inbox).
    uint256 internal constant P00L_SET = 8;
    /// "No chain": the unused second route of a one-route outbox or inbox.
    uint256 internal constant NONE = 3;

    struct Asset {
        string name;
        string symbol;
        uint8 decimals;
        uint256 supply;
        uint256 depositCap;
        uint256 poolCap;
        uint256 minDeposit;
        uint96[3] den;
    }

    /// The chains (index 0 the hub, 1 the OP Stack spoke, 2 the Arbitrum spoke) and everything the
    /// three deployments must agree on.
    struct Plan {
        uint256[3] chains;
        address[3] deployers;
        uint64[3] nonces;
        address operator;
        uint256[3] lockSeconds;
        uint256 claimDelay;
        uint64 minGasToL2;
        uint64 minGasToL1;
        bool local;
        /// v0.1's L1 p00l (MCP_L1_POOL=1, local only); false: the hub chain runs the hub only.
        bool l1Pool;
        address r3Mock;
        address portalMock;
        address arbOutboxMock;
        address arbBridgeMock;
        address passerMock;
        address arbSysMock;
        /// The visitor profile (DESIGN-multichain-visitor-p00ls-v0.1): per chain index, an existing
        /// `PoolStarkVerifierP2` the p00l takes (MCP_P2_VERIFIER_<id>); 0 on every chain: the
        /// pilot's stand-in, deployed at N+4. Set on both spokes or on neither.
        address[3] p2Verifiers;
        /// Local profile only: skip the P2 fixture check (MCP_P2_FIXTURE=none), for the in-process
        /// tests' mock verifier. Never on a public chain.
        bool skipFixture;
    }

    struct Addrs {
        address hasher;
        address verifier;
        address[3] tokens;
        address pool;
        address outbox;
        address inbox;
        address workRoot;
        address entrySwitch;
        address hub;
    }

    struct Mocks {
        address r3;
        address portal;
        address arbOutbox;
        address arbBridge;
        address passer;
        address arbSys;
    }

    // ------------------------------------------------------------------ the fixed part of the plan

    /// The multichain test assets (no value; names say so). Denominations (DECISIONS 2026-12-07
    /// item 3): three per asset, enforced by the outboxes. Supply minted once, on the home chain
    /// (`homeOf`), to the operator (the faucet).
    function assets() public pure returns (Asset[3] memory a) {
        a[0] = Asset("p00rtal multichain test USD (no value)", "mUSD", 6, 1e12, 1e10, 1e11, 1e5, [uint96(1e6), 1e7, 1e8]);
        a[1] = Asset("p00rtal multichain test BTC (no value)", "mBTC", 8, 1e10, 1e8, 1e9, 1e4, [uint96(1e5), 1e6, 1e7]);
        a[2] = Asset("p00rtal multichain test ETH (no value)", "mETH", 18, 1e21, 1e19, 1e20, 1e15, [uint96(1e16), 1e17, 1e18]);
    }

    /// The three chains of `id`'s profile, hub first.
    function chainsOf(uint256 id) public pure returns (uint256[3] memory c) {
        if (R3Lib.isLocal(id)) return [R3Lib.LOCAL_L1, R3Lib.LOCAL_L2_A, R3Lib.LOCAL_L2_B];
        require(P00lLib.isTestChain(id), "mc pilot: not a test chain of the pilot (11155111, 84532, 421614) or local-fast");
        return [R3Lib.SEPOLIA, R3Lib.BASE_SEPOLIA, R3Lib.ARBITRUM_SEPOLIA];
    }

    /// Whether chain `k` of the plan has a p00l (the spokes always; the hub chain with an L1 p00l).
    function hasP00l(Plan memory p, uint256 k) public pure returns (bool) {
        return k != 0 || p.l1Pool;
    }

    /// The chain where each test asset's fixed supply is minted, once, at construction: the hub
    /// chain with an L1 p00l (v0.1); else the OP Stack spoke (Base Sepolia, the local A), whose
    /// p00l the first journey starts from. Supply on the chains + in flight = the fixed supply (I-M1).
    function homeOf(Plan memory p) public pure returns (uint256) {
        return p.l1Pool ? p.chains[0] : p.chains[1];
    }

    /// The chains chain `k`'s p00l has routes to (and inbound routes from), as plan indices; `NONE`
    /// for the unused second one. Hub only: each spoke to the other spoke, through the hub. With an
    /// L1 p00l: the other two chains, in v0.1's order.
    function peersOf(Plan memory p, uint256 k) public pure returns (uint256[2] memory r) {
        if (p.l1Pool) return [(k + 1) % 3, (k + 2) % 3];
        require(k != 0, "mc pilot: the hub-only hub chain has no p00l");
        return [k == 1 ? uint256(2) : 1, NONE];
    }

    /// How many transactions chain `k`'s step sends (deployer nonces it uses).
    function txCount(Plan memory p, uint256 k) public pure returns (uint256) {
        return HUB_SET + (hasP00l(p, k) ? P00L_SET : 0);
    }

    function indexOf(Plan memory p, uint256 id) public pure returns (uint256) {
        for (uint256 k; k < 3; ++k) {
            if (p.chains[k] == id) return k;
        }
        revert("mc pilot: chain not in the plan");
    }

    // ------------------------------------------------------------------ the plan from the environment

    function _idEnv(string memory name, uint256 id) internal pure returns (string memory) {
        return string.concat(name, "_", vm.toString(id));
    }

    /// The plan for the profile of the chain this runs on.
    function planFromEnv() public view returns (Plan memory p) {
        p.chains = chainsOf(block.chainid);
        p.local = R3Lib.isLocal(block.chainid);
        address d = vm.envAddress("MCP_DEPLOYER");
        uint64 n = uint64(vm.envUint("MCP_NONCE"));
        for (uint256 k; k < 3; ++k) {
            p.deployers[k] = d;
            p.nonces[k] = n;
            if (p.local) {
                p.deployers[k] = vm.envOr(_idEnv("MCP_DEPLOYER", p.chains[k]), d);
                p.nonces[k] = uint64(vm.envOr(_idEnv("MCP_NONCE", p.chains[k]), uint256(n)));
            } else {
                require(
                    !vm.envExists(_idEnv("MCP_DEPLOYER", p.chains[k])) && !vm.envExists(_idEnv("MCP_NONCE", p.chains[k])),
                    "mc pilot: per-chain deployers or nonces are for the local profile only"
                );
            }
        }
        p.operator = vm.envAddress("MCP_OPERATOR");
        p.lockSeconds = [vm.envUint("MCP_LOCK_HUB"), vm.envUint("MCP_LOCK_OP"), vm.envUint("MCP_LOCK_ARB")];
        p.claimDelay = vm.envUint("MCP_CLAIM_DELAY");
        p.minGasToL2 = uint64(vm.envUint("MCP_MIN_GAS_TO_L2"));
        p.minGasToL1 = uint64(vm.envUint("MCP_MIN_GAS_TO_L1"));
        uint256 l1Pool = vm.envOr("MCP_L1_POOL", uint256(0));
        require(l1Pool <= 1, "mc pilot: MCP_L1_POOL is 0 or 1");
        p.l1Pool = l1Pool == 1;
        for (uint256 k; k < 3; ++k) {
            p.p2Verifiers[k] = vm.envOr(_idEnv("MCP_P2_VERIFIER", p.chains[k]), address(0));
        }
        p.skipFixture = keccak256(bytes(vm.envOr("MCP_P2_FIXTURE", string("")))) == keccak256("none");
        if (p.local) {
            p.r3Mock = vm.envOr("MCP_LOCAL_R3", address(0));
            p.portalMock = vm.envOr("MCP_LOCAL_PORTAL", address(0));
            p.arbOutboxMock = vm.envOr("MCP_LOCAL_ARB_OUTBOX", address(0));
            p.arbBridgeMock = vm.envOr("MCP_LOCAL_ARB_BRIDGE", address(0));
            p.passerMock = vm.envOr("MCP_LOCAL_PASSER", address(0));
            p.arbSysMock = vm.envOr("MCP_LOCAL_ARBSYS", address(0));
        }
        checkPlan(p);
    }

    /// What every deployment of the plan must satisfy before anything is sent.
    function checkPlan(Plan memory p) public pure {
        require(p.operator != address(0), "mc pilot: no operator");
        for (uint256 k; k < 3; ++k) {
            require(p.deployers[k] != address(0), "mc pilot: no deployer");
            require(p.deployers[k] != p.operator, "mc pilot: the deployer and the operator must be two keys");
        }
        if (!p.local) {
            // DECISIONS 2026-12-08 item 2: one key, the same nonce sequence on the three chains.
            require(
                p.deployers[0] == p.deployers[1] && p.deployers[0] == p.deployers[2],
                "mc pilot: one deployer on the three chains"
            );
            require(p.nonces[0] == p.nonces[1] && p.nonces[0] == p.nonces[2], "mc pilot: the same starting nonce on the three chains");
        }
        require(p.minGasToL2 >= 100_000 && p.minGasToL1 >= 50_000, "mc pilot: route gas floors too low");
        // The v0.1 amendment (2026-12-08): a p00l cannot be created on Sepolia (25.8 M gas > the
        // 16,777,216 cap), so the L1 p00l is for the local anvils only.
        require(p.local || !p.l1Pool, "mc pilot: no L1 p00l on Sepolia (its create exceeds the per-transaction gas cap)");
        // The visitor profile: the real verifier on every chain with a p00l, or on none.
        bool real = realProofs(p);
        for (uint256 k; k < 3; ++k) {
            if (hasP00l(p, k)) {
                require((p.p2Verifiers[k] != address(0)) == real, "mc pilot: MCP_P2_VERIFIER_<id> on every chain with a p00l, or on none");
                require(p.p2Verifiers[k] != p.operator && p.p2Verifiers[k] != p.deployers[k], "mc pilot: a verifier is not a key");
            } else {
                require(p.p2Verifiers[k] == address(0), "mc pilot: a P2 verifier for a chain without a p00l");
            }
        }
        require(p.local || !p.skipFixture, "mc pilot: the P2 fixture check runs on every public chain");
    }

    /// The visitor profile: the p00ls verify with `PoolStarkVerifierP2` (real proofs, anyone's
    /// spends); else the pilot's operator-only stand-in.
    function realProofs(Plan memory p) public pure returns (bool) {
        return p.p2Verifiers[p.l1Pool ? 0 : 1] != address(0);
    }

    /// `PoolStarkVerifierP2`'s data contract (its constructor's first create: STOP then the
    /// constraint program, 21,122 B), the same bytes on every chain whatever the deployer.
    bytes32 public constant P2_DATA_CODEHASH = 0xf38d10d1429c041efda469a08543d1dcaa60eac61b3576c83486a6864dce6430;

    /// The verifier's own runtime code (audit VP-02, AUDIT-ethskills-multichain-visitor-2026-12-08):
    /// the 308f9baa artifact (`PoolStarkVerifierP2.json`, initcode keccak 0x113fa50f…cd18) as
    /// created at any address, 13,277 B, with its 49 immutable words (`immutableReferences`)
    /// zeroed. Of those, the word at byte 8,337 is the data contract's address (its constructor's
    /// first create, nonce 1); the other 48 are constants, pinned in `P2_IMMUTABLES` as
    /// (uint16 offset, uint32 value). Read from the artifact created at both live verifiers'
    /// addresses (84532, 421614): the same masked hash and the same 48 words on both.
    uint256 public constant P2_RUNTIME_LENGTH = 13277;
    bytes32 public constant P2_RUNTIME_MASKED_HASH = 0x61d6cf2fb004ab051d20f118e75c7b13d97592d84077864498c50c37888f748c;
    uint256 internal constant P2_DATA_IMMUTABLE_AT = 8337;
    bytes internal constant P2_IMMUTABLES =
        hex"01d50000003a020f00000004024900000003029e0000018904d700000008051100000055058500000004064b0000000106a50000001406df0000002e07190000007307537074783107a80000000408670000003a091d000000550943000000040ae7000001890b090000007310010000018910230000000411930000002e127900000004129f0000018913b50000000418a1000000731b6b000000731b8c000001891bc6000000731bee000001891c6b0000003a1c96000000551cde000000041d1f000001891d41000000731e98707478311ed80000002e1f0500000014215f0000000421810000000321b40000000421e300000004221b00000004225500000004228a0000000422b40000000423b400000014286d00000189288f00000073";

    /// Whether `v`'s runtime code is the P2 artifact created at `v`: the masked hash, the 48
    /// constant immutables, and the data contract's address at `v`'s nonce 1.
    function isP2Artifact(address v) public view returns (bool) {
        bytes memory code = v.code;
        if (code.length != P2_RUNTIME_LENGTH) return false;
        bytes memory imm = P2_IMMUTABLES;
        for (uint256 i; i < imm.length; i += 6) {
            uint256 off = uint16(bytes2(_slice(imm, i, 2)));
            uint256 want = uint32(bytes4(_slice(imm, i + 2, 4)));
            if (_wordAt(code, off) != want) return false;
            _zeroAt(code, off);
        }
        if (_wordAt(code, P2_DATA_IMMUTABLE_AT) != uint256(uint160(vm.computeCreateAddress(v, 1)))) return false;
        _zeroAt(code, P2_DATA_IMMUTABLE_AT);
        return keccak256(code) == P2_RUNTIME_MASKED_HASH;
    }

    function _slice(bytes memory b, uint256 at, uint256 n) internal pure returns (bytes32 w) {
        require(at + n <= b.length, "mc pilot: slice");
        assembly ("memory-safe") {
            w := mload(add(add(b, 0x20), at))
        }
    }

    function _wordAt(bytes memory b, uint256 at) internal pure returns (uint256 w) {
        require(at + 32 <= b.length, "mc pilot: word");
        assembly ("memory-safe") {
            w := mload(add(add(b, 0x20), at))
        }
    }

    function _zeroAt(bytes memory b, uint256 at) internal pure {
        require(at + 32 <= b.length, "mc pilot: word");
        assembly ("memory-safe") {
            mstore(add(add(b, 0x20), at), 0)
        }
    }

    /// Read only: `v` is configuration P2's transact verifier. Its parameters (AIR id, 58 public
    /// values, blowup 2^4, 46 queries, 20 grinding bits), not the stand-in (`WHAT()` absent); on a
    /// public chain its data contract's code hash and its own runtime code (`isP2Artifact`, VP-02);
    /// and (unless `skipFixture`, local only) the honest P2 fixture verifies, through
    /// `verifyTransact` and through the split entry points the p00l calls (`verifyPart1`, then
    /// `verifyPart2` on its state), while a changed public value is refused by both.
    function checkP2Verifier(Plan memory p, address v) public view {
        require(v.code.length != 0, "mc pilot: no code at the P2 verifier");
        require(_word(v, "NUM_PUBLIC_VALUES()") == 58, "mc pilot: the verifier does not take 58 public values");
        require(_word(v, "POOL_TRANSACT_AIR_ID()") == 1886681137, "mc pilot: not the p00l's transact AIR");
        require(
            _word(v, "CONFIG_LOG_BLOWUP()") == 4 && _word(v, "CONFIG_NUM_QUERIES()") == 46
                && _word(v, "CONFIG_POW_BITS()") == 20,
            "mc pilot: not configuration P2"
        );
        (bool standIn,) = v.staticcall(abi.encodeWithSignature("WHAT()"));
        require(!standIn, "mc pilot: that is the pilot's stand-in, not a verifier");
        if (!p.local) {
            require(vm.computeCreateAddress(v, 1).codehash == P2_DATA_CODEHASH, "mc pilot: the P2 verifier's data contract differs");
            require(isP2Artifact(v), "mc pilot: the verifier is not the P2 artifact");
        }
        if (p.skipFixture) return;
        string memory f = vm.envOr("MCP_P2_FIXTURE", string("test/fixtures/stark/differential-p2/base-0"));
        bytes memory proof = vm.readFileBinary(string.concat(f, ".bin"));
        bytes memory raw = vm.readFileBinary(string.concat(f, ".pv"));
        uint256[] memory pv = new uint256[](raw.length / 32);
        for (uint256 i; i < pv.length; ++i) {
            bytes32 w;
            assembly ("memory-safe") {
                w := mload(add(add(raw, 0x20), mul(i, 32)))
            }
            pv[i] = uint256(w);
        }
        bytes4 sel = bytes4(keccak256("verifyTransact(bytes,uint256[])"));
        (bool ok, bytes memory r) = v.staticcall(abi.encodeWithSelector(sel, proof, pv));
        require(ok && r.length == 32 && abi.decode(r, (bool)), "mc pilot: the P2 fixture does not verify");
        pv[3] = (pv[3] + 1) % 2013265921;
        (ok,) = v.staticcall(abi.encodeWithSelector(sel, proof, pv));
        require(!ok, "mc pilot: the P2 verifier took a changed public value");
        // VP-02: the split path the p00l calls. The fixture's two parts (.p1, .p2) with the honest
        // public values: part 1's state goes to part 2; then part 2 with a changed value.
        bytes memory p1 = vm.readFileBinary(string.concat(f, ".p1"));
        bytes memory p2b = vm.readFileBinary(string.concat(f, ".p2"));
        pv[3] = (pv[3] + 2013265921 - 1) % 2013265921; // back to the honest values
        (ok, r) = v.staticcall(abi.encodeWithSignature("verifyPart1(bytes,uint256[])", p1, pv));
        require(ok && r.length >= 64, "mc pilot: the P2 fixture's part 1 does not verify");
        bytes memory st = abi.decode(r, (bytes));
        bytes4 sel2 = bytes4(keccak256("verifyPart2(bytes32,bytes,bytes,uint256[])"));
        (ok,) = v.staticcall(abi.encodeWithSelector(sel2, keccak256(st), st, p2b, pv));
        require(ok, "mc pilot: the P2 fixture's part 2 does not verify");
        pv[3] = (pv[3] + 1) % 2013265921;
        (ok,) = v.staticcall(abi.encodeWithSelector(sel2, keccak256(st), st, p2b, pv));
        require(!ok, "mc pilot: the P2 verifier's part 2 took a changed public value");
    }

    function _word(address v, string memory sig) internal view returns (uint256) {
        (bool ok, bytes memory r) = v.staticcall(abi.encodeWithSignature(sig));
        require(ok && r.length == 32, string.concat("mc pilot: the verifier has no ", sig));
        return abi.decode(r, (uint256));
    }

    // ------------------------------------------------------------------ predictions

    /// The addresses chain `k` of the plan gets (the hub set is the hub chain's, on every index; on a
    /// hub chain without a p00l the p00l set is where it would be, and holds no code).
    function predict(Plan memory p, uint256 k) public pure returns (Addrs memory a) {
        address d = p.deployers[k];
        uint64 n = p.nonces[k];
        a.hasher = vm.computeCreateAddress(d, n + O_HASHER);
        // The visitor profile: the existing P2 verifier (N+4 is a padding transfer).
        a.verifier = realProofs(p) ? p.p2Verifiers[k] : vm.computeCreateAddress(d, n + O_VERIFIER);
        for (uint256 i; i < N_ASSETS; ++i) {
            a.tokens[i] = vm.computeCreateAddress(d, n + O_TOKEN + i);
        }
        a.pool = vm.computeCreateAddress(d, n + O_POOL);
        a.outbox = vm.computeCreateAddress(d, n + O_OUTBOX);
        a.inbox = vm.computeCreateAddress(d, n + O_INBOX);
        a.workRoot = vm.computeCreateAddress(p.deployers[0], p.nonces[0] + O_WORKROOT);
        a.entrySwitch = vm.computeCreateAddress(p.deployers[0], p.nonces[0] + O_SWITCH);
        a.hub = vm.computeCreateAddress(p.deployers[0], p.nonces[0] + O_HUB);
    }

    // ------------------------------------------------------------------ constructor arguments

    function _route(Plan memory p, uint256 k, uint256 dk) internal view returns (P00lOutbox.Route memory r) {
        Addrs memory d = predict(p, dk);
        r.destChainId = p.chains[dk];
        r.destPool = d.pool;
        r.destInbox = d.inbox;
        if (k == 0) {
            r.minGas = p.minGasToL2;
            if (p.local) {
                (r.kind, r.messenger) = (L1ToL2.MOCK, p.r3Mock);
            } else if (dk == 1) {
                (r.kind, r.messenger) = (L1ToL2.OP_PORTAL, L1ToL2.BASE_SEPOLIA_PORTAL);
            } else {
                (r.kind, r.messenger) = (L1ToL2.ARB_INBOX, L1ToL2.ARB_SEPOLIA_INBOX);
            }
        } else {
            r.minGas = p.minGasToL1;
            if (k == 1) (r.kind, r.messenger) = (P00lLib.L2_OP, p.local ? p.passerMock : P00lLib.OP_L2_TO_L1);
            else (r.kind, r.messenger) = (P00lLib.L2_ARB, p.local ? p.arbSysMock : P00lLib.ARB_SYS);
        }
        for (uint256 i; i < N_ASSETS; ++i) {
            r.dstTokens[i] = d.tokens[i];
        }
    }

    function outboxConfig(Plan memory p, uint256 k) public view returns (P00lOutbox.Config memory c) {
        Addrs memory a = predict(p, k);
        uint256[2] memory peers = peersOf(p, k);
        c.pool = a.pool;
        c.hub = k == 0 ? address(0) : a.hub;
        c.entrySwitch = k == 0 ? a.entrySwitch : address(0);
        c.route0 = _route(p, k, peers[0]);
        if (peers[1] != NONE) c.route1 = _route(p, k, peers[1]);
        Asset[3] memory as_ = assets();
        for (uint256 i; i < N_ASSETS; ++i) {
            c.denominations[i] = as_[i].den;
        }
    }

    function _inRoute(Plan memory p, uint256 sk) internal pure returns (P00lInbox.InRoute memory r) {
        if (sk != NONE) r = P00lInbox.InRoute(p.chains[sk], predict(p, sk).outbox);
    }

    /// The Arbitrum bridge the hub authenticates: read from the pinned delayed inbox on Sepolia.
    function arbBridge(Plan memory p) public view returns (address) {
        if (p.local) return p.arbBridgeMock;
        return IArbInboxBridge(L1ToL2.ARB_SEPOLIA_INBOX).bridge();
    }

    function hubConfig(Plan memory p) public view returns (P00lHubL1.Config memory c) {
        Addrs memory a0 = predict(p, 0);
        Addrs memory a1 = predict(p, 1);
        Addrs memory a2 = predict(p, 2);
        c.entrySwitch = a0.entrySwitch;
        c.localInbox = p.l1Pool ? a0.inbox : address(0);
        c.spoke0 = P00lHubL1.Spoke({
            chainId: p.chains[1],
            outbox: a1.outbox,
            inbox: a1.inbox,
            l2ToL1Kind: P00lLib.L2_OP,
            l1Receiver: p.local ? p.portalMock : L1ToL2.BASE_SEPOLIA_PORTAL,
            l1ToL2Kind: p.local ? L1ToL2.MOCK : L1ToL2.OP_PORTAL,
            l1ToL2Messenger: p.local ? p.r3Mock : L1ToL2.BASE_SEPOLIA_PORTAL,
            minGas: p.minGasToL2
        });
        c.spoke1 = P00lHubL1.Spoke({
            chainId: p.chains[2],
            outbox: a2.outbox,
            inbox: a2.inbox,
            l2ToL1Kind: P00lLib.L2_ARB,
            l1Receiver: arbBridge(p),
            l1ToL2Kind: p.local ? L1ToL2.MOCK : L1ToL2.ARB_INBOX,
            l1ToL2Messenger: p.local ? p.r3Mock : L1ToL2.ARB_SEPOLIA_INBOX,
            minGas: p.minGasToL2
        });
    }

    // ------------------------------------------------------------------ deploy one chain

    /// Deploys chain `k` of the plan (this chain), checks the addresses landed as predicted, then
    /// the wiring (`checkChain`).
    function deployChain(Plan memory p, uint256 k) public returns (Addrs memory a) {
        checkPlan(p);
        require(block.chainid == p.chains[k], "mc pilot: this chain is not the plan's chain k");
        address d = p.deployers[k];
        require(vm.getNonce(d) == p.nonces[k], "mc pilot: the deployer's nonce moved since the plan");
        Addrs memory want = predict(p, k);
        _refuseDeployed(want, k);
        if (hasP00l(p, k) && realProofs(p)) checkP2Verifier(p, p.p2Verifiers[k]);
        if (p.local) {
            if (k == 0) {
                require(
                    p.r3Mock.code.length != 0 && p.portalMock.code.length != 0 && p.arbBridgeMock.code.length != 0,
                    "mc pilot: the local L1 mocks are missing (localMocks)"
                );
            } else {
                require((k == 1 ? p.passerMock : p.arbSysMock).code.length != 0, "mc pilot: the local L2 mock is missing");
            }
        } else if (k == 0) {
            // The rollups' messengers, as pinned (the constructors check them again).
            require(L1ToL2.BASE_SEPOLIA_PORTAL.codehash == L1ToL2.BASE_SEPOLIA_PORTAL_CODEHASH, "mc pilot: Base portal code changed");
            require(L1ToL2.ARB_SEPOLIA_INBOX.codehash == L1ToL2.ARB_SEPOLIA_INBOX_CODEHASH, "mc pilot: Arbitrum inbox code changed");
        }
        vm.startBroadcast(d);
        if (k == 0) {
            a.workRoot = address(new PilotWorkRoot());
            a.entrySwitch = address(new EntrySwitch(d, IWorkRoot(a.workRoot), address(0)));
            a.hub = address(new P00lHubL1(hubConfig(p)));
        } else {
            // The padding: the hub set's three nonces, as zero-value transfers to itself.
            for (uint256 i; i < HUB_SET; ++i) {
                (bool ok,) = payable(d).call("");
                require(ok, "mc pilot: padding transfer failed");
            }
            (a.workRoot, a.entrySwitch, a.hub) = (want.workRoot, want.entrySwitch, want.hub);
        }
        if (hasP00l(p, k)) _deployP00lSet(p, k, want, a);
        vm.stopBroadcast();
        require(vm.getNonce(d) == p.nonces[k] + txCount(p, k), "mc pilot: the step used another number of nonces");

        if (k == 0) {
            require(a.workRoot == want.workRoot && a.entrySwitch == want.entrySwitch && a.hub == want.hub, "mc pilot: hub landed elsewhere");
        }
        if (hasP00l(p, k)) {
            require(a.hasher == want.hasher && a.verifier == want.verifier && a.pool == want.pool, "mc pilot: landed elsewhere");
            require(a.outbox == want.outbox && a.inbox == want.inbox, "mc pilot: route contracts landed elsewhere");
            for (uint256 i; i < N_ASSETS; ++i) {
                require(a.tokens[i] == want.tokens[i], "mc pilot: an asset landed elsewhere");
            }
        }
        checkChain(p, k, true);
    }

    /// The p00l set, inside the step's broadcast (nonces N+3 .. N+10).
    function _deployP00lSet(Plan memory p, uint256 k, Addrs memory want, Addrs memory a) internal {
        // The multichain profile compiles the hasher without via-IR (foundry.toml); its artifact by path.
        bytes memory hasherCode = vm.getCode(
            vm.envOr("MCP_HASHER_ARTIFACT", string("out/multichain-build/Poseidon2BB24Hasher.sol/Poseidon2BB24Hasher.json"))
        );
        Asset[3] memory as_ = assets();
        address h;
        assembly ("memory-safe") {
            h := create(0, add(hasherCode, 0x20), mload(hasherCode))
        }
        require(h != address(0), "mc pilot: hasher create failed");
        a.hasher = h;
        if (realProofs(p)) {
            // N+4: a padding transfer, so every later address is the stand-in profile's.
            (bool ok,) = payable(p.deployers[k]).call("");
            require(ok, "mc pilot: padding transfer failed");
            a.verifier = p.p2Verifiers[k];
        } else {
            a.verifier = address(new PilotSplitVerifier(p.operator));
        }
        IERC20[] memory toks = new IERC20[](N_ASSETS);
        uint256[] memory dc = new uint256[](N_ASSETS);
        uint256[] memory pc = new uint256[](N_ASSETS);
        uint256[] memory md = new uint256[](N_ASSETS);
        for (uint256 i; i < N_ASSETS; ++i) {
            Asset memory s = as_[i];
            a.tokens[i] =
                address(new MultichainTestAsset(s.name, s.symbol, s.decimals, want.inbox, p.operator, s.supply, homeOf(p)));
            toks[i] = IERC20(a.tokens[i]);
            (dc[i], pc[i], md[i]) = (s.depositCap, s.poolCap, s.minDeposit);
        }
        a.pool = address(
            new PrivatePoolV2X(
                IPoolStarkVerifier(a.verifier), a.hasher, toks, dc, pc, md, p.lockSeconds[k], p.claimDelay, want.outbox, want.inbox
            )
        );
        a.outbox = address(new P00lOutbox(outboxConfig(p, k)));
        uint256[2] memory peers = peersOf(p, k);
        a.inbox = address(new P00lInbox(a.pool, want.hub, _inRoute(p, peers[0]), _inRoute(p, peers[1])));
    }

    function _refuseDeployed(Addrs memory want, uint256 k) internal view {
        require(
            want.hasher.code.length == 0 && want.pool.code.length == 0 && want.outbox.code.length == 0
                && want.inbox.code.length == 0,
            "mc pilot: already deployed on this chain (code at a predicted address)"
        );
        if (k == 0) {
            require(
                want.hub.code.length == 0 && want.entrySwitch.code.length == 0 && want.workRoot.code.length == 0,
                "mc pilot: the hub is already deployed"
            );
        }
    }

    // ------------------------------------------------------------------ wiring checks (read only)

    /// Every wiring invariant of chain `k` (this chain): asset ids bound to chain and p00l, the
    /// routes' destinations and messengers, each inbound route's authenticated sender, the pause,
    /// the supply minted once on its home chain (`fresh`: right after the deploy, before anything
    /// moved); on a hub-only hub chain, no p00l and a hub with no local inbox.
    function checkChain(Plan memory p, uint256 k, bool fresh) public view {
        require(block.chainid == p.chains[k], "mc pilot: check on the wrong chain");
        Addrs memory a = predict(p, k);
        if (hasP00l(p, k)) {
            _checkP00l(p, k, a, fresh);
        } else {
            require(
                a.pool.code.length == 0 && a.outbox.code.length == 0 && a.inbox.code.length == 0
                    && a.tokens[0].code.length == 0,
                "check: a p00l on a hub-only hub chain"
            );
        }
        if (k == 0) {
            P00lHubL1 hub = P00lHubL1(a.hub);
            require(hub.localInbox() == (p.l1Pool ? a.inbox : address(0)) && hub.entrySwitch() == a.entrySwitch, "check: hub");
            P00lHubL1.Config memory c = hubConfig(p);
            _checkSpoke(hub.spokeOf(p.chains[1]), c.spoke0);
            _checkSpoke(hub.spokeOf(p.chains[2]), c.spoke1);
            EntrySwitch sw = EntrySwitch(a.entrySwitch);
            require(sw.safe() == p.deployers[0] && address(sw.roots()) == a.workRoot, "check: the switch's Safe stand-in");
            require(sw.mint() == address(0), "check: the switch has no MINT scope here");
            if (fresh) require(sw.isOpen(1), "check: the switch's CHAIN scope is closed");
        } else if (fresh) {
            P00lOutbox ob = P00lOutbox(a.outbox);
            require(ob.pauseSeq() == 0 && !ob.pausedFlag() && ob.exitsOpen(), "check: a fresh spoke outbox is paused");
        }
    }

    function _checkP00l(Plan memory p, uint256 k, Addrs memory a, bool fresh) internal view {
        Asset[3] memory as_ = assets();
        PrivatePoolV2X pool = PrivatePoolV2X(a.pool);
        require(a.hasher.code.length != 0 && a.verifier.code.length != 0, "check: hasher or verifier missing");
        require(address(pool.verifier()) == a.verifier && pool.hasher() == a.hasher, "check: p00l verifier/hasher");
        if (realProofs(p)) {
            require(a.verifier == p.p2Verifiers[k], "check: the p00l's P2 verifier");
            require(
                _word(a.verifier, "NUM_PUBLIC_VALUES()") == 58 && _word(a.verifier, "CONFIG_NUM_QUERIES()") == 46,
                "check: P2 verifier"
            );
            // VP-02: on a public chain, its runtime code is the artifact's.
            if (!p.local) require(isP2Artifact(a.verifier), "check: the P2 verifier is not the artifact");
        } else {
            require(PilotSplitVerifier(a.verifier).operator() == p.operator, "check: stand-in operator");
        }
        require(pool.outbox() == a.outbox && pool.inbox() == a.inbox, "check: p00l outbox/inbox");
        require(pool.lockSeconds() == p.lockSeconds[k] && pool.claimDelay() == p.claimDelay, "check: p00l timing");
        require(pool.assetCount() == N_ASSETS, "check: asset count");
        uint32[4] memory ids = pool.assetIds();
        for (uint256 i; i < N_ASSETS; ++i) {
            MultichainTestAsset t = MultichainTestAsset(a.tokens[i]);
            // §2.3: the id is the chain's, the p00l's and the token's.
            require(ids[i] == P00lLib.assetId(p.chains[k], a.pool, a.tokens[i]), "check: asset id not bound to chain and p00l");
            require(pool.assetToken(ids[i]) == a.tokens[i], "check: asset token");
            require(t.minter() == a.inbox, "check: the asset's minter is not the inbox");
            require(t.fixedSupply() == as_[i].supply && t.decimals() == as_[i].decimals, "check: asset params");
            require(keccak256(bytes(t.symbol())) == keccak256(bytes(as_[i].symbol)), "check: asset symbol");
            require(t.homeChainId() == homeOf(p), "check: the asset's home chain");
            if (fresh) {
                // Minted once, at construction, on the home chain only, to the operator (I-M1).
                uint256 want = p.chains[k] == homeOf(p) ? as_[i].supply : 0;
                require(t.totalSupply() == want && t.balanceOf(p.operator) == want, "check: supply not minted once on its home chain");
            }
        }
        require(ids[3] == 0, "check: a fourth asset");

        P00lOutbox ob = P00lOutbox(a.outbox);
        require(ob.pool() == a.pool && ob.hasher() == a.hasher && ob.onHub() == (k == 0), "check: outbox");
        require(ob.hub() == (k == 0 ? address(0) : a.hub), "check: outbox hub");
        require(ob.entrySwitch() == (k == 0 ? a.entrySwitch : address(0)), "check: outbox switch");
        uint256[2] memory peers = peersOf(p, k);
        for (uint256 j; j < 2; ++j) {
            uint256 dk = peers[j];
            if (dk == NONE) continue;
            Addrs memory d = predict(p, dk);
            P00lOutbox.RouteInfo memory r = ob.routeOf(p.chains[dk]);
            P00lOutbox.Route memory want = _route(p, k, dk);
            require(r.destPool == d.pool && r.destInbox == d.inbox, "check: route destination");
            require(r.kind == want.kind && r.messenger == want.messenger && r.minGas == want.minGas, "check: route messenger");
            for (uint256 i; i < N_ASSETS; ++i) {
                require(r.dstAssetIds[i] == P00lLib.assetId(p.chains[dk], d.pool, d.tokens[i]), "check: route asset id");
            }
            require(r.dstAssetIds[3] == 0, "check: route fourth slot");
            require(ob.routeTagOf(p.chains[dk]) == P00lLib.routeTag(p.chains[k], a.outbox, p.chains[dk], d.pool), "check: route tag");
            for (uint256 i; i < N_ASSETS; ++i) {
                uint256[3] memory den = ob.denominations(i);
                for (uint256 q; q < 3; ++q) {
                    require(den[q] == as_[i].den[q], "check: denomination");
                }
            }
        }

        if (peers[1] == NONE) {
            // Hub only: no route to the hub chain.
            (bool ok,) = address(ob).staticcall(abi.encodeCall(P00lOutbox.routeOf, (p.chains[0])));
            require(!ok, "check: a route to the hub-only hub chain");
        }

        P00lInbox ib = P00lInbox(a.inbox);
        require(ib.pool() == a.pool && ib.hub() == a.hub, "check: inbox");
        for (uint256 j; j < 2; ++j) {
            uint256 sk = peers[j];
            if (sk == NONE) continue;
            (, address srcOutbox, address sender) = ib.routeOf(p.chains[sk]);
            require(srcOutbox == predict(p, sk).outbox, "check: inbound source outbox");
            require(sender == expectedSender(p, k, sk), "check: inbound route's authenticated sender");
        }
        if (peers[1] == NONE) {
            (bool ok,) = address(ib).staticcall(abi.encodeCall(P00lInbox.routeOf, (p.chains[0])));
            require(!ok, "check: an inbound route from the hub-only hub chain");
        }
    }

    /// The account route `sk` → `k`'s messages arrive from on chain `k` (P00lInbox._senderOf).
    function expectedSender(Plan memory p, uint256 k, uint256 sk) public pure returns (address) {
        Addrs memory h = predict(p, 0);
        if (k == 0) return h.hub; // path (ii): the hub calls the hub chain's inbox directly
        if (sk == 0) return R3Lib.aliasOf(predict(p, 0).outbox); // path (i): the aliased hub-chain outbox
        return R3Lib.aliasOf(h.hub); // path (ii) then (i): forwarded by the aliased hub
    }

    function _checkSpoke(P00lHubL1.Spoke memory got, P00lHubL1.Spoke memory want) internal pure {
        require(
            got.chainId == want.chainId && got.outbox == want.outbox && got.inbox == want.inbox
                && got.l2ToL1Kind == want.l2ToL1Kind && got.l1Receiver == want.l1Receiver
                && got.l1ToL2Kind == want.l1ToL2Kind && got.l1ToL2Messenger == want.l1ToL2Messenger
                && got.minGas == want.minGas,
            "check: hub spoke"
        );
    }

    // ------------------------------------------------------------------ entry points (mc-pilot.sh)

    /// Read only: the plan's predicted addresses (the same on the three chains).
    function plan() external view {
        Plan memory p = planFromEnv();
        Addrs memory a = predict(p, 0);
        console2.log("deployer", p.deployers[0]);
        console2.log("starting nonce", p.nonces[0]);
        console2.log(p.l1Pool ? "layout: v0.1, a p00l on the hub chain too (MCP_L1_POOL=1)" : "layout: the hub chain runs the hub only");
        console2.log("hub chain: PilotWorkRoot", a.workRoot);
        console2.log("hub chain: EntrySwitch", a.entrySwitch);
        console2.log("hub chain: P00lHubL1", a.hub);
        console2.log(p.l1Pool ? "every chain:" : "spokes only:");
        console2.log("  Poseidon2BB24Hasher", a.hasher);
        if (realProofs(p)) {
            console2.log("  PoolStarkVerifierP2 (existing; N+4 is a padding transfer)", a.verifier);
            console2.log("  (the other spoke's P2 verifier)", predict(p, 2).verifier);
        } else {
            console2.log("  PilotSplitVerifier (stand-in)", a.verifier);
        }
        for (uint256 i; i < N_ASSETS; ++i) {
            console2.log(string.concat("  ", assets()[i].symbol), a.tokens[i]);
        }
        console2.log("  PrivatePoolV2X", a.pool);
        console2.log("  P00lOutbox", a.outbox);
        console2.log("  P00lInbox", a.inbox);
        console2.log("test assets minted once on chain", homeOf(p));
        console2.log("transactions: hub chain", txCount(p, 0));
        console2.log("transactions: each spoke", txCount(p, 1));
    }

    /// Deploys this chain's part. The hub step first reads both spokes back (MCP_RPC_<id>), if given.
    function deploy() external returns (Addrs memory a) {
        Plan memory p = planFromEnv();
        uint256 k = indexOf(p, block.chainid);
        string memory out = outPath(block.chainid);
        if (vm.exists(out)) {
            string memory j = vm.readFile(out);
            require(!vm.keyExistsJson(j, ".confirmed") || !vm.parseJsonBool(j, ".confirmed"), "mc pilot: the JSON says this chain is already deployed");
        }
        if (k == 0) _readBack(p, 0, true);
        a = deployChain(p, k);
        _write(p, k, a, out);
        console2.log("chain", block.chainid);
        if (hasP00l(p, k)) {
            console2.log("PrivatePoolV2X", a.pool);
            console2.log("P00lOutbox", a.outbox);
            console2.log("P00lInbox", a.inbox);
        }
        if (k == 0) console2.log("P00lHubL1", a.hub);
    }

    /// Read only: this chain's wiring, and (MCP_RPC_<id>) the other two chains'.
    function check() external {
        Plan memory p = planFromEnv();
        uint256 k = indexOf(p, block.chainid);
        checkChain(p, k, false);
        _readBack(p, k, false);
        console2.log("mc pilot: wiring checks passed");
    }

    /// The other chains' wiring, read through MCP_RPC_<id> where given (the hub's deploy step reads
    /// both spokes before sending, as the R3 pilot's L1 step did).
    function _readBack(Plan memory p, uint256 self, bool fresh) internal {
        string[3] memory rpcs;
        bool any;
        for (uint256 k; k < 3; ++k) {
            if (k == self) continue;
            rpcs[k] = vm.envOr(_idEnv("MCP_RPC", p.chains[k]), string(""));
            any = any || bytes(rpcs[k]).length != 0;
        }
        if (!any) return;
        uint256 home = vm.activeFork();
        for (uint256 k; k < 3; ++k) {
            if (bytes(rpcs[k]).length == 0) continue;
            vm.createSelectFork(rpcs[k]);
            require(block.chainid == p.chains[k], "mc pilot: an RPC answers another chain");
            checkChain(p, k, fresh);
        }
        vm.selectFork(home);
    }

    /// Local profile only, from a key other than the deployer: the rollups' messengers mocked (the
    /// L1's R3 mock, OP portal, Arbitrum outbox and bridge; the OP spoke's passer; the Arbitrum
    /// spoke's ArbSys), so the deployer's nonces stay equal on the three anvils.
    function localMocks() external returns (Mocks memory m) {
        require(R3Lib.isLocal(block.chainid), "mc pilot: mocks are for the local anvils only");
        address s = vm.envAddress("MCP_MOCK_DEPLOYER");
        require(s != vm.envAddress("MCP_DEPLOYER"), "mc pilot: the mocks come from another key");
        vm.startBroadcast(s);
        if (block.chainid == R3Lib.LOCAL_L1) {
            m.r3 = address(new R3MockMessenger());
            m.portal = address(new MockOpPortal());
            MockArbOutbox ob = new MockArbOutbox();
            MockArbBridge br = new MockArbBridge(address(ob));
            ob.setBridge(br);
            (m.arbOutbox, m.arbBridge) = (address(ob), address(br));
        } else if (block.chainid == R3Lib.LOCAL_L2_A) {
            m.passer = address(new MockL2ToL1MessagePasser());
        } else {
            m.arbSys = address(new MockArbSys());
        }
        vm.stopBroadcast();
        string memory j = "mocks";
        vm.serializeAddress(j, "r3", m.r3);
        vm.serializeAddress(j, "portal", m.portal);
        vm.serializeAddress(j, "arbOutbox", m.arbOutbox);
        vm.serializeAddress(j, "arbBridge", m.arbBridge);
        vm.serializeAddress(j, "passer", m.passer);
        j = vm.serializeAddress(j, "arbSys", m.arbSys);
        vm.createDir(_outDir(), true);
        vm.writeJson(j, string.concat(_outDir(), "/mocks-", vm.toString(block.chainid), ".json"));
    }

    // ------------------------------------------------------------------ the JSON

    function _outDir() internal view returns (string memory) {
        return vm.envOr("MCP_OUT_DIR", string("out/mcpilot"));
    }

    function outPath(uint256 id) public view returns (string memory) {
        return string.concat(_outDir(), "/addresses-", vm.toString(id), ".json");
    }

    /// The deployed addresses of one chain. `confirmed` is false here: forge writes it while the
    /// script runs, before the broadcast lands; mc-pilot.sh sets it to true once every receipt is
    /// in and every address has code, and only a confirmed file refuses a second deploy.
    function _write(Plan memory p, uint256 k, Addrs memory a, string memory out) internal {
        // One object per chain: serialized objects live as long as the process (the in-process test
        // deploys three chains in one).
        string memory j = string.concat("addresses-", vm.toString(block.chainid));
        vm.serializeUint(j, "chainId", block.chainid);
        vm.serializeString(j, "stage", p.local ? "local testing (anvil)" : "multichain pilot on test chains");
        vm.serializeAddress(j, "deployer", p.deployers[k]);
        vm.serializeUint(j, "startNonce", p.nonces[k]);
        vm.serializeAddress(j, "operator", p.operator);
        vm.serializeBool(j, "confirmed", false);
        vm.serializeBool(j, "l1Pool", p.l1Pool);
        vm.serializeBool(j, "hasP00l", hasP00l(p, k));
        vm.serializeUint(j, "homeChainId", homeOf(p));
        vm.serializeAddress(j, "P00lHubL1", a.hub);
        vm.serializeAddress(j, "EntrySwitch", a.entrySwitch);
        if (k == 0) vm.serializeAddress(j, "PilotWorkRoot", a.workRoot);
        uint256[] memory idl = new uint256[](hasP00l(p, k) ? N_ASSETS : 0);
        if (hasP00l(p, k)) {
            vm.serializeAddress(j, "Poseidon2BB24Hasher", a.hasher);
            vm.serializeAddress(j, realProofs(p) ? "PoolStarkVerifierP2" : "PilotSplitVerifier", a.verifier);
            vm.serializeString(j, "proofs", realProofs(p) ? "p2" : "stand-in");
            // Where a wallet's scan of the p00l and the outbox starts (at or before their deploy).
            vm.serializeUint(j, "fromBlock", block.number);
            vm.serializeAddress(j, "mUSD", a.tokens[0]);
            vm.serializeAddress(j, "mBTC", a.tokens[1]);
            vm.serializeAddress(j, "mETH", a.tokens[2]);
            vm.serializeAddress(j, "PrivatePoolV2X", a.pool);
            vm.serializeAddress(j, "P00lOutbox", a.outbox);
            vm.serializeAddress(j, "P00lInbox", a.inbox);
            uint32[4] memory ids = PrivatePoolV2X(a.pool).assetIds();
            for (uint256 i; i < N_ASSETS; ++i) {
                idl[i] = ids[i];
            }
        }
        j = vm.serializeUint(j, "assetIds", idl);
        vm.createDir(_outDir(), true);
        vm.writeJson(j, out);
    }
}
