// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Script, console2} from "forge-std/Script.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {R3Lib} from "../../src/registry/R3Lib.sol";
import {PrivatePoolV2X} from "../../src/multichain/PrivatePoolV2X.sol";
import {P00lOutbox} from "../../src/multichain/P00lOutbox.sol";
import {P00lInbox} from "../../src/multichain/P00lInbox.sol";
import {P00lHubL1} from "../../src/multichain/P00lHubL1.sol";
import {MultichainTestAsset} from "../../src/multichain/MultichainTestAsset.sol";
import {RootMsg} from "../../src/multichain/P00lLib.sol";

/// @notice LOCAL TESTING ONLY: journeys across the multichain pilot's p00ls on the local-fast anvils
/// (infra/multichain-pilot/mc-pilot.sh local). By default the hub chain runs the hub only (DESIGN,
/// "v0.1 amendment: Sepolia as hub only (2026-12-08)"): the p00ls are on the two spokes, and every
/// journey goes spoke -> hub -> spoke (deposit, exit, push, the rollup's L2 -> L1 message, the hub's
/// forward, the L1 -> L2 delivery, claim, withdraw). Each function is one step, sent by the pilot
/// operator (`MCP_OPERATOR`, the only key the stand-in verifier takes spends from); the shell relays
/// the mocked messengers between the anvils and reads each step's gas from the receipts. Proofs are
/// the stand-in's (`PilotSplitVerifier`): part 1 any bytes, part 2 `abi.encode(keccak(part1))`.
/// Addresses come from the deploy script's JSON (`MCP_OUT_DIR/addresses-<id>.json`). Refused on
/// every chain id but the local-fast profile's: the live scenario is a separate driver.
contract McJourney is Script {
    uint256 internal constant CT = 1185;

    struct Net {
        /// False on a hub-only hub chain: only `hub` is set.
        bool hasP00l;
        PrivatePoolV2X pool;
        P00lOutbox outbox;
        P00lInbox inbox;
        P00lHubL1 hub;
        address[3] tokens;
    }

    uint256 internal _ctr;

    function _load(uint256 id) internal view returns (Net memory c) {
        string memory j = vm.readFile(string.concat(vm.envOr("MCP_OUT_DIR", string("out/mcpilot")), "/addresses-", vm.toString(id), ".json"));
        c.hub = P00lHubL1(vm.parseJsonAddress(j, ".P00lHubL1"));
        c.hasP00l = vm.keyExistsJson(j, ".PrivatePoolV2X");
        if (!c.hasP00l) return c;
        c.pool = PrivatePoolV2X(vm.parseJsonAddress(j, ".PrivatePoolV2X"));
        c.outbox = P00lOutbox(vm.parseJsonAddress(j, ".P00lOutbox"));
        c.inbox = P00lInbox(vm.parseJsonAddress(j, ".P00lInbox"));
        c.tokens = [vm.parseJsonAddress(j, ".mUSD"), vm.parseJsonAddress(j, ".mBTC"), vm.parseJsonAddress(j, ".mETH")];
    }

    function _here() internal view returns (Net memory) {
        require(R3Lib.isLocal(block.chainid), "mc journey: local-fast anvils only");
        return _load(block.chainid);
    }

    /// This chain's p00l (refused on a hub-only hub chain).
    function _p00l() internal view returns (Net memory c) {
        c = _here();
        require(c.hasP00l, "mc journey: no p00l on this chain (the hub chain runs the hub only)");
    }

    function _op() internal view returns (address) {
        return vm.envAddress("MCP_OPERATOR");
    }

    /// A fresh canonical digest (each 32-bit lane under BabyBear's p).
    function _fresh() internal returns (uint256) {
        ++_ctr;
        return (_ctr & 0xffff) | ((block.number & 0x3fffffff) << 32) | (uint256(0x5eed) << 64)
            | ((block.timestamp & 0x3fffffff) << 96) | ((block.chainid & 0x3fffffff) << 128);
    }

    function _head(PrivatePoolV2X.ExtData memory e) internal pure returns (PrivatePoolV2X.ExtHead memory) {
        return PrivatePoolV2X.ExtHead(
            e.recipient,
            e.executor,
            e.withdraw0,
            e.withdraw1,
            e.fee,
            e.feeSlot,
            e.gasDrop,
            e.validAfter,
            e.deadline,
            keccak256(e.ciphertext0),
            keccak256(e.ciphertext1)
        );
    }

    function _ext(address recipient, uint96 withdraw0, uint96 fee) internal view returns (PrivatePoolV2X.ExtData memory e) {
        e = PrivatePoolV2X.ExtData({
            recipient: recipient,
            executor: _op(),
            withdraw0: withdraw0,
            withdraw1: 0,
            fee: fee,
            feeSlot: 0,
            gasDrop: 0,
            validAfter: 0,
            deadline: uint64(block.timestamp + 1 days),
            ciphertext0: new bytes(CT),
            ciphertext1: new bytes(CT)
        });
    }

    function _args(uint256 root, uint256 rootIndex, uint32 asset0) internal returns (PrivatePoolV2X.TxArgs memory t) {
        t.root = root;
        t.rootIndex = rootIndex;
        t.nullifiers = [_fresh(), _fresh()];
        t.commitments = [_fresh(), _fresh()];
        t.slotAssets = [asset0, uint32(0)];
    }

    /// Both parts of a spend, an exit or a claim, as two transactions from the operator.
    function _spend(
        PrivatePoolV2X p,
        PrivatePoolV2X.TxArgs memory t,
        PrivatePoolV2X.ExtData memory e,
        bool isExit,
        PrivatePoolV2X.Exit memory x
    ) internal {
        bytes memory part1 = abi.encode("p00rtal mc pilot part 1 (stand-in)", _fresh());
        t.proof = part1;
        PrivatePoolV2X.ExtHead memory h = _head(e);
        vm.startBroadcast(_op());
        uint256 ext = isExit ? p.exitHashHead(h, x) : p.extHashHead(h);
        bytes memory state = p.part1State(t, h, ext);
        if (isExit) p.transactPart1Exit(t, h, x);
        else p.transactPart1(t, h);
        t.proof = abi.encode(keccak256(part1));
        if (isExit) p.transactPart2Exit(t, e, x, state);
        else p.transactPart2(t, e, state);
        vm.stopBroadcast();
    }

    // ------------------------------------------------------------------ steps

    /// The operator deposits `amount` of asset `ai` (approve, deposit).
    function deposit(uint256 ai, uint96 amount) external {
        Net memory c = _p00l();
        uint32 id = c.pool.assetIds()[ai];
        vm.startBroadcast(_op());
        IERC20(c.tokens[ai]).approve(address(c.pool), amount);
        c.pool.deposit(id, amount, _fresh(), new bytes(CT));
        vm.stopBroadcast();
        console2.log("deposited", amount);
    }

    /// An exit of `v` (+ `carryFee`) of asset `ai` to chain `dest`'s p00l, the relayer's fee `fee`.
    function exit(uint256 dest, uint256 ai, uint96 v, uint96 carryFee, uint96 fee) external {
        Net memory c = _p00l();
        Net memory d = _load(dest);
        (uint256 root, uint256 ri) = c.pool.currentRoot();
        PrivatePoolV2X.TxArgs memory t = _args(root, ri, c.pool.assetIds()[ai]);
        PrivatePoolV2X.ExtData memory e = _ext(address(c.outbox), v + carryFee, fee);
        PrivatePoolV2X.Exit memory x = PrivatePoolV2X.Exit(dest, address(d.pool), _fresh(), carryFee);
        uint64 before = c.outbox.leafCountOf(dest);
        _spend(c.pool, t, e, true, x);
        require(c.outbox.leafCountOf(dest) == before + 1, "mc journey: no route leaf");
        console2.log("route leaves", before + 1);
    }

    /// Push route `dest`'s cumulative root, naming the operator as the carrier.
    function push(uint256 dest, uint64 gasLimit) external {
        Net memory c = _p00l();
        vm.startBroadcast(_op());
        RootMsg memory m = c.outbox.push(dest, _op(), gasLimit, 0, 0);
        vm.stopBroadcast();
        console2.log("pushed leafCount", m.leafCount);
    }

    /// On the hub: forward an arrived L2 → L1 message (`receiveFromL2` calldata), the operator as
    /// the forwarder (it pushed it too: inside the exclusive hour only the pusher may be named).
    function forward(bytes calldata data, uint64 gasLimit) external {
        Net memory c = _here();
        RootMsg memory m = abi.decode(data[4:], (RootMsg));
        vm.startBroadcast(_op());
        c.hub.forward(m, _op(), gasLimit, 0, 0);
        vm.stopBroadcast();
        console2.log("forwarded to", m.destChainId);
    }

    /// A claim on this chain of a route note from `src`, under the latest carried root (at least
    /// `claimDelay + ringStep` old: the shell advances the anvil's clock first). `recipient` 0:
    /// private (two notes in this p00l's tree); else `v` of asset `ai` is withdrawn to it.
    function claim(uint256 src, uint256 ai, uint96 v, address recipient) external {
        Net memory c = _p00l();
        (uint8 route,,) = c.inbox.routeOf(src);
        (uint256 root, uint256 ri, uint64 at) = c.pool.currentForeignRoot(route);
        require(root != 0, "mc journey: no carried root");
        require(block.timestamp >= at + c.pool.claimDelay() + c.pool.ringStep(), "mc journey: the root is too young");
        bool w = recipient != address(0);
        PrivatePoolV2X.TxArgs memory t = _args(root, ri, w ? c.pool.assetIds()[ai] : 0);
        PrivatePoolV2X.ExtData memory e = _ext(recipient, w ? v : 0, 0);
        PrivatePoolV2X.Exit memory none;
        _spend(c.pool, t, e, false, none);
        console2.log("claimed under the root carried from", src);
    }

    /// Read only, across the three anvils (MCP_RPC_<id>): I-M1 for each asset, Σ supply on the chains
    /// with a p00l + Σ over their routes (burned at the source − minted at the destination) = the
    /// fixed supply; I-M2 (never minted more than burned) per route. A hub-only hub chain holds no
    /// asset and no route.
    function supply() external {
        uint256[3] memory ids = [R3Lib.LOCAL_L1, R3Lib.LOCAL_L2_A, R3Lib.LOCAL_L2_B];
        uint256[3] memory forks;
        bool[3] memory has;
        for (uint256 k; k < 3; ++k) {
            forks[k] = vm.createFork(vm.envString(string.concat("MCP_RPC_", vm.toString(ids[k]))));
            vm.selectFork(forks[k]);
            has[k] = _load(ids[k]).hasP00l;
        }
        for (uint256 ai; ai < 3; ++ai) {
            uint256 s;
            uint256 fixedSupply;
            for (uint256 k; k < 3; ++k) {
                if (!has[k]) continue;
                vm.selectFork(forks[k]);
                Net memory c = _load(ids[k]);
                MultichainTestAsset t = MultichainTestAsset(c.tokens[ai]);
                s += t.totalSupply();
                fixedSupply = t.fixedSupply();
                console2.log(string.concat(t.symbol(), " supply on ", vm.toString(ids[k])), t.totalSupply());
            }
            uint256 inFlight;
            uint256 routes;
            for (uint256 k; k < 3; ++k) {
                for (uint256 j = 1; j < 3; ++j) {
                    uint256 dk = (k + j) % 3;
                    if (!has[k] || !has[dk]) continue;
                    vm.selectFork(forks[k]);
                    Net memory src = _load(ids[k]);
                    try src.outbox.routeOf(ids[dk]) returns (P00lOutbox.RouteInfo memory) {}
                    catch {
                        continue;
                    }
                    uint256 burned = uint256(src.outbox.burnedOut(ids[dk], ai)) + src.outbox.feesOut(ids[dk], ai);
                    vm.selectFork(forks[dk]);
                    Net memory dst = _load(ids[dk]);
                    (uint8 route,,) = dst.inbox.routeOf(ids[k]);
                    uint256 minted = uint256(dst.inbox.mintedIn(route, ai)) + dst.inbox.feesMinted(route, ai);
                    require(minted <= burned, "I-M2: minted more than burned");
                    inFlight += burned - minted;
                    ++routes;
                }
            }
            console2.log("  routes", routes);
            console2.log("  in flight", inFlight);
            require(s + inFlight == fixedSupply, "I-M1: supply + in flight != the fixed supply");
            console2.log("  I-M1 holds: supply + in flight = fixed supply", fixedSupply);
        }
    }
}
