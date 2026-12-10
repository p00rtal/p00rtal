// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {console2} from "forge-std/console2.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {R3Lib} from "../../src/registry/R3Lib.sol";
import {ZZecL2} from "../../src/registry/ZZecL2.sol";
import {R3MockMessenger} from "../../src/registry/R3MockMessenger.sol";
import {CheckpointRelay} from "../../src/registry/CheckpointRelay.sol";
import {CheckpointMirror} from "../../src/registry/CheckpointMirror.sol";
import {MintDelivery} from "../../src/registry/MintDelivery.sol";
import {ICheckpointMirror, ILightClientSource} from "../../src/registry/interfaces/IMirror.sol";
import {IBurnMintView} from "../../src/registry/interfaces/IBurnMintView.sol";
import {DeliveryBase} from "./DeliveryBase.sol";
import {MockLightClient} from "./LaneMocks.sol";

/// The gas table of the mirror's and A+'s main paths, local EVM (cancun), at $p00r = $0. Run with
/// `--isolate` (`FOUNDRY_PROFILE=r3 forge test --match-contract MirrorGasTest --isolate -vv`), as
/// `R3GasTest`: every call is its own transaction, cold, and the "execution gas" column is then the
/// transaction's gas. The relay row uses the local mock messenger (an event), so it is the relay's
/// own cost; a real OP deposit or Arbitrum ticket adds the portal's or inbox's work, which only the
/// public testnet measures (gate U-10).
contract MirrorGasTest is DeliveryBase {
    MockLightClient internal lcm;
    R3MockMessenger internal mm;
    CheckpointRelay internal relay;
    CheckpointMirror internal mirror;
    ZZecL2 internal mtok;
    address internal keeper = makeAddr("keeper");

    function setUp() public {
        _deployDelivery();
        lcm = new MockLightClient(3, 3_000_000, 100);
        mm = new R3MockMessenger();
        uint64 n = vm.getNonce(address(this));
        address relayAddr = vm.computeCreateAddress(address(this), n + 2);
        vm.chainId(DA);
        mtok = new ZZecL2(address(this));
        mirror = new CheckpointMirror(
            CheckpointMirror.Config({
                srcChainId: L1,
                relay: relayAddr,
                l1LightClient: address(lcm),
                depth: 3,
                maxHeight: 3_000_000,
                zZEC: IERC20(address(mtok)),
                verifier: address(1),
                treasury: address(2),
                rewards: address(0),
                workerGate: address(0),
                escrow: address(3),
                poolDrainBlocks: 1_000,
                epochBps: 500,
                pushCap: 50_000
            })
        );
        vm.chainId(L1);
        relay = new CheckpointRelay(
            ILightClientSource(address(lcm)),
            CheckpointRelay.Route(DA, address(mirror), CheckpointRelay.Kind.MOCK, address(mm), 200_000),
            CheckpointRelay.Route(DB, address(mirror), CheckpointRelay.Kind.MOCK, address(mm), 200_000)
        );
        require(address(relay) == relayAddr, "relay");
    }

    function _cd(bytes memory data) internal pure returns (uint256 g) {
        for (uint256 i; i < data.length; ++i) {
            g += data[i] == 0 ? 4 : 16;
        }
    }

    function _row(string memory name, uint256 exec, bytes memory data) internal pure {
        uint256 cd = _cd(data);
        console2.log(string.concat("| ", name, " | ", vm.toString(exec), " | ", vm.toString(cd), " | ", vm.toString(exec + cd + 21_000), " |"));
    }

    function _receive(bytes memory data) internal returns (uint256 g) {
        vm.chainId(DA);
        vm.prank(R3Lib.aliasOf(address(relay)));
        g = gasleft();
        (bool ok,) = address(mirror).call(data);
        g -= gasleft();
        require(ok, "receive");
        vm.chainId(L1);
    }

    function test_gas_table_mirror_and_delivery() public {
        console2.log("| call | execution gas | calldata gas | tx total |");
        console2.log("|---|---:|---:|---:|");
        // Relay, L1, mock messenger.
        uint256 g = gasleft();
        relay.pushGenesis(DA, keeper, 200_000, 0, 0);
        g -= gasleft();
        _row("relay pushGenesis (L1, mock path)", g, abi.encodeCall(CheckpointRelay.pushGenesis, (DA, keeper, 200_000, 0, 0)));
        lcm.finalize(1, 110, bytes32("h1"), bytes32("r1"));
        g = gasleft();
        relay.push(DA, 1, keeper, 200_000, 0, 0);
        g -= gasleft();
        bytes memory cdPush = abi.encodeCall(CheckpointRelay.push, (DA, 1, keeper, 200_000, 0, 0));
        _row("relay push (L1, mock path)", g, cdPush);

        // Mirror, L2.
        bytes memory gen = abi.encodeCall(ICheckpointMirror.receiveGenesis, (address(lcm), 3, 3_000_000));
        _row("mirror receiveGenesis (L2)", _receive(gen), gen);
        bytes memory c1 = abi.encodeCall(
            ICheckpointMirror.receiveCheckpoint, (1, 110, bytes32("h1"), bytes32("r1"), 10, uint64(block.timestamp), keeper)
        );
        _row("mirror receiveCheckpoint, first", _receive(c1), c1);
        vm.chainId(DA);
        mtok.mint(address(this), 1e8);
        mtok.approve(address(mirror), 1e8);
        mirror.fundPool(1e8);
        vm.chainId(L1);
        bytes memory c2 = abi.encodeCall(
            ICheckpointMirror.receiveCheckpoint, (2, 140, bytes32("h2"), bytes32("r2"), 30, uint64(block.timestamp), keeper)
        );
        _row("mirror receiveCheckpoint, next, pool pays", _receive(c2), c2);
        bytes memory stale = c1;
        _row("mirror receiveCheckpoint, stale", _receive(stale), stale);
        bytes memory ret = abi.encodeCall(ICheckpointMirror.receiveRetirement, (1, 2, 140, uint64(block.timestamp), ICheckpointMirror.Entry(140, 30, 0, 0, true, bytes32("h2"), bytes32("r2")), keeper));
        _row("mirror receiveRetirement", _receive(ret), ret);

        // A+: one Lane P item, then ten items of a batch.
        MintDelivery.Opening memory o = _op(DA, makeAddr("carol"), makeAddr("dave"), "s");
        uint256 id = _mintFor(o, 3e6);
        bytes memory cdOne = abi.encodeCall(MintDelivery.deliverMints, (DA, _one(id), _oneOp(o), keeper));
        g = gasleft();
        md.deliverMints(DA, _one(id), _oneOp(o), keeper);
        g -= gasleft();
        _row("A+ deliverMints, 1 item", g, cdOne);

        IBurnMintView.MintItem[] memory items = new IBurnMintView.MintItem[](10);
        MintDelivery.Opening[] memory os = new MintDelivery.Opening[](10);
        uint256[] memory idx = new uint256[](10);
        for (uint256 i; i < 10; ++i) {
            os[i] = _op(DB, address(uint160(0xC000 + i)), makeAddr("dave"), bytes32(i));
            items[i] = IBurnMintView.MintItem(address(md), 2e6 + i, md.nonceOf(os[i]), 1, bytes32(0), uint16(i), bytes32(i));
            idx[i] = i;
        }
        uint256 b = bm.mintBatch(items);
        bytes memory cdBatch = abi.encodeCall(MintDelivery.deliverBatch, (DB, b, items, idx, os, keeper));
        g = gasleft();
        md.deliverBatch(DB, b, items, idx, os, keeper);
        g -= gasleft();
        _row("A+ deliverBatch, 10 items (whole call)", g, cdBatch);
        console2.log("A+ deliverBatch, per item of 10 (tx total / 10):", (g + _cd(cdBatch) + 21_000) / 10);

        MintDelivery.Opening memory r = _op(DA, makeAddr("carol"), makeAddr("dave"), "r");
        uint256 rid = _mintFor(r, 3e6);
        vm.warp(r.deadline + 1);
        bytes memory cdRel = abi.encodeCall(MintDelivery.releaseMint, (rid, r));
        vm.prank(makeAddr("dave"));
        g = gasleft();
        md.releaseMint(rid, r);
        g -= gasleft();
        _row("A+ releaseMint (fallback)", g, cdRel);
    }
}
