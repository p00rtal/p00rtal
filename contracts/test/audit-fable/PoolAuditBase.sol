// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

// audit_fable_pool: shared base of the POOL area's reproducers (independent review, 2026-12-09).
// The REAL p00l contracts (`PrivatePoolV2Split` over `PrivatePoolV2`) run against:
// - `AfMockSplitVerifier`: accepts every proof, and keeps the one binding the p00l relies on from
//   the real verifier (AUDIT-SCOPE §4.4): the state carries keccak(publicValues) and part 2 is
//   refused under other public values or another state. Legitimate only for questions about the
//   p00l's own logic (state machine, locks, accounting); it says nothing about proofs.
// - `AfMockHasher`: keccak in place of Poseidon2 (each lane reduced below p). The tree's values
//   are not the real ones; no test here depends on them.
import {Test} from "forge-std/Test.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {PrivatePoolV2Split} from "../../src/private/v2/PrivatePoolV2Split.sol";
import {PrivatePoolV2, IPoolStarkVerifier} from "../../src/private/v2/PrivatePoolV2.sol";

contract AfMockSplitVerifier {
    function NUM_PUBLIC_VALUES() external pure returns (uint256) {
        return 58;
    }

    function verifyTransact(bytes calldata, uint256[] calldata) external pure returns (bool) {
        return true;
    }

    /// state = (seed, keccak(publicValues)); the seed is the proof's hash and the public values'.
    function verifyPart1(bytes calldata part1, uint256[] calldata pv) external pure returns (bytes memory) {
        bytes32 pvh = keccak256(abi.encode(pv));
        return abi.encode(keccak256(abi.encode(keccak256(part1), pvh)), pvh);
    }

    function verifyPart2(bytes32 stateHash, bytes calldata state, bytes calldata, uint256[] calldata pv) external pure {
        require(keccak256(state) == stateHash, "mock: state");
        require(state.length == 64, "mock: length");
        require(bytes32(state[32:64]) == keccak256(abi.encode(pv)), "mock: public values");
    }
}

contract AfMockHasher {
    uint256 internal constant P = 2013265921;

    fallback(bytes calldata input) external returns (bytes memory) {
        require(input.length == 96);
        uint256 x = uint256(keccak256(input));
        uint256 d;
        for (uint256 i; i < 8; ++i) {
            d |= (((x >> (32 * i)) & 0xffffffff) % P) << (32 * i);
        }
        return abi.encode(d);
    }
}

contract AfToken is ERC20 {
    constructor() ERC20("audit fable token", "AFT") {}

    function mint(address to, uint256 a) external {
        _mint(to, a);
    }
}

abstract contract PoolAuditBase is Test {
    uint256 internal constant P = 2013265921;
    uint256 internal constant SIZE_SLOT = 283; // totals 0, nullifierSpent 1, roots 2..257, sideNodes 258..282

    PrivatePoolV2Split internal pool;
    AfToken internal token;
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address internal charlie = makeAddr("charlie");
    address internal relayer = makeAddr("relayer");

    function setUp() public virtual {
        token = new AfToken();
        IERC20[] memory t = new IERC20[](1);
        t[0] = IERC20(address(token));
        uint256[] memory dc = new uint256[](1);
        dc[0] = 1e12;
        uint256[] memory pc = new uint256[](1);
        pc[0] = 1e13;
        uint256[] memory md = new uint256[](1);
        md[0] = 1000;
        pool = new PrivatePoolV2Split(
            IPoolStarkVerifier(address(new AfMockSplitVerifier())), address(new AfMockHasher()), t, dc, pc, md
        );
        token.mint(alice, 1e12);
        vm.startPrank(alice);
        token.approve(address(pool), type(uint256).max);
        pool.deposit(1, 1e9, _digest("p-alice"), new bytes(1185));
        vm.stopPrank();
        vm.roll(1000);
        vm.warp(1_800_000_000);
    }

    /// A canonical packed digest from a label.
    function _digest(string memory label) internal pure returns (uint256 d) {
        uint256 x = uint256(keccak256(bytes(label)));
        for (uint256 i; i < 8; ++i) {
            d |= (((x >> (32 * i)) & 0xffffffff) % P) << (32 * i);
        }
    }

    function _args(bytes memory proof, uint256 nf0, uint256 nf1, uint32 asset0)
        internal
        view
        returns (PrivatePoolV2.TxArgs memory t)
    {
        (uint256 root, uint256 idx) = pool.currentRoot();
        t.proof = proof;
        t.root = root;
        t.rootIndex = idx;
        t.nullifiers = [nf0, nf1];
        t.commitments = [_digest(string.concat("cm0", string(proof))), _digest(string.concat("cm1", string(proof)))];
        t.slotAssets = [asset0, 0];
    }

    function _ext(address recipient, address executor, uint96 withdraw0, uint96 fee, uint96 gasDrop)
        internal
        view
        returns (PrivatePoolV2.ExtData memory e)
    {
        e.recipient = recipient;
        e.executor = executor;
        e.withdraw0 = withdraw0;
        e.fee = fee;
        e.gasDrop = gasDrop;
        e.validAfter = 0;
        e.deadline = uint64(block.timestamp + 1 days);
        e.ciphertext0 = new bytes(1185);
        e.ciphertext1 = new bytes(1185);
    }

    function _head(PrivatePoolV2.ExtData memory e) internal pure returns (PrivatePoolV2Split.ExtHead memory h) {
        h = PrivatePoolV2Split.ExtHead({
            recipient: e.recipient,
            executor: e.executor,
            withdraw0: e.withdraw0,
            withdraw1: e.withdraw1,
            fee: e.fee,
            feeSlot: e.feeSlot,
            gasDrop: e.gasDrop,
            validAfter: e.validAfter,
            deadline: e.deadline,
            ciphertextHash0: keccak256(e.ciphertext0),
            ciphertextHash1: keccak256(e.ciphertext1)
        });
    }

    /// Part 1 from `from`; returns the key and the state part 2 presents.
    function _part1(address from, PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e)
        internal
        returns (bytes32 key, bytes memory state)
    {
        state = pool.part1State(t, _head(e));
        vm.prank(from);
        key = pool.transactPart1(t, _head(e));
    }
}
