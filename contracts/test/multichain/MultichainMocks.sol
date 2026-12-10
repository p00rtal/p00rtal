// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

/// A split verifier with P2's interface and its binding, without the STARK: part 1 returns
/// `state = (seed = keccak(part1), keccak(publicValues))`; part 2 checks the state's hash, that its
/// public values are part 1's, and that `part2 == abi.encode(seed)`. So the p00l's own checks (the
/// pending entry, the sender, the public values: root, nullifiers, commitments, outflows, `extHash`)
/// are exercised as with the real verifier; what it cannot check is the statement itself (note
/// ownership, Merkle membership under the root, value conservation), which the real P2 proof does.
/// `broken = true` accepts every part 2 (the §3.11 "bug in B's claim verification" case).
contract MockSplitVerifier {
    bool public broken;

    error BadPart1();
    error BadPart2();

    function setBroken(bool b) external {
        broken = b;
    }

    function NUM_PUBLIC_VALUES() external pure returns (uint256) {
        return 58;
    }

    function verifyPart1(bytes calldata part1, uint256[] calldata pv) external pure returns (bytes memory) {
        if (part1.length == 0 || part1[0] == 0xff) revert BadPart1();
        return abi.encode(keccak256(part1), keccak256(abi.encode(pv)));
    }

    function verifyPart2(bytes32 stateHash, bytes calldata state, bytes calldata part2, uint256[] calldata pv)
        external
        view
    {
        if (keccak256(state) != stateHash) revert BadPart2();
        if (broken) return;
        (bytes32 seed, bytes32 pvh) = abi.decode(state, (bytes32, bytes32));
        if (pvh != keccak256(abi.encode(pv)) || keccak256(part2) != keccak256(abi.encode(seed))) revert BadPart2();
    }
}

/// The L1 `EntrySwitch`'s view, settable (the switch's own rules are tested with it elsewhere).
contract MockSwitch {
    bool public paused;

    function set(bool p) external {
        paused = p;
    }

    function isOpen(uint8) external view returns (bool) {
        return !paused;
    }

    function pauseClock(uint8) external pure returns (uint256) {
        return 0;
    }
}
