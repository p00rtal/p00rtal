// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test} from "forge-std/Test.sol";
import {DeployMultichainPilot} from "../../script/DeployMultichainPilot.s.sol";

/// A verifier that answers every getter and `verifyTransact` from the real P2 verifier, and whose
/// nonce-1 create is a byte copy of P2's data contract, but accepts every split part.
contract SplitBackdoorVerifier {
    address internal immutable real;

    constructor(address real_, address data) {
        real = real_;
        bytes memory code = data.code;
        // PUSH2 len, DUP1, PUSH1 0x0c, PUSH1 0, CODECOPY, PUSH1 0, RETURN, then the code.
        bytes memory init = abi.encodePacked(hex"61", uint16(code.length), hex"80600c6000396000f3", code);
        address d;
        assembly ("memory-safe") {
            d := create(0, add(init, 0x20), mload(init))
        }
        require(d != address(0), "copy");
    }

    function verifyPart1(bytes calldata, uint256[] calldata) external pure returns (bytes memory) {
        return abi.encode(bytes32(uint256(1)));
    }

    function verifyPart2(bytes32, bytes calldata, bytes calldata, uint256[] calldata) external pure {}

    fallback(bytes calldata input) external returns (bytes memory) {
        (bool ok, bytes memory r) = real.staticcall(input);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(r, 0x20), mload(r))
            }
        }
        return r;
    }
}

/// The deploy profile's verifier checks (`DeployMultichainPilot.checkP2Verifier`), and the live
/// verifiers against the artifact, offline. AI pre-audit hygiene
/// (AUDIT-ethskills-multichain-visitor-2026-12-08), not a professional audit.
contract VisitorDeployCheck is Test {
    bytes32 internal constant P2_INITCODE_HASH = 0x113fa50f7108e42a63780740dddfb5c38c7c695687ace3200cae3d8e6669cd18;
    bytes32 internal constant P2_DATA_CODEHASH = 0xf38d10d1429c041efda469a08543d1dcaa60eac61b3576c83486a6864dce6430;

    function _artifactAt(address where) internal returns (bytes32 runtimeHash, bytes32 dataHash) {
        bytes memory init = vm.getCode("out/mcpilot/PoolStarkVerifierP2.json");
        assertEq(keccak256(init), P2_INITCODE_HASH);
        // As a CREATE at `where`: the constructor runs there (contract nonce 1), so its own creates
        // and the immutables that name them are the live ones.
        vm.etch(where, init);
        vm.setNonce(where, 1);
        (bool ok, bytes memory runtime) = where.call("");
        assertTrue(ok, "constructor");
        vm.etch(where, runtime);
        runtimeHash = keccak256(runtime);
        dataHash = vm.computeCreateAddress(where, 1).codehash;
    }

    /// The two live verifiers' recorded code hashes (state-p2/addresses-<id>.json, read back from
    /// the chains by the deploy) are the 308f9baa artifact's, created at those addresses, and their
    /// data contracts have the pinned hash: the live set runs the reviewed verifier.
    function test_liveVerifiersAreTheArtifact() public {
        vm.chainId(84532);
        (bytes32 rt, bytes32 dh) = _artifactAt(0x6a591040DfaA2B8367e0aac3d4265bE79129C87C);
        assertEq(rt, 0x16409ee48f64c855401ebcf93a0f89e96b823109e9a49d4765f84698bdfbc994, "84532");
        assertEq(dh, P2_DATA_CODEHASH);
        vm.chainId(421614);
        (rt, dh) = _artifactAt(0x7F200D2dAf537B1A94568f5939e99638476fc55f);
        assertEq(rt, 0x057206e3eedde2dc3c357ac0332970ff2224eaa9af2aeaf5f9ffb6fbf0cacc4d, "421614");
        assertEq(dh, P2_DATA_CODEHASH);
    }

    /// VP-02, fixed: the script's public-chain check used to accept a verifier whose split entry
    /// points (the only ones the p00l calls) accept anything (this test was
    /// `test_checkP2VerifierAcceptsASplitBackdoor`: it exercised `verifyTransact` only and pinned
    /// the data contract, not the verifier's code). It now pins the verifier's runtime code
    /// (`isP2Artifact`) and runs the fixture through `verifyPart1` / `verifyPart2`: the backdoor
    /// is refused, by the code pin on a public chain and by the split fixture anywhere.
    function test_checkP2VerifierRefusesASplitBackdoor() public {
        address real = address(0x7F200D2dAf537B1A94568f5939e99638476fc55f);
        _artifactAt(real);
        SplitBackdoorVerifier bad = new SplitBackdoorVerifier(real, vm.computeCreateAddress(real, 1));
        DeployMultichainPilot s = new DeployMultichainPilot();
        DeployMultichainPilot.Plan memory p;
        p.local = false; // the public-chain branch: the data contract and the verifier's code
        assertFalse(s.isP2Artifact(address(bad)));
        vm.expectRevert(bytes("mc pilot: the verifier is not the P2 artifact"));
        s.checkP2Verifier(p, address(bad));
        // Without the code pin (the local branch), the split fixture alone refuses it: its part 2
        // takes a changed public value.
        p.local = true;
        vm.expectRevert(bytes("mc pilot: the P2 verifier's part 2 took a changed public value"));
        s.checkP2Verifier(p, address(bad));
    }

    /// The honest verifier passes the hardened check on a public chain: the artifact created at
    /// each live verifier's address, the fixture through both paths.
    function test_checkP2VerifierPassesTheLiveArtifact() public {
        DeployMultichainPilot s = new DeployMultichainPilot();
        DeployMultichainPilot.Plan memory p;
        p.local = false;
        vm.chainId(84532);
        _artifactAt(0x6a591040DfaA2B8367e0aac3d4265bE79129C87C);
        s.checkP2Verifier(p, 0x6a591040DfaA2B8367e0aac3d4265bE79129C87C);
        vm.chainId(421614);
        _artifactAt(0x7F200D2dAf537B1A94568f5939e99638476fc55f);
        s.checkP2Verifier(p, 0x7F200D2dAf537B1A94568f5939e99638476fc55f);
    }

    /// One changed immutable, or the artifact's code at an address whose nonce-1 create is not
    /// its data contract, is not the artifact.
    function test_isP2ArtifactRefusesAChangedImmutable() public {
        address v = address(0x6a591040DfaA2B8367e0aac3d4265bE79129C87C);
        _artifactAt(v);
        DeployMultichainPilot s = new DeployMultichainPilot();
        assertTrue(s.isP2Artifact(v));
        bytes memory honest = v.code;
        bytes memory code = v.code;
        // The 46 queries' immutable (the word at byte 1,759): 46 -> 45.
        code[1759 + 31] = bytes1(uint8(45));
        vm.etch(v, code);
        assertFalse(s.isP2Artifact(v), "a changed constant immutable");
        // The honest code at another address: its data immutable names v's data contract.
        address w = address(0xBEEF);
        vm.etch(w, honest);
        assertFalse(s.isP2Artifact(w), "the data address must be the verifier's own nonce-1 create");
    }
}
