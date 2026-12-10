// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

// The multichain profile builds only test/multichain and what it imports: this file alone imports the
// hasher (compiled without via-IR, foundry.toml), so `deployCode` finds its artifact, as in test/p2split.
import {Poseidon2BB24Hasher} from "../../src/private/v2/Poseidon2BB24Hasher.sol";
