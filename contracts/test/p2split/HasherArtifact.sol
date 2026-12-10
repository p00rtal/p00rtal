// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

// The p2split profile builds only test/p2split and what it imports: this file alone imports the
// hasher (compiled without via-IR, foundry.toml), so `deployCode("Poseidon2BB24Hasher.sol:...")`
// finds its artifact and nothing else lands in its legacy compilation unit.
import {Poseidon2BB24Hasher} from "../../src/private/v2/Poseidon2BB24Hasher.sol";
