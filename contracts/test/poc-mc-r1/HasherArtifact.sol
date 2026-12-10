// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

// As test/multichain/HasherArtifact.sol: builds the hasher's artifact (deployCode reads it) when only
// test/poc-mc-r1 is matched. Kept in its own file so the hasher's non-IR restriction stays on it.
import {Poseidon2BB24Hasher} from "../../src/private/v2/Poseidon2BB24Hasher.sol";
