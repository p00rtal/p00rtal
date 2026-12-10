// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

// As test/multichain/HasherArtifact.sol: this file alone imports the hasher (compiled without
// via-IR), so `deployCode` finds its artifact when this directory is the profile's test path.
import {Poseidon2BB24Hasher} from "../../src/private/v2/Poseidon2BB24Hasher.sol";
