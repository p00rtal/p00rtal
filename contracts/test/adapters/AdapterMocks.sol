// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {ERC4626} from "@openzeppelin/contracts/token/ERC20/extensions/ERC4626.sol";

/// LOCAL TESTING ONLY. Mocks for test/adapters: a lending market as an ERC-4626 vault (the shape of
/// Aave v3's static aToken wrapper), a split verifier that accepts every proof, and a stand-in
/// hasher (the adapter tests check the router's value flow, not the note hash; the p00rnames and
/// p2split suites run the real Poseidon2 hasher).

contract MockUsd is ERC20 {
    constructor() ERC20("mock USD", "mUSD") {}

    function decimals() public pure override returns (uint8) {
        return 6;
    }

    function mint(address to, uint256 a) external {
        _mint(to, a);
    }
}

/// A lending market's supply side as an ERC-4626 vault. `accrue` stands for borrowers' interest
/// (the share price rises, as a static aToken's does with Aave's liquidity index); `setPaused`
/// stands for an Aave reserve that is paused or frozen (supply and withdraw revert).
contract MockLendingVault is ERC4626 {
    bool public paused;

    error ReservePaused();

    constructor(IERC20 asset_) ERC20("mock static aUSD", "stamUSD") ERC4626(asset_) {}

    function setPaused(bool p) external {
        paused = p;
    }

    /// Interest arrives: `amount` of the asset is minted into the vault.
    function accrue(uint256 amount) external {
        MockUsd(asset()).mint(address(this), amount);
    }

    function _deposit(address caller, address receiver, uint256 assets, uint256 shares) internal override {
        if (paused) revert ReservePaused();
        super._deposit(caller, receiver, assets, shares);
    }

    function _withdraw(address caller, address receiver, address owner, uint256 assets, uint256 shares)
        internal
        override
    {
        if (paused) revert ReservePaused();
        super._withdraw(caller, receiver, owner, assets, shares);
    }
}

/// Accepts every split proof; part 1's state is the hash of the public values (a distinct seed per
/// spend). NOT a verifier.
contract MockSplitVerifierYes {
    function NUM_PUBLIC_VALUES() external pure returns (uint256) {
        return 58;
    }

    function verifyPart1(bytes calldata, uint256[] calldata pv) external pure returns (bytes memory) {
        return abi.encode(keccak256(abi.encode(pv[8], pv[16])), uint256(1));
    }

    function verifyPart2(bytes32, bytes calldata, bytes calldata, uint256[] calldata) external pure {}
}

/// 96 bytes in, 32 out: keccak256 with every lane reduced below BabyBear's p. NOT Poseidon2.
contract MockHasher {
    fallback(bytes calldata x) external returns (bytes memory) {
        uint256 h = uint256(keccak256(x));
        uint256 d;
        for (uint256 i; i < 8; ++i) {
            d |= (((h >> (32 * i)) & 0xffffffff) % 2013265921) << (32 * i);
        }
        return abi.encode(d);
    }
}
