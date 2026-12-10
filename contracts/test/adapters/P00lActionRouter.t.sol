// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test, console2} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {PrivatePoolV2Split} from "../../src/private/v2/PrivatePoolV2Split.sol";
import {PrivatePoolV2, IPoolStarkVerifier} from "../../src/private/v2/PrivatePoolV2.sol";
import {P00lActionRouter} from "../../src/adapters/P00lActionRouter.sol";
import {Erc4626Action} from "../../src/adapters/Erc4626Action.sol";
import {MockUsd, MockLendingVault, MockSplitVerifierYes, MockHasher} from "./AdapterMocks.sol";

/// LOCAL TESTING. A p00l exit supplies to a lending market (an ERC-4626 vault, the shape of Aave
/// v3's static aToken) and re-enters the same p00l as a note of the vault's shares; interest
/// accrues while it is a note; a second exit redeems the shares back into a note of the asset.
/// The p00l is the deployed contract, `PrivatePoolV2Split`, unchanged; its verifier is a mock that
/// accepts every proof (the tests check the router's value flow and binding, not the STARK).
/// an internal record §5.
contract P00lActionRouterTest is Test {
    uint256 internal constant BB = 2013265921;
    uint256 internal constant CT_LEN = 1185;
    uint32 internal constant USD = 1;
    uint32 internal constant SHARE = 2;

    MockUsd internal usd;
    MockLendingVault internal vault;
    PrivatePoolV2Split internal pool;
    P00lActionRouter internal router;
    Erc4626Action internal action;
    bytes internal ct;
    address internal executor = makeAddr("any executor");
    address internal rival = makeAddr("rival executor");
    uint256 internal nfSeed = 1000;

    function setUp() public {
        vm.warp(1_800_000_000);
        usd = new MockUsd();
        vault = new MockLendingVault(IERC20(address(usd)));
        IERC20[] memory t = new IERC20[](2);
        t[0] = IERC20(address(usd));
        t[1] = IERC20(address(vault));
        uint256[] memory dc = new uint256[](2);
        uint256[] memory pc = new uint256[](2);
        uint256[] memory md = new uint256[](2);
        (dc[0], pc[0], md[0]) = (1e12, 1e14, 1e6);
        (dc[1], pc[1], md[1]) = (1e12, 1e14, 1e6);
        pool = new PrivatePoolV2Split(
            IPoolStarkVerifier(address(new MockSplitVerifierYes())), address(new MockHasher()), t, dc, pc, md
        );
        router = new P00lActionRouter();
        action = new Erc4626Action();
        ct = _ct(7);

        // The vault has other suppliers (a market, not just us).
        usd.mint(address(this), 10_000e6);
        usd.approve(address(vault), type(uint256).max);
        vault.deposit(5_000e6, address(this));
        // Three depositors in the p00l (the set an exit hides in).
        usd.approve(address(pool), type(uint256).max);
        pool.deposit(USD, 1_000e6, _digest(1), ct);
        pool.deposit(USD, 700e6, _digest(2), ct);
        pool.deposit(USD, 300e6, _digest(3), ct);
    }

    // ------------------------------------------------------------------ helpers

    function _digest(uint256 seed) internal pure returns (uint256 d) {
        for (uint256 i; i < 8; ++i) {
            d |= (uint256(keccak256(abi.encode(seed, i))) % BB) << (32 * i);
        }
    }

    function _ct(uint256 seed) internal pure returns (bytes memory c) {
        c = new bytes(CT_LEN);
        for (uint256 i; i < CT_LEN; i += 32) {
            bytes32 w = keccak256(abi.encode(seed, i));
            for (uint256 j; j < 32 && i + j < CT_LEN; ++j) {
                c[i + j] = w[j];
            }
        }
    }

    function _intent(uint32 assetIn, bool supply, uint32 assetOut, uint256 minOut, uint256 pSeed)
        internal
        view
        returns (P00lActionRouter.Intent memory it, bytes memory data)
    {
        data = abi.encode(address(vault), supply);
        it = P00lActionRouter.Intent({
            chainId: block.chainid,
            pool: address(pool),
            assetIn: assetIn,
            action: address(action),
            dataHash: keccak256(data),
            assetOut: assetOut,
            minOut: minOut,
            deadline: uint64(block.timestamp + 1 hours),
            p: _digest(pSeed),
            ctHash: keccak256(ct),
            feeBps: 10
        });
    }

    /// A p00l withdrawal of `amount` of `assetId` to `to`, in the deployed pool's two parts. The
    /// proof is a mock; the pool's checks, effects and transfer are the real ones.
    function _exit(uint32 assetId, uint256 amount, address to) internal {
        (uint256 root, uint256 rootIndex) = pool.currentRoot();
        PrivatePoolV2.TxArgs memory t;
        t.proof = hex"01";
        t.root = root;
        t.rootIndex = rootIndex;
        t.nullifiers = [_digest(++nfSeed), _digest(++nfSeed)];
        t.commitments = [_digest(++nfSeed), _digest(++nfSeed)];
        t.slotAssets = [assetId, uint32(0)];
        PrivatePoolV2.ExtData memory e = PrivatePoolV2.ExtData({
            recipient: to,
            executor: address(this),
            withdraw0: uint96(amount),
            withdraw1: 0,
            fee: 0,
            feeSlot: 0,
            gasDrop: 0,
            validAfter: 0,
            deadline: uint64(block.timestamp + 1 hours),
            ciphertext0: _ct(++nfSeed),
            ciphertext1: _ct(++nfSeed)
        });
        PrivatePoolV2Split.ExtHead memory h = PrivatePoolV2Split.ExtHead({
            recipient: e.recipient,
            executor: e.executor,
            withdraw0: e.withdraw0,
            withdraw1: 0,
            fee: 0,
            feeSlot: 0,
            gasDrop: 0,
            validAfter: 0,
            deadline: e.deadline,
            ciphertextHash0: keccak256(e.ciphertext0),
            ciphertextHash1: keccak256(e.ciphertext1)
        });
        bytes memory state = pool.part1State(t, h);
        pool.transactPart1(t, h);
        pool.transactPart2(t, e, state);
    }

    function _copy(P00lActionRouter.Intent memory it) internal pure returns (P00lActionRouter.Intent memory) {
        return abi.decode(abi.encode(it), (P00lActionRouter.Intent));
    }

    // ------------------------------------------------------------------ the round trip

    /// Supply 400 mUSD from a note to the vault; the shares come back as a note; 10 % interest
    /// accrues; the shares go back out and return as a note of mUSD worth the interest.
    function test_supplyAccrueRedeem() public {
        uint256 amount = 400e6;
        uint256 net = amount - amount * 10 / 10_000;
        uint256 quote = vault.previewDeposit(net);
        (P00lActionRouter.Intent memory it, bytes memory data) = _intent(USD, true, SHARE, quote * 995 / 1000, 42);
        address at = router.addressOf(it);

        _exit(USD, amount, at);
        assertEq(usd.balanceOf(at), amount, "the exit paid the intent address");
        assertEq(at.code.length, 0);

        vm.prank(executor);
        uint256 g = gasleft();
        (uint256 shares,, uint256 leaf) = router.execute(it, data, ct);
        console2.log("execute (supply) gas, mock hasher:", g - gasleft());
        assertEq(shares, quote, "shares at the quoted rate");
        assertEq(vault.balanceOf(address(pool)), shares, "the p00l holds the shares");
        assertEq(pool.totals(SHARE), shares);
        assertEq(pool.totals(USD), 2_000e6 - amount);
        assertEq(usd.balanceOf(executor), amount - net, "the executor's fee");
        assertEq(usd.balanceOf(at), 0);
        assertEq(at.code.length, 0, "the receiver is gone");
        assertEq(leaf, pool.size() - 1, "one new leaf: the share note");
        assertEq(usd.balanceOf(address(router)) + vault.balanceOf(address(router)), 0, "router holds nothing");
        assertEq(usd.balanceOf(address(action)) + vault.balanceOf(address(action)), 0, "action holds nothing");

        // Interest while the value is a note: nothing touches the p00l.
        vault.accrue(vault.totalAssets() / 10);

        uint256 netShares = shares - shares * 10 / 10_000;
        uint256 back = vault.previewRedeem(netShares);
        (P00lActionRouter.Intent memory it2, bytes memory data2) = _intent(SHARE, false, USD, back, 43);
        _exit(SHARE, shares, router.addressOf(it2));
        vm.prank(rival);
        g = gasleft();
        (uint256 usdBack,,) = router.execute(it2, data2, ct);
        console2.log("execute (redeem) gas, mock hasher:", g - gasleft());
        assertEq(usdBack, back);
        assertGt(usdBack, net * 1095 / 1000, "about 10 % interest, less two 10 bps fees");
        assertEq(pool.totals(SHARE), 0);
        assertEq(pool.totals(USD), 2_000e6 - amount + usdBack);
        assertEq(usd.balanceOf(address(pool)), pool.totals(USD), "the p00l's books match its balance");
    }

    // ------------------------------------------------------------------ binding

    function test_dataAndMinOutAreBound() public {
        (P00lActionRouter.Intent memory it, bytes memory data) = _intent(USD, true, SHARE, 1e6, 42);
        address at = router.addressOf(it);
        _exit(USD, 100e6, at);

        // Other data under the same intent: refused.
        vm.expectRevert(P00lActionRouter.WrongData.selector);
        router.execute(it, abi.encode(address(vault), false), ct);
        // Another ciphertext: refused.
        vm.expectRevert(P00lActionRouter.WrongCiphertext.selector);
        router.execute(it, data, _ct(8));
        // Any change of a field is another address, which holds nothing.
        P00lActionRouter.Intent memory other = _copy(it);
        other.minOut = 0;
        assertTrue(router.addressOf(other) != at);
        vm.expectRevert(P00lActionRouter.NothingToMove.selector);
        router.execute(other, data, ct);
        other = _copy(it);
        other.p = _digest(99);
        assertTrue(router.addressOf(other) != at);
        other = _copy(it);
        other.action = rival;
        assertTrue(router.addressOf(other) != at);

        router.execute(it, data, ct);
        assertEq(usd.balanceOf(at), 0);
        // A copy of the transaction moves nothing. On chain a later copy reverts `NothingToMove`;
        // inside this one test transaction the receiver's address is still taken (EIP-6780 removes
        // the account at the end of the transaction), so the copy's CREATE2 fails instead.
        vm.prank(rival);
        vm.expectRevert();
        router.execute{gas: 1_000_000}(it, data, ct);
        assertEq(usd.balanceOf(rival), 0);
    }

    // ------------------------------------------------------------------ the market refuses

    /// The reserve is paused: `execute` reverts, the funds wait at the intent address, and after
    /// the deadline anyone bounces them back into the p00l as a note of the input to the same owner.
    function test_pausedMarketBouncesBack() public {
        (P00lActionRouter.Intent memory it, bytes memory data) = _intent(USD, true, SHARE, 1e6, 42);
        address at = router.addressOf(it);
        _exit(USD, 250e6, at);
        vault.setPaused(true);
        vm.expectRevert(MockLendingVault.ReservePaused.selector);
        router.execute(it, data, ct);
        assertEq(usd.balanceOf(at), 250e6, "still at the intent address");

        vm.expectRevert(P00lActionRouter.NotExpired.selector);
        router.bounce(it, ct);
        vm.warp(it.deadline + 1);
        vm.expectRevert(P00lActionRouter.Expired.selector);
        router.execute(it, data, ct);
        vm.prank(executor);
        (, uint256 leaf) = router.bounce(it, ct);
        assertEq(leaf, pool.size() - 1);
        uint256 fee = 250e6 * 10 / 10_000;
        assertEq(pool.totals(USD), 2_000e6 - fee, "back in the p00l, less the bounce fee");
        assertEq(usd.balanceOf(executor), fee);
    }

    /// The rate moved under `minOut` (interest arrived between the quote and the execution, so a
    /// unit buys fewer shares): refused; the deadline bounce returns the input.
    function test_rateBelowMinOutRefused() public {
        uint256 amount = 100e6;
        uint256 quote = vault.previewDeposit(amount - amount * 10 / 10_000);
        (P00lActionRouter.Intent memory it, bytes memory data) = _intent(USD, true, SHARE, quote, 42);
        _exit(USD, amount, router.addressOf(it));
        vault.accrue(vault.totalAssets() / 100);
        vm.expectRevert(P00lActionRouter.BelowMinOut.selector);
        router.execute(it, data, ct);
        vm.warp(it.deadline + 1);
        router.bounce(it, ct);
        assertEq(pool.totals(USD), 2_000e6 - amount * 10 / 10_000);
    }

    function test_feeCapAndSameAsset() public {
        (P00lActionRouter.Intent memory it, bytes memory data) = _intent(USD, true, SHARE, 1, 42);
        it.feeBps = 101;
        vm.expectRevert(P00lActionRouter.FeeTooHigh.selector);
        router.execute(it, data, ct);
        it.feeBps = 10;
        it.assetOut = USD;
        vm.expectRevert(P00lActionRouter.SameAsset.selector);
        router.execute(it, data, ct);
    }

    /// For the gas comparison: a plain deposit into a fresh asset slot with the same mock hasher
    /// (the router's own cost is `execute` minus this, minus the vault's).
    function test_gasPlainDeposit() public {
        vault.approve(address(pool), type(uint256).max);
        uint256 g = gasleft();
        pool.deposit(SHARE, 100e6, _digest(5), ct);
        console2.log("plain deposit gas (first of its asset), mock hasher:", g - gasleft());
        usd.approve(address(vault), 100e6);
        g = gasleft();
        vault.deposit(100e6, address(this));
        console2.log("vault deposit gas (warm):", g - gasleft());
    }

    /// The action cannot be pointed at the wrong vault side.
    function test_actionChecksTokens() public {
        vm.expectRevert(Erc4626Action.WrongTokens.selector);
        action.act(address(vault), address(usd), 1, abi.encode(address(vault), true));
    }
}
