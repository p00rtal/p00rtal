// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {ReceiverBase} from "../names/OneTimeReceiver.t.sol";
import {OneTimeReceiverFactory} from "../../src/names/OneTimeReceiverFactory.sol";

/// A "p00l" that lists a token but whose `deposit` does not pull it (any contract a receiver names
/// as its pool: an old p00l version, a wrong address in the resolver, or a hostile one).
contract LazyPool {
    address public token;

    constructor(address t) {
        token = t;
    }

    function assetToken(uint256) external view returns (address) {
        return token;
    }

    function deposit(uint32, uint96, uint256, bytes calldata) external pure returns (uint256, uint256) {
        return (1, 0);
    }

    function pull(address from, uint256 a) external {
        IERC20(token).transferFrom(from, msg.sender, a);
    }
}

/// Regression tests from the PoCs for the one-time receivers (audit 2026-12-08,
/// an internal record). Each PoC showed the behaviour on the audited code; since the fixes
/// (an internal record) each asserts the attack fails.
contract AuditNamesReceiverTest is ReceiverBase {
    function setUp() public {
        _setUpReceivers();
    }

    /// F-01 (Info), fixed: `recover` refuses the receiver's own address as `to` (an EIP-6780
    /// self-beneficiary would burn its ETH). The ETH stays, and a recovery to another address works.
    function test_F01_recoverToTheReceiverItselfBurnsItsEth() public {
        OneTimeReceiverFactory.Receiver memory r = _recv(9, 25);
        address recv = fac.addressOf(r);
        vm.deal(recv, 1 ether);
        bytes memory sig = _recoverSig(fac, REC_K, recv, address(0), recv, 1);
        vm.expectRevert(OneTimeReceiverFactory.BadParams.selector);
        fac.recover(r, address(0), recv, 1, dl, sig);
        assertEq(recv.balance, 1 ether, "the receiver's ETH is still there");
        address to = makeAddr("recovered to");
        fac.recover(r, address(0), to, 1, dl, _recoverSig(fac, REC_K, recv, address(0), to, 1));
        assertEq(to.balance, 1 ether, "and recoverable to another address");
    }

    /// F-02 (Info), fixed: a sweep into a `pool` whose `deposit` does not pull reverts
    /// (`PoolDidNotPull`); the funds stay at the receiver's address, in `recover`'s reach, and the
    /// factory holds and approves nothing.
    function test_F02_sweepIntoANonPullingPoolStrandsTheFundsInTheFactory() public {
        LazyPool lazy = new LazyPool(address(usd));
        OneTimeReceiverFactory.Receiver memory r = _recv(10, 25);
        r.pool = address(lazy);
        address recv = fac.addressOf(r);
        usd.mint(recv, 100e6);
        vm.prank(sweeper);
        vm.expectRevert(OneTimeReceiverFactory.PoolDidNotPull.selector);
        fac.sweep(r, 1, ct);
        assertEq(usd.balanceOf(address(fac)), 0, "nothing stranded in the factory");
        assertEq(usd.allowance(address(fac), address(lazy)), 0, "nothing approved to the named pool");
        assertEq(usd.balanceOf(recv), 100e6, "the payment is still at the receiver");
        address to = makeAddr("recovered to");
        fac.recover(r, address(usd), to, 1, dl, _recoverSig(fac, REC_K, recv, address(usd), to, 1));
        assertEq(usd.balanceOf(to), 100e6, "and the recovery key moves it");
    }

    /// F-02, the allowance half: after a good sweep the factory's allowance to the pool is 0.
    function test_F02_noAllowanceOutlivesASweep() public {
        OneTimeReceiverFactory.Receiver memory r = _recv(11, 25);
        usd.mint(fac.addressOf(r), 100e6);
        vm.prank(sweeper);
        fac.sweep(r, 1, ct);
        assertEq(usd.allowance(address(fac), r.pool), 0);
        assertEq(usd.balanceOf(address(fac)), 0);
    }
}
