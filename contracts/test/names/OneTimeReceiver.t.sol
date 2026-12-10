// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {NamesBase, TestToken, EthRefuser} from "./NamesBase.sol";
import {OneTimeReceiverFactory} from "../../src/names/OneTimeReceiverFactory.sol";
import {OneTimeReceiver} from "../../src/names/OneTimeReceiver.sol";
import {PrivatePoolV2} from "../../src/private/v2/PrivatePoolV2.sol";

abstract contract ReceiverBase is NamesBase {
    bytes32 internal constant RECEIVER_T =
        keccak256("Receiver(uint256 chainId,address pool,uint256 p,bytes32 ctHash,address recovery,uint16 feeBps)");
    bytes32 internal constant RECOVER_T =
        keccak256("Recover(address receiver,address token,address to,uint64 nonce,uint64 deadline)");
    uint256 internal constant TAG_R = 5;
    uint256 internal constant TAG_CM = 6;
    uint256 internal constant REC_K = 0x5ec0;

    OneTimeReceiverFactory internal fac;
    OneTimeReceiverFactory internal facNoWeth;
    address internal recKey;
    address internal sweeper = makeAddr("sweeper");
    address internal rival = makeAddr("rival sweeper");
    address internal payer = makeAddr("exchange hot wallet");
    bytes internal ct;
    uint64 internal dl;

    function _setUpReceivers() internal {
        vm.warp(1_800_000_000);
        _deployPool();
        fac = new OneTimeReceiverFactory(address(weth));
        facNoWeth = new OneTimeReceiverFactory(address(0));
        recKey = vm.addr(REC_K);
        ct = _ct(7);
        dl = uint64(block.timestamp + 1 hours);
    }

    function _recv(uint256 seed, uint16 feeBps) internal view returns (OneTimeReceiverFactory.Receiver memory r) {
        r.chainId = block.chainid;
        r.pool = address(pool);
        r.p = _digest(seed);
        r.ctHash = keccak256(ct);
        r.recovery = recKey;
        r.feeBps = feeBps;
    }

    function _h(uint256 a, uint256 b, uint256 tag) internal view returns (uint256) {
        (bool ok, bytes memory out) = hasher.staticcall(abi.encode(a, b, tag));
        require(ok && out.length == 32, "hash");
        return abi.decode(out, (uint256));
    }

    function _av(uint256 asset, uint256 value) internal pure returns (uint256 d) {
        d = asset;
        for (uint256 q; q < 4; ++q) {
            d |= ((value >> (24 * q)) & 0xffffff) << (32 * (q + 1));
        }
    }

    /// The commitment the owner expects for (asset, amount) at `leaf` with recipient part `p`.
    function _cm(uint256 asset, uint256 amount, uint256 p, uint256 leaf) internal view returns (uint256) {
        return _h(_av(asset, amount), _h(p, leaf, TAG_R), TAG_CM);
    }

    function _recoverSig(OneTimeReceiverFactory f, uint256 key, address recv, address token, address to, uint64 nonce)
        internal
        view
        returns (bytes memory)
    {
        return _sign(
            key,
            _domain("p00rtal-one-time-receiver", address(f)),
            keccak256(abi.encode(RECOVER_T, recv, token, to, nonce, dl))
        );
    }
}

contract OneTimeReceiverTest is ReceiverBase {
    event Swept(
        address indexed receiver,
        uint32 indexed assetId,
        uint256 amount,
        uint256 fee,
        uint256 commitment,
        uint256 leafIndex,
        address sweeper
    );

    function setUp() public {
        _setUpReceivers();
    }

    // ------------------------------------------------------------------ addresses

    function test_address_isCreate2OfTheStructHash() public view {
        OneTimeReceiverFactory.Receiver memory r = _recv(1, 30);
        bytes32 salt = keccak256(abi.encode(RECEIVER_T, r.chainId, r.pool, r.p, r.ctHash, r.recovery, r.feeBps));
        assertEq(fac.saltOf(r), salt);
        bytes32 code = keccak256(type(OneTimeReceiver).creationCode);
        assertEq(fac.RECEIVER_CODE_HASH(), code);
        assertEq(fac.addressOf(r), vm.computeCreate2Address(salt, code, address(fac)));
        assertEq(fac.addressOf(r).code.length, 0);
    }

    function testFuzz_address_everyFieldMoves(uint256 seed, uint8 which) public view {
        OneTimeReceiverFactory.Receiver memory a = _recv(1, 30);
        OneTimeReceiverFactory.Receiver memory b = _recv(1, 30);
        which = which % 6;
        if (which == 0) b.chainId = a.chainId + 1 + (seed % 1000);
        if (which == 1) b.pool = address(uint160(uint256(keccak256(abi.encode(seed)))) | 1);
        if (which == 2) b.p = a.p ^ (1 + (seed % (1 << 30)));
        if (which == 3) b.ctHash = keccak256(abi.encode(seed, "ct"));
        if (which == 4) b.recovery = address(uint160(uint256(keccak256(abi.encode(seed, "r")))) | 1);
        if (which == 5) b.feeBps = uint16(uint256(a.feeBps) + 1 + (seed % 65000));
        if (keccak256(abi.encode(a)) == keccak256(abi.encode(b))) return;
        assertTrue(fac.addressOf(a) != fac.addressOf(b));
    }

    // ------------------------------------------------------------------ sweep

    function test_sweep_erc20_intoOwnersNote() public {
        OneTimeReceiverFactory.Receiver memory r = _recv(1, 30);
        address recv = fac.addressOf(r);
        usd.mint(payer, 250e6);
        vm.prank(payer);
        usd.transfer(recv, 250e6);
        uint256 fee = 250e6 * 30 / 10_000;
        uint256 net = 250e6 - fee;
        uint256 leaf = pool.size();
        uint256 cm = _cm(1, net, r.p, leaf);
        vm.expectCall(address(pool), abi.encodeCall(PrivatePoolV2.deposit, (uint32(1), uint96(net), r.p, ct)));
        vm.expectEmit(address(fac));
        emit Swept(recv, 1, net, fee, cm, leaf, sweeper);
        vm.prank(sweeper);
        (uint256 c, uint256 l, uint256 f) = fac.sweep(r, 1, ct);
        assertEq(c, cm);
        assertEq(l, leaf);
        assertEq(f, fee);
        assertEq(usd.balanceOf(sweeper), fee);
        assertEq(usd.balanceOf(address(pool)), net);
        assertEq(pool.totals(1), net);
        assertEq(usd.balanceOf(recv), 0);
        assertEq(usd.balanceOf(address(fac)), 0);
        assertEq(usd.allowance(address(fac), address(pool)), 0);
        assertEq(recv.code.length, 0);
    }

    function test_sweep_noReturnToken() public {
        OneTimeReceiverFactory.Receiver memory r = _recv(2, 0);
        address recv = fac.addressOf(r);
        nrt.mint(recv, 5e6);
        (uint256 c,, uint256 f) = fac.sweep(r, 3, ct);
        assertEq(f, 0);
        assertEq(c, _cm(3, 5e6, r.p, 0));
        assertEq(nrt.balanceOf(address(pool)), 5e6);
    }

    function test_sweep_eth_wrapsIntoWethNote() public {
        OneTimeReceiverFactory.Receiver memory r = _recv(3, 100);
        address recv = fac.addressOf(r);
        // an exchange's plain transfer with a 2,300-gas stipend works: nothing is deployed there
        vm.deal(payer, 1 ether);
        vm.prank(payer);
        payable(recv).transfer(0.5 ether);
        uint256 fee = 0.5 ether / 100;
        vm.prank(sweeper);
        (uint256 c,,) = fac.sweep(r, 2, ct);
        assertEq(c, _cm(2, 0.5 ether - fee, r.p, 0));
        assertEq(weth.balanceOf(sweeper), fee);
        assertEq(weth.balanceOf(address(pool)), 0.5 ether - fee);
        assertEq(recv.balance, 0);
        assertEq(address(fac).balance, 0);
        assertEq(fac.heldEth(recv), 0);
        // the address still takes a stipend transfer after the sweep (no code was left)
        vm.prank(payer);
        payable(recv).transfer(0.1 ether);
        assertEq(recv.balance, 0.1 ether);
    }

    function test_sweep_ethAndWethTogether() public {
        OneTimeReceiverFactory.Receiver memory r = _recv(4, 0);
        address recv = fac.addressOf(r);
        vm.deal(recv, 1 ether);
        vm.deal(address(this), 1 ether);
        weth.deposit{value: 1 ether}();
        weth.transfer(recv, 1 ether);
        fac.sweep(r, 2, ct);
        assertEq(weth.balanceOf(address(pool)), 2 ether);
    }

    function test_sweep_ethWithErc20IsHeld() public {
        OneTimeReceiverFactory.Receiver memory r = _recv(5, 0);
        address recv = fac.addressOf(r);
        usd.mint(recv, 10e6);
        vm.deal(recv, 3 ether);
        fac.sweep(r, 1, ct);
        assertEq(fac.heldEth(recv), 3 ether);
        assertEq(address(fac).balance, 3 ether);
        assertEq(usd.balanceOf(address(pool)), 10e6);
    }

    function test_sweep_feeIsCapped() public {
        OneTimeReceiverFactory.Receiver memory r = _recv(6, 101);
        usd.mint(fac.addressOf(r), 10e6);
        vm.expectRevert(OneTimeReceiverFactory.FeeTooHigh.selector);
        fac.sweep(r, 1, ct);
    }

    function test_sweep_wrongChain() public {
        OneTimeReceiverFactory.Receiver memory r = _recv(7, 0);
        usd.mint(fac.addressOf(r), 10e6);
        vm.chainId(block.chainid + 1);
        vm.expectRevert(OneTimeReceiverFactory.WrongChain.selector);
        fac.sweep(r, 1, ct);
    }

    function test_sweep_nothing() public {
        OneTimeReceiverFactory.Receiver memory r = _recv(8, 0);
        vm.expectRevert(OneTimeReceiverFactory.NothingToSweep.selector);
        fac.sweep(r, 1, ct);
    }

    function test_sweep_dustBelowMinimumStays() public {
        OneTimeReceiverFactory.Receiver memory r = _recv(9, 30);
        address recv = fac.addressOf(r);
        usd.mint(recv, MIN_USD - 1);
        vm.expectRevert(PrivatePoolV2.BadAmount.selector);
        fac.sweep(r, 1, ct);
        assertEq(usd.balanceOf(recv), MIN_USD - 1);
        // a real payment later sweeps the dust with it
        usd.mint(recv, 20e6);
        fac.sweep(r, 1, ct);
        assertEq(usd.balanceOf(recv), 0);
    }

    function test_sweep_aboveDepositCapReverts() public {
        OneTimeReceiverFactory.Receiver memory r = _recv(10, 0);
        address recv = fac.addressOf(r);
        usd.mint(recv, CAP_USD + 1);
        vm.expectRevert(PrivatePoolV2.BadAmount.selector);
        fac.sweep(r, 1, ct);
        assertEq(usd.balanceOf(recv), CAP_USD + 1);
    }

    function test_sweep_overUint96() public {
        OneTimeReceiverFactory.Receiver memory r = _recv(11, 0);
        usd.mint(fac.addressOf(r), uint256(type(uint96).max) + 1);
        vm.expectRevert(OneTimeReceiverFactory.TooMuch.selector);
        fac.sweep(r, 1, ct);
    }

    function test_sweep_feeOnTransferRefusedThenRecovered() public {
        OneTimeReceiverFactory.Receiver memory r = _recv(12, 0);
        address recv = fac.addressOf(r);
        fot.mint(recv, 100e6);
        vm.expectRevert(PrivatePoolV2.FeeOnTransfer.selector);
        fac.sweep(r, 4, ct);
        address to = makeAddr("owner's fresh address");
        fac.recover(r, address(fot), to, 1, dl, _recoverSig(fac, REC_K, recv, address(fot), to, 1));
        assertEq(fot.balanceOf(to), 99e6);
    }

    function test_sweep_unknownAsset() public {
        OneTimeReceiverFactory.Receiver memory r = _recv(13, 0);
        vm.expectRevert(PrivatePoolV2.UnknownAsset.selector);
        fac.sweep(r, 5, ct);
    }

    // ------------------------------------------------------------------ hostile sweepers

    function test_hostile_otherCiphertext() public {
        OneTimeReceiverFactory.Receiver memory r = _recv(20, 30);
        usd.mint(fac.addressOf(r), 10e6);
        bytes memory mine = _ct(666);
        vm.prank(rival);
        vm.expectRevert(OneTimeReceiverFactory.WrongCiphertext.selector);
        fac.sweep(r, 1, mine);
    }

    function test_hostile_ownRecipientPartFindsNothing() public {
        OneTimeReceiverFactory.Receiver memory r = _recv(21, 30);
        address recv = fac.addressOf(r);
        usd.mint(recv, 10e6);
        // the attacker substitutes its own p (or pool, fee, recovery key): another address, empty
        // (fresh copies: `evil = r` would alias the same memory)
        OneTimeReceiverFactory.Receiver memory evil = _recv(21, 30);
        evil.p = _digest(999);
        vm.prank(rival);
        vm.expectRevert(OneTimeReceiverFactory.NothingToSweep.selector);
        fac.sweep(evil, 1, ct);
        evil = _recv(21, 30);
        evil.feeBps = 100;
        vm.prank(rival);
        vm.expectRevert(OneTimeReceiverFactory.NothingToSweep.selector);
        fac.sweep(evil, 1, ct);
        evil = _recv(21, 30);
        evil.recovery = rival;
        vm.prank(rival);
        vm.expectRevert(OneTimeReceiverFactory.NothingToSweep.selector);
        fac.sweep(evil, 1, ct);
        assertEq(usd.balanceOf(recv), 10e6);
    }

    function test_hostile_otherPoolIsAnotherAddress() public {
        OneTimeReceiverFactory.Receiver memory r = _recv(22, 30);
        usd.mint(fac.addressOf(r), 10e6);
        EvilPool evilPool = new EvilPool(address(usd));
        OneTimeReceiverFactory.Receiver memory evil = _recv(22, 30);
        evil.pool = address(evilPool);
        vm.prank(rival);
        vm.expectRevert(OneTimeReceiverFactory.NothingToSweep.selector);
        fac.sweep(evil, 1, ct);
        assertEq(usd.balanceOf(fac.addressOf(r)), 10e6);
    }

    function test_hostile_cannotRecover() public {
        OneTimeReceiverFactory.Receiver memory r = _recv(23, 30);
        address recv = fac.addressOf(r);
        usd.mint(recv, 10e6);
        bytes memory sig = _recoverSig(fac, 0xbad, recv, address(usd), rival, 1);
        vm.prank(rival);
        vm.expectRevert(OneTimeReceiverFactory.BadSignature.selector);
        fac.recover(r, address(usd), rival, 1, dl, sig);
        // the owner's signature to its own address cannot be redirected
        address to = makeAddr("owner to");
        sig = _recoverSig(fac, REC_K, recv, address(usd), to, 1);
        vm.prank(rival);
        vm.expectRevert(OneTimeReceiverFactory.BadSignature.selector);
        fac.recover(r, address(usd), rival, 1, dl, sig);
    }

    function test_hostile_cannotDeployFirst() public {
        // only the factory's CREATE2 reaches the address: a contract from anyone else lands elsewhere
        OneTimeReceiverFactory.Receiver memory r = _recv(24, 30);
        bytes32 salt = fac.saltOf(r);
        vm.prank(rival);
        Deployer d = new Deployer();
        address other = d.deploy(salt);
        assertTrue(other != fac.addressOf(r));
    }

    // ------------------------------------------------------------------ recover

    function test_recover_unlistedToken_andEth() public {
        OneTimeReceiverFactory.Receiver memory r = _recv(30, 30);
        address recv = fac.addressOf(r);
        TestToken odd = new TestToken("odd", 18);
        odd.mint(recv, 7e18);
        vm.deal(recv, 2 ether);
        address to = makeAddr("owner to");
        fac.recover(r, address(odd), to, 1, dl, _recoverSig(fac, REC_K, recv, address(odd), to, 1));
        assertEq(odd.balanceOf(to), 7e18);
        assertEq(to.balance, 2 ether);
        assertEq(recoverNonceOf(recv), 1);
    }

    function test_recover_refusals() public {
        OneTimeReceiverFactory.Receiver memory r = _recv(32, 0);
        address recv = fac.addressOf(r);
        address to = makeAddr("owner to");
        bytes memory sig = _recoverSig(fac, REC_K, recv, address(usd), to, 1);
        vm.expectRevert(OneTimeReceiverFactory.BadParams.selector);
        fac.recover(r, address(usd), address(0), 1, dl, sig);
        vm.expectRevert(OneTimeReceiverFactory.BadParams.selector);
        fac.recover(r, address(usd), address(fac), 1, dl, sig);
        vm.expectRevert(OneTimeReceiverFactory.StaleNonce.selector);
        fac.recover(r, address(usd), to, 0, dl, _recoverSig(fac, REC_K, recv, address(usd), to, 0));
        fac.recover(r, address(usd), to, 1, dl, sig);
        // replay (in a later transaction the address could be created again)
        vm.expectRevert(OneTimeReceiverFactory.StaleNonce.selector);
        fac.recover(r, address(usd), to, 1, dl, sig);
        vm.warp(dl + 1);
        bytes memory late = _recoverSig(fac, REC_K, recv, address(usd), to, 2);
        vm.expectRevert(OneTimeReceiverFactory.Expired.selector);
        fac.recover(r, address(usd), to, 2, dl, late);
    }

    function test_recover_wrongChainPayment() public {
        // a receiver made for chain X, paid on chain Y where the factory has the same address
        OneTimeReceiverFactory.Receiver memory r = _recv(34, 0);
        r.chainId = 8453;
        address recv = fac.addressOf(r);
        usd.mint(recv, 10e6);
        vm.expectRevert(OneTimeReceiverFactory.WrongChain.selector);
        fac.sweep(r, 1, ct);
        address to = makeAddr("owner to");
        fac.recover(r, address(usd), to, 1, dl, _recoverSig(fac, REC_K, recv, address(usd), to, 1));
        assertEq(usd.balanceOf(to), 10e6);
    }

    // ------------------------------------------------------------------ fuzz

    function testFuzz_sweep_conserves(uint96 amount, uint16 feeBps, uint256 seed) public {
        feeBps = uint16(bound(feeBps, 0, 100));
        amount = uint96(bound(amount, 2 * MIN_USD, CAP_USD));
        OneTimeReceiverFactory.Receiver memory r = _recv(seed, feeBps);
        address recv = fac.addressOf(r);
        usd.mint(recv, amount);
        uint256 leaf = pool.size();
        vm.prank(sweeper);
        (uint256 c,, uint256 fee) = fac.sweep(r, 1, ct);
        assertEq(fee, uint256(amount) * feeBps / 10_000);
        assertLe(fee, uint256(amount) / 100);
        assertEq(usd.balanceOf(address(pool)) + usd.balanceOf(sweeper), amount);
        assertEq(c, _cm(1, amount - fee, r.p, leaf));
        assertEq(usd.balanceOf(address(fac)), 0);
    }

    function testFuzz_sweep_anySweeperSameNote(address who, uint96 amount) public {
        vm.assume(who != address(0) && who != address(pool) && who != address(fac));
        amount = uint96(bound(amount, 2 * MIN_USD, CAP_USD));
        OneTimeReceiverFactory.Receiver memory r = _recv(77, 50);
        usd.mint(fac.addressOf(r), amount);
        uint256 fee = uint256(amount) * 50 / 10_000;
        uint256 expected = _cm(1, amount - fee, r.p, pool.size());
        vm.prank(who);
        (uint256 c,,) = fac.sweep(r, 1, ct);
        assertEq(c, expected);
    }

    function recoverNonceOf(address recv) internal view returns (uint64) {
        return fac.recoverNonce(recv);
    }
}

/// Second transactions: setUp's sweep is committed, so the receiver's account is gone (EIP-6780)
/// before each test runs, as on a real chain between two transactions.
contract OneTimeReceiverSecondTxTest is ReceiverBase {
    OneTimeReceiverFactory.Receiver internal r;
    address internal recv;
    uint256 internal firstFee;

    function setUp() public {
        _setUpReceivers();
        r = _recv(40, 30);
        recv = fac.addressOf(r);
        usd.mint(recv, 100e6);
        vm.deal(recv, 1 ether);
        vm.prank(sweeper);
        (,, firstFee) = fac.sweep(r, 1, ct);
    }

    function test_frontRun_lateCopyFindsNothing() public {
        // the rival copied the same sweep; it lands second: nothing to move, no fee
        assertEq(usd.balanceOf(sweeper), firstFee);
        vm.prank(rival);
        vm.expectRevert(OneTimeReceiverFactory.NothingToSweep.selector);
        fac.sweep(r, 1, ct);
        assertEq(usd.balanceOf(rival), 0);
    }

    function test_reuse_sameAddressSweepsAgain() public {
        assertEq(recv.code.length, 0);
        usd.mint(recv, 40e6);
        uint256 leaf = pool.size();
        (uint256 c,, uint256 fee) = fac.sweep(r, 1, ct);
        assertEq(c, _cm(1, 40e6 - fee, r.p, leaf));
        // same p, different leaf: a different commitment (and so a different nullifier)
        assertTrue(c != _cm(1, 40e6 - fee, r.p, leaf - 1));
    }

    function test_heldEthGoesIntoTheNextWethSweep() public {
        assertEq(fac.heldEth(recv), 1 ether);
        vm.deal(recv, 0.5 ether);
        fac.sweep(r, 2, ct);
        uint256 fee = 1.5 ether * 30 / 10_000;
        assertEq(weth.balanceOf(address(pool)), 1.5 ether - fee);
        assertEq(fac.heldEth(recv), 0);
        assertEq(address(fac).balance, 0);
    }

    function test_heldEthAloneSweepsWithWeth() public {
        // nothing at the address, but ETH held from the first sweep: the WETH sweep takes it
        fac.sweep(r, 2, ct);
        assertEq(fac.heldEth(recv), 0);
    }
}

/// Held ETH: setUp sweeps an ERC-20 through the factory without WETH (committed); the tests recover.
contract OneTimeReceiverHeldEthTest is ReceiverBase {
    OneTimeReceiverFactory.Receiver internal r;
    address internal recv;
    address internal to = makeAddr("owner to");

    function setUp() public {
        _setUpReceivers();
        r = _recv(31, 0);
        recv = facNoWeth.addressOf(r);
        usd.mint(recv, 10e6);
        vm.deal(recv, 1 ether);
        facNoWeth.sweep(r, 1, ct);
    }

    function test_heldEth_held() public view {
        assertEq(facNoWeth.heldEth(recv), 1 ether);
        assertEq(address(facNoWeth).balance, 1 ether);
        assertEq(recv.balance, 0);
    }

    function test_heldEth_wethAssetWithoutWethIsAnErc20Sweep() public {
        vm.expectRevert(OneTimeReceiverFactory.NothingToSweep.selector);
        facNoWeth.sweep(r, 2, ct);
    }

    function test_heldEth_recovered() public {
        vm.deal(recv, 0.25 ether);
        facNoWeth.recover(r, address(0), to, 1, dl, _recoverSig(facNoWeth, REC_K, recv, address(0), to, 1));
        assertEq(to.balance, 1.25 ether);
        assertEq(facNoWeth.heldEth(recv), 0);
        assertEq(address(facNoWeth).balance, 0);
    }

    function test_heldEth_toRefuserReverts() public {
        address refuser = address(new EthRefuser());
        bytes memory sig = _recoverSig(facNoWeth, REC_K, recv, address(0), refuser, 1);
        vm.expectRevert(OneTimeReceiverFactory.EthSendFailed.selector);
        facNoWeth.recover(r, address(0), refuser, 1, dl, sig);
    }

    function test_sameTx_secondOpenFails() public {
        // the documented limit: one sweep or recovery per address per transaction (the first one's
        // account is removed only when its transaction ends)
        usd.mint(recv, 10e6);
        facNoWeth.sweep(r, 1, ct);
        bytes memory sig = _recoverSig(facNoWeth, REC_K, recv, address(0), to, 1);
        vm.expectRevert();
        facNoWeth.recover{gas: 5_000_000}(r, address(0), to, 1, dl, sig);
    }
}

contract EvilPool {
    address internal t;

    constructor(address t_) {
        t = t_;
    }

    function assetToken(uint256) external view returns (address) {
        return t;
    }

    function deposit(uint32, uint96, uint256, bytes calldata) external pure returns (uint256, uint256) {
        return (0, 0);
    }
}

contract Deployer {
    function deploy(bytes32 salt) external returns (address a) {
        bytes memory code = type(Empty).creationCode;
        assembly ("memory-safe") {
            a := create2(0, add(code, 32), mload(code), salt)
        }
    }
}

contract Empty {}
