// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {BurnMintDeploy} from "../script/BurnMintDeploy.sol";
import {BurnMint} from "../src/BurnMint.sol";
import {ZZEC} from "../src/ZZEC.sol";
import {ZcashLightClient} from "../src/ZcashLightClient.sol";
import {IZcashProofVerifier} from "../src/interfaces/IZcashProofVerifier.sol";
import {IWorkRewards} from "../src/interfaces/IWorkRewards.sol";
import {PreBetaAttestedVerifier} from "../src/PreBetaAttestedVerifier.sol";
import {MockZcashProofVerifier} from "./mocks/MockZcashProofVerifier.sol";

contract Filler {}

/// Runs `BurnMintDeploy` as `Deploy` does: the token, then the stack's 11 creations (the light
/// client and 10 stand-ins), then the mint, from one account.
contract MintDeployHarness is BurnMintDeploy {
    Vm private constant hevm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    /// The deriver: a table (domain -> root) unless `useTool`, then `burn-address` by FFI as in
    /// `Deploy`. `derived` counts calls.
    mapping(bytes32 => bytes32) public roots;
    bool public useTool;
    uint256 public derived;

    function setRoot(bytes32 d, bytes32 r) external {
        roots[d] = r;
    }

    function setUseTool(bool on) external {
        useTool = on;
    }

    function _deriveBurnRoot(bytes32 domain) internal override returns (bytes32) {
        derived++;
        if (!useTool) return roots[domain];
        string[] memory cmd = new string[](2);
        cmd[0] = hevm.envString("BURN_ADDRESS_BIN");
        cmd[1] = hevm.toString(domain);
        return hevm.parseJsonBytes32(string(hevm.ffi(cmd)), ".burnRecvRoot");
    }

    function checkRoot(uint256 chainId, MintConfig memory c, bytes32 domain) external {
        _checkBurnRoot(chainId, c, domain);
    }

    function predicted(address deployer, uint256 nonce) external view returns (bytes32) {
        return _predictedBurnDomain(deployer, nonce);
    }

    function check(uint256 chainId, MintConfig memory c, bool zzecGiven, address v, uint16 kappa) external view {
        _checkBurnMint(chainId, c, zzecGiven, v, kappa);
    }

    function deploy(MintConfig memory c, ZcashLightClient.Params memory lp, uint256 nonce, uint256 extraCreates)
        external
        returns (ZZEC token, ZcashLightClient lc, BurnMint m)
    {
        token = _deployZzec(address(this), nonce);
        lp.zZEC = IERC20(address(token));
        lc = new ZcashLightClient(lp, 1_000_000, keccak256("g"), keccak256("r"));
        for (uint256 i; i < STACK_CREATES - 1 + extraCreates; ++i) {
            new Filler();
        }
        // v0.11 C-3, as `Deploy.s.sol`: a Lane Z-only mint takes the light client's depth.
        m = _deployBurnMint(c, token, lc, c.allowedLanes == MAINNET_MINT_LANES ? lp.depth : 24);
    }
}

/// The burn mint in a deploy, per chain class (`script/BurnMintDeploy.sol`). The env-driven run
/// of `Deploy.s.sol` is step 8 of `DeployScript.t.sol` (one env test per process).
contract BurnMintDeployTest is Test {
    MintDeployHarness internal hx;
    MockZcashProofVerifier internal v;
    bytes32 internal constant ROOT = bytes32(uint256(0xabc));

    function setUp() public {
        hx = new MintDeployHarness();
        v = new MockZcashProofVerifier();
    }

    function _cfg() internal returns (BurnMintDeploy.MintConfig memory c) {
        c.burnRecvRoot = ROOT;
        c.allowedLanes = 2;
        c.mintBond = 0.02 ether;
        c.challengerBond = 0.02 ether;
        c.challengerBondGas = 800_000;
        c.challengeWindow = 1 days;
        c.respondWindow = 6 hours;
        c.lateRespondWindow = 66 hours;
        c.maxMint = 10e8;
        c.anchorCapBps = 501; // v0.11: the L1 row's mint slice (M3)
        c.subsidyZat = 52_083_333;
        c.nextHalvingHeight = 6_132_390;
        c.halvingInterval = 5_040_000;
        c.zcashBlockSeconds = 25;
        c.initialDailyMintCap = 1e8;
        c.maxDailyMintCap = 90e8; // M3
        c.governance = makeAddr("gov");
        c.mintCapDelay = 7 days;
    }

    function _mainnetCfg() internal returns (BurnMintDeploy.MintConfig memory c) {
        c = _cfg();
        c.verifierCodehash = address(v).codehash;
        c.burnDomain = keccak256("the domain");
        c.allowedLanes = 4; // v0.10: Lane Z only on Ethereum mainnet
    }

    function _lp(IZcashProofVerifier ver, uint256 maxBlockWork) internal returns (ZcashLightClient.Params memory) {
        return ZcashLightClient.Params({
            zZEC: IERC20(address(0)),
            verifier: ver,
            treasury: makeAddr("treasury"),
            maxHeight: 2_000_000,
            depth: 10,
            checkpointBond: 0.01 ether,
            challengerBond: 0.02 ether,
            challengeWindow: 1 hours,
            respondWindow: 6 hours,
            poolDrainBlocks: 24_192,
            epochBps: 1_000,
            rewards: IWorkRewards(address(0)),
            disputeBuffer: 4 days,
            escrow: address(0),
            lateRespondWindow: 66 hours,
            timeSlack: 2 hours,
            maxSpan: 576,
            challengerBondGas: 800_000,
            genesisChainWork: 1_000_000,
            maxBlockWork: maxBlockWork,
            burnMint: address(0),
            conflictWindow: 74 hours, // item 117: 2 × 1 h + 6 h + 66 h
            challengePenaltyCap: 6, // A12d: MAX_PENALTY, the mainnet behaviour
            workerGate: address(0) // B19: no worker gate
        });
    }

    function test_no_burn_mint_is_unchanged_everywhere() public view {
        BurnMintDeploy.MintConfig memory none;
        uint256[6] memory ids = [uint256(1), 42161, 8453, 11155111, 31337, 1882206322];
        for (uint256 i; i < ids.length; ++i) {
            hx.check(ids[i], none, true, address(v), 3_624);
            hx.check(ids[i], none, false, address(v), 3_624);
        }
    }

    function test_l2s_never_mint() public {
        uint256[7] memory l2 = [uint256(42161), 42170, 8453, 10, 421614, 84532, 11155420];
        for (uint256 i; i < l2.length; ++i) {
            vm.expectRevert(bytes("BURN_RECV_ROOT: zZEC is minted only on L1 (L2s hold bridged zZEC)"));
            hx.check(l2[i], _mainnetCfg(), false, address(v), 3_624);
        }
    }

    function test_burn_mint_creates_its_own_token() public {
        vm.expectRevert(bytes("BURN_RECV_ROOT with ZZEC: a burn mint creates its own zZEC"));
        hx.check(31337, _cfg(), true, address(v), 3_624);
    }

    function test_l1_rules() public {
        BurnMintDeploy.MintConfig memory c = _cfg();
        vm.expectRevert(bytes("MINT_VERIFIER_CODEHASH is required on mainnet (the SP1 verifier, D-1)"));
        hx.check(1, c, false, address(v), 3_624);
        c.verifierCodehash = keccak256("another verifier");
        vm.expectRevert(bytes("VERIFIER code hash != MINT_VERIFIER_CODEHASH"));
        hx.check(1, c, false, address(v), 3_624);
        c.verifierCodehash = address(v).codehash;
        vm.expectRevert(bytes("BURN_DOMAIN is required on mainnet (the domain BURN_RECV_ROOT was derived from)"));
        hx.check(1, c, false, address(v), 3_624);
        c.burnDomain = keccak256("d");
        c.challengeWindow = 1 days - 1;
        vm.expectRevert(bytes("MINT_CHALLENGE_WINDOW: at least 1 day on mainnet"));
        hx.check(1, c, false, address(v), 3_624);
        c.challengeWindow = 1 days;
        // v0.11: Ethereum's budget row, exactly (PowBudget): any other escrow or mint slice is refused.
        string memory notRow =
            "ANCHOR_CAP_BPS / MINT_ANCHOR_CAP_BPS: not this chain's PoW budget row (PowBudget; local and private: sum <= 6000)";
        vm.expectRevert(bytes(notRow));
        hx.check(1, c, false, address(v), 3_625);
        c.anchorCapBps = 500;
        vm.expectRevert(bytes(notRow));
        hx.check(1, c, false, address(v), 3_624);
        c.anchorCapBps = 501;
        // v0.10 (R2-03): Lane Z only; Lane P alone or with Lane Z is refused.
        for (uint8 lanes = 2; lanes <= 6; lanes += 4) {
            c.allowedLanes = lanes;
            vm.expectRevert(bytes("MINT_LANES: Lane Z only (4) on Ethereum mainnet (R2-03)"));
            hx.check(1, c, false, address(v), 3_624);
        }
        c.allowedLanes = 4;
        c.challengerBond = 0.02 ether - 1; // v0.11.1 item 113: the decided challenger bond
        vm.expectRevert(bytes("MINT_CHALLENGER_BOND: at least 0.02 ETH on mainnet"));
        hx.check(1, c, false, address(v), 3_624);
        c.challengerBond = 0.02 ether;
        hx.check(1, c, false, address(v), 3_624); // Ethereum's row: 3,624 + 501
        c.initialDailyMintCap = c.maxDailyMintCap + 1;
        vm.expectRevert(bytes("INITIAL_DAILY_MINT_CAP: 1..MAX_DAILY_MINT_CAP"));
        hx.check(1, c, false, address(v), 3_624);
    }

    /// v0.11 §2.1: the mint's slice carries the top daily cap. M3: 501 bps × 52,083,333 × 3,456 / 10^4 =
    /// 90.18 ZEC a day >= 90; 500 bps gives 89.99999942, so the exact limit passes and one zat more is
    /// refused.
    function test_daily_cap_fits_the_mint_slice() public {
        string memory over =
            "MAX_DAILY_MINT_CAP above the mint's PoW slice a day (MINT_ANCHOR_CAP_BPS x SUBSIDY_ZAT x blocks a day)";
        BurnMintDeploy.MintConfig memory c = _cfg();
        hx.check(31337, c, false, address(v), 3_624);
        c.anchorCapBps = 500;
        vm.expectRevert(bytes(over));
        hx.check(31337, c, false, address(v), 3_624);
        c.maxDailyMintCap = 8_999_999_942; // the limit, to the zat
        hx.check(31337, c, false, address(v), 3_624);
        c.maxDailyMintCap += 1;
        vm.expectRevert(bytes(over));
        hx.check(31337, c, false, address(v), 3_624);
        // The day of blocks follows ZCASH_BLOCK_SECONDS: at 75 s a third as many.
        c = _cfg();
        c.zcashBlockSeconds = 75;
        vm.expectRevert(bytes(over));
        hx.check(31337, c, false, address(v), 3_624);
        c.zcashBlockSeconds = 0;
        vm.expectRevert(bytes("ZCASH_BLOCK_SECONDS: at least 1"));
        hx.check(31337, c, false, address(v), 3_624);
    }

    /// v0.11 §4.1 on local and private chains: any split with Σ <= 6,000.
    function test_local_slices_sum_to_the_budget() public {
        string memory notRow =
            "ANCHOR_CAP_BPS / MINT_ANCHOR_CAP_BPS: not this chain's PoW budget row (PowBudget; local and private: sum <= 6000)";
        uint256[3] memory ids = [uint256(31337), 31338, 1882206322];
        for (uint256 i; i < ids.length; ++i) {
            BurnMintDeploy.MintConfig memory c = _cfg();
            hx.check(ids[i], c, false, address(v), 5_499); // 5,499 + 501 = 6,000
            vm.expectRevert(bytes(notRow));
            hx.check(ids[i], c, false, address(v), 5_500);
        }
        // The public testnet takes the mainnet row (Sepolia: 3,624 + 501).
        vm.expectRevert(bytes(notRow));
        hx.check(11155111, _cfg(), false, address(v), 5_499);
    }

    function test_test_chains_pin_only_if_asked() public {
        uint256[3] memory ids = [uint256(11155111), 31337, 1882206322];
        for (uint256 i; i < ids.length; ++i) {
            BurnMintDeploy.MintConfig memory c = _cfg();
            hx.check(ids[i], c, false, address(v), 3_624);
            c.verifierCodehash = keccak256("x");
            vm.expectRevert(bytes("VERIFIER code hash != MINT_VERIFIER_CODEHASH"));
            hx.check(ids[i], c, false, address(v), 3_624);
        }
    }

    /// The token names the mint's predicted address; the mint checks it and its domain.
    function test_deploy_at_predicted_nonce_local() public {
        vm.chainId(31337);
        uint256 n = vm.getNonce(address(hx));
        address mintAt = computeCreateAddress(address(hx), n + 12);
        BurnMintDeploy.MintConfig memory c = _cfg();
        c.burnDomain = keccak256(abi.encode("p00rtal-burn-v1", uint256(31337), mintAt, uint8(1)));
        (ZZEC token, ZcashLightClient lc, BurnMint m) = hx.deploy(c, _lp(v, 0), n, 0);
        assertEq(address(m), mintAt);
        assertEq(token.minter(), address(m));
        assertEq(address(lc.zZEC()), address(token));
        assertEq(m.burnDomain(), c.burnDomain);
        assertEq(m.dailyMintCap(), 1e8);
        assertEq(m.maxDailyMintCap(), 90e8);
        assertEq(token.totalSupply(), 0, "genesis: 0 zZEC");
    }

    function test_deploy_fails_closed() public {
        vm.chainId(31337);
        // A wrong domain (another chain, deployer or nonce).
        uint256 n = vm.getNonce(address(hx));
        BurnMintDeploy.MintConfig memory c = _cfg();
        c.burnDomain = keccak256("elsewhere");
        vm.expectRevert(bytes("BURN_DOMAIN != burnDomain() (wrong chain, deployer or nonce)"));
        hx.deploy(c, _lp(v, 0), n, 0);
        // A misprediction (one creation too many): the mint isn't the token's minter.
        c.burnDomain = 0;
        vm.expectRevert(BurnMint.BadParams.selector);
        hx.deploy(c, _lp(v, 0), n, 1);
    }

    /// Ethereum L1, end to end: needs the work bound, and refuses the pre-beta verifier.
    function test_deploy_l1() public {
        vm.chainId(1);
        uint256 n = vm.getNonce(address(hx));
        BurnMintDeploy.MintConfig memory c = _mainnetCfg();
        c.burnDomain = 0; // checked by `_checkBurnMint`; here the deploy itself
        vm.expectRevert(BurnMint.BadParams.selector); // maxBlockWork 0
        hx.deploy(c, _lp(v, 0), n, 0);
        (,, BurnMint m) = hx.deploy(c, _lp(v, 1e12), n, 0);
        assertEq(m.burnDomain(), keccak256(abi.encode("p00rtal-burn-v1", uint256(1), address(m), uint8(1))));

        vm.chainId(1882206322);
        address[] memory set = new address[](1);
        set[0] = makeAddr("attester");
        PreBetaAttestedVerifier pb = new PreBetaAttestedVerifier(set, 1, uint64(block.timestamp + 1 days));
        vm.chainId(1);
        n = vm.getNonce(address(hx));
        vm.expectRevert(BurnMint.TrustedVerifier.selector);
        hx.deploy(c, _lp(pb, 1e12), n, 0);
    }

    // ------------------------------------------------------------------ v0.10: R2-04 burn root

    bytes32 internal constant GD = 0x1d01b095fa4155eb9838a6b8eead4cb1f89d495c75bbc3a9a8e362d4731ad686;
    bytes32 internal constant GR = 0x2f95abe2ec26b96289467e163d7d2837dced4ed5a942ca24ab9b8b1e774acef0;

    /// The root must be the derivation of the predicted domain; the tool must pass the golden
    /// vector first. Every chain class, mainnets included.
    function test_burn_root_checked_against_domain() public {
        bytes32 d = keccak256("domain");
        BurnMintDeploy.MintConfig memory c = _cfg();
        c.rootTool = true;
        uint256[5] memory ids = [uint256(1), 42161, 11155111, 31337, 1882206322];
        for (uint256 i; i < ids.length; ++i) {
            hx.setRoot(GD, keccak256("not the golden root"));
            vm.expectRevert(bytes("BURN_ADDRESS_BIN fails the golden vector (wrong tool or version)"));
            hx.checkRoot(ids[i], c, d);
            hx.setRoot(GD, GR);
            hx.setRoot(d, keccak256("a root from another domain"));
            vm.expectRevert(bytes("BURN_RECV_ROOT != burn-address(burnDomain) (R2-04)"));
            hx.checkRoot(ids[i], c, d);
            hx.setRoot(d, ROOT);
            hx.checkRoot(ids[i], c, d); // matches
            hx.setRoot(d, 0);
        }
    }

    /// Without the tool: refused on mainnets and public testnets even if asked to skip; a local or
    /// private chain may skip only explicitly (BURN_ROOT_UNCHECKED=1).
    function test_burn_root_skip_only_local_or_private() public {
        BurnMintDeploy.MintConfig memory c = _cfg();
        string memory need =
            "BURN_ADDRESS_BIN is required (R2-04: the deploy derives burnRecvRoot from burnDomain; only local and private chains may skip it with BURN_ROOT_UNCHECKED=1)";
        uint256[6] memory refused = [uint256(1), 42161, 8453, 11155111, 421614, 84532];
        for (uint256 i; i < refused.length; ++i) {
            c.rootUnchecked = true;
            vm.expectRevert(bytes(need));
            hx.checkRoot(refused[i], c, keccak256("d"));
        }
        uint256[3] memory ok = [uint256(31337), 31338, 1882206322];
        for (uint256 i; i < ok.length; ++i) {
            c.rootUnchecked = false;
            vm.expectRevert(bytes(need));
            hx.checkRoot(ok[i], c, keccak256("d"));
            c.rootUnchecked = true;
            hx.checkRoot(ok[i], c, keccak256("d"));
        }
        assertEq(hx.derived(), 0, "nothing derived when skipped");
        c.burnRecvRoot = 0; // no mint: nothing to check
        c.rootUnchecked = false;
        hx.checkRoot(1, c, keccak256("d"));
    }

    /// The domain the deploy checks is the mint's: nonce + 12, this chain, pool 1, as deployed.
    function test_predicted_domain_is_the_mints() public {
        vm.chainId(31337);
        uint256 n = vm.getNonce(address(hx));
        bytes32 d = hx.predicted(address(hx), n);
        BurnMintDeploy.MintConfig memory c = _cfg();
        c.burnDomain = d;
        (,, BurnMint m) = hx.deploy(c, _lp(v, 0), n, 0);
        assertEq(m.burnDomain(), d);
    }

    /// With the real tool (BURN_ADDRESS_BIN set and `FOUNDRY_FFI=true`): the golden vector, then
    /// a mismatch is refused. Skipped otherwise.
    function test_burn_root_real_tool() public {
        if (!vm.envOr("FOUNDRY_FFI", false) || bytes(vm.envOr("BURN_ADDRESS_BIN", string(""))).length == 0) {
            vm.skip(true);
        }
        hx.setUseTool(true);
        BurnMintDeploy.MintConfig memory c = _cfg();
        c.rootTool = true;
        c.burnRecvRoot = GR;
        hx.checkRoot(31337, c, GD); // the golden domain's own root
        c.burnRecvRoot = ROOT;
        vm.expectRevert(bytes("BURN_RECV_ROOT != burn-address(burnDomain) (R2-04)"));
        hx.checkRoot(31337, c, GD);
    }
}
