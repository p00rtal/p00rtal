// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test} from "forge-std/Test.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
// The hasher is built by HasherArtifact.sol (without via-IR) and deployed from its artifact.
import {PrivatePoolV2Split} from "../../src/private/v2/PrivatePoolV2Split.sol";
import {IPoolStarkVerifier} from "../../src/private/v2/PrivatePoolV2.sol";
import {P00lKeyRegistry} from "../../src/P00lKeyRegistry.sol";
import {IEnsOwnerSource} from "../../src/names/EnsOwnerSource.sol";

/// The verifier the p00l's constructor asks for; sweeps never reach it (deposits need no proof).
contract MockVerifier58 {
    function NUM_PUBLIC_VALUES() external pure returns (uint256) {
        return 58;
    }
}

/// LOCAL TESTING ONLY: a verifier that accepts every proof, for the p00rnames end-to-end run on
/// anvil (crates/p00r-worker/src/names_it.rs), so a pay-by-name transfer runs without compiling
/// a STARK verifier. The wallet still makes a real proof; nothing checks it here.
contract MockVerifierYes {
    function NUM_PUBLIC_VALUES() external pure returns (uint256) {
        return 58;
    }

    function verifyTransact(bytes calldata, uint256[] calldata) external pure returns (bool) {
        return true;
    }
}

contract TestToken is ERC20 {
    uint8 internal immutable _dec;

    constructor(string memory n, uint8 d) ERC20(n, n) {
        _dec = d;
    }

    function decimals() public view override returns (uint8) {
        return _dec;
    }

    function mint(address to, uint256 a) external {
        _mint(to, a);
    }
}

/// A token whose `transfer` returns nothing (USDT-style).
contract NoReturnToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 a) external {
        balanceOf[to] += a;
    }

    function transfer(address to, uint256 a) external {
        balanceOf[msg.sender] -= a;
        balanceOf[to] += a;
    }

    function approve(address s, uint256 a) external {
        allowance[msg.sender][s] = a;
    }

    function transferFrom(address f, address to, uint256 a) external {
        allowance[f][msg.sender] -= a;
        balanceOf[f] -= a;
        balanceOf[to] += a;
    }
}

/// Takes 1 % of every transfer.
contract FeeToken is ERC20 {
    constructor() ERC20("fee", "FEE") {}

    function mint(address to, uint256 a) external {
        _mint(to, a);
    }

    function _update(address from, address to, uint256 v) internal override {
        if (from != address(0) && to != address(0)) {
            uint256 cut = v / 100;
            super._update(from, address(0xdead), cut);
            v -= cut;
        }
        super._update(from, to, v);
    }
}

contract MockWETH is ERC20 {
    constructor() ERC20("Wrapped Ether", "WETH") {}

    function deposit() external payable {
        _mint(msg.sender, msg.value);
    }
}

/// Settable ENS stand-in for the tests (the deployable one is fixed at construction).
contract MockEns is IEnsOwnerSource {
    mapping(bytes32 => address) public o;

    function set(bytes32 lh, address a) external {
        o[lh] = a;
    }

    function ownerOfLabel(bytes32 lh) external view returns (address) {
        return o[lh];
    }
}

/// Refuses ETH (a recovery destination that cannot take the held ETH).
contract EthRefuser {}

abstract contract NamesBase is Test {
    bytes32 internal constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    uint256 internal constant BB = 2013265921;
    uint256 internal constant CT_LEN = 1185;

    address internal hasher;
    PrivatePoolV2Split internal pool;
    TestToken internal usd; // asset 1, 6 decimals
    MockWETH internal weth; // asset 2
    NoReturnToken internal nrt; // asset 3
    FeeToken internal fot; // asset 4
    P00lKeyRegistry internal keys;

    uint256 internal constant MIN_USD = 1e6;
    uint256 internal constant CAP_USD = 1e12;
    uint256 internal constant MIN_ETH = 1e15;
    uint256 internal constant CAP_ETH = 1e21;

    function _deployPool() internal {
        hasher = deployCode("out/names-build/Poseidon2BB24Hasher.sol/Poseidon2BB24Hasher.json");
        usd = new TestToken("pUSD", 6);
        weth = new MockWETH();
        nrt = new NoReturnToken();
        fot = new FeeToken();
        IERC20[] memory t = new IERC20[](4);
        t[0] = IERC20(address(usd));
        t[1] = IERC20(address(weth));
        t[2] = IERC20(address(nrt));
        t[3] = IERC20(address(fot));
        uint256[] memory dc = new uint256[](4);
        uint256[] memory pc = new uint256[](4);
        uint256[] memory md = new uint256[](4);
        (dc[0], pc[0], md[0]) = (CAP_USD, CAP_USD * 100, MIN_USD);
        (dc[1], pc[1], md[1]) = (CAP_ETH, CAP_ETH * 100, MIN_ETH);
        (dc[2], pc[2], md[2]) = (CAP_USD, CAP_USD * 100, MIN_USD);
        (dc[3], pc[3], md[3]) = (CAP_USD, CAP_USD * 100, MIN_USD);
        pool = new PrivatePoolV2Split(IPoolStarkVerifier(address(new MockVerifier58())), hasher, t, dc, pc, md);
    }

    function _domain(string memory name, address verifying) internal view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256(bytes(name)), keccak256("1"), block.chainid, verifying));
    }

    function _sign(uint256 key, bytes32 domainSep, bytes32 structHash) internal pure returns (bytes memory) {
        bytes32 d = keccak256(abi.encodePacked("\x19\x01", domainSep, structHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, d);
        return abi.encodePacked(r, s, v);
    }

    /// A canonical 8-lane digest from a seed.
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

    /// Publish a version-5 key with a made-up ML-KEM key; returns its address hash.
    function _publishKey(uint256 seed) internal returns (bytes32) {
        bytes memory ek = new bytes(1184);
        for (uint256 i; i < 1184; i += 32) {
            bytes32 w = keccak256(abi.encode("ek", seed, i));
            for (uint256 j; j < 32 && i + j < 1184; ++j) {
                ek[i + j] = w[j];
            }
        }
        bytes32 pk = bytes32(_digest(seed));
        bytes32 kpk = keccak256(abi.encode("kpk", seed));
        bytes32 ekHash = keys.ekHashOf(ek);
        return keys.publish(pk, kpk, ekHash, ek);
    }
}
