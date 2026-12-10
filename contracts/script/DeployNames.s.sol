// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Script, console2} from "forge-std/Script.sol";
import {P00rNameRegistry, IP00lKeyPublished} from "../src/names/P00rNameRegistry.sol";
import {EnsOwnerStandIn, IEnsOwnerSource} from "../src/names/EnsOwnerSource.sol";
import {OneTimeReceiverFactory} from "../src/names/OneTimeReceiverFactory.sol";
import {OneTimeReceiver} from "../src/names/OneTimeReceiver.sol";
import {P00lKeyRegistry} from "../src/P00lKeyRegistry.sol";

interface INamesKeyRegistryView {
    function ADDRESS_VERSION() external view returns (uint8);
}

interface INamesP00lView {
    function assetCount() external view returns (uint256);
    function assetToken(uint256 assetId) external view returns (address);
    function minDeposit(uint256 assetId) external view returns (uint256);
}

/// @notice THE P00RNAMES DEPLOY (an internal record; design an internal record,
/// with the names audit's fixes of 2026-12-08). Stage: private testnet, Base Sepolia 84532 only (and the
/// local anvil 31337 for `names-84532.sh local`). Run by infra/names-84532/names-84532.sh, which pins
/// every address below in its params file; nothing here is typed in.
///
/// From one fresh deployer at nonce N, three creates and nothing else:
///
///   N+0 EnsOwnerStandIn         the 84532 sunrise source: a fixed (labelhash, owner) list, no admin
///                               (design §4.4: a stand-in, it proves the flow, not anyone's ENS ownership)
///   N+1 P00rNameRegistry        keyRegistry = the deployed P00lKeyRegistry; gate = the house executor's
///                               key (it signs the vouchers); curator; ensSource = N+0; sunrise days;
///                               endings; reserved labels
///   N+2 OneTimeReceiverFactory  weth = 0 on 84532 (design Q6: the p00l lists no WETH; ETH sent to a
///                               one-time address is only recoverable)
///
/// The factory names no p00l: each one-time receiver binds its p00l in its own address. The p00l the
/// resolver and the sweeper use (NAMES_POOL) is only read here: code, its assets and minimums.
///
/// Environment (set by the wrapper):
///   NAMES_DEPLOYER, NAMES_NONCE         the deployer and its nonce before the first create
///   NAMES_KEYREG, NAMES_GATE, NAMES_CURATOR, NAMES_WETH, NAMES_POOL (0: not read; local only)
///   NAMES_SUNRISE_DAYS, NAMES_ENDINGS, NAMES_RESERVED (comma lists)
///   NAMES_ENS_N, NAMES_ENS_LABELS, NAMES_ENS_OWNERS   the stand-in's list (N = 0: an empty list)
///   NAMES_OUT                           where deploy() writes its addresses JSON (under out/names84532)
///   NAMES_STANDIN, NAMES_REGISTRY, NAMES_FACTORY      check(): the deployed addresses
contract DeployNames is Script {
    uint256 internal constant BASE_SEPOLIA = 84532;
    uint256 internal constant LOCAL = 31337;
    uint256 public constant TX_COUNT = 3;

    struct Plan {
        address deployer;
        uint64 nonce;
        address keyRegistry;
        address gate;
        address curator;
        address weth;
        address pool;
        uint64 sunriseDays;
        string[] endings;
        string[] reserved;
        bytes32[] ensLabelhashes;
        string[] ensLabels;
        address[] ensOwners;
    }

    struct Addrs {
        address standIn;
        address registry;
        address factory;
    }

    function planFromEnv() public view returns (Plan memory p) {
        if (block.chainid != BASE_SEPOLIA && block.chainid != LOCAL) revert("chain: 84532 or the local anvil 31337 only");
        p.deployer = vm.envAddress("NAMES_DEPLOYER");
        p.nonce = uint64(vm.envUint("NAMES_NONCE"));
        p.keyRegistry = vm.envAddress("NAMES_KEYREG");
        p.gate = vm.envAddress("NAMES_GATE");
        p.curator = vm.envAddress("NAMES_CURATOR");
        p.weth = vm.envAddress("NAMES_WETH");
        p.pool = vm.envAddress("NAMES_POOL");
        p.sunriseDays = uint64(vm.envUint("NAMES_SUNRISE_DAYS"));
        p.endings = vm.envString("NAMES_ENDINGS", ",");
        p.reserved = vm.envString("NAMES_RESERVED", ",");
        uint256 n = vm.envUint("NAMES_ENS_N");
        p.ensLabels = new string[](n);
        p.ensOwners = new address[](n);
        p.ensLabelhashes = new bytes32[](n);
        if (n > 0) {
            string[] memory l = vm.envString("NAMES_ENS_LABELS", ",");
            address[] memory o = vm.envAddress("NAMES_ENS_OWNERS", ",");
            require(l.length == n && o.length == n, "NAMES_ENS_LABELS / NAMES_ENS_OWNERS: NAMES_ENS_N entries each");
            for (uint256 i; i < n; ++i) {
                (p.ensLabels[i], p.ensOwners[i], p.ensLabelhashes[i]) = (l[i], o[i], keccak256(bytes(l[i])));
            }
        }
        checkPlan(p);
    }

    function checkPlan(Plan memory p) public view {
        require(p.deployer != address(0), "no deployer");
        require(p.gate != address(0), "gate 0 would open claims to anyone: refused (the voucher is the invite rule)");
        require(p.gate != p.deployer, "the gate is the executor's key, not the deployer");
        require(p.keyRegistry.code.length > 0, "no code at NAMES_KEYREG");
        require(INamesKeyRegistryView(p.keyRegistry).ADDRESS_VERSION() == 5, "NAMES_KEYREG is not a version-5 P00lKeyRegistry");
        require(p.weth == address(0) || p.weth.code.length > 0, "no code at NAMES_WETH");
        if (block.chainid == BASE_SEPOLIA) {
            require(p.pool != address(0), "NAMES_POOL is required on 84532");
            require(p.weth == address(0), "84532: weth must be 0 (design Q6: the p00l lists no WETH)");
        }
        require(p.pool == address(0) || p.pool.code.length > 0, "no code at NAMES_POOL");
        require(p.sunriseDays <= 365, "sunrise days: at most 365");
        require(p.endings.length > 0 && p.reserved.length > 0, "endings and reserved labels: at least one each");
        for (uint256 i; i < p.ensOwners.length; ++i) {
            require(p.ensOwners[i] != address(0), "a stand-in owner is 0");
            for (uint256 j; j < i; ++j) {
                require(p.ensLabelhashes[i] != p.ensLabelhashes[j], "a stand-in label twice");
            }
        }
    }

    function predict(Plan memory p) public pure returns (Addrs memory a) {
        a.standIn = vm.computeCreateAddress(p.deployer, p.nonce);
        a.registry = vm.computeCreateAddress(p.deployer, p.nonce + 1);
        a.factory = vm.computeCreateAddress(p.deployer, p.nonce + 2);
    }

    /// @notice Read only: the plan and the predicted addresses.
    function plan() external view {
        Plan memory p = planFromEnv();
        Addrs memory a = predict(p);
        console2.log("chain", block.chainid);
        console2.log("deployer", p.deployer, "nonce", vm.getNonce(p.deployer));
        console2.log("N+0 EnsOwnerStandIn       ", a.standIn);
        console2.log("N+1 P00rNameRegistry      ", a.registry);
        console2.log("N+2 OneTimeReceiverFactory", a.factory);
    }

    function deploy() external returns (Addrs memory a) {
        Plan memory p = planFromEnv();
        require(vm.getNonce(p.deployer) == p.nonce, "the deployer's nonce moved since the plan: refused");
        Addrs memory want = predict(p);
        require(
            want.standIn.code.length == 0 && want.registry.code.length == 0 && want.factory.code.length == 0,
            "code already at a predicted address: refused"
        );
        vm.startBroadcast(p.deployer);
        a.standIn = address(new EnsOwnerStandIn(p.ensLabelhashes, p.ensOwners));
        a.registry = address(
            new P00rNameRegistry(
                IP00lKeyPublished(p.keyRegistry),
                p.gate,
                p.curator,
                IEnsOwnerSource(a.standIn),
                p.sunriseDays,
                p.endings,
                p.reserved
            )
        );
        a.factory = address(new OneTimeReceiverFactory(p.weth));
        vm.stopBroadcast();
        require(a.standIn == want.standIn && a.registry == want.registry && a.factory == want.factory, "an address is not the predicted one");
        checkDeployed(p, a, true);
        _write(p, a);
    }

    /// @notice Read only: the deployed set against the plan (the wrapper's `check`, and after deploy()).
    function check() external view {
        Plan memory p = planFromEnv();
        Addrs memory a =
            Addrs(vm.envAddress("NAMES_STANDIN"), vm.envAddress("NAMES_REGISTRY"), vm.envAddress("NAMES_FACTORY"));
        checkDeployed(p, a, false);
        console2.log("p00rnames wiring checks: ok");
    }

    /// @dev `fresh`: right after the deploy (the endings list is exactly the plan's; later the curator may
    /// have appended, so it must start with them).
    function checkDeployed(Plan memory p, Addrs memory a, bool fresh) public view {
        require(a.standIn.code.length > 0 && a.registry.code.length > 0 && a.factory.code.length > 0, "a contract has no code");
        // The stand-in answers exactly its list.
        EnsOwnerStandIn s = EnsOwnerStandIn(a.standIn);
        for (uint256 i; i < p.ensOwners.length; ++i) {
            require(s.ownerOfLabel(p.ensLabelhashes[i]) == p.ensOwners[i], "stand-in: an owner differs");
        }
        require(s.ownerOfLabel(keccak256("p00rtal-not-listed")) == address(0), "stand-in: an unlisted label has an owner");

        P00rNameRegistry r = P00rNameRegistry(a.registry);
        require(address(r.keyRegistry()) == p.keyRegistry, "registry: keyRegistry");
        require(r.gate() == p.gate, "registry: gate");
        require(r.curator() == p.curator, "registry: curator");
        require(address(r.ensSource()) == a.standIn, "registry: ensSource");
        if (p.sunriseDays > 0) {
            require(r.sunriseEnd() > 0, "registry: no sunrise");
            if (fresh) require(r.sunriseEnd() == block.timestamp + p.sunriseDays * 1 days, "registry: sunriseEnd");
        }
        // The fixed code (audit 2026-12-08): the voucher bound, the generation in the owner intents, the
        // claim's nonce in Sunrise.
        require(r.VOUCHER_TTL() == 900, "registry: VOUCHER_TTL");
        require(
            r.UPDATE_TYPEHASH()
                == keccak256(
                    "Update(bytes32 label,bytes32 p00lAddrHash,bytes32 extHash,address evmOptIn,uint32 generation,uint32 nonce,uint64 deadline)"
                ),
            "registry: Update type (not the fixed code)"
        );
        require(
            r.RELEASE_TYPEHASH() == keccak256("Release(bytes32 label,uint32 generation,uint32 nonce,uint64 deadline)"),
            "registry: Release type"
        );
        require(
            r.SUNRISE_TYPEHASH() == keccak256("Sunrise(bytes32 label,address owner,uint32 nonce,uint64 deadline)"),
            "registry: Sunrise type"
        );
        require(
            r.DOMAIN_SEPARATOR()
                == keccak256(
                    abi.encode(
                        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                        keccak256("p00rtal-p00rnames"),
                        keccak256("1"),
                        block.chainid,
                        a.registry
                    )
                ),
            "registry: domain"
        );
        string[] memory e = r.endings();
        require(fresh ? e.length == p.endings.length : e.length >= p.endings.length, "registry: endings");
        for (uint256 i; i < p.endings.length; ++i) {
            require(keccak256(bytes(e[i])) == keccak256(bytes(p.endings[i])), "registry: an ending differs");
        }
        for (uint256 i; i < p.reserved.length; ++i) {
            require(r.reserved(keccak256(bytes(p.reserved[i]))), "registry: a reserved label is not reserved");
        }

        OneTimeReceiverFactory f = OneTimeReceiverFactory(a.factory);
        require(f.weth() == p.weth, "factory: weth");
        require(f.RECEIVER_CODE_HASH() == keccak256(type(OneTimeReceiver).creationCode), "factory: receiver code hash");
        require(f.MAX_FEE_BPS() == 100, "factory: fee cap");

        if (p.pool != address(0)) {
            INamesP00lView pool = INamesP00lView(p.pool);
            uint256 n = pool.assetCount();
            require(n > 0, "p00l: no asset");
            for (uint256 i = 1; i <= n; ++i) {
                console2.log("p00l asset", i, pool.assetToken(i), pool.minDeposit(i));
            }
        }
    }

    function _write(Plan memory p, Addrs memory a) internal {
        string memory j = "names";
        vm.serializeUint(j, "chainId", block.chainid);
        vm.serializeAddress(j, "deployer", p.deployer);
        vm.serializeUint(j, "startNonce", p.nonce);
        vm.serializeAddress(j, "keyRegistry", p.keyRegistry);
        vm.serializeAddress(j, "gate", p.gate);
        vm.serializeAddress(j, "curator", p.curator);
        vm.serializeAddress(j, "weth", p.weth);
        vm.serializeAddress(j, "pool", p.pool);
        vm.serializeUint(j, "sunriseDays", p.sunriseDays);
        vm.serializeUint(j, "sunriseEnd", P00rNameRegistry(a.registry).sunriseEnd());
        vm.serializeString(j, "endings", p.endings);
        vm.serializeString(j, "reserved", p.reserved);
        vm.serializeString(j, "ensStandInLabels", p.ensLabels);
        vm.serializeAddress(j, "ensStandInOwners", p.ensOwners);
        vm.serializeBytes32(j, "receiverCodeHash", OneTimeReceiverFactory(a.factory).RECEIVER_CODE_HASH());
        vm.serializeAddress(j, "EnsOwnerStandIn", a.standIn);
        vm.serializeAddress(j, "P00rNameRegistry", a.registry);
        j = vm.serializeAddress(j, "OneTimeReceiverFactory", a.factory);
        vm.writeJson(j, vm.envString("NAMES_OUT"));
    }

    /// @notice `names-84532.sh local` only (anvil 31337): the P00lKeyRegistry the deploy needs, from
    /// another key so the deployer's nonce stays at 0. Writes NAMES_OUT with its address.
    function localPrereqs() external {
        require(block.chainid == LOCAL, "local anvil only");
        vm.startBroadcast();
        address k = address(new P00lKeyRegistry());
        vm.stopBroadcast();
        string memory j = "pre";
        j = vm.serializeAddress(j, "keyRegistry", k);
        vm.writeJson(j, vm.envString("NAMES_OUT"));
    }
}
