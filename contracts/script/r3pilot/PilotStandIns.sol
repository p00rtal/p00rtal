// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {ZZEC} from "../../src/ZZEC.sol";
import {ILightClientSource} from "../../src/registry/interfaces/IMirror.sol";
import {IBurnMintView} from "../../src/registry/interfaces/IBurnMintView.sol";
import {IWorkRoot} from "../../src/interfaces/IEntrySwitch.sol";

/// @title The R3 pilot's stand-ins for the Zcash side (an internal record §2)
/// @notice PUBLIC-TESTNET PILOT ONLY (Sepolia 11155111 and its local forks, which report the same id).
/// The pilot measures the registry, the mirror and A+ over the rollups' real L1 → L2 messengers; what
/// they read from the Zcash side (a burn proven by `BurnMint`, a checkpoint final in the
/// `ZcashLightClient`) is set by hand here, by one operator key, so nobody else can mint pilot zZEC,
/// finalize or retire a checkpoint, or end the run by a snapshot. Each keeps the read semantics of
/// the contract it stands for (the same getters `MintDelivery`, `CheckpointRelay` and `EntrySwitch`
/// call), as the test mocks `MockBurnMint` and `MockLightClient` do (contracts/test/registry/LaneMocks.sol),
/// whose ABI tests (`MirrorAbi.t.sol`) check those getters against the real contracts.
/// No Zcash burn backs a pilot zZEC: it is a test token minted by the operator, worth nothing.
abstract contract PilotOperated {
    address public immutable operator;

    error NotOperator();
    error WrongChain();

    constructor(address operator_) {
        // Sepolia only: never mainnet, never an L2 (a local fork of Sepolia reports 11155111 too).
        if (block.chainid != 11155111) revert WrongChain();
        if (operator_ == address(0)) revert NotOperator();
        operator = operator_;
    }

    modifier onlyOperator() {
        if (msg.sender != operator) revert NotOperator();
        _;
    }
}

/// Stand-in for `BurnMint`: the operator "proves a burn" by minting real `ZZEC` (this contract its
/// immutable minter, so `ZZEC`'s own rules hold) as a Lane P claim or a batch, recorded with
/// `BurnMint`'s statuses and `itemsHash` encoding. No snapshot, no credit, no successor in the pilot.
contract PilotBurnMint is PilotOperated, IBurnMintView {
    ZZEC public immutable token;
    mapping(uint256 => Mint) internal _mints;
    mapping(uint256 => Batch) internal _batches;
    uint256 public nextId = 1;
    uint256 public nextBatchId = 1;
    uint256 public totalMinted;

    event PilotMinted(uint256 indexed id, address indexed recipient, uint256 amount, uint256 nonce);
    event PilotBatchMinted(uint256 indexed batchId, uint256 items, uint256 total, bytes32 itemsHash);

    constructor(address operator_) PilotOperated(operator_) {
        token = new ZZEC(address(this));
    }

    function zZEC() external view returns (address) {
        return address(token);
    }

    /// A Lane P claim, minted now (status Minted, `BurnMint.Status` 5).
    function mintOne(address recipient, uint256 amount, uint256 nonce) external onlyOperator returns (uint256 id) {
        id = nextId++;
        Mint storage m = _mints[id];
        (m.recipient, m.amount, m.nonce, m.lane, m.status, m.mintedBlock) =
            (recipient, amount, nonce, 1, 5, uint32(block.number));
        totalMinted += amount;
        token.mint(recipient, amount);
        emit PilotMinted(id, recipient, amount, nonce);
    }

    /// A batch, minted now (`BatchStatus.Minted` 2, `itemsHash = keccak256(abi.encode(items))`).
    function mintBatch(MintItem[] calldata items) external onlyOperator returns (uint256 id) {
        id = nextBatchId++;
        bytes32 h = keccak256(abi.encode(items));
        _batches[id] = Batch(h, 0, 0, uint40(block.number), 2);
        uint256 total;
        for (uint256 i; i < items.length; ++i) {
            total += items[i].amount;
            token.mint(items[i].recipient, items[i].amount);
        }
        totalMinted += total;
        emit PilotBatchMinted(id, items.length, total, h);
    }

    function getMint(uint256 id) external view returns (Mint memory) {
        return _mints[id];
    }

    function getBatch(uint256 batchId) external view returns (Batch memory) {
        return _batches[batchId];
    }

    /// No snapshot in the pilot (epoch 0).
    function snapshotInfo() external pure returns (Snap memory s) {
        return s;
    }

    function mintBinding(address recipient, uint256 amount, uint256 nonce) external view returns (bytes32) {
        return keccak256(abi.encode("p00rtal-mint", block.chainid, address(this), recipient, amount, nonce));
    }

    function successorCredit(address) external pure returns (uint256) {
        return 0;
    }

    function moveCredit(address) external pure {
        revert("pilot: no successor");
    }

    /// Its own light client for `MintDelivery`'s anchor check: every pilot batch item is usable.
    function lightClient() external view returns (address) {
        return address(this);
    }

    function isAnchorUsable(uint64) external pure returns (bool) {
        return true;
    }

    function predecessor() external pure returns (address) {
        return address(0);
    }
}

/// Stand-in for `ZcashLightClient`'s read surface (what `CheckpointRelay` reads), set by the operator
/// with the light client's semantics: finals on one chain at rising heights, reads revert unless
/// final, and after a retirement only finals at or below `lastGood` anchor.
contract PilotLightClient is PilotOperated, ILightClientSource {
    struct Cp {
        uint32 height;
        uint32 anchorBlocks;
        bytes32 blockHash;
        bytes32 ironwoodRoot;
        bool fin;
    }

    error NotFinal();
    error BadCheckpoint();

    uint32 public immutable depth;
    uint32 public immutable maxHeight;
    mapping(uint64 => Cp) internal _cps;
    uint64 public tipId;
    uint8 public retireKind;
    uint64 internal _lgId;
    uint32 internal _lgH;

    event PilotFinalized(uint64 indexed id, uint32 height);
    event PilotRetired(uint8 kind, uint64 lastGoodId, uint32 height);

    constructor(address operator_, uint32 depth_, uint32 maxHeight_, uint32 genesisHeight)
        PilotOperated(operator_)
    {
        if (depth_ == 0 || maxHeight_ <= depth_ || genesisHeight >= maxHeight_) revert BadCheckpoint();
        depth = depth_;
        maxHeight = maxHeight_;
        _cps[0] = Cp(genesisHeight, 0, keccak256("p00rtal-r3-pilot-genesis"), keccak256("p00rtal-r3-pilot-root0"), true);
    }

    /// Finalize checkpoint `id` (> tip) at `height` (> the tip's, < maxHeight), its parent the tip.
    function finalize(uint64 id, uint32 height, bytes32 bh, bytes32 root) external onlyOperator {
        Cp memory t = _cps[tipId];
        if (retireKind != 0 || id <= tipId || height <= t.height || height >= maxHeight) revert BadCheckpoint();
        _cps[id] = Cp(height, height - t.height, bh, root, true);
        tipId = id;
        emit PilotFinalized(id, height);
    }

    /// Retire at final `lastGoodId` (the drill: once retired, nothing above it anchors).
    function retire(uint8 kind, uint64 lastGoodId) external onlyOperator {
        if (retireKind != 0 || kind == 0 || !_cps[lastGoodId].fin) revert BadCheckpoint();
        retireKind = kind;
        (_lgId, _lgH) = (lastGoodId, _cps[lastGoodId].height);
        emit PilotRetired(kind, lastGoodId, _lgH);
    }

    function finalCheckpoint(uint64 id) external view returns (uint32, bytes32, bytes32) {
        Cp memory c = _cps[id];
        if (!c.fin) revert NotFinal();
        return (c.height, c.blockHash, c.ironwoodRoot);
    }

    function anchorBlocks(uint64 id) external view returns (uint32) {
        Cp memory c = _cps[id];
        if (!c.fin) revert NotFinal();
        return c.anchorBlocks;
    }

    function isAnchorUsable(uint64 id) external view returns (bool) {
        Cp memory c = _cps[id];
        return c.fin && (retireKind == 0 || c.height <= _lgH);
    }

    function lastGood() external view returns (uint64, uint32) {
        if (retireKind != 0) return (_lgId, _lgH);
        return (tipId, _cps[tipId].height);
    }
}

/// The work root `EntrySwitch` reads at a trigger: no voter epoch in the pilot (`latestEpoch` 0), so
/// a pause is the Safe's unratified one (at most 24 h, liftable early), as on a chain with no voters yet.
contract PilotWorkRoot is IWorkRoot {
    function latestEpoch() external pure returns (uint64) {
        return 0;
    }

    function rootOf(uint64) external pure returns (bytes32, uint256, bool) {
        return (bytes32(0), 0, false);
    }
}
