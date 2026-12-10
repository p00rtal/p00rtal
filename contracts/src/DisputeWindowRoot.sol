// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {IWorkRoot} from "./interfaces/IEntrySwitch.sol";

/// @title DisputeWindowRoot: the dispute-window voter root (§7.4 option (b); spec v0.11.1 item 124).
/// @notice One fixed poster posts each epoch's root of weighted identities. A root becomes final only
/// after `disputeWindow` has passed with no dispute; anyone may void a pending root by paying
/// exactly `disputeBond`, and a voided epoch never becomes final. `latestEpoch` is the latest FINAL
/// epoch, which is what `EntrySwitch` reads at a trigger.
///
/// Nothing on chain can tell a true root from a false one (the leaves are recomputed off chain from
/// public events, GOVERNANCE-v0.2 §3.8), so a dispute is a veto, not a verdict. A false root then
/// needs the poster AND every watcher to stay silent for the whole window; a griefer who vetoes
/// every root only withholds ratification, and a pause then lifts at W0, the default (§2.9). The
/// bond prices that griefing: it is burned (kept here; no function sends ETH), never paid to the
/// poster, who could otherwise earn from posting roots that get disputed.
///
/// No admin, no upgrade, no withdrawal; the poster can only post.
contract DisputeWindowRoot is IWorkRoot {
    struct Root {
        bytes32 root;
        uint256 totalWeight;
        uint64 postedAt;
        bool disputed;
        bool finalized;
    }

    address public immutable poster;
    /// Seconds a posted root stays open to a dispute (7 days on the public chains: GOVERNANCE-v0.2 §3.8).
    uint64 public immutable disputeWindow;
    /// Exact ETH a dispute pays (burned).
    uint256 public immutable disputeBond;

    /// The latest final epoch (IWorkRoot); 0 = none.
    uint64 public latestEpoch;
    /// The latest posted epoch; posts are strictly increasing.
    uint64 public latestPosted;
    mapping(uint64 => Root) internal _roots;

    event RootPosted(uint64 indexed epoch, bytes32 root, uint256 totalWeight, uint64 finalAt);
    event RootDisputed(uint64 indexed epoch, address indexed by);
    event RootFinalized(uint64 indexed epoch);

    error NotPoster();
    error BadRoot();
    error BadParams();
    error ZeroAddress();
    error NotDisputable();
    error NotFinalizable();
    error WrongBond();

    constructor(address poster_, uint64 disputeWindow_, uint256 disputeBond_) {
        if (poster_ == address(0)) revert ZeroAddress();
        if (disputeWindow_ == 0 || disputeBond_ == 0) revert BadParams();
        poster = poster_;
        disputeWindow = disputeWindow_;
        disputeBond = disputeBond_;
    }

    /// @notice Post the root of `epoch`, after every earlier post. Pending for `disputeWindow`.
    function post(uint64 epoch, bytes32 root, uint256 totalWeight) external {
        if (msg.sender != poster) revert NotPoster();
        if (epoch <= latestPosted || root == bytes32(0) || totalWeight == 0) revert BadRoot();
        latestPosted = epoch;
        uint64 now_ = uint64(block.timestamp);
        _roots[epoch] = Root(root, totalWeight, now_, false, false);
        emit RootPosted(epoch, root, totalWeight, now_ + disputeWindow);
    }

    /// @notice Void a pending root for good. Anyone, with exactly `disputeBond`, before the window ends.
    function dispute(uint64 epoch) external payable {
        Root storage r = _roots[epoch];
        if (r.postedAt == 0 || r.disputed || block.timestamp >= uint256(r.postedAt) + disputeWindow) {
            revert NotDisputable();
        }
        if (msg.value != disputeBond) revert WrongBond();
        r.disputed = true;
        emit RootDisputed(epoch, msg.sender);
    }

    /// @notice Make an undisputed root final once its window has passed. Anyone. Monotonic: a root
    /// older than the latest final one stays pending.
    function finalize(uint64 epoch) external {
        Root storage r = _roots[epoch];
        if (
            r.postedAt == 0 || r.disputed || r.finalized || epoch <= latestEpoch
                || block.timestamp < uint256(r.postedAt) + disputeWindow
        ) revert NotFinalizable();
        r.finalized = true;
        latestEpoch = epoch;
        emit RootFinalized(epoch);
    }

    function rootOf(uint64 epoch) external view returns (bytes32 root, uint256 totalWeight, bool final_) {
        Root storage r = _roots[epoch];
        return (r.root, r.totalWeight, r.finalized);
    }

    function disputed(uint64 epoch) external view returns (bool) {
        return _roots[epoch].disputed;
    }
}
