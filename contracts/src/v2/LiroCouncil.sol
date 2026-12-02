// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title LiroCouncil
/// @notice k-of-n on-chain confirmations. It can be the admin of a Liro room.
/// @dev There is no signature verification of any kind: an owner confirms by sending a transaction
///      from its own account, so the council inherits whatever protects that account (on QoreChain,
///      an EVM write needs a window that only an ML-DSA-signed native transaction can open).
///      The contract holds no value and cannot receive any: there is no `payable` function, no
///      `receive` and no `fallback`, and `execute` always sends zero value.
///      `execute` makes the only external call in the contract. State is updated before it, and a
///      lock closes the re-entry path.
///
///      A proposal is a call `target.call(data)`. Owners and the threshold change only through the
///      council itself (a proposal whose target is this contract).
///
///      Timing. `delay` runs from the moment the proposal REACHES its quorum (`quorumAt`), not from the
///      moment it was made, so a group that waits out a delay and then confirms last gets no shortcut:
///      the other owners and any outside watcher (a room guardian, for instance) see the complete,
///      runnable proposal for `delay` seconds before it can run. Reaching the quorum, or dropping below
///      it, is recorded when someone touches the proposal (`propose`, `confirm`, `revokeConfirmation`
///      or `queue`); a quorum that appears without a touch, for example because the threshold was
///      lowered, has to be recorded with `queue` before a proposal with a nonzero `delay` can run.
///      `PROPOSAL_TTL` counts from the creation of the proposal: one that has not run in time expires,
///      so an old, forgotten proposal can never be run after the owner set has changed, and a proposal
///      whose quorum is reached so late that `quorumAt + delay` falls after its expiry can never run
///      (`runnableFrom` says when, or 0). `delay` and `threshold` are read when `execute` runs, so
///      changing either applies to proposals that are already open, with one exception: lowering the
///      threshold makes every proposal created at or before that moment stale (`Stale`), so a proposal
///      that one owner opened and the others ignored cannot be revived by a later, legitimate lowering.
///      It has to be proposed again; `confirm`, `queue` and `execute` refuse a stale proposal with `Stale`, and a
///      proposal made in the very second of a lowering is stale too, so it is made again a block later. A quorum timestamp can stay stale-high when a quorum is lost and
///      regained without anyone touching the proposal: the delay is then counted from the older moment.
///      This is accepted; call `queue` to refresh it.
///
///      Only confirmations from the CURRENT owners count. A confirmation is tied to the era in which
///      its owner was added; an owner who is removed and later added again starts with no confirmations.
///      Only an owner can run `execute`. `cancel` is for the proposer and works only while the proposer
///      is still an owner. There is deliberately no veto by other owners: it would let one compromised
///      owner block the council for ever. Room safety does not depend on the council's liveness,
///      because a room's guardians pause and revoke on their own.
///
///      Owner accounts. An owner is an ordinary account: it should open EVM windows scoped to this
///      council's address only, and short. A quantum attacker who holds an owner's classical key can
///      still confirm inside a window that is already open, so a window is a risk for as long as it lives.
contract LiroCouncil {
    /// @notice The most owners a council can have. It bounds the loops below.
    uint256 public constant MAX_OWNERS = 16;
    /// @notice A proposal that has not run this many seconds after it was made can no longer run.
    uint64 public constant PROPOSAL_TTL = 14 days;
    /// @notice The largest value `delay` can take. It is well under `PROPOSAL_TTL`, so a proposal can always run
    ///         inside its lifetime (a longer delay would make every proposal expire before it could run).
    uint64 public constant MAX_DELAY = 7 days;

    struct Proposal {
        address proposer;
        uint64 createdAt;
        bool executed;
        bool cancelled;
        uint64 quorumAt; // 0 = not at quorum when last touched
        address target;
        bytes data;
    }

    address[] private _owners;
    mapping(address => bool) public isOwner;
    uint256 public threshold;
    uint64 public delay;
    /// @notice The last time the threshold was lowered; a proposal created at or before it cannot run.
    uint64 public lastLoweredAt;
    uint256 public proposalCount;
    mapping(uint256 id => Proposal) private _proposals;
    /// @dev era in which each owner confirmed; counts only if it equals the owner's current era
    mapping(uint256 id => mapping(address owner => uint256)) private _confirmedEra;
    mapping(address owner => uint256) private _era; // 0 = not an owner
    uint256 private _eraCounter;
    bool private _locked;

    event Proposed(uint256 indexed id, address indexed proposer, address indexed target, bytes data);
    event Confirmed(uint256 indexed id, address indexed owner);
    event ConfirmationRevoked(uint256 indexed id, address indexed owner);
    event Executed(uint256 indexed id, address indexed executor);
    event Cancelled(uint256 indexed id);
    event QuorumReached(uint256 indexed id, uint64 at);
    event QuorumLost(uint256 indexed id);
    event OwnerAdded(address indexed owner);
    event OwnerRemoved(address indexed owner);
    event ThresholdChanged(uint256 threshold);
    event DelayChanged(uint64 delay);

    error NotOwner();
    error NotSelf();
    error NotProposer();
    error BadOwner();
    error BadThreshold();
    error BadDelay();
    error BadTarget();
    error UnknownProposal();
    error AlreadyConfirmed();
    error NotConfirmed();
    error AlreadyDone();
    error Expired();
    error NotReady();
    error NotQueued();
    error Stale();
    error NoQuorum();
    error Reentrancy();

    modifier onlyOwner() {
        if (!isOwner[msg.sender]) revert NotOwner();
        _;
    }

    modifier onlySelf() {
        if (msg.sender != address(this)) revert NotSelf();
        _;
    }

    constructor(address[] memory owners_, uint256 threshold_, uint64 delay_) {
        if (owners_.length == 0 || owners_.length > MAX_OWNERS) revert BadOwner();
        if (threshold_ == 0 || threshold_ > owners_.length) revert BadThreshold();
        if (delay_ > MAX_DELAY) revert BadDelay();
        for (uint256 i; i < owners_.length; ++i) {
            address o = owners_[i];
            if (o == address(0) || isOwner[o]) revert BadOwner();
            _add(o);
        }
        threshold = threshold_;
        delay = delay_;
        emit ThresholdChanged(threshold_);
        emit DelayChanged(delay_);
    }

    // ------------------------------------------------------------------ proposals

    /// @notice Propose `target.call(data)`. The proposer's confirmation is recorded.
    /// @dev `target` must be a contract, so a call cannot succeed silently against an empty account.
    function propose(address target, bytes calldata data) external onlyOwner returns (uint256 id) {
        if (target.code.length == 0) revert BadTarget();
        id = proposalCount++;
        Proposal storage p = _proposals[id];
        p.proposer = msg.sender;
        p.createdAt = uint64(block.timestamp);
        p.target = target;
        p.data = data;
        _confirmedEra[id][msg.sender] = _era[msg.sender];
        emit Proposed(id, msg.sender, target, data);
        emit Confirmed(id, msg.sender);
        _touch(id, p);
    }

    /// @notice Add the caller's confirmation to an open proposal. A stale proposal (opened before the last threshold decrease)
    /// is refused with `Stale`.
    function confirm(uint256 id) external onlyOwner {
        Proposal storage p = _open(id);
        if (p.createdAt <= lastLoweredAt) revert Stale();
        if (_isConfirmed(id, msg.sender)) revert AlreadyConfirmed();
        _confirmedEra[id][msg.sender] = _era[msg.sender];
        emit Confirmed(id, msg.sender);
        _touch(id, p);
    }

    /// @notice Take back the caller's confirmation from an open proposal. If that drops the proposal below its quorum the
    /// quorum time is cleared.
    function revokeConfirmation(uint256 id) external onlyOwner {
        Proposal storage p = _open(id);
        if (!_isConfirmed(id, msg.sender)) revert NotConfirmed();
        _confirmedEra[id][msg.sender] = 0;
        emit ConfirmationRevoked(id, msg.sender);
        _touch(id, p);
    }

    /// @notice Record that a proposal is at quorum now (or no longer is). Needed only when the quorum
    ///         appeared without a `confirm`, for example after the threshold was lowered.
    function queue(uint256 id) external onlyOwner {
        Proposal storage p = _open(id);
        if (p.createdAt <= lastLoweredAt) revert Stale();
        _touch(id, p);
    }

    /// @notice Withdraw a proposal. Only its proposer can, only while still an owner, and only while it is open.
    function cancel(uint256 id) external onlyOwner {
        Proposal storage p = _open(id);
        if (msg.sender != p.proposer) revert NotProposer();
        p.cancelled = true;
        emit Cancelled(id);
    }

    /// @notice Run a proposal that has a quorum of current owners, has waited out `delay` since reaching it,
    ///         and has not expired.
    /// @dev Reverts with the target's own revert data (the first 1 KiB of it) when the call fails, so error selectors
    ///      survive.
    function execute(uint256 id) external onlyOwner {
        if (_locked) revert Reentrancy();
        Proposal storage p = _open(id);
        if (p.createdAt <= lastLoweredAt) revert Stale();
        if (confirmations(id) < threshold) revert NoQuorum();
        if (delay != 0) {
            if (p.quorumAt == 0) revert NotQueued();
            // forge-lint: disable-next-line(block-timestamp)  (a delay of hours or days; seconds of skew do not matter)
            if (block.timestamp < uint256(p.quorumAt) + delay) revert NotReady();
        }
        p.executed = true;
        _locked = true;
        address to = p.target;
        bytes memory data = p.data;
        bool ok;
        // the return data of a success is never copied; the revert data of a failure is passed on up to 1 KiB
        assembly ("memory-safe") {
            ok := call(gas(), to, 0, add(data, 0x20), mload(data), 0, 0)
        }
        _locked = false;
        if (!ok) {
            assembly ("memory-safe") {
                let n := returndatasize()
                if gt(n, 1024) { n := 1024 }
                let m := mload(0x40)
                returndatacopy(m, 0, n)
                revert(m, n)
            }
        }
        emit Executed(id, msg.sender);
    }

    // ------------------------------------------------------------------ self-calls: membership and settings

    /// @notice Add an owner. Only the council itself can call it, through an executed proposal.
    function addOwner(address owner_) external onlySelf {
        if (owner_ == address(0) || isOwner[owner_] || _owners.length >= MAX_OWNERS) revert BadOwner();
        _add(owner_);
    }

    /// @dev The threshold must still be reachable afterwards.
    function removeOwner(address owner_) external onlySelf {
        if (!isOwner[owner_] || _owners.length - 1 < threshold) revert BadOwner();
        _remove(owner_);
        emit OwnerRemoved(owner_);
    }

    /// @notice Replace one owner with another in a single step; the new owner starts with no confirmations. Council only.
    function swapOwner(address oldOwner, address newOwner) external onlySelf {
        if (!isOwner[oldOwner] || newOwner == address(0) || isOwner[newOwner]) revert BadOwner();
        _remove(oldOwner);
        emit OwnerRemoved(oldOwner);
        _add(newOwner);
    }

    /// @notice Change the number of confirmations needed. Council only. Lowering it makes every proposal created at or before
    /// that moment stale.
    function changeThreshold(uint256 threshold_) external onlySelf {
        if (threshold_ == 0 || threshold_ > _owners.length) revert BadThreshold();
        if (threshold_ < threshold) lastLoweredAt = uint64(block.timestamp);
        threshold = threshold_;
        emit ThresholdChanged(threshold_);
    }

    /// @notice Change the wait between reaching the quorum and running (at most `MAX_DELAY`). Council only.
    function changeDelay(uint64 delay_) external onlySelf {
        if (delay_ > MAX_DELAY) revert BadDelay();
        delay = delay_;
        emit DelayChanged(delay_);
    }

    // ------------------------------------------------------------------ views

    /// @notice The current owners.
    function getOwners() external view returns (address[] memory) {
        return _owners;
    }

    /// @notice The number of current owners.
    function ownerCount() external view returns (uint256) {
        return _owners.length;
    }

    /// @notice A proposal's proposer, target, call data, creation time and state; `expired` once `PROPOSAL_TTL` has passed.
    function getProposal(uint256 id)
        external
        view
        returns (
            address proposer,
            address target,
            bytes memory data,
            uint64 createdAt,
            bool executed,
            bool cancelled,
            bool expired
        )
    {
        Proposal storage p = _proposals[id];
        if (p.createdAt == 0) revert UnknownProposal();
        return (
            p.proposer,
            p.target,
            p.data,
            p.createdAt,
            p.executed,
            p.cancelled,
            // forge-lint: disable-next-line(block-timestamp)  (deadlines of days; a few seconds of skew do not matter)
            block.timestamp > uint256(p.createdAt) + PROPOSAL_TTL
        );
    }

    /// @notice Whether `owner_` currently confirms the proposal (a removed owner never does).
    function isConfirmed(uint256 id, address owner_) external view returns (bool) {
        return _isConfirmed(id, owner_);
    }

    /// @notice When the proposal was last recorded as reaching its quorum, 0 if it is not at quorum.
    function quorumAtOf(uint256 id) external view returns (uint64) {
        return _proposals[id].quorumAt;
    }

    /// @notice The earliest time `execute` can succeed for this proposal if nothing else changes, or 0 when it cannot:
    ///         it is closed, stale, expired, short of its quorum, not yet recorded at quorum (needs `queue`), or its
    ///         delay would end after its expiry.
    function runnableFrom(uint256 id) external view returns (uint64) {
        Proposal storage p = _proposals[id];
        // forge-lint: disable-next-line(block-timestamp)  (deadlines of days)
        if (p.createdAt == 0 || p.executed || p.cancelled || block.timestamp > uint256(p.createdAt) + PROPOSAL_TTL) {
            return 0;
        }
        if (p.createdAt <= lastLoweredAt || confirmations(id) < threshold) return 0;
        uint256 at = block.timestamp;
        if (delay != 0) {
            if (p.quorumAt == 0) return 0;
            at = uint256(p.quorumAt) + delay;
            if (at < block.timestamp) at = block.timestamp;
        }
        if (at > uint256(p.createdAt) + PROPOSAL_TTL) return 0;
        return uint64(at);
    }

    /// @notice Confirmations from the current owners only.
    function confirmations(uint256 id) public view returns (uint256 n) {
        for (uint256 i; i < _owners.length; ++i) {
            if (_isConfirmed(id, _owners[i])) ++n;
        }
    }

    // ------------------------------------------------------------------ internal

    function _open(uint256 id) private view returns (Proposal storage p) {
        p = _proposals[id];
        if (p.createdAt == 0) revert UnknownProposal();
        if (p.executed || p.cancelled) revert AlreadyDone();
        // forge-lint: disable-next-line(block-timestamp)  (deadlines of days; a few seconds of skew do not matter)
        if (block.timestamp > uint256(p.createdAt) + PROPOSAL_TTL) revert Expired();
    }

    function _isConfirmed(uint256 id, address owner_) private view returns (bool) {
        uint256 era = _era[owner_];
        return era != 0 && _confirmedEra[id][owner_] == era;
    }

    /// @dev Record that the proposal has (or has lost) its quorum, once per transition.
    function _touch(uint256 id, Proposal storage p) private {
        bool atQuorum = confirmations(id) >= threshold;
        if (atQuorum && p.quorumAt == 0) {
            p.quorumAt = uint64(block.timestamp);
            emit QuorumReached(id, p.quorumAt);
        } else if (!atQuorum && p.quorumAt != 0) {
            p.quorumAt = 0;
            emit QuorumLost(id);
        }
    }

    function _add(address owner_) private {
        isOwner[owner_] = true;
        _era[owner_] = ++_eraCounter;
        _owners.push(owner_);
        emit OwnerAdded(owner_);
    }

    function _remove(address owner_) private {
        isOwner[owner_] = false;
        _era[owner_] = 0;
        uint256 n = _owners.length;
        for (uint256 i; i < n; ++i) {
            if (_owners[i] == owner_) {
                _owners[i] = _owners[n - 1];
                _owners.pop();
                return;
            }
        }
    }
}
