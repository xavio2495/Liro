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
///      council itself (a proposal whose target is this contract). `delay` is the number of seconds
///      that must pass after a proposal is made before it can run, which gives every owner time to
///      read it and withdraw a confirmation. A proposal that is not executed within `PROPOSAL_TTL`
///      expires, so an old, forgotten proposal can never be run after the owner set has changed.
///      Only confirmations from the CURRENT owners count: an owner who was removed after confirming
///      no longer contributes to the quorum.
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
        address target;
        bytes data;
    }

    address[] private _owners;
    mapping(address => bool) public isOwner;
    uint256 public threshold;
    uint64 public delay;
    uint256 public proposalCount;
    mapping(uint256 id => Proposal) private _proposals;
    mapping(uint256 id => mapping(address owner => bool)) private _confirmed;
    bool private _locked;

    event Proposed(uint256 indexed id, address indexed proposer, address indexed target, bytes data);
    event Confirmed(uint256 indexed id, address indexed owner);
    event ConfirmationRevoked(uint256 indexed id, address indexed owner);
    event Executed(uint256 indexed id, address indexed executor);
    event Cancelled(uint256 indexed id);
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
            isOwner[o] = true;
            _owners.push(o);
            emit OwnerAdded(o);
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
        _confirmed[id][msg.sender] = true;
        emit Proposed(id, msg.sender, target, data);
        emit Confirmed(id, msg.sender);
    }

    function confirm(uint256 id) external onlyOwner {
        _open(id);
        if (_confirmed[id][msg.sender]) revert AlreadyConfirmed();
        _confirmed[id][msg.sender] = true;
        emit Confirmed(id, msg.sender);
    }

    function revokeConfirmation(uint256 id) external onlyOwner {
        _open(id);
        if (!_confirmed[id][msg.sender]) revert NotConfirmed();
        _confirmed[id][msg.sender] = false;
        emit ConfirmationRevoked(id, msg.sender);
    }

    /// @notice Withdraw a proposal. Only its proposer can, and only while it is still open.
    function cancel(uint256 id) external {
        Proposal storage p = _open(id);
        if (msg.sender != p.proposer) revert NotProposer();
        p.cancelled = true;
        emit Cancelled(id);
    }

    /// @notice Run a proposal that has a quorum of current owners, has waited out `delay`, and has not expired.
    /// @dev Reverts with the target's own revert data when the call fails, so error selectors survive.
    function execute(uint256 id) external onlyOwner {
        if (_locked) revert Reentrancy();
        Proposal storage p = _open(id);
        // forge-lint: disable-next-line(block-timestamp)  (deadlines of days; a few seconds of skew do not matter)
        if (block.timestamp < uint256(p.createdAt) + delay) revert NotReady();
        if (confirmations(id) < threshold) revert NoQuorum();
        p.executed = true;
        _locked = true;
        (bool ok, bytes memory ret) = p.target.call(p.data);
        _locked = false;
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 0x20), mload(ret))
            }
        }
        emit Executed(id, msg.sender);
    }

    // ------------------------------------------------------------------ self-calls: membership and settings

    function addOwner(address owner_) external onlySelf {
        if (owner_ == address(0) || isOwner[owner_] || _owners.length >= MAX_OWNERS) revert BadOwner();
        isOwner[owner_] = true;
        _owners.push(owner_);
        emit OwnerAdded(owner_);
    }

    /// @dev The threshold must still be reachable afterwards.
    function removeOwner(address owner_) external onlySelf {
        if (!isOwner[owner_] || _owners.length - 1 < threshold) revert BadOwner();
        _remove(owner_);
        emit OwnerRemoved(owner_);
    }

    function swapOwner(address oldOwner, address newOwner) external onlySelf {
        if (!isOwner[oldOwner] || newOwner == address(0) || isOwner[newOwner]) revert BadOwner();
        _remove(oldOwner);
        isOwner[newOwner] = true;
        _owners.push(newOwner);
        emit OwnerRemoved(oldOwner);
        emit OwnerAdded(newOwner);
    }

    function changeThreshold(uint256 threshold_) external onlySelf {
        if (threshold_ == 0 || threshold_ > _owners.length) revert BadThreshold();
        threshold = threshold_;
        emit ThresholdChanged(threshold_);
    }

    function changeDelay(uint64 delay_) external onlySelf {
        if (delay_ > MAX_DELAY) revert BadDelay();
        delay = delay_;
        emit DelayChanged(delay_);
    }

    // ------------------------------------------------------------------ views

    function getOwners() external view returns (address[] memory) {
        return _owners;
    }

    function ownerCount() external view returns (uint256) {
        return _owners.length;
    }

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

    function isConfirmed(uint256 id, address owner_) external view returns (bool) {
        return _confirmed[id][owner_];
    }

    /// @notice Confirmations from the current owners only.
    function confirmations(uint256 id) public view returns (uint256 n) {
        for (uint256 i; i < _owners.length; ++i) {
            if (_confirmed[id][_owners[i]]) ++n;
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

    function _remove(address owner_) private {
        isOwner[owner_] = false;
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
