// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ILiroKeyStatus} from "./ILiroKeyStatus.sol";

/// @title LiroKeyStatus
/// @notice A raise-only "cards issued before this time are void" watermark per account, and a discoverable record
///         of key rotations. One contract per network.
/// @dev Everything acts on `msg.sender`, so an account can only change its own record. The watermark can only go
///      up, and never past five minutes from now: an attacker who holds only the account's classical key can raise
///      it (a denial of service the owner repairs by issuing a fresh card) but can never lower it to bring a revoked
///      card back. Rotation records are events only; the certificates authenticate themselves off chain.
///      The contract makes no external call and holds no value (nothing is payable). It keeps no log head: the
///      watermark is state, provable by a storage proof, not an event stream.
///
///      Storage: `watermark[account]` at base slot 0, a `uint64` in its own slot.
contract LiroKeyStatus is ILiroKeyStatus {
    uint64 internal constant MAX_FUTURE = 5 minutes;
    uint256 internal constant MAX_MANY = 256;

    mapping(address account => uint64) internal watermark; // 0

    /// @notice The contract interface version, `(2, 0)`.
    function version() external pure returns (uint16 major, uint16 minor) {
        return (2, 0);
    }

    /// @notice The most accounts `cardsNotBeforeMany` takes (256).
    function MAX_BATCH() external pure returns (uint256) {
        return MAX_MANY;
    }

    /// @notice Raise the caller's watermark to `t`. `t` must be higher than the current one and at most five minutes ahead.
    function raiseCardsNotBefore(uint64 t) external {
        // forge-lint: disable-next-line(block-timestamp)  (a window of minutes)
        if (t <= watermark[msg.sender] || t > block.timestamp + MAX_FUTURE) revert BadTimestamp();
        watermark[msg.sender] = t;
        emit CardsNotBeforeRaised(msg.sender, t);
    }

    /// @notice The watermark of `a`: cards issued before this time are void. Zero if never raised.
    function cardsNotBefore(address a) external view returns (uint64) {
        return watermark[a];
    }

    /// @notice The watermarks of up to 256 accounts, in order.
    function cardsNotBeforeMany(address[] calldata a) external view returns (uint64[] memory out) {
        uint256 n = a.length;
        if (n > MAX_MANY) revert BatchTooLarge();
        out = new uint64[](n);
        for (uint256 i; i < n; ++i) {
            out[i] = watermark[a[i]];
        }
    }

    /// @notice Announce that the caller rotated to the key with this fingerprint, with the hash of the certificate.
    function recordRotation(bytes32 newKeyFingerprint, bytes32 certHash) external {
        if (newKeyFingerprint == 0 || certHash == 0) revert EmptyField();
        emit RotationRecorded(msg.sender, newKeyFingerprint, certHash);
    }
}
