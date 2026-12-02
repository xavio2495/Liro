// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title ILiroKeyStatus
/// @notice The card watermark and the rotation record of one account. Every function acts on `msg.sender`.
interface ILiroKeyStatus {
    event CardsNotBeforeRaised(address indexed account, uint64 t);
    event RotationRecorded(address indexed account, bytes32 newKeyFingerprint, bytes32 certHash);

    error BadTimestamp();
    error EmptyField();
    error BatchTooLarge();

    function version() external pure returns (uint16 major, uint16 minor);
    function MAX_BATCH() external pure returns (uint256);
    function raiseCardsNotBefore(uint64 t) external;
    function cardsNotBefore(address a) external view returns (uint64);
    function cardsNotBeforeMany(address[] calldata a) external view returns (uint64[] memory);
    function recordRotation(bytes32 newKeyFingerprint, bytes32 certHash) external;
}
