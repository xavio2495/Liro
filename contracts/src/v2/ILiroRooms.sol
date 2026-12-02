// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title ILiroRooms
/// @notice Interface, events and errors of the V2 room contract (SPEC-CONTRACT-V2 sections 2 and 3).
interface ILiroRooms {
    struct AnchorOp {
        bytes32 roomId;
        bytes32 docId;
        uint64 epoch; // 0 = new document; otherwise exactly the previous epoch + 1 (or the same epoch for a supersede)
        bytes32 manifestHash;
        bytes32 prevManifestHash; // epoch >= 1: the currently anchored manifestHash (not compared on a supersede); epoch 0: zero
        uint8 formatVersion;
        bytes32 memberRoot; // stored only when the room has PUBLIC_ATTESTATION
    }

    // ---- events
    event RoomCreated(bytes32 indexed roomId, address indexed admin, uint64 delay, uint32 flags);
    event RolesChanged(bytes32 indexed roomId, address indexed account, uint8 mask);
    event RoleChangeProposed(bytes32 indexed id, bytes32 indexed roomId, address account, uint8 mask, uint64 eta);
    event RoleChangeCancelled(bytes32 indexed id);
    event DocumentAnchored(
        bytes32 indexed roomId, bytes32 indexed docId, uint64 epoch, bytes32 manifestHash, uint8 formatVersion
    );
    event DocumentSuperseded(
        bytes32 indexed roomId, bytes32 indexed docId, uint64 epoch, bytes32 manifestHash, uint8 formatVersion
    );
    event DocumentRetired(bytes32 indexed roomId, bytes32 indexed docId);
    event LeavesRevoked(bytes32 indexed roomId, bytes32 indexed docId, bytes32[] leaves);
    event AccessAttested(bytes32 indexed roomId, bytes32 indexed docId, uint64 epoch, bytes32 leaf);
    event ReceiptsAnchored(bytes32 indexed roomId, bytes32 root, uint32 count, uint64 fromTs, uint64 toTs);
    event ChannelOpened(bytes32 indexed roomId, bytes32 indexed channelId, bytes32 commitment);
    event TranscriptAnchored(bytes32 indexed roomId, bytes32 indexed channelId, bytes32 root, uint32 count);
    event AccountCompromised(bytes32 indexed roomId, address indexed account, uint64 since, address caller);
    event CompromiseProposed(bytes32 indexed id, bytes32 indexed roomId, address account, uint64 since, uint64 eta);
    event Paused(bytes32 indexed roomId);
    event Unpaused(bytes32 indexed roomId);
    event AdminProposed(bytes32 indexed roomId, address indexed next, uint64 eta);
    event AdminAccepted(bytes32 indexed roomId, address indexed admin);
    event AdminChangeCancelled(bytes32 indexed roomId, address indexed next);
    event MigrationProposed(bytes32 indexed roomId, address newContract, bytes32 newRoomId, uint64 eta);
    event MigrationExecuted(bytes32 indexed roomId, address newContract, bytes32 newRoomId);
    event MigrationCancelled(bytes32 indexed roomId, address newContract, bytes32 newRoomId);

    // ---- errors (no strings; clients map by selector)
    error NotAuthorized();
    error UnknownRoom();
    error UnknownDocument();
    error RoomExists();
    error RoomPaused();
    error RoomMigrated();
    error StaleEpoch();
    error WrongEpoch();
    error NoChange();
    error EmptyField();
    error BadFlags();
    error BadFormatVersion();
    error BadDelay();
    error Retired();
    error TimelockActive();
    error NoPending();
    error AlreadyAttested();
    error BadProof();
    error NotEnabled();
    error BatchTooLarge();
    error BadTimestamp();
    error PrevMismatch();
    error BadDocId();

    // ---- constants
    function MAX_LEAVES_PER_CALL() external pure returns (uint256);
    function MAX_BATCH_OPS() external pure returns (uint256);
    function MAX_INITIAL_HOLDERS() external pure returns (uint256);
    function CONFIRM_WINDOW() external pure returns (uint64);
    function version() external pure returns (uint16 major, uint16 minor);

    // ---- rooms
    function createRoom(
        bytes32 salt,
        address admin,
        uint64 delay,
        uint32 flags,
        address[] calldata uploaders,
        address[] calldata grantors,
        address[] calldata guardians,
        address[] calldata relayers
    ) external returns (bytes32 roomId);

    // ---- documents
    function anchor(AnchorOp calldata op) external;
    function anchorBatch(AnchorOp[] calldata ops) external;
    function retireDocument(bytes32 roomId, bytes32 docId) external;
    function revokeLeaves(bytes32 roomId, bytes32 docId, bytes32[] calldata leaves) external;
    function attestAccess(
        bytes32 roomId,
        bytes32 docId,
        uint64 epoch,
        bytes32 commit,
        uint64 expiresAt,
        uint256 index,
        bytes32[] calldata proof
    ) external;
    function memberLeaf(bytes32 commit, uint64 expiresAt, address account) external pure returns (bytes32);
    function anchorReceipts(bytes32 roomId, bytes32 root, uint32 count, uint64 fromTs, uint64 toTs) external;

    // ---- chat (opt-in)
    function openChannel(bytes32 roomId, bytes32 channelId, bytes32 commitment) external;
    function anchorTranscript(bytes32 roomId, bytes32 channelId, bytes32 root, uint32 count) external;

    // ---- governance
    /// @return id the pending id, or zero when the room has no delay and the change was applied at once
    function proposeRoles(bytes32 roomId, address account, uint8 mask) external returns (bytes32 id);
    function executeRoles(bytes32 id) external;
    function cancelRoleChange(bytes32 id) external;
    function removeRoles(bytes32 roomId, address account, uint8 mask) external;
    function markCompromised(bytes32 roomId, address account, uint64 since) external;
    function proposeCompromised(bytes32 roomId, address account, uint64 since) external returns (bytes32 id);
    function executeCompromised(bytes32 id) external;
    function proposeAdmin(bytes32 roomId, address next) external;
    function cancelAdminChange(bytes32 roomId) external;
    function acceptAdmin(bytes32 roomId) external;
    function pause(bytes32 roomId) external;
    function unpause(bytes32 roomId) external;
    function proposeMigration(bytes32 roomId, address newContract, bytes32 newRoomId) external;
    function executeMigration(bytes32 roomId) external;
    function cancelMigration(bytes32 roomId) external;

    // ---- views
    function getRoom(bytes32 roomId)
        external
        view
        returns (address admin, uint64 delay, uint32 flags, address migratedTo, bytes32 migratedRoomId);
    function roleOf(bytes32 roomId, address a) external view returns (uint8);
    function roleIntervalOf(bytes32 roomId, address a)
        external
        view
        returns (uint8 mask, uint64 grantedAt, uint64 revokedAt, uint64 compromisedSince, bool regranted);
    function getDocument(bytes32 roomId, bytes32 docId)
        external
        view
        returns (
            bytes32 manifestHash,
            uint64 epoch,
            uint8 formatVersion,
            uint8 status,
            uint64 anchoredAt,
            uint64 anchoredBlock,
            uint64 registeredAt,
            uint64 registeredBlock
        );
    function getDocuments(bytes32 roomId, bytes32[] calldata docIds)
        external
        view
        returns (bytes32[] memory manifestHashes, uint256[] memory metas, uint256[] memory registered);
    function anchorAt(bytes32 roomId, bytes32 docId, uint64 epoch)
        external
        view
        returns (bytes32 manifestHash, uint64 anchoredAt, uint64 anchoredBlock, uint8 status);
    function anchorsPage(bytes32 roomId, bytes32 docId, uint64 fromEpoch, uint64 n)
        external
        view
        returns (bytes32[] memory hashes, uint64[] memory ats, uint64[] memory blocks);
    function isRevoked(bytes32 roomId, bytes32 docId, bytes32[] calldata leaves)
        external
        view
        returns (uint64[] memory revokedAt);
    function docCount(bytes32 roomId) external view returns (uint256);
    function docsPage(bytes32 roomId, uint256 start, uint256 n) external view returns (bytes32[] memory);
    function logHeadOf(bytes32 roomId) external view returns (bytes32 head, uint64 seq);
}
