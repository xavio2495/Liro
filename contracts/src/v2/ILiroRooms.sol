// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title ILiroRooms
/// @notice Interface, events and errors of the V2 room contract. Every state change emits an event that is also
///         folded into the room's `logHead`. Errors carry no strings; clients map them by selector.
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
    /// A room was created with this admin, delay (seconds) and flags.
    event RoomCreated(bytes32 indexed roomId, address indexed admin, uint64 delay, uint32 flags);
    /// The role bits of `account` in the room are now `mask`.
    event RolesChanged(bytes32 indexed roomId, address indexed account, uint8 mask);
    /// A role addition waits for the room delay; `id` identifies it, `eta` is when it can run.
    event RoleChangeProposed(bytes32 indexed id, bytes32 indexed roomId, address account, uint8 mask, uint64 eta);
    /// A pending role addition or compromise date was withdrawn.
    event RoleChangeCancelled(bytes32 indexed id);
    /// A document got its manifest at this epoch.
    event DocumentAnchored(
        bytes32 indexed roomId, bytes32 indexed docId, uint64 epoch, bytes32 manifestHash, uint8 formatVersion
    );
    /// An admin or guardian replaced a relayed anchor at the same epoch within the confirm window.
    event DocumentSuperseded(
        bytes32 indexed roomId, bytes32 indexed docId, uint64 epoch, bytes32 manifestHash, uint8 formatVersion
    );
    /// The document is retired: no further versions, attestations or anchors.
    event DocumentRetired(bytes32 indexed roomId, bytes32 indexed docId);
    /// These leaves lost access to the document (only the leaves that were not revoked before).
    event LeavesRevoked(bytes32 indexed roomId, bytes32 indexed docId, bytes32[] leaves);
    /// A member proved a leaf of the current epoch's member tree (public-attestation rooms).
    event AccessAttested(bytes32 indexed roomId, bytes32 indexed docId, uint64 epoch, bytes32 leaf);
    /// A Merkle root over `count` receipts between `fromTs` and `toTs`.
    event ReceiptsAnchored(bytes32 indexed roomId, bytes32 root, uint32 count, uint64 fromTs, uint64 toTs);
    /// A chat channel was announced with its commitment.
    event ChannelOpened(bytes32 indexed roomId, bytes32 indexed channelId, bytes32 commitment);
    /// A channel's transcript root and message count.
    event TranscriptAnchored(bytes32 indexed roomId, bytes32 indexed channelId, bytes32 root, uint32 count);
    /// `account` is distrusted for anything it did from `since` on; `caller` is the admin or guardian who recorded it.
    event AccountCompromised(bytes32 indexed roomId, address indexed account, uint64 since, address caller);
    /// A compromise date 30 to 90 days back waits for the room delay.
    event CompromiseProposed(bytes32 indexed id, bytes32 indexed roomId, address account, uint64 since, uint64 eta);
    /// The room's writes are frozen.
    event Paused(bytes32 indexed roomId);
    /// The room's writes are open again.
    event Unpaused(bytes32 indexed roomId);
    /// A hand-over of the admin role to `next` was proposed; `eta` is the earliest acceptance.
    event AdminProposed(bytes32 indexed roomId, address indexed next, uint64 eta);
    /// `admin` took over the room.
    event AdminAccepted(bytes32 indexed roomId, address indexed admin);
    /// A proposed admin hand-over to `next` was withdrawn.
    event AdminChangeCancelled(bytes32 indexed roomId, address indexed next);
    /// The admin proposed moving the room; `eta` is the earliest execution.
    event MigrationProposed(bytes32 indexed roomId, address newContract, bytes32 newRoomId, uint64 eta);
    /// The room moved: it is read-only here from now on.
    event MigrationExecuted(bytes32 indexed roomId, address newContract, bytes32 newRoomId);
    /// A proposed migration was withdrawn.
    event MigrationCancelled(bytes32 indexed roomId, address newContract, bytes32 newRoomId);

    // ---- errors (no strings; clients map by selector)
    /// The caller lacks the role this needs, or the leaf has expired or was revoked.
    error NotAuthorized();
    /// No such room.
    error UnknownRoom();
    /// No such document in this room.
    error UnknownDocument();
    /// A room with this id already exists.
    error RoomExists();
    /// The room is paused.
    error RoomPaused();
    /// The room moved to another contract.
    error RoomMigrated();
    /// The epoch is older than the current one.
    error StaleEpoch();
    /// The epoch is not the next one (or not a valid supersede).
    error WrongEpoch();
    /// The call would change nothing.
    error NoChange();
    /// A required value is zero or empty.
    error EmptyField();
    /// Unknown flag bits, or flags that cannot go together.
    error BadFlags();
    /// The format version is not the one this contract accepts.
    error BadFormatVersion();
    /// The delay is above the 30-day maximum.
    error BadDelay();
    /// The document is retired.
    error Retired();
    /// The delay has not passed yet.
    error TimelockActive();
    /// There is nothing pending under this id.
    error NoPending();
    /// This leaf already attested for this document and epoch.
    error AlreadyAttested();
    /// The proof does not lead to the anchored member root.
    error BadProof();
    /// The room does not have the flag this needs.
    error NotEnabled();
    /// Too many items in one call.
    error BatchTooLarge();
    /// A time is outside the allowed range.
    error BadTimestamp();
    /// `prevManifestHash` is not the currently anchored manifest.
    error PrevMismatch();
    /// `docId` is not the one derived from the room and the first manifest.
    error BadDocId();

    // ---- constants
    function MAX_LEAVES_PER_CALL() external pure returns (uint256);
    function MAX_BATCH_OPS() external pure returns (uint256);
    function MAX_INITIAL_HOLDERS() external pure returns (uint256);
    function CONFIRM_WINDOW() external pure returns (uint64);
    function version() external pure returns (uint16 major, uint16 minor);

    // ---- rooms
    /// @notice Create a room (see `LiroRooms`). Initial role holders skip the delay. `roomId` derives from the chain, this contract, the sender and `salt`.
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
    /// @notice Anchor one manifest hash (new document at epoch 0, a new version at the next epoch, or a supersede).
    function anchor(AnchorOp calldata op) external;
    /// @notice Up to 64 anchors in one call, in order; one failing op reverts all.
    function anchorBatch(AnchorOp[] calldata ops) external;
    /// @notice Retire a document for good (GRANTOR, GUARDIAN or admin).
    function retireDocument(bytes32 roomId, bytes32 docId) external;
    /// @notice Revoke up to 256 member leaves for one document (GRANTOR, GUARDIAN or admin). Revocation holds for every epoch.
    function revokeLeaves(bytes32 roomId, bytes32 docId, bytes32[] calldata leaves) external;
    /// @notice A member proves its leaf in the current epoch and records that it opened the document (public-attestation rooms).
    function attestAccess(
        bytes32 roomId,
        bytes32 docId,
        uint64 epoch,
        bytes32 commit,
        uint64 expiresAt,
        uint256 index,
        bytes32[] calldata proof
    ) external;
    /// @notice The member leaf for `commit`, `expiresAt` and `account`, as the envelope format defines it.
    function memberLeaf(bytes32 commit, uint64 expiresAt, address account) external pure returns (bytes32);
    /// @notice Anchor the root of a batch of receipts.
    function anchorReceipts(bytes32 roomId, bytes32 root, uint32 count, uint64 fromTs, uint64 toTs) external;

    // ---- chat (opt-in)
    /// @notice Announce a chat channel (CHAT_EVENTS rooms).
    function openChannel(bytes32 roomId, bytes32 channelId, bytes32 commitment) external;
    /// @notice Anchor a channel's transcript root (CHAT_EVENTS rooms).
    function anchorTranscript(bytes32 roomId, bytes32 channelId, bytes32 root, uint32 count) external;

    // ---- governance
    /// @notice Add roles to an account. Applied at once in a room without a delay (returns id 0); otherwise it waits.
    /// @return id the pending id, or zero when the room has no delay and the change was applied at once
    function proposeRoles(bytes32 roomId, address account, uint8 mask) external returns (bytes32 id);
    /// @notice Apply a role addition whose delay has passed. Anyone may call.
    function executeRoles(bytes32 id) external;
    /// @notice Withdraw a pending role addition or compromise date.
    function cancelRoleChange(bytes32 id) external;
    /// @notice Remove roles at once (admin or guardian); it can never add.
    function removeRoles(bytes32 roomId, address account, uint8 mask) external;
    /// @notice Record at once (admin or guardian) that an account is distrusted from a date at most 30 days back.
    function markCompromised(bytes32 roomId, address account, uint64 since) external;
    /// @notice Admin: propose a compromise date 30 to 90 days back; it waits for the room delay.
    function proposeCompromised(bytes32 roomId, address account, uint64 since) external returns (bytes32 id);
    /// @notice Apply a proposed compromise date after its delay. Anyone may call.
    function executeCompromised(bytes32 id) external;
    /// @notice Propose a new admin.
    function proposeAdmin(bytes32 roomId, address next) external;
    /// @notice Withdraw a proposed admin change (admin or guardian).
    function cancelAdminChange(bytes32 roomId) external;
    /// @notice The proposed admin accepts after the delay.
    function acceptAdmin(bytes32 roomId) external;
    /// @notice Freeze writes (admin or guardian).
    function pause(bytes32 roomId) external;
    /// @notice Lift the freeze (admin).
    function unpause(bytes32 roomId) external;
    /// @notice Propose moving the room to another contract.
    function proposeMigration(bytes32 roomId, address newContract, bytes32 newRoomId) external;
    /// @notice Finish a proposed migration after its delay (admin).
    function executeMigration(bytes32 roomId) external;
    /// @notice Withdraw a proposed migration (admin or guardian).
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
