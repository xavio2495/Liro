// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ILiroRooms} from "./ILiroRooms.sol";

/// @title LiroRooms
/// @notice Singleton for many confidential-document rooms: roles, document anchors with a per-epoch
///         history, revocation markers, receipt roots, and a per-room `logHead` over every event.
/// @dev The contract stores anchors and markers, never members, uris or content. It cannot verify the
///      ML-DSA signature of a manifest; every reader does that off chain.
///      It makes no external call, holds no value (nothing is payable) and has no signature recovery.
///
///      WHAT IS PUBLIC. Everything here is public on chain: who anchored what and when, role changes, revocations and
///      the per-room event log. In a room with PUBLIC_ATTESTATION, `attestAccess` publishes the member's commitment,
///      the leaf's expiry and the caller's address, so who opened a document is public for every member who attests.
///      Revocation records the leaf, not the person, and does not take back anything a member already decrypted.
///
///      STORAGE IS A PUBLIC INTERFACE. the light client (lightproof) reads these slots with storage proofs, so the
///      declaration order and the packing below are fixed and pinned by tests.
///      All bit positions count from the least significant bit.
///
///      Room word `s1[roomId]`: admin 0..159 | flags 160..175 | docCount 176..207 | logSeq 208..255.
///      Document `docMeta`: epoch 0..63 | anchoredAt 64..127 | anchoredBlock 128..191 | formatVersion 192..199 | status 200..207.
///      Role word `roles[roomId][account]`: mask 0..7 | uploaderGrantedAt 8..71 | uploaderRevokedAt 72..135 |
///      compromisedSince 136..199 | regranted 200 (bit). The two UPLOADER times say when the UPLOADER role took effect and
///      ended; changes to the other roles never touch them.
///      `histTime[roomId][docId][e / 2]`: two 128-bit entries, entry `e % 2` at bit `(e % 2) * 128`, each with
///      `anchoredAt` in its low 64 bits and `anchoredBlock` in its high 64 bits.
contract LiroRooms is ILiroRooms {
    // ------------------------------------------------------------------ constants

    uint8 internal constant UPLOADER = 1;
    uint8 internal constant GRANTOR = 2;
    uint8 internal constant GUARDIAN = 4;
    uint8 internal constant RELAYER = 8;
    uint8 internal constant ROLE_MASK = 15;

    uint256 internal constant PUBLIC_ROSTER = 1;
    uint256 internal constant PUBLIC_ATTESTATION = 2;
    uint256 internal constant CHAT_EVENTS = 4;
    uint256 internal constant RECEIPTS_REQUIRED = 8;
    uint256 internal constant ADMIN_CONFIRM = 16;
    uint256 internal constant ANON_DROP = 32;
    uint256 internal constant TEAM_EDIT = 64;
    uint256 internal constant USER_FLAGS = 127;
    uint256 internal constant MIGRATED = 1 << 14;
    uint256 internal constant PAUSED = 1 << 15;

    uint256 internal constant ST_ACTIVE = 1;
    uint256 internal constant ST_RETIRED = 2;
    uint256 internal constant ST_RELAYED = 0x10;

    uint8 internal constant FORMAT_VERSION = 2;
    uint64 internal constant CONFIRM_WINDOW_SECONDS = 600;
    uint64 internal constant MAX_ROOM_DELAY = 30 days;
    uint64 internal constant IMMEDIATE_WINDOW = 30 days;
    uint64 internal constant MAX_BACKDATE = 90 days;
    uint64 internal constant MAX_FUTURE_SKEW = 5 minutes;
    uint256 internal constant MAX_PROOF_DEPTH = 32;
    uint256 internal constant MAX_PAGE = 256;
    uint256 internal constant MAX_HISTORY_PAGE = 64;
    bytes32 internal constant DOC_ID_DOMAIN = keccak256("liro/v2/doc-id");
    uint256 private constant MASK64 = type(uint64).max;
    uint256 private constant REGRANTED = uint256(1) << 200;
    uint256 private constant LOW_208 = (uint256(1) << 208) - 1;
    uint256 private constant LOW_176 = (uint256(1) << 176) - 1;

    // ------------------------------------------------------------------ storage (this order is fixed)

    mapping(bytes32 roomId => uint256) internal s1; // 0
    mapping(bytes32 roomId => bytes32) internal head; // 1
    mapping(bytes32 roomId => uint64) internal delayOf; // 2: written only when nonzero
    mapping(bytes32 roomId => uint256) internal adminNext; // 3: pendingAdmin 0..159 | eta 160..223
    mapping(bytes32 roomId => Migrate) internal migrate; // 4
    mapping(bytes32 roomId => mapping(address account => uint256)) internal roles; // 5
    mapping(bytes32 id => Pending) internal pending; // 6
    mapping(bytes32 roomId => mapping(bytes32 docId => mapping(uint64 epoch => bytes32))) internal hist; // 7
    mapping(bytes32 roomId => mapping(bytes32 docId => uint256)) internal docMeta; // 8
    mapping(bytes32 roomId => mapping(bytes32 docId => mapping(uint64 pair => uint256))) internal histTime; // 9
    mapping(bytes32 roomId => mapping(uint256 index => bytes32)) internal docAt; // 10
    mapping(bytes32 roomId => mapping(bytes32 docId => mapping(bytes32 leaf => uint64))) internal revokedAt; // 11
    mapping(bytes32 roomId => mapping(bytes32 docId => bytes32)) internal memberRoot; // 12
    mapping(bytes32 roomId => mapping(bytes32 docId => mapping(uint64 epoch => mapping(bytes32 leaf => bool)))) internal
        attested; // 13
    uint256 internal roleNonce; // 14
    mapping(bytes32 id => uint256) internal pendingSince; // 15: since 0..63 | proposer 64..223 (a compromise record)

    struct Migrate {
        uint256 target; // newContract 0..159 | eta 160..223
        bytes32 newRoomId;
    }

    struct Pending {
        bytes32 roomId;
        uint256 data; // account 0..159 | mask 160..167 | eta 168..231
    }

    // ------------------------------------------------------------------ constants as views

    /// @notice The most leaves one `revokeLeaves` call takes (256).
    function MAX_LEAVES_PER_CALL() external pure returns (uint256) {
        return 256;
    }

    /// @notice The most operations one `anchorBatch` call takes (64).
    function MAX_BATCH_OPS() external pure returns (uint256) {
        return 64;
    }

    /// @notice The most initial holders of each role that `createRoom` takes (16).
    function MAX_INITIAL_HOLDERS() external pure returns (uint256) {
        return 16;
    }

    /// @notice Seconds within which an admin may supersede a RELAYED anchor in a room that asks for admin
    ///         confirmation (600).
    function CONFIRM_WINDOW() external pure returns (uint64) {
        return CONFIRM_WINDOW_SECONDS;
    }

    /// @notice The contract interface version, `(2, 0)`.
    function version() external pure returns (uint16 major, uint16 minor) {
        return (2, 0);
    }

    // ------------------------------------------------------------------ rooms

    /// @notice Create a room. `roomId = keccak256(abi.encode(chainid, this, msg.sender, salt))`, so another
    ///         sender cannot take an id you mean to use. Initial role holders do not wait for the timelock.
    function createRoom(
        bytes32 salt,
        address admin,
        uint64 delay,
        uint32 flags,
        address[] calldata uploaders,
        address[] calldata grantors,
        address[] calldata guardians,
        address[] calldata relayers
    ) external returns (bytes32 roomId) {
        roomId = keccak256(abi.encode(block.chainid, address(this), msg.sender, salt));
        if (s1[roomId] != 0) revert RoomExists();
        if (admin == address(0)) revert EmptyField();
        // unknown bits, and a drop room that starts with an uploader, are refused; the flags never change afterwards
        // except PAUSED and MIGRATED (TEAM_EDIT is fixed here too; it has no setter)
        if (uint256(flags) & ~USER_FLAGS != 0 || (uint256(flags) & ANON_DROP != 0 && uploaders.length != 0)) {
            revert BadFlags();
        }
        if (delay > MAX_ROOM_DELAY) revert BadDelay();
        if (delay != 0) delayOf[roomId] = delay;

        Log memory lg;
        _push(lg, RoomCreated.selector, keccak256(abi.encode(roomId, admin, delay, flags)));
        emit RoomCreated(roomId, admin, delay, flags);
        _initialRoles(roomId, uploaders, UPLOADER, lg);
        _initialRoles(roomId, grantors, GRANTOR, lg);
        _initialRoles(roomId, guardians, GUARDIAN, lg);
        _initialRoles(roomId, relayers, RELAYER, lg);

        head[roomId] = lg.head;
        s1[roomId] = uint256(uint160(admin)) | (uint256(flags) << 160) | (lg.seq << 208);
    }

    // ------------------------------------------------------------------ documents

    /// @notice Anchor a manifest hash for a document. The order of checks is described on `_anchor`.
    function anchor(AnchorOp calldata op) external {
        _anchor(op);
    }

    /// @notice Same checks as `anchor` for every op; one failing op reverts the whole batch.
    function anchorBatch(AnchorOp[] calldata ops) external {
        uint256 n = ops.length;
        if (n == 0) revert EmptyField();
        if (n > 64) revert BatchTooLarge();
        for (uint256 i; i < n; ++i) {
            _anchor(ops[i]);
        }
    }

    /// @dev One anchor, in this order: the room exists and is neither migrated nor paused; the caller may anchor
    /// (UPLOADER or RELAYER, or the admin or a guardian for a supersede in a room that asks for admin confirmation);
    /// the fields are well formed; then the document-specific rules: epoch 0 registers a new document under
    /// `docId = keccak256(DOC_ID_DOMAIN, roomId, manifestHash)`; epoch >= 1 compare-and-swaps on `prevManifestHash`;
    /// re-anchoring the same manifest is `NoChange`; a retired document refuses everything.
    function _anchor(AnchorOp calldata op) internal {
        bytes32 roomId = op.roomId;
        bytes32 docId = op.docId;
        uint256 w = s1[roomId];
        address adminAddr = address(uint160(w));
        if (adminAddr == address(0)) revert UnknownRoom();
        uint256 flags = (w >> 160) & 0xffff;
        if (flags & MIGRATED != 0) revert RoomMigrated();
        if (flags & PAUSED != 0) revert RoomPaused();

        uint8 role = _role(roomId, msg.sender);
        bool plain = role & (UPLOADER | RELAYER) != 0;
        bool policy = flags & ADMIN_CONFIRM != 0;
        // Policy (ii): the admin or a guardian may call, but only for the supersede path below.
        if (!plain && !(policy && (msg.sender == adminAddr || role & GUARDIAN != 0))) revert NotAuthorized();

        if (op.manifestHash == 0 || docId == 0) revert EmptyField();
        if (op.formatVersion != FORMAT_VERSION) revert BadFormatVersion();

        uint256 m = docMeta[roomId][docId];
        if (m != 0 && (m >> 200) & 0xf == ST_RETIRED) revert Retired();

        uint64 epoch = op.epoch;
        uint256 relayedBit = (policy && role & UPLOADER == 0 && role & RELAYER != 0) ? ST_RELAYED : 0;
        bool isNew;
        bool superseded;

        if (epoch == 0) {
            if (!plain) revert NotAuthorized();
            if (m != 0) revert WrongEpoch();
            if (op.prevManifestHash != 0) revert PrevMismatch();
            if (docId != keccak256(abi.encode(DOC_ID_DOMAIN, roomId, op.manifestHash))) revert BadDocId();
            hist[roomId][docId][0] = op.manifestHash;
            docMeta[roomId][docId] = _meta(0, op.formatVersion, ST_ACTIVE | relayedBit);
            isNew = true;
        } else {
            if (m == 0) revert UnknownDocument();
            uint64 cur = uint64(m);
            if (epoch < cur) revert StaleEpoch();
            if (epoch > cur + 1) revert WrongEpoch();
            bytes32 stored = hist[roomId][docId][cur];
            if (epoch == cur) {
                // The supersede of policy (ii): only the admin or a guardian, only a RELAYED anchor, only inside the window.
                // forge-lint: disable-next-line(block-timestamp)  (a window of minutes)
                if (
                    !policy || (m >> 200) & ST_RELAYED == 0 || !(msg.sender == adminAddr || role & GUARDIAN != 0)
                        || block.timestamp > uint64(m >> 64) + CONFIRM_WINDOW_SECONDS
                ) revert StaleEpoch();
                if (op.manifestHash == stored) revert NoChange();
                hist[roomId][docId][cur] = op.manifestHash;
                docMeta[roomId][docId] = _meta(cur, op.formatVersion, ST_ACTIVE);
                superseded = true;
            } else {
                if (!plain) revert NotAuthorized();
                if (op.prevManifestHash != stored) revert PrevMismatch();
                if (op.manifestHash == stored) revert NoChange();
                // keep the time and block that epoch `cur` recorded in its own anchor
                uint256 entry = (m >> 64) & type(uint128).max;
                if (cur % 2 == 0) {
                    histTime[roomId][docId][cur / 2] = entry;
                } else {
                    histTime[roomId][docId][cur / 2] |= entry << 128;
                }
                hist[roomId][docId][epoch] = op.manifestHash;
                docMeta[roomId][docId] = _meta(epoch, op.formatVersion, ST_ACTIVE | relayedBit);
            }
        }

        if (flags & PUBLIC_ATTESTATION != 0) {
            if (op.memberRoot == 0) revert EmptyField();
            memberRoot[roomId][docId] = op.memberRoot;
        }

        uint256 count = uint32(w >> 176);
        if (isNew) {
            docAt[roomId][count] = docId;
            ++count;
        }
        bytes32 fields = keccak256(abi.encode(roomId, docId, epoch, op.manifestHash, op.formatVersion));
        bytes32 topic;
        if (superseded) {
            topic = DocumentSuperseded.selector;
            emit DocumentSuperseded(roomId, docId, epoch, op.manifestHash, op.formatVersion);
        } else {
            topic = DocumentAnchored.selector;
            emit DocumentAnchored(roomId, docId, epoch, op.manifestHash, op.formatVersion);
        }
        _commit(roomId, w, count, topic, fields);
    }

    /// @notice Mark a document RETIRED (terminal). It stays enumerable and its history stays readable.
    function retireDocument(bytes32 roomId, bytes32 docId) external {
        uint256 w = s1[roomId];
        address adminAddr = address(uint160(w));
        if (adminAddr == address(0)) revert UnknownRoom();
        if (msg.sender != adminAddr && _role(roomId, msg.sender) & GRANTOR == 0) revert NotAuthorized();
        uint256 m = docMeta[roomId][docId];
        if (m == 0) revert UnknownDocument();
        if ((m >> 200) & 0xf == ST_RETIRED) revert Retired();
        docMeta[roomId][docId] = (m & ~(uint256(0xff) << 200)) | (ST_RETIRED << 200);
        emit DocumentRetired(roomId, docId);
        _commit(roomId, w, uint32(w >> 176), DocumentRetired.selector, keccak256(abi.encode(roomId, docId)));
    }

    /// @notice Revoke leaves of a document, whether or not the document is anchored yet. Never blocked by
    ///         pause or migration. A leaf that is already revoked is skipped and not emitted again.
    function revokeLeaves(bytes32 roomId, bytes32 docId, bytes32[] calldata leaves) external {
        uint256 w = s1[roomId];
        address adminAddr = address(uint160(w));
        if (adminAddr == address(0)) revert UnknownRoom();
        if (msg.sender != adminAddr && _role(roomId, msg.sender) & (GRANTOR | GUARDIAN) == 0) revert NotAuthorized();
        uint256 n = leaves.length;
        if (n > 256) revert BatchTooLarge();

        bytes32[] memory fresh = new bytes32[](n);
        uint256 k;
        uint64 nowTs = uint64(block.timestamp);
        for (uint256 i; i < n; ++i) {
            bytes32 leaf = leaves[i];
            if (leaf == 0) revert EmptyField();
            if (revokedAt[roomId][docId][leaf] == 0) {
                revokedAt[roomId][docId][leaf] = nowTs;
                fresh[k++] = leaf;
            }
        }
        if (k == 0) revert NoChange();
        assembly ("memory-safe") {
            mstore(fresh, k)
        }
        emit LeavesRevoked(roomId, docId, fresh);
        _commit(roomId, w, uint32(w >> 176), LeavesRevoked.selector, keccak256(abi.encode(roomId, docId, fresh)));
    }

    /// @notice A member proves its leaf in the CURRENT epoch's member tree and records that it opened the document.
    ///         Public-attestation rooms only. The leaf is rebuilt from the caller's own account, so a proof taken
    ///         from someone else's public leaf cannot be replayed: attesting says "this account opened it".
    /// @dev    leaf = keccak256(0x00 || "liro/v2/leaf" || uint8(1) || commit || uint64(expiresAt) || msg.sender)
    ///         (member leaves only; the envelope spec defines `commit`, which is salted and never published).
    ///         The anchored `memberRoot` is `keccak256(uint8 depth || treeRoot)`: the builder commits to the depth of
    ///         the tree, and the proof is hashed up and wrapped with its own length, so only a proof of exactly that
    ///         depth verifies and a node inside the tree cannot pass for a leaf. A leaf whose `expiresAt` has passed,
    ///         a leaf that was revoked, a retired document, and an epoch that is not the current one are refused.
    /// @param index position of the leaf in the sorted, perfect tree; bit i says whether the sibling at level i is
    ///        on the right. The node rule is keccak256(0x01 || left || right) (the envelope format).
    function attestAccess(
        bytes32 roomId,
        bytes32 docId,
        uint64 epoch,
        bytes32 commit,
        uint64 expiresAt,
        uint256 index,
        bytes32[] calldata proof
    ) external {
        uint256 w = s1[roomId];
        if (address(uint160(w)) == address(0)) revert UnknownRoom();
        if (((w >> 160) & PUBLIC_ATTESTATION) == 0) revert NotEnabled();
        uint256 m = docMeta[roomId][docId];
        if (m == 0) revert UnknownDocument();
        if ((m >> 200) & 0xf == ST_RETIRED) revert Retired();
        if (epoch != uint64(m)) revert WrongEpoch();
        // forge-lint: disable-next-line(block-timestamp)  (a membership date in days)
        if (expiresAt != 0 && block.timestamp > expiresAt) revert NotAuthorized();
        bytes32 leaf = memberLeaf(commit, expiresAt, msg.sender);
        if (attested[roomId][docId][epoch][leaf]) revert AlreadyAttested();
        if (revokedAt[roomId][docId][leaf] != 0) revert NotAuthorized();
        if (proof.length > MAX_PROOF_DEPTH || index >> proof.length != 0) revert BadProof();

        bytes32 h = leaf;
        for (uint256 i; i < proof.length; ++i) {
            h = (index >> i) & 1 == 0
                ? keccak256(abi.encodePacked(bytes1(0x01), h, proof[i]))
                : keccak256(abi.encodePacked(bytes1(0x01), proof[i], h));
        }
        if (keccak256(abi.encodePacked(uint8(proof.length), h)) != memberRoot[roomId][docId]) revert BadProof();

        attested[roomId][docId][epoch][leaf] = true;
        emit AccessAttested(roomId, docId, epoch, leaf);
        _commit(roomId, w, uint32(w >> 176), AccessAttested.selector, keccak256(abi.encode(roomId, docId, epoch, leaf)));
    }

    /// @notice The leaf of a member in the member tree (the envelope format: kind 1, a member).
    function memberLeaf(bytes32 commit, uint64 expiresAt, address account) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(uint8(0), "liro/v2/leaf", uint8(1), commit, expiresAt, account));
    }

    /// @notice Anchor the Merkle root of a batch of signed access receipts (GRANTOR, UPLOADER or RELAYER).
    /// @dev The private way to prove access in a room with a hidden roster. Only the room (indexed), the root, the
    ///      number of receipts and the time window are published: no member address, no leaf, no document id. The
    ///      transaction sender is public, but it is the grantor, uploader or relayer that sends the batch, never a
    ///      member. The count and the window do reveal how many receipts a period had. Unlike `attestAccess`, nothing
    ///      here ties an event to a member.
    function anchorReceipts(bytes32 roomId, bytes32 root, uint32 count, uint64 fromTs, uint64 toTs) external {
        uint256 w = _live(roomId);
        if (_role(roomId, msg.sender) & (GRANTOR | UPLOADER | RELAYER) == 0) revert NotAuthorized();
        if (root == 0 || count == 0) revert EmptyField();
        // forge-lint: disable-next-line(block-timestamp)  (a window of minutes)
        if (fromTs > toTs || toTs > block.timestamp + MAX_FUTURE_SKEW) revert BadTimestamp();
        emit ReceiptsAnchored(roomId, root, count, fromTs, toTs);
        _commit(
            roomId,
            w,
            uint32(w >> 176),
            ReceiptsAnchored.selector,
            keccak256(abi.encode(roomId, root, count, fromTs, toTs))
        );
    }

    // ------------------------------------------------------------------ chat (opt-in)

    /// @notice Announce a chat channel of the room (opt-in: the room needs CHAT_EVENTS). UPLOADER or GRANTOR only.
    /// `commitment` is opaque to the contract.
    function openChannel(bytes32 roomId, bytes32 channelId, bytes32 commitment) external {
        uint256 w = _chatGate(roomId);
        if (channelId == 0 || commitment == 0) revert EmptyField();
        emit ChannelOpened(roomId, channelId, commitment);
        _commit(
            roomId, w, uint32(w >> 176), ChannelOpened.selector, keccak256(abi.encode(roomId, channelId, commitment))
        );
    }

    /// @notice Anchor the Merkle root of a channel's transcript with its message count (CHAT_EVENTS rooms; UPLOADER or
    /// GRANTOR). The messages themselves never reach the chain.
    function anchorTranscript(bytes32 roomId, bytes32 channelId, bytes32 root, uint32 count) external {
        uint256 w = _chatGate(roomId);
        if (channelId == 0 || root == 0 || count == 0) revert EmptyField();
        emit TranscriptAnchored(roomId, channelId, root, count);
        _commit(
            roomId,
            w,
            uint32(w >> 176),
            TranscriptAnchored.selector,
            keccak256(abi.encode(roomId, channelId, root, count))
        );
    }

    // ------------------------------------------------------------------ governance

    /// @notice Give `account` the roles in `mask`. A room with a delay records a proposal that `executeRoles` applies
    ///         `delay` seconds from now and returns its id; a room without a delay applies it at once and returns zero.
    function proposeRoles(bytes32 roomId, address account, uint8 mask) external returns (bytes32 id) {
        uint256 w = s1[roomId];
        address adminAddr = address(uint160(w));
        if (adminAddr == address(0)) revert UnknownRoom();
        if (msg.sender != adminAddr) revert NotAuthorized();
        if ((w >> 160) & PAUSED != 0) revert RoomPaused();
        if (account == address(0) || mask == 0 || mask & ~ROLE_MASK != 0) revert EmptyField();
        if (mask & UPLOADER != 0 && (w >> 160) & ANON_DROP != 0) revert BadFlags();
        if (_role(roomId, account) & mask == mask) revert NoChange();

        uint64 delay = delayOf[roomId];
        if (delay == 0) {
            // a room without a delay applies the change in this call; the returned id is zero (nothing is pending)
            uint8 newMask = _addRoles(roomId, account, mask);
            emit RolesChanged(roomId, account, newMask);
            _commit(roomId, w, uint32(w >> 176), RolesChanged.selector, keccak256(abi.encode(roomId, account, newMask)));
            return bytes32(0);
        }
        uint64 eta = uint64(block.timestamp) + delay;
        id = keccak256(abi.encode(roomId, account, mask, ++roleNonce));
        pending[id] = Pending(roomId, uint256(uint160(account)) | (uint256(mask) << 160) | (uint256(eta) << 168));
        emit RoleChangeProposed(id, roomId, account, mask, eta);
        _commit(
            roomId,
            w,
            uint32(w >> 176),
            RoleChangeProposed.selector,
            keccak256(abi.encode(id, roomId, account, mask, eta))
        );
    }

    /// @notice Apply a proposed role change once its time has come. Anyone may call it; a paused room refuses it.
    function executeRoles(bytes32 id) external {
        Pending memory p = pending[id];
        if (p.roomId == 0 || uint8(p.data >> 160) == 0) revert NoPending();
        uint256 w = _live(p.roomId);
        if (block.timestamp < uint64(p.data >> 168)) revert TimelockActive();
        address account = address(uint160(p.data));
        uint8 mask = uint8(p.data >> 160);
        delete pending[id];
        uint8 newMask = _addRoles(p.roomId, account, mask);
        emit RolesChanged(p.roomId, account, newMask);
        _commit(p.roomId, w, uint32(w >> 176), RolesChanged.selector, keccak256(abi.encode(p.roomId, account, newMask)));
    }

    /// @notice Withdraw a pending role addition or compromise date (admin or guardian). A guardian cannot cancel a
    ///         compromise date that names that guardian itself.
    function cancelRoleChange(bytes32 id) external {
        Pending memory p = pending[id];
        if (p.roomId == 0) revert NoPending();
        uint256 w = s1[p.roomId];
        if (msg.sender != address(uint160(w))) {
            if (_role(p.roomId, msg.sender) & GUARDIAN == 0) revert NotAuthorized();
            // mask 0 marks a compromise record; its subject may not cancel it (the other guardians may, as a check on
            // an admin key that proposes a date against an honest uploader)
            if (uint8(p.data >> 160) == 0 && address(uint160(p.data)) == msg.sender) revert NotAuthorized();
        }
        delete pending[id];
        delete pendingSince[id];
        emit RoleChangeCancelled(id);
        _commit(p.roomId, w, uint32(w >> 176), RoleChangeCancelled.selector, keccak256(abi.encode(id)));
    }

    /// @notice Remove roles at once (admin or guardian). It can never add.
    function removeRoles(bytes32 roomId, address account, uint8 mask) external {
        uint256 w = s1[roomId];
        address adminAddr = address(uint160(w));
        if (adminAddr == address(0)) revert UnknownRoom();
        if (msg.sender != adminAddr && _role(roomId, msg.sender) & GUARDIAN == 0) revert NotAuthorized();
        if (mask == 0 || mask & ~ROLE_MASK != 0) revert EmptyField();
        if (_role(roomId, account) & mask == 0) revert NoChange();
        uint8 newMask = _dropRoles(roomId, account, mask);
        emit RolesChanged(roomId, account, newMask);
        _commit(roomId, w, uint32(w >> 176), RolesChanged.selector, keccak256(abi.encode(roomId, account, newMask)));
    }

    /// @notice Record that `account` must be distrusted for everything it did from `since` on. Immediate, by the admin
    ///         or a guardian, for a date at most 30 days back. It does not change the account's roles (use
    ///         `removeRoles` for that). It can only set the date or lower it, never move it later, so a distrust that
    ///         was recorded cannot be softened. A date between 30 and 90 days back needs `proposeCompromised`.
    ///         The date is permanent: a marked address that is granted UPLOADER again stays unauthorised for anything
    ///         anchored at or after `since`, so give the replacement key a new address. An account that never held a
    ///         role (or whose whole role word is zero) is refused with `NoChange`. Pending proposals survive an admin
    ///         handover; the new admin cancels the old admin's if it does not want them.
    function markCompromised(bytes32 roomId, address account, uint64 since) external {
        uint256 w = s1[roomId];
        address adminAddr = address(uint160(w));
        if (adminAddr == address(0)) revert UnknownRoom();
        if (msg.sender != adminAddr && _role(roomId, msg.sender) & GUARDIAN == 0) revert NotAuthorized();
        // forge-lint: disable-next-line(block-timestamp)  (a bound of days)
        if (since == 0 || since > block.timestamp || since + IMMEDIATE_WINDOW < block.timestamp) revert BadTimestamp();
        _setCompromised(roomId, w, account, since, msg.sender);
    }

    /// @notice The admin's route to a date 30 to 90 days back; it waits for the room's delay like a role addition.
    function proposeCompromised(bytes32 roomId, address account, uint64 since) external returns (bytes32 id) {
        uint256 w = s1[roomId];
        address adminAddr = address(uint160(w));
        if (adminAddr == address(0)) revert UnknownRoom();
        if (msg.sender != adminAddr) revert NotAuthorized();
        // forge-lint: disable-next-line(block-timestamp)  (a bound of days)
        if (since + IMMEDIATE_WINDOW >= block.timestamp || since + MAX_BACKDATE < block.timestamp) {
            revert BadTimestamp();
        }
        if (roles[roomId][account] == 0) revert NoChange();
        uint64 eta = uint64(block.timestamp) + delayOf[roomId];
        id = keccak256(abi.encode(roomId, account, since, ++roleNonce));
        pending[id] = Pending(roomId, uint256(uint160(account)) | (uint256(eta) << 168)); // mask 0 = a compromise record
        pendingSince[id] = uint256(since) | (uint256(uint160(msg.sender)) << 64);
        emit CompromiseProposed(id, roomId, account, since, eta);
        _commit(
            roomId,
            w,
            uint32(w >> 176),
            CompromiseProposed.selector,
            keccak256(abi.encode(id, roomId, account, since, eta))
        );
    }

    /// @notice Apply a proposed compromise date once its time has come. Anyone may call it.
    function executeCompromised(bytes32 id) external {
        Pending memory p = pending[id];
        if (p.roomId == 0 || uint8(p.data >> 160) != 0) revert NoPending();
        uint256 w = s1[p.roomId];
        // forge-lint: disable-next-line(block-timestamp)  (a delay of hours or days)
        if (block.timestamp < uint64(p.data >> 168)) revert TimelockActive();
        uint256 rec = pendingSince[id];
        delete pending[id];
        delete pendingSince[id];
        // the event names the admin who proposed it, not whoever happened to execute it
        _setCompromised(p.roomId, w, address(uint160(p.data)), uint64(rec), address(uint160(rec >> 64)));
    }

    /// @dev Record `since` for `account` if it is earlier than the date already recorded. `caller` is whoever the event
    /// should name: the executor for an immediate mark, the proposing admin for a timelocked one.
    function _setCompromised(bytes32 roomId, uint256 w, address account, uint64 since, address caller) private {
        uint256 r = roles[roomId][account];
        if (r == 0) revert NoChange(); // the account never held a role here
        uint64 old = uint64(r >> 136);
        if (old != 0 && old <= since) revert NoChange();
        roles[roomId][account] = (r & ~(MASK64 << 136)) | (uint256(since) << 136);
        emit AccountCompromised(roomId, account, since, caller);
        _commit(
            roomId,
            w,
            uint32(w >> 176),
            AccountCompromised.selector,
            keccak256(abi.encode(roomId, account, since, caller))
        );
    }

    /// @notice Start a hand-over of the admin role to `next`. It becomes effective only when `next` calls `acceptAdmin`
    /// after the room's delay; the current admin can withdraw it with `cancelAdminChange` until then.
    function proposeAdmin(bytes32 roomId, address next) external {
        uint256 w = s1[roomId];
        address adminAddr = address(uint160(w));
        if (adminAddr == address(0)) revert UnknownRoom();
        if (msg.sender != adminAddr) revert NotAuthorized();
        if (next == address(0) || next == adminAddr) revert EmptyField();
        uint64 eta = uint64(block.timestamp) + delayOf[roomId];
        adminNext[roomId] = uint256(uint160(next)) | (uint256(eta) << 160);
        emit AdminProposed(roomId, next, eta);
        _commit(roomId, w, uint32(w >> 176), AdminProposed.selector, keccak256(abi.encode(roomId, next, eta)));
    }

    /// @notice Withdraw a proposed admin change (admin or guardian).
    function cancelAdminChange(bytes32 roomId) external {
        uint256 w = s1[roomId];
        address adminAddr = address(uint160(w));
        if (adminAddr == address(0)) revert UnknownRoom();
        if (msg.sender != adminAddr && _role(roomId, msg.sender) & GUARDIAN == 0) revert NotAuthorized();
        uint256 n = adminNext[roomId];
        if (n == 0) revert NoPending();
        delete adminNext[roomId];
        emit AdminChangeCancelled(roomId, address(uint160(n)));
        _commit(
            roomId,
            w,
            uint32(w >> 176),
            AdminChangeCancelled.selector,
            keccak256(abi.encode(roomId, address(uint160(n))))
        );
    }

    /// @notice Complete a proposed admin hand-over. Only the proposed admin, and only after the room's delay.
    /// Proposals made by the previous admin (role changes, compromise dates, a migration) stay pending; the new admin
    /// cancels the ones it does not want.
    function acceptAdmin(bytes32 roomId) external {
        uint256 w = s1[roomId];
        if (address(uint160(w)) == address(0)) revert UnknownRoom();
        uint256 n = adminNext[roomId];
        if (n == 0) revert NoPending();
        if (msg.sender != address(uint160(n))) revert NotAuthorized();
        if (block.timestamp < uint64(n >> 160)) revert TimelockActive();
        delete adminNext[roomId];
        w = (w & ~uint256(type(uint160).max)) | uint256(uint160(msg.sender));
        emit AdminAccepted(roomId, msg.sender);
        _commit(roomId, w, uint32(w >> 176), AdminAccepted.selector, keccak256(abi.encode(roomId, msg.sender)));
    }

    /// @notice Freeze the room's writes (admin or guardian). Revocations, retirement, removal of roles, cancellations
    /// and `unpause` keep working while paused.
    function pause(bytes32 roomId) external {
        uint256 w = s1[roomId];
        address adminAddr = address(uint160(w));
        if (adminAddr == address(0)) revert UnknownRoom();
        if (msg.sender != adminAddr && _role(roomId, msg.sender) & GUARDIAN == 0) revert NotAuthorized();
        if ((w >> 160) & PAUSED != 0) revert NoChange();
        w |= PAUSED << 160;
        emit Paused(roomId);
        _commit(roomId, w, uint32(w >> 176), Paused.selector, keccak256(abi.encode(roomId)));
    }

    /// @notice Lift a pause. Admin only.
    function unpause(bytes32 roomId) external {
        uint256 w = s1[roomId];
        address adminAddr = address(uint160(w));
        if (adminAddr == address(0)) revert UnknownRoom();
        if (msg.sender != adminAddr) revert NotAuthorized();
        if ((w >> 160) & PAUSED == 0) revert NoChange();
        w &= ~(PAUSED << 160);
        emit Unpaused(roomId);
        _commit(roomId, w, uint32(w >> 176), Unpaused.selector, keccak256(abi.encode(roomId)));
    }

    /// @notice Propose to move the room to `newRoomId` on `newContract` (which must hold code). Admin only. It runs
    /// `executeMigration` after the room's delay. A newer proposal replaces an older one and restarts the delay.
    function proposeMigration(bytes32 roomId, address newContract, bytes32 newRoomId) external {
        uint256 w = s1[roomId];
        address adminAddr = address(uint160(w));
        if (adminAddr == address(0)) revert UnknownRoom();
        if (msg.sender != adminAddr) revert NotAuthorized();
        if ((w >> 160) & MIGRATED != 0) revert RoomMigrated();
        if (newContract.code.length == 0 || newRoomId == 0 || (newContract == address(this) && newRoomId == roomId)) {
            revert EmptyField();
        }
        uint64 eta = uint64(block.timestamp) + delayOf[roomId];
        migrate[roomId] = Migrate(uint256(uint160(newContract)) | (uint256(eta) << 160), newRoomId);
        emit MigrationProposed(roomId, newContract, newRoomId, eta);
        _commit(
            roomId,
            w,
            uint32(w >> 176),
            MigrationProposed.selector,
            keccak256(abi.encode(roomId, newContract, newRoomId, eta))
        );
    }

    /// @notice Withdraw a proposed migration (admin or guardian), so a stale proposal cannot be executed later by a
    ///         compromised admin key. Allowed while the room is paused; refused once the room has migrated.
    function cancelMigration(bytes32 roomId) external {
        uint256 w = s1[roomId];
        address adminAddr = address(uint160(w));
        if (adminAddr == address(0)) revert UnknownRoom();
        if (msg.sender != adminAddr && _role(roomId, msg.sender) & GUARDIAN == 0) revert NotAuthorized();
        if ((w >> 160) & MIGRATED != 0) revert RoomMigrated();
        Migrate memory mg = migrate[roomId];
        if (mg.target == 0) revert NoPending();
        delete migrate[roomId];
        address to = address(uint160(mg.target));
        emit MigrationCancelled(roomId, to, mg.newRoomId);
        _commit(
            roomId, w, uint32(w >> 176), MigrationCancelled.selector, keccak256(abi.encode(roomId, to, mg.newRoomId))
        );
    }

    /// @notice Finish a proposed migration after its delay. Admin only. It is one-way: the room becomes read-only here
    /// and `getRoom` reports where it moved. Readers should follow the pointer only if they have pinned the code of
    /// `newContract`.
    function executeMigration(bytes32 roomId) external {
        uint256 w = s1[roomId];
        address adminAddr = address(uint160(w));
        if (adminAddr == address(0)) revert UnknownRoom();
        if (msg.sender != adminAddr) revert NotAuthorized();
        if ((w >> 160) & MIGRATED != 0) revert RoomMigrated();
        Migrate memory mg = migrate[roomId];
        if (mg.target == 0) revert NoPending();
        if (block.timestamp < uint64(mg.target >> 160)) revert TimelockActive();
        w |= MIGRATED << 160;
        address to = address(uint160(mg.target));
        emit MigrationExecuted(roomId, to, mg.newRoomId);
        _commit(
            roomId, w, uint32(w >> 176), MigrationExecuted.selector, keccak256(abi.encode(roomId, to, mg.newRoomId))
        );
    }

    // ------------------------------------------------------------------ views

    /// @notice The room's admin, delay in seconds, flags, and where it migrated to (zero until it does).
    function getRoom(bytes32 roomId)
        external
        view
        returns (address admin, uint64 delay, uint32 flags, address migratedTo, bytes32 migratedRoomId)
    {
        uint256 w = s1[roomId];
        admin = address(uint160(w));
        delay = delayOf[roomId];
        flags = uint32((w >> 160) & 0xffff);
        if (flags & MIGRATED != 0) {
            Migrate memory mg = migrate[roomId];
            migratedTo = address(uint160(mg.target));
            migratedRoomId = mg.newRoomId;
        }
    }

    /// @notice The role bits of an account in a room (UPLOADER 1, GRANTOR 2, GUARDIAN 4, RELAYER 8).
    function roleOf(bytes32 roomId, address a) external view returns (uint8) {
        return _role(roomId, a);
    }

    /// @notice The UPLOADER interval of an account, so a reader can judge a signature as of the time it was anchored:
    ///         authorised at time T iff `grantedAt != 0 && grantedAt <= T && (revokedAt == 0 || T < revokedAt)` and
    ///         `compromisedSince == 0 || T < compromisedSince`. `regranted` says the interval was reset by a later
    ///         grant, so an earlier stint is no longer recorded and a reader must treat old anchors as unverifiable.
    function roleIntervalOf(bytes32 roomId, address a)
        external
        view
        returns (uint8 mask, uint64 grantedAt, uint64 revokedAt, uint64 compromisedSince, bool regranted)
    {
        uint256 r = roles[roomId][a];
        return (uint8(r), uint64(r >> 8), uint64(r >> 72), uint64(r >> 136), (r & REGRANTED) != 0);
    }

    /// @notice The current anchor of a document: manifest hash, epoch, format version, status byte (1 active, 2 retired,
    /// 0x10 added when anchored by a relayer), when and in which block the current epoch was anchored, and when and
    /// in which block the document was first registered. All zero for an unknown document.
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
        )
    {
        uint256 m = docMeta[roomId][docId];
        if (m == 0) return (0, 0, 0, 0, 0, 0, 0, 0);
        epoch = uint64(m);
        manifestHash = hist[roomId][docId][epoch];
        formatVersion = uint8(m >> 192);
        status = uint8(m >> 200);
        anchoredAt = uint64(m >> 64);
        anchoredBlock = uint64(m >> 128);
        (registeredAt, registeredBlock) = _registered(roomId, docId, m);
    }

    /// @notice Batch form of `getDocument`. `metas[i]` is the stored meta word of document i (epoch 0..63,
    ///         anchoredAt 64..127, anchoredBlock 128..191, formatVersion 192..199, status 200..207) and
    ///         `registered[i]` is registeredAt (0..63) | registeredBlock (64..127). All zero for an unknown document.
    function getDocuments(bytes32 roomId, bytes32[] calldata docIds)
        external
        view
        returns (bytes32[] memory manifestHashes, uint256[] memory metas, uint256[] memory registered)
    {
        uint256 n = docIds.length;
        if (n > MAX_PAGE) revert BatchTooLarge();
        manifestHashes = new bytes32[](n);
        metas = new uint256[](n);
        registered = new uint256[](n);
        for (uint256 i; i < n; ++i) {
            uint256 m = docMeta[roomId][docIds[i]];
            if (m == 0) continue;
            metas[i] = m;
            manifestHashes[i] = hist[roomId][docIds[i]][uint64(m)];
            (uint64 at, uint64 bl) = _registered(roomId, docIds[i], m);
            registered[i] = uint256(at) | (uint256(bl) << 64);
        }
    }

    /// @notice The anchor of one epoch. For a past epoch the time and block are the ones that epoch recorded
    ///         in its own anchor (written when the next epoch landed). Unknown document or future epoch: zeros.
    function anchorAt(bytes32 roomId, bytes32 docId, uint64 epoch)
        external
        view
        returns (bytes32 manifestHash, uint64 anchoredAt, uint64 anchoredBlock, uint8 status)
    {
        return _anchorAt(roomId, docId, epoch, docMeta[roomId][docId]);
    }

    /// @notice Up to 64 consecutive epochs of a document's history from `fromEpoch`: manifest hash, time and block of
    /// each. Unknown or future epochs read as zero.
    function anchorsPage(bytes32 roomId, bytes32 docId, uint64 fromEpoch, uint64 n)
        external
        view
        returns (bytes32[] memory hashes, uint64[] memory ats, uint64[] memory blocks)
    {
        if (n > MAX_HISTORY_PAGE) revert BatchTooLarge();
        uint256 m = docMeta[roomId][docId];
        uint256 count;
        if (m != 0 && fromEpoch <= uint64(m)) {
            count = uint256(uint64(m)) - fromEpoch + 1;
            if (count > n) count = n;
        }
        hashes = new bytes32[](count);
        ats = new uint64[](count);
        blocks = new uint64[](count);
        for (uint256 i; i < count; ++i) {
            (hashes[i], ats[i], blocks[i],) = _anchorAt(roomId, docId, fromEpoch + uint64(i), m);
        }
    }

    /// @notice For each leaf, the time it was revoked for this document, or 0 if it was not.
    function isRevoked(bytes32 roomId, bytes32 docId, bytes32[] calldata leaves)
        external
        view
        returns (uint64[] memory out)
    {
        uint256 n = leaves.length;
        if (n > MAX_PAGE) revert BatchTooLarge();
        out = new uint64[](n);
        for (uint256 i; i < n; ++i) {
            out[i] = revokedAt[roomId][docId][leaves[i]];
        }
    }

    /// @notice The number of documents ever registered in a room.
    function docCount(bytes32 roomId) external view returns (uint256) {
        return uint32(s1[roomId] >> 176);
    }

    /// @notice Up to 256 document ids of a room, in registration order, from `start`.
    function docsPage(bytes32 roomId, uint256 start, uint256 n) external view returns (bytes32[] memory out) {
        uint256 total = uint32(s1[roomId] >> 176);
        if (n > MAX_PAGE) n = MAX_PAGE;
        if (start >= total) return new bytes32[](0);
        if (n > total - start) n = total - start;
        out = new bytes32[](n);
        for (uint256 i; i < n; ++i) {
            out[i] = docAt[roomId][start + i];
        }
    }

    /// @notice The room's event log head and the number of events folded into it. A reader that has the room's events can
    /// recompute the head and so detect a hidden or reordered event.
    function logHeadOf(bytes32 roomId) external view returns (bytes32, uint64) {
        return (head[roomId], uint64(s1[roomId] >> 208));
    }

    // ------------------------------------------------------------------ internal

    struct Log {
        bytes32 head;
        uint256 seq;
    }

    /// @dev Fold one event into a log kept in memory (createRoom, which writes the room once at the end).
    function _push(Log memory lg, bytes32 topic0, bytes32 fieldsHash) private pure {
        unchecked {
            ++lg.seq;
        }
        lg.head = keccak256(abi.encodePacked(lg.head, uint64(lg.seq), topic0, fieldsHash));
    }

    /// @dev Fold one event into the room's head and write the room word with the new sequence number.
    ///      `w` is the room word the caller loaded (and may have changed); `count` is the new document count.
    function _commit(bytes32 roomId, uint256 w, uint256 count, bytes32 topic0, bytes32 fieldsHash) private {
        uint256 seq = (w >> 208) + 1;
        head[roomId] = keccak256(abi.encodePacked(head[roomId], uint64(seq), topic0, fieldsHash));
        s1[roomId] = (w & LOW_208 & ~(uint256(type(uint32).max) << 176)) | (count << 176) | (seq << 208);
    }

    function _initialRoles(bytes32 roomId, address[] calldata a, uint8 mask, Log memory lg) private {
        uint256 n = a.length;
        if (n > 16) revert BatchTooLarge();
        for (uint256 i; i < n; ++i) {
            address who = a[i];
            if (who == address(0)) revert EmptyField();
            uint8 newMask = _addRoles(roomId, who, mask);
            emit RolesChanged(roomId, who, newMask);
            _push(lg, RolesChanged.selector, keccak256(abi.encode(roomId, who, newMask)));
        }
    }

    function _role(bytes32 roomId, address who) private view returns (uint8) {
        return uint8(roles[roomId][who]);
    }

    /// @dev Add role bits. A new UPLOADER stint records when it took effect; if the account had been an UPLOADER
    ///      before, the interval is reset and flagged `regranted` (the earlier stint is gone from state).
    function _addRoles(bytes32 roomId, address who, uint8 mask) private returns (uint8 newMask) {
        uint256 r = roles[roomId][who];
        uint8 cur = uint8(r);
        if (mask & UPLOADER != 0 && cur & UPLOADER == 0) {
            if (uint64(r >> 8) != 0) r |= REGRANTED;
            r = (r & ~(MASK64 << 8) & ~(MASK64 << 72)) | (uint256(uint64(block.timestamp)) << 8);
        }
        newMask = cur | mask;
        roles[roomId][who] = (r & ~uint256(0xff)) | newMask;
    }

    /// @dev Remove role bits at once. Removing UPLOADER closes the interval; nothing else touches the times.
    function _dropRoles(bytes32 roomId, address who, uint8 mask) private returns (uint8 newMask) {
        uint256 r = roles[roomId][who];
        uint8 cur = uint8(r);
        if (mask & UPLOADER != 0 && cur & UPLOADER != 0) {
            r = (r & ~(MASK64 << 72)) | (uint256(uint64(block.timestamp)) << 72);
        }
        newMask = cur & ~mask;
        roles[roomId][who] = (r & ~uint256(0xff)) | newMask;
    }

    /// @dev The room must exist and must not be paused. Returns its word.
    function _live(bytes32 roomId) private view returns (uint256 w) {
        w = s1[roomId];
        if (address(uint160(w)) == address(0)) revert UnknownRoom();
        if ((w >> 160) & PAUSED != 0) revert RoomPaused();
    }

    /// @dev Chat calls: the room has CHAT_EVENTS, is not paused, and the caller is an UPLOADER or GRANTOR.
    function _chatGate(bytes32 roomId) private view returns (uint256 w) {
        w = _live(roomId);
        if (((w >> 160) & CHAT_EVENTS) == 0) revert NotEnabled();
        if (_role(roomId, msg.sender) & (UPLOADER | GRANTOR) == 0) revert NotAuthorized();
    }

    function _meta(uint64 epoch, uint8 fv, uint256 status) private view returns (uint256) {
        return uint256(epoch) | (uint256(uint64(block.timestamp)) << 64) | (uint256(uint64(block.number)) << 128)
            | (uint256(fv) << 192) | (status << 200);
    }

    /// @dev registered* = the epoch-0 entry: the current anchor's own time while epoch is 0, else histTime[0] entry 0.
    function _registered(bytes32 roomId, bytes32 docId, uint256 m) private view returns (uint64 at, uint64 bl) {
        if (uint64(m) == 0) return (uint64(m >> 64), uint64(m >> 128));
        uint256 e0 = histTime[roomId][docId][0];
        return (uint64(e0), uint64(e0 >> 64));
    }

    function _anchorAt(bytes32 roomId, bytes32 docId, uint64 epoch, uint256 m)
        private
        view
        returns (bytes32 manifestHash, uint64 at, uint64 bl, uint8 status)
    {
        if (m == 0) return (0, 0, 0, 0);
        uint64 cur = uint64(m);
        if (epoch > cur) return (0, 0, 0, 0);
        manifestHash = hist[roomId][docId][epoch];
        if (epoch == cur) return (manifestHash, uint64(m >> 64), uint64(m >> 128), uint8(m >> 200));
        uint256 e = histTime[roomId][docId][epoch / 2] >> ((epoch % 2) * 128);
        return (manifestHash, uint64(e), uint64(e >> 64), uint8(ST_ACTIVE));
    }
}
