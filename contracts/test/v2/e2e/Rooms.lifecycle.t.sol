// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Vm} from "forge-std/Test.sol";
import {RoomsBase} from "../helpers/RoomsBase.sol";
import {LiroRooms} from "../../../src/v2/LiroRooms.sol";
import {ILiroRooms} from "../../../src/v2/ILiroRooms.sol";

/// The V2 room lifecycle as the product uses it, one scenario per kind of room, read top to bottom as documentation.
/// After every step the test asserts the events the step emitted, the room's `logHead` (recomputed from those events
/// by an independent model) and, where it applies, the document's anchor history.
///
/// Flags: PUBLIC_ROSTER 1, PUBLIC_ATTESTATION 2, CHAT_EVENTS 4, RECEIPTS_REQUIRED 8, ADMIN_CONFIRM 16, ANON_DROP 32,
/// TEAM_EDIT 64. The product's default room (a hidden roster) has none of them set.
contract LifecycleTest is RoomsBase {
    uint256 internal clock = 1_800_000_000;
    address internal member = makeAddr("member");
    address internal second = makeAddr("second-uploader");

    function setUp() public override {
        super.setUp();
        _at(clock);
    }

    // ---------------------------------------------------------------- step helpers

    /// via-IR may reuse a `block.timestamp` read across `vm.warp`, so time is tracked here
    function _at(uint256 t) internal {
        clock = t;
        vm.warp(t);
        vm.roll(t / 10);
    }

    /// Take the logs of the step that just ran, fold them into the model, and check the room's head and sequence.
    function _step(bytes32 roomId) internal returns (Vm.Log[] memory logs) {
        logs = vm.getRecordedLogs();
        _fold(logs);
        (bytes32 h, uint64 s) = rooms.logHeadOf(roomId);
        assertEq(s, ghostSeq[roomId], "logSeq follows the events");
        assertEq(h, ghostHead[roomId], "logHead follows the events");
    }

    /// exactly one event, of this kind, from the room contract
    function _single(Vm.Log[] memory logs, bytes32 selector) internal view returns (Vm.Log memory l) {
        uint256 found;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == address(rooms) && logs[i].topics[0] == selector) {
                l = logs[i];
                ++found;
            }
        }
        assertEq(found, 1, "one event of this kind");
    }

    function _count(Vm.Log[] memory logs) internal view returns (uint256 n) {
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == address(rooms)) ++n;
        }
    }

    function _doc(bytes32 roomId, bytes32 docId, uint64 epoch, bytes32 mh, uint64 at) internal view {
        (bytes32 h, uint64 e, uint8 fv, uint8 status, uint64 anchoredAt,, uint64 registeredAt,) =
            rooms.getDocument(roomId, docId);
        assertEq(h, mh, "current manifest");
        assertEq(e, epoch, "current epoch");
        assertEq(fv, 2, "format version");
        assertEq(status & 0x0f, 1, "active");
        assertEq(anchoredAt, at, "anchored at");
        assertGt(registeredAt, 0);
    }

    // ================================================================ 1. the default room: a hidden roster, private receipts

    /// The product's default: no flag set. Create, anchor, edit, remove a member (revoke first, then re-key), anchor
    /// receipts, mark an account compromised, move the room.
    function test_theDefaultRoomFromCreationToMigration() public {
        // ---- create: one event for the room, one per role holder
        _at(1_800_000_000);
        address[] memory up = _one(uploader);
        vm.prank(admin);
        bytes32 room =
            rooms.createRoom(bytes32(uint256(1)), admin, 0, 0, up, _one(grantor), _one(guardian), _one(relayer));
        Vm.Log[] memory logs = _step(room);
        assertEq(_count(logs), 5, "RoomCreated and four RolesChanged");
        Vm.Log memory created = _single(logs, ILiroRooms.RoomCreated.selector);
        assertEq(created.topics[2], bytes32(uint256(uint160(admin))), "the admin is indexed");
        (uint64 delay, uint32 flags) = abi.decode(created.data, (uint64, uint32));
        assertEq(delay, 0);
        assertEq(flags, 0, "a hidden roster, no public attestation");
        (address a, uint64 d, uint32 f, address movedTo,) = rooms.getRoom(room);
        assertEq(a, admin);
        assertEq(d, 0);
        assertEq(f, 0);
        assertEq(movedTo, address(0));
        assertEq(rooms.roleOf(room, uploader), 1);
        assertEq(rooms.roleOf(room, grantor), 2);
        assertEq(rooms.roleOf(room, guardian), 4);
        assertEq(rooms.roleOf(room, relayer), 8);

        // ---- anchor version 0 (epoch 0): the document id is derived from the room and the first manifest
        bytes32 mh0 = keccak256("manifest v0");
        ILiroRooms.AnchorOp memory op0 = _first(room, mh0);
        vm.prank(uploader);
        rooms.anchor(op0);
        logs = _step(room);
        assertEq(_count(logs), 1);
        Vm.Log memory anchored = _single(logs, ILiroRooms.DocumentAnchored.selector);
        assertEq(anchored.topics[2], op0.docId);
        (uint64 ep, bytes32 evMh, uint8 evFv) = abi.decode(anchored.data, (uint64, bytes32, uint8));
        assertEq(ep, 0);
        assertEq(evMh, mh0);
        assertEq(evFv, 2);
        bytes32 doc = op0.docId;
        assertEq(doc, keccak256(abi.encode(DOMAIN, room, mh0)), "docId = keccak(domain, room, first manifest)");
        _doc(room, doc, 0, mh0, 1_800_000_000);
        assertEq(rooms.docCount(room), 1);
        assertEq(rooms.docsPage(room, 0, 10)[0], doc);

        // ---- an edit (epoch 1) compare-and-swaps on the previous manifest; the history keeps both
        _at(1_800_000_100);
        bytes32 mh1 = keccak256("manifest v1");
        vm.prank(uploader);
        rooms.anchor(_next(room, doc, 1, mh0, mh1));
        logs = _step(room);
        assertEq(_count(logs), 1);
        _single(logs, ILiroRooms.DocumentAnchored.selector);
        _doc(room, doc, 1, mh1, 1_800_000_100);
        (bytes32 h0, uint64 at0,,) = rooms.anchorAt(room, doc, 0);
        (bytes32 h1, uint64 at1,,) = rooms.anchorAt(room, doc, 1);
        assertEq(h0, mh0);
        assertEq(at0, 1_800_000_000, "epoch 0 keeps the time of its own anchor");
        assertEq(h1, mh1);
        assertEq(at1, 1_800_000_100);
        // a second writer that did not see v1 is refused: it must read the new manifest first
        vm.prank(uploader);
        vm.expectRevert(ILiroRooms.PrevMismatch.selector);
        rooms.anchor(_next(room, doc, 2, mh0, keccak256("lost update")));

        // ---- removing a member: revoke the leaf FIRST, then anchor the re-keyed epoch
        _at(1_800_000_200);
        bytes32 leaf = keccak256("leaf of the removed member");
        bytes32[] memory gone = new bytes32[](1);
        gone[0] = leaf;
        vm.prank(grantor);
        rooms.revokeLeaves(room, doc, gone);
        logs = _step(room);
        assertEq(_count(logs), 1);
        Vm.Log memory revoked = _single(logs, ILiroRooms.LeavesRevoked.selector);
        assertEq(abi.decode(revoked.data, (bytes32[]))[0], leaf);
        assertEq(rooms.isRevoked(room, doc, gone)[0], 1_800_000_200, "revoked from this moment, for every epoch");
        // the re-key follows (a new manifest: the new key set, a new epoch)
        _at(1_800_000_210);
        bytes32 mh2 = keccak256("manifest v2 re-keyed");
        vm.prank(uploader);
        rooms.anchor(_next(room, doc, 2, mh1, mh2));
        logs = _step(room);
        _single(logs, ILiroRooms.DocumentAnchored.selector);
        _doc(room, doc, 2, mh2, 1_800_000_210);
        (bytes32[] memory hs, uint64[] memory ats,) = rooms.anchorsPage(room, doc, 0, 10);
        assertEq(hs.length, 3, "three versions on record");
        assertEq(hs[0], mh0);
        assertEq(hs[1], mh1);
        assertEq(hs[2], mh2);
        assertEq(ats[0], 1_800_000_000);
        assertEq(ats[1], 1_800_000_100);
        assertEq(ats[2], 1_800_000_210);
        assertEq(rooms.isRevoked(room, doc, gone)[0], 1_800_000_200, "the revocation did not move");

        // ---- private receipts: only a root, a count and a window reach the chain; nothing per member
        _at(1_800_000_300);
        bytes32 receiptsRoot = keccak256("root of signed receipts");
        vm.prank(relayer);
        rooms.anchorReceipts(room, receiptsRoot, 17, 1_800_000_000, 1_800_000_290);
        logs = _step(room);
        assertEq(_count(logs), 1);
        Vm.Log memory rec = _single(logs, ILiroRooms.ReceiptsAnchored.selector);
        assertEq(rec.topics.length, 2, "only the room is indexed: no account is named");
        assertEq(rec.topics[1], room);
        (bytes32 r, uint32 n, uint64 from, uint64 to) = abi.decode(rec.data, (bytes32, uint32, uint64, uint64));
        assertEq(r, receiptsRoot);
        assertEq(n, 17);
        assertEq(from, 1_800_000_000);
        assertEq(to, 1_800_000_290);
        assertEq(rec.data.length, 4 * 32, "the data is the root, the count and the window and nothing else");
        // per-member attestation is a different feature, off in a hidden-roster room
        vm.prank(member);
        vm.expectRevert(ILiroRooms.NotEnabled.selector);
        rooms.attestAccess(room, doc, 2, keccak256("commit"), 0, 0, new bytes32[](0));

        // ---- an uploader key is believed stolen: the guardian dates it, then removes the role
        _at(1_800_000_400);
        uint64 since = uint64(1_800_000_350);
        vm.prank(guardian);
        rooms.markCompromised(room, uploader, since);
        logs = _step(room);
        assertEq(_count(logs), 1);
        Vm.Log memory comp = _single(logs, ILiroRooms.AccountCompromised.selector);
        assertEq(comp.topics[2], bytes32(uint256(uint160(uploader))));
        (uint64 evSince, address by) = abi.decode(comp.data, (uint64, address));
        assertEq(evSince, since);
        assertEq(by, guardian);
        (uint8 mask, uint64 grantedAt, uint64 revokedAt, uint64 compSince,) = rooms.roleIntervalOf(room, uploader);
        assertEq(mask, 1);
        assertEq(grantedAt, 1_800_000_000);
        assertEq(revokedAt, 0);
        assertEq(compSince, since, "readers distrust what this account anchored from this time on");
        vm.prank(guardian);
        rooms.removeRoles(room, uploader, 1);
        logs = _step(room);
        _single(logs, ILiroRooms.RolesChanged.selector);
        (mask,, revokedAt,,) = rooms.roleIntervalOf(room, uploader);
        assertEq(mask, 0);
        assertEq(revokedAt, 1_800_000_400);
        vm.prank(uploader);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.anchor(_next(room, doc, 3, mh2, keccak256("after removal")));

        // ---- the room moves to another contract; its history stays readable here
        LiroRooms next = new LiroRooms();
        _at(1_800_000_500);
        bytes32 newRoom = keccak256("the room on the new contract");
        vm.prank(admin);
        rooms.proposeMigration(room, address(next), newRoom);
        logs = _step(room);
        _single(logs, ILiroRooms.MigrationProposed.selector);
        (,,, movedTo,) = rooms.getRoom(room);
        assertEq(movedTo, address(0), "a proposal is not a migration");
        vm.prank(admin);
        rooms.executeMigration(room);
        logs = _step(room);
        Vm.Log memory moved = _single(logs, ILiroRooms.MigrationExecuted.selector);
        (address toContract, bytes32 toRoom) = abi.decode(moved.data, (address, bytes32));
        assertEq(toContract, address(next));
        assertEq(toRoom, newRoom);
        bytes32 movedRoomId;
        (,, f, movedTo, movedRoomId) = rooms.getRoom(room);
        assertEq(movedTo, address(next));
        assertEq(movedRoomId, newRoom);
        assertEq(f & uint32(MIGRATED), uint32(MIGRATED), "marked as migrated");
        // no further writes here
        vm.prank(relayer);
        vm.expectRevert(ILiroRooms.RoomMigrated.selector);
        rooms.anchor(_first(room, keccak256("too late")));
        // ... and the whole history is still there
        (h1, at1,,) = rooms.anchorAt(room, doc, 1);
        assertEq(h1, mh1);
        assertEq(at1, 1_800_000_100);
        // the events of the room, from creation to migration, number as the head says
        (, uint64 seq) = rooms.logHeadOf(room);
        assertEq(seq, 14, "5 at creation, then one event for each of the 9 steps");
    }

    // ================================================================ 2. a room with public attestation

    /// PUBLIC_ATTESTATION: the member root is anchored with each version, a member proves its leaf and the chain records
    /// that it opened the document. Removing a member: revoke its leaf, then anchor the new root.
    function test_aPublicAttestationRoomAndAMemberRemoval() public {
        _at(1_800_000_000);
        bytes32 room = _newRoom(2, 2, 0);
        _step(room);

        // four members (leaves 0 to 3); member 0 will be removed
        (bytes32 root0, bytes32[] memory proof0) = _tree(_leafSet(0, 4), 0);
        (, bytes32[] memory proof1) = _tree(_leafSet(0, 4), 1);
        bytes32 mh0 = keccak256("v0");
        ILiroRooms.AnchorOp memory op = _first(room, mh0);
        op.memberRoot = root0;
        // a room that publishes attestation refuses an anchor without the member root
        vm.prank(uploader);
        vm.expectRevert(ILiroRooms.EmptyField.selector);
        rooms.anchor(_first(room, mh0));
        vm.prank(uploader);
        rooms.anchor(op);
        _step(room);
        bytes32 doc = op.docId;

        // member 0 proves its leaf; the event carries the leaf, and the transaction sender is the member (public)
        _at(1_800_000_050);
        vm.prank(_account(0));
        rooms.attestAccess(room, doc, 0, _commitOf(0), 0, 0, proof0);
        Vm.Log[] memory logs = _step(room);
        assertEq(_count(logs), 1);
        Vm.Log memory att = _single(logs, ILiroRooms.AccessAttested.selector);
        assertEq(att.topics[2], doc);
        (uint64 attEpoch, bytes32 attLeaf) = abi.decode(att.data, (uint64, bytes32));
        assertEq(attEpoch, 0);
        assertEq(attLeaf, _leafOf(0));
        // once per leaf and epoch, and a proof is useless to anyone else: the leaf is rebuilt from the sender
        vm.prank(_account(0));
        vm.expectRevert(ILiroRooms.AlreadyAttested.selector);
        rooms.attestAccess(room, doc, 0, _commitOf(0), 0, 0, proof0);
        vm.prank(stranger);
        vm.expectRevert(ILiroRooms.BadProof.selector);
        rooms.attestAccess(room, doc, 0, _commitOf(1), 0, 1, proof1);

        // remove member 0: revoke its leaf first
        _at(1_800_000_200);
        bytes32[] memory gone = new bytes32[](1);
        gone[0] = _leafOf(0);
        vm.prank(grantor);
        rooms.revokeLeaves(room, doc, gone);
        _step(room);
        // ... then anchor the re-keyed version with the new member set (members 1 to 4)
        _at(1_800_000_210);
        (bytes32 root1, bytes32[] memory newProof1) = _tree(_leafSet(1, 4), 0);
        bytes32 mh1 = keccak256("v1 re-keyed");
        ILiroRooms.AnchorOp memory next = _next(room, doc, 1, mh0, mh1);
        next.memberRoot = root1;
        vm.prank(uploader);
        rooms.anchor(next);
        _step(room);
        // the removed member is refused at the new epoch (its leaf is revoked, whatever proof it holds) ...
        vm.prank(_account(0));
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.attestAccess(room, doc, 1, _commitOf(0), 0, 0, proof0);
        // ... a remaining member attests against the new root, and the old epoch no longer takes attestations
        vm.prank(_account(1));
        vm.expectRevert(ILiroRooms.WrongEpoch.selector);
        rooms.attestAccess(room, doc, 0, _commitOf(1), 0, 1, proof1);
        vm.prank(_account(1));
        rooms.attestAccess(room, doc, 1, _commitOf(1), 0, 0, newProof1);
        logs = _step(room);
        assertEq(_count(logs), 1);
        _single(logs, ILiroRooms.AccessAttested.selector);
        // the history shows both versions with their own times
        (bytes32 hh0, uint64 t0,,) = rooms.anchorAt(room, doc, 0);
        (bytes32 hh1, uint64 t1,,) = rooms.anchorAt(room, doc, 1);
        assertEq(hh0, mh0);
        assertEq(hh1, mh1);
        assertEq(t0, 1_800_000_000);
        assertEq(t1, 1_800_000_210);
    }

    // ================================================================ 3. a team room with admin confirmation and a delay

    /// TEAM_EDIT | ADMIN_CONFIRM with a one-day delay: roles are added with a wait, two uploaders edit one document in
    /// turn, a relayer's anchor can be replaced by the admin inside ten minutes, and the admin role changes hands.
    function test_aTeamRoomWithAdminConfirmationAndAHandover() public {
        _at(1_800_000_000);
        uint32 flags = 64 | 16;
        bytes32 room = _newRoom(3, flags, 1 days);
        Vm.Log[] memory logs = _step(room);
        Vm.Log memory created = _single(logs, ILiroRooms.RoomCreated.selector);
        (uint64 delay, uint32 evFlags) = abi.decode(created.data, (uint64, uint32));
        assertEq(delay, 1 days);
        assertEq(evFlags, flags);

        // adding a second uploader waits for the delay; anyone can finish it
        vm.prank(admin);
        bytes32 id = rooms.proposeRoles(room, second, 1);
        logs = _step(room);
        Vm.Log memory proposed = _single(logs, ILiroRooms.RoleChangeProposed.selector);
        assertEq(proposed.topics[1], id);
        assertEq(proposed.topics[2], room, "the proposal is filed under its room");
        assertEq(rooms.roleOf(room, second), 0, "not yet");
        vm.expectRevert(ILiroRooms.TimelockActive.selector);
        rooms.executeRoles(id);
        _at(1_800_000_000 + 1 days);
        vm.prank(stranger);
        rooms.executeRoles(id);
        logs = _step(room);
        _single(logs, ILiroRooms.RolesChanged.selector);
        assertEq(rooms.roleOf(room, second), 1);

        // two uploaders edit one document in turn; each edit compares against the manifest it saw
        bytes32 mh0 = keccak256("team v0");
        ILiroRooms.AnchorOp memory op = _first(room, mh0);
        vm.prank(uploader);
        rooms.anchor(op);
        _step(room);
        bytes32 doc = op.docId;
        _at(1_800_000_000 + 1 days + 100);
        bytes32 mh1 = keccak256("team v1 by the first");
        vm.prank(uploader);
        rooms.anchor(_next(room, doc, 1, mh0, mh1));
        _step(room);
        _at(1_800_000_000 + 1 days + 200);
        bytes32 mh2 = keccak256("team v2 by the second");
        vm.prank(second);
        rooms.anchor(_next(room, doc, 2, mh1, mh2));
        _step(room);
        (bytes32[] memory hs,,) = rooms.anchorsPage(room, doc, 0, 5);
        assertEq(hs.length, 3);
        assertEq(hs[2], mh2);

        // a relayer anchors a document for someone: the anchor carries the relayed mark, and the admin may replace it
        _at(1_800_000_000 + 1 days + 300);
        ILiroRooms.AnchorOp memory rop = _first(room, keccak256("relayed v0"));
        vm.prank(relayer);
        rooms.anchor(rop);
        _step(room);
        _at(1_800_000_000 + 1 days + 310);
        bytes32 rh1 = keccak256("relayed v1");
        vm.prank(relayer);
        rooms.anchor(_next(room, rop.docId, 1, rop.manifestHash, rh1));
        _step(room);
        (,,, uint8 status,,,,) = rooms.getDocument(room, rop.docId);
        assertEq(status, 0x11, "active and relayed");
        _at(1_800_000_000 + 1 days + 400);
        bytes32 rh1Fixed = keccak256("relayed v1 as the owner meant it");
        vm.prank(admin);
        rooms.anchor(_next(room, rop.docId, 1, bytes32(0), rh1Fixed));
        logs = _step(room);
        Vm.Log memory sup = _single(logs, ILiroRooms.DocumentSuperseded.selector);
        (uint64 supEpoch, bytes32 supMh,) = abi.decode(sup.data, (uint64, bytes32, uint8));
        assertEq(supEpoch, 1);
        assertEq(supMh, rh1Fixed);
        (,,, status,,,,) = rooms.getDocument(room, rop.docId);
        assertEq(status, 1, "the replacement is not a relayed anchor");
        (bytes32 now1,,,) = rooms.anchorAt(room, rop.docId, 1);
        assertEq(now1, rh1Fixed);
        // a relayed anchor that is more than ten minutes old can no longer be replaced
        _at(1_800_000_000 + 1 days + 500);
        ILiroRooms.AnchorOp memory late = _first(room, keccak256("late v0"));
        vm.prank(relayer);
        rooms.anchor(late);
        vm.prank(relayer);
        rooms.anchor(_next(room, late.docId, 1, late.manifestHash, keccak256("late v1")));
        _at(1_800_000_000 + 1 days + 500 + 601);
        vm.prank(admin);
        vm.expectRevert(ILiroRooms.StaleEpoch.selector);
        rooms.anchor(_next(room, late.docId, 1, bytes32(0), keccak256("too late")));
        _step(room);

        // the admin role changes hands after the delay
        address newAdmin = makeAddr("new-admin");
        vm.prank(admin);
        rooms.proposeAdmin(room, newAdmin);
        logs = _step(room);
        _single(logs, ILiroRooms.AdminProposed.selector);
        vm.prank(newAdmin);
        vm.expectRevert(ILiroRooms.TimelockActive.selector);
        rooms.acceptAdmin(room);
        _at(1_800_000_000 + 3 days);
        vm.prank(newAdmin);
        rooms.acceptAdmin(room);
        logs = _step(room);
        Vm.Log memory acc = _single(logs, ILiroRooms.AdminAccepted.selector);
        assertEq(acc.topics[2], bytes32(uint256(uint160(newAdmin))));
        (address who,, uint32 f,,) = rooms.getRoom(room);
        assertEq(who, newAdmin);
        assertEq(f, flags, "the flags did not change");
        vm.prank(admin);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.pause(room);
    }

    // ================================================================ 4. an anonymous drop

    /// ANON_DROP: nobody holds UPLOADER, so a document comes only through a relayer, and the flag can never be
    /// turned into a room with uploaders.
    function test_anAnonymousDropRoom() public {
        _at(1_800_000_000);
        // an uploader at creation is refused
        vm.prank(admin);
        vm.expectRevert(ILiroRooms.BadFlags.selector);
        rooms.createRoom(bytes32(uint256(4)), admin, 0, 32, _one(uploader), _none(), _none(), _one(relayer));
        vm.prank(admin);
        bytes32 room =
            rooms.createRoom(bytes32(uint256(4)), admin, 0, 32, _none(), _one(grantor), _one(guardian), _one(relayer));
        _step(room);
        ILiroRooms.AnchorOp memory op = _first(room, keccak256("a drop"));
        vm.prank(relayer);
        rooms.anchor(op);
        Vm.Log[] memory logs = _step(room);
        _single(logs, ILiroRooms.DocumentAnchored.selector);
        // nor can an uploader be added later
        vm.prank(admin);
        vm.expectRevert(ILiroRooms.BadFlags.selector);
        rooms.proposeRoles(room, uploader, 1);
        assertEq(rooms.roleOf(room, uploader), 0);
    }

    // ================================================================ 5. chat, opt-in

    /// CHAT_EVENTS: a channel is announced and its transcript root anchored; a room without the flag refuses both.
    function test_aChatRoomAnchorsTranscriptRoots() public {
        _at(1_800_000_000);
        bytes32 room = _newRoom(5, 4, 0);
        _step(room);
        bytes32 channel = keccak256("channel");
        vm.prank(uploader);
        rooms.openChannel(room, channel, keccak256("commitment"));
        Vm.Log[] memory logs = _step(room);
        Vm.Log memory opened = _single(logs, ILiroRooms.ChannelOpened.selector);
        assertEq(opened.topics[2], channel);
        vm.prank(grantor);
        rooms.anchorTranscript(room, channel, keccak256("transcript root"), 42);
        logs = _step(room);
        Vm.Log memory tr = _single(logs, ILiroRooms.TranscriptAnchored.selector);
        (bytes32 root, uint32 count) = abi.decode(tr.data, (bytes32, uint32));
        assertEq(root, keccak256("transcript root"));
        assertEq(count, 42);
        vm.prank(relayer);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.openChannel(room, channel, keccak256("commitment"));
        bytes32 plain = _newRoom(6, 0, 0);
        _step(plain);
        vm.prank(uploader);
        vm.expectRevert(ILiroRooms.NotEnabled.selector);
        rooms.openChannel(plain, channel, keccak256("commitment"));
    }

    // ================================================================ 6. every flag combination

    /// Each of the 128 flag combinations: the room is created (or refused, for an ANON_DROP room with uploaders), the
    /// flags are recorded as given, the first version anchors, and the log head follows.
    function test_everyFlagCombination() public {
        _at(1_800_000_000);
        for (uint32 f; f < 128; ++f) {
            bool drop = f & 32 != 0;
            vm.prank(admin);
            bytes32 room = rooms.createRoom(
                bytes32(uint256(1000 + f)),
                admin,
                0,
                f,
                drop ? _none() : _one(uploader),
                _one(grantor),
                _one(guardian),
                _one(relayer)
            );
            Vm.Log[] memory logs = _step(room);
            Vm.Log memory created = _single(logs, ILiroRooms.RoomCreated.selector);
            (, uint32 evFlags) = abi.decode(created.data, (uint64, uint32));
            assertEq(evFlags, f, "the event records the flags");
            (,, uint32 got,,) = rooms.getRoom(room);
            assertEq(got, f, "the room keeps them");

            ILiroRooms.AnchorOp memory op = _first(room, keccak256(abi.encode("v0", f)));
            if (f & 2 != 0) op.memberRoot = keccak256("a member root");
            vm.prank(drop ? relayer : uploader);
            rooms.anchor(op);
            logs = _step(room);
            _single(logs, ILiroRooms.DocumentAnchored.selector);
            (bytes32 h,,,) = rooms.anchorAt(room, op.docId, 0);
            assertEq(h, op.manifestHash);
            assertEq(rooms.docCount(room), 1);

            // none of the user flags can be changed afterwards
            vm.prank(guardian);
            rooms.pause(room);
            vm.prank(admin);
            rooms.unpause(room);
            _step(room);
            (,, got,,) = rooms.getRoom(room);
            assertEq(got, f, "pausing and resuming leaves the flags alone");
        }
        // bits that are not flags, and a drop with an uploader, are refused
        vm.prank(admin);
        vm.expectRevert(ILiroRooms.BadFlags.selector);
        rooms.createRoom(bytes32(uint256(9)), admin, 0, 128, _one(uploader), _none(), _none(), _none());
        vm.prank(admin);
        vm.expectRevert(ILiroRooms.BadFlags.selector);
        rooms.createRoom(bytes32(uint256(9)), admin, 0, 32 | 1, _one(uploader), _none(), _none(), _none());
    }
}
