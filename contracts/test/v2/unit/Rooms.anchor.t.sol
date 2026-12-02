// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {RoomsBase} from "../helpers/RoomsBase.sol";
import {ILiroRooms} from "../../../src/v2/ILiroRooms.sol";

/// anchor, anchorBatch, the history views and the default (no policy) rules.
contract RoomsAnchorTest is RoomsBase {
    bytes32 room;

    function setUp() public override {
        super.setUp();
        room = _newRoom(1, 0, 0);
    }

    // ---------------------------------------------------------------- the honest path

    function test_newDocument() public {
        vm.warp(1_000_000);
        vm.roll(777);
        ILiroRooms.AnchorOp memory op = _first(room, bytes32(uint256(11)));
        vm.expectEmit(true, true, false, true, address(rooms));
        emit ILiroRooms.DocumentAnchored(room, op.docId, 0, op.manifestHash, 2);
        _anchorAs(uploader, op);

        (bytes32 mh, uint64 epoch, uint8 fv, uint8 status, uint64 at, uint64 bl, uint64 rat, uint64 rbl) =
            rooms.getDocument(room, op.docId);
        assertEq(mh, op.manifestHash);
        assertEq(epoch, 0);
        assertEq(fv, 2);
        assertEq(status, 1);
        assertEq(at, 1_000_000);
        assertEq(bl, 777);
        assertEq(rat, at, "epoch 0: registered equals anchored");
        assertEq(rbl, bl);
        assertEq(rooms.docCount(room), 1);
        assertEq(rooms.docsPage(room, 0, 10)[0], op.docId);
        _assertLogHead(room);
    }

    function test_editsKeepEveryEpochsHashAndRealTime() public {
        ILiroRooms.AnchorOp memory op = _first(room, bytes32(uint256(1)));
        bytes32 id = op.docId;
        vm.warp(1000);
        vm.roll(10);
        _anchorAs(uploader, op);
        bytes32 prev = op.manifestHash;
        for (uint64 e = 1; e <= 6; ++e) {
            vm.warp(1000 + uint256(e) * 100);
            vm.roll(10 + uint256(e) * 7);
            bytes32 mh = bytes32(uint256(100 + e));
            _anchorAs(uploader, _next(room, id, e, prev, mh));
            prev = mh;
        }
        // every epoch's hash, and the time and block that epoch recorded in its OWN anchor
        for (uint64 e = 0; e <= 6; ++e) {
            (bytes32 mh, uint64 at, uint64 bl, uint8 st) = rooms.anchorAt(room, id, e);
            assertEq(mh, e == 0 ? op.manifestHash : bytes32(uint256(100 + e)), "hash");
            assertEq(at, 1000 + uint256(e) * 100, "anchoredAt of that epoch");
            assertEq(bl, 10 + uint256(e) * 7, "anchoredBlock of that epoch");
            assertEq(st, 1);
        }
        // registered* is the epoch-0 entry
        (,,,,,, uint64 rat, uint64 rbl) = rooms.getDocument(room, id);
        assertEq(rat, 1000);
        assertEq(rbl, 10);
        _assertLogHead(room);
    }

    function test_anchorsPageEqualsAnchorAt() public {
        ILiroRooms.AnchorOp memory op = _first(room, bytes32(uint256(1)));
        _anchorAs(uploader, op);
        bytes32 prev = op.manifestHash;
        for (uint64 e = 1; e <= 9; ++e) {
            vm.warp(block.timestamp + 10);
            vm.roll(block.number + 1);
            _anchorAs(uploader, _next(room, op.docId, e, prev, bytes32(uint256(200 + e))));
            prev = bytes32(uint256(200 + e));
        }
        for (uint64 from = 0; from <= 11; ++from) {
            for (uint64 n = 0; n <= 12; n += 3) {
                (bytes32[] memory hs, uint64[] memory ats, uint64[] memory bls) =
                    rooms.anchorsPage(room, op.docId, from, n);
                uint256 expected = from > 9 ? 0 : (10 - from < n ? 10 - from : n);
                assertEq(hs.length, expected);
                for (uint256 i; i < hs.length; ++i) {
                    (bytes32 h, uint64 a, uint64 b,) = rooms.anchorAt(room, op.docId, from + uint64(i));
                    assertEq(hs[i], h);
                    assertEq(ats[i], a);
                    assertEq(bls[i], b);
                }
            }
        }
        vm.expectRevert(ILiroRooms.BatchTooLarge.selector);
        rooms.anchorsPage(room, op.docId, 0, 65);
    }

    function test_anchorAtUnknownAndFutureReturnZeros() public {
        bytes32 id = _doc(room, 1);
        (bytes32 h, uint64 a, uint64 b, uint8 s) = rooms.anchorAt(room, id, 1);
        assertEq(h, 0);
        assertEq(a, 0);
        assertEq(b, 0);
        assertEq(s, 0);
        (h,,, s) = rooms.anchorAt(room, bytes32(uint256(5)), 0);
        assertEq(h, 0);
        assertEq(s, 0);
        (bytes32[] memory hs,,) = rooms.anchorsPage(room, bytes32(uint256(5)), 0, 10);
        assertEq(hs.length, 0);
    }

    function test_getDocumentUnknownIsZeros() public view {
        (bytes32 mh, uint64 e, uint8 fv, uint8 st, uint64 at, uint64 bl, uint64 rat, uint64 rbl) =
            rooms.getDocument(room, bytes32(uint256(1)));
        assertEq(mh, 0);
        assertEq(e + fv + st + at + bl + rat + rbl, 0);
    }

    function test_getDocumentsMatchesGetDocument() public {
        bytes32 a = _doc(room, 1);
        bytes32 b = _doc(room, 2);
        _anchorAs(uploader, _next(room, b, 1, bytes32(uint256(2)), bytes32(uint256(22))));
        vm.warp(block.timestamp + 50);
        _anchorAs(uploader, _next(room, b, 2, bytes32(uint256(22)), bytes32(uint256(23))));
        bytes32[] memory ids = new bytes32[](3);
        ids[0] = a;
        ids[1] = b;
        ids[2] = bytes32(uint256(99)); // unknown
        (bytes32[] memory hs, uint256[] memory metas, uint256[] memory regs) = rooms.getDocuments(room, ids);
        for (uint256 i; i < 2; ++i) {
            (bytes32 mh, uint64 e, uint8 fv, uint8 st, uint64 at, uint64 bl, uint64 rat, uint64 rbl) =
                rooms.getDocument(room, ids[i]);
            assertEq(hs[i], mh);
            assertEq(uint64(metas[i]), e);
            assertEq(uint8(metas[i] >> 192), fv);
            assertEq(uint8(metas[i] >> 200), st);
            assertEq(uint64(metas[i] >> 64), at);
            assertEq(uint64(metas[i] >> 128), bl);
            assertEq(uint64(regs[i]), rat);
            assertEq(uint64(regs[i] >> 64), rbl);
        }
        assertEq(hs[2], 0);
        assertEq(metas[2], 0);
        assertEq(regs[2], 0);
    }

    function test_relayerMayAnchorInADefaultRoom() public {
        ILiroRooms.AnchorOp memory op = _first(room, bytes32(uint256(5)));
        _anchorAs(relayer, op);
        (,,, uint8 st,,,,) = rooms.getDocument(room, op.docId);
        assertEq(st, 1, "no RELAYED bit without policy (ii)");
        _anchorAs(relayer, _next(room, op.docId, 1, op.manifestHash, bytes32(uint256(6))));
        _assertLogHead(room);
    }

    // ---------------------------------------------------------------- the order of checks (section 2.2)

    function test_unknownRoom() public {
        ILiroRooms.AnchorOp memory op = _first(bytes32(uint256(0xbad)), bytes32(uint256(1)));
        vm.expectRevert(ILiroRooms.UnknownRoom.selector);
        _anchorAs(uploader, op);
    }

    function test_pausedAndMigrated() public {
        ILiroRooms.AnchorOp memory op = _first(room, bytes32(uint256(1)));
        vm.prank(guardian);
        rooms.pause(room);
        vm.expectRevert(ILiroRooms.RoomPaused.selector);
        _anchorAs(uploader, op);
        vm.prank(admin);
        rooms.unpause(room);

        vm.startPrank(admin);
        rooms.proposeMigration(room, address(this), bytes32(uint256(9)));
        rooms.executeMigration(room);
        vm.stopPrank();
        vm.expectRevert(ILiroRooms.RoomMigrated.selector);
        _anchorAs(uploader, op);
    }

    function test_notAuthorized() public {
        ILiroRooms.AnchorOp memory op = _first(room, bytes32(uint256(1)));
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        _anchorAs(stranger, op);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        _anchorAs(admin, op); // the admin is not an uploader
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        _anchorAs(grantor, op);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        _anchorAs(guardian, op);
    }

    function test_emptyFieldsAndFormatVersion() public {
        ILiroRooms.AnchorOp memory op = _first(room, bytes32(uint256(1)));
        op.manifestHash = 0;
        vm.expectRevert(ILiroRooms.EmptyField.selector);
        _anchorAs(uploader, op);
        op = _first(room, bytes32(uint256(1)));
        op.docId = 0;
        vm.expectRevert(ILiroRooms.EmptyField.selector);
        _anchorAs(uploader, op);
        op = _first(room, bytes32(uint256(1)));
        op.formatVersion = 1;
        vm.expectRevert(ILiroRooms.BadFormatVersion.selector);
        _anchorAs(uploader, op);
        op.formatVersion = 3;
        vm.expectRevert(ILiroRooms.BadFormatVersion.selector);
        _anchorAs(uploader, op);
    }

    function test_epochZeroRules() public {
        ILiroRooms.AnchorOp memory op = _first(room, bytes32(uint256(1)));
        _anchorAs(uploader, op);
        vm.expectRevert(ILiroRooms.WrongEpoch.selector); // it exists
        _anchorAs(uploader, op);

        ILiroRooms.AnchorOp memory p = _first(room, bytes32(uint256(2)));
        p.prevManifestHash = bytes32(uint256(1));
        vm.expectRevert(ILiroRooms.PrevMismatch.selector);
        _anchorAs(uploader, p);

        ILiroRooms.AnchorOp memory d = _first(room, bytes32(uint256(3)));
        d.docId = bytes32(uint256(0xabc));
        vm.expectRevert(ILiroRooms.BadDocId.selector);
        _anchorAs(uploader, d);
        // the docId derives from this room: another room's id for the same hash is refused
        d.docId = _docId(bytes32(uint256(1234)), d.manifestHash);
        vm.expectRevert(ILiroRooms.BadDocId.selector);
        _anchorAs(uploader, d);
    }

    function test_advanceRules() public {
        ILiroRooms.AnchorOp memory op = _first(room, bytes32(uint256(1)));
        _anchorAs(uploader, op);
        bytes32 id = op.docId;
        bytes32 h0 = op.manifestHash;

        vm.expectRevert(ILiroRooms.UnknownDocument.selector);
        _anchorAs(uploader, _next(room, bytes32(uint256(77)), 1, h0, bytes32(uint256(2))));
        vm.expectRevert(ILiroRooms.WrongEpoch.selector); // a jump
        _anchorAs(uploader, _next(room, id, 2, h0, bytes32(uint256(2))));
        vm.expectRevert(ILiroRooms.PrevMismatch.selector);
        _anchorAs(uploader, _next(room, id, 1, bytes32(uint256(999)), bytes32(uint256(2))));
        vm.expectRevert(ILiroRooms.NoChange.selector);
        _anchorAs(uploader, _next(room, id, 1, h0, h0));

        _anchorAs(uploader, _next(room, id, 1, h0, bytes32(uint256(2))));
        vm.expectRevert(ILiroRooms.StaleEpoch.selector); // behind now
        _anchorAs(uploader, _next(room, id, 1, h0, bytes32(uint256(3))));
        // a revert changes nothing and emits nothing
        _assertLogHead(room);
    }

    function test_retiredIsTerminal() public {
        bytes32 id = _doc(room, 1);
        vm.prank(grantor);
        rooms.retireDocument(room, id);
        vm.expectRevert(ILiroRooms.Retired.selector);
        _anchorAs(uploader, _next(room, id, 1, bytes32(uint256(1)), bytes32(uint256(2))));
        vm.expectRevert(ILiroRooms.Retired.selector);
        _anchorAs(uploader, _first(room, bytes32(uint256(1))));
        (,,, uint8 st,,,,) = rooms.getDocument(room, id);
        assertEq(st, 2);
        (,,, uint8 s2) = rooms.anchorAt(room, id, 0);
        assertEq(s2, 2);
    }

    // ---------------------------------------------------------------- batch

    function test_batchAnchorsEveryOp() public {
        ILiroRooms.AnchorOp[] memory ops = new ILiroRooms.AnchorOp[](5);
        for (uint256 i; i < 5; ++i) {
            ops[i] = _first(room, bytes32(i + 1));
        }
        vm.prank(relayer);
        rooms.anchorBatch(ops);
        assertEq(rooms.docCount(room), 5);
        for (uint256 i; i < 5; ++i) {
            assertEq(rooms.docsPage(room, 0, 10)[i], ops[i].docId, "insertion order");
        }
        _assertLogHead(room);
    }

    function test_batchIsAtomic() public {
        ILiroRooms.AnchorOp[] memory ops = new ILiroRooms.AnchorOp[](3);
        ops[0] = _first(room, bytes32(uint256(1)));
        ops[1] = _first(room, bytes32(uint256(2)));
        ops[2] = _first(room, bytes32(uint256(1))); // a duplicate of the first op
        vm.prank(uploader);
        vm.expectRevert(ILiroRooms.WrongEpoch.selector);
        rooms.anchorBatch(ops);
        assertEq(rooms.docCount(room), 0, "nothing persisted");
        (bytes32 mh,,,) = rooms.anchorAt(room, ops[0].docId, 0);
        assertEq(mh, 0);
    }

    function test_batchLimits() public {
        vm.prank(uploader);
        vm.expectRevert(ILiroRooms.EmptyField.selector);
        rooms.anchorBatch(new ILiroRooms.AnchorOp[](0));
        ILiroRooms.AnchorOp[] memory ops = new ILiroRooms.AnchorOp[](65);
        for (uint256 i; i < 65; ++i) {
            ops[i] = _first(room, bytes32(i + 1));
        }
        vm.prank(uploader);
        vm.expectRevert(ILiroRooms.BatchTooLarge.selector);
        rooms.anchorBatch(ops);
        ILiroRooms.AnchorOp[] memory sixtyFour = new ILiroRooms.AnchorOp[](64);
        for (uint256 i; i < 64; ++i) {
            sixtyFour[i] = ops[i];
        }
        vm.prank(uploader);
        rooms.anchorBatch(sixtyFour);
        assertEq(rooms.docCount(room), 64);
    }

    function test_batchSeveralEditsOfOneDocument() public {
        ILiroRooms.AnchorOp memory op = _first(room, bytes32(uint256(1)));
        ILiroRooms.AnchorOp[] memory ops = new ILiroRooms.AnchorOp[](3);
        ops[0] = op;
        ops[1] = _next(room, op.docId, 1, op.manifestHash, bytes32(uint256(2)));
        ops[2] = _next(room, op.docId, 2, bytes32(uint256(2)), bytes32(uint256(3)));
        vm.prank(uploader);
        rooms.anchorBatch(ops);
        (bytes32 mh, uint64 e,,,,,,) = rooms.getDocument(room, op.docId);
        assertEq(mh, bytes32(uint256(3)));
        assertEq(e, 2);
        _assertLogHead(room);
    }
}
