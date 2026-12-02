// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {RoomsBase} from "../helpers/RoomsBase.sol";
import {ILiroRooms} from "../../../src/v2/ILiroRooms.sol";

/// revokeLeaves, retireDocument, attestAccess, anchorReceipts, chat.
contract RoomsMarkersTest is RoomsBase {
    bytes32 room;
    bytes32 id;

    function setUp() public override {
        super.setUp();
        room = _newRoom(1, 0, 0);
        id = _doc(room, 1);
    }

    function _leaves(uint256 n, uint256 seed) internal pure returns (bytes32[] memory l) {
        l = new bytes32[](n);
        for (uint256 i; i < n; ++i) {
            l[i] = keccak256(abi.encode(seed, i));
        }
    }

    // ---------------------------------------------------------------- revoke

    function test_revokeLeavesEmitsOnlyTheNewOnes() public {
        bytes32[] memory a = _leaves(3, 1);
        vm.warp(5000);
        vm.prank(grantor);
        rooms.revokeLeaves(room, id, a);
        uint64[] memory at = rooms.isRevoked(room, id, a);
        assertEq(at[0], 5000);
        assertEq(at[2], 5000);

        // a call with one old leaf, one new leaf and a duplicate of the new one
        bytes32[] memory mix = new bytes32[](3);
        mix[0] = a[1];
        mix[1] = bytes32(uint256(0xfeed));
        mix[2] = bytes32(uint256(0xfeed));
        vm.warp(6000);
        vm.prank(guardian);
        rooms.revokeLeaves(room, id, mix);
        bytes32[] memory only = new bytes32[](1);
        only[0] = bytes32(uint256(0xfeed));
        uint64[] memory at2 = rooms.isRevoked(room, id, mix);
        assertEq(at2[0], 5000, "the old marker is never overwritten");
        assertEq(at2[1], 6000);
        _assertLogHead(room); // the ghost decodes LeavesRevoked and so checks the emitted set
    }

    function test_revokeLeavesErrors() public {
        vm.prank(grantor);
        vm.expectRevert(ILiroRooms.NoChange.selector);
        rooms.revokeLeaves(room, id, new bytes32[](0));
        bytes32[] memory l = _leaves(1, 2);
        vm.prank(stranger);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.revokeLeaves(room, id, l);
        vm.prank(uploader);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.revokeLeaves(room, id, l);
        vm.prank(grantor);
        vm.expectRevert(ILiroRooms.UnknownRoom.selector);
        rooms.revokeLeaves(bytes32(uint256(5)), id, l);
        bytes32[] memory z = new bytes32[](1);
        vm.prank(grantor);
        vm.expectRevert(ILiroRooms.EmptyField.selector);
        rooms.revokeLeaves(room, id, z);
        vm.prank(grantor);
        rooms.revokeLeaves(room, id, l);
        vm.prank(grantor);
        vm.expectRevert(ILiroRooms.NoChange.selector); // nothing new
        rooms.revokeLeaves(room, id, l);
    }

    function test_revokeLeavesLimit() public {
        bytes32[] memory l = _leaves(256, 3);
        vm.prank(admin); // the admin may revoke too
        rooms.revokeLeaves(room, id, l);
        bytes32[] memory tooMany = _leaves(257, 4);
        vm.prank(admin);
        vm.expectRevert(ILiroRooms.BatchTooLarge.selector);
        rooms.revokeLeaves(room, id, tooMany);
        _assertLogHead(room);
    }

    function test_revokeBeforeTheDocumentExists() public {
        bytes32 future = _docId(room, bytes32(uint256(555)));
        bytes32[] memory l = _leaves(2, 5);
        vm.prank(grantor);
        rooms.revokeLeaves(room, future, l);
        _anchorAs(uploader, _first(room, bytes32(uint256(555))));
        assertGt(rooms.isRevoked(room, future, l)[0], 0);
    }

    function test_revokeIsNeverBlockedByPause() public {
        vm.prank(guardian);
        rooms.pause(room);
        vm.prank(guardian);
        rooms.revokeLeaves(room, id, _leaves(1, 6));
    }

    function test_isRevokedPageLimit() public {
        vm.expectRevert(ILiroRooms.BatchTooLarge.selector);
        rooms.isRevoked(room, id, _leaves(257, 7));
    }

    // ---------------------------------------------------------------- retire

    function test_retire() public {
        vm.prank(stranger);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.retireDocument(room, id);
        vm.prank(uploader);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.retireDocument(room, id);
        vm.prank(admin);
        vm.expectRevert(ILiroRooms.UnknownDocument.selector);
        rooms.retireDocument(room, bytes32(uint256(8)));
        vm.expectEmit(true, true, false, true, address(rooms));
        emit ILiroRooms.DocumentRetired(room, id);
        vm.prank(grantor);
        rooms.retireDocument(room, id);
        vm.prank(admin);
        vm.expectRevert(ILiroRooms.Retired.selector);
        rooms.retireDocument(room, id);
        // it stays enumerable and its history stays readable
        assertEq(rooms.docCount(room), 1);
        (bytes32 mh,,,) = rooms.anchorAt(room, id, 0);
        assertTrue(mh != 0);
        _assertLogHead(room);
    }

    // ---------------------------------------------------------------- attest

    function _attRoom() internal returns (bytes32 r, bytes32[] memory leaves, bytes32 docId) {
        r = _newRoom(9, 2, 0); // PUBLIC_ATTESTATION
        leaves = new bytes32[](4);
        for (uint256 i; i < 4; ++i) {
            leaves[i] = keccak256(abi.encode("leaf", i));
        }
        (bytes32 root,) = _tree(leaves, 0);
        ILiroRooms.AnchorOp memory op = _first(r, bytes32(uint256(1)));
        op.memberRoot = root;
        _anchorAs(uploader, op);
        docId = op.docId;
    }

    function test_attestAccess() public {
        (bytes32 r, bytes32[] memory leaves, bytes32 d) = _attRoom();
        for (uint256 i; i < 4; ++i) {
            (, bytes32[] memory proof) = _tree(leaves, i);
            vm.expectEmit(true, true, false, true, address(rooms));
            emit ILiroRooms.AccessAttested(r, d, 0, leaves[i]);
            vm.prank(stranger); // no role needed: the proof is the credential
            rooms.attestAccess(r, d, 0, leaves[i], i, proof);
        }
        (, bytes32[] memory p0) = _tree(leaves, 0);
        vm.expectRevert(ILiroRooms.AlreadyAttested.selector);
        rooms.attestAccess(r, d, 0, leaves[0], 0, p0);
        _assertLogHead(r);
    }

    function test_attestAccessRejections() public {
        (bytes32 r, bytes32[] memory leaves, bytes32 d) = _attRoom();
        (, bytes32[] memory p1) = _tree(leaves, 1);
        vm.expectRevert(ILiroRooms.BadProof.selector); // wrong index
        rooms.attestAccess(r, d, 0, leaves[1], 0, p1);
        vm.expectRevert(ILiroRooms.BadProof.selector); // index outside the tree
        rooms.attestAccess(r, d, 0, leaves[1], 5, p1);
        vm.expectRevert(ILiroRooms.BadProof.selector); // a leaf that is not in the tree
        rooms.attestAccess(r, d, 0, bytes32(uint256(5)), 1, p1);
        vm.expectRevert(ILiroRooms.WrongEpoch.selector);
        rooms.attestAccess(r, d, 1, leaves[1], 1, p1);
        vm.expectRevert(ILiroRooms.UnknownDocument.selector);
        rooms.attestAccess(r, bytes32(uint256(3)), 0, leaves[1], 1, p1);

        // revoked leaves cannot attest
        vm.prank(grantor);
        bytes32[] memory one = new bytes32[](1);
        one[0] = leaves[1];
        rooms.revokeLeaves(r, d, one);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.attestAccess(r, d, 0, leaves[1], 1, p1);

        // a retired document refuses
        vm.prank(grantor);
        rooms.retireDocument(r, d);
        (, bytes32[] memory p2) = _tree(leaves, 2);
        vm.expectRevert(ILiroRooms.Retired.selector);
        rooms.attestAccess(r, d, 0, leaves[2], 2, p2);
    }

    function test_aNodeInsideTheTreeCannotPassForALeaf() public {
        (bytes32 r, bytes32[] memory leaves, bytes32 d) = _attRoom();
        // the left child of the root is a node at depth 1; its proof is one level short
        bytes32 n0 = _node(leaves[0], leaves[1]);
        bytes32[] memory shortProof = new bytes32[](1);
        shortProof[0] = _node(leaves[2], leaves[3]);
        vm.expectRevert(ILiroRooms.BadProof.selector);
        rooms.attestAccess(r, d, 0, n0, 0, shortProof);
        // the real leaves still work
        (, bytes32[] memory p0) = _tree(leaves, 0);
        rooms.attestAccess(r, d, 0, leaves[0], 0, p0);
    }

    function test_attestNeedsThePublicAttestationFlag() public {
        (, bytes32[] memory proof) = _tree(_leaves(2, 1), 0);
        vm.expectRevert(ILiroRooms.NotEnabled.selector);
        rooms.attestAccess(room, id, 0, bytes32(uint256(1)), 0, proof);
        vm.expectRevert(ILiroRooms.UnknownRoom.selector);
        rooms.attestAccess(bytes32(uint256(3)), id, 0, bytes32(uint256(1)), 0, proof);
    }

    function test_attestationRoomsRequireAMemberRootAndReplaceItPerEpoch() public {
        bytes32 r = _newRoom(10, 2, 0);
        ILiroRooms.AnchorOp memory op = _first(r, bytes32(uint256(1)));
        vm.expectRevert(ILiroRooms.EmptyField.selector);
        _anchorAs(uploader, op);

        bytes32[] memory l0 = _leaves(2, 11);
        (bytes32 root0, bytes32[] memory pr0) = _tree(l0, 0);
        op.memberRoot = root0;
        _anchorAs(uploader, op);
        // epoch 1 with a new member set
        bytes32[] memory l1 = _leaves(2, 12);
        (bytes32 root1, bytes32[] memory pr1) = _tree(l1, 1);
        ILiroRooms.AnchorOp memory e1 = _next(r, op.docId, 1, op.manifestHash, bytes32(uint256(2)));
        e1.memberRoot = root1;
        _anchorAs(uploader, e1);
        vm.expectRevert(ILiroRooms.WrongEpoch.selector); // the epoch-0 tree is gone
        rooms.attestAccess(r, op.docId, 0, l0[0], 0, pr0);
        rooms.attestAccess(r, op.docId, 1, l1[1], 1, pr1);
    }

    function test_dedupeIsPerEpoch() public {
        bytes32 r = _newRoom(11, 2, 0);
        bytes32[] memory l = _leaves(2, 13);
        (bytes32 root, bytes32[] memory p) = _tree(l, 0);
        ILiroRooms.AnchorOp memory op = _first(r, bytes32(uint256(1)));
        op.memberRoot = root;
        _anchorAs(uploader, op);
        rooms.attestAccess(r, op.docId, 0, l[0], 0, p);
        ILiroRooms.AnchorOp memory e1 = _next(r, op.docId, 1, op.manifestHash, bytes32(uint256(2)));
        e1.memberRoot = root; // the same members carry over
        _anchorAs(uploader, e1);
        rooms.attestAccess(r, op.docId, 1, l[0], 0, p); // the same leaf may attest again in the new epoch
    }

    // ---------------------------------------------------------------- receipts

    function test_anchorReceipts() public {
        vm.warp(1_000_000);
        vm.expectEmit(true, false, false, true, address(rooms));
        emit ILiroRooms.ReceiptsAnchored(room, bytes32(uint256(1)), 5, 100, 200);
        vm.prank(relayer);
        rooms.anchorReceipts(room, bytes32(uint256(1)), 5, 100, 200);
        vm.prank(uploader);
        rooms.anchorReceipts(room, bytes32(uint256(2)), 1, 100, 1_000_000 + 300); // within the 5-minute skew
        vm.prank(grantor);
        rooms.anchorReceipts(room, bytes32(uint256(3)), 1, 5, 5);
        _assertLogHead(room);
    }

    function test_anchorReceiptsErrors() public {
        vm.warp(1_000_000);
        vm.prank(stranger);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.anchorReceipts(room, bytes32(uint256(1)), 1, 1, 2);
        vm.prank(guardian);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.anchorReceipts(room, bytes32(uint256(1)), 1, 1, 2);
        vm.startPrank(relayer);
        vm.expectRevert(ILiroRooms.EmptyField.selector);
        rooms.anchorReceipts(room, 0, 1, 1, 2);
        vm.expectRevert(ILiroRooms.EmptyField.selector);
        rooms.anchorReceipts(room, bytes32(uint256(1)), 0, 1, 2);
        vm.expectRevert(ILiroRooms.BadTimestamp.selector);
        rooms.anchorReceipts(room, bytes32(uint256(1)), 1, 3, 2);
        vm.expectRevert(ILiroRooms.BadTimestamp.selector);
        rooms.anchorReceipts(room, bytes32(uint256(1)), 1, 1, 1_000_000 + 301);
        vm.expectRevert(ILiroRooms.UnknownRoom.selector);
        rooms.anchorReceipts(bytes32(uint256(4)), bytes32(uint256(1)), 1, 1, 2);
        vm.stopPrank();
    }

    // ---------------------------------------------------------------- chat

    function test_chatEventsNeedTheFlagAndARole() public {
        vm.prank(uploader);
        vm.expectRevert(ILiroRooms.NotEnabled.selector);
        rooms.openChannel(room, bytes32(uint256(1)), bytes32(uint256(2)));

        bytes32 chat = _newRoom(12, 4, 0);
        vm.prank(stranger);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.openChannel(chat, bytes32(uint256(1)), bytes32(uint256(2)));
        vm.prank(relayer);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.openChannel(chat, bytes32(uint256(1)), bytes32(uint256(2)));
        vm.prank(guardian);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.anchorTranscript(chat, bytes32(uint256(1)), bytes32(uint256(2)), 3);

        vm.prank(uploader);
        rooms.openChannel(chat, bytes32(uint256(1)), bytes32(uint256(2)));
        vm.prank(grantor);
        rooms.anchorTranscript(chat, bytes32(uint256(1)), bytes32(uint256(2)), 3);
        vm.prank(uploader);
        vm.expectRevert(ILiroRooms.EmptyField.selector);
        rooms.openChannel(chat, 0, bytes32(uint256(2)));
        vm.prank(uploader);
        vm.expectRevert(ILiroRooms.EmptyField.selector);
        rooms.anchorTranscript(chat, bytes32(uint256(1)), bytes32(uint256(2)), 0);
        _assertLogHead(chat);

        vm.prank(guardian);
        rooms.pause(chat);
        vm.prank(uploader);
        vm.expectRevert(ILiroRooms.RoomPaused.selector);
        rooms.openChannel(chat, bytes32(uint256(5)), bytes32(uint256(2)));
    }
}
