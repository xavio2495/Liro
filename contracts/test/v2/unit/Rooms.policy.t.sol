// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {RoomsBase} from "../helpers/RoomsBase.sol";
import {ILiroRooms} from "../../../src/v2/ILiroRooms.sol";

/// Policy (ii): flag ADMIN_CONFIRM. A RELAYED anchor can be superseded by the admin or a guardian within the window.
contract RoomsPolicyTest is RoomsBase {
    bytes32 room;
    bytes32 id;
    bytes32 h0;

    function setUp() public override {
        super.setUp();
        room = _newRoom(1, 16, 0);
        ILiroRooms.AnchorOp memory op = _first(room, bytes32(uint256(1)));
        id = op.docId;
        h0 = op.manifestHash;
        _anchorAs(uploader, op);
    }

    function _status() internal view returns (uint8 st) {
        (,,, st,,,,) = rooms.getDocument(room, id);
    }

    function test_relayedBitOnlyForRelayerOnlyCallers() public {
        assertEq(_status(), 1, "an uploader's anchor is not relayed");
        _anchorAs(relayer, _next(room, id, 1, h0, bytes32(uint256(2))));
        assertEq(_status(), 0x11, "ACTIVE | RELAYED");
        (,,, uint8 st) = rooms.anchorAt(room, id, 1);
        assertEq(st, 0x11);
        (,,, uint8 st0) = rooms.anchorAt(room, id, 0);
        assertEq(st0, 1, "past epochs report ACTIVE only");
        // an uploader's advance clears the bit
        _anchorAs(uploader, _next(room, id, 2, bytes32(uint256(2)), bytes32(uint256(3))));
        assertEq(_status(), 1);
    }

    function test_holderOfBothRolesActsAsAnUploader() public {
        address both = makeAddr("both");
        vm.prank(admin);
        bytes32 pid = rooms.proposeRoles(room, both, 9);
        vm.prank(admin);
        rooms.executeRoles(pid);
        _anchorAs(both, _next(room, id, 1, h0, bytes32(uint256(2))));
        assertEq(_status(), 1);
    }

    function test_adminSupersedesARelayedAnchorInsideTheWindow() public {
        _anchorAs(relayer, _next(room, id, 1, h0, bytes32(uint256(666)))); // junk
        vm.warp(block.timestamp + 100);
        vm.roll(block.number + 5);
        vm.expectEmit(true, true, false, true, address(rooms));
        emit ILiroRooms.DocumentSuperseded(room, id, 1, bytes32(uint256(2)), 2);
        // prevManifestHash is not compared on this path
        _anchorAs(admin, _next(room, id, 1, bytes32(0), bytes32(uint256(2))));
        (bytes32 mh, uint64 e,, uint8 st, uint64 at, uint64 bl,,) = rooms.getDocument(room, id);
        assertEq(mh, bytes32(uint256(2)));
        assertEq(e, 1, "the epoch is kept");
        assertEq(st, 1, "the RELAYED bit is cleared");
        assertEq(at, block.timestamp, "the time is refreshed");
        assertEq(bl, block.number);
        // the epoch-0 entry and registered* are untouched
        (,,,,,, uint64 rat,) = rooms.getDocument(room, id);
        assertGt(rat, 0);
        // the superseding anchor can be extended by its prev
        _anchorAs(uploader, _next(room, id, 2, bytes32(uint256(2)), bytes32(uint256(3))));
        _assertLogHead(room);
    }

    function test_guardianSupersedes() public {
        _anchorAs(relayer, _next(room, id, 1, h0, bytes32(uint256(666))));
        _anchorAs(guardian, _next(room, id, 1, bytes32(0), bytes32(uint256(2))));
        (bytes32 mh,,,,,,,) = rooms.getDocument(room, id);
        assertEq(mh, bytes32(uint256(2)));
    }

    function test_adminWhoIsAlsoAnUploaderMaySupersede() public {
        vm.prank(admin);
        bytes32 pid = rooms.proposeRoles(room, admin, 1);
        vm.prank(admin);
        rooms.executeRoles(pid);
        _anchorAs(relayer, _next(room, id, 1, h0, bytes32(uint256(666))));
        _anchorAs(admin, _next(room, id, 1, bytes32(0), bytes32(uint256(2))));
        (bytes32 mh,,,,,,,) = rooms.getDocument(room, id);
        assertEq(mh, bytes32(uint256(2)));
    }

    function test_theWindowCloses() public {
        _anchorAs(relayer, _next(room, id, 1, h0, bytes32(uint256(666))));
        vm.warp(block.timestamp + 600); // still inside (not greater than 600)
        _anchorAs(admin, _next(room, id, 1, bytes32(0), bytes32(uint256(2))));

        _anchorAs(relayer, _next(room, id, 2, bytes32(uint256(2)), bytes32(uint256(667))));
        vm.warp(block.timestamp + 601);
        vm.expectRevert(ILiroRooms.StaleEpoch.selector);
        _anchorAs(admin, _next(room, id, 2, bytes32(0), bytes32(uint256(3))));
    }

    function test_onlyARelayedAnchorCanBeSuperseded() public {
        _anchorAs(uploader, _next(room, id, 1, h0, bytes32(uint256(2)))); // not relayed
        vm.expectRevert(ILiroRooms.StaleEpoch.selector);
        _anchorAs(admin, _next(room, id, 1, bytes32(0), bytes32(uint256(3))));
    }

    function test_uploadersAndRelayersCannotSupersede() public {
        _anchorAs(relayer, _next(room, id, 1, h0, bytes32(uint256(666))));
        vm.expectRevert(ILiroRooms.StaleEpoch.selector);
        _anchorAs(relayer, _next(room, id, 1, bytes32(0), bytes32(uint256(2))));
        vm.expectRevert(ILiroRooms.StaleEpoch.selector);
        _anchorAs(uploader, _next(room, id, 1, bytes32(0), bytes32(uint256(2))));
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        _anchorAs(stranger, _next(room, id, 1, bytes32(0), bytes32(uint256(2))));
    }

    function test_adminAndGuardianCannotAnchorOrAdvance() public {
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        _anchorAs(admin, _first(room, bytes32(uint256(5))));
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        _anchorAs(admin, _next(room, id, 1, h0, bytes32(uint256(2))));
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        _anchorAs(guardian, _next(room, id, 1, h0, bytes32(uint256(2))));
    }

    function test_supersedeNeedsADifferentHash() public {
        _anchorAs(relayer, _next(room, id, 1, h0, bytes32(uint256(666))));
        vm.expectRevert(ILiroRooms.NoChange.selector);
        _anchorAs(admin, _next(room, id, 1, bytes32(0), bytes32(uint256(666))));
    }

    function test_epochZeroCannotBeSuperseded() public {
        ILiroRooms.AnchorOp memory op = _first(room, bytes32(uint256(8)));
        _anchorAs(relayer, op);
        // the docId binds the epoch-0 hash, so there is nothing to replace
        ILiroRooms.AnchorOp memory again = op;
        again.manifestHash = bytes32(uint256(9));
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        _anchorAs(admin, again);
    }

    function test_noPolicyNoSupersede() public {
        bytes32 plain = _newRoom(2, 0, 0);
        ILiroRooms.AnchorOp memory op = _first(plain, bytes32(uint256(1)));
        _anchorAs(relayer, op);
        _anchorAs(relayer, _next(plain, op.docId, 1, op.manifestHash, bytes32(uint256(2))));
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        _anchorAs(admin, _next(plain, op.docId, 1, bytes32(0), bytes32(uint256(3))));
        (,,, uint8 st,,,,) = rooms.getDocument(plain, op.docId);
        assertEq(st, 1, "no RELAYED bit without the policy");
    }
}
