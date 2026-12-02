// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {RoomsBase} from "../helpers/RoomsBase.sol";
import {ILiroRooms} from "../../../src/v2/ILiroRooms.sol";

/// Authorisation edges that the unit suites leave to the happy path: in a policy room the admin and a guardian may only
/// supersede, never start or advance a document; and only the admin proposes a migration.
contract LiroRoomsAuthTest is RoomsBase {
    bytes32 room;
    bytes32 id;
    bytes32 h0;

    function setUp() public override {
        super.setUp();
        room = _newRoom(1, 16, 0); // ADMIN_CONFIRM
        ILiroRooms.AnchorOp memory op = _first(room, bytes32(uint256(1)));
        id = op.docId;
        h0 = op.manifestHash;
        _anchorAs(uploader, op);
    }

    function test_adminAndGuardianCannotStartADocumentInAPolicyRoom() public {
        ILiroRooms.AnchorOp memory op = _first(room, bytes32(uint256(50)));
        address[2] memory who = [admin, guardian];
        for (uint256 i; i < 2; ++i) {
            vm.expectRevert(ILiroRooms.NotAuthorized.selector);
            _anchorAs(who[i], op);
        }
    }

    function test_adminAndGuardianCannotAdvanceADocumentInAPolicyRoom() public {
        ILiroRooms.AnchorOp memory op = _next(room, id, 1, h0, bytes32(uint256(2)));
        address[2] memory who = [admin, guardian];
        for (uint256 i; i < 2; ++i) {
            vm.expectRevert(ILiroRooms.NotAuthorized.selector);
            _anchorAs(who[i], op);
        }
        // nothing moved
        (, uint64 epoch,,,,,,) = rooms.getDocument(room, id);
        assertEq(epoch, 0);
    }

    function test_aStrangerIsRefusedEverywhereInAPolicyRoom() public {
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        _anchorAs(stranger, _first(room, bytes32(uint256(51))));
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        _anchorAs(stranger, _next(room, id, 1, h0, bytes32(uint256(2))));
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        _anchorAs(stranger, _next(room, id, 0, bytes32(0), bytes32(uint256(2)))); // the supersede path too
    }

    function test_onlyTheAdminProposesAMigration() public {
        address target = address(rooms); // has code
        address[4] memory nobody = [guardian, uploader, grantor, stranger];
        for (uint256 i; i < nobody.length; ++i) {
            vm.prank(nobody[i]);
            vm.expectRevert(ILiroRooms.NotAuthorized.selector);
            rooms.proposeMigration(room, target, bytes32(uint256(9)));
        }
        (,,, address to,) = rooms.getRoom(room);
        assertEq(to, address(0));
    }

    function test_epochZeroOfAnExistingDocumentCannotBeStartedAgain() public {
        vm.expectRevert(ILiroRooms.WrongEpoch.selector);
        _anchorAs(uploader, _first(room, bytes32(uint256(1))));
    }
}
