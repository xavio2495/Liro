// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {RoomsBase} from "../helpers/RoomsBase.sol";
import {ILiroRooms} from "../../../src/v2/ILiroRooms.sol";
import {LiroKeyStatus} from "../../../src/v2/LiroKeyStatus.sol";

/// Unknown rooms on every write, and the paging limits of the views.
contract RoomsEdgesTest is RoomsBase {
    bytes32 constant NOPE = bytes32(uint256(0xdead));

    function test_everyWriteOnAnUnknownRoomReverts() public {
        bytes32[] memory l = new bytes32[](1);
        l[0] = bytes32(uint256(1));
        vm.startPrank(admin);
        vm.expectRevert(ILiroRooms.UnknownRoom.selector);
        rooms.retireDocument(NOPE, bytes32(uint256(1)));
        vm.expectRevert(ILiroRooms.UnknownRoom.selector);
        rooms.removeRoles(NOPE, stranger, 1);
        vm.expectRevert(ILiroRooms.UnknownRoom.selector);
        rooms.proposeAdmin(NOPE, stranger);
        vm.expectRevert(ILiroRooms.UnknownRoom.selector);
        rooms.acceptAdmin(NOPE);
        vm.expectRevert(ILiroRooms.UnknownRoom.selector);
        rooms.pause(NOPE);
        vm.expectRevert(ILiroRooms.UnknownRoom.selector);
        rooms.unpause(NOPE);
        vm.expectRevert(ILiroRooms.UnknownRoom.selector);
        rooms.proposeMigration(NOPE, address(rooms), bytes32(uint256(1)));
        vm.expectRevert(ILiroRooms.UnknownRoom.selector);
        rooms.executeMigration(NOPE);
        vm.expectRevert(ILiroRooms.UnknownRoom.selector);
        rooms.proposeCompromised(NOPE, stranger, 1);
        vm.expectRevert(ILiroRooms.UnknownRoom.selector);
        rooms.openChannel(NOPE, bytes32(uint256(1)), bytes32(uint256(1)));
        vm.expectRevert(ILiroRooms.UnknownRoom.selector);
        rooms.anchorTranscript(NOPE, bytes32(uint256(1)), bytes32(uint256(1)), 1);
        vm.stopPrank();
    }

    function test_theViewsCapTheirPages() public {
        bytes32 room = _newRoom(1, 0, 0);
        bytes32[] memory ids = new bytes32[](257);
        vm.expectRevert(ILiroRooms.BatchTooLarge.selector);
        rooms.getDocuments(room, ids);
        (bytes32[] memory hs,,) = rooms.getDocuments(room, new bytes32[](256));
        assertEq(hs.length, 256, "exactly 256 is allowed");
    }

    function test_docsPageClipsAndOverRunsAreEmpty() public {
        bytes32 room = _newRoom(1, 0, 0);
        for (uint256 i; i < 5; ++i) {
            _doc(room, i + 1);
        }
        assertEq(rooms.docsPage(room, 0, 1000).length, 5, "n is clipped to the count");
        assertEq(rooms.docsPage(room, 3, 10).length, 2);
        assertEq(rooms.docsPage(room, 5, 10).length, 0);
        assertEq(rooms.docsPage(room, 99, 10).length, 0);
        assertEq(rooms.docsPage(room, 0, 0).length, 0);
    }

    function test_theKeyStatusBatchLimitIsReadable() public {
        assertEq(new LiroKeyStatus().MAX_BATCH(), 256);
    }
}
