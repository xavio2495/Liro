// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {LiroRooms} from "../../../src/v2/LiroRooms.sol";
import {ILiroRooms} from "../../../src/v2/ILiroRooms.sol";

/// cancelMigration (admin or a guardian OF THIS ROOM) and the narrowed cancelRoleChange (a compromise date: admin only).
contract LiroRoomsCancelTest is Test {
    LiroRooms rooms;
    LiroRooms target;
    address admin = address(0xAD);
    address guardian = address(0x61);
    address otherGuardian = address(0x62);
    address uploader = address(0xA1);
    address grantor = address(0x67);
    address relayer = address(0x68);
    address stranger = address(0xBAD);
    bytes32 roomId;
    bytes32 otherRoom;

    function setUp() public {
        vm.warp(1_700_000_000);
        rooms = new LiroRooms();
        target = new LiroRooms();
        address[] memory up = new address[](1);
        up[0] = uploader;
        address[] memory gr = new address[](1);
        gr[0] = grantor;
        address[] memory gd = new address[](1);
        gd[0] = guardian;
        address[] memory rl = new address[](1);
        rl[0] = relayer;
        vm.prank(admin);
        roomId = rooms.createRoom(bytes32(uint256(1)), admin, 1 days, 0, up, gr, gd, rl);
        // a second room where otherGuardian is a guardian: its role must mean nothing in the first
        address[] memory none = new address[](0);
        address[] memory gd2 = new address[](1);
        gd2[0] = otherGuardian;
        vm.prank(address(0xAD2));
        otherRoom = rooms.createRoom(bytes32(uint256(2)), address(0xAD2), 0, 0, none, none, gd2, none);
    }

    function _propose() internal {
        vm.prank(admin);
        rooms.proposeMigration(roomId, address(target), bytes32(uint256(77)));
    }

    function test_theAdminAndAGuardianOfThisRoomCanCancel() public {
        _propose();
        vm.prank(guardian);
        rooms.cancelMigration(roomId);
        (,,, address to, bytes32 nr) = rooms.getRoom(roomId);
        assertEq(to, address(0));
        assertEq(nr, bytes32(0));
        _propose();
        vm.prank(admin);
        rooms.cancelMigration(roomId);
    }

    function test_noOneElseCanCancel() public {
        _propose();
        address[5] memory nobody = [stranger, otherGuardian, uploader, grantor, relayer];
        for (uint256 i; i < nobody.length; ++i) {
            vm.prank(nobody[i]);
            vm.expectRevert(ILiroRooms.NotAuthorized.selector);
            rooms.cancelMigration(roomId);
        }
    }

    function test_aGuardianRemovedBeforeCannotCancel() public {
        _propose();
        vm.prank(admin);
        rooms.removeRoles(roomId, guardian, 4);
        vm.prank(guardian);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.cancelMigration(roomId);
    }

    function test_nothingPendingAndUnknownRoom() public {
        vm.prank(admin);
        vm.expectRevert(ILiroRooms.NoPending.selector);
        rooms.cancelMigration(roomId);
        vm.prank(admin);
        vm.expectRevert(ILiroRooms.UnknownRoom.selector);
        rooms.cancelMigration(bytes32(uint256(999)));
    }

    function test_aCancelledProposalCanNeverBeExecutedAndAFreshOneNeedsItsOwnDelay() public {
        _propose();
        vm.prank(guardian);
        rooms.cancelMigration(roomId);
        vm.warp(block.timestamp + 30 days);
        vm.prank(admin);
        vm.expectRevert(ILiroRooms.NoPending.selector);
        rooms.executeMigration(roomId);
        _propose(); // a new proposal restarts the clock
        vm.prank(admin);
        vm.expectRevert(ILiroRooms.TimelockActive.selector);
        rooms.executeMigration(roomId);
    }

    function test_afterExecutionTheMigrationCannotBeCancelled() public {
        _propose();
        vm.warp(block.timestamp + 1 days);
        vm.prank(admin);
        rooms.executeMigration(roomId);
        vm.prank(admin);
        vm.expectRevert(ILiroRooms.RoomMigrated.selector);
        rooms.cancelMigration(roomId);
        vm.prank(guardian);
        vm.expectRevert(ILiroRooms.RoomMigrated.selector);
        rooms.cancelMigration(roomId);
    }

    function test_aCancelWorksWhilePausedAndAdvancesTheLogHeadOnce() public {
        _propose();
        vm.prank(guardian);
        rooms.pause(roomId);
        (bytes32 h0, uint64 s0) = rooms.logHeadOf(roomId);
        vm.recordLogs();
        vm.prank(guardian);
        rooms.cancelMigration(roomId);
        (bytes32 h1, uint64 s1) = rooms.logHeadOf(roomId);
        assertEq(s1, s0 + 1);
        assertTrue(h1 != h0);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 n;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics[0] == ILiroRooms.MigrationCancelled.selector) ++n;
        }
        assertEq(n, 1);
    }

    function test_aGuardianCancelsACompromiseDateUnlessItIsTheSubject() public {
        // a role addition: the guardian may cancel
        vm.prank(admin);
        bytes32 add = rooms.proposeRoles(roomId, stranger, 1);
        vm.prank(guardian);
        rooms.cancelRoleChange(add);
        // a compromise date against the uploader (between 30 and 90 days back): a guardian may cancel it, a stranger not
        vm.prank(admin);
        bytes32 cmp = rooms.proposeCompromised(roomId, uploader, uint64(block.timestamp - 60 days));
        vm.prank(stranger);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.cancelRoleChange(cmp);
        vm.prank(guardian);
        rooms.cancelRoleChange(cmp);
        // a date that names the guardian itself: the guardian may not cancel it, the admin may
        vm.prank(admin);
        bytes32 self = rooms.proposeCompromised(roomId, guardian, uint64(block.timestamp - 60 days));
        vm.prank(guardian);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.cancelRoleChange(self);
        vm.prank(admin);
        rooms.cancelRoleChange(self);
        // once cancelled it cannot be executed
        vm.warp(block.timestamp + 1 days);
        vm.expectRevert(ILiroRooms.NoPending.selector);
        rooms.executeCompromised(cmp);
        vm.expectRevert(ILiroRooms.NoPending.selector);
        rooms.executeCompromised(self);
    }
}
