// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {RoomsBase} from "../helpers/RoomsBase.sol";
import {ILiroRooms} from "../../../src/v2/ILiroRooms.sol";

/// Roles, timelock, admin change, pause, migration.
contract RoomsGovTest is RoomsBase {
    bytes32 room;
    address newbie = makeAddr("newbie");

    function setUp() public override {
        super.setUp();
        room = _newRoom(1, 0, 1 days);
    }

    // ---------------------------------------------------------------- roles

    function test_roleAdditionWaitsForTheDelay() public {
        vm.prank(admin);
        bytes32 id = rooms.proposeRoles(room, newbie, 1);
        assertEq(rooms.roleOf(room, newbie), 0);
        vm.expectRevert(ILiroRooms.TimelockActive.selector);
        rooms.executeRoles(id);
        vm.warp(block.timestamp + 1 days - 1);
        vm.expectRevert(ILiroRooms.TimelockActive.selector);
        rooms.executeRoles(id);
        vm.warp(block.timestamp + 1);
        vm.prank(stranger); // anyone may execute
        rooms.executeRoles(id);
        assertEq(rooms.roleOf(room, newbie), 1);
        vm.expectRevert(ILiroRooms.NoPending.selector);
        rooms.executeRoles(id);
        _assertLogHead(room);
    }

    function test_proposeRolesRules() public {
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        vm.prank(guardian);
        rooms.proposeRoles(room, newbie, 1); // a guardian never adds
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        vm.prank(stranger);
        rooms.proposeRoles(room, newbie, 1);
        vm.startPrank(admin);
        vm.expectRevert(ILiroRooms.EmptyField.selector);
        rooms.proposeRoles(room, address(0), 1);
        vm.expectRevert(ILiroRooms.EmptyField.selector);
        rooms.proposeRoles(room, newbie, 0);
        vm.expectRevert(ILiroRooms.EmptyField.selector);
        rooms.proposeRoles(room, newbie, 16);
        vm.expectRevert(ILiroRooms.NoChange.selector);
        rooms.proposeRoles(room, uploader, 1); // already held
        vm.expectRevert(ILiroRooms.UnknownRoom.selector);
        rooms.proposeRoles(bytes32(uint256(5)), newbie, 1);
        vm.stopPrank();
    }

    function test_delayZeroAppliesAtOnce() public {
        bytes32 r0 = _newRoom(2, 0, 0);
        vm.prank(admin);
        bytes32 id = rooms.proposeRoles(r0, newbie, 2);
        assertEq(id, bytes32(0), "nothing is pending");
        assertEq(rooms.roleOf(r0, newbie), 2);
        vm.expectRevert(ILiroRooms.NoPending.selector);
        rooms.executeRoles(id);
        // the same rules as the delayed path
        vm.prank(admin);
        vm.expectRevert(ILiroRooms.NoChange.selector);
        rooms.proposeRoles(r0, newbie, 2);
        vm.prank(guardian);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.proposeRoles(r0, newbie, 1);
        _assertLogHead(r0);
        // an uploader granted this way gets its interval at once
        vm.warp(777_000);
        vm.prank(admin);
        rooms.proposeRoles(r0, stranger, 1);
        (uint8 m, uint64 from,,,) = rooms.roleIntervalOf(r0, stranger);
        assertEq(m, 1);
        assertEq(from, 777_000);
    }

    function test_cancelAdminChange() public {
        vm.prank(admin);
        rooms.proposeAdmin(room, newbie);
        vm.prank(stranger);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.cancelAdminChange(room);
        vm.expectEmit(true, true, false, true, address(rooms));
        emit ILiroRooms.AdminChangeCancelled(room, newbie);
        vm.prank(guardian);
        rooms.cancelAdminChange(room);
        vm.warp(block.timestamp + 2 days);
        vm.prank(newbie);
        vm.expectRevert(ILiroRooms.NoPending.selector);
        rooms.acceptAdmin(room);
        vm.prank(admin);
        vm.expectRevert(ILiroRooms.NoPending.selector);
        rooms.cancelAdminChange(room);
        vm.expectRevert(ILiroRooms.UnknownRoom.selector);
        rooms.cancelAdminChange(bytes32(uint256(3)));
        _assertLogHead(room);
    }

    function test_cancelByAdminOrGuardian() public {
        vm.prank(admin);
        bytes32 id = rooms.proposeRoles(room, newbie, 1);
        vm.prank(stranger);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.cancelRoleChange(id);
        vm.prank(grantor);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.cancelRoleChange(id);
        _ingest();
        cancelRoom = room;
        vm.prank(guardian);
        rooms.cancelRoleChange(id);
        vm.warp(block.timestamp + 2 days);
        vm.expectRevert(ILiroRooms.NoPending.selector);
        rooms.executeRoles(id);
        vm.expectRevert(ILiroRooms.NoPending.selector);
        vm.prank(admin);
        rooms.cancelRoleChange(id);
        _assertLogHead(room);
    }

    function test_removeRolesIsImmediate() public {
        vm.prank(guardian);
        rooms.removeRoles(room, uploader, 1);
        assertEq(rooms.roleOf(room, uploader), 0);
        vm.prank(admin);
        rooms.removeRoles(room, guardian, 4);
        assertEq(rooms.roleOf(room, guardian), 0);
        // the guardian is gone and can no longer act
        vm.prank(guardian);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.removeRoles(room, relayer, 8);
        vm.prank(admin);
        vm.expectRevert(ILiroRooms.NoChange.selector);
        rooms.removeRoles(room, uploader, 1);
        vm.prank(admin);
        vm.expectRevert(ILiroRooms.EmptyField.selector);
        rooms.removeRoles(room, relayer, 0);
        vm.prank(stranger);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.removeRoles(room, relayer, 8);
        _assertLogHead(room);
    }

    function test_removeRolesLeavesTheOtherBits() public {
        vm.prank(admin);
        bytes32 id = rooms.proposeRoles(room, uploader, 2);
        vm.warp(block.timestamp + 1 days);
        rooms.executeRoles(id);
        assertEq(rooms.roleOf(room, uploader), 3);
        vm.prank(admin);
        rooms.removeRoles(room, uploader, 1);
        assertEq(rooms.roleOf(room, uploader), 2);
    }

    function test_aRelayerCanNeitherRevokeRetireNorChangeRoles() public {
        bytes32 id = _doc(room, 1);
        bytes32[] memory l = new bytes32[](1);
        l[0] = bytes32(uint256(1));
        vm.startPrank(relayer);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.revokeLeaves(room, id, l);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.retireDocument(room, id);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.proposeRoles(room, newbie, 1);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.removeRoles(room, uploader, 1);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.pause(room);
        vm.stopPrank();
    }

    // ---------------------------------------------------------------- admin change

    function test_adminChangeIsTwoStepAndTimelocked() public {
        vm.prank(admin);
        rooms.proposeAdmin(room, newbie);
        vm.prank(newbie);
        vm.expectRevert(ILiroRooms.TimelockActive.selector);
        rooms.acceptAdmin(room);
        vm.warp(block.timestamp + 1 days);
        vm.prank(stranger);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.acceptAdmin(room);
        vm.prank(newbie);
        rooms.acceptAdmin(room);
        (address a,,,,) = rooms.getRoom(room);
        assertEq(a, newbie);
        // the old admin has lost its powers, the new one has them
        vm.prank(admin);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.proposeRoles(room, stranger, 1);
        vm.prank(newbie);
        rooms.proposeRoles(room, stranger, 1);
        vm.prank(newbie);
        vm.expectRevert(ILiroRooms.NoPending.selector);
        rooms.acceptAdmin(room);
        _assertLogHead(room);
        // the room word keeps its other fields
        assertEq(uint32(_roomWord(room) >> 176), 0);
    }

    function test_adminChangeRules() public {
        vm.startPrank(admin);
        vm.expectRevert(ILiroRooms.EmptyField.selector);
        rooms.proposeAdmin(room, address(0));
        vm.expectRevert(ILiroRooms.EmptyField.selector);
        rooms.proposeAdmin(room, admin);
        vm.stopPrank();
        vm.prank(guardian);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.proposeAdmin(room, newbie);
    }

    function test_adminCannotBeRemovedByRemoveRoles() public {
        // the admin has no role bit; removing every bit from the admin address is a NoChange, not a demotion
        vm.prank(guardian);
        vm.expectRevert(ILiroRooms.NoChange.selector);
        rooms.removeRoles(room, admin, 15);
        (address a,,,,) = rooms.getRoom(room);
        assertEq(a, admin);
    }

    // ---------------------------------------------------------------- pause

    function test_pauseBlocksWritesButNotSafetyActions() public {
        ILiroRooms.AnchorOp memory op = _first(room, bytes32(uint256(1)));
        _anchorAs(uploader, op);
        vm.prank(guardian);
        rooms.pause(room);
        vm.prank(admin);
        vm.expectRevert(ILiroRooms.NoChange.selector);
        rooms.pause(room);

        // blocked
        vm.expectRevert(ILiroRooms.RoomPaused.selector);
        _anchorAs(uploader, _first(room, bytes32(uint256(2))));
        ILiroRooms.AnchorOp[] memory ops = new ILiroRooms.AnchorOp[](1);
        ops[0] = _first(room, bytes32(uint256(2)));
        vm.prank(uploader);
        vm.expectRevert(ILiroRooms.RoomPaused.selector);
        rooms.anchorBatch(ops);
        vm.prank(uploader);
        vm.expectRevert(ILiroRooms.RoomPaused.selector);
        rooms.anchorReceipts(room, bytes32(uint256(1)), 1, 1, 2);
        vm.prank(admin);
        vm.expectRevert(ILiroRooms.RoomPaused.selector);
        rooms.proposeRoles(room, newbie, 1);

        // still allowed
        bytes32[] memory l = new bytes32[](1);
        l[0] = bytes32(uint256(7));
        vm.prank(grantor);
        rooms.revokeLeaves(room, op.docId, l);
        vm.prank(grantor);
        rooms.retireDocument(room, op.docId);
        vm.prank(guardian);
        rooms.removeRoles(room, relayer, 8);
        vm.prank(admin);
        rooms.proposeMigration(room, address(this), bytes32(uint256(3)));
        vm.prank(admin);
        rooms.unpause(room);
        vm.prank(admin);
        vm.expectRevert(ILiroRooms.NoChange.selector);
        rooms.unpause(room);
        _assertLogHead(room);
    }

    function test_onlyTheAdminUnpauses() public {
        vm.prank(guardian);
        rooms.pause(room);
        vm.prank(guardian);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.unpause(room);
        vm.prank(stranger);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.pause(room);
    }

    function test_aPendingRoleChangeCannotLandWhilePaused() public {
        vm.prank(admin);
        bytes32 id = rooms.proposeRoles(room, newbie, 1);
        vm.prank(guardian);
        rooms.pause(room);
        vm.warp(block.timestamp + 2 days);
        vm.expectRevert(ILiroRooms.RoomPaused.selector);
        rooms.executeRoles(id);
        vm.prank(admin);
        rooms.unpause(room);
        rooms.executeRoles(id);
        assertEq(rooms.roleOf(room, newbie), 1);
    }

    // ---------------------------------------------------------------- migration

    function test_migrationIsTimelockedAndOneWay() public {
        address target = address(this); // any contract
        vm.startPrank(admin);
        vm.expectRevert(ILiroRooms.NoPending.selector);
        rooms.executeMigration(room);
        vm.expectRevert(ILiroRooms.EmptyField.selector);
        rooms.proposeMigration(room, makeAddr("eoa"), bytes32(uint256(1))); // no code
        vm.expectRevert(ILiroRooms.EmptyField.selector);
        rooms.proposeMigration(room, target, 0);
        vm.expectRevert(ILiroRooms.EmptyField.selector);
        rooms.proposeMigration(room, address(rooms), room); // onto itself
        rooms.proposeMigration(room, target, bytes32(uint256(77)));
        vm.expectRevert(ILiroRooms.TimelockActive.selector);
        rooms.executeMigration(room);
        vm.stopPrank();
        (,,, address to0,) = rooms.getRoom(room);
        assertEq(to0, address(0), "a proposal is not a migration");

        vm.warp(block.timestamp + 1 days);
        vm.prank(guardian);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.executeMigration(room);
        vm.prank(admin);
        rooms.executeMigration(room);
        (,, uint32 flags, address to, bytes32 toRoom) = rooms.getRoom(room);
        assertEq(to, target);
        assertEq(toRoom, bytes32(uint256(77)));
        assertEq(flags, uint32(MIGRATED));

        // one way, and anchoring stops
        vm.startPrank(admin);
        vm.expectRevert(ILiroRooms.RoomMigrated.selector);
        rooms.proposeMigration(room, target, bytes32(uint256(78)));
        vm.expectRevert(ILiroRooms.RoomMigrated.selector);
        rooms.executeMigration(room);
        vm.stopPrank();
        vm.expectRevert(ILiroRooms.RoomMigrated.selector);
        _anchorAs(uploader, _first(room, bytes32(uint256(1))));
        _assertLogHead(room);
    }

    function test_revocationAndRetirementSurviveMigration() public {
        bytes32 id = _doc(room, 1);
        vm.startPrank(admin);
        rooms.proposeMigration(room, address(this), bytes32(uint256(77)));
        vm.warp(block.timestamp + 1 days);
        rooms.executeMigration(room);
        vm.stopPrank();
        bytes32[] memory l = new bytes32[](1);
        l[0] = bytes32(uint256(9));
        vm.prank(grantor);
        rooms.revokeLeaves(room, id, l);
        vm.prank(grantor);
        rooms.retireDocument(room, id);
        vm.prank(guardian);
        rooms.removeRoles(room, uploader, 1);
    }

    function test_aMigrationProposalCanBeWithdrawnByTheAdminOrAGuardian() public {
        uint256 t0 = 1_000_000;
        vm.warp(t0);
        address target = address(this);
        vm.prank(admin);
        rooms.proposeMigration(room, target, bytes32(uint256(5)));
        _ingest();
        vm.prank(stranger);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.cancelMigration(room);
        vm.expectEmit(true, false, false, true, address(rooms));
        emit ILiroRooms.MigrationCancelled(room, target, bytes32(uint256(5)));
        vm.prank(guardian);
        rooms.cancelMigration(room);
        _assertLogHead(room);
        vm.warp(t0 + 3 days);
        vm.prank(admin);
        vm.expectRevert(ILiroRooms.NoPending.selector); // nothing left to execute
        rooms.executeMigration(room);
        vm.prank(admin);
        vm.expectRevert(ILiroRooms.NoPending.selector);
        rooms.cancelMigration(room);
        // the admin can withdraw its own proposal, and propose again afterwards
        vm.startPrank(admin);
        rooms.proposeMigration(room, target, bytes32(uint256(6)));
        rooms.cancelMigration(room);
        rooms.proposeMigration(room, target, bytes32(uint256(7)));
        vm.stopPrank();
        _assertLogHead(room);
    }

    function test_aMigrationCanBeCancelledWhilePausedButNotAfterItRan() public {
        uint256 t0 = 1_000_000;
        vm.warp(t0);
        vm.prank(admin);
        rooms.proposeMigration(room, address(this), bytes32(uint256(5)));
        vm.prank(guardian);
        rooms.pause(room);
        vm.prank(guardian);
        rooms.cancelMigration(room);
        vm.prank(admin);
        rooms.unpause(room);
        vm.startPrank(admin);
        rooms.proposeMigration(room, address(this), bytes32(uint256(6)));
        vm.warp(t0 + 3 days);
        rooms.executeMigration(room);
        vm.expectRevert(ILiroRooms.RoomMigrated.selector);
        rooms.cancelMigration(room);
        vm.stopPrank();
        vm.expectRevert(ILiroRooms.UnknownRoom.selector);
        rooms.cancelMigration(bytes32(uint256(0xdead)));
    }

    function test_aSecondProposalReplacesTheFirst() public {
        uint256 t0 = 1_000_000;
        vm.warp(t0);
        vm.startPrank(admin);
        rooms.proposeMigration(room, address(this), bytes32(uint256(1)));
        vm.warp(t0 + 12 hours);
        rooms.proposeMigration(room, address(this), bytes32(uint256(2)));
        vm.warp(t0 + 24 hours);
        vm.expectRevert(ILiroRooms.TimelockActive.selector); // the clock restarted
        rooms.executeMigration(room);
        vm.warp(t0 + 36 hours);
        rooms.executeMigration(room);
        vm.stopPrank();
        (,,,, bytes32 toRoom) = rooms.getRoom(room);
        assertEq(toRoom, bytes32(uint256(2)));
    }
}
