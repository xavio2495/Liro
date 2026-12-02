// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {RoomsBase} from "../helpers/RoomsBase.sol";
import {ILiroRooms} from "../../../src/v2/ILiroRooms.sol";

/// Role validity intervals, markCompromised, and the ANON_DROP and TEAM_EDIT flags.
contract RoomsRolesTest is RoomsBase {
    bytes32 room;
    address newbie = makeAddr("newbie");
    uint256 t0 = 10_000_000;
    uint256 clock;

    /// via-IR may reuse a clock read across vm.warp, so time is tracked here
    function _at(uint256 t) internal {
        clock = t;
        vm.warp(t);
    }

    function setUp() public override {
        super.setUp();
        _at(t0);
        room = _newRoom(1, 0, 1 hours);
    }

    function _interval(address a)
        internal
        view
        returns (uint8 m, uint64 from, uint64 until, uint64 comp, bool regranted)
    {
        return rooms.roleIntervalOf(room, a);
    }

    function _grant(address a, uint8 mask) internal {
        vm.prank(admin);
        bytes32 id = rooms.proposeRoles(room, a, mask);
        _at(clock + 1 hours);
        rooms.executeRoles(id);
    }

    // ---------------------------------------------------------------- intervals

    function test_initialUploaderStartsAtCreation() public view {
        (uint8 m, uint64 from, uint64 until, uint64 comp, bool re) = _interval(uploader);
        assertEq(m, 1);
        assertEq(from, t0);
        assertEq(until, 0);
        assertEq(comp, 0);
        assertFalse(re);
        // the other roles have no uploader interval
        (m, from, until,,) = _interval(relayer);
        assertEq(m, 8);
        assertEq(from, 0);
        assertEq(until, 0);
    }

    function test_grantedAtIsWhenTheRoleTakesEffectNotWhenProposed() public {
        vm.prank(admin);
        bytes32 id = rooms.proposeRoles(room, newbie, 1);
        uint256 proposed = clock;
        _at(proposed + 90 minutes);
        rooms.executeRoles(id);
        (, uint64 from,,,) = _interval(newbie);
        assertEq(from, proposed + 90 minutes);
    }

    function test_removalClosesTheIntervalAndKeepsGrantedAt() public {
        _at(t0 + 500);
        vm.prank(guardian);
        rooms.removeRoles(room, uploader, 1);
        (uint8 m, uint64 from, uint64 until,, bool re) = _interval(uploader);
        assertEq(m, 0);
        assertEq(from, t0, "a removal never changes grantedAt");
        assertEq(until, t0 + 500);
        assertFalse(re);
        assertEq(rooms.roleOf(room, uploader), 0);
    }

    function test_otherRoleChangesNeverTouchTheUploaderTimes() public {
        _grant(newbie, 1);
        (, uint64 from0, uint64 until0,,) = _interval(newbie);
        _grant(newbie, 2); // GRANTOR
        _grant(newbie, 8); // RELAYER
        vm.prank(guardian);
        rooms.removeRoles(room, newbie, 2);
        vm.prank(guardian);
        rooms.removeRoles(room, newbie, 8);
        (uint8 m, uint64 from1, uint64 until1,, bool re) = _interval(newbie);
        assertEq(m, 1);
        assertEq(from1, from0);
        assertEq(until1, until0);
        assertFalse(re);
    }

    function test_aReGrantResetsTheIntervalAndSaysSo() public {
        _at(t0 + 100);
        vm.prank(guardian);
        rooms.removeRoles(room, uploader, 1);
        (, uint64 from0, uint64 until0,,) = _interval(uploader);
        assertEq(from0, t0);
        assertEq(until0, t0 + 100);

        _at(t0 + 1000);
        _grant(uploader, 1);
        (uint8 m, uint64 from1, uint64 until1,, bool re) = _interval(uploader);
        assertEq(m, 1);
        assertEq(from1, t0 + 1000 + 1 hours, "the new interval starts when the grant takes effect");
        assertEq(until1, 0, "revokedAt is cleared");
        assertTrue(re, "readers are told the first stint is no longer recorded");
    }

    function test_aFreshAccountIsNeverMarkedRegranted() public {
        _grant(newbie, 1);
        (,,,, bool re) = _interval(newbie);
        assertFalse(re);
    }

    function test_removingAnUploaderWhoWasNeverOneChangesNothing() public {
        vm.prank(guardian);
        vm.expectRevert(ILiroRooms.NoChange.selector);
        rooms.removeRoles(room, relayer, 1);
    }

    // ---------------------------------------------------------------- markCompromised

    function test_markCompromisedByGuardianOrAdmin() public {
        _at(t0 + 10 days);
        vm.expectEmit(true, true, false, true, address(rooms));
        emit ILiroRooms.AccountCompromised(room, uploader, uint64(t0 + 9 days), guardian);
        vm.prank(guardian);
        rooms.markCompromised(room, uploader, uint64(t0 + 9 days));
        (uint8 m,, uint64 until, uint64 comp,) = _interval(uploader);
        assertEq(comp, t0 + 9 days);
        assertEq(m, 1, "it does not remove the role");
        assertEq(until, 0);

        // the admin may lower it, never raise it
        vm.prank(admin);
        rooms.markCompromised(room, uploader, uint64(t0 + 5 days));
        (,,, comp,) = _interval(uploader);
        assertEq(comp, t0 + 5 days);
        vm.prank(admin);
        vm.expectRevert(ILiroRooms.NoChange.selector);
        rooms.markCompromised(room, uploader, uint64(t0 + 6 days));
        vm.prank(admin);
        vm.expectRevert(ILiroRooms.NoChange.selector);
        rooms.markCompromised(room, uploader, uint64(t0 + 5 days));
        _assertLogHead(room);
    }

    function test_markCompromisedBoundsAndCallers() public {
        _at(t0 + 100 days);
        vm.prank(stranger);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.markCompromised(room, uploader, uint64(clock));
        vm.prank(uploader);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.markCompromised(room, uploader, uint64(clock));
        vm.startPrank(guardian);
        vm.expectRevert(ILiroRooms.BadTimestamp.selector);
        rooms.markCompromised(room, uploader, 0);
        vm.expectRevert(ILiroRooms.BadTimestamp.selector);
        rooms.markCompromised(room, uploader, uint64(clock + 1)); // the future
        vm.expectRevert(ILiroRooms.BadTimestamp.selector);
        rooms.markCompromised(room, uploader, uint64(clock - 30 days - 1)); // older than 30 days
        vm.expectRevert(ILiroRooms.NoChange.selector);
        rooms.markCompromised(room, stranger, uint64(clock)); // never held a role here
        rooms.markCompromised(room, uploader, uint64(clock - 30 days)); // exactly 30 days is fine
        vm.stopPrank();
        vm.expectRevert(ILiroRooms.UnknownRoom.selector);
        rooms.markCompromised(bytes32(uint256(9)), uploader, uint64(clock));
    }

    function test_markCompromisedWorksOnAnAccountThatWasRemoved() public {
        _at(t0 + 10);
        vm.prank(guardian);
        rooms.removeRoles(room, uploader, 1);
        _at(t0 + 20);
        vm.prank(admin);
        rooms.markCompromised(room, uploader, uint64(t0 + 5));
        (uint8 m, uint64 from, uint64 until, uint64 comp,) = _interval(uploader);
        assertEq(m, 0);
        assertEq(from, t0);
        assertEq(until, t0 + 10);
        assertEq(comp, t0 + 5);
    }

    function test_olderDatesGoThroughTheTimelock() public {
        _at(t0 + 100 days);
        uint64 since = uint64(clock - 60 days);
        vm.prank(guardian);
        vm.expectRevert(ILiroRooms.BadTimestamp.selector);
        rooms.markCompromised(room, uploader, since);
        vm.prank(guardian);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.proposeCompromised(room, uploader, since);
        vm.startPrank(admin);
        vm.expectRevert(ILiroRooms.BadTimestamp.selector);
        rooms.proposeCompromised(room, uploader, uint64(clock - 20 days)); // the immediate route covers it
        vm.expectRevert(ILiroRooms.BadTimestamp.selector);
        rooms.proposeCompromised(room, uploader, uint64(clock - 91 days));
        vm.expectRevert(ILiroRooms.NoChange.selector);
        rooms.proposeCompromised(room, stranger, since);
        bytes32 id = rooms.proposeCompromised(room, uploader, since);
        vm.stopPrank();

        (,,, uint64 comp,) = _interval(uploader);
        assertEq(comp, 0, "a proposal changes nothing yet");
        vm.expectRevert(ILiroRooms.TimelockActive.selector);
        rooms.executeCompromised(id);
        vm.expectRevert(ILiroRooms.NoPending.selector);
        rooms.executeRoles(id); // not a role change
        _at(clock + 1 hours);
        vm.expectEmit(true, true, false, true, address(rooms));
        emit ILiroRooms.AccountCompromised(room, uploader, since, admin); // the proposer, not whoever executes
        vm.prank(stranger);
        rooms.executeCompromised(id);
        (,,, comp,) = _interval(uploader);
        assertEq(comp, since);
        vm.expectRevert(ILiroRooms.NoPending.selector);
        rooms.executeCompromised(id);
        _assertLogHead(room);
    }

    function test_aCompromiseProposalCanBeCancelled() public {
        _at(t0 + 100 days);
        vm.prank(admin);
        bytes32 id = rooms.proposeCompromised(room, uploader, uint64(clock - 60 days));
        cancelRoom = room;
        _ingest();
        vm.prank(stranger);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.cancelRoleChange(id);
        vm.prank(guardian); // a guardian is a check on an admin key that proposes a date against an honest uploader
        rooms.cancelRoleChange(id);
        _at(clock + 1 hours);
        vm.expectRevert(ILiroRooms.NoPending.selector);
        rooms.executeCompromised(id);
        _assertLogHead(room);
    }

    function test_aGuardianCannotCancelADateThatNamesItself() public {
        _at(t0 + 100 days);
        vm.prank(admin);
        bytes32 id = rooms.proposeCompromised(room, guardian, uint64(clock - 60 days));
        vm.prank(guardian);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.cancelRoleChange(id);
        vm.prank(admin);
        rooms.cancelRoleChange(id);
    }

    function test_executeRolesRefusesACompromiseRecordAndViceVersa() public {
        _at(t0 + 100 days);
        vm.prank(admin);
        bytes32 role = rooms.proposeRoles(room, newbie, 2);
        vm.expectRevert(ILiroRooms.NoPending.selector);
        rooms.executeCompromised(role);
    }

    // ---------------------------------------------------------------- flags

    function test_anonDropRoomNeverGetsAnUploader() public {
        vm.prank(admin);
        bytes32 drop =
            rooms.createRoom(bytes32(uint256(5)), admin, 0, 32, _none(), _none(), _one(guardian), _one(relayer));
        (,, uint32 flags,,) = rooms.getRoom(drop);
        assertEq(flags, 32);
        vm.prank(admin);
        vm.expectRevert(ILiroRooms.BadFlags.selector);
        rooms.proposeRoles(drop, newbie, 1);
        vm.prank(admin);
        vm.expectRevert(ILiroRooms.BadFlags.selector);
        rooms.proposeRoles(drop, newbie, 3); // an UPLOADER bit among others
        // other roles are fine, and the relayer anchors
        vm.prank(admin);
        rooms.proposeRoles(drop, newbie, 2); // no delay: applied at once
        _anchorAs(relayer, _first(drop, bytes32(uint256(1))));
    }

    function test_teamEditIsJustAStoredFlag() public {
        vm.prank(admin);
        bytes32 team =
            rooms.createRoom(bytes32(uint256(6)), admin, 0, 64 | 16, _one(uploader), _none(), _none(), _none());
        (,, uint32 flags,,) = rooms.getRoom(team);
        assertEq(flags, 80);
        assertEq((_roomWord(team) >> 160) & 0xffff, 80);
        // it changes nothing for anchoring
        _anchorAs(uploader, _first(team, bytes32(uint256(1))));
    }

    function test_flagsNeverChangeAfterCreateRoomExceptPauseAndMigration() public {
        vm.prank(admin);
        bytes32 r = rooms.createRoom(bytes32(uint256(7)), admin, 0, 32 | 64, _none(), _none(), _one(guardian), _none());
        vm.prank(guardian);
        rooms.pause(r);
        vm.prank(admin);
        rooms.unpause(r);
        (,, uint32 flags,,) = rooms.getRoom(r);
        assertEq(flags, 96);
    }

    // ---------------------------------------------------------------- layout

    function test_layout_roleWord() public {
        _at(t0 + 777);
        _grant(newbie, 1);
        uint256 grantedAt = clock;
        _at(grantedAt + 5);
        vm.prank(guardian);
        rooms.removeRoles(room, newbie, 1);
        vm.prank(admin);
        rooms.markCompromised(room, newbie, uint64(grantedAt + 1));
        bytes32 slot = keccak256(abi.encode(newbie, keccak256(abi.encode(room, uint256(5)))));
        uint256 r = uint256(vm.load(address(rooms), slot));
        assertEq(uint8(r), 0, "mask 0..7");
        assertEq(uint64(r >> 8), grantedAt, "uploaderGrantedAt 8..71");
        assertEq(uint64(r >> 72), grantedAt + 5, "uploaderRevokedAt 72..135");
        assertEq(uint64(r >> 136), grantedAt + 1, "compromisedSince 136..199");
        assertEq((r >> 200) & 1, 0, "regranted bit 200");
        assertEq(r >> 201, 0, "the rest is zero");
    }
}
