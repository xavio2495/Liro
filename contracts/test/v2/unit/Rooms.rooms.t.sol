// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {RoomsBase} from "../helpers/RoomsBase.sol";
import {ILiroRooms} from "../../../src/v2/ILiroRooms.sol";

/// createRoom, roles, flags, storage layout, and the log head.
contract RoomsRoomsTest is RoomsBase {
    function test_createRoom_stateAndEvents() public {
        vm.recordLogs();
        bytes32 roomId = _newRoom(1, 3, 2 days);
        assertEq(roomId, keccak256(abi.encode(block.chainid, address(rooms), admin, bytes32(uint256(1)))));
        (address a, uint64 delay, uint32 flags, address to, bytes32 toRoom) = rooms.getRoom(roomId);
        assertEq(a, admin);
        assertEq(delay, 2 days);
        assertEq(flags, 3);
        assertEq(to, address(0));
        assertEq(toRoom, 0);
        assertEq(rooms.roleOf(roomId, uploader), 1);
        assertEq(rooms.roleOf(roomId, grantor), 2);
        assertEq(rooms.roleOf(roomId, guardian), 4);
        assertEq(rooms.roleOf(roomId, relayer), 8);
        assertEq(rooms.roleOf(roomId, admin), 0, "the admin holds no role bit");
        assertEq(rooms.docCount(roomId), 0);
        (, uint64 seq) = rooms.logHeadOf(roomId);
        assertEq(seq, 5, "RoomCreated plus four RolesChanged");
        _assertLogHead(roomId);
    }

    function test_createRoom_idIsBoundToTheSender() public {
        vm.prank(admin);
        bytes32 a = rooms.createRoom(bytes32(uint256(7)), admin, 0, 0, _none(), _none(), _none(), _none());
        vm.prank(stranger);
        bytes32 b = rooms.createRoom(bytes32(uint256(7)), stranger, 0, 0, _none(), _none(), _none(), _none());
        assertTrue(a != b, "same salt, different sender, different room");
    }

    function test_createRoom_duplicateRejected() public {
        _newRoom(1, 0, 0);
        vm.expectRevert(ILiroRooms.RoomExists.selector);
        _newRoom(1, 0, 0);
    }

    function test_createRoom_rejectsBadInput() public {
        vm.startPrank(admin);
        vm.expectRevert(ILiroRooms.EmptyField.selector);
        rooms.createRoom(bytes32(uint256(1)), address(0), 0, 0, _none(), _none(), _none(), _none());
        vm.expectRevert(ILiroRooms.BadFlags.selector);
        rooms.createRoom(bytes32(uint256(1)), admin, 0, 128, _none(), _none(), _none(), _none()); // bit 7
        vm.expectRevert(ILiroRooms.BadFlags.selector);
        rooms.createRoom(bytes32(uint256(1)), admin, 0, uint32(1 << 14), _none(), _none(), _none(), _none()); // MIGRATED
        vm.expectRevert(ILiroRooms.BadFlags.selector);
        rooms.createRoom(bytes32(uint256(1)), admin, 0, uint32(1 << 15), _none(), _none(), _none(), _none()); // PAUSED
        vm.expectRevert(ILiroRooms.BadFlags.selector);
        rooms.createRoom(bytes32(uint256(1)), admin, 0, 32, _one(uploader), _none(), _none(), _none()); // ANON_DROP + UPLOADER
        vm.expectRevert(ILiroRooms.BadDelay.selector);
        rooms.createRoom(bytes32(uint256(1)), admin, 31 days, 0, _none(), _none(), _none(), _none());
        vm.expectRevert(ILiroRooms.EmptyField.selector);
        rooms.createRoom(bytes32(uint256(1)), admin, 0, 0, _one(address(0)), _none(), _none(), _none());
        address[] memory many = new address[](17);
        for (uint256 i; i < 17; ++i) {
            many[i] = address(uint160(100 + i));
        }
        vm.expectRevert(ILiroRooms.BatchTooLarge.selector);
        rooms.createRoom(bytes32(uint256(1)), admin, 0, 0, many, _none(), _none(), _none());
        vm.stopPrank();
    }

    function test_createRoom_sixteenHoldersPerRole() public {
        address[] memory sixteen = new address[](16);
        for (uint256 i; i < 16; ++i) {
            sixteen[i] = address(uint160(100 + i));
        }
        vm.prank(admin);
        bytes32 id = rooms.createRoom(bytes32(uint256(1)), admin, 0, 0, sixteen, sixteen, sixteen, sixteen);
        assertEq(rooms.roleOf(id, sixteen[0]), 15, "one address in all four lists holds all four roles");
        (, uint64 seq) = rooms.logHeadOf(id);
        assertEq(seq, 65);
        _assertLogHead(id);
    }

    function test_createRoom_noDelaySlotWhenDelayIsZero() public {
        bytes32 a = _newRoom(1, 0, 0);
        bytes32 b = _newRoom(2, 0, 1 days);
        assertEq(vm.load(address(rooms), keccak256(abi.encode(a, uint256(2)))), bytes32(0));
        assertEq(vm.load(address(rooms), keccak256(abi.encode(b, uint256(2)))), bytes32(uint256(1 days)));
    }

    function test_constantsAndVersion() public view {
        assertEq(rooms.MAX_LEAVES_PER_CALL(), 256);
        assertEq(rooms.MAX_BATCH_OPS(), 64);
        assertEq(rooms.MAX_INITIAL_HOLDERS(), 16);
        assertEq(rooms.CONFIRM_WINDOW(), 600);
        (uint16 major, uint16 minor) = rooms.version();
        assertEq(major, 2);
        assertEq(minor, 0);
    }

    // ---------------------------------------------------------------- the room word is a public interface

    function test_layout_roomWord() public {
        bytes32 roomId = _newRoom(1, 5, 0);
        _doc(roomId, 1);
        _doc(roomId, 2);
        uint256 w = _roomWord(roomId);
        assertEq(address(uint160(w)), admin, "admin 0..159");
        assertEq((w >> 160) & 0xffff, 5, "flags 160..175");
        assertEq(uint32(w >> 176), 2, "docCount 176..207");
        (, uint64 seq) = rooms.logHeadOf(roomId);
        assertEq(uint48(w >> 208), seq, "logSeq 208..255");
        assertEq(rooms.docCount(roomId), 2);
        // the head is its own full slot at base 1
        (bytes32 h,) = rooms.logHeadOf(roomId);
        assertEq(vm.load(address(rooms), keccak256(abi.encode(roomId, uint256(1)))), h);
    }

    function test_layout_pausedAndMigratedBits() public {
        bytes32 roomId = _newRoom(1, 0, 0);
        vm.prank(admin);
        rooms.pause(roomId);
        assertEq((_roomWord(roomId) >> 160) & 0xffff, PAUSED);
        (,, uint32 flags,,) = rooms.getRoom(roomId);
        assertEq(flags, uint32(PAUSED));
        vm.prank(admin);
        rooms.unpause(roomId);
        assertEq((_roomWord(roomId) >> 160) & 0xffff, 0);
    }

    // ---------------------------------------------------------------- views on unknown rooms

    function test_unknownRoomViewsAreEmpty() public view {
        bytes32 nope = bytes32(uint256(0xdead));
        (address a, uint64 d, uint32 f, address t, bytes32 r) = rooms.getRoom(nope);
        assertEq(a, address(0));
        assertEq(d, 0);
        assertEq(f, 0);
        assertEq(t, address(0));
        assertEq(r, 0);
        assertEq(rooms.docCount(nope), 0);
        assertEq(rooms.docsPage(nope, 0, 10).length, 0);
        (bytes32 h, uint64 s) = rooms.logHeadOf(nope);
        assertEq(h, 0);
        assertEq(s, 0);
    }
}
