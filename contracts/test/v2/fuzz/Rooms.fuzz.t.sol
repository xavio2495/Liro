// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {RoomsBase} from "../helpers/RoomsBase.sol";
import {ILiroRooms} from "../../../src/v2/ILiroRooms.sol";

contract RoomsFuzzTest is RoomsBase {
    bytes32 room;

    function setUp() public override {
        super.setUp();
        room = _newRoom(1, 0, 0);
    }

    /// Any sequence of valid epochs keeps every hash and its own time and block readable, whatever the spacing.
    function testFuzz_historyRoundTrip(uint8 editsRaw, uint64 gapSeed) public {
        uint256 edits = bound(editsRaw, 1, 40);
        ILiroRooms.AnchorOp memory op = _first(room, bytes32(uint256(1)));
        uint256 t = 1_000_000;
        uint256 b = 50;
        vm.warp(t);
        vm.roll(b);
        _anchorAs(uploader, op);
        bytes32[] memory hs = new bytes32[](edits + 1);
        uint256[] memory ts = new uint256[](edits + 1);
        uint256[] memory bs = new uint256[](edits + 1);
        hs[0] = op.manifestHash;
        ts[0] = t;
        bs[0] = b;
        for (uint256 e = 1; e <= edits; ++e) {
            t += 1 + uint256(keccak256(abi.encode(gapSeed, e))) % 100_000;
            b += 1 + uint256(keccak256(abi.encode(gapSeed, e, 1))) % 1000;
            vm.warp(t);
            vm.roll(b);
            hs[e] = bytes32(uint256(keccak256(abi.encode("h", e))));
            _anchorAs(uploader, _next(room, op.docId, uint64(e), hs[e - 1], hs[e]));
            ts[e] = t;
            bs[e] = b;
        }
        for (uint256 e; e <= edits; ++e) {
            (bytes32 h, uint64 at, uint64 bl, uint8 st) = rooms.anchorAt(room, op.docId, uint64(e));
            assertEq(h, hs[e]);
            assertEq(at, ts[e]);
            assertEq(bl, bs[e]);
            assertEq(st, 1);
        }
        (,,,,,, uint64 rat, uint64 rbl) = rooms.getDocument(room, op.docId);
        assertEq(rat, ts[0]);
        assertEq(rbl, bs[0]);
        _assertLogHead(room);
    }

    /// An anchor that breaks any rule changes nothing.
    function testFuzz_badAnchorsChangeNothing(
        uint64 epoch,
        bytes32 prev,
        bytes32 mh,
        uint8 fv,
        address caller,
        bytes32 docSeed
    ) public {
        ILiroRooms.AnchorOp memory base = _first(room, bytes32(uint256(1)));
        _anchorAs(uploader, base);
        ILiroRooms.AnchorOp memory op = ILiroRooms.AnchorOp(room, docSeed, epoch, mh, prev, fv, bytes32(0));
        bool legalCaller = caller == uploader || caller == relayer;
        bool legalNext = op.docId == base.docId && epoch == 1 && prev == base.manifestHash && mh != 0
            && mh != base.manifestHash && fv == 2;
        bool legalNew = epoch == 0 && prev == 0 && mh != 0 && fv == 2 && docSeed == _docId(room, mh);
        (bytes32 beforeHead,) = rooms.logHeadOf(room);
        vm.prank(caller);
        try rooms.anchor(op) {
            assertTrue(legalCaller && (legalNext || legalNew), "an illegal anchor was accepted");
        } catch {
            (bytes32 afterHead,) = rooms.logHeadOf(room);
            assertEq(afterHead, beforeHead, "a revert leaves the head alone");
            assertEq(rooms.docCount(room), 1);
        }
    }

    /// roles: the role of an account is exactly the bits that were granted and not removed
    function testFuzz_roleMaskArithmetic(uint8 grantMask, uint8 removeMask) public {
        grantMask = uint8(bound(grantMask, 1, 15));
        removeMask = uint8(bound(removeMask, 1, 15));
        vm.prank(admin);
        rooms.proposeRoles(room, stranger, grantMask); // the room has no delay: applied at once
        assertEq(rooms.roleOf(room, stranger), grantMask);
        vm.prank(guardian);
        if (grantMask & removeMask == 0) {
            vm.expectRevert(ILiroRooms.NoChange.selector);
            rooms.removeRoles(room, stranger, removeMask);
            assertEq(rooms.roleOf(room, stranger), grantMask);
        } else {
            rooms.removeRoles(room, stranger, removeMask);
            assertEq(rooms.roleOf(room, stranger), grantMask & ~removeMask);
        }
    }

    /// revocation: only the new leaves are emitted and the first time stays
    function testFuzz_revokeLeaves(uint8 nRaw, uint8 dupRaw) public {
        uint256 n = bound(nRaw, 1, 40);
        bytes32 id = _doc(room, 1);
        bytes32[] memory l = new bytes32[](n);
        for (uint256 i; i < n; ++i) {
            l[i] = keccak256(abi.encode("x", i % (1 + dupRaw % 7)));
        }
        vm.warp(777);
        vm.prank(grantor);
        rooms.revokeLeaves(room, id, l);
        vm.warp(888);
        uint64[] memory at = rooms.isRevoked(room, id, l);
        for (uint256 i; i < n; ++i) {
            assertEq(at[i], 777);
        }
        vm.prank(grantor);
        vm.expectRevert(ILiroRooms.NoChange.selector);
        rooms.revokeLeaves(room, id, l);
        _assertLogHead(room);
    }

    /// attestation: any valid index and depth verifies; a flipped bit does not
    function testFuzz_merkleProofs(uint8 depthRaw, uint8 indexRaw) public {
        uint256 depth = bound(depthRaw, 0, 6);
        uint256 size = 1 << depth;
        uint256 index = bound(indexRaw, 0, size - 1);
        bytes32 r = _newRoom(33, 2, 0);
        bytes32[] memory leaves = new bytes32[](size);
        for (uint256 i; i < size; ++i) {
            leaves[i] = keccak256(abi.encode("m", i));
        }
        (bytes32 root, bytes32[] memory proof) = _tree(leaves, index);
        ILiroRooms.AnchorOp memory op = _first(r, bytes32(uint256(1)));
        op.memberRoot = root;
        _anchorAs(uploader, op);
        if (size > 1) {
            vm.expectRevert(ILiroRooms.BadProof.selector);
            rooms.attestAccess(r, op.docId, 0, leaves[index], index ^ 1, proof);
        }
        rooms.attestAccess(r, op.docId, 0, leaves[index], index, proof);
    }

    /// A call from anywhere with any calldata never leaves value in the contract.
    function testFuzz_noValueStaysIn(address who, bytes calldata data, uint96 value) public {
        vm.assume(who != address(rooms)); // dealing to the contract itself is not a payment through its code
        vm.deal(who, value);
        vm.prank(who);
        (bool ok,) = address(rooms).call{value: value}(data);
        ok;
        assertEq(address(rooms).balance, 0);
    }
}
