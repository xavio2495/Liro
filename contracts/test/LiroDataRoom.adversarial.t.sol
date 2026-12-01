// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, Vm} from "forge-std/Test.sol";
import {LiroDataRoom} from "../src/LiroDataRoom.sol";

/// Adversarial tests written by the reviewer: boundaries, rotation, revoke/re-grant, array edge cases.
contract LiroDataRoomAdversarialTest is Test {
    LiroDataRoom room;
    address alice = address(0xA11CE);
    address bob = address(0xB0B);
    address mallory = address(0xBAD);

    bytes32 constant DOC = keccak256("doc-1");
    bytes32 constant MAN = keccak256("manifest");
    bytes32 constant BODY = keccak256("body_ct");
    bytes32 constant BODY2 = keccak256("body_ct_2");
    bytes32 constant SET1 = keccak256("set-1");
    bytes32 constant SET2 = keccak256("set-2");
    string constant URI = "ipfs://x";

    function setUp() public {
        room = new LiroDataRoom();
        vm.warp(1_000_000);
    }

    function _one(address a) internal pure returns (address[] memory r) {
        r = new address[](1);
        r[0] = a;
    }

    /// First registration must be epoch 0; rotate by exactly +1 until `epoch`.
    function _reg(uint64 epoch) internal {
        room.registerDocument(DOC, MAN, BODY, URI, SET1, 0);
        for (uint64 e = 1; e <= epoch; e++) {
            room.registerDocument(DOC, MAN, BODY, URI, SET1, e);
        }
    }

    // ---- access control on every state-changing path ----
    function test_nonOwnerCannotDoAnything() public {
        _reg(1);
        room.grant(DOC, _one(alice), 0);
        vm.startPrank(mallory);
        vm.expectRevert(LiroDataRoom.NotOwner.selector);
        room.registerDocument(keccak256("d2"), MAN, BODY, URI, SET1, 0);
        vm.expectRevert(LiroDataRoom.NotOwner.selector);
        room.registerDocument(DOC, MAN, BODY2, URI, SET2, 2); // rotation hijack
        vm.expectRevert(LiroDataRoom.NotOwner.selector);
        room.grant(DOC, _one(mallory), 0);
        vm.expectRevert(LiroDataRoom.NotOwner.selector);
        room.revoke(DOC, alice);
        vm.stopPrank();
        // grantee cannot self-extend / revoke others either
        vm.startPrank(alice);
        vm.expectRevert(LiroDataRoom.NotOwner.selector);
        room.grant(DOC, _one(bob), 0);
        vm.expectRevert(LiroDataRoom.NotOwner.selector);
        room.revoke(DOC, alice);
        vm.stopPrank();
    }

    function test_recordAccessNeverForNonGrantee() public {
        _reg(1);
        vm.prank(mallory);
        vm.expectRevert(LiroDataRoom.NoAccess.selector);
        room.recordAccess(DOC);
        // even the owner needs a grant
        vm.expectRevert(LiroDataRoom.NoAccess.selector);
        room.recordAccess(DOC);
        // unknown doc
        vm.prank(alice);
        vm.expectRevert(LiroDataRoom.NoAccess.selector);
        room.recordAccess(keccak256("nope"));
    }

    // ---- epoch rotation ----
    function test_oldEpochGrantDeadAfterRotation() public {
        _reg(1);
        room.grant(DOC, _one(alice), 0);
        assertTrue(room.hasAccess(DOC, alice));
        room.registerDocument(DOC, MAN, BODY2, URI, SET2, 2);
        assertFalse(room.hasAccess(DOC, alice));
        vm.prank(alice);
        vm.expectRevert(LiroDataRoom.NoAccess.selector);
        room.recordAccess(DOC);
        // getGrant.active now equals hasAccess: false after rotation, grant's own epoch still reported
        LiroDataRoom.Grant memory g = room.getGrant(DOC, alice);
        assertFalse(g.active);
        assertEq(g.epoch, 1);
    }

    function test_staleGrantCanStillBeRevokedAndRegranted() public {
        _reg(1);
        room.grant(DOC, _one(alice), 0);
        room.registerDocument(DOC, MAN, BODY2, URI, SET2, 2);
        room.revoke(DOC, alice); // allowed on stale grant
        assertFalse(room.hasAccess(DOC, alice));
        room.grant(DOC, _one(alice), 0);
        assertTrue(room.hasAccess(DOC, alice));
    }

    function test_epochNeverReusable() public {
        _reg(5);
        vm.expectRevert(LiroDataRoom.StaleEpoch.selector);
        room.registerDocument(DOC, MAN, BODY2, URI, SET2, 5); // same epoch
        vm.expectRevert(LiroDataRoom.StaleEpoch.selector);
        room.registerDocument(DOC, MAN, BODY2, URI, SET2, 4); // lower
        vm.expectRevert(LiroDataRoom.StaleEpoch.selector);
        room.registerDocument(DOC, MAN, BODY2, URI, SET2, 0); // back to start
        // alice granted at 5, rotate to 6, can never be live again without a re-grant
        room.grant(DOC, _one(alice), 0);
        room.registerDocument(DOC, MAN, BODY2, URI, SET2, 6);
        assertFalse(room.hasAccess(DOC, alice));
    }

    function test_firstRegistrationMustBeEpochZero() public {
        vm.expectRevert(LiroDataRoom.WrongEpoch.selector);
        room.registerDocument(DOC, MAN, BODY, URI, SET1, 1);
        vm.expectRevert(LiroDataRoom.WrongEpoch.selector);
        room.registerDocument(DOC, MAN, BODY, URI, SET1, type(uint64).max);
        room.registerDocument(DOC, MAN, BODY, URI, SET1, 0);
    }

    function test_epochZeroFirstRegistrationThenRotate() public {
        _reg(0);
        room.grant(DOC, _one(alice), 0);
        assertTrue(room.hasAccess(DOC, alice));
        vm.expectRevert(LiroDataRoom.StaleEpoch.selector);
        _reg(0);
        room.registerDocument(DOC, MAN, BODY2, URI, SET2, 1);
        assertFalse(room.hasAccess(DOC, alice));
    }

    // Rotation is exactly +1: a jump (including uint64 max) is WrongEpoch and cannot brick the document.
    function test_epochJumpRejectedAndRotationStillWorks() public {
        _reg(1);
        vm.expectRevert(LiroDataRoom.WrongEpoch.selector);
        room.registerDocument(DOC, MAN, BODY2, URI, SET2, 3);
        vm.expectRevert(LiroDataRoom.WrongEpoch.selector);
        room.registerDocument(DOC, MAN, BODY2, URI, SET2, type(uint64).max);
        room.registerDocument(DOC, MAN, BODY2, URI, SET2, 2); // still rotates by +1
        (,,,,, uint64 e) = room.getDocument(DOC);
        assertEq(e, 2);
    }

    // The epoch counter at its limit: uint64 max cannot be passed, so the +1 overflow path is unreachable.
    function test_epochMaxMinusOneNeverReachedByJump() public {
        _reg(2);
        vm.expectRevert(LiroDataRoom.WrongEpoch.selector);
        room.registerDocument(DOC, MAN, BODY2, URI, SET2, type(uint64).max - 1);
    }

    // ---- expiry boundaries ----
    function test_expiryBoundary() public {
        _reg(1);
        uint64 exp = uint64(block.timestamp) + 100;
        room.grant(DOC, _one(alice), exp);
        vm.warp(exp);
        assertTrue(room.hasAccess(DOC, alice), "== expiry still live");
        vm.prank(alice);
        room.recordAccess(DOC);
        vm.warp(exp + 1);
        assertFalse(room.hasAccess(DOC, alice));
        vm.prank(alice);
        vm.expectRevert(LiroDataRoom.NoAccess.selector);
        room.recordAccess(DOC);
    }

    function test_grantExpiryAtOrBeforeNowRejected() public {
        _reg(1);
        vm.expectRevert(LiroDataRoom.BadExpiry.selector);
        room.grant(DOC, _one(alice), uint64(block.timestamp));
        vm.expectRevert(LiroDataRoom.BadExpiry.selector);
        room.grant(DOC, _one(alice), uint64(block.timestamp) - 1);
        room.grant(DOC, _one(alice), uint64(block.timestamp) + 1); // ok
        assertTrue(room.hasAccess(DOC, alice));
    }

    function test_regrantAfterExpiryRevives() public {
        _reg(1);
        room.grant(DOC, _one(alice), uint64(block.timestamp) + 10);
        vm.warp(block.timestamp + 11);
        assertFalse(room.hasAccess(DOC, alice));
        room.grant(DOC, _one(alice), 0);
        assertTrue(room.hasAccess(DOC, alice));
    }

    function test_expiredGrantStillRevocable() public {
        _reg(1);
        room.grant(DOC, _one(alice), uint64(block.timestamp) + 10);
        vm.warp(block.timestamp + 11);
        room.revoke(DOC, alice); // no revert: grant is still "active" flagged
    }

    // ---- revoke / re-grant ----
    function test_revokeThenRegrant() public {
        _reg(1);
        room.grant(DOC, _one(alice), 0);
        room.revoke(DOC, alice);
        assertFalse(room.hasAccess(DOC, alice));
        vm.expectRevert(LiroDataRoom.NoGrant.selector);
        room.revoke(DOC, alice); // double revoke
        room.grant(DOC, _one(alice), 0);
        assertTrue(room.hasAccess(DOC, alice));
    }

    function test_revokeUnknownDocAndUnknownRecipient() public {
        vm.expectRevert(LiroDataRoom.NoGrant.selector);
        room.revoke(keccak256("nope"), alice);
        _reg(1);
        vm.expectRevert(LiroDataRoom.NoGrant.selector);
        room.revoke(DOC, bob);
    }

    function test_revokeIsPerDocAndPerRecipient() public {
        _reg(1);
        bytes32 d2 = keccak256("d2");
        room.registerDocument(d2, MAN, BODY, URI, SET1, 0);
        address[] memory both = new address[](2);
        both[0] = alice;
        both[1] = bob;
        room.grant(DOC, both, 0);
        room.grant(d2, both, 0);
        room.revoke(DOC, alice);
        assertFalse(room.hasAccess(DOC, alice));
        assertTrue(room.hasAccess(DOC, bob));
        assertTrue(room.hasAccess(d2, alice));
    }

    // ---- arrays ----
    function test_emptyArrayReverts() public {
        _reg(1);
        vm.expectRevert(LiroDataRoom.EmptyField.selector);
        room.grant(DOC, new address[](0), 0);
    }

    function test_duplicateRecipientsEmitTwice() public {
        _reg(1);
        address[] memory dup = new address[](2);
        dup[0] = alice;
        dup[1] = alice;
        vm.recordLogs();
        room.grant(DOC, dup, 0);
        assertEq(vm.getRecordedLogs().length, 2);
        assertTrue(room.hasAccess(DOC, alice));
    }

    function test_zeroAddressInMiddleRevertsWholeBatch() public {
        _reg(1);
        address[] memory r = new address[](3);
        r[0] = alice;
        r[1] = address(0);
        r[2] = bob;
        vm.expectRevert(LiroDataRoom.EmptyField.selector);
        room.grant(DOC, r, 0);
        assertFalse(room.hasAccess(DOC, alice)); // atomic
    }

    // ---- events match state ----
    function test_eventsMatchState() public {
        _reg(3);
        vm.recordLogs();
        room.grant(DOC, _one(alice), 0);
        Vm.Log[] memory l = vm.getRecordedLogs();
        assertEq(l.length, 1);
        assertEq(l[0].topics[0], keccak256("GrantIssued(bytes32,address,bytes32,string,uint64,uint64)"));
        (bytes32 bh, string memory u, uint64 ep, uint64 ex) = abi.decode(l[0].data, (bytes32, string, uint64, uint64));
        (,, bytes32 sbh, string memory su,, uint64 sep) = room.getDocument(DOC);
        assertEq(bh, sbh);
        assertEq(u, su);
        assertEq(ep, sep);
        assertEq(ex, 0);
    }

    function test_revokedEventCarriesGrantEpochNotCurrent() public {
        _reg(1);
        room.grant(DOC, _one(alice), 0);
        room.registerDocument(DOC, MAN, BODY2, URI, SET2, 2);
        vm.recordLogs();
        room.revoke(DOC, alice);
        Vm.Log[] memory l = vm.getRecordedLogs();
        assertEq(abi.decode(l[0].data, (uint64)), 1); // epoch 1 (grant's), doc is at 2
    }

    // ---- register validation ----
    function test_registerRejectsZeroFields() public {
        vm.expectRevert(LiroDataRoom.EmptyField.selector);
        room.registerDocument(0, MAN, BODY, URI, SET1, 0);
        vm.expectRevert(LiroDataRoom.EmptyField.selector);
        room.registerDocument(DOC, MAN, 0, URI, SET1, 0);
        vm.expectRevert(LiroDataRoom.EmptyField.selector);
        room.registerDocument(DOC, MAN, BODY, URI, 0, 0);
        vm.expectRevert(LiroDataRoom.EmptyField.selector);
        room.registerDocument(DOC, MAN, BODY, "", SET1, 0);
        vm.expectRevert(LiroDataRoom.EmptyField.selector);
        room.registerDocument(DOC, 0, BODY, URI, SET1, 0);
    }

    // follow-up: uploader + manifestHash recorded and updated on rotation
    function test_uploaderAndManifestRecorded() public {
        _reg(1);
        (address up, bytes32 mh,,,,) = room.getDocument(DOC);
        assertEq(up, address(this));
        assertEq(mh, MAN);
        bytes32 man2 = keccak256("manifest2");
        room.registerDocument(DOC, man2, BODY2, URI, SET2, 2);
        (up, mh,,,,) = room.getDocument(DOC);
        assertEq(mh, man2);
        // old manifest hash is gone from state: stale-manifest replay must be caught off-chain by epoch/anchor check
        assertTrue(mh != MAN);
    }

    // ---- invariant-style fuzz: access implies grant epoch == doc epoch ----
    function testFuzz_accessImpliesCurrentEpoch(uint8 rotations, uint64 expiryDelta, uint32 warp) public {
        _reg(1);
        expiryDelta = uint64(bound(expiryDelta, 0, 1e9));
        uint64 exp = expiryDelta == 0 ? 0 : uint64(block.timestamp) + expiryDelta;
        room.grant(DOC, _one(alice), exp);
        for (uint256 i = 0; i < rotations % 5; i++) {
            (,,,,, uint64 e) = room.getDocument(DOC);
            room.registerDocument(DOC, MAN, BODY2, URI, SET2, e + 1);
        }
        vm.warp(block.timestamp + warp);
        bool live = room.hasAccess(DOC, alice);
        if (rotations % 5 > 0) assertFalse(live);
        else if (exp != 0 && block.timestamp > exp) assertFalse(live);
        else assertTrue(live);
    }
}
