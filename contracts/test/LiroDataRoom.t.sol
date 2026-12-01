// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {LiroDataRoom} from "../src/LiroDataRoom.sol";

contract LiroDataRoomTest is Test {
    event DocumentRegistered(
        bytes32 indexed docId,
        address indexed uploader,
        bytes32 manifestHash,
        bytes32 bodyHash,
        string uri,
        bytes32 memberSetDigest,
        uint64 epoch
    );
    event GrantIssued(
        bytes32 indexed docId, address indexed recipient, bytes32 bodyHash, string uri, uint64 epoch, uint64 expiry
    );
    event Accessed(bytes32 indexed docId, address indexed recipient, bytes32 bodyHash, uint64 epoch);
    event Revoked(bytes32 indexed docId, address indexed recipient, uint64 epoch);

    LiroDataRoom room;
    address owner = address(this);
    address alice = address(0xA11CE);
    address bob = address(0xB0B);
    address mallory = address(0xBAD);

    bytes32 constant DOC = keccak256("doc-1");
    bytes32 constant MANIFEST = keccak256("manifest");
    bytes32 constant MANIFEST2 = keccak256("manifest-2");
    bytes32 constant BODY = keccak256("body_ct");
    bytes32 constant SET1 = keccak256("set-1");
    bytes32 constant SET2 = keccak256("set-2");
    string constant URI = "ipfs://bafy-liro";

    function setUp() public {
        room = new LiroDataRoom();
    }

    function _register() internal {
        room.registerDocument(DOC, MANIFEST, BODY, URI, SET1, 0);
    }

    function _one(address a) internal pure returns (address[] memory r) {
        r = new address[](1);
        r[0] = a;
    }

    function test_deploys() public view {
        assertGt(address(room).code.length, 0);
        assertEq(room.owner(), owner);
    }

    function test_registerEmitsAndStores() public {
        vm.expectEmit(true, true, false, true);
        emit DocumentRegistered(DOC, owner, MANIFEST, BODY, URI, SET1, 0);
        _register();
        (address up, bytes32 m, bytes32 b, string memory u, bytes32 s, uint64 e) = room.getDocument(DOC);
        assertEq(up, owner);
        assertEq(m, MANIFEST);
        assertEq(b, BODY);
        assertEq(u, URI);
        assertEq(s, SET1);
        assertEq(e, 0);
    }

    function test_registerOnlyOwner() public {
        vm.prank(mallory);
        vm.expectRevert(LiroDataRoom.NotOwner.selector);
        room.registerDocument(DOC, MANIFEST, BODY, URI, SET1, 0);
    }

    function test_coRecipientCannotRegisterForgedManifest() public {
        _register();
        room.grant(DOC, _one(alice), 0);
        // alice is a recipient but not the owner: she cannot replace the record
        vm.prank(alice);
        vm.expectRevert(LiroDataRoom.NotOwner.selector);
        room.registerDocument(DOC, MANIFEST2, BODY, URI, SET1, 1);
        (address up, bytes32 m,,,,) = room.getDocument(DOC);
        assertEq(up, owner);
        assertEq(m, MANIFEST);
    }

    function test_registerRejectsEmptyFields() public {
        vm.expectRevert(LiroDataRoom.EmptyField.selector);
        room.registerDocument(DOC, MANIFEST, 0, URI, SET1, 0);
        vm.expectRevert(LiroDataRoom.EmptyField.selector);
        room.registerDocument(DOC, 0, BODY, URI, SET1, 0);
        vm.expectRevert(LiroDataRoom.EmptyField.selector);
        room.registerDocument(DOC, MANIFEST, BODY, "", SET1, 0);
        vm.expectRevert(LiroDataRoom.EmptyField.selector);
        room.registerDocument(DOC, MANIFEST, BODY, URI, 0, 0);
        vm.expectRevert(LiroDataRoom.EmptyField.selector);
        room.registerDocument(0, MANIFEST, BODY, URI, SET1, 0);
    }

    function test_reregisterNeedsHigherEpoch() public {
        _register();
        vm.expectRevert(LiroDataRoom.StaleEpoch.selector);
        room.registerDocument(DOC, MANIFEST, BODY, URI, SET2, 0);
        room.registerDocument(DOC, MANIFEST2, BODY, URI, SET2, 1);
        (address up, bytes32 m,,, bytes32 s, uint64 e) = room.getDocument(DOC);
        assertEq(up, owner);
        assertEq(m, MANIFEST2);
        assertEq(s, SET2);
        assertEq(e, 1);
    }

    function test_grantEmitsAndGivesAccess() public {
        _register();
        vm.expectEmit(true, true, false, true);
        emit GrantIssued(DOC, alice, BODY, URI, 0, 0);
        room.grant(DOC, _one(alice), 0);
        assertTrue(room.hasAccess(DOC, alice));
        assertFalse(room.hasAccess(DOC, bob));
    }

    function test_grantBatch() public {
        _register();
        address[] memory rs = new address[](2);
        rs[0] = alice;
        rs[1] = bob;
        room.grant(DOC, rs, 0);
        assertTrue(room.hasAccess(DOC, alice));
        assertTrue(room.hasAccess(DOC, bob));
    }

    function test_grantOnlyOwner() public {
        _register();
        vm.prank(mallory);
        vm.expectRevert(LiroDataRoom.NotOwner.selector);
        room.grant(DOC, _one(mallory), 0);
    }

    function test_grantUnknownDocument() public {
        vm.expectRevert(LiroDataRoom.UnknownDocument.selector);
        room.grant(DOC, _one(alice), 0);
    }

    function test_grantRejectsZeroAddressAndPastExpiry() public {
        _register();
        vm.expectRevert(LiroDataRoom.EmptyField.selector);
        room.grant(DOC, _one(address(0)), 0);
        vm.warp(1000);
        vm.expectRevert(LiroDataRoom.BadExpiry.selector);
        room.grant(DOC, _one(alice), 1000);
    }

    function test_expiry() public {
        _register();
        vm.warp(1000);
        room.grant(DOC, _one(alice), 2000);
        assertTrue(room.hasAccess(DOC, alice));
        vm.warp(2000);
        assertTrue(room.hasAccess(DOC, alice));
        vm.warp(2001);
        assertFalse(room.hasAccess(DOC, alice));
    }

    function test_revoke() public {
        _register();
        room.grant(DOC, _one(alice), 0);
        vm.expectEmit(true, true, false, true);
        emit Revoked(DOC, alice, 0);
        room.revoke(DOC, alice);
        assertFalse(room.hasAccess(DOC, alice));
    }

    function test_revokeOnlyOwnerAndNeedsGrant() public {
        _register();
        room.grant(DOC, _one(alice), 0);
        vm.prank(mallory);
        vm.expectRevert(LiroDataRoom.NotOwner.selector);
        room.revoke(DOC, alice);
        vm.expectRevert(LiroDataRoom.NoGrant.selector);
        room.revoke(DOC, bob);
        room.revoke(DOC, alice);
        vm.expectRevert(LiroDataRoom.NoGrant.selector);
        room.revoke(DOC, alice);
    }

    function test_recordAccessLogs() public {
        _register();
        room.grant(DOC, _one(alice), 0);
        vm.expectEmit(true, true, false, true);
        emit Accessed(DOC, alice, BODY, 0);
        vm.prank(alice);
        room.recordAccess(DOC);
    }

    function test_recordAccessNeedsLiveGrant() public {
        _register();
        vm.prank(mallory);
        vm.expectRevert(LiroDataRoom.NoAccess.selector);
        room.recordAccess(DOC);

        room.grant(DOC, _one(alice), 0);
        room.revoke(DOC, alice);
        vm.prank(alice);
        vm.expectRevert(LiroDataRoom.NoAccess.selector);
        room.recordAccess(DOC);
    }

    function test_newEpochInvalidatesOldGrantsUntilRegranted() public {
        _register();
        address[] memory rs = new address[](2);
        rs[0] = alice;
        rs[1] = bob;
        room.grant(DOC, rs, 0);
        // bob is removed: new epoch, only alice is re-granted
        room.registerDocument(DOC, MANIFEST2, BODY, URI, SET2, 1);
        assertFalse(room.hasAccess(DOC, alice));
        assertFalse(room.hasAccess(DOC, bob));
        room.grant(DOC, _one(alice), 0);
        assertTrue(room.hasAccess(DOC, alice));
        assertFalse(room.hasAccess(DOC, bob));
        assertEq(room.getGrant(DOC, alice).epoch, 1);
    }

    function test_firstRegistrationMustBeEpochZero() public {
        vm.expectRevert(LiroDataRoom.WrongEpoch.selector);
        room.registerDocument(DOC, MANIFEST, BODY, URI, SET1, 1);
    }

    function test_rotationMustBeExactlyOneStep() public {
        _register();
        vm.expectRevert(LiroDataRoom.WrongEpoch.selector);
        room.registerDocument(DOC, MANIFEST2, BODY, URI, SET2, 2);
        vm.expectRevert(LiroDataRoom.WrongEpoch.selector);
        room.registerDocument(DOC, MANIFEST2, BODY, URI, SET2, type(uint64).max);
        room.registerDocument(DOC, MANIFEST2, BODY, URI, SET2, 1);
    }

    function test_grantRejectsEmptyRecipients() public {
        _register();
        vm.expectRevert(LiroDataRoom.EmptyField.selector);
        room.grant(DOC, new address[](0), 0);
    }

    function test_getGrantMatchesHasAccess() public {
        _register();
        room.grant(DOC, _one(alice), 0);
        assertTrue(room.getGrant(DOC, alice).active);
        room.registerDocument(DOC, MANIFEST2, BODY, URI, SET2, 1);
        assertFalse(room.hasAccess(DOC, alice));
        assertFalse(room.getGrant(DOC, alice).active);
        room.grant(DOC, _one(alice), 0);
        assertTrue(room.getGrant(DOC, alice).active);
        room.revoke(DOC, alice);
        assertFalse(room.getGrant(DOC, alice).active);
    }
}
