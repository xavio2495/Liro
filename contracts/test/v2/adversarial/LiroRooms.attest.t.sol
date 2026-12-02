// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {LiroRooms} from "../../../src/v2/LiroRooms.sol";
import {ILiroRooms} from "../../../src/v2/ILiroRooms.sol";

/// attestAccess is bound to the member (review finding ROOMS-1, fixed in b55a728). The member leaf is rebuilt on chain from
/// the caller's account, so only the member can attest it. The leaf is computed HERE from the layout of
/// SPEC-ENVELOPE-V2 §7.2 (74 bytes), not through the contract's own `memberLeaf` view.
contract LiroRoomsAttestTest is Test {
    LiroRooms rooms;
    address admin = address(0xAD);
    address uploader = address(0xA1);
    address alice = address(0xE1);
    address bob = address(0xE2);
    address stranger = address(0xBAD);
    bytes32 constant DOMAIN = keccak256("liro/v2/doc-id");
    bytes32 commitA = keccak256("commit alice");
    bytes32 commitB = keccak256("commit bob");

    function setUp() public {
        vm.warp(1_700_000_000);
        rooms = new LiroRooms();
    }

    function _leaf(bytes32 commit, uint64 expiresAt, address who) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(uint8(0x00), "liro/v2/leaf", uint8(1), commit, expiresAt, who));
    }

    function _node(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x01), a, b));
    }

    /// A two-leaf tree (alice at index 0, bob at index 1) anchored with the depth-wrapped root.
    function _setup(uint64 expAlice, uint64 expBob)
        internal
        returns (bytes32 roomId, bytes32 docId, bytes32 la, bytes32 lb)
    {
        address[] memory up = new address[](1);
        up[0] = uploader;
        address[] memory none = new address[](0);
        vm.prank(admin);
        roomId = rooms.createRoom(bytes32(uint256(7)), admin, 0, 2, up, none, none, none); // PUBLIC_ATTESTATION
        la = _leaf(commitA, expAlice, alice);
        lb = _leaf(commitB, expBob, bob);
        bytes32 root = keccak256(abi.encodePacked(uint8(1), _node(la, lb)));
        bytes32 mh = keccak256("manifest");
        docId = keccak256(abi.encode(DOMAIN, roomId, mh));
        vm.prank(uploader);
        rooms.anchor(ILiroRooms.AnchorOp(roomId, docId, 0, mh, bytes32(0), 2, root));
    }

    function _proofFor(bytes32 sibling) internal pure returns (bytes32[] memory p) {
        p = new bytes32[](1);
        p[0] = sibling;
    }

    function test_theContractsLeafEqualsTheSpecLayout() public {
        assertEq(rooms.memberLeaf(commitA, 123, alice), _leaf(commitA, 123, alice));
    }

    function test_theMemberAttests() public {
        (bytes32 roomId, bytes32 docId,, bytes32 lb) = _setup(0, 0);
        vm.prank(alice);
        rooms.attestAccess(roomId, docId, 0, commitA, 0, 0, _proofFor(lb));
    }

    function test_aStrangerWhoHoldsEverythingPublicIsRefused() public {
        (bytes32 roomId, bytes32 docId,, bytes32 lb) = _setup(0, 0);
        vm.prank(stranger);
        vm.expectRevert(ILiroRooms.BadProof.selector);
        rooms.attestAccess(roomId, docId, 0, commitA, 0, 0, _proofFor(lb)); // alice's commit, expiry, index and proof
    }

    function test_aWrongSenderWithTheRightPreimageIsRefused() public {
        (bytes32 roomId, bytes32 docId,, bytes32 lb) = _setup(0, 0);
        vm.prank(bob); // bob presents alice's preimage
        vm.expectRevert(ILiroRooms.BadProof.selector);
        rooms.attestAccess(roomId, docId, 0, commitA, 0, 0, _proofFor(lb));
    }

    function test_theSameMemberCannotAttestTwice() public {
        (bytes32 roomId, bytes32 docId,, bytes32 lb) = _setup(0, 0);
        vm.startPrank(alice);
        rooms.attestAccess(roomId, docId, 0, commitA, 0, 0, _proofFor(lb));
        vm.expectRevert(ILiroRooms.AlreadyAttested.selector);
        rooms.attestAccess(roomId, docId, 0, commitA, 0, 0, _proofFor(lb));
        vm.stopPrank();
    }

    function test_oneMembersAttestationDoesNotUseUpTheOthers() public {
        (bytes32 roomId, bytes32 docId, bytes32 la, bytes32 lb) = _setup(0, 0);
        vm.prank(alice);
        rooms.attestAccess(roomId, docId, 0, commitA, 0, 0, _proofFor(lb));
        vm.prank(bob);
        rooms.attestAccess(roomId, docId, 0, commitB, 0, 1, _proofFor(la));
    }

    function test_anExpiredMembershipIsRefusedAndTheLastSecondStillCounts() public {
        uint64 nowTs = uint64(block.timestamp);
        (bytes32 roomId, bytes32 docId,, bytes32 lb) = _setup(nowTs - 1, 0);
        vm.prank(alice);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.attestAccess(roomId, docId, 0, commitA, nowTs - 1, 0, _proofFor(lb));

        (bytes32 room2, bytes32 doc2,, bytes32 lb2) = _setup2(nowTs);
        vm.prank(alice);
        rooms.attestAccess(room2, doc2, 0, commitA, nowTs, 0, _proofFor(lb2));
    }

    /// the same shape under a second room, so the boundary case has a fresh document
    function _setup2(uint64 expAlice) internal returns (bytes32 roomId, bytes32 docId, bytes32 la, bytes32 lb) {
        address[] memory up = new address[](1);
        up[0] = uploader;
        address[] memory none = new address[](0);
        vm.prank(admin);
        roomId = rooms.createRoom(bytes32(uint256(8)), admin, 0, 2, up, none, none, none);
        la = _leaf(commitA, expAlice, alice);
        lb = _leaf(commitB, 0, bob);
        bytes32 root = keccak256(abi.encodePacked(uint8(1), _node(la, lb)));
        bytes32 mh = keccak256("manifest 2");
        docId = keccak256(abi.encode(DOMAIN, roomId, mh));
        vm.prank(uploader);
        rooms.anchor(ILiroRooms.AnchorOp(roomId, docId, 0, mh, bytes32(0), 2, root));
    }

    function test_aRevokedLeafCannotAttest() public {
        (bytes32 roomId, bytes32 docId, bytes32 la, bytes32 lb) = _setup(0, 0);
        bytes32[] memory leaves = new bytes32[](1);
        leaves[0] = la;
        vm.prank(admin);
        rooms.revokeLeaves(roomId, docId, leaves);
        vm.prank(alice);
        vm.expectRevert(ILiroRooms.NotAuthorized.selector);
        rooms.attestAccess(roomId, docId, 0, commitA, 0, 0, _proofFor(lb));
    }
}
