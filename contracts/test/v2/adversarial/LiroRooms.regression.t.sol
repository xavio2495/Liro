// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {LiroRooms} from "../../../src/v2/LiroRooms.sol";
import {ILiroRooms} from "../../../src/v2/ILiroRooms.sol";

/// Regression tests for review findings fixed in 6417e3f: an interior node is not a leaf, a timelocked compromise names
/// the admin who proposed it, a role change with no delay takes effect in one call.
contract LiroRoomsRegressionTest is Test {
    LiroRooms rooms;
    address admin = address(0xAD);
    address uploader = address(0xA1);
    address stranger = address(0xBAD);
    address member = address(0xE1);
    bytes32 constant DOMAIN = keccak256("liro/v2/doc-id");

    function setUp() public {
        vm.warp(1_700_000_000);
        rooms = new LiroRooms();
    }

    function _room(uint32 flags, uint64 delay) internal returns (bytes32 roomId) {
        address[] memory up = new address[](1);
        up[0] = uploader;
        address[] memory none = new address[](0);
        vm.prank(admin);
        roomId = rooms.createRoom(bytes32(uint256(1)), admin, delay, flags, up, none, none, none);
    }

    function _node(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x01), a, b));
    }

    function _anchoredTree(bytes32 roomId)
        internal
        returns (bytes32 docId, bytes32[4] memory lf, bytes32 n0, bytes32 n1)
    {
        // leaf 0 belongs to `member` (commitment keccak256("a")); the others are other members' leaves
        lf = [rooms.memberLeaf(keccak256("a"), 0, member), keccak256("b"), keccak256("c"), keccak256("d")];
        n0 = _node(lf[0], lf[1]);
        n1 = _node(lf[2], lf[3]);
        bytes32 treeRoot = _node(n0, n1);
        bytes32 wrapped = keccak256(abi.encodePacked(uint8(2), treeRoot)); // depth 2, the builder's anchored root
        bytes32 mh = keccak256("manifest");
        docId = keccak256(abi.encode(DOMAIN, roomId, mh));
        vm.prank(uploader);
        rooms.anchor(ILiroRooms.AnchorOp(roomId, docId, 0, mh, bytes32(0), 2, wrapped));
    }

    /// Positive control: a real leaf with the full-depth proof attests.
    function test_aRealLeafWithTheFullProofAttests() public {
        bytes32 roomId = _room(2, 0);
        (bytes32 docId, bytes32[4] memory lf,, bytes32 n1) = _anchoredTree(roomId);
        bytes32[] memory proof = new bytes32[](2);
        proof[0] = lf[1];
        proof[1] = n1;
        vm.prank(member);
        rooms.attestAccess(roomId, docId, 0, keccak256("a"), 0, 0, proof);
    }

    /// A one-level proof for the member's leaf is refused: the anchored root commits to the depth.
    /// (A node cannot be submitted as a leaf any more: the contract rebuilds the leaf from the caller's account.)
    function test_aProofOfTheWrongDepthIsRefused() public {
        bytes32 roomId = _room(2, 0);
        (bytes32 docId,,, bytes32 n1) = _anchoredTree(roomId);
        bytes32[] memory proof = new bytes32[](1);
        proof[0] = n1;
        vm.prank(member);
        vm.expectRevert(ILiroRooms.BadProof.selector);
        rooms.attestAccess(roomId, docId, 0, keccak256("a"), 0, 0, proof);
    }

    function test_theTimelockedCompromiseNamesTheAdminWhoProposedIt() public {
        bytes32 roomId = _room(0, 1 days);
        uint64 since = uint64(block.timestamp - 60 days);
        vm.prank(admin);
        bytes32 id = rooms.proposeCompromised(roomId, uploader, since);
        vm.warp(block.timestamp + 1 days);
        vm.recordLogs();
        vm.prank(stranger);
        rooms.executeCompromised(id);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        address named;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics[0] == ILiroRooms.AccountCompromised.selector) {
                (, named) = abi.decode(logs[i].data, (uint64, address));
            }
        }
        assertEq(named, admin);
    }

    function test_aRoleChangeWithNoDelayTakesEffectInOneCall() public {
        bytes32 roomId = _room(0, 0);
        vm.prank(admin);
        rooms.proposeRoles(roomId, member, 1);
        assertEq(rooms.roleOf(roomId, member) & 1, 1);
    }
}
