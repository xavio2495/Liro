// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {LiroRooms} from "../../../src/v2/LiroRooms.sol";
import {ILiroRooms} from "../../../src/v2/ILiroRooms.sol";

/// Shared setup, builders and a ghost model of the event log used to check `logHead`.
abstract contract RoomsBase is Test {
    LiroRooms internal rooms;

    address internal admin = makeAddr("admin");
    address internal uploader = makeAddr("uploader");
    address internal relayer = makeAddr("relayer");
    address internal grantor = makeAddr("grantor");
    address internal guardian = makeAddr("guardian");
    address internal stranger = makeAddr("stranger");

    bytes32 internal constant DOMAIN = keccak256("liro/v2/doc-id");
    uint256 internal constant PAUSED = 1 << 15;
    uint256 internal constant MIGRATED = 1 << 14;

    // ghost log model: per room, the head and sequence number recomputed from the emitted events
    mapping(bytes32 => bytes32) internal ghostHead;
    mapping(bytes32 => uint64) internal ghostSeq;
    bytes32 internal cancelRoom; // room of the next RoleChangeCancelled (its event carries only the id)

    function setUp() public virtual {
        rooms = new LiroRooms();
        vm.recordLogs();
    }

    // ---------------------------------------------------------------- builders

    function _one(address a) internal pure returns (address[] memory r) {
        r = new address[](1);
        r[0] = a;
    }

    function _none() internal pure returns (address[] memory) {
        return new address[](0);
    }

    function _newRoom(uint256 salt, uint32 flags, uint64 delay) internal returns (bytes32 roomId) {
        address[] memory up = _one(uploader);
        address[] memory gr = _one(grantor);
        address[] memory gu = _one(guardian);
        address[] memory re = _one(relayer);
        vm.prank(admin);
        roomId = rooms.createRoom(bytes32(salt), admin, delay, flags, up, gr, gu, re);
    }

    function _docId(bytes32 roomId, bytes32 mh) internal pure returns (bytes32) {
        return keccak256(abi.encode(DOMAIN, roomId, mh));
    }

    function _first(bytes32 roomId, bytes32 mh) internal pure returns (ILiroRooms.AnchorOp memory) {
        return ILiroRooms.AnchorOp(roomId, _docId(roomId, mh), 0, mh, bytes32(0), 2, bytes32(0));
    }

    function _next(bytes32 roomId, bytes32 docId, uint64 epoch, bytes32 prev, bytes32 mh)
        internal
        pure
        returns (ILiroRooms.AnchorOp memory)
    {
        return ILiroRooms.AnchorOp(roomId, docId, epoch, mh, prev, 2, bytes32(0));
    }

    function _anchorAs(address who, ILiroRooms.AnchorOp memory op) internal {
        vm.prank(who);
        rooms.anchor(op);
    }

    /// anchor a first version as the uploader and return its docId
    function _doc(bytes32 roomId, uint256 n) internal returns (bytes32 docId) {
        ILiroRooms.AnchorOp memory op = _first(roomId, bytes32(n));
        _anchorAs(uploader, op);
        return op.docId;
    }

    function _roomWord(bytes32 roomId) internal view returns (uint256) {
        return uint256(vm.load(address(rooms), keccak256(abi.encode(roomId, uint256(0)))));
    }

    // ---------------------------------------------------------------- ghost log model

    bytes32 private constant T_CREATED = keccak256("RoomCreated(bytes32,address,uint64,uint32)");
    bytes32 private constant T_PROPOSED = keccak256("RoleChangeProposed(bytes32,bytes32,address,uint8,uint64)");
    bytes32 private constant T_COMPROPOSED = keccak256("CompromiseProposed(bytes32,bytes32,address,uint64,uint64)");
    bytes32 private constant T_CANCELLED = keccak256("RoleChangeCancelled(bytes32)");
    bytes32 private constant T_REVOKED = keccak256("LeavesRevoked(bytes32,bytes32,bytes32[])");

    /// Fold every log the contract emitted since the last call into the ghost heads.
    function _ingest() internal {
        _fold(vm.getRecordedLogs());
    }

    /// Fold the given logs (in order) into the ghost heads.
    function _fold(Vm.Log[] memory logs) internal {
        for (uint256 i; i < logs.length; ++i) {
            Vm.Log memory l = logs[i];
            if (l.emitter != address(rooms)) continue;
            bytes32 topic0 = l.topics[0];
            bytes32 roomId = _roomOf(l);
            bytes32 fields;
            if (topic0 == T_REVOKED) {
                bytes32[] memory leaves = abi.decode(l.data, (bytes32[]));
                fields = keccak256(abi.encode(l.topics[1], l.topics[2], leaves));
            } else {
                bytes memory enc;
                for (uint256 t = 1; t < l.topics.length; ++t) {
                    enc = bytes.concat(enc, l.topics[t]);
                }
                fields = keccak256(bytes.concat(enc, l.data));
            }
            uint64 seq = ghostSeq[roomId] + 1;
            ghostSeq[roomId] = seq;
            ghostHead[roomId] = keccak256(abi.encodePacked(ghostHead[roomId], seq, topic0, fields));
        }
    }

    /// The room an event belongs to: topic 1 for most, topic 2 for the two proposals that lead with an id; a cancelled
    /// role change names only its id, so the test sets `cancelRoom` before folding it.
    function _roomOf(Vm.Log memory l) internal view returns (bytes32) {
        bytes32 topic0 = l.topics[0];
        if (topic0 == T_PROPOSED || topic0 == T_COMPROPOSED) return l.topics[2];
        if (topic0 == T_CANCELLED) return cancelRoom;
        return l.topics[1];
    }

    function _assertLogHead(bytes32 roomId) internal {
        _ingest();
        (bytes32 h, uint64 s) = rooms.logHeadOf(roomId);
        assertEq(s, ghostSeq[roomId], "logSeq");
        assertEq(h, ghostHead[roomId], "logHead");
    }

    // ---------------------------------------------------------------- member leaves (attestAccess)

    function _account(uint256 n) internal pure returns (address) {
        return address(uint160(0x7000 + n));
    }

    function _commitOf(uint256 n) internal pure returns (bytes32) {
        return keccak256(abi.encode("member-commit", n));
    }

    /// the leaf of member `n`, written out here independently of the contract (the test oracle)
    function _leafOf(uint256 n) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(uint8(0x00), "liro/v2/leaf", uint8(1), _commitOf(n), uint64(0), _account(n)));
    }

    function _leafSet(uint256 first, uint256 count) internal pure returns (bytes32[] memory l) {
        l = new bytes32[](count);
        for (uint256 i; i < count; ++i) {
            l[i] = _leafOf(first + i);
        }
    }

    /// member `n` attests: it sends its own commitment, so the contract rebuilds the leaf from its address
    function _attest(bytes32 roomId, bytes32 docId, uint64 epoch, uint256 n, uint256 index, bytes32[] memory proof)
        internal
    {
        vm.prank(_account(n));
        rooms.attestAccess(roomId, docId, epoch, _commitOf(n), 0, index, proof);
    }

    // ---------------------------------------------------------------- merkle helpers (index-bit proofs, 0x01 nodes)

    function _node(bytes32 l, bytes32 r) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x01), l, r));
    }

    /// root and proof of leaf `index` in a perfect tree over `leaves` (length a power of two)
    function _tree(bytes32[] memory leaves, uint256 index)
        internal
        pure
        returns (bytes32 root, bytes32[] memory proof)
    {
        uint256 n = leaves.length;
        uint256 depth;
        for (uint256 x = n; x > 1; x >>= 1) {
            ++depth;
        }
        proof = new bytes32[](depth);
        bytes32[] memory level = leaves;
        uint256 idx = index;
        for (uint256 d; d < depth; ++d) {
            proof[d] = level[idx ^ 1];
            bytes32[] memory up = new bytes32[](level.length / 2);
            for (uint256 j; j < up.length; ++j) {
                up[j] = _node(level[2 * j], level[2 * j + 1]);
            }
            level = up;
            idx >>= 1;
        }
        // the anchored root commits to the depth: keccak256(uint8 depth || treeRoot)
        root = keccak256(abi.encodePacked(uint8(depth), level[0]));
    }
}
