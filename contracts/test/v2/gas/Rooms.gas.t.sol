// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {RoomsBase} from "../helpers/RoomsBase.sol";
import {ILiroRooms} from "../../../src/v2/ILiroRooms.sol";

/// Transaction-level gas of every operation. Run with: forge test --isolate --match-path 'test/gas/*' -vv
/// (isolate mode makes each top-level call a real transaction: cold slots, real SSTORE pricing, 21k and calldata).
contract RoomsGasTest is RoomsBase {
    bytes32 room;
    bytes32 policyRoom;
    bytes32 doc; // a document with one version already
    uint256 clk = 1_000_000;

    function setUp() public override {
        super.setUp();
        room = _newRoom(1, 0, 0);
        policyRoom = _newRoom(2, 16, 0);
        // committed state: a room that already has a document, a second room
        _anchorAs(uploader, _first(room, bytes32(uint256(1))));
        doc = _docId(room, bytes32(uint256(1)));
    }

    function _g(string memory name) internal returns (uint256 g) {
        g = vm.snapshotGasLastCall("rooms", name);
        emit log_named_uint(name, g);
    }

    /// the measured value must stay at or under the agreed gate (SPEC-CONTRACT-V2 section 7.1)
    function _gate(string memory name, uint256 max) internal {
        uint256 g = _g(name);
        assertLe(g, max, string.concat("over its gate: ", name));
    }

    function test_gas_createRoom() public {
        vm.prank(admin);
        rooms.createRoom(bytes32(uint256(50)), admin, 0, 0, _one(uploader), _none(), _none(), _one(relayer));
        _gate("createRoom delay 0, uploader + relayer", 125_000);
        vm.prank(admin);
        rooms.createRoom(bytes32(uint256(51)), admin, 0, 0, _one(uploader), _none(), _none(), _none());
        _g("createRoom delay 0, uploader only");
        vm.prank(admin);
        rooms.createRoom(bytes32(uint256(52)), admin, 2 days, 0, _one(uploader), _none(), _none(), _one(relayer));
        _gate("createRoom delay 48h, uploader + relayer", 149_000);
        vm.prank(admin);
        rooms.createRoom(
            bytes32(uint256(53)), admin, 2 days, 0, _one(uploader), _one(grantor), _one(guardian), _one(relayer)
        );
        _g("createRoom delay 48h, all four roles");
    }

    function test_gas_anchorNew() public {
        ILiroRooms.AnchorOp memory op = _first(room, bytes32(uint256(7)));
        vm.prank(uploader);
        rooms.anchor(op);
        _gate("anchor new doc (UPLOADER)", 110_000);
        ILiroRooms.AnchorOp memory op2 = _first(room, bytes32(uint256(8)));
        vm.prank(relayer);
        rooms.anchor(op2);
        _gate("anchor new doc (RELAYER)", 110_000);
        ILiroRooms.AnchorOp memory op3 = _first(policyRoom, bytes32(uint256(9)));
        vm.prank(relayer);
        rooms.anchor(op3);
        _g("anchor new doc (RELAYER, policy room, RELAYED bit)");
        bytes32 attRoom = _newRoom(60, 2, 0);
        ILiroRooms.AnchorOp memory op4 = _first(attRoom, bytes32(uint256(10)));
        op4.memberRoot = bytes32(uint256(5));
        vm.prank(uploader);
        rooms.anchor(op4);
        _g("anchor new doc (PUBLIC_ATTESTATION room, stores memberRoot)");
    }

    function test_gas_edits() public {
        bytes32 prev = bytes32(uint256(1));
        for (uint64 e = 1; e <= 6; ++e) {
            bytes32 mh = bytes32(uint256(100 + e));
            vm.prank(uploader);
            rooms.anchor(_next(room, doc, e, prev, mh));
            _gate(string.concat("anchor edit to epoch ", vm.toString(e)), e % 2 == 1 ? 97_000 : 79_000);
            prev = mh;
        }
    }

    function test_gas_supersede() public {
        vm.warp(clk);
        ILiroRooms.AnchorOp memory op = _first(policyRoom, bytes32(uint256(30)));
        _anchorAs(uploader, op);
        _anchorAs(relayer, _next(policyRoom, op.docId, 1, op.manifestHash, bytes32(uint256(31))));
        clk += 10;
        vm.warp(clk);
        vm.prank(admin);
        rooms.anchor(_next(policyRoom, op.docId, 1, bytes32(0), bytes32(uint256(32))));
        _g("supersede by the admin (policy room)");
    }

    function test_gas_batch() public {
        uint256 n = 64;
        ILiroRooms.AnchorOp[] memory ops = new ILiroRooms.AnchorOp[](n);
        for (uint256 i; i < n; ++i) {
            ops[i] = _first(room, bytes32(1000 + i));
        }
        vm.prank(uploader);
        rooms.anchorBatch(ops);
        _gate("anchorBatch 64 new docs", 64 * 78_000);
        for (uint64 e = 1; e <= 4; ++e) {
            for (uint256 i; i < n; ++i) {
                ops[i] = _next(
                    room,
                    ops[i].docId,
                    e,
                    e == 1 ? bytes32(1000 + i) : bytes32(uint256(e * 10_000 + i - 10_000)),
                    bytes32(uint256(e * 10_000 + i))
                );
            }
            vm.prank(uploader);
            rooms.anchorBatch(ops);
            _g(string.concat("anchorBatch 64 edits to epoch ", vm.toString(e)));
        }
        ILiroRooms.AnchorOp[] memory one = new ILiroRooms.AnchorOp[](1);
        one[0] = _first(room, bytes32(uint256(99_999)));
        vm.prank(uploader);
        rooms.anchorBatch(one);
        _g("anchorBatch 1 new doc");
    }

    function test_gas_revoke() public {
        uint256[4] memory ns = [uint256(1), 10, 64, 256];
        for (uint256 k; k < 4; ++k) {
            bytes32[] memory l = new bytes32[](ns[k]);
            for (uint256 i; i < ns[k]; ++i) {
                l[i] = keccak256(abi.encode(k, i));
            }
            vm.prank(grantor);
            rooms.revokeLeaves(room, doc, l);
            uint256 g = _g(string.concat("revokeLeaves n=", vm.toString(ns[k])));
            if (ns[k] == 1) assertLe(g, 64_000, "revokeLeaves first leaf");
        }
    }

    function test_gas_other() public {
        vm.prank(grantor);
        rooms.retireDocument(room, doc);
        _g("retireDocument");
        vm.prank(guardian);
        rooms.pause(room);
        _g("pause");
        vm.prank(admin);
        rooms.unpause(room);
        _g("unpause");
        vm.prank(admin);
        rooms.proposeRoles(room, stranger, 1);
        _g("proposeRoles (room without a delay: applied at once)");
        bytes32 delayed = _newRoom(91, 0, 1 hours);
        vm.prank(admin);
        bytes32 id = rooms.proposeRoles(delayed, stranger, 1);
        _g("proposeRoles (room with a delay: records a proposal)");
        vm.warp(block.timestamp + 1 hours);
        rooms.executeRoles(id);
        _g("executeRoles");
        vm.prank(guardian);
        rooms.removeRoles(room, stranger, 1);
        _g("removeRoles");
        vm.warp(1_000_000);
        vm.prank(uploader);
        rooms.anchorReceipts(room, bytes32(uint256(1)), 5, 100, 200);
        _gate("anchorReceipts", 40_000);
        vm.prank(admin);
        rooms.proposeMigration(room, address(this), bytes32(uint256(1)));
        _g("proposeMigration");
        vm.prank(guardian);
        rooms.cancelMigration(room);
        _g("cancelMigration");
        vm.prank(admin);
        rooms.proposeAdmin(room, stranger);
        _g("proposeAdmin");
        vm.prank(admin);
        rooms.cancelAdminChange(room);
        _g("cancelAdminChange");
        vm.prank(admin);
        rooms.proposeAdmin(room, stranger);
        vm.prank(stranger);
        rooms.acceptAdmin(room);
        _g("acceptAdmin");
        bytes32 chat = _newRoom(70, 4, 0);
        vm.prank(uploader);
        rooms.openChannel(chat, bytes32(uint256(1)), bytes32(uint256(2)));
        _g("openChannel");
        vm.prank(uploader);
        rooms.anchorTranscript(chat, bytes32(uint256(1)), bytes32(uint256(2)), 3);
        _g("anchorTranscript");
    }

    function test_gas_compromise() public {
        vm.warp(100 days);
        vm.prank(guardian);
        rooms.markCompromised(room, uploader, uint64(block.timestamp - 1 days));
        _g("markCompromised (first date)");
        vm.prank(admin);
        rooms.markCompromised(room, uploader, uint64(block.timestamp - 2 days));
        _g("markCompromised (lowered)");
        vm.prank(admin);
        bytes32 id = rooms.proposeCompromised(room, relayer, uint64(block.timestamp - 60 days));
        _g("proposeCompromised");
        rooms.executeCompromised(id);
        _g("executeCompromised");
    }

    function test_gas_attest() public {
        bytes32 r = _newRoom(80, 2, 0);
        bytes32[] memory leaves = _leafSet(0, 16);
        (bytes32 root, bytes32[] memory proof) = _tree(leaves, 5);
        ILiroRooms.AnchorOp memory op = _first(r, bytes32(uint256(1)));
        op.memberRoot = root;
        _anchorAs(uploader, op);
        vm.prank(_account(5));
        rooms.attestAccess(r, op.docId, 0, _commitOf(5), 0, 5, proof);
        _gate("attestAccess depth 4", 74_000);
    }

    /// what a deeper tree costs: every level adds one proof word of calldata and one hash
    function test_gas_attestByDepth() public {
        uint256[3] memory sizes = [uint256(2), 256, 1024];
        for (uint256 k; k < 3; ++k) {
            bytes32 r = _newRoom(200 + k, 2, 0);
            bytes32[] memory leaves = _leafSet(0, sizes[k]);
            (bytes32 root, bytes32[] memory proof) = _tree(leaves, 1);
            ILiroRooms.AnchorOp memory op = _first(r, bytes32(uint256(1)));
            op.memberRoot = root;
            _anchorAs(uploader, op);
            vm.prank(_account(1));
            rooms.attestAccess(r, op.docId, 0, _commitOf(1), 0, 1, proof);
            uint256 g = _g(string.concat("attestAccess depth ", vm.toString(proof.length)));
            assertLe(g, 74_000 + (proof.length > 4 ? (proof.length - 4) * 2_000 : 0), "attest depth");
        }
    }

    /// Removing one member: the old leaf is revoked (once per document) and the next epoch is anchored with the member
    /// root of the smaller tree. Two transactions today (revokeLeaves, anchor/anchorBatch); the sum is reported.
    /// The on-chain cost does not depend on the number of members: the root is one word.
    function test_gas_removeMember() public {
        uint256[2] memory sizes = [uint256(16), 128]; // member counts are powers of two (a perfect tree of leaves)
        uint256[2] memory docsPer = [uint256(1), 10];
        for (uint256 s; s < 2; ++s) {
            for (uint256 d; d < 2; ++d) {
                bytes32 r = _newRoom(300 + s * 10 + d, 2, 0);
                (bytes32 oldRoot,) = _tree(_leafSet(0, sizes[s]), 0);
                (bytes32 newRoot,) = _tree(_leafSet(1, sizes[s] - 1 + 1), 0); // a re-keyed set of the same shape
                ILiroRooms.AnchorOp[] memory first = new ILiroRooms.AnchorOp[](docsPer[d]);
                for (uint256 i; i < docsPer[d]; ++i) {
                    first[i] = _first(r, bytes32(5000 + i));
                    first[i].memberRoot = oldRoot;
                }
                vm.prank(uploader);
                rooms.anchorBatch(first);
                uint256 total;
                for (uint256 i; i < docsPer[d]; ++i) {
                    bytes32[] memory one = new bytes32[](1);
                    one[0] = _leafOf(0);
                    vm.prank(grantor);
                    rooms.revokeLeaves(r, first[i].docId, one);
                    total += _g(
                        string.concat(
                            "removeMember revoke (", vm.toString(sizes[s]), " members, doc ", vm.toString(i), ")"
                        )
                    );
                }
                ILiroRooms.AnchorOp[] memory next = new ILiroRooms.AnchorOp[](docsPer[d]);
                for (uint256 i; i < docsPer[d]; ++i) {
                    next[i] = _next(r, first[i].docId, 1, first[i].manifestHash, bytes32(9000 + i));
                    next[i].memberRoot = newRoot;
                }
                vm.prank(uploader);
                rooms.anchorBatch(next);
                total += _g(
                    string.concat(
                        "removeMember re-key anchorBatch (",
                        vm.toString(docsPer[d]),
                        " docs, ",
                        vm.toString(sizes[s]),
                        " members)"
                    )
                );
                emit log_named_uint(
                    string.concat(
                        "removeMember TOTAL, ", vm.toString(docsPer[d]), " docs, ", vm.toString(sizes[s]), " members"
                    ),
                    total
                );
            }
        }
    }

    function test_gas_views() public {
        // a view run as its own call: the cost of an eth_call on a cold node
        rooms.getDocument(room, doc);
        _g("getDocument (call)");
        rooms.anchorAt(room, doc, 0);
        _g("anchorAt (call)");
    }
}
