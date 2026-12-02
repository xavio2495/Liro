// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Vm} from "forge-std/Test.sol";
import {RoomsBase} from "../helpers/RoomsBase.sol";
import {ILiroRooms} from "../../../src/v2/ILiroRooms.sol";

/// Produces packages/abi/test/fixtures/v2-events.json: a scripted history that emits every event of LiroRooms, with
/// the raw logs, the log head after each one, and the final `logHeadOf` read from the contract. An indexer replays the
/// logs and must reach the same heads. Regenerate with `WRITE_FIXTURES=1 FOUNDRY_PROFILE=v2 forge test --match-test
/// test_fixtureMatchesTheContract`; without the variable the test fails if the file no longer matches.
contract FixturesTest is RoomsBase {
    string constant FILE = "../packages/abi/test/fixtures/v2-events.json";
    address newbie = makeAddr("newbie");
    address newAdmin = makeAddr("newAdmin");

    string internal body; // the JSON array of events, built as the scenario runs
    uint256 internal count;

    // ---------------------------------------------------------------- capture

    function _name(bytes32 t) internal pure returns (string memory) {
        if (t == ILiroRooms.RoomCreated.selector) return "RoomCreated";
        if (t == ILiroRooms.RolesChanged.selector) return "RolesChanged";
        if (t == ILiroRooms.RoleChangeProposed.selector) return "RoleChangeProposed";
        if (t == ILiroRooms.RoleChangeCancelled.selector) return "RoleChangeCancelled";
        if (t == ILiroRooms.DocumentAnchored.selector) return "DocumentAnchored";
        if (t == ILiroRooms.DocumentSuperseded.selector) return "DocumentSuperseded";
        if (t == ILiroRooms.DocumentRetired.selector) return "DocumentRetired";
        if (t == ILiroRooms.LeavesRevoked.selector) return "LeavesRevoked";
        if (t == ILiroRooms.AccessAttested.selector) return "AccessAttested";
        if (t == ILiroRooms.ReceiptsAnchored.selector) return "ReceiptsAnchored";
        if (t == ILiroRooms.ChannelOpened.selector) return "ChannelOpened";
        if (t == ILiroRooms.TranscriptAnchored.selector) return "TranscriptAnchored";
        if (t == ILiroRooms.AccountCompromised.selector) return "AccountCompromised";
        if (t == ILiroRooms.CompromiseProposed.selector) return "CompromiseProposed";
        if (t == ILiroRooms.Paused.selector) return "Paused";
        if (t == ILiroRooms.Unpaused.selector) return "Unpaused";
        if (t == ILiroRooms.AdminProposed.selector) return "AdminProposed";
        if (t == ILiroRooms.AdminAccepted.selector) return "AdminAccepted";
        if (t == ILiroRooms.AdminChangeCancelled.selector) return "AdminChangeCancelled";
        if (t == ILiroRooms.MigrationProposed.selector) return "MigrationProposed";
        if (t == ILiroRooms.MigrationExecuted.selector) return "MigrationExecuted";
        if (t == ILiroRooms.MigrationCancelled.selector) return "MigrationCancelled";
        revert("unknown event");
    }

    /// Record the logs of the call that just ran: raw log, owning room, and the head after folding it.
    function _capture() internal {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i; i < logs.length; ++i) {
            Vm.Log memory l = logs[i];
            if (l.emitter != address(rooms)) continue;
            bytes32 room = _roomOf(l);
            Vm.Log[] memory one = new Vm.Log[](1);
            one[0] = l;
            _fold(one);
            string memory topics = "[";
            for (uint256 t; t < l.topics.length; ++t) {
                topics = string.concat(topics, t == 0 ? "" : ",", '"', vm.toString(l.topics[t]), '"');
            }
            topics = string.concat(topics, "]");
            body = string.concat(
                body,
                count == 0 ? "" : ",\n",
                '    {"index": ',
                vm.toString(count),
                ', "name": "',
                _name(l.topics[0]),
                '", "roomId": "',
                vm.toString(room),
                '", "topics": ',
                topics,
                ', "data": "',
                vm.toString(l.data),
                '", "seq": ',
                vm.toString(uint256(ghostSeq[room])),
                ', "headAfter": "',
                vm.toString(ghostHead[room]),
                '"}'
            );
            ++count;
        }
    }

    // ---------------------------------------------------------------- the scripted history

    function _script() internal returns (bytes32 r1, bytes32 r2, bytes32 r3) {
        uint256 t = 100 days;
        vm.warp(t);
        vm.roll(100);

        address[] memory up = _one(uploader);
        address[] memory gr = _one(grantor);
        address[] memory gu = _one(guardian);
        address[] memory re = _one(relayer);

        // room 1: policy (ii) + chat, one hour delay
        vm.prank(admin);
        r1 = rooms.createRoom(bytes32(uint256(1)), admin, 1 hours, 16 | 4, up, gr, gu, re);
        _capture();
        // room 2: public attestation
        vm.prank(admin);
        r2 = rooms.createRoom(bytes32(uint256(2)), admin, 0, 2, up, _none(), _none(), re);
        _capture();
        // room 3: an anonymous drop (no uploader), anchored by a relayer only
        vm.prank(admin);
        r3 = rooms.createRoom(bytes32(uint256(3)), admin, 0, 32, _none(), _none(), gu, re);
        _capture();

        // documents in room 1: a new doc, a relayed edit, a supersede, an uploader edit, a batch, a retirement
        ILiroRooms.AnchorOp memory a = _first(r1, bytes32(uint256(0xa1)));
        _anchorAs(uploader, a);
        _capture();
        vm.warp(t += 10);
        vm.roll(110);
        _anchorAs(relayer, _next(r1, a.docId, 1, a.manifestHash, bytes32(uint256(0xa2))));
        _capture();
        vm.warp(t += 20);
        vm.roll(120);
        _anchorAs(admin, _next(r1, a.docId, 1, bytes32(0), bytes32(uint256(0xa3))));
        _capture();
        vm.warp(t += 30);
        vm.roll(130);
        _anchorAs(uploader, _next(r1, a.docId, 2, bytes32(uint256(0xa3)), bytes32(uint256(0xa4))));
        _capture();
        ILiroRooms.AnchorOp[] memory batch = new ILiroRooms.AnchorOp[](2);
        batch[0] = _first(r1, bytes32(uint256(0xb1)));
        batch[1] = _first(r1, bytes32(uint256(0xb2)));
        vm.prank(relayer);
        rooms.anchorBatch(batch);
        _capture();
        vm.prank(grantor);
        rooms.retireDocument(r1, batch[1].docId);
        _capture();

        // revocations: a set with a duplicate, then a set with one old and one new leaf
        bytes32[] memory l1 = new bytes32[](3);
        l1[0] = bytes32(uint256(0xe1));
        l1[1] = bytes32(uint256(0xe2));
        l1[2] = bytes32(uint256(0xe1));
        vm.prank(grantor);
        rooms.revokeLeaves(r1, a.docId, l1);
        _capture();
        bytes32[] memory l2 = new bytes32[](2);
        l2[0] = bytes32(uint256(0xe2));
        l2[1] = bytes32(uint256(0xe3));
        vm.prank(guardian);
        rooms.revokeLeaves(r1, a.docId, l2);
        _capture();

        // receipts and chat
        vm.prank(uploader);
        rooms.anchorReceipts(r1, bytes32(uint256(0xc1)), 7, uint64(t - 100), uint64(t));
        _capture();
        vm.prank(uploader);
        rooms.openChannel(r1, bytes32(uint256(0xd1)), bytes32(uint256(0xd2)));
        _capture();
        vm.prank(grantor);
        rooms.anchorTranscript(r1, bytes32(uint256(0xd1)), bytes32(uint256(0xd3)), 12);
        _capture();

        // role changes: one executed after the delay, one cancelled, one removal
        vm.prank(admin);
        bytes32 p1 = rooms.proposeRoles(r1, newbie, 3);
        _capture();
        vm.warp(t += 1 hours);
        vm.roll(140);
        rooms.executeRoles(p1);
        _capture();
        vm.prank(admin);
        bytes32 p2 = rooms.proposeRoles(r1, newAdmin, 8);
        _capture();
        cancelRoom = r1;
        vm.prank(guardian);
        rooms.cancelRoleChange(p2);
        _capture();
        vm.prank(guardian);
        rooms.removeRoles(r1, newbie, 1);
        _capture();

        // compromise dates: immediate, lowered, and the timelocked route
        vm.warp(t += 40 days);
        vm.roll(150);
        vm.prank(guardian);
        rooms.markCompromised(r1, uploader, uint64(t - 2 days));
        _capture();
        vm.prank(admin);
        rooms.markCompromised(r1, uploader, uint64(t - 5 days));
        _capture();
        vm.prank(admin);
        bytes32 c1 = rooms.proposeCompromised(r1, relayer, uint64(t - 60 days));
        _capture();
        vm.warp(t += 1 hours);
        vm.roll(160);
        rooms.executeCompromised(c1);
        _capture();

        // pause and unpause
        vm.prank(guardian);
        rooms.pause(r1);
        _capture();
        vm.prank(admin);
        rooms.unpause(r1);
        _capture();

        // room 2: an attestation room with a four-leaf member tree, an attestation and an edit
        bytes32[] memory leaves = _leafSet(0, 4);
        (bytes32 root, bytes32[] memory proof) = _tree(leaves, 2);
        ILiroRooms.AnchorOp memory m = _first(r2, bytes32(uint256(0xf1)));
        m.memberRoot = root;
        _anchorAs(uploader, m);
        _capture();
        vm.prank(_account(2));
        rooms.attestAccess(r2, m.docId, 0, _commitOf(2), 0, 2, proof);
        _capture();
        ILiroRooms.AnchorOp memory m1 = _next(r2, m.docId, 1, m.manifestHash, bytes32(uint256(0xf2)));
        m1.memberRoot = root;
        _anchorAs(uploader, m1);
        _capture();

        // room 3: a drop, anchored by the relayer
        _anchorAs(relayer, _first(r3, bytes32(uint256(0x31))));
        _capture();

        // admin change: one proposal is withdrawn, the next is accepted; then a migration of room 1 by the new admin
        vm.prank(admin);
        rooms.proposeAdmin(r1, newbie);
        _capture();
        vm.prank(guardian);
        rooms.cancelAdminChange(r1);
        _capture();
        vm.prank(admin);
        rooms.proposeAdmin(r1, newAdmin);
        _capture();
        vm.warp(t += 1 hours);
        vm.roll(170);
        vm.prank(newAdmin);
        rooms.acceptAdmin(r1);
        _capture();
        vm.prank(newAdmin);
        rooms.proposeMigration(r1, address(rooms), bytes32(uint256(0x98)));
        _capture();
        vm.prank(guardian);
        rooms.cancelMigration(r1);
        _capture();
        vm.prank(newAdmin);
        rooms.proposeMigration(r1, address(rooms), bytes32(uint256(0x99)));
        _capture();
        vm.warp(t += 1 hours);
        vm.roll(180);
        vm.prank(newAdmin);
        rooms.executeMigration(r1);
        _capture();
    }

    function _heads(bytes32[3] memory ids) internal view returns (string memory out) {
        out = "[";
        for (uint256 i; i < 3; ++i) {
            (bytes32 h, uint64 s) = rooms.logHeadOf(ids[i]);
            out = string.concat(
                out,
                i == 0 ? "" : ",\n",
                '    {"roomId": "',
                vm.toString(ids[i]),
                '", "seq": ',
                vm.toString(uint256(s)),
                ', "head": "',
                vm.toString(h),
                '"}'
            );
        }
        out = string.concat(out, "\n  ]");
    }

    function test_fixtureMatchesTheContract() public {
        (bytes32 r1, bytes32 r2, bytes32 r3) = _script();
        // the head recomputed event by event equals the head the contract reports
        _assertLogHead(r1);
        _assertLogHead(r2);
        _assertLogHead(r3);
        // every kind of event was produced
        assertGe(count, 40, "the scripted history emits every kind of event (the abi test checks the kinds)");

        string memory json = string.concat(
            "{\n  \"description\": \"V2 events and log heads from a scripted Foundry run (contracts/test/v2/unit/Fixtures.t.sol)\",\n",
            "  \"chainId\": ",
            vm.toString(block.chainid),
            ",\n  \"emitter\": \"",
            vm.toString(address(rooms)),
            "\",\n  \"events\": [\n",
            body,
            "\n  ],\n  \"finalHeads\": ",
            _heads([r1, r2, r3]),
            "\n}\n"
        );

        if (vm.envOr("WRITE_FIXTURES", false)) {
            vm.writeFile(FILE, json);
        } else {
            assertEq(vm.readFile(FILE), json, "the fixture is out of date: run with WRITE_FIXTURES=1");
        }
    }
}
