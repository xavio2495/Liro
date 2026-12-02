// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {RoomsBase} from "../helpers/RoomsBase.sol";
import {ILiroRooms} from "../../../src/v2/ILiroRooms.sol";
import {LiroRooms} from "../../../src/v2/LiroRooms.sol";

struct GDoc {
    bytes32 room;
    bytes32 id;
    uint8 status; // 1 active, 2 retired, | 0x10 relayed
    bytes32[] hashes;
    uint64[] ats;
    uint64[] bls;
}

/// Random sequences of every function by a pool of actors, with a ghost model of everything the contract keeps.
contract RoomsHandler is RoomsBase {
    bytes32[2] public roomIds; // 0: default, 1: policy (ii) with a 1 hour delay
    address[] public actors; // admin, uploader, relayer, grantor, guardian, stranger, extra
    uint256 public clock = 100 days;
    uint256 public blockNo = 100;

    GDoc[] internal docs;
    mapping(bytes32 => mapping(address => uint8)) public ghostRole;
    mapping(bytes32 => mapping(bytes32 => mapping(bytes32 => uint64))) public ghostRevoked;
    bytes32[] public touchedLeaves;
    bytes32[] public pendingIds;
    mapping(bytes32 => bytes32) public pendingRoom;
    mapping(bytes32 => address) public pendingAccount;
    mapping(bytes32 => uint8) public pendingMask;
    mapping(bytes32 => mapping(address => uint64)) public ghostFrom;
    mapping(bytes32 => mapping(address => uint64)) public ghostUntil;
    mapping(bytes32 => mapping(address => uint64)) public ghostComp;
    mapping(bytes32 => mapping(address => bool)) public ghostRe;
    mapping(bytes32 => bool) public pendingIsComp;
    mapping(bytes32 => uint64) public pendingSinceGhost;
    uint256 public maskChangedByCompromise;
    uint256 public compRaised;
    uint256 public closedIntervalChanged;
    mapping(bytes32 => bool) public ghostPaused;
    mapping(bytes32 => bool) public ghostMigrated;
    mapping(bytes32 => bytes32) public ghostMigratedTo;
    mapping(bytes32 => address) public ghostAdmin;
    mapping(bytes32 => uint256) public ghostDocCount;

    // violations observed at call time
    uint256 public unauthorisedSuccess;
    uint256 public retiredChanged;
    uint256 public pastEntryChanged;
    uint256 public migratedAnchored;
    uint256 public pausedWrite;
    uint256 public relayerPower;
    uint256 public successes;

    constructor(LiroRooms r, address[] memory a) {
        rooms = r;
        actors = a;
        // the handler itself plays every actor through vm.prank
        vm.recordLogs();
    }

    function setRooms(bytes32 a, bytes32 b) external {
        roomIds[0] = a;
        roomIds[1] = b;
        for (uint256 i; i < 2; ++i) {
            bytes32 r = roomIds[i];
            ghostAdmin[r] = actors[0];
            ghostRole[r][actors[1]] = 1;
            ghostFrom[r][actors[1]] = uint64(block.timestamp); // the initial uploader starts at creation
            ghostRole[r][actors[2]] = 8;
            ghostRole[r][actors[3]] = 2;
            ghostRole[r][actors[4]] = 4;
        }
        _ingest();
    }

    // ---------------------------------------------------------------- helpers

    function _actor(uint256 s) internal view returns (address) {
        return actors[s % actors.length];
    }

    function _room(uint256 s) internal view returns (bytes32) {
        return roomIds[s % 3 == 0 ? 0 : 1]; // two thirds of the traffic goes to the policy room
    }

    /// An actor who usually holds the needed role (three in four calls), sometimes any actor.
    function _who(uint256 s, uint256 a, uint256 b, uint256 c) internal view returns (address) {
        if (s % 4 == 0) return actors[(s / 4) % actors.length];
        uint256[3] memory pick = [a, b, c];
        return actors[pick[(s / 4) % 3]];
    }

    function _tick() internal {
        vm.warp(clock);
        vm.roll(blockNo);
    }

    function docsLength() external view returns (uint256) {
        return docs.length;
    }

    function docAtIndex(uint256 i) external view returns (GDoc memory) {
        return docs[i];
    }

    function touchedLeavesLength() external view returns (uint256) {
        return touchedLeaves.length;
    }

    function _roleOf(bytes32 room, address a) internal view returns (uint8) {
        return ghostRole[room][a];
    }

    // ---------------------------------------------------------------- actions

    function warp(uint256 dt) external {
        clock += dt % (dt % 7 == 0 ? 3 days : 20 minutes);
        blockNo += 1 + dt % 50;
        _tick();
    }

    function anchorNew(uint256 r, uint256 who, uint256 salt) external {
        bytes32 room = _room(r);
        address a = _who(who, 1, 2, 2);
        bytes32 mh = bytes32(salt | 1);
        ILiroRooms.AnchorOp memory op = _first(room, mh);
        _tick();
        vm.prank(a);
        try rooms.anchor(op) {
            ++successes;
            uint8 role = _roleOf(room, a);
            if (role & 9 == 0 || ghostPaused[room] || ghostMigrated[room]) ++unauthorisedSuccess;
            bool relayed = room == roomIds[1] && role & 1 == 0 && role & 8 != 0;
            GDoc storage d = docs.push();
            d.room = room;
            d.id = op.docId;
            d.status = uint8(1 | (relayed ? 0x10 : 0));
            d.hashes.push(mh);
            d.ats.push(uint64(clock));
            d.bls.push(uint64(blockNo));
            ++ghostDocCount[room];
        } catch {}
        _ingest();
    }

    function advance(uint256 di, uint256 who, uint256 salt, uint256 breakIt) external {
        if (docs.length == 0) return;
        GDoc storage d = docs[di % docs.length];
        address a = _who(who, 1, 2, 2);
        uint64 cur = uint64(d.hashes.length - 1);
        bytes32 mh = bytes32(salt | 1);
        bytes32 prev = d.hashes[cur];
        uint64 epoch = cur + 1;
        if (breakIt % 8 == 0) prev = bytes32(salt); // a wrong prev
        if (breakIt % 8 == 1) epoch = cur + 2; // a jump
        if (breakIt % 8 == 2) mh = d.hashes[cur]; // no change
        ILiroRooms.AnchorOp memory op = _next(d.room, d.id, epoch, prev, mh);
        uint8 before = d.status;
        _tick();
        vm.prank(a);
        try rooms.anchor(op) {
            ++successes;
            uint8 role = _roleOf(d.room, a);
            if (role & 9 == 0 || ghostPaused[d.room] || ghostMigrated[d.room]) ++unauthorisedSuccess;
            if (before & 0xf == 2) ++retiredChanged;
            if (epoch != cur + 1 || prev != d.hashes[cur] || mh == d.hashes[cur]) ++pastEntryChanged;
            bool policy = d.room == roomIds[1];
            bool relayed = policy && role & 1 == 0 && role & 8 != 0;
            d.status = uint8(1 | (relayed ? 0x10 : 0));
            d.hashes.push(mh);
            d.ats.push(uint64(clock));
            d.bls.push(uint64(blockNo));
        } catch {}
        _ingest();
    }

    function supersede(uint256 di, uint256 who, uint256 salt) external {
        if (docs.length == 0) return;
        GDoc storage d = docs[di % docs.length];
        address a = _who(who, 0, 4, 4);
        uint64 cur = uint64(d.hashes.length - 1);
        bytes32 mh = bytes32(salt | 1);
        ILiroRooms.AnchorOp memory op = _next(d.room, d.id, cur, bytes32(0), mh);
        uint8 before = d.status;
        _tick();
        vm.prank(a);
        try rooms.anchor(op) {
            ++successes;
            bool adminOrGuardian = a == ghostAdmin[d.room] || _roleOf(d.room, a) & 4 != 0;
            bool policy = d.room == roomIds[1];
            // only a RELAYED anchor, only in a policy room, only by the admin or a guardian, only inside the window
            if (
                cur == 0 || !policy || !adminOrGuardian || before & 0x10 == 0 || before & 0xf != 1
                    || clock > d.ats[cur] + 600 || ghostPaused[d.room] || ghostMigrated[d.room]
            ) ++unauthorisedSuccess;
            d.status = 1;
            d.hashes[cur] = mh; // overwritten in place
            d.ats[cur] = uint64(clock);
            d.bls[cur] = uint64(blockNo);
        } catch {}
        _ingest();
    }

    function retire(uint256 di, uint256 who) external {
        if (docs.length == 0) return;
        GDoc storage d = docs[di % docs.length];
        address a = _who(who, 0, 3, 3);
        _tick();
        vm.prank(a);
        try rooms.retireDocument(d.room, d.id) {
            ++successes;
            if (a != ghostAdmin[d.room] && _roleOf(d.room, a) & 2 == 0) ++unauthorisedSuccess;
            if (d.status & 0xf == 2) ++retiredChanged;
            d.status = 2;
        } catch {}
        _ingest();
    }

    function revoke(uint256 di, uint256 who, uint256 n, uint256 seed) external {
        if (docs.length == 0) return;
        GDoc storage d = docs[di % docs.length];
        address a = _who(who, 0, 3, 4);
        n = n % 6;
        bytes32[] memory leaves = new bytes32[](n);
        for (uint256 i; i < n; ++i) {
            leaves[i] = bytes32(uint256(keccak256(abi.encode(seed % 5, i))) | 1);
        }
        _tick();
        vm.prank(a);
        try rooms.revokeLeaves(d.room, d.id, leaves) {
            ++successes;
            if (a != ghostAdmin[d.room] && _roleOf(d.room, a) & 6 == 0) ++unauthorisedSuccess;
            for (uint256 i; i < n; ++i) {
                if (ghostRevoked[d.room][d.id][leaves[i]] == 0) {
                    ghostRevoked[d.room][d.id][leaves[i]] = uint64(clock);
                    touchedLeaves.push(leaves[i]);
                }
            }
        } catch {}
        _ingest();
    }

    function pauseRoom(uint256 r, uint256 who, bool on) external {
        bytes32 room = _room(r);
        address a = _who(who, 0, 4, 4);
        _tick();
        vm.prank(a);
        if (on) {
            try rooms.pause(room) {
                ++successes;
                if (a != ghostAdmin[room] && _roleOf(room, a) & 4 == 0) ++unauthorisedSuccess;
                ghostPaused[room] = true;
            } catch {}
        } else {
            try rooms.unpause(room) {
                ++successes;
                if (a != ghostAdmin[room]) ++unauthorisedSuccess;
                ghostPaused[room] = false;
            } catch {}
        }
        _ingest();
    }

    function proposeRole(uint256 r, uint256 who, uint256 acct, uint256 mask) external {
        bytes32 room = _room(r);
        address a = _who(who, 0, 0, 0);
        address target = _actor(acct);
        _tick();
        vm.prank(a);
        try rooms.proposeRoles(room, target, uint8(1 + mask % 15)) returns (bytes32 id) {
            ++successes;
            if (a != ghostAdmin[room] || ghostPaused[room]) ++unauthorisedSuccess;
            if (id == bytes32(0)) {
                // no delay: applied in this call
                uint8 m = uint8(1 + mask % 15);
                if (m & 1 != 0 && ghostRole[room][target] & 1 == 0) {
                    if (ghostFrom[room][target] != 0) ghostRe[room][target] = true;
                    ghostFrom[room][target] = uint64(clock);
                    ghostUntil[room][target] = 0;
                }
                ghostRole[room][target] |= m;
                _ingest();
                return;
            }
            pendingIds.push(id);
            pendingIsComp[id] = false;
            pendingRoom[id] = room;
            pendingAccount[id] = target;
            pendingMask[id] = uint8(1 + mask % 15);
        } catch {}
        _ingest();
    }

    function executeRole(uint256 i, uint256 who) external {
        if (pendingIds.length == 0) return;
        bytes32 id = pendingIds[i % pendingIds.length];
        bytes32 room = pendingRoom[id];
        if (room == 0 || pendingIsComp[id]) return;
        _tick();
        vm.prank(_actor(who));
        try rooms.executeRoles(id) {
            ++successes;
            if (ghostPaused[room]) ++pausedWrite;
            address who = pendingAccount[id];
            if (pendingMask[id] & 1 != 0 && ghostRole[room][who] & 1 == 0) {
                if (ghostFrom[room][who] != 0) ghostRe[room][who] = true;
                ghostFrom[room][who] = uint64(clock);
                ghostUntil[room][who] = 0;
            }
            ghostRole[room][who] |= pendingMask[id];
            pendingRoom[id] = 0;
        } catch {}
        _ingest();
    }

    function cancelRole(uint256 i, uint256 who) external {
        if (pendingIds.length == 0) return;
        bytes32 id = pendingIds[i % pendingIds.length];
        bytes32 room = pendingRoom[id];
        if (room == 0) return;
        address a = _who(who, 0, 4, 4);
        cancelRoom = room;
        _tick();
        vm.prank(a);
        try rooms.cancelRoleChange(id) {
            ++successes;
            if (a != ghostAdmin[room] && (_roleOf(room, a) & 4 == 0 || (pendingIsComp[id] && pendingAccount[id] == a)))
            {
                ++unauthorisedSuccess;
            }
            pendingRoom[id] = 0;
        } catch {}
        _ingest();
    }

    function removeRole(uint256 r, uint256 who, uint256 acct, uint256 mask) external {
        bytes32 room = _room(r);
        address a = _who(who, 0, 4, 4);
        address target = _actor(acct);
        _tick();
        vm.prank(a);
        try rooms.removeRoles(room, target, uint8(1 + mask % 15)) {
            ++successes;
            if (a != ghostAdmin[room] && _roleOf(room, a) & 4 == 0) ++unauthorisedSuccess;
            uint8 removed = uint8(1 + mask % 15);
            if (removed & 1 != 0 && ghostRole[room][target] & 1 != 0) ghostUntil[room][target] = uint64(clock);
            ghostRole[room][target] &= ~removed;
        } catch {}
        _ingest();
    }

    function changeAdmin(uint256 r, uint256 who, uint256 next, bool accept) external {
        bytes32 room = _room(r);
        address a = _who(who, 0, 0, 0);
        _tick();
        if (!accept) {
            vm.prank(a);
            try rooms.proposeAdmin(room, _actor(next)) {
                ++successes;
                if (a != ghostAdmin[room]) ++unauthorisedSuccess;
            } catch {}
        } else {
            vm.prank(a);
            try rooms.acceptAdmin(room) {
                ++successes;
                ghostAdmin[room] = a;
            } catch {}
        }
        _ingest();
    }

    function migrateRoom(uint256 r, uint256 who, uint256 nr, bool execute) external {
        bytes32 room = _room(r);
        address a = _who(who, 0, 0, 0);
        _tick();
        if (!execute) {
            vm.prank(a);
            try rooms.proposeMigration(room, address(rooms), bytes32(nr | 1)) {
                ++successes;
                if (a != ghostAdmin[room] || ghostMigrated[room]) ++unauthorisedSuccess;
                ghostMigratedTo[room] = bytes32(nr | 1);
            } catch {}
        } else {
            vm.prank(a);
            try rooms.executeMigration(room) {
                ++successes;
                if (a != ghostAdmin[room] || ghostMigrated[room]) ++unauthorisedSuccess;
                ghostMigrated[room] = true;
            } catch {}
        }
        _ingest();
    }

    function cancelMig(uint256 r, uint256 who) external {
        bytes32 room = _room(r);
        address a = _who(who, 0, 4, 4);
        _tick();
        vm.prank(a);
        try rooms.cancelMigration(room) {
            ++successes;
            if (a != ghostAdmin[room] && _roleOf(room, a) & 4 == 0) ++unauthorisedSuccess;
            if (ghostMigrated[room]) ++unauthorisedSuccess; // a room that migrated cannot be un-migrated
            ghostMigratedTo[room] = 0;
        } catch {}
        _ingest();
    }

    function receipts(uint256 r, uint256 who, uint256 root) external {
        bytes32 room = _room(r);
        address a = _who(who, 1, 2, 3);
        _tick();
        vm.prank(a);
        try rooms.anchorReceipts(room, bytes32(root | 1), 1, uint64(clock - 5), uint64(clock)) {
            ++successes;
            if (_roleOf(room, a) & 11 == 0 || ghostPaused[room]) ++unauthorisedSuccess;
        } catch {}
        _ingest();
    }

    /// A document with a deep history: a first version, then up to nine edits with time passing between them.
    function deepDoc(uint256 r, uint256 salt, uint256 k) external {
        uint256 before = docs.length;
        this.anchorNew(r, 1, salt);
        if (docs.length == before) return;
        for (uint256 i; i < k % 10; ++i) {
            this.warp(i * 37 + 1);
            this.advance(docs.length - 1, 1, salt + i + 1, 3);
        }
    }

    function markComp(uint256 r, uint256 who, uint256 acct, uint256 age) external {
        bytes32 room = _room(r);
        address a = _who(who, 0, 4, 4);
        address target = _actor(acct);
        uint64 since = uint64(clock - (age % 31 days));
        uint8 maskBefore = rooms.roleOf(room, target);
        _tick();
        vm.prank(a);
        try rooms.markCompromised(room, target, since) {
            ++successes;
            if (a != ghostAdmin[room] && _roleOf(room, a) & 4 == 0) ++unauthorisedSuccess;
            if (rooms.roleOf(room, target) != maskBefore) ++maskChangedByCompromise;
            uint64 old = ghostComp[room][target];
            if (old != 0 && since >= old) ++compRaised; // the contract must have refused a date that is not earlier
            ghostComp[room][target] = since;
        } catch {}
        _ingest();
    }

    function proposeComp(uint256 r, uint256 who, uint256 acct, uint256 age) external {
        bytes32 room = _room(r);
        address a = _who(who, 0, 0, 0);
        address target = _actor(acct);
        uint64 since = uint64(clock - 30 days - 1 - (age % 59 days));
        _tick();
        vm.prank(a);
        try rooms.proposeCompromised(room, target, since) returns (bytes32 id) {
            ++successes;
            if (a != ghostAdmin[room]) ++unauthorisedSuccess;
            pendingIds.push(id);
            pendingIsComp[id] = true;
            pendingRoom[id] = room;
            pendingAccount[id] = target;
            pendingSinceGhost[id] = since;
        } catch {}
        _ingest();
    }

    function executeComp(uint256 i, uint256 who) external {
        if (pendingIds.length == 0) return;
        bytes32 id = pendingIds[i % pendingIds.length];
        bytes32 room = pendingRoom[id];
        if (room == 0 || !pendingIsComp[id]) return;
        address target = pendingAccount[id];
        uint8 maskBefore = rooms.roleOf(room, target);
        _tick();
        vm.prank(_actor(who));
        try rooms.executeCompromised(id) {
            ++successes;
            if (rooms.roleOf(room, target) != maskBefore) ++maskChangedByCompromise;
            uint64 since = pendingSinceGhost[id];
            uint64 old = ghostComp[room][target];
            if (old != 0 && since >= old) ++compRaised;
            ghostComp[room][target] = since;
            pendingRoom[id] = 0;
        } catch {}
        _ingest();
    }

    function ingestOnly() external {
        _ingest();
    }

    function headOf(bytes32 room) external view returns (bytes32) {
        return ghostHead[room];
    }

    function seqOf(bytes32 room) external view returns (uint64) {
        return ghostSeq[room];
    }
}

contract RoomsInvariantTest is RoomsBase {
    RoomsHandler handler;
    bytes32[2] ids;

    function setUp() public override {
        rooms = new LiroRooms();
        address[] memory a = new address[](7);
        a[0] = admin;
        a[1] = uploader;
        a[2] = relayer;
        a[3] = grantor;
        a[4] = guardian;
        a[5] = stranger;
        a[6] = makeAddr("extra");
        handler = new RoomsHandler(rooms, a);
        // create the two rooms from the real admin account
        address[] memory up = _one(uploader);
        address[] memory gr = _one(grantor);
        address[] memory gu = _one(guardian);
        address[] memory re = _one(relayer);
        vm.startPrank(admin);
        ids[0] = rooms.createRoom(bytes32(uint256(1)), admin, 0, 0, up, gr, gu, re);
        ids[1] = rooms.createRoom(bytes32(uint256(2)), admin, 1 hours, 16, up, gr, gu, re);
        vm.stopPrank();
        handler.setRooms(ids[0], ids[1]);
        targetContract(address(handler));
        bytes4[] memory sel = new bytes4[](18);
        sel[0] = RoomsHandler.warp.selector;
        sel[1] = RoomsHandler.anchorNew.selector;
        sel[2] = RoomsHandler.advance.selector;
        sel[3] = RoomsHandler.supersede.selector;
        sel[4] = RoomsHandler.retire.selector;
        sel[5] = RoomsHandler.revoke.selector;
        sel[6] = RoomsHandler.pauseRoom.selector;
        sel[7] = RoomsHandler.proposeRole.selector;
        sel[8] = RoomsHandler.executeRole.selector;
        sel[9] = RoomsHandler.cancelRole.selector;
        sel[10] = RoomsHandler.removeRole.selector;
        sel[11] = RoomsHandler.changeAdmin.selector;
        sel[12] = RoomsHandler.receipts.selector;
        sel[13] = RoomsHandler.deepDoc.selector;
        sel[14] = RoomsHandler.markComp.selector;
        sel[15] = RoomsHandler.proposeComp.selector;
        sel[16] = RoomsHandler.executeComp.selector;
        sel[17] = RoomsHandler.cancelMig.selector;
        targetSelector(FuzzSelector({addr: address(handler), selectors: sel}));
    }

    function afterInvariant() public {
        emit log_named_uint("docs", handler.docsLength());
        emit log_named_uint("successful calls", handler.successes());
    }

    /// C1: no value, ever
    function invariant_balanceIsZero() public view {
        assertEq(address(rooms).balance, 0);
    }

    /// R1, R3, P1, M1, D6, D8: nothing succeeded that the roles, the pause, the migration or the terminal status forbid
    function invariant_noForbiddenSuccess() public view {
        assertEq(handler.unauthorisedSuccess(), 0, "unauthorised success");
        assertEq(handler.retiredChanged(), 0, "retired changed");
        assertEq(handler.pastEntryChanged(), 0, "bad advance accepted");
        assertEq(handler.pausedWrite(), 0, "write while paused");
    }

    /// D1-D4, D9, H1, H3, H4: every document equals the ghost model, epoch by epoch
    function invariant_documentsMatchTheGhost() public view {
        uint256 n = handler.docsLength();
        for (uint256 i; i < n; ++i) {
            GDoc memory g = handler.docAtIndex(i);
            uint64 cur = uint64(g.hashes.length - 1);
            (bytes32 mh, uint64 e, uint8 fv, uint8 st, uint64 at, uint64 bl, uint64 rat, uint64 rbl) =
                rooms.getDocument(g.room, g.id);
            assertEq(mh, g.hashes[cur], "current hash");
            assertEq(e, cur, "epoch");
            assertEq(fv, 2);
            assertEq(st, g.status, "status");
            assertEq(at, g.ats[cur], "anchoredAt");
            assertEq(bl, g.bls[cur], "anchoredBlock");
            assertEq(rat, g.ats[0], "registeredAt is the epoch-0 time (H3)");
            assertEq(rbl, g.bls[0], "registeredBlock");
            assertLe(rat, at, "registered <= anchored");
            assertLe(rbl, bl);
            for (uint64 k = 0; k <= cur; ++k) {
                (bytes32 h, uint64 a, uint64 b, uint8 s) = rooms.anchorAt(g.room, g.id, k);
                assertEq(h, g.hashes[k], "history hash (H1)");
                assertEq(a, g.ats[k], "history time");
                assertEq(b, g.bls[k], "history block");
                assertEq(s, k == cur ? g.status : 1, "history status");
                if (k > 0) {
                    assertGe(g.bls[k], g.bls[k - 1], "anchoredBlock is non-decreasing across epochs (D3)");
                    assertGe(g.ats[k], g.ats[k - 1]);
                }
            }
            // H2: a page equals the same calls one by one
            (bytes32[] memory hs, uint64[] memory ats,) = rooms.anchorsPage(g.room, g.id, 0, 64);
            uint256 want = cur + 1 > 64 ? 64 : cur + 1;
            assertEq(hs.length, want);
            for (uint256 k; k < want; ++k) {
                assertEq(hs[k], g.hashes[k]);
                assertEq(ats[k], g.ats[k]);
            }
            (bytes32 fh,,, uint8 fs) = rooms.anchorAt(g.room, g.id, cur + 1);
            assertEq(fh, 0);
            assertEq(fs, 0, "a future epoch is empty");
            // D5: the docId derives from the epoch-0 hash
            assertEq(g.id, keccak256(abi.encode(DOMAIN, g.room, g.hashes[0])), "docId derivation");
        }
    }

    /// E1: the enumeration is complete, ordered and duplicate free
    function invariant_enumeration() public view {
        for (uint256 r; r < 2; ++r) {
            bytes32 room = ids[r];
            uint256 count = rooms.docCount(room);
            assertEq(count, handler.ghostDocCount(room));
            bytes32[] memory all = rooms.docsPage(room, 0, 256);
            assertEq(all.length, count > 256 ? 256 : count);
            uint256 seen;
            for (uint256 i; i < handler.docsLength(); ++i) {
                GDoc memory g = handler.docAtIndex(i);
                if (g.room != room) continue;
                assertEq(all[seen], g.id, "insertion order");
                ++seen;
            }
            assertEq(seen, all.length);
        }
    }

    /// L1: the head and the sequence number equal the recomputation over the emitted events
    function invariant_logHeadMatchesTheEvents() public {
        handler.ingestOnly();
        for (uint256 r; r < 2; ++r) {
            (bytes32 h, uint64 s) = rooms.logHeadOf(ids[r]);
            assertEq(h, handler.headOf(ids[r]), "head");
            assertEq(s, handler.seqOf(ids[r]), "seq");
        }
    }

    /// L2: the documented storage layout is what is in storage
    function invariant_layoutPin() public view {
        for (uint256 r; r < 2; ++r) {
            bytes32 room = ids[r];
            uint256 w = _roomWord(room);
            (address a,, uint32 flags,,) = rooms.getRoom(room);
            assertEq(address(uint160(w)), a);
            assertEq(uint16(w >> 160), uint16(flags));
            assertEq(uint32(w >> 176), rooms.docCount(room));
            (bytes32 h, uint64 s) = rooms.logHeadOf(room);
            assertEq(uint48(w >> 208), s);
            assertEq(vm.load(address(rooms), keccak256(abi.encode(room, uint256(1)))), h);
        }
        for (uint256 i; i < handler.docsLength(); ++i) {
            GDoc memory g = handler.docAtIndex(i);
            uint64 cur = uint64(g.hashes.length - 1);
            bytes32 mslot = keccak256(abi.encode(g.id, keccak256(abi.encode(g.room, uint256(8)))));
            uint256 meta = uint256(vm.load(address(rooms), mslot));
            assertEq(uint64(meta), cur);
            assertEq(uint64(meta >> 64), g.ats[cur]);
            assertEq(uint64(meta >> 128), g.bls[cur]);
            assertEq(uint8(meta >> 192), 2);
            assertEq(uint8(meta >> 200), g.status);
            assertEq(meta >> 208, 0, "the unused bits stay zero");
            bytes32 hslot =
                keccak256(abi.encode(cur, keccak256(abi.encode(g.id, keccak256(abi.encode(g.room, uint256(7)))))));
            assertEq(vm.load(address(rooms), hslot), g.hashes[cur]);
            // histTime pairs: epoch e at slot e/2, entry e%2, written once the epoch is superseded
            for (uint64 k; k < cur; ++k) {
                bytes32 tslot = keccak256(
                    abi.encode(k / 2, keccak256(abi.encode(g.id, keccak256(abi.encode(g.room, uint256(9))))))
                );
                uint256 cell = uint256(vm.load(address(rooms), tslot)) >> ((k % 2) * 128);
                assertEq(uint64(cell), g.ats[k]);
                assertEq(uint64(cell >> 64), g.bls[k]);
            }
        }
    }

    /// V1: a revocation marker is set once and never changes
    function invariant_revocationsAreMonotonic() public view {
        uint256 n = handler.touchedLeavesLength();
        for (uint256 i; i < handler.docsLength(); ++i) {
            GDoc memory g = handler.docAtIndex(i);
            bytes32[] memory leaves = new bytes32[](n > 50 ? 50 : n);
            for (uint256 k; k < leaves.length; ++k) {
                leaves[k] = handler.touchedLeaves(k);
            }
            uint64[] memory at = rooms.isRevoked(g.room, g.id, leaves);
            for (uint256 k; k < leaves.length; ++k) {
                assertEq(at[k], handler.ghostRevoked(g.room, g.id, leaves[k]));
            }
        }
    }

    /// N-1: the uploader interval and the compromise date equal the ghost model; a removal never changes grantedAt;
    /// the date only ever moves earlier; a compromise record never changes the mask
    function invariant_roleIntervalsMatch() public view {
        assertEq(handler.maskChangedByCompromise(), 0, "a compromise record changed a mask");
        assertEq(handler.compRaised(), 0, "a compromise date moved later");
        for (uint256 r; r < 2; ++r) {
            bytes32 room = ids[r];
            for (uint256 a; a < 7; ++a) {
                address who = handler.actors(a);
                (uint8 m, uint64 from, uint64 until, uint64 comp, bool re) = rooms.roleIntervalOf(room, who);
                assertEq(m, handler.ghostRole(room, who));
                assertEq(from, handler.ghostFrom(room, who), "uploaderGrantedAt");
                assertEq(until, handler.ghostUntil(room, who), "uploaderRevokedAt");
                assertEq(comp, handler.ghostComp(room, who), "compromisedSince");
                assertEq(re, handler.ghostRe(room, who), "regranted");
                if (m & 1 != 0) assertEq(until, 0, "a holder has no end date");
                if (until != 0) assertLe(from, until, "an interval is never negative");
            }
        }
    }

    /// R1/R2: the roles, the flags and the admin equal the ghost model
    function invariant_rolesFlagsAndAdminMatch() public view {
        for (uint256 r; r < 2; ++r) {
            bytes32 room = ids[r];
            for (uint256 a; a < 7; ++a) {
                address who = handler.actors(a);
                assertEq(rooms.roleOf(room, who), handler.ghostRole(room, who), "roles");
            }
            (address adm,, uint32 flags, address to,) = rooms.getRoom(room);
            assertEq(adm, handler.ghostAdmin(room));
            assertEq((flags & PAUSED) != 0, handler.ghostPaused(room));
            assertEq((flags & MIGRATED) != 0, handler.ghostMigrated(room));
            assertEq(flags & 16, r == 1 ? 16 : 0, "the policy flag never changes");
            if (!handler.ghostMigrated(room)) assertEq(to, address(0));
        }
    }
}
