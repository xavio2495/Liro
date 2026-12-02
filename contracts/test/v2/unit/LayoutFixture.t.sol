// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {RoomsBase} from "../helpers/RoomsBase.sol";
import {LiroRooms} from "../../../src/v2/LiroRooms.sol";
import {ILiroRooms} from "../../../src/v2/ILiroRooms.sol";
import {LiroKeyStatus} from "../../../src/v2/LiroKeyStatus.sol";

/// Produces packages/lightproof/test/fixtures/rooms-layout.json: every storage word the contract's views touched in a
/// scripted history (the slots come from the compiler's own layout, via `vm.record`), and what each view returned. The
/// light-client package derives the same slots from the documented layout and must read the same answers out of them.
/// Regenerate with `WRITE_FIXTURES=1 FOUNDRY_PROFILE=v2 forge test --match-test test_layoutFixtureMatchesTheContract`.
contract LayoutFixtureTest is RoomsBase {
    string constant FILE = "../packages/lightproof/test/fixtures/rooms-layout.json";
    address second = makeAddr("second-uploader");

    bytes32[] internal extraSlots; // words the package may read speculatively, derived here with abi.encode
    string internal getRooms;
    string internal getDocs;
    string internal anchors;
    string internal intervals;
    string internal revocations;
    string internal docIds;
    string internal heads;

    function _s(uint256 v) internal pure returns (string memory) {
        return vm.toString(v);
    }

    function _comma(string memory acc, string memory item) internal pure returns (string memory) {
        return bytes(acc).length == 0 ? item : string.concat(acc, ",\n    ", item);
    }

    function _at(uint256 t) internal {
        vm.warp(t);
        vm.roll(t / 10);
    }

    function _slotOf(bytes32 room, uint256 base) internal pure returns (bytes32) {
        return keccak256(abi.encode(room, base));
    }

    function _doc2(bytes32 room, bytes32 doc, uint256 base) internal pure returns (bytes32) {
        return keccak256(abi.encode(doc, _slotOf(room, base)));
    }

    function _noteRoom(bytes32 room) internal {
        extraSlots.push(_slotOf(room, 2)); // delayOf
        extraSlots.push(_slotOf(room, 1)); // head
        (address a, uint64 d, uint32 f, address to, bytes32 toRoom) = rooms.getRoom(room);
        (bytes32 h, uint64 seq) = rooms.logHeadOf(room);
        getRooms = _comma(
            getRooms,
            string.concat(
                '{"roomId": "',
                vm.toString(room),
                '", "admin": "',
                vm.toString(a),
                '", "delay": ',
                _s(d),
                ', "flags": ',
                _s(f),
                ', "docCount": ',
                _s(rooms.docCount(room)),
                ', "logSeq": ',
                _s(seq),
                ', "migratedTo": "',
                vm.toString(to),
                '", "migratedRoomId": "',
                vm.toString(toRoom),
                '"}'
            )
        );
        heads = _comma(
            heads,
            string.concat('{"roomId": "', vm.toString(room), '", "head": "', vm.toString(h), '", "seq": ', _s(seq), "}")
        );
        uint256 n = rooms.docCount(room);
        bytes32[] memory ids = rooms.docsPage(room, 0, n + 1);
        for (uint256 i; i < ids.length; ++i) {
            docIds = _comma(
                docIds,
                string.concat(
                    '{"roomId": "', vm.toString(room), '", "index": ', _s(i), ', "docId": "', vm.toString(ids[i]), '"}'
                )
            );
        }
    }

    function _noteDoc(bytes32 room, bytes32 doc, uint64 epochs) internal {
        extraSlots.push(_doc2(room, doc, 8)); // docMeta
        for (uint64 k; k <= epochs; ++k) {
            extraSlots.push(keccak256(abi.encode(uint256(k), _doc2(room, doc, 7)))); // hist[k]
            extraSlots.push(keccak256(abi.encode(uint256(k / 2), _doc2(room, doc, 9)))); // histTime[k / 2]
        }
        (bytes32 mh, uint64 e, uint8 fv, uint8 st, uint64 at, uint64 bl, uint64 rat, uint64 rbl) =
            rooms.getDocument(room, doc);
        getDocs = _comma(
            getDocs,
            string.concat(
                '{"roomId": "',
                vm.toString(room),
                '", "docId": "',
                vm.toString(doc),
                '", "manifestHash": "',
                vm.toString(mh),
                '", "epoch": ',
                _s(e),
                ', "formatVersion": ',
                _s(fv),
                ', "status": ',
                _s(st),
                ', "anchoredAt": ',
                _s(at),
                ', "anchoredBlock": ',
                _s(bl),
                ', "registeredAt": ',
                _s(rat),
                ', "registeredBlock": ',
                _s(rbl),
                "}"
            )
        );
        for (uint64 k; k <= epochs; ++k) {
            (bytes32 h, uint64 a2, uint64 b2, uint8 s2) = rooms.anchorAt(room, doc, k);
            anchors = _comma(
                anchors,
                string.concat(
                    '{"roomId": "',
                    vm.toString(room),
                    '", "docId": "',
                    vm.toString(doc),
                    '", "epoch": ',
                    _s(k),
                    ', "manifestHash": "',
                    vm.toString(h),
                    '", "anchoredAt": ',
                    _s(a2),
                    ', "anchoredBlock": ',
                    _s(b2),
                    ', "status": ',
                    _s(s2),
                    "}"
                )
            );
        }
    }

    function _noteRole(bytes32 room, address who) internal {
        (uint8 mask, uint64 g, uint64 r, uint64 c, bool re) = rooms.roleIntervalOf(room, who);
        intervals = _comma(
            intervals,
            string.concat(
                '{"roomId": "',
                vm.toString(room),
                '", "account": "',
                vm.toString(who),
                '", "mask": ',
                _s(mask),
                ', "grantedAt": ',
                _s(g),
                ', "revokedAt": ',
                _s(r),
                ', "compromisedSince": ',
                _s(c),
                ', "regranted": ',
                re ? "true" : "false",
                "}"
            )
        );
    }

    function _noteRevoked(bytes32 room, bytes32 doc, bytes32 leaf) internal {
        bytes32[] memory one = new bytes32[](1);
        one[0] = leaf;
        uint64 t = rooms.isRevoked(room, doc, one)[0];
        revocations = _comma(
            revocations,
            string.concat(
                '{"roomId": "',
                vm.toString(room),
                '", "docId": "',
                vm.toString(doc),
                '", "leaf": "',
                vm.toString(leaf),
                '", "revokedAt": ',
                _s(t),
                "}"
            )
        );
    }

    mapping(bytes32 => bool) internal listed;

    function _list(string memory out, bytes32 slot) internal returns (string memory) {
        if (listed[slot]) return out;
        listed[slot] = true;
        return
            _comma(out, string.concat('"', vm.toString(slot), '": "', vm.toString(vm.load(address(rooms), slot)), '"'));
    }

    /// every word the history touched, the views read, or the package may read ahead of need
    function _slots() internal returns (string memory out) {
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(rooms));
        for (uint256 i; i < reads.length; ++i) {
            out = _list(out, reads[i]);
        }
        for (uint256 i; i < writes.length; ++i) {
            out = _list(out, writes[i]);
        }
        for (uint256 i; i < extraSlots.length; ++i) {
            out = _list(out, extraSlots[i]);
        }
    }

    /// LiroKeyStatus: three accounts (one raised once, one twice, one never) and the slots the reads touch
    function _keyStatus() internal returns (string memory) {
        LiroKeyStatus ks = new LiroKeyStatus();
        address a1 = makeAddr("card-owner-1");
        address a2 = makeAddr("card-owner-2");
        address a3 = makeAddr("card-owner-3");
        _at(1_800_200_000);
        vm.prank(a1);
        ks.raiseCardsNotBefore(1_800_200_000);
        vm.prank(a2);
        ks.raiseCardsNotBefore(1_800_199_000);
        _at(1_800_200_100);
        vm.prank(a2);
        ks.raiseCardsNotBefore(1_800_200_050);
        string memory values;
        address[3] memory who = [a1, a2, a3];
        for (uint256 i; i < 3; ++i) {
            values = _comma(
                values,
                string.concat(
                    '{"account": "', vm.toString(who[i]), '", "cardsNotBefore": ', _s(ks.cardsNotBefore(who[i])), "}"
                )
            );
        }
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(ks));
        string memory slots;
        for (uint256 pass; pass < 2; ++pass) {
            bytes32[] memory src = pass == 0 ? reads : writes;
            for (uint256 i; i < src.length; ++i) {
                bool seen;
                if (pass == 1) {
                    for (uint256 j; j < reads.length; ++j) {
                        if (reads[j] == src[i]) seen = true;
                    }
                }
                for (uint256 j; j < i; ++j) {
                    if (src[j] == src[i]) seen = true;
                }
                if (seen) continue;
                slots = _comma(
                    slots,
                    string.concat('"', vm.toString(src[i]), '": "', vm.toString(vm.load(address(ks), src[i])), '"')
                );
            }
        }
        return string.concat(
            '{\n    "contract": "',
            vm.toString(address(ks)),
            '",\n    "slots": {\n      ',
            slots,
            '\n    },\n    "expect": [\n      ',
            values,
            "\n    ]\n  }"
        );
    }

    function test_layoutFixtureMatchesTheContract() public {
        vm.record();
        _at(1_800_000_000);

        // room A: public attestation and a one-hour delay
        bytes32 a = _newRoom(1, 2, 1 hours);
        // three documents; doc1 goes through three epochs, doc3 through two
        ILiroRooms.AnchorOp memory d1 = _first(a, keccak256("d1 v0"));
        d1.memberRoot = keccak256("root 0");
        _anchorAs(uploader, d1);
        _at(1_800_000_100);
        ILiroRooms.AnchorOp memory d1e1 = _next(a, d1.docId, 1, d1.manifestHash, keccak256("d1 v1"));
        d1e1.memberRoot = keccak256("root 1");
        _anchorAs(uploader, d1e1);
        _at(1_800_000_200);
        ILiroRooms.AnchorOp memory d1e2 = _next(a, d1.docId, 2, d1e1.manifestHash, keccak256("d1 v2"));
        d1e2.memberRoot = keccak256("root 2");
        _anchorAs(uploader, d1e2);
        _at(1_800_000_300);
        ILiroRooms.AnchorOp memory d2 = _first(a, keccak256("d2 v0"));
        d2.memberRoot = keccak256("root d2");
        _anchorAs(uploader, d2);
        _at(1_800_000_400);
        ILiroRooms.AnchorOp memory d3 = _first(a, keccak256("d3 v0"));
        d3.memberRoot = keccak256("root d3");
        _anchorAs(uploader, d3);
        _at(1_800_000_500);
        ILiroRooms.AnchorOp memory d3e1 = _next(a, d3.docId, 1, d3.manifestHash, keccak256("d3 v1"));
        d3e1.memberRoot = keccak256("root d3 1");
        _anchorAs(uploader, d3e1);

        // revoke two leaves of doc1
        _at(1_800_000_600);
        bytes32[] memory leaves = new bytes32[](2);
        leaves[0] = keccak256("leaf one");
        leaves[1] = keccak256("leaf two");
        vm.prank(grantor);
        rooms.revokeLeaves(a, d1.docId, leaves);

        // roles: the uploader is marked compromised; a second uploader is granted, removed and granted again
        vm.prank(guardian);
        rooms.markCompromised(a, uploader, uint64(1_800_000_550));
        vm.prank(admin);
        bytes32 id = rooms.proposeRoles(a, second, 1);
        _at(1_800_000_600 + 1 hours);
        rooms.executeRoles(id);
        vm.prank(guardian);
        rooms.removeRoles(a, second, 1);
        _at(1_800_000_600 + 2 hours);
        vm.prank(admin);
        id = rooms.proposeRoles(a, second, 1);
        _at(1_800_000_600 + 3 hours);
        rooms.executeRoles(id);

        // room B: paused, then migrated
        _at(1_800_100_000);
        bytes32 b = _newRoom(2, 0, 0);
        ILiroRooms.AnchorOp memory bd = _first(b, keccak256("b d1"));
        _anchorAs(uploader, bd);
        vm.prank(guardian);
        rooms.pause(b);
        LiroRooms next = new LiroRooms();
        vm.prank(admin);
        rooms.proposeMigration(b, address(next), keccak256("room b over there"));
        vm.prank(admin);
        rooms.executeMigration(b);

        // an unknown room and an unknown document answer with zeros
        bytes32 nobody = keccak256("a room that does not exist");

        // ---- read everything back through the views (the slots they touch are what the fixture lists)
        _noteRoom(a);
        _noteRoom(b);
        _noteRoom(nobody);
        _noteDoc(a, d1.docId, 3);
        _noteDoc(a, d2.docId, 1);
        _noteDoc(a, d3.docId, 2);
        _noteDoc(a, keccak256("an unknown document"), 1);
        _noteDoc(b, bd.docId, 1);
        _noteRole(a, uploader);
        _noteRole(a, grantor);
        _noteRole(a, guardian);
        _noteRole(a, relayer);
        _noteRole(a, second);
        _noteRole(a, stranger);
        _noteRole(b, uploader);
        _noteRevoked(a, d1.docId, leaves[0]);
        _noteRevoked(a, d1.docId, leaves[1]);
        _noteRevoked(a, d1.docId, keccak256("never revoked"));
        _noteRevoked(a, d2.docId, leaves[0]);

        string memory json = string.concat(
            "{\n",
            '  "note": "Written by LayoutFixtureTest from the compiled contract. slots: every storage word the scripted history touched or the views read.",\n',
            '  "contract": "',
            vm.toString(address(rooms)),
            '",\n  "slots": {\n    ',
            _slots(),
            "\n  },\n",
            '  "expect": {\n',
            '  "getRoom": [\n    ',
            getRooms,
            "\n  ],\n",
            '  "getDocument": [\n    ',
            getDocs,
            "\n  ],\n",
            '  "anchorAt": [\n    ',
            anchors,
            "\n  ],\n",
            '  "roleInterval": [\n    ',
            intervals,
            "\n  ],\n"
        );
        json = string.concat(
            json,
            '  "isRevoked": [\n    ',
            revocations,
            "\n  ],\n",
            '  "docIds": [\n    ',
            docIds,
            "\n  ],\n",
            '  "logHead": [\n    ',
            heads,
            "\n  ]\n  },\n",
            '  "keyStatus": ',
            _keyStatus(),
            "\n}\n"
        );

        if (vm.envOr("WRITE_FIXTURES", false)) {
            vm.writeFile(FILE, json);
        } else {
            assertEq(vm.readFile(FILE), json, "the fixture is out of date: run with WRITE_FIXTURES=1");
        }
    }
}
