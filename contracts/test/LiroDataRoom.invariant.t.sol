// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {LiroDataRoom} from "../src/LiroDataRoom.sol";

// Stateful invariant tests: a handler drives random owner and non-owner actions and keeps a ghost model
// of what must be true (epochs, grants, expiry, access). Raise the depth and runs in CI with
// FOUNDRY_INVARIANT_RUNS / FOUNDRY_INVARIANT_DEPTH (the audit used 2000 x 200).
contract Handler is Test {
    LiroDataRoom public room;
    address public owner;
    bytes32[3] public docs = [keccak256("a"), keccak256("b"), keccak256("c")];
    address[4] public people = [address(0xA1), address(0xB2), address(0xC3), address(0xD4)];
    // ghost model
    mapping(bytes32 => bool) public gExists;
    mapping(bytes32 => uint64) public gEpoch;
    mapping(bytes32 => mapping(address => bool)) public gActive;
    mapping(bytes32 => mapping(address => uint64)) public gGrantEpoch;
    mapping(bytes32 => mapping(address => uint64)) public gExpiry;
    uint256 public nonOwnerSuccesses;
    uint256 public epochDecreases;
    uint256 public epochJumps;

    constructor(LiroDataRoom r, address o) {
        room = r;
        owner = o;
    }

    function _doc(uint8 i) internal view returns (bytes32) {
        return docs[i % 3];
    }

    function _who(uint8 i) internal view returns (address) {
        return people[i % 4];
    }

    function register(uint8 di, uint8 skip) external {
        bytes32 d = _doc(di);
        uint64 want = gExists[d] ? gEpoch[d] + 1 : 0;
        // sometimes try a bad epoch; it must revert and change nothing
        if (skip % 5 == 0) want = gExists[d] ? gEpoch[d] + 2 + (skip % 3) : 1 + (skip % 3);
        vm.prank(owner);
        try room.registerDocument(d, bytes32(uint256(1) + skip), bytes32(uint256(2)), "u", bytes32(uint256(3)), want) {
            // a registration that landed must have been epoch 0 (new) or exactly previous + 1 (rotation)
            bool jumped = gExists[d] ? (want != gEpoch[d] + 1) : (want != 0);
            if (jumped) epochJumps++;
            gExists[d] = true;
            gEpoch[d] = want;
        } catch {}
    }

    function grant(uint8 di, uint8 who, uint8 n, uint32 expiryDelta) external {
        bytes32 d = _doc(di);
        uint256 cnt = uint256(n % 4) + 1;
        address[] memory a = new address[](cnt);
        for (uint256 i = 0; i < cnt; i++) {
            a[i] = _who(who + uint8(i));
        }
        uint64 exp = expiryDelta % 3 == 0 ? 0 : uint64(block.timestamp) + (expiryDelta % 1000);
        vm.prank(owner);
        try room.grant(d, a, exp) {
            for (uint256 i = 0; i < cnt; i++) {
                gActive[d][a[i]] = true;
                gGrantEpoch[d][a[i]] = gEpoch[d];
                gExpiry[d][a[i]] = exp;
            }
        } catch {}
    }

    function revoke(uint8 di, uint8 who) external {
        bytes32 d = _doc(di);
        address w = _who(who);
        vm.prank(owner);
        try room.revoke(d, w) {
            gActive[d][w] = false;
        } catch {}
    }

    function access(uint8 di, uint8 who) external {
        bytes32 d = _doc(di);
        address w = _who(who);
        bool expected = gExists[d] && gActive[d][w] && gGrantEpoch[d][w] == gEpoch[d]
            && (gExpiry[d][w] == 0 || block.timestamp <= gExpiry[d][w]);
        vm.prank(w);
        try room.recordAccess(d) {
            require(expected, "recordAccess succeeded without a live grant");
        } catch {
            require(!expected, "recordAccess reverted with a live grant");
        }
    }

    function stranger(uint8 who, uint8 which, uint8 di) external {
        address s = address(uint160(0x1000 + (who % 7)));
        bytes32 d = _doc(di);
        address[] memory a = new address[](1);
        a[0] = s;
        vm.startPrank(s);
        if (which % 3 == 0) {
            try room.registerDocument(d, bytes32(uint256(9)), bytes32(uint256(9)), "x", bytes32(uint256(9)), 0) {
                nonOwnerSuccesses++;
            } catch {}
        } else if (which % 3 == 1) {
            try room.grant(d, a, 0) {
                nonOwnerSuccesses++;
            } catch {}
        } else {
            try room.revoke(d, s) {
                nonOwnerSuccesses++;
            } catch {}
        }
        vm.stopPrank();
    }

    function warp(uint16 dt) external {
        vm.warp(block.timestamp + dt);
    }
}

/// forge-config: default.invariant.runs = 200
/// forge-config: default.invariant.depth = 100
contract LiroDataRoomInvariantTest is StdInvariant, Test {
    LiroDataRoom room;
    Handler h;

    function setUp() public {
        room = new LiroDataRoom();
        vm.warp(1_000_000);
        h = new Handler(room, address(this));
        targetContract(address(h));
    }

    /// Only the owner ever changes state.
    function invariant_onlyOwnerMutates() public view {
        assertEq(h.nonOwnerSuccesses(), 0);
    }

    /// Epoch starts at 0 and moves by exactly +1; a bad epoch never lands.
    function invariant_epochsNeverJump() public view {
        assertEq(h.epochJumps(), 0);
    }

    /// The contract agrees with the ghost model for every (doc, person): hasAccess == model, getDocument epoch == model.
    function invariant_hasAccessMatchesModel() public view {
        for (uint256 i = 0; i < 3; i++) {
            bytes32 d = h.docs(i);
            if (h.gExists(d)) {
                (,,,,, uint64 e) = room.getDocument(d);
                assertEq(e, h.gEpoch(d));
            }
            for (uint256 j = 0; j < 4; j++) {
                address w = h.people(j);
                bool expected = h.gExists(d) && h.gActive(d, w) && h.gGrantEpoch(d, w) == h.gEpoch(d)
                    && (h.gExpiry(d, w) == 0 || block.timestamp <= h.gExpiry(d, w));
                assertEq(room.hasAccess(d, w), expected);
                // getGrant.active must agree with hasAccess
                assertEq(room.getGrant(d, w).active, room.hasAccess(d, w));
            }
        }
    }

    /// A grant whose epoch is older than the document's is never live.
    function invariant_staleGrantsDead() public view {
        for (uint256 i = 0; i < 3; i++) {
            bytes32 d = h.docs(i);
            for (uint256 j = 0; j < 4; j++) {
                address w = h.people(j);
                if (h.gExists(d) && h.gGrantEpoch(d, w) < h.gEpoch(d)) assertFalse(room.hasAccess(d, w));
            }
        }
    }
}
