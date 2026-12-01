// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {LiroDataRoom} from "../src/LiroDataRoom.sol";

/// Batch-size and limit behaviour: what one `grant` transaction can carry under the chain's per-tx gas cap,
/// that running out of gas leaves no partial state, and the unknown-document revert every client depends on.
contract LiroDataRoomLimitsTest is Test {
    LiroDataRoom room;
    bytes32 constant DOC = keccak256("limits-doc");
    bytes32 constant H = keccak256("h");
    string constant URI = "liro:body/1f448bb10829af17a2ed4e92e4962086f00adb0999c233e29a42f11817ddd4cd";

    /// The chain's per-transaction gas cap (SDK EVM_TX_MAX_GAS_DEFAULT) minus the intrinsic cost of a
    /// 1,024-address calldata (21,000 base + ~370 per address).
    uint256 constant GAS_FOR_CALL = 29_500_000;

    function setUp() public {
        room = new LiroDataRoom();
        vm.warp(1_000_000);
        room.registerDocument(DOC, H, H, URI, H, 0);
    }

    function _addrs(uint256 n, uint256 salt) internal pure returns (address[] memory a) {
        a = new address[](n);
        for (uint256 i = 0; i < n; i++) {
            a[i] = address(uint160(uint256(keccak256(abi.encode(salt, i))) | 1));
        }
    }

    function test_getDocumentUnknownRevertsWithUnknownDocument() public {
        vm.expectRevert(LiroDataRoom.UnknownDocument.selector);
        room.getDocument(keccak256("never registered"));
    }

    function test_unknownDocumentIsNotAGrantTarget() public {
        vm.expectRevert(LiroDataRoom.UnknownDocument.selector);
        room.grant(keccak256("never registered"), _addrs(1, 1), 0);
    }

    /// QoreSeal allows 1,024 recipients per document: a first grant of a full room must fit one tx under the cap.
    function test_firstGrantOfAFullRoomFitsUnderTheTxCap() public {
        address[] memory a = _addrs(1024, 1);
        uint256 g = gasleft();
        room.grant{gas: GAS_FOR_CALL}(DOC, a, 0);
        uint256 used = g - gasleft();
        assertLt(used, GAS_FOR_CALL, "1,024 new grants must fit in one capped tx");
        // regression pin: ~28k per new recipient; a layout change that makes this worse should be a conscious choice
        assertLt(used / 1024, 30_000, "per-recipient cost of a new grant regressed");
        for (uint256 i = 0; i < a.length; i += 127) {
            assertTrue(room.hasAccess(DOC, a[i]));
        }
        assertTrue(room.hasAccess(DOC, a[1023]));
    }

    /// Everyone stays through a rotation: the re-grant of 1,024 existing grants is far cheaper than the first grant.
    function test_rotationRegrantOfAFullRoomIsCheaperThanTheFirstGrant() public {
        address[] memory a = _addrs(1024, 2);
        room.grant{gas: GAS_FOR_CALL}(DOC, a, 0);
        room.registerDocument(DOC, keccak256("h1"), keccak256("h1"), URI, keccak256("h1"), 1);
        uint256 g = gasleft();
        room.grant{gas: GAS_FOR_CALL}(DOC, a, 0);
        uint256 used = g - gasleft();
        assertLt(used / 1024, 14_000, "per-recipient re-grant cost regressed");
        assertTrue(room.hasAccess(DOC, a[0]));
        assertTrue(room.hasAccess(DOC, a[1023]));
    }

    /// Too little gas: the whole call reverts, no recipient is left half-granted.
    function test_outOfGasLeavesNoPartialGrants() public {
        address[] memory a = _addrs(500, 3);
        (bool ok,) = address(room).call{gas: 3_000_000}(abi.encodeCall(room.grant, (DOC, a, 0)));
        assertFalse(ok, "500 grants cannot fit in 3M gas");
        for (uint256 i = 0; i < a.length; i += 50) {
            assertFalse(room.hasAccess(DOC, a[i]), "a partial grant survived an out-of-gas revert");
        }
        // and the same batch succeeds with enough gas afterwards
        room.grant(DOC, a, 0);
        assertTrue(room.hasAccess(DOC, a[0]));
        assertTrue(room.hasAccess(DOC, a[499]));
    }

    /// A batch larger than one tx can carry fails cleanly (no state change); the caller must chunk.
    function test_aBatchBeyondTheTxCapRevertsAtomically() public {
        address[] memory a = _addrs(1200, 4); // ~34M gas of new grants
        (bool ok,) = address(room).call{gas: GAS_FOR_CALL}(abi.encodeCall(room.grant, (DOC, a, 0)));
        assertFalse(ok, "1,200 new grants cannot fit in one capped tx");
        assertFalse(room.hasAccess(DOC, a[0]));
        assertFalse(room.hasAccess(DOC, a[1199]));
    }

    /// The documented workaround: chunks of 500 each fit comfortably and add up to the same state.
    function test_chunkedGrantsReachTheSameState() public {
        address[] memory a = _addrs(1200, 5);
        for (uint256 start = 0; start < a.length; start += 500) {
            uint256 n = a.length - start < 500 ? a.length - start : 500;
            address[] memory chunk = new address[](n);
            for (uint256 i = 0; i < n; i++) {
                chunk[i] = a[start + i];
            }
            room.grant{gas: GAS_FOR_CALL}(DOC, chunk, 0);
        }
        for (uint256 i = 0; i < a.length; i += 97) {
            assertTrue(room.hasAccess(DOC, a[i]));
        }
        assertTrue(room.hasAccess(DOC, a[1199]));
    }
}
