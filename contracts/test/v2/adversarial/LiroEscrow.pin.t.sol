// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {LiroEscrow} from "../../../src/v2/LiroEscrow.sol";

/// dev-tester: the escrow's runtime-code pin (the abi package RUNTIME_CODE_HASHES.LiroEscrow, with IMMUTABLE_RANGES zeroed) must hold for
/// ANY constructor arguments, and the ranges must cover every byte that the arguments change. The two constants below are copied
/// from packages/abi/src/generated.ts; a test in the abi package checks they equal the compiler's output.
contract LiroEscrowPinTest is Test {
    bytes32 constant PIN = 0x29ad7188e14ab4c1d1de64a11529c44d64f87e7f77191258dbc66b613e122300;
    uint16[8] internal starts = [2686, 3568, 4478, 6225, 6498, 6569, 6851, 7110];

    function _masked(bytes memory code) internal view returns (bytes memory c) {
        c = abi.encodePacked(code); // a copy: the caller's bytes stay as they were
        for (uint256 i; i < starts.length; i++) {
            for (uint256 j; j < 32; j++) {
                c[starts[i] + j] = 0;
            }
        }
    }

    function _inRange(uint256 pos) internal view returns (bool) {
        for (uint256 i; i < starts.length; i++) {
            if (pos >= starts[i] && pos < starts[i] + 32) return true;
        }
        return false;
    }

    function test_theMaskedRuntimeHashEqualsThePinForDifferentConstructorArguments() public {
        LiroEscrow a = new LiroEscrow(address(0xAAAA), 2 days, 1, 1_000, 10 ether);
        LiroEscrow b = new LiroEscrow(address(0xFFfFfFffFFfffFFfFFfFFFFFffFFFffffFfFFFfF), 365 days, 1e12, 7, 1);
        bytes memory ca = address(a).code;
        bytes memory cb = address(b).code;
        assertEq(ca.length, cb.length, "same length");
        // every byte the arguments change lies inside a declared range
        uint256 diffs;
        for (uint256 i; i < ca.length; i++) {
            if (ca[i] != cb[i]) {
                diffs++;
                assertTrue(_inRange(i), "a byte outside the ranges differs");
            }
        }
        assertGt(diffs, 0, "the arguments do show up in the code");
        assertEq(keccak256(_masked(ca)), PIN, "instance A matches the pin");
        assertEq(keccak256(_masked(cb)), PIN, "instance B matches the pin");
        // the unmasked hash does depend on the arguments (this is why the mask exists)
        assertTrue(keccak256(ca) != keccak256(cb));
    }

    /// The mask must not hide code: bytes at a range's boundary are real code. Flipping the byte just before or after any
    /// range changes the masked hash.
    function test_theMaskHidesOnlyTheImmutableBytes() public {
        LiroEscrow a = new LiroEscrow(address(0xAAAA), 2 days, 1, 1_000, 10 ether);
        for (uint256 i; i < starts.length; i++) {
            bytes memory c = address(a).code;
            c[starts[i] - 1] = bytes1(uint8(c[starts[i] - 1]) ^ 0xff);
            assertTrue(keccak256(_masked(c)) != PIN, "the byte before a range is covered");
            c = address(a).code;
            c[starts[i] + 32] = bytes1(uint8(c[starts[i] + 32]) ^ 0xff);
            assertTrue(keccak256(_masked(c)) != PIN, "the byte after a range is covered");
        }
    }
}
