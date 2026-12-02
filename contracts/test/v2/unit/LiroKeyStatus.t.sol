// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {LiroKeyStatus} from "../../../src/v2/LiroKeyStatus.sol";
import {ILiroKeyStatus} from "../../../src/v2/ILiroKeyStatus.sol";

contract LiroKeyStatusTest is Test {
    LiroKeyStatus ks;
    address alice = makeAddr("alice");
    address bob = makeAddr("bob");
    uint256 t0 = 5_000_000;

    function setUp() public {
        ks = new LiroKeyStatus();
        vm.warp(t0);
    }

    function test_raiseAndRead() public {
        assertEq(ks.cardsNotBefore(alice), 0);
        vm.expectEmit(true, false, false, true, address(ks));
        emit ILiroKeyStatus.CardsNotBeforeRaised(alice, uint64(t0));
        vm.prank(alice);
        ks.raiseCardsNotBefore(uint64(t0));
        assertEq(ks.cardsNotBefore(alice), t0);
        assertEq(ks.cardsNotBefore(bob), 0, "an account only changes its own watermark");
        // the slot layout is a public interface: a uint64 at mapping base 0
        assertEq(uint256(vm.load(address(ks), keccak256(abi.encode(alice, uint256(0))))), t0);
    }

    function test_raiseOnly() public {
        vm.startPrank(alice);
        ks.raiseCardsNotBefore(uint64(t0));
        vm.expectRevert(ILiroKeyStatus.BadTimestamp.selector);
        ks.raiseCardsNotBefore(uint64(t0)); // equal
        vm.expectRevert(ILiroKeyStatus.BadTimestamp.selector);
        ks.raiseCardsNotBefore(uint64(t0 - 1)); // lower
        vm.expectRevert(ILiroKeyStatus.BadTimestamp.selector);
        ks.raiseCardsNotBefore(0);
        ks.raiseCardsNotBefore(uint64(t0 + 1));
        vm.stopPrank();
        assertEq(ks.cardsNotBefore(alice), t0 + 1);
    }

    function test_futureBound() public {
        vm.startPrank(alice);
        ks.raiseCardsNotBefore(uint64(t0 + 5 minutes)); // exactly five minutes is allowed
        vm.expectRevert(ILiroKeyStatus.BadTimestamp.selector);
        ks.raiseCardsNotBefore(uint64(t0 + 5 minutes + 1));
        vm.stopPrank();
        vm.expectRevert(ILiroKeyStatus.BadTimestamp.selector);
        vm.prank(bob);
        ks.raiseCardsNotBefore(uint64(t0 + 5 minutes + 1));
    }

    function test_manyAndItsLimit() public {
        vm.prank(alice);
        ks.raiseCardsNotBefore(uint64(t0));
        address[] memory a = new address[](3);
        a[0] = alice;
        a[1] = bob;
        a[2] = alice;
        uint64[] memory out = ks.cardsNotBeforeMany(a);
        assertEq(out[0], t0);
        assertEq(out[1], 0);
        assertEq(out[2], t0);
        assertEq(ks.cardsNotBeforeMany(new address[](256)).length, 256);
        vm.expectRevert(ILiroKeyStatus.BatchTooLarge.selector);
        ks.cardsNotBeforeMany(new address[](257));
    }

    function test_recordRotation() public {
        vm.expectEmit(true, false, false, true, address(ks));
        emit ILiroKeyStatus.RotationRecorded(alice, bytes32(uint256(1)), bytes32(uint256(2)));
        vm.prank(alice);
        ks.recordRotation(bytes32(uint256(1)), bytes32(uint256(2)));
        vm.startPrank(alice);
        vm.expectRevert(ILiroKeyStatus.EmptyField.selector);
        ks.recordRotation(0, bytes32(uint256(2)));
        vm.expectRevert(ILiroKeyStatus.EmptyField.selector);
        ks.recordRotation(bytes32(uint256(1)), 0);
        vm.stopPrank();
    }

    function test_versionAndNoValue() public {
        (uint16 major, uint16 minor) = ks.version();
        assertEq(major, 2);
        assertEq(minor, 0);
        (bool ok,) = address(ks).call{value: 1}("");
        assertFalse(ok);
        (ok,) = address(ks).call{value: 1}(abi.encodeWithSignature("raiseCardsNotBefore(uint64)", uint64(t0)));
        assertFalse(ok);
        assertEq(address(ks).balance, 0);
    }

    /// the runtime makes no call and creates nothing, and avoids the opcodes the chain rejects
    function test_runtimeCode() public view {
        bytes memory code = address(ks).code;
        for (uint256 i; i < code.length; ++i) {
            uint8 op = uint8(code[i]);
            if (op >= 0x60 && op <= 0x7f) {
                i += op - 0x5f;
                continue;
            }
            assertTrue(op != 0xf1 && op != 0xf2 && op != 0xf4 && op != 0xfa, "a call opcode");
            assertTrue(op != 0xf0 && op != 0xf5 && op != 0xff, "CREATE or SELFDESTRUCT");
            assertTrue(op != 0x4a && op != 0x1e, "BLOBBASEFEE or CLZ");
        }
    }

    function testFuzz_watermarkOnlyRises(uint64[8] calldata ts) public {
        uint64 high;
        for (uint256 i; i < ts.length; ++i) {
            uint64 t = uint64(bound(ts[i], 0, t0 + 10 minutes));
            vm.prank(alice);
            try ks.raiseCardsNotBefore(t) {
                assertGt(t, high);
                assertLe(t, t0 + 5 minutes);
                high = t;
            } catch {
                assertTrue(t <= high || t > t0 + 5 minutes);
            }
            assertEq(ks.cardsNotBefore(alice), high);
        }
    }
}
