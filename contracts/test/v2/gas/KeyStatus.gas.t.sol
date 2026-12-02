// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {LiroKeyStatus} from "../../../src/v2/LiroKeyStatus.sol";

/// Transaction-level gas of LiroKeyStatus. Run with: forge test --isolate --match-path 'test/v2/gas/*'
contract KeyStatusGasTest is Test {
    LiroKeyStatus ks;
    address alice = makeAddr("alice");

    function setUp() public {
        ks = new LiroKeyStatus();
        vm.warp(5_000_000);
    }

    function test_gas_raiseCardsNotBefore() public {
        vm.prank(alice);
        ks.raiseCardsNotBefore(5_000_000);
        uint256 first = vm.snapshotGasLastCall("keystatus", "raiseCardsNotBefore first");
        assertLe(first, 47_000, "first raise over its gate");
        vm.prank(alice);
        ks.raiseCardsNotBefore(5_000_001);
        uint256 later = vm.snapshotGasLastCall("keystatus", "raiseCardsNotBefore later");
        assertLe(later, 30_000, "later raise over its gate");
    }

    function test_gas_recordRotation() public {
        vm.prank(alice);
        ks.recordRotation(bytes32(uint256(1)), bytes32(uint256(2)));
        uint256 g = vm.snapshotGasLastCall("keystatus", "recordRotation");
        assertLe(g, 30_000, "recordRotation over its gate");
    }
}
