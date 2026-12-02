// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {LiroCouncil} from "../../../src/v2/LiroCouncil.sol";

contract RunTarget {
    uint256 public hits;

    function hit() external {
        ++hits;
    }
}

/// `runnableFrom` must answer 0 for everything that can never run, and nothing may run after it says 0.
contract LiroCouncilRunnableTest is Test {
    LiroCouncil council;
    RunTarget target;
    address a = address(0xA);
    address b = address(0xB);
    address c = address(0xC);

    function setUp() public {
        vm.warp(1_000_000);
        address[] memory o = new address[](3);
        o[0] = a;
        o[1] = b;
        o[2] = c;
        council = new LiroCouncil(o, 2, 1 days);
        target = new RunTarget();
    }

    function _propose() internal returns (uint256 id) {
        vm.prank(a);
        id = council.propose(address(target), abi.encodeCall(RunTarget.hit, ()));
    }

    function _quorum(uint256 id) internal {
        vm.prank(b);
        council.confirm(id);
    }

    function test_anUnknownProposalIsNeverRunnable() public view {
        assertEq(council.runnableFrom(0), 0);
        assertEq(council.runnableFrom(1), 0);
        assertEq(council.runnableFrom(type(uint256).max), 0);
    }

    function test_aCancelledProposalIsNeverRunnable() public {
        uint256 id = _propose();
        _quorum(id);
        vm.prank(a);
        council.cancel(id);
        assertEq(council.runnableFrom(id), 0);
        vm.warp(block.timestamp + 2 days);
        vm.prank(a);
        vm.expectRevert();
        council.execute(id);
        assertEq(target.hits(), 0);
    }

    function test_anExecutedProposalIsNeverRunnableAgain() public {
        uint256 id = _propose();
        _quorum(id);
        assertGt(council.runnableFrom(id), 0);
        vm.warp(block.timestamp + 1 days);
        vm.prank(a);
        council.execute(id);
        assertEq(council.runnableFrom(id), 0);
        vm.prank(a);
        vm.expectRevert();
        council.execute(id);
        assertEq(target.hits(), 1);
    }

    function test_anExpiredProposalIsNeverRunnable() public {
        uint256 id = _propose();
        _quorum(id);
        vm.warp(block.timestamp + 14 days + 1);
        assertEq(council.runnableFrom(id), 0);
        vm.prank(a);
        vm.expectRevert();
        council.execute(id);
        assertEq(target.hits(), 0);
    }

    function test_aDelayThatEndsAfterTheExpiryMeansNever() public {
        uint256 id = _propose();
        // the second confirmation comes 13.5 days in: quorum + 1 day delay lands after the 14-day expiry
        vm.warp(block.timestamp + 13 days + 12 hours);
        _quorum(id);
        assertEq(council.runnableFrom(id), 0);
        vm.warp(block.timestamp + 1 days);
        vm.prank(a);
        vm.expectRevert();
        council.execute(id);
        assertEq(target.hits(), 0);
    }
}
