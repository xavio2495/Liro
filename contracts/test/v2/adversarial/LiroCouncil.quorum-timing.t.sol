// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {LiroCouncil} from "../../../src/v2/LiroCouncil.sol";

contract Hit {
    uint256 public hits;

    function hit() external {
        ++hits;
    }
}

/// Regression tests for two findings fixed in the council (revived confirmations, delay measured from creation),
/// plus probes of the quorum timing that came with the fix.
contract LiroCouncilQuorumTimingTest is Test {
    LiroCouncil council;
    Hit target;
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
        target = new Hit();
    }

    function _runSelf(bytes memory data, address confirmer) internal {
        vm.prank(a);
        uint256 id = council.propose(address(council), data);
        vm.prank(confirmer);
        council.confirm(id);
        vm.warp(vm.getBlockTimestamp() + 1 days);
        vm.prank(a);
        council.execute(id);
    }

    /// "A removed owner's confirmation dies": it must not come back when the same address is added again later.
    function test_aRemovedOwnersOldConfirmationDoesNotReviveWhenReAdded() public {
        vm.prank(a);
        uint256 id = council.propose(address(target), abi.encodeCall(Hit.hit, ()));
        vm.prank(b);
        council.confirm(id); // a and b
        _runSelf(abi.encodeCall(LiroCouncil.removeOwner, (b)), c);
        assertEq(council.confirmations(id), 1);
        _runSelf(abi.encodeCall(LiroCouncil.addOwner, (b)), c);
        assertEq(council.confirmations(id), 1, "b's confirmation from before the removal must stay dead");
    }

    /// The delay exists so owners can read a proposal and react. It is measured from creation, so a proposal that sat
    /// for a day with one confirmation runs in the same block as the confirmation that completes the quorum.
    function test_theDelayRunsFromTheQuorumNotFromCreation() public {
        vm.prank(a);
        uint256 id = council.propose(address(target), abi.encodeCall(Hit.hit, ()));
        vm.warp(vm.getBlockTimestamp() + 3 days);
        vm.prank(b);
        council.confirm(id); // the quorum is reached now
        vm.prank(a);
        vm.expectRevert(LiroCouncil.NotReady.selector); // expected: another `delay` after the quorum
        council.execute(id);
    }

    function _propose2() internal returns (uint256 id) {
        vm.prank(a);
        id = council.propose(address(target), abi.encodeCall(Hit.hit, ()));
    }

    /// Lowering the threshold makes the older proposals stale: the quorum that appears without a touch is not run.
    function test_aQuorumThatAppearsByLoweringTheThresholdIsStaleAndMustBeProposedAgain() public {
        address[] memory o = new address[](3);
        o[0] = a;
        o[1] = b;
        o[2] = c;
        LiroCouncil c3 = new LiroCouncil(o, 3, 1 days);
        vm.prank(a);
        uint256 id = c3.propose(address(target), abi.encodeCall(Hit.hit, ()));
        vm.prank(b);
        c3.confirm(id); // 2 of 3: never at quorum
        assertEq(c3.quorumAtOf(id), 0);
        vm.prank(a);
        uint256 low = c3.propose(address(c3), abi.encodeCall(LiroCouncil.changeThreshold, (2)));
        vm.prank(b);
        c3.confirm(low);
        vm.prank(c);
        c3.confirm(low);
        vm.warp(vm.getBlockTimestamp() + 1 days);
        vm.prank(a);
        c3.execute(low);
        // `id` now has a quorum (2 of 2) that nobody touched, but it was opened before the threshold fell
        vm.prank(a);
        vm.expectRevert(LiroCouncil.Stale.selector);
        c3.execute(id);
        vm.prank(a);
        vm.expectRevert(LiroCouncil.Stale.selector);
        c3.queue(id);
        vm.warp(vm.getBlockTimestamp() + 1 days);
        vm.prank(a);
        vm.expectRevert(LiroCouncil.Stale.selector);
        c3.execute(id);
        assertEq(c3.runnableFrom(id), 0);
        // proposed again after the lowering, it runs by the normal route
        vm.warp(vm.getBlockTimestamp() + 1);
        vm.prank(a);
        uint256 again = c3.propose(address(target), abi.encodeCall(Hit.hit, ()));
        vm.prank(b);
        c3.confirm(again);
        vm.warp(vm.getBlockTimestamp() + 1 days);
        vm.prank(a);
        c3.execute(again);
        assertEq(target.hits(), 1);
    }

    /// A quorum that was lost by RAISING the threshold (no touch) and is regained by lowering it keeps its old timestamp.
    function test_quorumTimestampSurvivesAThresholdRoundTrip() public {
        uint256 id = _propose2();
        vm.prank(b);
        council.confirm(id);
        uint64 t0 = council.quorumAtOf(id);
        _runSelf(abi.encodeCall(LiroCouncil.changeThreshold, (3)), c);
        vm.prank(a);
        uint256 low = council.propose(address(council), abi.encodeCall(LiroCouncil.changeThreshold, (2)));
        vm.prank(b);
        council.confirm(low);
        vm.prank(c);
        council.confirm(low);
        vm.warp(vm.getBlockTimestamp() + 1 days);
        vm.prank(a);
        council.execute(low);
        assertEq(council.quorumAtOf(id), t0);
    }

    /// One owner of an exactly-sized quorum can restart the delay for everyone by revoking and confirming again.
    function test_oneConfirmerCanRestartTheDelayJustBeforeItEnds() public {
        uint256 id = _propose2();
        vm.prank(b);
        council.confirm(id); // quorum now
        vm.warp(vm.getBlockTimestamp() + 1 days - 1);
        vm.prank(b);
        council.revokeConfirmation(id);
        vm.prank(b);
        council.confirm(id);
        vm.warp(vm.getBlockTimestamp() + 1);
        vm.prank(a);
        vm.expectRevert(LiroCouncil.NotReady.selector); // the delay started again: a griefing lever, documented here
        council.execute(id);
    }

    /// A quorum that lost a member through a REMOVAL and regained one through another owner's confirmation keeps its old
    /// timestamp: the new quorum is not delayed again.
    function test_quorumTimestampSurvivesAMembershipChange() public {
        uint256 id = _propose2();
        vm.prank(b);
        council.confirm(id); // a, b at quorum, quorumAt = t0
        uint64 t0 = council.quorumAtOf(id);
        vm.warp(vm.getBlockTimestamp() + 2 days);
        _runSelf(abi.encodeCall(LiroCouncil.removeOwner, (b)), c); // threshold stays 2 with owners a, c; b's confirmation dies
        assertEq(council.confirmations(id), 1);
        vm.prank(c);
        council.confirm(id); // quorum again with a different member
        assertEq(council.quorumAtOf(id), t0, "pins the current behaviour: the timestamp is not renewed");
    }
}

