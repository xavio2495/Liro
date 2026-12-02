// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {LiroCouncil} from "../../../src/v2/LiroCouncil.sol";

contract Hit {
    uint256 public hits;

    function hit() external {
        ++hits;
    }

    function bigRevert() external pure {
        assembly ("memory-safe") {
            mstore(0, 0xdeadbeef00000000000000000000000000000000000000000000000000000000)
            revert(0, 5000)
        }
    }
}

/// Lowering the threshold makes every proposal created at or before it stale (69b4fbf): a proposal one owner opened and the
/// others ignored cannot be revived by a later, legitimate lowering. These try to revive one anyway.
contract LiroCouncilStaleTest is Test {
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
        council = new LiroCouncil(o, 3, 0);
        target = new Hit();
    }

    function _now() internal view returns (uint256) {
        return vm.getBlockTimestamp();
    }

    function _propose(address who, address to, bytes memory data) internal returns (uint256 id) {
        vm.prank(who);
        id = council.propose(to, data);
    }

    function _all(uint256 id) internal {
        vm.prank(b);
        council.confirm(id);
        vm.prank(c);
        council.confirm(id);
    }

    function _lower(uint256 to) internal {
        uint256 id = _propose(a, address(council), abi.encodeCall(LiroCouncil.changeThreshold, (to)));
        _all(id);
        vm.prank(a);
        council.execute(id);
    }

    function test_aProposalCreatedBeforeALoweringIsStaleEvenWithEveryConfirmation() public {
        uint256 old = _propose(a, address(target), abi.encodeCall(Hit.hit, ()));
        _all(old);
        vm.warp(_now() + 1);
        _lower(2);
        vm.warp(_now() + 1);
        assertEq(council.runnableFrom(old), 0);
        vm.prank(a);
        vm.expectRevert(LiroCouncil.Stale.selector);
        council.execute(old);
    }

    function test_nothingRevivesIt() public {
        uint256 old = _propose(a, address(target), abi.encodeCall(Hit.hit, ()));
        _all(old);
        vm.warp(_now() + 1);
        _lower(2);
        vm.warp(_now() + 1);
        // revoke and confirm again, queue, and wait: still stale
        vm.prank(b);
        council.revokeConfirmation(old);
        vm.prank(b);
        vm.expectRevert(LiroCouncil.Stale.selector); // confirm and queue refuse a stale proposal early
        council.confirm(old);
        vm.prank(a);
        vm.expectRevert(LiroCouncil.Stale.selector);
        council.queue(old);
        vm.warp(_now() + 3 days);
        vm.prank(a);
        vm.expectRevert(LiroCouncil.Stale.selector);
        council.execute(old);
        // removing and re-adding an owner (a new era) does not revive it either
        uint256 rm = _propose(a, address(council), abi.encodeCall(LiroCouncil.removeOwner, (c)));
        vm.prank(b);
        council.confirm(rm);
        vm.prank(a);
        council.execute(rm);
        vm.prank(a);
        vm.expectRevert(LiroCouncil.Stale.selector);
        council.execute(old);
        assertEq(target.hits(), 0);
    }

    function test_aFreshProposalAfterTheLoweringRunsWithTheLowerQuorum() public {
        _lower(2);
        vm.warp(_now() + 1);
        uint256 id = _propose(a, address(target), abi.encodeCall(Hit.hit, ()));
        vm.prank(b);
        council.confirm(id);
        vm.prank(a);
        council.execute(id);
        assertEq(target.hits(), 1);
    }

    function test_aProposalInTheSameSecondAsALoweringIsStaleAndTheNextSecondIsNot() public {
        _lower(2);
        uint256 same = _propose(a, address(target), abi.encodeCall(Hit.hit, ()));
        vm.prank(b);
        vm.expectRevert(LiroCouncil.Stale.selector);
        council.confirm(same);
        vm.prank(a);
        vm.expectRevert(LiroCouncil.Stale.selector);
        council.execute(same);
        vm.warp(_now() + 1);
        uint256 next = _propose(a, address(target), abi.encodeCall(Hit.hit, ()));
        vm.prank(b);
        council.confirm(next);
        vm.prank(a);
        council.execute(next);
    }

    function test_raisingOrKeepingTheThresholdMakesNothingStale() public {
        _lower(2);
        vm.warp(_now() + 1);
        uint256 p = _propose(a, address(target), abi.encodeCall(Hit.hit, ()));
        vm.prank(b);
        council.confirm(p);
        vm.warp(_now() + 1);
        // raise to 3, then "change" to 3 again is refused or a no-op: neither marks
        uint256 up = _propose(a, address(council), abi.encodeCall(LiroCouncil.changeThreshold, (3)));
        vm.prank(b);
        council.confirm(up);
        vm.prank(a);
        council.execute(up);
        vm.prank(c);
        council.confirm(p); // now 3 of 3
        vm.prank(a);
        council.execute(p);
        assertEq(target.hits(), 1);
    }

    function test_aRaiseThenALoweringStalesWhateverWasOpenBeforeTheLowering() public {
        uint256 open = _propose(a, address(target), abi.encodeCall(Hit.hit, ()));
        _all(open);
        vm.warp(_now() + 1);
        _lower(2);
        vm.warp(_now() + 1);
        uint256 up = _propose(a, address(council), abi.encodeCall(LiroCouncil.changeThreshold, (3)));
        vm.prank(b);
        council.confirm(up);
        vm.prank(a);
        council.execute(up);
        vm.warp(_now() + 1);
        _lower(2);
        vm.prank(a);
        vm.expectRevert(LiroCouncil.Stale.selector);
        council.execute(open);
    }

    function test_revertDataFromATargetIsPassedOnUpToOneKiB() public {
        uint256 id = _propose(a, address(target), abi.encodeCall(Hit.bigRevert, ()));
        _all(id);
        vm.prank(a);
        (bool ok, bytes memory ret) = address(council).call(abi.encodeCall(LiroCouncil.execute, (id)));
        assertFalse(ok);
        assertEq(ret.length, 1024);
        assertEq(bytes4(ret), bytes4(0xdeadbeef));
    }
}
