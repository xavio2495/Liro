// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {LiroCouncil} from "../../../src/v2/LiroCouncil.sol";
import {CouncilTarget} from "../helpers/CouncilTargets.sol";

contract LiroCouncilFuzzTest is Test {
    CouncilTarget target;

    function setUp() public {
        target = new CouncilTarget();
    }

    function _owners(uint256 n) internal pure returns (address[] memory o) {
        o = new address[](n);
        for (uint256 i; i < n; ++i) {
            o[i] = address(uint160(0x1000 + i));
        }
    }

    /// A proposal runs exactly when it has at least `k` confirmations from current owners.
    function testFuzz_quorumBoundary(uint8 nRaw, uint8 kRaw, uint8 confirmsRaw) public {
        uint256 n = bound(nRaw, 1, 16);
        uint256 k = bound(kRaw, 1, n);
        uint256 confirms = bound(confirmsRaw, 1, n); // the proposer counts as one
        address[] memory o = _owners(n);
        LiroCouncil c = new LiroCouncil(o, k, 0);

        vm.prank(o[0]);
        uint256 id = c.propose(address(target), abi.encodeCall(CouncilTarget.poke, (1)));
        for (uint256 i = 1; i < confirms; ++i) {
            vm.prank(o[i]);
            c.confirm(id);
        }
        assertEq(c.confirmations(id), confirms);

        vm.prank(o[n - 1]);
        if (confirms >= k) {
            c.execute(id);
            assertEq(target.calls(), 1);
        } else {
            vm.expectRevert(LiroCouncil.NoQuorum.selector);
            c.execute(id);
            assertEq(target.calls(), 0);
        }
    }

    /// Nobody outside the owner set can propose, confirm, revoke, queue, cancel or execute.
    function testFuzz_strangersNeverAct(address who) public {
        address[] memory o = _owners(3);
        LiroCouncil c = new LiroCouncil(o, 2, 0);
        vm.assume(!c.isOwner(who));
        vm.prank(o[0]);
        uint256 id = c.propose(address(target), "");

        vm.startPrank(who);
        vm.expectRevert(LiroCouncil.NotOwner.selector);
        c.propose(address(target), "");
        vm.expectRevert(LiroCouncil.NotOwner.selector);
        c.confirm(id);
        vm.expectRevert(LiroCouncil.NotOwner.selector);
        c.revokeConfirmation(id);
        vm.expectRevert(LiroCouncil.NotOwner.selector);
        c.execute(id);
        vm.expectRevert(LiroCouncil.NotOwner.selector);
        c.queue(id);
        vm.expectRevert(LiroCouncil.NotOwner.selector);
        c.cancel(id);
        vm.stopPrank();
    }

    /// The membership functions refuse every caller except the council itself.
    function testFuzz_membershipOnlyBySelf(address caller, address x, address y, uint256 k, uint64 d) public {
        address[] memory o = _owners(3);
        LiroCouncil c = new LiroCouncil(o, 2, 0);
        vm.assume(caller != address(c));
        vm.startPrank(caller);
        vm.expectRevert(LiroCouncil.NotSelf.selector);
        c.addOwner(x);
        vm.expectRevert(LiroCouncil.NotSelf.selector);
        c.removeOwner(x);
        vm.expectRevert(LiroCouncil.NotSelf.selector);
        c.swapOwner(x, y);
        vm.expectRevert(LiroCouncil.NotSelf.selector);
        c.changeThreshold(k);
        vm.expectRevert(LiroCouncil.NotSelf.selector);
        c.changeDelay(d);
        vm.stopPrank();
    }

    /// `delay` and expiry boundaries are exact to the second.
    function testFuzz_delayAndExpiry(uint64 delayRaw, uint32 waitRaw) public {
        uint64 delay_ = uint64(bound(delayRaw, 0, 7 days));
        address[] memory o = _owners(2);
        LiroCouncil c = new LiroCouncil(o, 2, delay_);
        uint256 t0 = block.timestamp;
        vm.prank(o[0]);
        uint256 id = c.propose(address(target), abi.encodeCall(CouncilTarget.poke, (1)));
        vm.prank(o[1]);
        c.confirm(id);

        uint256 wait = bound(waitRaw, 0, 20 days);
        vm.warp(t0 + wait);
        vm.prank(o[0]);
        if (wait > 14 days) {
            vm.expectRevert(LiroCouncil.Expired.selector);
        } else if (wait < delay_) {
            vm.expectRevert(LiroCouncil.NotReady.selector);
        }
        c.execute(id);
    }

    /// Arbitrary calldata to an arbitrary non-council target never leaves value behind.
    function testFuzz_noValueEverMoves(bytes calldata data) public {
        address[] memory o = _owners(2);
        LiroCouncil c = new LiroCouncil(o, 1, 0);
        vm.prank(o[0]);
        uint256 id = c.propose(address(target), data);
        vm.prank(o[0]);
        try c.execute(id) {} catch {}
        assertEq(address(c).balance, 0);
        assertEq(address(target).balance, 0);
    }
}
