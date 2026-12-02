// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {LiroCouncil} from "../../../src/v2/LiroCouncil.sol";
import {CouncilTarget, ReentrantTarget} from "../helpers/CouncilTargets.sol";

contract LiroCouncilTest is Test {
    LiroCouncil council;
    CouncilTarget target;
    address a = makeAddr("a");
    address b = makeAddr("b");
    address c = makeAddr("c");
    address d = makeAddr("d");
    address stranger = makeAddr("stranger");

    function setUp() public {
        address[] memory o = new address[](3);
        o[0] = a;
        o[1] = b;
        o[2] = c;
        council = new LiroCouncil(o, 2, 0);
        target = new CouncilTarget();
    }

    function _propose(address from, address to, bytes memory data) internal returns (uint256 id) {
        vm.prank(from);
        id = council.propose(to, data);
    }

    function _poke(uint256 v) internal returns (uint256) {
        return _propose(a, address(target), abi.encodeCall(CouncilTarget.poke, (v)));
    }

    // ---------------------------------------------------------------- constructor

    function test_constructor_state() public view {
        assertEq(council.threshold(), 2);
        assertEq(council.delay(), 0);
        assertEq(council.ownerCount(), 3);
        assertTrue(council.isOwner(a) && council.isOwner(b) && council.isOwner(c));
        assertFalse(council.isOwner(stranger));
        assertEq(council.getOwners().length, 3);
    }

    function test_constructor_rejectsBadInput() public {
        address[] memory none = new address[](0);
        vm.expectRevert(LiroCouncil.BadOwner.selector);
        new LiroCouncil(none, 1, 0);

        address[] memory o = new address[](2);
        o[0] = a;
        o[1] = b;
        vm.expectRevert(LiroCouncil.BadThreshold.selector);
        new LiroCouncil(o, 0, 0);
        vm.expectRevert(LiroCouncil.BadThreshold.selector);
        new LiroCouncil(o, 3, 0);
        vm.expectRevert(LiroCouncil.BadDelay.selector);
        new LiroCouncil(o, 1, 8 days);

        o[1] = a; // duplicate
        vm.expectRevert(LiroCouncil.BadOwner.selector);
        new LiroCouncil(o, 1, 0);
        o[1] = address(0);
        vm.expectRevert(LiroCouncil.BadOwner.selector);
        new LiroCouncil(o, 1, 0);

        address[] memory many = new address[](17);
        for (uint256 i; i < 17; ++i) {
            many[i] = address(uint160(1000 + i));
        }
        vm.expectRevert(LiroCouncil.BadOwner.selector);
        new LiroCouncil(many, 1, 0);
    }

    function test_constructor_maxOwnersAccepted() public {
        address[] memory many = new address[](16);
        for (uint256 i; i < 16; ++i) {
            many[i] = address(uint160(1000 + i));
        }
        LiroCouncil big = new LiroCouncil(many, 16, 0);
        assertEq(big.ownerCount(), 16);
    }

    // ---------------------------------------------------------------- the happy path

    function test_proposeConfirmExecute() public {
        uint256 id = _poke(7);
        assertEq(id, 0);
        assertEq(council.proposalCount(), 1);
        assertEq(council.confirmations(id), 1); // the proposer
        assertTrue(council.isConfirmed(id, a));

        vm.prank(b);
        council.confirm(id);
        assertEq(council.confirmations(id), 2);

        vm.prank(c);
        council.execute(id);
        assertEq(target.calls(), 1);
        assertEq(target.last(), 7);
        assertEq(target.lastSender(), address(council));
        (,,,, bool executed, bool cancelled, bool expired) = council.getProposal(id);
        assertTrue(executed);
        assertFalse(cancelled);
        assertFalse(expired);
    }

    function test_executeNeedsQuorum() public {
        uint256 id = _poke(1);
        vm.prank(a);
        vm.expectRevert(LiroCouncil.NoQuorum.selector);
        council.execute(id);
        assertEq(target.calls(), 0);
    }

    function test_cannotExecuteTwice() public {
        uint256 id = _poke(1);
        vm.prank(b);
        council.confirm(id);
        vm.prank(a);
        council.execute(id);
        vm.prank(a);
        vm.expectRevert(LiroCouncil.AlreadyDone.selector);
        council.execute(id);
        vm.prank(c);
        vm.expectRevert(LiroCouncil.AlreadyDone.selector);
        council.confirm(id);
        assertEq(target.calls(), 1);
    }

    function test_executeBubblesTheTargetsRevertData() public {
        uint256 id = _propose(a, address(target), abi.encodeCall(CouncilTarget.fail, (42)));
        vm.prank(b);
        council.confirm(id);
        vm.prank(a);
        vm.expectRevert(abi.encodeWithSelector(CouncilTarget.Boom.selector, 42));
        council.execute(id);
        // the failed run did not burn the proposal
        (,,,, bool executed,,) = council.getProposal(id);
        assertFalse(executed);
    }

    // ---------------------------------------------------------------- access control

    function test_onlyOwnersCanActOnProposals() public {
        vm.prank(stranger);
        vm.expectRevert(LiroCouncil.NotOwner.selector);
        council.propose(address(target), "");
        uint256 id = _poke(1);
        vm.startPrank(stranger);
        vm.expectRevert(LiroCouncil.NotOwner.selector);
        council.confirm(id);
        vm.expectRevert(LiroCouncil.NotOwner.selector);
        council.revokeConfirmation(id);
        vm.expectRevert(LiroCouncil.NotOwner.selector);
        council.execute(id);
        vm.stopPrank();
    }

    function test_selfCallsOnly() public {
        vm.startPrank(a);
        vm.expectRevert(LiroCouncil.NotSelf.selector);
        council.addOwner(d);
        vm.expectRevert(LiroCouncil.NotSelf.selector);
        council.removeOwner(c);
        vm.expectRevert(LiroCouncil.NotSelf.selector);
        council.swapOwner(c, d);
        vm.expectRevert(LiroCouncil.NotSelf.selector);
        council.changeThreshold(1);
        vm.expectRevert(LiroCouncil.NotSelf.selector);
        council.changeDelay(1);
        vm.stopPrank();
    }

    function test_proposalTargetMustBeAContract() public {
        vm.prank(a);
        vm.expectRevert(LiroCouncil.BadTarget.selector);
        council.propose(stranger, "");
        vm.prank(a);
        vm.expectRevert(LiroCouncil.BadTarget.selector);
        council.propose(address(0), "");
    }

    function test_confirmTwiceAndRevoke() public {
        uint256 id = _poke(1);
        vm.prank(a);
        vm.expectRevert(LiroCouncil.AlreadyConfirmed.selector);
        council.confirm(id);

        vm.prank(b);
        council.confirm(id);
        vm.prank(b);
        council.revokeConfirmation(id);
        assertEq(council.confirmations(id), 1);
        vm.prank(b);
        vm.expectRevert(LiroCouncil.NotConfirmed.selector);
        council.revokeConfirmation(id);

        vm.prank(c);
        vm.expectRevert(LiroCouncil.NoQuorum.selector);
        council.execute(id);
    }

    function test_unknownProposal() public {
        vm.prank(a);
        vm.expectRevert(LiroCouncil.UnknownProposal.selector);
        council.confirm(99);
        vm.expectRevert(LiroCouncil.UnknownProposal.selector);
        council.getProposal(99);
    }

    // ---------------------------------------------------------------- cancel

    function test_onlyTheProposerCancels() public {
        uint256 id = _poke(1);
        vm.prank(b);
        vm.expectRevert(LiroCouncil.NotProposer.selector);
        council.cancel(id);
        vm.prank(a);
        council.cancel(id);
        vm.prank(b);
        vm.expectRevert(LiroCouncil.AlreadyDone.selector);
        council.confirm(id);
        vm.prank(a);
        vm.expectRevert(LiroCouncil.AlreadyDone.selector);
        council.cancel(id);
    }

    // ---------------------------------------------------------------- delay and expiry

    function test_delayHoldsExecution() public {
        address[] memory o = new address[](2);
        o[0] = a;
        o[1] = b;
        LiroCouncil dc = new LiroCouncil(o, 2, 1 hours);
        vm.prank(a);
        uint256 id = dc.propose(address(target), abi.encodeCall(CouncilTarget.poke, (5)));
        vm.prank(b);
        dc.confirm(id);
        vm.prank(a);
        vm.expectRevert(LiroCouncil.NotReady.selector);
        dc.execute(id);
        vm.warp(block.timestamp + 1 hours - 1);
        vm.prank(a);
        vm.expectRevert(LiroCouncil.NotReady.selector);
        dc.execute(id);
        vm.warp(block.timestamp + 1);
        vm.prank(a);
        dc.execute(id);
        assertEq(target.last(), 5);
    }

    function test_everyAllowedDelayLeavesTimeToRun() public view {
        assertLt(council.MAX_DELAY(), council.PROPOSAL_TTL());
    }

    function test_proposalExpires() public {
        uint256 id = _poke(1);
        vm.prank(b);
        council.confirm(id);
        vm.warp(block.timestamp + 14 days); // the last second it is still open
        (,,,,,, bool expired) = council.getProposal(id);
        assertFalse(expired);
        vm.warp(block.timestamp + 1);
        (,,,,,, expired) = council.getProposal(id);
        assertTrue(expired);
        vm.prank(a);
        vm.expectRevert(LiroCouncil.Expired.selector);
        council.execute(id);
        vm.prank(c);
        vm.expectRevert(LiroCouncil.Expired.selector);
        council.confirm(id);
        vm.prank(a);
        vm.expectRevert(LiroCouncil.Expired.selector);
        council.cancel(id);
        assertEq(target.calls(), 0);
    }

    // ---------------------------------------------------------------- delay runs from the quorum

    function _delayCouncil(uint64 d_) internal returns (LiroCouncil dc) {
        address[] memory o = new address[](3);
        o[0] = a;
        o[1] = b;
        o[2] = c;
        dc = new LiroCouncil(o, 2, d_);
    }

    function test_delayRunsFromQuorumNotFromCreation() public {
        LiroCouncil dc = _delayCouncil(1 days);
        vm.prank(a);
        uint256 id = dc.propose(address(target), abi.encodeCall(CouncilTarget.poke, (5)));
        assertEq(dc.quorumAtOf(id), 0);

        // the proposal sits with one confirmation for three days, then the second one arrives
        vm.warp(block.timestamp + 3 days);
        vm.prank(b);
        dc.confirm(id);
        assertEq(dc.quorumAtOf(id), block.timestamp);

        vm.prank(a);
        vm.expectRevert(LiroCouncil.NotReady.selector); // same block as the quorum: no shortcut
        dc.execute(id);
        vm.warp(block.timestamp + 1 days - 1);
        vm.prank(a);
        vm.expectRevert(LiroCouncil.NotReady.selector);
        dc.execute(id);
        vm.warp(block.timestamp + 1);
        vm.prank(a);
        dc.execute(id);
        assertEq(target.last(), 5);
    }

    function test_losingTheQuorumRestartsTheClock() public {
        LiroCouncil dc = _delayCouncil(1 days);
        vm.prank(a);
        uint256 id = dc.propose(address(target), abi.encodeCall(CouncilTarget.poke, (6)));
        vm.prank(b);
        dc.confirm(id);
        uint256 first = dc.quorumAtOf(id);
        assertEq(first, block.timestamp);

        vm.warp(block.timestamp + 23 hours);
        vm.prank(b);
        dc.revokeConfirmation(id);
        assertEq(dc.quorumAtOf(id), 0);
        vm.warp(block.timestamp + 2 hours);
        vm.prank(b);
        dc.confirm(id); // quorum again, a new clock
        assertEq(dc.quorumAtOf(id), block.timestamp);
        vm.prank(a);
        vm.expectRevert(LiroCouncil.NotReady.selector);
        dc.execute(id);
        vm.warp(block.timestamp + 1 days);
        vm.prank(a);
        dc.execute(id);
    }

    function test_loweringTheThresholdMakesOpenProposalsStale() public {
        // threshold 3 of 3: two confirmations are not a quorum; then the threshold is lowered by a proposal
        address[] memory o = new address[](3);
        o[0] = a;
        o[1] = b;
        o[2] = c;
        LiroCouncil dc = new LiroCouncil(o, 3, 1 hours);
        vm.prank(a);
        uint256 id = dc.propose(address(target), abi.encodeCall(CouncilTarget.poke, (8)));
        vm.prank(b);
        dc.confirm(id);
        assertEq(dc.quorumAtOf(id), 0);

        uint256 t = 1_000_000;
        vm.warp(t);
        vm.prank(address(dc));
        dc.changeThreshold(2); // the two confirmations are now a quorum, but the proposal was opened before
        assertEq(dc.lastLoweredAt(), t);
        vm.prank(c);
        vm.expectRevert(LiroCouncil.Stale.selector);
        dc.queue(id);
        vm.warp(t + 1 hours);
        vm.prank(a);
        vm.expectRevert(LiroCouncil.Stale.selector);
        dc.execute(id);
        assertEq(dc.runnableFrom(id), 0);
        // one proposed after the lowering is not stale
        vm.warp(t + 1 hours + 1);
        vm.prank(a);
        uint256 id2 = dc.propose(address(target), abi.encodeCall(CouncilTarget.poke, (8)));
        vm.prank(b);
        dc.confirm(id2);
        vm.warp(t + 2 hours + 1);
        vm.prank(a);
        dc.execute(id2);
        assertEq(target.last(), 8);
    }

    function test_raisingTheThresholdDoesNotMakeAnythingStale() public {
        uint256 id = _poke(5);
        vm.prank(address(council));
        council.changeThreshold(3);
        assertEq(council.lastLoweredAt(), 0);
        vm.prank(b);
        council.confirm(id);
        vm.prank(c);
        council.confirm(id);
        vm.prank(a);
        council.execute(id);
        assertEq(target.last(), 5);
    }

    function test_aStaleProposalFromAnOwnerWhoWasIgnoredStaysDeadAfterALaterLowering() public {
        // threshold 3 of 3; a compromised owner opens a proposal with its own confirmation only
        address[] memory o = new address[](3);
        o[0] = a;
        o[1] = b;
        o[2] = c;
        LiroCouncil dc = new LiroCouncil(o, 3, 0);
        vm.prank(c);
        uint256 id = dc.propose(address(target), abi.encodeCall(CouncilTarget.poke, (66)));
        vm.warp(block.timestamp + 2 days);
        vm.prank(address(dc));
        dc.changeThreshold(1); // the honest owners lower it for their own reasons
        vm.prank(c);
        vm.expectRevert(LiroCouncil.Stale.selector);
        dc.execute(id);
        assertEq(target.last(), 0);
    }

    function test_runnableFromSaysWhenAProposalCanRun() public {
        LiroCouncil dc = _delayCouncil(7 days);
        vm.prank(a);
        uint256 id = dc.propose(address(target), abi.encodeCall(CouncilTarget.poke, (1)));
        assertEq(dc.runnableFrom(id), 0); // no quorum
        vm.prank(b);
        dc.confirm(id);
        assertEq(dc.runnableFrom(id), block.timestamp + 7 days);
        // a quorum reached after day 7 can never run: quorumAt + delay would fall after the 14-day expiry
        vm.prank(a);
        uint256 late = dc.propose(address(target), abi.encodeCall(CouncilTarget.poke, (2)));
        vm.warp(block.timestamp + 8 days);
        vm.prank(b);
        dc.confirm(late);
        assertEq(dc.runnableFrom(late), 0);
        vm.prank(a);
        vm.expectRevert(LiroCouncil.NotReady.selector);
        dc.execute(late);
        // the first one's delay is over by now: it runs at once
        assertEq(dc.runnableFrom(id), block.timestamp);
    }

    function test_noDelayNeedsNoQueue() public {
        // delay 0: a quorum runs at once, with no queue
        address[] memory o = new address[](3);
        o[0] = a;
        o[1] = b;
        o[2] = c;
        LiroCouncil dc = new LiroCouncil(o, 3, 0);
        vm.prank(a);
        uint256 id = dc.propose(address(target), abi.encodeCall(CouncilTarget.poke, (9)));
        vm.prank(b);
        dc.confirm(id);
        vm.prank(c);
        dc.confirm(id);
        vm.prank(a);
        dc.execute(id);
        assertEq(target.last(), 9);
    }

    function test_changingTheDelayAppliesToOpenProposals() public {
        LiroCouncil dc = _delayCouncil(1 days);
        vm.prank(a);
        uint256 id = dc.propose(address(target), abi.encodeCall(CouncilTarget.poke, (4)));
        vm.prank(b);
        dc.confirm(id);
        vm.prank(address(dc));
        dc.changeDelay(0); // retroactive by design (documented)
        vm.prank(a);
        dc.execute(id);
        assertEq(target.last(), 4);
    }

    // ---------------------------------------------------------------- an owner who is removed and added again

    function test_aRemovedOwnersConfirmationDoesNotRevive() public {
        uint256 id = _poke(3); // a confirms
        vm.prank(b);
        council.confirm(id);
        assertEq(council.confirmations(id), 2);

        // b is removed through a proposal confirmed by a and c, then added back through another one
        uint256 rm = _propose(a, address(council), abi.encodeCall(LiroCouncil.removeOwner, (b)));
        vm.prank(c);
        council.confirm(rm);
        vm.prank(a);
        council.execute(rm);
        assertEq(council.confirmations(id), 1);
        assertFalse(council.isConfirmed(id, b));

        uint256 add = _propose(a, address(council), abi.encodeCall(LiroCouncil.addOwner, (b)));
        vm.prank(c);
        council.confirm(add);
        vm.prank(a);
        council.execute(add);

        assertTrue(council.isOwner(b));
        assertEq(council.confirmations(id), 1, "the old confirmation must stay dead");
        assertFalse(council.isConfirmed(id, b));
        vm.prank(a);
        vm.expectRevert(LiroCouncil.NoQuorum.selector);
        council.execute(id);
        // b must confirm again, and can
        vm.prank(b);
        council.confirm(id);
        assertEq(council.confirmations(id), 2);
    }

    function test_aRemovedProposerCannotCancel() public {
        uint256 id = _propose(c, address(target), abi.encodeCall(CouncilTarget.poke, (1)));
        uint256 rm = _propose(a, address(council), abi.encodeCall(LiroCouncil.removeOwner, (c)));
        vm.prank(b);
        council.confirm(rm);
        vm.prank(a);
        council.execute(rm);
        vm.prank(c);
        vm.expectRevert(LiroCouncil.NotOwner.selector);
        council.cancel(id);
    }

    function test_aSwappedInOwnerStartsWithNoConfirmations() public {
        uint256 id = _poke(2); // a
        vm.prank(c);
        council.confirm(id);
        uint256 sw = _propose(a, address(council), abi.encodeCall(LiroCouncil.swapOwner, (c, d)));
        vm.prank(b);
        council.confirm(sw);
        vm.prank(a);
        council.execute(sw);
        assertEq(council.confirmations(id), 1);
        assertFalse(council.isConfirmed(id, d));
    }

    function test_queueIsRefusedForAStranger() public {
        uint256 id = _poke(1);
        vm.prank(stranger);
        vm.expectRevert(LiroCouncil.NotOwner.selector);
        council.queue(id);
    }

    // ---------------------------------------------------------------- membership by proposal

    function _selfProposal(bytes memory data) internal returns (uint256 id) {
        id = _propose(a, address(council), data);
        vm.prank(b);
        council.confirm(id);
        vm.prank(a);
        council.execute(id);
    }

    function test_addOwner() public {
        _selfProposal(abi.encodeCall(LiroCouncil.addOwner, (d)));
        assertTrue(council.isOwner(d));
        assertEq(council.ownerCount(), 4);
        // the new owner can act
        vm.prank(d);
        council.propose(address(target), "");
    }

    function test_addOwnerRejectsDuplicateZeroAndOverflow() public {
        vm.prank(address(council));
        vm.expectRevert(LiroCouncil.BadOwner.selector);
        council.addOwner(a);
        vm.prank(address(council));
        vm.expectRevert(LiroCouncil.BadOwner.selector);
        council.addOwner(address(0));
        for (uint256 i; i < 13; ++i) {
            vm.prank(address(council));
            council.addOwner(address(uint160(5000 + i)));
        }
        assertEq(council.ownerCount(), 16);
        vm.prank(address(council));
        vm.expectRevert(LiroCouncil.BadOwner.selector);
        council.addOwner(address(0xBEEF));
    }

    function test_removeOwnerKeepsTheThresholdReachable() public {
        _selfProposal(abi.encodeCall(LiroCouncil.removeOwner, (c)));
        assertFalse(council.isOwner(c));
        assertEq(council.ownerCount(), 2);
        // two owners, threshold 2: another removal would make 2 unreachable
        vm.prank(address(council));
        vm.expectRevert(LiroCouncil.BadOwner.selector);
        council.removeOwner(b);
        vm.prank(address(council));
        vm.expectRevert(LiroCouncil.BadOwner.selector);
        council.removeOwner(stranger);
    }

    function test_swapOwner() public {
        _selfProposal(abi.encodeCall(LiroCouncil.swapOwner, (c, d)));
        assertFalse(council.isOwner(c));
        assertTrue(council.isOwner(d));
        assertEq(council.ownerCount(), 3);
        vm.prank(address(council));
        vm.expectRevert(LiroCouncil.BadOwner.selector);
        council.swapOwner(a, d); // new owner already present
        vm.prank(address(council));
        vm.expectRevert(LiroCouncil.BadOwner.selector);
        council.swapOwner(stranger, address(0xBEEF));
        vm.prank(address(council));
        vm.expectRevert(LiroCouncil.BadOwner.selector);
        council.swapOwner(a, address(0));
    }

    function test_changeThresholdAndDelay() public {
        _selfProposal(abi.encodeCall(LiroCouncil.changeThreshold, (3)));
        assertEq(council.threshold(), 3);
        vm.startPrank(address(council));
        vm.expectRevert(LiroCouncil.BadThreshold.selector);
        council.changeThreshold(0);
        vm.expectRevert(LiroCouncil.BadThreshold.selector);
        council.changeThreshold(4);
        council.changeDelay(7 days);
        assertEq(council.delay(), 7 days);
        vm.expectRevert(LiroCouncil.BadDelay.selector);
        council.changeDelay(8 days);
        vm.stopPrank();
    }

    function test_removedOwnersConfirmationNoLongerCounts() public {
        // threshold 2 of {a, b, c}; c confirms a poke, then c is removed through a separate proposal
        uint256 poke = _poke(9); // a confirms
        vm.prank(c);
        council.confirm(poke); // 2 of 3: quorum
        assertEq(council.confirmations(poke), 2);

        uint256 rm = _propose(a, address(council), abi.encodeCall(LiroCouncil.removeOwner, (c)));
        vm.prank(b);
        council.confirm(rm);
        vm.prank(a);
        council.execute(rm);

        // c's confirmation is dead: only a counts
        assertEq(council.confirmations(poke), 1);
        vm.prank(a);
        vm.expectRevert(LiroCouncil.NoQuorum.selector);
        council.execute(poke);
        // b can complete it
        vm.prank(b);
        council.confirm(poke);
        vm.prank(a);
        council.execute(poke);
        assertEq(target.last(), 9);
    }

    // ---------------------------------------------------------------- the single external call

    function test_noEtherIn() public {
        (bool ok,) = address(council).call{value: 1}("");
        assertFalse(ok);
        (ok,) = address(council).call{value: 1}(abi.encodeWithSignature("nope()"));
        assertFalse(ok);
        vm.prank(a);
        (ok,) = address(council).call{value: 0}(abi.encodeWithSignature("propose(address,bytes)", address(target), ""));
        assertTrue(ok);
        assertEq(address(council).balance, 0);
    }

    function test_executeSendsNoValue() public {
        vm.deal(address(council), 0);
        uint256 id = _poke(1);
        vm.prank(b);
        council.confirm(id);
        vm.prank(a);
        council.execute(id);
        assertEq(address(target).balance, 0);
        assertEq(address(council).balance, 0);
    }

    function test_reentrancyIsRefused() public {
        ReentrantTarget evil = new ReentrantTarget(council);
        uint256 other = _poke(1); // an executable proposal the attacker would like to run from inside
        vm.prank(b);
        council.confirm(other);

        uint256 id = _propose(a, address(evil), abi.encodeCall(ReentrantTarget.attack, ()));
        vm.prank(b);
        council.confirm(id);
        evil.setOther(other);
        vm.prank(a);
        council.execute(id);

        assertFalse(evil.reentered());
        // the evil target is not an owner, so it never gets past onlyOwner; the lock is the second line
        assertEq(bytes4(evil.reason()), LiroCouncil.NotOwner.selector);
        assertEq(target.calls(), 0);
    }

    function test_executeCannotBeReenteredByAnOwnerContract() public {
        // an owner that is a contract and calls execute() of a second proposal from inside the first run
        OwnerReentrant o = new OwnerReentrant();
        address[] memory owners = new address[](2);
        owners[0] = address(o);
        owners[1] = a;
        LiroCouncil cc = new LiroCouncil(owners, 1, 0);
        o.init(cc, target);
        uint256 first = o.proposeAttack();
        uint256 second = o.proposePoke();
        assertEq(first, 0);
        assertEq(second, 1);
        // `first` calls back into the council and tries to execute `second`
        o.run(first);
        assertEq(o.lastReason(), abi.encodePacked(LiroCouncil.Reentrancy.selector));
        assertEq(target.calls(), 0);
    }

    function test_aRevertOfTheTargetIsPassedOnUpTo1KiB() public {
        BigRevert big = new BigRevert();
        uint256 id = _propose(a, address(big), abi.encodeCall(BigRevert.boom, ()));
        vm.prank(b);
        council.confirm(id);
        vm.prank(a);
        try council.execute(id) {
            fail();
        } catch (bytes memory reason) {
            assertEq(reason.length, 1024);
            assertEq(bytes4(reason), BigRevert.Big.selector);
        }
        assertEq(council.confirmations(id), 2); // not executed: it can be retried
    }

    // ---------------------------------------------------------------- code properties

    function test_runtimeCodeHasOnlyOneCallOpcode() public view {
        bytes memory code = address(council).code;
        uint256 calls;
        for (uint256 i; i < code.length; ++i) {
            uint8 op = uint8(code[i]);
            if (op >= 0x60 && op <= 0x7f) {
                i += op - 0x5f; // skip PUSH data
                continue;
            }
            if (op == 0xf1) ++calls; // CALL
            assertTrue(op != 0xf2, "CALLCODE");
            assertTrue(op != 0xf4, "DELEGATECALL");
            assertTrue(op != 0xfa, "STATICCALL");
            assertTrue(op != 0xf0, "CREATE");
            assertTrue(op != 0xf5, "CREATE2");
            assertTrue(op != 0xff, "SELFDESTRUCT");
            assertTrue(op != 0x4a, "BLOBBASEFEE");
            assertTrue(op != 0x1e, "CLZ");
        }
        assertEq(calls, 1, "exactly one CALL: execute()");
    }
}

contract OwnerReentrant {
    LiroCouncil council;
    CouncilTarget target;
    uint256 public secondId;
    bytes public lastReason;

    function init(LiroCouncil c, CouncilTarget t) external {
        council = c;
        target = t;
    }

    function proposeAttack() external returns (uint256) {
        return council.propose(address(this), abi.encodeCall(this.attack, ()));
    }

    function proposePoke() external returns (uint256 id) {
        id = council.propose(address(target), abi.encodeCall(CouncilTarget.poke, (1)));
        secondId = id;
    }

    function run(uint256 id) external {
        council.execute(id);
    }

    function attack() external {
        try council.execute(secondId) {}
        catch (bytes memory r) {
            lastReason = r;
        }
    }
}

contract BigRevert {
    error Big(bytes data);

    function boom() external pure {
        revert Big(new bytes(4000));
    }
}
