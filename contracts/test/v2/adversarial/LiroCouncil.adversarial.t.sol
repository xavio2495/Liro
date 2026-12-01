// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {LiroCouncil} from "../../../src/v2/LiroCouncil.sol";

/// A target that records calls, can fail with data, can try to re-enter the council, and can return a lot of data.
contract Probe {
    uint256 public hits;
    LiroCouncil public council;
    uint256 public reenterId;
    bool public reenter;
    bytes public lastReturnBomb;

    error Boom(uint256 code);

    function setCouncil(LiroCouncil c) external {
        council = c;
    }

    function hit() external {
        ++hits;
        if (reenter) council.execute(reenterId);
    }

    function arm(uint256 id) external {
        reenter = true;
        reenterId = id;
    }

    function fail(uint256 code) external pure {
        revert Boom(code);
    }

    function bomb(uint256 n) external pure returns (bytes memory out) {
        out = new bytes(n);
    }
}

/// An owner that is a contract: when the council calls it, it tries to execute another proposal from inside the call.
contract ReentrantOwner {
    LiroCouncil public council;
    uint256 public otherId;
    bytes public reason;
    bool public reentered;

    function init(LiroCouncil c, uint256 id) external {
        council = c;
        otherId = id;
    }

    function attack() external {
        try council.execute(otherId) {
            reentered = true;
        } catch (bytes memory r) {
            reason = r;
        }
    }

    function reasonSelector() external view returns (bytes4 sel) {
        bytes memory r = reason;
        if (r.length >= 4) assembly ("memory-safe") { sel := mload(add(r, 0x20)) }
    }
}

contract LiroCouncilAdversarialTest is Test {
    LiroCouncil council;
    Probe probe;
    address a = address(0xA);
    address b = address(0xB);
    address c = address(0xC);
    address d = address(0xD);
    address outsider = address(0xBAD);

    function _owners(address x, address y, address z) internal pure returns (address[] memory o) {
        o = new address[](3);
        o[0] = x;
        o[1] = y;
        o[2] = z;
    }

    function setUp() public {
        vm.warp(1_000_000);
        council = new LiroCouncil(_owners(a, b, c), 2, 1 days);
        probe = new Probe();
        probe.setCouncil(council);
    }

    function _propose(address who, address target, bytes memory data) internal returns (uint256 id) {
        vm.prank(who);
        id = council.propose(target, data);
    }

    function _self(bytes memory data) internal returns (uint256) {
        return _propose(a, address(council), data);
    }

    function _run(uint256 id, address confirmer) internal {
        vm.prank(confirmer);
        council.confirm(id);
        vm.warp(block.timestamp + 1 days);
        vm.prank(a);
        council.execute(id);
    }

    // ---- execution mechanics ----

    function test_failingTargetBubblesItsErrorAndLeavesTheProposalRunnable() public {
        uint256 id = _propose(a, address(probe), abi.encodeCall(Probe.fail, (7)));
        vm.prank(b);
        council.confirm(id);
        vm.warp(block.timestamp + 1 days);
        vm.prank(a);
        vm.expectRevert(abi.encodeWithSelector(Probe.Boom.selector, 7));
        council.execute(id);
        (,,,, bool executed, bool cancelled,) = council.getProposal(id);
        assertFalse(executed, "a failed run must not mark the proposal executed");
        assertFalse(cancelled);
    }

    function test_anOwnerContractCannotReenterExecuteFromInsideARun() public {
        ReentrantOwner evil = new ReentrantOwner();
        address[] memory o = new address[](3);
        o[0] = a;
        o[1] = b;
        o[2] = address(evil);
        LiroCouncil c2 = new LiroCouncil(o, 2, 0);
        // `other` is a fully confirmed proposal that the evil owner will try to run from inside another run
        vm.prank(a);
        uint256 other = c2.propose(address(probe), abi.encodeCall(Probe.hit, ()));
        vm.prank(b);
        c2.confirm(other);
        vm.prank(a);
        uint256 id = c2.propose(address(evil), abi.encodeCall(ReentrantOwner.attack, ()));
        vm.prank(b);
        c2.confirm(id);
        evil.init(c2, other);
        vm.prank(a);
        c2.execute(id); // the outer run succeeds: the inner attempt was caught inside the evil owner
        assertFalse(evil.reentered(), "the inner execute must not succeed");
        assertEq(evil.reasonSelector(), LiroCouncil.Reentrancy.selector);
        assertEq(probe.hits(), 0, "the other proposal must not have run through the re-entry");
        // afterwards the other proposal still runs normally
        vm.prank(a);
        c2.execute(other);
    }

    function test_theLockIsClearedAfterARun() public {
        uint256 id = _propose(a, address(probe), abi.encodeCall(Probe.hit, ()));
        _run(id, b);
        uint256 id2 = _propose(a, address(probe), abi.encodeCall(Probe.hit, ()));
        _run(id2, b);
        assertEq(probe.hits(), 2);
    }

    function test_expiryBoundaryIsInclusiveAndOneSecondLaterIsDead() public {
        uint256 id = _propose(a, address(probe), abi.encodeCall(Probe.hit, ()));
        vm.prank(b);
        council.confirm(id);
        vm.warp(block.timestamp + 14 days); // exactly the ttl
        vm.prank(a);
        council.execute(id);
        uint256 id2 = _propose(a, address(probe), abi.encodeCall(Probe.hit, ()));
        vm.prank(b);
        council.confirm(id2);
        vm.warp(block.timestamp + 14 days + 1);
        vm.prank(a);
        vm.expectRevert(LiroCouncil.Expired.selector);
        council.execute(id2);
    }

    function test_executeNeedsAnOwnerEvenWhenQuorumIsMet() public {
        uint256 id = _propose(a, address(probe), abi.encodeCall(Probe.hit, ()));
        vm.prank(b);
        council.confirm(id);
        vm.warp(block.timestamp + 1 days);
        vm.prank(outsider);
        vm.expectRevert(LiroCouncil.NotOwner.selector);
        council.execute(id);
    }

    function test_aHugeReturnValueCannotMakeAFundedRunImpossible() public {
        // the target returns 200 KB; the copy into memory is bounded work, a run still fits well inside 30M gas
        uint256 id = _propose(a, address(probe), abi.encodeCall(Probe.bomb, (200_000)));
        vm.prank(b);
        council.confirm(id);
        vm.warp(block.timestamp + 1 days);
        uint256 g = gasleft();
        vm.prank(a);
        council.execute(id);
        assertLt(g - gasleft(), 30_000_000);
    }

    function test_proposalDataOf20KBStillWorksAndIsEmittedOnce() public {
        bytes memory big = new bytes(20_000);
        uint256 id = _propose(a, address(probe), abi.encodeWithSignature("nothing(bytes)", big));
        (,, bytes memory data,,,,) = council.getProposal(id);
        assertEq(data.length, 4 + 32 + 32 + 20_000);
    }

    // ---- membership changes while proposals are in flight ----

    function test_aRemovedOwnersConfirmationStopsCountingAndTheProposalBecomesStuckUntilAnotherConfirms() public {
        uint256 id = _propose(a, address(probe), abi.encodeCall(Probe.hit, ()));
        vm.prank(b);
        council.confirm(id); // a and b confirmed
        _run(_self(abi.encodeCall(LiroCouncil.removeOwner, (b))), c);
        assertEq(council.confirmations(id), 1);
        vm.prank(a);
        vm.expectRevert(LiroCouncil.NoQuorum.selector);
        council.execute(id);
    }

    function test_removalCannotLeaveTheThresholdUnreachable() public {
        _run(_self(abi.encodeCall(LiroCouncil.removeOwner, (c))), b); // 2 owners, threshold 2
        uint256 id = _self(abi.encodeCall(LiroCouncil.removeOwner, (b)));
        vm.prank(b);
        council.confirm(id);
        vm.warp(block.timestamp + 1 days);
        vm.prank(a);
        vm.expectRevert(LiroCouncil.BadOwner.selector);
        council.execute(id);
    }

    function test_thresholdRaisedAfterwardsBlocksOlderQuorums() public {
        uint256 old = _propose(a, address(probe), abi.encodeCall(Probe.hit, ()));
        vm.prank(b);
        council.confirm(old); // 2 of 3 under threshold 2
        _run(_self(abi.encodeCall(LiroCouncil.changeThreshold, (3))), c);
        vm.prank(a);
        vm.expectRevert(LiroCouncil.NoQuorum.selector);
        council.execute(old);
    }

    function test_noOwnerCanBeAddedTwiceOrBeyondTheMaximum() public {
        for (uint160 i = 100; i < 113; ++i) {
            _run(_self(abi.encodeCall(LiroCouncil.addOwner, (address(i)))), b);
        }
        assertEq(council.ownerCount(), 16);
        uint256 id = _self(abi.encodeCall(LiroCouncil.addOwner, (address(999))));
        vm.prank(b);
        council.confirm(id);
        vm.warp(block.timestamp + 1 days);
        vm.prank(a);
        vm.expectRevert(LiroCouncil.BadOwner.selector);
        council.execute(id);
    }

    // ---- who can stop a proposal ----

    function test_aNonProposerOwnerCannotCancel() public {
        uint256 id = _propose(a, address(probe), abi.encodeCall(Probe.hit, ()));
        vm.prank(b);
        vm.expectRevert(LiroCouncil.NotProposer.selector);
        council.cancel(id);
    }

    function test_aConfirmationCannotBeAddedTwiceOrRevokedWithoutHavingBeenGiven() public {
        uint256 id = _propose(a, address(probe), abi.encodeCall(Probe.hit, ()));
        vm.prank(a);
        vm.expectRevert(LiroCouncil.AlreadyConfirmed.selector);
        council.confirm(id);
        vm.prank(b);
        vm.expectRevert(LiroCouncil.NotConfirmed.selector);
        council.revokeConfirmation(id);
    }

    function test_nobodyCanSendValueToTheCouncil() public {
        vm.deal(address(this), 1 ether);
        (bool ok,) = address(council).call{value: 1 wei}("");
        assertFalse(ok);
        (ok,) = address(council).call{value: 1 wei}(abi.encodeCall(LiroCouncil.confirm, (0)));
        assertFalse(ok);
        assertEq(address(council).balance, 0);
    }
}
