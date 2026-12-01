// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {LiroCouncil} from "../../../src/v2/LiroCouncil.sol";
import {CouncilTarget} from "../helpers/CouncilTargets.sol";

/// Random sequences of every council action by a pool of actors, with a ghost model of what ran.
contract CouncilHandler is Test {
    LiroCouncil public council;
    CouncilTarget public target;
    address[] public actors; // five addresses, some of them owners at any time

    uint256 public pokesRun; // proposals of poke() that executed
    uint256 public executions; // all executed proposals
    uint256 public quorumViolations; // executions with fewer live confirmations than threshold
    uint256 public delayViolations; // executions before createdAt + delay
    uint256 public doubleRuns; // an id executed twice
    uint256 public expiredRuns; // an id executed after its TTL
    mapping(uint256 => bool) public ran;
    mapping(uint256 => bool) public isPoke;

    constructor(LiroCouncil c, CouncilTarget t, address[] memory a) {
        council = c;
        target = t;
        actors = a;
    }

    function _actor(uint256 seed) internal view returns (address) {
        return actors[seed % actors.length];
    }

    function proposePoke(uint256 who, uint256 v) external {
        address a = _actor(who);
        vm.prank(a);
        try council.propose(address(target), abi.encodeCall(CouncilTarget.poke, (v))) returns (uint256 id) {
            isPoke[id] = true;
        } catch {}
    }

    function proposeSelf(uint256 who, uint256 kind, uint256 x, uint256 y) external {
        address a = _actor(who);
        bytes memory data;
        kind = kind % 5;
        if (kind == 0) data = abi.encodeCall(LiroCouncil.addOwner, (_actor(x)));
        else if (kind == 1) data = abi.encodeCall(LiroCouncil.removeOwner, (_actor(x)));
        else if (kind == 2) data = abi.encodeCall(LiroCouncil.swapOwner, (_actor(x), _actor(y)));
        else if (kind == 3) data = abi.encodeCall(LiroCouncil.changeThreshold, (x % 7));
        else data = abi.encodeCall(LiroCouncil.changeDelay, (uint64(x % (2 days))));
        vm.prank(a);
        try council.propose(address(council), data) {} catch {}
    }

    function confirm(uint256 who, uint256 id) external {
        if (council.proposalCount() == 0) return;
        vm.prank(_actor(who));
        try council.confirm(id % council.proposalCount()) {} catch {}
    }

    function revoke(uint256 who, uint256 id) external {
        if (council.proposalCount() == 0) return;
        vm.prank(_actor(who));
        try council.revokeConfirmation(id % council.proposalCount()) {} catch {}
    }

    function cancel(uint256 who, uint256 id) external {
        if (council.proposalCount() == 0) return;
        vm.prank(_actor(who));
        try council.cancel(id % council.proposalCount()) {} catch {}
    }

    function execute(uint256 who, uint256 id) external {
        if (council.proposalCount() == 0) return;
        _tryExecute(who, id % council.proposalCount());
    }

    function _tryExecute(uint256 who, uint256 id) internal {
        uint256 live = council.confirmations(id);
        uint256 k = council.threshold();
        uint256 d = council.delay();
        (,,, uint64 createdAt,,,) = council.getProposal(id);
        uint256 qAt = council.quorumAtOf(id);
        vm.prank(_actor(who));
        try council.execute(id) {
            ++executions;
            if (live < k) ++quorumViolations;
            if (d != 0 && (qAt == 0 || block.timestamp < qAt + d)) ++delayViolations;
            if (block.timestamp > uint256(createdAt) + council.PROPOSAL_TTL()) ++expiredRuns;
            if (ran[id]) ++doubleRuns;
            ran[id] = true;
            if (isPoke[id]) ++pokesRun;
        } catch {}
    }

    /// A directed action so the run reaches executions: propose, gather confirmations (sometimes too few),
    /// wait out the delay (sometimes not), execute. Every rule is still checked at execution time.
    function cycle(uint256 who, uint256 kind, uint256 v, uint256 mode) external {
        address a = _actor(who);
        bytes memory data;
        address to = address(target);
        bool poke = kind % 3 != 0;
        if (poke) {
            data = abi.encodeCall(CouncilTarget.poke, (v));
        } else {
            to = address(council);
            uint256 x = v % 4;
            if (x == 0) data = abi.encodeCall(LiroCouncil.addOwner, (_actor(v >> 8)));
            else if (x == 1) data = abi.encodeCall(LiroCouncil.removeOwner, (_actor(v >> 8)));
            else if (x == 2) data = abi.encodeCall(LiroCouncil.swapOwner, (_actor(v >> 8), _actor(v >> 16)));
            else data = abi.encodeCall(LiroCouncil.changeThreshold, ((v >> 8) % 5 + 1));
        }
        uint256 id;
        vm.prank(a);
        try council.propose(to, data) returns (uint256 nid) {
            id = nid;
            isPoke[id] = poke;
        } catch {
            return;
        }
        uint256 want = council.threshold() - (mode % 4 == 0 ? 1 : 0); // one short in a quarter of the cycles
        for (uint256 i; i < actors.length && council.confirmations(id) < want; ++i) {
            vm.prank(actors[i]);
            try council.confirm(id) {} catch {}
        }
        vm.prank(a);
        try council.queue(id) {} catch {}
        if (mode % 5 != 0) vm.warp(block.timestamp + council.delay());
        _tryExecute(who, id);
    }

    function queue(uint256 who, uint256 id) external {
        if (council.proposalCount() == 0) return;
        vm.prank(_actor(who));
        try council.queue(id % council.proposalCount()) {} catch {}
    }

    function warp(uint256 dt) external {
        // mostly hours, sometimes days, so proposals reach their expiry
        vm.warp(block.timestamp + (dt % 8 == 0 ? (dt >> 8) % 20 days : dt % 6 hours));
    }
}

contract LiroCouncilInvariantTest is Test {
    LiroCouncil council;
    CouncilTarget target;
    CouncilHandler handler;
    address[] actors;

    function setUp() public {
        for (uint256 i; i < 5; ++i) {
            actors.push(address(uint160(0xA000 + i)));
        }
        address[] memory o = new address[](3);
        o[0] = actors[0];
        o[1] = actors[1];
        o[2] = actors[2];
        council = new LiroCouncil(o, 2, 1 hours);
        target = new CouncilTarget();
        handler = new CouncilHandler(council, target, actors);
        targetContract(address(handler));
        bytes4[] memory sel = new bytes4[](9);
        sel[0] = CouncilHandler.proposePoke.selector;
        sel[1] = CouncilHandler.proposeSelf.selector;
        sel[2] = CouncilHandler.confirm.selector;
        sel[3] = CouncilHandler.revoke.selector;
        sel[4] = CouncilHandler.cancel.selector;
        sel[5] = CouncilHandler.execute.selector;
        sel[6] = CouncilHandler.warp.selector;
        sel[7] = CouncilHandler.cycle.selector;
        sel[8] = CouncilHandler.queue.selector;
        targetSelector(FuzzSelector({addr: address(handler), selectors: sel}));
    }

    /// the run is not vacuous: report how much the handler actually executed
    function afterInvariant() public {
        emit log_named_uint("executed proposals", handler.executions());
        emit log_named_uint("poke proposals executed", handler.pokesRun());
    }

    /// C1: no value is ever held
    function invariant_balanceIsZero() public view {
        assertEq(address(council).balance, 0);
    }

    /// 1 <= threshold <= owners <= MAX_OWNERS, always
    function invariant_thresholdReachableAndOwnersBounded() public view {
        uint256 n = council.ownerCount();
        assertGe(council.threshold(), 1);
        assertLe(council.threshold(), n);
        assertLe(n, council.MAX_OWNERS());
        assertLe(council.delay(), council.MAX_DELAY());
    }

    /// the owner array has no duplicates, no zero address, and agrees with isOwner
    function invariant_ownerSetIsConsistent() public view {
        address[] memory o = council.getOwners();
        for (uint256 i; i < o.length; ++i) {
            assertTrue(o[i] != address(0));
            assertTrue(council.isOwner(o[i]));
            for (uint256 j = i + 1; j < o.length; ++j) {
                assertTrue(o[i] != o[j]);
            }
        }
        uint256 flagged;
        for (uint256 i; i < 5; ++i) {
            if (council.isOwner(actors[i])) ++flagged;
        }
        assertEq(flagged, o.length);
    }

    /// nothing runs without a live quorum, before its delay, after its expiry, or twice
    function invariant_executionRules() public view {
        assertEq(handler.quorumViolations(), 0);
        assertEq(handler.delayViolations(), 0);
        assertEq(handler.expiredRuns(), 0);
        assertEq(handler.doubleRuns(), 0);
    }

    /// the target ran exactly as many pokes as executed poke proposals
    function invariant_targetCallsMatchExecutions() public view {
        assertEq(target.calls(), handler.pokesRun());
    }
}
