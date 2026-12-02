// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {EscrowBase} from "../helpers/EscrowBase.sol";
import {LiroEscrow} from "../../../../src/v2/LiroEscrow.sol";
import {LiroCouncil} from "../../../../src/v2/LiroCouncil.sol";
import {HookToken, ReenteringReceiver, RevertingReceiver} from "../helpers/Mocks.sol";

/// Hostile tokens, hostile receivers, a council as payee and as token admin, copied commitments, forced value.
contract EscrowAdversarialTest is EscrowBase {
    // ---------------------------------------------------------------- reentrancy

    function test_aTokenThatCallsBackIntoPayCannotOpenASecondOrderOrDoubleCount() public {
        HookToken hook = new HookToken();
        _allow(address(hook), 1, 1_000_000_000_000);
        hook.mint(payer, 1_000_000);
        vm.prank(payer);
        hook.approve(address(escrow), type(uint256).max);
        bytes32 id = _offer(payee, address(hook), 10_000, address(0));
        hook.arm(address(escrow), abi.encodeCall(LiroEscrow.pay, (id, _commit(2))));
        vm.prank(payer);
        bytes32 order = escrow.pay(id, _commit(1));
        assertTrue(hook.hookRan(), "the hook ran");
        assertFalse(hook.hookSucceeded(), "the reentrant call was refused");
        assertEq(hook.balanceOf(address(escrow)), 10_000, "one order's money, no more");
        assertEq(uint8(_state(order)), uint8(LiroEscrow.State.Paid));
        bytes32 second = escrow.orderIdOf(id, address(hook), _commit(2));
        vm.expectRevert(LiroEscrow.UnknownOrder.selector);
        escrow.order(second);
    }

    function test_aTokenThatCallsBackIntoWithdrawCannotWithdrawTwice() public {
        HookToken hook = new HookToken();
        _allow(address(hook), 1, 1_000_000_000_000);
        hook.mint(payer, 1_000_000);
        vm.prank(payer);
        hook.approve(address(escrow), type(uint256).max);
        bytes32 id = _offer(payee, address(hook), 10_000, address(0));
        bytes32 order = _payToken(id, payer, 1);
        _at(clock + DELIVER + 1);
        escrow.refund(order);
        hook.arm(address(escrow), abi.encodeCall(LiroEscrow.withdraw, (address(hook), address(hook))));
        vm.prank(address(hook)); // the hook acts as the payer's account in the callback: it has no credit anyway
        vm.stopPrank();
        vm.prank(payer);
        escrow.withdraw(address(hook), payer);
        assertTrue(hook.hookRan());
        assertFalse(hook.hookSucceeded());
        assertEq(hook.balanceOf(payer), 1_000_000, "paid once");
        assertEq(escrow.creditOf(address(hook), payer), 0);
        assertEq(hook.balanceOf(address(escrow)), 0);
    }

    function test_aReceiverThatWithdrawsAgainWhenPaidGetsPaidOnce() public {
        ReenteringReceiver r = new ReenteringReceiver(escrow);
        // the receiver cannot create an offer through the helper: it does it through its own call
        (bool ok,) = r.call(
            address(escrow),
            abi.encodeCall(
                LiroEscrow.createOffer,
                (bytes32(uint256(5)), address(0), 5 ether, address(0), DELIVER, CONFIRM, DISPUTE, keccak256("t"))
            )
        );
        assertTrue(ok);
        bytes32 id = escrow.offerIdOf(address(r), bytes32(uint256(5)));
        bytes32 order = _payNative(id, payer, 1);
        (ok,) = r.call(address(escrow), abi.encodeCall(LiroEscrow.markDelivered, (order, bytes32(0))));
        assertTrue(ok);
        vm.prank(payer);
        escrow.confirm(order);
        (ok,) = r.call(address(escrow), abi.encodeCall(LiroEscrow.claim, (order)));
        assertTrue(ok);
        (ok,) = r.call(address(escrow), abi.encodeCall(LiroEscrow.withdraw, (address(0), address(r))));
        assertTrue(ok);
        assertTrue(r.tried(), "it tried");
        assertFalse(r.succeeded(), "the second withdrawal was refused");
        assertEq(r.received(), 5 ether, "paid exactly once");
        assertEq(address(escrow).balance, 0, "everything that went in came out");
    }

    // ---------------------------------------------------------------- a council as payee and as token admin

    function _council(address a, address b) internal returns (LiroCouncil c) {
        address[] memory owners = new address[](2);
        owners[0] = a;
        owners[1] = b;
        c = new LiroCouncil(owners, 2, 0);
    }

    function _viaCouncil(LiroCouncil c, address a, address b, address target, bytes memory data) internal {
        vm.prank(a);
        uint256 id = c.propose(target, data);
        vm.prank(b);
        c.confirm(id);
        vm.prank(a);
        c.execute(id);
    }

    function test_aCouncilIsAPayeeThatDeliversAndIsPaidOnlyThroughItsOwnApproval() public {
        address ownerA = makeAddr("council owner A");
        address ownerB = makeAddr("council owner B");
        address cold = makeAddr("cold payout address");
        LiroCouncil c = _council(ownerA, ownerB);
        _viaCouncil(
            c,
            ownerA,
            ownerB,
            address(escrow),
            abi.encodeCall(
                LiroEscrow.createOffer,
                (bytes32(uint256(1)), address(0), 5 ether, address(0), DELIVER, CONFIRM, DISPUTE, keccak256("t"))
            )
        );
        bytes32 id = escrow.offerIdOf(address(c), bytes32(uint256(1)));
        assertEq(escrow.offer(id).payee, address(c));
        bytes32 order = _payNative(id, payer, 1);
        // one owner alone cannot deliver or claim
        vm.prank(ownerA);
        vm.expectRevert(LiroEscrow.NotAuthorized.selector);
        escrow.markDelivered(order, 0);
        _viaCouncil(
            c, ownerA, ownerB, address(escrow), abi.encodeCall(LiroEscrow.markDelivered, (order, bytes32(uint256(1))))
        );
        vm.prank(payer);
        escrow.confirm(order);
        _viaCouncil(c, ownerA, ownerB, address(escrow), abi.encodeCall(LiroEscrow.claim, (order)));
        assertEq(escrow.creditOf(address(0), address(c)), 5 ether);
        // the council has no way to receive value, so it names a payout address
        vm.prank(address(c));
        vm.expectRevert(LiroEscrow.TransferFailed.selector);
        escrow.withdraw(address(0), address(c));
        _viaCouncil(c, ownerA, ownerB, address(escrow), abi.encodeCall(LiroEscrow.withdraw, (address(0), cold)));
        assertEq(cold.balance, 5 ether);
        assertEq(address(c).balance, 0);
    }

    function test_aCouncilAsTokenAdminAddsATokenOnlyAfterTheDelay() public {
        address ownerA = makeAddr("admin council A");
        address ownerB = makeAddr("admin council B");
        LiroCouncil c = _council(ownerA, ownerB);
        LiroEscrow e = new LiroEscrow(address(c), TOKEN_DELAY, 1, NATIVE_MIN, NATIVE_FLOOR);
        _viaCouncil(c, ownerA, ownerB, address(e), abi.encodeCall(LiroEscrow.proposeToken, (address(usdc), 1, 1_000)));
        vm.expectRevert(LiroEscrow.TooEarly.selector);
        e.activateToken(address(usdc));
        _at(clock + TOKEN_DELAY);
        e.activateToken(address(usdc));
        (bool allowed,,) = e.tokenConfig(address(usdc));
        assertTrue(allowed);
        // one owner alone cannot even propose
        vm.prank(ownerA);
        vm.expectRevert(LiroEscrow.NotAuthorized.selector);
        e.proposeToken(makeAddr("t2"), 1, 1_000);
    }

    // ---------------------------------------------------------------- copied commitments, forced value, extremes

    function test_copyingAnotherPayersCommitmentGivesTheAttackerNothingAndTakesNothing() public {
        bytes32 id = _nativeOffer(5 ether);
        bytes32 victim = _payNative(id, payer, 1); // the victim's order, commitment _commit(1)
        vm.prank(payer2);
        bytes32 attacker = escrow.pay{value: 5 ether}(id, _commit(1)); // copied from the public order
        assertTrue(attacker != victim);
        assertEq(_order(victim).payer, payer);
        assertEq(uint8(_state(victim)), uint8(LiroEscrow.State.Paid));
        // the attacker's money is the attacker's: it is refunded if not delivered
        _at(clock + DELIVER + 1);
        escrow.refund(attacker);
        assertEq(escrow.creditOf(address(0), payer2), 5 ether);
        assertEq(escrow.creditOf(address(0), payer), 0);
    }

    function test_valueSentByForceChangesNoCredit() public {
        bytes32 id = _nativeOffer(5 ether);
        bytes32 order = _payNative(id, payer, 1);
        vm.deal(address(escrow), address(escrow).balance + 3 ether); // forced in, as selfdestruct would
        _deliver(order);
        vm.prank(payer);
        escrow.confirm(order);
        vm.prank(payee);
        escrow.claim(order);
        vm.prank(payee);
        escrow.withdraw(address(0), payee);
        assertEq(payee.balance, 5 ether, "only the credit is paid");
        assertEq(address(escrow).balance, 3 ether, "the donation stays, owed to nobody");
    }

    function test_theLargestPriceDoesNotOverflowTheSplit() public {
        uint96 max = type(uint96).max;
        _allow(address(usdc), 1, max); // floor above the largest price: no arbiter needed in this test
        usdc.mint(payer, uint256(max));
        bytes32 id = _offer(payee, address(usdc), max - 1, address(0)); // just under the floor
        bytes32 order = _payToken(id, payer, 1);
        _deliver(order);
        vm.prank(payer);
        escrow.dispute(order);
        _at(clock + DISPUTE);
        escrow.settleSplit(order);
        assertEq(escrow.creditOf(address(usdc), payer) + escrow.creditOf(address(usdc), payee), uint256(max) - 1);
    }

    function test_theTwoPayeesCannotTouchEachOthersOrders() public {
        bytes32 a = _nativeOffer(5 ether);
        bytes32 b = _offer(payee2, address(0), 5 ether, address(0));
        bytes32 orderA = _payNative(a, payer, 1);
        bytes32 orderB = _payNative(b, payer, 2);
        vm.prank(payee2);
        vm.expectRevert(LiroEscrow.NotAuthorized.selector);
        escrow.markDelivered(orderA, 0);
        vm.prank(payee);
        vm.expectRevert(LiroEscrow.NotAuthorized.selector);
        escrow.markDelivered(orderB, 0);
        vm.prank(payee);
        vm.expectRevert(LiroEscrow.NotAuthorized.selector);
        escrow.decline(orderB);
    }

    function test_theArbiterOfOneOfferHasNoPowerOverAnother() public {
        bytes32 withArb = _offer(payee, address(0), 20 ether, arbiter);
        bytes32 withOther = _offer(payee, address(0), 20 ether, makeAddr("another arbiter"));
        bytes32 o1 = _payNative(withArb, payer, 1);
        bytes32 o2 = _payNative(withOther, payer, 2);
        _deliver(o1);
        _deliver(o2);
        vm.prank(payer);
        escrow.dispute(o1);
        vm.prank(payer);
        escrow.dispute(o2);
        vm.prank(arbiter);
        vm.expectRevert(LiroEscrow.NotAuthorized.selector);
        escrow.resolve(o2, 5_000);
        vm.prank(arbiter);
        escrow.resolve(o1, 5_000);
    }

    function test_aReceiverThatRevertsCannotBlockAnybodyElsesPayout() public {
        RevertingReceiver bad = new RevertingReceiver();
        vm.deal(address(bad), 10 ether);
        bytes32 id = _nativeOffer(5 ether);
        bytes32 order = _payNative(id, address(bad), 1);
        _at(clock + DELIVER + 1);
        escrow.refund(order); // the payer is the contract that cannot receive
        bytes32 id2 = _nativeOffer(5 ether);
        bytes32 order2 = _payNative(id2, payer, 3);
        _deliver(order2);
        vm.prank(payer);
        escrow.confirm(order2);
        vm.prank(payee);
        escrow.claim(order2);
        vm.prank(payee);
        escrow.withdraw(address(0), payee); // not affected
        assertEq(payee.balance, 5 ether);
        assertEq(escrow.creditOf(address(0), address(bad)), 5 ether, "its own credit waits for it");
    }
}
