// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {EscrowBase} from "../helpers/EscrowBase.sol";
import {LiroEscrow} from "../../../../src/v2/LiroEscrow.sol";
import {FeeToken, FalseToken, NoReturnToken, RevertingReceiver} from "../helpers/Mocks.sol";

/// The life of an order: pay, deliver, confirm or dispute, claim, refund, decline, resolve, split, withdraw. Every
/// transition is checked for who may do it, in which state, and at the edges of its time window.
contract EscrowOrdersTest is EscrowBase {
    bytes32 offerNative;
    bytes32 offerArbited; // a native offer above the floor, with an arbiter
    bytes32 offerToken;

    function setUp() public override {
        super.setUp();
        offerNative = _nativeOffer(5 ether);
        offerArbited = _offer(payee, address(0), 20 ether, arbiter);
        offerToken = _tokenOffer(5_000_000);
    }

    // ---------------------------------------------------------------- pay

    function test_payingNativeStoresTheOrderAndHoldsTheMoney() public {
        bytes32 expected = escrow.orderIdOf(offerNative, payer, _commit(1));
        vm.expectEmit(true, true, true, true, address(escrow));
        emit LiroEscrow.OrderPaid(expected, offerNative, payer, 5 ether);
        bytes32 id = _payNative(offerNative, payer, 1);
        assertEq(id, expected);
        LiroEscrow.Order memory od = _order(id);
        assertEq(od.payer, payer);
        assertEq(uint8(od.state), uint8(LiroEscrow.State.Paid));
        assertEq(od.amount, 5 ether);
        assertEq(od.paidAt, clock);
        assertEq(od.deliverBy, clock + DELIVER);
        assertEq(od.reqCommit, _commit(1));
        assertEq(address(escrow).balance, 5 ether);
    }

    function test_payingATokenPullsExactlyThePrice() public {
        uint256 before_ = usdc.balanceOf(payer);
        bytes32 id = _payToken(offerToken, payer, 1);
        assertEq(before_ - usdc.balanceOf(payer), 5_000_000);
        assertEq(usdc.balanceOf(address(escrow)), 5_000_000);
        assertEq(_order(id).amount, 5_000_000);
    }

    function test_theWrongValueIsRefused() public {
        vm.prank(payer);
        vm.expectRevert(LiroEscrow.WrongValue.selector);
        escrow.pay{value: 5 ether - 1}(offerNative, _commit(1));
        vm.prank(payer);
        vm.expectRevert(LiroEscrow.WrongValue.selector);
        escrow.pay{value: 5 ether + 1}(offerNative, _commit(1));
        vm.prank(payer);
        vm.expectRevert(LiroEscrow.WrongValue.selector);
        escrow.pay(offerNative, _commit(1));
        // a token offer takes no value
        vm.prank(payer);
        vm.expectRevert(LiroEscrow.ValueNotAllowed.selector);
        escrow.pay{value: 1}(offerToken, _commit(1));
    }

    function test_anUnknownOfferAndAnEmptyCommitmentAreRefused() public {
        vm.prank(payer);
        vm.expectRevert(LiroEscrow.UnknownOffer.selector);
        escrow.pay{value: 5 ether}(bytes32(uint256(99)), _commit(1));
        vm.prank(payer);
        vm.expectRevert(LiroEscrow.EmptyField.selector);
        escrow.pay{value: 5 ether}(offerNative, bytes32(0));
    }

    function test_theSamePayerCannotReuseACommitmentButAnotherPayerMay() public {
        _payNative(offerNative, payer, 1);
        vm.prank(payer);
        vm.expectRevert(LiroEscrow.OrderExists.selector);
        escrow.pay{value: 5 ether}(offerNative, _commit(1));
        // a different payer with the same commitment gets a different order: a copied commitment hijacks nothing,
        // because the member is named only by a request that carries the secret
        bytes32 other = _payNative(offerNative, payer2, 1);
        assertEq(uint8(_state(other)), uint8(LiroEscrow.State.Paid));
        // the same payer with a new commitment is a second order
        _payNative(offerNative, payer, 2);
        assertEq(address(escrow).balance, 15 ether);
    }

    function test_aTokenThatKeepsAFeeIsRefused() public {
        FeeToken fee = new FeeToken();
        _allow(address(fee), 1, 1_000_000_000_000);
        fee.mint(payer, 1_000_000);
        vm.prank(payer);
        fee.approve(address(escrow), type(uint256).max);
        bytes32 id = _offer(payee, address(fee), 10_000, address(0));
        vm.prank(payer);
        vm.expectRevert(LiroEscrow.FeeOnTransfer.selector);
        escrow.pay(id, _commit(1));
    }

    function test_aTokenThatReturnsFalseOrNothingIsHandled() public {
        FalseToken bad = new FalseToken();
        _allow(address(bad), 1, 1_000_000_000_000);
        bytes32 badId = _offer(payee, address(bad), 10_000, address(0));
        vm.prank(payer);
        vm.expectRevert(LiroEscrow.TransferFailed.selector);
        escrow.pay(badId, _commit(1));

        NoReturnToken usdt = new NoReturnToken();
        _allow(address(usdt), 1, 1_000_000_000_000);
        usdt.mint(payer, 1_000_000);
        vm.prank(payer);
        usdt.approve(address(escrow), type(uint256).max);
        bytes32 id = _offer(payee, address(usdt), 10_000, address(0));
        vm.prank(payer);
        bytes32 order = escrow.pay(id, _commit(1));
        assertEq(usdt.balanceOf(address(escrow)), 10_000);
        // and pays out through the same wrapper
        vm.prank(payer);
        // refund path: not delivered
        _at(clock + DELIVER + 1);
        escrow.refund(order);
        vm.prank(payer);
        escrow.withdraw(address(usdt), payer);
        assertEq(usdt.balanceOf(payer), 1_000_000);
    }

    function test_withoutAllowanceTheTokenPayFails() public {
        vm.prank(stranger);
        vm.expectRevert();
        escrow.pay(offerToken, _commit(1));
    }

    // ---------------------------------------------------------------- deliver

    function test_onlyThePayeeMarksDeliveredInsideTheDeadline() public {
        bytes32 id = _payNative(offerNative, payer, 1);
        vm.prank(payer);
        vm.expectRevert(LiroEscrow.NotAuthorized.selector);
        escrow.markDelivered(id, keccak256("m"));
        vm.prank(stranger);
        vm.expectRevert(LiroEscrow.NotAuthorized.selector);
        escrow.markDelivered(id, keccak256("m"));
        _at(clock + DELIVER); // the deadline itself still counts
        vm.expectEmit(true, false, false, true, address(escrow));
        emit LiroEscrow.OrderDelivered(id, keccak256("m"));
        vm.prank(payee);
        escrow.markDelivered(id, keccak256("m"));
        LiroEscrow.Order memory od = _order(id);
        assertEq(uint8(od.state), uint8(LiroEscrow.State.Delivered));
        assertEq(od.deliveredAt, clock);
        vm.prank(payee);
        vm.expectRevert(LiroEscrow.BadState.selector);
        escrow.markDelivered(id, keccak256("m"));
    }

    function test_oneSecondAfterTheDeadlineDeliveryIsTooLate() public {
        bytes32 id = _payNative(offerNative, payer, 1);
        _at(clock + DELIVER + 1);
        vm.prank(payee);
        vm.expectRevert(LiroEscrow.TooLate.selector);
        escrow.markDelivered(id, keccak256("m"));
    }

    function test_anUnknownOrderIsRefusedEverywhere() public {
        bytes32 nope = bytes32(uint256(5));
        vm.startPrank(payee);
        vm.expectRevert(LiroEscrow.UnknownOrder.selector);
        escrow.markDelivered(nope, 0);
        vm.expectRevert(LiroEscrow.UnknownOrder.selector);
        escrow.claim(nope);
        vm.expectRevert(LiroEscrow.UnknownOrder.selector);
        escrow.decline(nope);
        vm.stopPrank();
        vm.expectRevert(LiroEscrow.UnknownOrder.selector);
        escrow.refund(nope);
        vm.expectRevert(LiroEscrow.UnknownOrder.selector);
        escrow.settleSplit(nope);
        vm.expectRevert(LiroEscrow.UnknownOrder.selector);
        escrow.order(nope);
    }

    // ---------------------------------------------------------------- refund and decline

    function test_nobodyIsRefundedUntilAfterTheDeadlineThenAnyoneMayTriggerIt() public {
        bytes32 id = _payNative(offerNative, payer, 1);
        _at(clock + DELIVER); // on the deadline: the payee could still deliver
        vm.expectRevert(LiroEscrow.TooEarly.selector);
        escrow.refund(id);
        _at(clock + 1);
        vm.expectEmit(true, false, false, true, address(escrow));
        emit LiroEscrow.OrderClosed(id, LiroEscrow.Reason.Refunded, 5 ether, 0);
        vm.prank(keeper); // a keeper, not the payer
        escrow.refund(id);
        assertEq(uint8(_state(id)), uint8(LiroEscrow.State.Closed));
        assertEq(escrow.creditOf(address(0), payer), 5 ether);
        assertEq(escrow.creditOf(address(0), payee), 0);
        uint256 before_ = payer.balance;
        vm.prank(payer);
        escrow.withdraw(address(0), payer);
        assertEq(payer.balance - before_, 5 ether);
    }

    function test_aDeliveredOrderCannotBeRefundedAndARefundedOrderCannotBeDelivered() public {
        bytes32 id = _payNative(offerNative, payer, 1);
        _deliver(id);
        _at(clock + DELIVER + 1);
        vm.expectRevert(LiroEscrow.BadState.selector);
        escrow.refund(id);

        bytes32 id2 = _payNative(offerNative, payer, 2);
        _at(clock + DELIVER + 1);
        escrow.refund(id2);
        vm.prank(payee);
        vm.expectRevert(LiroEscrow.BadState.selector);
        escrow.markDelivered(id2, 0);
        vm.expectRevert(LiroEscrow.BadState.selector);
        escrow.refund(id2); // once
    }

    function test_thePayeeCanTurnAnOrderDownAndTheMoneyGoesBack() public {
        bytes32 id = _payNative(offerNative, payer, 1);
        vm.prank(payer);
        vm.expectRevert(LiroEscrow.NotAuthorized.selector);
        escrow.decline(id);
        vm.prank(payee);
        escrow.decline(id);
        assertEq(escrow.creditOf(address(0), payer), 5 ether);
        vm.prank(payee);
        vm.expectRevert(LiroEscrow.BadState.selector);
        escrow.decline(id);
        // not once delivered
        bytes32 id2 = _payNative(offerNative, payer, 2);
        _deliver(id2);
        vm.prank(payee);
        vm.expectRevert(LiroEscrow.BadState.selector);
        escrow.decline(id2);
    }

    // ---------------------------------------------------------------- confirm, claim

    function test_confirmingMakesTheOrderClaimableAtOnce() public {
        bytes32 id = _payNative(offerNative, payer, 1);
        vm.prank(payee);
        vm.expectRevert(LiroEscrow.BadState.selector);
        escrow.claim(id); // not delivered
        _deliver(id);
        vm.prank(payee);
        vm.expectRevert(LiroEscrow.TooEarly.selector);
        escrow.claim(id); // delivered, not confirmed, window open
        vm.prank(payee);
        vm.expectRevert(LiroEscrow.NotAuthorized.selector);
        escrow.confirm(id);
        vm.prank(stranger);
        vm.expectRevert(LiroEscrow.NotAuthorized.selector);
        escrow.confirm(id);
        vm.expectEmit(true, false, false, false, address(escrow));
        emit LiroEscrow.OrderConfirmed(id);
        vm.prank(payer);
        escrow.confirm(id);
        vm.prank(stranger);
        vm.expectRevert(LiroEscrow.NotAuthorized.selector);
        escrow.claim(id);
        vm.expectEmit(true, false, false, true, address(escrow));
        emit LiroEscrow.OrderClosed(id, LiroEscrow.Reason.Claimed, 0, 5 ether);
        vm.prank(payee);
        escrow.claim(id);
        assertEq(escrow.creditOf(address(0), payee), 5 ether);
        assertEq(uint8(_state(id)), uint8(LiroEscrow.State.Closed));
        vm.prank(payee);
        vm.expectRevert(LiroEscrow.BadState.selector);
        escrow.claim(id); // once
        vm.prank(payer);
        vm.expectRevert(LiroEscrow.BadState.selector);
        escrow.confirm(id);
    }

    function test_withoutAConfirmationThePayeeWaitsOutTheWindowExactly() public {
        bytes32 id = _payNative(offerNative, payer, 1);
        _deliver(id);
        uint256 deliveredAt = clock;
        _at(deliveredAt + CONFIRM - 1);
        vm.prank(payee);
        vm.expectRevert(LiroEscrow.TooEarly.selector);
        escrow.claim(id);
        _at(deliveredAt + CONFIRM); // the window is over: the payer can no longer dispute, the payee can claim
        vm.prank(payee);
        escrow.claim(id);
        assertEq(escrow.creditOf(address(0), payee), 5 ether);
    }

    // ---------------------------------------------------------------- dispute, resolve, split

    function test_theDisputeWindowAndTheClaimWindowDoNotOverlap() public {
        bytes32 id = _payNative(offerNative, payer, 1);
        _deliver(id);
        uint256 deliveredAt = clock;
        _at(deliveredAt + CONFIRM - 1); // the last second to dispute
        vm.prank(payer);
        escrow.dispute(id);
        assertEq(uint8(_state(id)), uint8(LiroEscrow.State.Disputed));
        vm.prank(payee);
        vm.expectRevert(LiroEscrow.BadState.selector);
        escrow.claim(id); // a dispute blocks the claim

        bytes32 id2 = _payNative(offerNative, payer, 2);
        _deliver(id2);
        uint256 d2 = clock;
        _at(d2 + CONFIRM); // the first second the payee may claim: too late to dispute
        vm.prank(payer);
        vm.expectRevert(LiroEscrow.TooLate.selector);
        escrow.dispute(id2);
    }

    function test_onlyThePayerDisputesAndOnlyADeliveredOrder() public {
        bytes32 id = _payNative(offerNative, payer, 1);
        vm.prank(payer);
        vm.expectRevert(LiroEscrow.BadState.selector);
        escrow.dispute(id); // nothing delivered yet: it would be refunded
        _deliver(id);
        vm.prank(payee);
        vm.expectRevert(LiroEscrow.NotAuthorized.selector);
        escrow.dispute(id);
        vm.prank(payer);
        escrow.dispute(id);
        vm.prank(payer);
        vm.expectRevert(LiroEscrow.BadState.selector);
        escrow.dispute(id); // once
        vm.prank(payer);
        vm.expectRevert(LiroEscrow.BadState.selector);
        escrow.confirm(id); // a disputed order cannot be confirmed away either
    }

    function _disputed(bytes32 offerId, uint256 n) internal returns (bytes32 id) {
        id = offerId == offerToken ? _payToken(offerId, payer, n) : _payNative(offerId, payer, n);
        _deliver(id);
        vm.prank(payer);
        escrow.dispute(id);
    }

    function test_theArbiterDividesInTheDisputeWindowAndOnlyThen() public {
        bytes32 id = _disputed(offerArbited, 1);
        uint256 disputedAt = clock;
        vm.prank(stranger);
        vm.expectRevert(LiroEscrow.NotAuthorized.selector);
        escrow.resolve(id, 5_000);
        vm.prank(payee);
        vm.expectRevert(LiroEscrow.NotAuthorized.selector);
        escrow.resolve(id, 5_000);
        vm.prank(arbiter);
        vm.expectRevert(LiroEscrow.BadBps.selector);
        escrow.resolve(id, 10_001);
        _at(disputedAt + DISPUTE - 1);
        vm.expectEmit(true, false, false, true, address(escrow));
        emit LiroEscrow.OrderClosed(id, LiroEscrow.Reason.Resolved, 5 ether, 15 ether);
        vm.prank(arbiter);
        escrow.resolve(id, 2_500); // a quarter to the payer
        assertEq(escrow.creditOf(address(0), payer), 5 ether);
        assertEq(escrow.creditOf(address(0), payee), 15 ether);
        vm.prank(arbiter);
        vm.expectRevert(LiroEscrow.BadState.selector);
        escrow.resolve(id, 0); // once
    }

    function test_theArbiterCanGiveAllToEitherSideAndLosesTheRightAtTheEndOfTheWindow() public {
        bytes32 a = _disputed(offerArbited, 1);
        vm.prank(arbiter);
        escrow.resolve(a, 10_000);
        assertEq(escrow.creditOf(address(0), payer), 20 ether);
        bytes32 b = _disputed(offerArbited, 2);
        vm.prank(arbiter);
        escrow.resolve(b, 0);
        assertEq(escrow.creditOf(address(0), payee), 20 ether);
        bytes32 c = _disputed(offerArbited, 3);
        uint256 disputedAt = clock;
        _at(disputedAt + DISPUTE); // the window is over
        vm.prank(arbiter);
        vm.expectRevert(LiroEscrow.TooLate.selector);
        escrow.resolve(c, 5_000);
        escrow.settleSplit(c); // now anyone may split
        assertEq(escrow.creditOf(address(0), payer), 30 ether);
        assertEq(escrow.creditOf(address(0), payee), 30 ether);
    }

    function test_withoutAnArbiterNobodyCanResolveAndTheSplitComesAfterTheWindow() public {
        bytes32 id = _disputed(offerNative, 1);
        uint256 disputedAt = clock;
        vm.prank(arbiter);
        vm.expectRevert(LiroEscrow.NotAuthorized.selector);
        escrow.resolve(id, 5_000);
        vm.prank(address(0));
        vm.expectRevert(LiroEscrow.NotAuthorized.selector);
        escrow.resolve(id, 5_000); // the zero address is not an arbiter
        vm.expectRevert(LiroEscrow.TooEarly.selector);
        escrow.settleSplit(id);
        _at(disputedAt + DISPUTE - 1);
        vm.expectRevert(LiroEscrow.TooEarly.selector);
        escrow.settleSplit(id);
        _at(disputedAt + DISPUTE);
        vm.prank(keeper);
        escrow.settleSplit(id);
        assertEq(escrow.creditOf(address(0), payer), 2.5 ether);
        assertEq(escrow.creditOf(address(0), payee), 2.5 ether);
        vm.expectRevert(LiroEscrow.BadState.selector);
        escrow.settleSplit(id);
    }

    function test_anOddAmountSplitsWithTheSpareUnitToThePayer() public {
        bytes32 id = _offer(payee, address(usdc), 5_000_001, address(0));
        bytes32 order = _payToken(id, payer, 1);
        _deliver(order);
        vm.prank(payer);
        escrow.dispute(order);
        _at(clock + DISPUTE);
        escrow.settleSplit(order);
        assertEq(escrow.creditOf(address(usdc), payer), 2_500_001);
        assertEq(escrow.creditOf(address(usdc), payee), 2_500_000);
    }

    function test_aDisputeCannotBeSettledEarlyByTheSplit() public {
        bytes32 id = _disputed(offerArbited, 1);
        vm.expectRevert(LiroEscrow.TooEarly.selector);
        escrow.settleSplit(id);
    }

    // ---------------------------------------------------------------- withdraw

    function test_withdrawPaysTheWholeCreditOnceToTheChosenAddress() public {
        bytes32 id = _payNative(offerNative, payer, 1);
        _deliver(id);
        vm.prank(payer);
        escrow.confirm(id);
        vm.prank(payee);
        escrow.claim(id);
        vm.prank(stranger);
        vm.expectRevert(LiroEscrow.NothingToWithdraw.selector);
        escrow.withdraw(address(0), stranger);
        vm.prank(payee);
        vm.expectRevert(LiroEscrow.EmptyField.selector);
        escrow.withdraw(address(0), address(0));
        address fresh = makeAddr("fresh payout address");
        vm.expectEmit(true, true, false, true, address(escrow));
        emit LiroEscrow.Withdrawn(address(0), payee, fresh, 5 ether);
        vm.prank(payee);
        escrow.withdraw(address(0), fresh);
        assertEq(fresh.balance, 5 ether);
        assertEq(escrow.creditOf(address(0), payee), 0);
        assertEq(address(escrow).balance, 0);
        vm.prank(payee);
        vm.expectRevert(LiroEscrow.NothingToWithdraw.selector);
        escrow.withdraw(address(0), payee);
    }

    function test_creditsOfDifferentOrdersAddUpAndTokensAreSeparate() public {
        for (uint256 i = 1; i <= 3; ++i) {
            bytes32 id = _payNative(offerNative, payer, i);
            _deliver(id);
            vm.prank(payer);
            escrow.confirm(id);
            vm.prank(payee);
            escrow.claim(id);
        }
        bytes32 t = _payToken(offerToken, payer, 9);
        _deliver(t);
        vm.prank(payer);
        escrow.confirm(t);
        vm.prank(payee);
        escrow.claim(t);
        assertEq(escrow.creditOf(address(0), payee), 15 ether);
        assertEq(escrow.creditOf(address(usdc), payee), 5_000_000);
        vm.prank(payee);
        escrow.withdraw(address(usdc), payee);
        assertEq(escrow.creditOf(address(0), payee), 15 ether, "the other token is untouched");
    }

    function test_anAccountThatCannotReceiveKeepsItsCreditAndCanWithdrawToAnotherAddress() public {
        RevertingReceiver bad = new RevertingReceiver();
        // the offer is created by the account that cannot receive value
        vm.prank(address(bad));
        bytes32 id2 = escrow.createOffer(
            bytes32(uint256(77)), address(0), 5 ether, address(0), DELIVER, CONFIRM, DISPUTE, keccak256("t")
        );
        bytes32 order = _payNative(id2, payer, 1);
        vm.prank(address(bad));
        escrow.markDelivered(order, 0);
        vm.prank(payer);
        escrow.confirm(order);
        vm.prank(address(bad));
        escrow.claim(order);
        // paying it directly fails, and nobody else's money is blocked by it
        vm.prank(address(bad));
        vm.expectRevert(LiroEscrow.TransferFailed.selector);
        escrow.withdraw(address(0), address(bad));
        assertEq(escrow.creditOf(address(0), address(bad)), 5 ether);
        vm.prank(address(bad));
        escrow.withdraw(address(0), stranger);
        assertEq(stranger.balance, 5 ether);
    }
}
