// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {EscrowBase} from "../helpers/EscrowBase.sol";
import {LiroEscrow} from "../../../../src/v2/LiroEscrow.sol";

contract EscrowFuzzTest is EscrowBase {
    /// whatever the price and the share, an arbiter's split pays out exactly the amount: nothing lost, nothing created
    function testFuzz_resolveConservesTheAmount(uint96 price, uint16 bps) public {
        price = uint96(bound(price, NATIVE_FLOOR, 1_000_000 ether));
        bps = uint16(bound(bps, 0, 10_000));
        bytes32 id = _offer(payee, address(0), price, arbiter);
        bytes32 order = _payNative(id, payer, 1);
        _deliver(order);
        vm.prank(payer);
        escrow.dispute(order);
        vm.prank(arbiter);
        escrow.resolve(order, bps);
        uint256 toPayer = (uint256(price) * bps) / 10_000;
        assertEq(escrow.creditOf(address(0), payer), toPayer);
        assertEq(escrow.creditOf(address(0), payee), uint256(price) - toPayer);
        assertEq(escrow.creditOf(address(0), payer) + escrow.creditOf(address(0), payee), price);
    }

    /// with no arbiter the split halves any amount, the spare unit to the payer
    function testFuzz_settleSplitConservesTheAmount(uint96 price) public {
        price = uint96(bound(price, NATIVE_MIN, NATIVE_FLOOR - 1));
        bytes32 id = _offer(payee, address(0), price, address(0));
        bytes32 order = _payNative(id, payer, 1);
        _deliver(order);
        vm.prank(payer);
        escrow.dispute(order);
        _at(clock + DISPUTE);
        escrow.settleSplit(order);
        assertEq(escrow.creditOf(address(0), payee), price / 2);
        assertEq(escrow.creditOf(address(0), payer), price - price / 2);
    }

    /// claiming and disputing never overlap: at every second after delivery exactly one of them is possible
    function testFuzz_claimAndDisputeNeverOverlap(uint24 confirmWindow, uint32 after_) public {
        confirmWindow = uint24(bound(confirmWindow, escrow.MIN_CONFIRM_WINDOW(), escrow.MAX_CONFIRM_WINDOW()));
        after_ = uint32(bound(after_, 0, uint256(confirmWindow) * 2));
        vm.prank(payee);
        bytes32 id = escrow.createOffer(
            bytes32(uint256(1)), address(0), 5 ether, address(0), DELIVER, confirmWindow, DISPUTE, keccak256("t")
        );
        bytes32 order = _payNative(id, payer, 1);
        _deliver(order);
        _at(clock + after_);
        uint256 snap = vm.snapshotState();
        bool canDispute;
        vm.prank(payer);
        try escrow.dispute(order) {
            canDispute = true;
        } catch {}
        vm.revertToState(snap);
        bool canClaim;
        vm.prank(payee);
        try escrow.claim(order) {
            canClaim = true;
        } catch {}
        assertTrue(canDispute != canClaim, "exactly one of the two is possible");
        assertEq(canDispute, after_ < confirmWindow);
    }

    /// delivering and refunding never overlap either, with any delivery window
    function testFuzz_deliverAndRefundNeverOverlap(uint24 deliverWindow, uint32 after_) public {
        deliverWindow = uint24(bound(deliverWindow, escrow.MIN_DELIVER_WINDOW(), escrow.MAX_DELIVER_WINDOW()));
        after_ = uint32(bound(after_, 0, uint256(deliverWindow) * 2));
        vm.prank(payee);
        bytes32 id = escrow.createOffer(
            bytes32(uint256(1)), address(0), 5 ether, address(0), deliverWindow, CONFIRM, DISPUTE, keccak256("t")
        );
        bytes32 order = _payNative(id, payer, 1);
        _at(clock + after_);
        uint256 snap = vm.snapshotState();
        bool canDeliver;
        vm.prank(payee);
        try escrow.markDelivered(order, 0) {
            canDeliver = true;
        } catch {}
        vm.revertToState(snap);
        bool canRefund;
        try escrow.refund(order) {
            canRefund = true;
        } catch {}
        assertTrue(canDeliver != canRefund, "exactly one of the two is possible");
        assertEq(canDeliver, after_ <= deliverWindow);
    }

    /// any amount of any order is paid back to the cent on a refund
    function testFuzz_aRefundReturnsTheWholePrice(uint96 price) public {
        price = uint96(bound(price, NATIVE_MIN, NATIVE_FLOOR - 1));
        bytes32 id = _offer(payee, address(0), price, address(0));
        bytes32 order = _payNative(id, payer, 1);
        _at(clock + DELIVER + 1);
        escrow.refund(order);
        uint256 before_ = payer.balance;
        vm.prank(payer);
        escrow.withdraw(address(0), payer);
        assertEq(payer.balance - before_, price);
        assertEq(address(escrow).balance, 0);
    }

    /// the order id depends on all three of offer, payer and commitment
    function testFuzz_orderIdsDoNotCollide(bytes32 offerId, address a, address b, bytes32 c1, bytes32 c2) public view {
        vm.assume(a != b || c1 != c2);
        assertTrue(escrow.orderIdOf(offerId, a, c1) != escrow.orderIdOf(offerId, b, c2));
    }
}
