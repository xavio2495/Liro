// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {EscrowBase} from "../escrow/helpers/EscrowBase.sol";
import {LiroEscrow} from "../../../src/v2/LiroEscrow.sol";
import {MockToken} from "../escrow/helpers/Mocks.sol";

/// A token that runs the payer's hook BEFORE it moves money (ERC-777 `tokensToSend` does).
contract PreHookToken is MockToken {
    address public hookTarget;

    function arm(address t) external {
        hookTarget = t;
    }

    function transferFrom(address from, address to, uint256 amount) external override returns (bool) {
        address t = hookTarget;
        if (t != address(0)) {
            hookTarget = address(0);
            (bool ok,) = t.call(abi.encodeWithSignature("onSend()"));
            ok;
        }
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

/// Pays its own offer; when its token hook runs mid-`pay` it declines the order that already exists but is not yet funded.
contract SelfDealer {
    LiroEscrow public escrow;
    bytes32 public order;

    constructor(LiroEscrow e) {
        escrow = e;
    }

    function offer(address token, uint96 price) external returns (bytes32) {
        return escrow.createOffer(bytes32("s"), token, price, address(0), 1 hours, 1 hours, 1 days, bytes32("t"));
    }

    function approveToken(address token) external {
        MockToken(token).approve(address(escrow), type(uint256).max);
    }

    function pay(bytes32 offerId, bytes32 commit) external {
        order = escrow.orderIdOf(offerId, address(this), commit);
        escrow.pay(offerId, commit);
    }

    function onSend() external {
        escrow.decline(order);
    }

    function withdraw(address token) external {
        escrow.withdraw(token, address(this));
    }
}

/// dev-tester's audit probes of LiroEscrow. Each test states what it demonstrates. Tests marked GAP pin behaviour that is
/// a finding: flip the assertion when it is fixed.
contract LiroEscrowAuditTest is EscrowBase {
    // ---------------------------------------------------------------- token list

    /// GAP (ESC-1): `removeToken` leaves a pending proposal in place, so once its delay passes anyone can switch the
    /// removed token back on. An emergency removal (a token that was found to be hostile) is undone by a stale proposal.
    function test_GAP_aRemovedTokenIsSwitchedBackOnByAProposalThatWasAlreadyPending() public {
        address tok = address(new MockToken());
        _allow(tok, 1_000, 10_000);
        // the council proposes new limits (a routine change) ...
        vm.prank(tokenAdmin);
        escrow.proposeToken(tok, 2_000, 20_000);
        // ... then finds the token hostile and removes it at once
        vm.prank(tokenAdmin);
        escrow.removeToken(tok);
        (bool allowed,,) = escrow.tokenConfig(tok);
        assertFalse(allowed, "removed");
        _at(clock + TOKEN_DELAY);
        vm.prank(stranger);
        escrow.activateToken(tok); // does not revert
        (allowed,,) = escrow.tokenConfig(tok);
        assertTrue(allowed, "GAP: the removal was undone by anyone, with no council action");
    }

    // ---------------------------------------------------------------- CEI in pay

    /// pay writes the order before the token moves money, so a payer hook sees an order that is not funded yet. A payer
    /// that is also the payee can decline it in that window. The accounting still balances (the delta check then passes
    /// because the money does arrive): nothing is lost, and nothing is paid twice.
    function test_aPayerHookThatDeclinesTheOrderBeforeItIsFundedLeavesTheBooksBalanced() public {
        PreHookToken tok = new PreHookToken();
        _allow(address(tok), 1, 1_000_000_000_000);
        SelfDealer sd = new SelfDealer(escrow);
        tok.mint(address(sd), 50_000);
        sd.approveToken(address(tok));
        bytes32 id = sd.offer(address(tok), 10_000);
        tok.arm(address(sd));
        sd.pay(id, _commit(1));
        // declined mid-pay: the order is closed, credit 10_000 is the payer's, the money did arrive afterwards
        assertEq(uint8(_state(sd.order())), uint8(LiroEscrow.State.Closed));
        assertEq(escrow.creditOf(address(tok), address(sd)), 10_000);
        assertEq(tok.balanceOf(address(escrow)), 10_000, "balance equals credit: conserved");
        sd.withdraw(address(tok));
        assertEq(tok.balanceOf(address(escrow)), 0);
        assertEq(tok.balanceOf(address(sd)), 50_000, "made whole");
    }

    // ---------------------------------------------------------------- economics (stated limits, pinned)

    /// A payer who is also the offer's named arbiter reads the document, disputes and resolves everything back to
    /// themselves: free content. The payee chose that arbiter, so this is a payee's choice, but nothing stops the arbiter
    /// from also being a buyer.
    function test_anArbiterWhoIsAlsoAPayerReadsForFree() public {
        bytes32 id = _offer(payee, address(0), 20 ether, arbiter); // above the floor: an arbiter is required
        vm.deal(arbiter, 100 ether);
        bytes32 order = _payNativeAs(id, arbiter, 1);
        _deliver(order);
        vm.prank(arbiter);
        escrow.dispute(order);
        vm.prank(arbiter);
        escrow.resolve(order, 10_000);
        assertEq(escrow.creditOf(address(0), arbiter), 20 ether, "the arbiter is refunded in full");
        assertEq(escrow.creditOf(address(0), payee), 0);
    }

    /// Below the arbiter floor and with no arbiter, a payer who read the document recovers half by disputing: the
    /// effective price is half for every rational payer. The documented 50/50, pinned so a change is noticed.
    function test_withoutAnArbiterADisputingPayerAlwaysGetsHalfBack() public {
        bytes32 id = _nativeOffer(2 ether);
        bytes32 order = _payNative(id, payer, 1);
        _deliver(order);
        vm.prank(payer);
        escrow.dispute(order);
        _at(clock + DISPUTE);
        escrow.settleSplit(order);
        assertEq(escrow.creditOf(address(0), payer), 1 ether);
        assertEq(escrow.creditOf(address(0), payee), 1 ether);
    }

    /// A payee can mark an order delivered the second after it is paid, with nothing sealed. The payer's only protection
    /// is the confirm window the offer names, and the contract allows one hour. A payer who is offline for that hour
    /// loses the whole price to `claim`.
    function test_aPayerWhoIsOfflineForTheConfirmWindowLosesTheOrder() public {
        vm.prank(payee);
        bytes32 id = escrow.createOffer(
            bytes32("short"), address(0), 5 ether, address(0), 1 days, 1 hours, 1 days, keccak256("l")
        );
        bytes32 order = _payNative(id, payer, 7);
        _at(clock + 1);
        _deliver(order); // nothing was sealed
        _at(clock + 1 hours);
        vm.prank(payer);
        vm.expectRevert(LiroEscrow.TooLate.selector);
        escrow.dispute(order);
        vm.prank(payee);
        escrow.claim(order);
        assertEq(escrow.creditOf(address(0), payee), 5 ether);
        assertEq(escrow.creditOf(address(0), payer), 0);
    }

    // ---------------------------------------------------------------- token that loses its code

    /// Hardening (ESC-3): a token whose code is gone (a call to it succeeds and returns nothing) is treated as a
    /// successful transfer by the no-return-value wrapper: `withdraw` zeroes the credit and no money moves.
    function test_aTokenWithNoCodeAtWithdrawSwallowsTheCredit() public {
        bytes32 id = _tokenOffer(2_000_000);
        bytes32 order = _payToken(id, payer, 1);
        _at(clock + DELIVER + 1);
        escrow.refund(order);
        vm.etch(address(usdc), "");
        vm.prank(payer);
        escrow.withdraw(address(usdc), payer); // does not revert
        assertEq(escrow.creditOf(address(usdc), payer), 0, "the credit is gone");
    }

    // ---------------------------------------------------------------- helpers

    function _payNativeAs(bytes32 offerId, address from, uint256 n) internal returns (bytes32 orderId) {
        uint96 price = escrow.offer(offerId).price;
        vm.prank(from);
        orderId = escrow.pay{value: price}(offerId, _commit(n));
    }
}
