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
        return escrow.createOffer(bytes32("s"), token, price, address(0), 1 hours, 1 days, 1 days, bytes32("t"));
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

    /// ESC-1 (fixed): `removeToken` cancels a pending proposal, so an emergency removal cannot be undone by a stale
    /// proposal when its delay passes.
    function test_aRemovedTokenIsNotSwitchedBackOnByAProposalThatWasAlreadyPending() public {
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
        vm.expectRevert(LiroEscrow.NoProposal.selector);
        escrow.activateToken(tok);
        (allowed,,) = escrow.tokenConfig(tok);
        assertFalse(allowed, "the removal stands");
    }

    // ---------------------------------------------------------------- CEI in pay

    /// ESC-D4 (fixed): `pay` moves the money before it writes the order, so a payer hook sees no order. A payer that is
    /// also the payee cannot decline an order that is not yet funded: its call fails (the mock swallows the failure) and
    /// the order is then funded and open, as any other.
    function test_aPayerHookCannotTouchTheOrderBeforeItIsFunded() public {
        PreHookToken tok = new PreHookToken();
        _allow(address(tok), 1, 1_000_000_000_000);
        SelfDealer sd = new SelfDealer(escrow);
        tok.mint(address(sd), 50_000);
        sd.approveToken(address(tok));
        bytes32 id = sd.offer(address(tok), 10_000);
        tok.arm(address(sd));
        sd.pay(id, _commit(1));
        assertEq(tok.hookTarget(), address(0), "the hook did run (it clears itself when it does)");
        assertEq(uint8(_state(sd.order())), uint8(LiroEscrow.State.Paid), "the hook could not decline it");
        assertEq(escrow.creditOf(address(tok), address(sd)), 0);
        assertEq(tok.balanceOf(address(escrow)), 10_000, "funded");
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
    /// is the confirm window the offer names, and the contract allows at least 24 hours (it was one hour). A payer who
    /// is offline for the whole window still loses the price to `claim`; an offer cannot name a shorter one.
    function test_aPayerWhoIsOfflineForTheConfirmWindowLosesTheOrder() public {
        vm.prank(payee);
        vm.expectRevert(LiroEscrow.BadWindow.selector);
        escrow.createOffer(bytes32("short"), address(0), 5 ether, address(0), 1 days, 1 hours, 1 days, keccak256("l"));
        vm.prank(payee);
        bytes32 id = escrow.createOffer(
            bytes32("short"), address(0), 5 ether, address(0), 1 days, 1 days, 1 days, keccak256("l")
        );
        bytes32 order = _payNative(id, payer, 7);
        _at(clock + 1);
        _deliver(order); // nothing was sealed
        _at(clock + 1 days);
        vm.prank(payer);
        vm.expectRevert(LiroEscrow.TooLate.selector);
        escrow.dispute(order);
        vm.prank(payee);
        escrow.claim(order);
        assertEq(escrow.creditOf(address(0), payee), 5 ether);
        assertEq(escrow.creditOf(address(0), payer), 0);
    }

    // ---------------------------------------------------------------- token that loses its code

    /// ESC-3 (fixed): a token whose code is gone is refused by the transfer wrapper: `withdraw` reverts and the credit
    /// stays, instead of being zeroed with no money moved.
    function test_aTokenWithNoCodeAtWithdrawRevertsAndKeepsTheCredit() public {
        bytes32 id = _tokenOffer(2_000_000);
        bytes32 order = _payToken(id, payer, 1);
        _at(clock + DELIVER + 1);
        escrow.refund(order);
        vm.etch(address(usdc), "");
        vm.prank(payer);
        vm.expectRevert(LiroEscrow.TransferFailed.selector);
        escrow.withdraw(address(usdc), payer);
        assertEq(escrow.creditOf(address(usdc), payer), 2_000_000, "the credit is kept");
    }

    // ---------------------------------------------------------------- helpers

    function _payNativeAs(bytes32 offerId, address from, uint256 n) internal returns (bytes32 orderId) {
        uint96 price = escrow.offer(offerId).price;
        vm.prank(from);
        orderId = escrow.pay{value: price}(offerId, _commit(n));
    }
}
