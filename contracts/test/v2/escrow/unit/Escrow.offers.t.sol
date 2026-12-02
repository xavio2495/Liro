// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {EscrowBase} from "../helpers/EscrowBase.sol";
import {LiroEscrow} from "../../../../src/v2/LiroEscrow.sol";
import {MockToken} from "../helpers/Mocks.sol";

/// Offers: creation and its bounds, the arbiter floor, closing, and the token list managed by a council with a delay.
contract EscrowOffersTest is EscrowBase {
    function _create(
        address token,
        uint96 price,
        address arb,
        uint24 deliver,
        uint24 confirm,
        uint24 dispute,
        bytes32 terms
    ) internal returns (bytes32) {
        vm.prank(payee);
        return escrow.createOffer(bytes32(++saltCounter), token, price, arb, deliver, confirm, dispute, terms);
    }

    // ---------------------------------------------------------------- creation

    function test_anOfferStoresItsTermsAndAnnouncesThem() public {
        bytes32 salt = bytes32(uint256(7));
        bytes32 expected = escrow.offerIdOf(payee, salt);
        vm.expectEmit(true, true, false, true, address(escrow));
        emit LiroEscrow.OfferCreated(
            expected, payee, address(0), 5 ether, address(0), DELIVER, CONFIRM, DISPUTE, keccak256("t")
        );
        vm.prank(payee);
        bytes32 id =
            escrow.createOffer(salt, address(0), 5 ether, address(0), DELIVER, CONFIRM, DISPUTE, keccak256("t"));
        assertEq(id, expected);
        LiroEscrow.Offer memory o = escrow.offer(id);
        assertEq(o.payee, payee);
        assertEq(o.token, address(0));
        assertEq(o.price, 5 ether);
        assertEq(o.arbiter, address(0));
        assertEq(o.deliverWindow, DELIVER);
        assertEq(o.confirmWindow, CONFIRM);
        assertEq(o.disputeWindow, DISPUTE);
        assertEq(o.termsHash, keccak256("t"));
        assertTrue(o.open);
        assertEq(escrow.offerCount(), 1);
    }

    function test_theOfferIdBindsTheChainTheContractAndThePayee() public {
        bytes32 salt = bytes32(uint256(1));
        assertEq(escrow.offerIdOf(payee, salt), keccak256(abi.encode(block.chainid, address(escrow), payee, salt)));
        assertTrue(escrow.offerIdOf(payee, salt) != escrow.offerIdOf(payee2, salt), "another payee cannot take the id");
    }

    function test_theSameIdCannotBeUsedTwiceAndNobodyCanSquatAnotherPayeesId() public {
        vm.prank(payee);
        escrow.createOffer(
            bytes32(uint256(9)), address(0), 5 ether, address(0), DELIVER, CONFIRM, DISPUTE, keccak256("a")
        );
        vm.prank(payee);
        vm.expectRevert(LiroEscrow.OfferExists.selector);
        escrow.createOffer(
            bytes32(uint256(9)), address(0), 6 ether, address(0), DELIVER, CONFIRM, DISPUTE, keccak256("b")
        );
        // payee2 using the same salt gets a different id
        vm.prank(payee2);
        bytes32 other = escrow.createOffer(
            bytes32(uint256(9)), address(0), 6 ether, address(0), DELIVER, CONFIRM, DISPUTE, keccak256("b")
        );
        assertEq(escrow.offer(other).payee, payee2);
    }

    function test_priceBounds() public {
        vm.expectRevert(LiroEscrow.BadPrice.selector);
        _create(address(0), 0, address(0), DELIVER, CONFIRM, DISPUTE, keccak256("t"));
        vm.expectRevert(LiroEscrow.BadPrice.selector);
        _create(address(0), NATIVE_MIN - 1, address(0), DELIVER, CONFIRM, DISPUTE, keccak256("t"));
        _create(address(0), NATIVE_MIN, address(0), DELIVER, CONFIRM, DISPUTE, keccak256("t")); // the minimum is allowed
        vm.expectRevert(LiroEscrow.BadPrice.selector);
        _create(address(usdc), TOKEN_MIN - 1, address(0), DELIVER, CONFIRM, DISPUTE, keccak256("t"));
    }

    function test_aNativePriceMustBeAMultipleOfTheQuantum() public {
        LiroEscrow q = new LiroEscrow(tokenAdmin, TOKEN_DELAY, 1e12, NATIVE_MIN, NATIVE_FLOOR);
        vm.prank(payee);
        vm.expectRevert(LiroEscrow.BadPrice.selector);
        q.createOffer(bytes32(uint256(1)), address(0), 5e12 + 1, address(0), DELIVER, CONFIRM, DISPUTE, keccak256("t"));
        vm.prank(payee);
        q.createOffer(bytes32(uint256(2)), address(0), 5e12, address(0), DELIVER, CONFIRM, DISPUTE, keccak256("t"));
    }

    function test_windowBoundsAreInclusiveAndEnforcedOnEveryWindow() public {
        uint24 minD = uint24(escrow.MIN_DELIVER_WINDOW());
        uint24 maxD = uint24(escrow.MAX_DELIVER_WINDOW());
        _create(address(0), 5 ether, address(0), minD, CONFIRM, DISPUTE, keccak256("t"));
        _create(address(0), 5 ether, address(0), maxD, CONFIRM, DISPUTE, keccak256("t"));
        vm.expectRevert(LiroEscrow.BadWindow.selector);
        _create(address(0), 5 ether, address(0), minD - 1, CONFIRM, DISPUTE, keccak256("t"));
        vm.expectRevert(LiroEscrow.BadWindow.selector);
        _create(address(0), 5 ether, address(0), maxD + 1, CONFIRM, DISPUTE, keccak256("t"));

        assertEq(escrow.MIN_CONFIRM_WINDOW(), 1 days, "a payer offline for an hour must not lose the price");
        uint24 minC = uint24(escrow.MIN_CONFIRM_WINDOW());
        uint24 maxC = uint24(escrow.MAX_CONFIRM_WINDOW());
        _create(address(0), 5 ether, address(0), DELIVER, minC, DISPUTE, keccak256("t"));
        _create(address(0), 5 ether, address(0), DELIVER, maxC, DISPUTE, keccak256("t"));
        vm.expectRevert(LiroEscrow.BadWindow.selector);
        _create(address(0), 5 ether, address(0), DELIVER, minC - 1, DISPUTE, keccak256("t"));
        vm.expectRevert(LiroEscrow.BadWindow.selector);
        _create(address(0), 5 ether, address(0), DELIVER, maxC + 1, DISPUTE, keccak256("t"));

        uint24 minX = uint24(escrow.MIN_DISPUTE_WINDOW());
        uint24 maxX = uint24(escrow.MAX_DISPUTE_WINDOW());
        _create(address(0), 5 ether, address(0), DELIVER, CONFIRM, minX, keccak256("t"));
        _create(address(0), 5 ether, address(0), DELIVER, CONFIRM, maxX, keccak256("t"));
        vm.expectRevert(LiroEscrow.BadWindow.selector);
        _create(address(0), 5 ether, address(0), DELIVER, CONFIRM, minX - 1, keccak256("t"));
        vm.expectRevert(LiroEscrow.BadWindow.selector);
        _create(address(0), 5 ether, address(0), DELIVER, CONFIRM, maxX + 1, keccak256("t"));
    }

    function test_anArbiterIsRequiredFromTheFloorUp() public {
        vm.expectRevert(LiroEscrow.ArbiterRequired.selector);
        _create(address(0), NATIVE_FLOOR, address(0), DELIVER, CONFIRM, DISPUTE, keccak256("t"));
        _create(address(0), NATIVE_FLOOR - 1, address(0), DELIVER, CONFIRM, DISPUTE, keccak256("t")); // just below: none needed
        bytes32 id = _create(address(0), NATIVE_FLOOR, arbiter, DELIVER, CONFIRM, DISPUTE, keccak256("t"));
        assertEq(escrow.offer(id).arbiter, arbiter);
        // an arbiter below the floor is also allowed
        _create(address(0), 5 ether, arbiter, DELIVER, CONFIRM, DISPUTE, keccak256("t"));
        // the floor of a token is its own
        vm.expectRevert(LiroEscrow.ArbiterRequired.selector);
        _create(address(usdc), TOKEN_FLOOR, address(0), DELIVER, CONFIRM, DISPUTE, keccak256("t"));
        _create(address(usdc), TOKEN_FLOOR - 1, address(0), DELIVER, CONFIRM, DISPUTE, keccak256("t"));
    }

    function test_thePayeeCannotBeItsOwnArbiter() public {
        vm.expectRevert(LiroEscrow.BadArbiter.selector);
        _create(address(0), 5 ether, payee, DELIVER, CONFIRM, DISPUTE, keccak256("t"));
    }

    function test_anEmptyListingHashAndAnUnlistedTokenAreRefused() public {
        vm.expectRevert(LiroEscrow.EmptyField.selector);
        _create(address(0), 5 ether, address(0), DELIVER, CONFIRM, DISPUTE, bytes32(0));
        MockToken other = new MockToken();
        vm.expectRevert(LiroEscrow.TokenNotAllowed.selector);
        _create(address(other), 5 ether, address(0), DELIVER, CONFIRM, DISPUTE, keccak256("t"));
    }

    function test_theTermsCannotBeChangedAfterwards() public {
        bytes32 id = _nativeOffer(5 ether);
        LiroEscrow.Offer memory before_ = escrow.offer(id);
        // the only function that touches an offer is closeOffer
        vm.prank(payee);
        escrow.closeOffer(id);
        LiroEscrow.Offer memory after_ = escrow.offer(id);
        assertFalse(after_.open);
        assertEq(after_.price, before_.price);
        assertEq(after_.termsHash, before_.termsHash);
        assertEq(after_.arbiter, before_.arbiter);
        assertEq(after_.deliverWindow, before_.deliverWindow);
    }

    // ---------------------------------------------------------------- closing

    function test_onlyThePayeeClosesAnOfferAndOnlyOnce() public {
        bytes32 id = _nativeOffer(5 ether);
        vm.prank(stranger);
        vm.expectRevert(LiroEscrow.NotAuthorized.selector);
        escrow.closeOffer(id);
        vm.prank(payee);
        vm.expectEmit(true, false, false, false, address(escrow));
        emit LiroEscrow.OfferClosed(id);
        escrow.closeOffer(id);
        vm.prank(payee);
        vm.expectRevert(LiroEscrow.BadState.selector);
        escrow.closeOffer(id);
        vm.expectRevert(LiroEscrow.UnknownOffer.selector);
        escrow.closeOffer(bytes32(uint256(1234)));
    }

    function test_aClosedOfferTakesNoNewOrdersButExistingOnesSettle() public {
        bytes32 id = _nativeOffer(5 ether);
        bytes32 order = _payNative(id, payer, 1);
        vm.prank(payee);
        escrow.closeOffer(id);
        vm.prank(payer2);
        vm.expectRevert(LiroEscrow.OfferNotOpen.selector);
        escrow.pay{value: 5 ether}(id, _commit(2));
        _deliver(order);
        vm.prank(payer);
        escrow.confirm(order);
        vm.prank(payee);
        escrow.claim(order);
        assertEq(escrow.creditOf(address(0), payee), 5 ether);
    }

    // ---------------------------------------------------------------- the token list

    function test_aTokenIsActiveOnlyAfterTheDelay() public {
        MockToken t = new MockToken();
        vm.prank(tokenAdmin);
        vm.expectEmit(true, false, false, true, address(escrow));
        emit LiroEscrow.TokenProposed(address(t), 7, 70, uint64(clock + TOKEN_DELAY));
        escrow.proposeToken(address(t), 7, 70);
        (bool allowedBefore,,) = escrow.tokenConfig(address(t));
        assertFalse(allowedBefore);
        vm.expectRevert(LiroEscrow.TooEarly.selector);
        escrow.activateToken(address(t));
        _at(clock + TOKEN_DELAY - 1);
        vm.expectRevert(LiroEscrow.TooEarly.selector);
        escrow.activateToken(address(t));
        _at(clock + 1);
        vm.prank(stranger); // anyone may activate
        escrow.activateToken(address(t));
        (bool allowed, uint96 minPrice, uint96 floor) = escrow.tokenConfig(address(t));
        assertTrue(allowed);
        assertEq(minPrice, 7);
        assertEq(floor, 70);
        vm.expectRevert(LiroEscrow.NoProposal.selector);
        escrow.activateToken(address(t)); // used up
    }

    function test_onlyTheTokenAdminManagesTheList() public {
        MockToken t = new MockToken();
        vm.prank(stranger);
        vm.expectRevert(LiroEscrow.NotAuthorized.selector);
        escrow.proposeToken(address(t), 1, 10);
        vm.prank(payee);
        vm.expectRevert(LiroEscrow.NotAuthorized.selector);
        escrow.removeToken(address(usdc));
        vm.prank(stranger);
        vm.expectRevert(LiroEscrow.NotAuthorized.selector);
        escrow.cancelTokenProposal(address(t));
    }

    function test_aProposalCanBeCancelledAndAFloorOfZeroIsRefused() public {
        MockToken t = new MockToken();
        vm.startPrank(tokenAdmin);
        vm.expectRevert(LiroEscrow.BadPrice.selector);
        escrow.proposeToken(address(t), 1, 0);
        vm.expectRevert(LiroEscrow.NoProposal.selector);
        escrow.cancelTokenProposal(address(t));
        escrow.proposeToken(address(t), 1, 10);
        escrow.cancelTokenProposal(address(t));
        vm.stopPrank();
        _at(clock + TOKEN_DELAY);
        vm.expectRevert(LiroEscrow.NoProposal.selector);
        escrow.activateToken(address(t));
    }

    function test_removingATokenCancelsAPendingProposalSoItCannotBeReactivated() public {
        vm.startPrank(tokenAdmin);
        escrow.proposeToken(address(usdc), 2_000_000, TOKEN_FLOOR); // a routine change, waiting out the delay
        vm.expectEmit(true, false, false, false, address(escrow));
        emit LiroEscrow.TokenProposalCancelled(address(usdc));
        escrow.removeToken(address(usdc)); // the token turns out hostile
        vm.stopPrank();
        (uint64 eta,,) = escrow.tokenProposal(address(usdc));
        assertEq(eta, 0, "no proposal left");
        _at(clock + TOKEN_DELAY + 30 days);
        vm.prank(stranger);
        vm.expectRevert(LiroEscrow.NoProposal.selector);
        escrow.activateToken(address(usdc));
        (bool allowed,,) = escrow.tokenConfig(address(usdc));
        assertFalse(allowed, "only a new proposal, after the delay, brings it back");
        // and the council can still bring it back the normal way
        _allow(address(usdc), TOKEN_MIN, TOKEN_FLOOR);
        (allowed,,) = escrow.tokenConfig(address(usdc));
        assertTrue(allowed);
    }

    function test_removingATokenWithNoProposalEmitsOnlyTheRemoval() public {
        vm.recordLogs();
        vm.prank(tokenAdmin);
        escrow.removeToken(address(usdc));
        assertEq(vm.getRecordedLogs().length, 1);
    }

    function test_aTokenWithNoCodeIsRefusedByTheTransferWrappers() public {
        bytes32 id = _tokenOffer(2_000_000);
        vm.etch(address(usdc), "");
        vm.prank(payer);
        vm.expectRevert(LiroEscrow.TransferFailed.selector);
        escrow.pay(id, _commit(1));
    }

    function test_removingATokenStopsNewOffersAndOrdersButNotOrdersInFlight() public {
        bytes32 id = _tokenOffer(5_000_000);
        bytes32 inFlight = _payToken(id, payer, 1);
        vm.prank(tokenAdmin);
        vm.expectEmit(true, false, false, false, address(escrow));
        emit LiroEscrow.TokenRemoved(address(usdc));
        escrow.removeToken(address(usdc));
        vm.expectRevert(LiroEscrow.TokenNotAllowed.selector);
        _create(address(usdc), 5_000_000, address(0), DELIVER, CONFIRM, DISPUTE, keccak256("t"));
        vm.prank(payer2);
        vm.expectRevert(LiroEscrow.TokenNotAllowed.selector);
        escrow.pay(id, _commit(2));
        // the order already paid settles and is paid out
        _deliver(inFlight);
        vm.prank(payer);
        escrow.confirm(inFlight);
        vm.prank(payee);
        escrow.claim(inFlight);
        vm.prank(payee);
        escrow.withdraw(address(usdc), payee);
        assertEq(usdc.balanceOf(payee), 5_000_000);
        // removing a token that is not accepted is an error
        vm.prank(tokenAdmin);
        vm.expectRevert(LiroEscrow.TokenNotAllowed.selector);
        escrow.removeToken(address(usdc));
    }

    function test_theNativeLimitsAreChangedThroughTheSameDelayedPath() public {
        vm.prank(tokenAdmin);
        escrow.proposeToken(address(0), 5_000, 1 ether);
        // the old limits stay in force until activation
        _create(address(0), NATIVE_MIN, address(0), DELIVER, CONFIRM, DISPUTE, keccak256("t"));
        _at(clock + TOKEN_DELAY);
        escrow.activateToken(address(0));
        vm.expectRevert(LiroEscrow.BadPrice.selector);
        _create(address(0), NATIVE_MIN, address(0), DELIVER, CONFIRM, DISPUTE, keccak256("t"));
        vm.expectRevert(LiroEscrow.ArbiterRequired.selector);
        _create(address(0), 1 ether, address(0), DELIVER, CONFIRM, DISPUTE, keccak256("t"));
    }

    function test_theConstructorRefusesAnEmptyAdminAShortDelayAndAZeroQuantum() public {
        vm.expectRevert(LiroEscrow.BadWindow.selector);
        new LiroEscrow(address(0), TOKEN_DELAY, 1, NATIVE_MIN, NATIVE_FLOOR);
        vm.expectRevert(LiroEscrow.BadWindow.selector);
        new LiroEscrow(tokenAdmin, 59 minutes, 1, NATIVE_MIN, NATIVE_FLOOR);
        vm.expectRevert(LiroEscrow.BadWindow.selector);
        new LiroEscrow(tokenAdmin, TOKEN_DELAY, 0, NATIVE_MIN, NATIVE_FLOOR);
    }
}
