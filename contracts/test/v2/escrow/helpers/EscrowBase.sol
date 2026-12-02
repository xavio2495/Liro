// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {LiroEscrow} from "../../../../src/v2/LiroEscrow.sol";
import {MockToken} from "./Mocks.sol";

/// Shared setup for the escrow tests: one escrow, a token list managed by `tokenAdmin` with a two-day delay,
/// native QOR and a six-decimal token accepted, and actors for every role.
abstract contract EscrowBase is Test {
    LiroEscrow internal escrow;
    MockToken internal usdc;

    address internal tokenAdmin = makeAddr("tokenAdmin");
    address internal payee = makeAddr("payee");
    address internal payee2 = makeAddr("payee2");
    address internal arbiter = makeAddr("arbiter");
    address internal payer = makeAddr("payer");
    address internal payer2 = makeAddr("payer2");
    address internal keeper = makeAddr("keeper");
    address internal stranger = makeAddr("stranger");

    uint64 internal constant TOKEN_DELAY = 2 days;
    uint96 internal constant NATIVE_MIN = 1_000;
    uint96 internal constant NATIVE_FLOOR = 10 ether; // from here an arbiter is required
    uint96 internal constant TOKEN_MIN = 1_000_000; // 1 token
    uint96 internal constant TOKEN_FLOOR = 500_000_000; // 500 tokens

    uint24 internal constant DELIVER = 1 days;
    uint24 internal constant CONFIRM = 2 days;
    uint24 internal constant DISPUTE = 7 days;

    uint256 internal saltCounter;
    uint256 internal clock = 1_800_000_000;

    function setUp() public virtual {
        _at(clock);
        escrow = new LiroEscrow(tokenAdmin, TOKEN_DELAY, 1, NATIVE_MIN, NATIVE_FLOOR);
        usdc = new MockToken();
        _allow(address(usdc), TOKEN_MIN, TOKEN_FLOOR);
        vm.deal(payer, 1_000_000 ether);
        vm.deal(payer2, 1_000_000 ether);
        usdc.mint(payer, 1_000_000_000_000);
        usdc.mint(payer2, 1_000_000_000_000);
        vm.prank(payer);
        usdc.approve(address(escrow), type(uint256).max);
        vm.prank(payer2);
        usdc.approve(address(escrow), type(uint256).max);
    }

    /// via-IR may reuse a block.timestamp read across vm.warp, so time is tracked here
    function _at(uint256 t) internal {
        clock = t;
        vm.warp(t);
    }

    function _allow(address token, uint96 minPrice, uint96 floor) internal {
        vm.prank(tokenAdmin);
        escrow.proposeToken(token, minPrice, floor);
        _at(clock + TOKEN_DELAY);
        escrow.activateToken(token);
    }

    function _offer(address who, address token, uint96 price, address arb) internal returns (bytes32 id) {
        vm.prank(who);
        id = escrow.createOffer(
            bytes32(++saltCounter), token, price, arb, DELIVER, CONFIRM, DISPUTE, keccak256("listing")
        );
    }

    function _nativeOffer(uint96 price) internal returns (bytes32) {
        return _offer(payee, address(0), price, address(0));
    }

    function _tokenOffer(uint96 price) internal returns (bytes32) {
        return _offer(payee, address(usdc), price, address(0));
    }

    function _commit(uint256 n) internal pure returns (bytes32) {
        return keccak256(abi.encode("req", n));
    }

    function _payNative(bytes32 offerId, address from, uint256 n) internal returns (bytes32 orderId) {
        uint96 price = escrow.offer(offerId).price;
        vm.prank(from);
        orderId = escrow.pay{value: price}(offerId, _commit(n));
    }

    function _payToken(bytes32 offerId, address from, uint256 n) internal returns (bytes32 orderId) {
        vm.prank(from);
        orderId = escrow.pay(offerId, _commit(n));
    }

    function _deliver(bytes32 orderId) internal {
        vm.prank(payee);
        escrow.markDelivered(orderId, keccak256("manifest"));
    }

    function _state(bytes32 orderId) internal view returns (LiroEscrow.State s) {
        (LiroEscrow.Order memory od,) = escrow.order(orderId);
        return od.state;
    }

    function _order(bytes32 orderId) internal view returns (LiroEscrow.Order memory od) {
        (od,) = escrow.order(orderId);
    }
}
