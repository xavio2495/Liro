// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {EscrowBase} from "../escrow/helpers/EscrowBase.sol";
import {LiroEscrow} from "../../../src/v2/LiroEscrow.sol";

/// Transaction-level gas of every call. Run with: forge test --isolate --match-path 'test/v2/escrow/gas/*' -vv
/// (isolate mode makes each top-level call a real transaction: cold slots, real SSTORE pricing, 21k and calldata).
contract EscrowGasTest is EscrowBase {
    function _g(string memory name) internal returns (uint256 g) {
        g = vm.snapshotGasLastCall("escrow", name);
        emit log_named_uint(name, g);
    }

    function _gate(string memory name, uint256 max) internal {
        uint256 g = _g(name);
        assertLe(g, max, string.concat("over its gate: ", name));
    }

    function test_gas_offers() public {
        vm.prank(payee);
        escrow.createOffer(
            bytes32(uint256(1)), address(0), 5 ether, address(0), DELIVER, CONFIRM, DISPUTE, keccak256("t")
        );
        _gate("createOffer (native, no arbiter)", 157_000);
        vm.prank(payee);
        escrow.createOffer(
            bytes32(uint256(2)), address(usdc), 5_000_000, arbiter, DELIVER, CONFIRM, DISPUTE, keccak256("t")
        );
        _g("createOffer (token, arbiter)");
        bytes32 id = escrow.offerIdOf(payee, bytes32(uint256(1)));
        vm.prank(payee);
        escrow.closeOffer(id);
        _g("closeOffer");
    }

    function test_gas_payAndHappyPath() public {
        bytes32 id = _nativeOffer(5 ether);
        vm.prank(payer);
        bytes32 order = escrow.pay{value: 5 ether}(id, _commit(1));
        _gate("pay (native)", 117_000);
        vm.prank(payee);
        escrow.markDelivered(order, keccak256("m"));
        _gate("markDelivered", 40_000);
        vm.prank(payer);
        escrow.confirm(order);
        _gate("confirm", 31_000);
        vm.prank(payee);
        escrow.claim(order);
        _gate("claim (first credit)", 63_000);
        vm.prank(payee);
        escrow.withdraw(address(0), payee);
        _gate("withdraw (native)", 37_000);
    }

    function test_gas_token() public {
        bytes32 id = _tokenOffer(5_000_000);
        vm.prank(payer);
        escrow.pay(id, _commit(1));
        _gate("pay (token)", 159_000);
        bytes32 order = escrow.orderIdOf(id, payer, _commit(1));
        _deliver(order);
        vm.prank(payer);
        escrow.confirm(order);
        vm.prank(payee);
        escrow.claim(order);
        vm.prank(payee);
        escrow.withdraw(address(usdc), payee);
        _g("withdraw (token)");
    }

    function test_gas_secondCreditIsCheaper() public {
        bytes32 id = _nativeOffer(5 ether);
        for (uint256 i = 1; i <= 2; ++i) {
            bytes32 order = _payNative(id, payer, i);
            _deliver(order);
            vm.prank(payer);
            escrow.confirm(order);
            vm.prank(payee);
            escrow.claim(order);
            _g(i == 1 ? "claim (first credit, again)" : "claim (credit slot already set)");
        }
    }

    function test_gas_refundDeclineDispute() public {
        bytes32 id = _nativeOffer(5 ether);
        bytes32 a = _payNative(id, payer, 1);
        _at(clock + DELIVER + 1);
        escrow.refund(a);
        _gate("refund", 61_000);
        bytes32 b = _payNative(id, payer, 2);
        vm.prank(payee);
        escrow.decline(b);
        _g("decline");
        bytes32 c = _payNative(id, payer, 3);
        _deliver(c);
        vm.prank(payer);
        escrow.dispute(c);
        _gate("dispute", 39_000);
        _at(clock + DISPUTE);
        escrow.settleSplit(c);
        _gate("settleSplit", 69_000);
    }

    function test_gas_resolve() public {
        bytes32 id = _offer(payee, address(0), 20 ether, arbiter);
        bytes32 order = _payNative(id, payer, 1);
        _deliver(order);
        vm.prank(payer);
        escrow.dispute(order);
        vm.prank(arbiter);
        escrow.resolve(order, 4_000);
        _gate("resolve", 90_000);
    }

    function test_gas_tokenList() public {
        vm.prank(tokenAdmin);
        escrow.proposeToken(makeAddr("t"), 1, 10);
        _g("proposeToken");
        _at(clock + TOKEN_DELAY);
        escrow.activateToken(makeAddr("t"));
        _g("activateToken");
    }
}
