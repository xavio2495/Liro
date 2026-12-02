// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Vm} from "forge-std/Test.sol";
import {EscrowBase} from "../helpers/EscrowBase.sol";
import {LiroEscrow} from "../../../../src/v2/LiroEscrow.sol";

/// What the escrow puts on chain, as a test: it knows nothing about rooms, documents, members or keys, and it never
/// publishes the member commitment.
contract EscrowPrivacyTest is EscrowBase {
    string constant ARTIFACT = "./out-v2/LiroEscrow.sol/LiroEscrow.json";

    function _contains(string memory haystack, string memory needle) internal pure returns (bool) {
        bytes memory h = bytes(haystack);
        bytes memory n = bytes(needle);
        if (n.length == 0 || h.length < n.length) return false;
        for (uint256 i; i + n.length <= h.length; ++i) {
            bool same = true;
            for (uint256 j; j < n.length; ++j) {
                if (_lower(h[i + j]) != _lower(n[j])) {
                    same = false;
                    break;
                }
            }
            if (same) return true;
        }
        return false;
    }

    function _lower(bytes1 c) internal pure returns (bytes1) {
        return c >= 0x41 && c <= 0x5A ? bytes1(uint8(c) + 32) : c;
    }

    /// the text of a JSON value between two keys of the artifact (the ABI sits between "abi" and "bytecode")
    function _between(string memory text, string memory from, string memory to) internal pure returns (string memory) {
        bytes memory t = bytes(text);
        uint256 start = _find(t, bytes(from), 0);
        uint256 end = _find(t, bytes(to), start);
        bytes memory out = new bytes(end - start);
        for (uint256 i; i < out.length; ++i) {
            out[i] = t[start + i];
        }
        return string(out);
    }

    function _find(bytes memory h, bytes memory n, uint256 from) internal pure returns (uint256) {
        for (uint256 i = from; i + n.length <= h.length; ++i) {
            bool same = true;
            for (uint256 j; j < n.length; ++j) {
                if (h[i + j] != n[j]) {
                    same = false;
                    break;
                }
            }
            if (same) return i;
        }
        revert("not found");
    }

    /// No function, event or error of the contract names anything about rooms, documents, members, cards or keys.
    function test_theInterfaceHasNoRoomDocumentMemberCardOrKeyInput() public view {
        string memory abiText = _between(vm.readFile(ARTIFACT), '"abi":', '"bytecode":');
        assertGt(bytes(abiText).length, 5_000, "the artifact has the interface");
        assertTrue(_contains(abiText, "termsHash"), "and the opaque inputs are there");
        assertTrue(_contains(abiText, "reqCommit"));
        string[5] memory banned = ["room", "doc", "member", "card", "key"];
        for (uint256 b; b < banned.length; ++b) {
            assertFalse(_contains(abiText, banned[b]), string.concat("the interface mentions: ", banned[b]));
        }
    }

    /// A whole sale, then every log the escrow emitted is one of the documented events, and neither the member
    /// commitment nor anything about the listing but its hash appears in any of them.
    function test_aWholeSaleLeavesNothingAboutTheMemberOrTheDocument() public {
        vm.recordLogs();
        bytes32 offerId = _nativeOffer(5 ether);
        bytes32 reqCommit = _commit(42);
        vm.prank(payer);
        bytes32 order = escrow.pay{value: 5 ether}(offerId, reqCommit);
        _deliver(order);
        vm.prank(payer);
        escrow.confirm(order);
        vm.prank(payee);
        escrow.claim(order);
        vm.prank(payee);
        escrow.withdraw(address(0), payee);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 6, "offer, paid, delivered, confirmed, closed, withdrawn");

        bytes32[6] memory allowed = [
            LiroEscrow.OfferCreated.selector,
            LiroEscrow.OrderPaid.selector,
            LiroEscrow.OrderDelivered.selector,
            LiroEscrow.OrderConfirmed.selector,
            LiroEscrow.OrderClosed.selector,
            LiroEscrow.Withdrawn.selector
        ];
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter != address(escrow)) continue;
            bool known;
            for (uint256 k; k < allowed.length; ++k) {
                if (logs[i].topics[0] == allowed[k]) known = true;
            }
            assertTrue(known, "an event that is not documented");
            for (uint256 t; t < logs[i].topics.length; ++t) {
                assertTrue(logs[i].topics[t] != reqCommit, "the member commitment must never be published");
            }
            assertFalse(_dataHas(logs[i].data, reqCommit), "the member commitment must never be published");
            // the listing hash is published once, by the offer, so a payer can compare it with the listing
            if (logs[i].topics[0] != LiroEscrow.OfferCreated.selector) {
                assertFalse(
                    _dataHas(logs[i].data, keccak256("listing")), "the listing hash only appears in OfferCreated"
                );
            }
        }
    }

    function _dataHas(bytes memory data, bytes32 word) internal pure returns (bool) {
        for (uint256 i; i + 32 <= data.length; i += 32) {
            bytes32 w;
            assembly ("memory-safe") {
                w := mload(add(add(data, 32), i))
            }
            if (w == word) return true;
        }
        return false;
    }

    /// The payment event names the payer's account, the offer and the amount, and nothing else.
    function test_thePaymentEventCarriesOnlyThePayerTheOfferAndTheAmount() public {
        bytes32 offerId = _nativeOffer(5 ether);
        vm.recordLogs();
        bytes32 order = _payNative(offerId, payer, 7);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertEq(logs[0].topics.length, 4, "event, order, offer, payer");
        assertEq(logs[0].topics[1], order);
        assertEq(logs[0].topics[2], offerId);
        assertEq(logs[0].topics[3], bytes32(uint256(uint160(payer))));
        assertEq(logs[0].data.length, 32, "the amount, nothing else");
        assertEq(abi.decode(logs[0].data, (uint96)), 5 ether);
    }

    /// The order id is derived from the offer, the paying account and the commitment: it reveals none of them and lets
    /// nobody who only sees the id learn the member.
    function test_theOrderIdIsAHashOfOfferPayerAndCommitment() public {
        bytes32 offerId = _nativeOffer(5 ether);
        bytes32 order = _payNative(offerId, payer, 7);
        assertEq(order, keccak256(abi.encode(offerId, payer, _commit(7))));
    }

    /// The member's account never reaches the contract: pay from one account, nothing in any call or log names another.
    function test_payingFromAThrowawayAccountLeavesNoOtherAccountOnChain() public {
        address throwaway = makeAddr("throwaway payer");
        vm.deal(throwaway, 10 ether);
        bytes32 offerId = _nativeOffer(5 ether);
        address member = makeAddr("the member's real account");
        vm.recordLogs();
        vm.prank(throwaway);
        escrow.pay{value: 5 ether}(offerId, keccak256(abi.encode("req", member, "secret")));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bytes32 memberWord = bytes32(uint256(uint160(member)));
        for (uint256 i; i < logs.length; ++i) {
            for (uint256 t; t < logs[i].topics.length; ++t) {
                assertTrue(logs[i].topics[t] != memberWord);
            }
            assertFalse(_dataHas(logs[i].data, memberWord));
        }
    }
}
