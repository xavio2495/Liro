// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {LiroRooms} from "../../../src/v2/LiroRooms.sol";

/// Static properties of the deployed bytecode (C1, C3).
contract RoomsCodeTest is Test {
    LiroRooms rooms;

    function setUp() public {
        rooms = new LiroRooms();
    }

    function test_runtimeCodeMakesNoExternalCallAndCreatesNothing() public view {
        bytes memory code = address(rooms).code;
        for (uint256 i; i < code.length; ++i) {
            uint8 op = uint8(code[i]);
            if (op >= 0x60 && op <= 0x7f) {
                i += op - 0x5f; // skip PUSH data
                continue;
            }
            assertTrue(op != 0xf1, "CALL");
            assertTrue(op != 0xf2, "CALLCODE");
            assertTrue(op != 0xf4, "DELEGATECALL");
            assertTrue(op != 0xfa, "STATICCALL");
            assertTrue(op != 0xf0, "CREATE");
            assertTrue(op != 0xf5, "CREATE2");
            assertTrue(op != 0xff, "SELFDESTRUCT");
            assertTrue(op != 0x4a, "BLOBBASEFEE (panics the node)");
            assertTrue(op != 0x1e, "CLZ (invalid on the chain)");
        }
    }

    function test_runtimeIsUnderTheBudget() public view {
        assertLt(address(rooms).code.length, 20_000, "runtime budget is 20 KB");
    }

    function test_noEtherAccepted() public {
        (bool ok,) = address(rooms).call{value: 1}("");
        assertFalse(ok);
        (ok,) = address(rooms).call{value: 1}(abi.encodeWithSignature("version()"));
        assertFalse(ok);
        assertEq(address(rooms).balance, 0);
    }
}
