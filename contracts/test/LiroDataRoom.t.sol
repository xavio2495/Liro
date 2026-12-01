// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {LiroDataRoom} from "../src/LiroDataRoom.sol";

contract LiroDataRoomTest is Test {
    function test_deploys() public {
        LiroDataRoom room = new LiroDataRoom();
        assertGt(address(room).code.length, 0);
    }
}
