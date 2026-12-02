// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Deploy} from "../../../script/v2/Deploy.s.sol";

contract DeployScriptTest is Test {
    /// one test, because the environment is shared by the whole process: first without a council, then with one
    function test_deployChecksItself() public {
        vm.setEnv("DEPLOY_COUNCIL", "false");
        Deploy script = new Deploy();
        Deploy.Deployed memory d = script.run();
        assertTrue(d.rooms != address(0) && d.keyStatus != address(0));
        assertEq(d.council, address(0), "no council unless asked");
        assertEq(d.roomsCodeHash, keccak256(d.rooms.code));
        assertEq(d.keyStatusCodeHash, keccak256(d.keyStatus.code));
        assertTrue(d.roomsCodeHash != d.keyStatusCodeHash);

        vm.setEnv("DEPLOY_COUNCIL", "true");
        vm.setEnv(
            "COUNCIL_OWNERS",
            "0x0000000000000000000000000000000000000a01,0x0000000000000000000000000000000000000a02,0x0000000000000000000000000000000000000a03"
        );
        vm.setEnv("COUNCIL_THRESHOLD", "2");
        vm.setEnv("COUNCIL_DELAY", "172800");
        Deploy.Deployed memory c = new Deploy().run();
        assertTrue(c.council != address(0));
        assertEq(c.councilCodeHash, keccak256(c.council.code));
        vm.setEnv("DEPLOY_COUNCIL", "false");
    }
}
