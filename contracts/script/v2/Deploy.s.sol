// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Script, console2} from "forge-std/Script.sol";
import {LiroRooms} from "../../src/v2/LiroRooms.sol";
import {LiroKeyStatus} from "../../src/v2/LiroKeyStatus.sol";
import {LiroCouncil} from "../../src/v2/LiroCouncil.sol";

/// Deploys the V2 contracts and checks each one by itself. Run only as a SIMULATION unless the deployer account is
/// funded and approved:
///   FOUNDRY_PROFILE=v2 forge script script/v2/Deploy.s.sol          (no flag: simulation, nothing is sent)
/// Deploying for real is done with the signer (it opens the scoped window the chain requires); this script is the
/// reproducible record of what is deployed and which code hash readers must pin. Optional council:
///   DEPLOY_COUNCIL=true COUNCIL_OWNERS=0xA,0xB,0xC COUNCIL_THRESHOLD=2 COUNCIL_DELAY=172800
contract Deploy is Script {
    struct Deployed {
        address rooms;
        address keyStatus;
        address council; // zero unless DEPLOY_COUNCIL=true
        bytes32 roomsCodeHash;
        bytes32 keyStatusCodeHash;
        bytes32 councilCodeHash;
    }

    function run() external returns (Deployed memory d) {
        vm.startBroadcast();
        LiroRooms rooms = new LiroRooms();
        LiroKeyStatus keyStatus = new LiroKeyStatus();
        LiroCouncil council;
        if (vm.envOr("DEPLOY_COUNCIL", false)) {
            council = new LiroCouncil(
                vm.envAddress("COUNCIL_OWNERS", ","),
                vm.envUint("COUNCIL_THRESHOLD"),
                uint64(vm.envUint("COUNCIL_DELAY"))
            );
        }
        vm.stopBroadcast();

        // per-contract read-backs: the code is there, it is the build we expect, and it answers as the right version
        d.rooms = address(rooms);
        d.keyStatus = address(keyStatus);
        d.council = address(council);
        d.roomsCodeHash = _checkCode(d.rooms, "LiroRooms.sol:LiroRooms");
        d.keyStatusCodeHash = _checkCode(d.keyStatus, "LiroKeyStatus.sol:LiroKeyStatus");
        (uint16 major, uint16 minor) = rooms.version();
        require(major == 2 && minor == 0, "LiroRooms version");
        (major, minor) = keyStatus.version();
        require(major == 2 && minor == 0, "LiroKeyStatus version");
        require(rooms.MAX_BATCH_OPS() == 64 && rooms.MAX_LEAVES_PER_CALL() == 256, "LiroRooms limits");
        require(keyStatus.cardsNotBefore(address(this)) == 0, "LiroKeyStatus starts empty");
        if (d.council != address(0)) {
            d.councilCodeHash = _checkCode(d.council, "LiroCouncil.sol:LiroCouncil");
            require(council.threshold() >= 1 && council.ownerCount() >= council.threshold(), "LiroCouncil owners");
        }

        console2.log("chainid", block.chainid);
        console2.log("block", block.number);
        console2.log("LiroRooms", d.rooms);
        console2.logBytes32(d.roomsCodeHash);
        console2.log("LiroKeyStatus", d.keyStatus);
        console2.logBytes32(d.keyStatusCodeHash);
        if (d.council != address(0)) {
            console2.log("LiroCouncil", d.council);
            console2.logBytes32(d.councilCodeHash);
        }
    }

    /// the runtime at `at` equals the runtime of the build in out-v2; returns its hash (the pin readers use)
    function _checkCode(address at, string memory artifact) internal view returns (bytes32 hash) {
        require(at.code.length != 0, "no code deployed");
        hash = keccak256(at.code);
        require(hash == keccak256(vm.getDeployedCode(artifact)), "deployed code differs from the build");
    }
}
