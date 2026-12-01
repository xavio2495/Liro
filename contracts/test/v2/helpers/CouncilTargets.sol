// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {LiroCouncil} from "../../../src/v2/LiroCouncil.sol";

/// A target the council can call.
contract CouncilTarget {
    uint256 public calls;
    uint256 public last;
    address public lastSender;

    error Boom(uint256 code);

    function poke(uint256 v) external {
        ++calls;
        last = v;
        lastSender = msg.sender;
    }

    function fail(uint256 code) external pure {
        revert Boom(code);
    }
}

/// A target that tries to re-enter the council while it runs.
contract ReentrantTarget {
    LiroCouncil public council;
    uint256 public otherId;
    bool public reentered;
    bytes public reason;

    constructor(LiroCouncil c) {
        council = c;
    }

    function setOther(uint256 id) external {
        otherId = id;
    }

    function attack() external {
        // the council is an owner of nothing, so only a lock error or NotOwner can come back
        try council.execute(otherId) {
            reentered = true;
        } catch (bytes memory r) {
            reason = r;
        }
    }
}
