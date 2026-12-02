// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {LiroEscrow} from "../../../../src/v2/LiroEscrow.sol";

/// A plain ERC-20 that returns true.
contract MockToken {
    string public name = "Mock";
    uint8 public decimals = 6;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external virtual returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external virtual returns (bool) {
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

/// A token whose transfer functions return nothing (USDT style).
contract NoReturnToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external {
        allowance[msg.sender][spender] = amount;
    }

    function transfer(address to, uint256 amount) external {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
    }

    function transferFrom(address from, address to, uint256 amount) external {
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
    }
}

/// A token that returns false instead of reverting.
contract FalseToken is MockToken {
    function transfer(address, uint256) external pure override returns (bool) {
        return false;
    }

    function transferFrom(address, address, uint256) external pure override returns (bool) {
        return false;
    }
}

/// A token that keeps 1% of every transferFrom.
contract FeeToken is MockToken {
    function transferFrom(address from, address to, uint256 amount) external override returns (bool) {
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount - amount / 100;
        return true;
    }
}

/// A token that calls back into the escrow while it moves money (a hook, as ERC-777 does). The call is recorded.
contract HookToken is MockToken {
    address public target;
    bytes public payload;
    bool public hookRan;
    bool public hookSucceeded;

    function arm(address target_, bytes calldata payload_) external {
        target = target_;
        payload = payload_;
        hookRan = false;
    }

    function transferFrom(address from, address to, uint256 amount) external override returns (bool) {
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        if (target != address(0) && !hookRan) {
            hookRan = true;
            (hookSucceeded,) = target.call(payload);
        }
        return true;
    }

    function transfer(address to, uint256 amount) external override returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        if (target != address(0) && !hookRan) {
            hookRan = true;
            (hookSucceeded,) = target.call(payload);
        }
        return true;
    }
}

/// An account whose receive reverts.
contract RevertingReceiver {
    receive() external payable {
        revert("no");
    }

    function call(address target, bytes calldata data) external payable returns (bool ok, bytes memory ret) {
        return target.call{value: msg.value}(data);
    }
}

/// An account that tries to withdraw again when it is paid.
contract ReenteringReceiver {
    LiroEscrow public escrow;
    bool public tried;
    bool public succeeded;
    uint256 public received;

    constructor(LiroEscrow e) {
        escrow = e;
    }

    function call(address target, bytes calldata data) external payable returns (bool ok, bytes memory ret) {
        return target.call{value: msg.value}(data);
    }

    receive() external payable {
        received += msg.value;
        if (!tried) {
            tried = true;
            (succeeded,) = address(escrow).call(abi.encodeCall(LiroEscrow.withdraw, (address(0), address(this))));
        }
    }
}
