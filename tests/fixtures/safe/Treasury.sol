// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {ReentrancyGuard} from "./lib/ReentrancyGuard.sol";
import {SafeERC20, IERC20} from "./lib/SafeERC20.sol";

// Deliberately clean reference contract: pinned pragma, checks-effects-interactions,
// SafeERC20, nonReentrant, zero-address checks, guarded admin actions.
contract Treasury is ReentrancyGuard {
    using SafeERC20 for IERC20;

    IERC20 public immutable usdc;
    address public owner;
    mapping(address => uint256) public deposits;

    event Deposited(address indexed who, uint256 amount);
    event Withdrawn(address indexed who, uint256 amount);

    constructor(address usdc_) {
        require(usdc_ != address(0), "zero usdc");
        usdc = IERC20(usdc_);
        owner = msg.sender;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function deposit(uint256 amount) external nonReentrant {
        require(amount > 0, "zero amount");
        usdc.safeTransferFrom(msg.sender, address(this), amount);
        deposits[msg.sender] += amount;
        emit Deposited(msg.sender, amount);
    }

    function withdraw(uint256 amount) external nonReentrant {
        require(deposits[msg.sender] >= amount, "insufficient");
        deposits[msg.sender] -= amount; // CEI: state first
        usdc.safeTransfer(msg.sender, amount);
        emit Withdrawn(msg.sender, amount);
    }

    function rescue(address token, uint256 amount) external onlyOwner {
        require(token != address(0), "zero token");
        IERC20(token).safeTransfer(owner, amount);
    }
}
