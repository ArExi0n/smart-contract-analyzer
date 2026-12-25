// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20 {
    function transfer(address to, uint256 amt) external returns (bool);
    function transferFrom(address from, address to, uint256 amt) external returns (bool);
    function approve(address spender, uint256 amt) external returns (bool);
}

contract Vault {
    mapping(address => uint256) public balances;
    IERC20 public token;

    constructor(address t) { token = t; }

    function deposit(uint256 amt) external {
        token.transferFrom(msg.sender, address(this), amt);
        balances[msg.sender] += amt;
    }

    function withdraw() external {
        uint256 b = balances[msg.sender];
        token.transfer(msg.sender, b);
        balances[msg.sender] = 0;
    }

    function isAdmin() external view returns (bool) {
        return tx.origin == address(this);
    }

    function kill() external {
        selfdestruct(payable(msg.sender));
    }
}
