// SPDX-License-Identifier: MIT
pragma solidity >=0.4.0;

// Floating pragma, loose checks, unchecked calls, deprecated patterns.
interface AggregatorV1 {
    function latestAnswer() external view returns (int256);
}

contract Exchange {
    AggregatorV1 public priceFeed;
    mapping(address => uint256) public nonces;
    address public owner;

    constructor(address feed) { priceFeed = AggregatorV1(feed); owner = msg.sender; }

    function swap(address router, uint256 amount) external {
        // no deadline, no min-out, unchecked low-level call
        (router).call(abi.encodeWithSignature("swap(uint256)", amount));
    }

    function price() external view returns (int256) {
        return priceFeed.latestAnswer(); // no staleness check
    }

    function redeem(bytes memory sig) external {
        bytes32 h = keccak256(sig);
        address signer = ecrecover(h, 27, 0, 0); // no address(0) check, no nonce
        require(signer == owner);
        payable(msg.sender).transfer(address(this).balance);
    }

    function update(bool flag) external {
        if (flag == true) { owner = msg.sender; } // boolean constant comparison
        uint256 x = block.timestamp % 100;        // block randomness
        x = x / 3 * 2;                            // division before multiply
        uint128 small = uint128(x);               // unsafe downcast
        owner = payable(address(uint160(small)));
    }
}
