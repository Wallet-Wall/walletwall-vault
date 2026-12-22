// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @notice TEST FIXTURE ONLY. A minimal local ERC-20 with no real token named. Not part of the closure.
contract VerifierRecoveryClosureMockAsset {
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}
