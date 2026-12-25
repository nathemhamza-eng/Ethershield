// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract VulnerableToken {
    string public name = "LabToken";
    address public owner;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;

    constructor() {
        owner = msg.sender;
    }

    // VULNERABILITY: Missing access control check
    function mint(address to, uint256 amount) external {
        totalSupply += amount;
        balanceOf[to] += amount;
    }
}
