// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/// @title SecureVault
/// @notice Fixed version of VulnerableVault.
/// @dev Remediation of the reentrancy: (1) Checks-Effects-Interactions, the
///      balance is zeroed BEFORE the external call, and (2) defence in depth
///      with OpenZeppelin's ReentrancyGuard.
contract SecureVault is ReentrancyGuard {
    mapping(address => uint256) public balances;

    error NoBalance();
    error TransferFailed();

    event Deposited(address indexed account, uint256 amount);
    event Withdrawn(address indexed account, uint256 amount);

    function deposit() external payable {
        balances[msg.sender] += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    function withdraw() external nonReentrant {
        uint256 bal = balances[msg.sender];
        if (bal == 0) revert NoBalance();

        // Effects before interactions
        balances[msg.sender] = 0;

        (bool sent,) = msg.sender.call{value: bal}("");
        if (!sent) revert TransferFailed();

        emit Withdrawn(msg.sender, bal);
    }
}
