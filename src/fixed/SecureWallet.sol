// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";

/// @title SecureWallet
/// @notice Fixed version of VulnerableWallet.
/// @dev Remediation of the tx.origin authentication: access control relies on
///      `msg.sender` through OpenZeppelin's Ownable (`onlyOwner`). A phishing
///      contract now appears as `msg.sender` and is rejected.
contract SecureWallet is Ownable {
    error TransferFailed();
    error ZeroAddress();

    constructor(address initialOwner) payable Ownable(initialOwner) {}

    receive() external payable {}

    function transferTo(address payable to, uint256 amount) external onlyOwner {
        if (to == address(0)) revert ZeroAddress();
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert TransferFailed();
    }
}
