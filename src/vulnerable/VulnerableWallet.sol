// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title VulnerableWallet
/// @notice LAB ONLY. Authenticates the caller with `tx.origin` (SWC-115).
/// @dev Any contract the owner is tricked into calling can forward the call
///      to this wallet and `tx.origin` will still be the owner (phishing).
contract VulnerableWallet {
    address public owner;

    constructor() payable {
        owner = msg.sender;
    }

    receive() external payable {}

    function transferTo(address payable to, uint256 amount) external {
        // VULNERABILITY: tx.origin is the EOA that started the transaction,
        // not the direct caller. It must never be used for authentication.
        require(tx.origin == owner, "Not owner");
        (bool ok,) = to.call{value: amount}("");
        require(ok, "Transfer failed");
    }
}
