// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {SecureVault} from "../../src/fixed/SecureVault.sol";

/// @dev Same attacker logic as the one that drains VulnerableVault.
contract SecureVaultAttacker {
    SecureVault public vault;

    constructor(SecureVault _vault) {
        vault = _vault;
    }

    function attack() external payable {
        vault.deposit{value: msg.value}();
        vault.withdraw();
    }

    receive() external payable {
        if (address(vault).balance >= 1 ether) {
            vault.withdraw(); // re-entry attempt
        }
    }
}

contract VaultFixTest is Test {
    SecureVault public vault;
    address public victim = makeAddr("victim");
    address public attackerEOA = makeAddr("attacker");

    function setUp() public {
        vault = new SecureVault();
        vm.deal(victim, 10 ether);
        vm.deal(attackerEOA, 1 ether);

        vm.prank(victim);
        vault.deposit{value: 10 ether}();
    }

    /// @notice The exploit that drained the vulnerable vault now fails.
    function test_ReentrancyIsBlocked() public {
        vm.startPrank(attackerEOA);
        SecureVaultAttacker attacker = new SecureVaultAttacker(vault);
        // The re-entrant call reverts, so the attacker's ETH transfer fails and the whole tx reverts.
        vm.expectRevert(SecureVault.TransferFailed.selector);
        attacker.attack{value: 1 ether}();
        vm.stopPrank();

        assertEq(address(vault).balance, 10 ether, "victim funds intact");
        assertEq(vault.balances(victim), 10 ether);
    }

    function test_HonestWithdrawStillWorks() public {
        vm.prank(victim);
        vault.withdraw();

        assertEq(victim.balance, 10 ether);
        assertEq(vault.balances(victim), 0);
        assertEq(address(vault).balance, 0);
    }

    function test_RevertWhen_WithdrawWithoutBalance() public {
        vm.prank(attackerEOA);
        vm.expectRevert(SecureVault.NoBalance.selector);
        vault.withdraw();
    }

    /// @notice Fuzz: a user can never withdraw more than he deposited.
    function testFuzz_DepositWithdrawRoundTrip(uint96 amount) public {
        amount = uint96(bound(amount, 1, 1_000 ether));
        address user = makeAddr("fuzzUser");
        vm.deal(user, amount);

        vm.startPrank(user);
        vault.deposit{value: amount}();
        vault.withdraw();
        vm.stopPrank();

        assertEq(user.balance, amount);
        assertEq(address(vault).balance, 10 ether, "only the victim's deposit remains");
    }
}
