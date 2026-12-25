// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {VulnerableVault} from "../src/vulnerable/VulnerableVault.sol";
import {SecureVault} from "../src/fixed/SecureVault.sol";
import {ReentrancyAttacker, IEtherVault} from "../src/attackers/ReentrancyAttacker.sol";

/// @notice Live demo of PDF §9 on a local Anvil node:
///         PART 1: reentrancy against VulnerableVault drains the victim's 10 ETH.
///         PART 2: the same attack against SecureVault is stopped.
///         PART 3: the victim can still withdraw from SecureVault.
/// @dev    Run with: forge script script/DemoReentrancy.s.sol --rpc-url http://127.0.0.1:8545 --broadcast
///         Anvil dev accounts #1 (victim) and #2 (attacker). Public keys, fictitious ETH.
contract DemoReentrancy is Script {
    uint256 internal constant VICTIM_KEY = 0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d;
    uint256 internal constant ATTACKER_KEY = 0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a;

    function run() external {
        require(block.chainid == 31337, "Local Anvil only");
        address victim = vm.addr(VICTIM_KEY);
        address attackerEOA = vm.addr(ATTACKER_KEY);

        console2.log("=== PART 1: VulnerableVault ===");
        vm.startBroadcast(VICTIM_KEY);
        VulnerableVault vuln = new VulnerableVault();
        vuln.deposit{value: 10 ether}();
        vm.stopBroadcast();
        console2.log("Vault balance before attack (wei):", address(vuln).balance);

        vm.startBroadcast(ATTACKER_KEY);
        ReentrancyAttacker a1 = new ReentrancyAttacker(IEtherVault(address(vuln)));
        a1.attack{value: 1 ether}();
        a1.sweep();
        vm.stopBroadcast();
        console2.log("Vault balance after attack  (wei):", address(vuln).balance);
        console2.log("Attacker EOA balance        (wei):", attackerEOA.balance);

        console2.log("=== PART 2: SecureVault ===");
        vm.startBroadcast(VICTIM_KEY);
        SecureVault secure = new SecureVault();
        secure.deposit{value: 10 ether}();
        vm.stopBroadcast();
        console2.log("Vault balance before attack (wei):", address(secure).balance);

        vm.startBroadcast(ATTACKER_KEY);
        ReentrancyAttacker a2 = new ReentrancyAttacker(IEtherVault(address(secure)));
        vm.stopBroadcast();

        // The attack is executed against the on-chain state but NOT broadcast: a
        // reverting transaction would abort `forge script`. The reverted on-chain
        // transaction itself is shown by scripts/demo.ps1 / demo.sh with `cast send`.
        vm.prank(attackerEOA);
        try a2.attack{value: 1 ether}() {
            console2.log("!!! attack unexpectedly succeeded");
        } catch {
            console2.log("Attack reverted: reentrancy blocked");
        }
        console2.log("Vault balance after attack  (wei):", address(secure).balance);

        console2.log("=== PART 3: honest user can still withdraw ===");
        vm.startBroadcast(VICTIM_KEY);
        secure.withdraw();
        vm.stopBroadcast();
        console2.log("Vault balance after victim withdrawal (wei):", address(secure).balance);
        console2.log("Victim:", victim);
    }
}
