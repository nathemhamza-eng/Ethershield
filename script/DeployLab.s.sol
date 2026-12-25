// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script, console2} from "forge-std/Script.sol";

import {VulnerableVault} from "../src/vulnerable/VulnerableVault.sol";
import {VulnerableToken} from "../src/vulnerable/VulnerableToken.sol";
import {VulnerableGovernance} from "../src/vulnerable/VulnerableGovernance.sol";
import {VulnerableWallet} from "../src/vulnerable/VulnerableWallet.sol";
import {VulnerableSignatureVault} from "../src/vulnerable/VulnerableSignatureVault.sol";
import {VulnerableBounty} from "../src/vulnerable/VulnerableBounty.sol";
import {VulnerableAuction} from "../src/vulnerable/VulnerableAuction.sol";

import {SecureVault} from "../src/fixed/SecureVault.sol";
import {SecureToken} from "../src/fixed/SecureToken.sol";
import {GovToken} from "../src/fixed/GovToken.sol";
import {SecureGovernance} from "../src/fixed/SecureGovernance.sol";
import {SecureWallet} from "../src/fixed/SecureWallet.sol";
import {SecureSignatureVault} from "../src/fixed/SecureSignatureVault.sol";
import {SecureBounty} from "../src/fixed/SecureBounty.sol";
import {SecureAuction} from "../src/fixed/SecureAuction.sol";

/// @notice Deploys every vulnerable contract and its fixed counterpart on a LOCAL
///         Anvil node. Usage (see docs/REPRODUCTION.md):
///           forge script script/DeployLab.s.sol --rpc-url http://127.0.0.1:8545 --broadcast
/// @dev    Uses Anvil's well-known development account #0 by default. These keys are
///         public and hold fictitious ETH: NEVER use a real key (PDF §8).
contract DeployLab is Script {
    // Anvil default account #0 (public, fictitious).
    uint256 internal constant ANVIL_KEY_0 = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;

    function run() external {
        require(block.chainid == 31337, "Lab contracts may only be deployed on a local Anvil chain");
        uint256 pk = vm.envOr("DEPLOYER_KEY", ANVIL_KEY_0);
        address deployer = vm.addr(pk);

        vm.startBroadcast(pk);

        // ---- vulnerable ----
        console2.log("VulnerableVault          ", address(new VulnerableVault()));
        console2.log("VulnerableToken          ", address(new VulnerableToken()));
        console2.log("VulnerableWallet         ", address(new VulnerableWallet{value: 1 ether}()));
        console2.log("VulnerableSignatureVault ", address(new VulnerableSignatureVault{value: 1 ether}(deployer)));
        console2.log(
            "VulnerableBounty         ", address(new VulnerableBounty{value: 1 ether}(keccak256("ethershield")))
        );
        console2.log("VulnerableAuction        ", address(new VulnerableAuction()));

        GovToken govToken = new GovToken(deployer);
        console2.log("GovToken                 ", address(govToken));
        console2.log("VulnerableGovernance     ", address(new VulnerableGovernance(address(govToken))));

        // ---- fixed ----
        console2.log("SecureVault              ", address(new SecureVault()));
        console2.log("SecureToken              ", address(new SecureToken(deployer)));
        console2.log("SecureWallet             ", address(new SecureWallet{value: 1 ether}(deployer)));
        console2.log("SecureSignatureVault     ", address(new SecureSignatureVault{value: 1 ether}(deployer)));
        console2.log("SecureBounty             ", address(new SecureBounty{value: 1 ether}(keccak256("ethershield"))));
        console2.log("SecureAuction            ", address(new SecureAuction()));
        console2.log(
            "SecureGovernance         ", address(new SecureGovernance(address(govToken), 100 ether, 4_000, 10))
        );

        vm.stopBroadcast();
    }
}
