// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

/// @title VulnerableSignatureVault
/// @notice LAB ONLY. Pays out ETH to whoever presents a payment voucher signed
///         by `signer`.
/// @dev VULNERABILITIES (SWC-121 / SWC-117): the signed message contains only
///      (to, amount). There is no nonce, no expiration and no domain
///      separation (chain id / contract address), so a valid signature can be
///      replayed on the same vault, or on any other vault trusting the same
///      signer, until the funds are gone.
contract VulnerableSignatureVault {
    address public immutable signer;

    constructor(address _signer) payable {
        signer = _signer;
    }

    receive() external payable {}

    function claim(address payable to, uint256 amount, bytes calldata signature) external {
        bytes32 digest = MessageHashUtils.toEthSignedMessageHash(keccak256(abi.encodePacked(to, amount)));
        require(ECDSA.recover(digest, signature) == signer, "Bad signature");

        (bool ok,) = to.call{value: amount}("");
        require(ok, "Transfer failed");
    }
}
