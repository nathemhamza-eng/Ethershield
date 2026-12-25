// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";

/// @title SecureSignatureVault
/// @notice Fixed version of VulnerableSignatureVault.
/// @dev Remediations against signature replay:
///      - EIP-712 typed data with a domain separator (name, version, chainId,
///        verifyingContract): a signature is bound to ONE contract on ONE chain;
///      - a per-recipient nonce, consumed on use: a signature works once;
///      - an expiration timestamp (`deadline`);
///      - OpenZeppelin ECDSA, which rejects malleable (high-s) signatures.
contract SecureSignatureVault is EIP712 {
    bytes32 public constant CLAIM_TYPEHASH =
        keccak256("Claim(address to,uint256 amount,uint256 nonce,uint256 deadline)");

    address public immutable signer;
    mapping(address => uint256) public nonces;

    error SignatureExpired();
    error InvalidSigner();
    error TransferFailed();
    error ZeroAddress();

    event Claimed(address indexed to, uint256 amount, uint256 nonce);

    constructor(address _signer) payable EIP712("SecureSignatureVault", "1") {
        if (_signer == address(0)) revert ZeroAddress();
        signer = _signer;
    }

    receive() external payable {}

    function claim(address payable to, uint256 amount, uint256 deadline, bytes calldata signature) external {
        if (to == address(0)) revert ZeroAddress();
        if (block.timestamp > deadline) revert SignatureExpired();

        uint256 nonce = nonces[to]++; // consumed BEFORE any external call
        bytes32 structHash = keccak256(abi.encode(CLAIM_TYPEHASH, to, amount, nonce, deadline));
        address recovered = ECDSA.recover(_hashTypedDataV4(structHash), signature);
        if (recovered != signer) revert InvalidSigner();

        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert TransferFailed();

        emit Claimed(to, amount, nonce);
    }

    /// @notice Digest the off-chain signer must sign (helper for tests / scripts).
    function claimDigest(address to, uint256 amount, uint256 nonce, uint256 deadline) external view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(CLAIM_TYPEHASH, to, amount, nonce, deadline)));
    }
}
