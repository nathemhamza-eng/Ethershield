// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/// @title SecureBounty
/// @notice Fixed version of VulnerableBounty using a commit-reveal scheme.
/// @dev Remediation of front-running:
///      1. `commit(keccak256(abi.encode(answer, msg.sender, salt)))` publishes
///         only a hash bound to the sender; nothing useful leaks;
///      2. at least one block later, `reveal(answer, salt)` proves knowledge.
///      A searcher who copies the reveal from the mempool has no commitment
///      registered under HIS address, so the copied transaction reverts.
contract SecureBounty is ReentrancyGuard {
    bytes32 public immutable answerHash;
    bool public solved;

    mapping(address => bytes32) public commitments;
    mapping(address => uint256) public commitBlock;

    error AlreadySolved();
    error NoCommitment();
    error RevealTooEarly();
    error WrongCommitment();
    error WrongAnswer();
    error TransferFailed();

    event Committed(address indexed solver, bytes32 commitment);
    event Solved(address indexed solver, uint256 reward);

    constructor(bytes32 _answerHash) payable {
        answerHash = _answerHash;
    }

    function commit(bytes32 commitment) external {
        commitments[msg.sender] = commitment;
        commitBlock[msg.sender] = block.number;
        emit Committed(msg.sender, commitment);
    }

    function reveal(string calldata answer, bytes32 salt) external nonReentrant {
        if (solved) revert AlreadySolved();
        bytes32 c = commitments[msg.sender];
        if (c == bytes32(0)) revert NoCommitment();
        if (block.number <= commitBlock[msg.sender]) revert RevealTooEarly();
        if (keccak256(abi.encode(answer, msg.sender, salt)) != c) revert WrongCommitment();
        if (keccak256(bytes(answer)) != answerHash) revert WrongAnswer();

        solved = true;
        uint256 reward = address(this).balance;
        (bool ok,) = msg.sender.call{value: reward}("");
        if (!ok) revert TransferFailed();
        emit Solved(msg.sender, reward);
    }
}
