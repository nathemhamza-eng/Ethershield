// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title VulnerableBounty
/// @notice LAB ONLY. Pays the whole balance to the first account that submits
///         the preimage of `answerHash`.
/// @dev VULNERABILITY (SWC-114, front-running / MEV): the answer travels in
///      clear in the public mempool. A searcher copies it and replays it with
///      a higher gas price so that his transaction is ordered first.
contract VulnerableBounty {
    bytes32 public immutable answerHash;
    bool public solved;

    constructor(bytes32 _answerHash) payable {
        answerHash = _answerHash;
    }

    function solve(string calldata answer) external {
        require(!solved, "Already solved");
        require(keccak256(bytes(answer)) == answerHash, "Wrong answer");
        solved = true;

        (bool ok,) = msg.sender.call{value: address(this).balance}("");
        require(ok, "Transfer failed");
    }
}
