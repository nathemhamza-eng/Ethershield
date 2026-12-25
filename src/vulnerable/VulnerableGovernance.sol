// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IVoteToken {
    function balanceOf(address account) external view returns (uint256);
}

contract VulnerableGovernance {
    IVoteToken public govToken;
    address public treasuryTarget;
    uint256 public yesVotes;
    bool public executed;

    constructor(address _govToken) {
        govToken = IVoteToken(_govToken);
    }

    // VULNERABILITY: Reads spot balance instead of a past block snapshot
    function vote() external {
        uint256 weight = govToken.balanceOf(msg.sender);
        require(weight > 0, "No voting power");
        yesVotes += weight;
    }

    function execute(address _newAdmin) external {
        require(yesVotes >= 1_000 ether, "Quorum not reached");
        executed = true;
        treasuryTarget = _newAdmin;
    }
}
