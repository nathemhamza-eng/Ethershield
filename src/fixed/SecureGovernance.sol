// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IVotes} from "@openzeppelin/contracts/governance/utils/IVotes.sol";

/// @title SecureGovernance
/// @notice Fixed version of VulnerableGovernance.
/// @dev Remediations:
///      - voting power is read from a PAST block (`getPastVotes` at the
///        proposal snapshot), so tokens borrowed (flash loan) or bought after
///        the proposal was created have no weight;
///      - one vote per account per proposal;
///      - a proposal threshold, a voting period and a quorum expressed as a
///        share of the snapshot total supply;
///      - `execute` can only run once, after the voting period.
contract SecureGovernance {
    struct Proposal {
        address newAdmin;
        uint48 snapshot; // block whose checkpoints define the voting power
        uint48 deadline; // last block in which votes are accepted
        uint256 yesVotes;
        bool executed;
    }

    IVotes public immutable govToken;
    uint256 public immutable proposalThreshold;
    uint256 public immutable quorumBps; // share of past total supply, in basis points
    uint48 public immutable votingPeriod; // blocks

    address public treasuryTarget;
    uint256 public proposalCount;

    mapping(uint256 => Proposal) public proposals;
    mapping(uint256 => mapping(address => bool)) public hasVoted;

    event ProposalCreated(
        uint256 indexed id, address indexed proposer, address newAdmin, uint48 snapshot, uint48 deadline
    );
    event VoteCast(uint256 indexed id, address indexed voter, uint256 weight);
    event ProposalExecuted(uint256 indexed id, address newAdmin);

    error BelowProposalThreshold();
    error ZeroAddress();
    error UnknownProposal();
    error VotingNotStarted();
    error VotingClosed();
    error VotingStillOpen();
    error AlreadyVoted();
    error NoVotingPower();
    error QuorumNotReached();
    error AlreadyExecuted();

    constructor(address _govToken, uint256 _proposalThreshold, uint256 _quorumBps, uint48 _votingPeriod) {
        govToken = IVotes(_govToken);
        proposalThreshold = _proposalThreshold;
        quorumBps = _quorumBps;
        votingPeriod = _votingPeriod;
    }

    function propose(address newAdmin) external returns (uint256 id) {
        if (newAdmin == address(0)) revert ZeroAddress();
        // Threshold is checked on the previous block: tokens obtained in the
        // current block (flash loan) do not count.
        if (govToken.getPastVotes(msg.sender, block.number - 1) < proposalThreshold) {
            revert BelowProposalThreshold();
        }

        id = ++proposalCount;
        uint48 snapshot = uint48(block.number);
        uint48 deadline = snapshot + votingPeriod;
        proposals[id] = Proposal(newAdmin, snapshot, deadline, 0, false);
        emit ProposalCreated(id, msg.sender, newAdmin, snapshot, deadline);
    }

    function vote(uint256 id) external {
        Proposal storage p = proposals[id];
        if (p.snapshot == 0) revert UnknownProposal();
        if (block.number <= p.snapshot) revert VotingNotStarted();
        if (block.number > p.deadline) revert VotingClosed();
        if (hasVoted[id][msg.sender]) revert AlreadyVoted();

        uint256 weight = govToken.getPastVotes(msg.sender, p.snapshot);
        if (weight == 0) revert NoVotingPower();

        hasVoted[id][msg.sender] = true;
        p.yesVotes += weight;
        emit VoteCast(id, msg.sender, weight);
    }

    function execute(uint256 id) external {
        Proposal storage p = proposals[id];
        if (p.snapshot == 0) revert UnknownProposal();
        if (block.number <= p.deadline) revert VotingStillOpen();
        if (p.executed) revert AlreadyExecuted();

        uint256 quorum = (govToken.getPastTotalSupply(p.snapshot) * quorumBps) / 10_000;
        if (p.yesVotes < quorum || p.yesVotes == 0) revert QuorumNotReached();

        p.executed = true;
        treasuryTarget = p.newAdmin;
        emit ProposalExecuted(id, p.newAdmin);
    }
}
