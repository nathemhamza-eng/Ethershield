// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {GovToken} from "../../src/fixed/GovToken.sol";
import {SecureGovernance} from "../../src/fixed/SecureGovernance.sol";
import {FlashLender, IFlashBorrower} from "../mocks/FlashLender.sol";

/// @dev Same flash-loan strategy as against VulnerableGovernance.
contract SecureFlashAttacker is IFlashBorrower {
    FlashLender public immutable lender;
    GovToken public immutable token;
    SecureGovernance public immutable gov;
    uint256 public immutable proposalId;

    constructor(FlashLender _lender, GovToken _token, SecureGovernance _gov, uint256 _id) {
        lender = _lender;
        token = _token;
        gov = _gov;
        proposalId = _id;
    }

    function attack(uint256 amount) external {
        lender.flashLoan(this, amount);
    }

    function onFlashLoan(uint256 amount) external override {
        token.delegate(address(this)); // self-delegate: voting power exists NOW, not at the snapshot
        gov.vote(proposalId);
        token.transfer(address(lender), amount);
    }
}

contract GovernanceFixTest is Test {
    GovToken public token;
    SecureGovernance public gov;
    FlashLender public lender;

    address public whale = makeAddr("whale");
    address public minnow = makeAddr("minnow");
    address public attacker = makeAddr("attacker");

    uint256 constant SUPPLY = 1_000 ether;

    function setUp() public {
        token = new GovToken(address(this));
        // proposal threshold 100 tokens, quorum 40% of snapshot supply, 10-block voting period
        gov = new SecureGovernance(address(token), 100 ether, 4_000, 10);
        lender = new FlashLender(token);

        token.mint(whale, 600 ether);
        token.mint(minnow, 100 ether);
        token.mint(address(lender), 300 ether);

        vm.prank(whale);
        token.delegate(whale);
        vm.prank(minnow);
        token.delegate(minnow);

        vm.roll(block.number + 1); // checkpoints become "past"
    }

    /// @notice The flash-loan hijack of GovernanceExploit.t.sol no longer works.
    function test_FlashLoanVoteHasNoWeight() public {
        vm.prank(whale);
        uint256 id = gov.propose(attacker);

        vm.roll(block.number + 1);
        SecureFlashAttacker flash = new SecureFlashAttacker(lender, token, gov, id);

        vm.expectRevert(SecureGovernance.NoVotingPower.selector);
        flash.attack(300 ether);

        (,,, uint256 yes,) = gov.proposals(id);
        assertEq(yes, 0);
    }

    function test_FlashLoanCannotCreateProposal() public {
        // Attacker flash-borrows then tries to propose in the same block: threshold uses block-1.
        vm.prank(address(lender));
        token.transfer(attacker, 300 ether);
        vm.startPrank(attacker);
        token.delegate(attacker);
        vm.expectRevert(SecureGovernance.BelowProposalThreshold.selector);
        gov.propose(attacker);
        vm.stopPrank();
    }

    function test_LegitimateProposalLifecycle() public {
        vm.prank(whale);
        uint256 id = gov.propose(minnow);

        vm.roll(block.number + 1);
        vm.prank(whale);
        gov.vote(id);

        // Cannot execute while voting is open.
        vm.expectRevert(SecureGovernance.VotingStillOpen.selector);
        gov.execute(id);

        vm.roll(block.number + 11);
        gov.execute(id);
        assertEq(gov.treasuryTarget(), minnow);

        vm.expectRevert(SecureGovernance.AlreadyExecuted.selector);
        gov.execute(id);
    }

    function test_RevertWhen_DoubleVote() public {
        vm.prank(whale);
        uint256 id = gov.propose(minnow);
        vm.roll(block.number + 1);

        vm.startPrank(whale);
        gov.vote(id);
        vm.expectRevert(SecureGovernance.AlreadyVoted.selector);
        gov.vote(id);
        vm.stopPrank();
    }

    function test_RevertWhen_QuorumNotReached() public {
        vm.prank(whale);
        uint256 id = gov.propose(minnow);
        vm.roll(block.number + 1);

        vm.prank(minnow); // 100 < 400 (40% of 1000)
        gov.vote(id);

        vm.roll(block.number + 11);
        vm.expectRevert(SecureGovernance.QuorumNotReached.selector);
        gov.execute(id);
    }

    function test_RevertWhen_VoteInSameBlockAsProposal() public {
        vm.startPrank(whale);
        uint256 id = gov.propose(minnow);
        vm.expectRevert(SecureGovernance.VotingNotStarted.selector);
        gov.vote(id);
        vm.stopPrank();
    }

    function test_RevertWhen_VoteAfterDeadline() public {
        vm.prank(whale);
        uint256 id = gov.propose(minnow);
        vm.roll(block.number + 11);

        vm.prank(whale);
        vm.expectRevert(SecureGovernance.VotingClosed.selector);
        gov.vote(id);
    }

    /// @notice Tokens received AFTER the snapshot never count, whatever the amount.
    function testFuzz_PostSnapshotTokensHaveNoWeight(uint96 amount) public {
        amount = uint96(bound(amount, 1, 1_000_000 ether));
        vm.prank(whale);
        uint256 id = gov.propose(attacker);
        vm.roll(block.number + 1);

        token.mint(attacker, amount);
        vm.startPrank(attacker);
        token.delegate(attacker);
        vm.expectRevert(SecureGovernance.NoVotingPower.selector);
        gov.vote(id);
        vm.stopPrank();
    }
}
