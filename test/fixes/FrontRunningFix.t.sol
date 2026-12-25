// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {SecureBounty} from "../../src/fixed/SecureBounty.sol";

contract FrontRunningFixTest is Test {
    string internal constant ANSWER = "ethershield-secret";
    bytes32 internal constant SALT = keccak256("victim-salt");

    SecureBounty public bounty;
    address payable public victim = payable(makeAddr("victim"));
    address payable public searcher = payable(makeAddr("searcher"));

    function setUp() public {
        bounty = new SecureBounty{value: 5 ether}(keccak256(bytes(ANSWER)));
    }

    function _commitment(address who) internal pure returns (bytes32) {
        return keccak256(abi.encode(ANSWER, who, SALT));
    }

    /// @notice The copy-the-calldata attack of FrontRunningExploit.t.sol now fails.
    function test_FrontRunnerCannotCopyReveal() public {
        vm.prank(victim);
        bounty.commit(_commitment(victim));
        vm.roll(block.number + 1);

        // Searcher sees reveal(ANSWER, SALT) in the mempool and replays it first.
        vm.prank(searcher);
        vm.expectRevert(SecureBounty.NoCommitment.selector);
        bounty.reveal(ANSWER, SALT);

        // Victim's tx goes through.
        vm.prank(victim);
        bounty.reveal(ANSWER, SALT);
        assertEq(victim.balance, 5 ether);
        assertEq(searcher.balance, 0);
    }

    /// @notice Even copying the victim's commitment hash is useless: it is bound to msg.sender.
    function test_CopiedCommitmentDoesNotHelp() public {
        vm.prank(victim);
        bounty.commit(_commitment(victim));

        vm.prank(searcher);
        bounty.commit(_commitment(victim)); // copied hash
        vm.roll(block.number + 1);

        vm.prank(searcher);
        vm.expectRevert(SecureBounty.WrongCommitment.selector);
        bounty.reveal(ANSWER, SALT);
    }

    function test_RevealInSameBlockAsCommitIsRejected() public {
        vm.startPrank(victim);
        bounty.commit(_commitment(victim));
        vm.expectRevert(SecureBounty.RevealTooEarly.selector);
        bounty.reveal(ANSWER, SALT);
        vm.stopPrank();
    }

    function test_WrongAnswerIsRejected() public {
        bytes32 c = keccak256(abi.encode("wrong", victim, SALT));
        vm.startPrank(victim);
        bounty.commit(c);
        vm.roll(block.number + 1);
        vm.expectRevert(SecureBounty.WrongAnswer.selector);
        bounty.reveal("wrong", SALT);
        vm.stopPrank();
    }

    function test_CannotSolveTwice() public {
        vm.startPrank(victim);
        bounty.commit(_commitment(victim));
        vm.roll(block.number + 1);
        bounty.reveal(ANSWER, SALT);
        vm.expectRevert(SecureBounty.AlreadySolved.selector);
        bounty.reveal(ANSWER, SALT);
        vm.stopPrank();
    }
}
