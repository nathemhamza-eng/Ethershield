// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {SecureAuction} from "../../src/fixed/SecureAuction.sol";

contract SecureGriefingBidder {
    function bid(SecureAuction auction) external payable {
        auction.bid{value: msg.value}();
    }
    // Rejects ETH on purpose.
}

contract DoSFixTest is Test {
    SecureAuction public auction;
    address public alice = makeAddr("alice");
    address public bob = makeAddr("bob");

    function setUp() public {
        auction = new SecureAuction();
        vm.deal(alice, 100 ether);
        vm.deal(bob, 100 ether);
    }

    /// @notice The griefing attack of DoSExploit.t.sol no longer freezes the auction.
    function test_GrieferCannotBlockAuction() public {
        SecureGriefingBidder griefer = new SecureGriefingBidder();
        griefer.bid{value: 1 ether}(auction);

        vm.prank(alice);
        auction.bid{value: 50 ether}(); // does NOT revert

        assertEq(auction.highestBidder(), alice);
        assertEq(auction.pendingReturns(address(griefer)), 1 ether);
    }

    function test_OutbidBidderWithdrawsRefund() public {
        vm.prank(alice);
        auction.bid{value: 1 ether}();
        vm.prank(bob);
        auction.bid{value: 2 ether}();

        assertEq(auction.pendingReturns(alice), 1 ether);
        vm.prank(alice);
        auction.withdrawRefund();
        assertEq(alice.balance, 100 ether);
        assertEq(auction.pendingReturns(alice), 0);
    }

    function test_RevertWhen_BidTooLow() public {
        vm.prank(alice);
        auction.bid{value: 2 ether}();
        vm.prank(bob);
        vm.expectRevert(SecureAuction.BidTooLow.selector);
        auction.bid{value: 2 ether}();
    }

    function test_RevertWhen_NothingToWithdraw() public {
        vm.prank(alice);
        vm.expectRevert(SecureAuction.NothingToWithdraw.selector);
        auction.withdrawRefund();
    }

    function test_FailingReceiverOnlyBlocksItself() public {
        SecureGriefingBidder griefer = new SecureGriefingBidder();
        griefer.bid{value: 1 ether}(auction);
        vm.prank(alice);
        auction.bid{value: 2 ether}();

        // Griefer cannot pull its refund (its own problem) ...
        vm.prank(address(griefer));
        vm.expectRevert(SecureAuction.TransferFailed.selector);
        auction.withdrawRefund();

        // ... but the auction keeps working for everyone else.
        vm.prank(bob);
        auction.bid{value: 3 ether}();
        assertEq(auction.highestBidder(), bob);
    }
}
