// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/// @title SecureAuction
/// @notice Fixed version of VulnerableAuction using the pull-payment pattern.
/// @dev Remediation of the DoS: `bid` never performs an external call. A
///      displaced bidder's refund is only CREDITED (`pendingReturns`) and each
///      user withdraws it himself, so one failing receiver can only block
///      itself.
contract SecureAuction is ReentrancyGuard {
    address public highestBidder;
    uint256 public highestBid;
    mapping(address => uint256) public pendingReturns;

    error BidTooLow();
    error NothingToWithdraw();
    error TransferFailed();

    event NewHighestBid(address indexed bidder, uint256 amount);
    event RefundWithdrawn(address indexed bidder, uint256 amount);

    function bid() external payable {
        if (msg.value <= highestBid) revert BidTooLow();

        if (highestBidder != address(0)) {
            pendingReturns[highestBidder] += highestBid;
        }

        highestBidder = msg.sender;
        highestBid = msg.value;
        emit NewHighestBid(msg.sender, msg.value);
    }

    function withdrawRefund() external nonReentrant {
        uint256 amount = pendingReturns[msg.sender];
        if (amount == 0) revert NothingToWithdraw();

        pendingReturns[msg.sender] = 0;
        (bool ok,) = msg.sender.call{value: amount}("");
        if (!ok) revert TransferFailed();

        emit RefundWithdrawn(msg.sender, amount);
    }
}
