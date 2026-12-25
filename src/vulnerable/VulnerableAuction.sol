// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title VulnerableAuction
/// @notice LAB ONLY. English auction that refunds the previous leader inline.
/// @dev VULNERABILITY (SWC-113, DoS with failed call): the refund is a push
///      payment whose failure reverts the whole `bid`. A bidder that cannot
///      receive ETH becomes the permanent leader and nobody can outbid it.
contract VulnerableAuction {
    address public highestBidder;
    uint256 public highestBid;

    function bid() external payable {
        require(msg.value > highestBid, "Bid too low");

        if (highestBidder != address(0)) {
            (bool ok,) = highestBidder.call{value: highestBid}("");
            require(ok, "Refund failed");
        }

        highestBidder = msg.sender;
        highestBid = msg.value;
    }
}
