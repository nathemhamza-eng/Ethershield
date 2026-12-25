// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

interface IFlashBorrower {
    function onFlashLoan(uint256 amount) external;
}

/// @notice Minimal fee-less flash lender used to simulate a flash loan in the
///         lab: tokens are lent and must be back before the transaction ends.
contract FlashLender {
    IERC20 public immutable token;

    constructor(IERC20 _token) {
        token = _token;
    }

    function flashLoan(IFlashBorrower borrower, uint256 amount) external {
        uint256 before = token.balanceOf(address(this));
        token.transfer(address(borrower), amount);
        borrower.onFlashLoan(amount);
        require(token.balanceOf(address(this)) >= before, "Flash loan not repaid");
    }
}
