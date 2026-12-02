// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test, console2} from "forge-std/Test.sol";

contract MockERC20 {
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }
}

contract BalanceCheckTest is Test {
    MockERC20 token;

    function setUp() public {
        token = new MockERC20();
    }

    function test_CheckBalances() public {
        address alice = address(0x1);
        vm.deal(alice, 5 ether);
        token.mint(alice, 100e6);

        console2.log("ETH balance (wei):", alice.balance);
        console2.log("Token balance:", token.balanceOf(alice));
    }
}
