// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {Transaction} from "../src/Transaction.sol";

/// @dev Helper contract to test reentrancy protection on withdraw()
contract ReentrantAttacker {
    Transaction public target;
    bool public attacked;

    constructor(Transaction _target) {
        target = _target;
    }

    function attack() external payable {
        target.deposit{value: msg.value}();
        target.withdraw(msg.value);
    }

    receive() external payable {
        if (!attacked) {
            attacked = true;
            // Attempt recursive withdrawal before state updates complete
            target.withdraw(msg.value);
        }
    }
}

contract TransactionTest is Test {
    Transaction public txContract;

    address public owner = makeAddr("owner");
    address public alice = makeAddr("alice");
    address public bob = makeAddr("bob");

    function setUp() public {
        vm.prank(owner);
        txContract = new Transaction();

        vm.deal(alice, 10 ether);
        vm.deal(bob, 10 ether);
    }

    /*//////////////////////////////////////////////////////////////
                            DEPOSIT TESTS
    //////////////////////////////////////////////////////////////*/

    function test_Deposit() public {
        vm.prank(alice);
        vm.expectEmit(true, false, false, true);
        emit Transaction.Deposited(alice, 2 ether);

        txContract.deposit{value: 2 ether}();

        assertEq(txContract.balanceOf(alice), 2 ether);
        assertEq(address(txContract).balance, 2 ether);
    }

    function test_ReceiveDirectEthTransfer() public {
        vm.prank(alice);
        (bool success, ) = address(txContract).call{value: 1.5 ether}("");
        assertTrue(success);

        assertEq(txContract.balanceOf(alice), 1.5 ether);
    }

    function test_RevertWhen_DepositZero() public {
        vm.prank(alice);
        vm.expectRevert(Transaction.ZeroAmount.selector);
        txContract.deposit{value: 0}();
    }

    /*//////////////////////////////////////////////////////////////
                         SEND TRANSACTION TESTS
    //////////////////////////////////////////////////////////////*/

    function test_SendTransaction() public {
        vm.startPrank(alice);
        txContract.deposit{value: 5 ether}();

        uint256 bobBefore = bob.balance;

        vm.expectEmit(true, true, false, true);
        emit Transaction.Transferred(alice, bob, 3 ether);

        txContract.sendTransaction(payable(bob), 3 ether);
        vm.stopPrank();

        assertEq(txContract.balanceOf(alice), 2 ether);
        assertEq(bob.balance, bobBefore + 3 ether);
        assertEq(address(txContract).balance, 2 ether);
    }

    function test_RevertWhen_SendToZeroAddress() public {
        vm.startPrank(alice);
        txContract.deposit{value: 1 ether}();

        vm.expectRevert(Transaction.ZeroAddress.selector);
        txContract.sendTransaction(payable(address(0)), 1 ether);
        vm.stopPrank();
    }

    function test_RevertWhen_SendZeroAmount() public {
        vm.startPrank(alice);
        txContract.deposit{value: 1 ether}();

        vm.expectRevert(Transaction.ZeroAmount.selector);
        txContract.sendTransaction(payable(bob), 0);
        vm.stopPrank();
    }

    function test_RevertWhen_SendInsufficientBalance() public {
        vm.startPrank(alice);
        txContract.deposit{value: 1 ether}();

        vm.expectRevert(
            abi.encodeWithSelector(
                Transaction.InsufficientBalance.selector,
                1 ether,
                2 ether
            )
        );
        txContract.sendTransaction(payable(bob), 2 ether);
        vm.stopPrank();
    }

    /*//////////////////////////////////////////////////////////////
                           WITHDRAWAL TESTS
    //////////////////////////////////////////////////////////////*/

    function test_Withdraw() public {
        vm.startPrank(alice);
        txContract.deposit{value: 4 ether}();

        uint256 aliceBefore = alice.balance;

        vm.expectEmit(true, false, false, true);
        emit Transaction.Withdrawn(alice, 1.5 ether);

        txContract.withdraw(1.5 ether);
        vm.stopPrank();

        assertEq(txContract.balanceOf(alice), 2.5 ether);
        assertEq(alice.balance, aliceBefore + 1.5 ether);
    }

    function test_RevertWhen_WithdrawInsufficientBalance() public {
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(
                Transaction.InsufficientBalance.selector,
                0,
                1 ether
            )
        );
        txContract.withdraw(1 ether);
    }

    /*//////////////////////////////////////////////////////////////
                       SECURITY & OWNERSHIP TESTS
    //////////////////////////////////////////////////////////////*/

    function test_RevertWhen_ReentrancyAttacked() public {
        // Fund contract with Alice's ETH so attacker has funds to try stealing
        vm.prank(alice);
        txContract.deposit{value: 5 ether}();

        ReentrantAttacker attacker = new ReentrantAttacker(txContract);
        vm.deal(address(attacker), 1 ether);

        // Outer withdraw() bubbles up TransferFailed because inner withdraw() reverts with ReentrantCall
        vm.expectRevert(Transaction.TransferFailed.selector);
        attacker.attack{value: 1 ether}();
    }

    function test_TransferOwnership() public {
        vm.prank(owner);
        txContract.transferOwnership(alice);

        assertEq(txContract.owner(), alice);
    }

    function test_RevertWhen_NonOwnerTransfersOwnership() public {
        vm.prank(alice);
        vm.expectRevert(Transaction.NotOwner.selector);
        txContract.transferOwnership(bob);
    }


    function testFuzz_DepositAndTransfer(uint96 depositAmount, uint96 sendAmount) public {
        vm.assume(depositAmount > 0);
        vm.assume(sendAmount > 0 && sendAmount <= depositAmount);

        vm.deal(alice, depositAmount);

        vm.startPrank(alice);
        txContract.deposit{value: depositAmount}();
        txContract.sendTransaction(payable(bob), sendAmount);
        vm.stopPrank();

        assertEq(txContract.balanceOf(alice), depositAmount - sendAmount);
    }
}