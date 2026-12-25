// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {SecureWallet} from "../../src/fixed/SecureWallet.sol";

contract SecurePhishing {
    SecureWallet public immutable wallet;
    address payable public immutable thief;

    constructor(SecureWallet _wallet, address payable _thief) {
        wallet = _wallet;
        thief = _thief;
    }

    function claimAirdrop() external {
        wallet.transferTo(thief, address(wallet).balance);
    }
}

contract WalletFixTest is Test {
    SecureWallet public wallet;
    address public owner = makeAddr("owner");
    address payable public thief = payable(makeAddr("thief"));

    function setUp() public {
        wallet = new SecureWallet{value: 10 ether}(owner);
    }

    /// @notice The phishing attack of TxOriginExploit.t.sol now reverts.
    function test_PhishingIsBlocked() public {
        SecurePhishing phishing = new SecurePhishing(wallet, thief);

        vm.prank(owner, owner); // owner is tx.origin, phishing contract is msg.sender
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, address(phishing)));
        phishing.claimAirdrop();

        assertEq(address(wallet).balance, 10 ether);
        assertEq(thief.balance, 0);
    }

    function test_OwnerCanStillWithdraw() public {
        vm.prank(owner);
        wallet.transferTo(payable(owner), 4 ether);
        assertEq(owner.balance, 4 ether);
        assertEq(address(wallet).balance, 6 ether);
    }

    function test_RevertWhen_TransferToZeroAddress() public {
        vm.prank(owner);
        vm.expectRevert(SecureWallet.ZeroAddress.selector);
        wallet.transferTo(payable(address(0)), 1 ether);
    }

    function testFuzz_StrangerCannotWithdraw(address caller, uint256 amount) public {
        vm.assume(caller != owner);
        vm.prank(caller, owner); // even with tx.origin == owner
        vm.expectRevert();
        wallet.transferTo(thief, amount);
    }
}
