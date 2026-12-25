// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {SecureToken} from "../../src/fixed/SecureToken.sol";

contract TokenFixTest is Test {
    SecureToken public token;
    address public admin = makeAddr("admin");
    address public attacker = makeAddr("attacker");

    function setUp() public {
        token = new SecureToken(admin);
    }

    /// @notice The exploit of TokenExploit.t.sol now reverts.
    function test_UnauthorizedMintIsRejected() public {
        bytes32 role = token.MINTER_ROLE();
        vm.prank(attacker);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, attacker, role)
        );
        token.mint(attacker, 1_000_000 ether);

        assertEq(token.totalSupply(), 0);
    }

    function test_MinterCanMint() public {
        vm.prank(admin);
        token.mint(attacker, 5 ether);
        assertEq(token.balanceOf(attacker), 5 ether);
        assertEq(token.totalSupply(), 5 ether);
    }

    function test_AdminCanGrantAndRevokeRole() public {
        bytes32 role = token.MINTER_ROLE();

        vm.prank(admin);
        token.grantRole(role, attacker);
        vm.prank(attacker);
        token.mint(attacker, 1 ether);

        vm.prank(admin);
        token.revokeRole(role, attacker);
        vm.prank(attacker);
        vm.expectRevert();
        token.mint(attacker, 1 ether);
    }

    function test_NonAdminCannotGrantRole() public {
        bytes32 role = token.MINTER_ROLE();
        vm.prank(attacker);
        vm.expectRevert();
        token.grantRole(role, attacker);
    }

    /// @notice Fuzz: nobody but the admin can ever mint.
    function testFuzz_OnlyMinterMints(address caller, uint256 amount) public {
        vm.assume(caller != admin);
        vm.prank(caller);
        vm.expectRevert();
        token.mint(caller, amount);
        assertEq(token.totalSupply(), 0);
    }
}
