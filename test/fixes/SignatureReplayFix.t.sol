// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {SecureSignatureVault} from "../../src/fixed/SecureSignatureVault.sol";

contract SignatureReplayFixTest is Test {
    SecureSignatureVault public vault;
    SecureSignatureVault public otherVault;

    uint256 internal signerKey = 0xA11CE;
    address internal signer;
    address payable public alice = payable(makeAddr("alice"));

    function setUp() public {
        signer = vm.addr(signerKey);
        vault = new SecureSignatureVault{value: 10 ether}(signer);
        otherVault = new SecureSignatureVault{value: 10 ether}(signer);
        vm.warp(1_000_000);
    }

    function _sign(SecureSignatureVault v, address to, uint256 amount, uint256 nonce, uint256 deadline)
        internal
        view
        returns (bytes memory)
    {
        (uint8 vv, bytes32 r, bytes32 s) = vm.sign(signerKey, v.claimDigest(to, amount, nonce, deadline));
        return abi.encodePacked(r, s, vv);
    }

    function test_ValidClaimWorksOnce() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = _sign(vault, alice, 1 ether, 0, deadline);

        vault.claim(alice, 1 ether, deadline, sig);
        assertEq(alice.balance, 1 ether);
        assertEq(vault.nonces(alice), 1);
    }

    /// @notice The replay of SignatureReplayExploit.t.sol now fails (nonce consumed).
    function test_ReplayIsBlocked() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = _sign(vault, alice, 1 ether, 0, deadline);

        vault.claim(alice, 1 ether, deadline, sig);

        vm.expectRevert(SecureSignatureVault.InvalidSigner.selector);
        vault.claim(alice, 1 ether, deadline, sig);

        assertEq(alice.balance, 1 ether);
        assertEq(address(vault).balance, 9 ether);
    }

    /// @notice Domain separation: a signature for `vault` is useless on `otherVault`.
    function test_CrossContractReplayIsBlocked() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = _sign(vault, alice, 1 ether, 0, deadline);

        vm.expectRevert(SecureSignatureVault.InvalidSigner.selector);
        otherVault.claim(alice, 1 ether, deadline, sig);
    }

    /// @notice Domain separation also covers the chain id (cross-chain / fork replay).
    function test_CrossChainReplayIsBlocked() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = _sign(vault, alice, 1 ether, 0, deadline);

        vm.chainId(block.chainid + 1);
        vm.expectRevert(SecureSignatureVault.InvalidSigner.selector);
        vault.claim(alice, 1 ether, deadline, sig);
    }

    function test_ExpiredSignatureIsRejected() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = _sign(vault, alice, 1 ether, 0, deadline);

        vm.warp(deadline + 1);
        vm.expectRevert(SecureSignatureVault.SignatureExpired.selector);
        vault.claim(alice, 1 ether, deadline, sig);
    }

    function test_TamperedAmountIsRejected() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = _sign(vault, alice, 1 ether, 0, deadline);

        vm.expectRevert(SecureSignatureVault.InvalidSigner.selector);
        vault.claim(alice, 5 ether, deadline, sig);
    }

    function test_SecondVoucherUsesNextNonce() public {
        uint256 deadline = block.timestamp + 1 hours;
        vault.claim(alice, 1 ether, deadline, _sign(vault, alice, 1 ether, 0, deadline));
        vault.claim(alice, 1 ether, deadline, _sign(vault, alice, 1 ether, 1, deadline));
        assertEq(alice.balance, 2 ether);
    }

    function test_RevertWhen_ZeroSignerOrRecipient() public {
        vm.expectRevert(SecureSignatureVault.ZeroAddress.selector);
        new SecureSignatureVault(address(0));

        uint256 deadline = block.timestamp + 1 hours;
        vm.expectRevert(SecureSignatureVault.ZeroAddress.selector);
        vault.claim(payable(address(0)), 1 ether, deadline, hex"");
    }

    /// @notice Fuzz: a signature from anybody but `signer` is never accepted.
    function testFuzz_ForeignSignerRejected(uint256 fakeKey, uint96 amount) public {
        fakeKey = bound(fakeKey, 1, 1_000_000_000);
        vm.assume(vm.addr(fakeKey) != signer);
        amount = uint96(bound(amount, 1, 10 ether));
        uint256 deadline = block.timestamp + 1 hours;

        (uint8 v, bytes32 r, bytes32 s) = vm.sign(fakeKey, vault.claimDigest(alice, amount, 0, deadline));
        vm.expectRevert(SecureSignatureVault.InvalidSigner.selector);
        vault.claim(alice, amount, deadline, abi.encodePacked(r, s, v));
    }
}
