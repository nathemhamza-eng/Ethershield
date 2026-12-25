// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {SecureVault} from "../../src/fixed/SecureVault.sol";
import {SecureAuction} from "../../src/fixed/SecureAuction.sol";
import {SecureToken} from "../../src/fixed/SecureToken.sol";

/*//////////////////////////////////////////////////////////////
                              VAULT
//////////////////////////////////////////////////////////////*/

contract VaultHandler is Test {
    SecureVault public immutable vault;
    address[] public actors;
    uint256 public ghostDeposited;
    uint256 public ghostWithdrawn;

    constructor(SecureVault _vault) {
        vault = _vault;
        for (uint256 i = 0; i < 4; i++) {
            address a = makeAddr(string.concat("actor", vm.toString(i)));
            actors.push(a);
            vm.deal(a, 1_000 ether);
        }
    }

    function deposit(uint256 actorSeed, uint256 amount) external {
        address a = actors[actorSeed % actors.length];
        amount = bound(amount, 0, 100 ether);
        vm.prank(a);
        vault.deposit{value: amount}();
        ghostDeposited += amount;
    }

    function withdraw(uint256 actorSeed) external {
        address a = actors[actorSeed % actors.length];
        uint256 bal = vault.balances(a);
        vm.prank(a);
        try vault.withdraw() {
            ghostWithdrawn += bal;
        } catch {}
    }

    function sumBalances() external view returns (uint256 total) {
        for (uint256 i = 0; i < actors.length; i++) {
            total += vault.balances(actors[i]);
        }
    }
}

contract VaultInvariantTest is StdInvariant, Test {
    SecureVault public vault;
    VaultHandler public handler;

    function setUp() public {
        vault = new SecureVault();
        handler = new VaultHandler(vault);
        targetContract(address(handler));
    }

    /// @dev The vault holds exactly the sum of users' credited balances (solvency).
    function invariant_VaultBalanceEqualsLedger() public view {
        assertEq(address(vault).balance, handler.sumBalances());
    }

    /// @dev Conservation of value: what is inside = deposited - withdrawn.
    function invariant_ConservationOfEther() public view {
        assertEq(address(vault).balance, handler.ghostDeposited() - handler.ghostWithdrawn());
    }
}

/*//////////////////////////////////////////////////////////////
                             AUCTION
//////////////////////////////////////////////////////////////*/

contract AuctionHandler is Test {
    SecureAuction public immutable auction;
    address[] public actors;

    constructor(SecureAuction _auction) {
        auction = _auction;
        for (uint256 i = 0; i < 4; i++) {
            address a = makeAddr(string.concat("bidder", vm.toString(i)));
            actors.push(a);
            vm.deal(a, 10_000 ether);
        }
    }

    function bid(uint256 actorSeed, uint256 amount) external {
        address a = actors[actorSeed % actors.length];
        amount = bound(amount, auction.highestBid() + 1, auction.highestBid() + 100 ether);
        vm.prank(a);
        auction.bid{value: amount}();
    }

    function withdraw(uint256 actorSeed) external {
        address a = actors[actorSeed % actors.length];
        vm.prank(a);
        try auction.withdrawRefund() {} catch {}
    }

    function totalPending() external view returns (uint256 total) {
        for (uint256 i = 0; i < actors.length; i++) {
            total += auction.pendingReturns(actors[i]);
        }
    }
}

contract AuctionInvariantTest is StdInvariant, Test {
    SecureAuction public auction;
    AuctionHandler public handler;

    function setUp() public {
        auction = new SecureAuction();
        handler = new AuctionHandler(auction);
        targetContract(address(handler));
    }

    /// @dev Every wei is accounted for: current leader's bid + all refunds still owed.
    function invariant_AuctionIsSolvent() public view {
        assertEq(address(auction).balance, auction.highestBid() + handler.totalPending());
    }
}

/*//////////////////////////////////////////////////////////////
                              TOKEN
//////////////////////////////////////////////////////////////*/

contract TokenHandler is Test {
    SecureToken public immutable token;
    address public immutable admin;

    constructor(SecureToken _token, address _admin) {
        token = _token;
        admin = _admin;
    }

    /// @dev Random callers (never the admin) try to mint.
    function tryMint(address caller, address to, uint256 amount) external {
        if (caller == address(0) || caller == admin) return;
        vm.prank(caller);
        try token.mint(to, amount) {} catch {}
    }
}

contract TokenInvariantTest is StdInvariant, Test {
    SecureToken public token;
    TokenHandler public handler;

    function setUp() public {
        token = new SecureToken(address(this));
        handler = new TokenHandler(token, address(this));
        targetContract(address(handler));
    }

    /// @dev No sequence of calls by non-minters can ever create tokens.
    function invariant_NoUnauthorizedMint() public view {
        assertEq(token.totalSupply(), 0);
    }
}
