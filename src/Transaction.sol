// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title Transaction
 * @notice Handles secure ETH deposits, peer-to-peer transfers, and withdrawals.
 */
contract Transaction {
    address public owner;
    uint256 private _status;

    mapping(address => uint256) private _balances;

    event Deposited(address indexed sender, uint256 amount);
    event Transferred(address indexed from, address indexed to, uint256 amount);
    event Withdrawn(address indexed recipient, uint256 amount);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    error NotOwner();
    error ReentrantCall();
    error ZeroAmount();
    error ZeroAddress();
    error InsufficientBalance(uint256 available, uint256 required);
    error TransferFailed();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    modifier nonReentrant() {
        if (_status == 2) revert ReentrantCall();
        _status = 2;
        _;
        _status = 1;
    }

    constructor() {
        owner = msg.sender;
        _status = 1;
        emit OwnershipTransferred(address(0), msg.sender);
    }

    /// @notice Accept direct ETH transfers and credit the sender's internal balance
    receive() external payable {
        deposit();
    }

    /// @notice Deposit ETH into the contract
    function deposit() public payable {
        if (msg.value == 0) revert ZeroAmount();
        _balances[msg.sender] += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    /// @notice Send ETH directly from caller's internal balance to a recipient wallet
    function sendTransaction(address payable to, uint256 amount) external nonReentrant {
        if (to == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();

        uint256 senderBalance = _balances[msg.sender];
        if (senderBalance < amount) {
            revert InsufficientBalance(senderBalance, amount);
        }

        // Effects
        _balances[msg.sender] = senderBalance - amount;

        // Interactions
        (bool success, ) = to.call{value: amount}("");
        if (!success) revert TransferFailed();

        emit Transferred(msg.sender, to, amount);
    }

    /// @notice Withdraw ETH back to the caller's own wallet
    function withdraw(uint256 amount) external nonReentrant {
        if (amount == 0) revert ZeroAmount();

        uint256 senderBalance = _balances[msg.sender];
        if (senderBalance < amount) {
            revert InsufficientBalance(senderBalance, amount);
        }

        _balances[msg.sender] = senderBalance - amount;

        (bool success, ) = payable(msg.sender).call{value: amount}("");
        if (!success) revert TransferFailed();

        emit Withdrawn(msg.sender, amount);
    }

    /// @notice View internal balance of an account
    function balanceOf(address account) external view returns (uint256) {
        return _balances[account];
    }

    /// @notice Transfer contract ownership
    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) revert ZeroAddress();
        emit OwnershipTransferred(owner, newOwner);
        owner = newOwner;
    }
}