// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

/**
 * @title VulnerableBank
 * @notice Example contract with intentional vulnerabilities for audit testing.
 *         DO NOT use in production.
 */
contract VulnerableBank {
    mapping(address => uint256) public balances;
    address public owner;

    event Deposit(address indexed user, uint256 amount);
    event Withdrawal(address indexed user, uint256 amount);

    constructor() {
        owner = msg.sender;
    }

    function deposit() public payable {
        require(msg.value > 0, "Must deposit something");
        balances[msg.sender] += msg.value;
        emit Deposit(msg.sender, msg.value);
    }

    /**
     * @notice Withdraw all funds — VULNERABLE to reentrancy.
     *         The balance is set to zero AFTER the external call,
     *         allowing an attacker to re-enter and drain funds.
     */
    function withdraw() public {
        uint256 balance = balances[msg.sender];
        require(balance > 0, "No funds");

        // BUG: external call before state update — reentrancy vulnerability
        (bool success, ) = msg.sender.call{value: balance}("");
        require(success, "Transfer failed");

        balances[msg.sender] = 0;
    }

    /**
     * @notice Transfer ownership — VULNERABLE: no access control.
     *         Anyone can claim ownership.
     */
    function transferOwnership(address newOwner) public {
        // BUG: missing require(newOwner == owner) — access control vulnerability
        owner = newOwner;
    }

    /**
     * @notice Get contract balance — safe view function.
     */
    function getBalance() public view returns (uint256) {
        return address(this).balance;
    }
}
