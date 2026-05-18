// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

/**
 * @title UnsafeToken
 * @notice Example token contract with intentional vulnerabilities.
 *         DO NOT use in production.
 */
contract UnsafeToken {
    string public name = "UnsafeToken";
    string public symbol = "UNSAFE";
    uint8 public decimals = 18;
    uint256 public totalSupply;

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    /**
     * @notice Mint tokens — VULNERABLE: no access control, anyone can mint.
     */
    function mint(address to, uint256 amount) public {
        // BUG: no access control — anyone can mint unlimited tokens
        totalSupply += amount;
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    /**
     * @notice Transfer tokens — VULNERABLE: unchecked return value.
     */
    function transfer(address to, uint256 value) public returns (bool) {
        require(balanceOf[msg.sender] >= value, "Insufficient balance");
        balanceOf[msg.sender] -= value;
        balanceOf[to] += value;
        emit Transfer(msg.sender, to, value);
        // BUG: missing return true (though less critical in Solidity 0.8+)
    }

    /**
     * @notice Approve spender — VULNERABLE to front-running (approve race).
     */
    function approve(address spender, uint256 value) public returns (bool) {
        allowance[msg.sender][spender] = value;
        emit Approval(msg.sender, spender, value);
        return true;
    }

    /**
     * @notice Transfer from — VULNERABLE: unchecked external call pattern.
     */
    function transferFrom(address from, address to, uint256 value) public returns (bool) {
        require(balanceOf[from] >= value, "Insufficient balance");
        require(allowance[from][msg.sender] >= value, "Insufficient allowance");

        // BUG: state changes without reentrancy guard
        balanceOf[from] -= value;
        balanceOf[to] += value;
        allowance[from][msg.sender] -= value;

        // BUG: external call could be exploited if `to` is a contract
        (bool success, ) = to.call("");
        require(success, "Transfer callback failed");

        emit Transfer(from, to, value);
        return true;
    }

    /**
     * @notice Self-destruct — VULNERABLE: arbitrary selfdestruct.
     */
    function destroy(address payable recipient) public {
        // BUG: no access control on selfdestruct
        selfdestruct(recipient);
    }
}
