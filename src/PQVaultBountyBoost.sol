// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title PQVaultBountyBoost
/// @notice Zero-admin, immutable ETH forwarder that routes 100% of contributed ETH
///         straight into the Mode 1 Q-Day Honeypot PQVault and emits an on-chain
///         contributor receipt so the community can scale the bounty above individual
///         vault balances.
contract PQVaultBountyBoost {
    address payable public immutable BOUNTY_VAULT;
    uint256 public totalContributed;
    mapping(address => uint256) public contributions;

    event BountyBoosted(address indexed contributor, uint256 amount, uint256 vaultBalance);
    event BountySwept(uint256 amount, uint256 vaultBalance);

    error ZeroAddress();
    error ZeroValue();
    error ForwardFailed();

    constructor(address payable bountyVault) {
        if (bountyVault == address(0)) revert ZeroAddress();
        BOUNTY_VAULT = bountyVault;
    }

    /// @notice Receive ETH from any contributor and forward 100% atomically into BOUNTY_VAULT.
    receive() external payable {
        _boost();
    }

    /// @notice Explicit entry point for wallets or contracts calling `boost()`.
    function boost() external payable {
        _boost();
    }

    /// @notice Permissionless sweep for any ETH force-sent via selfdestruct or block rewards.
    function sweep() external {
        uint256 bal = address(this).balance;
        if (bal == 0) revert ZeroValue();
        (bool ok, ) = BOUNTY_VAULT.call{value: bal}("");
        if (!ok) revert ForwardFailed();
        emit BountySwept(bal, BOUNTY_VAULT.balance);
    }

    function _boost() internal {
        if (msg.value == 0) revert ZeroValue();
        totalContributed += msg.value;
        contributions[msg.sender] += msg.value;
        (bool ok, ) = BOUNTY_VAULT.call{value: msg.value}("");
        if (!ok) revert ForwardFailed();
        emit BountyBoosted(msg.sender, msg.value, BOUNTY_VAULT.balance);
    }
}
