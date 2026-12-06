// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

struct Call {
    address target;
    uint256 value;
    bytes data;
}

struct DirectTransfer {
    uint256 nonce;
    uint256 deadline;
    address token;        // address(0) for native ETH; ERC-20 address otherwise
    address recipient;    // Must be != address(0) and != address(this)
    uint256 amount;
    address feeToken;     // address(0) for native ETH; ERC-20 address otherwise
    uint256 relayerFee;   // Exact user-signed fixed fee in feeToken base units (0 if self-relayed)
    address feeRecipient; // Designated relayer (default); address(0) = open-bounty rescue mode
}

struct DirectExecution {
    uint256 nonce;
    uint256 deadline;
    address feeToken;
    uint256 relayerFee;
    address feeRecipient;
    Call[] calls;
}

struct PQSignature {
    uint8 signerIndex; // Strictly ascending index into immutable pqPubKeys[]
    bytes sig;         // Exactly 7,856 bytes (FIPS 205 SLH-DSA-SHA2-128s)
}

struct VaultAuth {
    bytes ecdsaSig;         // Empty if unused; 65 bytes (r, s, v) if used
    PQSignature[] pqSigs;   // Must have >= 1 entry, strictly ascending signerIndex
}

/// @notice ERC-4337 EntryPoint v0.7/v0.8 PackedUserOperation struct.
struct PackedUserOperation {
    address sender;
    uint256 nonce;
    bytes initCode;
    bytes callData;
    bytes32 accountGasLimits;
    uint256 preVerificationGas;
    bytes32 gasFees;
    bytes paymasterAndData;
    bytes signature;
}

interface IPQVault {
    function executeTransfer(
        DirectTransfer calldata transfer,
        VaultAuth calldata auth,
        address relayerPayout
    ) external;

    function executeDirect(
        DirectExecution calldata exec,
        VaultAuth calldata auth,
        address relayerPayout
    ) external;

    function executeBatch(Call[] calldata calls) external;

    function validateUserOp(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash,
        uint256 missingAccountFunds
    ) external returns (uint256 validationData);

    function directNonce() external view returns (uint256);

    function getVaultConfig()
        external
        view
        returns (address ecdsaSigner, uint8 threshold, bytes32[] memory pqPubKeys);

    function domainSeparator() external view returns (bytes32);

    function hashDirectTransfer(DirectTransfer calldata transfer) external view returns (bytes32);

    function hashDirectExecution(DirectExecution calldata exec) external view returns (bytes32);
}
