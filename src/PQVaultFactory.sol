// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {DirectTransfer, DirectExecution, VaultAuth, IPQVault} from "./interfaces/IPQVault.sol";

/// @title PQVaultFactory
/// @notice Deterministic CREATE2 factory deploying immutable PQVault clones with:
///         - 15-gas `calldatasize() == 0` early-STOP shortcut (2,300-gas ETH .transfer() safe)
///         - Appended immutable args read via EXTCODECOPY at offset 0x33
///         - Atomic first-spend entrypoints (`deployAndExecuteTransfer`, `deployAndExecuteDirect`)
///           passing explicit `relayerPayout` so relayer fees are never trapped in the factory.
contract PQVaultFactory {
    uint256 public constant MAX_PQ_KEYS = 7;
    uint256 public constant MAX_THRESHOLD = 4;

    address public immutable VAULT_IMPLEMENTATION;

    error ZeroAddress();
    error InvalidPQKeyCount();
    error UnsortedOrZeroPQKey();
    error InvalidThreshold();
    error DeploymentFailed();

    event VaultDeployed(
        address indexed vault,
        address indexed ecdsaSigner,
        uint8 threshold,
        bytes32[] pqPubKeys,
        bytes32 userSalt
    );

    constructor(address vaultImplementation_) {
        if (vaultImplementation_ == address(0)) revert ZeroAddress();
        VAULT_IMPLEMENTATION = vaultImplementation_;
    }

    // Explicitly NO receive() or fallback() so the factory can never accidentally trap ETH.

    /// @notice Computes the counterfactual CREATE2 address for a vault configuration.
    function computeAddress(
        address ecdsaSigner,
        uint8 threshold,
        bytes32[] calldata pqPubKeys,
        bytes32 userSalt
    ) public view returns (address) {
        _validateConfig(ecdsaSigner, threshold, pqPubKeys);
        bytes memory initCode = _buildCloneInitCode(ecdsaSigner, threshold, pqPubKeys);
        bytes32 salt = _computeSalt(ecdsaSigner, threshold, pqPubKeys, userSalt);
        bytes32 hash = keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, keccak256(initCode)));
        return address(uint160(uint256(hash)));
    }

    /// @notice Permissionlessly and idempotently deploys a PQVault clone at its deterministic CREATE2 address.
    function deployVault(
        address ecdsaSigner,
        uint8 threshold,
        bytes32[] calldata pqPubKeys,
        bytes32 userSalt
    ) public returns (address vault) {
        _validateConfig(ecdsaSigner, threshold, pqPubKeys);
        bytes memory initCode = _buildCloneInitCode(ecdsaSigner, threshold, pqPubKeys);
        bytes32 salt = _computeSalt(ecdsaSigner, threshold, pqPubKeys, userSalt);

        vault = address(
            uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, keccak256(initCode)))))
        );
        if (vault.code.length > 0) {
            return vault;
        }

        address deployed;
        assembly {
            deployed := create2(0, add(initCode, 0x20), mload(initCode), salt)
        }
        if (deployed == address(0) || deployed != vault) revert DeploymentFailed();

        emit VaultDeployed(vault, ecdsaSigner, threshold, pqPubKeys, userSalt);
    }

    /// @notice Atomically deploys a counterfactual vault (if needed) and executes a flat DirectTransfer.
    /// @dev Passes `payout` explicitly so `relayerFee` is paid to the relayer, never trapped in the factory.
    function deployAndExecuteTransfer(
        address ecdsaSigner,
        uint8 threshold,
        bytes32[] calldata pqPubKeys,
        bytes32 userSalt,
        DirectTransfer calldata transfer,
        VaultAuth calldata auth,
        address relayerPayout
    ) external returns (address vault) {
        vault = deployVault(ecdsaSigner, threshold, pqPubKeys, userSalt);
        address payout = relayerPayout != address(0) ? relayerPayout : msg.sender;
        IPQVault(vault).executeTransfer(transfer, auth, payout);
    }

    /// @notice Atomically deploys a counterfactual vault (if needed) and executes a batched DirectExecution.
    function deployAndExecuteDirect(
        address ecdsaSigner,
        uint8 threshold,
        bytes32[] calldata pqPubKeys,
        bytes32 userSalt,
        DirectExecution calldata exec,
        VaultAuth calldata auth,
        address relayerPayout
    ) external returns (address vault) {
        vault = deployVault(ecdsaSigner, threshold, pqPubKeys, userSalt);
        address payout = relayerPayout != address(0) ? relayerPayout : msg.sender;
        IPQVault(vault).executeDirect(exec, auth, payout);
    }

    // -------------------------------------------------------------------------
    // Internal Validation & Clone Bytecode Builder
    // -------------------------------------------------------------------------

    function _validateConfig(address ecdsaSigner, uint8 threshold, bytes32[] calldata pqPubKeys) internal pure {
        uint256 n = pqPubKeys.length;
        if (n == 0 || n > MAX_PQ_KEYS) revert InvalidPQKeyCount();

        bytes32 prev = bytes32(0);
        for (uint256 i = 0; i < n; ++i) {
            bytes32 pk = pqPubKeys[i];
            if (pk == bytes32(0) || (i > 0 && pk <= prev)) revert UnsortedOrZeroPQKey();
            prev = pk;
        }

        if (threshold > MAX_THRESHOLD) revert InvalidThreshold();
        if (ecdsaSigner == address(0)) {
            if (threshold == 0 || threshold > n) revert InvalidThreshold();
        } else {
            // Mandatory PQ invariant: ECDSA alone can never reach threshold (threshold >= 2)
            if (threshold < 2 || threshold > n + 1) revert InvalidThreshold();
        }
    }

    function _computeSalt(
        address ecdsaSigner,
        uint8 threshold,
        bytes32[] calldata pqPubKeys,
        bytes32 userSalt
    ) internal pure returns (bytes32) {
        return keccak256(abi.encode(ecdsaSigner, threshold, pqPubKeys, userSalt));
    }

    /// @dev Builds 10B initcode prefix + 51B early-STOP EIP-1167 runtime + (22 + 32*n)B immutable args.
    ///      Runtime layout:
    ///        0x00: 36 6005 57 00 5b                   (if calldatasize==0 -> STOP in 15 gas!)
    ///        0x06: 36 5f 5f 37 5f 5f 36 5f 73<impl>   (copy calldata + push delegatecall args)
    ///        0x23: 5a f4 3d 5f 5f 3e 3d 5f 90 91      (delegatecall + copy returndata)
    ///        0x2d: 6031 57 fd 5b f3                   (return or revert)
    ///        0x33: <ecdsaSigner:20B><threshold:1B><n:1B><pqPubKeys[0..n-1]:32*n B>
    function _buildCloneInitCode(
        address ecdsaSigner,
        uint8 threshold,
        bytes32[] calldata pqPubKeys
    ) internal view returns (bytes memory initCode) {
        uint256 n = pqPubKeys.length;
        uint256 runtimeLen = 51 + 22 + (n << 5);
        initCode = new bytes(10 + runtimeLen);
        address impl = VAULT_IMPLEMENTATION;

        assembly {
            let p := add(initCode, 0x20)

            // 10-byte initcode prefix: PUSH2 runtimeLen | DUP1 | PUSH1 0x0a | PUSH0 | CODECOPY | PUSH0 | RETURN
            //   61 <hi> <lo> 80 60 0a 5f 39 5f f3
            mstore8(p, 0x61)
            mstore8(add(p, 1), shr(8, runtimeLen))
            mstore8(add(p, 2), and(runtimeLen, 0xff))
            mstore(add(p, 3), shl(200, 0x80600a5f395ff3))

            // 51-byte runtime starting at p + 10
            let r := add(p, 10)
            // 0x00..0x0e (15 bytes): 36600557005b365f5f375f5f365f73
            mstore(r, shl(136, 0x36600557005b365f5f375f5f365f73))
            // 0x0f..0x22 (20 bytes): impl address
            mstore(add(r, 15), shl(96, impl))
            // 0x23..0x32 (16 bytes): 5af43d5f5f3e3d5f9091603157fd5bf3
            mstore(add(r, 35), shl(128, 0x5af43d5f5f3e3d5f9091603157fd5bf3))

            // Immutable args starting at r + 51 (runtime offset 0x33)
            let a := add(r, 51)
            // [0..19]: ecdsaSigner (20B)
            mstore(a, shl(96, ecdsaSigner))
            // [20]: threshold (1B), [21]: n (1B)
            mstore8(add(a, 20), threshold)
            mstore8(add(a, 21), n)
            // [22..]: pqPubKeys[0..n-1] (32 * n bytes)
            calldatacopy(add(a, 22), pqPubKeys.offset, shl(5, n))
        }
    }
}
