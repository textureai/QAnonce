// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Script, console2} from "forge-std/Script.sol";
import {SLHDSASHA2128sVerifier} from "../src/SLHDSASHA2128sVerifier.sol";
import {PQVault} from "../src/PQVault.sol";
import {PQVaultFactory} from "../src/PQVaultFactory.sol";

/// @title DeployDeterministic
/// @notice Permissionless, cross-chain-identical L1/L2 deployment via Arachnid's Deterministic Deployment Proxy.
/// @dev Uses salt = bytes32(0), solc 0.8.28, evmVersion = cancun, bytecodeHash = none, cborMetadata = false,
///      and canonical ERC-4337 EntryPoint v0.8 (0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108).
contract DeployDeterministic is Script {
    address public constant ARACHNID_PROXY = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    address public constant ENTRYPOINT_V08 = 0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108;
    bytes32 public constant SALT = bytes32(0);

    function computeSingletonAddresses()
        public
        pure
        returns (address verifierAddr, address vaultImplAddr, address factoryAddr)
    {
        bytes memory verifierInit = type(SLHDSASHA2128sVerifier).creationCode;
        verifierAddr = _create2Address(ARACHNID_PROXY, SALT, keccak256(verifierInit));

        bytes memory vaultInit = abi.encodePacked(
            type(PQVault).creationCode, abi.encode(SLHDSASHA2128sVerifier(verifierAddr), ENTRYPOINT_V08)
        );
        vaultImplAddr = _create2Address(ARACHNID_PROXY, SALT, keccak256(vaultInit));

        bytes memory factoryInit = abi.encodePacked(type(PQVaultFactory).creationCode, abi.encode(vaultImplAddr));
        factoryAddr = _create2Address(ARACHNID_PROXY, SALT, keccak256(factoryInit));
    }

    function deployAll() public returns (address verifierAddr, address vaultImplAddr, address factoryAddr) {
        require(ARACHNID_PROXY.code.length > 0, "Arachnid proxy not deployed on this chain");

        bytes memory verifierInit = type(SLHDSASHA2128sVerifier).creationCode;
        verifierAddr = _deployIfNeeded(verifierInit);

        bytes memory vaultInit = abi.encodePacked(
            type(PQVault).creationCode, abi.encode(SLHDSASHA2128sVerifier(verifierAddr), ENTRYPOINT_V08)
        );
        vaultImplAddr = _deployIfNeeded(vaultInit);

        bytes memory factoryInit = abi.encodePacked(type(PQVaultFactory).creationCode, abi.encode(vaultImplAddr));
        factoryAddr = _deployIfNeeded(factoryInit);
    }

    function run() external {
        vm.startBroadcast();
        (address verifierAddr, address vaultImplAddr, address factoryAddr) = deployAll();
        vm.stopBroadcast();

        console2.log("PQVault Canonical Deterministic Deployment (Arachnid 0x4e59b448...)");
        console2.log("  SLHDSASHA2128sVerifier :", verifierAddr);
        console2.log("  PQVault Implementation :", vaultImplAddr);
        console2.log("  PQVaultFactory         :", factoryAddr);
        console2.log("  EntryPoint v0.8        :", ENTRYPOINT_V08);
    }

    function _deployIfNeeded(bytes memory initCode) internal returns (address deployed) {
        deployed = _create2Address(ARACHNID_PROXY, SALT, keccak256(initCode));
        if (deployed.code.length > 0) return deployed;

        (bool ok,) = ARACHNID_PROXY.call(abi.encodePacked(SALT, initCode));
        require(ok && deployed.code.length > 0, "Arachnid CREATE2 deploy failed");
    }

    function _create2Address(address deployer, bytes32 salt, bytes32 initCodeHash) internal pure returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), deployer, salt, initCodeHash)))));
    }
}
