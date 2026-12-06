// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {DeployDeterministic} from "../script/DeployDeterministic.s.sol";
import {SLHDSASHA2128sVerifier} from "../src/SLHDSASHA2128sVerifier.sol";
import {PQVault} from "../src/PQVault.sol";
import {PQVaultFactory} from "../src/PQVaultFactory.sol";

contract DeterministicDeployTest is Test {
    // Exact runtime bytecode of Arachnid's Deterministic Deployment Proxy (0x4e59b44847b379578588920cA78FbF26c0B4956C)
    bytes internal constant ARACHNID_RUNTIME =
        hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3";

    DeployDeterministic internal deployer;

    function setUp() public {
        deployer = new DeployDeterministic();
        vm.etch(deployer.ARACHNID_PROXY(), ARACHNID_RUNTIME);
    }

    function test_DeterministicArachnidDeploymentMatchesPrecomputedAddresses() public {
        (address predVerifier, address predImpl, address predFactory) = deployer.computeSingletonAddresses();
        (address verifier, address impl, address factory) = deployer.deployAll();

        assertEq(verifier, predVerifier, "verifier address mismatch");
        assertEq(impl, predImpl, "vault impl address mismatch");
        assertEq(factory, predFactory, "factory address mismatch");

        assertGt(verifier.code.length, 0);
        assertGt(impl.code.length, 0);
        assertGt(factory.code.length, 0);

        assertEq(address(PQVault(payable(impl)).VERIFIER()), verifier);
        assertEq(PQVault(payable(impl)).ENTRYPOINT(), deployer.ENTRYPOINT_V08());
        assertEq(PQVaultFactory(factory).VAULT_IMPLEMENTATION(), impl);

        // Idempotent second call succeeds with identical addresses
        (address v2, address i2, address f2) = deployer.deployAll();
        assertEq(v2, verifier);
        assertEq(i2, impl);
        assertEq(f2, factory);

        console2.log("Canonical Verifier :", verifier);
        console2.log("Canonical PQVault  :", impl);
        console2.log("Canonical Factory  :", factory);
        console2.logBytes32(keccak256(impl.code));
    }
}
