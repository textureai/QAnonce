// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {SLHDSASHA2128sVerifier} from "../src/SLHDSASHA2128sVerifier.sol";
import {PQVault} from "../src/PQVault.sol";
import {PQVaultFactory} from "../src/PQVaultFactory.sol";
import {PQVaultBountyBoost} from "../src/PQVaultBountyBoost.sol";

contract PQVaultBountyBoostTest is Test {
    PQVaultFactory internal factory;
    address payable internal bountyVault;
    PQVaultBountyBoost internal booster;

    address internal alice = address(0xA11CE);
    address internal bob = address(0xB0B);

    function setUp() external {
        SLHDSASHA2128sVerifier verifier = new SLHDSASHA2128sVerifier();
        PQVault impl = new PQVault(verifier, address(0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108));
        factory = new PQVaultFactory(address(impl));

        address ecdsaSigner = address(0x18869b5827920Dd864F9d206B8d6Ec22fB55E972);
        bytes32[] memory pq = new bytes32[](1);
        pq[0] = keccak256("test-pq-pk");

        bountyVault = payable(factory.deployVault(ecdsaSigner, 2, pq, bytes32(0)));
        booster = new PQVaultBountyBoost(bountyVault);

        vm.deal(alice, 10 ether);
        vm.deal(bob, 10 ether);
    }

    function test_ReceiveForwards100PercentToPQVault() external {
        vm.expectEmit(true, false, false, true, address(booster));
        emit PQVaultBountyBoost.BountyBoosted(alice, 1 ether, 1 ether);

        vm.prank(alice);
        (bool ok, ) = address(booster).call{value: 1 ether}("");
        assertTrue(ok);

        assertEq(bountyVault.balance, 1 ether);
        assertEq(address(booster).balance, 0);
        assertEq(booster.totalContributed(), 1 ether);
        assertEq(booster.contributions(alice), 1 ether);
    }

    function test_MultipleContributorsAccumulateIntoBountyVault() external {
        vm.prank(alice);
        (bool ok1, ) = address(booster).call{value: 0.25 ether}("");
        assertTrue(ok1);

        vm.prank(bob);
        booster.boost{value: 0.75 ether}();

        assertEq(bountyVault.balance, 1 ether);
        assertEq(address(booster).balance, 0);
        assertEq(booster.totalContributed(), 1 ether);
        assertEq(booster.contributions(alice), 0.25 ether);
        assertEq(booster.contributions(bob), 0.75 ether);
    }

    function test_RevertsOnZeroAddressOrZeroValue() external {
        vm.expectRevert(PQVaultBountyBoost.ZeroAddress.selector);
        new PQVaultBountyBoost(payable(address(0)));

        vm.prank(alice);
        vm.expectRevert(PQVaultBountyBoost.ZeroValue.selector);
        booster.boost{value: 0}();

        vm.expectRevert(PQVaultBountyBoost.ZeroValue.selector);
        booster.sweep();
    }

    function test_SweepForwardsForceSentEth() external {
        vm.deal(address(booster), 0.5 ether);
        assertEq(address(booster).balance, 0.5 ether);

        vm.expectEmit(false, false, false, true, address(booster));
        emit PQVaultBountyBoost.BountySwept(0.5 ether, 0.5 ether);
        booster.sweep();

        assertEq(address(booster).balance, 0);
        assertEq(bountyVault.balance, 0.5 ether);
    }
}
