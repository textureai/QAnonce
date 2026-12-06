// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {SLHDSASHA2128sVerifier} from "../src/SLHDSASHA2128sVerifier.sol";
import {PQVault} from "../src/PQVault.sol";
import {PQVaultFactory} from "../src/PQVaultFactory.sol";
import {
    Call,
    DirectTransfer,
    DirectExecution,
    PQSignature,
    VaultAuth,
    PackedUserOperation,
    IPQVault
} from "../src/interfaces/IPQVault.sol";

/// @dev Standard ERC-20 mock returning bool(true).
contract MockERC20 {
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 amt) external {
        balanceOf[to] += amt;
    }

    function transfer(address to, uint256 amt) external returns (bool) {
        require(balanceOf[msg.sender] >= amt, "insufficient");
        balanceOf[msg.sender] -= amt;
        balanceOf[to] += amt;
        return true;
    }
}

/// @dev Non-standard USDT-style ERC-20 mock returning NO bytes on transfer().
contract MockUSDT {
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 amt) external {
        balanceOf[to] += amt;
    }

    function transfer(address to, uint256 amt) external {
        require(balanceOf[msg.sender] >= amt, "insufficient");
        balanceOf[msg.sender] -= amt;
        balanceOf[to] += amt;
        // Intentionally returns empty bytes like mainnet USDT
    }
}

/// @dev Non-standard ERC-20 returning uint256(2) (non-canonical bool) or 100 KB return bomb.
contract MockWeirdERC20 {
    uint256 public mode; // 0 = returns uint256(2), 1 = returns 100 KB starting with 1 (return bomb), 2 = returns 100 KB starting with 0

    function setMode(uint256 m) external {
        mode = m;
    }

    function transfer(address, uint256) external view {
        uint256 m = mode;
        assembly {
            if eq(m, 0) {
                mstore(0x00, 2)
                return(0x00, 0x20)
            }
            let size := 102400
            if eq(m, 1) {
                mstore(0x00, 1)
                return(0x00, size)
            }
            mstore(0x00, 0)
            return(0x00, size)
        }
    }
}

/// @dev Tests 2,300-gas .transfer() and .send() against deployed PQVault clones.
contract StipendSender {
    function sendViaTransfer(address payable to, uint256 amt) external payable {
        to.transfer(amt);
    }

    function sendViaSend(address payable to, uint256 amt) external payable returns (bool) {
        return to.send(amt);
    }
}

/// @dev Malicious contract attempting both same-path reentrancy and cross-path EntryPoint validateUserOp reentrancy.
contract ReentrantAttacker {
    bool public attemptedDirectReenter;
    bool public directReenterReverted;
    bool public attemptedUserOpCheck;
    uint256 public userOpValidationResult;

    address public targetVault;
    bytes public cachedDirectCalldata;
    address public mockEntryPoint;

    function arm(address vault, address ep, bytes calldata directCalldata) external {
        targetVault = vault;
        mockEntryPoint = ep;
        cachedDirectCalldata = directCalldata;
    }

    receive() external payable {
        if (!attemptedDirectReenter) {
            attemptedDirectReenter = true;
            (bool ok,) = targetVault.call(cachedDirectCalldata);
            directReenterReverted = !ok;
        }
        if (!attemptedUserOpCheck) {
            attemptedUserOpCheck = true;
            (bool ok, bytes memory ret) = mockEntryPoint.call(
                abi.encodeWithSignature("triggerValidate(address)", targetVault)
            );
            require(ok, "trigger failed");
            userOpValidationResult = abi.decode(ret, (uint256));
        }
    }
}

/// @dev Minimal EntryPoint v0.8 mock for testing validateUserOp & executeBatch.
contract MockEntryPoint {
    function callValidate(
        IPQVault vault,
        PackedUserOperation calldata userOp,
        bytes32 userOpHash,
        uint256 missingAccountFunds
    ) external returns (uint256) {
        return vault.validateUserOp(userOp, userOpHash, missingAccountFunds);
    }

    function callExecuteBatch(IPQVault vault, Call[] calldata calls) external {
        vault.executeBatch(calls);
    }

    function triggerValidate(IPQVault vault) external returns (uint256) {
        PackedUserOperation memory op;
        op.sender = address(vault);
        op.signature = new bytes(7950);
        return vault.validateUserOp(op, bytes32(uint256(1)), 0);
    }

    receive() external payable {}
}

contract PQVaultTest is Test {
    address internal constant DEPLOYER = address(0x1111111111111111111111111111111111111111);
    uint256 internal constant LEDGER_PK = 0xA11CE00000000000000000000000000000000000000000000000000000000001;
    address internal ledgerAddr;

    address internal constant RECIPIENT = 0xBEEf000000000000000000000000000000000001;
    address internal constant RELAYER = 0xcafE000000000000000000000000000000000001;
    address internal constant RELAYER_PAYOUT = 0xCAFE000000000000000000000000000000000002;
    uint256 internal constant DEADLINE = 2_000_000_000;

    uint256 private constant SECP256K1_N =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    SLHDSASHA2128sVerifier internal verifier;
    MockEntryPoint internal entryPoint;
    PQVault internal vaultImpl;
    PQVaultFactory internal factory;
    MockERC20 internal usdc;
    MockUSDT internal usdt;
    StipendSender internal stipendSender;

    bytes32[7] internal pks;

    function setUp() public {
        ledgerAddr = vm.addr(LEDGER_PK);

        // Deterministic deployment from DEPLOYER so vault addresses & EIP-712 digests are 100% fixed
        vm.startPrank(DEPLOYER);
        verifier = new SLHDSASHA2128sVerifier();
        entryPoint = new MockEntryPoint();
        vaultImpl = new PQVault(verifier, address(entryPoint));
        factory = new PQVaultFactory(address(vaultImpl));
        usdc = new MockERC20();
        usdt = new MockUSDT();
        stipendSender = new StipendSender();
        vm.stopPrank();

        bytes memory pkBlob = vm.readFileBinary("./test/vectors/e2e/pks.bin");
        require(pkBlob.length == 7 * 32, "missing pks.bin");
        for (uint256 i = 0; i < 7; i++) {
            bytes32 k;
            assembly {
                k := mload(add(add(pkBlob, 32), mul(i, 32)))
            }
            pks[i] = k;
        }
    }

    function _pkArray1(bytes32 a) internal pure returns (bytes32[] memory arr) {
        arr = new bytes32[](1);
        arr[0] = a;
    }

    function _pkArray2(bytes32 a, bytes32 b) internal pure returns (bytes32[] memory arr) {
        arr = new bytes32[](2);
        arr[0] = a;
        arr[1] = b;
    }

    function _pkArray7() internal view returns (bytes32[] memory arr) {
        arr = new bytes32[](7);
        for (uint256 i = 0; i < 7; i++) {
            arr[i] = pks[i];
        }
    }

    function _ecdsaSign(uint256 privKey, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privKey, digest);
        return abi.encodePacked(r, s, v);
    }

    function _loadSig(string memory name) internal view returns (bytes memory) {
        return vm.readFileBinary(string.concat("./test/vectors/e2e/", name, ".sig"));
    }

    function _eip712Domain(address verifyingContract) internal view returns (bytes32) {
        bytes32 typehash = keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
        return keccak256(
            abi.encode(typehash, keccak256("PQVault"), keccak256("1"), block.chainid, verifyingContract)
        );
    }

    function _hashTransferFor(address vault, DirectTransfer memory t) internal view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                vaultImpl.DIRECT_TRANSFER_TYPEHASH(),
                t.nonce,
                t.deadline,
                t.token,
                t.recipient,
                t.amount,
                t.feeToken,
                t.relayerFee,
                t.feeRecipient
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", _eip712Domain(vault), structHash));
    }

    function _hashExecFor(address vault, DirectExecution memory e) internal view returns (bytes32) {
        bytes32[] memory callHashes = new bytes32[](e.calls.length);
        for (uint256 i = 0; i < e.calls.length; i++) {
            callHashes[i] = keccak256(
                abi.encode(vaultImpl.CALL_TYPEHASH(), e.calls[i].target, e.calls[i].value, keccak256(e.calls[i].data))
            );
        }
        bytes32 callsHash;
        assembly {
            callsHash := keccak256(add(callHashes, 0x20), shl(5, mload(callHashes)))
        }
        bytes32 structHash = keccak256(
            abi.encode(
                vaultImpl.DIRECT_EXEC_TYPEHASH(),
                e.nonce,
                e.deadline,
                e.feeToken,
                e.relayerFee,
                e.feeRecipient,
                callsHash
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", _eip712Domain(vault), structHash));
    }

    // -------------------------------------------------------------------------
    // Helper to dump deterministic E2E digests for offline Python SLH-DSA signing
    // -------------------------------------------------------------------------

    function test_DumpE2EDigests() public view {
        // Scenario 1: Mode 0 Pure PQ ETH deployAndExecuteTransfer (designated feeRecipient = RELAYER)
        address v0 = factory.computeAddress(address(0), 1, _pkArray1(pks[0]), bytes32(0));
        DirectTransfer memory t0 = DirectTransfer({
            nonce: 0,
            deadline: DEADLINE,
            token: address(0),
            recipient: RECIPIENT,
            amount: 1 ether,
            feeToken: address(0),
            relayerFee: 0.01 ether,
            feeRecipient: RELAYER
        });
        console2.log("DIGEST_MODE0_ETH:", vm.toString(_hashTransferFor(v0, t0)));

        // Scenario 2: Mode 0 Open-Bounty (feeRecipient = address(0)) with userSalt = 1
        address v0b = factory.computeAddress(address(0), 1, _pkArray1(pks[0]), bytes32(uint256(1)));
        DirectTransfer memory t0b = DirectTransfer({
            nonce: 0,
            deadline: DEADLINE,
            token: address(0),
            recipient: RECIPIENT,
            amount: 0.5 ether,
            feeToken: address(usdt),
            relayerFee: 25e6,
            feeRecipient: address(0)
        });
        console2.log("DIGEST_MODE0_BOUNTY:", vm.toString(_hashTransferFor(v0b, t0b)));

        // Scenario 3: Mode 1 Strict Hybrid 2-of-2 (Ledger + PK[0]), ERC-20 transfer + USDT fee
        address v1 = factory.computeAddress(ledgerAddr, 2, _pkArray1(pks[0]), bytes32(0));
        DirectTransfer memory t1 = DirectTransfer({
            nonce: 0,
            deadline: DEADLINE,
            token: address(usdc),
            recipient: RECIPIENT,
            amount: 50_000e6,
            feeToken: address(usdt),
            relayerFee: 15e6,
            feeRecipient: RELAYER
        });
        console2.log("DIGEST_MODE1_HYBRID:", vm.toString(_hashTransferFor(v1, t1)));

        // Scenario 4: Mode 2 Hybrid 2-of-3 Quantum Recovery (Ledger + [PK[0], PK[1]]), spending purely with PK[0]+PK[1]
        address v2 = factory.computeAddress(ledgerAddr, 2, _pkArray2(pks[0], pks[1]), bytes32(0));
        DirectTransfer memory t2 = DirectTransfer({
            nonce: 0,
            deadline: DEADLINE,
            token: address(0),
            recipient: RECIPIENT,
            amount: 2 ether,
            feeToken: address(0),
            relayerFee: 0.02 ether,
            feeRecipient: RELAYER
        });
        console2.log("DIGEST_MODE2_RECOVERY:", vm.toString(_hashTransferFor(v2, t2)));

        // Scenario 5: Mode 3 PQ Multi-Sig 4-of-7 batched deployAndExecuteDirect (signers 0, 2, 4, 6)
        address v3 = factory.computeAddress(address(0), 4, _pkArray7(), bytes32(0));
        Call[] memory calls3 = new Call[](2);
        calls3[0] = Call({target: RECIPIENT, value: 1 ether, data: ""});
        calls3[1] = Call({
            target: address(usdc),
            value: 0,
            data: abi.encodeWithSelector(MockERC20.transfer.selector, RECIPIENT, 1000e6)
        });
        DirectExecution memory e3 = DirectExecution({
            nonce: 0,
            deadline: DEADLINE,
            feeToken: address(0),
            relayerFee: 0.05 ether,
            feeRecipient: RELAYER,
            calls: calls3
        });
        console2.log("DIGEST_MODE3_4OF7:", vm.toString(_hashExecFor(v3, e3)));

        // Scenario 6: Reentrancy test on Mode 0 (userSalt = 2) -> target is deterministic attacker address
        // (Attacker will be deployed by DEPLOYER at a fixed address in the test, or we use fixed address 0x9999...)
        address attackerAddr = address(0x9999999999999999999999999999999999999999);
        address vReent = factory.computeAddress(address(0), 1, _pkArray1(pks[0]), bytes32(uint256(2)));
        Call[] memory callsR = new Call[](1);
        callsR[0] = Call({target: attackerAddr, value: 0.1 ether, data: ""});
        DirectExecution memory eR = DirectExecution({
            nonce: 0,
            deadline: DEADLINE,
            feeToken: address(0),
            relayerFee: 0,
            feeRecipient: address(0),
            calls: callsR
        });
        console2.log("DIGEST_REENTRANCY:", vm.toString(_hashExecFor(vReent, eR)));

        // Scenario 7: ERC-4337 validateUserOp on Mode 0 (fixed userOpHash)
        bytes32 userOpHash = keccak256("PQVault-E2E-UserOpHash-v0.8");
        console2.log("DIGEST_4337_USEROP:", vm.toString(userOpHash));
    }

    // -------------------------------------------------------------------------
    // 1. Clone Mechanics, 2,300-Gas Stipends & Factory Invariants
    // -------------------------------------------------------------------------

    function test_CloneBytecodeAndConfigIntrospection() public {
        // Mode 0 (n = 1)
        uint256 g0 = gasleft();
        address v0 = factory.deployVault(address(0), 1, _pkArray1(pks[0]), bytes32(0));
        uint256 deployGasN1 = g0 - gasleft();
        console2.log("Clone deploy gas (n=1):", deployGasN1, "runtime bytes:", v0.code.length);

        (address e0, uint8 t0, bytes32[] memory k0) = IPQVault(v0).getVaultConfig();
        assertEq(e0, address(0));
        assertEq(t0, 1);
        assertEq(k0.length, 1);
        assertEq(k0[0], pks[0]);
        assertEq(v0.code.length, 51 + 22 + 32);

        // Mode 3 (n = 7)
        uint256 g7 = gasleft();
        address v7 = factory.deployVault(address(0), 4, _pkArray7(), bytes32(0));
        uint256 deployGasN7 = g7 - gasleft();
        console2.log("Clone deploy gas (n=7):", deployGasN7, "runtime bytes:", v7.code.length);

        (address e7, uint8 t7, bytes32[] memory k7) = IPQVault(v7).getVaultConfig();
        assertEq(e7, address(0));
        assertEq(t7, 4);
        assertEq(k7.length, 7);
        for (uint256 i = 0; i < 7; i++) assertEq(k7[i], pks[i]);
        assertEq(v7.code.length, 51 + 22 + 7 * 32);

        // Idempotent re-deploy returns same address without reverting
        assertEq(factory.deployVault(address(0), 4, _pkArray7(), bytes32(0)), v7);
    }

    function test_PlainETHReceive_2300GasTransferAndSend() public {
        address payable vault = payable(factory.deployVault(ledgerAddr, 2, _pkArray1(pks[0]), bytes32(0)));
        vm.deal(address(this), 5 ether);

        // Solidity .transfer() forwards strictly 2,300 gas — MUST succeed via early-STOP shortcut!
        stipendSender.sendViaTransfer{value: 1 ether}(vault, 1 ether);
        assertEq(vault.balance, 1 ether);

        // Solidity .send() forwards strictly 2,300 gas — MUST return true!
        bool ok = stipendSender.sendViaSend{value: 1 ether}(vault, 1 ether);
        assertTrue(ok, "2300-gas .send() failed");
        assertEq(vault.balance, 2 ether);
    }

    function test_FactoryValidationInvariants() public {
        bytes32[] memory empty = new bytes32[](0);
        vm.expectRevert(PQVaultFactory.InvalidPQKeyCount.selector);
        factory.deployVault(address(0), 1, empty, bytes32(0));

        bytes32[] memory eight = new bytes32[](8);
        for (uint256 i = 0; i < 8; i++) eight[i] = bytes32(i + 1);
        vm.expectRevert(PQVaultFactory.InvalidPQKeyCount.selector);
        factory.deployVault(address(0), 1, eight, bytes32(0));

        // Unsorted keys
        vm.expectRevert(PQVaultFactory.UnsortedOrZeroPQKey.selector);
        factory.deployVault(address(0), 1, _pkArray2(pks[1], pks[0]), bytes32(0));

        // Duplicate keys
        vm.expectRevert(PQVaultFactory.UnsortedOrZeroPQKey.selector);
        factory.deployVault(address(0), 2, _pkArray2(pks[0], pks[0]), bytes32(0));

        // Zero key
        vm.expectRevert(PQVaultFactory.UnsortedOrZeroPQKey.selector);
        factory.deployVault(address(0), 1, _pkArray1(bytes32(0)), bytes32(0));

        // Threshold > 4 (EIP-7825 bound)
        vm.expectRevert(PQVaultFactory.InvalidThreshold.selector);
        factory.deployVault(address(0), 5, _pkArray7(), bytes32(0));

        // Hybrid mode with threshold = 1 (would allow ECDSA alone!) -> FORBIDDEN
        vm.expectRevert(PQVaultFactory.InvalidThreshold.selector);
        factory.deployVault(ledgerAddr, 1, _pkArray1(pks[0]), bytes32(0));

        // Pure PQ with threshold = 0 -> FORBIDDEN
        vm.expectRevert(PQVaultFactory.InvalidThreshold.selector);
        factory.deployVault(address(0), 0, _pkArray1(pks[0]), bytes32(0));
    }

    function test_OnlyCloneDirectCallGuardAndFactoryRejectsETH() public {
        vm.expectRevert(PQVault.OnlyClone.selector);
        vaultImpl.getVaultConfig();

        DirectTransfer memory t;
        VaultAuth memory auth;
        vm.expectRevert(PQVault.OnlyClone.selector);
        vaultImpl.executeTransfer(t, auth, address(0));

        vm.expectRevert(PQVault.OnlyClone.selector);
        vaultImpl.executeBatch(new Call[](0));

        // Factory has no receive() -> must reject raw ETH
        vm.deal(address(this), 1 ether);
        (bool ok,) = address(factory).call{value: 0.1 ether}("");
        assertFalse(ok, "Factory must reject ETH");
    }

    function test_TokenReceiverHooksAndERC165() public {
        address vault = factory.deployVault(address(0), 1, _pkArray1(pks[0]), bytes32(0));
        PQVault v = PQVault(payable(vault));
        assertEq(v.onERC721Received(address(0), address(0), 1, ""), bytes4(0x150b7a02));
        assertEq(v.onERC1155Received(address(0), address(0), 1, 1, ""), bytes4(0xf23a6e61));
        uint256[] memory empty = new uint256[](0);
        assertEq(v.onERC1155BatchReceived(address(0), address(0), empty, empty, ""), bytes4(0xbc197c81));
        assertTrue(v.supportsInterface(0x01ffc9a7)); // IERC165
        assertTrue(v.supportsInterface(0x150b7a02)); // IERC721Receiver
        assertTrue(v.supportsInterface(0x4e2312e0)); // IERC1155Receiver
        assertTrue(v.supportsInterface(0x19822f7c)); // IAccount
        assertFalse(v.supportsInterface(0x1626ba7e)); // ERC-1271 explicitly omitted in v1
    }

    // -------------------------------------------------------------------------
    // 2. End-to-End Real SLH-DSA-SHA2-128s Vault Execution Tests
    // -------------------------------------------------------------------------

    function test_E2E_Mode0_PurePQ_AtomicDeployAndExecuteTransfer_ETH() public {
        address v0 = factory.computeAddress(address(0), 1, _pkArray1(pks[0]), bytes32(0));
        assertEq(v0.code.length, 0, "must start counterfactual");
        vm.deal(v0, 2 ether);

        DirectTransfer memory t0 = DirectTransfer({
            nonce: 0,
            deadline: DEADLINE,
            token: address(0),
            recipient: RECIPIENT,
            amount: 1 ether,
            feeToken: address(0),
            relayerFee: 0.01 ether,
            feeRecipient: RELAYER
        });

        PQSignature[] memory pqSigs = new PQSignature[](1);
        pqSigs[0] = PQSignature({signerIndex: 0, sig: _loadSig("mode0_eth_pk0")});
        VaultAuth memory auth = VaultAuth({ecdsaSig: "", pqSigs: pqSigs});

        vm.prank(RELAYER);
        uint256 g0 = gasleft();
        address deployed = factory.deployAndExecuteTransfer(
            address(0), 1, _pkArray1(pks[0]), bytes32(0), t0, auth, address(0)
        );
        uint256 totalGas = g0 - gasleft();
        console2.log("E2E Mode 0 deployAndExecuteTransfer (ETH) execution gas:", totalGas);

        assertEq(deployed, v0);
        assertGt(v0.code.length, 0);
        assertEq(RECIPIENT.balance, 1 ether);
        assertEq(RELAYER.balance, 0.01 ether);
        assertEq(v0.balance, 0.99 ether);
        assertEq(IPQVault(v0).directNonce(), 1);

        // Replay must fail with InvalidNonce
        vm.prank(RELAYER);
        vm.expectRevert(PQVault.InvalidNonce.selector);
        IPQVault(v0).executeTransfer(t0, auth, address(0));
    }

    function test_E2E_Mode0_OpenBounty_RelayerPayoutNotTrappedInFactory() public {
        address v0b = factory.computeAddress(address(0), 1, _pkArray1(pks[0]), bytes32(uint256(1)));
        vm.deal(v0b, 1 ether);
        usdt.mint(v0b, 100e6);

        DirectTransfer memory t0b = DirectTransfer({
            nonce: 0,
            deadline: DEADLINE,
            token: address(0),
            recipient: RECIPIENT,
            amount: 0.5 ether,
            feeToken: address(usdt),
            relayerFee: 25e6,
            feeRecipient: address(0) // Open bounty!
        });

        PQSignature[] memory pqSigs = new PQSignature[](1);
        pqSigs[0] = PQSignature({signerIndex: 0, sig: _loadSig("mode0_bounty_pk0")});
        VaultAuth memory auth = VaultAuth({ecdsaSig: "", pqSigs: pqSigs});

        vm.prank(RELAYER);
        factory.deployAndExecuteTransfer(
            address(0), 1, _pkArray1(pks[0]), bytes32(uint256(1)), t0b, auth, RELAYER_PAYOUT
        );

        assertEq(RECIPIENT.balance, 0.5 ether);
        assertEq(usdt.balanceOf(RELAYER_PAYOUT), 25e6, "USDT fee must go to RELAYER_PAYOUT");
        assertEq(usdt.balanceOf(address(factory)), 0, "Factory MUST NOT trap relayer fee");
    }

    function test_E2E_Mode1_StrictHybrid2of2_ERC20_And_USDTFee_And_Malleability() public {
        address v1 = factory.computeAddress(ledgerAddr, 2, _pkArray1(pks[0]), bytes32(0));
        usdc.mint(v1, 100_000e6);
        usdt.mint(v1, 50e6);

        DirectTransfer memory t1 = DirectTransfer({
            nonce: 0,
            deadline: DEADLINE,
            token: address(usdc),
            recipient: RECIPIENT,
            amount: 50_000e6,
            feeToken: address(usdt),
            relayerFee: 15e6,
            feeRecipient: RELAYER
        });
        bytes32 digest = _hashTransferFor(v1, t1);

        PQSignature[] memory pqSigs = new PQSignature[](1);
        pqSigs[0] = PQSignature({signerIndex: 0, sig: _loadSig("mode1_hybrid_pk0")});

        // 1. PQ alone (no ECDSA) MUST fail (threshold = 2)
        {
            VaultAuth memory pqOnly = VaultAuth({ecdsaSig: "", pqSigs: pqSigs});
            vm.expectRevert(PQVault.InvalidAuth.selector);
            factory.deployAndExecuteTransfer(ledgerAddr, 2, _pkArray1(pks[0]), bytes32(0), t1, pqOnly, address(0));
        }

        // 2. High-s malleable ECDSA signature MUST fail (EIP-2)
        {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(LEDGER_PK, digest);
            bytes32 highS = bytes32(SECP256K1_N - uint256(s));
            uint8 flippedV = v == 27 ? 28 : 27;
            VaultAuth memory malleable = VaultAuth({ecdsaSig: abi.encodePacked(r, highS, flippedV), pqSigs: pqSigs});
            vm.expectRevert(PQVault.InvalidAuth.selector);
            factory.deployAndExecuteTransfer(ledgerAddr, 2, _pkArray1(pks[0]), bytes32(0), t1, malleable, address(0));
        }

        // 3. Valid Hybrid 2-of-2 (Ledger EIP-712 + SLH-DSA-SHA2-128s) succeeds!
        {
            VaultAuth memory validAuth = VaultAuth({ecdsaSig: _ecdsaSign(LEDGER_PK, digest), pqSigs: pqSigs});
            vm.prank(RELAYER);
            uint256 g0 = gasleft();
            factory.deployAndExecuteTransfer(ledgerAddr, 2, _pkArray1(pks[0]), bytes32(0), t1, validAuth, address(0));
            console2.log("E2E Mode 1 Hybrid 2-of-2 (ERC20 + USDT fee) execution gas:", g0 - gasleft());
        }

        assertEq(usdc.balanceOf(RECIPIENT), 50_000e6);
        assertEq(usdt.balanceOf(RELAYER), 15e6);
        assertEq(IPQVault(v1).directNonce(), 1);
    }

    function test_E2E_Mode2_Hybrid2of3_QuantumRecovery_WithoutECDSA() public {
        address v2 = factory.computeAddress(ledgerAddr, 2, _pkArray2(pks[0], pks[1]), bytes32(0));
        vm.deal(v2, 3 ether);

        DirectTransfer memory t2 = DirectTransfer({
            nonce: 0,
            deadline: DEADLINE,
            token: address(0),
            recipient: RECIPIENT,
            amount: 2 ether,
            feeToken: address(0),
            relayerFee: 0.02 ether,
            feeRecipient: RELAYER
        });

        // Spend purely with PK[0] + PK[1] (empty ecdsaSig — e.g. Ledger lost or ecrecover deprecated!)
        PQSignature[] memory pqSigs = new PQSignature[](2);
        pqSigs[0] = PQSignature({signerIndex: 0, sig: _loadSig("mode2_recovery_pk0")});
        pqSigs[1] = PQSignature({signerIndex: 1, sig: _loadSig("mode2_recovery_pk1")});
        VaultAuth memory recoveryAuth = VaultAuth({ecdsaSig: "", pqSigs: pqSigs});

        vm.prank(RELAYER);
        uint256 g0 = gasleft();
        factory.deployAndExecuteTransfer(
            ledgerAddr, 2, _pkArray2(pks[0], pks[1]), bytes32(0), t2, recoveryAuth, address(0)
        );
        console2.log("E2E Mode 2 Hybrid 2-of-3 Pure-PQ Recovery execution gas:", g0 - gasleft());

        assertEq(RECIPIENT.balance, 2 ether);
        assertEq(RELAYER.balance, 0.02 ether);
    }

    function test_E2E_Mode3_PQMultiSig_4of7_UnderEIP7825() public {
        address v3 = factory.computeAddress(address(0), 4, _pkArray7(), bytes32(0));
        vm.deal(v3, 2 ether);
        usdc.mint(v3, 5000e6);

        Call[] memory calls3 = new Call[](2);
        calls3[0] = Call({target: RECIPIENT, value: 1 ether, data: ""});
        calls3[1] = Call({
            target: address(usdc),
            value: 0,
            data: abi.encodeWithSelector(MockERC20.transfer.selector, RECIPIENT, 1000e6)
        });
        DirectExecution memory e3 = DirectExecution({
            nonce: 0,
            deadline: DEADLINE,
            feeToken: address(0),
            relayerFee: 0.05 ether,
            feeRecipient: RELAYER,
            calls: calls3
        });

        PQSignature[] memory pqSigs = new PQSignature[](4);
        pqSigs[0] = PQSignature({signerIndex: 0, sig: _loadSig("mode3_4of7_pk0")});
        pqSigs[1] = PQSignature({signerIndex: 2, sig: _loadSig("mode3_4of7_pk2")});
        pqSigs[2] = PQSignature({signerIndex: 4, sig: _loadSig("mode3_4of7_pk4")});
        pqSigs[3] = PQSignature({signerIndex: 6, sig: _loadSig("mode3_4of7_pk6")});

        // Test duplicate signerIndex rejection (4 copies of valid signer 0)
        PQSignature[] memory dupSigs = new PQSignature[](4);
        for (uint256 i = 0; i < 4; i++) dupSigs[i] = pqSigs[0];
        vm.expectRevert(PQVault.InvalidAuth.selector);
        factory.deployAndExecuteDirect(
            address(0), 4, _pkArray7(), bytes32(0), e3, VaultAuth({ecdsaSig: "", pqSigs: dupSigs}), address(0)
        );

        // Test unsorted signerIndex rejection (swap 0 and 2)
        PQSignature[] memory unsorted = new PQSignature[](4);
        unsorted[0] = pqSigs[1];
        unsorted[1] = pqSigs[0];
        unsorted[2] = pqSigs[2];
        unsorted[3] = pqSigs[3];
        vm.expectRevert(PQVault.InvalidAuth.selector);
        factory.deployAndExecuteDirect(
            address(0), 4, _pkArray7(), bytes32(0), e3, VaultAuth({ecdsaSig: "", pqSigs: unsorted}), address(0)
        );

        // Execute valid 4-of-7 batched deployAndExecuteDirect!
        vm.prank(RELAYER);
        uint256 g0 = gasleft();
        factory.deployAndExecuteDirect(
            address(0), 4, _pkArray7(), bytes32(0), e3, VaultAuth({ecdsaSig: "", pqSigs: pqSigs}), address(0)
        );
        uint256 gasUsed = g0 - gasleft();
        console2.log("E2E Mode 3 4-of-7 PQ Multi-Sig (2-call batch) execution gas:", gasUsed);
        // Must stay massively under Ethereum L1 EIP-7825 16,777,216 gas cap (leaving >10M headroom!)
        assertLt(gasUsed + 550_000, 16_777_216, "Breached EIP-7825 L1 tx cap");

        assertEq(RECIPIENT.balance, 1 ether);
        assertEq(usdc.balanceOf(RECIPIENT), 1000e6);
        assertEq(RELAYER.balance, 0.05 ether);
    }

    function test_E2E_ReentrancyAndCrossPathValidateUserOpBlocked() public {
        address attackerAddr = address(0x9999999999999999999999999999999999999999);
        vm.etch(attackerAddr, address(new ReentrantAttacker()).code);
        ReentrantAttacker attacker = ReentrantAttacker(payable(attackerAddr));

        address vReent = factory.deployVault(address(0), 1, _pkArray1(pks[0]), bytes32(uint256(2)));
        vm.deal(vReent, 1 ether);

        Call[] memory callsR = new Call[](1);
        callsR[0] = Call({target: attackerAddr, value: 0.1 ether, data: ""});
        DirectExecution memory eR = DirectExecution({
            nonce: 0,
            deadline: DEADLINE,
            feeToken: address(0),
            relayerFee: 0,
            feeRecipient: address(0),
            calls: callsR
        });

        PQSignature[] memory pqSigs = new PQSignature[](1);
        pqSigs[0] = PQSignature({signerIndex: 0, sig: _loadSig("reentrancy_pk0")});
        VaultAuth memory auth = VaultAuth({ecdsaSig: "", pqSigs: pqSigs});

        attacker.arm(vReent, address(entryPoint), abi.encodeCall(IPQVault.executeDirect, (eR, auth, attackerAddr)));
        IPQVault(vReent).executeDirect(eR, auth, address(0));

        assertTrue(attacker.attemptedDirectReenter(), "must have tried direct reenter");
        assertTrue(attacker.directReenterReverted(), "direct reentrancy must revert");
        assertTrue(attacker.attemptedUserOpCheck(), "must have tried cross-path validateUserOp");
        assertEq(attacker.userOpValidationResult(), 1, "cross-path validateUserOp must return SIG_VALIDATION_FAILED (1)");
        assertEq(vReent.balance, 0.9 ether, "only 0.1 ETH transferred");
    }

    function test_E2E_ERC4337_ValidateUserOp_ValidMalformedAndDummyGasEstimation() public {
        address v0 = factory.deployVault(address(0), 1, _pkArray1(pks[0]), bytes32(0));
        vm.deal(v0, 1 ether);

        bytes32 userOpHash = keccak256("PQVault-E2E-UserOpHash-v0.8");
        PQSignature[] memory pqSigs = new PQSignature[](1);
        pqSigs[0] = PQSignature({signerIndex: 0, sig: _loadSig("userop_pk0")});
        VaultAuth memory validAuth = VaultAuth({ecdsaSig: "", pqSigs: pqSigs});

        PackedUserOperation memory op;
        op.sender = v0;
        op.signature = abi.encode(validAuth);

        // 1. Valid real SLH-DSA UserOp returns 0 and pays missingAccountFunds
        uint256 g0 = gasleft();
        uint256 res = entryPoint.callValidate(IPQVault(v0), op, userOpHash, 0.005 ether);
        uint256 valGas = g0 - gasleft();
        console2.log("E2E ERC-4337 validateUserOp (1 PQ sig) gas:", valGas);
        assertEq(res, 0, "valid UserOp must return 0");
        assertEq(address(entryPoint).balance, 0.005 ether);

        // 2. Malformed/garbage bytes MUST return 1 (NEVER revert!)
        op.signature = hex"deadbeef";
        assertEq(entryPoint.callValidate(IPQVault(v0), op, userOpHash, 0), 1);

        op.signature = new bytes(8000); // Invalid ABI offsets of length >= 7900
        assertEq(entryPoint.callValidate(IPQVault(v0), op, userOpHash, 0), 1);

        // 3. Hybrid Mode dummy ECDSA + dummy PQ MUST NOT short-circuit (accurate bundler gas estimation!)
        address v1 = factory.deployVault(ledgerAddr, 2, _pkArray1(pks[0]), bytes32(0));
        PQSignature[] memory dummyPQs = new PQSignature[](1);
        dummyPQs[0] = PQSignature({signerIndex: 0, sig: new bytes(7856)});
        VaultAuth memory dummyHybrid = VaultAuth({ecdsaSig: new bytes(65), pqSigs: dummyPQs});
        op.sender = v1;
        op.signature = abi.encode(dummyHybrid);

        uint256 gd0 = gasleft();
        uint256 dummyRes = entryPoint.callValidate(IPQVault(v1), op, userOpHash, 0);
        uint256 dummyGas = gd0 - gasleft();
        console2.log("E2E ERC-4337 Hybrid dummy-sig gas (non-short-circuiting):", dummyGas);
        assertEq(dummyRes, 1, "dummy hybrid sig must fail");
        assertGt(dummyGas, 600_000, "MUST NOT short-circuit before SLH-DSA verifier!");
    }

    function test_RedTeam_H1_ValidateUserOp_LowGasOOGReverts_And_AliasingBombBlocked() public {
        address v0 = factory.deployVault(address(0), 1, _pkArray1(pks[0]), bytes32(0));
        vm.deal(v0, 1 ether);
        bytes32 userOpHash = keccak256("PQVault-E2E-UserOpHash-v0.8");

        // H-1a: Under-gassed validateUserOp MUST revert (OOG) rather than swallowing OOG into SIG_VALIDATION_FAILED (1)
        PQSignature[] memory pqSigs = new PQSignature[](1);
        pqSigs[0] = PQSignature({signerIndex: 0, sig: _loadSig("userop_pk0")});
        PackedUserOperation memory op;
        op.sender = v0;
        op.signature = abi.encode(VaultAuth({ecdsaSig: "", pqSigs: pqSigs}));

        vm.prank(address(entryPoint));
        (bool ok,) = v0.call{gas: 200_000}(
            abi.encodeCall(IPQVault.validateUserOp, (op, userOpHash, 0))
        );
        assertFalse(ok, "H-1a: under-gassed validateUserOp MUST revert instead of returning 1");

        // H-1b: Crafted ABI pointer-aliasing bomb (pqSigs.length = 500) MUST return 1 in O(1) gas without OOG
        // Layout: [0x20][ecdsaOff=0x40][pqArrOff=0x60][ecdsaLen=0][pqLen=500][500 zeros...]
        bytes memory bomb = new bytes(0x80 + 500 * 32);
        assembly {
            mstore(add(bomb, 0x20), 0x20) // outer struct offset
            mstore(add(bomb, 0x40), 0x40) // ecdsaSig offset
            mstore(add(bomb, 0x60), 0x60) // pqSigs offset
            mstore(add(bomb, 0x80), 0)    // ecdsaSig length = 0
            mstore(add(bomb, 0xa0), 500)  // pqSigs length = 500 (> numKeys = 1)
        }
        op.signature = bomb;
        bytes memory bombCalldata = abi.encodeCall(IPQVault.validateUserOp, (op, userOpHash, 0));
        vm.prank(address(entryPoint));
        uint256 g0 = gasleft();
        (bool bombOk, bytes memory bombRet) = v0.call(bombCalldata);
        uint256 gasUsed = g0 - gasleft();
        assertTrue(bombOk, "H-1b: ABI aliasing bomb call must not revert");
        assertEq(abi.decode(bombRet, (uint256)), 1, "H-1b: ABI aliasing bomb must return 1");
        assertLt(gasUsed, 200_000, "H-1b: ABI aliasing bomb must reject without OOG (inner validateUserOp ~2.7k gas)");
    }

    function test_RedTeam_L1_And_L2_ImplRejectsETH_And_ERC20ReturnBombCapped() public {
        // L-1: Direct ETH & ERC-721/1155 safe transfers to PQVault implementation singleton MUST revert (no trapped funds/NFTs)
        (bool sentImpl,) = address(vaultImpl).call{value: 0.1 ether}("");
        assertFalse(sentImpl, "L-1: PQVault implementation must reject plain ETH");
        vm.expectRevert(PQVault.OnlyClone.selector);
        vaultImpl.onERC721Received(address(this), address(this), 1, "");
        vm.expectRevert(PQVault.OnlyClone.selector);
        vaultImpl.onERC1155Received(address(this), address(this), 1, 1, "");
        uint256[] memory emptyIds = new uint256[](0);
        vm.expectRevert(PQVault.OnlyClone.selector);
        vaultImpl.onERC1155BatchReceived(address(this), address(this), emptyIds, emptyIds, "");

        // L-2: Weird ERC-20 returning uint256(2) reverts cleanly, and 100KB return bomb doesn't expand memory
        MockWeirdERC20 weird = new MockWeirdERC20();
        address v0 = factory.deployVault(address(0), 1, _pkArray1(pks[0]), bytes32(uint256(99)));
        vm.deal(v0, 1 ether);

        DirectTransfer memory tw = DirectTransfer({
            nonce: 0,
            deadline: DEADLINE,
            token: address(weird),
            recipient: RECIPIENT,
            amount: 100,
            feeToken: address(0),
            relayerFee: 0,
            feeRecipient: address(0)
        });
        // Use SymbolicPQVerifier or direct mock via etched verifier to test transfer behavior cleanly
        address mockV = address(0x1111111111111111111111111111111111111122);
        // Deploy a clone whose impl points to an always-true verifier for isolated _transferAsset testing
        AlwaysTrueVerifier atv = new AlwaysTrueVerifier();
        PQVault implAtv = new PQVault(SLHDSASHA2128sVerifier(address(atv)), address(entryPoint));
        PQVaultFactory facAtv = new PQVaultFactory(address(implAtv));
        address vAtv = facAtv.deployVault(address(0), 1, _pkArray1(pks[0]), bytes32(0));
        PQSignature[] memory dummy = new PQSignature[](1);
        dummy[0] = PQSignature({signerIndex: 0, sig: new bytes(7856)});
        VaultAuth memory auth = VaultAuth({ecdsaSig: "", pqSigs: dummy});
        mockV; // silence unused warning

        // Mode 0: returns uint256(2) -> MUST revert ERC20TransferFailed()
        weird.setMode(0);
        vm.expectRevert(PQVault.ERC20TransferFailed.selector);
        IPQVault(vAtv).executeTransfer(tw, auth, address(0));

        // Mode 2: returns 100KB starting with uint256(0) -> MUST revert ERC20TransferFailed() with bounded gas
        weird.setMode(2);
        uint256 g0 = gasleft();
        vm.expectRevert(PQVault.ERC20TransferFailed.selector);
        IPQVault(vAtv).executeTransfer(tw, auth, address(0));
        assertLt(g0 - gasleft(), 300_000, "L-2: 100KB return bomb must not expand caller memory");

        // Mode 1: returns 100KB starting with uint256(1) -> succeeds (first 32 bytes == 1, return data capped!)
        weird.setMode(1);
        uint256 g1 = gasleft();
        IPQVault(vAtv).executeTransfer(tw, auth, address(0));
        assertLt(g1 - gasleft(), 300_000, "L-2: 100KB return bomb must not expand caller memory on success");
    }
}

contract AlwaysTrueVerifier {
    function verifyDigest(bytes32, bytes32, bytes calldata, bytes calldata sig) external pure returns (bool) {
        return sig.length == 7856;
    }
}
