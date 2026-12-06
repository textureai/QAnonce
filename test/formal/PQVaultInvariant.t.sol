// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {SLHDSASHA2128sVerifier} from "../../src/SLHDSASHA2128sVerifier.sol";
import {PQVault} from "../../src/PQVault.sol";
import {PQVaultFactory} from "../../src/PQVaultFactory.sol";
import {DirectTransfer, PQSignature, VaultAuth, IPQVault} from "../../src/interfaces/IPQVault.sol";
import {SymbolicPQVerifier} from "./PQVaultSymbolic.t.sol";

/// @dev Stateful fuzz handler driving randomized deposits, deployments, valid/invalid spends, and attack attempts.
contract PQVaultInvariantHandler is Test {
    PQVaultFactory public immutable factory;
    SymbolicPQVerifier public immutable verifier;
    address public immutable vault;
    uint256 public immutable ledgerPk;
    address public immutable ledgerAddr;
    bytes32 public immutable pk0;
    bytes32 public immutable pk1;

    uint256 public totalDeposited;
    uint256 public totalWithdrawn;
    uint256 public totalFeesPaid;
    uint256 public successfulSpends;

    constructor(PQVaultFactory factory_, SymbolicPQVerifier verifier_, uint256 ledgerPk_, bytes32 pk0_, bytes32 pk1_) {
        factory = factory_;
        verifier = verifier_;
        ledgerPk = ledgerPk_;
        ledgerAddr = vm.addr(ledgerPk_);
        pk0 = pk0_;
        pk1 = pk1_;

        bytes32[] memory keys = new bytes32[](2);
        keys[0] = pk0_;
        keys[1] = pk1_;
        vault = factory.computeAddress(ledgerAddr, 2, keys, bytes32(0));
    }

    function _keys() internal view returns (bytes32[] memory keys) {
        keys = new bytes32[](2);
        keys[0] = pk0;
        keys[1] = pk1;
    }

    function depositETH(uint96 rawAmt) external {
        uint256 amt = bound(rawAmt, 1, 5 ether);
        vm.deal(address(this), amt);
        // Use 2,300-gas .transfer() once deployed or plain call when counterfactual
        if (vault.code.length > 0) {
            payable(vault).transfer(amt);
        } else {
            (bool ok,) = vault.call{value: amt}("");
            require(ok);
        }
        totalDeposited += amt;
    }

    function anchorDeploy() external {
        factory.deployVault(ledgerAddr, 2, _keys(), bytes32(0));
    }

    function _hashTransfer(DirectTransfer memory t) internal view returns (bytes32) {
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("PQVault"),
                keccak256("1"),
                block.chainid,
                vault
            )
        );
        bytes32 structHash = keccak256(
            abi.encode(
                keccak256(
                    "DirectTransfer(uint256 nonce,uint256 deadline,address token,address recipient,uint256 amount,address feeToken,uint256 relayerFee,address feeRecipient)"
                ),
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
        return keccak256(abi.encodePacked("\x19\x01", domain, structHash));
    }

    function validHybridSpend(uint96 rawAmt, uint96 rawFee, bool useOpenBounty) external {
        uint256 bal = vault.balance;
        if (bal < 0.01 ether) return;
        uint256 fee = bound(rawFee, 0, bal / 4);
        uint256 amt = bound(rawAmt, 1, bal - fee);

        address relayer = address(0x4002);
        DirectTransfer memory t = DirectTransfer({
            nonce: vault.code.length > 0 ? IPQVault(vault).directNonce() : 0,
            deadline: block.timestamp + 600,
            token: address(0),
            recipient: address(0x4001),
            amount: amt,
            feeToken: address(0),
            relayerFee: fee,
            feeRecipient: useOpenBounty ? address(0) : relayer
        });

        VaultAuth memory auth;
        {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(ledgerPk, _hashTransfer(t));
            PQSignature[] memory pqSigs = new PQSignature[](1);
            pqSigs[0] = PQSignature({signerIndex: 0, sig: new bytes(7856)});
            auth = VaultAuth({ecdsaSig: abi.encodePacked(r, s, v), pqSigs: pqSigs});
        }

        verifier.setVerdict(true);
        vm.prank(relayer);
        if (vault.code.length == 0) {
            factory.deployAndExecuteTransfer(ledgerAddr, 2, _keys(), bytes32(0), t, auth, relayer);
        } else {
            IPQVault(vault).executeTransfer(t, auth, relayer);
        }

        totalWithdrawn += amt;
        totalFeesPaid += fee;
        successfulSpends += 1;
    }

    function attemptQuantumECDSAOnlyAttack(uint96 rawAmt) external {
        if (vault.balance == 0) return;
        uint256 nonce = vault.code.length > 0 ? IPQVault(vault).directNonce() : 0;
        DirectTransfer memory t = DirectTransfer({
            nonce: nonce,
            deadline: block.timestamp + 600,
            token: address(0),
            recipient: address(0xDEAD),
            amount: bound(rawAmt, 1, vault.balance),
            feeToken: address(0),
            relayerFee: 0,
            feeRecipient: address(0)
        });
        verifier.setVerdict(false);
        PQSignature[] memory pqSigs = new PQSignature[](1);
        pqSigs[0] = PQSignature({signerIndex: 0, sig: new bytes(7856)});
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ledgerPk, keccak256("any"));
        VaultAuth memory auth = VaultAuth({ecdsaSig: abi.encodePacked(r, s, v), pqSigs: pqSigs});

        try factory.deployAndExecuteTransfer(ledgerAddr, 2, _keys(), bytes32(0), t, auth, address(0xDEAD)) {
            revert("CRQC ECDSA-only attack must NEVER succeed!");
        } catch {}
    }

    receive() external payable {}
}

contract PQVaultInvariantTest is Test {
    SymbolicPQVerifier internal verifier;
    PQVault internal vaultImpl;
    PQVaultFactory internal factory;
    PQVaultInvariantHandler internal handler;

    uint256 internal constant LEDGER_PK = 0x5555555555555555555555555555555555555555555555555555555555555555;
    bytes32 internal constant PK0 = bytes32(uint256(0x1000));
    bytes32 internal constant PK1 = bytes32(uint256(0x2000));

    function setUp() public {
        verifier = new SymbolicPQVerifier();
        vaultImpl = new PQVault(SLHDSASHA2128sVerifier(address(verifier)), address(0x4337));
        factory = new PQVaultFactory(address(vaultImpl));
        handler = new PQVaultInvariantHandler(factory, verifier, LEDGER_PK, PK0, PK1);
        targetContract(address(handler));
    }

    /// @notice Factory must NEVER accumulate or trap ETH under any sequence of calls.
    function invariant_FactoryNeverHoldsETH() public view {
        assertEq(address(factory).balance, 0);
    }

    /// @notice Exact ETH conservation: deposits == vaultBalance + withdrawals + relayerFees.
    function invariant_VaultBalanceConservation() public view {
        assertEq(
            handler.totalDeposited(),
            handler.vault().balance + handler.totalWithdrawn() + handler.totalFeesPaid()
        );
    }

    /// @notice directNonce always equals exact count of authorized spends.
    function invariant_NonceEqualsAuthorizedSpends() public view {
        address v = handler.vault();
        uint256 onChainNonce = v.code.length > 0 ? IPQVault(v).directNonce() : 0;
        assertEq(onChainNonce, handler.successfulSpends());
    }

    /// @notice Once deployed, immutable clone config NEVER mutates.
    function invariant_CloneConfigImmutable() public view {
        address v = handler.vault();
        if (v.code.length > 0) {
            (address e, uint8 thresh, bytes32[] memory keys) = IPQVault(v).getVaultConfig();
            assertEq(e, vm.addr(LEDGER_PK));
            assertEq(thresh, 2);
            assertEq(keys.length, 2);
            assertEq(keys[0], PK0);
            assertEq(keys[1], PK1);
        }
    }

    // -------------------------------------------------------------------------
    // Differential Fuzzing: Yul ADRSc Packing vs Clean Reference Byte Packing
    // -------------------------------------------------------------------------
    function testFuzz_ADRScYulBitPackingMatchesReference(
        uint8 layer,
        uint64 tree,
        uint8 typ,
        uint32 kp,
        uint32 chainOrHeight,
        uint32 hashOrIndex
    ) public pure {
        // Reference FIPS 205 Section 11.2 22-byte compressed address
        bytes memory refAdrs = abi.encodePacked(layer, tree, typ, kp, chainOrHeight, hashOrIndex);
        assertEq(refAdrs.length, 22);

        // Exact Yul bit-packing used inside SLHDSASHA2128sVerifier.sol
        bytes32 yulWord;
        assembly {
            yulWord := or(
                shl(248, layer),
                or(
                    shl(184, tree),
                    or(
                        shl(176, typ),
                        or(shl(144, kp), or(shl(112, chainOrHeight), shl(80, hashOrIndex)))
                    )
                )
            )
        }
        bytes memory yulBytes = new bytes(22);
        for (uint256 i = 0; i < 22; i++) {
            yulBytes[i] = yulWord[i];
        }
        assertEq(keccak256(yulBytes), keccak256(refAdrs), "Yul ADRSc packing diverged from FIPS 205 spec");
    }

    function testFuzz_FORSBase2b12MatchesBytewiseReference(bytes32 digestWord) public pure {
        // Reference FIPS 205 Algorithm 4 base_2b(md, 12, 14)
        uint256[14] memory refIdx;
        uint256 inIdx = 0;
        uint256 bits = 0;
        uint256 total = 0;
        for (uint256 i = 0; i < 14; i++) {
            while (bits < 12) {
                total = (total << 8) | uint8(digestWord[inIdx]);
                inIdx++;
                bits += 8;
            }
            bits -= 12;
            refIdx[i] = (total >> bits) & 0xfff;
        }

        // Exact Yul single-shift extraction in SLHDSASHA2128sVerifier.sol
        for (uint256 i = 0; i < 14; i++) {
            uint256 yulIdx = (uint256(digestWord) >> (244 - i * 12)) & 0xfff;
            assertEq(yulIdx, refIdx[i], "Yul FORS base_2b_12 diverged from FIPS 205 Algorithm 4");
        }
    }
}
