// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {SLHDSASHA2128sVerifier} from "../src/SLHDSASHA2128sVerifier.sol";

contract SLHDSASHA2128sVerifierTest is Test {
    SLHDSASHA2128sVerifier internal verifier;

    function setUp() public {
        verifier = new SLHDSASHA2128sVerifier();
    }

    function _loadVector(uint256 idx)
        internal
        view
        returns (bytes32 pk, bool expected, uint32 tcId, bytes memory ctx, bytes memory message, bytes memory sig)
    {
        bytes memory raw = vm.readFileBinary(string.concat("./test/vectors/acvp/", vm.toString(idx), ".bin"));
        uint256 pos = 0;
        assembly {
            pk := mload(add(raw, 32))
        }
        pos = 32;
        expected = raw[pos] == 0x01;
        pos += 1;
        tcId = uint32(bytes4(_slice(raw, pos, 4)));
        pos += 4;
        uint32 ctxLen = uint32(bytes4(_slice(raw, pos, 4)));
        pos += 4;
        ctx = _slice(raw, pos, ctxLen);
        pos += ctxLen;
        uint32 msgLen = uint32(bytes4(_slice(raw, pos, 4)));
        pos += 4;
        message = _slice(raw, pos, msgLen);
        pos += msgLen;
        uint32 sigLen = uint32(bytes4(_slice(raw, pos, 4)));
        pos += 4;
        sig = _slice(raw, pos, sigLen);
    }

    function _slice(bytes memory data, uint256 start, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = data[start + i];
        }
    }

    function test_BytecodeSizeUnderEIP170() public view {
        uint256 size = address(verifier).code.length;
        console2.log("SLHDSASHA2128sVerifier runtime bytecode size (bytes):", size);
        assertLt(size, 24576, "exceeds EIP-170");
    }

    function test_NIST_ACVP_All14PureVectors() public view {
        for (uint256 i = 0; i < 14; i++) {
            (bytes32 pk, bool expected, uint32 tcId, bytes memory ctx, bytes memory message, bytes memory sig) =
                _loadVector(i);

            uint256 g0 = gasleft();
            bool got = verifier.verify(pk, message, ctx, sig);
            uint256 gasUsed = g0 - gasleft();

            console2.log(
                string.concat(
                    "NIST tcId=",
                    vm.toString(tcId),
                    " expected=",
                    expected ? "PASS" : "FAIL",
                    " gasUsed=",
                    vm.toString(gasUsed)
                )
            );
            assertEq(got, expected, string.concat("NIST ACVP mismatch at tcId=", vm.toString(tcId)));
        }
    }

    function test_RejectInvalidLengths() public view {
        bytes32 pk = bytes32(uint256(1));
        bytes memory shortSig = new bytes(7855);
        bytes memory longSig = new bytes(7857);
        bytes memory validLenSig = new bytes(7856);
        bytes memory longCtx = new bytes(256);

        assertFalse(verifier.verify(pk, hex"01", hex"", shortSig));
        assertFalse(verifier.verify(pk, hex"01", hex"", longSig));
        assertFalse(verifier.verify(pk, hex"01", longCtx, validLenSig));

        assertFalse(verifier.verifyDigest(pk, bytes32(uint256(42)), hex"", shortSig));
        assertFalse(verifier.verifyDigest(pk, bytes32(uint256(42)), hex"", longSig));
        assertFalse(verifier.verifyDigest(pk, bytes32(uint256(42)), longCtx, validLenSig));
    }

    function test_RejectSingleBitFlipOnPassingNISTVectors() public view {
        // Indices 5 (tcId=258) and 10 (tcId=263) are the two passing NIST vectors.
        uint256[2] memory passing = [uint256(5), uint256(10)];
        for (uint256 k = 0; k < 2; k++) {
            (bytes32 pk, bool expected,, bytes memory ctx, bytes memory message, bytes memory sig) =
                _loadVector(passing[k]);
            assertTrue(expected);
            assertTrue(verifier.verify(pk, message, ctx, sig));

            // Flip bit in R (byte 0)
            sig[0] ^= 0x01;
            assertFalse(verifier.verify(pk, message, ctx, sig));
            sig[0] ^= 0x01;

            // Flip bit in FORS (byte 100)
            sig[100] ^= 0x80;
            assertFalse(verifier.verify(pk, message, ctx, sig));
            sig[100] ^= 0x80;

            // Flip bit in Hypertree last byte (byte 7855)
            sig[7855] ^= 0x01;
            assertFalse(verifier.verify(pk, message, ctx, sig));
            sig[7855] ^= 0x01;

            // Flip bit in PK.root
            assertFalse(verifier.verify(pk ^ bytes32(uint256(1)), message, ctx, sig));

            // Flip bit in PK.seed
            assertFalse(verifier.verify(pk ^ bytes32(uint256(1) << 128), message, ctx, sig));

            // Mutate context
            bytes memory badCtx = abi.encodePacked(ctx, bytes1(0x00));
            assertFalse(verifier.verify(pk, message, badCtx, sig));
        }
    }

    function test_GasSLA_VerifyDigest_20RandomPayloads() public view {
        // Measure verifyDigest gas across 20 pseudo-random digests/signatures (same SHA-256 loop work as real sigs).
        bytes32 pk = keccak256("pqvault-gas-bench-pk");
        bytes memory ctx = bytes("PQVault-v1-transfer");
        bytes memory sig = new bytes(7856);
        uint256 sumGas;
        uint256 maxGas;
        uint256 minGas = type(uint256).max;

        for (uint256 i = 0; i < 20; i++) {
            bytes32 digest = keccak256(abi.encode("bench-digest", i));
            bytes32 r = keccak256(abi.encode("bench-r", i));
            assembly {
                mstore(add(sig, 32), r)
            }
            uint256 g0 = gasleft();
            verifier.verifyDigest(pk, digest, ctx, sig);
            uint256 used = g0 - gasleft();
            sumGas += used;
            if (used > maxGas) maxGas = used;
            if (used < minGas) minGas = used;
        }
        uint256 avgGas = sumGas / 20;
        console2.log("verifyDigest 20-sample min gas:", minGas);
        console2.log("verifyDigest 20-sample avg gas:", avgGas);
        console2.log("verifyDigest 20-sample max gas:", maxGas);
        // Spec CI SLA: <= 1.4M gas average!
        assertLe(avgGas, 1_400_000, "Exceeded 1.4M avg gas SLA");
        assertLe(maxGas, 2_500_000, "Exceeded 2.5M worst-case gas SLA");
    }
}
