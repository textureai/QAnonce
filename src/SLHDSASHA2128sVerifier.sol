// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title SLHDSASHA2128sVerifier
/// @notice Stateless, immutable NIST FIPS 205 Pure SLH-DSA-SHA2-128s (Algorithm 24, Section 11.2.1) verifier.
/// @dev Uses fixed in-place scratch memory (0x00..0x2cf) with Cancun MCOPY and SHA-256 precompile (0x02).
///      Zero storage access (SLOAD/SSTORE), zero banned ERC-7562 opcodes, checked precompile calls.
contract SLHDSASHA2128sVerifier {
    uint256 private constant SIG_LEN = 7856;
    uint256 private constant MAX_CTX_LEN = 255;

    /// @notice Verifies a Pure FIPS 205 SLH-DSA-SHA2-128s signature over an arbitrary-length message.
    /// @param pk 32-byte public key (PK.seed[16] || PK.root[16]).
    /// @param message Arbitrary message bytes M.
    /// @param ctx Context string (0..255 bytes).
    /// @param sig 7,856-byte SLH-DSA-SHA2-128s signature.
    /// @return True iff signature is strictly valid under FIPS 205 Algorithm 24.
    function verify(
        bytes32 pk,
        bytes calldata message,
        bytes calldata ctx,
        bytes calldata sig
    ) external view returns (bool) {
        assembly {
            if or(iszero(eq(sig.length, SIG_LEN)), gt(ctx.length, MAX_CTX_LEN)) {
                mstore(0x00, 0)
                return(0x00, 0x20)
            }

            // Phase 0: H_msg = MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M'), 30)
            // M' = 0x00 || toByte(|ctx|, 1) || ctx || message
            calldatacopy(0x80, sig.offset, 16)
            mstore(0x90, pk)
            mstore8(0xb0, 0)
            mstore8(0xb1, ctx.length)
            if ctx.length {
                calldatacopy(0xb2, ctx.offset, ctx.length)
            }
            if message.length {
                calldatacopy(add(0xb2, ctx.length), message.offset, message.length)
            }

            let innerLen := add(50, add(ctx.length, message.length))
            if iszero(staticcall(gas(), 2, 0x80, innerLen, 0xa0, 0x20)) {
                revert(0, 0)
            }
            mstore(0xc0, 0)
            if iszero(staticcall(gas(), 2, 0x80, 68, 0x00, 0x20)) {
                revert(0, 0)
            }
            let digestWord := mload(0x00)

            // Phase 1: Permanent tweaked-hash header at 0x00..0x55 (PK.seed || 0^48 || ADRSc)
            mstore(0x00, and(pk, 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000))
            mstore(0x20, 0)
            mstore(0x40, 0)

            let curTree := and(shr(32, digestWord), 0x3fffffffffffff)
            let curLeaf := and(shr(16, digestWord), 0x1ff)

            // Phase 2: FORS Verification (k = 14, a = 12)
            let sigPtr := add(sig.offset, 16)
            let forsBase := or(
                shl(184, curTree),
                or(shl(176, 3), shl(144, curLeaf))
            )

            for { let i := 0 } lt(i, 14) { i := add(i, 1) } {
                let idx := and(shr(sub(244, mul(i, 12)), digestWord), 0xfff)
                let treeIdx := add(shl(12, i), idx)

                mstore(0x40, or(forsBase, shl(80, treeIdx)))
                calldatacopy(0x56, sigPtr, 16)
                sigPtr := add(sigPtr, 16)
                if iszero(staticcall(gas(), 2, 0x00, 102, 0x56, 0x20)) { revert(0, 0) }
                let node := mload(0x56)

                for { let j := 0 } lt(j, 12) { j := add(j, 1) } {
                    treeIdx := shr(1, treeIdx)
                    mstore(0x40, or(forsBase, or(shl(112, add(j, 1)), shl(80, treeIdx))))
                    switch and(shr(j, idx), 1)
                    case 0 {
                        mstore(0x56, node)
                        calldatacopy(0x66, sigPtr, 16)
                    }
                    default {
                        calldatacopy(0x56, sigPtr, 16)
                        mstore(0x66, node)
                    }
                    sigPtr := add(sigPtr, 16)
                    if iszero(staticcall(gas(), 2, 0x00, 118, 0x56, 0x20)) { revert(0, 0) }
                    node := mload(0x56)
                }

                mstore(add(0x90, shl(4, i)), node)
            }

            mstore(0x40, or(shl(184, curTree), or(shl(176, 4), shl(144, curLeaf))))
            mcopy(0x56, 0x90, 224)
            if iszero(staticcall(gas(), 2, 0x00, 310, 0x56, 0x20)) { revert(0, 0) }
            let curNode := mload(0x56)

            // Phase 3: Hypertree Verification (d = 7, h' = 9, len = 35, w = 16)
            for { let layer := 0 } lt(layer, 7) { layer := add(layer, 1) } {
                let layerTree := or(shl(248, layer), shl(184, curTree))
                let wotsHashBase := or(layerTree, shl(144, curLeaf))
                let csum := 0

                for { let i := 0 } lt(i, 32) { i := add(i, 1) } {
                    let nib := and(shr(sub(252, shl(2, i)), curNode), 0x0f)
                    csum := add(csum, sub(15, nib))
                    let dst := add(0x90, shl(4, i))
                    switch lt(nib, 15)
                    case 0 {
                        calldatacopy(dst, sigPtr, 16)
                    }
                    default {
                        mstore(0x40, or(wotsHashBase, shl(112, i)))
                        calldatacopy(0x56, sigPtr, 16)
                        for { let j := nib } lt(j, 15) { j := add(j, 1) } {
                            mstore8(0x55, j)
                            if iszero(staticcall(gas(), 2, 0x00, 102, 0x56, 0x20)) { revert(0, 0) }
                        }
                        mstore(dst, mload(0x56))
                    }
                    sigPtr := add(sigPtr, 16)
                }

                for { let i := 32 } lt(i, 35) { i := add(i, 1) } {
                    let nib := and(shr(shl(2, sub(34, i)), csum), 0x0f)
                    let dst := add(0x90, shl(4, i))
                    switch lt(nib, 15)
                    case 0 {
                        calldatacopy(dst, sigPtr, 16)
                    }
                    default {
                        mstore(0x40, or(wotsHashBase, shl(112, i)))
                        calldatacopy(0x56, sigPtr, 16)
                        for { let j := nib } lt(j, 15) { j := add(j, 1) } {
                            mstore8(0x55, j)
                            if iszero(staticcall(gas(), 2, 0x00, 102, 0x56, 0x20)) { revert(0, 0) }
                        }
                        mstore(dst, mload(0x56))
                    }
                    sigPtr := add(sigPtr, 16)
                }

                mstore(0x40, or(layerTree, or(shl(176, 1), shl(144, curLeaf))))
                mcopy(0x56, 0x90, 560)
                if iszero(staticcall(gas(), 2, 0x00, 646, 0x56, 0x20)) { revert(0, 0) }
                curNode := mload(0x56)

                let treeBase := or(layerTree, shl(176, 2))
                let tIdx := curLeaf
                for { let j := 0 } lt(j, 9) { j := add(j, 1) } {
                    tIdx := shr(1, tIdx)
                    mstore(0x40, or(treeBase, or(shl(112, add(j, 1)), shl(80, tIdx))))
                    switch and(shr(j, curLeaf), 1)
                    case 0 {
                        mstore(0x56, curNode)
                        calldatacopy(0x66, sigPtr, 16)
                    }
                    default {
                        calldatacopy(0x56, sigPtr, 16)
                        mstore(0x66, curNode)
                    }
                    sigPtr := add(sigPtr, 16)
                    if iszero(staticcall(gas(), 2, 0x00, 118, 0x56, 0x20)) { revert(0, 0) }
                    curNode := mload(0x56)
                }

                curLeaf := and(curTree, 0x1ff)
                curTree := shr(9, curTree)
            }

            // Phase 4: Compare computed root (top 16B) with PK.root (bottom 16B of pk)
            mstore(0x00, eq(shr(128, curNode), and(pk, 0xffffffffffffffffffffffffffffffff)))
            return(0x00, 0x20)
        }
    }

    /// @notice Gas-optimized helper for 32-byte digests (e.g. EIP-712 / ERC-4337 userOpHash).
    function verifyDigest(
        bytes32 pk,
        bytes32 digest,
        bytes calldata ctx,
        bytes calldata sig
    ) external view returns (bool) {
        assembly {
            if or(iszero(eq(sig.length, SIG_LEN)), gt(ctx.length, MAX_CTX_LEN)) {
                mstore(0x00, 0)
                return(0x00, 0x20)
            }

            calldatacopy(0x80, sig.offset, 16)
            mstore(0x90, pk)
            mstore8(0xb0, 0)
            mstore8(0xb1, ctx.length)
            if ctx.length {
                calldatacopy(0xb2, ctx.offset, ctx.length)
            }
            mstore(add(0xb2, ctx.length), digest)

            let innerLen := add(82, ctx.length)
            if iszero(staticcall(gas(), 2, 0x80, innerLen, 0xa0, 0x20)) {
                revert(0, 0)
            }
            mstore(0xc0, 0)
            if iszero(staticcall(gas(), 2, 0x80, 68, 0x00, 0x20)) {
                revert(0, 0)
            }
            let digestWord := mload(0x00)

            mstore(0x00, and(pk, 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000))
            mstore(0x20, 0)
            mstore(0x40, 0)

            let curTree := and(shr(32, digestWord), 0x3fffffffffffff)
            let curLeaf := and(shr(16, digestWord), 0x1ff)

            let sigPtr := add(sig.offset, 16)
            let forsBase := or(
                shl(184, curTree),
                or(shl(176, 3), shl(144, curLeaf))
            )

            for { let i := 0 } lt(i, 14) { i := add(i, 1) } {
                let idx := and(shr(sub(244, mul(i, 12)), digestWord), 0xfff)
                let treeIdx := add(shl(12, i), idx)

                mstore(0x40, or(forsBase, shl(80, treeIdx)))
                calldatacopy(0x56, sigPtr, 16)
                sigPtr := add(sigPtr, 16)
                if iszero(staticcall(gas(), 2, 0x00, 102, 0x56, 0x20)) { revert(0, 0) }
                let node := mload(0x56)

                for { let j := 0 } lt(j, 12) { j := add(j, 1) } {
                    treeIdx := shr(1, treeIdx)
                    mstore(0x40, or(forsBase, or(shl(112, add(j, 1)), shl(80, treeIdx))))
                    switch and(shr(j, idx), 1)
                    case 0 {
                        mstore(0x56, node)
                        calldatacopy(0x66, sigPtr, 16)
                    }
                    default {
                        calldatacopy(0x56, sigPtr, 16)
                        mstore(0x66, node)
                    }
                    sigPtr := add(sigPtr, 16)
                    if iszero(staticcall(gas(), 2, 0x00, 118, 0x56, 0x20)) { revert(0, 0) }
                    node := mload(0x56)
                }

                mstore(add(0x90, shl(4, i)), node)
            }

            mstore(0x40, or(shl(184, curTree), or(shl(176, 4), shl(144, curLeaf))))
            mcopy(0x56, 0x90, 224)
            if iszero(staticcall(gas(), 2, 0x00, 310, 0x56, 0x20)) { revert(0, 0) }
            let curNode := mload(0x56)

            for { let layer := 0 } lt(layer, 7) { layer := add(layer, 1) } {
                let layerTree := or(shl(248, layer), shl(184, curTree))
                let wotsHashBase := or(layerTree, shl(144, curLeaf))
                let csum := 0

                for { let i := 0 } lt(i, 32) { i := add(i, 1) } {
                    let nib := and(shr(sub(252, shl(2, i)), curNode), 0x0f)
                    csum := add(csum, sub(15, nib))
                    let dst := add(0x90, shl(4, i))
                    switch lt(nib, 15)
                    case 0 {
                        calldatacopy(dst, sigPtr, 16)
                    }
                    default {
                        mstore(0x40, or(wotsHashBase, shl(112, i)))
                        calldatacopy(0x56, sigPtr, 16)
                        for { let j := nib } lt(j, 15) { j := add(j, 1) } {
                            mstore8(0x55, j)
                            if iszero(staticcall(gas(), 2, 0x00, 102, 0x56, 0x20)) { revert(0, 0) }
                        }
                        mstore(dst, mload(0x56))
                    }
                    sigPtr := add(sigPtr, 16)
                }

                for { let i := 32 } lt(i, 35) { i := add(i, 1) } {
                    let nib := and(shr(shl(2, sub(34, i)), csum), 0x0f)
                    let dst := add(0x90, shl(4, i))
                    switch lt(nib, 15)
                    case 0 {
                        calldatacopy(dst, sigPtr, 16)
                    }
                    default {
                        mstore(0x40, or(wotsHashBase, shl(112, i)))
                        calldatacopy(0x56, sigPtr, 16)
                        for { let j := nib } lt(j, 15) { j := add(j, 1) } {
                            mstore8(0x55, j)
                            if iszero(staticcall(gas(), 2, 0x00, 102, 0x56, 0x20)) { revert(0, 0) }
                        }
                        mstore(dst, mload(0x56))
                    }
                    sigPtr := add(sigPtr, 16)
                }

                mstore(0x40, or(layerTree, or(shl(176, 1), shl(144, curLeaf))))
                mcopy(0x56, 0x90, 560)
                if iszero(staticcall(gas(), 2, 0x00, 646, 0x56, 0x20)) { revert(0, 0) }
                curNode := mload(0x56)

                let treeBase := or(layerTree, shl(176, 2))
                let tIdx := curLeaf
                for { let j := 0 } lt(j, 9) { j := add(j, 1) } {
                    tIdx := shr(1, tIdx)
                    mstore(0x40, or(treeBase, or(shl(112, add(j, 1)), shl(80, tIdx))))
                    switch and(shr(j, curLeaf), 1)
                    case 0 {
                        mstore(0x56, curNode)
                        calldatacopy(0x66, sigPtr, 16)
                    }
                    default {
                        calldatacopy(0x56, sigPtr, 16)
                        mstore(0x66, curNode)
                    }
                    sigPtr := add(sigPtr, 16)
                    if iszero(staticcall(gas(), 2, 0x00, 118, 0x56, 0x20)) { revert(0, 0) }
                    curNode := mload(0x56)
                }

                curLeaf := and(curTree, 0x1ff)
                curTree := shr(9, curTree)
            }

            mstore(0x00, eq(shr(128, curNode), and(pk, 0xffffffffffffffffffffffffffffffff)))
            return(0x00, 0x20)
        }
    }
}
