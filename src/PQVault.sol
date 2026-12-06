// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {SLHDSASHA2128sVerifier} from "./SLHDSASHA2128sVerifier.sol";
import {
    Call,
    DirectTransfer,
    DirectExecution,
    PQSignature,
    VaultAuth,
    PackedUserOperation,
    IPQVault
} from "./interfaces/IPQVault.sol";

/// @title PQVault
/// @notice Immutable, admin-free Post-Quantum Smart Contract Vault (Spec v1.0).
/// @dev Deployed via PQVaultFactory as minimal clones with immutable args appended at bytecode offset 0x33
///      and a 15-gas `calldatasize() == 0` early-STOP shortcut for plain ETH deposits.
contract PQVault is IPQVault {
    // -------------------------------------------------------------------------
    // Constants & Immutables
    // -------------------------------------------------------------------------

    uint256 private constant CLONE_ARGS_OFFSET = 0x33;
    uint256 private constant SIG_LEN = 7856;
    uint256 private constant SIG_VALIDATION_SUCCESS = 0;
    uint256 private constant SIG_VALIDATION_FAILED = 1;

    // EIP-2 secp256k1 half curve order (prevents ECDSA signature malleability)
    uint256 private constant SECP256K1_HALF_N =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    // EIP-1153 transient storage slot for reentrancy guard
    bytes32 private constant REENTRANCY_LOCK_SLOT = keccak256("PQVault.v1.reentrancyLock");

    bytes32 private constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant NAME_HASH = keccak256("PQVault");
    bytes32 private constant VERSION_HASH = keccak256("1");

    bytes32 public constant DIRECT_TRANSFER_TYPEHASH = keccak256(
        "DirectTransfer(uint256 nonce,uint256 deadline,address token,address recipient,uint256 amount,address feeToken,uint256 relayerFee,address feeRecipient)"
    );
    bytes32 public constant CALL_TYPEHASH = keccak256("Call(address target,uint256 value,bytes data)");
    bytes32 public constant DIRECT_EXEC_TYPEHASH = keccak256(
        "DirectExecution(uint256 nonce,uint256 deadline,address feeToken,uint256 relayerFee,address feeRecipient,Call[] calls)Call(address target,uint256 value,bytes data)"
    );

    SLHDSASHA2128sVerifier public immutable VERIFIER;
    address public immutable ENTRYPOINT;
    address private immutable SELF;

    // -------------------------------------------------------------------------
    // Storage
    // -------------------------------------------------------------------------

    uint256 public directNonce;

    // -------------------------------------------------------------------------
    // Errors & Events
    // -------------------------------------------------------------------------

    error ZeroAddress();
    error OnlyClone();
    error OnlyEntryPoint();
    error Reentrancy();
    error ExpiredDeadline();
    error InvalidNonce();
    error InvalidAuth();
    error InvalidRecipient();
    error SelfCallForbidden();
    error ETHTransferFailed();
    error ERC20TransferFailed();

    event TransferExecuted(
        uint256 indexed nonce,
        address indexed token,
        address indexed recipient,
        uint256 amount,
        address feeToken,
        uint256 relayerFee,
        address feePayout
    );

    event DirectExecutionCompleted(
        uint256 indexed nonce,
        uint256 callCount,
        address feeToken,
        uint256 relayerFee,
        address feePayout
    );

    // -------------------------------------------------------------------------
    // Modifiers
    // -------------------------------------------------------------------------

    modifier onlyClone() {
        if (address(this) == SELF) revert OnlyClone();
        _;
    }

    modifier onlyEntryPoint() {
        if (msg.sender != ENTRYPOINT) revert OnlyEntryPoint();
        _;
    }

    modifier nonReentrant() {
        bytes32 slot = REENTRANCY_LOCK_SLOT;
        uint256 locked;
        assembly {
            locked := tload(slot)
        }
        if (locked != 0) revert Reentrancy();
        assembly {
            tstore(slot, 1)
        }
        _;
        assembly {
            tstore(slot, 0)
        }
    }

    // -------------------------------------------------------------------------
    // Constructor
    // -------------------------------------------------------------------------

    constructor(SLHDSASHA2128sVerifier verifier_, address entryPoint_) {
        if (address(verifier_) == address(0)) revert ZeroAddress();
        VERIFIER = verifier_;
        ENTRYPOINT = entryPoint_;
        SELF = address(this);
    }

    // -------------------------------------------------------------------------
    // Receiver Hooks & ERC-165
    // -------------------------------------------------------------------------

    // Plain ETH deposits to clones are handled in 15 gas by the clone's `calldatasize() == 0 -> STOP` shortcut.
    // Intentionally omit `receive()` and gate token receiver hooks with `onlyClone` so the PQVault implementation
    // singleton can never accidentally accept and trap ETH, ERC-721, or ERC-1155 assets.

    function onERC721Received(address, address, uint256, bytes calldata) external view onlyClone returns (bytes4) {
        return 0x150b7a02;
    }

    function onERC1155Received(address, address, uint256, uint256, bytes calldata)
        external
        view
        onlyClone
        returns (bytes4)
    {
        return 0xf23a6e61;
    }

    function onERC1155BatchReceived(
        address,
        address,
        uint256[] calldata,
        uint256[] calldata,
        bytes calldata
    ) external view onlyClone returns (bytes4) {
        return 0xbc197c81;
    }

    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == 0x01ffc9a7 // IERC165
            || interfaceId == 0x150b7a02 // IERC721Receiver
            || interfaceId == 0x4e2312e0 // IERC1155Receiver
            || interfaceId == 0x19822f7c; // IAccount (validateUserOp)
    }

    // -------------------------------------------------------------------------
    // Immutable Config Introspection (EXTCODECOPY at offset 0x33)
    // -------------------------------------------------------------------------

    function getVaultConfig()
        public
        view
        onlyClone
        returns (address ecdsaSigner, uint8 threshold, bytes32[] memory pqPubKeys)
    {
        uint256 numKeys;
        assembly {
            // Read 22-byte header at runtime offset 0x33:
            //   [0..19]: ecdsaSigner (20B)
            //   [20]:    threshold   (1B)
            //   [21]:    numPqKeys   (1B)
            extcodecopy(address(), 0x00, CLONE_ARGS_OFFSET, 22)
            let word := mload(0x00)
            ecdsaSigner := shr(96, word)
            threshold := and(shr(88, word), 0xff)
            numKeys := and(shr(80, word), 0xff)
        }
        pqPubKeys = new bytes32[](numKeys);
        assembly {
            extcodecopy(address(), add(pqPubKeys, 0x20), add(CLONE_ARGS_OFFSET, 22), shl(5, numKeys))
        }
    }

    function _readConfigHeader() internal view returns (address ecdsaSigner, uint256 threshold, uint256 numKeys) {
        assembly {
            extcodecopy(address(), 0x00, CLONE_ARGS_OFFSET, 22)
            let word := mload(0x00)
            ecdsaSigner := shr(96, word)
            threshold := and(shr(88, word), 0xff)
            numKeys := and(shr(80, word), 0xff)
        }
    }

    function _readPQPubKey(uint256 index) internal view returns (bytes32 pk) {
        assembly {
            extcodecopy(address(), 0x00, add(add(CLONE_ARGS_OFFSET, 22), shl(5, index)), 32)
            pk := mload(0x00)
        }
    }

    // -------------------------------------------------------------------------
    // EIP-712 Hashing
    // -------------------------------------------------------------------------

    function domainSeparator() public view returns (bytes32) {
        return keccak256(
            abi.encode(EIP712_DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this))
        );
    }

    function hashDirectTransfer(DirectTransfer calldata t) public view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                DIRECT_TRANSFER_TYPEHASH,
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
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    function hashDirectExecution(DirectExecution calldata e) public view returns (bytes32) {
        uint256 len = e.calls.length;
        bytes32[] memory callHashes = new bytes32[](len);
        for (uint256 i = 0; i < len; ++i) {
            Call calldata c = e.calls[i];
            callHashes[i] = keccak256(abi.encode(CALL_TYPEHASH, c.target, c.value, keccak256(c.data)));
        }
        bytes32 callsHash;
        assembly {
            callsHash := keccak256(add(callHashes, 0x20), shl(5, len))
        }
        bytes32 structHash = keccak256(
            abi.encode(
                DIRECT_EXEC_TYPEHASH,
                e.nonce,
                e.deadline,
                e.feeToken,
                e.relayerFee,
                e.feeRecipient,
                callsHash
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    // -------------------------------------------------------------------------
    // Path A1: Flat Clear-Signed Direct Transfer (Primary Everyday Path)
    // -------------------------------------------------------------------------

    function executeTransfer(
        DirectTransfer calldata transfer,
        VaultAuth calldata auth,
        address relayerPayout
    ) external onlyClone nonReentrant {
        if (block.timestamp > transfer.deadline) revert ExpiredDeadline();
        uint256 expectedNonce = directNonce;
        if (transfer.nonce != expectedNonce) revert InvalidNonce();
        if (transfer.recipient == address(0) || transfer.recipient == address(this)) {
            revert InvalidRecipient();
        }

        bytes32 digest = hashDirectTransfer(transfer);
        if (!_verifyAuth(digest, "PQVault-v1-transfer", auth)) revert InvalidAuth();

        // CEI: increment nonce before any external interaction
        unchecked {
            directNonce = expectedNonce + 1;
        }

        // Execute transfer
        if (transfer.amount > 0) {
            _transferAsset(transfer.token, transfer.recipient, transfer.amount);
        }

        // Fixed relayer fee payout
        address payout = address(0);
        if (transfer.relayerFee > 0) {
            payout = transfer.feeRecipient != address(0)
                ? transfer.feeRecipient
                : (relayerPayout != address(0) ? relayerPayout : msg.sender);
            _transferAsset(transfer.feeToken, payout, transfer.relayerFee);
        }

        emit TransferExecuted(
            expectedNonce,
            transfer.token,
            transfer.recipient,
            transfer.amount,
            transfer.feeToken,
            transfer.relayerFee,
            payout
        );
    }

    // -------------------------------------------------------------------------
    // Path A2: Power-User Batched Direct Execution
    // -------------------------------------------------------------------------

    function executeDirect(
        DirectExecution calldata exec,
        VaultAuth calldata auth,
        address relayerPayout
    ) external onlyClone nonReentrant {
        if (block.timestamp > exec.deadline) revert ExpiredDeadline();
        uint256 expectedNonce = directNonce;
        if (exec.nonce != expectedNonce) revert InvalidNonce();

        bytes32 digest = hashDirectExecution(exec);
        if (!_verifyAuth(digest, "PQVault-v1-direct", auth)) revert InvalidAuth();

        // CEI: increment nonce before any external interaction
        unchecked {
            directNonce = expectedNonce + 1;
        }

        _executeBatch(exec.calls);

        address payout = address(0);
        if (exec.relayerFee > 0) {
            payout = exec.feeRecipient != address(0)
                ? exec.feeRecipient
                : (relayerPayout != address(0) ? relayerPayout : msg.sender);
            _transferAsset(exec.feeToken, payout, exec.relayerFee);
        }

        emit DirectExecutionCompleted(
            expectedNonce, exec.calls.length, exec.feeToken, exec.relayerFee, payout
        );
    }

    // -------------------------------------------------------------------------
    // Path B: ERC-4337 EntryPoint v0.8 Integration
    // -------------------------------------------------------------------------

    function validateUserOp(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash,
        uint256 missingAccountFunds
    ) external onlyClone onlyEntryPoint returns (uint256 validationData) {
        // Cross-path reentrancy check (ERC-7562 [OP-070] compliant: reads own transient slot)
        bytes32 slot = REENTRANCY_LOCK_SLOT;
        uint256 locked;
        assembly {
            locked := tload(slot)
        }
        if (locked != 0) {
            return SIG_VALIDATION_FAILED;
        }

        // Never revert on malformed signature bytes: bounds-checked decode before verification
        bool valid = _validateRawAuthCalldata(userOpHash, "PQVault-v1-4337", userOp.signature);

        // Pay EntryPoint prefund per BaseAccount convention
        if (missingAccountFunds > 0) {
            assembly {
                pop(call(gas(), caller(), missingAccountFunds, 0, 0, 0, 0))
            }
        }

        return valid ? SIG_VALIDATION_SUCCESS : SIG_VALIDATION_FAILED;
    }

    function executeBatch(Call[] calldata calls) external onlyClone onlyEntryPoint nonReentrant {
        _executeBatch(calls);
    }

    // -------------------------------------------------------------------------
    // Internal Execution & Asset Transfer Helpers
    // -------------------------------------------------------------------------

    function _executeBatch(Call[] calldata calls) internal {
        uint256 len = calls.length;
        for (uint256 i = 0; i < len; ++i) {
            Call calldata c = calls[i];
            address target = c.target;
            if (target == address(this)) revert SelfCallForbidden();
            uint256 val = c.value;
            bytes calldata data = c.data;
            // Zero-copy assembly call: never copies unused returndata on success (return-bomb safe)
            assembly {
                let ptr := mload(0x40)
                calldatacopy(ptr, data.offset, data.length)
                let ok := call(gas(), target, val, ptr, data.length, 0, 0)
                if iszero(ok) {
                    returndatacopy(0, 0, returndatasize())
                    revert(0, returndatasize())
                }
            }
        }
    }

    function _transferAsset(address token, address to, uint256 amount) internal {
        if (token == address(0)) {
            (bool ok,) = to.call{value: amount}("");
            if (!ok) revert ETHTransferFailed();
        } else {
            // SafeERC20 transfer with capped 32-byte returndata buffer (L-2: return-bomb & non-0/1 bool safe)
            if (token.code.length == 0) revert ERC20TransferFailed();
            bool success;
            assembly {
                let ptr := mload(0x40)
                mstore(ptr, shl(224, 0xa9059cbb))
                mstore(add(ptr, 4), and(to, 0xffffffffffffffffffffffffffffffffffffffff))
                mstore(add(ptr, 36), amount)
                mstore(0x00, 0)
                let ok := call(gas(), token, 0, ptr, 68, 0x00, 0x20)
                success := and(ok, or(iszero(returndatasize()), and(gt(returndatasize(), 31), eq(mload(0x00), 1))))
            }
            if (!success) revert ERC20TransferFailed();
        }
    }

    // -------------------------------------------------------------------------
    // Non-Short-Circuiting Signature Verification (Spec Section 3.2)
    // -------------------------------------------------------------------------

    function _verifyAuth(bytes32 digest, bytes memory ctx, VaultAuth calldata auth) internal view returns (bool) {
        (address ecdsaSigner, uint256 threshold, uint256 numKeys) = _readConfigHeader();

        uint256 pqLen = auth.pqSigs.length;
        if (numKeys > 7 || pqLen == 0 || pqLen > numKeys) return false;
        if (ecdsaSigner == address(0) && auth.ecdsaSig.length != 0) return false;
        if (auth.ecdsaSig.length != 0 && auth.ecdsaSig.length != 65) return false;
        if ((auth.ecdsaSig.length == 65 ? 1 : 0) + pqLen < threshold) return false;

        // Structural validation upfront (strictly ascending signerIndex, exact 7,856-byte sigs)
        {
            uint256 prevIndex;
            for (uint256 i = 0; i < pqLen; ++i) {
                uint256 idx = auth.pqSigs[i].signerIndex;
                if (idx >= numKeys) return false;
                if (i > 0 && idx <= prevIndex) return false;
                if (auth.pqSigs[i].sig.length != SIG_LEN) return false;
                prevIndex = idx;
            }
        }

        // Non-short-circuiting cryptographic evaluation (accurate ERC-4337 dummy-sig gas estimation)
        bool allValid = true;
        uint256 validCount = 0;

        if (auth.ecdsaSig.length == 65) {
            address recovered = _tryRecoverECDSA(digest, auth.ecdsaSig);
            if (recovered == ecdsaSigner && recovered != address(0)) {
                unchecked {
                    ++validCount;
                }
            } else {
                allValid = false;
            }
        }

        for (uint256 i = 0; i < pqLen; ++i) {
            if (VERIFIER.verifyDigest(_readPQPubKey(auth.pqSigs[i].signerIndex), digest, ctx, auth.pqSigs[i].sig)) {
                unchecked {
                    ++validCount;
                }
            } else {
                allValid = false;
            }
        }

        return allValid && validCount >= threshold;
    }

    struct ParsedAuth {
        bool ok;
        uint256 ecdsaLen;
        uint256 ecdsaDataPtr;
        uint256 pqLen;
        uint256[7] sigIdxs;
        uint256[7] sigPtrs;
    }

    function _parseRawAuthCalldata(bytes calldata rawSig, address ecdsaSigner, uint256 numKeys)
        internal
        pure
        returns (ParsedAuth memory parsed)
    {
        if (numKeys == 0 || numKeys > 7) return parsed;
        uint256 rawLen = rawSig.length;
        if (rawLen < 0x60) return parsed;

        uint256 structOff;
        assembly {
            structOff := calldataload(rawSig.offset)
        }
        if (structOff > rawLen || rawLen - structOff < 0x40) return parsed;

        uint256 base;
        uint256 rem;
        unchecked {
            base = _calldataOffset(rawSig) + structOff;
            rem = rawLen - structOff;
        }

        // 1. Parse and bounds-check `ecdsaSig`
        {
            uint256 ecdsaOff;
            assembly {
                ecdsaOff := calldataload(base)
            }
            if (ecdsaOff > rem || rem - ecdsaOff < 0x20) return parsed;

            uint256 ecdsaLen;
            uint256 ecdsaDataPtr;
            assembly {
                let p := add(base, ecdsaOff)
                ecdsaLen := calldataload(p)
                ecdsaDataPtr := add(p, 0x20)
            }
            if (ecdsaLen > rem - ecdsaOff - 0x20) return parsed;
            if (ecdsaSigner == address(0) && ecdsaLen != 0) return parsed;
            if (ecdsaLen != 0 && ecdsaLen != 65) return parsed;
            parsed.ecdsaLen = ecdsaLen;
            parsed.ecdsaDataPtr = ecdsaDataPtr;
        }

        // 2. Parse and bounds-check `pqSigs` array (O(1) pqLen <= numKeys cap blocks ABI aliasing bombs)
        uint256 pqLen;
        uint256 pqArrData;
        uint256 arrRem;
        {
            uint256 pqArrOff;
            assembly {
                pqArrOff := calldataload(add(base, 0x20))
            }
            if (pqArrOff > rem || rem - pqArrOff < 0x20) return parsed;
            assembly {
                let p := add(base, pqArrOff)
                pqLen := calldataload(p)
                pqArrData := add(p, 0x20)
            }
            unchecked {
                arrRem = rem - pqArrOff - 0x20;
            }
            if (pqLen == 0 || pqLen > numKeys) return parsed;
            if (arrRem < (pqLen << 5)) return parsed;
            parsed.pqLen = pqLen;
        }

        // 3. Validate each element's offset, strictly ascending signerIndex, and exact 7,856B sig bounds
        parsed.ok = _parsePQArray(pqArrData, arrRem, pqLen, numKeys, parsed);
    }

    function _parsePQArray(
        uint256 pqArrData,
        uint256 arrRem,
        uint256 pqLen,
        uint256 numKeys,
        ParsedAuth memory parsed
    ) internal pure returns (bool) {
        uint256 prevIndex;
        for (uint256 i = 0; i < pqLen; ++i) {
            (bool elemOk, uint256 idx, uint256 sigDataPtr) = _parsePQElement(pqArrData, arrRem, i, numKeys);
            if (!elemOk) return false;
            if (i > 0 && idx <= prevIndex) return false;

            prevIndex = idx;
            parsed.sigIdxs[i] = idx;
            parsed.sigPtrs[i] = sigDataPtr;
        }
        return true;
    }

    function _parsePQElement(uint256 pqArrData, uint256 arrRem, uint256 i, uint256 numKeys)
        internal
        pure
        returns (bool elemOk, uint256 idx, uint256 sigDataPtr)
    {
        uint256 elemOff;
        assembly {
            elemOff := calldataload(add(pqArrData, shl(5, i)))
        }
        if (elemOff > arrRem || arrRem - elemOff < 0x40) return (false, 0, 0);

        uint256 elemBase;
        uint256 elemRem;
        unchecked {
            elemBase = pqArrData + elemOff;
            elemRem = arrRem - elemOff;
        }

        uint256 sigOff;
        assembly {
            idx := calldataload(elemBase)
            sigOff := calldataload(add(elemBase, 0x20))
        }
        if (idx >= numKeys) return (false, 0, 0);
        if (sigOff > elemRem || elemRem - sigOff < 0x20) return (false, 0, 0);

        uint256 sigLen;
        assembly {
            let sp := add(elemBase, sigOff)
            sigLen := calldataload(sp)
            sigDataPtr := add(sp, 0x20)
        }
        if (sigLen != SIG_LEN) return (false, 0, 0);
        if (elemRem - sigOff - 0x20 < SIG_LEN) return (false, 0, 0);

        return (true, idx, sigDataPtr);
    }

    /// @dev Zero-copy, bounds-checked calldata verification for `validateUserOp` (H-1: NO try/catch around VERIFIER).
    function _validateRawAuthCalldata(bytes32 digest, bytes memory ctx, bytes calldata rawSig)
        internal
        view
        returns (bool)
    {
        (address ecdsaSigner, uint256 threshold, uint256 numKeys) = _readConfigHeader();
        ParsedAuth memory parsed = _parseRawAuthCalldata(rawSig, ecdsaSigner, numKeys);
        if (!parsed.ok) return false;
        if ((parsed.ecdsaLen == 65 ? 1 : 0) + parsed.pqLen < threshold) return false;

        bool allValid = true;
        uint256 validCount = 0;

        if (parsed.ecdsaLen == 65) {
            address recovered = _tryRecoverECDSAPtr(digest, parsed.ecdsaDataPtr);
            if (recovered == ecdsaSigner && recovered != address(0)) {
                unchecked {
                    ++validCount;
                }
            } else {
                allValid = false;
            }
        }

        for (uint256 i = 0; i < parsed.pqLen; ++i) {
            if (_verifyPQSlice(parsed.sigIdxs[i], digest, ctx, parsed.sigPtrs[i])) {
                unchecked {
                    ++validCount;
                }
            } else {
                allValid = false;
            }
        }

        return allValid && validCount >= threshold;
    }

    function _verifyPQSlice(uint256 signerIdx, bytes32 digest, bytes memory ctx, uint256 ptr)
        internal
        view
        returns (bool)
    {
        bytes calldata sigSlice;
        assembly {
            sigSlice.offset := ptr
            sigSlice.length := SIG_LEN
        }
        return VERIFIER.verifyDigest(_readPQPubKey(signerIdx), digest, ctx, sigSlice);
    }

    function _calldataOffset(bytes calldata b) internal pure returns (uint256 off) {
        assembly {
            off := b.offset
        }
    }

    function _tryRecoverECDSA(bytes32 digest, bytes calldata sig) internal pure returns (address) {
        return _tryRecoverECDSAPtr(digest, _calldataOffset(sig));
    }

    function _tryRecoverECDSAPtr(bytes32 digest, uint256 ptr) internal pure returns (address) {
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(ptr)
            s := calldataload(add(ptr, 32))
            v := byte(0, calldataload(add(ptr, 64)))
        }
        if (uint256(s) > SECP256K1_HALF_N) return address(0);
        if (v != 27 && v != 28) return address(0);
        return ecrecover(digest, v, r, s);
    }
}
