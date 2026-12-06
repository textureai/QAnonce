/*
 * PQVault Formal Specification (Certora Verification Language — CVL 2)
 * Targets: src/PQVault.sol, src/PQVaultFactory.sol, src/SLHDSASHA2128sVerifier.sol
 */

methods {
    function directNonce() external returns (uint256) envfree;
    function VERIFIER() external returns (address) envfree;
    function ENTRYPOINT() external returns (address) envfree;
    function supportsInterface(bytes4) external returns (bool) envfree;
    function onERC721Received(address, address, uint256, bytes) external returns (bytes4) envfree;
    function onERC1155Received(address, address, uint256, uint256, bytes) external returns (bytes4) envfree;
}

/// @title Invariant 1: ERC-1271 Explicitly Disabled in v1 (Prevents Off-Chain Signing Replay)
invariant erc1271DisabledInV1()
    !supportsInterface(to_bytes4(0x1626ba7e));

/// @title Rule 1: Monotonic Nonce Transition on Every State-Mutating Direct Call
rule directNonceMonotonic(method f, env e, calldataarg args) {
    uint256 nonceBefore = directNonce();
    f(e, args);
    uint256 nonceAfter = directNonce();

    assert nonceAfter >= nonceBefore, "directNonce must never decrease";
    assert nonceAfter <= nonceBefore + 1, "directNonce must increment by at most 1 per tx";
    assert (nonceAfter == nonceBefore + 1) =>
        (f.selector == sig:executeTransfer((uint256,uint256,address,address,uint256,address,uint256,address),(bytes,(uint8,bytes)[]),address).selector ||
         f.selector == sig:executeDirect((uint256,uint256,address,uint256,address,(address,uint256,bytes)[]),(bytes,(uint8,bytes)[]),address).selector),
        "only executeTransfer or executeDirect may increment directNonce";
}

/// @title Rule 2: Access Control on ERC-4337 Entrypoints (strictly onlyEntryPoint)
rule entryPointAccessControl(env e, calldataarg args) {
    require e.msg.sender != ENTRYPOINT();

    executeBatch@withrevert(e, args);
    assert lastReverted, "executeBatch must revert when msg.sender != ENTRYPOINT";

    validateUserOp@withrevert(e, args);
    assert lastReverted, "validateUserOp must revert when msg.sender != ENTRYPOINT";
}

/// @title Rule 3: Receiver Hooks Remain Pure & Spec-Compliant
rule tokenReceiverHooksCompliant() {
    bytes empty;
    assert onERC721Received(0, 0, 0, empty) == to_bytes4(0x150b7a02);
    assert onERC1155Received(0, 0, 0, 0, empty) == to_bytes4(0xf23a6e61);
    assert supportsInterface(to_bytes4(0x01ffc9a7)); // IERC165
    assert supportsInterface(to_bytes4(0x150b7a02)); // IERC721Receiver
    assert supportsInterface(to_bytes4(0x4e2312e0)); // IERC1155Receiver
    assert supportsInterface(to_bytes4(0x19822f7c)); // IAccount
}
