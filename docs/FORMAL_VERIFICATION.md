# PQVault Formal Verification Report

This report documents the machine-checked formal proofs, stateful invariants, differential fuzz tests, and NIST conformance suites executed against the compiled Ethereum L1 bytecode of `PQVault`, `PQVaultFactory`, and `SLHDSASHA2128sVerifier`.

---

## 1. Symbolic SMT Proofs (Halmos `0.3.3` + Z3 over Compiled EVM Bytecode)

Executed via:
```bash
.venv-fv/bin/halmos --contract PQVaultSymbolicTest --loop 36 --solver-timeout-assertion 30000
```
**Result:** **13 / 13 theorems PROVEN (`0` counterexamples, `bounds: []` — zero unproven loop bounds)** in `5.44s`.

| # | Theorem (`test/formal/PQVaultSymbolic.t.sol`) | Formal Statement Proven for ALL Inputs | Paths | Time | Status |
| :-: | :--- | :--- | :-: | :-: | :-: |
| 1 | `check_FactoryMandatoryPQInvariant` | For all `(ecdsaSigner, threshold, pk0, pk1, userSalt)`: deployment succeeds iff `0 < pk0 < pk1`, `threshold <= 4`, and `threshold >= 2` whenever `ecdsaSigner != 0`; `EXTCODECOPY` `getVaultConfig()` matches deployed args bit-for-bit. | 24 | 0.34s | **PROVEN** |
| 2 | `check_PostQuantumSoundness_ECDSAAloneNeverSpends` | **CRQC Threat Model:** For all `(nonce, deadline, recipient, amount, relayerFee, r, s, v)`, whenever PQ verification returns `false`, `executeTransfer` ALWAYS reverts with zero ETH movement and unchanged `directNonce`. | 12 | 0.25s | **PROVEN** |
| 3 | `check_PreQuantumMalwareSoundness_HybridPQAloneNeverSpends` | **Browser Malware Threat Model:** In Hybrid 2-of-2, even if PQ verification unconditionally returns `true`, empty `ecdsaSig` ALWAYS reverts for all `(recipient, amount, relayerFee)`. | 4 | 0.12s | **PROVEN** |
| 4 | `check_ECDSAMalleabilityAlwaysRejected` | **EIP-2 Non-Malleability:** For all `(r, s, v)` with `s > SECP256K1_HALF_N` or `v ∉ {27, 28}`, Hybrid 2-of-2 ALWAYS reverts even with a valid PQ signature. | 3 | 0.11s | **PROVEN** |
| 5 | `check_DuplicateOrUnsortedSignerIndexAlwaysRejected` | **Multi-Sig Quorum Soundness:** For all `(idx0, idx1)` with `idx0 >= N || idx1 >= N || idx1 <= idx0`, `executeTransfer` ALWAYS reverts even if verifier accepts every signature. | 5 | 0.11s | **PROVEN** |
| 6 | `check_NonceMonotonicityAndBalanceConservation` | For all `(signedNonce, amount, relayerFee)`: wrong nonce always reverts; valid spend increments `directNonce` by 1, conserves `vault_pre - vault_post == amount + relayerFee`, and immediate replay ALWAYS reverts. | 7 | 0.37s | **PROVEN** |
| 7 | `check_ExpiredDeadlineAlwaysRejected` | For all `nowTs > deadline`, `executeTransfer` ALWAYS reverts regardless of authorization validity. | 2 | 0.16s | **PROVEN** |
| 8 | `check_AtomicDeployFeeRoutingNeverTrapsInFactory` | For all combinations of `(feeRecipient, relayerPayout, amount, relayerFee)` on `factory.deployAndExecuteTransfer`, `address(factory).balance == 0` ALWAYS holds and exact `relayerFee` routes to `feeRecipient ?? relayerPayout ?? msg.sender`. | 10 | 0.38s | **PROVEN** |
| 9 | `check_OnlyCloneInvariantOnImplementation` | Direct calls to `PQVault` implementation (`getVaultConfig`, `executeTransfer`) ALWAYS revert with `OnlyClone()`. | 1 | 0.01s | **PROVEN** |
| 10 | `check_RealVerifierRejectsWrongSigLenOrLongCtx` | On the **actual deployed Yul `SLHDSASHA2128sVerifier` bytecode**, for all `(pk, digest)`, `sig.length ∈ {0, 7855, 7857}` or `ctx.length == 256` ALWAYS returns `false` without reverting. | 1 | 0.02s | **PROVEN** |
| 11 | `check_FIPS205_BitSlicingAndWotsChecksumBounds` | Pure Solidity formula mirror proven over all $2^{256}$ `digestWord` and $2^{128}$ `curNode16`: `idx_tree < 2^54`, `idx_leaf < 2^9`, all 14 FORS indices `< 4096`, WOTS+ checksum `csum <= 480` (fits in 12 bits, zero overflow), and per-layer WOTS+ `F` hashes are strictly bounded in **`[45, 510]`**. | 69 | 3.30s | **PROVEN** |
| 12 | `check_ERC4337AccessControlAndImplRejectsETH` | For all `caller != ENTRYPOINT` and `userOpHash`, `validateUserOp` reverts; malformed EntryPoint call returns `1`; direct ETH and `onERC721Received` on the `PQVault` implementation singleton ALWAYS revert. | 3 | 0.16s | **PROVEN** |
| 13 | `check_ValidateUserOpSymbolicCalldataParserSafety` | Over symbolic `uint256` `(ecdsaLen, pqLen, dirtyIdx, sigLen)` and `userOpHash` inside a 288-byte `rawSig`, zero-copy `_parseRawAuthCalldata` NEVER panics/reverts and ALWAYS returns `SIG_VALIDATION_FAILED (1)` (proving O(1) aliasing-cap & dirty `uint8` upper-bit rejection). | 7 | 0.07s | **PROVEN** |

---

## 2. Stateful Invariant Verification & Differential Fuzzing (Foundry)

Executed via:
```bash
forge test --match-path "test/formal/*" -vv
```
- **Stateful Invariants (`PQVaultInvariantTest`):** **256 runs × 500 calls = 128,000 stateful calls, 0 reverts, 4/4 invariants PASSED:**
  - `invariant_FactoryNeverHoldsETH`
  - `invariant_VaultBalanceConservation` (`totalDeposited == vault.balance + totalWithdrawn + totalFeesPaid`)
  - `invariant_NonceEqualsAuthorizedSpends`
  - `invariant_CloneConfigImmutable` (verified across `anchorDeploy`, `attemptQuantumECDSAOnlyAttack`, `depositETH` incl. 2,300-gas `.transfer()`, and `validHybridSpend` calls)
- **Differential Yul-vs-FIPS-205 Reference Fuzzing (256 runs each, 2/2 PASSED):**
  - `testFuzz_ADRScYulBitPackingMatchesReference` (exact byte-for-byte equivalence between Yul bit-shifts and FIPS 205 Section 11.2 22-byte `ADRSc`)
  - `testFuzz_FORSBase2b12MatchesBytewiseReference` (exact equivalence between Yul single-shift extraction and FIPS 205 Algorithm 4 `base_2b`)

---

## 3. Cross-Implementation Cryptographic Equivalence & Live E2E

| Verification Layer | Suite | Result |
| :--- | :--- | :---: |
| **NIST Official FIPS 205 ACVP KATs** | `SLH-DSA-sigVer-FIPS205` (`SLH-DSA-SHA2-128s` pure external) verified identically in **Solidity/Yul**, **Rust/WASM**, and **Python** | **14 / 14 PASS** (3 independent implementations) |
| **Bit-for-Bit Signature Equivalence** | Rust `sign_pure` vs Python `slh_sign_pure` vs Solidity `SLHDSASHA2128sVerifier` (`7,856` bytes) | **EXACT MATCH** |
| **Live Full-Stack L1 Anvil E2E** | 24-word BIP-39 → `90 KB` WASM KeyGen → Local `CREATE2` → Hedged WASM Sign → Atomic `deployAndExecuteTransfer` → `eth_getCode` Recovery + canonical runtime codehash verification → 2nd Spend | **6 / 6 PASS** |
| **Certora CVL Specification** | `certora/specs/PQVault.spec` (ERC-1271 disabled, nonce monotonicity, EntryPoint access control, receiver hooks) | Ready for Certora Prover CI |

---

## 4. Scope, Modeling Assumptions & Pre-Mainnet Boundaries

- **Explicit Modeling Assumptions (Halmos Suite):**
  - Theorems 1–9, 12, and 13 replace `SLHDSASHA2128sVerifier` with `SymbolicPQVerifier` (a boolean verdict oracle) to verify `PQVault` / `PQVaultFactory` authorization, zero-copy `validateUserOp` calldata parsing, and accounting state transitions without bit-blasting 2,142 SHA-256 rounds inside Z3.
  - Theorems 1–9 verify concrete small configurations (`N = 1` or `2` PQ keys, native ETH transfers via `executeTransfer`, and bounded ETH amounts/concrete addresses where noted in `PQVaultSymbolic.t.sol`); they do not symbolically cover arbitrary `executeDirect` call graphs or arbitrary external ERC-20 contracts.
  - Theorem 10 runs on the actual compiled `SLHDSASHA2128sVerifier` bytecode for concrete invalid lengths (`0, 7855, 7857` bytes) and `ctx.length = 256`; Theorem 11 proves FIPS 205 bit-slicing and WOTS+ `[45, 510]` step bounds on a pure Solidity formula mirror over symbolic `bytes32` / `bytes16` inputs; Theorem 13 uses concrete ABI structural offsets with fully symbolic `uint256` lengths and `signerIndex` words.
- **ERC-4337 Admission Boundary:** `validateUserOp` consumes `~881,020` gas (1 PQ sig), which exceeds standard public ERC-4337 mempool bundler admission (`verificationGasLimit <= 500,000`). Direct execution (`executeTransfer` / `executeDirect` + `deployAndExecute*`) is the primary permissionless L1 path; ERC-4337 requires a custom bundler policy.
- **Remaining Pre-Mainnet Formalization Scope:** Full bytecode equivalence of the unrolled Yul `SLH-DSA-SHA2-128s` loop in `SLHDSASHA2128sVerifier.sol` against a Lean 4 / K-Framework (Kontrol) FIPS 205 reference using uninterpreted `SHA-256`, plus independent human cryptographic/smart-contract audits and physical hardware wallet testing.
