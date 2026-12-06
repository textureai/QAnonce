# PQVault Technical Specification (v1.0)

> [!NOTE]
> **Status:** v1.0 — Hardened through Review Pass 1 (Cryptography & Smart Contract Security) and Review Pass 2 (EVM Engineering, ERC-4337/ERC-7562, Hardware Wallet Clear-Signing & 10-Year Recovery UX).  
> **Scope:** A 1-click, non-custodial, immutable Ethereum smart contract vault secured by post-quantum cryptography—deployable on Ethereum L1 and EVM-equivalent L2s today without any core protocol upgrade.

---

## 1. Executive Summary & Design Goals

**PQVault** lets any Ethereum user create a quantum-resistant smart contract wallet in one click, receive ETH, ERC-20, ERC-721, and ERC-1155 assets immediately at a zero-gas counterfactual address, and withdraw funds using post-quantum signatures verified natively in the EVM.

### Non-Negotiable Principles
1. **No Core Protocol Upgrade Required:** Runs on standard EVM-equivalent chains today using existing opcodes and precompiles (`SHA256` at `0x02`, `KECCAK256`, `CREATE2`, `EXTCODECOPY`, EIP-1153 `TLOAD`/`TSTORE`).
2. **Standalone Smart Contract Account (Never EIP-7702):** Existing EOAs delegated via EIP-7702 remain permanently vulnerable because their underlying secp256k1 key can always overwrite the delegation. PQVault MUST be a true standalone smart contract account with no controlling EOA.
3. **Immutable & Admin-Free:** Deployed vaults are non-upgradeable bytecode clones with immutable config args, zero `initialize()` surface, no protocol admin key, and no pause switch.
4. **Stateless Post-Quantum Signing:** Users must never risk key compromise by restoring a backup and reusing a one-time signature index (ruling out stateful XMSS/Winternitz for consumer UX).
5. **Defense in Depth Against Both Malware & Quantum Threats:** Pure browser-held keys trade quantum safety for everyday malware risk. The 1-click default profile (**Mode 1: Strict Hybrid 2-of-2**) pairs a hardware wallet (with true WYSIWYS EIP-712 clear-signing) with 1 post-quantum seed so users are safe from compromised browsers today *and* cryptographically relevant quantum computers (CRQCs) tomorrow.

---

## 2. Cryptographic Architecture

### 2.1 Signature Scheme: NIST FIPS 205 Pure `SLH-DSA-SHA2-128s`

PQVault standardizes on **Pure `SLH-DSA-SHA2-128s`** (NIST FIPS 205, Algorithms 22 & 24, Table 2 / Section 11.2.1):

| Parameter | Exact FIPS 205 Value | Rationale |
| :--- | :--- | :--- |
| Security Category | NIST Security Category 1 (`n = 16` bytes) | Conservative hash-based security; targets Category 1 (not CNSA 2.0 Category 5; see Section 7) |
| Statefulness | **Stateless** | Safe to restore a seed on any device without tracking signature counters |
| Tree / FORS / WOTS+ | `h = 63`, `d = 7`, `h' = 9`, `a = 12`, `k = 14`, `lg_w = 4 (w = 16)`, `m = 30`, `len1 = 32`, `len2 = 3`, `len = 35` | Smallest FIPS 205 stateless signature & lowest EVM verification gas |
| Public Key Size (`PK`) | **32 bytes** (`PK.seed` 16B \|\| `PK.root` 16B) | Fits in a single `bytes32` word |
| Signature Size (`SIG`) | **7,856 bytes** (`R` 16B \|\| `SIG_FORS` 2,912B \|\| `SIG_HT` 4,928B) | Exact fixed length; verifier MUST return `false` if `sig.length != 7856` |
| Hash Instantiation | **SHA-256 ONLY** (FIPS 205 Section 11.2.1) | Native EVM precompile `0x02`; avoids SHA-512 (no EVM precompile) and Falcon floating-point signing traps |

#### Security Basis (Exact)
- Inside `SLH-DSA-SHA2-128s`, randomized message hashing (`R`) and domain-tweaked internal hashing (`PK.seed || ADRSc`) rely on tweaked second-preimage / extended target collision resistance (eTCR) of SHA-256, eliminating the $2^{64}$ birthday bound for `n = 16` and neutralizing multi-target amortization across vaults.
- Pre-hashing structured transaction payloads via EIP-712 / ERC-4337 `userOpHash` relies on 256-bit collision resistance of `Keccak-256`, which aligns with NIST Security Category 1.

#### Normative FIPS 205 Section 11.2.1 & Pure Interface Rules
To guarantee 100% interoperability with standard FIPS 205 libraries (RustCrypto `slh-dsa`, OpenSSL 3.5+, future PQ hardware wallets), the verifier MUST implement **Pure `SLH-DSA.Verify` (Algorithm 24)**—NOT `slh_verify_internal` (Algorithm 20) and NOT `HashSLH-DSA` (Algorithm 25):

1. **Domain-Separated Message Encoding ($M'$):**
   - Enforce `ctx.length <= 255` and `sig.length == 7856` (return `false` otherwise; never rely on implicit zero-padding from out-of-bounds `calldataload`).
   - Construct:
     $$M' = \texttt{0x00} \parallel \text{toByte}(|\text{ctx}|, 1) \parallel \text{ctx} \parallel M$$
   - Distinct hardcoded signing contexts per execution path:
     - `executeTransfer`: `ctx = "PQVault-v1-transfer"`
     - `executeDirect`: `ctx = "PQVault-v1-direct"`
     - ERC-4337 `validateUserOp`: `ctx = "PQVault-v1-4337"`
2. **Message Digest (`H_msg`, Category 1 — SHA-256 / MGF1-SHA-256 only):**
   $$\text{seed} = R \parallel \text{PK.seed} \parallel \text{SHA-256}(R \parallel \text{PK.seed} \parallel \text{PK.root} \parallel M')$$
   $$\text{digest}_{30} = \text{Trunc}_{30}\big(\text{SHA-256}(\text{seed} \parallel \texttt{0x00000000})\big)$$
   *(Since $m = 30 \le 32$, `MGF1-SHA-256(seed, 30)` is exactly one counter-`0` SHA-256 block truncated to 30 bytes.)*
3. **Digest Slicing & Bit-Masking (Algorithm 20):**
   - `md = digest[0:21]` → 14 big-endian 12-bit FORS leaf indices via `base_2b(md, 12, 14)`.
   - `idx_tree = toInt(digest[21:28], 7) & ((1 << 54) - 1)` *(explicitly mask top 2 bits)*.
   - `idx_leaf = toInt(digest[28:30], 2) & ((1 << 9) - 1)` *(explicitly mask top 7 bits)*.
4. **Compressed Address (`ADRSc`, 22 bytes) & Tweaked Hashes (`F`, `H`, `T_l`):**
   - `ADRSc = ADRS[3] || ADRS[8:16] || ADRS[19] || ADRS[20:32]`
   - `F/H/T_l(PK.seed, ADRS, X) = Trunc_16(SHA-256(PK.seed || toByte(0, 48) || ADRSc || X))`
5. **Hedged Signing by Default (Algorithm 19):**
   - Clients MUST generate `addrnd = CSPRNG(16)` and compute `R = PRF_msg(SK.prf, addrnd, M')` by default to prevent fault-injection key recovery.
   - Deterministic fallback (`addrnd = PK.seed`) is permitted ONLY on air-gapped devices lacking OS/hardware entropy; raw randomness MUST never replace `PRF_msg`.
   - On-chain replay protection relies exclusively on `nonce`, never on `hash(signature)`.

### 2.2 Quantum-Safe Seed & Key Derivation

Standard 12-word (128-bit) mnemonics drop to ~64-bit effective entropy under Grover's algorithm. PQVault **mandates 256-bit entropy (24 words)**:

1. **Entropy Generation & Safe Mixing:**
   - Generate `csprng32 = crypto.getRandomValues(new Uint8Array(32))`.
   - If optional user dice/text entropy `userEntropy` is supplied:
     $$\text{entropy}_{32} = \text{SHA-256}\big(\text{csprng}_{32} \parallel \text{uint32be}(|\text{userEntropy}|) \parallel \text{userEntropy}\big)$$
   - Encode `entropy32` as a **24-word English BIP-39 mnemonic** with its 8-bit checksum.
2. **Strict Import Validation & Normalization:**
   - Clients MUST **hard-reject** any mnemonic $\neq$ 24 valid English BIP-39 words or failing the 8-bit checksum.
   - Normalize mnemonic and optional passphrase using **Unicode NFKD**, trim leading/trailing whitespace, and collapse internal whitespace to single ASCII spaces (`0x20`) before PBKDF2.
3. **Master Seed & Domain-Separated Derivation:**
   $$S_{\text{master}} = \text{PBKDF2-HMAC-SHA512}(\text{password}=\text{mnemonic}, \text{salt}=\text{"mnemonic"} \parallel \text{passphrase}, \text{iters}=2048, \text{dkLen}=64)$$
   For account index $i \in \{0, 1, 2, \dots\}$:
   $$\text{info} = \text{"PQVault/v1/SLH-DSA-SHA2-128s/account/"} \parallel \text{uint32be}(i)$$
   $$\text{keyMaterial}_{48} = \text{HKDF-SHA512}(\text{IKM}=S_{\text{master}}, \text{salt}=\text{"PQVault-v1"}, \text{info}=\text{info}, L=48)$$
4. **FIPS 205 KeyGen:**
   Split `keyMaterial_48` into `SK.seed` (16B), `SK.prf` (16B), and `PK.seed` (16B) and run `SLH-DSA.KeyGen_internal(SK.seed, SK.prf, PK.seed)` → `PK = PK.seed || PK.root` (32B).
5. **Active Seed-Isolation Guards:**
   - **Hardware-Wallet Reuse Blocker (Hybrid Modes):** On mnemonic import, transiently derive BIP-44 Ethereum addresses `m/44'/60'/0'/0/{0..4}` in memory and compare against `ecdsaSigner`; if any match, **hard-block** with a critical alert warning the user to rotate their exposed hardware wallet seed.
   - **Device-Isolation Rule (Mode 2 / Mode 3):** The UI MUST NEVER generate two seeds that form a valid spend quorum in the same online browser session. For Mode 2 (`2-of-3`), `PK_cold_backup` MUST be generated on a separate/offline device and imported strictly as its 32-byte public key (QR/hex).

### 2.3 Unified Immutable Authorization Policy & Vault Profiles

All PQVault modes compile to a **single immutable threshold policy** with zero timelocks, zero mutable veto state machines, and zero chain-monitoring requirements:

- **Immutable Vault Config:**
  - `address ecdsaSigner` (`address(0)` if Pure PQ)
  - `uint8 threshold`
  - `bytes32[] pqPubKeys` (strictly sorted ascending, unique, non-zero)
- **Creation Invariants (Enforced by `PQVaultFactory`):**
  1. `1 <= pqPubKeys.length <= 7`
  2. For all `i`: `pqPubKeys[i] != bytes32(0)` and (`i == 0 || pqPubKeys[i] > pqPubKeys[i - 1]`)
  3. **EIP-7825 Single-Tx Gas-Cap Bound:** `threshold <= 4` universally (contingent on verifier meeting Section 4's CI SLA of `<= 2.5M` gas worst-case; if final audited worst-case gas exceeds `3.4M`, lower L1 cap to `threshold <= 3`).
  4. **Mandatory PQ Invariant:**
     - If `ecdsaSigner == address(0)`: `1 <= threshold <= min(pqPubKeys.length, 4)`
     - If `ecdsaSigner != address(0)`: `2 <= threshold <= min(pqPubKeys.length + 1, 4)`
- **Verification Rule:**
  $$\text{validPQCount} + (\text{ecdsaSigner} \neq 0 \land \text{ecdsaValid} \; ? \; 1 : 0) \ge \text{threshold}$$
  Because `ecdsaSigner` contributes at most `1` and `threshold >= 2` whenever `ecdsaSigner != address(0)`, **at least 1 valid `SLH-DSA-SHA2-128s` signature is mathematically required on every spend.**

| Profile | Policy Parameters | Onboarding & Security Properties |
| :--- | :--- | :--- |
| **Mode 1: Strict Hybrid 2-of-2 *(1-Click Default)*** | `ecdsa = Ledger`, `pq = [PK1]`, `threshold = 2` | **Fast 1-seed setup:** Defeats browser malware during **spending** (requires physical Ledger clear-signing) AND CRQCs (requires PQ key). *Creation security:* a compromised creation page can substitute keys, so users MUST independently recompute & verify the deposit address and owner keys on a separate device (`pqvault-offline.html` Section C or `pqvault-hw-signer` `COMPUTE_VAULT_ADDRESS`) before depositing! |
| **Mode 2: Hybrid 2-of-3 Recovery *(Vault Pro / Cold Storage)*** | `ecdsa = Ledger`, `pq = [PK_hot, PK_cold_backup]`, `threshold = 2` | **`PK_cold_backup` imported as pubkey from separate/offline device:** Malware stealing `PK_hot` cannot spend even with zero monitoring; CRQC breaking `Ledger` cannot spend or DoS; lost `Ledger` or deprecated `ecrecover` recovers immediately via `PK_hot + PK_cold_backup`; lost `PK_hot` recovers via `Ledger + PK_cold_backup` |
| **Mode 0: Pure PQ** | `ecdsa = 0`, `pq = [PK1]`, `threshold = 1` | Zero ECDSA dependency; strictly recommended for offline/air-gapped paper-seed vaults |
| **Mode 3: Pure PQ Multi-Sig (`M`-of-`N`)** | `ecdsa = 0`, `pq = [PK1..PKN]`, `1 <= M <= min(N, 4)`, `N <= 7` | Institutional treasuries & distributed backups (keys generated on independent devices) |

---

## 3. Smart Contract Architecture

```mermaid
flowchart TD
    User["User Browser / Air-Gapped Signer + Optional Ledger/Trezor"] -->|"EIP-712 Clear-Signed Auth"| Relayer["Relayer / Self-Relay (Primary) OR ERC-4337 EntryPoint v0.8"]
    Relayer -->|"Atomic 1-tx first spend"| Factory["PQVaultFactory (deployAndExecuteTransfer / deployAndExecuteDirect)"]
    Factory -->|"CREATE2 Solady LibClone (Idempotent)"| Vault["PQVault Clone (early-STOP ETH receive + EXTCODECOPY args)"]
    Relayer -.->|"Subsequent spends"| Vault
    Vault -->|"STATICCALL verifyDigest(pk, digest, ctx, sig)"| Verifier["SLHDSASHA2128sVerifier (Hardcoded Immutable Yul Singleton)"]
    Vault -->|"SafeERC20 / CALL only (no delegatecall, no self-call)"| Target["Recipients / ERC-20 / DeFi"]
```

### 3.1 Core Contracts & Proxy Mechanics

1. **`SLHDSASHA2128sVerifier` (Stateless Singleton)**
   - Implements Pure FIPS 205 Algorithm 24 (`SLH-DSA-SHA2-128s`, Section 11.2.1) in tight **in-place scratch-memory Yul** calling `STATICCALL(0x02)` (SHA-256).
   - Pins `PK.seed || 0^48` permanently at scratch memory `0x00..0x3f`, mutating `ADRSc` and chaining outputs in place within fixed memory `0x00..0x3ff` (`< 1.5 KB` total memory expansion; avoids stack-too-deep errors and keeps bytecode at ~3–7 KB, well below EIP-170's 24 KB limit).
   - Exposes `verify(bytes32 pk, bytes calldata message, bytes calldata ctx, bytes calldata sig)` and `verifyDigest(bytes32 pk, bytes32 digest, bytes calldata ctx, bytes calldata sig)`.
   - Zero storage access (`SLOAD`/`SSTORE`), zero banned ERC-7562 opcodes, 100% passing official NIST ACVP / FIPS 205 KAT vectors.

2. **`PQVault` (Immutable Implementation & Solady Clone Bytecode)**
   - **Hardcoded Compile-Time Immutables:**
     - `SLHDSASHA2128sVerifier public immutable VERIFIER`
     - `address public immutable ENTRYPOINT = 0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108` (canonical EntryPoint v0.8)
     - `address private immutable SELF = address(this)` — all mutating and validation functions enforce `if (address(this) == SELF) revert OnlyClone();`.
   - **Clone Standard (`LibClone` + 2,300-Gas ETH Stipend Shortcut):**
     - Exclusively uses a verified **Solady `LibClone`-style EIP-1167 + appended-args clone** with a **`calldatasize() == 0` early-`STOP` shortcut** in the clone's own runtime bytecode (~20 gas on plain ETH receive!).
     - *Why this is mandatory:* Standard EIP-1167 clones fail 2,300-gas `.transfer()`/`.send()` ETH transfers after deployment because cold `DELEGATECALL` costs 2,600 gas; calldata-appending CWIA proxies break `receive()` entirely. The early-`STOP` shortcut guarantees every plain ETH deposit succeeds forever.
   - **Exact Immutable Args Layout (`22 + 32 * numPqKeys` bytes, max 246 bytes for `n = 7`):**
     ```
     [0..19]   : address ecdsaSigner (20 bytes)
     [20]      : uint8   threshold   (1 byte)
     [21]      : uint8   numPqKeys   (1 byte)
     [22..end] : bytes32[numPqKeys]  (32 * numPqKeys bytes, strictly sorted ascending)
     ```
     Read inside `PQVault` via **`EXTCODECOPY(address(), ...)`** (warm `address(this)` = 100 gas; 100% ERC-7562 compliant—NOT `CODECOPY`, which reads implementation bytecode).
   - **Token Receiver Hooks & ERC-165:**
     - Plain ETH deposits handled strictly by the clone's 15-gas `calldatasize() == 0 -> STOP` shortcut (`PQVault` implementation omits `receive()` and gates token hooks with `onlyClone` so the implementation singleton can never trap ETH, ERC-721, or ERC-1155 assets)
     - `onERC721Received(...) external view onlyClone returns (bytes4)` (`0x150b7a02`)
     - `onERC1155Received(...)` (`0xf23a6e61`) and `onERC1155BatchReceived(...)` (`0xbc197c81`), both `onlyClone`
     - `supportsInterface(bytes4)` for `IAccount`, `IERC721Receiver`, `IERC1155Receiver`, `IERC165`
     - **ERC-1271 Explicitly Omitted in v1** (any future v2 addition MUST use ERC-7739 nested EIP-712 wrapping + `ctx = "PQVault-v2-1271"`).

3. **`PQVaultFactory` (Deterministic Deployment & Atomic First-Spend)**
   - **No `receive()` function:** Factory can never accidentally trap ETH.
   - **Deterministic `userSalt` Convention:** `userSalt = bytes32(uint256(vaultIndex))` defaulting to `bytes32(0)` (clients MUST prohibit random salts).
   - `deployVault(address ecdsaSigner, uint8 threshold, bytes32[] calldata pqPubKeys, bytes32 userSalt) public returns (address vault)` — enforces all Section 2.3 invariants, deploys via `CREATE2` (`initCode` commits to `PQVault` impl + packed `immutableArgs`), and returns the existing address idempotently if `vault.code.length > 0`.
   - **Atomic First-Spend Entrypoints (Zero Uncompensated Deploy Risk & Zero `msg.sender` Fee Trapping):**
     ```solidity
     function deployAndExecuteTransfer(
         address ecdsaSigner, uint8 threshold, bytes32[] calldata pqPubKeys, bytes32 userSalt,
         DirectTransfer calldata transfer, VaultAuth calldata auth, address relayerPayout
     ) external returns (address vault) {
         vault = deployVault(ecdsaSigner, threshold, pqPubKeys, userSalt);
         address payout = relayerPayout != address(0) ? relayerPayout : msg.sender;
         IPQVault(vault).executeTransfer(transfer, auth, payout);
     }

     function deployAndExecuteDirect(
         address ecdsaSigner, uint8 threshold, bytes32[] calldata pqPubKeys, bytes32 userSalt,
         DirectExecution calldata exec, VaultAuth calldata auth, address relayerPayout
     ) external returns (address vault) {
         vault = deployVault(ecdsaSigner, threshold, pqPubKeys, userSalt);
         address payout = relayerPayout != address(0) ? relayerPayout : msg.sender;
         IPQVault(vault).executeDirect(exec, auth, payout);
     }
     ```
     If execution reverts, `deployVault` rolls back atomically; passing `payout` explicitly ensures `relayerFee` is paid to the relayer—never trapped inside `PQVaultFactory`.

### 3.2 Signature Encoding & Non-Short-Circuiting Verification

```solidity
struct PQSignature {
    uint8 signerIndex; // Index into immutable pqPubKeys[]
    bytes sig;         // Exactly 7,856 bytes
}

struct VaultAuth {
    bytes ecdsaSig;         // Empty if unused; 65 bytes (r, s, v) if used
    PQSignature[] pqSigs;   // Strictly ascending signerIndex
}
```

Verification algorithm (`_verifyAuth(bytes32 digest, bytes memory ctx, VaultAuth calldata auth)`):
1. **Structural Guards (Fail Fast on Malformed Inputs):**
   - Require `auth.pqSigs.length >= 1` and `auth.pqSigs.length <= numPqKeys`.
   - If `ecdsaSigner == address(0)`, require `auth.ecdsaSig.length == 0`.
   - If `auth.ecdsaSig.length > 0`, require `auth.ecdsaSig.length == 65`.
   - For all `i`: require `signerIndex < numPqKeys`, (`i == 0 || signerIndex > prevSignerIndex`), and `auth.pqSigs[i].sig.length == 7856`.
2. **Non-Short-Circuiting Cryptographic Evaluation** *(ensures accurate ERC-4337 `eth_estimateUserOperationGas` with dummy signatures)*:
   - Initialize `bool allValid = true; uint256 validCount = 0;`.
   - If `auth.ecdsaSig.length == 65`: call OpenZeppelin `ECDSA.tryRecover(digest, auth.ecdsaSig)` (enforcing `v ∈ {27, 28}`, EIP-2 low-`s`, `recovered != address(0)`). If `recovered == ecdsaSigner`, `validCount++`; else `allValid = false` *(do NOT return early)*.
   - For each `pqSigs[i]`: call `VERIFIER.verifyDigest(pqPubKeys[signerIndex], digest, ctx, sig)`. If `true`, `validCount++`; else `allValid = false` *(do NOT return early)*.
   - Return `allValid && validCount >= threshold`.

### 3.3 Execution Entrypoints & Security Invariants

All direct execution entrypoints share `uint256 public directNonce`, a strict **CEI order**, and an **EIP-1153 transient storage reentrancy lock** (`REENTRANCY_LOCK_SLOT`, explicitly cleared via `tstore(slot, 0)` on exit).

#### Path A1: `executeTransfer(DirectTransfer calldata transfer, VaultAuth calldata auth, address relayerPayout)` *(Primary Everyday & Hardware-Wallet Clear-Signed Path)*
Handles 95%+ of vault withdrawals (ETH or ERC-20) with **zero dynamic arrays and zero opaque `bytes`** so every Ledger and Trezor model clear-signs recipient, token, amount, fee, and deadline out-of-the-box:
```solidity
struct DirectTransfer {
    uint256 nonce;
    uint256 deadline;
    address token;        // address(0) for native ETH; ERC-20 address otherwise
    address recipient;    // Must be != address(0) and != address(this)
    uint256 amount;
    address feeToken;     // address(0) for native ETH; ERC-20 address otherwise
    uint256 relayerFee;   // Exact user-signed fixed fee in feeToken base units (0 if self-relayed)
    address feeRecipient; // Designated relayer address (default); address(0) = open-bounty rescue mode
}
```
1. Enforce `OnlyClone`, `nonReentrant`, `block.timestamp <= transfer.deadline`, `transfer.nonce == directNonce`, `transfer.recipient != address(0)`, `transfer.recipient != address(this)`.
2. Compute EIP-712 `DirectTransfer` digest (Section 3.4) and require `_verifyAuth(digest, "PQVault-v1-transfer", auth)`.
3. **Effects before Interactions:** `directNonce = transfer.nonce + 1`.
4. Transfer `transfer.amount` to `transfer.recipient` (native ETH `call{value: amount}("")` or `SafeERC20.safeTransfer`), reverting atomically on failure.
5. **Relayer Fee Payout (if `transfer.relayerFee > 0`):**
   - `address payout = transfer.feeRecipient != address(0) ? transfer.feeRecipient : (relayerPayout != address(0) ? relayerPayout : msg.sender);`
   - Pay `transfer.relayerFee` in `transfer.feeToken` via ETH `call` or `SafeERC20.safeTransfer`, reverting entire tx on failure.

#### Path A2: `executeDirect(DirectExecution calldata exec, VaultAuth calldata auth, address relayerPayout)` *(Power-User Batch Sweeps, NFTs & DeFi)*
```solidity
struct Call { address target; uint256 value; bytes data; }

struct DirectExecution {
    uint256 nonce;
    uint256 deadline;
    address feeToken;
    uint256 relayerFee;
    address feeRecipient;
    Call[] calls;
}
```
- Identical CEI, `nonReentrant`, `directNonce++`, and `relayerPayout` fee payout rules as `executeTransfer`, using `ctx = "PQVault-v1-direct"`.
- Executes `exec.calls[]` strictly via `CALL` (**no `delegatecall`**, **rejects `target == address(this)`**, atomic revert bubbling on any failed sub-call).
- **Relayer Front-Running Protection:** Default client UX quotes `(relayerAddress, relayerFee, shortDeadline=15m)` and sets `feeRecipient = relayerAddress` (immune to generalized mempool front-running). Open-bounty mode (`feeRecipient == address(0)`) is reserved for permissionless rescue and MUST be submitted via private RPCs (Flashbots Protect / MEV-Share) by relayers.

#### Path B: ERC-4337 EntryPoint v0.8 (`IAccount.validateUserOp` + `executeBatch`) *(Optional AA Path)*
- `validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)`:
  - Enforces `OnlyClone` and `msg.sender == ENTRYPOINT`.
  - **Cross-Path Reentrancy Guard:** Checks `TLOAD(REENTRANCY_LOCK_SLOT) != 0` and immediately returns `SIG_VALIDATION_FAILED (1)` if locked (100% ERC-7562 `[OP-070]` compliant).
  - Performs **bounds-checked calldata validation** before decoding `userOp.signature` into `VaultAuth` (never reverting on malformed bytes; always returning `SIG_VALIDATION_FAILED (1)`).
  - Calls `_verifyAuth(userOpHash, "PQVault-v1-4337", auth)` without short-circuiting.
  - Pays `missingAccountFunds` via `BaseAccount` convention (`payable(msg.sender).call{value: missingAccountFunds, gas: type(uint256).max}("")`, ignoring return bool so EntryPoint enforces `AA21`).
- `executeBatch(Call[] calldata calls)`: Strictly `OnlyClone`, `onlyEntryPoint`, `nonReentrant`, `CALL`-only, no `target == address(this)`, atomic revert.
- **Honest AA Trade-Offs:**
  - EntryPoint v0.8's `PackedUserOperation` still hashes `callData` as opaque bytes unless decoded by an ERC-7730 descriptor; **Hybrid Mode users SHOULD prefer Path A1 `executeTransfer`** for full hardware-wallet clear-signing.
  - **Standard Public ERC-4337 Bundler Admission Caveat & Always-On Scope:** Measured `validateUserOp` gas (`~888k` for 1 PQ sig) **exceeds** standard ERC-4337 public-mempool bundler admission (`verificationGasLimit <= 500,000`). Using Path B requires a custom/PQ-enabled bundler policy; **Path A (`executeTransfer` / `executeDirect` + `deployAndExecute*`) is the primary permissionless L1 execution path**. Note that v1 hardcodes `ENTRYPOINT` v0.8 across all clones (EntryPoint can only invoke `executeBatch` after `validateUserOp` passes full PQ + ECDSA quorum verification, and v1 UserOps do not enforce a `validUntil` expiry); v2 may make ERC-4337 opt-in per vault.
  - **External Token Approvals Qualification:** While every direct vault execution (`executeTransfer`, `executeDirect`, `executeBatch`) requires a valid PQ quorum, arbitrary `executeDirect` calls that grant ERC-20 allowances or ERC-721 operator approvals allow those approved external spenders to move approved tokens later without a fresh PQ signature.
  - **Immutability & Trusted Setup Assumptions:** Vaults have no in-place key rotation or verifier replacement (migration requires spending to a new vault while a valid quorum exists). Connecting an EIP-1193 browser wallet does not prove physical hardware custody; users MUST independently verify `factory.VAULT_IMPLEMENTATION()` and `factory.computeAddress(...)` before funding.
  - `directNonce` is independent of EntryPoint's 2D nonce; the UI offers a 1-click "Cancel Pending Direct Tx" helper (empty `executeDirect` at the pending `directNonce`).

### 3.4 Canonical EIP-712 Typed Data & ERC-7730 Clear-Signing

- **Domain Separator (shared by `DirectTransfer` and `DirectExecution`):**
  ```solidity
  EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)
  // name = "PQVault", version = "1"
  ```
- **Typehashes:**
  ```solidity
  bytes32 constant DIRECT_TRANSFER_TYPEHASH = keccak256(
      "DirectTransfer(uint256 nonce,uint256 deadline,address token,address recipient,uint256 amount,address feeToken,uint256 relayerFee,address feeRecipient)"
  );
  bytes32 constant CALL_TYPEHASH = keccak256(
      "Call(address target,uint256 value,bytes data)"
  );
  bytes32 constant DIRECT_EXEC_TYPEHASH = keccak256(
      "DirectExecution(uint256 nonce,uint256 deadline,address feeToken,uint256 relayerFee,address feeRecipient,Call[] calls)Call(address target,uint256 value,bytes data)"
  );
  ```
- **ERC-7730 Clear-Signing Registry:** PQVault ships and registers official **ERC-7730 JSON Clear-Signing Descriptors** with the EF / Ledger / Trezor registries so `DirectTransfer` renders human-readable token symbols, decimal amounts (e.g., `50,000 USDC`), and formatted timestamps—while still remaining fully human-verifiable on legacy Ledger/Trezor firmware without ERC-7730. In Hybrid Mode, the UI soft-caps `executeDirect` at `calls.length <= 5` and warns whenever raw non-ERC-7730 `Call.data` is present.

---

## 4. Gas Budget, Verifier SLA & Cross-Chain Deployment

### 4.1 Exact `SLH-DSA-SHA2-128s` Hash Distribution & EVM Cost Floor
| Component | Best Case | Mean ($\mu$) | 5-Sigma ($99.99997\%$) | Exact Worst Case |
| :--- | :---: | :---: | :---: | :---: |
| `H_msg` (`MGF1-SHA-256`) | 2 | 2 | 2 | 2 |
| FORS (`k=14, a=12` + `T_14`) | 183 | 183 | 183 | 183 |
| Hypertree (`d=7` layers: WOTS+ `F` + `T_35` + 9 `H`) | 385 | 1,957 | 2,315 | 3,640 |
| **Total SHA-256 Calls per PQ Signature** | **570** | **2,142** ($\sigma \approx 71$) | **~2,500** | **3,825** |

- **Pure `STATICCALL(0x02)` Precompile Floor:** `208 gas` (`F`/`H`, 102–118B = 4w), `280 gas` (`T_14`, 10w), `412 gas` (`T_35`, 21w).
- **Normative Verifier CI Gas SLA (In-Place Scratch-Memory Yul, ~350–550 gas/hash):**
  - **Target:** **`<= 1.4M gas` mean**, **`<= 1.65M gas` 5-sigma**, **`<= 2.5M gas` exact worst-case** per PQ signature.
  - At `<= 2.5M` worst-case, 4 worst-case PQ signatures (`10.0M`) + calldata (`~503k`) + clone deploy (`~115k`) + batch sweep (`~1M`) = **`~11.6M gas`**, preserving `> 5M` gas headroom under Ethereum L1's **EIP-7825 (`16,777,216` gas)** per-tx cap.
- **First-Time Clone Deployment Gas:** **`~65,000` (`n = 1`) to `~115,000` (`n = 7`) gas** (rolled atomically into first spend).
- **L2 Incompressible Calldata Note:** `SLH-DSA` signatures (7,856B) are incompressible random bytes (`1.00x` compression ratio). L2 fee quoters MUST fetch live L1-data-fee estimates (`GasPriceOracle` / ArbGasInfo) rather than assuming compressible calldata.

### 4.2 Two-Phase 5-Sigma Withdrawal Quoting (Solving the `SLH-DSA` Chicken-and-Egg Problem)
Because exact verification gas depends on the WOTS+ nibbles produced by `H_msg(R, PK, M')`—which are unknown until *after* signing `relayerFee`—clients use Central Limit Theorem concentration ($\mu = 2{,}142, \sigma \approx 71$):
1. **Pre-Sign Quote:** Simulate inner transfer/calls + `deployVault` + fee payout via `eth_call` state override to measure `nonVerifyGas`, then price `relayerFee` at `totalQuotedGas = nonVerifyGas + calldataGas + numPqSigs * VERIFY_GAS_5SIGMA` (calibrated to 2,500 hashes, only +17% above mean).
2. **Post-Sign Verification:** Run `eth_estimateGas` on the real signed `deployAndExecuteTransfer`/`deployAndExecuteDirect` payload. Succeeds `> 99.9999%` of the time; in the ~1-in-3M outlier case where `actualGas > totalQuotedGas`, silently re-roll hedged `addrnd` and re-sign PQ (or bump fee) before submitting.

### 4.3 Universal Cross-Chain Determinism & Network Compatibility
- **Canonical Permissionless Deployment Stack:** Deploy `SLHDSASHA2128sVerifier`, `PQVault`, and `PQVaultFactory` exclusively via **Arachnid's Deterministic Deployment Proxy (`0x4e59b44847b379578588920cA78FbF26c0B4956C`)** with `solc` `bytecodeHash: "none"`, `cborMetadata: false`, `evmVersion: "cancun"`, and `salt = bytes32(0)`. Publish exact creation bytecodes in the repository.
- **Identical Cross-Chain Addresses:** Because `ENTRYPOINT` (`0x4337084D...`) is hardcoded without being called in `PQVault`'s constructor, the 3 singletons (and every user's counterfactual vault address) are **identical across all EVM-equivalent chains** (Ethereum L1, Base, Arbitrum, Optimism, Scroll, Linea, Polygon, Gnosis)—even on chains where EntryPoint v0.8 isn't deployed yet.
- **Undeployed-L2 Rescue Guarantee:** If a user accidentally sends funds to their L1 vault address on an EVM-equivalent L2 where `PQVaultFactory` isn't yet deployed, anyone can permissionlessly replay the 3 Arachnid deployment transactions and immediately rescue the funds.
- **Explicit Exclusion (zkSync Era / Non-EVM):** Native zkSync Era (`EraVM`) uses an incompatible `CREATE2` address derivation; funds sent to a counterfactual L1 PQVault address on zkSync Era are permanently unrecoverable. The deposit/QR UI MUST display a persistent warning: **"EVM-Equivalent Chains Only — NEVER send on zkSync Era or non-EVM chains."**

---

## 5. One-Click UX, Air-Gapped Signing & 10-Year Recovery Architecture

### 5.1 Creation Flow (< 60 Seconds, Zero Gas)
1. **Verifiable Static App:** Open-source static frontend (reproducible build, SRI hashes, downloadable single-file offline HTML bundle + IPFS mirror).
2. **Default 1-Click Mode (Mode 1 — Strict Hybrid 2-of-2):**
   - Connect existing Ledger/Trezor (reads `ecdsaSigner`).
   - Click **"Create Quantum Vault"** → Web Worker generates 24-word PQ mnemonic + derives `PK1` (~200–600 ms desktop), holding secrets strictly in `Uint8Array` / WASM linear memory and zeroizing (`fill(0)`) immediately after derivation (prohibited from `localStorage`, `sessionStorage`, or React strings).
   - User backs up the 24 words (mandatory 3-word check) and downloads/prints the non-secret **Vault Descriptor** (Section 5.4).
   - Instant counterfactual `CREATE2` address displayed with 1-click "Sweep Assets to Quantum Vault."
3. **Vault Pro / High-Value Recovery (Mode 2 — Hybrid 2-of-3):**
   - Guided two-device wizard: `PK_hot` generated on primary device; `PK_cold_backup` generated on a separate/offline device and scanned into the creation flow strictly as a 32-byte public key QR code.

### 5.2 Withdrawal Flow
1. User enters recipient and amount (defaults to flat `executeTransfer` for ETH/ERC-20).
2. App quotes `relayerFee` and `relayerAddress` (short 15-minute `deadline`) via the 2-phase 5-sigma estimator (or self-relay with `relayerFee = 0`).
3. **PQ Signing (Web Worker):** User enters their 24-word PQ seed (or scans Air-Gapped QR). WASM `SLH-DSA-SHA2-128s` hedged signing (~2.2M SHA-256 calls) runs in a **Web Worker** with a live progress bar (**~1.5–4s desktop, ~5–15s mobile**), then immediately zeroizes memory.
4. **Hardware Wallet Clear-Signing (Hybrid Modes):** Ledger/Trezor displays unambiguous top-level `DirectTransfer` fields via `eth_signTypedData_v4`.
5. **Atomic Submission:** Relayer submits `factory.deployAndExecuteTransfer(...)` (first spend) or `vault.executeTransfer(...)` (subsequent spends).

### 5.3 Air-Gapped Offline Signer (Zero-Trust Verification)
- **Strict Anti-Spoofing Rule:** The online machine NEVER passes a trusted precomputed `digest`.
- Animated QR (BC-UR format) carries **only the raw canonical `DirectTransfer` / `DirectExecution` fields + `chainId` + `vaultAddress`**.
- The offline device renders every field for human verification and **recomputes the EIP-712 digest locally from scratch** before invoking `SLH-DSA.Sign`, returning the 7,856-byte signature via BC-UR QR (~25–35 frames) or USB file transfer.

### 5.4 10-Year Survivability & Counterfactual Recovery Architecture
To prevent the Mode 2/3 counterfactual recovery paradox (needing a lost key's public key or lost `userSalt` to deploy an undeployed vault):
1. **No Random Salts:** `userSalt` is strictly `bytes32(uint256(vaultIndex))` (default `0`).
2. **Non-Secret Vault Descriptor (`pqvault-descriptor.json` + Printable QR):**
   ```json
   {
     "version": 1,
     "factory": "0x...",
     "vaultImpl": "0x...",
     "vaultAddress": "0x...",
     "ecdsaSigner": "0x...",
     "threshold": 2,
     "pqPubKeys": ["0x...", "0x..."],
     "userSalt": "0x0000000000000000000000000000000000000000000000000000000000000000"
   }
   ```
   Contains **zero secrets** (<250 bytes), safe to store in cloud/password managers and printed as a compact QR code + hex block directly on every physical seed sheet.
3. **Optional 1-Click "Anchor Config On-Chain":** Offers an optional button (`factory.deployVault(...)`, `< $0.01` on L2 / `~$1` on L1) right after funding. Once anchored on-chain, `(ecdsaSigner, threshold, pqPubKeys[])` live permanently in immutable bytecode readable via `eth_getCode(vault)`—allowing full recovery from just `vaultAddress` + any `threshold` keys even if the Vault Descriptor is lost.
4. **Zero-Dependency Rescue CLI / Offline HTML:** Published standalone open-source tool that reconstructs the vault from `(mnemonic(s), descriptor OR deployed vaultAddress)` and broadcasts directly to any standard Ethereum JSON-RPC endpoint with zero reliance on the PQVault website or relayers.

---

## 6. Threat Model & Residual Risks

| Threat | Mitigation | Residual Risk |
| :--- | :--- | :--- |
| **CRQC breaks ECDSA** | Mandatory $\ge 1$ `SLH-DSA-SHA2-128s` sig on every spend; Mode 2 recovers without ECDSA via `PK_hot + PK_cold_backup`; outer relayer cannot alter EIP-712 signed calls | Ethereum L1 validator consensus (BLS12-381) & third-party token admin keys (e.g., USDC) still require ecosystem upgrades; `128s` targets NIST Category 1 (not CNSA 2.0 Category 5) |
| **Pre-Quantum Browser Malware** | Default Mode 1 requires physical Ledger/Trezor clear-signing on flat `DirectTransfer`; Mode 2 mandates separate-device `PK_cold_backup` pubkey import; active BIP-44 seed-reuse blocker; Web Worker `Uint8Array` zeroization; Air-Gapped local digest recomputation | Mode 0 (Pure PQ) used in a compromised hot browser remains vulnerable to malware |
| **Relayer MEV / Griefing / Fee Trapping** | Exact user-signed `relayerFee` + designated `feeRecipient` + short `deadline` + atomic `deployAndExecute*` with explicit `relayerPayout` + `SafeERC20` | Open-bounty `feeRecipient == 0` requires private RPCs to prevent generalized front-running |
| **Reentrancy / Delegatecall / Replay** | Strict CEI (`directNonce++` before calls) + EIP-1153 `nonReentrant` (checked in `validateUserOp` too) + no `delegatecall` + no self-call + sorted unique `signerIndex` + EIP-712 domain + FIPS 205 `ctx` | None known |
| **Lost Key / Dead Frontend in 10 Years** | Deterministic `userSalt = 0, 1, ...`, printable non-secret Vault Descriptor, optional "Anchor On-Chain" pre-deploy, standalone Rescue CLI + Arachnid permissionless redeployment | Funds mistakenly sent on non-EVM-equivalent zkSync Era cannot be recovered (mitigated via hard UI warning) |
| **Smart Contract Bug** | Minimal immutable codebase, hardcoded `immutable VERIFIER`, NIST ACVP/FIPS 205 KAT suite, formal verification target | Immutable verifier bug would lock funds (mitigated by formal verification + bug bounty + phased rollout) |

---

## 7. Pre-Mainnet Engineering & Verification Gate

Before any mainnet deployment, the implementation MUST pass:
1. **NIST FIPS 205 ACVP / KAT Suite:** 100% pass rate on official `SLH-DSA-SHA2-128s` Pure `Verify` positive and negative test vectors (truncated sigs, mutated `ctx`, edge-case `idx_tree`/`idx_leaf` bit-masks, worst-case WOTS+ checksums).
2. **Verifier Gas CI Benchmark:** Proven `<= 1.4M` gas mean and `<= 2.5M` gas exact worst-case (`3,825` hashes) in Foundry benchmarks (otherwise tighten L1 `threshold` cap to `3`).
3. **ERC-7562 & ERC-4337 Integration Tests:** Verified against Pimlico Alto / Rundler on EntryPoint v0.8 (including dummy-signature `eth_estimateUserOperationGas` and malformed-signature `SIG_VALIDATION_FAILED` fuzzing).
4. **Hardware Wallet Matrix Tests:** Physical clear-signing verification of `DirectTransfer` and `DirectExecution` (with & without ERC-7730 descriptors) on Ledger Nano X / Flex / Stax and Trezor Safe 3 / Safe 5.
5. **2,300-Gas Stipend & Token Compatibility Tests:** Foundry tests confirming plain ETH `.transfer()`/`.send()` to deployed clones, USDT non-bool `feeToken`, ERC-721/1155 `safeTransferFrom`, and atomic `deployAndExecuteTransfer` revert rollback.
6. **Independent Security Audits & Formal Verification:** Minimum 2 smart-contract/cryptography audits + symbolic/formal equivalence check of the Yul `SLH-DSA` verifier against a reference FIPS 205 specification.

---

## Appendix A: Review Pass 1 Changelog (v0.1 → v0.2 — Security & Cryptography)
- **C-1:** Replaced `min(actualGasUsed * tx.gasprice, maxFee)` with exact user-signed `relayerFee` in `feeToken` units + `SafeERC20` (eliminated builder MEV tip drain, ERC-20 unit mismatch, EIP-7623/L2 fee bugs).
- **C-2:** Mandated CEI `directNonce++` before calls, EIP-1153 `nonReentrant`, explicit `delegatecall` & `target == address(this)` bans, and atomic revert bubbling.
- **C-3:** Replaced broken 30-day timelock / burnable ECDSA veto with unified immutable threshold policy (`validPQ + ecdsa >= threshold`, mandatory $\ge 1$ PQ sig).
- **C-4:** Replaced raw `sha256` digest with canonical EIP-712 typed data, targeted EntryPoint v0.8, and mandated `ECDSA.tryRecover` with low-`s` & `address(0)` guards.
- **C-5:** Added EIP-7825 (`16,777,216` gas) single-tx threshold cap (`threshold <= 4`), sorted unique `pqPubKeys`, and strictly ascending `signerIndex`.
- **H-1..H-4:** Specified Pure FIPS 205 Algorithm 24 + Section 11.2.1 SHA-256-only equations, banned trusted `digest` in air-gapped QRs, removed EIP-1167 `initialize()` and per-vault `verifierAddress`, and added 24-word NFKD/checksum enforcement + BIP-44 seed-reuse guard.
- **M-1..M-4 & L-1..L-2:** Corrected security basis & NIST Cat 1 framing, added ETH/NFT receiver hooks, omitted ERC-1271 in v1, mandated FIPS 205 hedged signing + Web Worker WASM (`~1.5–4s` desktop / `~5–15s` mobile) + `Uint8Array` zeroization + safe entropy mixing, and corrected exact SHA-256 counts (`570 / 2,142 / 3,825`).

## Appendix B: Review Pass 2 Changelog (v0.2 → v1.0 — EVM, AA & UX)
- **C-1:** Added unsigned `relayerPayout` (ignored when `feeRecipient != 0`) and atomic `PQVaultFactory.deployAndExecuteTransfer` / `deployAndExecuteDirect` (eliminating 2-tx relayer griefing and `msg.sender == factory` fee trapping); omitted `receive()` on factory.
- **C-2:** Solved counterfactual Mode 2/3 lost-key & lost-salt fund lock via deterministic `userSalt = bytes32(uint256(vaultIndex))`, non-secret printable/QR **Vault Descriptor**, optional 1-click **"Anchor Config On-Chain"** pre-deploy, and zero-dependency Rescue CLI.
- **C-3:** Restored **Mode 1 (Strict Hybrid 2-of-2)** as the true <60s 1-click default; elevated **Mode 2 (2-of-3 Recovery)** to Vault Pro with mandatory separate-device pubkey import for `PK_cold_backup` (preventing single-browser malware from capturing a 2-of-3 quorum).
- **C-4:** Added flat `DirectTransfer` EIP-712 struct & `executeTransfer` entrypoint for guaranteed out-of-the-box Ledger/Trezor WYSIWYS clear-signing + official ERC-7730 descriptors; documented EntryPoint v0.8 `callData` opacity.
- **H-1:** Resolved gas-math inconsistency and EIP-7825 breach risk via exact `STATICCALL(0x02)` floor, normative in-place Yul verifier CI SLA (`<= 1.4M avg / <= 2.5M worst-case`), corrected clone deploy gas (`~65k–115k`), and L2 incompressible-blob L1-DA fee quoting.
- **H-2:** Standardized exclusively on Solady `LibClone` with `calldatasize() == 0` early-`STOP` shortcut (fixing 2,300-gas `.transfer()`/`.send()` ETH deposits), exact `22 + 32*n` packed byte layout, and `EXTCODECOPY(address(), ...)`.
- **H-3:** Removed cryptographic early-return short-circuiting in `_verifyAuth` (fixing ERC-4337 dummy-signature `eth_estimateUserOperationGas`) and mandated bounds-checked `validateUserOp` decoding returning `SIG_VALIDATION_FAILED (1)`.
- **H-4:** Resolved the `SLH-DSA` gas-estimation chicken-and-egg problem via 2-phase **5-sigma CLT quoting** (`2,500` hashes, 99.99997% hit rate) + post-sign verification / `addrnd` re-roll.
- **M-1..M-3 & L-1..L-2:** Standardized Arachnid `0x4e59b448...` universal deployment + hardcoded EntryPoint v0.8 + zkSync Era exclusion warning, added `TLOAD` cross-path reentrancy check in `validateUserOp` + explicit `tstore(0)` cleanup, defaulted to `feeRecipient = relayerAddress` with short `deadline` to block mempool front-running, mandated `< 1.5 KB` Yul scratch-memory bounds, and added `OnlyClone()` direct-call guard + `BaseAccount` prefund handling.
