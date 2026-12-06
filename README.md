# QAnonce — Post-Quantum Ethereum L1 Smart Contract Vault

> ### ⚠️ EXPERIMENTAL & UNAUDITED — REQUEST FOR COMMENTS (RFC) / PUBLIC SECURITY REVIEW
>
> **Status:** Experimental Reference Implementation · **Pre-Audit Public Review (RFC)** · **Testnet Only (Sepolia)**
>
> **This codebase has NOT been audited by an independent third-party security firm.**
> Do **not** deposit personal funds or assets of value until independent cryptographic, smart-contract, and hardware-wallet audits are complete.
>
> We are publishing the contracts, Yul verifier, formal proofs, Rust/WASM signer, hardware signer, and specification openly for **peer review, adversarial testing, and community feedback**. If you find a vulnerability, edge case, or spec flaw, please open a GitHub issue or responsible disclosure report.

---

**QAnonce** (*quantum, for the nonce — post-quantum Ethereum right now*) is an immutable, admin-free Ethereum L1 smart contract vault (`PQVault.sol`) secured by **NIST FIPS 205 Pure `SLH-DSA-SHA2-128s`** (SPHINCS+ SHA-256) verified natively in the EVM — no hard fork or protocol upgrade required.

## 🏆 Live Q-Day Honeypot Bounty (Ethereum Mainnet — Launching)

To stress-test QAnonce in the wild before any formal audit or production release, we are locking **ETH on Ethereum Mainnet** inside a **Mode 1 (Strict Hybrid 2-of-2)** `PQVault` and **publishing its full `secp256k1` ECDSA private key in plaintext** — simulating the day Shor's algorithm breaks elliptic-curve cryptography.

On any normal EOA, hardware wallet, or EIP-7702 account, automated MEV sweeper bots would drain this key in one block. On QAnonce, ECDSA is only half the quorum; the second lock is **NIST FIPS 205 Pure `SLH-DSA-SHA2-128s`** verified natively in Yul.

| Bounty Field | Value |
| :--- | :--- |
| **Prize Pool** | **Entire Mainnet vault balance** (drain the vault, keep all ETH inside) |
| **Vault Mode** | Mode 1 — Strict Hybrid 2-of-2 (`1 ECDSA + 1 SLH-DSA-SHA2-128s`) |
| **Public ECDSA Signer Address** | `0xc061C89b3F9726719F02861DeeEFd7712da8D30F` *(compromised by design)* |
| **Public ECDSA Seed Phrase (12-word BIP-39)** | `robust hotel shock rapid giraffe scrap magic mind play frog wealth salt` *(intentionally public!)* |
| **Public ECDSA Private Key (`m/44'/60'/0'/0/0`)** | `0x034d2fbbaadffddcd2155d3d0793e3a31becbc519db19507ee65ce8bcfcaf51c` |
| **PQ Public Key (32B `SLH-DSA-SHA2-128s`)** | *Pending offline air-gapped key generation* |
| **Mainnet Bounty Vault Address** | *Pending Ethereum Mainnet deployment & funding* |
| **Boost Bounty Address (`PQVaultBountyBoost.sol`)** | *Pending Mainnet deployment — zero-admin ETH forwarder that atomically routes 100% of sent ETH into the double-locked bounty vault & emits `BountyBoosted(contributor, amount, vaultBalance)`* |

**Why a Second "Boost Bounty" Address?** A fixed honeypot only incentivizes immediate disclosure while it holds more ETH than any individual vault. Anyone who wants stronger security incentives can send ETH to `PQVaultBountyBoost` to scale the shared honeypot directly on-chain (zero admin, zero custody, 100% forwarded straight into the Mode 1 bounty vault).

**Rules of Engagement:**
- **Drain it, keep it:** Any valid Mainnet transaction that extracts ETH from the bounty vault without possessing the offline PQ private key wins automatically. No KYC, no forms, no legal threats.
- **Non-drainable bugs:** If you discover a DoS, gas-griefing, Rust/WASM signer, hardware signer, or specification flaw, please open a GitHub issue or responsible disclosure report.
- **Warning:** Do **not** send ETH to the public ECDSA EOA (`0xc061C89b...`) — sweeper bots monitor published seed phrases/private keys and will instantly sweep funds sent directly to that EOA. Only the vault clone holds the bounty.

## Live Ethereum Sepolia Testnet Deployment (`chainId = 11155111`)

Deployed via Arachnid's Deterministic Proxy (`0x4e59b44847b379578588920cA78FbF26c0B4956C`, `salt = 0`):

| Contract | Canonical Address | Sepolia Etherscan |
| :--- | :--- | :--- |
| `SLHDSASHA2128sVerifier` (`2,533 B`) | `0xF10a8F1b190aD2dBb0c398728eA374e93F591776` | [View on Sepolia](https://sepolia.etherscan.io/address/0xF10a8F1b190aD2dBb0c398728eA374e93F591776) |
| `PQVault` Implementation | `0xE3E2b78c9ea10c07D2564Beb902084CA01071De0` | [View on Sepolia](https://sepolia.etherscan.io/address/0xE3E2b78c9ea10c07D2564Beb902084CA01071De0) |
| `PQVaultFactory` (`4,399 B`) | `0x50E4a392658e048F7510342B07cC4A71449E37F7` | [View on Sepolia](https://sepolia.etherscan.io/address/0x50E4a392658e048F7510342B07cC4A71449E37F7) |

- **Live Sepolia E2E Proof (Mode 1 Hybrid 2-of-2):**
  - Counterfactual deposit (`0.005` Sepolia ETH): [`0xbacdb56d...`](https://sepolia.etherscan.io/tx/0xbacdb56d53f1803070a50790325eb7ab826c5aee6229ed1e2f95ed2737edb2af)
  - 1st atomic `deployAndExecuteTransfer` (`1,192,075` gas on Sepolia Pectra): [`0x488f6de7...`](https://sepolia.etherscan.io/tx/0x488f6de7f363cf50a8b2d84bdbc005ee82c1387abebc4844a1c5fdbf6c5d1242)
  - Zero-descriptor `eth_getCode` recovery + 2nd `executeTransfer` (`927,008` gas): [`0x020a7e2c...`](https://sepolia.etherscan.io/tx/0x020a7e2c76a098eb556500127ed8df4306d0bfe4a7cc2d90a3a790944b71438e)

## Contracts & Architecture

| Component | Runtime Size | Role |
| :--- | :---: | :--- |
| [`src/SLHDSASHA2128sVerifier.sol`](src/SLHDSASHA2128sVerifier.sol) | 2,533 B | Stateless in-place scratch-memory Yul FIPS 205 Algorithm 24 verifier (`SHA-256` precompile `0x02` + Cancun `MCOPY`). Zero storage access, ERC-7562 compliant. |
| [`src/PQVault.sol`](src/PQVault.sol) | ~12 KB | Immutable account implementation with hardcoded `VERIFIER` & `ENTRYPOINT` (v0.8), `EXTCODECOPY` immutable args, flat `DirectTransfer` EIP-712 clear-signing, `DirectExecution` batching, EIP-1153 `nonReentrant`, and zero-copy calldata `validateUserOp`. |
| [`src/PQVaultFactory.sol`](src/PQVaultFactory.sol) | 4,399 B | Deterministic `CREATE2` factory deploying 51-byte early-`STOP` clones (15-gas plain ETH receive; 2,300-gas `.transfer()` safe) with atomic `deployAndExecuteTransfer` / `deployAndExecuteDirect`. |
| [`wasm-signer/`](wasm-signer/) | 90 KB WASM | Zero-glue Rust Pure FIPS 205 `SLH-DSA-SHA2-128s` signer/verifier (`wasm32-unknown-unknown`) + standalone native USB/TTY hardware signer (`pqvault-hw-signer`). |
| [`docs/SPEC_v1.0.md`](docs/SPEC_v1.0.md) | Spec | Full v1.0 cryptographic, contract, key-derivation, and recovery specification. |
| [`docs/FORMAL_VERIFICATION.md`](docs/FORMAL_VERIFICATION.md) | Report | Machine-checked Halmos Z3 SMT proofs (`13/13`), Foundry stateful invariants (`128,000` calls), and NIST ACVP conformance. |

## What We Want Reviewed (RFC Focus Areas)

1. **Yul FIPS 205 Verifier (`src/SLHDSASHA2128sVerifier.sol`):** Scratchpad memory offsets (`0x00..0x2cf`), `ADRSc` bit-packing, FORS `base_2b` bit-slicing, WOTS+ checksum chains, precompile `0x02` failure handling, and Pure domain separation (`0x00 || |ctx| || ctx || M`).
2. **Vault Execution & Zero-Copy ABI Parser (`src/PQVault.sol` & `src/PQVaultFactory.sol`):** `_parseRawAuthCalldata` bounds & aliasing-bomb safety, `onlyClone` enforcement on all state/receiver paths, clone bytecode (`0x00..0x32`), `_transferAsset` & `_executeBatch` return-bomb safety, and EIP-1153 cross-path reentrancy locking.
3. **Key Derivation, Rust/WASM & Hardware Signer (`wasm-signer/`):** BIP-39 NFKD normalization, HKDF-SHA512 domain separation, `zeroize` hygiene, `/dev/tty` no-echo entry, `O_NOFOLLOW` seed-file handling, and `COMPUTE_VAULT_ADDRESS` co-signer verification.
4. **Browser / Air-Gapped / WebSerial Client (`app/`):** Strict `sha256` CSP, offline deposit verification, EIP-712 clear-signing (`descriptors/erc7730-pqvault.json`), and counterfactual recovery UX.

## Current Internal Verification Benchmarks (Not a Substitute for External Audit)

- **NIST ACVP `SLH-DSA-sigVer-FIPS205` (`SLH-DSA-SHA2-128s` Pure External):** **14 / 14 passed** (Solidity/Yul, Rust/WASM, and Python)
- **Halmos Z3 SMT Formal Proofs (`test/formal/PQVaultSymbolic.t.sol`):** **13 / 13 theorems PROVEN** (`bounds: []`, `0` counterexamples)
- **Foundry Suite & Stateful Invariants (`forge test`):** **24 / 24 passed** + **128,000 stateful calls** (`0` reverts)
- **Rust & App Regression + Live Anvil E2E:** **8 / 8 Rust unit tests**, **24 / 24 audit/red-team tests**, **6 / 6 Anvil E2E checks**
- **`SLHDSASHA2128sVerifier.verifyDigest` (20-sample benchmark):** **727,442 gas avg** (min `695,634` / max `765,789`)
- **Mode 1 Strict Hybrid 2-of-2 (`Ledger + PQ`, Cancun EVM):** **975,125** total L1 tx gas (1st atomic deploy + spend) / **878,442** gas (2nd spend)
- **Mode 3 PQ Multi-Sig 4-of-7 (4 PQ sigs + 2-call batch + deploy):** **3,626,668** execution gas (>12M headroom under EIP-7825 16.77M tx cap)
- **ERC-4337 EntryPoint v0.8 `validateUserOp` (1 PQ sig):** **881,020** gas *(exceeds standard `500k` public-mempool bundler limits; requires custom bundler policy; Path A `executeTransfer`/`executeDirect` is the primary permissionless L1 path)*

## Security Assumptions & Scope Notes

- **Unaudited Pre-Release Status:** Automated tests, internal red-teams, and bounded Halmos Z3 proofs do **not** replace an independent human cryptographic and smart-contract audit.
- **Trusted Setup & Deposit Verification:** Hybrid Mode protects *spending* from browser malware, **not** deposit address creation in a compromised browser. Before funding any vault, independently recompute and verify the deposit address & every owner key on a separate device (`pqvault-offline.html` Section C or `pqvault-hw-signer` `COMPUTE_VAULT_ADDRESS`).
- **Hardware Signer Isolation Boundary:** `pqvault-hw-signer` MUST run on a **physically separate device** (e.g., Raspberry Pi Zero 2 W USB-gadget with its own TTY/display). Running it on the same computer as the browser provides zero hardware isolation.
- **Immutability Trade-Off:** Vaults have no admin key, upgrade proxy, in-place key rotation, or verifier replacement. Recovering from a compromised key requires migrating funds to a fresh vault while a usable quorum still exists.

## Running Tests Locally

```bash
forge test -vv --gas-report
cd wasm-signer && cargo test --locked --release --features hw-signer
cd ../app && npm ci && npm run build && npm run test:audit && npm run test:e2e
python3 scripts/slh_dsa_128s.py
```

## License

MIT
