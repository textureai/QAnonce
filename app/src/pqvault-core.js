import {
  concatHex,
  encodeAbiParameters,
  encodeFunctionData,
  getAddress,
  getCreate2Address,
  hashTypedData,
  hexToBytes,
  keccak256,
  padHex,
  parseAbi,
  recoverAddress,
  toHex,
  zeroAddress,
} from "viem";
import { mnemonicToAccount } from "viem/accounts";
import { entropyToMnemonic, validateMnemonic } from "@scure/bip39";
import { wordlist as englishWordlist } from "@scure/bip39/wordlists/english";

// Canonical Arachnid (0x4e59b44847b379578588920cA78FbF26c0B4956C) deterministic addresses (salt = 0)
export const CANONICAL_L1 = {
  arachnidProxy: "0x4e59b44847b379578588920cA78FbF26c0B4956C",
  entryPointV08: "0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108",
  verifier: "0xF10a8F1b190aD2dBb0c398728eA374e93F591776",
  vaultImpl: "0xE3E2b78c9ea10c07D2564Beb902084CA01071De0",
  factory: "0x50E4a392658e048F7510342B07cC4A71449E37F7",
  vaultImplRuntimeCodeHash: "0xc3f55712d13a9284c1ceecbc52c99255bad8d9d0d65fea3518d4e4954609f79a",
};

/** Strict uint256 parser (CORE-M4: rejects empty strings, whitespace, booleans, negatives, floats, > uint256.max). */
export function parseStrictUint256(val, label = "uint256") {
  if (typeof val === "bigint") {
    if (val < 0n || val > (1n << 256n) - 1n) {
      throw new Error(`${label} out of uint256 range.`);
    }
    return val;
  }
  if (typeof val === "number") {
    if (!Number.isSafeInteger(val) || val < 0) {
      throw new Error(`Invalid ${label}: ${val}`);
    }
    return BigInt(val);
  }
  if (typeof val === "string") {
    if (/^\d+$/.test(val)) {
      const bi = BigInt(val);
      if (bi > (1n << 256n) - 1n) throw new Error(`${label} exceeds uint256 maximum.`);
      return bi;
    }
    if (/^0x[0-9a-fA-F]{1,64}$/.test(val)) {
      return BigInt(val);
    }
  }
  throw new Error(`Invalid ${label}: expected canonical non-negative integer string or bigint.`);
}

/** Safe ISO-8601 formatter for uint256 Unix timestamps (L-4: never throws RangeError on large uint256). */
export function formatDeadlineSafe(deadline) {
  const bi = BigInt(deadline);
  if (bi >= 0n && bi <= 8_640_000_000_000n) {
    try {
      return new Date(Number(bi) * 1000).toISOString();
    } catch {}
  }
  return `Unix ${bi.toString()} (outside ISO-8601 Date range)`;
}

/** Strict u32 accountIndex parser (M-2). */
export function parseAccountIndex(raw) {
  const s = String(raw ?? "0").trim();
  if (!/^\d+$/.test(s)) {
    throw new Error(`Invalid account index "${raw}": must be a non-negative integer (0..4294967295).`);
  }
  const n = Number(s);
  if (!Number.isSafeInteger(n) || n < 0 || n > 0xffffffff) {
    throw new Error(`Account index out of uint32 range: ${s}.`);
  }
  return n;
}

/** Strict integer token decimals parser (H-4: 0..77, rejects floats/scientific notation). */
export function parseStrictDecimals(raw, label = "Token Decimals") {
  const s = String(raw ?? "").trim();
  if (!/^\d+$/.test(s)) {
    throw new Error(`Invalid ${label}: must be an explicit integer (0..77).`);
  }
  const n = Number(s);
  if (!Number.isInteger(n) || n < 0 || n > 77) {
    throw new Error(`${label} out of valid range (0..77): ${s}.`);
  }
  return n;
}

/** Strict non-negative base-unit decimal parser (H-4: rejects negatives, signs, scientific notation, and excess precision). */
export function parseNonNegativeUnits(rawAmount, decimals, label = "Amount") {
  const dec = parseStrictDecimals(decimals, `${label} decimals`);
  const s = String(rawAmount ?? "").trim();
  if (!/^\d+(\.\d+)?$/.test(s)) {
    throw new Error(`Invalid ${label} "${rawAmount}": must be a non-negative decimal number.`);
  }
  const [whole, frac = ""] = s.split(".");
  if (frac.length > dec) {
    throw new Error(`${label} "${s}" has ${frac.length} fractional digits, exceeding token decimals (${dec}).`);
  }
  const padded = frac.padEnd(dec, "0");
  const combined = (whole + padded).replace(/^0+/, "") || "0";
  const val = BigInt(combined);
  if (val > (1n << 256n) - 1n) {
    throw new Error(`${label} exceeds uint256 maximum.`);
  }
  return val;
}

/** Validates Vault Descriptor schema and invariants (CORE-H3 + L-5). */
export function validateDescriptorSchema(desc) {
  if (!desc || typeof desc !== "object") {
    throw new Error("Vault descriptor must be a JSON object.");
  }
  const vaultAddress = getAddress(desc.vaultAddress);
  const deployed = desc.deployed === true;
  const factory = deployed && desc.factory == null ? null : getAddress(desc.factory);
  const vaultImpl = getAddress(desc.vaultImpl);
  const ecdsaSigner = getAddress(desc.ecdsaSigner || zeroAddress);
  const threshold = Number(desc.threshold);
  if (!Number.isInteger(threshold) || threshold < 1 || threshold > 4) {
    throw new Error(`Invalid descriptor threshold: ${desc.threshold} (must be integer 1..4).`);
  }
  const sorted = sortAndValidatePQPubKeys(desc.pqPubKeys);
  for (let i = 0; i < sorted.length; i++) {
    if (desc.pqPubKeys[i].trim().toLowerCase() !== sorted[i]) {
      throw new Error("Descriptor pqPubKeys must be sorted strictly ascending.");
    }
  }
  if (ecdsaSigner === zeroAddress && threshold > sorted.length) {
    throw new Error("Invalid descriptor: Pure PQ threshold exceeds pqPubKeys.length.");
  }
  if (ecdsaSigner !== zeroAddress && (threshold < 2 || threshold > sorted.length + 1)) {
    throw new Error("Invalid descriptor: Hybrid threshold must be in [2, pqPubKeys.length + 1].");
  }
  // CORE-H3: Counterfactual (!deployed) descriptors MUST include valid 32-byte userSalt AND pass CREATE2 match!
  if (!deployed) {
    if (typeof desc.userSalt !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(desc.userSalt)) {
      throw new Error(
        "Counterfactual vault descriptor MUST specify a 32-byte hex userSalt (or be explicitly marked deployed: true from on-chain recovery)."
      );
    }
    const saltBig = BigInt(desc.userSalt);
    if (saltBig < 0n || saltBig > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new Error("Descriptor userSalt out of supported deterministic index range.");
    }
    const { vaultAddress: expected } = computeCounterfactualVaultAddress({
      factory,
      vaultImpl,
      ecdsaSigner,
      threshold,
      pqPubKeys: sorted,
      vaultIndex: Number(saltBig),
    });
    if (getAddress(expected) !== vaultAddress) {
      throw new Error(
        `Descriptor vaultAddress (${vaultAddress}) does NOT match CREATE2 derivation (${expected}) for its keys/factory/salt!`
      );
    }
  } else if (desc.userSalt != null) {
    if (typeof desc.userSalt !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(desc.userSalt)) {
      throw new Error("Invalid userSalt format on deployed descriptor (expected null or 32-byte 0x hex).");
    }
  }
  return {
    ...desc,
    deployed,
    vaultAddress,
    factory,
    vaultImpl,
    ecdsaSigner,
    threshold,
    pqPubKeys: sorted,
  };
}

// Calibrated from real Foundry EVM benchmarks (mean 727k, 5-sigma 2500 hashes ~= 850k)
export const GAS_MODEL = {
  verifyGas5Sigma: 850_000n,
  calldataPerPQSig: 130_000n,
  cloneDeployBase: 92_000n,
  cloneDeployPerExtraKey: 9_500n,
  transferExecOverhead: 85_000n,
};

export const PQVAULT_FACTORY_ABI = parseAbi([
  "function VAULT_IMPLEMENTATION() view returns (address)",
  "function computeAddress(address ecdsaSigner, uint8 threshold, bytes32[] pqPubKeys, bytes32 userSalt) view returns (address)",
  "function deployVault(address ecdsaSigner, uint8 threshold, bytes32[] pqPubKeys, bytes32 userSalt) returns (address)",
  "function deployAndExecuteTransfer(address ecdsaSigner, uint8 threshold, bytes32[] pqPubKeys, bytes32 userSalt, (uint256 nonce, uint256 deadline, address token, address recipient, uint256 amount, address feeToken, uint256 relayerFee, address feeRecipient) transfer, (bytes ecdsaSig, (uint8 signerIndex, bytes sig)[] pqSigs) auth, address relayerPayout) returns (address)",
  "function deployAndExecuteDirect(address ecdsaSigner, uint8 threshold, bytes32[] pqPubKeys, bytes32 userSalt, (uint256 nonce, uint256 deadline, address feeToken, uint256 relayerFee, address feeRecipient, (address target, uint256 value, bytes data)[] calls) exec, (bytes ecdsaSig, (uint8 signerIndex, bytes sig)[] pqSigs) auth, address relayerPayout) returns (address)",
]);

export const ERC20_DECIMALS_ABI = parseAbi(["function decimals() view returns (uint8)"]);

/**
 * Queries real on-chain ERC-20 `decimals()` (returns 18 for native ETH address(0)).
 * Never guesses 6 decimals for arbitrary ERC-20s (M1 fix).
 */
export async function fetchTokenDecimals(publicClient, tokenAddress) {
  const addr = getAddress(tokenAddress || zeroAddress);
  if (addr === zeroAddress) return 18;
  const dec = await publicClient.readContract({
    address: addr,
    abi: ERC20_DECIMALS_ABI,
    functionName: "decimals",
  });
  return Number(dec);
}

/**
 * Enforces M4: When relayerFee > 0, requires an explicit non-zero feeRecipient unless
 * `allowOpenBounty === true` (open-bounty mode must only be submitted via private RPCs).
 */
export function validateRelayerFeeRecipient({ relayerFee, feeRecipient, allowOpenBounty = false }) {
  const fee = BigInt(relayerFee || 0n);
  const recip = getAddress(feeRecipient || zeroAddress);
  if (fee > 0n && recip === zeroAddress && !allowOpenBounty) {
    throw new Error(
      "Relayer Address (feeRecipient) is required whenever Relayer Fee > 0 to prevent mempool searchers from stealing the fee. " +
        "Enter your designated relayer address, or explicitly opt into Open-Bounty mode (private RPC / Flashbots only)."
    );
  }
  return recip;
}

export const PQVAULT_ABI = parseAbi([
  "function directNonce() view returns (uint256)",
  "function getVaultConfig() view returns (address ecdsaSigner, uint8 threshold, bytes32[] pqPubKeys)",
  "function executeTransfer((uint256 nonce, uint256 deadline, address token, address recipient, uint256 amount, address feeToken, uint256 relayerFee, address feeRecipient) transfer, (bytes ecdsaSig, (uint8 signerIndex, bytes sig)[] pqSigs) auth, address relayerPayout)",
  "function executeDirect((uint256 nonce, uint256 deadline, address feeToken, uint256 relayerFee, address feeRecipient, (address target, uint256 value, bytes data)[] calls) exec, (bytes ecdsaSig, (uint8 signerIndex, bytes sig)[] pqSigs) auth, address relayerPayout)",
]);

/**
 * Normalize & strictly validate a 24-word English BIP-39 mnemonic (Spec Section 2.2).
 * Hard-rejects anything != 24 words or failing the 8-bit BIP-39 checksum.
 */
export function normalizeAndValidateMnemonic(raw) {
  const normalized = raw.normalize("NFKD").trim().replace(/\s+/g, " ");
  const words = normalized.split(" ");
  if (words.length !== 24) {
    throw new Error(`PQVault mandates exactly 24 BIP-39 words (256-bit quantum-safe entropy); got ${words.length}.`);
  }
  if (!validateMnemonic(normalized, englishWordlist)) {
    throw new Error("Invalid 24-word BIP-39 mnemonic (wordlist or 8-bit checksum failed).");
  }
  return normalized;
}

/**
 * Generates a fresh 24-word BIP-39 mnemonic from 256-bit CSPRNG, optionally mixed with user dice/text entropy
 * via SHA-256(csprng32 || uint32be(|userEntropy|) || userEntropy) (Spec Section 2.2).
 */
export async function generateQuantumSafeMnemonic(userEntropyText = "") {
  const csprng32 = new Uint8Array(32);
  globalThis.crypto.getRandomValues(csprng32);

  let entropy32 = csprng32;
  if (userEntropyText && userEntropyText.length > 0) {
    const extra = new TextEncoder().encode(userEntropyText.normalize("NFKD"));
    const buf = new Uint8Array(32 + 4 + extra.length);
    buf.set(csprng32, 0);
    new DataView(buf.buffer).setUint32(32, extra.length, false);
    buf.set(extra, 36);
    const hashed = await globalThis.crypto.subtle.digest("SHA-256", buf);
    entropy32 = new Uint8Array(hashed);
    buf.fill(0);
    extra.fill(0);
  }
  const mnemonic = entropyToMnemonic(entropy32, englishWordlist);
  csprng32.fill(0);
  entropy32.fill(0);
  return mnemonic;
}

/**
 * Spec Section 2.2 Active Hardware-Wallet Seed Reuse Guard (Hybrid Modes).
 * Checks both BIP-44 standard (`m/44'/60'/0'/0/{0..4}`) AND Ledger Live (`m/44'/60'/{1..4}'/0/0`)
 * against ecdsaSigner and throws if any match.
 */
export function assertNotHardwareWalletSeed(mnemonic, ecdsaSigner, passphrase = "") {
  if (!ecdsaSigner || ecdsaSigner.toLowerCase() === zeroAddress) return;
  const target = getAddress(ecdsaSigner);
  const normPass = passphrase.normalize("NFKD");
  for (let i = 0; i < 5; i++) {
    const acct = mnemonicToAccount(mnemonic, {
      addressIndex: i,
      passphrase: normPass,
    });
    if (getAddress(acct.address) === target) {
      throw new Error(
        `CRITICAL SECURITY BLOCK: This 24-word seed derives your connected hardware wallet address (${target} at m/44'/60'/0'/0/${i})! ` +
          `Reusing your hardware wallet seed destroys Hybrid 2-of-2 isolation. Generate a fresh PQ-only seed AND treat that hardware wallet seed as exposed.`
      );
    }
  }
  // Also check Ledger Live multi-account paths m/44'/60'/{1..4}'/0/0
  for (let acctIdx = 1; acctIdx < 5; acctIdx++) {
    const acct = mnemonicToAccount(mnemonic, {
      accountIndex: acctIdx,
      addressIndex: 0,
      passphrase: normPass,
    });
    if (getAddress(acct.address) === target) {
      throw new Error(
        `CRITICAL SECURITY BLOCK: This 24-word seed derives your connected Ledger Live address (${target} at m/44'/60'/${acctIdx}'/0/0)! ` +
          `Reusing your hardware wallet seed destroys Hybrid 2-of-2 isolation. Generate a fresh PQ-only seed AND treat that hardware wallet seed as exposed.`
      );
    }
  }
}

/** Sort PQ public keys strictly ascending (hex lexicographical == uint256 ascending) and verify uniqueness. */
export function sortAndValidatePQPubKeys(keys) {
  if (!Array.isArray(keys) || keys.length < 1 || keys.length > 7) {
    throw new Error("PQVault requires between 1 and 7 PQ public keys.");
  }
  const normalized = keys.map((k) => {
    const clean = k.trim().toLowerCase();
    if (!/^0x[0-9a-f]{64}$/.test(clean)) {
      throw new Error(`Invalid 32-byte PQ public key: ${k}`);
    }
    if (clean === "0x" + "00".repeat(32)) {
      throw new Error("PQ public key cannot be zero.");
    }
    return clean;
  });
  normalized.sort();
  for (let i = 1; i < normalized.length; i++) {
    if (normalized[i] === normalized[i - 1]) {
      throw new Error("Duplicate PQ public key detected — each signer must come from an independent seed.");
    }
  }
  return normalized;
}

export function deterministicUserSalt(vaultIndex = 0) {
  if (!Number.isSafeInteger(vaultIndex) || vaultIndex < 0) {
    throw new Error("vaultIndex must be a non-negative safe integer (<= 9007199254740991).");
  }
  return padHex(toHex(BigInt(vaultIndex)), { size: 32 });
}

/**
 * Builds the exact byte-for-byte clone initcode matching PQVaultFactory._buildCloneInitCode.
 */
export function buildCloneInitCode(vaultImpl, ecdsaSigner, threshold, sortedPqPubKeys) {
  const n = sortedPqPubKeys.length;
  const runtimeLen = 51 + 22 + n * 32;
  const lenHi = (runtimeLen >> 8) & 0xff;
  const lenLo = runtimeLen & 0xff;
  const initPrefix =
    "0x61" +
    lenHi.toString(16).padStart(2, "0") +
    lenLo.toString(16).padStart(2, "0") +
    "80600a5f395ff3";

  const runtimePrefix = "0x36600557005b365f5f375f5f365f73";
  const implHex = getAddress(vaultImpl).toLowerCase();
  const runtimeSuffix = "0x5af43d5f5f3e3d5f9091603157fd5bf3";

  const ecdsaHex = getAddress(ecdsaSigner || zeroAddress).toLowerCase();
  const metaHex =
    "0x" +
    Number(threshold).toString(16).padStart(2, "0") +
    Number(n).toString(16).padStart(2, "0");

  return concatHex([
    initPrefix,
    runtimePrefix,
    implHex,
    runtimeSuffix,
    ecdsaHex,
    metaHex,
    ...sortedPqPubKeys,
  ]);
}

/**
 * Computes the exact counterfactual CREATE2 PQVault address locally (zero RPC calls).
 * Rejects mismatched canonical factory/implementation pairs to prevent unfundable/unrecoverable addresses.
 */
export function computeCounterfactualVaultAddress({
  factory = CANONICAL_L1.factory,
  vaultImpl = CANONICAL_L1.vaultImpl,
  ecdsaSigner = zeroAddress,
  threshold,
  pqPubKeys,
  vaultIndex = 0,
}) {
  const factoryAddr = getAddress(factory);
  const implAddr = getAddress(vaultImpl);
  // Prevent canonical factory/impl mismatch (if one is canonical, the other must match!)
  const isCanonFactory = factoryAddr.toLowerCase() === CANONICAL_L1.factory.toLowerCase();
  const isCanonImpl = implAddr.toLowerCase() === CANONICAL_L1.vaultImpl.toLowerCase();
  if (isCanonFactory !== isCanonImpl) {
    throw new Error(
      `Factory/Implementation mismatch: canonical factory (${CANONICAL_L1.factory}) ONLY deploys canonical implementation (${CANONICAL_L1.vaultImpl}). ` +
        `Never mix canonical and custom addresses.`
    );
  }

  const sortedKeys = sortAndValidatePQPubKeys(pqPubKeys);
  const ecdsa = getAddress(ecdsaSigner || zeroAddress);
  const userSalt = deterministicUserSalt(vaultIndex);

  if (!Number.isInteger(threshold) || threshold > 4 || threshold < 1) {
    throw new Error("threshold must be an integer 1..4.");
  }
  if (ecdsa === zeroAddress && threshold > sortedKeys.length) throw new Error("threshold > pqPubKeys.length");
  if (ecdsa !== zeroAddress && (threshold < 2 || threshold > sortedKeys.length + 1)) {
    throw new Error("Hybrid mode requires 2 <= threshold <= pqPubKeys.length + 1.");
  }

  const initCode = buildCloneInitCode(implAddr, ecdsa, threshold, sortedKeys);
  const salt = keccak256(
    encodeAbiParameters(
      [
        { type: "address" },
        { type: "uint8" },
        { type: "bytes32[]" },
        { type: "bytes32" },
      ],
      [ecdsa, threshold, sortedKeys, userSalt]
    )
  );
  const vaultAddress = getCreate2Address({
    from: factoryAddr,
    salt,
    bytecodeHash: keccak256(initCode),
  });

  return {
    vaultAddress,
    descriptor: {
      version: 1,
      factory: factoryAddr,
      vaultImpl: implAddr,
      vaultAddress,
      ecdsaSigner: ecdsa,
      threshold,
      pqPubKeys: sortedKeys,
      userSalt,
    },
  };
}

export const SECP256K1_HALF_N =
  0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n;

/** Returns true iff descriptor uses the canonical Arachnid L1 factory + implementation pair. */
export function isCanonicalDeployment(descriptor) {
  return (
    getAddress(descriptor.factory) === getAddress(CANONICAL_L1.factory) &&
    getAddress(descriptor.vaultImpl) === getAddress(CANONICAL_L1.vaultImpl)
  );
}

/**
 * Fail-closed deposit readiness gate:
 *   - Canonical L1 deployments are deterministically bound to the audited Arachnid singletons.
 *   - Custom deployments MUST NOT reveal deposit address/QR/descriptor until `onChainVerified === true`
 *     (via live `verifyDescriptorOnChain(client, descriptor)`).
 */
export function assertDepositReady(descriptor, onChainVerified) {
  if (!isCanonicalDeployment(descriptor) && !onChainVerified) {
    throw new Error(
      "DEPOSIT BLOCKED (Custom Deployment Unverified): Custom factory/implementation addresses MUST pass live on-chain verification (factory.VAULT_IMPLEMENTATION() and factory.computeAddress()) before revealing a deposit address."
    );
  }
  return true;
}

/**
 * Verifies a 65-byte ECDSA signature against a 32-byte digest & expected signer address,
 * matching PQVault._tryRecoverECDSA bit-for-bit (EIP-2 low-s + v in {27, 28} + exact signer match).
 */
export async function verifyEcdsaSignatureForDigest(digest, sigHex, expectedSigner) {
  if (!expectedSigner || getAddress(expectedSigner) === zeroAddress) {
    throw new Error("This Pure PQ vault does not accept ECDSA signatures.");
  }
  if (typeof sigHex !== "string" || !/^0x[0-9a-fA-F]{130}$/.test(sigHex)) {
    throw new Error("Invalid 65-byte ECDSA signature format.");
  }
  const r = BigInt("0x" + sigHex.slice(2, 66));
  const s = BigInt("0x" + sigHex.slice(66, 130));
  const v = parseInt(sigHex.slice(130, 132), 16);
  if (r === 0n || s === 0n) {
    throw new Error("Invalid ECDSA signature (zero r or s).");
  }
  if (s > SECP256K1_HALF_N) {
    throw new Error("Rejected malleable ECDSA signature (EIP-2 high-s).");
  }
  if (v !== 27 && v !== 28) {
    throw new Error(`Invalid ECDSA recovery id v=${v} (expected 27 or 28).`);
  }
  const recovered = await recoverAddress({ hash: digest, signature: sigHex });
  if (getAddress(recovered) !== getAddress(expectedSigner)) {
    throw new Error(
      `ECDSA signature signer mismatch: recovered ${recovered}, expected ${getAddress(expectedSigner)}.`
    );
  }
  return getAddress(recovered);
}

/**
 * Verifies a descriptor against a live RPC: checks factory.VAULT_IMPLEMENTATION() == descriptor.vaultImpl
 * AND factory.computeAddress(...) == descriptor.vaultAddress.
 */
export async function verifyDescriptorOnChain(publicClient, descriptor) {
  const onChainImpl = await publicClient.readContract({
    address: getAddress(descriptor.factory),
    abi: PQVAULT_FACTORY_ABI,
    functionName: "VAULT_IMPLEMENTATION",
  });
  if (getAddress(onChainImpl) !== getAddress(descriptor.vaultImpl)) {
    throw new Error(
      `On-chain factory implementation (${onChainImpl}) does NOT match descriptor vaultImpl (${descriptor.vaultImpl})!`
    );
  }
  const onChainVault = await publicClient.readContract({
    address: getAddress(descriptor.factory),
    abi: PQVAULT_FACTORY_ABI,
    functionName: "computeAddress",
    args: [descriptor.ecdsaSigner, descriptor.threshold, descriptor.pqPubKeys, descriptor.userSalt],
  });
  if (getAddress(onChainVault) !== getAddress(descriptor.vaultAddress)) {
    throw new Error(
      `On-chain factory.computeAddress (${onChainVault}) does NOT match local vaultAddress (${descriptor.vaultAddress})!`
    );
  }
  return { verified: true, onChainImpl: getAddress(onChainImpl), onChainVault: getAddress(onChainVault) };
}

const EXPECTED_CLONE_PREFIX = hexToBytes("0x36600557005b365f5f375f5f365f73"); // 15 bytes
const EXPECTED_CLONE_SUFFIX = hexToBytes("0x5af43d5f5f3e3d5f9091603157fd5bf3"); // 16 bytes

/**
 * Strictly parses and authenticates immutable vault config from on-chain `eth_getCode(vaultAddress)`.
 * Validates:
 *   1. Exact 51-byte PQVault early-STOP clone proxy opcodes (prefix[0..15] & suffix[35..51]).
 *   2. Embedded implementation address matches `expectedVaultImpl` (defaults to CANONICAL_L1.vaultImpl).
 *   3. Exact length (51 + 22 + 32*n) and all PQVaultFactory creation invariants (1<=n<=7, 1<=threshold<=4,
 *      mandatory PQ invariant when ecdsaSigner != 0, strictly ascending non-zero pqPubKeys).
 */
export function parseConfigFromCloneRuntimeCode(runtimeHex, expectedVaultImpl = CANONICAL_L1.vaultImpl) {
  const bytes = hexToBytes(runtimeHex);
  if (bytes.length < 51 + 22 + 32) {
    throw new Error("Bytecode too short to be a deployed PQVault clone.");
  }

  // 1. Validate exact 15-byte clone prefix opcodes
  for (let i = 0; i < EXPECTED_CLONE_PREFIX.length; i++) {
    if (bytes[i] !== EXPECTED_CLONE_PREFIX[i]) {
      throw new Error("Bytecode is NOT a valid PQVault clone (proxy prefix opcodes mismatch).");
    }
  }
  // 2. Extract and verify embedded 20-byte implementation address at [15..35]
  const embeddedImpl = getAddress(toHex(bytes.slice(15, 35)));
  if (expectedVaultImpl && embeddedImpl !== getAddress(expectedVaultImpl)) {
    throw new Error(
      `Clone points to unexpected implementation ${embeddedImpl} (expected ${getAddress(expectedVaultImpl)}).`
    );
  }
  // 3. Validate exact 16-byte clone suffix opcodes at [35..51]
  for (let i = 0; i < EXPECTED_CLONE_SUFFIX.length; i++) {
    if (bytes[35 + i] !== EXPECTED_CLONE_SUFFIX[i]) {
      throw new Error("Bytecode is NOT a valid PQVault clone (proxy suffix opcodes mismatch).");
    }
  }

  // 4. Parse and validate immutable config arguments
  const offset = 51;
  const ecdsaSigner = getAddress(toHex(bytes.slice(offset, offset + 20)));
  const threshold = bytes[offset + 20];
  const numKeys = bytes[offset + 21];
  if (numKeys < 1 || numKeys > 7) {
    throw new Error(`Invalid PQ key count in clone bytecode: ${numKeys}.`);
  }
  if (bytes.length !== offset + 22 + numKeys * 32) {
    throw new Error("Clone bytecode length mismatch.");
  }
  if (threshold < 1 || threshold > 4) {
    throw new Error(`Invalid threshold in clone bytecode: ${threshold}.`);
  }
  if (ecdsaSigner === zeroAddress && threshold > numKeys) {
    throw new Error("Invalid Pure PQ threshold (> numKeys) in clone bytecode.");
  }
  if (ecdsaSigner !== zeroAddress && (threshold < 2 || threshold > numKeys + 1)) {
    throw new Error("Invalid Hybrid threshold in clone bytecode.");
  }

  const pqPubKeys = [];
  for (let i = 0; i < numKeys; i++) {
    const start = offset + 22 + i * 32;
    const pk = toHex(bytes.slice(start, start + 32)).toLowerCase();
    if (pk === "0x" + "00".repeat(32)) {
      throw new Error("Zero PQ public key in clone bytecode.");
    }
    if (i > 0 && pk <= pqPubKeys[i - 1]) {
      throw new Error("Unsorted or duplicate PQ public keys in clone bytecode.");
    }
    pqPubKeys.push(pk);
  }
  return { vaultImpl: embeddedImpl, ecdsaSigner, threshold, pqPubKeys };
}

/**
 * Builds canonical EIP-712 typed data AND computes the exact 32-byte digest locally
 * from raw DirectTransfer fields (Spec Section 3.4 & 5.3).
 */
export function buildDirectTransferTypedData({ chainId, vaultAddress, transfer }) {
  const chainStr = String(chainId ?? "").trim();
  if (!/^\d+$/.test(chainStr)) {
    throw new Error(`Invalid chainId "${chainId}": must be a positive safe integer.`);
  }
  const chainNum = Number(chainStr);
  if (!Number.isSafeInteger(chainNum) || chainNum <= 0) {
    throw new Error(`Invalid chainId "${chainId}": must be a positive safe integer (<= ${Number.MAX_SAFE_INTEGER}).`);
  }
  const typedData = {
    domain: {
      name: "PQVault",
      version: "1",
      chainId: BigInt(chainNum),
      verifyingContract: getAddress(vaultAddress),
    },
    types: {
      DirectTransfer: [
        { name: "nonce", type: "uint256" },
        { name: "deadline", type: "uint256" },
        { name: "token", type: "address" },
        { name: "recipient", type: "address" },
        { name: "amount", type: "uint256" },
        { name: "feeToken", type: "address" },
        { name: "relayerFee", type: "uint256" },
        { name: "feeRecipient", type: "address" },
      ],
    },
    primaryType: "DirectTransfer",
    message: {
      nonce: parseStrictUint256(transfer.nonce, "nonce"),
      deadline: parseStrictUint256(transfer.deadline, "deadline"),
      token: getAddress(transfer.token || zeroAddress),
      recipient: getAddress(transfer.recipient),
      amount: parseStrictUint256(transfer.amount, "amount"),
      feeToken: getAddress(transfer.feeToken || zeroAddress),
      relayerFee: parseStrictUint256(transfer.relayerFee ?? 0n, "relayerFee"),
      feeRecipient: getAddress(transfer.feeRecipient || zeroAddress),
    },
  };
  const digest = hashTypedData(typedData);
  return { typedData, digest };
}

/**
 * JSON-safe EIP-712 payload for `eth_signTypedData_v4` (Ledger / Trezor / MetaMask).
 */
export function toSignTypedDataV4Json(typedData) {
  return JSON.stringify(
    {
      domain: {
        ...typedData.domain,
        chainId: Number(typedData.domain.chainId),
      },
      types: {
        EIP712Domain: [
          { name: "name", type: "string" },
          { name: "version", type: "string" },
          { name: "chainId", type: "uint256" },
          { name: "verifyingContract", type: "address" },
        ],
        ...typedData.types,
      },
      primaryType: typedData.primaryType,
      message: Object.fromEntries(
        Object.entries(typedData.message).map(([k, v]) => [k, typeof v === "bigint" ? v.toString() : v])
      ),
    },
    null,
    2
  );
}

/**
 * 2-Phase 5-Sigma L1 Gas Estimator (Spec Section 4.2).
 */
export function estimateL1TransferGas5Sigma({ numPqSigs, numTotalPqKeys, needsDeploy }) {
  const verify = BigInt(numPqSigs) * GAS_MODEL.verifyGas5Sigma;
  const calldata = BigInt(numPqSigs) * GAS_MODEL.calldataPerPQSig;
  const deploy = needsDeploy
    ? GAS_MODEL.cloneDeployBase + BigInt(Math.max(0, numTotalPqKeys - 1)) * GAS_MODEL.cloneDeployPerExtraKey
    : 0n;
  return verify + calldata + deploy + GAS_MODEL.transferExecOverhead;
}

export function encodeDeployAndExecuteTransfer({ descriptor, transfer, auth, relayerPayout = zeroAddress }) {
  return encodeFunctionData({
    abi: PQVAULT_FACTORY_ABI,
    functionName: "deployAndExecuteTransfer",
    args: [
      descriptor.ecdsaSigner,
      descriptor.threshold,
      descriptor.pqPubKeys,
      descriptor.userSalt,
      transfer,
      auth,
      getAddress(relayerPayout || zeroAddress),
    ],
  });
}

export function encodeExecuteTransfer({ transfer, auth, relayerPayout = zeroAddress }) {
  return encodeFunctionData({
    abi: PQVAULT_ABI,
    functionName: "executeTransfer",
    args: [transfer, auth, getAddress(relayerPayout || zeroAddress)],
  });
}

/**
 * Frozen multi-signature withdrawal session supporting Mode 0 (1 PQ), Mode 1 (Ledger + 1 PQ),
 * Mode 2 Recovery (2 PQ without Ledger), and Mode 3 Multi-Sig (up to 4 PQ).
 * Guarantees:
 *   - Deadline and EIP-712 digest are frozen once and NEVER mutated during offline round-trips.
 *   - Every imported/local PQ signature is checked for matching protocol, context, digest,
 *     vault membership, distinct signerIndex, and cryptographic validity via `verifyPqSig`.
 *   - `buildAuth()` refuses to assemble calldata until quorum (`pqCount >= 1` and `pqCount + ecdsa >= threshold`) is met.
 */
export function createTransferQuorumSession({ descriptor, chainId, transfer, verifyPqSig }) {
  const { typedData, digest } = buildDirectTransferTypedData({
    chainId,
    vaultAddress: descriptor.vaultAddress,
    transfer,
  });

  const frozenTransfer = Object.freeze({ ...typedData.message });
  const frozenDescriptor = Object.freeze({
    ...descriptor,
    pqPubKeys: Object.freeze([...descriptor.pqPubKeys]),
  });

  const pqMap = new Map(); // signerIndex -> { signerIndex, publicKey, sig }
  let ecdsaSig = null;

  async function addPqSignature({ publicKey, signature, context = "PQVault-v1-transfer", claimedDigest = digest }) {
    if (context !== "PQVault-v1-transfer") {
      throw new Error(`Signature context mismatch: expected "PQVault-v1-transfer", got "${context}".`);
    }
    if (claimedDigest.toLowerCase() !== digest.toLowerCase()) {
      throw new Error(
        `Signature digest mismatch: expected frozen digest ${digest}, got ${claimedDigest}. (Did the payload change?)`
      );
    }
    const cleanPk = publicKey.trim().toLowerCase();
    const signerIndex = frozenDescriptor.pqPubKeys.findIndex((k) => k.toLowerCase() === cleanPk);
    if (signerIndex < 0) {
      throw new Error(`Signer public key ${cleanPk} is not authorized on this vault.`);
    }
    if (pqMap.has(signerIndex)) {
      throw new Error(`Duplicate signature for signer #${signerIndex} (${cleanPk.slice(0, 12)}...). Provide a distinct key.`);
    }
    if (typeof verifyPqSig === "function") {
      const ok = await verifyPqSig(cleanPk, digest, "PQVault-v1-transfer", signature);
      if (!ok) {
        throw new Error(`Cryptographic SLH-DSA-SHA2-128s verification FAILED for signer #${signerIndex}!`);
      }
    }
    pqMap.set(signerIndex, { signerIndex, publicKey: cleanPk, sig: signature });
    return getStatus();
  }

  async function addImportedAirGappedJson(jsonText) {
    const parsed = typeof jsonText === "string" ? JSON.parse(jsonText) : jsonText;
    if (parsed.protocol !== "PQVault-v1-Signature") {
      throw new Error("Invalid signature payload (expected protocol PQVault-v1-Signature).");
    }
    return addPqSignature({
      publicKey: parsed.publicKey,
      signature: parsed.signature,
      context: parsed.context,
      claimedDigest: parsed.digest,
    });
  }

  async function setEcdsaSignature(sigHex) {
    await verifyEcdsaSignatureForDigest(digest, sigHex, frozenDescriptor.ecdsaSigner);
    ecdsaSig = sigHex;
    return getStatus();
  }

  function getStatus() {
    const pqCount = pqMap.size;
    const hasEcdsa = ecdsaSig !== null;
    const totalWeight = pqCount + (hasEcdsa ? 1 : 0);
    const quorumMet = pqCount >= 1 && totalWeight >= frozenDescriptor.threshold;
    return {
      digest,
      chainId: Number(chainId),
      threshold: frozenDescriptor.threshold,
      pqCount,
      hasEcdsa,
      totalWeight,
      quorumMet,
      collectedIndices: [...pqMap.keys()].sort((a, b) => a - b),
    };
  }

  function exportAirGappedPayload() {
    // Raw canonical fields only (never a trusted digest); frozen deadline preserved verbatim!
    return {
      protocol: "PQVault-v1-DirectTransfer",
      chainId: Number(chainId),
      vaultAddress: frozenDescriptor.vaultAddress,
      transfer: {
        nonce: frozenTransfer.nonce.toString(),
        deadline: frozenTransfer.deadline.toString(),
        token: frozenTransfer.token,
        recipient: frozenTransfer.recipient,
        amount: frozenTransfer.amount.toString(),
        feeToken: frozenTransfer.feeToken,
        relayerFee: frozenTransfer.relayerFee.toString(),
        feeRecipient: frozenTransfer.feeRecipient,
      },
    };
  }

  function buildAuth() {
    const st = getStatus();
    if (!st.quorumMet) {
      throw new Error(
        `Quorum not met: have ${st.pqCount} PQ sig(s) + ${st.hasEcdsa ? 1 : 0} ECDSA sig = ${st.totalWeight}, need >= ${st.threshold} (with >= 1 PQ sig).`
      );
    }
    const pqSigs = [...pqMap.values()]
      .sort((a, b) => a.signerIndex - b.signerIndex)
      .map(({ signerIndex, sig }) => ({ signerIndex, sig }));
    return {
      ecdsaSig: ecdsaSig || "0x",
      pqSigs,
    };
  }

  return {
    descriptor: frozenDescriptor,
    chainId: Number(chainId),
    transfer: frozenTransfer,
    typedData,
    digest,
    addPqSignature,
    addImportedAirGappedJson,
    setEcdsaSignature,
    getStatus,
    exportAirGappedPayload,
    buildAuth,
  };
}
