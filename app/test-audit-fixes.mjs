import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { concatHex, hexToBytes, toHex, zeroAddress } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  assertDepositReady,
  assertNotHardwareWalletSeed,
  buildCloneInitCode,
  buildDirectTransferTypedData,
  CANONICAL_L1,
  computeCounterfactualVaultAddress,
  createTransferQuorumSession,
  deterministicUserSalt,
  formatDeadlineSafe,
  generateQuantumSafeMnemonic,
  parseAccountIndex,
  parseConfigFromCloneRuntimeCode,
  parseNonNegativeUnits,
  parseStrictDecimals,
  parseStrictUint256,
  SECP256K1_HALF_N,
  validateDescriptorSchema,
  validateRelayerFeeRecipient,
} from "./src/pqvault-core.js";
import { readWithTimeout, WebSerialPQHardwareSigner } from "./src/pq-hw-transport.js";
import { createOfflineReviewState, verifyOfflineDescriptor } from "./src/offline-main.js";
import { PQWasmSigner } from "./src/wasm-bridge.js";

const ROOT = path.resolve(import.meta.dirname, "..");
const WASM_PATH = path.join(ROOT, "wasm-signer/target/wasm32-unknown-unknown/release/pqvault_wasm_signer.wasm");
const wasm = await PQWasmSigner.fromBytes(fs.readFileSync(WASM_PATH));
const enc = new TextEncoder();

// Derive 2 independent real SLH-DSA-SHA2-128s keys
const mn0 = await generateQuantumSafeMnemonic("audit-key-0");
const mn1 = await generateQuantumSafeMnemonic("audit-key-1");
const pk0 = toHex(wasm.derivePublicKey(enc.encode(mn0)));
const pk1 = toHex(wasm.derivePublicKey(enc.encode(mn1)));
const LEDGER = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
const RECIPIENT = "0x90F79bf6EB2c4f870365E785982E1f101E93b906";
const ATTACKER = "0x000000000000000000000000000000000000dEaD";

// -----------------------------------------------------------------------------
// 1. HIGH #3: Factory / Implementation Mismatch Must Be Rejected
// -----------------------------------------------------------------------------
assert.throws(
  () =>
    computeCounterfactualVaultAddress({
      factory: CANONICAL_L1.factory,
      vaultImpl: ATTACKER,
      ecdsaSigner: LEDGER,
      threshold: 2,
      pqPubKeys: [pk0],
    }),
  /Factory\/Implementation mismatch/
);
assert.throws(
  () =>
    computeCounterfactualVaultAddress({
      factory: ATTACKER,
      vaultImpl: CANONICAL_L1.vaultImpl,
      ecdsaSigner: LEDGER,
      threshold: 2,
      pqPubKeys: [pk0],
    }),
  /Factory\/Implementation mismatch/
);
console.log("[PASS] Audit High #3: Canonical factory/implementation mismatch rejected.");

// -----------------------------------------------------------------------------
// 2. HIGH #1: Offline Review-Then-Edit Mutation Attack Blocked
// -----------------------------------------------------------------------------
const { descriptor: mode2Desc } = computeCounterfactualVaultAddress({
  ecdsaSigner: LEDGER,
  threshold: 2,
  pqPubKeys: [pk0, pk1],
});
const reviewState = createOfflineReviewState();
const baseTransfer = {
  nonce: "0",
  deadline: "2000000000",
  token: zeroAddress,
  recipient: RECIPIENT,
  amount: "1000000000000000000",
  feeToken: zeroAddress,
  relayerFee: "0",
  feeRecipient: zeroAddress,
};
const rawPayload = {
  protocol: "PQVault-v1-DirectTransfer",
  chainId: 1,
  vaultAddress: mode2Desc.vaultAddress,
  transfer: baseTransfer,
};
const snap = reviewState.review(JSON.stringify(rawPayload));
assert.equal(snap.transfer.recipient, RECIPIENT);
// Simulate mutating the payload in textarea -> input handler calls invalidate()
reviewState.invalidate();
assert.equal(reviewState.getReviewed(), null, "Editing payload must invalidate reviewed snapshot");
// Even if attacker tries to mutate snap directly, Object.freeze blocks it
assert.throws(() => {
  snap.transfer.recipient = ATTACKER;
});
console.log("[PASS] Audit High #1: Offline review snapshot is frozen and invalidated on edit.");

// -----------------------------------------------------------------------------
// 3. HIGH #2 & MEDIUM #1: Frozen Deadline Round-Trip + Mode 2 (2-of-3) Multi-PQ Quorum
// -----------------------------------------------------------------------------
const session = createTransferQuorumSession({
  descriptor: mode2Desc,
  chainId: 1,
  transfer: baseTransfer,
  verifyPqSig: (pk, digest, ctx, sig) =>
    wasm.verify(hexToBytes(pk), hexToBytes(digest), enc.encode(ctx), hexToBytes(sig)),
});

const exported = session.exportAirGappedPayload();
assert.equal(exported.transfer.deadline, "2000000000");

// Recompute digest offline from exported raw payload -> MUST match frozen session digest identically
const offlineSnap = reviewState.review(JSON.stringify(exported));
assert.equal(offlineSnap.digest, session.digest);

// Sign frozen digest with Key 0 and Key 1 (real WASM hedged SLH-DSA-SHA2-128s)
const rnd0 = new Uint8Array(16);
const rnd1 = new Uint8Array(16);
globalThis.crypto.getRandomValues(rnd0);
globalThis.crypto.getRandomValues(rnd1);

const sig0 = wasm.signFromMnemonic({
  mnemonicBytes: enc.encode(mn0),
  messageBytes: hexToBytes(offlineSnap.digest),
  ctxBytes: enc.encode("PQVault-v1-transfer"),
  addrndBytes: rnd0,
});
const sig1 = wasm.signFromMnemonic({
  mnemonicBytes: enc.encode(mn1),
  messageBytes: hexToBytes(offlineSnap.digest),
  ctxBytes: enc.encode("PQVault-v1-transfer"),
  addrndBytes: rnd1,
});

// Reject signature signed over a mutated deadline (+60s later)
const mutatedTransfer = { ...baseTransfer, deadline: "2000000060" };
const { digest: wrongDigest } = buildDirectTransferTypedData({
  chainId: 1,
  vaultAddress: mode2Desc.vaultAddress,
  transfer: mutatedTransfer,
});
await assert.rejects(
  () =>
    session.addImportedAirGappedJson({
      protocol: "PQVault-v1-Signature",
      context: "PQVault-v1-transfer",
      digest: wrongDigest,
      publicKey: toHex(sig0.publicKey),
      signature: toHex(sig0.signature),
    }),
  /Signature digest mismatch/
);

// Reject wrong signing context
await assert.rejects(
  () =>
    session.addImportedAirGappedJson({
      protocol: "PQVault-v1-Signature",
      context: "PQVault-v1-direct",
      digest: offlineSnap.digest,
      publicKey: toHex(sig0.publicKey),
      signature: toHex(sig0.signature),
    }),
  /Signature context mismatch/
);

// Reject 1-bit tampered signature via real WASM verification
const badSigBytes = new Uint8Array(sig0.signature);
badSigBytes[42] ^= 0x01;
await assert.rejects(
  () =>
    session.addImportedAirGappedJson({
      protocol: "PQVault-v1-Signature",
      context: "PQVault-v1-transfer",
      digest: offlineSnap.digest,
      publicKey: toHex(sig0.publicKey),
      signature: toHex(badSigBytes),
    }),
  /verification FAILED/
);

// Add 1st valid PQ sig -> quorum NOT yet met (1/2)
await session.addImportedAirGappedJson({
  protocol: "PQVault-v1-Signature",
  context: "PQVault-v1-transfer",
  digest: offlineSnap.digest,
  publicKey: toHex(sig0.publicKey),
  signature: toHex(sig0.signature),
});
assert.throws(() => session.buildAuth(), /Quorum not met/);

// Duplicate signer #0 MUST be rejected
await assert.rejects(
  () =>
    session.addImportedAirGappedJson({
      protocol: "PQVault-v1-Signature",
      context: "PQVault-v1-transfer",
      digest: offlineSnap.digest,
      publicKey: toHex(sig0.publicKey),
      signature: toHex(sig0.signature),
    }),
  /Duplicate signature/
);

// Add 2nd distinct valid PQ sig -> Mode 2 pure-PQ recovery quorum MET (2/2, zero ECDSA!)
const st = await session.addImportedAirGappedJson({
  protocol: "PQVault-v1-Signature",
  context: "PQVault-v1-transfer",
  digest: offlineSnap.digest,
  publicKey: toHex(sig1.publicKey),
  signature: toHex(sig1.signature),
});
assert.equal(st.quorumMet, true);
assert.equal(st.pqCount, 2);
assert.equal(st.hasEcdsa, false);
const auth = session.buildAuth();
assert.equal(auth.ecdsaSig, "0x");
assert.equal(auth.pqSigs.length, 2);
assert.equal(auth.pqSigs[0].signerIndex, 0);
assert.equal(auth.pqSigs[1].signerIndex, 1);
console.log("[PASS] Audit High #2 & Medium #1: Frozen deadline round-trip + Mode 2/3 multi-PQ quorum verified.");

// -----------------------------------------------------------------------------
// 4. MEDIUM #3: Strict Clone Bytecode Authentication Rejects Fabricated Runtime
// -----------------------------------------------------------------------------
const validInit = buildCloneInitCode(CANONICAL_L1.vaultImpl, LEDGER, 2, mode2Desc.pqPubKeys);
const validRuntime = "0x" + validInit.slice(2 + 20); // strip 10-byte initcode prefix
const parsed = parseConfigFromCloneRuntimeCode(validRuntime, CANONICAL_L1.vaultImpl);
assert.equal(parsed.vaultImpl, CANONICAL_L1.vaultImpl);
assert.deepEqual(parsed.pqPubKeys, mode2Desc.pqPubKeys);

// Fabricated 51 zero bytes + valid config tail MUST be rejected!
const fakeZeroPrefixRuntime = concatHex(["0x" + "00".repeat(51), "0x" + validRuntime.slice(2 + 102)]);
assert.throws(
  () => parseConfigFromCloneRuntimeCode(fakeZeroPrefixRuntime, CANONICAL_L1.vaultImpl),
  /proxy prefix opcodes mismatch/
);

// Wrong embedded implementation address MUST be rejected!
const wrongImplInit = buildCloneInitCode(ATTACKER, LEDGER, 2, mode2Desc.pqPubKeys);
const wrongImplRuntime = "0x" + wrongImplInit.slice(2 + 20);
assert.throws(
  () => parseConfigFromCloneRuntimeCode(wrongImplRuntime, CANONICAL_L1.vaultImpl),
  /unexpected implementation/
);

// Corrupted suffix byte MUST be rejected!
const badSuffixBytes = hexToBytes(validRuntime);
badSuffixBytes[40] ^= 0xff;
assert.throws(
  () => parseConfigFromCloneRuntimeCode(toHex(badSuffixBytes), CANONICAL_L1.vaultImpl),
  /proxy suffix opcodes mismatch/
);

// Invalid Hybrid threshold = 1 inside clone args MUST be rejected!
const badThreshBytes = hexToBytes(validRuntime);
badThreshBytes[51 + 20] = 1;
assert.throws(
  () => parseConfigFromCloneRuntimeCode(toHex(badThreshBytes), CANONICAL_L1.vaultImpl),
  /Invalid Hybrid threshold/
);
console.log("[PASS] Audit Medium #3: Recovery bytecode parser strictly rejects fabricated/wrong-impl clones.");

// -----------------------------------------------------------------------------
// 5. RECHECK HIGH: Custom Deployment Deposit Readiness Fails Closed
// -----------------------------------------------------------------------------
const { descriptor: customDesc } = computeCounterfactualVaultAddress({
  factory: "0x1111111111111111111111111111111111111111",
  vaultImpl: "0x2222222222222222222222222222222222222222",
  ecdsaSigner: LEDGER,
  threshold: 2,
  pqPubKeys: [pk0],
});
assert.throws(() => assertDepositReady(customDesc, false), /DEPOSIT BLOCKED/);
assert.equal(assertDepositReady(customDesc, true), true);
assert.equal(assertDepositReady(mode2Desc, false), true);
console.log("[PASS] Recheck High: Custom deployment deposit readiness fails closed until on-chain verified.");

// -----------------------------------------------------------------------------
// 6. RECHECK MEDIUM: ECDSA Quorum Verification Rejects Zero / Wrong / High-s Signatures
// -----------------------------------------------------------------------------
const ledgerAcct = privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");
const wrongAcct = privateKeyToAccount("0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a");
assert.equal(ledgerAcct.address, LEDGER);

const { descriptor: hybridDesc } = computeCounterfactualVaultAddress({
  ecdsaSigner: LEDGER,
  threshold: 2,
  pqPubKeys: [pk0],
});
const hybridSession = createTransferQuorumSession({
  descriptor: hybridDesc,
  chainId: 1,
  transfer: baseTransfer,
  verifyPqSig: (pk, digest, ctx, sig) =>
    wasm.verify(hexToBytes(pk), hexToBytes(digest), enc.encode(ctx), hexToBytes(sig)),
});

const hybridPqSig = wasm.signFromMnemonic({
  mnemonicBytes: enc.encode(mn0),
  messageBytes: hexToBytes(hybridSession.digest),
  ctxBytes: enc.encode("PQVault-v1-transfer"),
  addrndBytes: rnd0,
});
await hybridSession.addPqSignature({
  publicKey: toHex(hybridPqSig.publicKey),
  signature: toHex(hybridPqSig.signature),
});

// 65 zero bytes MUST be rejected and MUST NOT satisfy hybrid quorum!
await assert.rejects(() => hybridSession.setEcdsaSignature("0x" + "00".repeat(65)), /zero r or s/);
assert.equal(hybridSession.getStatus().quorumMet, false);

// Valid signature from WRONG ECDSA key MUST be rejected!
const wrongEcdsaSig = await wrongAcct.signTypedData(hybridSession.typedData);
await assert.rejects(() => hybridSession.setEcdsaSignature(wrongEcdsaSig), /signer mismatch/);
assert.equal(hybridSession.getStatus().quorumMet, false);

// Valid signature with malleable EIP-2 high-s MUST be rejected!
const realEcdsaSig = await ledgerAcct.signTypedData(hybridSession.typedData);
const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const rHex = realEcdsaSig.slice(2, 66);
const sVal = BigInt("0x" + realEcdsaSig.slice(66, 130));
const vVal = parseInt(realEcdsaSig.slice(130, 132), 16);
assert(sVal <= SECP256K1_HALF_N);
const highSHex = (SECP256K1_N - sVal).toString(16).padStart(64, "0");
const flippedV = (vVal === 27 ? 28 : 27).toString(16).padStart(2, "0");
await assert.rejects(() => hybridSession.setEcdsaSignature("0x" + rHex + highSHex + flippedV), /EIP-2 high-s/);

// Real low-s ECDSA signature from LEDGER succeeds & completes Hybrid 2-of-2 quorum!
const hybridSt = await hybridSession.setEcdsaSignature(realEcdsaSig);
assert.equal(hybridSt.quorumMet, true);
assert.equal(hybridSt.hasEcdsa, true);
console.log("[PASS] Recheck Medium: ECDSA signature recovered & verified (rejects 0x00*65, wrong signer, high-s).");

// -----------------------------------------------------------------------------
// 7. POST-QUANTUM HARDWARE SIGNER (`pqvault-hw-signer` Production + Test Builds)
//    Verifies H1 (on-device CREATE2), M2 (NFKD + 24-word BIP-39 + seed-file), M3 (feature gate)
// -----------------------------------------------------------------------------
const HW_PROD_BIN = path.join(ROOT, "wasm-signer/target/release/pqvault-hw-signer");
const HW_TEST_BIN = path.join(ROOT, "wasm-signer/target/debug/pqvault-hw-signer");
const tmpSeedDir = fs.mkdtempSync(path.join(ROOT, "app/.tmp-hw-test-"));
try {
  // M3: Production binary MUST reject --auto-confirm-test with non-zero exit!
  if (fs.existsSync(HW_PROD_BIN)) {
    const validSeedFile = path.join(tmpSeedDir, "seed.txt");
    fs.writeFileSync(validSeedFile, mn0 + "\n", { mode: 0o600 });
    assert.throws(() => {
      execFileSync(HW_PROD_BIN, ["--auto-confirm-test", "--seed-file", validSeedFile], {
        stdio: ["pipe", "pipe", "pipe"],
      });
    });
    console.log("[PASS] Audit M3: Production pqvault-hw-signer rejects --auto-confirm-test.");

    // M2: Reject invalid non-BIP-39 seed text
    const badSeedFile = path.join(tmpSeedDir, "bad_seed.txt");
    fs.writeFileSync(badSeedFile, "not a valid seed at all\n", { mode: 0o600 });
    assert.throws(() => {
      execFileSync(HW_PROD_BIN, ["--seed-file", badSeedFile], { stdio: ["pipe", "pipe", "pipe"] });
    });

    // M2: Extra whitespace in valid 24-word seed produces IDENTICAL PK to browser WASM!
    const spacedSeedFile = path.join(tmpSeedDir, "spaced_seed.txt");
    const spacedMn0 = "  " + mn0.split(" ").join("   ") + "  \n";
    fs.writeFileSync(spacedSeedFile, spacedMn0, { mode: 0o600 });
    const pkOut = execFileSync(HW_PROD_BIN, ["--seed-file", spacedSeedFile], {
      input: JSON.stringify({ protocol: "PQVault-HW-v1", cmd: "GET_PUBKEY", accountIndex: 0 }) + "\n",
      encoding: "utf8",
      stdio: ["pipe", "pipe", "pipe"],
    });
    const pkResp = JSON.parse(pkOut.trim());
    assert.equal(pkResp.publicKey.toLowerCase(), pk0.toLowerCase(), "Spaced seed must match browser WASM PK bit-for-bit");
    console.log("[PASS] Audit M2: Hardware signer enforces 24-word BIP-39 + NFKD/whitespace parity with browser.");

    // H1: Hardware signer independently computes exact counterfactual CREATE2 deposit address!
    const addrOut = execFileSync(HW_PROD_BIN, ["--seed-file", validSeedFile], {
      input:
        JSON.stringify({
          protocol: "PQVault-HW-v1",
          cmd: "COMPUTE_VAULT_ADDRESS",
          accountIndex: 0,
          vaultParams: { ecdsaSigner: LEDGER, threshold: 2, otherPqPubKeys: [], vaultIndex: 0 },
        }) + "\n",
      encoding: "utf8",
      stdio: ["pipe", "pipe", "pipe"],
    });
    const addrResp = JSON.parse(addrOut.trim());
    assert.equal(
      addrResp.vaultAddress.toLowerCase(),
      hybridDesc.vaultAddress.toLowerCase(),
      "Hardware on-device CREATE2 vault address must match JS & Solidity bit-for-bit"
    );
    console.log("[PASS] Audit H1: Hardware signer independently computes & verifies exact CREATE2 deposit address.");
  }

  // Full signing test using test-only feature build (`--features unsafe-auto-confirm-test`)
  if (fs.existsSync(HW_TEST_BIN)) {
    const validSeedFile = path.join(tmpSeedDir, "seed.txt");
    fs.writeFileSync(validSeedFile, mn0 + "\n", { mode: 0o600 });
    const hwSession = createTransferQuorumSession({
      descriptor: hybridDesc,
      chainId: 1,
      transfer: baseTransfer,
      verifyPqSig: (pk, digest, ctx, sig) =>
        wasm.verify(hexToBytes(pk), hexToBytes(digest), enc.encode(ctx), hexToBytes(sig)),
    });
    const stdout = execFileSync(HW_TEST_BIN, ["--auto-confirm-test", "--seed-file", validSeedFile], {
      input:
        JSON.stringify({
          protocol: "PQVault-HW-v1",
          cmd: "SIGN_DIRECT_TRANSFER",
          accountIndex: 0,
          payload: hwSession.exportAirGappedPayload(),
        }) + "\n",
      encoding: "utf8",
      stdio: ["pipe", "pipe", "pipe"],
    });
    const signResp = JSON.parse(stdout.trim());
    assert.equal(signResp.digest.toLowerCase(), hwSession.digest.toLowerCase());
    const hwSt = await hwSession.addImportedAirGappedJson(signResp);
    assert.equal(hwSt.pqCount, 1);
    console.log("[PASS] PQ Hardware Signer (test build): Native EIP-712 digest + SLH-DSA-SHA2-128s sig verified.");
  }
} finally {
  fs.rmSync(tmpSeedDir, { recursive: true, force: true });
}

// -----------------------------------------------------------------------------
// 8. Audit M4 (Blank relayer address blocked), L2 (vault.html CSP), L3 (blocking read timeout)
// -----------------------------------------------------------------------------
assert.throws(
  () => validateRelayerFeeRecipient({ relayerFee: 1000n, feeRecipient: zeroAddress, allowOpenBounty: false }),
  /Relayer Address \(feeRecipient\) is required/
);
assert.equal(
  validateRelayerFeeRecipient({ relayerFee: 1000n, feeRecipient: zeroAddress, allowOpenBounty: true }),
  zeroAddress
);
assert.equal(
  validateRelayerFeeRecipient({ relayerFee: 0n, feeRecipient: zeroAddress, allowOpenBounty: false }),
  zeroAddress
);
console.log("[PASS] Audit M4: Blank feeRecipient rejected whenever relayerFee > 0 unless explicitly opted into open-bounty.");

// L2: Verify online vault.html ships with strict Content-Security-Policy
const vaultHtml = fs.readFileSync(path.join(ROOT, "site/vault.html"), "utf8");
assert(vaultHtml.includes('http-equiv="Content-Security-Policy"'), "site/vault.html must include Content-Security-Policy");
console.log("[PASS] Audit L2: Online vault.html enforces Content-Security-Policy.");

// L3: Verify readWithTimeout fires on a permanently hanging reader.read() and cancels it!
let canceled = false;
const hangingReader = {
  read: () => new Promise(() => {}),
  cancel: async () => {
    canceled = true;
  },
};
await assert.rejects(() => readWithTimeout(hangingReader, 40), /Timed out/);
assert.equal(canceled, true, "Timed-out reader must be canceled");
console.log("[PASS] Audit L3: WebSerial readWithTimeout fires reliably and cancels stalled reads.");

// -----------------------------------------------------------------------------
// 9. RED-TEAM REGRESSION SUITE (C-1..C-3, H-2..H-4, M-1, M-2, M-4, L-3..L-5)
// -----------------------------------------------------------------------------

// C-1: ZERO innerHTML in main.js & offline-main.js; NO 'unsafe-inline' in script-src across all HTML files; NO Google Fonts in vault.html
for (const srcRel of ["app/src/offline-main.js", "app/src/main.js"]) {
  const src = fs.readFileSync(path.join(ROOT, srcRel), "utf8");
  assert(!src.includes(".innerHTML"), `C-1: ${srcRel} MUST NOT use .innerHTML`);
}
for (const htmlRel of ["site/vault.html", "site/pqvault-offline.html", "site/index.html"]) {
  const html = fs.readFileSync(path.join(ROOT, htmlRel), "utf8");
  const cspMatch = html.match(/http-equiv="Content-Security-Policy"\s+content="([^"]+)"/);
  assert(cspMatch, `C-1/L-3: ${htmlRel} must include Content-Security-Policy meta tag`);
  const scriptSrc = cspMatch[1].match(/script-src\s+([^;]+)/)?.[1] || "";
  assert(scriptSrc.includes("'sha256-"), `C-1: ${htmlRel} script-src must pin exact sha256 hash`);
  assert(!scriptSrc.includes("'unsafe-inline'"), `C-1: ${htmlRel} script-src MUST NOT allow 'unsafe-inline'`);
}
assert(!vaultHtml.includes("fonts.googleapis.com"), "L-4: vault.html must not leak IP/timing to Google Fonts");
console.log("[PASS] Red-Team C-1 & L-4: Zero .innerHTML, strict sha256 CSP on all pages, zero third-party fonts in vault.html.");

// C-2: Offline deposit verifier rejects non-canonical custom deployments by default
assert.throws(
  () => verifyOfflineDescriptor(customDesc),
  /BLOCKED NON-CANONICAL DEPLOYMENT/
);
const verifiedCanon = verifyOfflineDescriptor(mode2Desc);
assert.equal(verifiedCanon.canonical, true);
assert.equal(verifiedCanon.vaultAddress, mode2Desc.vaultAddress);
const verifiedCustomOptIn = verifyOfflineDescriptor(customDesc, { allowCustomDeployment: true });
assert.equal(verifiedCustomOptIn.canonical, false);
console.log("[PASS] Red-Team C-2: Offline descriptor verifier rejects non-canonical custom deployments by default.");

// C-3, H-2, H-3, M-2: Hardware signer stderr co-signer audit, 0644 seed-file rejection, strict uint256, accountIndex parity
if (fs.existsSync(HW_PROD_BIN)) {
  const tmpDir2 = fs.mkdtempSync(path.join(ROOT, "app/.tmp-rt-hw-"));
  try {
    // H-2: 0644 seed file MUST be rejected!
    const openSeed = path.join(tmpDir2, "open_seed.txt");
    fs.writeFileSync(openSeed, mn0 + "\n", { mode: 0o644 });
    fs.chmodSync(openSeed, 0o644);
    assert.throws(() => {
      execFileSync(HW_PROD_BIN, ["--seed-file", openSeed], { stdio: ["pipe", "pipe", "pipe"] });
    });

    const secSeed = path.join(tmpDir2, "sec_seed.txt");
    fs.writeFileSync(secSeed, mn0 + "\n", { mode: 0o600 });
    fs.chmodSync(secSeed, 0o600);

    // C-3: COMPUTE_VAULT_ADDRESS with external co-signer MUST print Total PQ Signers, [EXTERNAL CO-SIGNER], and warning on stderr!
    const { spawnSync } = await import("node:child_process");
    const c3Run = spawnSync(HW_PROD_BIN, ["--seed-file", secSeed], {
      input:
        JSON.stringify({
          id: 7,
          protocol: "PQVault-HW-v1",
          cmd: "COMPUTE_VAULT_ADDRESS",
          accountIndex: 0,
          vaultParams: { ecdsaSigner: LEDGER, threshold: 2, otherPqPubKeys: [pk1], vaultIndex: 0 },
        }) + "\n",
      encoding: "utf8",
    });
    assert.equal(c3Run.status, 0);
    const c3Json = JSON.parse(c3Run.stdout.trim());
    assert.equal(c3Json.id, 7, "M-1: Hardware signer must echo request id");
    assert(c3Run.stderr.includes("Total PQ Signers   : 2"), "C-3: stderr must print total PQ signers");
    assert(c3Run.stderr.includes("[OWN HW KEY]"), "C-3: stderr must label own HW key");
    assert(c3Run.stderr.includes("[EXTERNAL CO-SIGNER]"), "C-3: stderr must label external co-signers");
    assert(c3Run.stderr.includes("EXTERNAL PQ CO-SIGNER KEY(S) INCLUDED"), "C-3: stderr must warn on external co-signers");

    // H-3: SIGN_DIRECT_TRANSFER MUST reject newline-injected amount and empty "0x"!
    for (const badAmt of ["100\n", "0x", " 100"]) {
      const h3Run = spawnSync(HW_PROD_BIN, ["--seed-file", secSeed], {
        input:
          JSON.stringify({
            id: 9,
            protocol: "PQVault-HW-v1",
            cmd: "SIGN_DIRECT_TRANSFER",
            accountIndex: 0,
            payload: { ...rawPayload, transfer: { ...baseTransfer, amount: badAmt } },
          }) + "\n",
        encoding: "utf8",
      });
      const h3Json = JSON.parse(h3Run.stdout.trim());
      assert.equal(h3Json.ok, false, `H-3: amount ${JSON.stringify(badAmt)} must be rejected`);
      assert.equal(h3Json.id, 9);
    }

    // M-2: accountIndex = 1 derivation matches bit-for-bit between WASM and Hardware Signer!
    const wasmPkAcct1 = toHex(wasm.derivePublicKey(enc.encode(mn0), new Uint8Array(0), 1)).toLowerCase();
    const hwPkAcct1Run = spawnSync(HW_PROD_BIN, ["--seed-file", secSeed], {
      input: JSON.stringify({ id: 11, protocol: "PQVault-HW-v1", cmd: "GET_PUBKEY", accountIndex: 1 }) + "\n",
      encoding: "utf8",
    });
    const hwPkAcct1 = JSON.parse(hwPkAcct1Run.stdout.trim()).publicKey.toLowerCase();
    assert.equal(hwPkAcct1, wasmPkAcct1, "M-2: accountIndex=1 PK must match between WASM and Hardware Signer");
    console.log("[PASS] Red-Team C-3, H-2, H-3, M-2: Hardware signer co-signer audit, 0600 enforcement, strict uint256, and accountIndex parity verified.");
  } finally {
    fs.rmSync(tmpDir2, { recursive: true, force: true });
  }
}

// H-4: Strict decimal & non-negative amount parsing
assert.throws(() => parseStrictDecimals("6.5"), /Invalid/);
assert.throws(() => parseStrictDecimals("1e1"), /Invalid/);
assert.throws(() => parseStrictDecimals("99"), /out of valid range/);
assert.equal(parseStrictDecimals("6"), 6);
assert.throws(() => parseNonNegativeUnits("-1", 6), /Invalid/);
assert.throws(() => parseNonNegativeUnits("1e6", 6), /Invalid/);
assert.throws(() => parseNonNegativeUnits("1.1234567", 6), /exceeding token decimals/);
assert.equal(parseNonNegativeUnits("5.25", 6), 5_250_000n);
console.log("[PASS] Red-Team H-4: Strict decimal & non-negative amount parsers reject negatives/scientific notation/excess precision.");

// M-1: WebSerial transport mutex + id correlation + 64 KiB cap + disconnect callback
{
  let disconnectedReason = null;
  const hwMock = new WebSerialPQHardwareSigner(null, {
    onDisconnect: (r) => {
      disconnectedReason = r;
    },
  });
  const written = [];
  hwMock.writer = {
    write: async (bytes) => written.push(new TextDecoder().decode(bytes)),
    releaseLock: () => {},
  };
  let readCalls = 0;
  hwMock.reader = {
    read: async () => {
      readCalls++;
      // Return a >64 KiB chunk with no newline to trigger buffer cap!
      return { value: new TextEncoder().encode("A".repeat(70_000)), done: false };
    },
    cancel: async () => {},
    releaseLock: () => {},
  };
  await assert.rejects(() => hwMock.getInfo(), /exceeded 64 KiB buffer limit/);
  assert.equal(hwMock.connected, false);
  assert(disconnectedReason && disconnectedReason.includes("64 KiB"));
  console.log("[PASS] Red-Team M-1: WebSerial transport enforces 64 KiB cap and triggers clean disconnect on transport fault.");
}

// M-2 & M-4: accountIndex bounds + WASM bridge length validation
assert.throws(() => parseAccountIndex("-1"), /Invalid account index/);
assert.throws(() => parseAccountIndex("4294967296"), /out of uint32 range/);
assert.equal(parseAccountIndex("42"), 42);
assert.throws(
  () =>
    wasm.signFromMnemonic({
      mnemonicBytes: enc.encode(mn0),
      messageBytes: new Uint8Array(32),
      ctxBytes: enc.encode("PQVault-v1-transfer"),
      addrndBytes: new Uint8Array(8),
    }),
  /16-byte Uint8Array/
);
assert.throws(
  () => wasm.verify(new Uint8Array(16), new Uint8Array(32), enc.encode("PQVault-v1-transfer"), new Uint8Array(7856)),
  /32-byte Uint8Array/
);
console.log("[PASS] Red-Team M-2 & M-4: accountIndex bounds and WASM bridge input length validation enforced.");

// L-4 & L-5: uint256.max deadline formatting & descriptor schema validation
const maxU256 = (1n << 256n) - 1n;
assert(formatDeadlineSafe(maxU256).includes("Unix "), "L-4: uint256.max deadline must not throw RangeError");
assert.throws(
  () => validateDescriptorSchema({ ...mode2Desc, vaultAddress: ATTACKER }),
  /does NOT match CREATE2 derivation/
);
assert.throws(
  () => validateDescriptorSchema({ ...mode2Desc, pqPubKeys: [...mode2Desc.pqPubKeys].reverse() }),
  /sorted strictly ascending/
);
console.log("[PASS] Red-Team L-4 & L-5: Safe uint256 deadline formatting and strict descriptor schema validation verified.");

// -----------------------------------------------------------------------------
// 10. PASS-2 REGRESSION SUITE (CORE-H3, CORE-M4, TR-M3, HW-M2, L-4)
// -----------------------------------------------------------------------------

// CORE-H3: Falsy userSalt MUST NOT bypass counterfactual CREATE2 check; offline verifier rejects unsorted pqPubKeys
assert.throws(
  () => validateDescriptorSchema({ ...mode2Desc, vaultAddress: ATTACKER, userSalt: "" }),
  /MUST specify a 32-byte hex userSalt/
);
assert.throws(
  () => validateDescriptorSchema({ ...mode2Desc, vaultAddress: ATTACKER, userSalt: undefined }),
  /MUST specify a 32-byte hex userSalt/
);
assert.throws(
  () => verifyOfflineDescriptor({ ...mode2Desc, pqPubKeys: [...mode2Desc.pqPubKeys].reverse() }),
  /sorted strictly ascending/
);
assert.throws(
  () => verifyOfflineDescriptor({ ...mode2Desc, deployed: true, userSalt: null }),
  /without userSalt/
);
console.log("[PASS] Pass-2 CORE-H3: Falsy userSalt CREATE2 bypass and unsorted offline descriptor keys rejected.");

// CORE-M4: Safe integer checks on vaultIndex/chainId, NaN threshold, strict uint256 rejecting ""/boolean/whitespace
assert.throws(() => deterministicUserSalt(Number.MAX_SAFE_INTEGER + 1), /safe integer/);
assert.throws(
  () => computeCounterfactualVaultAddress({ ecdsaSigner: LEDGER, threshold: NaN, pqPubKeys: [pk0] }),
  /integer 1\.\.4/
);
assert.throws(() => parseStrictUint256(""), /Invalid/);
assert.throws(() => parseStrictUint256("   "), /Invalid/);
assert.throws(() => parseStrictUint256(false), /Invalid/);
assert.throws(() => parseStrictUint256("-1"), /Invalid/);
assert.throws(
  () =>
    buildDirectTransferTypedData({
      chainId: "9007199254740993",
      vaultAddress: mode2Desc.vaultAddress,
      transfer: baseTransfer,
    }),
  /safe integer/
);
console.log("[PASS] Pass-2 CORE-M4: Safe integer bounds, NaN threshold rejection, and strict uint256 parsing verified.");

// TR-M3: WebSerial transport disconnects cleanly on SyntaxError AND rejects missing id on ok:true
{
  let disconnected = false;
  const hwBadJson = new WebSerialPQHardwareSigner(null, {
    onDisconnect: () => {
      disconnected = true;
    },
  });
  hwBadJson.writer = { write: async () => {}, releaseLock: () => {} };
  hwBadJson.reader = {
    read: async () => ({ value: new TextEncoder().encode("<<<corrupt serial noise>>>\n"), done: false }),
    cancel: async () => {},
    releaseLock: () => {},
  };
  await assert.rejects(() => hwBadJson.getInfo());
  assert.equal(hwBadJson.connected, false, "SyntaxError must trigger disconnect");
  assert.equal(disconnected, true);

  let desyncDisconnected = false;
  const hwMissingId = new WebSerialPQHardwareSigner(null, {
    onDisconnect: () => {
      desyncDisconnected = true;
    },
  });
  hwMissingId.writer = { write: async () => {}, releaseLock: () => {} };
  hwMissingId.reader = {
    read: async () => ({ value: new TextEncoder().encode('{"ok":true,"device":"spoof"}\n'), done: false }),
    cancel: async () => {},
    releaseLock: () => {},
  };
  await assert.rejects(() => hwMissingId.getInfo(), /protocol desync/);
  assert.equal(desyncDisconnected, true, "Missing response id on ok:true must trigger disconnect");
  console.log("[PASS] Pass-2 TR-M3: WebSerial transport disconnects on SyntaxError and rejects uncorrelated ok:true frames.");
}

// L-4: Ledger Live multi-account seed reuse guard (`m/44'/60'/1'/0/0`)
{
  const { mnemonicToAccount } = await import("viem/accounts");
  const test24 =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
  const ledgerLiveAcct2 = mnemonicToAccount(test24, { accountIndex: 2, addressIndex: 0 }).address;
  assert.throws(() => assertNotHardwareWalletSeed(test24, ledgerLiveAcct2), /Ledger Live address/);
  console.log("[PASS] Pass-2 L-4: Hardware seed reuse guard catches Ledger Live m/44'/60'/{1..4}'/0/0 paths.");
}

console.log("\nALL AUDIT, RED-TEAM & PASS-2 REGRESSION TESTS PASSED!");
