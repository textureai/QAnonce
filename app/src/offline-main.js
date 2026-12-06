import QRCode from "qrcode";
import { formatEther, getAddress, hexToBytes, toHex, zeroAddress } from "viem";
import {
  buildDirectTransferTypedData,
  CANONICAL_L1,
  formatDeadlineSafe,
  generateQuantumSafeMnemonic,
  isCanonicalDeployment,
  normalizeAndValidateMnemonic,
  parseAccountIndex,
  validateDescriptorSchema,
} from "./pqvault-core.js";
import { PQWasmSigner } from "./wasm-bridge.js";

/* global __PQVAULT_WASM_B64__ */

const $ = (id) => document.getElementById(id);

/**
 * Creates a fresh isolated WASM signer instance per operation so its linear memory is discarded
 * after zeroization + completion.
 */
async function withFreshSigner(fn) {
  const signer = await PQWasmSigner.fromBase64(__PQVAULT_WASM_B64__);
  return await fn(signer);
}

/** Safe DOM row builder (C-1: ZERO innerHTML anywhere in offline signer). */
function appendKvRow(container, label, value, { code = false, color = null, bold = false } = {}) {
  const row = document.createElement("div");
  if (color) row.style.color = color;
  if (bold) row.style.fontWeight = "600";
  if (label) {
    const b = document.createElement("b");
    b.textContent = label + " ";
    row.appendChild(b);
  }
  if (code) {
    const c = document.createElement("code");
    if (color) c.style.color = color;
    c.textContent = String(value);
    row.appendChild(c);
  } else {
    row.appendChild(document.createTextNode(String(value)));
  }
  container.appendChild(row);
}

/**
 * Pure controller logic (exported for headless automated audit regression tests).
 * Signs ONLY an immutable deep-frozen snapshot of the reviewed transaction; any edit invalidates approval.
 */
export function createOfflineReviewState() {
  let reviewedSnapshot = null;

  return {
    review(rawJsonText) {
      const raw = JSON.parse(rawJsonText);
      if (raw.protocol !== "PQVault-v1-DirectTransfer") {
        throw new Error("Unsupported payload protocol (expected PQVault-v1-DirectTransfer).");
      }
      const { digest, typedData } = buildDirectTransferTypedData({
        chainId: raw.chainId,
        vaultAddress: raw.vaultAddress,
        transfer: raw.transfer,
      });
      reviewedSnapshot = Object.freeze({
        chainId: typedData.domain.chainId.toString(),
        vaultAddress: typedData.domain.verifyingContract,
        transfer: Object.freeze({ ...typedData.message }),
        digest,
      });
      return reviewedSnapshot;
    },
    invalidate() {
      reviewedSnapshot = null;
    },
    getReviewed() {
      return reviewedSnapshot;
    },
  };
}

/**
 * Pure offline deposit descriptor verifier (C-2 fix, exported for automated audit tests).
 * Rejects non-canonical (factory, vaultImpl) pairs by default because an offline machine cannot
 * verify custom on-chain bytecode. Recomputes exact counterfactual CREATE2 address & returns all keys.
 */
export function verifyOfflineDescriptor(desc, { allowCustomDeployment = false } = {}) {
  if (!desc || typeof desc !== "object") {
    throw new Error("Descriptor must be a JSON object.");
  }
  if (desc.deployed === true && !desc.userSalt) {
    throw new Error(
      "This descriptor was recovered from an already-deployed vault without userSalt. Offline counterfactual CREATE2 verification requires the original creation descriptor containing userSalt."
    );
  }
  // CORE-H3: Strictly validate schema, ascending pqPubKeys, bytes32 userSalt, AND counterfactual CREATE2 match!
  const validated = validateDescriptorSchema({ ...desc, deployed: false });
  const canonical = isCanonicalDeployment(validated);
  if (!canonical && !allowCustomDeployment) {
    throw new Error(
      `BLOCKED NON-CANONICAL DEPLOYMENT: Descriptor specifies factory=${validated.factory} and vaultImpl=${validated.vaultImpl}, ` +
        `which do NOT match the canonical Ethereum L1 singletons (factory=${CANONICAL_L1.factory}, impl=${CANONICAL_L1.vaultImpl}). ` +
        `An offline verifier cannot validate custom bytecode — DO NOT DEPOSIT unless you explicitly opt in and audited those contracts.`
    );
  }
  const vaultIndex = Number(BigInt(validated.userSalt));
  return {
    canonical,
    vaultIndex,
    ...validated,
  };
}

if (typeof window !== "undefined") {
  window.addEventListener("DOMContentLoaded", () => {
    const reviewState = createOfflineReviewState();

    // 1. Offline Cold KeyGen (generates 24-word seed offline & exports ONLY 32-byte public key)
    $("offlineKeygenBtn").addEventListener("click", async () => {
      const diceInput = $("offlineDice");
      const passInput = $("offlinePass");
      const enc = new TextEncoder();
      let mnBytes = null;
      let pwBytes = null;
      try {
        const acctIdx = parseAccountIndex($("offlineKeygenAcctIdx")?.value ?? "0");
        const mnemonic = await generateQuantumSafeMnemonic(diceInput.value);
        mnBytes = enc.encode(mnemonic);
        pwBytes = enc.encode(passInput.value.normalize("NFKD"));
        const t0 = performance.now();
        const pk = await withFreshSigner((s) => s.derivePublicKey(mnBytes, pwBytes, acctIdx));
        const pkHex = toHex(pk);

        $("offlineSeedOut").textContent = mnemonic;
        $("offlinePkOut").textContent = pkHex;
        $("offlinePkQr").src = await QRCode.toDataURL(pkHex, { width: 180, margin: 1 });
        $("offlineKeygenStatus").textContent =
          `Generated offline SLH-DSA-SHA2-128s public key (account #${acctIdx}) in ${Math.round(performance.now() - t0)} ms. Copy ONLY the 32-byte PK to your online device.`;
      } catch (err) {
        $("offlineKeygenStatus").textContent = `Error: ${err.message}`;
      } finally {
        if (mnBytes) mnBytes.fill(0);
        if (pwBytes) pwBytes.fill(0);
        diceInput.value = "";
        passInput.value = "";
      }
    });

    // Any edit to payload textarea IMMEDIATELY invalidates the reviewed snapshot and disables signing
    $("offlinePayloadIn").addEventListener("input", () => {
      reviewState.invalidate();
      $("offlineSignBtn").disabled = true;
      $("offlineVerifyBox").textContent = "Payload edited — click 'Parse & Locally Recompute EIP-712 Digest' to review again.";
      $("offlineSignStatus").textContent = "Approval invalidated until edited payload is re-reviewed.";
    });

    // 2. Zero-Trust Offline Signing (freezes immutable snapshot of reviewed transaction — ZERO innerHTML)
    $("offlineParseBtn").addEventListener("click", () => {
      const box = $("offlineVerifyBox");
      try {
        const snap = reviewState.review($("offlinePayloadIn").value);
        const t = snap.transfer;
        const isEth = t.token.toLowerCase() === zeroAddress;
        box.replaceChildren();
        appendKvRow(box, "Chain ID:", snap.chainId);
        appendKvRow(box, "Vault:", snap.vaultAddress, { code: true });
        appendKvRow(box, "Nonce:", t.nonce.toString());
        appendKvRow(box, "Token:", isEth ? "Native ETH" : t.token, { code: true });
        appendKvRow(box, "Recipient:", t.recipient, { code: true, color: "#4ade80" });
        appendKvRow(box, "Amount:", isEth ? `${formatEther(t.amount)} ETH` : `${t.amount.toString()} base units`);
        appendKvRow(box, "Relayer Fee:", `${t.relayerFee.toString()} base units (token ${t.feeToken} -> ${t.feeRecipient})`, { code: true });
        appendKvRow(box, "Deadline:", formatDeadlineSafe(t.deadline));
        appendKvRow(box, "Frozen Locally-Recomputed EIP-712 Digest:", snap.digest, { code: true });
        $("offlineSignBtn").disabled = false;
        $("offlineSignStatus").textContent = "Snapshot frozen. Editing the input above will immediately invalidate this approval.";
      } catch (err) {
        reviewState.invalidate();
        box.textContent = `Parse error: ${err.message}`;
        $("offlineSignBtn").disabled = true;
      }
    });

    $("offlineSignBtn").addEventListener("click", async () => {
      const seedEl = $("offlineSignSeed");
      const passEl = $("offlineSignPass");
      const enc = new TextEncoder();
      let mnBytes = null;
      let pwBytes = null;
      let addrnd = null;
      try {
        // CRITICAL FIX: Sign ONLY the frozen reviewed snapshot — NEVER re-read the editable textarea!
        const snap = reviewState.getReviewed();
        if (!snap) {
          throw new Error("No reviewed transaction snapshot. Click 'Parse & Locally Recompute' first.");
        }
        const acctIdx = parseAccountIndex($("offlineSignAcctIdx")?.value ?? "0");
        const mnemonic = normalizeAndValidateMnemonic(seedEl.value);
        mnBytes = enc.encode(mnemonic);
        pwBytes = enc.encode(passEl.value.normalize("NFKD"));
        const msgBytes = hexToBytes(snap.digest);
        const ctxBytes = enc.encode("PQVault-v1-transfer");
        addrnd = new Uint8Array(16);
        crypto.getRandomValues(addrnd);

        $("offlineSignStatus").textContent = `Computing Pure FIPS 205 SLH-DSA-SHA2-128s signature (account #${acctIdx}) offline...`;
        const t0 = performance.now();
        const { publicKey, signature } = await withFreshSigner((s) =>
          s.signFromMnemonic({
            mnemonicBytes: mnBytes,
            passphraseBytes: pwBytes,
            accountIndex: acctIdx,
            messageBytes: msgBytes,
            ctxBytes,
            addrndBytes: addrnd,
          })
        );

        $("offlineSigOut").value = JSON.stringify(
          {
            protocol: "PQVault-v1-Signature",
            context: "PQVault-v1-transfer",
            digest: snap.digest,
            publicKey: toHex(publicKey),
            signature: toHex(signature),
          },
          null,
          2
        );
        $("offlineSignStatus").textContent =
          `Signed & self-verified frozen digest (account #${acctIdx}) in ${Math.round(performance.now() - t0)} ms. Best-effort buffer cleanup completed.`;
      } catch (err) {
        $("offlineSignStatus").textContent = `Error: ${err.message}`;
      } finally {
        if (mnBytes) mnBytes.fill(0);
        if (pwBytes) pwBytes.fill(0);
        if (addrnd) addrnd.fill(0);
        seedEl.value = "";
        passEl.value = "";
      }
    });

    // 3. Independent Counterfactual Deposit Address Verification (H1 + C-1 + C-2 hardened)
    $("offlineVerifyVaultBtn").addEventListener("click", async () => {
      const seedEl = $("offlineVerifyVaultSeed");
      const passEl = $("offlineVerifyVaultPass");
      const outEl = $("offlineVerifyVaultOut");
      const enc = new TextEncoder();
      let mnBytes = null;
      let pwBytes = null;
      try {
        const desc = JSON.parse($("offlineVerifyDescIn").value);
        const allowCustom = Boolean($("offlineAllowCustomToggle")?.checked);
        const verified = verifyOfflineDescriptor(desc, { allowCustomDeployment: allowCustom });
        const acctIdx = parseAccountIndex($("offlineVerifyAcctIdx")?.value ?? "0");

        let ownedIdx = -1;
        let derivedPk = null;
        if (seedEl.value.trim()) {
          const mnemonic = normalizeAndValidateMnemonic(seedEl.value);
          mnBytes = enc.encode(mnemonic);
          pwBytes = enc.encode(passEl.value.normalize("NFKD"));
          derivedPk = toHex(await withFreshSigner((s) => s.derivePublicKey(mnBytes, pwBytes, acctIdx))).toLowerCase();
          ownedIdx = verified.pqPubKeys.findIndex((k) => k.toLowerCase() === derivedPk);
          if (ownedIdx < 0) {
            throw new Error(
              `CRITICAL ATTACK DETECTED: Your 24-word PQ seed (account #${acctIdx}) derives ${derivedPk}, which is NOT in descriptor.pqPubKeys! DO NOT DEPOSIT!`
            );
          }
        }

        outEl.replaceChildren();
        appendKvRow(
          outEl,
          "",
          verified.canonical
            ? "✓ INDEPENDENTLY VERIFIED CANONICAL L1 DEPOSIT ADDRESS"
            : "⚠ VERIFIED CUSTOM (NON-CANONICAL) DEPLOYMENT — AUDIT CONTRACTS BEFORE DEPOSITING",
          { color: verified.canonical ? "#4ade80" : "#eab308", bold: true }
        );
        appendKvRow(outEl, "Verified Vault Address:", verified.vaultAddress, { code: true, color: "#4ade80" });
        appendKvRow(outEl, "Factory:", verified.factory, { code: true });
        appendKvRow(outEl, "Vault Implementation:", verified.vaultImpl, { code: true });
        appendKvRow(outEl, "Vault Index (userSalt):", `${verified.vaultIndex} (${verified.userSalt})`, { code: true });
        appendKvRow(
          outEl,
          "ECDSA Hardware Signer (match Ledger/Trezor):",
          verified.ecdsaSigner === zeroAddress ? `${zeroAddress} (NONE - Pure PQ)` : verified.ecdsaSigner,
          { code: true }
        );
        appendKvRow(outEl, "Policy:", `Threshold ${verified.threshold} | Total PQ Signers: ${verified.pqPubKeys.length}`);

        if (ownedIdx >= 0) {
          const externalCount = verified.pqPubKeys.length - 1;
          appendKvRow(outEl, "", `✓ Confirmed: Your 24-word PQ seed (account #${acctIdx}) owns PQ Key #${ownedIdx}.`, {
            color: "#4ade80",
          });
          if (externalCount > 0) {
            appendKvRow(
              outEl,
              "",
              `⚠ WARNING: ${externalCount} EXTERNAL PQ CO-SIGNER KEY(S) PRESENT — VERIFY EVERY KEY BELOW!`,
              { color: "#eab308", bold: true }
            );
          }
        } else {
          appendKvRow(outEl, "", "Seed ownership not checked (optional 24-word seed left blank).", { color: "#eab308" });
        }

        verified.pqPubKeys.forEach((pk, idx) => {
          const tag = idx === ownedIdx ? " [YOUR SEED]" : " [EXTERNAL CO-SIGNER]";
          appendKvRow(outEl, `PQ Key #${idx}:`, `${pk}${ownedIdx >= 0 ? tag : ""}`, {
            code: true,
            color: idx === ownedIdx ? "#4ade80" : null,
          });
        });
      } catch (err) {
        outEl.replaceChildren();
        appendKvRow(outEl, "", `Error: ${err.message}`, { color: "#f87171", bold: true });
      } finally {
        if (mnBytes) mnBytes.fill(0);
        if (pwBytes) pwBytes.fill(0);
        seedEl.value = "";
        passEl.value = "";
      }
    });
  });
}
