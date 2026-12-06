import QRCode from "qrcode";
import {
  createPublicClient,
  createWalletClient,
  custom,
  formatEther,
  formatUnits,
  getAddress,
  hexToBytes,
  http,
  keccak256,
  parseUnits,
  toHex,
  zeroAddress,
} from "viem";
import {
  assertDepositReady,
  assertNotHardwareWalletSeed,
  CANONICAL_L1,
  computeCounterfactualVaultAddress,
  createTransferQuorumSession,
  encodeDeployAndExecuteTransfer,
  encodeExecuteTransfer,
  estimateL1TransferGas5Sigma,
  fetchTokenDecimals,
  formatDeadlineSafe,
  generateQuantumSafeMnemonic,
  isCanonicalDeployment,
  normalizeAndValidateMnemonic,
  parseAccountIndex,
  parseConfigFromCloneRuntimeCode,
  parseNonNegativeUnits,
  parseStrictDecimals,
  PQVAULT_ABI,
  PQVAULT_FACTORY_ABI,
  toSignTypedDataV4Json,
  validateDescriptorSchema,
  validateRelayerFeeRecipient,
  verifyDescriptorOnChain,
} from "./pqvault-core.js";
import { WebSerialPQHardwareSigner } from "./pq-hw-transport.js";

/* global __PQVAULT_WORKER_SRC__ */

/**
 * Spawns a single-use isolated Web Worker for one cryptographic op and terminates it in `finally`
 * so WASM linear memory is discarded immediately after best-effort zeroization.
 */
function runEphemeralWorker(op, payload, transfers = []) {
  return new Promise((resolve, reject) => {
    const blob = new Blob([__PQVAULT_WORKER_SRC__], { type: "application/javascript" });
    const url = URL.createObjectURL(blob);
    let worker = null;
    const cleanup = () => {
      if (worker) {
        try {
          worker.terminate();
        } catch {}
        worker = null;
      }
      URL.revokeObjectURL(url);
    };
    try {
      worker = new Worker(url);
      worker.onmessage = (ev) => {
        const { ok, result, error } = ev.data;
        cleanup();
        if (ok) resolve(result);
        else reject(new Error(error));
      };
      worker.onerror = (err) => {
        cleanup();
        reject(new Error(err?.message || "Web Worker error"));
      };
      worker.postMessage({ id: 1, op, payload }, transfers);
    } catch (err) {
      cleanup();
      reject(err);
    }
  });
}

async function verifyPqSigInWorker(pkHex, digestHex, ctxStr, sigHex) {
  const enc = new TextEncoder();
  const pkBytes = hexToBytes(pkHex);
  const msgBytes = hexToBytes(digestHex);
  const ctxBytes = enc.encode(ctxStr);
  const sigBytes = hexToBytes(sigHex);
  const { valid } = await runEphemeralWorker(
    "verify",
    {
      pkBytes: pkBytes.buffer,
      messageBytes: msgBytes.buffer,
      ctxBytes: ctxBytes.buffer,
      sigBytes: sigBytes.buffer,
    },
    [pkBytes.buffer, msgBytes.buffer, ctxBytes.buffer, sigBytes.buffer]
  );
  return valid;
}

const state = {
  connectedAddress: null,
  pqHwSigner: null, // Connected WebSerialPQHardwareSigner instance
  hwBusy: false,
  chainId: 1,
  rpcUrl: "http://127.0.0.1:8545",
  activeDescriptor: null,
  activeDerivedPk: null,
  activeElapsedMs: 0,
  descriptorOnChainVerified: false,
  ephemeralMnemonic: null,
  quizIndices: [],
  frozenSession: null,
};

const $ = (id) => document.getElementById(id);

function setStatus(id, msg, kind = "info") {
  const el = $(id);
  if (!el) return;
  el.textContent = msg;
  el.className = `status status-${kind}`;
}

function getRpcClient() {
  if (window.ethereum && !$("customRpcToggle").checked) {
    return createPublicClient({ transport: custom(window.ethereum) });
  }
  return createPublicClient({ transport: http($("rpcUrlInput").value.trim() || state.rpcUrl) });
}

function clearCreateSecrets() {
  $("importMnemonicInput").value = "";
  $("passphraseInput").value = "";
  $("diceInput").value = "";
}

function clearQuizDOM() {
  state.ephemeralMnemonic = null;
  state.quizIndices = [];
  const seedEl = $("seedDisplay");
  const em = document.createElement("em");
  em.textContent = "Seed display cleared (best-effort cleanup; JS strings remain subject to browser GC).";
  seedEl.replaceChildren(em);
  $("quizInputs").replaceChildren();
}

function handleHwDisconnectedUI(reason = "") {
  state.pqHwSigner = null;
  state.hwBusy = false;
  $("pqHwBadge").textContent = "PQ HW: Disconnected";
  $("connectPqHwBtn").textContent = "Connect PQ Hardware (USB)";
  $("verifyHwAddrBtn").disabled = false;
  updateQuorumUI();
  if (reason) {
    setStatus("walletStatus", `PQ hardware signer disconnected: ${reason}`, "warn");
  }
}

async function assertWalletChainMatches(expectedChainId) {
  const chainHex = await window.ethereum.request({ method: "eth_chainId" });
  const liveChainId = parseInt(chainHex, 16);
  state.chainId = liveChainId;
  if (liveChainId !== Number(expectedChainId)) {
    throw new Error(
      `Wallet chain mismatch: your connected wallet is on chain ${liveChainId}, but this transaction targets chain ${expectedChainId}. Switch networks in your wallet first.`
    );
  }
  return liveChainId;
}

async function connectWallet() {
  try {
    if (!window.ethereum) {
      setStatus(
        "walletStatus",
        "No browser wallet detected. You can still use Pure PQ vaults, PQ Hardware Signers (USB), or custom RPC.",
        "warn"
      );
      return;
    }
    const accounts = await window.ethereum.request({ method: "eth_requestAccounts" });
    const chainHex = await window.ethereum.request({ method: "eth_chainId" });
    state.connectedAddress = getAddress(accounts[0]);
    state.chainId = parseInt(chainHex, 16);
    $("connectedAddrBadge").textContent = `${state.connectedAddress.slice(0, 6)}...${state.connectedAddress.slice(-4)} (chain ${state.chainId})`;
    if ($("simpleWalletLabel")) {
      $("simpleWalletLabel").textContent = `Connected: ${state.connectedAddress.slice(0, 6)}...${state.connectedAddress.slice(-4)} (chain ${state.chainId})`;
      $("simpleWalletLabel").style.color = "var(--ok)";
    }
    $("ecdsaInput").value = state.connectedAddress;
    // H-5: sync Withdraw Chain ID to connected wallet chain (and invalidate any stale frozen session)
    if ($("wChainId").value !== String(state.chainId)) {
      $("wChainId").value = String(state.chainId);
      invalidateFrozenSession(`Wallet connected on chain ${state.chainId} — re-freeze transfer payload.`);
    }
    setStatus(
      "walletStatus",
      `Connected EIP-1193 signer: ${state.connectedAddress} (chain ${state.chainId}). Verify physical hardware custody before depositing.`,
      "ok"
    );
  } catch (err) {
    setStatus("walletStatus", err.message, "err");
  }
}

async function connectPqHardware() {
  try {
    if (state.pqHwSigner) {
      await state.pqHwSigner.disconnect();
      handleHwDisconnectedUI();
      setStatus("walletStatus", "Disconnected PQ hardware signer.", "info");
      return;
    }
    setStatus("walletStatus", "Select your USB PQ Hardware Signer in the browser port picker...", "info");
    const hw = await WebSerialPQHardwareSigner.connect(115200, {
      onDisconnect: (reason) => handleHwDisconnectedUI(reason),
    });
    state.pqHwSigner = hw;
    $("pqHwBadge").textContent = `PQ HW: ${hw.info?.device || "Connected"}`;
    $("connectPqHwBtn").textContent = "Disconnect PQ Hardware";
    $("pqKeySourceSelect").value = "hardware";
    updateKeySourceUI();
    updateQuorumUI();
    setStatus(
      "walletStatus",
      `Connected PQ Hardware Signer (${hw.info?.device || "PQVault-HW-v1"} · ${hw.info?.scheme || "SLH-DSA-SHA2-128s"}). Private keys stay strictly on hardware.`,
      "ok"
    );
  } catch (err) {
    setStatus("walletStatus", err.message, "err");
  }
}

function updateModeUI() {
  const mode = $("modeSelect").value;
  $("ecdsaRow").style.display = mode === "1" || mode === "2" ? "block" : "none";
  if ($("simpleWalletStep")) {
    $("simpleWalletStep").style.display = mode === "1" || mode === "2" ? "block" : "none";
  }
  $("coldPubkeyRow").style.display = mode === "2" ? "block" : "none";
  $("multiPubkeysRow").style.display = mode === "3" ? "block" : "none";
  $("thresholdRow").style.display = mode === "3" ? "block" : "none";
  if ($("activeProfileSummary")) {
    const labels = {
      "1": "Default Security: Hybrid 2-of-2 (Your Wallet + 1 Quantum Key)",
      "2": "Advanced Mode 2: Hybrid 2-of-3 Recovery (Wallet + Hot PQ + Cold Backup PQ)",
      "0": "Advanced Mode 0: Pure PQ 1-of-1 (Wallet-Free SLH-DSA)",
      "3": "Advanced Mode 3: Pure PQ Multi-Sig (M-of-N)",
    };
    const keySrc = $("pqKeySourceSelect")?.value === "hardware" ? " · USB PQ Hardware Signer" : "";
    $("activeProfileSummary").textContent = (labels[mode] || labels["1"]) + keySrc;
  }
}

function updateKeySourceUI() {
  const src = $("pqKeySourceSelect").value;
  $("browserKeyRows").style.display = src === "browser" ? "block" : "none";
  $("hwKeyRows").style.display = src === "hardware" ? "block" : "none";
  updateModeUI();
}

function switchTab(tabId) {
  document.querySelectorAll(".tab-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === tabId);
  });
  document.querySelectorAll(".tab-panel").forEach((p) => {
    p.classList.toggle("active", p.id === tabId);
  });
}

async function handleGenerateVault() {
  const enc = new TextEncoder();
  try {
    const mode = $("modeSelect").value;
    const keySource = $("pqKeySourceSelect").value;
    const ecdsaSigner = mode === "1" || mode === "2" ? $("ecdsaInput").value.trim() : zeroAddress;
    if ((mode === "1" || mode === "2") && !/^0x[0-9a-fA-F]{40}$/.test(ecdsaSigner)) {
      throw new Error("Hybrid Mode requires a valid connected Hardware Wallet / ECDSA address.");
    }

    let pkHex;
    let elapsedMs = 0;
    let generatedMnemonic = null;

    if (keySource === "hardware") {
      if (!state.pqHwSigner) {
        throw new Error("Connect your PQ Hardware Signer (USB / WebSerial) first, or switch PQ Key Source to Browser.");
      }
      const acctIdx = parseAccountIndex($("hwAccountIndexInput").value || "0");
      setStatus("createStatus", `Requesting SLH-DSA-SHA2-128s public key (account #${acctIdx}) from PQ Hardware Signer...`, "info");
      state.hwBusy = true;
      updateQuorumUI();
      try {
        const t0 = performance.now();
        pkHex = await state.pqHwSigner.getPublicKey(acctIdx);
        elapsedMs = Math.round(performance.now() - t0);
      } finally {
        state.hwBusy = false;
        updateQuorumUI();
      }
    } else {
      const acctIdx = parseAccountIndex($("browserAccountIndexInput")?.value ?? "0");
      setStatus("createStatus", `Deriving SLH-DSA-SHA2-128s public key (account #${acctIdx}) in isolated Web Worker...`, "info");
      const existingInput = $("importMnemonicInput").value.trim();
      const passphrase = $("passphraseInput").value;
      const diceEntropy = $("diceInput").value;

      let mnemonic;
      if (existingInput) {
        mnemonic = normalizeAndValidateMnemonic(existingInput);
        assertNotHardwareWalletSeed(mnemonic, ecdsaSigner, passphrase);
      } else {
        mnemonic = await generateQuantumSafeMnemonic(diceEntropy);
        generatedMnemonic = mnemonic;
      }

      const mnBytes = enc.encode(mnemonic);
      const pwBytes = enc.encode(passphrase.normalize("NFKD"));
      const res = await runEphemeralWorker(
        "keygen",
        { mnemonicBytes: mnBytes.buffer, passphraseBytes: pwBytes.buffer, accountIndex: acctIdx },
        [mnBytes.buffer, pwBytes.buffer]
      );
      pkHex = toHex(res.publicKey);
      elapsedMs = res.elapsedMs;
    }

    let pqPubKeys = [pkHex];
    let threshold = 1;
    if (mode === "1") {
      threshold = 2;
    } else if (mode === "2") {
      const coldPk = $("coldPubkeyInput").value.trim();
      if (!/^0x[0-9a-fA-F]{64}$/.test(coldPk)) {
        throw new Error(
          "Mode 2 (Vault Pro 2-of-3) requires importing PK_cold_backup (32-byte 0x hex) generated on a SEPARATE/OFFLINE device to preserve anti-malware isolation."
        );
      }
      pqPubKeys = [pkHex, coldPk];
      threshold = 2;
    } else if (mode === "3") {
      const extras = $("multiPubkeysInput")
        .value.split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      pqPubKeys = [pkHex, ...extras];
      threshold = parseInt($("thresholdInput").value, 10);
    }

    const factoryAddr = $("factoryInput").value.trim() || CANONICAL_L1.factory;
    const vaultImplAddr = $("implInput").value.trim() || CANONICAL_L1.vaultImpl;
    const vaultIndexStr = ($("vaultIndexInput").value || "0").trim();
    if (!/^\d+$/.test(vaultIndexStr)) {
      throw new Error("Deterministic Vault Index (userSalt) must be a non-negative integer.");
    }
    const vaultIndex = Number(vaultIndexStr);
    if (!Number.isSafeInteger(vaultIndex)) {
      throw new Error("Deterministic Vault Index (userSalt) exceeds JS safe integer limit (9007199254740991).");
    }

    const { descriptor } = computeCounterfactualVaultAddress({
      factory: factoryAddr,
      vaultImpl: vaultImplAddr,
      ecdsaSigner,
      threshold,
      pqPubKeys,
      vaultIndex,
    });

    state.activeDescriptor = descriptor;
    state.activeDerivedPk = pkHex;
    state.activeElapsedMs = elapsedMs;
    state.descriptorOnChainVerified = false;

    // Run live on-chain verification FIRST; custom deployments FAIL CLOSED until verified!
    await runOnChainDescriptorCheck(descriptor);

    if (generatedMnemonic) {
      state.ephemeralMnemonic = generatedMnemonic;
      const words = generatedMnemonic.split(" ");
      const seedEl = $("seedDisplay");
      seedEl.replaceChildren(
        ...words.map((w, idx) => {
          const span = document.createElement("span");
          span.className = "word-pill";
          const b = document.createElement("b");
          b.textContent = `${idx + 1}.`;
          span.appendChild(b);
          span.appendChild(document.createTextNode(` ${w}`));
          return span;
        })
      );
      $("seedBackupPanel").style.display = "block";
      $("vaultResultPanel").style.display = "none";

      const picks = new Set();
      while (picks.size < 3) picks.add(Math.floor(Math.random() * 24));
      state.quizIndices = [...picks].sort((a, b) => a - b);
      $("quizPrompt").textContent = `Confirm words #${state.quizIndices.map((i) => i + 1).join(", #")} to proceed:`;
      $("quizInputs").replaceChildren(
        ...state.quizIndices.map((i) => {
          const inp = document.createElement("input");
          inp.id = `quiz_${i}`;
          inp.type = "text";
          inp.placeholder = `Word #${i + 1}`;
          inp.autocomplete = "off";
          return inp;
        })
      );
      setStatus("createStatus", `Derived SLH-DSA-SHA2-128s public key in ${elapsedMs} ms. Complete backup check below.`, "ok");
    } else {
      clearQuizDOM();
      $("seedBackupPanel").style.display = "none";
      await renderVaultResultGated();
      setStatus(
        "createStatus",
        keySource === "hardware"
          ? `Imported PQ public key directly from hardware device in ${elapsedMs} ms (seed never entered browser).`
          : `Derived SLH-DSA-SHA2-128s public key in ${elapsedMs} ms. Sensitive inputs cleared (best-effort).`,
        "ok"
      );
    }
  } catch (err) {
    setStatus("createStatus", err.message, "err");
  } finally {
    clearCreateSecrets();
  }
}

async function runOnChainDescriptorCheck(descriptor) {
  const badge = $("factoryVerifyStatus");
  try {
    const client = getRpcClient();
    await verifyDescriptorOnChain(client, descriptor);
    state.descriptorOnChainVerified = true;
    if (badge) {
      badge.textContent = `Verified on-chain: factory.VAULT_IMPLEMENTATION() == ${descriptor.vaultImpl} and computeAddress() matches ${descriptor.vaultAddress}.`;
      badge.className = "status status-ok";
    }
  } catch (err) {
    state.descriptorOnChainVerified = false;
    const isCanon = isCanonicalDeployment(descriptor);
    if (badge) {
      badge.textContent = isCanon
        ? `Offline canonical calculation (RPC check skipped: ${err.shortMessage || err.message}). Independently verify descriptor before large deposits.`
        : `DEPOSIT BLOCKED — CUSTOM DEPLOYMENT FAILED ON-CHAIN VERIFICATION: ${err.message}. Fix RPC/addresses and click 'Verify Factory & Address On-Chain' to unlock.`;
      badge.className = isCanon ? "status status-warn" : "status status-err";
    }
  }
  if ($("vaultResultPanel").style.display === "block") {
    await renderVaultResultGated();
  }
}

async function renderVaultResultGated() {
  const descriptor = state.activeDescriptor;
  if (!descriptor) return;
  $("vaultResultPanel").style.display = "block";
  $("derivedPkOut").textContent = state.activeDerivedPk || "";
  $("keygenMeta").textContent =
    `KeyGen: ${state.activeElapsedMs} ms | Threshold: ${descriptor.threshold} | PQ Keys: ${descriptor.pqPubKeys.length}`;

  // FAIL CLOSED: Custom deployments MUST NOT expose deposit address/QR/descriptor until on-chain verification succeeds!
  try {
    assertDepositReady(descriptor, state.descriptorOnChainVerified);
  } catch (err) {
    $("customBlockedBanner").style.display = "block";
    $("customBlockedBanner").textContent = err.message;
    $("depositUnlockedContent").style.display = "none";
    $("vaultAddressOut").textContent = "BLOCKED — UNVERIFIED CUSTOM FACTORY";
    $("descriptorJsonOut").value = "";
    $("vaultQrImg").removeAttribute("src");
    $("descriptorQrImg").removeAttribute("src");
    $("downloadDescBtn").disabled = true;
    $("anchorBtn").disabled = true;
    return;
  }

  $("customBlockedBanner").style.display = "none";
  $("depositUnlockedContent").style.display = "block";
  $("downloadDescBtn").disabled = false;
  $("anchorBtn").disabled = false;

  $("vaultAddressOut").textContent = descriptor.vaultAddress;
  $("descriptorJsonOut").value = JSON.stringify(descriptor, null, 2);
  $("withdrawDescriptorInput").value = JSON.stringify(descriptor, null, 2);
  $("vaultQrImg").src = await QRCode.toDataURL(descriptor.vaultAddress, { width: 180, margin: 1 });
  $("descriptorQrImg").src = await QRCode.toDataURL(JSON.stringify(descriptor), { width: 180, margin: 1 });
}

async function handleConfirmBackup() {
  if (!state.ephemeralMnemonic) return;
  const words = state.ephemeralMnemonic.split(" ");
  for (const idx of state.quizIndices) {
    const el = $(`quiz_${idx}`);
    if (el.value.trim().toLowerCase() !== words[idx]) {
      setStatus("quizStatus", `Word #${idx + 1} does not match. Please double-check your paper backup.`, "err");
      return;
    }
  }
  clearQuizDOM();
  $("seedBackupPanel").style.display = "none";
  await renderVaultResultGated();
  setStatus(
    "createStatus",
    "Backup verified and form/display cleared (best-effort cleanup).",
    "ok"
  );
}

async function handleAnchorOnChain() {
  try {
    if (!state.activeDescriptor) throw new Error("Create or load a vault descriptor first.");
    assertDepositReady(state.activeDescriptor, state.descriptorOnChainVerified);
    if (!window.ethereum) throw new Error("Connect a wallet to send the deployVault transaction.");
    const d = state.activeDescriptor;
    // UI-H1: Verify factory.VAULT_IMPLEMENTATION() and computeAddress() directly on the wallet's ACTUAL active chain!
    const walletPubClient = createPublicClient({ transport: custom(window.ethereum) });
    const factoryCode = await walletPubClient.getCode({ address: d.factory });
    if (!factoryCode || factoryCode === "0x") {
      const chainHex = await window.ethereum.request({ method: "eth_chainId" });
      throw new Error(
        `PQVaultFactory (${d.factory}) is NOT deployed on connected wallet chain ${parseInt(chainHex, 16)}. Deploy singletons first or switch networks.`
      );
    }
    await verifyDescriptorOnChain(walletPubClient, d);
    const walletClient = createWalletClient({ transport: custom(window.ethereum) });
    const [account] = await walletClient.requestAddresses();
    const hash = await walletClient.writeContract({
      chain: null, // UI-H1: viem v2 requires explicit chain: null when using custom(window.ethereum) without a static chain object
      account,
      address: d.factory,
      abi: PQVAULT_FACTORY_ABI,
      functionName: "deployVault",
      args: [d.ecdsaSigner, d.threshold, d.pqPubKeys, d.userSalt],
    });
    setStatus("createStatus", `Anchored vault config on-chain! Tx: ${hash}`, "ok");
  } catch (err) {
    setStatus("createStatus", err.message, "err");
  }
}

// -----------------------------------------------------------------------------
// Withdraw Tab — Frozen Multi-Signature Quorum Session (Modes 0, 1, 2, 3)
// -----------------------------------------------------------------------------

function invalidateFrozenSession(reason) {
  if (!state.frozenSession) return;
  state.frozenSession = null;
  $("airgapPayloadOut").value = "";
  $("txCalldataOut").value = "";
  $("quorumStatusBox").textContent =
    reason || "Transfer fields edited — click '1. Freeze Transfer Payload & Deadline' to begin collecting signatures.";
  $("quorumStatusBox").className = "status status-warn";
  $("addHwPqBtn").disabled = true;
  $("addLocalPqBtn").disabled = true;
  $("addAirgapPqBtn").disabled = true;
  $("addEcdsaBtn").disabled = true;
  $("assembleTxBtn").disabled = true;
}

function updateQuorumUI() {
  const s = state.frozenSession;
  if (!s) return;
  const st = s.getStatus();
  $("quorumStatusBox").textContent =
    `Frozen Digest: ${st.digest.slice(0, 18)}... | Chain: ${st.chainId} | Deadline: ${formatDeadlineSafe(s.transfer.deadline)} | ` +
    `Quorum: ${st.pqCount} PQ sig(s) [signers: ${st.collectedIndices.join(", ") || "none"}] + ${st.hasEcdsa ? "1 verified ECDSA" : "0 ECDSA"} = ${st.totalWeight}/${st.threshold} ` +
    (st.quorumMet ? "✓ QUORUM MET" : "(awaiting signatures)");
  $("quorumStatusBox").className = st.quorumMet ? "status status-ok" : "status status-info";

  $("addHwPqBtn").disabled = !state.pqHwSigner || state.hwBusy;
  $("addLocalPqBtn").disabled = false;
  $("addAirgapPqBtn").disabled = false;
  $("addEcdsaBtn").disabled = s.descriptor.ecdsaSigner.toLowerCase() === zeroAddress || st.hasEcdsa;
  $("assembleTxBtn").disabled = !st.quorumMet;
}

async function handleVerifyAddressOnHwDevice() {
  try {
    if (!state.activeDescriptor) throw new Error("Create a vault first.");
    if (!state.pqHwSigner) throw new Error("Connect your PQ Hardware Signer (USB / WebSerial) first.");
    const d = state.activeDescriptor;
    const acctIdx = parseAccountIndex($("hwAccountIndexInput").value || "0");
    state.hwBusy = true;
    $("verifyHwAddrBtn").disabled = true;
    updateQuorumUI();
    try {
      const ownPk = await state.pqHwSigner.getPublicKey(acctIdx);
      const otherPqPubKeys = d.pqPubKeys.filter((k) => k.toLowerCase() !== ownPk.toLowerCase());
      if (otherPqPubKeys.length === d.pqPubKeys.length) {
        throw new Error(`Connected PQ hardware key (${ownPk}) is NOT one of this vault's pqPubKeys!`);
      }
      const vaultIndex = Number(BigInt(d.userSalt));
      setStatus("createStatus", "Verifying deposit address & all PQ signers independently on PQ Hardware Signer screen...", "info");
      const hwRes = await state.pqHwSigner.verifyVaultAddressOnDevice(
        { ecdsaSigner: d.ecdsaSigner, threshold: d.threshold, otherPqPubKeys, vaultIndex },
        acctIdx
      );
      if (getAddress(hwRes.vaultAddress) !== getAddress(d.vaultAddress)) {
        throw new Error(
          `CRITICAL ADDRESS MISMATCH: Hardware device computed ${hwRes.vaultAddress}, browser displayed ${d.vaultAddress}! DO NOT DEPOSIT!`
        );
      }
      setStatus(
        "createStatus",
        `Hardware device independently confirmed deposit address ${hwRes.vaultAddress} (${hwRes.pqPubKeys?.length || d.pqPubKeys.length} PQ signer(s)). Visually match address AND every PQ key on the hardware screen before funding!`,
        "ok"
      );
    } finally {
      state.hwBusy = false;
      $("verifyHwAddrBtn").disabled = false;
      updateQuorumUI();
    }
  } catch (err) {
    setStatus("createStatus", err.message, "err");
  }
}

async function handleQuoteWithdraw() {
  try {
    const desc = validateDescriptorSchema(JSON.parse($("withdrawDescriptorInput").value));
    const client = getRpcClient();
    const code = await client.getCode({ address: desc.vaultAddress });
    const needsDeploy = !code || code === "0x";
    const nonce = needsDeploy
      ? 0n
      : await client.readContract({ address: desc.vaultAddress, abi: PQVAULT_ABI, functionName: "directNonce" });
    $("wNonce").value = nonce.toString();

    // Auto-fetch real on-chain decimals() for both transfer token and fee token (M1 + H-4 fix: NEVER swallow errors)
    const tokenAddr = $("wToken").value.trim() || zeroAddress;
    const feeTokenAddr = $("wFeeToken").value.trim() || zeroAddress;
    const warnings = [];
    try {
      $("wDecimals").value = String(await fetchTokenDecimals(client, tokenAddr));
    } catch (err) {
      $("wDecimals").value = "";
      warnings.push(`Token decimals() lookup failed (${err.shortMessage || err.message}) — enter exact decimals manually`);
    }
    try {
      $("wFeeDecimals").value = String(await fetchTokenDecimals(client, feeTokenAddr));
    } catch (err) {
      $("wFeeDecimals").value = "";
      warnings.push(`Fee token decimals() lookup failed (${err.shortMessage || err.message}) — enter exact decimals manually`);
    }

    const numPqSigs = desc.ecdsaSigner === zeroAddress ? desc.threshold : Math.max(1, desc.threshold - 1);
    const estGas = estimateL1TransferGas5Sigma({
      numPqSigs,
      numTotalPqKeys: desc.pqPubKeys.length,
      needsDeploy,
    });
    const gasPrice = await client.getGasPrice().catch(() => parseUnits("5", 9));
    const estCostWei = estGas * gasPrice;
    const warnSuffix = warnings.length > 0 ? ` | WARNING: ${warnings.join("; ")}` : "";
    $("wQuoteOut").textContent =
      `Status: ${needsDeploy ? "Counterfactual (atomic deploy on 1st spend)" : "Deployed"} | Nonce: ${nonce} | ` +
      `Decimals (token=${$("wDecimals").value || "UNSET"}, fee=${$("wFeeDecimals").value || "UNSET"}) | ` +
      `5-Sigma L1 Gas Quote: ${estGas.toLocaleString()} gas (~${formatEther(estCostWei)} ETH @ ${formatUnits(gasPrice, 9)} gwei)${warnSuffix}`;
  } catch (err) {
    $("wQuoteOut").textContent = `Quote error: ${err.message}`;
  }
}

function handleFreezeTransfer() {
  try {
    // L-5: Validate full descriptor schema & CREATE2 match before freezing
    const desc = validateDescriptorSchema(JSON.parse($("withdrawDescriptorInput").value));
    const chainStr = ($("wChainId").value || String(state.chainId)).trim();
    if (!/^\d+$/.test(chainStr)) {
      throw new Error("Chain ID must be a positive safe integer.");
    }
    const chainId = Number(chainStr);
    if (!Number.isSafeInteger(chainId) || chainId <= 0) {
      throw new Error(`Chain ID out of safe integer range (1..${Number.MAX_SAFE_INTEGER}).`);
    }

    const token = getAddress($("wToken").value.trim() || zeroAddress);
    // CORE-M4: Always lock Native ETH decimals to 18 (symmetric with feeToken === zeroAddress)
    const decimals = token === zeroAddress ? 18 : parseStrictDecimals($("wDecimals").value, "Token Decimals");
    const amount = parseNonNegativeUnits($("wAmount").value.trim() || "0", decimals, "Amount");

    const feeToken = getAddress($("wFeeToken").value.trim() || zeroAddress);
    const feeDecimals =
      feeToken === zeroAddress ? 18 : parseStrictDecimals($("wFeeDecimals").value, "Fee Token Decimals");
    const relayerFee = parseNonNegativeUnits($("wRelayerFee").value.trim() || "0", feeDecimals, "Relayer Fee");
    const feeRecipient = validateRelayerFeeRecipient({
      relayerFee,
      feeRecipient: $("wFeeRecipient").value.trim() || zeroAddress,
      allowOpenBounty: $("allowOpenBountyToggle").checked,
    });

    const deadlineMinsStr = ($("wDeadlineMins").value || "20").trim();
    if (!/^\d+$/.test(deadlineMinsStr) || BigInt(deadlineMinsStr) <= 0n) {
      throw new Error("Deadline (minutes) must be a positive integer.");
    }
    const deadline = BigInt(Math.floor(Date.now() / 1000)) + BigInt(deadlineMinsStr) * 60n;

    const nonceStr = ($("wNonce").value || "0").trim();
    if (!/^\d+$/.test(nonceStr)) {
      throw new Error("Vault Direct Nonce must be a non-negative integer.");
    }

    const transfer = {
      nonce: BigInt(nonceStr),
      deadline,
      token,
      recipient: getAddress($("wRecipient").value.trim()),
      amount,
      feeToken,
      relayerFee,
      feeRecipient,
    };

    state.frozenSession = createTransferQuorumSession({
      descriptor: desc,
      chainId,
      transfer,
      verifyPqSig: verifyPqSigInWorker,
    });

    $("airgapPayloadOut").value = JSON.stringify(state.frozenSession.exportAirGappedPayload(), null, 2);
    $("txCalldataOut").value = "";
    updateQuorumUI();
    setStatus(
      "withdrawStatus",
      `Transfer frozen (chain ${chainId}, deadline ${formatDeadlineSafe(deadline)}). Collect ${desc.threshold} required signature(s) via PQ Hardware (USB), Air-Gapped Offline Signer, Local WASM, or Ledger/Trezor.`,
      "ok"
    );
  } catch (err) {
    setStatus("withdrawStatus", err.message, "err");
  }
}

async function handleAddHwPqSig() {
  try {
    const s = state.frozenSession;
    if (!s) throw new Error("Freeze the transfer payload first.");
    if (!state.pqHwSigner) throw new Error("Connect your PQ Hardware Signer (USB / WebSerial) first.");
    const acctIdx = parseAccountIndex($("wHwAccountIndex").value || "0");
    state.hwBusy = true;
    updateQuorumUI();
    try {
      setStatus("withdrawStatus", `Confirm the transaction on your PQ Hardware Signer screen (account #${acctIdx})...`, "info");
      const hwResp = await state.pqHwSigner.signDirectTransfer(s.exportAirGappedPayload(), acctIdx);
      // Cryptographically verify hardware response against frozen digest in WASM before accepting!
      await s.addImportedAirGappedJson(hwResp);
      updateQuorumUI();
      setStatus("withdrawStatus", `Verified & added PQ Hardware Signer signature (${hwResp.publicKey.slice(0, 12)}...) to quorum!`, "ok");
    } finally {
      state.hwBusy = false;
      updateQuorumUI();
    }
  } catch (err) {
    setStatus("withdrawStatus", err.message, "err");
  }
}

async function handleAddLocalPqSig() {
  const mnEl = $("wMnemonic");
  const pwEl = $("wPassphrase");
  try {
    const s = state.frozenSession;
    if (!s) throw new Error("Freeze the transfer payload first.");
    const acctIdx = parseAccountIndex($("wLocalAccountIndex")?.value ?? "0");
    const mnemonic = normalizeAndValidateMnemonic(mnEl.value);
    const pass = pwEl.value;
    assertNotHardwareWalletSeed(mnemonic, s.descriptor.ecdsaSigner, pass);

    setStatus("withdrawStatus", `Signing frozen EIP-712 digest (account #${acctIdx}) with Pure FIPS 205 SLH-DSA-SHA2-128s in isolated Web Worker...`, "info");
    const enc = new TextEncoder();
    const mnBytes = enc.encode(mnemonic);
    const pwBytes = enc.encode(pass.normalize("NFKD"));
    const msgBytes = hexToBytes(s.digest);
    const ctxBytes = enc.encode("PQVault-v1-transfer");

    const { publicKey, signature, elapsedMs } = await runEphemeralWorker(
      "sign",
      {
        mnemonicBytes: mnBytes.buffer,
        passphraseBytes: pwBytes.buffer,
        accountIndex: acctIdx,
        messageBytes: msgBytes.buffer,
        ctxBytes: ctxBytes.buffer,
        deterministic: false,
      },
      [mnBytes.buffer, pwBytes.buffer, msgBytes.buffer, ctxBytes.buffer]
    );

    const pkHex = toHex(publicKey).toLowerCase();
    await s.addPqSignature({ publicKey: pkHex, signature: toHex(signature) });
    updateQuorumUI();
    setStatus("withdrawStatus", `Added & verified PQ signature (account #${acctIdx}, ${pkHex.slice(0, 12)}...) in ${elapsedMs} ms (best-effort cleanup).`, "ok");
  } catch (err) {
    setStatus("withdrawStatus", err.message, "err");
  } finally {
    mnEl.value = "";
    pwEl.value = "";
  }
}

async function handleAddAirGappedSig() {
  const inEl = $("airgapSigInput");
  try {
    const s = state.frozenSession;
    if (!s) throw new Error("Freeze the transfer payload first before importing an air-gapped signature.");
    setStatus("withdrawStatus", "Verifying imported air-gapped SLH-DSA-SHA2-128s signature against frozen digest in WASM...", "info");
    await s.addImportedAirGappedJson(inEl.value.trim());
    inEl.value = "";
    updateQuorumUI();
    setStatus("withdrawStatus", "Imported air-gapped PQ signature cryptographically verified and added to quorum!", "ok");
  } catch (err) {
    setStatus("withdrawStatus", err.message, "err");
  }
}

async function handleAddEcdsaSig() {
  try {
    const s = state.frozenSession;
    if (!s) throw new Error("Freeze the transfer payload first.");
    if (!window.ethereum) throw new Error("Connect your hardware/browser wallet to sign EIP-712 DirectTransfer.");
    // H-5: Verify wallet active chainId matches frozen payload chainId before signing!
    await assertWalletChainMatches(s.chainId);
    setStatus("withdrawStatus", "Check your Ledger/Trezor screen to clear-sign the frozen DirectTransfer...", "info");
    const sig = await window.ethereum.request({
      method: "eth_signTypedData_v4",
      params: [s.descriptor.ecdsaSigner, toSignTypedDataV4Json(s.typedData)],
    });
    // Recovers & verifies low-s + exact signer match against frozen digest before counting toward quorum!
    await s.setEcdsaSignature(sig);
    updateQuorumUI();
    setStatus("withdrawStatus", "Hardware/ECDSA EIP-712 signature recovered, verified, and added to quorum!", "ok");
  } catch (err) {
    setStatus("withdrawStatus", err.message, "err");
  }
}

async function handleAssembleAndBroadcast() {
  try {
    const s = state.frozenSession;
    if (!s) throw new Error("Freeze and sign the transfer payload first.");
    const auth = s.buildAuth();

    // H-6: Recovered on-chain descriptors are ALREADY deployed (userSalt is unknown); never fallback to deployAndExecuteTransfer on RPC failure!
    let needsDeploy = false;
    if (s.descriptor.deployed === true) {
      needsDeploy = false;
    } else {
      try {
        const client = getRpcClient();
        const code = await client.getCode({ address: s.descriptor.vaultAddress });
        needsDeploy = !code || code === "0x";
      } catch (err) {
        throw new Error(
          `Cannot determine whether vault ${s.descriptor.vaultAddress} is already deployed because RPC getCode failed (${err.shortMessage || err.message}). ` +
            `Fix your RPC connection (or uncheck 'Use Custom JSON-RPC URL' on the Recover tab to use your wallet provider) and try again.`
        );
      }
      if (needsDeploy && !s.descriptor.userSalt) {
        throw new Error("Vault is not deployed on-chain, but descriptor is missing userSalt required for atomic deployment.");
      }
    }

    const to = needsDeploy ? s.descriptor.factory : s.descriptor.vaultAddress;
    const data = needsDeploy
      ? encodeDeployAndExecuteTransfer({ descriptor: s.descriptor, transfer: s.transfer, auth })
      : encodeExecuteTransfer({ transfer: s.transfer, auth });

    $("txCalldataOut").value = JSON.stringify(
      { to, data, chainId: s.chainId, needsDeploy, digest: s.digest, deadline: s.transfer.deadline.toString(), quorum: s.getStatus() },
      null,
      2
    );

    if (window.ethereum && $("broadcastToggle").checked) {
      // H-5: Verify wallet active chainId matches frozen payload chainId before broadcasting!
      await assertWalletChainMatches(s.chainId);
      const [sender] = await window.ethereum.request({ method: "eth_requestAccounts" });
      const txHash = await window.ethereum.request({
        method: "eth_sendTransaction",
        params: [{ from: sender, to, data }],
      });
      setStatus("withdrawStatus", `Broadcasted to chain ${s.chainId}! Tx hash: ${txHash}`, "ok");
    } else {
      setStatus("withdrawStatus", `Quorum satisfied & transaction calldata assembled below (${needsDeploy ? "atomic deploy + execute" : "direct execute"}).`, "ok");
    }
  } catch (err) {
    setStatus("withdrawStatus", err.message, "err");
  }
}

async function handleRecoverFromChain() {
  try {
    const addr = getAddress($("recoverAddrInput").value.trim());
    const expectedImpl = getAddress($("recoverExpectedImpl").value.trim() || CANONICAL_L1.vaultImpl);
    const client = getRpcClient();
    const code = await client.getCode({ address: addr });
    if (!code || code === "0x") {
      throw new Error("Vault is counterfactual (not deployed on-chain yet). Use your non-secret Vault Descriptor JSON to recover.");
    }
    const cfg = parseConfigFromCloneRuntimeCode(code, expectedImpl);
    const implCode = await client.getCode({ address: cfg.vaultImpl });
    if (!implCode || implCode === "0x") {
      throw new Error(`Embedded implementation ${cfg.vaultImpl} has no deployed bytecode on this chain!`);
    }
    // H-6: Authenticate implementation runtime bytecode hash against canonical audited PQVault!
    const implCodeHash = keccak256(implCode);
    const isCanonicalImplAddr = cfg.vaultImpl.toLowerCase() === CANONICAL_L1.vaultImpl.toLowerCase();
    const isCanonicalCodeHash = implCodeHash.toLowerCase() === CANONICAL_L1.vaultImplRuntimeCodeHash.toLowerCase();
    if (isCanonicalImplAddr && !isCanonicalCodeHash) {
      throw new Error(
        `CRITICAL BYTECODE MISMATCH: Address ${cfg.vaultImpl} runtime codehash ${implCodeHash} does NOT match canonical audited PQVault (${CANONICAL_L1.vaultImplRuntimeCodeHash})!`
      );
    }

    const nonce = await client.readContract({ address: addr, abi: PQVAULT_ABI, functionName: "directNonce" });
    const balance = await client.getBalance({ address: addr });
    const recovered = {
      version: 1,
      deployed: true,
      factory: isCanonicalImplAddr ? CANONICAL_L1.factory : null,
      vaultImpl: cfg.vaultImpl,
      vaultImplCodeHash: implCodeHash,
      vaultAddress: addr,
      ecdsaSigner: cfg.ecdsaSigner,
      threshold: cfg.threshold,
      pqPubKeys: cfg.pqPubKeys,
      userSalt: null, // Unknown for already-deployed vaults recovered from bytecode; direct executeTransfer never needs userSalt
      onChainNonce: nonce.toString(),
      ethBalance: formatEther(balance),
    };
    $("recoverOut").value = JSON.stringify(recovered, null, 2);
    $("withdrawDescriptorInput").value = JSON.stringify(recovered, null, 2);
    setStatus(
      "recoverStatus",
      isCanonicalCodeHash
        ? `Authenticated canonical PQVault clone & audited implementation bytecode (${cfg.vaultImpl})! Balance: ${recovered.ethBalance} ETH, Nonce: ${nonce}.`
        : `WARNING: Custom non-canonical implementation bytecode (${implCodeHash}) at ${cfg.vaultImpl}. Balance: ${recovered.ethBalance} ETH, Nonce: ${nonce}. Verify implementation audit before signing!`,
      isCanonicalCodeHash ? "ok" : "warn"
    );
  } catch (err) {
    setStatus("recoverStatus", err.message, "err");
  }
}

window.addEventListener("DOMContentLoaded", () => {
  // L-3: Clickjacking defense (GitHub Pages cannot send X-Frame-Options / frame-ancestors HTTP headers)
  if (window.top !== window.self) {
    setStatus(
      "walletStatus",
      "SECURITY WARNING: PQVault is loaded inside an iframe! Never enter seeds or sign transactions in an embedded frame — open vault.html directly in a top-level tab.",
      "err"
    );
  }
  $("factoryInput").value = CANONICAL_L1.factory;
  $("implInput").value = CANONICAL_L1.vaultImpl;
  $("recoverExpectedImpl").value = CANONICAL_L1.vaultImpl;

  // H-4: Use injected browser wallet RPC by default whenever window.ethereum is available (never silently target 127.0.0.1:8545!)
  if (window.ethereum) {
    $("customRpcToggle").checked = false;
    // H-5: Track live wallet network switches automatically
    window.ethereum.on?.("chainChanged", (chainHex) => {
      const nextChain = parseInt(chainHex, 16);
      if (!Number.isNaN(nextChain)) {
        state.chainId = nextChain;
        if (state.connectedAddress) {
          $("connectedAddrBadge").textContent = `${state.connectedAddress.slice(0, 6)}...${state.connectedAddress.slice(-4)} (chain ${state.chainId})`;
        }
        $("wChainId").value = String(nextChain);
        invalidateFrozenSession(`Wallet switched to chain ${nextChain} — re-freeze transfer payload.`);
      }
    });
  }

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  $("connectWalletBtn").addEventListener("click", connectWallet);
  $("simpleConnectBtn")?.addEventListener("click", connectWallet);
  $("openAdvCreateLink")?.addEventListener("click", () => switchTab("tabAdvanced"));
  $("openAdvWithdrawLink")?.addEventListener("click", () => switchTab("tabAdvanced"));
  $("copyVaultAddrBtn")?.addEventListener("click", async () => {
    const addr = $("vaultAddressOut").textContent.trim();
    if (!addr || !addr.startsWith("0x")) return;
    try {
      await navigator.clipboard.writeText(addr);
      $("copyVaultAddrBtn").textContent = "Copied ✓";
      setTimeout(() => ($("copyVaultAddrBtn").textContent = "Copy Vault Address"), 1200);
    } catch {}
  });
  $("uploadDescBtn")?.addEventListener("click", () => $("uploadDescFile")?.click());
  $("uploadDescFile")?.addEventListener("change", async (ev) => {
    const file = ev.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      validateDescriptorSchema(JSON.parse(text));
      $("withdrawDescriptorInput").value = text;
      invalidateFrozenSession("Vault backup file loaded — check balance or lock transfer details.");
      setStatus("withdrawStatus", `Loaded vault backup file: ${file.name}`, "ok");
    } catch (err) {
      setStatus("withdrawStatus", `Invalid vault backup file: ${err.message}`, "err");
    } finally {
      ev.target.value = "";
    }
  });
  $("wAssetMode")?.addEventListener("change", () => {
    const isErc20 = $("wAssetMode").value === "erc20";
    $("wCustomTokenRow").style.display = isErc20 ? "grid" : "none";
    if (!isErc20) {
      $("wToken").value = "";
      $("wDecimals").value = "18";
    } else {
      $("wDecimals").value = "";
    }
    invalidateFrozenSession();
  });
  $("connectPqHwBtn").addEventListener("click", connectPqHardware);
  $("modeSelect").addEventListener("change", updateModeUI);
  $("pqKeySourceSelect").addEventListener("change", updateKeySourceUI);
  $("generateVaultBtn").addEventListener("click", handleGenerateVault);
  $("confirmBackupBtn").addEventListener("click", handleConfirmBackup);
  $("anchorBtn").addEventListener("click", handleAnchorOnChain);
  $("verifyFactoryBtn").addEventListener("click", () => {
    if (state.activeDescriptor) runOnChainDescriptorCheck(state.activeDescriptor);
  });
  $("verifyHwAddrBtn").addEventListener("click", handleVerifyAddressOnHwDevice);

  // H-4: Clear stale decimals immediately whenever token OR feeToken address changes
  $("wToken").addEventListener("input", () => {
    const v = $("wToken").value.trim();
    if (!v || v.toLowerCase() === zeroAddress) $("wDecimals").value = "18";
    else $("wDecimals").value = "";
  });
  $("wFeeToken").addEventListener("input", () => {
    const v = $("wFeeToken").value.trim();
    if (!v || v.toLowerCase() === zeroAddress) $("wFeeDecimals").value = "18";
    else $("wFeeDecimals").value = "";
  });

  $("downloadDescBtn").addEventListener("click", () => {
    if (!state.activeDescriptor) return;
    assertDepositReady(state.activeDescriptor, state.descriptorOnChainVerified);
    const blob = new Blob([JSON.stringify(state.activeDescriptor, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `pqvault-descriptor-${state.activeDescriptor.vaultAddress.slice(0, 10)}.json`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  [
    "withdrawDescriptorInput",
    "wChainId",
    "wNonce",
    "wDeadlineMins",
    "wToken",
    "wDecimals",
    "wAmount",
    "wRecipient",
    "wFeeToken",
    "wFeeDecimals",
    "wRelayerFee",
    "wFeeRecipient",
    "allowOpenBountyToggle",
  ].forEach((id) => {
    $(id).addEventListener("input", () => invalidateFrozenSession());
  });

  $("quoteBtn").addEventListener("click", handleQuoteWithdraw);
  $("freezeTransferBtn").addEventListener("click", handleFreezeTransfer);
  $("addHwPqBtn").addEventListener("click", handleAddHwPqSig);
  $("addLocalPqBtn").addEventListener("click", handleAddLocalPqSig);
  $("addAirgapPqBtn").addEventListener("click", handleAddAirGappedSig);
  $("addEcdsaBtn").addEventListener("click", handleAddEcdsaSig);
  $("assembleTxBtn").addEventListener("click", handleAssembleAndBroadcast);
  $("recoverChainBtn").addEventListener("click", handleRecoverFromChain);

  updateModeUI();
  updateKeySourceUI();
});
