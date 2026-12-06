import { PQWasmSigner } from "./wasm-bridge.js";

// Injected at build time by build.mjs as base64 string of pqvault_wasm_signer.wasm
/* global __PQVAULT_WASM_B64__ */

let signerPromise = null;
function getSigner() {
  if (!signerPromise) {
    signerPromise = PQWasmSigner.fromBase64(__PQVAULT_WASM_B64__);
  }
  return signerPromise;
}

self.onmessage = async (event) => {
  const { id, op, payload } = event.data;
  try {
    const signer = await getSigner();
    if (op === "keygen") {
      const t0 = performance.now();
      const mnBytes = new Uint8Array(payload.mnemonicBytes);
      const pwBytes = new Uint8Array(payload.passphraseBytes || []);
      try {
        const publicKey = signer.derivePublicKey(mnBytes, pwBytes, payload.accountIndex || 0);
        self.postMessage(
          { id, ok: true, result: { publicKey, elapsedMs: Math.round(performance.now() - t0) } },
          [publicKey.buffer]
        );
      } finally {
        mnBytes.fill(0);
        pwBytes.fill(0);
      }
      return;
    }

    if (op === "sign") {
      const t0 = performance.now();
      const mnBytes = new Uint8Array(payload.mnemonicBytes);
      const pwBytes = new Uint8Array(payload.passphraseBytes || []);
      const msgBytes = new Uint8Array(payload.messageBytes);
      const ctxBytes = new Uint8Array(payload.ctxBytes);
      const addrnd = new Uint8Array(16);
      if (payload.deterministic) {
        // Explicit deterministic fallback ONLY when requested on entropy-starved offline devices
      } else {
        self.crypto.getRandomValues(addrnd);
      }
      try {
        const { publicKey, signature } = signer.signFromMnemonic({
          mnemonicBytes: mnBytes,
          passphraseBytes: pwBytes,
          accountIndex: payload.accountIndex || 0,
          messageBytes: msgBytes,
          ctxBytes,
          addrndBytes: payload.deterministic ? null : addrnd,
        });
        self.postMessage(
          { id, ok: true, result: { publicKey, signature, elapsedMs: Math.round(performance.now() - t0) } },
          [publicKey.buffer, signature.buffer]
        );
      } finally {
        mnBytes.fill(0);
        pwBytes.fill(0);
        addrnd.fill(0);
      }
      return;
    }

    if (op === "verify") {
      const pkBytes = new Uint8Array(payload.pkBytes);
      const msgBytes = new Uint8Array(payload.messageBytes);
      const ctxBytes = new Uint8Array(payload.ctxBytes);
      const sigBytes = new Uint8Array(payload.sigBytes);
      const valid = signer.verify(pkBytes, msgBytes, ctxBytes, sigBytes);
      self.postMessage({ id, ok: true, result: { valid } });
      return;
    }

    throw new Error(`Unknown worker op: ${op}`);
  } catch (err) {
    self.postMessage({ id, ok: false, error: err?.message || String(err) });
  }
};
