/**
 * Zero-glue WebAssembly bridge to `pqvault_wasm_signer.wasm`.
 * Allocates all secret buffers inside WASM linear memory and invokes `pq_dealloc_zeroize`
 * inside `finally` blocks so mnemonics, seeds, and SLH-DSA secret keys are wiped immediately.
 */

export const SLH_SIG_LEN = 7856;
export const SLH_PK_LEN = 32;
export const SLH_SK_LEN = 64;

export function base64ToUint8Array(b64) {
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(b64, "base64"));
  }
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export class PQWasmSigner {
  constructor(instance) {
    this.exports = instance.exports;
  }

  static async fromBytes(wasmBytes) {
    const { instance } = await WebAssembly.instantiate(wasmBytes, {});
    return new PQWasmSigner(instance);
  }

  static async fromBase64(wasmBase64) {
    return PQWasmSigner.fromBytes(base64ToUint8Array(wasmBase64));
  }

  _mem() {
    return new Uint8Array(this.exports.memory.buffer);
  }

  _allocCopy(bytes) {
    const ptr = this.exports.pq_alloc(bytes.length || 1);
    if (bytes.length > 0) {
      this._mem().set(bytes, ptr);
    }
    return ptr;
  }

  _freeZero(ptr, len) {
    if (ptr) this.exports.pq_dealloc_zeroize(ptr, len || 1);
  }

  /**
   * Derives ONLY the 32-byte SLH-DSA-SHA2-128s public key from a normalized 24-word mnemonic.
   * Secret seed and SK are zeroized inside WASM before returning.
   */
  derivePublicKey(mnemonicBytes, passphraseBytes = new Uint8Array(0), accountIndex = 0) {
    if (!Number.isInteger(accountIndex) || accountIndex < 0 || accountIndex > 0xffffffff) {
      throw new Error(`Invalid accountIndex: ${accountIndex} (must be uint32).`);
    }
    let mnPtr = 0;
    let pwPtr = 0;
    let seedPtr = 0;
    let skPtr = 0;
    let pkPtr = 0;
    try {
      mnPtr = this._allocCopy(mnemonicBytes);
      pwPtr = this._allocCopy(passphraseBytes);
      seedPtr = this.exports.pq_alloc(64);
      skPtr = this.exports.pq_alloc(SLH_SK_LEN);
      pkPtr = this.exports.pq_alloc(SLH_PK_LEN);
      this.exports.pq_bip39_to_seed(mnPtr, mnemonicBytes.length, pwPtr, passphraseBytes.length, seedPtr);
      this.exports.pq_keygen_from_seed(seedPtr, accountIndex >>> 0, skPtr, pkPtr);
      return new Uint8Array(this._mem().slice(pkPtr, pkPtr + SLH_PK_LEN));
    } finally {
      this._freeZero(mnPtr, mnemonicBytes.length);
      this._freeZero(pwPtr, passphraseBytes.length);
      this._freeZero(seedPtr, 64);
      this._freeZero(skPtr, SLH_SK_LEN);
      this._freeZero(pkPtr, SLH_PK_LEN);
    }
  }

  /**
   * Derives keypair inside WASM, produces a Pure FIPS 205 hedged SLH-DSA-SHA2-128s signature,
   * self-verifies it, and zeroizes all secret memory before returning `{ publicKey, signature }`.
   */
  signFromMnemonic({
    mnemonicBytes,
    passphraseBytes = new Uint8Array(0),
    accountIndex = 0,
    messageBytes,
    ctxBytes,
    addrndBytes = null, // 16-byte CSPRNG for FIPS 205 hedged signing
  }) {
    if (!Number.isInteger(accountIndex) || accountIndex < 0 || accountIndex > 0xffffffff) {
      throw new Error(`Invalid accountIndex: ${accountIndex} (must be uint32).`);
    }
    if (addrndBytes !== null && (!(addrndBytes instanceof Uint8Array) || addrndBytes.length !== 16)) {
      throw new Error("addrndBytes must be null or a 16-byte Uint8Array.");
    }
    let mnPtr = 0;
    let pwPtr = 0;
    let seedPtr = 0;
    let skPtr = 0;
    let pkPtr = 0;
    let msgPtr = 0;
    let ctxPtr = 0;
    let rndPtr = 0;
    let sigPtr = 0;
    try {
      mnPtr = this._allocCopy(mnemonicBytes);
      pwPtr = this._allocCopy(passphraseBytes);
      seedPtr = this.exports.pq_alloc(64);
      skPtr = this.exports.pq_alloc(SLH_SK_LEN);
      pkPtr = this.exports.pq_alloc(SLH_PK_LEN);
      msgPtr = this._allocCopy(messageBytes);
      ctxPtr = this._allocCopy(ctxBytes);
      rndPtr = addrndBytes ? this._allocCopy(addrndBytes) : 0;
      sigPtr = this.exports.pq_alloc(SLH_SIG_LEN);
      this.exports.pq_bip39_to_seed(mnPtr, mnemonicBytes.length, pwPtr, passphraseBytes.length, seedPtr);
      this.exports.pq_keygen_from_seed(seedPtr, accountIndex >>> 0, skPtr, pkPtr);
      const ok = this.exports.pq_sign_pure(
        skPtr,
        msgPtr,
        messageBytes.length,
        ctxPtr,
        ctxBytes.length,
        rndPtr,
        sigPtr
      );
      if (ok !== 1) throw new Error("WASM SLH-DSA signing failed.");
      const verified = this.exports.pq_verify_pure(
        pkPtr,
        msgPtr,
        messageBytes.length,
        ctxPtr,
        ctxBytes.length,
        sigPtr,
        SLH_SIG_LEN
      );
      if (verified !== 1) throw new Error("WASM self-verification failed.");

      const publicKey = new Uint8Array(this._mem().slice(pkPtr, pkPtr + SLH_PK_LEN));
      const signature = new Uint8Array(this._mem().slice(sigPtr, sigPtr + SLH_SIG_LEN));
      return { publicKey, signature };
    } finally {
      this._freeZero(mnPtr, mnemonicBytes.length);
      this._freeZero(pwPtr, passphraseBytes.length);
      this._freeZero(seedPtr, 64);
      this._freeZero(skPtr, SLH_SK_LEN);
      this._freeZero(pkPtr, SLH_PK_LEN);
      this._freeZero(msgPtr, messageBytes.length);
      this._freeZero(ctxPtr, ctxBytes.length);
      if (rndPtr) this._freeZero(rndPtr, 16);
      this._freeZero(sigPtr, SLH_SIG_LEN);
    }
  }

  verify(pkBytes, messageBytes, ctxBytes, sigBytes) {
    if (!(pkBytes instanceof Uint8Array) || pkBytes.length !== SLH_PK_LEN) {
      throw new Error(`pkBytes must be a ${SLH_PK_LEN}-byte Uint8Array.`);
    }
    const pkPtr = this._allocCopy(pkBytes);
    const msgPtr = this._allocCopy(messageBytes);
    const ctxPtr = this._allocCopy(ctxBytes);
    const sigPtr = this._allocCopy(sigBytes);
    try {
      return (
        this.exports.pq_verify_pure(
          pkPtr,
          msgPtr,
          messageBytes.length,
          ctxPtr,
          ctxBytes.length,
          sigPtr,
          sigBytes.length
        ) === 1
      );
    } finally {
      this._freeZero(pkPtr, pkBytes.length);
      this._freeZero(msgPtr, messageBytes.length);
      this._freeZero(ctxPtr, ctxBytes.length);
      this._freeZero(sigPtr, sigBytes.length);
    }
  }
}
