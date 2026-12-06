/**
 * PQVault-HW-v1: Zero-Trust Post-Quantum Hardware Signer Transport (WebSerial / USB).
 *
 * SECURITY BOUNDARY: The connected device MUST be a physically separate hardware signer
 * (e.g. Raspberry Pi Zero/4/5 USB-gadget or dedicated MCU) with its own display/confirmation.
 *
 * Security Invariants (M-1 hardened):
 *   - Browser NEVER sends a trusted digest; sends ONLY raw canonical `DirectTransfer` fields.
 *   - Supports `COMPUTE_VAULT_ADDRESS` so the hardware device independently computes and displays
 *     the counterfactual deposit address & all PQ signers before any deposit (H1 / C-3).
 *   - Serializes all requests via an internal promise mutex with monotonic request ID correlation.
 *   - Enforces a 64 KiB line buffer ceiling, persistent UTF-8 stream TextDecoder, real read timeouts,
 *     and automatic disconnect/state reset on timeout or stream error (no zombie connected state).
 */

export const HW_PROTOCOL = "PQVault-HW-v1";
export const MAX_HW_BUFFER_CHARS = 65_536;

export function isWebSerialSupported() {
  return typeof navigator !== "undefined" && "serial" in navigator;
}

/** Races a reader.read() promise against a real timer so stalled hardware reads always time out. */
export async function readWithTimeout(reader, remainingMs) {
  if (remainingMs <= 0) {
    throw new Error("Timed out waiting for PQ hardware signer.");
  }
  let timerId = null;
  try {
    return await Promise.race([
      reader.read(),
      new Promise((_, reject) => {
        timerId = setTimeout(() => {
          reject(new Error("Timed out waiting for PQ hardware signer confirmation."));
        }, remainingMs);
      }),
    ]);
  } catch (err) {
    if (err.message.includes("Timed out")) {
      try {
        await reader.cancel();
      } catch {}
    }
    throw err;
  } finally {
    if (timerId !== null) clearTimeout(timerId);
  }
}

export class WebSerialPQHardwareSigner {
  constructor(port, { onDisconnect = null } = {}) {
    this.port = port;
    this.reader = null;
    this.writer = null;
    this.buffer = "";
    this.info = null;
    this.connected = true;
    this.onDisconnect = onDisconnect;
    this._encoder = new TextEncoder();
    this._decoder = new TextDecoder();
    this._nextId = 1;
    this._queue = Promise.resolve();
    this._serialDisconnectHandler = null;
    if (port && isWebSerialSupported() && typeof navigator.serial.addEventListener === "function") {
      this._serialDisconnectHandler = (ev) => {
        if (!ev.target || ev.target === this.port) {
          this.disconnect("USB hardware device unplugged");
        }
      };
      navigator.serial.addEventListener("disconnect", this._serialDisconnectHandler);
    }
  }

  static async connect(baudRate = 115200, { onDisconnect = null } = {}) {
    if (!isWebSerialSupported()) {
      throw new Error(
        "WebSerial is not available in this browser (requires Chromium/Chrome/Edge over HTTPS or localhost). Use Air-Gapped QR/JSON mode or a Chromium browser for USB PQ hardware signing."
      );
    }
    const port = await navigator.serial.requestPort();
    await port.open({ baudRate });
    const hw = new WebSerialPQHardwareSigner(port, { onDisconnect });
    try {
      hw.writer = port.writable.getWriter();
      hw.reader = port.readable.getReader();
      hw.info = await hw.getInfo();
      return hw;
    } catch (err) {
      await hw.disconnect("Initial handshake failed");
      throw err;
    }
  }

  _sendAndRecv(reqObj, timeoutMs = 120_000) {
    const run = async () => {
      if (!this.connected || !this.writer || !this.reader) {
        throw new Error("PQ hardware signer is disconnected. Reconnect USB device.");
      }
      const id = this._nextId++;
      const line = JSON.stringify({ id, protocol: HW_PROTOCOL, ...reqObj }) + "\n";
      try {
        await this.writer.write(this._encoder.encode(line));

        const deadline = Date.now() + timeoutMs;
        while (true) {
          const nlIdx = this.buffer.indexOf("\n");
          if (nlIdx >= 0) {
            const rawLine = this.buffer.slice(0, nlIdx).trim();
            this.buffer = this.buffer.slice(nlIdx + 1);
            if (!rawLine) continue;
            const resp = JSON.parse(rawLine);
            if (!resp || typeof resp !== "object") {
              throw new TypeError("Hardware signer returned non-object JSON frame.");
            }
            if (resp.ok === true) {
              if (resp.id !== id) {
                throw new Error(`Hardware signer protocol desync (expected id ${id}, got ${resp.id}).`);
              }
              return resp;
            }
            if (resp.id !== undefined && resp.id !== id) {
              throw new Error(`Hardware signer protocol desync (expected id ${id}, got ${resp.id}).`);
            }
            const appErr = new Error(resp.error || "Hardware signer rejected request.");
            appErr._pqHwAppRejection = true;
            throw appErr;
          }
          const { value, done } = await readWithTimeout(this.reader, deadline - Date.now());
          if (done) {
            throw new Error("PQ hardware signer disconnected.");
          }
          this.buffer += this._decoder.decode(value, { stream: true });
          if (this.buffer.length > MAX_HW_BUFFER_CHARS) {
            throw new Error("PQ hardware signer response exceeded 64 KiB buffer limit.");
          }
        }
      } catch (err) {
        // Disconnect cleanly on ANY non-application error (timeout, USB unplug DOMException, SyntaxError, desync, overflow, write error)
        if (!err?._pqHwAppRejection) {
          await this.disconnect(err?.message || "Hardware transport fault");
        }
        throw err;
      }
    };

    const next = this._queue.then(run, run);
    this._queue = next.catch(() => {});
    return next;
  }

  async getInfo() {
    return this._sendAndRecv({ cmd: "GET_INFO" }, 10_000);
  }

  async getPublicKey(accountIndex = 0) {
    if (!Number.isInteger(accountIndex) || accountIndex < 0 || accountIndex > 0xffffffff) {
      throw new Error(`Invalid hardware account index: ${accountIndex}`);
    }
    const resp = await this._sendAndRecv({ cmd: "GET_PUBKEY", accountIndex }, 15_000);
    if (!/^0x[0-9a-fA-F]{64}$/.test(resp.publicKey)) {
      throw new Error("Hardware signer returned invalid 32-byte PQ public key.");
    }
    return resp.publicKey.toLowerCase();
  }

  /**
   * Asks the independent PQ hardware device to compute & display the counterfactual deposit address
   * using its own hardware PQ key + the supplied policy parameters (H1 / C-3 mitigation).
   */
  async verifyVaultAddressOnDevice({ ecdsaSigner, threshold, otherPqPubKeys = [], vaultIndex = 0 }, accountIndex = 0) {
    if (!Number.isInteger(accountIndex) || accountIndex < 0 || accountIndex > 0xffffffff) {
      throw new Error(`Invalid hardware account index: ${accountIndex}`);
    }
    return this._sendAndRecv(
      {
        cmd: "COMPUTE_VAULT_ADDRESS",
        accountIndex,
        vaultParams: {
          ecdsaSigner,
          threshold,
          otherPqPubKeys,
          vaultIndex,
        },
      },
      30_000
    );
  }

  async signDirectTransfer(rawDirectTransferPayload, accountIndex = 0) {
    if (!Number.isInteger(accountIndex) || accountIndex < 0 || accountIndex > 0xffffffff) {
      throw new Error(`Invalid hardware account index: ${accountIndex}`);
    }
    if (rawDirectTransferPayload.protocol !== "PQVault-v1-DirectTransfer") {
      throw new Error("Hardware signer requires raw PQVault-v1-DirectTransfer payload.");
    }
    const resp = await this._sendAndRecv(
      {
        cmd: "SIGN_DIRECT_TRANSFER",
        accountIndex,
        payload: rawDirectTransferPayload,
      },
      180_000
    );
    return {
      protocol: "PQVault-v1-Signature",
      context: resp.context,
      digest: resp.digest,
      publicKey: resp.publicKey,
      signature: resp.signature,
    };
  }

  async disconnect(reason = "") {
    const wasConnected = this.connected;
    this.connected = false;
    this.buffer = "";
    if (this._serialDisconnectHandler && isWebSerialSupported() && typeof navigator.serial.removeEventListener === "function") {
      try {
        navigator.serial.removeEventListener("disconnect", this._serialDisconnectHandler);
      } catch {}
      this._serialDisconnectHandler = null;
    }
    try {
      if (this.reader) {
        try {
          await this.reader.cancel();
        } catch {}
        try {
          this.reader.releaseLock();
        } catch {}
        this.reader = null;
      }
      if (this.writer) {
        try {
          this.writer.releaseLock();
        } catch {}
        this.writer = null;
      }
      if (this.port) {
        try {
          await this.port.close();
        } catch {}
        this.port = null;
      }
    } catch {}
    if (wasConnected && typeof this.onDisconnect === "function") {
      try {
        this.onDisconnect(reason);
      } catch {}
    }
  }
}
