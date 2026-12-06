import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import zlib from "node:zlib";
import * as esbuild from "esbuild";

const APP_DIR = path.resolve(import.meta.dirname);
const WASM_PATH = path.resolve(APP_DIR, "../wasm-signer/target/wasm32-unknown-unknown/release/pqvault_wasm_signer.wasm");
const DIST_DIR = path.resolve(APP_DIR, "dist");

fs.mkdirSync(DIST_DIR, { recursive: true });
const wasmBytes = fs.readFileSync(WASM_PATH);
const wasmB64 = wasmBytes.toString("base64");
const wasmSha256 = crypto.createHash("sha256").update(wasmBytes).digest("hex");

// Deterministic zero-dependency ZIP builder (DEFLATE, fixed DOS timestamp 2026-01-01 00:00:00)
// Guarantees identical byte-for-byte pqvault-offline.zip in local & CI builds and ALWAYS downloads in every browser.
function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
  }
  return (c ^ 0xffffffff) >>> 0;
}

function buildDeterministicZip(entries) {
  const dosTime = 0x0000;
  const dosDate = ((2026 - 1980) << 9) | (1 << 5) | 1;
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const { name, data } of entries) {
    const nameBuf = Buffer.from(name, "utf8");
    const rawBuf = Buffer.isBuffer(data) ? data : Buffer.from(data, "utf8");
    const compBuf = zlib.deflateRawSync(rawBuf, { level: 9 });
    const crc = crc32(rawBuf);

    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(0, 6);
    lh.writeUInt16LE(8, 8); // deflate
    lh.writeUInt16LE(dosTime, 10);
    lh.writeUInt16LE(dosDate, 12);
    lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(compBuf.length, 18);
    lh.writeUInt32LE(rawBuf.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26);
    lh.writeUInt16LE(0, 28);
    localParts.push(lh, nameBuf, compBuf);

    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(20, 4);
    ch.writeUInt16LE(20, 6);
    ch.writeUInt16LE(0, 8);
    ch.writeUInt16LE(8, 10);
    ch.writeUInt16LE(dosTime, 12);
    ch.writeUInt16LE(dosDate, 14);
    ch.writeUInt32LE(crc, 16);
    ch.writeUInt32LE(compBuf.length, 20);
    ch.writeUInt32LE(rawBuf.length, 24);
    ch.writeUInt16LE(nameBuf.length, 28);
    ch.writeUInt16LE(0, 30);
    ch.writeUInt16LE(0, 32);
    ch.writeUInt16LE(0, 34);
    ch.writeUInt16LE(0, 36);
    ch.writeUInt32LE(0, 38);
    ch.writeUInt32LE(offset, 42);
    centralParts.push(ch, nameBuf);

    offset += lh.length + nameBuf.length + compBuf.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralBuf, eocd]);
}

// 1. Bundle Web Worker with embedded WASM base64
const workerRes = await esbuild.build({
  entryPoints: [path.join(APP_DIR, "src/worker-entry.js")],
  bundle: true,
  minify: true,
  write: false,
  format: "iife",
  define: {
    __PQVAULT_WASM_B64__: JSON.stringify(wasmB64),
  },
});
const workerSrc = workerRes.outputFiles[0].text;

// 2. Bundle Main 1-Click Web App with inline Web Worker
const mainRes = await esbuild.build({
  entryPoints: [path.join(APP_DIR, "src/main.js")],
  bundle: true,
  minify: true,
  write: false,
  format: "iife",
  define: {
    __PQVAULT_WORKER_SRC__: JSON.stringify(workerSrc),
  },
});
const mainJs = mainRes.outputFiles[0].text;

// 3. Bundle Zero-Trust Air-Gapped Offline Signer
const offlineRes = await esbuild.build({
  entryPoints: [path.join(APP_DIR, "src/offline-main.js")],
  bundle: true,
  minify: true,
  write: false,
  format: "iife",
  define: {
    __PQVAULT_WASM_B64__: JSON.stringify(wasmB64),
  },
});
const offlineJs = offlineRes.outputFiles[0].text;

// C-1: Exact SHA-256 CSP script hashes (eliminates 'unsafe-inline' from script-src!)
const mainJsCspHash = `sha256-${crypto.createHash("sha256").update(mainJs, "utf8").digest("base64")}`;
const offlineJsCspHash = `sha256-${crypto.createHash("sha256").update(offlineJs, "utf8").digest("base64")}`;

const SHARED_CSS = `
:root {
  color-scheme: dark;
  --bg: #050608;
  --card: #0b0d12;
  --card-inner: #07080c;
  --border: rgba(239, 232, 218, 0.12);
  --border-gold: rgba(223, 179, 98, 0.28);
  --text: #efe8da;
  --muted: #989388;
  --gold: #dfb362;
  --gold-hover: #ecc77e;
  --accent: #dfb362;
  --cyan: #6fe3f2;
  --ok: #4ade80;
  --warn: #eab308;
  --err: #f87171;
  --serif: "Cormorant Garamond", Georgia, "Iowan Old Style", "Times New Roman", serif;
  --sans: "Inter", ui-sans-serif, system-ui, -apple-system, sans-serif;
  --mono: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: var(--sans);
  background:
    radial-gradient(ellipse at 50% -10%, rgba(223, 179, 98, 0.06), transparent 55%),
    var(--bg);
  color: var(--text);
  line-height: 1.55;
  -webkit-font-smoothing: antialiased;
}
.wrap { max-width: 920px; margin: 0 auto; padding: 28px 18px 72px; }
header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 14px;
  border-bottom: 1px solid var(--border);
  padding-bottom: 18px;
  margin-bottom: 24px;
}
.brand-row { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
.brand-dot {
  width: 8px; height: 8px; border-radius: 50%;
  background: var(--gold);
  box-shadow: 0 0 10px rgba(223, 179, 98, 0.65);
  flex-shrink: 0;
}
h1 {
  margin: 0;
  font-family: var(--serif);
  font-weight: 500;
  font-size: 1.9rem;
  letter-spacing: 0.06em;
  color: #f6f0e4;
}
h2 {
  font-family: var(--serif);
  font-weight: 500;
  font-size: 1.6rem;
  letter-spacing: 0.01em;
  color: #f6f0e4;
  margin: 0 0 8px;
}
h3 {
  font-family: var(--serif);
  font-weight: 500;
  font-size: 1.3rem;
  margin: 0 0 10px;
}
.subtitle { font-size: 0.84rem; color: var(--muted); margin-top: 2px; }
.helper { font-size: 0.86rem; color: #c7bfb0; margin: 0 0 14px; }
.badge {
  font-family: var(--mono);
  font-size: 0.7rem;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  padding: 5px 10px;
  border-radius: 2px;
  border: 1px solid var(--border-gold);
  background: rgba(223, 179, 98, 0.07);
  color: var(--gold);
}
.back-link {
  font-family: var(--mono);
  font-size: 0.72rem;
  letter-spacing: 0.09em;
  text-transform: uppercase;
  color: var(--muted);
  text-decoration: none;
  border-bottom: 1px solid transparent;
  padding-bottom: 2px;
}
.back-link:hover { color: var(--gold); border-bottom-color: var(--gold); }
.tabs {
  display: flex;
  gap: 8px;
  margin-bottom: 22px;
  flex-wrap: wrap;
  border-bottom: 1px solid var(--border);
  padding-bottom: 12px;
}
.tab-btn {
  background: transparent;
  color: var(--muted);
  border: 1px solid var(--border);
  padding: 10px 18px;
  border-radius: 2px;
  cursor: pointer;
  font-family: var(--mono);
  font-size: 0.76rem;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  transition: all 0.18s ease;
}
.tab-btn:hover { color: var(--text); border-color: var(--border-gold); }
.tab-btn.active {
  color: #07080b;
  border-color: var(--gold);
  background: var(--gold);
  font-weight: 600;
}
.tab-panel { display: none; }
.tab-panel.active { display: block; }
.card {
  background: rgba(11, 13, 18, 0.86);
  backdrop-filter: blur(12px);
  -webkit-backdrop-filter: blur(12px);
  border: 1px solid var(--border);
  border-radius: 3px;
  padding: 24px;
  margin-bottom: 18px;
  box-shadow: 0 22px 60px rgba(0, 0, 0, 0.55);
}
.heaven-backdrop {
  position: fixed;
  inset: 0;
  z-index: -2;
  background:
    linear-gradient(to bottom, rgba(7, 8, 12, 0.55) 0%, rgba(5, 6, 8, 0.76) 48%, rgba(5, 6, 8, 0.94) 100%),
    url("./assets/heaven-sanctuary.jpg") center top / cover no-repeat;
  background-color: #050608;
}
.card-gold { border-color: var(--border-gold); }
.step-box {
  border: 1px solid var(--border);
  background: rgba(7, 8, 12, 0.72);
  border-radius: 3px;
  padding: 16px 18px;
  margin: 14px 0;
}
.step-header {
  display: flex;
  align-items: center;
  gap: 10px;
  margin-bottom: 8px;
}
.step-num {
  width: 24px;
  height: 24px;
  border-radius: 50%;
  background: rgba(223, 179, 98, 0.14);
  border: 1px solid var(--border-gold);
  color: var(--gold);
  font-family: var(--mono);
  font-size: 0.76rem;
  font-weight: 600;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}
.step-title { font-weight: 600; font-size: 0.98rem; color: #f6f0e4; }
.step-desc { font-size: 0.84rem; color: var(--muted); margin: 0 0 10px; }
.adv-pill {
  display: inline-block;
  font-family: var(--mono);
  font-size: 0.72rem;
  color: var(--gold);
  background: rgba(223, 179, 98, 0.08);
  border: 1px solid var(--border-gold);
  padding: 4px 10px;
  border-radius: 2px;
  margin-bottom: 10px;
}
.link-btn {
  background: none;
  border: none;
  color: var(--gold);
  font-family: var(--mono);
  font-size: 0.74rem;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  cursor: pointer;
  padding: 0;
  text-decoration: underline;
  margin-top: 8px;
}
.link-btn:hover { color: var(--gold-hover); }
label {
  display: block;
  font-family: var(--mono);
  font-size: 0.72rem;
  letter-spacing: 0.07em;
  text-transform: uppercase;
  color: var(--muted);
  margin: 14px 0 6px;
}
input, select, textarea {
  width: 100%;
  background: var(--card-inner);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 2px;
  padding: 10px 12px;
  font-family: var(--mono);
  font-size: 0.83rem;
  transition: border-color 0.16s ease;
}
input:focus, select:focus, textarea:focus {
  outline: none;
  border-color: var(--gold);
}
textarea { min-height: 82px; resize: vertical; }
button.primary {
  background: var(--gold);
  color: #07080b;
  border: 1px solid var(--gold);
  border-radius: 2px;
  padding: 12px 22px;
  font-family: var(--mono);
  font-size: 0.78rem;
  letter-spacing: 0.1em;
  text-transform: uppercase;
  font-weight: 600;
  cursor: pointer;
  margin-top: 14px;
  transition: all 0.18s ease;
}
button.primary:hover:not(:disabled) {
  background: var(--gold-hover);
  box-shadow: 0 8px 24px rgba(223, 179, 98, 0.25);
}
button.primary:disabled { opacity: 0.4; cursor: not-allowed; }
button.secondary {
  background: rgba(239, 232, 218, 0.04);
  color: var(--text);
  border: 1px solid var(--border-gold);
  border-radius: 2px;
  padding: 9px 15px;
  font-family: var(--mono);
  font-size: 0.74rem;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  font-weight: 500;
  cursor: pointer;
  margin-top: 12px;
  transition: all 0.18s ease;
}
button.secondary:hover:not(:disabled) {
  border-color: var(--gold);
  color: var(--gold);
  background: rgba(223, 179, 98, 0.08);
}
button.secondary:disabled { opacity: 0.4; cursor: not-allowed; }
.row { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 14px; }
.status {
  margin-top: 14px;
  padding: 11px 14px;
  border-radius: 2px;
  font-size: 0.84rem;
  border: 1px solid transparent;
}
.status-info { background: rgba(111, 227, 242, 0.06); border-color: rgba(111, 227, 242, 0.25); color: var(--cyan); }
.status-ok { background: rgba(74, 222, 128, 0.07); border-color: rgba(74, 222, 128, 0.3); color: var(--ok); }
.status-warn { background: rgba(223, 179, 98, 0.08); border-color: var(--border-gold); color: var(--gold); }
.status-err { background: rgba(248, 113, 113, 0.08); border-color: rgba(248, 113, 113, 0.35); color: var(--err); }
.alert-warn {
  background: rgba(223, 179, 98, 0.07);
  border: 1px solid var(--border-gold);
  border-left: 3px solid var(--gold);
  color: #f3e4c3;
  padding: 11px 14px;
  border-radius: 2px;
  font-size: 0.83rem;
  margin: 12px 0;
}
.word-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(138px, 1fr)); gap: 7px; margin: 14px 0; }
.word-pill {
  background: var(--card-inner);
  border: 1px solid var(--border);
  border-radius: 2px;
  padding: 7px 9px;
  font-family: var(--mono);
  font-size: 0.82rem;
}
.word-pill b { color: var(--gold); font-weight: 500; margin-right: 4px; }
.qr-row { display: flex; gap: 22px; flex-wrap: wrap; align-items: center; margin-top: 14px; }
.qr-row img { border: 6px solid #efe8da; border-radius: 2px; }
code { font-family: var(--mono); word-break: break-all; color: #f6f0e4; }
.trust-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 14px;
  font-family: var(--mono);
  font-size: 0.7rem;
  letter-spacing: 0.07em;
  text-transform: uppercase;
  color: var(--muted);
  padding: 10px 14px;
  margin-bottom: 18px;
  border: 1px solid var(--border);
  background: rgba(11, 13, 18, 0.75);
}
.trust-bar span b { color: var(--gold); font-weight: 500; }
`;

const indexHtml = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src '${mainJsCspHash}' 'wasm-unsafe-eval' blob:; worker-src blob:; style-src 'unsafe-inline'; img-src 'self' data:; connect-src https: http://127.0.0.1:* http://localhost:*; object-src 'none'; base-uri 'none'; form-action 'none';" />
<title>PQVault — Ethereum L1 Post-Quantum Smart Contract Vault</title>
<style>${SHARED_CSS}</style>
</head>
<body>
<div class="heaven-backdrop" aria-hidden="true"></div>
<div class="wrap">
  <header>
    <div>
      <div class="brand-row">
        <span class="brand-dot"></span>
        <h1>PQVault</h1>
        <span class="badge">Ethereum L1 · Quantum-Safe</span>
      </div>
      <div class="subtitle">Simple, immutable post-quantum vault · Zero gas to create · Zero admin keys</div>
    </div>
    <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
      <a href="./index.html" class="back-link">&larr; Overview</a>
      <span id="connectedAddrBadge" class="badge">Wallet: Not connected</span>
      <button id="connectWalletBtn" class="secondary" style="margin:0">Connect Wallet</button>
    </div>
  </header>
  <div class="trust-bar">
    <span><b>Standard:</b> NIST FIPS 205 (14/14)</span>
    <span><b>Proofs:</b> 13/13 Halmos Z3</span>
    <span><b>Cost to Create:</b> $0.00 Gas</span>
    <span><b>Mode:</b> Simple by Default</span>
  </div>
  <div id="walletStatus"></div>

  <div class="tabs">
    <button class="tab-btn active" data-tab="tabCreate">1. Create Vault</button>
    <button class="tab-btn" data-tab="tabWithdraw">2. Withdraw</button>
    <button class="tab-btn" data-tab="tabAdvanced">Advanced</button>
  </div>

  <!-- ===================================================================== -->
  <!-- TAB 1: SIMPLE CREATE VAULT (Foolproof 3-Step Default)                 -->
  <!-- ===================================================================== -->
  <section id="tabCreate" class="tab-panel active">
    <div class="card card-gold">
      <h2 style="margin-top:0">Create Your Quantum-Safe Vault</h2>
      <p class="helper">No gas needed. By default, PQVault protects your funds with <strong>both</strong> your regular Ethereum wallet (Ledger, Trezor, or MetaMask) <strong>and</strong> a brand-new 24-word quantum-proof key.</p>
      <div id="activeProfileSummary" class="adv-pill">Default Security: Hybrid 2-of-2 (Your Wallet + 1 Quantum Key)</div>

      <div class="step-box" id="simpleWalletStep">
        <div class="step-header">
          <span class="step-num">1</span>
          <span class="step-title">Connect Your Ethereum Wallet</span>
        </div>
        <p class="step-desc">Connect MetaMask, Rabby, or your Ledger/Trezor wallet. Moving funds later will require approval from this wallet AND your 24-word quantum key.</p>
        <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
          <button id="simpleConnectBtn" class="secondary" style="margin-top:0">Connect Wallet</button>
          <span id="simpleWalletLabel" style="font-family:var(--mono);font-size:0.8rem;color:var(--muted)">Not connected yet</span>
        </div>
        <div id="ecdsaRow" style="margin-top:10px">
          <label style="margin-top:6px">Wallet Address (auto-filled when you connect)</label>
          <input id="ecdsaInput" placeholder="0x... (click Connect Wallet above)" />
        </div>
      </div>

      <div class="step-box">
        <div class="step-header">
          <span class="step-num">2</span>
          <span class="step-title">Generate Your Quantum Key &amp; Vault Address</span>
        </div>
        <p class="step-desc">Click below to generate a fresh 24-word post-quantum recovery phrase right in your browser (nothing is sent to any server). Write the 24 words on paper.</p>
        <button id="generateVaultBtn" class="primary" style="margin-top:4px">Create My Quantum Vault (Free)</button>
        <div>
          <button id="openAdvCreateLink" class="link-btn" type="button">Need Multi-Sig, Cold Backup, USB Hardware Signer, or Custom Settings? Open Advanced &rarr;</button>
        </div>
      </div>

      <div id="createStatus"></div>
    </div>

    <div id="seedBackupPanel" class="card card-gold" style="display:none">
      <h3 style="margin-top:0;color:var(--warn)">Step 3: Write Down Your 24-Word Quantum Key</h3>
      <p class="helper">Write these 24 words on paper or steel in exact order. <strong>Never take a screenshot or save them in the cloud.</strong> We will wipe them from this page right after you confirm 3 words.</p>
      <div id="seedDisplay" class="word-grid"></div>
      <div id="quizPrompt" style="font-weight:600;margin-top:14px"></div>
      <div id="quizInputs" class="row" style="margin-top:6px"></div>
      <button id="confirmBackupBtn" class="primary">I Wrote Them Down — Show My Vault Address</button>
      <div id="quizStatus"></div>
    </div>

    <div id="vaultResultPanel" class="card card-gold" style="display:none">
      <h3 style="margin-top:0;color:var(--ok)">Your Quantum-Safe Vault Is Ready</h3>
      <div id="factoryVerifyStatus" class="status status-info" style="margin-bottom:10px">Checking factory &amp; address...</div>
      <div id="customBlockedBanner" class="status status-err" style="display:none;margin-bottom:12px"></div>

      <div id="depositUnlockedContent">
        <p class="helper">Send ETH or ERC-20 tokens to this address from any exchange or wallet — just like a normal Ethereum address.</p>
        <div class="alert-warn"><strong>Ethereum &amp; EVM Chains Only:</strong> Safe on Ethereum L1, Sepolia, Base, Arbitrum, Optimism. <strong>NEVER send funds on zkSync Era.</strong></div>
        <div style="margin:14px 0;padding:14px;background:var(--card-inner);border:1px solid var(--border-gold);border-radius:2px">
          <div style="font-family:var(--mono);font-size:0.7rem;text-transform:uppercase;color:var(--muted);margin-bottom:4px">Your Vault Deposit Address</div>
          <code id="vaultAddressOut" style="font-size:1.05rem;color:var(--ok)"></code>
        </div>
        <div class="qr-row">
          <div><img id="vaultQrImg" alt="Vault Address QR" /><div style="text-align:center;font-size:0.78rem;color:var(--muted)">Deposit Address QR</div></div>
          <div><img id="descriptorQrImg" alt="Vault Backup QR" /><div style="text-align:center;font-size:0.78rem;color:var(--muted)">Non-Secret Backup QR</div></div>
        </div>
        <div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:14px">
          <button id="downloadDescBtn" class="primary" style="margin-top:0">Download Vault Backup File (.json)</button>
          <button id="copyVaultAddrBtn" class="secondary" style="margin-top:0" type="button">Copy Vault Address</button>
        </div>
        <p class="step-desc" style="margin-top:10px">This backup <code>.json</code> file contains <strong>no secret keys</strong> — it only stores your public vault address &amp; settings so withdrawing later is 1 click. Keep a copy alongside your 24-word paper backup.</p>

        <details style="margin-top:12px">
          <summary style="cursor:pointer;color:var(--muted);font-size:0.82rem">Show Technical Details (Public Key &amp; Descriptor JSON)</summary>
          <div style="margin-top:10px"><b>Derived SLH-DSA-SHA2-128s PK:</b> <code id="derivedPkOut"></code></div>
          <div id="keygenMeta" style="font-size:0.82rem;color:var(--muted);margin-top:4px"></div>
          <label>Non-Secret Vault Descriptor JSON</label>
          <textarea id="descriptorJsonOut" readonly></textarea>
        </details>
      </div>
    </div>
  </section>

  <!-- ===================================================================== -->
  <!-- TAB 2: SIMPLE WITHDRAW (Foolproof 3-Step Flow)                        -->
  <!-- ===================================================================== -->
  <section id="tabWithdraw" class="tab-panel">
    <div class="card card-gold">
      <h2 style="margin-top:0">Withdraw From Your Vault</h2>
      <p class="helper">Load your vault backup file, choose how much to send, approve with your wallet and 24-word quantum key, and send.</p>

      <div class="step-box">
        <div class="step-header">
          <span class="step-num">1</span>
          <span class="step-title">Load Your Vault Backup File</span>
        </div>
        <p class="step-desc">Upload the non-secret <code>pqvault-descriptor-*.json</code> file you downloaded when creating your vault (or paste it below).</p>
        <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
          <button id="uploadDescBtn" class="secondary" style="margin-top:0" type="button">Upload Backup File (.json)</button>
          <input id="uploadDescFile" type="file" accept=".json,application/json" style="display:none" />
          <button id="quoteBtn" class="secondary" style="margin-top:0">Check Vault Balance &amp; Gas Estimate</button>
        </div>
        <textarea id="withdrawDescriptorInput" style="margin-top:10px" placeholder="Your vault backup JSON appears here automatically after creating a vault or uploading the file..."></textarea>
        <div id="wQuoteOut" style="font-size:0.84rem;color:var(--accent);margin-top:8px"></div>
      </div>

      <div class="step-box">
        <div class="step-header">
          <span class="step-num">2</span>
          <span class="step-title">Choose Asset, Recipient &amp; Amount</span>
        </div>
        <div class="row">
          <div>
            <label>Asset</label>
            <select id="wAssetMode">
              <option value="eth" selected>ETH (Native Ether)</option>
              <option value="erc20">Custom Token (ERC-20 Address)</option>
            </select>
          </div>
          <div>
            <label>Amount to Send</label>
            <input id="wAmount" value="0.01" placeholder="e.g. 0.5" />
          </div>
        </div>
        <div id="wCustomTokenRow" style="display:none" class="row">
          <div><label>ERC-20 Token Contract Address</label><input id="wToken" placeholder="0x... (token contract address)" /></div>
          <div><label>Token Decimals (auto-fetched on Check Quote)</label><input id="wDecimals" value="18" /></div>
        </div>
        <label>Send To (Recipient Ethereum Address)</label>
        <input id="wRecipient" placeholder="0x... (destination wallet address)" />

        <button id="freezeTransferBtn" class="primary">Lock Transfer Details</button>
        <div>
          <button id="openAdvWithdrawLink" class="link-btn" type="button">Need Custom Chain ID, Relayer Fee, USB PQ Hardware, or Air-Gapped Signing? Open Advanced &rarr;</button>
        </div>
      </div>

      <div id="quorumStatusBox" class="status status-info">Complete Steps 1 &amp; 2 above and click &ldquo;Lock Transfer Details&rdquo; to begin signing.</div>

      <div class="step-box">
        <div class="step-header">
          <span class="step-num">3</span>
          <span class="step-title">Approve &amp; Send</span>
        </div>
        <p class="step-desc">Approve with your connected Ethereum wallet (if using Hybrid mode) and sign with your 24-word quantum key.</p>
        <div style="display:flex;gap:10px;flex-wrap:wrap;margin-bottom:10px">
          <button id="addEcdsaBtn" class="secondary" style="margin-top:0" disabled>Step 3A: Approve in Wallet (Ledger / MetaMask)</button>
        </div>
        <label>Step 3B: Enter Your 24-Word Quantum Key (wiped immediately after signing)</label>
        <textarea id="wMnemonic" placeholder="Enter your 24-word post-quantum recovery phrase..."></textarea>
        <div style="display:flex;gap:10px;flex-wrap:wrap">
          <button id="addLocalPqBtn" class="secondary" disabled>Sign With Quantum Key</button>
        </div>
        <hr style="border:none;border-top:1px solid var(--border);margin:16px 0" />
        <button id="assembleTxBtn" class="primary" disabled>Send Withdrawal Transaction</button>
        <div id="withdrawStatus"></div>
      </div>
    </div>
  </section>

  <!-- ===================================================================== -->
  <!-- TAB 3: ADVANCED (All Power-User, Hardware, Air-Gap, Recovery & Specs) -->
  <!-- ===================================================================== -->
  <section id="tabAdvanced" class="tab-panel">
    <div class="card">
      <h2 style="margin-top:0">A. Advanced Vault Creation &amp; Hardware PQ Signer</h2>
      <p class="helper">Configure Multi-Sig, Cold Recovery, USB Post-Quantum Hardware Signers, passphrases, custom salts, or custom factory deployments. Settings here apply automatically when you click &ldquo;Create My Quantum Vault&rdquo; on Tab 1.</p>

      <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:10px">
        <span id="pqHwBadge" class="badge">PQ HW: Disconnected</span>
        <button id="connectPqHwBtn" class="secondary" style="margin:0">Connect PQ Hardware (USB)</button>
      </div>

      <label>Security Profile</label>
      <select id="modeSelect">
        <option value="1" selected>Mode 1: Strict Hybrid 2-of-2 (Default — Wallet + 1 PQ Key)</option>
        <option value="2">Mode 2: Vault Pro Hybrid 2-of-3 Recovery (Wallet + Hot PQ + Offline Cold PQ Pubkey)</option>
        <option value="0">Mode 0: Pure PQ (1-of-1 SLH-DSA — Best with Air-Gapped Signer)</option>
        <option value="3">Mode 3: Pure PQ Multi-Sig (M-of-N, M &le; 4, N &le; 7)</option>
      </select>

      <div id="coldPubkeyRow" style="display:none">
        <label>Offline Cold Backup PQ Public Key (32-byte 0x hex from separate/offline device)</label>
        <input id="coldPubkeyInput" placeholder="0x... (generate via pqvault-offline.html on an isolated device)" />
      </div>

      <div id="multiPubkeysRow" style="display:none">
        <label>Additional PQ Public Keys (space/comma-separated 32-byte 0x hex, up to 6 additional)</label>
        <textarea id="multiPubkeysInput" placeholder="0x..., 0x..."></textarea>
      </div>

      <div id="thresholdRow" style="display:none">
        <label>Signature Threshold (1..4, EIP-7825 L1 safe)</label>
        <input id="thresholdInput" type="number" min="1" max="4" value="2" />
      </div>

      <label>Post-Quantum Key Source</label>
      <select id="pqKeySourceSelect">
        <option value="browser" selected>Browser Web Worker (24-Word Seed)</option>
        <option value="hardware">PQ Hardware Signer via USB / WebSerial (Seed Never Enters Browser)</option>
      </select>

      <div id="hwKeyRows" style="display:none">
        <div class="alert-warn"><strong>PQ Hardware Mode (<code>PQVault-HW-v1</code>):</strong> Connects to a physically separate USB-serial PQ hardware device running <code>pqvault-hw-signer</code>. Your 24-word PQ seed never leaves hardware.<br />
        <span style="font-size:0.78rem">Compatible hardware: <a href="https://www.raspberrypi.com/products/raspberry-pi-zero-2-w/" target="_blank" rel="noopener noreferrer" style="color:var(--gold)">Raspberry Pi Zero 2 W (~$15 USB-gadget)</a> · <a href="https://www.raspberrypi.com/products/raspberry-pi-5/" target="_blank" rel="noopener noreferrer" style="color:var(--gold)">Raspberry Pi 5</a> · <a href="https://shop.ledger.com/" target="_blank" rel="noopener noreferrer" style="color:var(--gold)">Ledger (Hybrid ECDSA)</a> · <a href="https://trezor.io/store" target="_blank" rel="noopener noreferrer" style="color:var(--gold)">Trezor (Hybrid ECDSA)</a></span></div>
        <label>Hardware PQ Account Index</label>
        <input id="hwAccountIndexInput" type="number" min="0" value="0" />
      </div>

      <div id="browserKeyRows">
        <div class="row">
          <div>
            <label>Optional Dice / Extra Entropy (mixed via SHA-256)</label>
            <input id="diceInput" placeholder="Optional extra randomness..." />
          </div>
          <div>
            <label>Optional BIP-39 Passphrase</label>
            <input id="passphraseInput" type="password" placeholder="Leave blank for standard" />
          </div>
          <div>
            <label>PQ Account Index (uint32)</label>
            <input id="browserAccountIndexInput" type="number" min="0" value="0" />
          </div>
        </div>
        <label>Or Import Existing 24-Word PQ Seed (strictly 24 words; BIP-44 hardware seed-reuse guarded)</label>
        <textarea id="importMnemonicInput" placeholder="Leave empty to generate a fresh 256-bit quantum-safe 24-word seed"></textarea>
      </div>

      <div class="row">
        <div><label>Deterministic Vault Index (userSalt)</label><input id="vaultIndexInput" type="number" min="0" value="0" /></div>
        <div><label>PQVaultFactory (Canonical L1 Default)</label><input id="factoryInput" /></div>
        <div><label>PQVault Implementation (Canonical L1 Default)</label><input id="implInput" /></div>
      </div>

      <div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:8px">
        <button id="verifyFactoryBtn" class="secondary">Verify Factory &amp; Address On-Chain</button>
        <button id="verifyHwAddrBtn" class="secondary">Verify Address on PQ Hardware Device</button>
        <button id="anchorBtn" class="secondary">Anchor Config On-Chain (Pre-Deploy)</button>
      </div>
    </div>

    <div class="card">
      <h2 style="margin-top:0">B. Advanced Withdrawal, Relayer, USB Hardware &amp; Air-Gap Controls</h2>
      <div class="row">
        <div><label>Chain ID (1 = Mainnet, 11155111 = Sepolia, 31337 = Anvil)</label><input id="wChainId" value="1" /></div>
        <div><label>Vault Direct Nonce</label><input id="wNonce" value="0" /></div>
        <div><label>Deadline (minutes)</label><input id="wDeadlineMins" value="20" /></div>
      </div>

      <div class="row">
        <div><label>Relayer Fee Token (0x00..00 = ETH)</label><input id="wFeeToken" placeholder="0x0000000000000000000000000000000000000000" /></div>
        <div><label>Fee Token Decimals (fetched on-chain)</label><input id="wFeeDecimals" value="18" /></div>
        <div><label>Fixed Relayer Fee (0 = self-relay)</label><input id="wRelayerFee" value="0" /></div>
        <div><label>Relayer Address (required when fee &gt; 0)</label><input id="wFeeRecipient" placeholder="0x... (designated relayer)" /></div>
      </div>
      <label style="display:flex;align-items:center;gap:8px;margin-top:8px">
        <input id="allowOpenBountyToggle" type="checkbox" style="width:auto" /> Opt-in: Open-Bounty Relayer (feeRecipient = 0x0; private RPC / Flashbots only)
      </label>

      <div class="row">
        <div>
          <label>Local PQ Signing Passphrase (Optional)</label>
          <input id="wPassphrase" type="password" placeholder="Leave blank if none" />
        </div>
        <div>
          <label>Local PQ Account Index (uint32)</label>
          <input id="wLocalAccountIndex" type="number" min="0" value="0" />
        </div>
        <div>
          <label>USB PQ Hardware Account Index</label>
          <input id="wHwAccountIndex" type="number" min="0" value="0" />
        </div>
      </div>
      <div style="display:flex;gap:10px;flex-wrap:wrap">
        <button id="addHwPqBtn" class="secondary" disabled>Sign Frozen Transfer with PQ Hardware (USB)</button>
      </div>

      <hr style="border:none;border-top:1px solid var(--border);margin:16px 0" />
      <h3 style="margin-top:0">Air-Gapped Offline Signing (Frozen Payload &amp; Import)</h3>
      <label>Frozen Raw Unsigned Payload (copy verbatim to pqvault-offline.html)</label>
      <textarea id="airgapPayloadOut" readonly></textarea>
      <label>Paste Signed Output JSON from pqvault-offline.html (cryptographically verified in WASM)</label>
      <textarea id="airgapSigInput" placeholder='{"protocol":"PQVault-v1-Signature",...}'></textarea>
      <button id="addAirgapPqBtn" class="secondary" disabled>Verify &amp; Add Air-Gapped PQ Signature</button>

      <hr style="border:none;border-top:1px solid var(--border);margin:16px 0" />
      <label style="display:flex;align-items:center;gap:8px">
        <input id="broadcastToggle" type="checkbox" checked style="width:auto" /> Broadcast immediately via connected wallet when clicking &ldquo;Send Withdrawal Transaction&rdquo;
      </label>
      <label>Signed Transaction Calldata (for manual relay / external broadcast)</label>
      <textarea id="txCalldataOut" readonly></textarea>
    </div>

    <div class="card">
      <h2 style="margin-top:0">C. 10-Year Zero-Backend Recovery &amp; Custom RPC</h2>
      <p class="helper">Reconstruct an anchored vault&rsquo;s exact immutable config directly from on-chain <code>eth_getCode</code>, authenticating the 51-byte clone opcodes and audited <code>PQVault</code> runtime bytecode hash.</p>
      <label style="display:flex;align-items:center;gap:8px">
        <input id="customRpcToggle" type="checkbox" checked style="width:auto" /> Use Custom JSON-RPC URL (automatically unchecked when a browser wallet is detected)
      </label>
      <input id="rpcUrlInput" value="http://127.0.0.1:8545" />
      <label>Deployed Vault Address</label>
      <input id="recoverAddrInput" placeholder="0x..." />
      <label>Expected PQVault Implementation Address</label>
      <input id="recoverExpectedImpl" />
      <button id="recoverChainBtn" class="primary">Authenticate Bytecode &amp; Read Immutable Config</button>
      <div id="recoverStatus"></div>
      <label>Recovered Vault Descriptor</label>
      <textarea id="recoverOut" readonly></textarea>
    </div>

    <div class="card">
      <h2 style="margin-top:0">D. Canonical Ethereum L1 Singletons &amp; Build Verification</h2>
      <div style="font-size:0.86rem;display:grid;gap:8px">
        <div><b>SLHDSASHA2128sVerifier:</b> <code>0xF10a8F1b190aD2dBb0c398728eA374e93F591776</code></div>
        <div><b>PQVault Implementation:</b> <code>0xE3E2b78c9ea10c07D2564Beb902084CA01071De0</code></div>
        <div><b>PQVaultFactory:</b> <code>0x50E4a392658e048F7510342B07cC4A71449E37F7</code></div>
        <div><b>PQVault Runtime CodeHash:</b> <code>0xc3f55712d13a9284c1ceecbc52c99255bad8d9d0d65fea3518d4e4954609f79a</code></div>
        <div><b>ERC-4337 EntryPoint v0.8:</b> <code>0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108</code></div>
        <div><b>Embedded WASM SHA-256:</b> <code>${wasmSha256}</code> (${wasmBytes.length.toLocaleString()} bytes)</div>
      </div>
    </div>
  </section>
</div>
<script>${mainJs}</script>
</body>
</html>`;

const offlineHtml = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src '${offlineJsCspHash}' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';" />
<title>PQVault Air-Gapped Offline Signer (Zero Network)</title>
<style>${SHARED_CSS}</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <div class="brand-row">
        <span class="brand-dot"></span>
        <h1>PQVault Offline Signer</h1>
        <span class="badge">CSP connect-src 'none' · Pure FIPS 205 WASM</span>
      </div>
      <div class="subtitle">Air-gapped single-file bundle · Recomputes EIP-712 digest locally from raw canonical fields · Zero network egress</div>
    </div>
    <span class="badge">WASM SHA-256: ${wasmSha256.slice(0, 12)}...</span>
  </header>
  <div class="trust-bar">
    <span><b>Network:</b> Hard-Blocked (CSP)</span>
    <span><b>Digest:</b> Locally Recomputed</span>
    <span><b>Memory:</b> Zeroized After Sign</span>
    <span><b>Standard:</b> NIST FIPS 205</span>
  </div>

  <div class="card">
    <h2 style="margin-top:0">A. Generate Isolated Offline Cold PQ Key (Mode 2 Backup / Mode 0)</h2>
    <div class="row">
      <div>
        <label>Optional Dice / Physical Entropy</label>
        <input id="offlineDice" placeholder="Roll dice and type digits here..." />
      </div>
      <div>
        <label>Optional BIP-39 Passphrase</label>
        <input id="offlinePass" type="password" />
      </div>
      <div>
        <label>PQ Account Index (uint32)</label>
        <input id="offlineKeygenAcctIdx" type="number" min="0" value="0" />
      </div>
    </div>
    <button id="offlineKeygenBtn" class="primary">Generate 24-Word Cold PQ Seed Offline</button>
    <div id="offlineKeygenStatus" class="status status-info" style="margin-top:10px">Ready (100% offline).</div>
    <label>24-Word Seed (write on paper/steel — NEVER copy off this device)</label>
    <div id="offlineSeedOut" class="card" style="font-family:ui-monospace,monospace;background:#0a0e16;margin-top:6px"></div>
    <label>32-Byte Public Key (safe to copy/scan to your online device)</label>
    <div class="qr-row">
      <img id="offlinePkQr" alt="Offline PK QR" />
      <code id="offlinePkOut"></code>
    </div>
  </div>

  <div class="card">
    <h2 style="margin-top:0">B. Zero-Trust Offline Transfer Signing</h2>
    <label>Paste Raw Unsigned DirectTransfer JSON (from online app)</label>
    <textarea id="offlinePayloadIn" placeholder='{"protocol":"PQVault-v1-DirectTransfer",...}'></textarea>
    <button id="offlineParseBtn" class="secondary">Parse & Locally Recompute EIP-712 Digest</button>
    <div id="offlineVerifyBox" class="card" style="background:#0a0e16;margin-top:10px;font-size:0.86rem">Awaiting unsigned payload...</div>

    <label>24-Word PQ Seed (zeroized immediately after signing)</label>
    <textarea id="offlineSignSeed" placeholder="Enter your 24-word PQ seed..."></textarea>
    <div class="row">
      <div>
        <label>Optional Passphrase</label>
        <input id="offlineSignPass" type="password" />
      </div>
      <div>
        <label>PQ Account Index (uint32 — matches hardware accountIndex)</label>
        <input id="offlineSignAcctIdx" type="number" min="0" value="0" />
      </div>
    </div>
    <button id="offlineSignBtn" class="primary" disabled>Sign Locally Recomputed Digest</button>
    <div id="offlineSignStatus" class="status status-info" style="margin-top:10px">Verify fields above first.</div>
    <label>Signed Output JSON (transfer back to online device)</label>
    <textarea id="offlineSigOut" readonly></textarea>
  </div>

  <div class="card card-gold">
    <h2 style="margin-top:0">C. Independently Verify Vault Deposit Address (Before Funding)</h2>
    <p class="subtitle">Defeats compromised online creation pages: rejects non-canonical factories by default, recomputes the canonical CREATE2 address, displays all PQ keys, and verifies your 24-word PQ seed owns a key in the descriptor.</p>
    <label>Paste Non-Secret Vault Descriptor JSON</label>
    <textarea id="offlineVerifyDescIn" placeholder='{"version":1,"factory":"0x...",...}'></textarea>
    <label>Optional: 24-Word PQ Seed to Prove Ownership (cleared in finally)</label>
    <textarea id="offlineVerifyVaultSeed" placeholder="Optional 24-word PQ seed..."></textarea>
    <div class="row">
      <div>
        <label>Optional Passphrase</label>
        <input id="offlineVerifyVaultPass" type="password" />
      </div>
      <div>
        <label>PQ Account Index (uint32)</label>
        <input id="offlineVerifyAcctIdx" type="number" min="0" value="0" />
      </div>
    </div>
    <label style="display:flex;align-items:center;gap:8px;margin-top:10px">
      <input id="offlineAllowCustomToggle" type="checkbox" style="width:auto" /> Expert override: allow non-canonical custom factory/implementation (unchecked by default)
    </label>
    <button id="offlineVerifyVaultBtn" class="primary">Recompute &amp; Verify Deposit Address Offline</button>
    <div id="offlineVerifyVaultOut" class="card" style="background:#0a0e16;margin-top:10px;font-size:0.86rem">Awaiting descriptor...</div>
  </div>
</div>
<script>${offlineJs}</script>
</body>
</html>`;

const offlineSha256 = crypto.createHash("sha256").update(offlineHtml, "utf8").digest("hex");
const checksumTxt = `${offlineSha256}  pqvault-offline.html\n# Embedded FIPS 205 WASM SHA-256: ${wasmSha256}\n`;
const offlineZip = buildDeterministicZip([
  { name: "pqvault-offline.html", data: offlineHtml },
  { name: "SHA256SUMS.txt", data: checksumTxt },
]);

fs.writeFileSync(path.join(DIST_DIR, "index.html"), indexHtml);
fs.writeFileSync(path.join(DIST_DIR, "pqvault-offline.html"), offlineHtml);
fs.writeFileSync(path.join(DIST_DIR, "pqvault-offline.zip"), offlineZip);

console.log(`Built app/dist/index.html (${(Buffer.byteLength(indexHtml) / 1024).toFixed(1)} KB)`);
console.log(`Built app/dist/pqvault-offline.html (${(Buffer.byteLength(offlineHtml) / 1024).toFixed(1)} KB)`);
console.log(`Built app/dist/pqvault-offline.zip (${(offlineZip.length / 1024).toFixed(1)} KB)`);
console.log(`Embedded WASM SHA-256: ${wasmSha256}`);
