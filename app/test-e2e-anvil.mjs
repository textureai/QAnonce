import assert from "node:assert/strict";
import { spawn, execSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import {
  createPublicClient,
  createWalletClient,
  formatEther,
  hexToBytes,
  http,
  keccak256,
  parseEther,
  toHex,
  zeroAddress,
} from "viem";
import { mnemonicToAccount, privateKeyToAccount } from "viem/accounts";
import { foundry } from "viem/chains";
import {
  assertNotHardwareWalletSeed,
  buildDirectTransferTypedData,
  CANONICAL_L1,
  computeCounterfactualVaultAddress,
  encodeDeployAndExecuteTransfer,
  encodeExecuteTransfer,
  estimateL1TransferGas5Sigma,
  generateQuantumSafeMnemonic,
  normalizeAndValidateMnemonic,
  parseConfigFromCloneRuntimeCode,
  PQVAULT_ABI,
  PQVAULT_FACTORY_ABI,
} from "./src/pqvault-core.js";
import { PQWasmSigner } from "./src/wasm-bridge.js";

const ROOT = path.resolve(import.meta.dirname, "..");
const WASM_PATH = path.join(ROOT, "wasm-signer/target/wasm32-unknown-unknown/release/pqvault_wasm_signer.wasm");
const PORT = 8549;
const RPC_URL = `http://127.0.0.1:${PORT}`;
const FOUNDRY_BIN = `${process.env.HOME}/.foundry/bin`;

// Standard Anvil test accounts
const DEPLOYER = privateKeyToAccount("0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");
const LEDGER_SIM = privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");
const RELAYER = privateKeyToAccount("0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a");
const RECIPIENT = "0x90F79bf6EB2c4f870365E785982E1f101E93b906";

const ARACHNID_RUNTIME =
  "0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3";

async function waitForRpc(url) {
  for (let i = 0; i < 40; i++) {
    try {
      const r = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] }),
      });
      if (r.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error("Anvil RPC failed to start");
}

const anvil = spawn(`${FOUNDRY_BIN}/anvil`, ["--port", String(PORT), "--hardfork", "cancun", "--silent"], {
  stdio: "ignore",
});

try {
  await waitForRpc(RPC_URL);
  const publicClient = createPublicClient({ chain: foundry, transport: http(RPC_URL) });

  // 1. Etch Arachnid proxy on Anvil & deploy canonical L1 singletons via forge script
  await publicClient.request({
    method: "anvil_setCode",
    params: [CANONICAL_L1.arachnidProxy, ARACHNID_RUNTIME],
  });
  execSync(
    `${FOUNDRY_BIN}/forge script script/DeployDeterministic.s.sol:DeployDeterministic --rpc-url ${RPC_URL} --private-key 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 --broadcast`,
    { cwd: ROOT, stdio: "pipe" }
  );

  for (const [label, addr] of [
    ["Verifier", CANONICAL_L1.verifier],
    ["PQVaultImpl", CANONICAL_L1.vaultImpl],
    ["Factory", CANONICAL_L1.factory],
  ]) {
    const code = await publicClient.getCode({ address: addr });
    assert(code && code !== "0x", `${label} not deployed at canonical address ${addr}`);
    if (label === "PQVaultImpl") {
      assert.equal(
        keccak256(code).toLowerCase(),
        CANONICAL_L1.vaultImplRuntimeCodeHash.toLowerCase(),
        "Canonical PQVault runtime codehash must match CANONICAL_L1.vaultImplRuntimeCodeHash"
      );
    }
  }
  console.log("[1/6] Canonical Arachnid L1 singletons deployed & verified on Anvil.");

  // 2. Load compiled Rust/WASM signer & test 24-word BIP-39 generation + active seed-reuse guard
  const wasmSigner = await PQWasmSigner.fromBytes(fs.readFileSync(WASM_PATH));
  const rawMnemonic = await generateQuantumSafeMnemonic("user-dice-entropy-2026");
  const mnemonic = normalizeAndValidateMnemonic(rawMnemonic);

  // Verify BIP-44 reuse guard catches a 24-word seed matching its own derived ETH address (index 0 and index 3)
  const test24 =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
  const test24Addr0 = mnemonicToAccount(test24, { addressIndex: 0 }).address;
  const test24Addr3 = mnemonicToAccount(test24, { addressIndex: 3 }).address;
  assert.throws(() => assertNotHardwareWalletSeed(test24, test24Addr0), /CRITICAL SECURITY BLOCK/);
  assert.throws(() => assertNotHardwareWalletSeed(test24, test24Addr3), /CRITICAL SECURITY BLOCK/);
  assertNotHardwareWalletSeed(mnemonic, LEDGER_SIM.address);

  const enc = new TextEncoder();
  const tKey0 = performance.now();
  const pkBytes = wasmSigner.derivePublicKey(enc.encode(mnemonic), new Uint8Array(0), 0);
  const keygenMs = Math.round(performance.now() - tKey0);
  const pkHex = toHex(pkBytes);
  console.log(`[2/6] WASM SLH-DSA-SHA2-128s KeyGen completed in ${keygenMs} ms. PK=${pkHex}`);

  // 3. Compute counterfactual Mode 1 (Strict Hybrid 2-of-2) address locally & cross-check on-chain
  const { vaultAddress, descriptor } = computeCounterfactualVaultAddress({
    ecdsaSigner: LEDGER_SIM.address,
    threshold: 2,
    pqPubKeys: [pkHex],
    vaultIndex: 0,
  });
  const onChainAddr = await publicClient.readContract({
    address: CANONICAL_L1.factory,
    abi: PQVAULT_FACTORY_ABI,
    functionName: "computeAddress",
    args: [descriptor.ecdsaSigner, descriptor.threshold, descriptor.pqPubKeys, descriptor.userSalt],
  });
  assert.equal(vaultAddress.toLowerCase(), onChainAddr.toLowerCase(), "JS CREATE2 address must match Solidity factory!");
  console.log(`[3/6] JS local CREATE2 counterfactual address matches on-chain factory: ${vaultAddress}`);

  // 4. Fund counterfactual vault with 2.0 ETH
  const deployerWallet = createWalletClient({ account: DEPLOYER, chain: foundry, transport: http(RPC_URL) });
  const fundHash = await deployerWallet.sendTransaction({ to: vaultAddress, value: parseEther("2") });
  await publicClient.waitForTransactionReceipt({ hash: fundHash });
  assert.equal(await publicClient.getCode({ address: vaultAddress }), undefined);

  // 5. Sign 1st withdrawal (atomic deployAndExecuteTransfer) with WASM PQ + simulated Ledger EIP-712
  const transfer1 = {
    nonce: 0n,
    deadline: BigInt(Math.floor(Date.now() / 1000) + 1200),
    token: zeroAddress,
    recipient: RECIPIENT,
    amount: parseEther("1.25"),
    feeToken: zeroAddress,
    relayerFee: parseEther("0.015"),
    feeRecipient: RELAYER.address,
  };
  const { typedData: td1, digest: digest1 } = buildDirectTransferTypedData({
    chainId: foundry.id,
    vaultAddress,
    transfer: transfer1,
  });
  const quote5Sigma = estimateL1TransferGas5Sigma({ numPqSigs: 1, numTotalPqKeys: 1, needsDeploy: true });

  const addrnd1 = new Uint8Array(16);
  globalThis.crypto.getRandomValues(addrnd1);
  const tSign0 = performance.now();
  const { signature: pqSig1 } = wasmSigner.signFromMnemonic({
    mnemonicBytes: enc.encode(mnemonic),
    messageBytes: hexToBytes(digest1),
    ctxBytes: enc.encode("PQVault-v1-transfer"),
    addrndBytes: addrnd1,
  });
  const signMs = Math.round(performance.now() - tSign0);
  const ecdsaSig1 = await LEDGER_SIM.signTypedData(td1);

  const relayerWallet = createWalletClient({ account: RELAYER, chain: foundry, transport: http(RPC_URL) });
  const balRecipBefore = await publicClient.getBalance({ address: RECIPIENT });
  const balRelayerBefore = await publicClient.getBalance({ address: RELAYER.address });

  const tx1Data = encodeDeployAndExecuteTransfer({
    descriptor,
    transfer: transfer1,
    auth: { ecdsaSig: ecdsaSig1, pqSigs: [{ signerIndex: 0, sig: toHex(pqSig1) }] },
  });
  const tx1Hash = await relayerWallet.sendTransaction({ to: CANONICAL_L1.factory, data: tx1Data });
  const receipt1 = await publicClient.waitForTransactionReceipt({ hash: tx1Hash });
  assert.equal(receipt1.status, "success");
  assert(receipt1.gasUsed <= quote5Sigma, `Actual gas ${receipt1.gasUsed} exceeded 5-sigma quote ${quote5Sigma}`);

  const balRecipAfter = await publicClient.getBalance({ address: RECIPIENT });
  const balVaultAfter1 = await publicClient.getBalance({ address: vaultAddress });
  const balRelayerAfter = await publicClient.getBalance({ address: RELAYER.address });
  assert.equal(balRecipAfter - balRecipBefore, parseEther("1.25"));
  assert.equal(balVaultAfter1, parseEther("0.735"));
  assert.equal(
    balRelayerAfter - balRelayerBefore + receipt1.gasUsed * receipt1.effectiveGasPrice,
    parseEther("0.015"),
    "Relayer must receive exact 0.015 ETH fee"
  );
  console.log(
    `[4/6] 1st Withdrawal (atomic deploy + Hybrid 2-of-2) SETTLED on L1 Anvil! ` +
      `WASM sign: ${signMs} ms | Real L1 tx gasUsed: ${receipt1.gasUsed} (5-sigma quote: ${quote5Sigma})`
  );

  // 6. Test Zero-Descriptor On-Chain Bytecode Recovery + 2nd Withdrawal (nonce = 1) directly on vault
  const deployedCode = await publicClient.getCode({ address: vaultAddress });
  const recoveredCfg = parseConfigFromCloneRuntimeCode(deployedCode);
  assert.equal(recoveredCfg.ecdsaSigner.toLowerCase(), LEDGER_SIM.address.toLowerCase());
  assert.equal(recoveredCfg.threshold, 2);
  assert.deepEqual(recoveredCfg.pqPubKeys, [pkHex.toLowerCase()]);
  console.log(`[5/6] Zero-descriptor recovery from eth_getCode(${vaultAddress}) matched immutable config.`);

  const nonceNow = await publicClient.readContract({
    address: vaultAddress,
    abi: PQVAULT_ABI,
    functionName: "directNonce",
  });
  assert.equal(nonceNow, 1n);

  const transfer2 = {
    nonce: 1n,
    deadline: BigInt(Math.floor(Date.now() / 1000) + 1200),
    token: zeroAddress,
    recipient: RECIPIENT,
    amount: parseEther("0.5"),
    feeToken: zeroAddress,
    relayerFee: 0n,
    feeRecipient: zeroAddress,
  };
  const { typedData: td2, digest: digest2 } = buildDirectTransferTypedData({
    chainId: foundry.id,
    vaultAddress,
    transfer: transfer2,
  });
  const addrnd2 = new Uint8Array(16);
  globalThis.crypto.getRandomValues(addrnd2);
  const { signature: pqSig2 } = wasmSigner.signFromMnemonic({
    mnemonicBytes: enc.encode(mnemonic),
    messageBytes: hexToBytes(digest2),
    ctxBytes: enc.encode("PQVault-v1-transfer"),
    addrndBytes: addrnd2,
  });
  const ecdsaSig2 = await LEDGER_SIM.signTypedData(td2);
  const tx2Data = encodeExecuteTransfer({
    transfer: transfer2,
    auth: { ecdsaSig: ecdsaSig2, pqSigs: [{ signerIndex: 0, sig: toHex(pqSig2) }] },
  });
  const tx2Hash = await relayerWallet.sendTransaction({ to: vaultAddress, data: tx2Data });
  const receipt2 = await publicClient.waitForTransactionReceipt({ hash: tx2Hash });
  assert.equal(receipt2.status, "success");
  assert.equal(await publicClient.getBalance({ address: vaultAddress }), parseEther("0.235"));
  console.log(
    `[6/6] 2nd Withdrawal (deployed vault, nonce=1) SETTLED on L1 Anvil! ` +
      `Real L1 tx gasUsed: ${receipt2.gasUsed} | Remaining vault balance: ${formatEther(await publicClient.getBalance({ address: vaultAddress }))} ETH`
  );
  console.log("\nALL LIVE WASM-TO-ANVIL L1 E2E CHECKS PASSED!");
} finally {
  anvil.kill("SIGTERM");
}
