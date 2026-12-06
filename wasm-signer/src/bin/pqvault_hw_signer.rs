//! PQVault Standalone Post-Quantum Hardware Signer (`pqvault-hw-signer`)
//!
//! IMPORTANT SECURITY BOUNDARY:
//!   This binary MUST run on a PHYSICALLY SEPARATE / AIR-GAPPED or dedicated USB-gadget hardware device
//!   (e.g., Raspberry Pi Zero/4/5 with its own screen/TTY). Running it on the same computer as the browser
//!   provides ZERO isolation against host malware.
//!
//! Security Guarantees (Pass-2 Hardened):
//!   - Strict 24-word English BIP-39 validation (NFKD normalization, whitespace collapsing, 8-bit checksum,
//!     with `bip39` `zeroize` enabled) matching the browser's key derivation bit-for-bit.
//!   - Interactive `/dev/tty` seed & passphrase entry disables terminal `ECHO` (RAII `termios` restore guard),
//!     reads unbuffered directly into `Zeroizing<Vec<u8>>` (no unzeroized `BufReader` buffer), and fails closed on EOF.
//!   - `--seed-file` opens once with `O_NOFOLLOW` (no `lstat`->`open` TOCTOU), checks `fstat` regular file,
//!     owner-only `0600`/`0400` permissions, `uid == geteuid()`, and caps file size at 4 KiB.
//!   - Strict numeric/address parsing (rejects control chars, whitespace, empty `0x`) and renders ONLY
//!     parsed canonical EIP-55 checksummed addresses, human-readable ETH amounts, accountIndex, and explicit
//!     ERC-20 / Open-Bounty warnings directly to `/dev/tty`.
//!   - `COMPUTE_VAULT_ADDRESS` displays Canonical Factory/Impl, Account Index, Total PQ Signers, EVERY PQ key
//!     tagged `[OWN HW KEY]` vs `[EXTERNAL CO-SIGNER]`, and a loud warning whenever external PQ co-signers exist.
//!   - Bounded 64 KiB JSON line reader with bounded drain prevents memory/CPU DoS on stdin/serial transport.
//!   - `--auto-confirm-test` is NOT compiled into production builds (gated strictly behind
//!     `#[cfg(feature = "unsafe-auto-confirm-test")]`).

use bip39::{Language, Mnemonic};
use pbkdf2::pbkdf2_hmac;
use pqvault_wasm_signer::{derive_key_material, keygen_internal, sign_pure, verify_pure, PK_LEN, SK_LEN};
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use std::io::{self, BufRead, Read, Write};
use tiny_keccak::{Hasher, Keccak};
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

const HW_PROTOCOL: &str = "PQVault-HW-v1";
const TRANSFER_CTX: &[u8] = b"PQVault-v1-transfer";
const MAX_LINE_BYTES: usize = 65_536;
const MAX_DRAIN_BYTES: usize = 1_048_576;
const MAX_SEED_FILE_BYTES: usize = 4_096;

// Canonical Arachnid L1 singletons (verified against DeployDeterministic.s.sol in CI)
const CANONICAL_FACTORY_HEX: &str = "0x50E4a392658e048F7510342B07cC4A71449E37F7";
const CANONICAL_IMPL_HEX: &str = "0xE3E2b78c9ea10c07D2564Beb902084CA01071De0";

fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut k = Keccak::v256();
    k.update(data);
    let mut out = [0u8; 32];
    k.finalize(&mut out);
    out
}

/// Exact Spec Section 2.2 normalization & validation matching `app/src/pqvault-core.js` bit-for-bit.
fn normalize_and_validate_mnemonic(raw: &str) -> Result<Zeroizing<String>, String> {
    let nfkd = Zeroizing::new(raw.nfkd().collect::<String>());
    let words: Vec<&str> = nfkd.split_whitespace().collect();
    if words.len() != 24 {
        return Err(format!(
            "PQVault mandates exactly 24 English BIP-39 words (256-bit entropy); got {}.",
            words.len()
        ));
    }
    let normalized = Zeroizing::new(words.join(" "));
    let _parsed = Mnemonic::parse_in_normalized(Language::English, &normalized)
        .map_err(|e| format!("Invalid 24-word BIP-39 mnemonic (wordlist or 8-bit checksum failed): {e}"))?;
    Ok(normalized)
}

fn parse_address_bytes(hex_addr: &str) -> Result<[u8; 20], String> {
    let Some(s) = hex_addr.strip_prefix("0x").or_else(|| hex_addr.strip_prefix("0X")) else {
        return Err("address must start with 0x".into());
    };
    if s.len() != 40 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("address must be 0x followed by 40 hex characters".into());
    }
    let raw = hex::decode(s).map_err(|_| "invalid address hex".to_string())?;
    raw.try_into().map_err(|_| "address must be 20 bytes".to_string())
}

/// EIP-55 checksummed Ethereum address formatting (HW-M2).
fn format_address(bytes: &[u8; 20]) -> String {
    let lower = hex::encode(bytes);
    let hash = keccak256(lower.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, ch) in lower.chars().enumerate() {
        let nibble = if i % 2 == 0 {
            (hash[i / 2] >> 4) & 0x0f
        } else {
            hash[i / 2] & 0x0f
        };
        if ch.is_ascii_alphabetic() && nibble >= 8 {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push(ch);
        }
    }
    out
}

fn parse_bytes32(hex_b32: &str) -> Result<[u8; 32], String> {
    let Some(s) = hex_b32.strip_prefix("0x").or_else(|| hex_b32.strip_prefix("0X")) else {
        return Err("bytes32 must start with 0x".into());
    };
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("bytes32 must be 0x followed by 64 hex characters".into());
    }
    let raw = hex::decode(s).map_err(|_| "invalid bytes32 hex".to_string())?;
    raw.try_into().map_err(|_| "must be 32 bytes".to_string())
}

/// Strict uint256 parser (H-3): rejects ALL leading/trailing whitespace, control chars, and empty `0x`.
fn parse_u256_word(dec_or_hex: &str) -> Result<[u8; 32], String> {
    if dec_or_hex.is_empty() {
        return Err("empty uint256".into());
    }
    if let Some(h) = dec_or_hex.strip_prefix("0x").or_else(|| dec_or_hex.strip_prefix("0X")) {
        if h.is_empty() || h.len() > 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid hex uint256".into());
        }
        let padded = if h.len() % 2 == 1 { format!("0{h}") } else { h.to_string() };
        let raw = hex::decode(&padded).map_err(|_| "invalid hex uint256".to_string())?;
        if raw.len() > 32 {
            return Err("uint256 overflow".into());
        }
        let mut word = [0u8; 32];
        word[32 - raw.len()..].copy_from_slice(&raw);
        return Ok(word);
    }
    if !dec_or_hex.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid decimal uint256".into());
    }
    let mut word = [0u8; 32];
    for ch in dec_or_hex.bytes() {
        let mut carry = (ch - b'0') as u32;
        for byte in word.iter_mut().rev() {
            let val = (*byte as u32) * 10 + carry;
            *byte = (val & 0xff) as u8;
            carry = val >> 8;
        }
        if carry != 0 {
            return Err("uint256 decimal overflow".into());
        }
    }
    Ok(word)
}

/// Canonical base-10 formatting of a parsed big-endian uint256 word (zero untrusted characters).
fn u256_word_to_decimal(word: &[u8; 32]) -> String {
    let mut tmp = *word;
    let mut digits = Vec::new();
    loop {
        let mut rem: u32 = 0;
        let mut any_nonzero = false;
        for byte in tmp.iter_mut() {
            let cur = (rem << 8) | (*byte as u32);
            *byte = (cur / 10) as u8;
            rem = cur % 10;
            if *byte != 0 {
                any_nonzero = true;
            }
        }
        digits.push((b'0' + (rem as u8)) as char);
        if !any_nonzero {
            break;
        }
    }
    digits.into_iter().rev().collect()
}

/// Formats a wei uint256 as human-readable ETH string (exact, no floating-point loss).
fn format_wei_as_eth(word: &[u8; 32]) -> String {
    let dec = u256_word_to_decimal(word);
    if dec == "0" {
        return "0".into();
    }
    if dec.len() <= 18 {
        let frac = format!("{:0>18}", dec);
        let trimmed = frac.trim_end_matches('0');
        return format!("0.{trimmed}");
    }
    let split = dec.len() - 18;
    let whole = &dec[..split];
    let frac = dec[split..].trim_end_matches('0');
    if frac.is_empty() {
        whole.to_string()
    } else {
        format!("{whole}.{frac}")
    }
}

/// Independently computes the counterfactual CREATE2 PQVault address on-device (H1 fix).
fn compute_counterfactual_address_on_device(
    factory_addr: [u8; 20],
    impl_addr: [u8; 20],
    ecdsa_signer: [u8; 20],
    threshold: u8,
    mut pq_keys: Vec<[u8; 32]>,
    vault_index: u64,
) -> Result<([u8; 20], Vec<[u8; 32]>), String> {
    if pq_keys.is_empty() || pq_keys.len() > 7 {
        return Err("PQ key count must be 1..7".into());
    }
    pq_keys.sort();
    for i in 0..pq_keys.len() {
        if pq_keys[i] == [0u8; 32] {
            return Err("Zero PQ key forbidden".into());
        }
        if i > 0 && pq_keys[i] == pq_keys[i - 1] {
            return Err("Duplicate PQ key forbidden".into());
        }
    }
    let is_zero_ecdsa = ecdsa_signer == [0u8; 20];
    if threshold == 0 || threshold > 4 {
        return Err("threshold must be 1..4".into());
    }
    if is_zero_ecdsa && (threshold as usize) > pq_keys.len() {
        return Err("Pure PQ threshold > pq_keys.len()".into());
    }
    if !is_zero_ecdsa && (threshold < 2 || (threshold as usize) > pq_keys.len() + 1) {
        return Err("Hybrid threshold must be in [2, pq_keys.len() + 1]".into());
    }

    let n = pq_keys.len();
    let runtime_len = 51 + 22 + n * 32;
    let mut init_code = Vec::with_capacity(10 + runtime_len);
    init_code.push(0x61);
    init_code.push(((runtime_len >> 8) & 0xff) as u8);
    init_code.push((runtime_len & 0xff) as u8);
    init_code.extend_from_slice(&[0x80, 0x60, 0x0a, 0x5f, 0x39, 0x5f, 0xf3]);
    init_code.extend_from_slice(&hex::decode("36600557005b365f5f375f5f365f73").unwrap());
    init_code.extend_from_slice(&impl_addr);
    init_code.extend_from_slice(&hex::decode("5af43d5f5f3e3d5f9091603157fd5bf3").unwrap());
    init_code.extend_from_slice(&ecdsa_signer);
    init_code.push(threshold);
    init_code.push(n as u8);
    for k in &pq_keys {
        init_code.extend_from_slice(k);
    }

    // salt = keccak256(abi.encode(ecdsaSigner, threshold, pqPubKeys, userSalt))
    let mut abi_salt = Vec::with_capacity(32 * (5 + n));
    let mut w_ecdsa = [0u8; 32];
    w_ecdsa[12..32].copy_from_slice(&ecdsa_signer);
    abi_salt.extend_from_slice(&w_ecdsa);

    let mut w_thresh = [0u8; 32];
    w_thresh[31] = threshold;
    abi_salt.extend_from_slice(&w_thresh);

    let mut w_offset = [0u8; 32];
    w_offset[31] = 0x80; // offset to dynamic bytes32[] = 4 * 32 = 128
    abi_salt.extend_from_slice(&w_offset);

    let mut w_user_salt = [0u8; 32];
    w_user_salt[24..32].copy_from_slice(&vault_index.to_be_bytes());
    abi_salt.extend_from_slice(&w_user_salt);

    let mut w_len = [0u8; 32];
    w_len[31] = n as u8;
    abi_salt.extend_from_slice(&w_len);
    for k in &pq_keys {
        abi_salt.extend_from_slice(k);
    }

    let salt = keccak256(&abi_salt);
    let init_hash = keccak256(&init_code);
    let mut c2 = [0u8; 1 + 20 + 32 + 32];
    c2[0] = 0xff;
    c2[1..21].copy_from_slice(&factory_addr);
    c2[21..53].copy_from_slice(&salt);
    c2[53..85].copy_from_slice(&init_hash);
    let digest = keccak256(&c2);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&digest[12..32]);
    Ok((addr, pq_keys))
}

/// Formats the hardware TTY verification screen for `COMPUTE_VAULT_ADDRESS` (C-3 + HW-M2 fix).
fn format_vault_verification_display(
    canonical_factory: &[u8; 20],
    canonical_impl: &[u8; 20],
    account_index: u32,
    own_pk: &[u8; 32],
    ecdsa: &[u8; 20],
    threshold: u8,
    vault_index: u64,
    sorted_pks: &[[u8; 32]],
    vault_addr: &[u8; 20],
) -> String {
    let external_count = sorted_pks.iter().filter(|k| *k != own_pk).count();
    let mut out = String::new();
    out.push_str("\n========== PQVAULT HARDWARE DEPOSIT ADDRESS VERIFICATION ==========\n");
    out.push_str(&format!("Canonical Factory  : {}\n", format_address(canonical_factory)));
    out.push_str(&format!("Canonical Impl     : {}\n", format_address(canonical_impl)));
    out.push_str(&format!("HW Account Index   : #{account_index}\n"));
    out.push_str(&format!(
        "ECDSA Signer       : {}{}\n",
        format_address(ecdsa),
        if *ecdsa == [0u8; 20] { " (NONE - Pure PQ)" } else { "" }
    ));
    out.push_str(&format!("Threshold          : {threshold}\n"));
    out.push_str(&format!("Total PQ Signers   : {}\n", sorted_pks.len()));
    out.push_str(&format!("Vault Index (salt) : {vault_index}\n"));
    if external_count > 0 {
        out.push_str(&format!(
            "*** WARNING: {external_count} EXTERNAL PQ CO-SIGNER KEY(S) INCLUDED — VERIFY EVERY KEY BELOW! ***\n"
        ));
    }
    for (idx, pk) in sorted_pks.iter().enumerate() {
        let tag = if pk == own_pk { "[OWN HW KEY]" } else { "[EXTERNAL CO-SIGNER]" };
        out.push_str(&format!("  PQ Key #{idx}         : 0x{} {tag}\n", hex::encode(pk)));
    }
    out.push_str(&format!("VERIFIED DEPOSIT   : {}\n", format_address(vault_addr)));
    out.push_str("===================================================================\n");
    out
}

#[derive(Deserialize)]
struct RawTransferFields {
    nonce: String,
    deadline: String,
    token: String,
    recipient: String,
    amount: String,
    #[serde(rename = "feeToken")]
    fee_token: String,
    #[serde(rename = "relayerFee")]
    relayer_fee: String,
    #[serde(rename = "feeRecipient")]
    fee_recipient: String,
}

#[derive(Deserialize)]
struct RawDirectTransferPayload {
    protocol: String,
    #[serde(rename = "chainId")]
    chain_id: u64,
    #[serde(rename = "vaultAddress")]
    vault_address: String,
    transfer: RawTransferFields,
}

#[derive(Deserialize)]
struct ComputeVaultParams {
    #[serde(rename = "ecdsaSigner")]
    ecdsa_signer: String,
    threshold: u8,
    #[serde(rename = "otherPqPubKeys", default)]
    other_pq_pub_keys: Vec<String>,
    #[serde(rename = "vaultIndex", default)]
    vault_index: u64,
}

#[derive(Deserialize)]
struct HwRequest {
    #[serde(default)]
    id: Option<serde_json::Value>,
    protocol: String,
    cmd: String,
    #[serde(rename = "accountIndex", default)]
    account_index: u32,
    payload: Option<RawDirectTransferPayload>,
    #[serde(rename = "vaultParams")]
    vault_params: Option<ComputeVaultParams>,
}

#[derive(Serialize)]
struct HwError {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<serde_json::Value>,
    ok: bool,
    error: String,
}

struct ValidatedTransfer {
    chain_id: u64,
    vault_address: [u8; 20],
    nonce: [u8; 32],
    deadline: [u8; 32],
    token: [u8; 20],
    recipient: [u8; 20],
    amount: [u8; 32],
    fee_token: [u8; 20],
    relayer_fee: [u8; 32],
    fee_recipient: [u8; 20],
    digest: [u8; 32],
}

fn parse_and_hash_direct_transfer(p: &RawDirectTransferPayload) -> Result<ValidatedTransfer, String> {
    if p.protocol != "PQVault-v1-DirectTransfer" {
        return Err("unsupported payload protocol".into());
    }
    if p.chain_id == 0 {
        return Err("chainId must be > 0".into());
    }

    let vault_address = parse_address_bytes(&p.vault_address)?;
    let nonce = parse_u256_word(&p.transfer.nonce)?;
    let deadline = parse_u256_word(&p.transfer.deadline)?;
    let token = parse_address_bytes(&p.transfer.token)?;
    let recipient = parse_address_bytes(&p.transfer.recipient)?;
    let amount = parse_u256_word(&p.transfer.amount)?;
    let fee_token = parse_address_bytes(&p.transfer.fee_token)?;
    let relayer_fee = parse_u256_word(&p.transfer.relayer_fee)?;
    let fee_recipient = parse_address_bytes(&p.transfer.fee_recipient)?;

    let domain_typehash =
        keccak256(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    let name_hash = keccak256(b"PQVault");
    let version_hash = keccak256(b"1");
    let mut chain_word = [0u8; 32];
    chain_word[24..32].copy_from_slice(&p.chain_id.to_be_bytes());
    let mut vault_word = [0u8; 32];
    vault_word[12..32].copy_from_slice(&vault_address);

    let mut dom_buf = [0u8; 32 * 5];
    dom_buf[0..32].copy_from_slice(&domain_typehash);
    dom_buf[32..64].copy_from_slice(&name_hash);
    dom_buf[64..96].copy_from_slice(&version_hash);
    dom_buf[96..128].copy_from_slice(&chain_word);
    dom_buf[128..160].copy_from_slice(&vault_word);
    let domain_sep = keccak256(&dom_buf);

    let transfer_typehash = keccak256(
        b"DirectTransfer(uint256 nonce,uint256 deadline,address token,address recipient,uint256 amount,address feeToken,uint256 relayerFee,address feeRecipient)",
    );
    let mut token_word = [0u8; 32];
    token_word[12..32].copy_from_slice(&token);
    let mut recip_word = [0u8; 32];
    recip_word[12..32].copy_from_slice(&recipient);
    let mut fee_token_word = [0u8; 32];
    fee_token_word[12..32].copy_from_slice(&fee_token);
    let mut fee_recip_word = [0u8; 32];
    fee_recip_word[12..32].copy_from_slice(&fee_recipient);

    let mut st_buf = [0u8; 32 * 9];
    st_buf[0..32].copy_from_slice(&transfer_typehash);
    st_buf[32..64].copy_from_slice(&nonce);
    st_buf[64..96].copy_from_slice(&deadline);
    st_buf[96..128].copy_from_slice(&token_word);
    st_buf[128..160].copy_from_slice(&recip_word);
    st_buf[160..192].copy_from_slice(&amount);
    st_buf[192..224].copy_from_slice(&fee_token_word);
    st_buf[224..256].copy_from_slice(&relayer_fee);
    st_buf[256..288].copy_from_slice(&fee_recip_word);
    let struct_hash = keccak256(&st_buf);

    let mut preimage = [0u8; 66];
    preimage[0] = 0x19;
    preimage[1] = 0x01;
    preimage[2..34].copy_from_slice(&domain_sep);
    preimage[34..66].copy_from_slice(&struct_hash);
    let digest = keccak256(&preimage);

    Ok(ValidatedTransfer {
        chain_id: p.chain_id,
        vault_address,
        nonce,
        deadline,
        token,
        recipient,
        amount,
        fee_token,
        relayer_fee,
        fee_recipient,
        digest,
    })
}

fn derive_account(master_seed: &[u8; 64], idx: u32) -> (Zeroizing<[u8; SK_LEN]>, [u8; PK_LEN]) {
    let mut km = Zeroizing::new(derive_key_material(master_seed, idx));
    let (sk, pk) = keygen_internal(
        km[0..16].try_into().unwrap(),
        km[16..32].try_into().unwrap(),
        km[32..48].try_into().unwrap(),
    );
    km.zeroize();
    (Zeroizing::new(sk), pk)
}

/// Formats canonical WYSIWYG confirmation screen (H-3 + HW-M2).
fn format_transfer_confirmation(v: &ValidatedTransfer, account_index: u32, signing_pk: &[u8; 32]) -> String {
    let is_eth = v.token == [0u8; 20];
    let is_fee_eth = v.fee_token == [0u8; 20];
    let has_fee = v.relayer_fee != [0u8; 32];
    let is_open_bounty = has_fee && v.fee_recipient == [0u8; 20];

    let mut out = String::new();
    out.push_str("\n========== PQVAULT HARDWARE SIGNER CONFIRMATION ==========\n");
    out.push_str(&format!("HW Account    : #{account_index} (PK 0x{})\n", hex::encode(signing_pk)));
    out.push_str(&format!("Chain ID      : {}\n", v.chain_id));
    out.push_str(&format!("Vault         : {}\n", format_address(&v.vault_address)));
    out.push_str(&format!("Nonce         : {}\n", u256_word_to_decimal(&v.nonce)));
    out.push_str(&format!(
        "Token         : {}{}\n",
        format_address(&v.token),
        if is_eth { " (Native ETH)" } else { " (ERC-20 — raw base units!)" }
    ));
    out.push_str(&format!("Recipient     : {}\n", format_address(&v.recipient)));
    if is_eth {
        out.push_str(&format!(
            "Amount        : {} ETH ({} wei)\n",
            format_wei_as_eth(&v.amount),
            u256_word_to_decimal(&v.amount)
        ));
    } else {
        out.push_str(&format!(
            "Amount (RAW)  : {} base units [VERIFY ERC-20 DECIMALS!]\n",
            u256_word_to_decimal(&v.amount)
        ));
    }
    if is_fee_eth {
        out.push_str(&format!(
            "Relayer Fee   : {} ETH ({} wei) -> {}\n",
            format_wei_as_eth(&v.relayer_fee),
            u256_word_to_decimal(&v.relayer_fee),
            format_address(&v.fee_recipient)
        ));
    } else {
        out.push_str(&format!(
            "Relayer Fee   : {} RAW base units (token {} -> {})\n",
            u256_word_to_decimal(&v.relayer_fee),
            format_address(&v.fee_token),
            format_address(&v.fee_recipient)
        ));
    }
    if is_open_bounty {
        out.push_str("*** WARNING: OPEN-BOUNTY FEE (feeRecipient = 0x00..00) — ANY MEMPOOL RELAYER CAN CLAIM THIS FEE! ***\n");
    }
    out.push_str(&format!("Deadline      : {}\n", u256_word_to_decimal(&v.deadline)));
    out.push_str(&format!("EIP-712 Digest: 0x{}\n", hex::encode(v.digest)));
    out.push_str("==========================================================\n");
    out
}

/// Displays ONLY canonically parsed fields directly on `/dev/tty` and reads explicit `YES` confirmation.
fn confirm_on_device(v: &ValidatedTransfer, account_index: u32, signing_pk: &[u8; 32], _auto_confirm: bool) -> bool {
    let summary = format_transfer_confirmation(v, account_index, signing_pk);
    #[cfg(feature = "unsafe-auto-confirm-test")]
    if _auto_confirm {
        let mut err = io::stderr().lock();
        let _ = write!(err, "{summary}[unsafe-auto-confirm-test enabled]\n");
        return true;
    }
    if let Ok(mut tty) = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty") {
        let _ = write!(tty, "{summary}Type YES on hardware device to sign: ");
        let _ = tty.flush();
        let mut resp = Vec::new();
        let mut byte = [0u8; 1];
        while resp.len() < 32 {
            match tty.read(&mut byte) {
                Ok(0) => return false,
                Ok(_) => {
                    if byte[0] == b'\n' {
                        break;
                    }
                    resp.push(byte[0]);
                }
                Err(_) => return false,
            }
        }
        return std::str::from_utf8(&resp).map(|s| s.trim() == "YES").unwrap_or(false);
    }
    false
}

/// RAII guard that disables terminal ECHO on Unix `/dev/tty` and unconditionally restores it on Drop (HW-H2).
#[cfg(unix)]
struct NoEchoGuard {
    fd: std::os::unix::io::RawFd,
    orig: libc::termios,
}

#[cfg(unix)]
impl NoEchoGuard {
    fn new(fd: std::os::unix::io::RawFd) -> Result<Self, String> {
        unsafe {
            let mut orig: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut orig) != 0 {
                return Err("failed to read /dev/tty termios attributes".into());
            }
            let mut no_echo = orig;
            no_echo.c_lflag &= !libc::ECHO;
            if libc::tcsetattr(fd, libc::TCSANOW, &no_echo) != 0 {
                return Err("failed to disable /dev/tty ECHO".into());
            }
            Ok(Self { fd, orig })
        }
    }
}

#[cfg(unix)]
impl Drop for NoEchoGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
        }
    }
}

/// Reads a secret line byte-by-byte directly from `/dev/tty` with ECHO disabled and NO unzeroized BufReader (HW-H2).
fn read_tty_secret_line(tty: &mut std::fs::File, prompt: &str) -> Result<Zeroizing<String>, String> {
    write!(tty, "{prompt}").map_err(|e| format!("tty write failed: {e}"))?;
    tty.flush().map_err(|e| format!("tty flush failed: {e}"))?;

    #[cfg(unix)]
    let _no_echo = {
        use std::os::unix::io::AsRawFd;
        NoEchoGuard::new(tty.as_raw_fd())?
    };

    let mut raw = Zeroizing::new(Vec::with_capacity(256));
    let mut byte = [0u8; 1];
    let mut got_any = false;
    loop {
        match tty.read(&mut byte) {
            Ok(0) => {
                let _ = writeln!(tty);
                if !got_any {
                    return Err("unexpected EOF while reading secret from /dev/tty".into());
                }
                break;
            }
            Ok(_) => {
                got_any = true;
                if byte[0] == b'\n' {
                    break;
                }
                if byte[0] == b'\r' {
                    continue;
                }
                if raw.len() >= MAX_SEED_FILE_BYTES {
                    let _ = writeln!(tty);
                    return Err("TTY secret input exceeds 4 KiB limit".into());
                }
                raw.push(byte[0]);
            }
            Err(e) => {
                let _ = writeln!(tty);
                return Err(format!("tty read failed: {e}"));
            }
        }
    }
    let _ = writeln!(tty);
    let s = String::from_utf8(raw.to_vec()).map_err(|_| "invalid UTF-8 on /dev/tty".to_string())?;
    Ok(Zeroizing::new(s))
}

/// Opens `--seed-file` once with `O_NOFOLLOW` (no TOCTOU), validates `fstat` regular file, owner UID,
/// `0600`/`0400` mode, and caps read at 4 KiB into a `Zeroizing<String>` (HW-M1).
fn read_seed_file_secure(path: &str) -> Result<Zeroizing<String>, String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("failed opening --seed-file (symlinks forbidden): {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed fstat on --seed-file: {e}"))?;
    if !meta.is_file() {
        return Err("--seed-file must be a regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(format!(
                "--seed-file permissions {:04o} are too open; require owner-only 0600 or 0400 (chmod 600 <file>).",
                mode
            ));
        }
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(format!(
                "--seed-file uid ({}) does not match effective uid ({})",
                meta.uid(),
                euid
            ));
        }
    }
    if meta.len() > MAX_SEED_FILE_BYTES as u64 {
        return Err(format!(
            "--seed-file exceeds maximum size ({MAX_SEED_FILE_BYTES} bytes)"
        ));
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(meta.len().min(MAX_SEED_FILE_BYTES as u64) as usize));
    file.take((MAX_SEED_FILE_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed reading --seed-file: {e}"))?;
    if buf.len() > MAX_SEED_FILE_BYTES {
        return Err(format!(
            "--seed-file exceeds maximum size ({MAX_SEED_FILE_BYTES} bytes)"
        ));
    }
    let s = String::from_utf8(buf.to_vec()).map_err(|_| "--seed-file is not valid UTF-8".to_string())?;
    Ok(Zeroizing::new(s))
}

fn load_seed_material(args: &[String]) -> Result<(Zeroizing<String>, Zeroizing<String>), String> {
    // Prefer --seed-file <path> (O_NOFOLLOW + fstat verified) or no-echo interactive /dev/tty.
    // NEVER read secrets from environment variables (readable by other user processes via ps e / /proc).
    if let Some(pos) = args.iter().position(|a| a == "--seed-file") {
        let path = args.get(pos + 1).ok_or("missing path after --seed-file")?;
        let raw = read_seed_file_secure(path)?;
        let mut lines = raw.lines();
        let mn = lines.next().unwrap_or("");
        let pass = Zeroizing::new(lines.next().unwrap_or("").nfkd().collect::<String>());
        let normalized = normalize_and_validate_mnemonic(mn)?;
        return Ok((normalized, pass));
    }

    if let Ok(mut tty) = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty") {
        let mn_in = read_tty_secret_line(
            &mut tty,
            "Enter 24-word English BIP-39 PQ seed on hardware device (input hidden): ",
        )?;
        let normalized = normalize_and_validate_mnemonic(&mn_in)?;

        let pw_in = read_tty_secret_line(
            &mut tty,
            "Optional BIP-39 passphrase (input hidden, press Enter for none): ",
        )?;
        let pass = Zeroizing::new(pw_in.nfkd().collect::<String>());
        return Ok((normalized, pass));
    }

    Err("No --seed-file provided and /dev/tty unavailable. Run on a dedicated hardware device with TTY or pass --seed-file <0600-file>.".into())
}

/// Bounded line reader preventing unbounded stdin memory/CPU DoS (M-3 + HW-L4).
/// Returns Ok(None) on EOF, Ok(Some(line)) on valid line <= max_bytes, Err(msg) if line exceeded max_bytes.
fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> Result<Option<String>, String> {
    let mut buf = Vec::new();
    let n = reader
        .take((max_bytes as u64) + 1)
        .read_until(b'\n', &mut buf)
        .map_err(|e| format!("io error: {e}"))?;
    if n == 0 {
        return Ok(None);
    }
    let content_len = if buf.ends_with(b"\n") { buf.len() - 1 } else { buf.len() };
    if content_len > max_bytes || (buf.len() > max_bytes && !buf.ends_with(b"\n")) {
        // Drain remainder of oversized line using a single reused buffer, capped at MAX_DRAIN_BYTES
        let mut drained_total = 0usize;
        let mut sink = Vec::with_capacity(4096);
        while !buf.ends_with(b"\n") && drained_total < MAX_DRAIN_BYTES {
            sink.clear();
            let drained = reader
                .take(4096)
                .read_until(b'\n', &mut sink)
                .map_err(|e| format!("io error while draining oversized line: {e}"))?;
            if drained == 0 {
                break;
            }
            drained_total += drained;
            if sink.ends_with(b"\n") {
                break;
            }
        }
        return Err(format!("request line exceeds {max_bytes} byte limit"));
    }
    let s = String::from_utf8(buf).map_err(|_| "invalid UTF-8 in request".to_string())?;
    Ok(Some(s))
}

fn emit_err<W: Write>(out: &mut W, id: Option<serde_json::Value>, msg: impl Into<String>) {
    let payload = HwError {
        id,
        ok: false,
        error: msg.into(),
    };
    if let Ok(s) = serde_json::to_string(&payload) {
        let _ = writeln!(out, "{s}");
        let _ = out.flush();
    }
}

fn attach_id(mut obj: serde_json::Value, id: Option<serde_json::Value>) -> serde_json::Value {
    if let (Some(req_id), Some(map)) = (id, obj.as_object_mut()) {
        map.insert("id".into(), req_id);
    }
    obj
}

fn main() {
    let args: Vec<String> = std::env::args().collect();

    #[cfg(feature = "unsafe-auto-confirm-test")]
    let auto_confirm = args.iter().any(|a| a == "--auto-confirm-test");
    #[cfg(not(feature = "unsafe-auto-confirm-test"))]
    let auto_confirm = {
        if args.iter().any(|a| a == "--auto-confirm-test") {
            eprintln!("ERROR: --auto-confirm-test is disabled in production builds.");
            std::process::exit(2);
        }
        false
    };

    let (mnemonic, passphrase) = match load_seed_material(&args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("PQVault Hardware Signer error: {e}");
            std::process::exit(1);
        }
    };

    let mut salt = Zeroizing::new(Vec::with_capacity(8 + passphrase.len()));
    salt.extend_from_slice(b"mnemonic");
    salt.extend_from_slice(passphrase.as_bytes());
    let mut master_seed = Zeroizing::new([0u8; 64]);
    pbkdf2_hmac::<Sha512>(mnemonic.as_bytes(), &salt, 2048, &mut *master_seed);
    drop(mnemonic);
    drop(passphrase);
    drop(salt);

    let canonical_factory = parse_address_bytes(CANONICAL_FACTORY_HEX).unwrap();
    let canonical_impl = parse_address_bytes(CANONICAL_IMPL_HEX).unwrap();

    let stdin = io::stdin();
    let mut stdin_lock = stdin.lock();
    let mut stdout = io::stdout();

    loop {
        let line = match read_bounded_line(&mut stdin_lock, MAX_LINE_BYTES) {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(e) => {
                emit_err(&mut stdout, None, e);
                continue;
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: HwRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                emit_err(&mut stdout, None, e.to_string());
                continue;
            }
        };
        let req_id = req.id.clone();
        if req.protocol != HW_PROTOCOL {
            emit_err(&mut stdout, req_id, "unsupported protocol");
            continue;
        }

        match req.cmd.as_str() {
            "GET_INFO" => {
                let resp = attach_id(
                    serde_json::json!({
                        "ok": true,
                        "device": "PQVault Native Rust Hardware Signer",
                        "scheme": "SLH-DSA-SHA2-128s",
                        "standard": "NIST FIPS 205 (Pure Algorithm 22)",
                        "protocol": HW_PROTOCOL,
                    }),
                    req_id,
                );
                let _ = writeln!(stdout, "{resp}");
            }
            "GET_PUBKEY" => {
                let (sk, pk) = derive_account(&master_seed, req.account_index);
                drop(sk);
                eprintln!("[PQVault HW] Displayed PK (account #{}): 0x{}", req.account_index, hex::encode(pk));
                let resp = attach_id(
                    serde_json::json!({
                        "ok": true,
                        "accountIndex": req.account_index,
                        "publicKey": format!("0x{}", hex::encode(pk)),
                    }),
                    req_id,
                );
                let _ = writeln!(stdout, "{resp}");
            }
            "COMPUTE_VAULT_ADDRESS" => {
                let Some(vp) = req.vault_params else {
                    emit_err(&mut stdout, req_id, "missing vaultParams");
                    continue;
                };
                let (sk, own_pk) = derive_account(&master_seed, req.account_index);
                drop(sk);

                let result = (|| -> Result<([u8; 20], [u8; 20], Vec<[u8; 32]>), String> {
                    let ecdsa = parse_address_bytes(&vp.ecdsa_signer)?;
                    let mut all_pks = vec![own_pk];
                    for k_hex in &vp.other_pq_pub_keys {
                        all_pks.push(parse_bytes32(k_hex)?);
                    }
                    let (vault_addr, sorted_pks) = compute_counterfactual_address_on_device(
                        canonical_factory,
                        canonical_impl,
                        ecdsa,
                        vp.threshold,
                        all_pks,
                        vp.vault_index,
                    )?;
                    Ok((ecdsa, vault_addr, sorted_pks))
                })();

                match result {
                    Ok((ecdsa, vault_addr, sorted_pks)) => {
                        let vault_hex = format_address(&vault_addr);
                        let pk_hexes: Vec<String> = sorted_pks.iter().map(|k| format!("0x{}", hex::encode(k))).collect();
                        let display = format_vault_verification_display(
                            &canonical_factory,
                            &canonical_impl,
                            req.account_index,
                            &own_pk,
                            &ecdsa,
                            vp.threshold,
                            vp.vault_index,
                            &sorted_pks,
                            &vault_addr,
                        );
                        eprint!("{display}");
                        let resp = attach_id(
                            serde_json::json!({
                                "ok": true,
                                "accountIndex": req.account_index,
                                "vaultAddress": vault_hex,
                                "ownPublicKey": format!("0x{}", hex::encode(own_pk)),
                                "pqPubKeys": pk_hexes,
                            }),
                            req_id,
                        );
                        let _ = writeln!(stdout, "{resp}");
                    }
                    Err(e) => {
                        emit_err(&mut stdout, req_id, e);
                        continue;
                    }
                }
            }
            "SIGN_DIRECT_TRANSFER" => {
                let Some(payload) = req.payload else {
                    emit_err(&mut stdout, req_id, "missing payload");
                    continue;
                };
                match parse_and_hash_direct_transfer(&payload) {
                    Ok(validated) => {
                        let (sk, pk) = derive_account(&master_seed, req.account_index);
                        if !confirm_on_device(&validated, req.account_index, &pk, auto_confirm) {
                            drop(sk);
                            emit_err(&mut stdout, req_id, "User rejected on hardware device");
                            continue;
                        }
                        let mut addrnd = Zeroizing::new([0u8; 16]);
                        if getrandom::getrandom(&mut *addrnd).is_err() {
                            drop(sk);
                            drop(addrnd);
                            emit_err(&mut stdout, req_id, "Hardware CSPRNG failed");
                            continue;
                        }
                        let Some(sig) = sign_pure(&sk, &validated.digest, TRANSFER_CTX, Some(&*addrnd)) else {
                            drop(sk);
                            drop(addrnd);
                            emit_err(&mut stdout, req_id, "SLH-DSA signing failed");
                            continue;
                        };
                        drop(sk);
                        drop(addrnd);
                        if !verify_pure(&pk, &validated.digest, TRANSFER_CTX, &sig) {
                            emit_err(&mut stdout, req_id, "Internal self-verification failed");
                            continue;
                        }
                        let resp = attach_id(
                            serde_json::json!({
                                "ok": true,
                                "protocol": "PQVault-v1-Signature",
                                "context": "PQVault-v1-transfer",
                                "digest": format!("0x{}", hex::encode(validated.digest)),
                                "publicKey": format!("0x{}", hex::encode(pk)),
                                "signature": format!("0x{}", hex::encode(sig)),
                            }),
                            req_id,
                        );
                        let _ = writeln!(stdout, "{resp}");
                    }
                    Err(e) => {
                        emit_err(&mut stdout, req_id, e);
                        continue;
                    }
                }
            }
            _ => {
                emit_err(&mut stdout, req_id, "unknown cmd");
                continue;
            }
        }
        let _ = stdout.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_eip55_checksum_and_eth_formatting() {
        let factory = parse_address_bytes(CANONICAL_FACTORY_HEX).unwrap();
        assert_eq!(format_address(&factory), CANONICAL_FACTORY_HEX);
        let impl_a = parse_address_bytes(CANONICAL_IMPL_HEX).unwrap();
        assert_eq!(format_address(&impl_a), CANONICAL_IMPL_HEX);

        assert_eq!(format_wei_as_eth(&parse_u256_word("0").unwrap()), "0");
        assert_eq!(format_wei_as_eth(&parse_u256_word("1000000000000000000").unwrap()), "1");
        assert_eq!(format_wei_as_eth(&parse_u256_word("1250000000000000000").unwrap()), "1.25");
        assert_eq!(format_wei_as_eth(&parse_u256_word("1").unwrap()), "0.000000000000000001");
    }

    #[test]
    fn test_h3_parse_u256_strict_and_canonical_decimal() {
        assert!(parse_u256_word("0x").is_err(), "empty 0x must fail");
        assert!(parse_u256_word("0X").is_err(), "empty 0X must fail");
        assert!(parse_u256_word("100\n").is_err(), "trailing newline must fail");
        assert!(parse_u256_word("\r100").is_err(), "leading CR must fail");
        assert!(parse_u256_word(" 100 ").is_err(), "whitespace must fail");
        assert!(parse_u256_word("").is_err(), "empty string must fail");
        assert!(parse_u256_word("-1").is_err(), "negative must fail");

        let w0 = parse_u256_word("0").unwrap();
        assert_eq!(u256_word_to_decimal(&w0), "0");
        let w1 = parse_u256_word("1000000000000000000").unwrap();
        assert_eq!(u256_word_to_decimal(&w1), "1000000000000000000");
        let wmax = parse_u256_word("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff").unwrap();
        assert_eq!(
            u256_word_to_decimal(&wmax),
            "115792089237316195423570985008687907853269984665640564039457584007913129639935"
        );
    }

    #[test]
    fn test_c3_vault_display_shows_all_cosigners_account_index_and_warning() {
        let factory = parse_address_bytes(CANONICAL_FACTORY_HEX).unwrap();
        let impl_a = parse_address_bytes(CANONICAL_IMPL_HEX).unwrap();
        let own_pk = [0x11u8; 32];
        let ext_pk = [0x22u8; 32];
        let ecdsa = [0x33u8; 20];
        let (vault_addr, sorted) =
            compute_counterfactual_address_on_device(factory, impl_a, ecdsa, 2, vec![own_pk, ext_pk], 0).unwrap();
        let display = format_vault_verification_display(&factory, &impl_a, 3, &own_pk, &ecdsa, 2, 0, &sorted, &vault_addr);
        assert!(display.contains("HW Account Index   : #3"));
        assert!(display.contains("Total PQ Signers   : 2"));
        assert!(display.contains("[OWN HW KEY]"));
        assert!(display.contains("[EXTERNAL CO-SIGNER]"));
        assert!(display.contains("EXTERNAL PQ CO-SIGNER KEY(S) INCLUDED"));
        assert!(display.contains(&format!("0x{}", hex::encode(ext_pk))));
    }

    #[test]
    fn test_m3_bounded_line_reader_exact_boundary_and_oversized() {
        let exact = format!("{}\n", "B".repeat(64));
        let mut cursor_ok = io::Cursor::new(exact.into_bytes());
        assert_eq!(read_bounded_line(&mut cursor_ok, 64).unwrap().unwrap().trim().len(), 64);

        let over_by_1 = format!("{}\n", "B".repeat(65));
        let mut cursor_over = io::Cursor::new(over_by_1.into_bytes());
        assert!(read_bounded_line(&mut cursor_over, 64).is_err(), "65-byte line must exceed 64-byte limit");

        let oversized = format!("{}\n{{\"ok\":true}}\n", "A".repeat(128));
        let mut cursor = io::Cursor::new(oversized.into_bytes());
        assert!(read_bounded_line(&mut cursor, 64).is_err(), "oversized line must be rejected");
        let next = read_bounded_line(&mut cursor, 64).unwrap().unwrap();
        assert_eq!(next.trim(), "{\"ok\":true}", "framing must recover cleanly after oversized line");
    }

    #[cfg(unix)]
    #[test]
    fn test_h2_m1_seed_file_rejects_open_perms_and_symlinks() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let path = std::env::temp_dir().join(format!("pqvault_perm_test_{}.txt", std::process::id()));
        let link = std::env::temp_dir().join(format!("pqvault_perm_link_{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&link);
        std::fs::write(&path, "test\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_seed_file_secure(path.to_str().unwrap()).is_err(), "0644 must be rejected");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_seed_file_secure(path.to_str().unwrap()).is_ok(), "0600 regular file must succeed");

        symlink(&path, &link).unwrap();
        assert!(read_seed_file_secure(link.to_str().unwrap()).is_err(), "O_NOFOLLOW must reject symlink");

        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&path);
    }
}
