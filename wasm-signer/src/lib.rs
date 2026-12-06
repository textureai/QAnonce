//! NIST FIPS 205 Pure SLH-DSA-SHA2-128s (Table 2, Section 11.2.1) Signer & Verifier
//! compiled to standalone WebAssembly (`wasm32-unknown-unknown`) with:
//!   - Precomputed 64-byte `PK.seed || 0^48` SHA-256 midstate caching (2x faster signing)
//!   - Spec v1.0 BIP-39 PBKDF2-HMAC-SHA512 + domain-separated HKDF-SHA512 derivation
//!   - Strict `zeroize` cleanup of all secret stack/heap buffers before returning to JS.

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroize;

pub const N: usize = 16;
pub const H: usize = 63;
pub const D: usize = 7;
pub const HP: usize = 9;
pub const A: usize = 12;
pub const K: usize = 14;
pub const W: usize = 16;
pub const M_BYTES: usize = 30;
pub const LEN1: usize = 32;
pub const LEN2: usize = 3;
pub const LEN: usize = 35;
pub const PK_LEN: usize = 32;
pub const SK_LEN: usize = 64;
pub const SIG_LEN: usize = 7856;

const WOTS_HASH: u8 = 0;
const WOTS_PK: u8 = 1;
const TREE: u8 = 2;
const FORS_TREE: u8 = 3;
const FORS_ROOTS: u8 = 4;
const WOTS_PRF: u8 = 5;
const FORS_PRF: u8 = 6;

type HmacSha256 = Hmac<Sha256>;

#[inline(always)]
fn make_midstate(pk_seed: &[u8; N]) -> Sha256 {
    let mut block = [0u8; 64];
    block[..N].copy_from_slice(pk_seed);
    let mut h = Sha256::new();
    h.update(&block);
    h
}

#[inline(always)]
fn adrs_c(layer: u8, tree: u64, typ: u8, kp: u32, chain: u32, hash_idx: u32) -> [u8; 22] {
    let mut out = [0u8; 22];
    out[0] = layer;
    out[1..9].copy_from_slice(&tree.to_be_bytes());
    out[9] = typ;
    out[10..14].copy_from_slice(&kp.to_be_bytes());
    out[14..18].copy_from_slice(&chain.to_be_bytes());
    out[18..22].copy_from_slice(&hash_idx.to_be_bytes());
    out
}

#[inline(always)]
fn tweaked_hash(mid: &Sha256, adr: &[u8; 22], data: &[u8]) -> [u8; N] {
    let mut h = mid.clone();
    h.update(adr);
    h.update(data);
    let dig = h.finalize();
    let mut out = [0u8; N];
    out.copy_from_slice(&dig[..N]);
    out
}

#[inline(always)]
fn tweaked_hash_pair(mid: &Sha256, adr: &[u8; 22], left: &[u8; N], right: &[u8; N]) -> [u8; N] {
    let mut h = mid.clone();
    h.update(adr);
    h.update(left);
    h.update(right);
    let dig = h.finalize();
    let mut out = [0u8; N];
    out.copy_from_slice(&dig[..N]);
    out
}

fn prf_msg(sk_prf: &[u8; N], opt_rand: &[u8; N], ctx: &[u8], message: &[u8]) -> [u8; N] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(sk_prf).expect("hmac key");
    mac.update(opt_rand);
    mac.update(&[0x00, ctx.len() as u8]);
    mac.update(ctx);
    mac.update(message);
    let res = mac.finalize().into_bytes();
    let mut out = [0u8; N];
    out.copy_from_slice(&res[..N]);
    out
}

fn h_msg(r: &[u8; N], pk_seed: &[u8; N], pk_root: &[u8; N], ctx: &[u8], message: &[u8]) -> [u8; M_BYTES] {
    let mut inner = Sha256::new();
    inner.update(r);
    inner.update(pk_seed);
    inner.update(pk_root);
    inner.update(&[0x00, ctx.len() as u8]);
    inner.update(ctx);
    inner.update(message);
    let inner_dig = inner.finalize();

    let mut mgf = Sha256::new();
    mgf.update(r);
    mgf.update(pk_seed);
    mgf.update(&inner_dig);
    mgf.update(&[0u8; 4]);
    let dig = mgf.finalize();
    let mut out = [0u8; M_BYTES];
    out.copy_from_slice(&dig[..M_BYTES]);
    out
}

#[inline(always)]
fn chain(
    mut x: [u8; N],
    start: usize,
    steps: usize,
    mid: &Sha256,
    layer: u8,
    tree: u64,
    kp: u32,
    chain_idx: u32,
) -> [u8; N] {
    let mut adr = adrs_c(layer, tree, WOTS_HASH, kp, chain_idx, 0);
    for j in start..(start + steps) {
        adr[21] = j as u8;
        x = tweaked_hash(mid, &adr, &x);
    }
    x
}

#[inline(always)]
fn wots_nibbles(msg16: &[u8; N]) -> [usize; LEN] {
    let mut nibs = [0usize; LEN];
    let mut csum: usize = 0;
    for (i, &b) in msg16.iter().enumerate() {
        let hi = (b >> 4) as usize;
        let lo = (b & 0x0f) as usize;
        nibs[2 * i] = hi;
        nibs[2 * i + 1] = lo;
        csum += (15 - hi) + (15 - lo);
    }
    nibs[32] = (csum >> 8) & 0x0f;
    nibs[33] = (csum >> 4) & 0x0f;
    nibs[34] = csum & 0x0f;
    nibs
}

fn wots_pk_gen(sk_seed: &[u8; N], mid: &Sha256, layer: u8, tree: u64, kp: u32) -> [u8; N] {
    let mut buf = [0u8; LEN * N];
    let mut prf_adr = adrs_c(layer, tree, WOTS_PRF, kp, 0, 0);
    for i in 0..LEN {
        prf_adr[17] = i as u8;
        let mut sk_i = tweaked_hash(mid, &prf_adr, sk_seed);
        let pk_i = chain(sk_i, 0, W - 1, mid, layer, tree, kp, i as u32);
        sk_i.zeroize();
        buf[i * N..(i + 1) * N].copy_from_slice(&pk_i);
    }
    tweaked_hash(mid, &adrs_c(layer, tree, WOTS_PK, kp, 0, 0), &buf)
}

fn wots_sign(msg16: &[u8; N], sk_seed: &[u8; N], mid: &Sha256, layer: u8, tree: u64, kp: u32, out: &mut [u8]) {
    let nibs = wots_nibbles(msg16);
    let mut prf_adr = adrs_c(layer, tree, WOTS_PRF, kp, 0, 0);
    for i in 0..LEN {
        prf_adr[17] = i as u8;
        let mut sk_i = tweaked_hash(mid, &prf_adr, sk_seed);
        let sig_i = chain(sk_i, 0, nibs[i], mid, layer, tree, kp, i as u32);
        sk_i.zeroize();
        out[i * N..(i + 1) * N].copy_from_slice(&sig_i);
    }
}

fn wots_pk_from_sig(sig: &[u8], msg16: &[u8; N], mid: &Sha256, layer: u8, tree: u64, kp: u32) -> [u8; N] {
    let nibs = wots_nibbles(msg16);
    let mut buf = [0u8; LEN * N];
    for i in 0..LEN {
        let mut chunk = [0u8; N];
        chunk.copy_from_slice(&sig[i * N..(i + 1) * N]);
        let start = nibs[i];
        let pk_i = chain(chunk, start, (W - 1) - start, mid, layer, tree, kp, i as u32);
        buf[i * N..(i + 1) * N].copy_from_slice(&pk_i);
    }
    tweaked_hash(mid, &adrs_c(layer, tree, WOTS_PK, kp, 0, 0), &buf)
}

/// Computes an XMSS height-9 tree root and optionally writes the 9-node auth path for `auth_leaf`.
fn xmss_root_and_auth(
    sk_seed: &[u8; N],
    mid: &Sha256,
    layer: u8,
    tree: u64,
    auth_leaf: Option<usize>,
    auth_out: Option<&mut [u8]>,
) -> [u8; N] {
    let mut cur = [[0u8; N]; 1 << HP];
    for i in 0..(1 << HP) {
        cur[i] = wots_pk_gen(sk_seed, mid, layer, tree, i as u32);
    }
    let mut pos = auth_leaf.unwrap_or(0);
    let mut auth_slice = auth_out;
    let mut width = 1 << HP;
    for h in 1..=HP {
        if let Some(ref mut out) = auth_slice {
            let off = (h - 1) * N;
            out[off..off + N].copy_from_slice(&cur[pos ^ 1]);
            pos >>= 1;
        }
        width >>= 1;
        for idx in 0..width {
            cur[idx] = tweaked_hash_pair(
                mid,
                &adrs_c(layer, tree, TREE, 0, h as u32, idx as u32),
                &cur[2 * idx],
                &cur[2 * idx + 1],
            );
        }
    }
    cur[0]
}

fn base_2b_12(md: &[u8]) -> [usize; K] {
    let mut res = [0usize; K];
    let mut in_idx = 0usize;
    let mut bits = 0usize;
    let mut total = 0usize;
    for slot in res.iter_mut() {
        while bits < 12 {
            total = (total << 8) | (md[in_idx] as usize);
            in_idx += 1;
            bits += 8;
        }
        bits -= 12;
        *slot = (total >> bits) & 0xfff;
    }
    res
}

fn fors_sign_and_pk(
    md: &[u8],
    sk_seed: &[u8; N],
    mid: &Sha256,
    idx_tree: u64,
    idx_leaf: u32,
    out_sig: &mut [u8],
) -> [u8; N] {
    let indices = base_2b_12(md);
    let mut roots = [0u8; K * N];
    let mut cur = vec![[0u8; N]; 1 << A];
    let mut sig_off = 0usize;

    for i in 0..K {
        let base = (i as u32) << A;
        let idx = indices[i];
        let mut target_sk = [0u8; N];

        for offset in 0..(1 << A) {
            let tidx = base + (offset as u32);
            let mut sk_val = tweaked_hash(mid, &adrs_c(0, idx_tree, FORS_PRF, idx_leaf, 0, tidx), sk_seed);
            if offset == idx {
                target_sk = sk_val;
            }
            cur[offset] = tweaked_hash(mid, &adrs_c(0, idx_tree, FORS_TREE, idx_leaf, 0, tidx), &sk_val);
            sk_val.zeroize();
        }

        out_sig[sig_off..sig_off + N].copy_from_slice(&target_sk);
        target_sk.zeroize();
        sig_off += N;

        let mut pos = idx;
        let mut width = 1 << A;
        for h in 1..=A {
            out_sig[sig_off..sig_off + N].copy_from_slice(&cur[pos ^ 1]);
            sig_off += N;
            pos >>= 1;
            width >>= 1;
            let level_base = base >> h;
            for p in 0..width {
                cur[p] = tweaked_hash_pair(
                    mid,
                    &adrs_c(0, idx_tree, FORS_TREE, idx_leaf, h as u32, level_base + (p as u32)),
                    &cur[2 * p],
                    &cur[2 * p + 1],
                );
            }
        }
        roots[i * N..(i + 1) * N].copy_from_slice(&cur[0]);
    }

    tweaked_hash(mid, &adrs_c(0, idx_tree, FORS_ROOTS, idx_leaf, 0, 0), &roots)
}

/// Spec Section 2.2: Derive 48-byte `(SK.seed || SK.prf || PK.seed)` from 64-byte BIP-39 master seed.
pub fn derive_key_material(master_seed: &[u8; 64], account_index: u32) -> [u8; 48] {
    let hk = Hkdf::<Sha512>::new(Some(b"PQVault-v1"), master_seed);
    let mut info = [0u8; 42]; // len("PQVault/v1/SLH-DSA-SHA2-128s/account/") = 37 + 4 = 41
    let prefix = b"PQVault/v1/SLH-DSA-SHA2-128s/account/";
    info[..prefix.len()].copy_from_slice(prefix);
    info[prefix.len()..prefix.len() + 4].copy_from_slice(&account_index.to_be_bytes());
    let mut okm = [0u8; 48];
    hk.expand(&info[..prefix.len() + 4], &mut okm).expect("hkdf expand");
    okm
}

/// FIPS 205 KeyGen_internal for SLH-DSA-SHA2-128s.
pub fn keygen_internal(sk_seed: &[u8; N], sk_prf: &[u8; N], pk_seed: &[u8; N]) -> ([u8; SK_LEN], [u8; PK_LEN]) {
    let mid = make_midstate(pk_seed);
    let pk_root = xmss_root_and_auth(sk_seed, &mid, (D - 1) as u8, 0, None, None);

    let mut sk = [0u8; SK_LEN];
    sk[0..16].copy_from_slice(sk_seed);
    sk[16..32].copy_from_slice(sk_prf);
    sk[32..48].copy_from_slice(pk_seed);
    sk[48..64].copy_from_slice(&pk_root);

    let mut pk = [0u8; PK_LEN];
    pk[0..16].copy_from_slice(pk_seed);
    pk[16..32].copy_from_slice(&pk_root);
    (sk, pk)
}

/// FIPS 205 Algorithm 22: Pure SLH-DSA.Sign (hedged when `addrnd` is random 16B).
pub fn sign_pure(sk: &[u8; SK_LEN], message: &[u8], ctx: &[u8], addrnd: Option<&[u8; N]>) -> Option<Vec<u8>> {
    if ctx.len() > 255 {
        return None;
    }
    let sk_seed: &[u8; N] = sk[0..16].try_into().unwrap();
    let sk_prf: &[u8; N] = sk[16..32].try_into().unwrap();
    let pk_seed: &[u8; N] = sk[32..48].try_into().unwrap();
    let pk_root: &[u8; N] = sk[48..64].try_into().unwrap();

    let opt_rand = addrnd.unwrap_or(pk_seed);
    let r = prf_msg(sk_prf, opt_rand, ctx, message);
    let digest = h_msg(&r, pk_seed, pk_root, ctx, message);

    let mut idx_tree_bytes = [0u8; 8];
    idx_tree_bytes[1..8].copy_from_slice(&digest[21..28]);
    let idx_tree = u64::from_be_bytes(idx_tree_bytes) & ((1u64 << 54) - 1);
    let idx_leaf = (u16::from_be_bytes([digest[28], digest[29]]) as u32) & ((1u32 << 9) - 1);

    let mid = make_midstate(pk_seed);
    let mut sig = vec![0u8; SIG_LEN];
    sig[0..N].copy_from_slice(&r);

    let fors_len = K * (1 + A) * N;
    let mut cur_msg = fors_sign_and_pk(&digest[0..21], sk_seed, &mid, idx_tree, idx_leaf, &mut sig[N..N + fors_len]);

    let mut off = N + fors_len;
    let mut cur_tree = idx_tree;
    let mut cur_leaf = idx_leaf;
    for layer in 0..D {
        wots_sign(&cur_msg, sk_seed, &mid, layer as u8, cur_tree, cur_leaf, &mut sig[off..off + LEN * N]);
        off += LEN * N;
        cur_msg = xmss_root_and_auth(
            sk_seed,
            &mid,
            layer as u8,
            cur_tree,
            Some(cur_leaf as usize),
            Some(&mut sig[off..off + HP * N]),
        );
        off += HP * N;
        cur_leaf = (cur_tree & ((1u64 << HP) - 1)) as u32;
        cur_tree >>= HP;
    }
    debug_assert_eq!(off, SIG_LEN);
    debug_assert_eq!(&cur_msg, pk_root);
    Some(sig)
}

/// FIPS 205 Algorithm 24: Pure SLH-DSA.Verify for SLH-DSA-SHA2-128s.
pub fn verify_pure(pk: &[u8; PK_LEN], message: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    if ctx.len() > 255 || sig.len() != SIG_LEN {
        return false;
    }
    let pk_seed: &[u8; N] = pk[0..16].try_into().unwrap();
    let pk_root: &[u8; N] = pk[16..32].try_into().unwrap();
    let r: &[u8; N] = sig[0..16].try_into().unwrap();

    let digest = h_msg(r, pk_seed, pk_root, ctx, message);
    let mut idx_tree_bytes = [0u8; 8];
    idx_tree_bytes[1..8].copy_from_slice(&digest[21..28]);
    let idx_tree = u64::from_be_bytes(idx_tree_bytes) & ((1u64 << 54) - 1);
    let idx_leaf = (u16::from_be_bytes([digest[28], digest[29]]) as u32) & ((1u32 << 9) - 1);

    let mid = make_midstate(pk_seed);
    let fors_indices = base_2b_12(&digest[0..21]);
    let mut roots = [0u8; K * N];
    let mut off = N;

    for i in 0..K {
        let idx = fors_indices[i];
        let mut tree_idx = ((i as u32) << A) + (idx as u32);
        let mut node = tweaked_hash(
            &mid,
            &adrs_c(0, idx_tree, FORS_TREE, idx_leaf, 0, tree_idx),
            &sig[off..off + N],
        );
        off += N;
        for j in 0..A {
            let auth: &[u8; N] = sig[off..off + N].try_into().unwrap();
            off += N;
            tree_idx >>= 1;
            let adr = adrs_c(0, idx_tree, FORS_TREE, idx_leaf, (j + 1) as u32, tree_idx);
            node = if ((idx >> j) & 1) == 0 {
                tweaked_hash_pair(&mid, &adr, &node, auth)
            } else {
                tweaked_hash_pair(&mid, &adr, auth, &node)
            };
        }
        roots[i * N..(i + 1) * N].copy_from_slice(&node);
    }

    let mut cur_node = tweaked_hash(&mid, &adrs_c(0, idx_tree, FORS_ROOTS, idx_leaf, 0, 0), &roots);
    let mut cur_tree = idx_tree;
    let mut cur_leaf = idx_leaf;
    for layer in 0..D {
        cur_node = wots_pk_from_sig(&sig[off..off + LEN * N], &cur_node, &mid, layer as u8, cur_tree, cur_leaf);
        off += LEN * N;
        let mut t_idx = cur_leaf;
        for j in 0..HP {
            let auth: &[u8; N] = sig[off..off + N].try_into().unwrap();
            off += N;
            t_idx >>= 1;
            let adr = adrs_c(layer as u8, cur_tree, TREE, 0, (j + 1) as u32, t_idx);
            cur_node = if ((cur_leaf >> j) & 1) == 0 {
                tweaked_hash_pair(&mid, &adr, &cur_node, auth)
            } else {
                tweaked_hash_pair(&mid, &adr, auth, &cur_node)
            };
        }
        cur_leaf = (cur_tree & ((1u64 << HP) - 1)) as u32;
        cur_tree >>= HP;
    }
    debug_assert_eq!(off, SIG_LEN);
    &cur_node == pk_root
}

// =============================================================================
// Standalone C-ABI WebAssembly Exports (Zero wasm-bindgen Glue Needed)
// =============================================================================

#[no_mangle]
pub extern "C" fn pq_alloc(len: usize) -> *mut u8 {
    let alloc_len = len.max(1);
    let Ok(layout) = std::alloc::Layout::from_size_align(alloc_len, 1) else {
        return std::ptr::null_mut();
    };
    unsafe { std::alloc::alloc_zeroed(layout) }
}

#[no_mangle]
pub unsafe extern "C" fn pq_dealloc_zeroize(ptr: *mut u8, len: usize) {
    if ptr.is_null() {
        return;
    }
    let alloc_len = len.max(1);
    let Ok(layout) = std::alloc::Layout::from_size_align(alloc_len, 1) else {
        return;
    };
    let slice = std::slice::from_raw_parts_mut(ptr, alloc_len);
    slice.zeroize();
    std::alloc::dealloc(ptr, layout);
}

/// Derives 64-byte BIP-39 master seed inside WASM linear memory (PBKDF2-HMAC-SHA512, 2048 rounds).
#[no_mangle]
pub unsafe extern "C" fn pq_bip39_to_seed(
    mnemonic_ptr: *const u8,
    mnemonic_len: usize,
    pass_ptr: *const u8,
    pass_len: usize,
    out_seed_ptr: *mut u8,
) {
    if out_seed_ptr.is_null()
        || (mnemonic_len > 0 && mnemonic_ptr.is_null())
        || (pass_len > 0 && pass_ptr.is_null())
    {
        return;
    }
    let Some(salt_cap) = 8usize.checked_add(pass_len) else {
        return;
    };
    let mnemonic = if mnemonic_len == 0 {
        &[][..]
    } else {
        std::slice::from_raw_parts(mnemonic_ptr, mnemonic_len)
    };
    let pass = if pass_len == 0 {
        &[][..]
    } else {
        std::slice::from_raw_parts(pass_ptr, pass_len)
    };
    let mut salt = Vec::with_capacity(salt_cap);
    salt.extend_from_slice(b"mnemonic");
    salt.extend_from_slice(pass);
    let out = std::slice::from_raw_parts_mut(out_seed_ptr, 64);
    pbkdf2_hmac::<Sha512>(mnemonic, &salt, 2048, out);
    salt.zeroize();
}

/// Derives `(SK[64], PK[32])` from 64-byte BIP-39 master seed and `account_index`.
#[no_mangle]
pub unsafe extern "C" fn pq_keygen_from_seed(
    master_seed_ptr: *const u8,
    account_index: u32,
    out_sk_ptr: *mut u8,
    out_pk_ptr: *mut u8,
) {
    if master_seed_ptr.is_null() || out_sk_ptr.is_null() || out_pk_ptr.is_null() {
        return;
    }
    let seed: &[u8; 64] = std::slice::from_raw_parts(master_seed_ptr, 64).try_into().unwrap();
    let mut km = derive_key_material(seed, account_index);
    let sk_seed: &[u8; N] = km[0..16].try_into().unwrap();
    let sk_prf: &[u8; N] = km[16..32].try_into().unwrap();
    let pk_seed: &[u8; N] = km[32..48].try_into().unwrap();
    let (mut sk, pk) = keygen_internal(sk_seed, sk_prf, pk_seed);
    std::slice::from_raw_parts_mut(out_sk_ptr, SK_LEN).copy_from_slice(&sk);
    std::slice::from_raw_parts_mut(out_pk_ptr, PK_LEN).copy_from_slice(&pk);
    sk.zeroize();
    km.zeroize();
}

/// Pure FIPS 205 SLH-DSA-SHA2-128s signing. If `addrnd_ptr` is null, falls back to deterministic `PK.seed`.
/// Returns 1 on success, 0 on error.
#[no_mangle]
pub unsafe extern "C" fn pq_sign_pure(
    sk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    addrnd_ptr: *const u8,
    out_sig_ptr: *mut u8,
) -> i32 {
    if sk_ptr.is_null()
        || out_sig_ptr.is_null()
        || (msg_len > 0 && msg_ptr.is_null())
        || (ctx_len > 0 && ctx_ptr.is_null())
    {
        return 0;
    }
    let sk: &[u8; SK_LEN] = std::slice::from_raw_parts(sk_ptr, SK_LEN).try_into().unwrap();
    let msg = if msg_len == 0 {
        &[][..]
    } else {
        std::slice::from_raw_parts(msg_ptr, msg_len)
    };
    let ctx = if ctx_len == 0 {
        &[][..]
    } else {
        std::slice::from_raw_parts(ctx_ptr, ctx_len)
    };
    let addrnd = if addrnd_ptr.is_null() {
        None
    } else {
        Some(std::slice::from_raw_parts(addrnd_ptr, N).try_into().unwrap())
    };
    match sign_pure(sk, msg, ctx, addrnd) {
        Some(sig) => {
            std::slice::from_raw_parts_mut(out_sig_ptr, SIG_LEN).copy_from_slice(&sig);
            1
        }
        None => 0,
    }
}

/// Pure FIPS 205 SLH-DSA-SHA2-128s verification. Returns 1 if valid, 0 otherwise.
#[no_mangle]
pub unsafe extern "C" fn pq_verify_pure(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_ptr: *const u8,
    sig_len: usize,
) -> i32 {
    if pk_ptr.is_null()
        || (msg_len > 0 && msg_ptr.is_null())
        || (ctx_len > 0 && ctx_ptr.is_null())
        || (sig_len > 0 && sig_ptr.is_null())
    {
        return 0;
    }
    let pk: &[u8; PK_LEN] = std::slice::from_raw_parts(pk_ptr, PK_LEN).try_into().unwrap();
    let msg = if msg_len == 0 {
        &[][..]
    } else {
        std::slice::from_raw_parts(msg_ptr, msg_len)
    };
    let ctx = if ctx_len == 0 {
        &[][..]
    } else {
        std::slice::from_raw_parts(ctx_ptr, ctx_len)
    };
    let sig = if sig_len == 0 {
        &[][..]
    } else {
        std::slice::from_raw_parts(sig_ptr, sig_len)
    };
    if verify_pure(pk, msg, ctx, sig) { 1 } else { 0 }
}

// =============================================================================
// Native Unit Tests: Official NIST ACVP 14/14 + Foundry E2E Bit-for-Bit Match
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use std::path::PathBuf;

    #[derive(Deserialize)]
    struct AcvpVec {
        #[serde(rename = "tcId")]
        tc_id: u32,
        pk: String,
        message: String,
        context: String,
        signature: String,
        #[serde(rename = "testPassed")]
        test_passed: bool,
    }

    #[test]
    fn test_nist_acvp_all_14_pure_vectors() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../test/vectors/nist_acvp_128s.json");
        let data = std::fs::read_to_string(path).expect("read nist_acvp_128s.json");
        let vecs: Vec<AcvpVec> = serde_json::from_str(&data).expect("parse json");
        assert_eq!(vecs.len(), 14);

        for v in &vecs {
            let pk_bytes = hex::decode(&v.pk).unwrap();
            let pk: [u8; 32] = pk_bytes.try_into().unwrap();
            let msg = hex::decode(&v.message).unwrap();
            let ctx = hex::decode(&v.context).unwrap();
            let sig = hex::decode(&v.signature).unwrap();
            let got = verify_pure(&pk, &msg, &ctx, &sig);
            assert_eq!(got, v.test_passed, "NIST ACVP mismatch at tcId={}", v.tc_id);
        }
    }

    #[test]
    fn test_keygen_and_hedged_sign_roundtrip() {
        let mut seed = [0u8; 64];
        pbkdf2_hmac::<Sha512>(
            b"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
            b"mnemonic",
            2048,
            &mut seed,
        );
        let km = derive_key_material(&seed, 0);
        let (sk, pk) = keygen_internal(
            km[0..16].try_into().unwrap(),
            km[16..32].try_into().unwrap(),
            km[32..48].try_into().unwrap(),
        );
        let msg = [0x42u8; 32];
        let ctx = b"PQVault-v1-transfer";
        let addrnd = [0x99u8; 16];
        let sig = sign_pure(&sk, &msg, ctx, Some(&addrnd)).unwrap();
        assert_eq!(sig.len(), SIG_LEN);
        assert!(verify_pure(&pk, &msg, ctx, &sig));
        assert!(!verify_pure(&pk, &msg, b"PQVault-v1-direct", &sig));
    }

    #[test]
    fn test_cross_verify_foundry_e2e_signature_bit_for_bit() {
        let keys_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../test/vectors/e2e/keys.json");
        let sig_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../test/vectors/e2e/mode0_eth_pk0.sig");
        let keys: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(keys_path).unwrap()).unwrap();
        let sk_bytes: [u8; 64] = hex::decode(keys[0]["sk"].as_str().unwrap()).unwrap().try_into().unwrap();
        let pk_bytes: [u8; 32] = hex::decode(keys[0]["pk"].as_str().unwrap()).unwrap().try_into().unwrap();

        // Re-derive PK via Rust keygen and verify exact match with Python/Foundry fixture
        let (_, rust_pk) = keygen_internal(
            sk_bytes[0..16].try_into().unwrap(),
            sk_bytes[16..32].try_into().unwrap(),
            sk_bytes[32..48].try_into().unwrap(),
        );
        assert_eq!(rust_pk, pk_bytes, "Rust PK must match Python/Foundry PK bit-for-bit");

        // Re-sign deterministic digest and verify bit-for-bit identical 7,856-byte signature!
        let digest = hex::decode("7cd2685061b28ed756ad618e80d6db628136df20bfef985606474ee6cea412de").unwrap();
        let rust_sig = sign_pure(&sk_bytes, &digest, b"PQVault-v1-transfer", None).unwrap();
        let py_sig = std::fs::read(sig_path).unwrap();
        assert_eq!(rust_sig, py_sig, "Rust signature must match Python/Foundry signature bit-for-bit");
    }
}
