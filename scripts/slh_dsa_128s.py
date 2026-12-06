#!/usr/bin/env python3
"""
Exact NIST FIPS 205 Pure SLH-DSA-SHA2-128s Reference Signer & Verifier
(Table 2 + Section 11.2.1 Category 1 SHA-256 instantiation).

Used to:
  1. Cross-validate against official NIST ACVP SLH-DSA-sigVer-FIPS205 vectors.
  2. Generate deterministic test signatures for PQVault Foundry integration tests.
  3. Construct exact worst-case (3,825 SHA-256 calls) verification gas test cases.
"""

import hashlib
import json
import sys
from pathlib import Path

# FIPS 205 Table 2 parameters for SLH-DSA-SHA2-128s
N = 16
H = 63
D = 7
HP = 9          # h' = h / d
A = 12
K = 14
LG_W = 4
W = 16
M_BYTES = 30
LEN1 = 32       # 2 * N
LEN2 = 3
LEN = 35        # LEN1 + LEN2
SIG_LEN = 7856  # N + K*(1 + A)*N + D*(LEN + HP)*N

# ADRS types (FIPS 205 Table 1)
WOTS_HASH = 0
WOTS_PK = 1
TREE = 2
FORS_TREE = 3
FORS_ROOTS = 4
WOTS_PRF = 5
FORS_PRF = 6

PAD_48 = b"\x00" * 48


def to_byte(x: int, length: int) -> bytes:
    return x.to_bytes(length, "big")


def to_int(b: bytes) -> int:
    return int.from_bytes(b, "big")


def adrs_c(layer: int, tree: int, typ: int, kp: int, chain: int, hash_idx: int) -> bytes:
    """22-byte compressed address ADRSc (FIPS 205 Section 11.2)."""
    return (
        to_byte(layer, 1)
        + to_byte(tree, 8)
        + to_byte(typ, 1)
        + to_byte(kp, 4)
        + to_byte(chain, 4)
        + to_byte(hash_idx, 4)
    )


def tweaked_hash(pk_seed: bytes, adr_c: bytes, data: bytes) -> bytes:
    return hashlib.sha256(pk_seed + PAD_48 + adr_c + data).digest()[:N]


def prf_msg(sk_prf: bytes, opt_rand: bytes, m_prime: bytes) -> bytes:
    # FIPS 205 Section 11.2.1: Trunc_n(HMAC-SHA-256(SK.prf, opt_rand || M'))
    # Wait: let's use standard hmac!
    import hmac
    return hmac.new(sk_prf, opt_rand + m_prime, hashlib.sha256).digest()[:N]


def h_msg(r: bytes, pk_seed: bytes, pk_root: bytes, m_prime: bytes) -> bytes:
    # FIPS 205 Section 11.2.1: MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M'), 30)
    inner = hashlib.sha256(r + pk_seed + pk_root + m_prime).digest()
    seed = r + pk_seed + inner
    return hashlib.sha256(seed + b"\x00\x00\x00\x00").digest()[:M_BYTES]


def chain(x: bytes, i: int, s: int, pk_seed: bytes, layer: int, tree: int, kp: int, chain_idx: int) -> bytes:
    tmp = x
    for j in range(i, i + s):
        tmp = tweaked_hash(pk_seed, adrs_c(layer, tree, WOTS_HASH, kp, chain_idx, j), tmp)
    return tmp


def wots_msg_and_csum(msg16: bytes) -> list[int]:
    """Return 35 base-16 nibbles (32 message + 3 checksum)."""
    nibbles = []
    csum = 0
    for b in msg16:
        hi = b >> 4
        lo = b & 0x0F
        nibbles.append(hi)
        nibbles.append(lo)
        csum += (15 - hi) + (15 - lo)
    # len2 = 3, lg_w = 4 -> 12-bit checksum (no shift needed since len2*lg_w = 12)
    nibbles.append((csum >> 8) & 0x0F)
    nibbles.append((csum >> 4) & 0x0F)
    nibbles.append(csum & 0x0F)
    return nibbles


def wots_pk_from_sig(sig: bytes, msg16: bytes, pk_seed: bytes, layer: int, tree: int, kp: int) -> bytes:
    nibbles = wots_msg_and_csum(msg16)
    tmp = bytearray()
    for i in range(LEN):
        start = nibbles[i]
        steps = (W - 1) - start
        c = chain(sig[i * N : (i + 1) * N], start, steps, pk_seed, layer, tree, kp, i)
        tmp.extend(c)
    return tweaked_hash(pk_seed, adrs_c(layer, tree, WOTS_PK, kp, 0, 0), bytes(tmp))


def base_2b_12(md: bytes, out_len: int) -> list[int]:
    """Extract out_len 12-bit big-endian integers from md (FIPS 205 Algorithm 4)."""
    res = []
    in_idx = 0
    bits = 0
    total = 0
    for _ in range(out_len):
        while bits < 12:
            total = (total << 8) | md[in_idx]
            in_idx += 1
            bits += 8
        bits -= 12
        res.append((total >> bits) & 0xFFF)
    return res


def slh_verify_pure(pk: bytes, message: bytes, ctx: bytes, sig: bytes) -> bool:
    """FIPS 205 Algorithm 24: Pure SLH-DSA.Verify for SLH-DSA-SHA2-128s."""
    if len(pk) != 2 * N or len(ctx) > 255 or len(sig) != SIG_LEN:
        return False

    pk_seed = pk[:N]
    pk_root = pk[N:]
    m_prime = b"\x00" + to_byte(len(ctx), 1) + ctx + message

    r = sig[:N]
    digest = h_msg(r, pk_seed, pk_root, m_prime)

    md = digest[:21]
    idx_tree = to_int(digest[21:28]) & ((1 << 54) - 1)
    idx_leaf = to_int(digest[28:30]) & ((1 << 9) - 1)

    # FORS verification
    fors_indices = base_2b_12(md, K)
    roots = bytearray()
    off = N
    for i in range(K):
        idx = fors_indices[i]
        sk_leaf = sig[off : off + N]
        off += N
        tree_idx = (i << A) + idx
        node = tweaked_hash(pk_seed, adrs_c(0, idx_tree, FORS_TREE, idx_leaf, 0, tree_idx), sk_leaf)
        for j in range(A):
            auth_node = sig[off : off + N]
            off += N
            is_right = (idx >> j) & 1
            tree_idx >>= 1
            pair = (auth_node + node) if is_right else (node + auth_node)
            node = tweaked_hash(pk_seed, adrs_c(0, idx_tree, FORS_TREE, idx_leaf, j + 1, tree_idx), pair)
        roots.extend(node)

    node = tweaked_hash(pk_seed, adrs_c(0, idx_tree, FORS_ROOTS, idx_leaf, 0, 0), bytes(roots))

    # Hypertree verification
    cur_tree = idx_tree
    cur_leaf = idx_leaf
    for layer in range(D):
        wots_sig = sig[off : off + LEN * N]
        off += LEN * N
        node = wots_pk_from_sig(wots_sig, node, pk_seed, layer, cur_tree, cur_leaf)
        t_idx = cur_leaf
        for j in range(HP):
            auth_node = sig[off : off + N]
            off += N
            is_right = (cur_leaf >> j) & 1
            t_idx >>= 1
            pair = (auth_node + node) if is_right else (node + auth_node)
            node = tweaked_hash(pk_seed, adrs_c(layer, cur_tree, TREE, 0, j + 1, t_idx), pair)
        cur_leaf = cur_tree & ((1 << HP) - 1)
        cur_tree >>= HP

    assert off == SIG_LEN
    return node == pk_root


def count_sha256_calls(pk: bytes, message: bytes, ctx: bytes, sig: bytes) -> int:
    """Return exact number of SHA-256 calls performed during slh_verify_pure."""
    pk_seed, pk_root = pk[:N], pk[N:]
    m_prime = b"\x00" + to_byte(len(ctx), 1) + ctx + message
    r = sig[:N]
    digest = h_msg(r, pk_seed, pk_root, m_prime)
    calls = 2  # H_msg
    md = digest[:21]
    idx_tree = to_int(digest[21:28]) & ((1 << 54) - 1)
    idx_leaf = to_int(digest[28:30]) & ((1 << 9) - 1)
    fors_indices = base_2b_12(md, K)
    roots = bytearray()
    off = N
    for i in range(K):
        idx = fors_indices[i]
        sk_leaf = sig[off : off + N]
        off += N
        tree_idx = (i << A) + idx
        node = tweaked_hash(pk_seed, adrs_c(0, idx_tree, FORS_TREE, idx_leaf, 0, tree_idx), sk_leaf)
        calls += 1
        for j in range(A):
            auth_node = sig[off : off + N]
            off += N
            is_right = (idx >> j) & 1
            tree_idx >>= 1
            pair = (auth_node + node) if is_right else (node + auth_node)
            node = tweaked_hash(pk_seed, adrs_c(0, idx_tree, FORS_TREE, idx_leaf, j + 1, tree_idx), pair)
            calls += 1
        roots.extend(node)
    node = tweaked_hash(pk_seed, adrs_c(0, idx_tree, FORS_ROOTS, idx_leaf, 0, 0), bytes(roots))
    calls += 1

    cur_tree, cur_leaf = idx_tree, idx_leaf
    for layer in range(D):
        wots_sig = sig[off : off + LEN * N]
        off += LEN * N
        nibbles = wots_msg_and_csum(node)
        for i in range(LEN):
            calls += (W - 1) - nibbles[i]
        node = wots_pk_from_sig(wots_sig, node, pk_seed, layer, cur_tree, cur_leaf)
        calls += 1  # WOTS_PK
        t_idx = cur_leaf
        for j in range(HP):
            auth_node = sig[off : off + N]
            off += N
            is_right = (cur_leaf >> j) & 1
            t_idx >>= 1
            pair = (auth_node + node) if is_right else (node + auth_node)
            node = tweaked_hash(pk_seed, adrs_c(layer, cur_tree, TREE, 0, j + 1, t_idx), pair)
            calls += 1
        cur_leaf = cur_tree & ((1 << HP) - 1)
        cur_tree >>= HP
    return calls


# --- KeyGen & Sign (for generating real vault integration test signatures) ---

def wots_pk_gen(sk_seed: bytes, pk_seed: bytes, layer: int, tree: int, kp: int) -> bytes:
    tmp = bytearray()
    for i in range(LEN):
        sk_i = tweaked_hash(pk_seed, adrs_c(layer, tree, WOTS_PRF, kp, i, 0), sk_seed)
        tmp.extend(chain(sk_i, 0, W - 1, pk_seed, layer, tree, kp, i))
    return tweaked_hash(pk_seed, adrs_c(layer, tree, WOTS_PK, kp, 0, 0), bytes(tmp))


def wots_sign(msg16: bytes, sk_seed: bytes, pk_seed: bytes, layer: int, tree: int, kp: int) -> bytes:
    nibbles = wots_msg_and_csum(msg16)
    sig = bytearray()
    for i in range(LEN):
        sk_i = tweaked_hash(pk_seed, adrs_c(layer, tree, WOTS_PRF, kp, i, 0), sk_seed)
        sig.extend(chain(sk_i, 0, nibbles[i], pk_seed, layer, tree, kp, i))
    return bytes(sig)


def xmss_tree(sk_seed: bytes, pk_seed: bytes, layer: int, tree: int) -> list[list[bytes]]:
    """Build full height-9 XMSS tree (512 leaves) and return levels[0..HP]."""
    leaves = [wots_pk_gen(sk_seed, pk_seed, layer, tree, i) for i in range(1 << HP)]
    levels = [leaves]
    cur = leaves
    for h in range(1, HP + 1):
        nxt = []
        for idx in range(0, len(cur), 2):
            nxt.append(tweaked_hash(pk_seed, adrs_c(layer, tree, TREE, 0, h, idx >> 1), cur[idx] + cur[idx + 1]))
        levels.append(nxt)
        cur = nxt
    return levels


def slh_keygen(sk_seed: bytes, sk_prf: bytes, pk_seed: bytes) -> tuple[bytes, bytes]:
    """FIPS 205 KeyGen_internal -> (sk_64, pk_32)."""
    top_levels = xmss_tree(sk_seed, pk_seed, D - 1, 0)
    pk_root = top_levels[HP][0]
    return (sk_seed + sk_prf + pk_seed + pk_root, pk_seed + pk_root)


def fors_sign_and_pk(md: bytes, sk_seed: bytes, pk_seed: bytes, idx_tree: int, idx_leaf: int) -> tuple[bytes, bytes]:
    indices = base_2b_12(md, K)
    sig = bytearray()
    roots = bytearray()
    for i in range(K):
        base = i << A
        leaves = []
        for offset in range(1 << A):
            sk_val = tweaked_hash(pk_seed, adrs_c(0, idx_tree, FORS_PRF, idx_leaf, 0, base + offset), sk_seed)
            leaf = tweaked_hash(pk_seed, adrs_c(0, idx_tree, FORS_TREE, idx_leaf, 0, base + offset), sk_val)
            leaves.append((sk_val, leaf))
        idx = indices[i]
        sig.extend(leaves[idx][0])
        cur = [l for _, l in leaves]
        pos = idx
        for h in range(1, A + 1):
            sig.extend(cur[pos ^ 1])
            nxt = []
            for p in range(0, len(cur), 2):
                nxt.append(
                    tweaked_hash(
                        pk_seed,
                        adrs_c(0, idx_tree, FORS_TREE, idx_leaf, h, (base >> h) + (p >> 1)),
                        cur[p] + cur[p + 1],
                    )
                )
            cur = nxt
            pos >>= 1
        roots.extend(cur[0])
    pk_fors = tweaked_hash(pk_seed, adrs_c(0, idx_tree, FORS_ROOTS, idx_leaf, 0, 0), bytes(roots))
    return bytes(sig), pk_fors


def slh_sign_pure(sk: bytes, message: bytes, ctx: bytes, addrnd: bytes | None = None) -> bytes:
    """FIPS 205 Algorithm 22: Pure SLH-DSA.Sign for SLH-DSA-SHA2-128s."""
    sk_seed, sk_prf, pk_seed, pk_root = sk[:16], sk[16:32], sk[32:48], sk[48:64]
    opt_rand = pk_seed if addrnd is None else addrnd
    m_prime = b"\x00" + to_byte(len(ctx), 1) + ctx + message
    r = prf_msg(sk_prf, opt_rand, m_prime)
    digest = h_msg(r, pk_seed, pk_root, m_prime)

    md = digest[:21]
    idx_tree = to_int(digest[21:28]) & ((1 << 54) - 1)
    idx_leaf = to_int(digest[28:30]) & ((1 << 9) - 1)

    sig = bytearray(r)
    fors_sig, cur_msg = fors_sign_and_pk(md, sk_seed, pk_seed, idx_tree, idx_leaf)
    sig.extend(fors_sig)

    cur_tree, cur_leaf = idx_tree, idx_leaf
    for layer in range(D):
        sig.extend(wots_sign(cur_msg, sk_seed, pk_seed, layer, cur_tree, cur_leaf))
        levels = xmss_tree(sk_seed, pk_seed, layer, cur_tree)
        pos = cur_leaf
        for h in range(HP):
            sig.extend(levels[h][pos ^ 1])
            pos >>= 1
        cur_msg = levels[HP][0]
        cur_leaf = cur_tree & ((1 << HP) - 1)
        cur_tree >>= HP

    assert cur_msg == pk_root
    return bytes(sig)


def verify_nist_acvp(json_path: Path) -> None:
    vectors = json.loads(json_path.read_text())
    passed = 0
    for v in vectors:
        pk = bytes.fromhex(v["pk"])
        msg = bytes.fromhex(v["message"])
        ctx = bytes.fromhex(v["context"])
        sig = bytes.fromhex(v["signature"])
        got = slh_verify_pure(pk, msg, ctx, sig)
        exp = v["testPassed"]
        status = "OK" if got == exp else "MISMATCH"
        extra = f" (sha256_calls={count_sha256_calls(pk, msg, ctx, sig)})" if got else ""
        print(f"tcId={v['tcId']:4d} expected={str(exp):5s} got={str(got):5s} [{status}] reason={v['reason']}{extra}")
        if got == exp:
            passed += 1
    print(f"\nNIST ACVP SLH-DSA-SHA2-128s Pure Verify: {passed}/{len(vectors)} matched.")
    if passed != len(vectors):
        sys.exit(1)


if __name__ == "__main__":
    p = Path("/Users/texture/Documents/LUNICITY AI/PQVault/test/vectors/nist_acvp_128s.json")
    verify_nist_acvp(p)
