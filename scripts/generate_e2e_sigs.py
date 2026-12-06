#!/usr/bin/env python3
"""Generates all 11 real FIPS 205 SLH-DSA-SHA2-128s signatures for Foundry E2E tests."""

import json
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import slh_dsa_128s as slh

E2E_DIR = Path(__file__).resolve().parent.parent / "test" / "vectors" / "e2e"

JOBS = [
    ("mode0_eth_pk0", 0, "7cd2685061b28ed756ad618e80d6db628136df20bfef985606474ee6cea412de", b"PQVault-v1-transfer"),
    ("mode0_bounty_pk0", 0, "39686b7c51c3c9d9be6209567e7eeb52243d11fb9d77e2af4ace25362e8ff3b4", b"PQVault-v1-transfer"),
    ("mode1_hybrid_pk0", 0, "e9d46c45a52948a05c161406e795cfc01f4b5c0e631d90f25cb9321be0327040", b"PQVault-v1-transfer"),
    ("mode2_recovery_pk0", 0, "c7eb547017db03bcdb8e34fe75f2d87cbb3d12545b531c062bb35360a872beb5", b"PQVault-v1-transfer"),
    ("mode2_recovery_pk1", 1, "c7eb547017db03bcdb8e34fe75f2d87cbb3d12545b531c062bb35360a872beb5", b"PQVault-v1-transfer"),
    ("mode3_4of7_pk0", 0, "a37157d6c08a429ddef3a4aa6037502b41931414c63362f05c826285611fc593", b"PQVault-v1-direct"),
    ("mode3_4of7_pk2", 2, "a37157d6c08a429ddef3a4aa6037502b41931414c63362f05c826285611fc593", b"PQVault-v1-direct"),
    ("mode3_4of7_pk4", 4, "a37157d6c08a429ddef3a4aa6037502b41931414c63362f05c826285611fc593", b"PQVault-v1-direct"),
    ("mode3_4of7_pk6", 6, "a37157d6c08a429ddef3a4aa6037502b41931414c63362f05c826285611fc593", b"PQVault-v1-direct"),
    ("reentrancy_pk0", 0, "00b550264a445821756afcd7c60288b6361a4b239e4e7ed7c45860a2360dbc2c", b"PQVault-v1-direct"),
    ("userop_pk0", 0, "ee9231114a3065e925a3468d2a7d370cfe67eb289b71df0ff89e1d9a1a22449c", b"PQVault-v1-4337"),
]


def sign_one(args):
    name, key_idx, digest_hex, ctx, keys = args
    sk = bytes.fromhex(keys[key_idx]["sk"])
    pk = bytes.fromhex(keys[key_idx]["pk"])
    msg = bytes.fromhex(digest_hex)
    sig = slh.slh_sign_pure(sk, msg, ctx)
    assert slh.slh_verify_pure(pk, msg, ctx, sig), f"self-verify failed for {name}"
    (E2E_DIR / f"{name}.sig").write_bytes(sig)
    return name, slh.count_sha256_calls(pk, msg, ctx, sig)


if __name__ == "__main__":
    keys = json.loads((E2E_DIR / "keys.json").read_text())
    t0 = time.time()
    work = [(n, i, d, c, keys) for (n, i, d, c) in JOBS]
    with ProcessPoolExecutor() as ex:
        for name, calls in ex.map(sign_one, work):
            print(f"  Signed {name:20s} (sha256_calls={calls})")
    print(f"All {len(JOBS)} real SLH-DSA-SHA2-128s signatures generated & verified in {time.time() - t0:.2f}s")
