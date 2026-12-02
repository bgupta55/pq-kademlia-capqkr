#!/usr/bin/env python3
"""
Same-machine classical (pre-quantum) baseline benchmark.

Measures ECDH and ECDSA over NIST P-256 (the curve used by classic secure
Kademlia variants such as S/Kademlia) on the SAME core as the PQC benchmark,
so the PQC-vs-classical comparison is apples-to-apples. Sizes are the standard
encodings. Output appended to results/crypto_bench.json under key 'classical'.
"""
import json, time, statistics
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes

REP = 400
MSG = b"PQ-Kademlia routing record provenance payload (fixed test vector v1)"

def timeit(fn, repeats=REP):
    s = []
    for _ in range(5):
        fn()
    for _ in range(repeats):
        t0 = time.perf_counter(); fn(); s.append((time.perf_counter()-t0)*1e3)
    s.sort()
    return {"median_ms": statistics.median(s), "mean_ms": statistics.fmean(s),
            "p25_ms": s[len(s)//4], "p75_ms": s[3*len(s)//4], "min_ms": s[0], "n": repeats}

def main():
    out = {}

    # ECDH P-256 (key agreement) ---------------------------------------
    def kg():
        return ec.generate_private_key(ec.SECP256R1())
    priv = kg(); peer = kg(); peer_pub = peer.public_key()
    def ecdh():
        priv.exchange(ec.ECDH(), peer_pub)
    out["ECDH-P256"] = {
        "type": "KEM", "claimed_nist_level": 1,
        # uncompressed point pk = 65 B; compressed = 33 B; shared secret = 32 B
        "length_public_key": 65, "length_secret_key": 32,
        "length_ciphertext": 65,  # ephemeral pubkey acts as 'ciphertext' in ECDHE
        "length_shared_secret": 32,
        "keygen": timeit(kg), "encaps": timeit(ecdh), "decaps": timeit(ecdh),
    }

    # ECDSA P-256 (signature) -----------------------------------------
    sk = ec.generate_private_key(ec.SECP256R1()); pk = sk.public_key()
    def sign():
        return sk.sign(MSG, ec.ECDSA(hashes.SHA256()))
    sig = sign()
    def verify():
        pk.verify(sig, MSG, ec.ECDSA(hashes.SHA256()))
    out["ECDSA-P256"] = {
        "type": "SIG", "claimed_nist_level": 1,
        "length_public_key": 65, "length_secret_key": 32,
        "length_signature": len(sig),  # DER ~70-72 B
        "measured_signature_bytes": len(sig),
        "keygen": timeit(kg), "sign": timeit(sign), "verify": timeit(verify),
    }

    data = json.load(open("results/crypto_bench.json"))
    data["classical"] = out
    json.dump(data, open("results/crypto_bench.json", "w"), indent=2)
    for k, v in out.items():
        if v["type"] == "KEM":
            print(f"  {k:12s} pk={v['length_public_key']}B kg={v['keygen']['median_ms']:.4f}ms ecdh={v['encaps']['median_ms']:.4f}ms")
        else:
            print(f"  {k:12s} sig={v['length_signature']}B kg={v['keygen']['median_ms']:.4f}ms sign={v['sign']['median_ms']:.4f}ms vrf={v['verify']['median_ms']:.4f}ms")

if __name__ == "__main__":
    main()
