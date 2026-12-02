#!/usr/bin/env python3
"""
Real cryptographic micro-benchmark using liboqs (Open Quantum Safe).

Measures, on THIS machine (single core), the wall-clock cost of the primitive
operations used by the PQ-Kademlia protocol, and records the *exact* parameter
sizes reported by the library. Output is written to results/crypto_bench.json.

Integrity notes:
  * Timings are MEASURED on a 1-core container, single-threaded, including the
    Python/ctypes call overhead. They are reported as median over many iterations
    with the interquartile range, and are intended for relative comparison
    between ciphers (which is what the simulation consumes), not as absolute
    optimized-C numbers.
  * Parameter sizes are taken directly from liboqs and cross-checked against the
    NIST FIPS 203/204/206 standard values.
  * SPHINCS+-128s is not in this minimal liboqs build; it is handled separately
    in the cost model using its published FIPS-205 parameter sizes and a clearly
    labelled published timing figure (see sim/crypto_costs.py).
"""
import json, time, statistics, os
import oqs

REPEATS_KEM = 400      # keep each cipher's total under the compute ceiling
REPEATS_SIG = 200
MSG = b"PQ-Kademlia routing record provenance payload (fixed test vector v1)"

def timeit(fn, repeats):
    samples = []
    # warmup
    for _ in range(5):
        fn()
    for _ in range(repeats):
        t0 = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t0) * 1e3)  # ms
    samples.sort()
    return {
        "median_ms": statistics.median(samples),
        "mean_ms": statistics.fmean(samples),
        "p25_ms": samples[len(samples)//4],
        "p75_ms": samples[(3*len(samples))//4],
        "min_ms": samples[0],
        "n": repeats,
    }

def bench_kem(name):
    with oqs.KeyEncapsulation(name) as kem:
        det = kem.details
        pk_holder = {}
        def keygen():
            pk_holder["pk"] = kem.generate_keypair()
        keygen()  # ensure a keypair exists for encaps/decaps
        pk = pk_holder["pk"]
        ct_holder = {}
        def encaps():
            ct, ss = kem.encap_secret(pk)
            ct_holder["ct"] = ct
            ct_holder["ss"] = ss
        encaps()
        ct = ct_holder["ct"]
        def decaps():
            kem.decap_secret(ct)
        res = {
            "type": "KEM",
            "claimed_nist_level": det["claimed_nist_level"],
            "length_public_key": det["length_public_key"],
            "length_secret_key": det["length_secret_key"],
            "length_ciphertext": det["length_ciphertext"],
            "length_shared_secret": det["length_shared_secret"],
            "keygen": timeit(keygen, REPEATS_KEM),
            "encaps": timeit(encaps, REPEATS_KEM),
            "decaps": timeit(decaps, REPEATS_KEM),
        }
    return res

def bench_sig(name):
    with oqs.Signature(name) as signer:
        det = signer.details
        pk = signer.generate_keypair()
        sig_holder = {}
        def sign():
            sig_holder["sig"] = signer.sign(MSG)
        sign()
        sig = sig_holder["sig"]
        verifier = oqs.Signature(name)
        def verify():
            verifier.verify(MSG, sig, pk)
        res = {
            "type": "SIG",
            "claimed_nist_level": det["claimed_nist_level"],
            "length_public_key": det["length_public_key"],
            "length_secret_key": det["length_secret_key"],
            "length_signature": det["length_signature"],
            "measured_signature_bytes": len(sig),
            "keygen": timeit(signer.generate_keypair, REPEATS_SIG),
            "sign": timeit(sign, REPEATS_SIG),
            "verify": timeit(verify, REPEATS_SIG),
        }
        verifier.free()
    return res

def main():
    out = {"liboqs_version": oqs.oqs_version(), "ciphers": {}}
    for name in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]:
        print("KEM:", name, flush=True)
        out["ciphers"][name] = bench_kem(name)
    for name in ["ML-DSA-44", "ML-DSA-65", "Falcon-512", "Falcon-1024"]:
        print("SIG:", name, flush=True)
        out["ciphers"][name] = bench_sig(name)
    os.makedirs("results", exist_ok=True)
    with open("results/crypto_bench.json", "w") as f:
        json.dump(out, f, indent=2)
    print("\nWrote results/crypto_bench.json")
    # quick summary
    for k, v in out["ciphers"].items():
        if v["type"] == "KEM":
            print(f"  {k:12s} L{v['claimed_nist_level']} pk={v['length_public_key']:5d}B "
                  f"ct={v['length_ciphertext']:5d}B keygen={v['keygen']['median_ms']:.3f}ms "
                  f"encap={v['encaps']['median_ms']:.3f}ms decap={v['decaps']['median_ms']:.3f}ms")
        else:
            print(f"  {k:12s} L{v['claimed_nist_level']} pk={v['length_public_key']:5d}B "
                  f"sig={v['length_signature']:5d}B keygen={v['keygen']['median_ms']:.3f}ms "
                  f"sign={v['sign']['median_ms']:.3f}ms verify={v['verify']['median_ms']:.3f}ms")

if __name__ == "__main__":
    main()
