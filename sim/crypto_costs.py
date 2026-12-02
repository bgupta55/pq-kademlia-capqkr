#!/usr/bin/env python3
"""
Unified PQC / classical cost model consumed by the PQ-Kademlia simulator.

Data provenance (logged in every result file):
  * MEASURED  : operation times (ms) and exact key/ct/sig sizes for
                ML-KEM-{512,768,1024}, ML-DSA-{44,65}, Falcon-{512,1024},
                ECDH-P256, ECDSA-P256  -> from bench/bench_oqs.py + bench_classical.py
  * STANDARD  : SLH-DSA (SPHINCS+)-SHA2-128s sizes from NIST FIPS 205
                (pk=32, sk=64, sig=7856). Its signing time is NOT measured on
                this machine; it is excluded from timing-based figures and used
                only where parameter SIZE is the quantity of interest
                (fragmentation, message overhead, parameter table).
  * MODELED   : the energy proxy E = a*t_cpu + b*bytes (see energy_proxy_mJ),
                an explicitly assumed linear model, never reported as measured.

Security level: NIST claimed level (1/2/3/5) -> mapped to an ordinal S in
{1,2,3,5} for the optimizer's security-deficit term.
"""
import json, os

_HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_BENCH = os.path.join(_HERE, "results", "crypto_bench.json")

# FIPS-205 SLH-DSA-SHA2-128s parameter sizes (bytes). Sizes are STANDARD facts.
SPHINCS_128S = {
    "type": "SIG", "claimed_nist_level": 1,
    "length_public_key": 32, "length_secret_key": 64,
    "length_signature": 7856, "measured_signature_bytes": 7856,
    "provenance_time": "not_measured_local",
}

# Energy-proxy coefficients (MODELED). a: mJ per ms of CPU on a reference
# embedded core (~0.5 W active draw -> 0.5 mJ/ms); b: mJ per byte transmitted
# on a low-power radio (~ 0.0006 mJ/byte, order-of-magnitude for BLE/802.15.4).
# These are assumptions for *relative* comparison only.
ENERGY_A_MJ_PER_MS = 0.5
ENERGY_B_MJ_PER_BYTE = 0.0006


def load_raw():
    with open(_BENCH) as f:
        d = json.load(f)
    ciphers = dict(d["ciphers"])
    ciphers.update(d.get("classical", {}))
    ciphers["SPHINCS+-128s"] = SPHINCS_128S
    return d, ciphers


class Cipher:
    def __init__(self, name, rec):
        self.name = name
        self.type = rec["type"]
        self.level = rec["claimed_nist_level"]
        self.pk = rec["length_public_key"]
        self.sk = rec["length_secret_key"]
        if self.type == "KEM":
            self.ct = rec["length_ciphertext"]
            self.sig = 0
        else:
            self.ct = 0
            self.sig = rec.get("measured_signature_bytes", rec["length_signature"])
        # timings (ms) median; may be missing for SPHINCS+ (kept None)
        self.t = {}
        for op in ("keygen", "encaps", "decaps", "sign", "verify"):
            if op in rec and isinstance(rec[op], dict):
                self.t[op] = rec[op]["median_ms"]
        self.timed = bool(self.t)

    # public material that must traverse the wire for an auth/store op
    def wire_bytes_auth(self):
        """Bytes added to a FIND_NODE/JOIN handshake (KEM): pk + ciphertext."""
        return self.pk + self.ct if self.type == "KEM" else self.pk

    def wire_bytes_sign(self):
        """Bytes added to a STORE/FIND_VALUE record (SIG): public key + signature."""
        return self.pk + self.sig if self.type == "SIG" else 0

    def cpu_ms(self, op):
        return self.t.get(op)

    def energy_proxy_mJ(self, op, extra_bytes=0):
        """MODELED energy proxy for one op of this cipher (None if untimed)."""
        t = self.cpu_ms(op)
        if t is None:
            return None
        return ENERGY_A_MJ_PER_MS * t + ENERGY_B_MJ_PER_BYTE * extra_bytes


def all_ciphers():
    _, raw = load_raw()
    return {name: Cipher(name, rec) for name, rec in raw.items()}


# Convenience groupings used across experiments
KEMS = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
SIGS_LATTICE = ["ML-DSA-44", "ML-DSA-65", "Falcon-512", "Falcon-1024"]
SIGS_ALL = SIGS_LATTICE + ["SPHINCS+-128s"]
CLASSICAL = ["ECDH-P256", "ECDSA-P256"]

# Adaptive-selector candidate set: (KEM for node auth, SIG for record signing)
# paired by security tier. SPHINCS+ paired at L1 as hash-based diversity option.
ADAPTIVE_PAIRS = {
    "PQ-L1-compact":  ("ML-KEM-512",  "Falcon-512"),     # smallest sigs
    "PQ-L1-fast":     ("ML-KEM-512",  "ML-DSA-44"),      # fastest keygen
    "PQ-L1-hash":     ("ML-KEM-512",  "SPHINCS+-128s"),  # conservative diversity
    "PQ-L3":          ("ML-KEM-768",  "ML-DSA-65"),
    "PQ-L5-compact":  ("ML-KEM-1024", "Falcon-1024"),
    "PQ-L5":          ("ML-KEM-1024", "ML-DSA-65"),
    "Classic":        ("ECDH-P256",   "ECDSA-P256"),     # baseline (not PQ-secure)
}


if __name__ == "__main__":
    cs = all_ciphers()
    print(f"{'cipher':14s} {'type':4s} L  {'pk':>5s} {'ct/sig':>7s}  {'keygen':>8s} {'op2':>8s} {'verify':>8s}")
    for n, c in cs.items():
        op2 = c.cpu_ms("encaps") if c.type == "KEM" else c.cpu_ms("sign")
        vr = c.cpu_ms("decaps") if c.type == "KEM" else c.cpu_ms("verify")
        ctsig = c.ct if c.type == "KEM" else c.sig
        kg = c.cpu_ms("keygen")
        print(f"{n:14s} {c.type:4s} {c.level}  {c.pk:5d} {ctsig:7d}  "
              f"{(f'{kg:.3f}' if kg is not None else '  n/a '):>8s} "
              f"{(f'{op2:.3f}' if op2 is not None else '  n/a '):>8s} "
              f"{(f'{vr:.3f}' if vr is not None else '  n/a '):>8s}")
