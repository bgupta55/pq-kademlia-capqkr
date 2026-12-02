#!/usr/bin/env python3
"""
Adaptive cipher selection: the security-cost optimizer (Theorem 3 instance).

For a node with resource profile R = (CPU_factor, BW_bps, MEM_B) facing observed
churn (join rate lambda, departures/s) and a required security level S_req, choose
the cipher pair (KEM, SIG) minimizing

    Cost(A) = w1 * keygen_amortized(A, lambda)        # CPU under churn joins
            + w2 * wire_bytes(A) / BW                  # bandwidth pressure
            + w3 * security_deficit(A, S_req)          # (penalised; hard-feasible)

subject to  S_A >= S_req,  MEM_A <= MEM,  keygen_cpu_A <= CPU budget.

keygen_amortized scales the (measured) keygen time by the join rate, capturing
that under heavy churn a node (and its neighbours) pays keygen repeatedly. This
is what makes Falcon's measured 6.9 ms keygen costly at high churn, while its
compact signature keeps wire_bytes low at low churn.

The objective is a non-negative weighted sum of per-candidate constants, hence
convex in (w1,w2,w3) for fixed A and minimised by enumeration over the small
discrete candidate set -- matching the paper's Proposition/Theorem statement.
"""
import os, sys
sys.path.insert(0, os.path.dirname(__file__))
from crypto_costs import all_ciphers, ADAPTIVE_PAIRS

LEVEL_ORD = {1: 1, 2: 2, 3: 3, 5: 5}


class Selector:
    def __init__(self, w=(1.0, 1.0, 1.0)):
        self.cs = all_ciphers()
        self.w = w

    def candidate_metrics(self, kem_name, sig_name, lam, BW, S_req):
        kem = self.cs[kem_name]; sig = self.cs[sig_name]
        sec = min(kem.level, sig.level)              # weakest-link security
        kg_kem = kem.cpu_ms("keygen")
        kg_sig = sig.cpu_ms("keygen")
        if kg_kem is None or kg_sig is None:
            keygen = None                            # untimed (SPHINCS+) -> infeasible for CPU term
        else:
            keygen = kg_kem + kg_sig
        wire = kem.wire_bytes_auth() + sig.wire_bytes_sign()
        mem = kem.pk + kem.sk + sig.pk + sig.sk
        return dict(sec=sec, keygen=keygen, wire=wire, mem=mem, kem=kem, sig=sig)

    def cost(self, m, lam, BW, S_req):
        if m["keygen"] is None:
            return None
        w1, w2, w3 = self.w
        keygen_amortized = m["keygen"] * (1.0 + lam)           # churn amplifies keygen
        bw_term = (m["wire"] * 8 / BW) * 1e3                   # ms-equivalent of one xfer
        deficit = max(0.0, (S_req - m["sec"]) / 5.0) ** 2
        return w1 * keygen_amortized + w2 * bw_term + w3 * 100.0 * deficit

    def select(self, CPU_factor, BW, MEM, lam, S_req, allow_classic=False):
        best = None
        ranked = []
        for label, (kn, sn) in ADAPTIVE_PAIRS.items():
            if label == "Classic" and not allow_classic:
                continue
            m = self.candidate_metrics(kn, sn, lam, BW, S_req)
            # hard feasibility
            if m["sec"] < S_req:
                continue
            if m["mem"] > MEM:
                continue
            if m["keygen"] is None:
                continue                              # cannot CPU-budget an untimed cipher
            # CPU budget: scaled keygen must fit node's per-join CPU window
            if m["keygen"] / max(CPU_factor, 1e-6) > 50.0:   # 50 ms budget on slow cores
                continue
            c = self.cost(m, lam, BW, S_req)
            ranked.append((c, label, kn, sn))
            if best is None or c < best[0]:
                best = (c, label, kn, sn)
        ranked.sort()
        return best, ranked


# Device profiles: (name, CPU_factor[rel to ref core], BW_bps, MEM_B)
PROFILES = {
    "IoT":    (0.05, 250e3, 256 * 1024),       # MCU-class: slow core, low-rate radio, 256 KB
    "Edge":   (0.4, 10e6, 512 * 1024 * 1024),  # SBC-class: 10 Mbps, 512 MB
    "Server": (1.0, 1e9, 8 * 1024 ** 3),       # full core, 1 Gbps, 8 GB
}


if __name__ == "__main__":
    sel = Selector(w=(1.0, 1.0, 1.0))
    print("Selected (KEM, SIG) pair vs profile x churn x S_req:")
    for pname, (cpu, bw, mem) in PROFILES.items():
        for lam in [0.0, 1.0, 5.0]:
            for sreq in [1, 3]:
                best, ranked = sel.select(cpu, bw, mem, lam, sreq)
                if best:
                    print(f"  {pname:6s} churn={lam:>3.0f} S>={sreq}: "
                          f"-> {best[1]:13s} ({best[2]}, {best[3]})  cost={best[0]:.3f}")
                else:
                    print(f"  {pname:6s} churn={lam:>3.0f} S>={sreq}: -> INFEASIBLE")
