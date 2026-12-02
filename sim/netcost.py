#!/usr/bin/env python3
"""
Network + crypto cost layer for PQ-Kademlia.

Turns a routing-layer lookup trace (hop/message counts from kademlia.py) into
latency, byte overhead, fragmentation, and crypto cost, using the MEASURED
per-operation crypto costs from crypto_costs.py.

Stated network model (assumptions, reported in every result file):
  * Link bandwidth BW (bits/s); symmetric.
  * Per-hop network RTT drawn uniformly in [rtt_lo, rtt_hi] (ms); a lookup's
    rounds are sequential, the alpha queries within a round are parallel, so a
    round costs ~one query round-trip.
  * UDP/IP datagrams larger than MTU fragment into ceil(bytes/MTU) IP fragments.
    Under UDP a datagram is lost if ANY fragment is lost (reassembly fails);
    with per-fragment loss p, datagram delivery prob = (1-p)^frags, so the
    expected number of delivery attempts (with retransmission) is (1-p)^(-frags).
  * Each retransmission adds one network RTT.

Crypto attribution per authenticated hop (FIND_NODE / FIND_VALUE):
  * sender: 1 KEM encaps ; receiver: 1 KEM decaps   (channel authentication)
Crypto attribution for a signed record (STORE / value return):
  * 1 SIG sign at the origin ; 1 SIG verify per receiving replica.

Base (non-crypto) Kademlia message payload sizes (bytes), order-of-magnitude
for a compact binary wire format:
  * FIND_NODE request  : 20 B header + 32 B target id
  * FIND_NODE response : 20 B header + k * 38 B contact records (id+ip+port)
  * STORE request      : 20 B header + 32 B key + VALUE_BYTES
"""
import math

HDR = 20
CONTACT = 38
KEYID = 32
DEFAULT_VALUE_BYTES = 256


def frag_count(nbytes, mtu):
    return max(1, math.ceil(nbytes / mtu))


def expected_attempts(frags, p_loss):
    if p_loss <= 0:
        return 1.0
    return (1.0 - p_loss) ** (-frags)


def datagram_latency(nbytes, rtt_ms, bw_bps, mtu, p_loss):
    """One request+response sized `nbytes` (per direction approximation)."""
    serialize_ms = (nbytes * 8 / bw_bps) * 1e3
    frags = frag_count(nbytes, mtu)
    attempts = expected_attempts(frags, p_loss)
    # base round trip + retransmission penalty (each extra attempt ~1 RTT)
    return (rtt_ms + 2 * serialize_ms) * attempts, frags, attempts


def find_node_sizes(kem, k):
    """(request_bytes, response_bytes) for an authenticated FIND_NODE."""
    req = HDR + KEYID + kem.pk                      # sender ships its KEM pk
    resp = HDR + k * CONTACT + kem.ct               # responder ships KEM ct
    return req, resp


def store_sizes(sig, value_bytes=DEFAULT_VALUE_BYTES):
    """STORE request bytes carrying a signed record."""
    return HDR + KEYID + value_bytes + sig.pk + sig.sig


def per_hop_latency(kem, rtt_ms, bw_bps, mtu, p_loss):
    """Latency + diagnostics for one authenticated FIND_NODE round-trip."""
    req, resp = find_node_sizes(kem, k=20)
    big = max(req, resp)
    lat, frags, attempts = datagram_latency(big, rtt_ms, bw_bps, mtu, p_loss)
    crypto = (kem.cpu_ms("encaps") or 0) + (kem.cpu_ms("decaps") or 0)
    return lat + crypto, frags, attempts, req, resp


def lookup_cost(hops, messages, kem, sig, rng,
                bw_bps=100e6, rtt_lo=10.0, rtt_hi=50.0, mtu=1400,
                p_loss=0.0, value_bytes=DEFAULT_VALUE_BYTES, want_value=True):
    """
    Total latency (ms), total bytes on the wire, total fragmentation events,
    and crypto-op time for one lookup of `hops` rounds and `messages` queries.
    """
    total_lat = 0.0
    total_frag = 0
    for _ in range(hops):
        rtt = rng.uniform(rtt_lo, rtt_hi)
        lat, frags, attempts, req, resp = per_hop_latency(kem, rtt, bw_bps, mtu, p_loss)
        total_lat += lat
        total_frag += (frags - 1)  # count fragmentation *events* (frags>1)
    # byte overhead across all queried messages
    req, resp = find_node_sizes(kem, k=20)
    total_bytes = messages * (req + resp)
    # value return + signature verify at the end (FIND_VALUE)
    crypto_ops = messages * ((kem.cpu_ms("encaps") or 0) + (kem.cpu_ms("decaps") or 0))
    if want_value:
        sbytes = store_sizes(sig, value_bytes)
        slat, sfrag, satt = datagram_latency(sbytes, rng.uniform(rtt_lo, rtt_hi),
                                             bw_bps, mtu, p_loss)
        total_lat += slat
        total_frag += (sfrag - 1)
        total_bytes += sbytes
        crypto_ops += (sig.cpu_ms("verify") or 0)
    return {
        "latency_ms": total_lat,
        "bytes": total_bytes,
        "frag_events": total_frag,
        "crypto_ms": crypto_ops,
    }


if __name__ == "__main__":
    import sys, os
    sys.path.insert(0, os.path.dirname(__file__))
    from crypto_costs import all_ciphers
    import random
    cs = all_ciphers()
    rng = random.Random(0)
    print("FIND_NODE request/response sizes and fragments @MTU=1400:")
    for name in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ECDH-P256"]:
        kem = cs[name]
        req, resp = find_node_sizes(kem, 20)
        print(f"  {name:12s} req={req:5d}B (frag {frag_count(req,1400)})  "
              f"resp={resp:5d}B (frag {frag_count(resp,1400)})")
    print("\nSTORE record sizes and fragments @MTU=1400:")
    for name in ["Falcon-512", "ML-DSA-44", "ML-DSA-65", "SPHINCS+-128s", "ECDSA-P256"]:
        sig = cs[name]
        sb = store_sizes(sig)
        print(f"  {name:14s} store={sb:5d}B (frag {frag_count(sb,1400)})")
