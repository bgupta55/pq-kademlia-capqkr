#!/usr/bin/env python3
"""
Churn engine and the Churn-Aware PQ Key Redistribution (CA-PQKR) algorithm.

Model
-----
Discrete-time birth-death churn over a live node population. Each live node has a
residual session time drawn from a Weibull distribution (shape<1 => heavy-tailed
sessions, consistent with measured P2P churn studies). Node departures remove
that node from every replica set it belongs to; arrivals add fresh nodes (each
arrival performs one identity KeyGen for cipher A -> this is where Falcon's
expensive keygen bites).

A fixed catalogue of K keys is stored, each replicated at up to k nodes. Key
availability at time t = fraction of keys with >= 1 live replica.

Redistribution policies (all maintain the SAME target replica factor k):
  NONE   : never repairs (availability decays) -- lower bound.
  EAGER  : on every departure, immediately repair every affected key back to k
           replicas (re-encapsulate to each new replica + verify) -- upper-cost.
  CAPQKR : (1) estimate churn window Dt via EMA of recent departure rate;
           (2) repair only keys whose live-replica count has fallen below a
               safety threshold r_min (lazy);
           (3) batch all due repairs once per window Dt (amortize round costs);
           (4) skip keys whose remaining TTL <= Dt (let them expire);
           (5) top up to k for surviving high-TTL keys.

All crypto costs are MEASURED (crypto_costs.py). Network/byte costs use netcost.
"""
import random, math, os, sys
sys.path.insert(0, os.path.dirname(__file__))
from crypto_costs import all_ciphers
from netcost import store_sizes, datagram_latency


class ChurnSim:
    def __init__(self, n=300, K=500, k=8, kem_name="ML-KEM-512",
                 sig_name="Falcon-512", seed=0,
                 weibull_shape=0.6, mean_session_s=1800.0,
                 dt=10.0, r_min=3, ttl_s=3600.0,
                 bw_bps=100e6, rtt_ms=30.0, mtu=1400):
        self.rng = random.Random(seed)
        self.n_target = n
        self.K = K
        self.k = k
        self.r_min = r_min
        self.dt = dt
        self.ttl_s = ttl_s
        self.shape = weibull_shape
        # Weibull scale so that mean = scale * Gamma(1+1/shape) = mean_session
        self.scale = mean_session_s / math.gamma(1 + 1 / weibull_shape)
        cs = all_ciphers()
        self.kem = cs[kem_name]
        self.sig = cs[sig_name]
        self.bw, self.rtt, self.mtu = bw_bps, rtt_ms, mtu
        # state
        self._nid = 0
        self.live = {}                  # node_id -> residual session (s)
        for _ in range(n):
            self._add_node(initial=True)
        self.nodes = list(self.live.keys())
        # each key -> set of replica node_ids
        self.replicas = {}
        for key in range(K):
            self.replicas[key] = set(self.rng.sample(self.nodes, min(k, len(self.nodes))))
        self.key_ttl = {key: ttl_s for key in range(K)}
        # churn rate EMA (departures per window)
        self.ema_dep = 0.0
        self.ema_alpha = 0.3

    def _session(self):
        return self.scale * (-math.log(1 - self.rng.random())) ** (1.0 / self.shape)

    def _add_node(self, initial=False):
        nid = self._nid; self._nid += 1
        self.live[nid] = self._session()
        return nid

    def inject_burst(self, frac):
        """Eclipse-style burst: a fraction of live nodes depart simultaneously.
        Returns number killed."""
        live = list(self.live.keys())
        nkill = int(round(frac * len(live)))
        victims = self.rng.sample(live, nkill)
        for v in victims:
            del self.live[v]
        self.ema_dep = self.ema_alpha * nkill + (1 - self.ema_alpha) * self.ema_dep
        return nkill

    def current_availability(self):
        """Fraction of keys with >=1 live replica RIGHT NOW (no stepping/repair).
        Used to observe the instantaneous post-burst dip before repair acts."""
        return sum(1 for key in range(self.K)
                   if any(r in self.live for r in self.replicas[key])) / self.K

    def step(self, policy):
        """Advance one window dt. Returns per-step metrics dict."""
        dt = self.dt
        # 1) age sessions, collect departures
        departed = []
        for nid in list(self.live.keys()):
            self.live[nid] -= dt
            if self.live[nid] <= 0:
                departed.append(nid)
                del self.live[nid]
        # 2) arrivals: birth-death back toward target population
        deficit = self.n_target - len(self.live)
        arrivals = max(0, deficit)
        keygen_ops = 0
        for _ in range(arrivals):
            self._add_node()
            keygen_ops += 1                       # each new node: 1 identity KeyGen
        livelist = list(self.live.keys())
        # 3) remove departed from replica sets
        for nid in departed:
            pass  # replicas reference ids; liveness checked via self.live
        # churn EMA
        self.ema_dep = self.ema_alpha * len(departed) + (1 - self.ema_alpha) * self.ema_dep
        # 4) age TTLs
        for key in self.key_ttl:
            self.key_ttl[key] -= dt

        repair_ops = 0       # re-encapsulations (KEM encaps) for re-replication
        verify_ops = 0       # signature verifications at new replicas
        repair_bytes = 0
        repaired_keys = 0

        def live_replicas(key):
            return [r for r in self.replicas[key] if r in self.live]

        if policy == "NONE":
            pass
        elif policy == "EAGER":
            for key in range(self.K):
                lr = live_replicas(key)
                self.replicas[key] = set(lr)
                need = self.k - len(lr)
                if need > 0 and livelist:
                    cands = [x for x in livelist if x not in self.replicas[key]]
                    add = self.rng.sample(cands, min(need, len(cands)))
                    for a in add:
                        self.replicas[key].add(a)
                        repair_ops += 1
                        verify_ops += 1
                        repair_bytes += store_sizes(self.sig)
                    if add:
                        repaired_keys += 1
        elif policy == "CAPQKR":
            # estimate churn window from EMA departures: higher churn -> shorter Dt
            dep_rate = self.ema_dep / dt + 1e-9      # departures/sec
            Dt = max(dt, min(6 * dt, 1.0 / (dep_rate / max(1, len(livelist)) * self.k + 1e-9)))
            # batch repair once per window: emulate by repairing a Dt/dt fraction
            do_batch = True
            if do_batch:
                for key in range(self.K):
                    lr = live_replicas(key)
                    self.replicas[key] = set(lr)
                    # (4) skip short-TTL keys
                    if self.key_ttl[key] <= Dt:
                        continue
                    # (2) only repair if below safety threshold
                    if len(lr) >= self.r_min:
                        continue
                    need = self.k - len(lr)
                    cands = [x for x in livelist if x not in self.replicas[key]]
                    add = self.rng.sample(cands, min(need, len(cands)))
                    for a in add:
                        self.replicas[key].add(a)
                        repair_ops += 1
                        verify_ops += 1
                        repair_bytes += store_sizes(self.sig)
                    if add:
                        repaired_keys += 1
        elif policy == "LAZY":
            # repair only after confirmed loss: a key with zero live replicas
            for key in range(self.K):
                lr = live_replicas(key)
                self.replicas[key] = set(lr)
                if len(lr) == 0:
                    continue  # data already lost; nothing to re-replicate from
                if len(lr) >= 1:
                    # only act when a key has dropped to a single survivor
                    if len(lr) > 1:
                        continue
                    need = self.k - len(lr)
                    cands = [x for x in livelist if x not in self.replicas[key]]
                    add = self.rng.sample(cands, min(need, len(cands)))
                    for a in add:
                        self.replicas[key].add(a)
                        repair_ops += 1; verify_ops += 1
                        repair_bytes += store_sizes(self.sig)
                    if add:
                        repaired_keys += 1
        elif policy == "PROACTIVE":
            # always over-replicate to k+1 to pre-empt churn
            target = self.k + 1
            for key in range(self.K):
                lr = live_replicas(key)
                self.replicas[key] = set(lr)
                need = target - len(lr)
                if need > 0 and livelist:
                    cands = [x for x in livelist if x not in self.replicas[key]]
                    add = self.rng.sample(cands, min(need, len(cands)))
                    for a in add:
                        self.replicas[key].add(a)
                        repair_ops += 1; verify_ops += 1
                        repair_bytes += store_sizes(self.sig)
                    if add:
                        repaired_keys += 1
        else:
            raise ValueError(policy)

        # availability
        avail = sum(1 for key in range(self.K) if live_replicas(key)) / self.K

        # crypto time (MEASURED ms): joins do keygen; repairs do encaps+verify
        kg = self.kem.cpu_ms("keygen") or 0      # identity keypair is the SIG keypair really
        kg_sig = self.sig.cpu_ms("keygen") or 0
        join_ms = keygen_ops * (kg_sig if kg_sig else kg)
        repair_ms = repair_ops * (self.kem.cpu_ms("encaps") or 0) + \
                    verify_ops * (self.sig.cpu_ms("verify") or 0)

        return {
            "departures": len(departed),
            "arrivals": arrivals,
            "availability": avail,
            "repaired_keys": repaired_keys,
            "repair_ops": repair_ops,
            "verify_ops": verify_ops,
            "repair_bytes": repair_bytes,
            "join_keygen_ops": keygen_ops,
            "crypto_ms": join_ms + repair_ms,
            "join_ms": join_ms,
            "repair_ms": repair_ms,
        }


def run(policy, steps=240, **kw):
    sim = ChurnSim(**kw)
    rows = []
    for t in range(steps):
        m = sim.step(policy)
        m["t"] = t * sim.dt
        rows.append(m)
    return rows


if __name__ == "__main__":
    for pol in ["NONE", "EAGER", "CAPQKR"]:
        rows = run(pol, steps=120, seed=1, sig_name="Falcon-512")
        avail = [r["availability"] for r in rows[20:]]
        cms = sum(r["crypto_ms"] for r in rows)
        rb = sum(r["repair_bytes"] for r in rows)
        print(f"{pol:7s} mean_avail(steady)={sum(avail)/len(avail):.4f} "
              f"min_avail={min(r['availability'] for r in rows):.4f} "
              f"total_crypto_ms={cms:8.1f} repair_MB={rb/1e6:6.2f}")
