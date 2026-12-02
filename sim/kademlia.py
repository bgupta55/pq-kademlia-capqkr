#!/usr/bin/env python3
"""
Faithful-but-efficient Kademlia overlay simulator.

Nodes have random 256-bit IDs. Routing uses the true XOR metric. Each queried
node returns the k closest contacts it knows to the target; contacts are drawn
from that node's k-buckets, which we build lazily from a global binary trie over
the actual node-ID set (so routing reflects the real ID distribution, not an
assumed hop formula). Iterative FIND_NODE/FIND_VALUE runs with parallelism alpha.

What the simulator MEASURES (not assumes):
  * hop count and message count per lookup over the real ID set
  * whether the true k-closest replica set is reached (correctness check)

Costs (latency / bytes / crypto) are layered on top in netcost.py.
"""
import random

IDBITS = 256


def xor_dist(a, b):
    return a ^ b


class _Trie:
    """Binary trie over node IDs for fast subtree sampling."""
    __slots__ = ("root",)

    def __init__(self):
        self.root = [None, None, []]  # [child0, child1, leaves_here_or_below_sample]

    def insert(self, idv):
        node = self.root
        for i in range(IDBITS):
            b = (idv >> (IDBITS - 1 - i)) & 1
            if node[b] is None:
                node[b] = [None, None, []]
            node = node[b]
            if len(node[2]) < 64:        # keep a bounded sample of subtree members
                node[2].append(idv)

    def sample_subtree(self, prefix_bits, flip_at, k):
        """Return up to k ids that share `flip_at` leading bits with prefix_bits
        but differ at bit `flip_at` (i.e., the sibling subtree -> bucket members)."""
        node = self.root
        for i in range(flip_at):
            b = (prefix_bits >> (IDBITS - 1 - i)) & 1
            node = node[b]
            if node is None:
                return []
        sib = (prefix_bits >> (IDBITS - 1 - flip_at)) & 1 ^ 1
        node = node[sib]
        if node is None:
            return []
        return node[2][:k]


class Kademlia:
    def __init__(self, n, k=20, alpha=3, seed=0):
        self.k = k
        self.alpha = alpha
        rng = random.Random(seed)
        self.ids = [rng.getrandbits(IDBITS) for _ in range(n)]
        self.idset = set(self.ids)
        self.trie = _Trie()
        for idv in self.ids:
            self.trie.insert(idv)
        self._rt_cache = {}

    def n(self):
        return len(self.ids)

    def routing_contacts(self, v):
        """Lazily build v's routing table: union of k-bucket samples."""
        if v in self._rt_cache:
            return self._rt_cache[v]
        contacts = set()
        for i in range(IDBITS):
            members = self.trie.sample_subtree(v, i, self.k)
            for m in members:
                if m != v:
                    contacts.add(m)
            if len(contacts) > self.k * 24:   # enough breadth for routing
                break
        contacts.discard(v)
        c = list(contacts)
        self._rt_cache[v] = c
        return c

    def k_closest_known(self, v, target, kk):
        c = self.routing_contacts(v)
        c.sort(key=lambda x: xor_dist(x, target))
        return c[:kk]

    def true_k_closest(self, target, kk):
        return sorted(self.ids, key=lambda x: xor_dist(x, target))[:kk]

    def lookup(self, src, target, want=1):
        """Iterative Kademlia lookup. Returns (hops, messages, found_set, reached_true)."""
        k, alpha = self.k, self.alpha
        shortlist = {c: False for c in self.k_closest_known(src, target, k)}
        if not shortlist:
            return 0, 0, [], False
        hops = 0
        messages = 0
        improved = True
        best = min(xor_dist(c, target) for c in shortlist)
        while improved:
            improved = False
            # pick alpha closest unqueried
            cand = sorted([c for c, q in shortlist.items() if not q],
                          key=lambda x: xor_dist(x, target))[:alpha]
            if not cand:
                break
            hops += 1
            for c in cand:
                shortlist[c] = True
                messages += 1
                for nb in self.k_closest_known(c, target, k):
                    if nb not in shortlist:
                        shortlist[nb] = False
            newbest = min(xor_dist(c, target) for c in shortlist)
            if newbest < best:
                best = newbest
                improved = True
            if hops > 64:   # safety
                break
        found = sorted(shortlist.keys(), key=lambda x: xor_dist(x, target))[:want]
        true = self.true_k_closest(target, want)
        reached = set(found) == set(true)
        return hops, messages, found, reached


if __name__ == "__main__":
    # correctness + hop-scaling sanity check
    import math
    for n in [50, 100, 500, 1000, 2000]:
        kad = Kademlia(n, seed=1)
        rng = random.Random(42)
        hops, reached = [], 0
        for _ in range(200):
            src = rng.choice(kad.ids)
            tgt = rng.getrandbits(IDBITS)
            h, m, f, r = kad.lookup(src, tgt, want=1)
            hops.append(h)
            reached += int(r)
        print(f"n={n:5d}  mean_hops={sum(hops)/len(hops):.2f}  "
              f"log2(n)={math.log2(n):.2f}  correct_closest={reached}/200")
