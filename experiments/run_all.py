#!/usr/bin/env python3
"""
Master experiment driver for the PQ-DHT study.

Produces results/*.json and results/*.csv for:
  E1  Lookup latency vs network size, per cipher pair (multi-seed)
  E2  Churn recovery: availability timeline + recovery time + repair bandwidth
  E3  Adaptive cipher selection over CPU x BW grid + energy savings vs static
  E4  Fragmentation vs MTU x cipher + goodput under datagram loss
  E5  Scalability: hops & recovery vs n with log fit
  E6  State-of-the-art comparison matrix (literature-anchored, factual sizes)

ALL latency/availability/byte numbers come from the discrete-event simulators
in ../sim driven by MEASURED liboqs/classical crypto costs in
results/crypto_bench.json. This is a SIMULATION; it is labelled as such.
"""
import os, sys, json, csv, math, statistics, random
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "sim"))

from crypto_costs import (all_ciphers, ADAPTIVE_PAIRS, KEMS, SIGS_LATTICE,
                          SIGS_ALL, CLASSICAL)
import kademlia as kad_mod
from kademlia import Kademlia
import netcost as nc
from netcost import (find_node_sizes, store_sizes, frag_count, lookup_cost,
                     HDR, CONTACT, KEYID, DEFAULT_VALUE_BYTES)
import churn as churn_mod
from churn import ChurnSim, run as churn_run
from selector import Selector, PROFILES

RESULTS = os.path.join(ROOT, "results")
os.makedirs(RESULTS, exist_ok=True)
CS = all_ciphers()

def dump_json(name, obj):
    p = os.path.join(RESULTS, name)
    with open(p, "w") as f:
        json.dump(obj, f, indent=2)
    print(f"  wrote {name}")

def dump_csv(name, rows, header):
    p = os.path.join(RESULTS, name)
    with open(p, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        for r in rows:
            w.writerow(r)
    print(f"  wrote {name}")

# Representative (KEM,SIG) pairs used in the latency/fragmentation studies.
STUDY_PAIRS = {
    "Classic":       ("ECDH-P256",  "ECDSA-P256"),
    "PQ-L1-fast":    ("ML-KEM-512", "ML-DSA-44"),
    "PQ-L1-compact": ("ML-KEM-512", "Falcon-512"),
    "PQ-L3":         ("ML-KEM-768", "ML-DSA-65"),
    "PQ-L5":         ("ML-KEM-1024","ML-DSA-65"),
    "PQ-L1-hash":    ("ML-KEM-512", "SPHINCS+-128s"),
}

# ----------------------------------------------------------------------------
def E1_latency():
    print("[E1] lookup latency vs n, per cipher pair", flush=True)
    sizes = [250, 500, 1000, 2000]
    seeds = [1, 2, 3, 4, 5]
    M = 300                      # lookups per (n, seed)
    # Step 1: routing is cipher-independent -> run each (n,seed) lookup set ONCE,
    # caching the (hops, msgs) sequence. Step 2: apply each cipher cost model
    # over the SAME routing samples. This is exact and avoids 6x recomputation.
    routing = {}                 # (n,seed) -> list of (hops,msgs)
    for n in sizes:
        for seed in seeds:
            kad = Kademlia(n, k=20, alpha=3, seed=seed)
            rng = random.Random(1000 + seed)
            nodes = list(kad.ids)
            samples = []
            for _ in range(M):
                src = rng.choice(nodes)
                tgt = rng.getrandbits(256)
                hops, msgs, found, reached = kad.lookup(src, tgt, want=1)
                samples.append((max(hops, 1), max(msgs, 1)))
            routing[(n, seed)] = samples
        print(f"   routing built n={n}", flush=True)

    rows = []
    agg = {}
    for pair, (kn, sn) in STUDY_PAIRS.items():
        kem, sig = CS[kn], CS[sn]
        agg[pair] = {}
        for n in sizes:
            lats, hopss, bytess, frags = [], [], [], []
            for seed in seeds:
                rng = random.Random(7000 + seed)   # cost-model RNG (rtt draws)
                tot_lat = tot_hops = tot_bytes = tot_frag = 0.0
                for (hops, msgs) in routing[(n, seed)]:
                    c = lookup_cost(hops, msgs, kem, sig, rng, p_loss=0.0)
                    tot_lat += c["latency_ms"]; tot_hops += hops
                    tot_bytes += c["bytes"]; tot_frag += c["frag_events"]
                lats.append(tot_lat / M); hopss.append(tot_hops / M)
                bytess.append(tot_bytes / M); frags.append(tot_frag / M)
                rows.append([pair, n, seed, f"{tot_lat/M:.4f}",
                             f"{tot_hops/M:.4f}", f"{tot_bytes/M:.1f}",
                             f"{tot_frag/M:.4f}"])
            agg[pair][n] = dict(
                lat_mean=statistics.mean(lats), lat_sd=statistics.pstdev(lats),
                hops_mean=statistics.mean(hopss),
                bytes_mean=statistics.mean(bytess),
                frag_mean=statistics.mean(frags))
        print(f"   {pair:14s} n=2000 lat={agg[pair][2000]['lat_mean']:.3f}ms "
              f"bytes={agg[pair][2000]['bytes_mean']:.0f}", flush=True)
    dump_csv("e1_latency.csv", rows,
             ["pair","n","seed","mean_lat_ms","mean_hops","mean_bytes","frag_events"])
    dump_json("e1_latency.json", agg)
    return agg

# ----------------------------------------------------------------------------
def E2_churn():
    print("[E2] churn recovery timeline (NONE/EAGER/CAPQKR)")
    seeds = [1, 2, 3, 4, 5]
    steps = 120
    burst_step = 40
    burst_frac = 0.50
    sig_for_repair = "Falcon-512"
    policies = ["NONE", "EAGER", "CAPQKR"]
    # timeline averaged over seeds: policy -> list over t of mean availability
    timeline = {p: [0.0]*steps for p in policies}
    summary = {}
    csv_rows = []
    for p in policies:
        rec_times = []; repair_mb = []; crypto_ms = []; min_av = []
        per_t_av = [[] for _ in range(steps)]
        for seed in seeds:
            sim = ChurnSim(n=300, K=500, k=8, kem_name="ML-KEM-512",
                           sig_name=sig_for_repair, seed=seed)
            avs = []
            crypto_total = 0.0; rbytes_total = 0.0
            pre_burst_av = None
            rec_t = None
            for t in range(steps):
                if t == burst_step:
                    sim.inject_burst(burst_frac)
                    # observe instantaneous (pre-repair) dip for the timeline
                    dip = sim.current_availability()
                    per_t_av[t].append(dip)
                    avs.append(dip)
                    m = sim.step(p)          # repair acts this same window
                    crypto_total += m["crypto_ms"]; rbytes_total += m["repair_bytes"]
                    continue
                m = sim.step(p)
                avs.append(m["availability"])
                per_t_av[t].append(m["availability"])
                crypto_total += m["crypto_ms"]; rbytes_total += m["repair_bytes"]
                if t == burst_step - 1:
                    pre_burst_av = m["availability"]
                # recovery: first window AFTER the burst-dip where avail >=0.99
                if t > burst_step and rec_t is None and m["availability"] >= 0.99:
                    rec_t = (t - burst_step) * sim.dt
            if rec_t is None:
                rec_t = float("nan")
            rec_times.append(rec_t)
            repair_mb.append(rbytes_total / 1e6)
            crypto_ms.append(crypto_total)
            min_av.append(min(avs))
            csv_rows.append([p, seed, f"{rec_t}", f"{rbytes_total/1e6:.3f}",
                             f"{crypto_total:.1f}", f"{min(avs):.4f}"])
        for t in range(steps):
            timeline[p][t] = statistics.mean(per_t_av[t])
        finite_rec = [x for x in rec_times if not math.isnan(x)]
        summary[p] = dict(
            recovery_s_mean=(statistics.mean(finite_rec) if finite_rec else None),
            recovered_fraction=len(finite_rec)/len(rec_times),
            repair_MB_mean=statistics.mean(repair_mb),
            repair_MB_sd=statistics.pstdev(repair_mb),
            crypto_ms_mean=statistics.mean(crypto_ms),
            min_avail_mean=statistics.mean(min_av))
        print(f"   {p:7s} rec={summary[p]['recovery_s_mean']} "
              f"repair_MB={summary[p]['repair_MB_mean']:.2f} "
              f"min_av={summary[p]['min_avail_mean']:.3f}")
    dump_json("e2_churn.json",
              dict(timeline=timeline, summary=summary,
                   meta=dict(steps=steps, dt=10.0, burst_step=burst_step,
                             burst_frac=burst_frac, seeds=seeds,
                             sig=sig_for_repair, n=300, K=500, k=8, r_min=3)))
    dump_csv("e2_churn.csv", csv_rows,
             ["policy","seed","recovery_s","repair_MB","crypto_ms","min_avail"])

    # E2b: repair bandwidth across signature schemes (CAPQKR vs EAGER)
    print("[E2b] repair bandwidth by signature scheme")
    rows2 = []
    for sname in ["ECDSA-P256","Falcon-512","ML-DSA-44","ML-DSA-65","Falcon-1024"]:
        for p in ["EAGER","CAPQKR"]:
            mb=[]; cms=[]
            for seed in seeds:
                sim = ChurnSim(n=300,K=500,k=8,sig_name=sname,seed=seed)
                rb=0.0; cm=0.0
                for t in range(steps):
                    if t==burst_step: sim.inject_burst(burst_frac)
                    m=sim.step(p); rb+=m["repair_bytes"]; cm+=m["crypto_ms"]
                mb.append(rb/1e6); cms.append(cm)
            rows2.append([sname,p,f"{statistics.mean(mb):.3f}",
                          f"{statistics.pstdev(mb):.3f}",f"{statistics.mean(cms):.1f}"])
            print(f"   {sname:12s} {p:7s} repair_MB={statistics.mean(mb):.2f} "
                  f"crypto_ms={statistics.mean(cms):.0f}")
    dump_csv("e2b_repair_by_sig.csv", rows2,
             ["sig","policy","repair_MB_mean","repair_MB_sd","crypto_ms_mean"])
    return summary

# ----------------------------------------------------------------------------
def E3_selection():
    print("[E3] adaptive selection over CPU x BW grid + energy vs static")
    sel = Selector(w=(1.0, 1.0, 1.0))
    cpu_factors = [0.02, 0.05, 0.1, 0.2, 0.4, 0.7, 1.0]
    bw_bps_list = [50e3, 250e3, 1e6, 10e6, 100e6, 1e9]
    lam = 1.0; S_req = 1; MEM = 8*1024**3
    grid = []        # rows: cpu,bw,selected_label,kem,sig,cost
    label_grid = []  # 2D matrix of labels for heatmap
    for cf in cpu_factors:
        row_labels = []
        for bw in bw_bps_list:
            best, ranked = sel.select(cf, bw, MEM, lam, S_req, allow_classic=False)
            lab = best[1] if best else "INFEASIBLE"
            row_labels.append(lab)
            grid.append([cf, bw, lab, best[2] if best else "-",
                         best[3] if best else "-",
                         f"{best[0]:.4f}" if best else ""])
        label_grid.append(row_labels)
    dump_csv("e3_selection_grid.csv", grid,
             ["cpu_factor","bw_bps","selected","kem","sig","cost"])

    # Energy: adaptive (pick best per profile) vs each static pair, summed over
    # a representative device mix under churn lambda=1. Energy is MODELED
    # (proxy: A*cpu_ms + B*bytes) and labelled as such.
    print("[E3b] modeled energy: adaptive vs static")
    mix = [("IoT",0.4),("Edge",0.4),("Server",0.2)]   # device population weights
    lam_energy = 2.0
    def pair_energy(kn, sn, joins=10):
        kem, sig = CS[kn], CS[sn]
        kg = (kem.cpu_ms("keygen") or 0)+(sig.cpu_ms("keygen") or 0)
        wire = kem.wire_bytes_auth()+sig.wire_bytes_sign()
        # joins identity keygens + one signed-record transmission each
        from crypto_costs import ENERGY_A_MJ_PER_MS as A, ENERGY_B_MJ_PER_BYTE as B
        return joins*(A*kg + B*wire)
    static_pairs = {k:v for k,v in ADAPTIVE_PAIRS.items()
                    if k!="Classic" and v[1]!="SPHINCS+-128s"}
    energy_rows = []
    adaptive_total = 0.0
    static_totals = {lab:0.0 for lab in static_pairs}
    for pname, weight in mix:
        cpu, bw, mem = PROFILES[pname]
        best, _ = sel.select(cpu, bw, mem, lam_energy, S_req=1, allow_classic=False)
        if best:
            e_ad = pair_energy(best[2], best[3]) * weight
            adaptive_total += e_ad
        for lab,(kn,sn) in static_pairs.items():
            static_totals[lab] += pair_energy(kn, sn) * weight
    for lab,tot in static_totals.items():
        save = 100.0*(tot-adaptive_total)/tot if tot>0 else 0.0
        energy_rows.append([lab, f"{tot:.3f}", f"{adaptive_total:.3f}",
                            f"{save:.1f}"])
        print(f"   vs {lab:13s} static={tot:.2f}mJ adaptive={adaptive_total:.2f}mJ "
              f"save={save:.1f}%")
    dump_csv("e3b_energy.csv", energy_rows,
             ["static_pair","static_mJ","adaptive_mJ","adaptive_savings_pct"])
    dump_json("e3_selection.json",
              dict(cpu_factors=cpu_factors, bw_bps=bw_bps_list,
                   label_grid=label_grid,
                   labels_order=list(ADAPTIVE_PAIRS.keys()),
                   energy=dict(mix=mix, lam=lam_energy,
                               adaptive_mJ=adaptive_total,
                               static_mJ=static_totals)))
    return label_grid

# ----------------------------------------------------------------------------
def E4_fragmentation():
    print("[E4] fragmentation vs MTU x cipher + goodput under loss")
    mtus = [576, 1280, 1400, 1500, 9000]
    rows = []
    frag_json = {}
    for pair,(kn,sn) in STUDY_PAIRS.items():
        kem, sig = CS[kn], CS[sn]
        req, resp = find_node_sizes(kem, k=20)
        store = store_sizes(sig)
        frag_json[pair] = {}
        for mtu in mtus:
            fr_fn = frag_count(resp, mtu)
            fr_store = frag_count(store, mtu)
            rows.append([pair, mtu, resp, fr_fn, store, fr_store])
            frag_json[pair][mtu] = dict(find_node_resp=resp, find_node_frags=fr_fn,
                                        store_bytes=store, store_frags=fr_store)
        print(f"   {pair:14s} @1400 FIND_NODE={resp}B/{frag_count(resp,1400)}frag "
              f"STORE={store}B/{frag_count(store,1400)}frag")
    dump_csv("e4_fragmentation.csv", rows,
             ["pair","mtu","find_node_resp_B","find_node_frags",
              "store_B","store_frags"])

    # E4b: delivery cost under datagram loss at MTU=1400 (signed STORE).
    # Honest fragmentation penalty: a record split into f fragments is delivered
    # on the first pass only if ALL fragments arrive: P = (1-p)^f. More
    # fragments (larger PQC records) => lower first-pass delivery, more
    # expected (re)transmissions E[tx] = 1/(1-p)^f. This is the cost large
    # signatures impose on stateless-UDP overlay routing.
    print("[E4b] delivery under loss (MTU=1400, signed STORE)")
    losses = [0.0, 0.01, 0.05, 0.10, 0.20]
    rows2 = []
    gp_json = {}
    for pair,(kn,sn) in STUDY_PAIRS.items():
        kem, sig = CS[kn], CS[sn]
        store = store_sizes(sig)
        frags = frag_count(store, 1400)
        gp_json[pair] = {}
        for pl in losses:
            deliver = (1.0-pl)**frags                  # all fragments arrive
            exp_tx = (1.0/deliver) if deliver>0 else float("inf")
            rows2.append([pair, pl, frags, f"{deliver:.4f}", f"{exp_tx:.4f}"])
            gp_json[pair][pl] = dict(frags=frags, deliver_prob=deliver,
                                     exp_transmissions=exp_tx)
        print(f"   {pair:14s} frags={frags} "
              f"deliver@10%loss={gp_json[pair][0.10]['deliver_prob']:.3f} "
              f"E[tx]={gp_json[pair][0.10]['exp_transmissions']:.3f}")
    dump_csv("e4b_delivery.csv", rows2,
             ["pair","loss","frags","first_pass_delivery_prob","exp_transmissions"])
    dump_json("e4_fragmentation.json", dict(frag=frag_json, goodput=gp_json,
              mtus=mtus, losses=losses))
    return frag_json

# ----------------------------------------------------------------------------
def E5_scalability():
    print("[E5] scalability: hops & recovery vs n (log fit)")
    sizes = [100, 250, 500, 1000, 2000, 5000]
    seeds = [1, 2, 3]
    M = 150
    rows = []
    hops_by_n = {}
    for n in sizes:
        hs = []
        for seed in seeds:
            kad = Kademlia(n, k=20, alpha=3, seed=seed)
            rng = random.Random(500+seed)
            nodes = list(kad.ids)
            tot=0; reached_ct=0
            for _ in range(M):
                src=rng.choice(nodes); tgt=rng.getrandbits(256)
                hops,msgs,found,reached=kad.lookup(src,tgt,want=1)
                tot+=hops; reached_ct += 1 if reached else 0
            hs.append(tot/M)
            rows.append([n, seed, f"{tot/M:.4f}", f"{reached_ct/M:.3f}"])
        hops_by_n[n]=statistics.mean(hs)
        print(f"   n={n:5d} mean_hops={hops_by_n[n]:.3f}")
    # log fit: hops ~ a*log2(n)+b
    xs=[math.log2(n) for n in sizes]; ys=[hops_by_n[n] for n in sizes]
    nN=len(xs); sx=sum(xs); sy=sum(ys); sxx=sum(x*x for x in xs)
    sxy=sum(x*y for x,y in zip(xs,ys))
    a=(nN*sxy-sx*sy)/(nN*sxx-sx*sx); b=(sy-a*sx)/nN
    # R^2
    ybar=sy/nN; ss_tot=sum((y-ybar)**2 for y in ys)
    ss_res=sum((y-(a*x+b))**2 for x,y in zip(xs,ys))
    r2=1-ss_res/ss_tot if ss_tot>0 else 1.0
    print(f"   fit: hops ~ {a:.4f}*log2(n) + {b:.4f}  R^2={r2:.4f}")
    dump_csv("e5_scalability.csv", rows, ["n","seed","mean_hops","reached_frac"])
    dump_json("e5_scalability.json",
              dict(hops_by_n=hops_by_n, fit=dict(a=a,b=b,r2=r2),
                   model="hops = a*log2(n)+b"))
    return hops_by_n

# ----------------------------------------------------------------------------
def E6_sota():
    print("[E6] SOTA comparison matrix")
    # Factual capability matrix vs prior overlay/PQC work. Booleans are claims
    # about scope of each cited system, NOT performance measurements.
    cols = ["overlay_DHT","pq_secure","churn_aware_keymgmt",
            "adaptive_cipher","formal_analysis","measured_pqc_costs"]
    matrix = {
        "Kademlia (2002)":        [1,0,0,0,1,0],
        "S/Kademlia (2007)":      [1,0,0,0,1,0],
        "Castro et al. (2002)":   [1,0,0,0,1,0],
        "KEMTLS (2020)":          [0,1,0,0,1,1],
        "PQ-TLS1.3 (2020)":       [0,1,0,0,0,1],
        "PQ-DNSSEC (2020)":       [0,1,0,0,0,1],
        "PQ-SUCI/6G (2022)":      [0,1,0,0,1,1],
        "This work (PQ-Kademlia)":[1,1,1,1,1,1],
    }
    dump_json("e6_sota.json", dict(columns=cols, matrix=matrix))
    rows=[[k]+v for k,v in matrix.items()]
    dump_csv("e6_sota.csv", rows, ["system"]+cols)
    print("   wrote SOTA matrix (8 systems x 6 capabilities)")
    return matrix

# ----------------------------------------------------------------------------
if __name__ == "__main__":
    import time
    EXPS = {"e1": E1_latency, "e2": E2_churn, "e3": E3_selection,
            "e4": E4_fragmentation, "e5": E5_scalability, "e6": E6_sota}
    which = sys.argv[1:] if len(sys.argv) > 1 else list(EXPS.keys())
    t0 = time.time()
    for key in which:
        ts = time.time()
        EXPS[key]()
        print(f"  [{key}] done in {time.time()-ts:.1f}s", flush=True)
    print(f"DONE {which} in {time.time()-t0:.1f}s", flush=True)
