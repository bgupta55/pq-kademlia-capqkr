#!/usr/bin/env python3
"""
Extended experiments addressing reviewer requests. All numbers are produced here
from the same measured crypto costs and discrete-event simulators; nothing is
fabricated. Network results remain labelled simulation.

  E7  Sybil resistance: identity-generation cost barrier (measured keygen) +
      lookup/value-availability vs adversarial node fraction (simulated).
  E8  Eclipse cost: identities and wall-clock/energy to capture the k closest
      slots to a target key, per signature scheme (measured keygen).
  E9  Adversarial churn (10x rate) stress across repair policies.
  E10 UDP amplification factor per suite, unbounded vs return-path-bounded.
  E11 Repair-policy comparison at normal churn (NONE/LAZY/CAPQKR/EAGER/PROACTIVE).
  E12 Energy-model sensitivity: sweep (A,B); does adaptive>=static hold?
  E13 Cascading failure: P(new replica departs within Dt) under Weibull + bound.
  E14 Fragmentation x availability: effective availability table.
  E15 Selector at security levels S>=1,3,5: boundary shift.
  E16 Quantitative baseline comparison table (assembled from E1 + keygen costs).
"""
import os, sys, json, csv, math, statistics, random
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "sim"))
from crypto_costs import (all_ciphers, ADAPTIVE_PAIRS, ENERGY_A_MJ_PER_MS as A0,
                          ENERGY_B_MJ_PER_BYTE as B0)
from kademlia import Kademlia
import netcost as nc
from netcost import find_node_sizes, store_sizes, frag_count
from churn import ChurnSim
from selector import Selector, PROFILES
RES = os.path.join(ROOT, "results"); os.makedirs(RES, exist_ok=True)
CS = all_ciphers()
def dj(n,o):
    json.dump(o, open(os.path.join(RES,n),"w"), indent=2); print("  wrote",n)
def dc(n,rows,hdr):
    w=csv.writer(open(os.path.join(RES,n),"w",newline="")); w.writerow(hdr)
    [w.writerow(r) for r in rows]; print("  wrote",n)

def xor_dist(a,b): return a ^ b

# ----------------------------------------------------------------- E7
def E7_sybil():
    print("[E7] Sybil resistance: cost barrier + availability vs adversary fraction")
    # (a) identity-generation rate from MEASURED keygen (per core)
    rows=[]
    for sn in ["ECDSA-P256","ML-DSA-44","Falcon-512","Falcon-1024","ML-DSA-65"]:
        kg=CS[sn].cpu_ms("keygen")
        rate=1000.0/kg                       # identities per second per core
        rows.append([sn,f"{kg:.4f}",f"{rate:.1f}"])
        print(f"   {sn:12s} keygen={kg:.3f}ms -> {rate:,.0f} identities/s/core")
    dc("e7_sybil_cost.csv",rows,["sig","keygen_ms","identities_per_s_per_core"])
    # barrier ratio vs ECDSA
    base=CS["ECDSA-P256"].cpu_ms("keygen")
    barrier={sn:CS[sn].cpu_ms("keygen")/base for sn in
             ["ML-DSA-44","Falcon-512","Falcon-1024"]}
    # (b) value availability vs adversary fraction f: a record survives if >=1 of
    # its k closest replicas is honest. Empirical over random keys & placements.
    fracs=[0.05,0.10,0.20,0.33,0.50]; k=8; seeds=[1,2,3]
    avail={}
    for f in fracs:
        succ=[]
        for seed in seeds:
            kad=Kademlia(2000,k=20,alpha=3,seed=seed)
            rng=random.Random(900+seed); ids=list(kad.ids)
            adv=set(rng.sample(ids,int(f*len(ids))))
            ok=0; T=400
            for _ in range(T):
                tgt=rng.getrandbits(256)
                closest=sorted(ids,key=lambda x:xor_dist(x,tgt))[:k]
                if any(c not in adv for c in closest): ok+=1
            succ.append(ok/T)
        avail[f]=statistics.mean(succ)
        print(f"   f={f:.2f} value-available={avail[f]:.4f}")
    dj("e7_sybil.json",dict(gen_rate=rows,barrier_vs_ecdsa=barrier,
        availability_vs_fraction=avail,k=k,
        note="availability is simulated; cost barrier uses measured keygen"))
    dc("e7_availability.csv",[[f,f"{avail[f]:.4f}"] for f in fracs],
       ["adversary_fraction","value_availability"])

# ----------------------------------------------------------------- E8
def E8_eclipse():
    print("[E8] Eclipse cost: identities to capture k closest slots")
    n=2000; k=8; seeds=[1,2,3,4,5]
    needed=[]
    for seed in seeds:
        kad=Kademlia(n,k=20,alpha=3,seed=seed)
        rng=random.Random(300+seed); ids=list(kad.ids)
        tot=0; T=60
        for _ in range(T):
            tgt=rng.getrandbits(256)
            honest_kth=sorted(ids,key=lambda x:xor_dist(x,tgt))[k-1]
            d_capture=xor_dist(honest_kth,tgt)   # must be closer than k-th honest
            # expected random ids until k of them land within distance d_capture.
            # fraction of id space closer than d_capture ~ d_capture/2^256
            p=d_capture/(2**256)
            exp_ids=k/p if p>0 else float("inf")
            tot+=exp_ids
        needed.append(tot/T)
    mneed=statistics.mean(needed)
    print(f"   mean identities to eclipse one key ~ {mneed:,.0f}")
    rows=[]
    for sn in ["ECDSA-P256","ML-DSA-44","Falcon-512","Falcon-1024"]:
        kg=CS[sn].cpu_ms("keygen")
        secs=mneed*kg/1000.0
        energy_J=mneed*(A0*kg)/1000.0   # mJ->J
        rows.append([sn,f"{mneed:.0f}",f"{kg:.4f}",f"{secs:.1f}",f"{energy_J:.2f}"])
        print(f"   {sn:12s} {secs:,.0f}s  {energy_J:,.1f}J (1 core)")
    dc("e8_eclipse.csv",rows,["sig","identities_needed","keygen_ms",
       "wallclock_s_1core","energy_J_modeled"])
    dj("e8_eclipse.json",dict(identities_needed=mneed,n=n,k=k,
        per_sig=rows,note="identities estimated by closest-slot geometry; "
        "wall-clock/energy use measured keygen and the modeled energy proxy"))

# ----------------------------------------------------------------- E9
def E9_adv_churn():
    print("[E9] adversarial churn (10x) across repair policies")
    seeds=[1,2,3]; steps=120; burst=40
    policies=["NONE","LAZY","CAPQKR","EAGER","PROACTIVE"]
    out={}; rows=[]
    for p in policies:
        minav=[]; mb=[]; cms=[]; recov=[]
        for seed in seeds:
            sim=ChurnSim(n=300,K=500,k=8,sig_name="ML-DSA-44",seed=seed,
                         mean_session_s=180.0)   # 10x churn (1800->180)
            avs=[]; rb=0; cm=0; rec=None
            for t in range(steps):
                if t==burst: sim.inject_burst(0.5)
                m=sim.step(p); avs.append(m["availability"])
                rb+=m["repair_bytes"]; cm+=m["crypto_ms"]
                if t>burst and rec is None and m["availability"]>=0.99:
                    rec=(t-burst)*sim.dt
            minav.append(min(avs)); mb.append(rb/1e6); cms.append(cm)
            recov.append(rec if rec is not None else float("nan"))
        fr=[x for x in recov if not math.isnan(x)]
        out[p]=dict(min_avail=statistics.mean(minav),
                    repair_MB=statistics.mean(mb),
                    crypto_ms=statistics.mean(cms),
                    recovered_frac=len(fr)/len(recov),
                    recovery_s=(statistics.mean(fr) if fr else None))
        rows.append([p,f"{out[p]['min_avail']:.4f}",f"{out[p]['repair_MB']:.2f}",
                     f"{out[p]['crypto_ms']:.0f}",f"{out[p]['recovered_frac']:.2f}",
                     f"{out[p]['recovery_s']}"])
        print(f"   {p:9s} minav={out[p]['min_avail']:.3f} "
              f"MB={out[p]['repair_MB']:.1f} rec={out[p]['recovery_s']}")
    dc("e9_adv_churn.csv",rows,["policy","min_avail","repair_MB","crypto_ms",
       "recovered_frac","recovery_s"])
    dj("e9_adv_churn.json",dict(summary=out,churn="10x (mean session 180s)",
       burst=0.5,sig="ML-DSA-44"))

# ----------------------------------------------------------------- E10
def E10_amplification():
    print("[E10] UDP amplification factor (FIND_NODE)")
    rows=[]; out={}
    pairs={"Classic":("ECDH-P256","ECDSA-P256"),
           "PQ-L1-fast":("ML-KEM-512","ML-DSA-44"),
           "PQ-L3":("ML-KEM-768","ML-DSA-65"),
           "PQ-L5":("ML-KEM-1024","ML-DSA-65")}
    for lab,(kn,sn) in pairs.items():
        kem=CS[kn]
        req,resp=find_node_sizes(kem,k=20)
        amp=resp/req
        # return-path check: server first replies with a small cookie (~ header+
        # 32B token) before sending the big contact list -> bounded amplification
        cookie=nc.HDR+32
        amp_bounded=cookie/req
        rows.append([lab,req,resp,f"{amp:.2f}",f"{amp_bounded:.2f}"])
        out[lab]=dict(query_B=req,response_B=resp,amp=amp,amp_bounded=amp_bounded)
        print(f"   {lab:11s} query={req}B resp={resp}B amp={amp:.1f}x "
              f"-> bounded {amp_bounded:.2f}x")
    dc("e10_amplification.csv",rows,["pair","query_B","response_B",
       "amp_factor","amp_with_return_path"])
    dj("e10_amplification.json",out)

# ----------------------------------------------------------------- E11
def E11_repair_baselines():
    print("[E11] repair-policy comparison at normal churn")
    seeds=[1,2,3,4,5]; steps=120; burst=40
    policies=["NONE","LAZY","CAPQKR","EAGER","PROACTIVE"]
    rows=[]; out={}
    for p in policies:
        minav=[]; mb=[]
        for seed in seeds:
            sim=ChurnSim(n=300,K=500,k=8,sig_name="Falcon-512",seed=seed)
            avs=[]; rb=0
            for t in range(steps):
                if t==burst: sim.inject_burst(0.5)
                m=sim.step(p); avs.append(m["availability"]); rb+=m["repair_bytes"]
            minav.append(min(avs)); mb.append(rb/1e6)
        out[p]=dict(min_avail=statistics.mean(minav),repair_MB=statistics.mean(mb))
        rows.append([p,f"{out[p]['min_avail']:.4f}",f"{out[p]['repair_MB']:.2f}"])
        print(f"   {p:9s} minav={out[p]['min_avail']:.3f} MB={out[p]['repair_MB']:.2f}")
    dc("e11_repair_baselines.csv",rows,["policy","min_avail","repair_MB"])
    dj("e11_repair_baselines.json",out)

# ----------------------------------------------------------------- E12
def E12_energy_sensitivity():
    print("[E12] energy-model sensitivity over (A,B)")
    sel=Selector(w=(1.0,1.0,1.0))
    mix=[("IoT",0.4),("Edge",0.4),("Server",0.2)]; lam=2.0
    static_pairs={k:v for k,v in ADAPTIVE_PAIRS.items()
                  if k!="Classic" and v[1]!="SPHINCS+-128s"}
    def pe(kn,sn,A,B,joins=10):
        kem,sig=CS[kn],CS[sn]
        kg=(kem.cpu_ms("keygen") or 0)+(sig.cpu_ms("keygen") or 0)
        wire=kem.wire_bytes_auth()+sig.wire_bytes_sign()
        return joins*(A*kg+B*wire)
    As=[A0*x for x in (0.5,0.75,1.0,1.5,2.0)]
    Bs=[B0*x for x in (0.5,0.75,1.0,1.5,2.0)]
    win=0; tot=0; worst=1e9; rows=[]
    for A in As:
        for B in Bs:
            ad=0.0
            for pn,wt in mix:
                cpu,bw,mem=PROFILES[pn]
                best,_=sel.select(cpu,bw,mem,lam,1,allow_classic=False)
                if best: ad+=pe(best[2],best[3],A,B)*wt
            best_static=min(sum(pe(kn,sn,A,B)*wt for pn,wt in mix
                                for (kn,sn) in [static_pairs[lab]])
                            for lab in static_pairs)
            # recompute best static properly per label
            stat_tot={lab:sum(pe(*static_pairs[lab],A=A,B=B)*wt for pn,wt in mix)
                      for lab in static_pairs}
            best_static=min(stat_tot.values())
            save=100.0*(best_static-ad)/best_static
            worst=min(worst,save); tot+=1; win+= (ad<=best_static+1e-9)
            rows.append([f"{A:.4f}",f"{B:.6f}",f"{ad:.2f}",f"{best_static:.2f}",
                         f"{save:.1f}"])
    print(f"   adaptive <= best-static in {win}/{tot} grid points; "
          f"worst-case saving={worst:.1f}%")
    dc("e12_energy_sensitivity.csv",rows,["A_mJ_per_ms","B_mJ_per_byte",
       "adaptive_mJ","best_static_mJ","saving_pct_vs_best_static"])
    dj("e12_energy_sensitivity.json",dict(grid_win=win,grid_total=tot,
       worst_case_saving_pct=worst,
       note="saving here is vs the BEST static suite (conservative); positive "
            "worst case means adaptive never loses to the best fixed choice"))

# ----------------------------------------------------------------- E13
def E13_cascading():
    print("[E13] cascading failure: P(new replica departs within Dt)")
    shape=0.6; mean=1800.0; scale=mean/math.gamma(1+1/shape)
    rows=[]; out={}
    for Dt in [10,30,60,120,300]:
        # Weibull CDF: P(T<=Dt)=1-exp(-(Dt/scale)^shape)
        delta=1-math.exp(-((Dt/scale)**shape))
        # restored count stays >= r_min if none of the (k-r_min) added replicas
        # of a topped-up key leave within Dt: survival=(1-delta)^(k-r_min)
        surv=(1-delta)**(8-3)
        rows.append([Dt,f"{delta:.4f}",f"{surv:.4f}"])
        out[Dt]=dict(delta=delta,survival=surv)
        print(f"   Dt={Dt:4d}s  delta={delta:.4f}  survival(k-rmin=5)={surv:.4f}")
    # empirical check at Dt=30
    rng=random.Random(11); Dt=30; N=200000
    dep=sum(1 for _ in range(N)
            if scale*(-math.log(1-rng.random()))**(1/shape)<=Dt)/N
    print(f"   empirical delta@30s={dep:.4f} vs analytic {out[30]['delta']:.4f}")
    dc("e13_cascading.csv",rows,["Dt_s","delta_depart_prob","restored_survival"])
    dj("e13_cascading.json",dict(per_Dt=out,empirical_delta_30s=dep,
       weibull=dict(shape=shape,mean_s=mean,scale=scale)))

# ----------------------------------------------------------------- E14
def E14_frag_avail():
    print("[E14] fragmentation x availability: effective availability")
    a=0.9; k=8; mtu=1400
    pairs={"Classic":"ECDSA-P256","PQ-L1-fast":"ML-DSA-44",
           "PQ-L3":"ML-DSA-65","PQ-L1-hash":"SPHINCS+-128s"}
    rows=[]; out={}
    for lab,sn in pairs.items():
        phi=frag_count(store_sizes(CS[sn]),mtu)
        out[lab]={}
        for p in [0.0,0.01,0.05,0.10]:
            a_eff=a*((1-p)**phi)
            avail=1-(1-a_eff)**k
            rows.append([lab,phi,p,f"{a_eff:.4f}",f"{avail:.5f}"])
            out[lab][p]=dict(frags=phi,a_eff=a_eff,availability=avail)
        print(f"   {lab:11s} phi={phi} avail@10%loss={out[lab][0.10]['availability']:.4f}")
    dc("e14_frag_avail.csv",rows,["pair","frags","loss","a_eff","effective_avail"])
    dj("e14_frag_avail.json",dict(a=a,k=k,mtu=mtu,table=out))

# ----------------------------------------------------------------- E15
def E15_levels():
    print("[E15] selector at security levels 1/3/5")
    sel=Selector(w=(1.0,1.0,1.0))
    rows=[]; out={}
    for S in [1,3,5]:
        out[S]={}
        for pn,(cpu,bw,mem) in PROFILES.items():
            best,_=sel.select(cpu,bw,mem,lam:=2.0,S,allow_classic=False)
            lab=best[1] if best else "INFEASIBLE"
            out[S][pn]=lab; rows.append([S,pn,lab])
            print(f"   S>={S} {pn:7s} -> {lab}")
    dc("e15_levels.csv",rows,["S_req","profile","selected"])
    dj("e15_levels.json",out)

# ----------------------------------------------------------------- E16
def E16_baseline_table():
    print("[E16] quantitative baseline comparison")
    e1=json.load(open(os.path.join(RES,"e1_latency.json")))
    base_lat=e1["Classic"]["2000"]["lat_mean"]; base_by=e1["Classic"]["2000"]["bytes_mean"]
    base_kg=CS["ECDSA-P256"].cpu_ms("keygen")
    def row(lab,e1key,sn):
        lat=e1[e1key]["2000"]["lat_mean"]; by=e1[e1key]["2000"]["bytes_mean"]
        return [lab,f"{100*(lat-base_lat)/base_lat:+.1f}",f"{by/base_by:.2f}",
                f"{CS[sn].cpu_ms('keygen')/base_kg:.0f}"]
    rows=[["Classical Kademlia","+0.0","1.00","1"],
          row("PQ-Kademlia (ML-DSA-44)","PQ-L1-fast","ML-DSA-44"),
          row("PQ-Kademlia (Falcon-512)","PQ-L1-compact","Falcon-512"),
          row("PQ-Kademlia (ML-KEM-1024/ML-DSA-65)","PQ-L5","ML-DSA-65")]
    for r in rows: print("  ",r)
    dc("e16_baseline.csv",rows,["system","latency_overhead_pct",
       "bandwidth_x_vs_classical","sybil_keygen_barrier_x_vs_ecdsa"])
    dj("e16_baseline.json",dict(rows=rows,base_latency_ms=base_lat,
       base_bytes=base_by))

if __name__=="__main__":
    import time
    EXPS={"e7":E7_sybil,"e8":E8_eclipse,"e9":E9_adv_churn,"e10":E10_amplification,
          "e11":E11_repair_baselines,"e12":E12_energy_sensitivity,
          "e13":E13_cascading,"e14":E14_frag_avail,"e15":E15_levels,
          "e16":E16_baseline_table}
    which=sys.argv[1:] if len(sys.argv)>1 else list(EXPS.keys())
    t0=time.time()
    for k in which:
        ts=time.time(); EXPS[k](); print(f"  [{k}] {time.time()-ts:.1f}s",flush=True)
    print(f"DONE {which} in {time.time()-t0:.1f}s",flush=True)
