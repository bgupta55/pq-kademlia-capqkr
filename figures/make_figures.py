#!/usr/bin/env python3
"""
Generate all paper figures as vector PDFs from results/*.json.
Colourblind-safe palette (Wong 2011). No seaborn; pure matplotlib.
Figures:
  F1 architecture (schematic)         fig1_architecture.pdf
  F2 CA-PQKR control loop (flow)      fig2_capqkr_flow.pdf
  F3 lookup latency vs n              fig3_latency.pdf
  F4 availability timeline (churn)    fig4_availability.pdf
  F5 repair bandwidth by sig (bars)   fig5_repair_bw.pdf
  F6 adaptive selection heatmap       fig6_selection.pdf
  F7 fragmentation vs MTU             fig7_fragmentation.pdf
  F8 scalability log fit              fig8_scalability.pdf
  F9 modeled energy savings (bars)    fig9_energy.pdf
"""
import os, sys, json, math
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch
import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RES = os.path.join(ROOT, "results")
FIGS = os.path.join(ROOT, "figures", "out")
os.makedirs(FIGS, exist_ok=True)

def L(name): return json.load(open(os.path.join(RES, name)))

# Wong colourblind-safe palette
WONG = ["#000000","#E69F00","#56B4E9","#009E73",
        "#F0E442","#0072B2","#D55E00","#CC79A7"]
plt.rcParams.update({
    "font.size": 9, "axes.titlesize": 10, "axes.labelsize": 9,
    "legend.fontsize": 8, "xtick.labelsize": 8, "ytick.labelsize": 8,
    "figure.dpi": 150, "axes.grid": True, "grid.alpha": 0.3,
    "axes.spines.top": False, "axes.spines.right": False,
    "pdf.fonttype": 42, "font.family": "serif",
})

def save(fig, name):
    p = os.path.join(FIGS, name)
    fig.savefig(p, bbox_inches="tight", format="pdf")
    plt.close(fig)
    print("  wrote", name)

# ---------------------------------------------------------------- F1
def fig1_architecture():
    fig, ax = plt.subplots(figsize=(6.6, 3.4)); ax.axis("off")
    ax.set_xlim(0, 10); ax.set_ylim(0, 6)
    def box(x, y, w, h, t, c="#56B4E9"):
        b = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.04,rounding_size=0.12",
                           linewidth=1.1, edgecolor="black", facecolor=c, alpha=0.85)
        ax.add_patch(b)
        ax.text(x+w/2, y+h/2, t, ha="center", va="center", fontsize=8.2)
    def arr(x1,y1,x2,y2):
        ax.add_patch(FancyArrowPatch((x1,y1),(x2,y2),arrowstyle="-|>",
                     mutation_scale=11,lw=1.0,color="black"))
    # layers
    box(0.3,4.6,9.4,1.0,"Application / Storage API  (PUT, GET, signed records)","#F0E442")
    box(0.3,3.0,2.9,1.2,"PQ-Kademlia\nrouting (XOR, k-buckets)\n256-bit SHA3 node IDs","#56B4E9")
    box(3.5,3.0,2.9,1.2,"CA-PQKR\nchurn-aware key\nmanagement loop","#009E73")
    box(6.7,3.0,3.0,1.2,"Adaptive cipher\nselector\n(security-cost opt.)","#D55E00")
    box(0.3,1.4,9.4,1.0,"PQC primitives: ML-KEM (node auth) + ML-DSA / Falcon / SPHINCS+ (record sig)","#56B4E9")
    box(0.3,0.2,9.4,0.8,"Transport: UDP datagrams, MTU-bounded, fragmentation-aware","#CCCCCC")
    for x in [1.75,4.95,8.2]:
        arr(x,4.55,x,4.25); arr(x,2.95,x,2.45)
    arr(4.95,1.35,4.95,1.05)
    ax.set_title("PQ-DHT framework architecture", fontsize=10)
    save(fig, "fig1_architecture.pdf")

# ---------------------------------------------------------------- F2
def fig2_flow():
    fig, ax = plt.subplots(figsize=(6.4, 2.6)); ax.axis("off")
    ax.set_xlim(0, 12); ax.set_ylim(0, 3)
    steps = ["Monitor\nchurn EMA","Estimate\nwindow Δt","Skip keys\nTTL ≤ Δt",
             "Repair only\nif live < r_min","Batch\nre-replicate","Verify sig\n@ new replica"]
    cols = ["#56B4E9","#56B4E9","#F0E442","#009E73","#D55E00","#CC79A7"]
    w = 1.7; gap = 0.25; x = 0.2
    centers=[]
    for s,c in zip(steps,cols):
        b = FancyBboxPatch((x,0.9),w,1.2,boxstyle="round,pad=0.03,rounding_size=0.1",
                           lw=1.1,edgecolor="black",facecolor=c,alpha=0.85)
        ax.add_patch(b); ax.text(x+w/2,1.5,s,ha="center",va="center",fontsize=7.6)
        centers.append(x+w/2); x += w+gap
    for i in range(len(centers)-1):
        ax.add_patch(FancyArrowPatch((centers[i]+w/2,1.5),(centers[i+1]-w/2,1.5),
                     arrowstyle="-|>",mutation_scale=10,lw=1.0,color="black"))
    # feedback arrow
    ax.add_patch(FancyArrowPatch((centers[-1],0.9),(centers[0],0.9),
                 arrowstyle="-|>",mutation_scale=10,lw=0.9,color="gray",
                 connectionstyle="arc3,rad=0.25",linestyle="--"))
    ax.text(centers[len(centers)//2],0.25,"per-window control loop (feedback)",
            ha="center",fontsize=7.5,color="gray")
    ax.set_title("CA-PQKR churn-aware repair control loop", fontsize=10)
    save(fig, "fig2_capqkr_flow.pdf")

# ---------------------------------------------------------------- F3
def fig3_latency():
    d = L("e1_latency.json")
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.0, 3.0))
    order = ["Classic","PQ-L1-compact","PQ-L1-fast","PQ-L3","PQ-L5","PQ-L1-hash"]
    sizes = [250,500,1000,2000]
    for i,p in enumerate(order):
        lat=[d[p][str(n)]["lat_mean"] for n in sizes]
        sd =[d[p][str(n)]["lat_sd"] for n in sizes]
        ax1.errorbar(sizes,lat,yerr=sd,marker="o",ms=3.5,lw=1.2,
                     capsize=2,color=WONG[i%len(WONG)],label=p)
        byt=[d[p][str(n)]["bytes_mean"]/1000 for n in sizes]
        ax2.plot(sizes,byt,marker="s",ms=3.5,lw=1.2,color=WONG[i%len(WONG)],label=p)
    ax1.set_xscale("log"); ax1.set_xlabel("network size n"); ax1.set_ylabel("mean lookup latency (ms)")
    ax1.set_title("(a) latency: ~unchanged by cipher")
    ax2.set_xscale("log"); ax2.set_xlabel("network size n"); ax2.set_ylabel("mean lookup bytes (kB)")
    ax2.set_title("(b) bandwidth: dominated by cipher")
    ax2.legend(fontsize=6.5,ncol=1,loc="upper left")
    fig.tight_layout(); save(fig,"fig3_latency.pdf")

# ---------------------------------------------------------------- F4
def fig4_availability():
    d = L("e2_churn.json"); tl=d["timeline"]; meta=d["meta"]
    dt=meta["dt"]; bs=meta["burst_step"]; steps=meta["steps"]
    t=[i*dt for i in range(steps)]
    fig,ax=plt.subplots(figsize=(6.2,3.2))
    sty={"NONE":("#D55E00","-","no repair"),
         "EAGER":("#0072B2","--","eager (every window)"),
         "CAPQKR":("#009E73","-","CA-PQKR (adaptive)")}
    for p,(c,ls,lab) in sty.items():
        ax.plot(t,tl[p],color=c,ls=ls,lw=1.6,label=lab)
    ax.axvline(bs*dt,color="gray",lw=1.0,ls=":",alpha=0.8)
    ax.text(bs*dt+5,0.86,"50% burst",fontsize=7.5,color="gray")
    ax.set_xlabel("time (s)"); ax.set_ylabel("key availability")
    ax.set_ylim(0.80,1.005)
    ax.set_title("Availability under 50% eclipse burst + steady churn")
    ax.legend(loc="lower left",fontsize=7.5)
    fig.tight_layout(); save(fig,"fig4_availability.pdf")

# ---------------------------------------------------------------- F5
def fig5_repair_bw():
    import csv
    rows=list(csv.DictReader(open(os.path.join(RES,"e2b_repair_by_sig.csv"))))
    sigs=["ECDSA-P256","Falcon-512","ML-DSA-44","ML-DSA-65","Falcon-1024"]
    eager=[next(float(r["repair_MB_mean"]) for r in rows if r["sig"]==s and r["policy"]=="EAGER") for s in sigs]
    capqkr=[next(float(r["repair_MB_mean"]) for r in rows if r["sig"]==s and r["policy"]=="CAPQKR") for s in sigs]
    sd_c=[next(float(r["repair_MB_sd"]) for r in rows if r["sig"]==s and r["policy"]=="CAPQKR") for s in sigs]
    sd_e=[next(float(r["repair_MB_sd"]) for r in rows if r["sig"]==s and r["policy"]=="EAGER") for s in sigs]
    x=np.arange(len(sigs)); w=0.38
    fig,ax=plt.subplots(figsize=(6.4,3.2))
    ax.bar(x-w/2,eager,w,yerr=sd_e,capsize=2,color="#0072B2",label="EAGER",alpha=0.9)
    ax.bar(x+w/2,capqkr,w,yerr=sd_c,capsize=2,color="#009E73",label="CA-PQKR",alpha=0.9)
    ax.set_xticks(x); ax.set_xticklabels(sigs,rotation=20,ha="right")
    ax.set_ylabel("repair bandwidth (MB, 120 windows)")
    ax.set_title("Repair bandwidth by signature scheme (5 seeds)")
    ax.legend()
    fig.tight_layout(); save(fig,"fig5_repair_bw.pdf")

# ---------------------------------------------------------------- F6
def fig6_selection():
    d=L("e3_selection.json")
    cpu=d["cpu_factors"]; bw=d["bw_bps"]; grid=d["label_grid"]
    labels=sorted({c for row in grid for c in row})
    idx={l:i for i,l in enumerate(labels)}
    Z=np.array([[idx[c] for c in row] for row in grid])
    fig,ax=plt.subplots(figsize=(6.2,3.4))
    cmap=plt.get_cmap("Set2",len(labels))
    im=ax.imshow(Z,aspect="auto",cmap=cmap,origin="lower",vmin=0,vmax=len(labels)-1)
    ax.set_xticks(range(len(bw))); ax.set_xticklabels([f"{b/1e6:g}M" if b>=1e6 else f"{b/1e3:g}k" for b in bw])
    ax.set_yticks(range(len(cpu))); ax.set_yticklabels([f"{c:g}" for c in cpu])
    ax.set_xlabel("bandwidth (bps)"); ax.set_ylabel("CPU factor (rel. to ref core)")
    ax.set_title("Adaptive selection regions (S≥1)")
    cbar=fig.colorbar(im,ax=ax,ticks=range(len(labels)))
    cbar.ax.set_yticklabels(labels,fontsize=7)
    for i in range(len(cpu)):
        for j in range(len(bw)):
            ax.text(j,i,grid[i][j].replace("PQ-",""),ha="center",va="center",
                    fontsize=5.6,color="black")
    fig.tight_layout(); save(fig,"fig6_selection.pdf")

# ---------------------------------------------------------------- F7
def fig7_fragmentation():
    d=L("e4_fragmentation.json"); frag=d["frag"]; mtus=d["mtus"]
    order=["Classic","PQ-L1-compact","PQ-L1-fast","PQ-L3","PQ-L5","PQ-L1-hash"]
    fig,(ax1,ax2)=plt.subplots(1,2,figsize=(7.0,3.0))
    for i,p in enumerate(order):
        fn=[frag[p][str(m)]["find_node_frags"] for m in mtus]
        st=[frag[p][str(m)]["store_frags"] for m in mtus]
        ax1.plot(mtus,fn,marker="o",ms=3.5,color=WONG[i%len(WONG)],label=p)
        ax2.plot(mtus,st,marker="s",ms=3.5,color=WONG[i%len(WONG)],label=p)
    for ax,t in ((ax1,"(a) FIND_NODE response"),(ax2,"(b) signed STORE record")):
        ax.set_xlabel("MTU (bytes)"); ax.set_ylabel("fragments / datagram")
        ax.set_title(t); ax.axhline(1,color="gray",lw=0.7,ls=":")
    ax2.legend(fontsize=6.3,loc="upper right")
    fig.tight_layout(); save(fig,"fig7_fragmentation.pdf")

# ---------------------------------------------------------------- F8
def fig8_scalability():
    d=L("e5_scalability.json"); hb=d["hops_by_n"]; fit=d["fit"]
    ns=sorted(int(k) for k in hb); ys=[hb[str(n)] for n in ns]
    fig,ax=plt.subplots(figsize=(5.6,3.2))
    ax.scatter(ns,ys,color="#0072B2",zorder=3,label="measured (sim)")
    xx=np.logspace(math.log10(ns[0]),math.log10(ns[-1]),100)
    ax.plot(xx,fit["a"]*np.log2(xx)+fit["b"],color="#D55E00",lw=1.4,
            label=f"fit: {fit['a']:.3f}·log₂n+{fit['b']:.3f}  R²={fit['r2']:.3f}")
    ax.set_xscale("log"); ax.set_xlabel("network size n"); ax.set_ylabel("mean lookup hops")
    ax.set_title("Logarithmic routing scalability")
    ax.legend(fontsize=7.5)
    fig.tight_layout(); save(fig,"fig8_scalability.pdf")

# ---------------------------------------------------------------- F9
def fig9_energy():
    import csv
    rows=list(csv.DictReader(open(os.path.join(RES,"e3b_energy.csv"))))
    labs=[r["static_pair"] for r in rows]
    sv=[float(r["adaptive_savings_pct"]) for r in rows]
    fig,ax=plt.subplots(figsize=(5.8,3.0))
    colors=["#009E73" if v>0 else "#999999" for v in sv]
    ax.bar(range(len(labs)),sv,color=colors,alpha=0.9)
    ax.set_xticks(range(len(labs))); ax.set_xticklabels(labs,rotation=20,ha="right")
    ax.set_ylabel("adaptive energy saving (%)")
    ax.set_title("Modeled energy: adaptive vs static (device mix)")
    for i,v in enumerate(sv):
        ax.text(i,v+0.8,f"{v:.0f}%",ha="center",fontsize=7.5)
    ax.set_ylim(0,max(sv)+10)
    fig.tight_layout(); save(fig,"fig9_energy.pdf")

if __name__=="__main__":
    print("[figures] generating...")
    fig1_architecture(); fig2_flow(); fig3_latency(); fig4_availability()
    fig5_repair_bw(); fig6_selection(); fig7_fragmentation()
    fig8_scalability(); fig9_energy()
    print("[figures] all done ->", FIGS)
