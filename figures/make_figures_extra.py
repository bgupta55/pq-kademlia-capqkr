#!/usr/bin/env python3
"""Generate figures for the extended (reviewer-requested) experiments."""
import os, sys, json, csv, math
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
HERE=os.path.dirname(os.path.abspath(__file__)); ROOT=os.path.dirname(HERE)
RES=os.path.join(ROOT,"results"); FIGS=os.path.join(ROOT,"figures","out")
os.makedirs(FIGS,exist_ok=True)
def L(n): return json.load(open(os.path.join(RES,n)))
WONG=["#000000","#E69F00","#56B4E9","#009E73","#F0E442","#0072B2","#D55E00","#CC79A7"]
plt.rcParams.update({"font.size":9,"axes.titlesize":10,"axes.labelsize":9,
    "legend.fontsize":8,"xtick.labelsize":8,"ytick.labelsize":8,"figure.dpi":150,
    "axes.grid":True,"grid.alpha":0.3,"axes.spines.top":False,
    "axes.spines.right":False,"pdf.fonttype":42,"font.family":"serif"})
def save(fig,n):
    fig.savefig(os.path.join(FIGS,n),bbox_inches="tight",format="pdf")
    plt.close(fig); print("  wrote",n)

# F10 Sybil: generation rate + value availability
def fig10_sybil():
    d=L("e7_sybil.json")
    rate=[(r[0],float(r[2])) for r in d["gen_rate"]]
    fig,(ax1,ax2)=plt.subplots(1,2,figsize=(7.0,3.0))
    names=[r[0] for r in rate]; vals=[r[1] for r in rate]
    cols=["#0072B2" if "Falcon" in n else "#D55E00" for n in names]
    ax1.barh(range(len(names)),vals,color=cols,alpha=0.9)
    ax1.set_yticks(range(len(names))); ax1.set_yticklabels(names)
    ax1.set_xscale("log"); ax1.set_xlabel("Sybil identities / s / core (log)")
    ax1.set_title("(a) identity-generation rate")
    ax1.invert_yaxis()
    av=d["availability_vs_fraction"]
    fs=sorted(float(k) for k in av); ys=[av[str(f)] if str(f) in av else av[f] for f in fs]
    ys=[av[k] for k in sorted(av,key=lambda x:float(x))]
    fsx=sorted(float(k) for k in av)
    ax2.plot(fsx,ys,marker="o",color="#009E73",lw=1.5)
    ax2.set_xlabel("adversarial node fraction f"); ax2.set_ylabel("value availability")
    ax2.set_title("(b) availability vs adversary (k=8)")
    ax2.set_ylim(0.9,1.005)
    fig.tight_layout(); save(fig,"fig10_sybil.pdf")

# F11 repair policy Pareto: availability vs repair bandwidth
def fig11_repair_pareto():
    n=L("e11_repair_baselines.json"); a=L("e9_adv_churn.json")["summary"]
    order=["NONE","LAZY","CAPQKR","EAGER","PROACTIVE"]
    off={"NONE":(8,-4),"LAZY":(6,-12),"CAPQKR":(-10,8),
         "EAGER":(6,6),"PROACTIVE":(-20,-14)}
    fig,ax=plt.subplots(figsize=(6.2,3.6))
    for i,p in enumerate(order):
        ax.scatter(n[p]["repair_MB"],n[p]["min_avail"],s=80,color=WONG[i+1],
                   marker="o",zorder=3,edgecolor="black",lw=0.6)
        ax.scatter(a[p]["repair_MB"],a[p]["min_avail"],s=80,color=WONG[i+1],
                   marker="^",zorder=3,edgecolor="black",lw=0.6)
        ax.annotate(p,(n[p]["repair_MB"],n[p]["min_avail"]),
                    textcoords="offset points",xytext=off[p],fontsize=7.5)
    ax.scatter([],[],marker="o",color="gray",edgecolor="black",label="1$\\times$ churn")
    ax.scatter([],[],marker="^",color="gray",edgecolor="black",label="10$\\times$ churn")
    ax.set_xlabel("repair bandwidth (MB / 120 windows)")
    ax.set_ylabel("minimum availability")
    ax.set_title("Repair-policy trade-off")
    ax.axhline(0.99,color="gray",ls=":",lw=0.8)
    ax.set_ylim(0.0,1.05); ax.legend(loc="lower right",fontsize=7.5)
    fig.tight_layout(); save(fig,"fig11_repair_pareto.pdf")

# F12 energy sensitivity heatmap
def fig12_energy_sensitivity():
    rows=list(csv.DictReader(open(os.path.join(RES,"e12_energy_sensitivity.csv"))))
    As=sorted({float(r["A_mJ_per_ms"]) for r in rows})
    Bs=sorted({float(r["B_mJ_per_byte"]) for r in rows})
    Z=np.zeros((len(As),len(Bs)))
    for r in rows:
        i=As.index(float(r["A_mJ_per_ms"])); j=Bs.index(float(r["B_mJ_per_byte"]))
        Z[i,j]=float(r["saving_pct_vs_best_static"])
    fig,ax=plt.subplots(figsize=(5.6,3.4))
    im=ax.imshow(Z,aspect="auto",origin="lower",cmap="RdYlGn",vmin=-20,vmax=20)
    ax.set_xticks(range(len(Bs))); ax.set_xticklabels([f"{b*1e4:.1f}" for b in Bs])
    ax.set_yticks(range(len(As))); ax.set_yticklabels([f"{a:.2f}" for a in As])
    ax.set_xlabel(r"B (energy / byte) $\times 10^{-4}$ mJ")
    ax.set_ylabel("A (energy / compute-ms) mJ")
    ax.set_title("Adaptive saving vs best static suite (%)")
    for i in range(len(As)):
        for j in range(len(Bs)):
            ax.text(j,i,f"{Z[i,j]:.0f}",ha="center",va="center",fontsize=6.5)
    fig.colorbar(im,ax=ax,label="% saving")
    fig.tight_layout(); save(fig,"fig12_energy_sensitivity.pdf")

# F13 eclipse / cascading combined
def fig13_security_costs():
    e8=list(csv.DictReader(open(os.path.join(RES,"e8_eclipse.csv"))))
    e13=L("e13_cascading.json")["per_Dt"]
    fig,(ax1,ax2)=plt.subplots(1,2,figsize=(7.0,3.0))
    names=[r["sig"] for r in e8]; en=[float(r["energy_J_modeled"]) for r in e8]
    cols=["#0072B2" if "Falcon" in n else "#D55E00" for n in names]
    ax1.bar(range(len(names)),en,color=cols,alpha=0.9)
    ax1.set_xticks(range(len(names))); ax1.set_xticklabels(names,rotation=20,ha="right")
    ax1.set_ylabel("modeled energy to eclipse one key (J)")
    ax1.set_title("(a) eclipse cost by signature")
    Dts=sorted(int(k) for k in e13); surv=[e13[str(d)]["survival"] for d in Dts]
    ax2.plot(Dts,surv,marker="s",color="#009E73",lw=1.5)
    ax2.set_xlabel(r"repair window $\Delta t$ (s)")
    ax2.set_ylabel(r"P(restored count stays $\geq r_{\min}$)")
    ax2.set_title("(b) cascading-failure survival")
    fig.tight_layout(); save(fig,"fig13_security_costs.pdf")

if __name__=="__main__":
    print("[extra figures]")
    fig10_sybil(); fig11_repair_pareto(); fig12_energy_sensitivity()
    fig13_security_costs()
    print("done")
