# PQ-Kademlia with CA-PQKR

Simulation code, measured crypto costs, results and figures for a post-quantum
Kademlia DHT with **Churn-Aware PQ Key Redistribution (CA-PQKR)** and an
adaptive cipher-selection optimizer.

> All network, latency, availability and byte numbers come from discrete-event
> **simulation** driven by **measured** liboqs / P-256 operation costs
> (`results/crypto_bench.json`). Energy figures use an explicitly *modeled*
> linear proxy, not measurements. SLH-DSA (SPHINCS+) uses FIPS-205 parameter
> sizes only; its timing is not measured.

No credentials, API keys, personal paths or external services are used anywhere.

## Layout

| Path | Content |
|---|---|
| `sim/` | Simulator: `kademlia.py` (XOR-metric overlay), `churn.py` (churn engine + CA-PQKR and baseline repair policies), `netcost.py` (latency/fragmentation model), `crypto_costs.py` (cost model), `selector.py` (adaptive cipher selection) |
| `bench/` | `bench_oqs.py` (ML-KEM, ML-DSA, Falcon via liboqs), `bench_classical.py` (ECDH/ECDSA P-256) |
| `experiments/` | `run_all.py` (E1-E6), `run_extra.py` (E7-E16), `verify_theory.py` (validation gate) |
| `figures/` | Figure scripts; generated PDFs in `figures/out/` |
| `results/` | All experiment outputs (`.json` / `.csv`) incl. bundled `crypto_bench.json` |

## Quick start

Python 3.9+ (tested on 3.14).

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install numpy scipy matplotlib     # enough for everything except re-benchmarking
make verify                            # theory-validation gate (~1 s)
make experiments                       # E1-E16 -> results/
make figures                           # -> figures/out/
```

`make reproduce` runs all three. Individual experiments:
`python3 experiments/run_all.py e1 e2` / `python3 experiments/run_extra.py e7 e10`.

Experiments are seeded (E1/E2 use seeds 1-5) and deterministic given
`results/crypto_bench.json`; re-running reproduces the committed results.
`validation.json` and the E10/E13 outputs were re-verified byte-identical on a clean copy.

## Experiments

| ID | Description | Output |
|---|---|---|
| E1 | Lookup latency vs network size per cipher pair | `e1_latency.*` |
| E2 | Churn recovery, availability, repair bandwidth | `e2_churn.*`, `e2b_repair_by_sig.csv` |
| E3 | Adaptive cipher selection over CPU x bandwidth grid, energy | `e3_selection.json`, `e3_selection_grid.csv`, `e3b_energy.csv` |
| E4 | Fragmentation vs MTU, goodput under loss | `e4_fragmentation.*`, `e4b_delivery.csv` |
| E5 | Scalability / log fit | `e5_scalability.*` |
| E6 | State-of-the-art comparison matrix | `e6_sota.*` |
| E7 | Sybil resistance | `e7_sybil.json`, `e7_sybil_cost.csv`, `e7_availability.csv` |
| E8 | Eclipse cost | `e8_eclipse.*` |
| E9 | Adversarial churn (10x) | `e9_adv_churn.*` |
| E10 | UDP amplification | `e10_amplification.*` |
| E11 | Repair-policy baselines | `e11_repair_baselines.*` |
| E12 | Energy-model sensitivity | `e12_energy_sensitivity.*` |
| E13 | Cascading failure | `e13_cascading.*` |
| E14 | Fragmentation x availability | `e14_frag_avail.*` |
| E15 | Selector at security levels 1/3/5 | `e15_levels.*` |
| E16 | Quantitative baseline table | `e16_baseline.*` |
| V  | Validation of Lemma 1, Props 1-2, Theorems 1-3 | `validation.json` (6/6 pass) |

## Re-measuring crypto costs (optional)

Only needed to regenerate `results/crypto_bench.json`; timings are
machine-dependent (single core, includes Python call overhead, intended for
*relative* comparison). Requires a system build of
[liboqs](https://github.com/open-quantum-safe/liboqs) >= 0.15.0 plus
`liboqs-python` and `cryptography` (see `requirements.txt`). Run from the repo root:

```bash
make bench
```

## Notes

- Run all scripts from the repository root (benchmarks use relative `results/` paths).
- Bundled `crypto_bench.json` was produced with liboqs 0.15.0.

## License

Apache-2.0, see [`LICENSE`](LICENSE).

## Citation

If you use this code, please cite the accompanying paper (add reference/DOI here once published).
