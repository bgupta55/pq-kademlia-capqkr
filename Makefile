# PQ-Kademlia / CA-PQKR reproducibility entry points. Usage: `make help`
PY ?= python3

.PHONY: help install verify experiments figures reproduce bench clean

help:
	@echo "make install      pip install -r requirements.txt"
	@echo "make verify       run theory-validation harness -> results/validation.json"
	@echo "make experiments  run E1-E16 -> results/"
	@echo "make figures      regenerate figures -> figures/out/"
	@echo "make bench        re-measure crypto costs (needs liboqs) -> results/crypto_bench.json"
	@echo "make reproduce    verify + experiments + figures"

install:
	$(PY) -m pip install -r requirements.txt

verify:
	$(PY) experiments/verify_theory.py

experiments:
	$(PY) experiments/run_all.py
	$(PY) experiments/run_extra.py

figures:
	$(PY) figures/make_figures.py
	$(PY) figures/make_figures_extra.py

bench:
	$(PY) bench/bench_oqs.py
	$(PY) bench/bench_classical.py

reproduce: verify experiments figures

clean:
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
