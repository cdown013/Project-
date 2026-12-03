#!/usr/bin/env bash
# Reproduce every number and figure in the Module 5 report, in order.
# CPU-only timing on a 2-core machine: data prep ~3 min, RF ~2 min,
# baseline ~75 min, agent ~2.5 h (both resume if interrupted).
set -euo pipefail
cd "$(dirname "$0")/.."

python -m src.data_prep          # clean CICIDS2017, freeze 100-record pilot split
python -m src.alerts             # build leakage-safe alert summaries
python -m pytest -q tests        # leakage / split / rubric sanity checks
python -m src.classical_ml       # random-forest reference
python -m src.run_llm --system baseline
python -m src.run_llm --system agent
python -m src.evaluate           # metrics, CIs, McNemar, confusion matrices
python -m src.figures            # figures/*.png
python -m src.examples           # qualitative examples table
