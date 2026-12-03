#!/usr/bin/env bash
# Downloads everything that is NOT committed to the repo (large / third-party files).
#   1. CICIDS2017 MachineLearningCSV  (~235 MB zip, ~845 MB unzipped)
#      Official source: https://www.unb.ca/cic/datasets/ids-2017.html (registration form)
#      Mirror used here: Hugging Face dataset bencorn/CICIDS2017 (identical MachineLearningCSV.zip)
#   2. MITRE ATT&CK Enterprise STIX 2.1 bundle (~55 MB) from github.com/mitre-attack/attack-stix-data
#   3. Qwen2.5-3B-Instruct, GGUF Q4_K_M (~2.1 GB) from Hugging Face Qwen/Qwen2.5-3B-Instruct-GGUF
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p data/raw models

if [ ! -d data/raw/MachineLearningCVE ]; then
  curl -L -o data/raw/MachineLearningCSV.zip \
    "https://huggingface.co/datasets/bencorn/CICIDS2017/resolve/main/csvs/MachineLearningCSV.zip"
  unzip -q data/raw/MachineLearningCSV.zip -d data/raw && rm data/raw/MachineLearningCSV.zip
fi

[ -f data/raw/enterprise-attack.json ] || curl -L -o data/raw/enterprise-attack.json \
  "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"

[ -f models/qwen2.5-3b-instruct-q4_k_m.gguf ] || curl -L -o models/qwen2.5-3b-instruct-q4_k_m.gguf \
  "https://huggingface.co/Qwen/Qwen2.5-3B-Instruct-GGUF/resolve/main/qwen2.5-3b-instruct-q4_k_m.gguf"

echo "Done. Note: the ATT&CK bundle on master changes over time; results in this repo used ATT&CK v20.1 (collection modified 2026-11-05)."
