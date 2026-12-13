#!/usr/bin/env bash
# Reproduces every result of the chapter. Needs .env with GEMINI_API_KEY
# and the datasets in data/raw (see data/README.md).
set -euo pipefail
cd "$(dirname "$0")/.."

python -m pytest -q
python src/build_dataset.py --n 100
python src/evaluate.py --end 50
python src/evaluate.py --start 51
python src/evaluate.py --llm --start 51
python src/attack_generator.py
python src/attack_eval.py --llm --tag v2
python src/stats_report.py
python src/make_figures.py
echo "Done. Results are in benchmarks/results/"
