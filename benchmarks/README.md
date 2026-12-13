# Benchmarks

## One command

```
benchmarks\run_all.bat        (Windows)
```

The script runs the tests, builds the dataset, evaluates all four configurations on the
development and test sets, generates and evaluates the attack suite, and writes the statistics
and figures. LLM answers already in `results/llm_cache.jsonl` are reused, so a re-run with the
same model makes no new API calls.

| Step | Command | Output in `results/` |
|---|---|---|
| Dataset | `python src/build_dataset.py --n 100` | (`data/dataset/`) |
| Rules, development set | `python src/evaluate.py --end 50` | `eval_rules_1-50*.csv` |
| Rules, test set | `python src/evaluate.py --start 51` | `eval_rules_51-end*.csv` |
| All configurations, test set | `python src/evaluate.py --llm --start 51` | `eval_llm_51-end*.csv` |
| Attack suite | `python src/attack_generator.py`, `python src/attack_eval.py --llm --tag v2` | `attack_results_v2_llm.csv` |
| Statistics | `python src/stats_report.py` | printed |
| Figures | `python src/make_figures.py` | `figures/*.png` |

## Settings

- Model: `gemini-3.5-flash-lite`, temperature 0, JSON output
- One run per configuration (deterministic decoding + cache); uncertainty is reported with
  95% Wilson intervals, 95% bootstrap intervals for F1 (10,000 resamples, seed 42) and exact
  McNemar tests
- 5-second pause between e-mails (free-tier rate limit); retries after 10, 20, 30 s on HTTP 429/503
- Development set: e-mails 1-50 of each group; test set: 51-100. Rules were changed only on the
  development set.

## Sanitiser v1 results

`attack_results_v1_llm.csv` was produced with the first sanitiser. To reproduce it, temporarily
copy `src/content_sanitizer_v1.py` over `src/content_sanitizer.py`, run
`python src/attack_eval.py --llm --tag v1`, then restore `content_sanitizer_v2.py`.