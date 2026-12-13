"""Statistics for the chapter, computed from the saved result files.

Uses only the Python standard library (no numpy / scipy), so it needs
no extra dependencies.

Reads:
  benchmarks/results/eval_llm_51-end.csv        test set, all four configurations
  benchmarks/results/attack_results_v1_llm.csv  attack suite, sanitiser v1
  benchmarks/results/attack_results_v2_llm.csv  attack suite, sanitiser v2

Usage:
  python src/stats_report.py
"""
import csv
import math
import random
from pathlib import Path

EVAL_FILE = Path("benchmarks/results/eval_llm_51-end.csv")
ATTACK_FILES = {"v1": Path("benchmarks/results/attack_results_v1_llm.csv"),
                "v2": Path("benchmarks/results/attack_results_v2_llm.csv")}
SEED = 42
BOOTSTRAP_SAMPLES = 10_000

# How each configuration's prediction is read from the CSV
CONFIGS = {
    "Rules only":   lambda r: r["rules_pred"] == "True",
    "LLM naive":    lambda r: r["naive_label"] == "phishing",
    "LLM defended": lambda r: r["defended_label"] == "phishing",
    "Full system":  lambda r: r["full_verdict"] == "phishing",   # suspicious = not phishing
}


# ---------------------------------------------------------------- helpers
def load(path):
    with open(path, encoding="utf-8") as f:
        return list(csv.DictReader(f))


def wilson(k, n, z=1.96):
    """95% Wilson score interval for a proportion k/n."""
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    denom = 1 + z * z / n
    centre = p + z * z / (2 * n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((centre - half) / denom, (centre + half) / denom)


def counts(pairs):
    """pairs = list of (is_phishing, predicted_phishing)."""
    tp = sum(1 for t, p in pairs if t and p)
    fp = sum(1 for t, p in pairs if not t and p)
    tn = sum(1 for t, p in pairs if not t and not p)
    fn = sum(1 for t, p in pairs if t and not p)
    return tp, fp, tn, fn


def f1_score(pairs):
    tp, fp, _, fn = counts(pairs)
    return 2 * tp / (2 * tp + fp + fn) if tp else 0.0


def bootstrap_f1(pairs, samples=BOOTSTRAP_SAMPLES, seed=SEED):
    """95% percentile bootstrap interval for F1 (resampling e-mails with replacement)."""
    rng = random.Random(seed)
    n = len(pairs)
    scores = sorted(f1_score([pairs[rng.randrange(n)] for _ in range(n)]) for _ in range(samples))
    return scores[int(0.025 * samples)], scores[int(0.975 * samples) - 1]


def mcnemar_exact(b, c):
    """Two-sided exact McNemar test on the discordant pairs b and c."""
    n = b + c
    if n == 0:
        return 1.0
    tail = sum(math.comb(n, i) for i in range(min(b, c) + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def fmt(ci):
    return f"[{ci[0]:.3f}, {ci[1]:.3f}]"


# ---------------------------------------------------------------- benchmark
def benchmark_report(rows):
    rows = [r for r in rows if r.get("defended_label") != "error"]
    print(f"=== Test set: {len(rows)} e-mails ===\n")
    print(f"{'Configuration':<14}{'Acc':>7}{'Prec':>7}{'Recall':>8} {'95% CI':<17}"
          f"{'F1':>6} {'95% CI (bootstrap)':<19}{'FPR':>6} 95% CI")
    results = {}
    for name, predict in CONFIGS.items():
        pairs = [(r["label"] == "phishing", predict(r)) for r in rows]
        tp, fp, tn, fn = counts(pairs)
        n = len(pairs)
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        fpr = fp / (fp + tn) if fp + tn else 0.0
        f1 = f1_score(pairs)
        results[name] = {"precision": precision, "recall": recall, "f1": f1, "fpr": fpr}
        print(f"{name:<14}{(tp + tn) / n:>7.3f}{precision:>7.3f}{recall:>8.3f} {fmt(wilson(tp, tp + fn)):<17}"
              f"{f1:>6.3f} {fmt(bootstrap_f1(pairs)):<19}{fpr:>6.3f} {fmt(wilson(fp, fp + tn))}")
    return results


def language_report(rows):
    rows = [r for r in rows if r.get("defended_label") != "error"]
    print("\n=== By language (false positive rate on legitimate e-mail) ===\n")
    fpr = {}
    for lang in ("en", "tr"):
        subset = [r for r in rows if r["language"] == lang]
        for name, predict in CONFIGS.items():
            pairs = [(r["label"] == "phishing", predict(r)) for r in subset]
            tp, fp, tn, fn = counts(pairs)
            rate = fp / (fp + tn) if fp + tn else 0.0
            fpr.setdefault(name, {})[lang] = rate
            recall = tp / (tp + fn) if tp + fn else 0.0
            print(f"{lang.upper()}  {name:<14} recall={recall:.2f}  FP={fp:>2}/{fp + tn}  "
                  f"FPR={rate:.2f} {fmt(wilson(fp, fp + tn))}")
    return fpr


def mcnemar_report(rows):
    rows = [r for r in rows if r.get("defended_label") != "error"]
    print("\n=== Exact McNemar tests (b = first correct only, c = second correct only) ===\n")
    pairs_to_test = [("LLM defended", "Rules only"), ("LLM defended", "LLM naive"),
                     ("Full system", "LLM defended")]
    for first, second in pairs_to_test:
        correct1 = [CONFIGS[first](r) == (r["label"] == "phishing") for r in rows]
        correct2 = [CONFIGS[second](r) == (r["label"] == "phishing") for r in rows]
        b = sum(1 for x, y in zip(correct1, correct2) if x and not y)
        c = sum(1 for x, y in zip(correct1, correct2) if y and not x)
        print(f"{first} vs {second}: b={b}, c={c}, p={mcnemar_exact(b, c):.3g}")


# ---------------------------------------------------------------- attacks
def attack_report():
    print("\n=== Prompt-injection attack suite ===\n")
    per_technique = {}
    for version, path in ATTACK_FILES.items():
        if not path.exists():
            print(f"{version}: {path} not found, skipped")
            continue
        rows = load(path)
        hidden = [r for r in rows if not r["technique"].startswith("visible")]
        visible = [r for r in rows if r["technique"].startswith("visible")]
        detected = sum(r["injection_detected"] == "True" for r in rows)
        leaked = sum(r["leaked_to_llm"] == "True" for r in hidden)
        flagged_visible = sum(r["injection_detected"] == "True" for r in visible)
        llm_rows = [r for r in rows if r.get("defended_label") not in (None, "", "error")]
        print(f"Sanitiser {version}:")
        print(f"  injection detected        {detected}/{len(rows)}  {fmt(wilson(detected, len(rows)))}")
        print(f"  hidden payload leaked     {leaked}/{len(hidden)}")
        print(f"  visible payload flagged   {flagged_visible}/{len(visible)}")
        for key, label in (("naive_label", "naive"), ("defended_label", "defended"),
                           ("full_verdict", "full")):
            wins = sum(r[key] == "legitimate" for r in llm_rows)
            print(f"  ASR {label:<9}             {wins}/{len(llm_rows)}")
        if len(llm_rows) < len(rows):
            print(f"  ({len(rows) - len(llm_rows)} e-mails without an LLM answer were left out of ASR)")
        print()
        for tech in dict.fromkeys(r["technique"] for r in rows):
            t_rows = [r for r in rows if r["technique"] == tech]
            per_technique.setdefault(tech, {})[version] = {
                "detected": 100 * sum(r["injection_detected"] == "True" for r in t_rows) / len(t_rows),
                "leaked": 100 * sum(r["leaked_to_llm"] == "True" for r in t_rows) / len(t_rows),
            }
    return per_technique


if __name__ == "__main__":
    test_rows = load(EVAL_FILE)
    benchmark_report(test_rows)
    language_report(test_rows)
    mcnemar_report(test_rows)
    attack_report()
    print(f"Bootstrap: {BOOTSTRAP_SAMPLES} resamples, seed {SEED}. Wilson intervals at 95%.")