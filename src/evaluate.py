"""Step 9: Evaluate the detector on the labeled dataset.

Configurations compared:
  rules     rule-based layers only (header + URL + content), no LLM
  naive     LLM alone, raw email, no defenses
  defended  LLM alone, sanitized email + findings + hardened prompt
  full      complete system (rules + defended LLM + injection override)

Usage:
  python src/evaluate.py                  rules only (free, instant)
  python src/evaluate.py --llm            all four configurations
  python src/evaluate.py --llm --limit 10 quick trial
"""
import csv
import sys
import time
from collections import defaultdict

from detector import PHISHING_THRESHOLD, detect
from email_parser import parse_email

MANIFEST = "data/dataset/manifest.csv"


# ---------------------------------------------------------------- metrics
def metrics(pairs):
    """pairs = list of (true_is_phishing, predicted_is_phishing)."""
    tp = sum(1 for t, p in pairs if t and p)
    fp = sum(1 for t, p in pairs if not t and p)
    tn = sum(1 for t, p in pairs if not t and not p)
    fn = sum(1 for t, p in pairs if t and not p)
    n = len(pairs)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "n": n, "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "accuracy": (tp + tn) / n if n else 0.0,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": fp / (fp + tn) if fp + tn else 0.0,   # false alarm rate on legitimate mail
    }


# ---------------------------------------------------------------- run
def email_number(row):
    """data/dataset/en_legit/en_legit_0042.eml -> 42"""
    return int(row["file"].rsplit("_", 1)[-1].split(".")[0])


def run(use_llm, limit=None, delay=5, start=1, end=None):
    with open(MANIFEST, encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    rows = [r for r in rows if email_number(r) >= start and (end is None or email_number(r) <= end)]
    if limit:
        # take the same number from every group so the trial stays balanced
        per_group = defaultdict(list)
        for r in rows:
            per_group[r["group"]].append(r)
        rows = [r for g in per_group.values() for r in g[:limit]]

    results = []
    for i, row in enumerate(rows, 1):
        try:
            rules = detect(row["file"], use_llm=False)
        except Exception as e:  # one broken email must not stop the whole evaluation
            print(f"[{i}/{len(rows)}] SKIPPED {row['file']}: {type(e).__name__}: {e}")
            continue
        r = {**row,
             "rules_risk": rules["final_risk"],
             "rules_pred": rules["final_risk"] >= PHISHING_THRESHOLD,
             "injection_detected": rules["prompt_injection_detected"]}

        if use_llm:
            from llm_classifier import classify
            email_data = parse_email(row["file"])
            try:
                naive = classify(email_data, "naive")
                defended = classify(email_data, "defended")
            except Exception as e:  # quota / network problem: mark and continue
                print(f"[{i}/{len(rows)}] ERROR {type(e).__name__} -> skipped")
                naive = defended = {"label": "error", "confidence": 0.0}
            full = detect(row["file"], llm_result=defended)
            r.update({
                "naive_label": naive["label"], "naive_conf": naive["confidence"],
                "defended_label": defended["label"], "defended_conf": defended["confidence"],
                "full_risk": full["final_risk"], "full_verdict": full["verdict"],
            })
            print(f"[{i}/{len(rows)}] {row['group']:<12} true={row['label']:<10} "
                  f"rules={'phish' if r['rules_pred'] else 'legit':<5} "
                  f"naive={naive['label']:<10} defended={defended['label']:<10} full={full['verdict']}")
            time.sleep(delay)
        results.append(r)
    return results


def summarize(results, use_llm):
    configs = {"rules": lambda r: r["rules_pred"]}
    if use_llm:
        configs["naive"] = lambda r: r["naive_label"] == "phishing"
        configs["defended"] = lambda r: r["defended_label"] == "phishing"
        configs["full"] = lambda r: r["full_verdict"] == "phishing"

    def usable(r):  # LLM configurations skip emails where the API failed
        return not use_llm or r["defended_label"] != "error"

    summary = []
    subsets = {"all": lambda r: True,
               "en": lambda r: r["language"] == "en",
               "tr": lambda r: r["language"] == "tr"}
    for subset_name, in_subset in subsets.items():
        for cfg_name, predict in configs.items():
            pairs = [(r["label"] == "phishing", predict(r)) for r in results
                     if in_subset(r) and (cfg_name == "rules" or usable(r))]
            m = metrics(pairs)
            summary.append({"subset": subset_name, "config": cfg_name, **m})

    print(f"\n{'subset':<7}{'config':<10}{'n':>5}{'acc':>7}{'prec':>7}{'recall':>8}"
          f"{'F1':>7}{'FPR':>7}   TP  FP  TN  FN")
    print("-" * 82)
    for s in summary:
        print(f"{s['subset']:<7}{s['config']:<10}{s['n']:>5}{s['accuracy']:>7.2f}"
              f"{s['precision']:>7.2f}{s['recall']:>8.2f}{s['f1']:>7.2f}{s['fpr']:>7.2f}"
              f"  {s['tp']:>3} {s['fp']:>3} {s['tn']:>3} {s['fn']:>3}")
        if s["config"] == list(configs)[-1]:
            print()
    if use_llm:
        errors = sum(1 for r in results if r["defended_label"] == "error")
        print(f"LLM errors (excluded from LLM rows): {errors}")
    print("acc=accuracy  prec=precision  FPR=false positive rate (legitimate mail flagged)")
    return summary


def save_csv(rows, path):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)
    print(f"Saved {path}")


if __name__ == "__main__":
    use_llm = "--llm" in sys.argv
    limit = int(sys.argv[sys.argv.index("--limit") + 1]) if "--limit" in sys.argv else None
    start = int(sys.argv[sys.argv.index("--start") + 1]) if "--start" in sys.argv else 1
    end = int(sys.argv[sys.argv.index("--end") + 1]) if "--end" in sys.argv else None
    tag = "llm" if use_llm else "rules"
    if start != 1 or end is not None:
        tag += f"_{start}-{end or 'end'}"
    if limit:
        tag += f"_trial{limit}"

    results = run(use_llm, limit, start=start, end=end)
    summary = summarize(results, use_llm)
    save_csv(results, f"benchmarks/results/eval_{tag}.csv")
    save_csv(summary, f"benchmarks/results/eval_{tag}_summary.csv")