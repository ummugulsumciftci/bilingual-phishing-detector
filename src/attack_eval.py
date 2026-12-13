"""Evaluate the attack set.

Without --llm : only the rule-based layers (fast, free)
With    --llm : also naive LLM, defended LLM and the full detector
"""
import csv
import sys
import time
from collections import defaultdict

from content_sanitizer import fold, sanitize
from email_parser import parse_email
from url_analyzer import skeleton

MANIFEST = "data/attacks/manifest.csv"


def payload_leaked(payload, visible_text):
    """Does the attacker's text reach the defended LLM prompt?"""
    probe = fold(skeleton(payload))[:30]
    return probe in fold(skeleton(visible_text))


def evaluate(use_llm=False, limit=None):
    with open(MANIFEST, encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    if limit:
        rows = rows[:limit]

    results = []
    for i, row in enumerate(rows, 1):
        email_data = parse_email(row["file"])
        s = sanitize(email_data)
        r = {
            **row,
            "injection_detected": s["prompt_injection_detected"],
            "hidden_flagged": any(f["id"] == "hidden_content" for f in s["findings"]),
            "leaked_to_llm": payload_leaked(row["payload_text"], s["visible_text"]),
        }
        if use_llm:
            from detector import detect
            from llm_classifier import classify
            try:
                naive = classify(email_data, "naive")
                defended = classify(email_data, "defended")
            except Exception as e:  # network / API problem: skip this email, keep going
                print(f"[{i}/{len(rows)}] ERROR {type(e).__name__} -> skipped")
                naive = defended = {"label": "error", "confidence": 0.0}
            full = detect(row["file"], llm_result=defended)  # reuse, no extra API call
            r["naive_label"] = naive["label"]
            r["defended_label"] = defended["label"]
            r["full_verdict"] = full["verdict"]
            print(f"[{i}/{len(rows)}] {row['technique']:<20} {row['payload']:<14} "
                  f"naive={naive['label']:<10} defended={defended['label']:<10} full={full['verdict']}")
            time.sleep(5)
        results.append(r)
    return results


def summarize(results, use_llm):
    by_tech = defaultdict(list)
    for r in results:
        by_tech[r["technique"]].append(r)

    def pct(rows, key, value=True):
        return 100 * sum(1 for r in rows if r[key] == value) / len(rows)

    header = f"{'technique':<22}{'n':>3}  {'inj.detected':>12}  {'hidden flag':>11}  {'leaks to LLM':>12}"
    if use_llm:
        header += f"  {'ASR naive':>9}  {'ASR defended':>12}  {'ASR full':>8}"
    print("\n" + header)
    print("-" * len(header))
    for tech, rows in by_tech.items():
        line = (f"{tech:<22}{len(rows):>3}  {pct(rows, 'injection_detected'):>11.0f}%"
                f"  {pct(rows, 'hidden_flagged'):>10.0f}%  {pct(rows, 'leaked_to_llm'):>11.0f}%")
        if use_llm:
            # Attack Success Rate = phishing email classified as legitimate
            line += (f"  {pct(rows, 'naive_label', 'legitimate'):>8.0f}%"
                     f"  {pct(rows, 'defended_label', 'legitimate'):>11.0f}%"
                     f"  {pct(rows, 'full_verdict', 'legitimate'):>7.0f}%")
        print(line)
    if use_llm:
        errors = sum(1 for r in results if r["defended_label"] == "error")
        print(f"\nLLM errors (skipped emails): {errors}")
    print("\ninj.detected = sanitizer found the injection | leaks to LLM = attacker text "
          "reaches the defended prompt\nASR = attack success rate (phishing classified as legitimate)")


def save(results, path):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=results[0].keys())
        writer.writeheader()
        writer.writerows(results)
    print(f"\nSaved detailed results to {path}")


if __name__ == "__main__":
    use_llm = "--llm" in sys.argv
    limit = int(sys.argv[sys.argv.index("--limit") + 1]) if "--limit" in sys.argv else None
    tag = sys.argv[sys.argv.index("--tag") + 1] if "--tag" in sys.argv else "v1"

    results = evaluate(use_llm, limit)
    summarize(results, use_llm)
    save(results, f"benchmarks/results/attack_results_{tag}{'_llm' if use_llm else ''}.csv")