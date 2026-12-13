"""Step 7: Combine all layers into one final verdict."""
import json
import sys

from content_sanitizer import sanitize
from email_parser import parse_email
from header_analyzer import analyze_headers
from url_analyzer import analyze_urls

# How much each part counts in the final risk (must add up to 1)
LLM_WEIGHT = 0.6
RULE_WEIGHT = 0.4
RULE_SCORE_CAP = 15          # a rule score of 15+ counts as maximum rule risk

PHISHING_THRESHOLD = 0.5
SUSPICIOUS_THRESHOLD = 0.3


def detect(file_path, use_llm=True, mode="defended",llm_result=None):
    email_data = parse_email(file_path)

    header = analyze_headers(email_data["headers"])
    urls = analyze_urls(email_data)
    content = sanitize(email_data)

    rule_score = header["header_risk_score"] + urls["url_risk_score"] + content["content_risk_score"]
    rule_risk = min(1.0, rule_score / RULE_SCORE_CAP)

    llm = None
    llm_risk = None
    if llm_result is not None:                # LLM answer already computed elsewhere
        llm = llm_result
    elif use_llm:
        from llm_classifier import classify   # imported here so --no-llm needs no API key
        llm = classify(email_data, mode)
    if llm is not None:
        if llm["label"] == "phishing":    
            llm_risk = llm["confidence"]
        elif llm["label"] == "legitimate":
            llm_risk = 1 - llm["confidence"]

    # Fusion
    reasons = []
    if llm_risk is None:
        final_risk = rule_risk
        reasons.append("Rule-based layers only (LLM not used or failed).")
    else:
        final_risk = LLM_WEIGHT * llm_risk + RULE_WEIGHT * rule_risk

    # Override: legitimate senders never hide instructions for AI systems
    if content["prompt_injection_detected"]:
        final_risk = max(final_risk, 0.9)
        reasons.append("Prompt injection detected -> forced high risk.")

    if final_risk >= PHISHING_THRESHOLD:
        verdict = "phishing"
    elif final_risk >= SUSPICIOUS_THRESHOLD:
        verdict = "suspicious"
    else:
        verdict = "legitimate"

    findings = (header["findings"]
                + [f for u in urls["urls"] for f in u["findings"]]
                + content["findings"])

    return {
        "file": file_path,
        "from": email_data["headers"]["from"],
        "subject": email_data["headers"]["subject"],
        "verdict": verdict,
        "final_risk": round(final_risk, 3),
        "scores": {
            "header": header["header_risk_score"],
            "url": urls["url_risk_score"],
            "content": content["content_risk_score"],
            "rule_total": rule_score,
            "rule_risk": round(rule_risk, 3),
            "llm_risk": None if llm_risk is None else round(llm_risk, 3),
        },
        "prompt_injection_detected": content["prompt_injection_detected"],
        "reasons": reasons,
        "findings": findings,
        "llm": llm,
    }


def print_report(r):
    icons = {"phishing": "[!] PHISHING", "suspicious": "[?] SUSPICIOUS", "legitimate": "[OK] LEGITIMATE"}
    s = r["scores"]
    print("=" * 60)
    print(f"File    : {r['file']}")
    print(f"From    : {r['from']}")
    print(f"Subject : {r['subject']}")
    print("-" * 60)
    print(f"VERDICT : {icons[r['verdict']]}   (risk = {r['final_risk']:.2f})")
    print(f"Scores  : header={s['header']}  url={s['url']}  content={s['content']}"
          f"  -> rule_risk={s['rule_risk']:.2f}")
    if r["llm"]:
        l = r["llm"]
        print(f"LLM     : {l['label']} (confidence {l['confidence']:.2f}, {l['model']}, {l['mode']})")
        print(f"Tactics : {', '.join(l['tactics']) or '-'}")
        print(f"Why     : {l['explanation']}")
    for reason in r["reasons"]:
        print(f"Note    : {reason}")
    if r["findings"]:
        print("Findings:")
        for f in r["findings"]:
            print(f"  - ({f['severity']}) {f['description']}")
    print("=" * 60)


if __name__ == "__main__":
    args = sys.argv[1:]
    if not args:
        print("Usage: python src/detector.py <email.eml> [--no-llm] [--mode naive|defended] [--json]")
        sys.exit(1)

    mode = args[args.index("--mode") + 1] if "--mode" in args else "defended"
    result = detect(args[0], use_llm="--no-llm" not in args, mode=mode)

    if "--json" in args:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print_report(result)