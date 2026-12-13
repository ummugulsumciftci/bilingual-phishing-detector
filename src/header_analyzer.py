"""Step 3: Analyze email headers for signs of spoofing."""
import json
import re
import sys

from domain_utils import base_domain, domain_of, extract_address
from email_parser import parse_email

SEVERITY_WEIGHTS = {"low": 1, "medium": 2, "high": 3}


def parse_auth_results(auth_header):
    """Extract spf / dkim / dmarc results from Authentication-Results."""
    results = {}
    for method in ("spf", "dkim", "dmarc"):
        match = re.search(rf"\b{method}=(\w+)", auth_header, re.IGNORECASE)
        results[method] = match.group(1).lower() if match else "missing"
    return results


def analyze_headers(headers):
    findings = []

    def add(finding_id, severity, description):
        findings.append({"id": finding_id, "severity": severity, "description": description})

    # 1) SPF / DKIM / DMARC
    auth = parse_auth_results(headers.get("authentication_results", ""))
    if not headers.get("authentication_results"):
        # No header at all: the receiving server recorded nothing. This says
        # nothing about the sender, so it counts once, not three times.
        add("auth_results_unavailable", "low", "No Authentication-Results header (checks unknown).")
    else:
        for method, result in auth.items():
            if result in ("fail", "softfail", "permerror"):
                add(f"{method}_fail", "high", f"{method.upper()} check failed ({result}).")
            elif result in ("none", "missing", "neutral", "temperror"):
                add(f"{method}_missing", "low", f"{method.upper()} result is '{result}'.")

    # 2) Domain mismatches
    from_name, from_addr = extract_address(headers.get("from", ""))
    _, reply_addr = extract_address(headers.get("reply_to", ""))
    _, return_addr = extract_address(headers.get("return_path", ""))

    from_base = base_domain(domain_of(from_addr))
    reply_base = base_domain(domain_of(reply_addr)) if reply_addr else ""
    return_base = base_domain(domain_of(return_addr)) if return_addr else ""

    # Mailing lists legitimately rewrite Reply-To / Return-Path to the list's domain.
    # Only excuse a mismatch if it points to the SAME domain the list headers name.
    list_bases = set()
    for value in (headers.get("list_id", ""), headers.get("list_post", "")):
        for domain in re.findall(r"[\w-]+(?:\.[\w-]+)+", value):
            list_bases.add(base_domain(domain.split("@")[-1]))

    if reply_base and reply_base != from_base:
        if reply_base in list_bases:
            add("reply_to_mailing_list", "low",
                f"Reply-To points to mailing list domain ({reply_base}).")
        else:
            add("reply_to_mismatch", "high",
                f"Reply-To domain ({reply_base}) differs from From domain ({from_base}).")

    if return_base and return_base != from_base:
        if return_base in list_bases:
            add("return_path_mailing_list", "low",
                f"Return-Path points to mailing list domain ({return_base}).")
        else:
            add("return_path_mismatch", "medium",
                f"Return-Path domain ({return_base}) differs from From domain ({from_base}).")

    # 3) Display name contains a different email address
    #    e.g. "support@bank.com" <attacker@evil.xyz>
    name_emails = re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]+", from_name)
    for e in name_emails:
        if base_domain(domain_of(e.lower())) != from_base:
            add("display_name_spoof", "high",
                f"Display name shows '{e}' but real sender is '{from_addr}'.")

    # 4) First Received hop has no reverse DNS ("unknown")
    received = headers.get("received", [])
    if received and "unknown" in received[-1].lower():
        add("unknown_origin_host", "medium",
            "Originating server has no reverse DNS (shown as 'unknown').")

    score = sum(SEVERITY_WEIGHTS[f["severity"]] for f in findings)

    return {
        "auth_results": auth,
        "from_domain": from_base,
        "reply_to_domain": reply_base,
        "return_path_domain": return_base,
        "findings": findings,
        "header_risk_score": score,
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python src/header_analyzer.py <email.eml>")
        sys.exit(1)
    email_data = parse_email(sys.argv[1])
    result = analyze_headers(email_data["headers"])
    print(json.dumps(result, ensure_ascii=False, indent=2))