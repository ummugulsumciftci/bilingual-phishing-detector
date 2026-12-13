"""Step 4: Analyze URLs in an email for phishing indicators."""
import ipaddress
import json
import re
import sys
import unicodedata
from urllib.parse import urlparse

from domain_utils import base_domain
from email_parser import parse_email

SEVERITY_WEIGHTS = {"low": 1, "medium": 2, "high": 3}

# Brand keyword -> official base domains
KNOWN_BRANDS = {
    "ptt": ["ptt.gov.tr"],
    "edevlet": ["turkiye.gov.tr"],
    "turkiye": ["turkiye.gov.tr"],
    "ziraat": ["ziraatbank.com.tr"],
    "garanti": ["garantibbva.com.tr"],
    "isbank": ["isbank.com.tr"],
    "akbank": ["akbank.com"],
    "yapikredi": ["yapikredi.com.tr"],
    "hepsiburada": ["hepsiburada.com"],
    "trendyol": ["trendyol.com"],
    "yurtici": ["yurticikargo.com"],
    "aras": ["araskargo.com.tr"],
    "paypal": ["paypal.com"],
    "microsoft": ["microsoft.com", "live.com", "office.com"],
    "apple": ["apple.com", "icloud.com"],
    "google": ["google.com"],
    "amazon": ["amazon.com", "amazon.com.tr"],
    "netflix": ["netflix.com"],
}

SUSPICIOUS_TLDS = {"xyz", "top", "click", "zip", "icu", "tk", "ml", "ga", "cf",
                   "gq", "buzz", "rest", "cam", "monster", "sbs", "cfd"}

URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "cutt.ly", "is.gd",
                  "rebrand.ly", "shorturl.at", "t.ly", "goo.gl"}

# Cyrillic / Greek letters that look like Latin letters
HOMOGLYPH_MAP = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ӏ": "l", "ο": "o",
    "α": "a", "ν": "v", "ρ": "p", "τ": "t", "κ": "k",
}

URL_REGEX = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)


def levenshtein(a, b):
    """Edit distance between two strings (for typosquatting, e.g. paypa1)."""
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def decode_host(host):
    """Decode punycode (xn--) hosts to Unicode."""
    try:
        return host.encode("ascii").decode("idna")
    except Exception:
        return host


def has_confusable_script(host):
    """True if host contains Cyrillic/Greek letters (Turkish letters like ş, ğ are Latin, OK)."""
    for ch in host:
        if ord(ch) > 127 and ch.isalpha():
            name = unicodedata.name(ch, "")
            if "CYRILLIC" in name or "GREEK" in name:
                return True
    return False


def skeleton(text):
    """Replace look-alike characters with their Latin equivalents."""
    return "".join(HOMOGLYPH_MAP.get(ch, ch) for ch in text.lower())


def check_brand_impersonation(host_unicode, base):
    """Detect brand names inside a domain that is not the brand's official domain."""
    all_official = {d for domains in KNOWN_BRANDS.values() for d in domains}
    if base in all_official:
        return None

    label = skeleton(base.split(".")[0])          # e.g. "paypa1" from paypa1.com
    label_parts = [t for t in label.split("-") if t]
    host_tokens = [t for t in re.split(r"[-.]", skeleton(host_unicode)) if t]

    for brand, official in KNOWN_BRANDS.items():
        # Exact brand name anywhere in the host: ptt-kargo.xyz, paypal.evil.com
        if brand in host_tokens:
            return f"Domain '{base}' contains brand '{brand}' but official domain is {official[0]}."
        # Typosquatting (1 char difference) only in the registered name
        if len(brand) >= 5 and any(levenshtein(brand, t) == 1 for t in label_parts + [label]):
            return f"Domain '{base}' looks like brand '{brand}' but official domain is {official[0]}."
    return None


def analyze_url(url, visible_text=None):
    findings = []

    def add(finding_id, severity, description):
        findings.append({"id": finding_id, "severity": severity, "description": description})

    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
    except ValueError:
        # e.g. "http://[evil.com/x": browsers and parsers may disagree on such URLs
        add("malformed_url", "medium", f"Malformed URL rejected by the parser: '{url[:60]}'")
        return {"url": url, "host": "", "findings": findings,
                "risk_score": SEVERITY_WEIGHTS["medium"]}
    host_unicode = decode_host(host)
    base = base_domain(host)

    # 1) Visible text shows a different domain than the real link
    if visible_text:
        shown = URL_REGEX.search(visible_text) or re.search(r"\b[\w-]+(\.[\w-]+)+\b", visible_text)
        if shown:
            try:
                shown_host = urlparse(shown.group(0) if "://" in shown.group(0)
                                      else "http://" + shown.group(0)).hostname or ""
            except ValueError:
                shown_host = ""
            if shown_host and base_domain(shown_host) != base:
                add("link_text_mismatch", "high",
                    f"Link text shows '{base_domain(shown_host)}' but points to '{base}'.")

    # 2) '@' trick: http://ptt.gov.tr@evil.com -> real host is evil.com
    if "@" in parsed.netloc:
        add("userinfo_trick", "high", f"URL contains '@'; real destination is '{host}'.")

    # 3) Raw IP address instead of a domain
    try:
        ipaddress.ip_address(host)
        add("ip_address_host", "high", f"URL uses a raw IP address ({host}).")
    except ValueError:
        pass

    # 4) Punycode / homoglyphs
    if "xn--" in host:
        add("punycode_domain", "high", f"Punycode domain: '{host}' decodes to '{host_unicode}'.")
    if has_confusable_script(host_unicode):
        add("homoglyph_domain", "high",
            f"Domain '{host_unicode}' mixes Cyrillic/Greek look-alike letters.")

    # 5) Brand impersonation / typosquatting
    brand_msg = check_brand_impersonation(host_unicode, base_domain(host_unicode))
    if brand_msg:
        add("brand_impersonation", "high", brand_msg)

    # 6) Suspicious TLD, URL shortener, no HTTPS
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in SUSPICIOUS_TLDS:
        add("suspicious_tld", "medium", f"Domain uses a frequently abused TLD (.{tld}).")
    if base in URL_SHORTENERS:
        add("url_shortener", "medium", f"URL shortener hides the real destination ({base}).")
    if parsed.scheme == "http":
        add("no_https", "low", "Link does not use HTTPS.")

    return {
        "url": url,
        "host": host_unicode,
        "findings": findings,
        "risk_score": sum(SEVERITY_WEIGHTS[f["severity"]] for f in findings),
    }


def analyze_urls(email_data):
    """Analyze HTML links and plain-text URLs of a parsed email."""
    targets = [(l["href"], l["visible_text"]) for l in email_data.get("links", [])
               if l["href"].lower().startswith(("http://", "https://"))]
    seen = {href for href, _ in targets}
    for url in URL_REGEX.findall(email_data.get("plain_text", "")):
        if url not in seen:
            targets.append((url, None))
            seen.add(url)

    results = [analyze_url(url, text) for url, text in targets]
    return {
        "url_count": len(results),
        "urls": results,
        "url_risk_score": max((r["risk_score"] for r in results), default=0),
    }


DEMO_URLS = [
    ("https://www.ptt.gov.tr/takip", None),
    ("http://ptt-kargo-takip.xyz/odeme", "https://www.ptt.gov.tr/takip"),
    ("http://www.ptt.gov.tr@185.234.12.7/login", None),
    ("https://xn--pypal-4ve.com/signin", None),
    ("https://paypa1.com/account", None),
    ("https://bit.ly/3xYzAbc", None),
    ("https://www.garantibbva.com.tr/", None),
    ("https://apply.exampleuniversity.edu/form", None),
]

if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "--demo":
        for url, text in DEMO_URLS:
            r = analyze_url(url, text)
            print(f"\n[{r['risk_score']:>2}] {url}")
            for f in r["findings"]:
                print(f"     - ({f['severity']}) {f['description']}")
    elif len(sys.argv) == 2:
        result = analyze_urls(parse_email(sys.argv[1]))
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print("Usage: python src/url_analyzer.py <email.eml>  |  --demo")
        sys.exit(1)