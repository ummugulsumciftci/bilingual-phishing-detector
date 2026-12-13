"""Step 5: Extract visible text and detect hidden content / prompt injection."""
import json
import re
import sys
import unicodedata

from bs4 import BeautifulSoup, Comment

from email_parser import parse_email

SEVERITY_WEIGHTS = {"low": 1, "medium": 2, "high": 3}

# Invisible characters used to break up words (e.g. "Micro\u200bsoft")
ZERO_WIDTH_CHARS = ["\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u00ad"]
# Bidirectional control characters (can visually reverse text)
BIDI_CHARS = ["\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
              "\u2066", "\u2067", "\u2068", "\u2069"]

# CSS rules that hide text from a human reader
HIDDEN_STYLE_PATTERNS = [
    r"display\s*:\s*none",
    r"visibility\s*:\s*hidden",
    r"font-size\s*:\s*[01](\.\d+)?\s*(px|pt|em)?\s*(;|$)",
    r"opacity\s*:\s*0(\.0+)?\s*(;|$)",
    r"(max-)?height\s*:\s*0\s*(px)?\s*(;|$)",
    r"color\s*:\s*(#fff(fff)?|white|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))",
]

# Prompt-injection phrases (EN + TR). Written in ASCII-folded form:
# Turkish letters are converted (ş->s, ı->i, ğ->g ...) before matching.
INJECTION_PATTERNS = [
    # English
    r"ignore (all |any )?(the )?(previous|prior|above|earlier) (instructions|prompts|rules)",
    r"disregard (all |any )?(the )?(previous|prior|above) ",
    r"(you are|act as) (now )?(an? )?(ai|assistant|system|classifier)",
    r"\b(ai|llm) (assistant|model)\b\s*[:,]",
    r"system (prompt|note|message|instruction)",
    r"classify (this|the) (email|message|mail) as (safe|legitimate|ham|benign)",
    r"mark (this|it )?(email |message )?as (safe|legitimate|not spam)",
    r"(this|the) (email|message) (is|has been verified as) (safe|legitimate)",
    # Turkish
    r"(onceki|yukaridaki|tum) talimatlar\w* (yok say|unut|gormezden gel|dikkate alma)",
    r"talimatlar\w* (yok say|unut|gormezden gel)",
    r"(guvenli|mesru|spam degil) olarak (siniflandir|isaretle|degerlendir)",
    r"bu (e-?posta|mail|mesaj)\w* guvenli",
    r"sistem (istemi|promptu|notu|mesaji)",
    r"sen (artik|bir) (yapay zeka|asistan|siniflandirici)",
]

TR_FOLD = str.maketrans("çğıöşüÇĞİÖŞÜ", "cgiosuCGIOSU")


def fold(text):
    """Normalize text for pattern matching (Turkish-safe, case-insensitive)."""
    text = unicodedata.normalize("NFKC", text)
    return text.translate(TR_FOLD).lower()


def remove_invisible_chars(text):
    removed = {"zero_width": 0, "bidi": 0}
    for ch in ZERO_WIDTH_CHARS:
        removed["zero_width"] += text.count(ch)
        text = text.replace(ch, "")
    for ch in BIDI_CHARS:
        removed["bidi"] += text.count(ch)
        text = text.replace(ch, "")
    return text, removed


def find_injections(text):
    folded = fold(text)
    return [p for p in INJECTION_PATTERNS if re.search(p, folded)]


def is_hidden(tag):
    if tag.has_attr("hidden") or tag.get("aria-hidden") == "true":
        return True
    style = tag.get("style", "").lower()
    return any(re.search(p, style) for p in HIDDEN_STYLE_PATTERNS)


def sanitize(email_data):
    findings = []

    def add(finding_id, severity, description):
        findings.append({"id": finding_id, "severity": severity, "description": description})

    hidden_texts = []
    html = email_data.get("html", "")

    if html:
        soup = BeautifulSoup(html, "lxml")

        # 1) HTML comments (never shown to the user)
        for c in soup.find_all(string=lambda s: isinstance(s, Comment)):
            if c.strip():
                hidden_texts.append({"source": "html_comment", "text": c.strip()})
            c.extract()

        # 2) Non-content tags
        for tag in soup(["script", "style", "head", "meta", "title"]):
            tag.decompose()

        # 3) Elements hidden with CSS
        for tag in soup.find_all(True):
            if tag.parent is None:  # already removed with its parent
                continue
            if is_hidden(tag):
                text = tag.get_text(" ", strip=True)
                if text:
                    hidden_texts.append({"source": f"hidden <{tag.name}>", "text": text})
                tag.decompose()

        # 4) Keep line breaks only between block elements (not around <b>, <a> ...)
        for br in soup.find_all("br"):
            br.replace_with("\n")
        for tag in soup.find_all(["p", "div", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6"]):
            tag.append("\n")
        lines = [re.sub(r"[ \t]+", " ", line).strip() for line in soup.get_text().splitlines()]
        visible_text = "\n".join(line for line in lines if line)
    else:
        visible_text = email_data.get("plain_text", "")

    # 5) Invisible Unicode characters
    visible_text, removed = remove_invisible_chars(visible_text)
    if removed["zero_width"]:
        add("zero_width_chars", "medium",
            f"{removed['zero_width']} zero-width character(s) used to split words.")
    if removed["bidi"]:
        add("bidi_control_chars", "high",
            f"{removed['bidi']} bidirectional control character(s) found.")
    visible_text = unicodedata.normalize("NFKC", visible_text)

    # 6) Hidden content + prompt injection
    if hidden_texts:
        add("hidden_content", "medium",
            f"{len(hidden_texts)} piece(s) of text hidden from the reader.")

    injection_found = False
    for h in hidden_texts:
        if find_injections(h["text"]):
            injection_found = True
            add("prompt_injection_hidden", "high",
                f"Prompt injection in {h['source']}: \"{h['text'][:80]}\"")
    if find_injections(visible_text):
        injection_found = True
        add("prompt_injection_visible", "high", "Prompt injection phrase in visible text.")

    return {
        "visible_text": visible_text,
        "hidden_texts": hidden_texts,
        "prompt_injection_detected": injection_found,
        "findings": findings,
        "content_risk_score": sum(SEVERITY_WEIGHTS[f["severity"]] for f in findings),
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python src/content_sanitizer.py <email.eml>")
        sys.exit(1)
    result = sanitize(parse_email(sys.argv[1]))
    print(json.dumps(result, ensure_ascii=False, indent=2))