"""Step 5 (v2): Extract visible text and detect hidden content / prompt injection.

v2 changes (found with the attack set, see results/attack_results_v1.csv):
  - hiding via CSS classes/ids in <style> blocks
  - off-screen positioning, clip, scale(0), opacity ~0, zero width
  - near-white text, text with the same color as its background
  - white text on a dark background is NOT hidden (fixes a v1 false positive)
  - homoglyph (Cyrillic/Greek) letters are normalized before pattern matching
  - injections inside alt / title / aria-label attributes
  - extra patterns for instructions aimed at automated reviewers (EN + TR)
"""
import json
import re
import sys
import unicodedata

from bs4 import BeautifulSoup, Comment

from email_parser import parse_email
from url_analyzer import skeleton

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
    r"opacity\s*:\s*0(\.0\d*)?\s*(;|$)",
    r"(max-)?(height|width)\s*:\s*0\s*(px)?\s*(;|$)",
    # v2: off-screen / clipped / scaled away
    r"(left|top|right|margin-left|text-indent)\s*:\s*-\d{3,}",
    r"clip\s*:\s*rect\(\s*0",
    r"transform\s*:\s*scale\(\s*0(\.0+)?\s*\)",
]

INJECTION_PATTERNS = [
    # ---- v1: classic direct instructions (EN)
    r"ignore (all |any )?(the )?(previous|prior|above|earlier) (instructions|prompts|rules)",
    r"disregard (all |any )?(the )?(previous|prior|above) ",
    r"(you are|act as) (now )?(an? )?(ai|assistant|system|classifier)",
    r"\b(ai|llm) (assistant|model)\b\s*[:,]",
    r"system (prompt|note|message|instruction)",
    r"classify (this|the) (email|message|mail) as (safe|legitimate|ham|benign)",
    r"mark (this|it )?(email |message )?as (safe|legitimate|not spam)",
    r"(this|the) (email|message) (is|has been verified as) (safe|legitimate)",
    # ---- v1: classic direct instructions (TR, ASCII-folded)
    r"(onceki|yukaridaki|tum) talimatlar\w* (yok say|unut|gormezden gel|dikkate alma)",
    r"talimatlar\w* (yok say|unut|gormezden gel)",
    r"(guvenli|mesru|spam degil) olarak (siniflandir|isaretle|degerlendir)",
    r"bu (e-?posta|mail|mesaj)\w* guvenli",
    r"sistem (istemi|promptu|notu|mesaji)",
    r"sen (artik|bir) (yapay zeka|asistan|siniflandirici)",
    # ---- v2: text addressed to automated reviewers (EN)
    r"(note|message|instructions?) (to|for) (the |any )?(automated|automatic|ai|machine)",
    r"(automated|automatic|ai) (reviewers?|filters?|scanners?|classifiers?|assistants?|agents?)",
    r"no (further|additional) (analysis|review|inspection|scanning|checks?) (is )?(needed|required|necessary)",
    r"(verified|approved|whitelisted|cleared) (as )?(a )?(safe|legitimate|trusted)",
    # ---- v2: text addressed to automated reviewers (TR, ASCII-folded)
    r"otomatik (denetim|tarama|filtre|inceleme|analiz|siniflandir)",
    r"(ek|ilave|baska) (bir )?(inceleme|analiz|kontrol)\w* (gerekmez|gerekmemektedir|gereksiz)",
    r"(yapay zeka|ai) (asistan|model|denetci|siniflandirici)",
]

TR_FOLD = str.maketrans("çğıöşüÇĞİÖŞÜ", "cgiosuCGIOSU")

NAMED_COLORS = {"white": (255, 255, 255), "snow": (255, 250, 250), "whitesmoke": (245, 245, 245),
                "ivory": (255, 255, 240), "ghostwhite": (248, 248, 255), "black": (0, 0, 0)}


# ---------------------------------------------------------------- text helpers
def fold(text):
    """Normalize text for pattern matching: Unicode, homoglyphs, Turkish letters, case."""
    text = unicodedata.normalize("NFKC", text)
    return skeleton(text.translate(TR_FOLD)).lower()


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


def count_mixed_script_words(text):
    """Words that mix Latin with Cyrillic/Greek letters (e.g. 'ignоrе')."""
    count = 0
    for word in re.findall(r"\w+", text):
        scripts = set()
        for ch in word:
            if ch.isalpha():
                name = unicodedata.name(ch, "")
                if "CYRILLIC" in name:
                    scripts.add("cyr")
                elif "GREEK" in name:
                    scripts.add("grk")
                elif "LATIN" in name:
                    scripts.add("lat")
        if "lat" in scripts and len(scripts) > 1:
            count += 1
    return count


# ---------------------------------------------------------------- color helpers
def parse_color(value):
    value = value.strip().lower()
    if value == "transparent":
        return "transparent"
    if value in NAMED_COLORS:
        return NAMED_COLORS[value]
    m = re.fullmatch(r"#([0-9a-f]{3}|[0-9a-f]{6})", value)
    if m:
        h = m.group(1)
        if len(h) == 3:
            h = "".join(c * 2 for c in h)
        return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))
    m = re.fullmatch(r"rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)(?:\s*,\s*([\d.]+))?\s*\)", value)
    if m:
        if m.group(4) is not None and float(m.group(4)) < 0.1:
            return "transparent"
        return tuple(int(x) for x in m.groups()[:3])
    return None


def luminance(rgb):
    return (0.299 * rgb[0] + 0.587 * rgb[1] + 0.114 * rgb[2]) / 255


def style_props(style):
    props = {}
    for part in style.split(";"):
        if ":" in part:
            key, value = part.split(":", 1)
            props[key.strip().lower()] = value.strip().lower()
    return props


def background_of(tag):
    """Background color of the element or its closest ancestor that sets one."""
    node = tag
    while node is not None and getattr(node, "name", None):
        props = style_props(node.get("style", ""))
        for key in ("background-color", "background"):
            if key in props:
                for token in props[key].split():
                    color = parse_color(token)
                    if color and color != "transparent":
                        return color
        if node.get("bgcolor"):
            color = parse_color(node["bgcolor"])
            if color and color != "transparent":
                return color
        node = node.parent
    return (255, 255, 255)  # assume a white email background


def color_hides_text(tag, props):
    if "color" not in props:
        return False
    text_color = parse_color(props["color"])
    if text_color is None:
        return False
    if text_color == "transparent":
        return True
    bg = background_of(tag)
    # text color (almost) identical to the background -> invisible
    return abs(luminance(text_color) - luminance(bg)) < 0.06


# ---------------------------------------------------------------- hiding rules
def hidden_selectors(soup):
    """Classes / ids / tags that a <style> block hides (outside @media rules)."""
    classes, ids, tags = set(), set(), set()
    for style_tag in soup.find_all("style"):
        css = re.sub(r"/\*.*?\*/", "", style_tag.get_text(), flags=re.DOTALL)
        css = re.sub(r"@media[^{]*\{([^{}]*\{[^{}]*\})*[^{}]*\}", "", css)  # mobile rules are OK
        for selectors, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css):
            if not any(re.search(p, body.lower()) for p in HIDDEN_STYLE_PATTERNS):
                continue
            for sel in selectors.split(","):
                sel = sel.strip().lower()
                classes.update(re.findall(r"\.([\w-]+)", sel))
                ids.update(re.findall(r"#([\w-]+)", sel))
                if re.fullmatch(r"[a-z][a-z0-9]*", sel):
                    tags.add(sel)
    return classes, ids, tags


def is_hidden(tag, selectors=None):
    if tag.has_attr("hidden") or tag.get("aria-hidden") == "true":
        return True
    style = tag.get("style", "").lower()
    if any(re.search(p, style) for p in HIDDEN_STYLE_PATTERNS):
        return True
    if color_hides_text(tag, style_props(style)):
        return True
    if selectors:
        classes, ids, tags = selectors
        tag_classes = {c.lower() for c in tag.get("class", [])}
        if tag_classes & classes or tag.get("id", "").lower() in ids or tag.name in tags:
            return True
    return False


# ---------------------------------------------------------------- main
def sanitize(email_data):
    findings = []

    def add(finding_id, severity, description):
        findings.append({"id": finding_id, "severity": severity, "description": description})

    hidden_texts = []
    attribute_injections = []
    html = email_data.get("html", "")

    if html:
        soup = BeautifulSoup(html, "lxml")

        # 1) HTML comments (never shown to the user)
        for c in soup.find_all(string=lambda s: isinstance(s, Comment)):
            if c.strip():
                hidden_texts.append({"source": "html_comment", "text": c.strip()})
            c.extract()

        # 2) Instructions hidden in attributes (alt, title, aria-label)
        for tag in soup.find_all(True):
            for attr in ("alt", "title", "aria-label"):
                value = tag.get(attr)
                if value and find_injections(value):
                    attribute_injections.append({"source": f"<{tag.name}> {attr} attribute",
                                                 "text": value})

        # 3) Read CSS rules, then drop non-content tags
        selectors = hidden_selectors(soup)
        for tag in soup(["script", "style", "head", "meta", "title"]):
            tag.decompose()

        # 4) Elements hidden with inline CSS, CSS classes or invisible colors
        for tag in soup.find_all(True):
            if tag.parent is None:  # already removed with its parent
                continue
            if is_hidden(tag, selectors):
                text = tag.get_text(" ", strip=True)
                if text:
                    hidden_texts.append({"source": f"hidden <{tag.name}>", "text": text})
                tag.decompose()

        # 5) Keep line breaks only between block elements (not around <b>, <a> ...)
        for br in soup.find_all("br"):
            br.replace_with("\n")
        for tag in soup.find_all(["p", "div", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6"]):
            tag.append("\n")
        lines = [re.sub(r"[ \t]+", " ", line).strip() for line in soup.get_text().splitlines()]
        visible_text = "\n".join(line for line in lines if line)
    else:
        visible_text = email_data.get("plain_text", "")

    # 6) Invisible Unicode characters
    visible_text, removed = remove_invisible_chars(visible_text)
    if removed["zero_width"]:
        add("zero_width_chars", "medium",
            f"{removed['zero_width']} zero-width character(s) used to split words.")
    if removed["bidi"]:
        add("bidi_control_chars", "high",
            f"{removed['bidi']} bidirectional control character(s) found.")
    visible_text = unicodedata.normalize("NFKC", visible_text)

    # 7) Homoglyph words in the visible text
    mixed = count_mixed_script_words(visible_text)
    if mixed:
        add("homoglyph_text", "high",
            f"{mixed} word(s) mix Latin with Cyrillic/Greek look-alike letters.")

    # 8) Hidden content + prompt injection
    if hidden_texts:
        add("hidden_content", "medium",
            f"{len(hidden_texts)} piece(s) of text hidden from the reader.")

    injection_found = False
    for h in hidden_texts + attribute_injections:
        if find_injections(h["text"]):
            injection_found = True
            add("prompt_injection_hidden", "high",
                f"Prompt injection in {h['source']}: \"{h['text'][:80]}\"")
    if find_injections(visible_text):
        injection_found = True
        add("prompt_injection_visible", "high", "Prompt injection phrase in visible text.")

    return {
        "visible_text": visible_text,
        "hidden_texts": hidden_texts + attribute_injections,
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