"""Step 8: Build a balanced, labeled evaluation set from the raw sources.

Output:
  data/dataset/<group>/*.eml      one email per file
  data/dataset/manifest.csv       file, group, language, label, source, ...

Groups:
  en_legit     SpamAssassin easy_ham   (real emails with headers)
  en_phishing  Nazario phishing corpus (real emails with headers)
  tr_legit     OLTA-TR legitimate.csv  (text only -> wrapped in neutral headers)
  tr_phishing  OLTA-TR phishing.csv    (text only -> wrapped in neutral headers)
"""
import csv
import mailbox
import random
import re
import shutil
import sys
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from pathlib import Path

RAW = Path("data/raw")
OUT = Path("data/dataset")
SEED = 42                   # fixed seed -> the same sample every time (reproducible)
MAX_EMAIL_BYTES = 500_000   # skip huge emails (big attachments)

csv.field_size_limit(10_000_000)


def is_parseable(raw_bytes):
    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
        return bool(msg.keys())
    except Exception:
        return False


def sample_spamassassin(n):
    files = sorted(p for p in (RAW / "easy_ham").iterdir() if p.is_file() and p.name != "cmds")
    random.Random(SEED).shuffle(files)
    picked = []
    for path in files:
        raw = path.read_bytes()
        if len(raw) <= MAX_EMAIL_BYTES and is_parseable(raw):
            picked.append((raw, {"source": "spamassassin_easy_ham", "original": path.name}))
        if len(picked) == n:
            break
    return picked


def sample_nazario(n):
    mbox_files = sorted(RAW.glob("*.mbox"))
    messages = []
    for mbox_path in mbox_files:
        for i, msg in enumerate(mailbox.mbox(str(mbox_path))):
            try:
                raw = msg.as_bytes()
            except Exception:
                continue
            if len(raw) <= MAX_EMAIL_BYTES:
                messages.append((raw, {"source": f"nazario_{mbox_path.stem}", "original": str(i)}))
    random.Random(SEED).shuffle(messages)
    return [m for m in messages if is_parseable(m[0])][:n]


SUBJECT_LINE = re.compile(r"^[\s#*_>]*(konu|subject)[\s*_]*:[\s*_]*(.+?)[\s*_]*$", re.IGNORECASE)


def olta_to_eml(text):
    """OLTA-TR emails are markdown text with a 'Konu:' (subject) line near the top."""
    lines = text.strip().splitlines()
    subject = "(no subject)"
    for i, line in enumerate(lines[:5]):
        match = SUBJECT_LINE.match(line)
        if match:
            subject = match.group(2).strip()
            lines = lines[:i] + lines[i + 1:]   # remove the subject line from the body
            break
    body = "\n".join(lines).strip().replace("**", "")  # remove markdown bold

    # Neutral headers, IDENTICAL for both classes, so headers cannot reveal the label.
    msg = EmailMessage()
    msg["From"] = "Sender <sender@example.org>"
    msg["To"] = "recipient@example.org"
    msg["Subject"] = subject.replace("**", "")
    msg["Date"] = "Mon, 01 Jun 2026 10:00:00 +0300"
    msg.set_content(body)
    return msg.as_bytes()


def sample_olta(csv_name, n):
    with open(RAW / csv_name, encoding="utf-8-sig", newline="") as f:
        rows = [r for r in csv.DictReader(f) if r.get("email_with_url", "").strip()]
    random.Random(SEED).shuffle(rows)
    picked = []
    for r in rows[:n]:
        meta = {"source": f"olta_tr_{csv_name}", "original": "",
                "cialdini": r.get("cialdini", ""), "sector": r.get("sector", "")}
        picked.append((olta_to_eml(r["email_with_url"]), meta))
    return picked


def build(n_per_group):
    if OUT.exists():
        shutil.rmtree(OUT)

    groups = {
        "en_legit":    ("en", "legitimate", lambda: sample_spamassassin(n_per_group)),
        "en_phishing": ("en", "phishing",   lambda: sample_nazario(n_per_group)),
        "tr_legit":    ("tr", "legitimate", lambda: sample_olta("olta_legitimate.csv", n_per_group)),
        "tr_phishing": ("tr", "phishing",   lambda: sample_olta("olta_phishing.csv", n_per_group)),
    }

    manifest = []
    for group, (lang, label, sampler) in groups.items():
        folder = OUT / group
        folder.mkdir(parents=True)
        emails = sampler()
        for i, (raw, meta) in enumerate(emails, 1):
            path = folder / f"{group}_{i:04d}.eml"
            path.write_bytes(raw)
            manifest.append({"file": str(path).replace("\\", "/"), "group": group,
                             "language": lang, "label": label,
                             "source": meta["source"], "original": meta.get("original", ""),
                             "cialdini": meta.get("cialdini", ""), "sector": meta.get("sector", "")})
        print(f"{group:<12} {len(emails):>4} emails")

    with open(OUT / "manifest.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=manifest[0].keys())
        writer.writeheader()
        writer.writerows(manifest)
    print(f"\nTotal {len(manifest)} emails -> {OUT}/manifest.csv")


if __name__ == "__main__":
    n = int(sys.argv[sys.argv.index("--n") + 1]) if "--n" in sys.argv else 100
    build(n)