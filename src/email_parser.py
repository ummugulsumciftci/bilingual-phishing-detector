"""Step 2: Parse an .eml file into its components."""
import json
import sys
from email import policy
from email.parser import BytesParser

from bs4 import BeautifulSoup


def _get_text(part):
    """Safely decode the text content of an email part."""
    try:
        return part.get_content()
    except Exception:
        raw = part.get_payload(decode=True) or b""
        return raw.decode("utf-8", errors="replace")


def parse_email(file_path):
    with open(file_path, "rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)

    headers = {
        "from": str(msg.get("From", "")),
        "reply_to": str(msg.get("Reply-To", "")),
        "return_path": str(msg.get("Return-Path", "")),
        "to": str(msg.get("To", "")),
        "subject": str(msg.get("Subject", "")),
        "date": str(msg.get("Date", "")),
        "authentication_results": str(msg.get("Authentication-Results", "")),
        "received": [str(r) for r in msg.get_all("Received", [])],
         "list_id": str(msg.get("List-Id", "")),
        "list_post": str(msg.get("List-Post", "")),
    }

    plain_text = ""
    html = ""
    attachments = []

    for part in msg.walk():
        if part.is_multipart():
            continue
        content_type = part.get_content_type()
        if part.get_content_disposition() == "attachment" or part.get_filename():
            data = part.get_payload(decode=True) or b""
            attachments.append({
                "filename": part.get_filename(),
                "content_type": content_type,
                "size": len(data),
            })
        elif content_type == "text/plain":
            plain_text += _get_text(part)
        elif content_type == "text/html":
            html += _get_text(part)

    links = []
    if html:
        soup = BeautifulSoup(html, "lxml")
        for a in soup.find_all("a", href=True):
            links.append({"visible_text": a.get_text(strip=True), "href": a["href"]})

    return {
        "file": file_path,
        "headers": headers,
        "plain_text": plain_text.strip(),
        "html": html.strip(),
        "links": links,
        "attachments": attachments,
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python src/email_parser.py <email.eml>")
        sys.exit(1)
    result = parse_email(sys.argv[1])
    print(json.dumps(result, ensure_ascii=False, indent=2))