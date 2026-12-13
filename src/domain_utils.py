"""Helpers for working with domain names."""
from email.utils import parseaddr

# Common second-level suffixes where the "real" domain has 3 labels
# e.g. ptt.gov.tr, metu.edu.tr, bbc.co.uk
MULTI_PART_SUFFIXES = {
    "com.tr", "gov.tr", "edu.tr", "org.tr", "net.tr", "k12.tr", "bel.tr",
    "co.uk", "ac.uk", "gov.uk", "org.uk",
    "com.au", "com.br", "co.jp", "co.in",
}


def extract_address(header_value):
    """'PTT Kargo <bilgi@ptt.gov.tr>' -> ('PTT Kargo', 'bilgi@ptt.gov.tr')"""
    name, address = parseaddr(header_value or "")
    return name.strip(), address.strip().lower()


def domain_of(address):
    """'bilgi@ptt.gov.tr' -> 'ptt.gov.tr'"""
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[1].strip(" >").lower()


def base_domain(domain):
    """'mail.ptt.gov.tr' -> 'ptt.gov.tr', 'a.b.example.com' -> 'example.com'"""
    parts = domain.lower().strip(".").split(".")
    if len(parts) < 2:
        return domain.lower()
    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two