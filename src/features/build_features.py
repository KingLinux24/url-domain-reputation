import numpy as np
import math
from collections import Counter
from src.ingest.parse import parse_url, has_ip_address

SUSPICIOUS_WORDS = [
    "login", "verify", "update", "secure", "account", "free", "bonus", "gift"
]

HIGH_RISK_TLDS = {"ru", "cn", "tk", "ml", "ga", "cf"}

def shannon_entropy(s: str) -> float:
    probs = [n / len(s) for n in Counter(s).values()]
    return -sum(p * math.log2(p) for p in probs)

def build_features(url: str) -> dict:
    p = parse_url(url)
    netloc = p["netloc"]

    return {
        "url_length": len(url),
        "path_length": len(p["path"]),
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_digits": sum(c.isdigit() for c in url),
        "uses_https": int(p["scheme"] == "https"),
        "has_ip": int(has_ip_address(netloc)),
        "subdomain_count": len(p["subdomain"].split(".")) if p["subdomain"] else 0,
        "entropy": shannon_entropy(url),
        "suspicious_word_count": sum(w in url.lower() for w in SUSPICIOUS_WORDS),
        "high_risk_tld": int(p["suffix"] in HIGH_RISK_TLDS)
    }
