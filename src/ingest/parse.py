import re
import tldextract
from urllib.parse import urlparse

def parse_url(url: str) -> dict:
    parsed = urlparse(url)
    ext = tldextract.extract(url)

    return {
        "scheme": parsed.scheme,
        "netloc": parsed.netloc,
        "path": parsed.path,
        "query": parsed.query,
        "domain": ext.domain,
        "suffix": ext.suffix,
        "subdomain": ext.subdomain
    }

def has_ip_address(netloc: str) -> bool:
    return bool(re.match(r"\d+\.\d+\.\d+\.\d+", netloc))
