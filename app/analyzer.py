"""Heuristic phishing-URL scoring. Deterministic; never contacts the URL or DNS."""

import ipaddress
import re
import unicodedata
from urllib.parse import urlsplit

MAX_URL_LEN = 2048
METHOD = "heuristic_url_scan"
INTERPRETATION = (
    "Heuristic scoring highlights traits common in phishing URLs for review. It cannot "
    "confirm that a URL is malicious or safe; it does not check reputation or page content."
)
BRANDS = {
    "paypal": ("paypal.com",), "microsoft": ("microsoft.com", "live.com", "office.com"),
    "google": ("google.com", "gmail.com"), "apple": ("apple.com", "icloud.com"),
    "amazon": ("amazon.com",), "netflix": ("netflix.com",), "facebook": ("facebook.com",),
    "instagram": ("instagram.com",), "linkedin": ("linkedin.com",), "dropbox": ("dropbox.com",),
    "github": ("github.com",), "docusign": ("docusign.com", "docusign.net"),
}
SUSPICIOUS_TLDS = {"zip", "mov", "top", "xyz", "tk", "ml", "ga", "cf", "gq", "click", "country", "work", "support", "loan"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "buff.ly", "cutt.ly"}
KEYWORDS = {"login", "signin", "verify", "secure", "account", "update", "confirm", "wallet", "password", "billing"}
DANGEROUS_SCHEMES = {"javascript", "data", "vbscript", "file"}
_LEET_L = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_LEET_I = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


def defang(url: str) -> str:
    """Make a URL non-clickable for safe display."""
    clean = "".join(c for c in url if unicodedata.category(c) not in ("Cc", "Cf"))[:200]
    return re.sub(r"^http", "hxxp", clean, flags=re.I).replace(".", "[.]")


def _official(host: str, brand: str) -> bool:
    return any(host == d or host.endswith("." + d) for d in BRANDS[brand])


def _any_official(host: str) -> bool:
    return any(_official(host, b) for b in BRANDS)


def _brand_hit(host: str):
    for token in (t for t in re.split(r"[.\-_]", host) if t):
        for candidate in {token, token.translate(_LEET_L), token.translate(_LEET_I)}:
            if candidate in BRANDS and not _official(host, candidate):
                return candidate, candidate != token
    return None, False


def _invalid(reason: str) -> dict:
    return {"status": "invalid_input", "reason": reason, "method": METHOD}


def analyze_url(url: object) -> dict:
    """Score one URL. Never raises; bad input returns status 'invalid_input'."""
    if not isinstance(url, str):
        return _invalid("URL must be a string.")
    text = url.strip()
    if not text:
        return _invalid("URL is empty.")
    if len(text) > MAX_URL_LEN:
        return _invalid(f"URL is longer than {MAX_URL_LEN} characters.")

    signals: list[dict] = []

    def add(signal_id: str, points: int, detail: str):
        signals.append({"id": signal_id, "points": points, "detail": detail})

    scheme_match = re.match(r"^([a-z][a-z0-9+.\-]*):(//)?", text, re.I)
    scheme = scheme_match.group(1).lower() if scheme_match and (
        scheme_match.group(2) or scheme_match.group(1).lower() in DANGEROUS_SCHEMES) else None
    host = ""
    if scheme in DANGEROUS_SCHEMES:
        add("dangerous_scheme", 40, f"Scheme '{scheme}:' can run code or read local data.")
    else:
        try:
            parts = urlsplit(text if scheme else "http://" + text)
            host, port = (parts.hostname or "").lower(), parts.port
        except ValueError:
            return _invalid("URL could not be parsed.")
        if not host:
            return _invalid("URL has no host.")
        _score_host(text, parts, host, port, scheme, add)

    if any(unicodedata.category(c) in ("Cc", "Cf") for c in text):
        add("hidden_characters", 15, "Contains control or invisible characters.")
    score = min(100, sum(s["points"] for s in signals))
    return {
        "status": "completed", "method": METHOD, "url_defanged": defang(text), "host": host,
        "score": score, "verdict": "high_risk" if score >= 50 else "suspicious" if score >= 20 else "low",
        "signals": signals, "interpretation": INTERPRETATION,
    }


def _score_host(text, parts, host, port, scheme, add):
    is_ip = False
    try:
        ipaddress.ip_address(host.strip("[]"))
        is_ip = True
        add("ip_host", 25, "Host is a raw IP address.")
    except ValueError:
        pass
    if "@" in parts.netloc:
        add("userinfo_in_url", 25, "'@' in the address can hide the real destination.")
    if any(label.startswith("xn--") for label in host.split(".")):
        add("punycode", 20, "Punycode (xn--) host can imitate other characters.")
    elif not host.isascii():
        add("non_ascii_host", 20, "Host contains non-ASCII characters.")
    if not is_ip:
        brand, lookalike = _brand_hit(host)
        if brand:
            add("brand_impersonation", 30, f"Uses '{brand}' but is not an official {brand} domain.")
            if lookalike:
                add("lookalike_characters", 15, "Digits or symbols imitate letters of the brand.")
        tld = host.rsplit(".", 1)[-1]
        if tld in SUSPICIOUS_TLDS:
            add("suspicious_tld", 10, f"Top-level domain '.{tld}' is often abused.")
        if host.count(".") >= 4:
            add("many_subdomains", 10, "Four or more dots in the host.")
        if host.count("-") >= 3:
            add("many_hyphens", 10, "Three or more hyphens in the host.")
        if host in SHORTENERS:
            add("url_shortener", 10, "Shortener hides the final destination.")
        official = _any_official(host)
    else:
        official = False
    words = set(re.findall(r"[a-z]+", (host + " " + parts.path).lower())) & KEYWORDS
    if len(words) >= 2 and not official:
        add("suspicious_keywords", 10, "Several account-related words: " + ", ".join(sorted(words)))
    if scheme == "http":
        add("no_https", 5, "Uses unencrypted HTTP.")
    if port not in (None, 80, 443):
        add("nonstandard_port", 10, f"Unusual port {port}.")
    if len(text) > 200:
        add("very_long_url", 10, "URL is over 200 characters.")
    elif len(text) > 100:
        add("long_url", 5, "URL is over 100 characters.")
    if len(re.findall(r"%[0-9a-fA-F]{2}", text)) >= 5:
        add("heavy_encoding", 5, "Many percent-encoded characters.")
    if re.search(r"https?(://|%3a%2f%2f)", parts.query, re.I):
        add("embedded_url", 10, "Query string contains another URL (possible redirect).")


def analyze_urls(urls: object) -> dict:
    """Score many URLs. Non-list input returns invalid_input."""
    if not isinstance(urls, list):
        return {**_invalid("Input must be a list of URLs."), "count": 0, "results": []}
    results = [analyze_url(u) for u in urls]
    scores = [r["score"] for r in results if r["status"] == "completed"]
    return {
        "status": "completed", "method": METHOD, "count": len(results),
        "flagged": sum(1 for r in results if r.get("verdict") in ("suspicious", "high_risk")),
        "highest_score": max(scores, default=0), "results": results,
        "interpretation": INTERPRETATION,
    }
