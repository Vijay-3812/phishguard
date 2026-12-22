"""
PhishGuard feature extractor (Python mirror).

CRITICAL: this module and extension/shared/features.js implement the *same*
36-feature specification (see docs/FEATURE_SPEC.md). Training and inference
must never diverge, so both sides share constant tables (brands, TLDs,
shorteners, keywords) and the same transform per feature. tests/test_parity.py
locks the two implementations together on fixture URLs.

No network access happens here. Everything is computed from the URL string
plus page signals supplied by the content script.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse, unquote

# --------------------------------------------------------------------------
# Shared constant tables (keep in sync with features.js)
# --------------------------------------------------------------------------

FEATURE_NAMES = [
    # --- URL features (18): computable from the URL string alone ---
    "url_length",              # 0
    "host_length",             # 1
    "path_length",             # 2
    "path_depth",              # 3
    "subdomain_count",         # 4
    "has_ip_host",             # 5
    "has_at_symbol",           # 6
    "hyphen_count",            # 7
    "digit_ratio",             # 8
    "percent_encoding_count",  # 9
    "is_punycode",             # 10
    "non_standard_port",       # 11
    "suspicious_tld",          # 12
    "brand_mismatch",          # 13
    "brand_edit_distance",     # 14  (min Levenshtein to a known brand, capped 6)
    "is_url_shortener",        # 15
    "suspicious_keyword_count",# 16
    "uses_https",              # 17
    # --- Page features (18): supplied by the content script; 0 for link-only checks ---
    "has_password_field",      # 18
    "password_field_count",    # 19
    "has_card_field",          # 20
    "has_login_form",          # 21
    "form_posts_external_ratio",  # 22
    "insecure_form_action",    # 23
    "is_http_page",            # 24
    "iframe_count",            # 25
    "has_hidden_iframe",       # 26
    "brand_mismatch_page",     # 27
    "external_link_ratio",     # 28
    "external_resource_ratio", # 29
    "empty_link_ratio",        # 30
    "hidden_input_count",      # 31
    "blocks_context_menu",     # 32
    "favicon_mismatch",        # 33
    "form_count",              # 34
    "combo_risk_flag",         # 35  sensitive field in an external/insecure form
]

assert len(FEATURE_NAMES) == 36

SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "link", "online", "site", "icu", "buzz", "fun",
    "work", "live", "club", "lol", "cc", "ws", "cf", "gq", "ml", "tk", "ga",
    "pro", "info", "biz", "uno", "rest", "fit", "monsters",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "rb.gy", "cutt.ly",
    "is.gd", "buff.ly", "tiny.cc", "rebrand.ly", "bl.ink", "shorturl.at",
    "s.id", "clck.ru",
}

SUSPICIOUS_KEYWORDS = [
    "login", "log-in", "signin", "sign-in", "verify", "secure", "security",
    "update", "confirm", "account", "wallet", "payment", "paynow", "bonus",
    "unlock", "suspended", "alert", "recover", "reset-password", "free-gift",
    "prize", "claim", "kyc", "validate", "auth", "webscr", "banking",
]

# brand keyword -> official registrable domains
BRANDS = {
    "google": ["google.com", "google.co.in", "google.co.uk", "gmail.com",
               "youtube.com", "android.com", "googleapis.com"],
    "microsoft": ["microsoft.com", "microsoftonline.com", "live.com",
                  "outlook.com", "office.com", "bing.com", "windows.com"],
    "apple": ["apple.com", "icloud.com", "appleid.apple.com"],
    "amazon": ["amazon.com", "amazon.in", "amazon.co.uk", "aws.amazon.com"],
    "paypal": ["paypal.com"],
    "facebook": ["facebook.com", "meta.com", "fb.com"],
    "instagram": ["instagram.com"],
    "netflix": ["netflix.com"],
    "chase": ["chase.com", "jpmorganchase.com"],
    "wellsfargo": ["wellsfargo.com"],
    "citi": ["citi.com", "citibank.com"],
    "hsbc": ["hsbc.com"],
    "visa": ["visa.com"],
    "mastercard": ["mastercard.com"],
    "icici": ["icicibank.com"],
    "hdfc": ["hdfcbank.com"],
    "sbi": ["sbi.co.in", "onlinesbi.sbi", "sbi.bank.in"],
    "axisbank": ["axisbank.com"],
    "kotak": ["kotak.com"],
    "linkedin": ["linkedin.com"],
    "github": ["github.com"],
    "dropbox": ["dropbox.com"],
    "whatsapp": ["whatsapp.com"],
    "telegram": ["telegram.org", "t.me"],
    "binance": ["binance.com"],
    "coinbase": ["coinbase.com"],
    "outlook": ["outlook.com", "live.com"],
    "yahoo": ["yahoo.com"],
    "ebay": ["ebay.com", "ebay.in"],
    "walmart": ["walmart.com"],
    "steam": ["steampowered.com", "steamcommunity.com"],
    "roblox": ["roblox.com"],
    "irctc": ["irctc.co.in"],
    "uidai": ["uidai.gov.in"],
}

# Reverse map: official domain -> brand
_OFFICIAL = {}
for _brand, _domains in BRANDS.items():
    for _d in _domains:
        _OFFICIAL[_d] = _brand

_KEYWORD_RE = re.compile(r"\d{4}-\d{2}|%[0-9a-fA-F]{2}")
_PCT_RE = re.compile(r"%[0-9a-fA-F]{2}")


def levenshtein(a: str, b: str) -> int:
    """Classic edit distance (small strings only)."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def registrable_domain(host: str) -> str:
    """Approximate eTLD+1: last two labels (handles co.in style via known suffixes)."""
    host = host.lower().strip(".")
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    two_level = {"co.in", "co.uk", "co.jp", "com.au", "co.nz", "com.br",
                 "co.za", "gov.in", "ac.in", "co.ke"}
    suffix2 = ".".join(parts[-2:])
    if suffix2 in two_level and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _is_ip_host(host: str, raw_host: str) -> int:
    candidate = raw_host.strip("[]")
    try:
        ipaddress.ip_address(candidate)
        return 1
    except ValueError:
        return 0


def url_features(raw_url: str) -> list[float]:
    """Compute the 18 URL features from a URL string. Order = FEATURE_NAMES[:18]."""
    url = (raw_url or "").strip()
    if "://" not in url:
        url = "http://" + url
    try:
        p = urlparse(url)
    except ValueError:
        p = urlparse("http://invalid.invalid/")
    host = (p.hostname or "").lower()
    raw_host = p.netloc.rsplit("@", 1)[-1].split(":")[0]
    path = p.path or ""
    query = p.query or ""
    labels = [x for x in host.split(".") if x]
    reg_domain = registrable_domain(host)
    second_level = reg_domain.split(".")[0] if reg_domain else ""

    # brand signals (userinfo included: "facebook.com@evil.com" hides the brand in the @-trick)
    userinfo = p.netloc.rsplit("@", 1)[0] if "@" in (p.netloc or "") else ""
    haystack = (userinfo + host + path).lower()
    brand_mismatch = 0
    official_brand = _OFFICIAL.get(reg_domain)
    for brand in BRANDS:
        if brand in haystack and official_brand != brand:
            # brand word appears but this is not that brand's own domain
            if reg_domain not in BRANDS[brand]:
                brand_mismatch = 1
                break
    min_dist = 6
    for brand in BRANDS:
        d = levenshtein(second_level, brand)
        if d < min_dist:
            min_dist = d
            if d == 0:
                break
    if official_brand and second_level == official_brand:
        min_dist = 6  # the real brand domain itself is not a typosquat

    tld = labels[-1] if labels else ""
    try:
        port = p.port
    except ValueError:
        port = 8443  # unparsable port -> treat as suspicious non-standard
    scheme = (p.scheme or "http").lower()
    default_port = 443 if scheme == "https" else 80

    keyword_haystack = haystack
    keyword_count = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in keyword_haystack)

    digits = sum(c.isdigit() for c in url)
    return [
        float(min(len(url), 300)),                                  # url_length
        float(min(len(host), 80)),                                  # host_length
        float(min(len(path + query), 200)),                         # path_length
        float(len([s for s in path.split("/") if s])),              # path_depth
        float(max(0, len(labels) - 2)),                             # subdomain_count
        float(_is_ip_host(host, raw_host)),                         # has_ip_host
        1.0 if "@" in url.split("?", 1)[0] and "@" in (p.netloc or "") else (1.0 if "@" in url else 0.0),
        float(min((host + path).count("-"), 20)),                   # hyphen_count
        digits / max(len(url), 1),                                  # digit_ratio
        float(len(_PCT_RE.findall(url))),                           # percent_encoding_count
        1.0 if "xn--" in host else 0.0,                             # is_punycode
        1.0 if (port is not None and port != default_port) else 0.0,  # non_standard_port
        1.0 if tld in SUSPICIOUS_TLDS else 0.0,                     # suspicious_tld
        float(brand_mismatch),                                      # brand_mismatch
        float(min(min_dist, 6)),                                    # brand_edit_distance
        1.0 if reg_domain in URL_SHORTENERS or host in URL_SHORTENERS else 0.0,
        float(keyword_count),                                       # suspicious_keyword_count
        1.0 if scheme == "https" else 0.0,                          # uses_https
    ]


def empty_page_features() -> list[float]:
    """Page block for link-only checks (nothing visited). Real page signals unknown -> 0."""
    return [0.0] * 18


def full_vector(raw_url: str, page: dict | None = None) -> list[float]:
    """URL features + page features dict (keys = FEATURE_NAMES[18:]) -> 36-vector."""
    page = page or {}
    page_vec = []
    for name in FEATURE_NAMES[18:]:
        v = page.get(name, 0.0)
        try:
            page_vec.append(float(v))
        except (TypeError, ValueError):
            page_vec.append(0.0)
    return url_features(raw_url) + page_vec
