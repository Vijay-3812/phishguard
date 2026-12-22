"""
Dataset generation for PhishGuard.

Sources (real-world usage, see docs/ARCHITECTURE.md):
  * Phishing URLs  : PhishTank (verify.php) and OpenPhish community feed
  * Legitimate URLs: Tranco top-domains list, including real login/payment paths

load_real_csvs() ingests those files when present in ml/data/. When they are
absent (e.g. an offline hackathon laptop), this script synthesises a fully
labelled benchmark *from the feature specification itself*: legitimate pages
built from a curated popular-domain list, and phishing pages built by applying
the documented attack patterns (typosquatting, IP hosts, '@' tricks, punycode,
suspicious TLDs, external form posts, hidden iframes, brand/title mismatch...).
The synthetic set is clearly labelled as such in every report — it validates
the pipeline end-to-end but is NOT a claim of real-world accuracy.

Domain-disjoint rule (blueprint): every registrable domain is assigned to
exactly one of train/validation/test *before* samples are generated, so the
model can never memorise a test domain seen in training.
"""
from __future__ import annotations

import csv
import random
import string
from pathlib import Path

from feature_extractor import BRANDS, FEATURE_NAMES, full_vector, registrable_domain

DATA_DIR = Path(__file__).resolve().parent / "data"

# Curated popular domains (Tranco-style top list subset). Real login/payment
# paths are included — not only homepages — per the blueprint.
LEGIT_SEEDS = [
    ("google.com", ["/", "/accounts/login", "/mail/u/0/", "/drive/my-drive"]),
    ("youtube.com", ["/", "/account", "/premium"]),
    ("facebook.com", ["/", "/login", "/checkpoint"]),
    ("instagram.com", ["/", "/accounts/login/"]),
    ("twitter.com", ["/", "/login"]),
    ("x.com", ["/", "/i/flow/login"]),
    ("linkedin.com", ["/", "/login", "/checkpoint"]),
    ("amazon.com", ["/", "/ap/signin", "/gp/cart/view.html", "/checkout"]),
    ("amazon.in", ["/", "/ap/signin", "/gp/your-account/order-history"]),
    ("ebay.com", ["/", "/signin", "/checkout"]),
    ("walmart.com", ["/", "/account/login", "/checkout"]),
    ("netflix.com", ["/", "/login", "/signup"]),
    ("github.com", ["/", "/login", "/signup"]),
    ("microsoft.com", ["/", "/login", "/account"]),
    ("live.com", ["/", "/login.srf"]),
    ("apple.com", ["/", "/shop/go/home", "/icloud"]),
    ("icloud.com", ["/", "/signin"]),
    ("paypal.com", ["/", "/signin", "/checkoutnow"]),
    ("chase.com", ["/", "/", "/personal/mobile-online-banking"]),
    ("wellsfargo.com", ["/", "/online-banking/"]),
    ("citi.com", ["/", "/login"]),
    ("hsbc.com", ["/", "/online/", "/login"]),
    ("visa.com", ["/", "/products"]),
    ("mastercard.com", ["/", "/en-us.html"]),
    ("icicibank.com", ["/", "/personal-banking/accounts", "/login"]),
    ("hdfcbank.com", ["/", "/personal/png/", "/hdfc-bank-login"]),
    ("sbi.co.in", ["/", "/web/guest/home"]),
    ("axisbank.com", ["/", "/online-login", "/personal"]),
    ("kotak.com", ["/", "/personal-banking.html"]),
    ("dropbox.com", ["/", "/login", "/signup"]),
    ("whatsapp.com", ["/", "/"]),
    ("telegram.org", ["/", "/faq"]),
    ("binance.com", ["/", "/en/login", "/en/my/wallet/account"]),
    ("coinbase.com", ["/", "/signin", "/prices"]),
    ("yahoo.com", ["/", "/login", "/mail/"]),
    ("bbc.com", ["/", "/news", "/sport"]),
    ("bbc.co.uk", ["/", "/news"]),
    ("wikipedia.org", ["/", "/wiki/Main_Page", "/w/index.php?title=Special:UserLogin"]),
    ("reddit.com", ["/", "/login"]),
    ("zoom.us", ["/", "/signin", "/join"]),
    ("spotify.com", ["/", "/login", "/account/overview/"]),
    ("booking.com", ["/", "/index.en-gb.html", "/login.html"]),
    ("airbnb.com", ["/", "/login", "/hosting"]),
    ("flipkart.com", ["/", "/account/login", "/checkout"]),
    ("myntra.com", ["/", "/login", "/checkout"]),
    ("zomato.com", ["/", "/login"]),
    ("swiggy.com", ["/", "/login"]),
    ("irctc.co.in", ["/eticketing/userSignUp", "/eticketing/loginHome"]),
    ("uidai.gov.in", ["/en/", "/my-aadhaar.html"]),
    ("forge.example-bank.com", []),  # placeholder removed below
]
LEGIT_SEEDS = [(d, ps) for d, ps in LEGIT_SEEDS if ps]
# Extra ordinary small-business / blog / shop domains (legit, unbranded)
EXTRA_LEGIT = [
    "examplebakery.com", "greenvalleyorganics.in", "metrofitnessstudio.com",
    "littlebookshop.co.in", "apexplumbingservices.com", "brightpathlifeinsurance.com",
    "harmonyhomesrealty.com", "tastytrailsfoodblog.com", "skylinetcabs.com",
    "petalsoftygranules.com", "orbitconsultancy.in", "freshharvestsupermarket.com",
]

SUSPICIOUS_TLDS = ["xyz", "top", "click", "online", "site", "icu", "live", "club", "fun", "work"]
SHORTENERS = ["bit.ly", "tinyurl.com", "rb.gy", "cutt.ly", "is.gd"]


def _page(rng: random.Random, kind: str, url: str) -> dict:
    """Plausible page-signal dict for a generated sample."""
    p = {n: 0.0 for n in FEATURE_NAMES[18:]}
    scheme_https = url.startswith("https://")
    p["is_http_page"] = 0.0 if scheme_https else 1.0
    if kind == "legit_home":
        p.update(form_count=float(rng.choice([0, 1, 1, 2])),
                 external_link_ratio=rng.uniform(0.05, 0.45),
                 external_resource_ratio=rng.uniform(0.05, 0.5),
                 empty_link_ratio=rng.uniform(0, 0.08),
                 hidden_input_count=float(rng.choice([0, 0, 1, 2])),
                 iframe_count=float(rng.choice([0, 0, 1])))
    elif kind == "legit_login":
        p.update(has_password_field=1.0, password_field_count=1.0, has_login_form=1.0,
                 form_count=1.0, insecure_form_action=0.0, form_posts_external_ratio=0.0,
                 combo_risk_flag=0.0,
                 external_link_ratio=rng.uniform(0.02, 0.3),
                 external_resource_ratio=rng.uniform(0.05, 0.4),
                 empty_link_ratio=rng.uniform(0, 0.05),
                 hidden_input_count=float(rng.choice([0, 1, 2])))
        if rng.random() < 0.20:  # hard legit: messy small-site login page (false-positive risk)
            p.update(external_resource_ratio=rng.uniform(0.55, 0.9),
                     external_link_ratio=rng.uniform(0.4, 0.7),
                     empty_link_ratio=rng.uniform(0.1, 0.3),
                     hidden_input_count=float(rng.choice([4, 5, 6])),
                     iframe_count=1.0)
    elif kind == "legit_pay":
        p.update(has_card_field=1.0, has_password_field=float(rng.random() < 0.3),
                 form_count=1.0, form_posts_external_ratio=0.0, insecure_form_action=0.0,
                 external_link_ratio=rng.uniform(0.02, 0.3),
                 external_resource_ratio=rng.uniform(0.1, 0.5),
                 hidden_input_count=float(rng.choice([1, 2, 3])),
                 iframe_count=float(rng.choice([0, 1, 1])))  # payment iframes are legit
    elif kind == "phish":
        p.update(
            has_password_field=float(rng.random() < 0.85),
            password_field_count=float(rng.choice([1, 1, 2])),
            has_card_field=float(rng.random() < 0.35),
        )
        p["has_login_form"] = 1.0 if p["has_password_field"] else float(rng.random() < 0.4)
        p["form_count"] = float(rng.choice([1, 1, 2, 3]))
        p["form_posts_external_ratio"] = rng.choice([0.0, 0.5, 1.0, 1.0])
        p["insecure_form_action"] = float(rng.random() < 0.45)
        p["iframe_count"] = float(rng.choice([0, 1, 2]))
        p["has_hidden_iframe"] = float(rng.random() < 0.4)
        p["brand_mismatch_page"] = float(rng.random() < 0.65)
        p["external_link_ratio"] = rng.uniform(0.3, 0.9)
        p["external_resource_ratio"] = rng.uniform(0.4, 0.95)
        p["empty_link_ratio"] = rng.uniform(0.1, 0.55)
        p["hidden_input_count"] = float(rng.choice([3, 5, 8, 12]))
        p["blocks_context_menu"] = float(rng.random() < 0.25)
        p["favicon_mismatch"] = float(rng.random() < 0.5)
        sensitive = p["has_password_field"] or p["has_card_field"]
        p["combo_risk_flag"] = 1.0 if (sensitive and (p["form_posts_external_ratio"] > 0
                                                      or p["insecure_form_action"])) else 0.0
        if rng.random() < 0.35:  # sophisticated phish: page mimics a legit login page
            p.update(form_posts_external_ratio=0.0, insecure_form_action=0.0,
                     combo_risk_flag=0.0, has_hidden_iframe=0.0,
                     hidden_input_count=float(rng.choice([0, 1, 2])),
                     external_resource_ratio=rng.uniform(0.1, 0.45),
                     empty_link_ratio=rng.uniform(0, 0.1),
                     blocks_context_menu=0.0, favicon_mismatch=0.0)
    return p


def _typosquat(rng: random.Random, brand: str) -> str:
    op = rng.choice(["swap", "drop", "double", "replace", "hyphen", "suffix"])
    if op == "swap" and len(brand) > 3:
        i = rng.randrange(len(brand) - 1)
        return brand[:i] + brand[i + 1] + brand[i] + brand[i + 2:]
    if op == "drop" and len(brand) > 3:
        i = rng.randrange(len(brand))
        return brand[:i] + brand[i + 1:]
    if op == "double":
        i = rng.randrange(len(brand))
        return brand[:i] + brand[i] + brand[i:]
    if op == "replace":
        i = rng.randrange(len(brand))
        return brand[:i] + rng.choice("aeiostuyn") + brand[i + 1:]
    if op == "hyphen":
        return brand + "-" + rng.choice(["secure", "login", "online", "verify", "bank"])
    return brand + rng.choice(["s", "x", "l", "official", "support", "secure"])


def _slotword(n: int) -> str:
    """Alphabetic suffix for a uniqueness slot.

    Deliberately NOT digits: numeric suffixes would leak the label through
    digit_ratio (phishing hosts full of digits, legit hosts clean), teaching
    the model a generator artefact instead of a phishing signal.
    """
    letters, n = "", max(n, 1)
    while n:
        n, r = divmod(n - 1, 26)
        letters = chr(97 + r) + letters
    return letters


def _phish_url(rng: random.Random, brand: str, slot: int) -> tuple[str, str]:
    """Return (url, template). `slot` varies hosts so domains stay unique per split."""
    sfx = rng.choice(["", "", "-secure", "-login", "-online", "-verify", "secure", "login"])
    tld = rng.choice(["com", "com", "net", "org", "in"] + SUSPICIOUS_TLDS)
    style = rng.choices(
        ["typosquat", "brand_host", "ip_host", "at_trick", "shortener",
         "punycode", "port_subdomain", "path_brand", "pct_encoded", "clean_typosquat"],
        weights=[24, 20, 11, 7, 7, 5, 7, 5, 4, 10])[0]
    path_kw = rng.choice(["login", "login.php", "signin", "verify/account",
                          "secure/login", "update-password", "banking/login",
                          "webscr", "auth/verify", "account/login"])
    if style == "typosquat":
        host = f"{_typosquat(rng, brand)}{_slotword(slot)}mail.{rng.choice(['com','net','org',tld])}" \
            if rng.random() < 0.25 else f"{_typosquat(rng, brand)}.{tld}"
        return f"https://{host}/{path_kw}", style
    if style == "brand_host":
        host = f"{brand}{sfx}-{_slotword(slot)}.{tld}" if rng.random() < .5 else f"{brand}-secure{_slotword(slot)}.{tld}"
        return f"https://{host}/{path_kw}", style
    if style == "ip_host":
        ip = ".".join(str(rng.randint(11, 223)) for _ in range(4))
        port = rng.choice(["", "", ":8080", ":8443", ":81"])
        return f"http://{ip}{port}/{brand}/{path_kw}", style
    if style == "at_trick":
        return f"https://{brand}.com@{brand}-verify{_slotword(slot)}.com/{path_kw}", style
    if style == "shortener":
        code = "".join(rng.choices(string.ascii_letters + string.digits, k=7))
        return f"https://{rng.choice(SHORTENERS)}/{code}", "shortener"
    if style == "punycode":
        # realistic homograph: punycode label does NOT contain the ASCII brand
        return f"https://xn--{_typosquat(rng, brand)}{_slotword(slot)}.com/{path_kw}", style
    if style == "port_subdomain":
        sub = rng.choice(["secure", "login", "verify", "account", "signin"])
        return f"https://{sub}.{brand}{_slotword(slot)}mail.{tld}:8443/{path_kw}", style
    if style == "path_brand":
        host = f"customer-support{_slotword(slot)}.{tld}"
        return f"https://{host}/{brand}/{path_kw}", style
    if style == "clean_typosquat":
        # sophisticated: .com, https, tiny path, no keywords — URL differs from brand by 1 edit
        return f"https://{_typosquat(rng, brand)}{_slotword(slot)}.com/", style
    # pct_encoded
    return f"https://{brand}{_slotword(slot)}secure.{tld}/%6c%6f%67%69%6e/{path_kw}", style


def assign_splits(rng: random.Random) -> dict[str, str]:
    """Domain -> split map. Each registrable domain in exactly one split."""
    domains = {d for d, _ in LEGIT_SEEDS} | set(EXTRA_LEGIT)
    # synthetic phishing domains are plentiful: register unique hosts per split
    mapping = {}
    shuffled = sorted(domains)
    rng.shuffle(shuffled)
    n = len(shuffled)
    for i, d in enumerate(shuffled):
        mapping[d] = "train" if i < int(n * 0.6) else ("validation" if i < int(n * 0.8) else "test")
    return mapping


def generate(seed: int = 42) -> list[dict]:
    rng = random.Random(seed)
    mapping = assign_splits(rng)
    split_domains = {"train": [], "validation": [], "test": []}
    for d, s in mapping.items():
        if s in split_domains:
            split_domains[s].append(d)
    rows: list[dict] = []

    def emit(url: str, label: int, kind: str, split: str, source: str = "synthetic-v1"):
        # 25% URL-only rows: teaches the model to judge links/messages without a visit
        page = {} if rng.random() < 0.25 else _page(rng, kind, url)
        vec = full_vector(url, page)
        row = {"url": url, "label": label, "domain": registrable_domain(
            url.split("://", 1)[-1].split("/")[0].split(":")[0].split("@")[-1]),
            "split": split, "kind": kind, "source": source}
        row.update(dict(zip(FEATURE_NAMES, vec)))
        rows.append(row)

    brand_paths = dict(LEGIT_SEEDS)
    # 1) Legitimate samples from split-assigned domains
    quotas = {"train": 1500, "validation": 400, "test": 500}
    for split, quota in quotas.items():
        made = 0
        guard = 0
        while made < quota and guard < quota * 30:
            guard += 1
            dom = rng.choice(split_domains[split])
            paths = brand_paths.get(dom) or ["/", "/login", "/contact", "/about",
                                             "/products/item", "/account/signin"]
            path = rng.choice(paths)
            kind = ("legit_login" if any(k in path for k in ("login", "signin", "SignUp", "auth"))
                    else "legit_pay" if any(k in path for k in ("checkout", "payment", "pay"))
                    else "legit_home")
            scheme = "https://" if rng.random() < 0.92 else "http://"
            sub = rng.choice(["", "", "www.", "www.", "m.", "accounts.", "login."])
            q = rng.choice(["", "", "?ref=home&utm_source=nav"])
            if rng.random() < 0.04:  # legit shortened share-links (t.co/bit.ly used legitimately)
                code = "".join(rng.choices(string.ascii_letters + string.digits, k=7))
                emit(f"https://{rng.choice(SHORTENERS)}/{code}", 0, "legit_home", split)
                made += 1
                continue
            if rng.random() < 0.12:  # hard legit URL: http small site, deep keyword-rich path
                pool = [d for d in EXTRA_LEGIT if mapping.get(d) == split] or split_domains[split]
                dom_h = rng.choice(pool)
                emit(f"http://{dom_h}/account/security/login-help/update-profile-password-reset"
                     f"?returnUrl=%2Fdashboard%2Fsettings%2Fprofile%2Fsecurity", 0,
                     "legit_login", split)
                made += 1
                continue
            if rng.random() < 0.05:  # legit mess: own domain, phish-like page signals (FP risk)
                emit(f"{scheme}{sub}{dom}{path}{q}", 0, "phish", split)
                made += 1
                continue
            emit(f"{scheme}{sub}{dom}{path}{q}", 0, kind, split)
            made += 1
        # 2) Phishing samples — unique domains per split (slot suffix per split avoids leakage)
        made, guard, slot = 0, 0, 0
        slot_base = {"train": 0, "validation": 5000, "test": 9000}[split]
        while made < quota and guard < quota * 30:
            guard += 1
            slot += 1
            brand = rng.choice(list(BRANDS.keys()))
            if rng.random() < 0.05:  # compromised legit domain: clean URL, phish page
                emit(f"https://{rng.choice(split_domains[split])}/login", 1, "phish", split)
                made += 1
                continue
            url, template = _phish_url(rng, brand, slot_base + slot)
            emit(url, 1, "phish", split)
            made += 1

    # future-dated holdout (time-split proxy): freshly templated after training window
    for i in range(400):
        url, _ = _phish_url(rng, rng.choice(list(BRANDS.keys())), 20000 + i)
        emit(url, 1, "phish", "future_test")
    for i in range(400):
        dom = rng.choice(split_domains["test"])
        emit(f"https://{dom}/login?next=/home", 0, "legit_login", "future_test")

    # Enforce domain-disjointness strictly: a non-platform domain may appear in
    # only one split. Shortener platforms (bit.ly, t.co...) and raw IPs are
    # shared infrastructure -- uniqueness there is per short-code / per address,
    # not per registrable domain -- so they are exempt by design.
    order = {"train": 0, "validation": 1, "test": 2, "future_test": 3}
    seen: dict[str, int] = {}
    kept = []
    for r in sorted(rows, key=lambda r: order.get(r["split"], 9)):
        dom = r["domain"]
        host = r["url"].split("://", 1)[-1].split("/")[0].split("@")[-1].split(":")[0]
        is_ip = all(seg.isdigit() for seg in host.split(".") if seg)
        if dom not in SHORTENERS and not is_ip:
            if dom in seen and seen[dom] != order.get(r["split"], 9):
                continue  # cross-split collision -> drop from the later split
            seen.setdefault(dom, order.get(r["split"], 9))
        kept.append(r)
    return kept


def load_real_csvs(data_dir: Path = DATA_DIR) -> list[dict] | None:
    """Ingest PhishTank/OpenPhish (phish) + Tranco (legit) files if present.

    Expected files (any subset): phishtank.csv (url column), openphish.txt
    (one URL per line), tranco.csv (rank,domain). Returns rows with the same
    schema as generate(), domain-disjoint splits assigned here, or None.
    """
    phish_file, openphish_file, tranco_file = (data_dir / "phishtank.csv",
                                                data_dir / "openphish.txt",
                                                data_dir / "tranco.csv")
    if not (phish_file.exists() or openphish_file.exists()):
        return None
    rng = random.Random(7)
    phish_urls: list[str] = []
    if openphish_file.exists():
        phish_urls += [ln.strip() for ln in openphish_file.read_text().splitlines() if ln.strip()]
    if phish_file.exists():
        with open(phish_file, newline="", encoding="utf-8", errors="ignore") as fh:
            for rec in csv.DictReader(fh):
                u = rec.get("url") or rec.get("URL") or ""
                if u:
                    phish_urls.append(u.strip())
    legit_domains: list[str] = []
    if tranco_file.exists():
        with open(tranco_file, newline="", encoding="utf-8", errors="ignore") as fh:
            for rec in csv.reader(fh):
                if len(rec) >= 2 and rec[0].isdigit():
                    legit_domains.append(rec[1].strip())
    # dedupe + domain-disjoint assignment
    seen_domains = list({registrable_domain(u.split("://")[-1].split("/")[0].split("@")[-1].split(":")[0])
                         for u in phish_urls} | set(legit_domains))
    rng.shuffle(seen_domains)
    assign = {d: ("train" if i < len(seen_domains) * .6 else
                  "validation" if i < len(seen_domains) * .8 else "test")
              for i, d in enumerate(seen_domains)}
    rows = []
    seen_urls = set()
    for u in phish_urls:
        if u in seen_urls:
            continue
        seen_urls.add(u)
        dom = registrable_domain(u.split("://")[-1].split("/")[0].split("@")[-1].split(":")[0])
        vec = full_vector(u)  # URL-only: page signals unknown for feed data
        row = {"url": u, "label": 1, "domain": dom, "split": assign.get(dom, "train"),
               "kind": "phish_url_only", "source": "real-feed"}
        row.update(dict(zip(FEATURE_NAMES, vec)))
        rows.append(row)
    for d in legit_domains:
        for path in ["/", "/login"]:
            u = f"https://{d}{path}"
            if u in seen_urls:
                continue
            seen_urls.add(u)
            vec = full_vector(u)
            row = {"url": u, "label": 0, "domain": d, "split": assign.get(d, "train"),
                   "kind": "legit_url_only", "source": "real-feed"}
            row.update(dict(zip(FEATURE_NAMES, vec)))
            rows.append(row)
    return rows or None


def save_csv(rows: list[dict], path: Path = DATA_DIR / "dataset.csv") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    fields = ["url", "label", "domain", "split", "kind", "source"] + FEATURE_NAMES
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in fields})
    return path


if __name__ == "__main__":
    real = load_real_csvs()
    rows = real if real else generate()
    out = save_csv(rows)
    from collections import Counter
    print(f"wrote {len(rows)} rows -> {out}")
    print("by split/label:", Counter((r['split'], r['label']) for r in rows))
    print("source:", "REAL FEEDS" if real else "SYNTHETIC benchmark (see module docstring)")
