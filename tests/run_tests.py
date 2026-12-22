#!/usr/bin/env python3
"""PhishGuard test suite (no pytest required):  python3 tests/run_tests.py

Checks:
  1. Python feature extractor == JavaScript feature extractor (parity fixtures)
  2. JS probability == Python traversal of the shipped model.json
  3. Manifest V3 sanity + every referenced file exists
  4. Model artifact integrity (36 features in order, trees present, size sane)
  5. End-to-end verdict sanity on hand-checked examples (via Node)
  6. Dataset hygiene: domain-disjoint splits, no leaked domains across splits
  7. No remote scripts in extension pages (MV3 CSP-friendly, offline-capable)
"""
from __future__ import annotations

import json
import math
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "ml"))
FAILURES = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ((" — " + detail) if detail and not cond else ""))
    if not cond:
        FAILURES.append(name)


def traversal_probability(model, vec):
    raw = model["init_log_odds"]
    for tree in model["trees"]:
        node = 0
        while tree["children_left"][node] != -1:
            node = tree["children_left"][node] if vec[tree["feature"][node]] <= tree["threshold"][node] \
                else tree["children_right"][node]
        raw += model["learning_rate"] * tree["value"][node]
    return 1 / (1 + math.exp(-raw))


def main():
    from feature_extractor import FEATURE_NAMES, full_vector

    # 1+2 parity -------------------------------------------------------------
    fixtures = json.loads((ROOT / "tests/fixtures.json").read_text())
    model = json.loads((ROOT / "extension/shared/model.json").read_text())
    if shutil.which("node"):
        out = subprocess.run(["node", str(ROOT / "tests/parity_node.js")],
                             capture_output=True, text=True, timeout=60)
        check("node parity script runs", out.returncode == 0, out.stderr[-400:])
        js_rows = [json.loads(l) for l in out.stdout.splitlines() if l.strip()]
        check("parity fixture count", len(js_rows) == len(fixtures))
        vec_ok = prob_ok = True
        for fx, jr in zip(fixtures, js_rows):
            py_vec = [round(x, 4) for x in full_vector(fx["url"], fx.get("page"))]
            js_vec = [round(x, 4) for x in jr["vec"]]
            vec_ok &= py_vec == js_vec
            py_prob = round(traversal_probability(model, full_vector(fx["url"], fx.get("page"))), 4)
            prob_ok &= abs(py_prob - jr["prob"]) < 1e-9
        check("feature parity Python == JS (36 features)", vec_ok)
        check("probability parity JS == model.json traversal", prob_ok)
    else:
        print("SKIP node parity (node not found)")

    # 3 manifest -------------------------------------------------------------
    manifest = json.loads((ROOT / "extension/manifest.json").read_text())
    check("manifest_version is 3", manifest["manifest_version"] == 3)
    check("background is a service worker", "service_worker" in manifest["background"])
    referenced = [
        manifest["background"]["service_worker"], manifest["action"]["default_popup"],
        manifest["options_page"], "shared/features.js", "shared/model.js",
        "shared/model.json", "content/contentscript.js", "popup/popup.js",
        "options/options.js", "checker/checker.html", "checker/checker.js", "lib/jsQR.js",
        "content/banner.js", "demo/motion.html", "demo/motion.css", "demo/motion.js",
        "assets/logo.svg", "assets/fonts/fonts.css", "icons/logo.svg",
    ]
    missing = [r for r in referenced
               if not (ROOT / r).exists() if r.startswith(("demo/", "assets/"))] + \
              [r for r in referenced
               if not r.startswith(("demo/", "assets/")) and not (ROOT / "extension" / r).exists()]
    check("all referenced extension files exist", not missing, ", ".join(missing))
    check("content script loads before contentscript.js",
          manifest["content_scripts"][0]["js"][0].endswith("features.js"))
    js_order = manifest["content_scripts"][0]["js"]
    check("banner.js loads before contentscript.js",
          js_order.index("content/banner.js") < js_order.index("content/contentscript.js"))
    # motion system presence
    popup_css = (ROOT / "extension/popup/popup.css").read_text()
    banner_js = (ROOT / "extension/content/banner.js").read_text()
    check("popup motion tokens + reduced-motion support",
          "--dur-gauge:700ms" in popup_css and "prefers-reduced-motion" in popup_css)
    check("banner slides down with Leave site action",
          "pg-slide-down" in banner_js and "Leave site" in banner_js and "attachShadow" in banner_js)

    # 4 model artifact ---------------------------------------------------------
    check("model feature order == spec", model["features"] == FEATURE_NAMES)
    check("36 features declared", len(model["features"]) == 36)
    check("trees present", len(model["trees"]) > 50, str(len(model["trees"])))
    size_kb = (ROOT / "extension/shared/model.json").stat().st_size / 1024
    check("model.json shippable size (< 500 KB)", size_kb < 500, f"{size_kb:.0f} KB")

    # 5 verdict sanity (python traversal on fixtures) -------------------------
    def verdict(url, page=None):
        p = traversal_probability(model, full_vector(url, page))
        return "phishing" if p >= 0.75 else "suspicious" if p >= 0.40 else "safe", p
    v, _ = verdict("https://www.google.com/accounts/login")
    check("google login -> safe", v == "safe", v)
    v, _ = verdict("https://paypal-secure-verify.xyz/login.php")
    check("paypal look-alike -> phishing", v == "phishing", v)
    v, _ = verdict("https://www.facebook.com@login.evil-example.com/signin")
    check("@ trick -> phishing", v == "phishing", v)
    v, _ = verdict("http://192.168.0.15:8080/chase/login")
    check("IP-host bank -> phishing", v == "phishing", v)
    v, _ = verdict("https://www.icicibank.com/personal-banking/login",
                   {"has_password_field": 1, "has_login_form": 1, "form_count": 1})
    check("real bank login page -> safe", v == "safe", v)

    # 6 dataset hygiene ---------------------------------------------------------
    import csv as _csv
    ds = ROOT / "ml/data/dataset.csv"
    if ds.exists():
        rows = list(_csv.DictReader(open(ds)))
        # Shortener platforms are shared infrastructure: uniqueness is per code, not per domain.
        PLATFORMS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "rb.gy",
                     "cutt.ly", "is.gd", "buff.ly", "tiny.cc", "rebrand.ly"}
        by_split = {}
        for r in rows:
            if r["domain"] in PLATFORMS:
                continue
            if all(seg.isdigit() for seg in r["domain"].split(".") if seg):
                continue  # registrable() of a raw IP host — uniqueness is per full address
            by_split.setdefault(r["split"], set()).add(r["domain"])
        splits = [by_split[s] for s in by_split if s != "future_test"]
        overlap = any(a & b for i, a in enumerate(splits) for b in splits[i + 1:])
        check("dataset splits are domain-disjoint", not overlap)
        check("dataset has train/val/test", all(s in by_split for s in ("train", "validation", "test")))
    else:
        print("SKIP dataset checks (no dataset.csv; run ml/train.py)")

    # brand assets (Stage 1)
    import struct as _struct
    for sz in (16, 32, 48, 128):
        png = ROOT / f"extension/icons/icon-{sz}.png"
        dims = _struct.unpack(">II", png.read_bytes()[16:24]) if png.exists() else (0, 0)
        check(f"extension icon-{sz}.png is {sz}x{sz}", dims == (sz, sz), str(dims))
    _fonts = (ROOT / "assets/fonts/fonts.css").read_text()
    check("bundled fonts: Unbounded + Atkinson + Martian Mono, no remote urls",
          all(n in _fonts for n in ("Unbounded", "Atkinson Hyperlegible", "Martian Mono"))
          and "https://" not in _fonts)

    # 7 no remote code in extension pages --------------------------------------
    remote = []
    for html in (ROOT / "extension").rglob("*.html"):
        text = html.read_text()
        if 'src="http' in text or "src='http" in text:
            remote.append(str(html.relative_to(ROOT)))
    check("no remote scripts in extension HTML", not remote, ", ".join(remote))

    print()
    if FAILURES:
        print(f"{len(FAILURES)} FAILURE(S): {FAILURES}")
        return 1
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
