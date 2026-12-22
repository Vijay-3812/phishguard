# PhishGuard Architecture

**Key question (blueprint):** *How can we detect phishing in real time while keeping user data on the device?*

Answer: compute 36 numeric signals locally (18 from the URL, 18 from the live page), score them with a
gradient-boosted tree ensemble that ships inside the extension, and show the verdict + reasons before the
user submits anything. Detection makes **zero network calls**.

## Detection flow

```
┌─────────────────────────────┐        ┌──────────────────────────────┐
│ Content script (per tab)     │        │ Service worker (MV3)          │
│ content/contentscript.js     │        │ background/serviceworker.js   │
│                              │        │                               │
│ • extracts 18 page signals   │─ vec ─▶│ • extracts 18 URL signals     │
│ • MutationObserver rescan     │        │ • merges both => 36-vector    │
│ • rescan on password focus    │        │ • loads model.json (cached)   │
│ • pre-submit interstitial     │        │ • applies popular/trusted/RDAP│
│ • Shadow-DOM warning banner   │◀ verdict│ • badge + history + tab cache │
└─────────────────────────────┘        └──────────────┬───────────────┘
                                                      │
                     ┌────────────────────────────────▼───────────────────┐
                     │ shared/model.js — pure-JS tree traversal             │
                     │ raw = init + lr·Σ leaf(tree,x);  p = sigmoid(raw)   │
                     │ verdict bands: <40 Safe · 40–74 Suspicious · ≥75    │
                     │ Phishing (+ explainable reasons per feature)         │
                     └──────────────────────────────────────────────────────┘
```

Popup (`popup/`) reads the service worker's per-tab cached scan (or triggers a rescan), renders the gauge,
top reasons, trust/RDAP actions and recent history. The checker page (`checker/`) handles links/messages/QR
handed off from the popup, right-click menu, or selection menu.

## Components

| Component | File | Role |
|---|---|---|
| Feature spec (JS) | `extension/shared/features.js` | 36-feature extraction, brand map (35 brands), popular-domain list — the runtime source of truth |
| Inference + explanations | `extension/shared/model.js` | Tree traversal, verdicts, adjustments, reason rules, text analysis, RDAP client, optional ONNX path |
| Model weights | `extension/shared/model.json` | 220-tree ensemble exported from `ml/train.py` (~103 KB) |
| LightGBM ONNX export | `extension/shared/model.onnx` | Blueprint artefact for ONNX Runtime Web (see MODEL_CARD) |
| Content script | `extension/content/contentscript.js` | Page signals, banner, interstitial, rescans |
| Service worker | `extension/background/serviceworker.js` | Scoring orchestration, storage, menus, badges |
| Popup | `extension/popup/` | Per-tab verdict UI |
| Checker | `extension/checker/` | Link / message-text / QR (jsQR, vendored in `lib/`) |
| Options | `extension/options/` | Thresholds, toggles, trusted sites, model/privacy info |
| Training | `ml/feature_extractor.py`, `ml/generate_dataset.py`, `ml/train.py` | Python mirror of the spec, dataset builders, 3-model comparison, exports |

## Privacy contract

- **Detection:** 100% on-device. Only a 36-number vector ever crosses content-script → service-worker (same device).
- **Storage:** settings, trusted domains, last-100 scan history, RDAP cache — all in `chrome.storage.local`.
- **Network:** exactly one optional feature: RDAP domain-age lookup (`rdap.org`). Off by default; user-triggered
  or suspicious-pages-only; sends only the registrable domain; disclosed in UI copy before enabling.
- **QR/text/link checkers:** no visit, no upload. QR decoding is local (jsQR). Camera (checker page only) is local.

## Dynamic-page defences (blueprint: "pages change after load")

1. **MutationObserver** (toggleable) — watches for added `form`/`input` nodes, debounced rescan.
2. **Sensitive-focus rescan** — focusing a password/card field rescans immediately.
3. **Submit-time check** — on a phishing verdict, submitting a sensitive form is intercepted and a
   "Go back safely / proceed anyway" interstitial is shown (Shadow DOM, page CSS cannot hide it).

## False-positive handling

A trusted or popular domain **lowers** the score (−30 / −12 pts); it never skips scanning, because legitimate
sites are compromised too. Thresholds are configurable and were validated on held-out data (see MODEL_CARD).

## Limitations → mitigations (blueprint table, as implemented)

| Limitation | Mitigation in this build | Remaining risk |
|---|---|---|
| Domain age unknown | Opt-in RDAP for suspicious pages; <30-day domains +10 pts | Some domains return no date |
| Web-only coverage | Right-click link check, SMS/email paste box, on-device QR | Voice scams uncovered; unvisited links are URL-only |
| Sophisticated attacks | Favicon/logo/title brand matching vs. real domain | Novel kits can pass |
| Pages change after load | MutationObserver + focus/submit rescans | Disguised forms may be missed |
| False positives | Popular list, Trust button, tuned bands | Errors remain possible |
| Outdated model | `ml/train.py` retrain → new `model.json` via extension update | New campaigns between updates |
| One browser | Standard WebExtension APIs (MV3 SW, storage, menus) | Edge/Firefox need per-browser QA |

## Browser porting path

The code uses `chrome.*` namespaced APIs with a classic-script service worker (`importScripts`), which maps
1:1 to Edge (Chromium MV3) with no changes. Firefox needs: `browser.*` promise APIs (mostly compatible),
MV3 background-service-worker support checks, and a manifest pass (`browser_specific_settings.gecko`).
Treat each port as its own test cycle — see `docs/INSTALL.md`.
