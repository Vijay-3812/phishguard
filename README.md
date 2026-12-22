<p align="center">
  <img src="assets/hero-banner.svg" width="100%" alt="Animated PhishGuard banner: a fishing hook drops onto the cerulean PhishGuard shield, the shield catches it, and the PhishGuard wordmark is revealed with the tagline Catch the hook first.">
</p>

**A Manifest V3 Chrome extension that scores 36 URL and page signals with a local machine-learning model and warns you before you submit a password or card — with no browsing data ever uploaded.**

[![License: MIT](https://img.shields.io/badge/License-MIT-1CA9E0)](LICENSE)
[![Chrome](https://img.shields.io/badge/Chrome-Manifest%20V3-FF2E88)](extension/manifest.json)
[![CI](https://img.shields.io/github/actions/workflow/status/Vijay-3812/phishguard/ci.yml)](.github/workflows/ci.yml)
[![Detection](https://img.shields.io/badge/detection-100%25%20on--device-1CA9E0)](#privacy)

## Demo

![Animated demonstration of the PhishGuard popup moving through the Safe, Suspicious and Likely Phishing states, including the Trust button changing to Trusted and a rescan](assets/demo.gif)

The three popup states, captured from the motion demo (`/demo/motion.html` on the local demo server):

<p>
  <img src="assets/screenshots/safe.png" width="280" alt="PhishGuard popup showing a Safe verdict: 12 percent risk on icicibank.com, with the reasons that the password field is on the bank's own domain and no hidden iframes or off-domain form posts were found.">
  <img src="assets/screenshots/suspicious.png" width="280" alt="PhishGuard popup showing a Suspicious verdict: 58 percent risk on bit.ly, with reasons that a shortened link hides the destination and the address is stuffed with login wording.">
  <img src="assets/screenshots/phishing.png" width="280" alt="PhishGuard popup showing a Likely Phishing verdict: 92 percent risk on paypal-secure-verify.xyz, warning not to enter passwords or payment details, with reasons including a borrowed brand name and a password form that sends data to another domain.">
</p>

To run the interactive demo yourself, see [Install](#install) below.

## Problem

Phishing pages borrow a trusted brand's name, logo and login form, but put them on an address the brand does not own. The page looks correct; only the domain tells the truth, and most people cannot spot a lookalike domain under time pressure. Browser blocklists help after a page is reported, which is always later than the first victims.

PhishGuard takes the opposite approach: it reads the address and the page's own signals on the device, scores them with a local model, and shows a plain-language verdict with reasons *before* credentials are submitted — without sending the page anywhere.

## Features

- **36 signals, 18 URL + 18 page.** URL signals cover lookalike domains, `@` tricks, IP hosts, punycode, suspicious endings, shorteners, ports and encoding. Page signals cover password/card fields, off-domain form posts, hidden fields and iframes, and brand mismatches between the title, logo and favicon and the domain actually serving the page. Full definitions: [`docs/FEATURE_SPEC.md`](docs/FEATURE_SPEC.md).
- **Local model, explained verdicts.** A 220-tree gradient-boosted ensemble scores each page 0–100%. The popup shows the score, an icon-plus-words verdict (Safe / Suspicious / Likely Phishing) and the top reasons in plain language. Bands: Safe under 40%, Suspicious 40–74%, Likely Phishing 75% or more.
- **Warnings before submission.** Risky pages get a slide-down warning banner. On likely-phishing pages, submitting a password or card form is intercepted with a "go back safely" interstitial instead.
- **Pages that change after loading.** A MutationObserver (respecting the setting), password/card-field focus, and form submission all trigger rescans, so late-injected forms are caught.
- **Off-browser scams.** Right-click any link to check it without visiting. The checker page analyses pasted SMS/email text and decodes QR images on-device (vendored jsQR).
- **Care with false positives.** Popular domains are lowered by 12 points and user-trusted domains by 30 — never skipped, always still scanned. URL-only checks for shorteners and bare-IP hosts carry minimum-risk floors so the verdict never reads "Safe" on those alone.
- **Settings that stay local.** Thresholds, trusted sites, scan history and privacy toggles live in `chrome.storage.local`. See [Privacy](#privacy) for the one opt-in exception.

## How it works

<img src="assets/pipeline.svg" width="100%" alt="Pipeline diagram: the URL and page feed 36 features into a local model, which returns a Safe, Suspicious or Likely Phishing verdict with reasons, entirely on the device.">

```mermaid
flowchart LR
  A["Page<br/>18 page signals"] --> C["36-feature vector"]
  B["URL<br/>18 URL signals"] --> C
  C --> D["Local model<br/>220-tree gradient boosting"]
  D --> E{"Risk score"}
  E -->|"below 40%"| F["Safe"]
  E -->|"40 to 74%"| G["Suspicious"]
  E -->|"75% or more"| H["Likely Phishing"]
  F --> I["Popup and toolbar badge"]
  G --> J["Popup, badge and warning banner"]
  H --> K["Warning banner<br/>pre-submit interstitial"]
```

The content script reads the page signals; the service worker adds the URL signals, applies the popular/trusted/domain-age adjustments, and runs the model. The shipped model is pure-JavaScript tree traversal over `extension/shared/model.json` (~103 KB), probability-identical to the Python training code and locked in place by parity tests. A LightGBM ONNX export (`extension/shared/model.onnx`) is included for ONNX Runtime parity. Details: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

| Verdict | Score | What the user sees |
|---|---|---|
| Safe | under 40% | Cerulean shield + check, score, reasons |
| Suspicious | 40–74% | Amber shield + `!`, score, reasons, warning banner |
| Likely Phishing | 75% or more | Rose shield + `!`, score, reasons, banner, pre-submit interstitial |

## Install

Requirements: Chrome 116 or newer (Edge, as a Chromium MV3 browser, is expected to work the same way). No build step and no account are needed.

### Extension (the product)

1. Clone or download this repository and unzip it.
2. Open `chrome://extensions` and enable **Developer mode** (top-right).
3. Click **Load unpacked** and select the **`extension/`** folder (the one containing `manifest.json`).
4. Pin PhishGuard in the toolbar. If Chrome asks for site access, allow "On all sites" — the content script needs it to read page signals, and everything is processed locally.
5. Reload any already-open tab once; the scanner injects into pages on load.

Full guide, including first-run checks: [`docs/INSTALL.md`](docs/INSTALL.md).

### Demo website (same engine, no extension needed)

```bash
python3 server.py   # from the project root; http://localhost:8000
```

On Windows, use `py server.py` if `python3` is not recognised. The server is required — opening `demo/index.html` as a `file://` page will not load the model. Every popup/motion state is previewable at `/demo/motion.html`.

### Retrain the model

```bash
cd ml
pip install -r requirements.txt
python3 train.py --regenerate
cp artifacts/model.json artifacts/model.onnx ../extension/shared/
python3 ../tests/run_tests.py
```

## Usage

- **Popup:** click the toolbar icon (or press `Ctrl+Shift+P`) for the current tab's score, verdict and reasons. Rescan, trust, copy-report and checker links are included. The toolbar badge shows ✓ (Safe), ? (Suspicious) or ! (Likely Phishing).
- **Right-click a link:** "PhishGuard: Check this link (no visit)" scores the destination without opening it.
- **Checker page:** from the popup, open the link / message-text / QR checker. Paste a suspicious SMS or email, or drop a QR image — decoding and analysis happen on-device.
- **Options:** right-click the icon → Options. Adjust verdict thresholds, manage trusted sites, review scan history, and control the mutation-rescan and RDAP toggles.
- **Demo site:** the landing page runs the identical shared engine for URL, text and QR checks, with sample presets for each verdict band.

## Tech stack

| Area | Technology |
|---|---|
| Extension | Chrome Manifest V3, vanilla JavaScript / HTML / CSS, no build step |
| Inference | Pure-JS gradient-boosted tree traversal; LightGBM ONNX export included |
| ML pipeline | Python, pandas, scikit-learn, LightGBM, ONNX (see `ml/requirements.txt`) |
| QR decoding | jsQR 1.4.0, vendored in `extension/lib/jsQR.js` |
| Demo | Static site served by `server.py` (Python standard library) |
| Fonts | Unbounded, Atkinson Hyperlegible and Martian Mono, bundled locally as WOFF2 (OFL) |
| Tests | `tests/run_tests.py` (Python standard library + Node), run in CI |

## Model and dataset

Three candidate models were trained offline and compared on a domain-disjoint held-out test split; the shipped model is candidate B, chosen because it matched the LightGBM candidate within noise while being ~20× smaller and dependency-free at runtime.

- **Dataset:** `synthetic-v1`, 5,194 rows generated from the feature spec by `ml/generate_dataset.py` (attack templates plus hard legitimate cases; 25% URL-only rows to calibrate link-check mode). Splits are domain-disjoint: train 3,000 / validation 800 / test 995 / future-templated holdout 399. The generated CSV is committed at `ml/data/dataset.csv` and regenerates with `python3 ml/train.py --regenerate`.
- **Real feeds (not yet used):** `load_real_csvs()` ingests PhishTank, OpenPhish and Tranco files dropped into `ml/data/` when present. Those files are gitignored; check each feed's terms before redistributing anything derived from them.
- **Discipline:** every registrable domain belongs to exactly one split, and label-leaking generator artefacts found during development were removed. See [`docs/MODEL_CARD.md`](docs/MODEL_CARD.md) for the full card.

## Measured results

Held-out test split (995 pages, domain-disjoint), from the training run in [`ml/artifacts/report.md`](ml/artifacts/report.md) and [`ml/artifacts/metrics.json`](ml/artifacts/metrics.json):

| Model | Precision | Recall | F1 | ROC-AUC |
|---|---|---|---|---|
| LightGBM → ONNX (candidate) | 0.974 | 0.992 | 0.983 | 0.998 |
| **GradientBoosting → JSON (shipped)** | **0.984** | **0.978** | **0.981** | **0.999** |
| MLP neural net (comparison) | 0.977 | 0.962 | 0.970 | 0.997 |

> These numbers come from the synthetic benchmark. They validate the pipeline and feature design; they are **not** a real-world accuracy claim. Real-world accuracy: **not yet measured** — train on the real feeds above before quoting any detection rate.

## Limitations

- **Synthetic training data.** Until the model is retrained on real feeds, verdicts reflect the feature spec's assumptions, not measured performance against live phishing kits.
- **Domain age is opt-in.** Without the RDAP lookup, a brand-new lookalike domain scores on its other signals alone; with it, some registries return no creation date.
- **Compromised legitimate sites** serve real pages from real domains, so both URL and page signals look clean. No on-device checker fully solves this.
- **Off-browser scams** (SMS, email, QR codes) depend on the user pasting or scanning them into the checker; the extension cannot see other apps.
- **One browser target.** Chromium MV3 is the tested target. Edge should work unchanged; Firefox needs the porting steps in `docs/INSTALL.md` and its own QA.
- **Browser-restricted pages.** Chrome does not allow extensions on `chrome://` pages or the Web Store, so those pages are never scanned.

The limitation-by-limitation mitigation table is in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Privacy

Detection is 100% on-device: URLs and page content are never uploaded, the model runs locally, and fonts and the QR decoder are bundled — the extension makes no network requests to score a page.

**One exception, disclosed in the UI and off by default:** enabling the optional domain-age lookup sends only the domain name to `rdap.org` (suspicious pages only) to check how recently the domain was registered. Turning it off removes that call entirely; results are cached locally.

Settings, trusted domains, scan history and the RDAP cache are stored only in `chrome.storage.local` under `phishguard.*` keys. The demo server binds locally for development and serves only this project's files.

## Roadmap

- Train on real PhishTank / OpenPhish / Tranco feeds and publish measured real-data results in place of the synthetic benchmark.
- Edge and Firefox QA and port (see `docs/INSTALL.md`).
- Chrome Web Store packaging: replace the placeholder `homepage_url` in `extension/manifest.json`, add a hosted privacy policy, and ship the `extension/` contents as the store zip.
- Continue hardening hard-negative cases (messy small-site logins, legitimate shortener links) based on test-suite fixtures.

## Contributing

Contributions are welcome — see [`CONTRIBUTING.md`](CONTRIBUTING.md) for setup, the test command (`python3 tests/run_tests.py`), and the rules that keep Python/JS feature parity and the privacy contract intact.

## License

MIT — see [`LICENSE`](LICENSE). Bundled third-party assets (OFL fonts, jsQR) are listed in [`docs/THIRD_PARTY_NOTICES.md`](docs/THIRD_PARTY_NOTICES.md).

## Author

Vijay · 2026
