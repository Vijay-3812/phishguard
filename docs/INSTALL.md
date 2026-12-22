# Install & Run Guide

## 1. Chrome extension (the actual product)

1. Unzip `PhishGuard.zip` (or use this folder directly).
2. Open `chrome://extensions` and enable **Developer mode** (top-right).
3. Click **Load unpacked** and select the **`extension/`** folder.
4. Pin PhishGuard in the toolbar. Visit any login page — the badge shows ✓ / ? / !,
   the popup shows the score + reasons, and risky pages get a warning banner.

Keyboard: `Ctrl+Shift+P` (Cmd+Shift+P on macOS) opens the popup.

First-run checks:
- Permissions prompt is expected: `<all_urls>` host access is required for the content script to read
  page signals. PhishGuard uses it locally only — scoring never uploads anything.
- Try: right-click any link → **“PhishGuard: Check this link (no visit)”**.
- Open the checker tab from the popup to test message-text and QR flows (drop a QR image).

## 2. Live demo website (no install)

```bash
python3 server.py --port 8000        # from the project root
# open http://localhost:8000
```

Serves `demo/` plus the extension's shared engine and `ml/artifacts/metrics.json`, so the demo
scanner runs the identical code as the extension. (Opening `demo/index.html` via `file://` will not
work — browsers block fetching `model.json` from disk; use the server.)

## 3. Retrain / replace the model

```bash
cd ml
pip install -r requirements.txt
python3 train.py --regenerate        # add real feed files to ml/data/ first for real-data training
cp artifacts/model.json artifacts/model.onnx ../extension/shared/
python3 ../tests/run_tests.py        # must pass before shipping new weights
```

Real feed files (any subset): `ml/data/phishtank.csv` (with a `url` column),
`ml/data/openphish.txt` (one URL per line), `ml/data/tranco.csv` (`rank,domain`).
See `MODEL_CARD.md` for data discipline and honesty notes.

## 4. Package for distribution

`PhishGuard.zip` in the workspace root contains a clean copy of the whole project
(extension + ML pipeline + demo + docs + tests). For the Chrome Web Store, zip only the
contents of `extension/` and upload that; keep `model.json` updates as version bumps.

## 5. Browser ports (roadmap)

- **Edge:** Chromium MV3 — load the same `extension/` folder unpacked; no code change expected.
- **Firefox:** switch `chrome.*` callbacks to `browser.*` promises where needed, add
  `browser_specific_settings.gecko`, and re-test service-worker + context-menu flows.
