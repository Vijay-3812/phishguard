# Contributing to PhishGuard

Thanks for helping. PhishGuard is a Manifest V3 Chrome extension plus a Python ML pipeline and a demo site. There is no build step for the extension: plain JavaScript, HTML and CSS, loaded unpacked.

## Setup

```bash
git clone https://github.com/Vijay-3812/phishguard.git
cd phishguard
```

- **Extension:** open `chrome://extensions`, enable Developer mode, **Load unpacked**, and select the `extension/` folder.
- **Demo site:** `python3 server.py` (project root), then http://localhost:8000. On Windows use `py server.py` if `python3` is not recognised.
- **ML pipeline (only for model work):** `pip install -r ml/requirements.txt`.

## Run the tests

```bash
python3 tests/run_tests.py
```

The suite (Python standard library + Node) checks Python↔JS feature parity, JS-vs-Python probability equality on the shipped model, manifest sanity, verdict sanity on hand-checked examples, dataset split hygiene, and that extension pages reference no remote scripts. **All checks must pass before you open a pull request.** CI runs the same command; see `.github/workflows/ci.yml`.

Also syntax-check any JavaScript you touch:

```bash
node --check extension/popup/popup.js   # repeat per file
```

## Ground rules

1. **Do not change app logic casually.** The 36 features are implemented twice — `ml/feature_extractor.py` and `extension/shared/features.js` — from one spec (`docs/FEATURE_SPEC.md`). Any feature change must mirror both sides, update the spec, and keep parity fixtures passing. If parity breaks, the build is wrong, not the test.
2. **Protect the privacy contract.** Detection must stay fully on-device. Do not add network calls to scoring, fonts, or any extension page. The single permitted exception is the existing opt-in, domain-only RDAP lookup in `extension/shared/model.js`; anything new that leaves the device needs maintainer approval and an in-UI disclosure.
3. **No remote scripts, fonts or images in the extension** (MV3 CSP and offline operation). Bundle assets locally under `assets/` or `extension/` and note their licence in `docs/THIRD_PARTY_NOTICES.md`.
4. **No invented numbers.** Do not add accuracy claims, user counts or testimonials. Metrics in docs must come from `ml/artifacts/metrics.json` / `report.md`, labelled with the dataset they were measured on.
5. **Verdicts are icon + words, never colour alone**, and every visual change must keep keyboard focus visible and respect `prefers-reduced-motion`.
6. **Brand:** jet `#0A0A0A`, cerulean `#1CA9E0`, neon rose `#FF2E88`, amber `#FFB020` (suspicious only). See `docs/BRAND.md`. Do not reintroduce the old navy/cyan palette.

## Model changes

```bash
cd ml
python3 train.py --regenerate   # rebuilds data (real feeds if present in ml/data/, else synthetic-v1)
cp artifacts/model.json artifacts/model.onnx ../extension/shared/
python3 ../tests/run_tests.py
```

Real feed files (`phishtank.csv`, `openphish.txt`, `tranco.csv`) are gitignored — never commit them or anything whose source terms prohibit redistribution. Describe any dataset change, its licence basis, and the measured effect in the pull request.

## Pull requests

- One logical change per PR; explain *what* changed and *why*, and paste test output.
- For UI changes, attach before/after screenshots and confirm 360 px width and reduced-motion behaviour.
- Please do not commit the demo server, `__pycache__`, or local zip files; `.gitignore` covers these.

## Reporting bugs

Use the bug report template. Never paste real passwords, card numbers, or private URLs into an issue — describe the page type and signals instead (a synthetic example URL is ideal).
