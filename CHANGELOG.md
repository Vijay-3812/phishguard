# Changelog

All notable changes to PhishGuard are recorded here. Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); this project does not use semantic-version guarantees yet — the extension manifest version is `1.0.0`.

## [Unreleased]

## [1.0.0] - 2026-12-22

Initial public snapshot: on-device ML phishing detector as a Chrome Manifest V3 extension, with demo website and full training pipeline.

### Added

- Extension: content-script page signals, service-worker scoring orchestration, toolbar badge, popup with gauge/verdict/reasons, Shadow-DOM warning banner and pre-submit interstitial.
- 36-feature model (18 URL + 18 page) locked by `docs/FEATURE_SPEC.md` and Python↔JS parity tests; 220-tree gradient-boosted ensemble shipped as pure-JS-traversed `model.json`, with LightGBM `model.onnx` export included.
- Rescans on DOM mutation (setting-aware), password/card-field focus, and form submit.
- Checker for links (including right-click "check without visiting"), pasted message text, and on-device QR decoding (vendored jsQR).
- Options page: verdict thresholds, trusted sites, scan history, privacy toggles; popular/trusted score adjustments that never skip scanning.
- Opt-in, domain-only RDAP domain-age lookup (off by default, disclosed in the UI).
- ML pipeline: feature extractor, synthetic benchmark generator (5,194 domain-disjoint rows), three-candidate training comparison (LightGBM / GradientBoosting-JSON / MLP) with metrics and model card.
- Demo website (`demo/` + `server.py`) running the identical shared engine, including the motion-design preview with Safe/Suspicious/Likely Phishing states.
- Brand system: shield-and-hook logo, jet/cerulean/neon-rose palette, bundled Unbounded / Atkinson Hyperlegible / Martian Mono fonts.
- Test suite (`tests/run_tests.py`): parity, verdict sanity, manifest/reference integrity, dataset hygiene, no-remote-scripts checks.
- Documentation: architecture, feature spec, model card, install guide, demo script and brand system under `docs/`.

### Known limitations

- Model trained on the documented synthetic benchmark; real-world accuracy not yet measured (see README honesty note).
- Chromium MV3 is the tested target; Firefox port and Chrome Web Store packaging are on the roadmap.
