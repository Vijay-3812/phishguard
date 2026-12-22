# Hackathon Demo Script (≈5 minutes)

**One-liner:** “PhishGuard warns you before you type your password — by running a machine-learning
model entirely on your device, so nothing about your browsing is ever uploaded.”

## Setup before presenting

- [ ] Extension loaded unpacked (`chrome://extensions` → Developer mode → Load unpacked → `extension/`)
- [ ] Demo site running: `python3 server.py` (backup if the browser misbehaves)
- [ ] Tabs ready: (a) a real login page e.g. `https://www.icicibank.com/...`, (b) the checker page,
      (c) a QR image file on the desktop to drop in
- [ ] Settings → RDAP **off** (default). Show that toggle and read the disclosure line aloud — it sells the privacy story.

## Flow

1. **The problem (30s).** “One fake login page can harvest your password and card in a single submit.
   Cloud detectors send your URLs to a server — and the warning has to arrive *before* you sign in.”
2. **Live page scan (60s).** Open the bank login page, click the PhishGuard icon.
   Point at: score gauge, Safe verdict, *reasons* (“password field present, same-domain form…”).
   Stress: “36 signals, scored by a model inside the extension. Watch the network tab — zero requests.”
3. **The catch (90s).** Switch to a look-alike URL (demo site scanner or a test page):
   `paypal-secure-verify.xyz/login.php`. Show Likely Phishing 75%+ with reasons:
   brand mismatch, suspicious TLD, keyword stuffing. Toggle **“Phishing-kit page”** signals to show
   the page-side catches (external form post, hidden iframe, brand-mismatched logo).
4. **Before-submit protection (60s).** On a phishing-verdict test page with a password form, click
   submit → interstitial appears → “Go back safely”. “The warning lands *before* your credentials leave.”
5. **Beyond the browser (60s).** Right-click a dodgy link in a message → *Check this link (no visit)*.
   Paste the SMS scam example → urgency/OTP signals + link verdict. Drop the QR image → decoded locally,
   checked, not opened.
6. **Privacy + honesty (30s).** Settings screen: thresholds, trusted sites (“lowered, never skipped”),
   RDAP opt-in disclosure. Close with the model table: three candidates compared, recall prioritised,
   and the line: *“95% is our target — real-feed training is the next step, and the pipeline is ready for it.”*

## Likely judge questions → straight answers

- **Accuracy?** Synthetic-benchmark F1 ≈ 0.98 (domain-disjoint test). Not a real-world claim — real-feed
  training via PhishTank/Tranco loaders is built in (`ml/generate_dataset.py`). Show `docs/MODEL_CARD.md`.
- **Why not just a blocklist?** New domains appear hourly; behaviour signals (form exfiltration, brand mismatch)
  generalise to unseen domains. Lists are included as a *score adjustment*, not the detector.
- **False positives?** Popular/trusted adjustments, tunable bands, URL-only calibration, and every verdict
  explains itself so the user can judge. Errors are still possible — say so.
- **Model size/latency?** ~103 KB JSON, ~0.003 ms/sample in Python benchmarks; instant in-browser.
- **Firefox/Edge?** Standard WebExtension APIs; Edge works as-is, Firefox is a tested port away.
