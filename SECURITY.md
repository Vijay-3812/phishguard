# Security Policy

## Supported versions

PhishGuard is pre-1.0 in spirit even where the manifest says 1.0.0: security fixes are applied to the latest code on the default branch. Older snapshots (including `PhishGuard.zip` builds) are not patched — update to the current code instead.

| Version | Supported |
|---|---|
| Latest `main` | Yes |
| Older commits / zips | No |

## Reporting a vulnerability

Please report privately — do not open a public issue with exploit details.

1. On GitHub, go to the repository's **Security** tab and choose **Report a vulnerability** (private vulnerability reporting), or
2. If that is unavailable, open a plain issue saying only "security report — please contact me privately", with no technical details, and wait for a maintainer to reply.

Please include: what you found, which component (content script, banner, popup, checker, options, service worker, demo server, model files), steps to reproduce with a synthetic test page, and the impact you believe it has. **Do not include real credentials, real card numbers, private URLs, or other people's browsing data in any report.** A locally-hosted example page that triggers the issue is ideal.

## Scope notes

In scope:

- A way for a page to submit credentials/payment data without PhishGuard's warning or interstitial where the verdict bands say it should warn.
- Script injection into the popup, checker, options or banner (Shadow DOM) contexts, or extension-page XSS via scanned content.
- Any path that sends URLs, page content, history or other browsing data off the device outside the disclosed opt-in RDAP domain lookup.
- Demo server (`server.py`) path traversal or unintended file exposure.

Out of scope (please use a normal issue instead):

- A single page being misclassified — that is a model-quality report. Include the (synthetic or public) URL and the signals involved.
- Phishing pages themselves; report those to the brand owner / Safe Browsing, not here.

## What to expect

- Acknowledgement of a private report within a few days, then a fix or a planned-fix timeline.
- Fixes land as ordinary commits; the changelog notes security-relevant changes without exploit detail until patched versions are available.
- Credit is given in the changelog unless you prefer to remain anonymous.
