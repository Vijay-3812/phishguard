# PhishGuard Brand System — Stage 1 (for approval)

Hand-crafted identity: jet black field, one cerulean shield-and-hook mark, rose used like a warning flare —
sparingly. No gradients (except the single-functional verdict scale), no glassmorphism, no emoji icons,
no invented statistics or testimonials.

## Logo

Master: `assets/logo.svg` (also `extension/icons/logo.svg` for the popup).
Extension PNG exports, generated from the master: `extension/icons/icon-{16,32,48,128}.png`
(wired in `manifest.json`).

- **Wordmark:** `Phish` in off-white `--text`, `Guard` in neon rose `--rose`.
- **Tagline:** `CATCH THE HOOK FIRST` — set in Atkinson Hyperlegible 700, letter-spaced, under the wordmark / in the hero eyebrow.
- The mark: cerulean shield, jet hook-and-bait glyph. Favicon uses the same file (`assets/logo.svg` + `favicon-32.png`).

## Colour variables (canonical, `demo/app.css` `:root`)

| Variable | Value | Role |
|---|---|---|
| `--jet` | `#0A0A0A` | Main background |
| `--panel` | `#151515` | Cards / raised surfaces |
| `--cerulean` | `#1CA9E0` | Brand, links, **Safe** state |
| `--rose` | `#FF2E88` | Main action (primary CTA / Scan), **Likely Phishing**, `Guard` wordmark |
| `--amber` | `#FFB020` | Suspicious state only |
| `--text` | `#F5F3F0` | Body text (off-white on jet) |
| `--muted` | `#A8A6A3` | Secondary text |

Supporting (derived, not decorative): `--line:#262621` hairlines on jet, `--jet-2:#111110` sunken inputs.
**Text on cerulean or rose buttons is always `--jet`** (contrast-safe and on-brand).

Contrast notes (on `--jet`): `--text` ≈ 16:1, `--muted` ≈ 8:1, `--cerulean` ≈ 5.6:1,
`--rose` ≈ 4.9:1 (large/bold use), `--amber` ≈ 8.4:1. Status is never colour-alone:
each verdict pairs colour with an icon + words (Safe / Suspicious / Likely Phishing).

## Type scale (bundled locally, OFL — `assets/fonts/`, mirrored in `extension/fonts/`)

| Token | Face / weight | Size | Leading | Use |
|---|---|---|---|---|
| `--fs-display` | Unbounded 700 | `clamp(2.6rem, 5.5vw, 4.4rem)` | 1.04 | Hero headline (uppercase) |
| `--fs-h1` | Unbounded 700 | `clamp(2rem, 4vw, 3rem)` | 1.12 | Page titles |
| `--fs-h2` | Unbounded 700 | `clamp(1.5rem, 3vw, 2.1rem)` | 1.18 | Section headings |
| `--fs-h3` | Atkinson 700 | `1.25rem` | 1.3 | Card headings |
| `--fs-body` | Atkinson 400 | `1.0625rem` (17px) | 1.6 | Body copy |
| `--fs-small` | Atkinson 400 | `0.875rem` | 1.5 | Secondary copy |
| `--fs-micro` | Atkinson 700, +0.14em tracking | `0.75rem` | 1.4 | Eyebrows, labels, tagline |
| `--fs-mono` | Martian Mono 400 | `0.8125–0.9375rem` | 1.5 | URLs, scores, feature names, code |

Faces: **Unbounded 700** headings · **Atkinson Hyperlegible 400/700** body (accessibility-first letterforms) ·
**Martian Mono 400** data. No Inter/Roboto/Poppins anywhere. Fallbacks are system stacks only
(`system-ui` … / `ui-monospace` …) for the brief moment before local WOFF2 swaps in (`font-display: swap`).

## Hero (Stage 1 build, `demo/index.html` `#scanner`)

- **Asymmetric, left-aligned:** oversized `CATCH THE HOOK FIRST.` headline (Unbounded, uppercase,
  `HOOK` in rose), factual sub-copy, primary CTA in rose with jet text; scanner sits lower-right,
  deliberately off-axis, overlapping the fold line.
- **Scanner is the centrepiece:** one large cut-corner panel (45° `clip-path`, top-right), the live
  URL input in Martian Mono, cerulean/rose state wiring unchanged (same IDs/hooks as `demo/app.js`).
- **Hook line:** a thin cerulean SVG curve leaves the headline, sweeps down to the scanner, and curls
  past it — drawn in on load (stroke animation, disabled under reduced-motion).
- Header/footer carry the new logo + two-tone wordmark; favicon wired. Popup receives the logo,
  wordmark and palette/fonts in Stage 1; its full layout restyle follows approval with the remaining pages.

## Approval gate — Stage 2 delivered (approved Stage 1)

Stage 1 (tokens, type, hero) was approved, then applied everywhere:
- **Website:** below-hero sections (message/QR, architecture flow, signals, model, limits, install) —
  jet surfaces, cut-corner cards, Atkinson body, Martian Mono data, icon+word verdict bands, no emoji icons.
- **Popup:** logo + two-tone wordmark, brand palette/fonts, cut-corner gauge card with verdict-colour top edge,
  rose primary action; motion system from the previous stage retained verbatim.
- **Checker & Options:** full dark reskin (cut-corner panels, cerulean focus rings, Martian Mono inputs).
- **Motion demo & banner.js:** palette swept to jet/cerulean/rose/amber; banner injects the bundled
  Atkinson faces when running inside the extension.
