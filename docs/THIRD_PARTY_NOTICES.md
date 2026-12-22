# Third-Party Notices

PhishGuard's own code is MIT-licensed (see `LICENSE`). Bundled third-party assets are used under the licences below; no asset is fetched at runtime.

## Fonts (SIL Open Font License 1.1)

Bundled locally as WOFF2 subsets in `assets/fonts/` and `extension/fonts/` (no remote font requests):

- **Unbounded 700** — headings. Copyright the Unbounded Project / Google Fonts contributors.
- **Atkinson Hyperlegible 400 and 700** — body text. Copyright the Braille Institute of America, Inc.
- **Martian Mono 400** — URLs, scores and code. Copyright the Martian Mono contributors.

Full OFL text: https://openfontlicense.org

## jsQR 1.4.0

Vendored at `extension/lib/jsQR.js` for on-device QR decoding. jsQR is distributed under the **Apache License, Version 2.0**. Full text: https://www.apache.org/licenses/LICENSE-2.0

## Nothing else is bundled

Inference (pure-JS tree traversal), detection, and the demo server use no third-party runtime code beyond the items above. Python training dependencies (see `ml/requirements.txt`) are development-only and are not shipped in the extension.
