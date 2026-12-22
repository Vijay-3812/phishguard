# Feature Specification (36 signals)

One spec, two implementations: `ml/feature_extractor.py` (training) and
`extension/shared/features.js` (inference). `tests/run_tests.py` verifies
bit-for-bit parity on fixtures — training may never diverge from the browser.

Order below is the model's input order. URL features (0–17) need only the URL
string, so link/text/QR checks work without visiting. Page features (18–35)
come from the content script; link-only checks pass 0s (the model is trained
with 25% URL-only rows so this mode is calibrated, not an afterthought).

## URL features (18)

| # | Feature | Definition |
|---|---|---|
| 0 | `url_length` | min(len(url), 300) after adding `http://` if scheme-less |
| 1 | `host_length` | min(len(host), 80) |
| 2 | `path_length` | min(len(path+query), 200) |
| 3 | `path_depth` | non-empty `/` segments in path |
| 4 | `subdomain_count` | max(0, host labels − 2) |
| 5 | `has_ip_host` | host is an IPv4/IPv6 literal |
| 6 | `has_at_symbol` | `@` anywhere in the URL (userinfo trick) |
| 7 | `hyphen_count` | hyphens in host+path, capped 20 |
| 8 | `digit_ratio` | digits ÷ len(url) |
| 9 | `percent_encoding_count` | count of `%XX` escapes |
| 10 | `is_punycode` | host contains `xn--` |
| 11 | `non_standard_port` | explicit port ≠ scheme default (80/443) |
| 12 | `suspicious_tld` | TLD in abuse-prone set (xyz, top, click, …) |
| 13 | `brand_mismatch` | known brand word in userinfo/host/path, but registrable domain is not that brand's official domain |
| 14 | `brand_edit_distance` | min Levenshtein(host's 2nd-level label, any known brand), capped 6; 6 for the brand's own domain. Low + brand-like ⇒ typosquat |
| 15 | `is_url_shortener` | host/registrable domain is a known shortener (bit.ly, t.co, …) |
| 16 | `suspicious_keyword_count` | hits for login/verify/secure/update/confirm/account/wallet/… in userinfo+host+path |
| 17 | `uses_https` | scheme is https |

Brand table: 35 brands → official domains (`features.js` / `feature_extractor.py`, identical order).
Registrable domain = last 2 labels (last 3 for known two-level suffixes like `co.in`).

## Page features (18) — content script extraction rules

| # | Feature | Definition |
|---|---|---|
| 18 | `has_password_field` | any `type=password` (or password-named/autocomplete) input |
| 19 | `password_field_count` | count, capped 5 |
| 20 | `has_card_field` | autocomplete `cc-*` or card/CVV-named inputs |
| 21 | `has_login_form` | form containing a password field or login-like action/id |
| 22 | `form_posts_external_ratio` | forms whose action is cross-domain ÷ all forms |
| 23 | `insecure_form_action` | action is `http://`, `javascript:` (or empty on an http sensitive form) |
| 24 | `is_http_page` | page protocol is http |
| 25 | `iframe_count` | iframes, capped 10 |
| 26 | `has_hidden_iframe` | iframe 0-sized / `display:none` / invisible |
| 27 | `brand_mismatch_page` | brand detected in title or largest logo image ≠ domain's brand |
| 28 | `external_link_ratio` | off-domain anchors ÷ anchors with href |
| 29 | `external_resource_ratio` | off-domain img/script/link resources ÷ all such resources |
| 30 | `empty_link_ratio` | `#`/empty/`javascript:` anchors ÷ anchors |
| 31 | `hidden_input_count` | `type=hidden` inputs, capped 30 |
| 32 | `blocks_context_menu` | `document.oncontextmenu` set |
| 33 | `favicon_mismatch` | favicon host belongs to a different brand than the page domain claims |
| 34 | `form_count` | forms, capped 10 |
| 35 | `combo_risk_flag` | sensitive (password/card) field inside a form posting off-domain or insecurely |

## Adjustments applied after the model (transparent, shown in UI)

| Adjustment | Effect | When |
|---|---|---|
| Popular domain | −12 pts | registrable domain in bundled list (76 domains) |
| User-trusted domain | −30 pts | domain in `chrome.storage.local` trusted list |
| Young domain (RDAP) | +10 pts | opt-in lookup; registration < 30 days ago |
| Shortener floor | min 45% | URL-only checks of shortener links (destination hidden) |
| IP+keyword floor | min 50% | URL-only checks: IP host + sign-in wording |

Floors keep *unvisited* links in the Suspicious band instead of a confident
Safe; they never manufacture a Phishing verdict on their own.
