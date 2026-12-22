/*!
 * PhishGuard — shared feature extraction (JavaScript mirror of ml/feature_extractor.py)
 * ---------------------------------------------------------------------------
 * This file is loaded by the service worker, the popup, the checker page and
 * the content script. It implements EXACTLY the 36-feature specification in
 * docs/FEATURE_SPEC.md. Parity with the Python trainer is locked by
 * tests/test_parity.py + tests/parity fixtures.
 *
 * Everything here is local pure computation: no network, no storage.
 */
(function (global) {
  "use strict";

  var FEATURE_NAMES = [
    "url_length", "host_length", "path_length", "path_depth", "subdomain_count",
    "has_ip_host", "has_at_symbol", "hyphen_count", "digit_ratio",
    "percent_encoding_count", "is_punycode", "non_standard_port", "suspicious_tld",
    "brand_mismatch", "brand_edit_distance", "is_url_shortener",
    "suspicious_keyword_count", "uses_https",
    "has_password_field", "password_field_count", "has_card_field", "has_login_form",
    "form_posts_external_ratio", "insecure_form_action", "is_http_page", "iframe_count",
    "has_hidden_iframe", "brand_mismatch_page", "external_link_ratio",
    "external_resource_ratio", "empty_link_ratio", "hidden_input_count",
    "blocks_context_menu", "favicon_mismatch", "form_count", "combo_risk_flag"
  ];

  var SUSPICIOUS_TLDS = new Set([
    "xyz", "top", "click", "link", "online", "site", "icu", "buzz", "fun",
    "work", "live", "club", "lol", "cc", "ws", "cf", "gq", "ml", "tk", "ga",
    "pro", "info", "biz", "uno", "rest", "fit", "monsters"
  ]);

  var URL_SHORTENERS = new Set([
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "rb.gy", "cutt.ly",
    "is.gd", "buff.ly", "tiny.cc", "rebrand.ly", "bl.ink", "shorturl.at",
    "s.id", "clck.ru"
  ]);

  var SUSPICIOUS_KEYWORDS = [
    "login", "log-in", "signin", "sign-in", "verify", "secure", "security",
    "update", "confirm", "account", "wallet", "payment", "paynow", "bonus",
    "unlock", "suspended", "alert", "recover", "reset-password", "free-gift",
    "prize", "claim", "kyc", "validate", "auth", "webscr", "banking"
  ];

  /* Brand keyword -> official registrable domains. ORDER MATTERS: keep identical
     to ml/feature_extractor.py (reverse-map collisions resolve the same way). */
  var BRANDS = {
    "google": ["google.com", "google.co.in", "google.co.uk", "gmail.com",
               "youtube.com", "android.com", "googleapis.com"],
    "microsoft": ["microsoft.com", "microsoftonline.com", "live.com",
                  "outlook.com", "office.com", "bing.com", "windows.com"],
    "apple": ["apple.com", "icloud.com", "appleid.apple.com"],
    "amazon": ["amazon.com", "amazon.in", "amazon.co.uk", "aws.amazon.com"],
    "paypal": ["paypal.com"],
    "facebook": ["facebook.com", "meta.com", "fb.com"],
    "instagram": ["instagram.com"],
    "netflix": ["netflix.com"],
    "chase": ["chase.com", "jpmorganchase.com"],
    "wellsfargo": ["wellsfargo.com"],
    "citi": ["citi.com", "citibank.com"],
    "hsbc": ["hsbc.com"],
    "visa": ["visa.com"],
    "mastercard": ["mastercard.com"],
    "icici": ["icicibank.com"],
    "hdfc": ["hdfcbank.com"],
    "sbi": ["sbi.co.in", "onlinesbi.sbi", "sbi.bank.in"],
    "axisbank": ["axisbank.com"],
    "kotak": ["kotak.com"],
    "linkedin": ["linkedin.com"],
    "github": ["github.com"],
    "dropbox": ["dropbox.com"],
    "whatsapp": ["whatsapp.com"],
    "telegram": ["telegram.org", "t.me"],
    "binance": ["binance.com"],
    "coinbase": ["coinbase.com"],
    "outlook": ["outlook.com", "live.com"],
    "yahoo": ["yahoo.com"],
    "ebay": ["ebay.com", "ebay.in"],
    "walmart": ["walmart.com"],
    "steam": ["steampowered.com", "steamcommunity.com"],
    "roblox": ["roblox.com"],
    "irctc": ["irctc.co.in"],
    "uidai": ["uidai.gov.in"]
  };

  var OFFICIAL = {};
  Object.keys(BRANDS).forEach(function (brand) {
    BRANDS[brand].forEach(function (d) { OFFICIAL[d] = brand; });
  });

  /* Popular-domain list (Tranco-style subset, bundled locally).
     Membership LOWERS the score; it never skips scanning — a popular domain
     can be compromised. See docs/ARCHITECTURE.md "False positives". */
  var POPULAR_DOMAINS = [
    "google.com", "google.co.in", "youtube.com", "facebook.com", "instagram.com",
    "twitter.com", "x.com", "linkedin.com", "amazon.com", "amazon.in", "ebay.com",
    "walmart.com", "netflix.com", "github.com", "microsoft.com", "live.com",
    "apple.com", "icloud.com", "paypal.com", "chase.com", "wellsfargo.com",
    "citi.com", "hsbc.com", "visa.com", "mastercard.com", "icicibank.com",
    "hdfcbank.com", "sbi.co.in", "axisbank.com", "kotak.com", "dropbox.com",
    "whatsapp.com", "telegram.org", "binance.com", "coinbase.com", "yahoo.com",
    "bbc.com", "bbc.co.uk", "wikipedia.org", "reddit.com", "zoom.us",
    "spotify.com", "booking.com", "airbnb.com", "flipkart.com", "myntra.com",
    "zomato.com", "swiggy.com", "irctc.co.in", "uidai.gov.in", "bing.com",
    "office.com", "outlook.com", "gmail.com", "android.com", "opera.com",
    "mozilla.org", "wordpress.com", "blogger.com", "tumblr.com", "pinterest.com",
    "twitch.tv", "stackoverflow.com", "medium.com", "quora.com", "ndtv.com",
    "timesofindia.indiatimes.com", "indiatimes.com", "samsung.com", "mi.com",
    "oneplus.com", "realme.com", "ola.com", "paytm.com", "phonepe.com", "gpay.com"
  ];
  var POPULAR_SET = new Set(POPULAR_DOMAINS);

  var TWO_LEVEL_SUFFIXES = new Set([
    "co.in", "co.uk", "co.jp", "com.au", "co.nz", "com.br", "co.za", "gov.in",
    "ac.in", "co.ke"
  ]);

  function levenshtein(a, b) {
    if (a === b) return 0;
    if (!a) return b.length;
    if (!b) return a.length;
    var prev = [], cur = [], i, j;
    for (j = 0; j <= b.length; j++) prev[j] = j;
    for (i = 1; i <= a.length; i++) {
      cur[0] = i;
      for (j = 1; j <= b.length; j++) {
        cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1,
                          prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      }
      prev = cur; cur = [];
    }
    return prev[b.length];
  }

  function registrableDomain(host) {
    host = String(host || "").toLowerCase().replace(/^\.+|\.+$/g, "").split(":")[0].replace(/^\[/, "").replace(/\]$/, "");
    var parts = host.split(".").filter(Boolean);
    if (parts.length <= 2) return parts.join(".");
    var suffix2 = parts.slice(-2).join(".");
    if (TWO_LEVEL_SUFFIXES.has(suffix2) && parts.length >= 3) return parts.slice(-3).join(".");
    return parts.slice(-2).join(".");
  }

  function isIpHost(host) {
    if (!host) return 0;
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return 1;
    if (host.indexOf(":") !== -1) return 1; // IPv6 literal (brackets stripped by URL)
    return 0;
  }

  /* Parse leniently: URL() if possible, else a manual split (mirrors Python urlparse). */
  function parseUrl(raw) {
    var url = String(raw || "").trim();
    if (url.indexOf("://") === -1) url = "http://" + url;
    try {
      var u = new URL(url);
      return {
        normalized: url, scheme: (u.protocol || "http:").replace(":", "").toLowerCase(),
        hostname: (u.hostname || "").toLowerCase(),
        port: u.port === "" ? null : parseInt(u.port, 10),
        pathname: u.pathname || "", userinfo: u.username || "",
        search: (u.search || "").replace(/^\?/, "")
      };
    } catch (e) {
      var m = url.match(/^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)([^?#]*)(?:\?([^#]*))?/i);
      if (!m) return { normalized: url, scheme: "http", hostname: "", port: 8443, pathname: "", search: "" };
      var authority = m[2].split("@").pop();
      var hostPart = authority, port = null;
      var pm = authority.match(/:(\d+)$/);
      if (pm) { port = parseInt(pm[1], 10); hostPart = authority.slice(0, pm[1].length + 1 ? authority.length - pm[1].length - 1 : 0); }
      return { normalized: url, scheme: (m[1] || "http").toLowerCase(),
               hostname: hostPart.toLowerCase(), port: port, userinfo: m[2].split("@")[0] !== m[2] ? m[2].split("@")[0] : "",
               pathname: m[3] || "", search: m[4] || "" };
    }
  }

  function urlFeatures(rawUrl) {
    var p = parseUrl(rawUrl);
    var url = p.normalized;
    var host = p.hostname;
    var labels = host.split(".").filter(Boolean);
    var reg = registrableDomain(host);
    var secondLevel = reg ? reg.split(".")[0] : "";
    var haystack = ((p.userinfo || "") + host + p.pathname).toLowerCase();

    var officialBrand = OFFICIAL[reg] || null;
    var brandMismatch = 0;
    var brandNames = Object.keys(BRANDS);
    for (var i = 0; i < brandNames.length; i++) {
      var brand = brandNames[i];
      if (haystack.indexOf(brand) !== -1 && officialBrand !== brand &&
          BRANDS[brand].indexOf(reg) === -1) { brandMismatch = 1; break; }
    }
    var minDist = 6;
    for (var k = 0; k < brandNames.length; k++) {
      var d = levenshtein(secondLevel, brandNames[k]);
      if (d < minDist) minDist = d;
      if (minDist === 0) break;
    }
    if (officialBrand && secondLevel === officialBrand) minDist = 6;

    var tld = labels.length ? labels[labels.length - 1] : "";
    var defaultPort = p.scheme === "https" ? 443 : 80;
    var keywordCount = 0;
    SUSPICIOUS_KEYWORDS.forEach(function (kw) { if (haystack.indexOf(kw) !== -1) keywordCount++; });

    var digits = (url.match(/\d/g) || []).length;
    var pct = (url.match(/%[0-9a-fA-F]{2}/g) || []).length;

    return [
      Math.min(url.length, 300),                       // url_length
      Math.min(host.length, 80),                       // host_length
      Math.min((p.pathname + p.search).length, 200),   // path_length
      p.pathname.split("/").filter(Boolean).length,    // path_depth
      Math.max(0, labels.length - 2),                  // subdomain_count
      isIpHost(host),                                  // has_ip_host
      url.indexOf("@") !== -1 ? 1 : 0,                 // has_at_symbol
      Math.min((host + p.pathname).split("-").length - 1, 20), // hyphen_count
      digits / Math.max(url.length, 1),                // digit_ratio
      pct,                                             // percent_encoding_count
      host.indexOf("xn--") !== -1 ? 1 : 0,             // is_punycode
      (p.port !== null && !isNaN(p.port) && p.port !== defaultPort) ? 1 : 0, // non_standard_port
      SUSPICIOUS_TLDS.has(tld) ? 1 : 0,                // suspicious_tld
      brandMismatch,                                   // brand_mismatch
      Math.min(minDist, 6),                            // brand_edit_distance
      (URL_SHORTENERS.has(reg) || URL_SHORTENERS.has(host)) ? 1 : 0, // is_url_shortener
      keywordCount,                                    // suspicious_keyword_count
      p.scheme === "https" ? 1 : 0                     // uses_https
    ];
  }

  function emptyPageVector() { return new Array(18).fill(0); }

  function fullVector(rawUrl, pageDict) {
    var page = pageDict || {};
    var vec = urlFeatures(rawUrl).slice();
    for (var i = 18; i < 36; i++) {
      var v = parseFloat(page[FEATURE_NAMES[i]]);
      vec.push(isNaN(v) ? 0 : v);
    }
    return vec;
  }

  function vectorToDict(vec) {
    var out = {};
    FEATURE_NAMES.forEach(function (n, i) { out[n] = vec[i]; });
    return out;
  }

  function brandOfDomain(host) { return OFFICIAL[registrableDomain(host)] || null; }
  function detectBrandInText(text) {
    var t = String(text || "").toLowerCase();
    var names = Object.keys(BRANDS);
    for (var i = 0; i < names.length; i++) if (t.indexOf(names[i]) !== -1) return names[i];
    return null;
  }
  function isPopularDomain(host) { return POPULAR_SET.has(registrableDomain(host)); }
  function isShortenerUrl(rawUrl) {
    var reg = registrableDomain(parseUrl(rawUrl).hostname);
    return URL_SHORTENERS.has(reg);
  }

  var api = {
    FEATURE_NAMES: FEATURE_NAMES, BRANDS: BRANDS, POPULAR_DOMAINS: POPULAR_DOMAINS,
    SUSPICIOUS_TLDS: Array.from(SUSPICIOUS_TLDS), URL_SHORTENERS: Array.from(URL_SHORTENERS),
    SUSPICIOUS_KEYWORDS: SUSPICIOUS_KEYWORDS,
    levenshtein: levenshtein, registrableDomain: registrableDomain, parseUrl: parseUrl,
    urlFeatures: urlFeatures, emptyPageVector: emptyPageVector, fullVector: fullVector,
    vectorToDict: vectorToDict, brandOfDomain: brandOfDomain,
    detectBrandInText: detectBrandInText, isPopularDomain: isPopularDomain,
    isShortenerUrl: isShortenerUrl, isIpHost: isIpHost
  };

  global.PhishGuardFeatures = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof self !== "undefined" ? self : this);
