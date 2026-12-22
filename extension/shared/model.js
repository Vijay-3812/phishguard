/*!
 * PhishGuard — on-device inference, verdicts, explanations, text/link/QR helpers, RDAP.
 * --------------------------------------------------------------------------------------
 * Primary engine: pure-JS traversal of the exported gradient-boosted tree ensemble
 * (shared/model.json, trained offline in ml/train.py). No network calls are made
 * for detection. OPTIONAL: if ONNX Runtime Web (`ort`) is loaded by the host page
 * and shared/model.onnx is reachable, `predictOnnx()` can score with the LightGBM
 * ONNX export instead — the extension ships the JSON engine by default because it
 * needs no WASM startup and fits MV3 CSP (see docs/MODEL_CARD.md for the trade-off).
 */
(function (global) {
  "use strict";
  var F = global.PhishGuardFeatures;
  if (!F && typeof require !== "undefined") { try { F = require("./features.js"); } catch (e) { /* node tests inject */ } }

  var DEFAULT_THRESHOLDS = { suspicious: 0.40, phishing: 0.75 };
  var POPULAR_DISCOUNT = 12;   // points lowered (not skipped) for popular domains
  var TRUSTED_DISCOUNT = 30;   // points lowered for user-trusted domains
  var YOUNG_DOMAIN_BONUS = 10; // points added when opt-in RDAP says domain < 30 days old

  var _model = null, _modelPromise = null;

  function loadModel(url) {
    if (_model) return Promise.resolve(_model);
    if (_modelPromise) return _modelPromise;
    var target = url || ((typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.getURL)
      ? chrome.runtime.getURL("shared/model.json") : "model.json");
    _modelPromise = fetch(target).then(function (r) {
      if (!r.ok) throw new Error("model.json HTTP " + r.status);
      return r.json();
    }).then(function (m) { _model = m; return m; })
      .catch(function (err) { _modelPromise = null; throw err; });
    return _modelPromise;
  }
  function setModel(m) { _model = m; _modelPromise = Promise.resolve(m); }
  function getModel() { return _model; }

  function sigmoid(x) { return 1 / (1 + Math.exp(-x)); }

  /* Gradient-boosted trees: raw = init_log_odds + lr * Σ leaf(tree, x) */
  function predictProbability(vector, model) {
    var m = model || _model;
    if (!m) throw new Error("PhishGuard model not loaded — call loadModel() first");
    var raw = m.init_log_odds || 0;
    for (var t = 0; t < m.trees.length; t++) {
      var tree = m.trees[t], node = 0, guard = 0;
      while (tree.children_left[node] !== -1 && guard++ < 64) {
        node = vector[tree.feature[node]] <= tree.threshold[node]
          ? tree.children_left[node] : tree.children_right[node];
      }
      raw += m.learning_rate * tree.value[node];
    }
    return sigmoid(raw);
  }

  /* Optional ONNX Runtime Web path (LightGBM export). Used only when `ort` exists. */
  async function predictOnnx(vector, onnxUrl) {
    if (!global.ort) throw new Error("ONNX Runtime Web (ort) not available in this context");
    if (!predictOnnx._session) {
      var url = onnxUrl || ((typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.getURL)
        ? chrome.runtime.getURL("shared/model.onnx") : "model.onnx");
      predictOnnx._session = await global.ort.InferenceSession.create(url);
    }
    var input = new global.ort.Tensor("float32", Float32Array.from(vector), [1, vector.length]);
    var out = await predictOnnx._session.run({ input: input });
    var vals = Object.values(out)[0].data;
    var p = vals.length > 1 ? vals[1] : vals[0];
    return typeof p === "number" ? p : Number(p);
  }

  function verdictFor(score01, thresholds) {
    var th = thresholds || DEFAULT_THRESHOLDS;
    var pct = Math.round(score01 * 100);
    if (score01 >= th.phishing) return { level: "phishing", label: "Likely Phishing", pct: pct,
      message: "Do not enter passwords or payment details", color: "#FF2E88" };
    if (score01 >= th.suspicious) return { level: "suspicious", label: "Suspicious", pct: pct,
      message: "Pause before you sign in", color: "#FFB020" };
    return { level: "safe", label: "Safe", pct: pct,
      message: "Looks consistent with a legitimate site", color: "#1CA9E0" };
  }

  /* ---- Explainability: feature-driven reasons (same signals the model sees) ---- */
  var REASON_RULES = [
    { f: "has_ip_host", sev: 3, title: "IP address used as the website address",
      test: function (v) { return v.has_ip_host === 1; },
      detail: function () { return "Real banks and mail providers use a domain name, not a raw IP address."; } },
    { f: "brand_mismatch", sev: 3, title: "Brand name appears in the address, but this is not that brand's domain",
      test: function (v) { return v.brand_mismatch === 1; },
      detail: function () { return "The address borrows a well-known brand to look trustworthy."; } },
    { f: "brand_edit_distance", sev: 3, title: "Domain closely resembles a known brand (possible typosquat)",
      test: function (v) { return v.brand_edit_distance >= 1 && v.brand_edit_distance <= 2; },
      detail: function (v) { return "Core name is only " + v.brand_edit_distance + " edit(s) from a real brand."; } },
    { f: "brand_mismatch_page", sev: 3, title: "Page title/logo brand does not match this domain",
      test: function (v) { return v.brand_mismatch_page === 1; },
      detail: function () { return "The page presents itself as a brand that does not own this domain."; } },
    { f: "combo_risk_flag", sev: 3, title: "Password/card form sends data to another domain or over an insecure action",
      test: function (v) { return v.combo_risk_flag === 1; },
      detail: function () { return "Sensitive fields would leave this site when you submit."; } },
    { f: "has_at_symbol", sev: 2, title: "\"@\" trick detected in the address",
      test: function (v) { return v.has_at_symbol === 1; },
      detail: function () { return "Everything before @ is ignored by the browser — the real destination comes after it."; } },
    { f: "is_punycode", sev: 2, title: "Punycode (homograph) domain detected",
      test: function (v) { return v.is_punycode === 1; },
      detail: function () { return "xn-- domains can visually imitate other brands."; } },
    { f: "is_url_shortener", sev: 2, title: "Shortened link hides the real destination",
      test: function (v) { return v.is_url_shortener === 1; },
      detail: function () { return "The final site cannot be seen from the link text alone."; } },
    { f: "non_standard_port", sev: 2, title: "Unusual port in the address",
      test: function (v) { return v.non_standard_port === 1; },
      detail: function () { return "Legitimate sign-in pages almost always use the standard HTTPS port."; } },
    { f: "suspicious_tld", sev: 2, title: "Domain ending is commonly abused for phishing",
      test: function (v) { return v.suspicious_tld === 1; },
      detail: function () { return "Cheap endings such as .xyz/.top/.click appear often in scam campaigns."; } },
    { f: "form_posts_external_ratio", sev: 2, title: "A form posts information to a different domain",
      test: function (v) { return v.form_posts_external_ratio > 0; },
      detail: function (v) { return Math.round(v.form_posts_external_ratio * 100) + "% of forms submit off-site."; } },
    { f: "insecure_form_action", sev: 2, title: "Form submits over an insecure or empty action",
      test: function (v) { return v.insecure_form_action === 1; },
      detail: function () { return "Submitted data may travel unencrypted or to an unexpected endpoint."; } },
    { f: "uses_https", sev: 2, title: "Page is not served over HTTPS",
      test: function (v) { return v.uses_https === 0; },
      detail: function () { return "Anything you type here can be read or changed in transit."; } },
    { f: "has_hidden_iframe", sev: 2, title: "Hidden iframe(s) embedded in the page",
      test: function (v) { return v.has_hidden_iframe === 1; },
      detail: function () { return "Invisible embedded content is a common kit behaviour."; } },
    { f: "favicon_mismatch", sev: 1, title: "Favicon appears to belong to another brand/site",
      test: function (v) { return v.favicon_mismatch === 1; },
      detail: function () { return "The browser-tab icon was copied from a different site."; } },
    { f: "blocks_context_menu", sev: 1, title: "Page blocks right-click",
      test: function (v) { return v.blocks_context_menu === 1; },
      detail: function () { return "Blocking right-click is often used to stop inspection."; } },
    { f: "suspicious_keyword_count", sev: 1, title: "Address stuffed with login/verify/account wording",
      test: function (v) { return v.suspicious_keyword_count >= 3; },
      detail: function (v) { return v.suspicious_keyword_count + " high-pressure keywords in the URL."; } },
    { f: "subdomain_count", sev: 1, title: "Many nested subdomains",
      test: function (v) { return v.subdomain_count >= 3; },
      detail: function (v) { return v.subdomain_count + " subdomain levels — unusual for a sign-in page."; } },
    { f: "has_password_field", sev: 1, title: "Page asks for a password",
      test: function (v) { return v.has_password_field === 1 && v.uses_https === 1; },
      detail: function () { return "A sign-in form is present; check the domain carefully before typing."; } },
    { f: "has_card_field", sev: 1, title: "Page asks for card/payment details",
      test: function (v) { return v.has_card_field === 1; },
      detail: function () { return "Payment fields are present; verify the domain is the real merchant."; } },
    { f: "percent_encoding_count", sev: 1, title: "Address contains encoded characters",
      test: function (v) { return v.percent_encoding_count >= 3; },
      detail: function () { return "Percent-encoding is used to disguise the real path."; } },
    { f: "hidden_input_count", sev: 1, title: "Many hidden form fields",
      test: function (v) { return v.hidden_input_count >= 6; },
      detail: function (v) { return v.hidden_input_count + " hidden inputs — kits hide harvested data here."; } }
  ];

  function explain(vectorDict) {
    var out = [];
    REASON_RULES.forEach(function (r) {
      try { if (r.test(vectorDict)) out.push({ feature: r.f, severity: r.sev, title: r.title, detail: r.detail(vectorDict) }); }
      catch (e) { /* rule detail errors must never break a verdict */ }
    });
    out.sort(function (a, b) { return b.severity - a.severity; });
    return out;
  }

  /* ---- High-level analysis ---- */
  function applyAdjustments(score01, opts) {
    opts = opts || {};
    var pct = score01 * 100;
    var notes = [];
    if (opts.isPopular) { pct -= POPULAR_DISCOUNT; notes.push("Popular-domain list: −" + POPULAR_DISCOUNT + " pts (scanning still applied)"); }
    if (opts.isTrusted) { pct -= TRUSTED_DISCOUNT; notes.push("You trusted this site: −" + TRUSTED_DISCOUNT + " pts (scanning still applied)"); }
    if (opts.domainAgeDays != null && opts.domainAgeDays < 30) {
      pct += YOUNG_DOMAIN_BONUS;
      notes.push("Domain registered " + opts.domainAgeDays + " day(s) ago (RDAP): +" + YOUNG_DOMAIN_BONUS + " pts");
    }
    return { score: Math.max(0, Math.min(1, pct / 100)), notes: notes };
  }

  /* Transparent guardrail floors for UNVISITED links only. A shortener/IP-host link
     checked from a message or right-click menu has no page signals, so the model's
     URL-only evidence is weak by construction; these floors keep such links in the
     "pause" band instead of a confident Safe. They never invent a Phishing verdict. */
  function safetyFloor(dict, isUrlOnly) {
    if (!isUrlOnly) return { floor: 0, note: null };
    if (dict.is_url_shortener === 1) return { floor: 0.45, note: "Shortened link: destination hidden until opened (safety floor applied)" };
    if (dict.has_ip_host === 1 && dict.suspicious_keyword_count >= 1) return { floor: 0.50, note: "Bare IP address with sign-in wording: destination unverifiable (safety floor applied)" };
    return { floor: 0, note: null };
  }

  function analyseVector(vector, opts) {
    opts = opts || {};
    var rawProb = predictProbability(vector, opts.model);
    var adj = applyAdjustments(rawProb, opts);
    var dict = F.vectorToDict(vector);
    var fl = safetyFloor(dict, opts.isUrlOnly);
    if (fl.floor > adj.score) { adj.score = fl.floor; adj.notes.push(fl.note); }
    var reasons = explain(dict);
    (adj.notes || []).forEach(function (n) {
      reasons.push({ feature: "_adjustment", severity: 1, title: n, detail: "" });
    });
    return {
      score: adj.score, rawScore: rawProb, verdict: verdictFor(adj.score, opts.thresholds),
      reasons: reasons, features: dict, vector: vector.slice(),
      isUrlOnly: !!opts.isUrlOnly
    };
  }

  function analyseUrl(url, opts) {
    opts = opts || {};
    var host = F.parseUrl(url).hostname;
    var o = Object.assign({}, opts, {
      isPopular: opts.isPopular != null ? opts.isPopular : F.isPopularDomain(host),
      isUrlOnly: true
    });
    return analyseVector(F.fullVector(url, {}), o);
  }

  function analysePage(url, pageDict, opts) {
    return analyseVector(F.fullVector(url, pageDict || {}), opts || {});
  }

  /* ---- Message-text analysis (SMS / email paste box; blueprint limitation row) ---- */
  var TEXT_SIGNALS = [
    { re: /verify (your|account|identity)|account (suspended|locked|on hold)/i, pts: 18, title: "Threatens account suspension unless you act" },
    { re: /urgent|immediately|within \d+\s*hours?|expires? (today|in \d+)/i, pts: 12, title: "Creates false urgency" },
    { re: /otp|one[- ]time (password|code)|share (the )?code/i, pts: 20, title: "Asks you to share an OTP/code — banks never do this" },
    { re: /gift card|wire transfer|crypto|bitcoin|upi collect|scan (the )?qr/i, pts: 16, title: "Pushes irreversible payment (gift card / crypto / QR pay)" },
    { re: /kyc|re-?verify|confirm your (details|information|identity)/i, pts: 14, title: "Asks you to re-confirm identity/KYC details" },
    { re: /prize|winner|lottery|refund of|gift voucher|free recharge/i, pts: 12, title: "Lures with a prize/refund" },
    { re: /click (here|the link|below)|tap (here|below)|open this link/i, pts: 8, title: "Directs you to click a link" },
    { re: /\b(in|from) (your )?(bank|sbi|hdfc|icici|irctc|india post|fedex|dhl)\b/i, pts: 8, title: "Impersonates a bank/service in the message body" },
    { re: /dear (customer|user|valued)|sir\/madam/i, pts: 4, title: "Generic greeting (never uses your name)" }
  ];
  var URL_IN_TEXT_RE = /https?:\/\/[^\s<>"')]+|[a-z0-9-]+\.[a-z]{2,}(?:\/[^\s<>"')])?/gi;

  function extractUrls(text) {
    var found = (String(text || "").match(URL_IN_TEXT_RE) || [])
      .map(function (u) { return u.replace(/[.,;]+$/, ""); });
    return Array.from(new Set(found)).filter(function (u) { return F.registrableDomain(F.parseUrl(u).hostname).indexOf(".") !== -1; });
  }

  function analyseText(text, opts) {
    opts = opts || {};
    var body = String(text || "");
    var urls = extractUrls(body);
    var textReasons = [], textPts = 0;
    TEXT_SIGNALS.forEach(function (s) {
      if (s.re.test(body)) { textPts += s.pts; textReasons.push({ title: s.title, pts: s.pts }); }
    });
    var urlResults = urls.map(function (u) {
      var r = analyseUrl(u.indexOf("://") === -1 ? "http://" + u : u, opts);
      return { url: u, score: r.score, verdict: r.verdict.label, level: r.verdict.level, reasons: r.reasons.slice(0, 3) };
    });
    var maxUrl = urlResults.reduce(function (m, r) { return Math.max(m, r.score); }, 0);
    var hasPhone = /(\+91[\s-]?)?\b\d{10}\b|1800|helpline|call (us|now|at)/i.test(body);
    if (hasPhone) textPts += 4;
    var combined = Math.min(1, Math.max(maxUrl * (urls.length ? 1 : 0), textPts / 100, (maxUrl + textPts / 200) * (urls.length ? 1 : 0)));
    if (urls.length && textPts > 0) combined = Math.min(1, combined + textPts / 400);
    return {
      urls: urlResults, textSignals: textReasons, textPoints: textPts,
      score: combined, verdict: verdictFor(combined, opts.thresholds),
      note: urls.length ? "URLs were score-checked without visiting them (URL features only)."
                        : "No link found — verdict is based on the message wording alone."
    };
  }

  /* ---- Opt-in RDAP domain-age (shares ONLY the domain with the lookup server) ---- */
  async function lookupDomainAge(host) {
    var domain = F.registrableDomain(host);
    var res = await fetch("https://rdap.org/domain/" + encodeURIComponent(domain), { credentials: "omit" });
    if (!res.ok) throw new Error("RDAP lookup failed (HTTP " + res.status + ")");
    var data = await res.json();
    var events = data.events || [];
    var reg = events.filter(function (e) { return e.eventAction === "registration"; })[0];
    if (!reg || !reg.eventDate) return { domain: domain, registeredAt: null, ageDays: null };
    var ageDays = Math.max(0, Math.floor((Date.now() - new Date(reg.eventDate).getTime()) / 86400000));
    return { domain: domain, registeredAt: reg.eventDate, ageDays: ageDays };
  }

  var api = {
    DEFAULT_THRESHOLDS: DEFAULT_THRESHOLDS,
    POPULAR_DISCOUNT: POPULAR_DISCOUNT, TRUSTED_DISCOUNT: TRUSTED_DISCOUNT,
    loadModel: loadModel, setModel: setModel, getModel: getModel,
    predictProbability: predictProbability, predictOnnx: predictOnnx,
    verdictFor: verdictFor, explain: explain, REASON_RULES: REASON_RULES,
    applyAdjustments: applyAdjustments, analyseVector: analyseVector,
    analyseUrl: analyseUrl, analysePage: analysePage,
    analyseText: analyseText, extractUrls: extractUrls, TEXT_SIGNALS: TEXT_SIGNALS,
    analyseUrlUS: analyseUrl, analyzeUrl: analyseUrl, analyzePage: analysePage, analyzeText: analyseText,
    lookupDomainAge: lookupDomainAge, sigmoid: sigmoid
  };
  global.PhishGuardModel = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof self !== "undefined" ? self : this);
