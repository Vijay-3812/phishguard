/* PhishGuard live demo — same engine as the extension (shared/features.js + model.js). */
(function () {
  "use strict";
  var F = window.PhishGuardFeatures, M = window.PhishGuardModel;
  var preset = "urlonly";
  var PAGE_PRESETS = {
    urlonly: {},
    legit: {
      has_password_field: 1, password_field_count: 1, has_login_form: 1, form_count: 1,
      external_link_ratio: 0.12, external_resource_ratio: 0.25, empty_link_ratio: 0.02,
      hidden_input_count: 1
    },
    phishkit: {
      has_password_field: 1, password_field_count: 2, has_card_field: 1, has_login_form: 1,
      form_count: 2, form_posts_external_ratio: 1.0, insecure_form_action: 1, combo_risk_flag: 1,
      is_http_page: 1, iframe_count: 2, has_hidden_iframe: 1, brand_mismatch_page: 1,
      external_link_ratio: 0.72, external_resource_ratio: 0.85, empty_link_ratio: 0.34,
      hidden_input_count: 9, blocks_context_menu: 1, favicon_mismatch: 1
    }
  };
  var URL_SIGNAL_INFO = [
    ["url_length", "Overall address length"], ["host_length", "Domain length"],
    ["path_length", "Path + query length"], ["path_depth", "Nested path segments"],
    ["subdomain_count", "Subdomain levels"], ["has_ip_host", "Raw IP address as host"],
    ["has_at_symbol", "“@” trick"], ["hyphen_count", "Hyphens in host/path"],
    ["digit_ratio", "Digit density"], ["percent_encoding_count", "Percent-encoded characters"],
    ["is_punycode", "xn-- homograph domain"], ["non_standard_port", "Non-standard port"],
    ["suspicious_tld", "Abuse-prone ending (.xyz, .top…)"],
    ["brand_mismatch", "Brand word in a non-brand domain"],
    ["brand_edit_distance", "Edit distance to known brands (typosquat)"],
    ["is_url_shortener", "URL shortener host"], ["suspicious_keyword_count", "login / verify / secure… wording"],
    ["uses_https", "HTTPS in use"]
  ];
  var PAGE_SIGNAL_INFO = [
    ["has_password_field", "Password field present"], ["password_field_count", "Number of password fields"],
    ["has_card_field", "Card/payment field present"], ["has_login_form", "Login-style form"],
    ["form_posts_external_ratio", "Forms submitting off-domain"],
    ["insecure_form_action", "Insecure/JavaScript form action"], ["is_http_page", "Served over HTTP"],
    ["iframe_count", "Embedded iframes"], ["has_hidden_iframe", "Hidden iframe"],
    ["brand_mismatch_page", "Title/logo brand ≠ domain"],
    ["external_link_ratio", "Off-site link share"], ["external_resource_ratio", "Off-site resource share"],
    ["empty_link_ratio", "Dead (# / javascript:) links"],
    ["hidden_input_count", "Hidden form fields"], ["blocks_context_menu", "Right-click blocked"],
    ["favicon_mismatch", "Favicon belongs to another brand"], ["form_count", "Number of forms"],
    ["combo_risk_flag", "Sensitive data → external/insecure form"]
  ];

  function $(id) { return document.getElementById(id); }
  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function fmt(v) { return typeof v === "number" ? (Math.round(v * 100) / 100).toString() : String(v); }

  function reasonHtml(result) {
    var reasons = (result.reasons || []).filter(function (r) { return r.feature !== "_adjustment"; }).slice(0, 6);
    if (!reasons.length) return "<p class='kv'>No strong risk signals stood out in this scan.</p>";
    return "<ul class='reasons'>" + reasons.map(function (r) {
      return "<li><strong>" + esc(r.title) + "</strong>" +
        (r.detail ? " <span class='reason-detail'>" + esc(r.detail) + "</span>" : "") + "</li>";
    }).join("") + "</ul>";
  }
  function adjHtml(result) {
    var adj = (result.reasons || []).filter(function (r) { return r.feature === "_adjustment"; });
    return adj.length ? "<div class='kv muted'>" + adj.map(function (r) { return esc(r.title); }).join("<br>") + "</div>" : "";
  }
  function verdictCard(result, url, extra) {
    var v = result.verdict;
    return '<article class="result-card ' + v.level + '">' +
      '<div class="result-top"><div class="meter"><i style="width:' + v.pct + '%"></i></div>' +
      '<div><div class="verdict-big" style="color:' + v.color + '">' + esc(v.label) + " — " + v.pct + "% risk</div>" +
      '<div class="result-url">' + esc(url) + "</div></div></div>" +
      "<p class='kv'><strong>" + esc(v.message) + "</strong></p>" + reasonHtml(result) + adjHtml(result) + (extra || "") + "</article>";
  }

  function renderFeatures(dict) {
    var html = "";
    F.FEATURE_NAMES.forEach(function (name, i) {
      var v = dict[name];
      var hot = (i >= 18 && PAGE_PRESETS[preset] && PAGE_PRESETS[preset][name]) ||
                (name === "brand_mismatch" && v === 1) || (name === "has_ip_host" && v === 1);
      html += "<div><span>" + esc(name) + "</span><b class='" + (hot ? "hot" : "") + "'>" + esc(fmt(v)) + "</b></div>";
    });
    $("featTable").innerHTML = html;
  }

  async function runScan() {
    var url = $("urlInput").value.trim();
    if (!url) { $("urlInput").focus(); return; }
    if (url.indexOf("://") === -1) url = "https://" + url;
    $("scanOutput").innerHTML = "<div class='empty-state'>Scoring locally…</div>";
    await M.loadModel("shared/model.json");
    var page = PAGE_PRESETS[preset] || {};
    var result = preset === "urlonly" ? M.analyseUrl(url) : M.analysePage(url, page);
    $("scanOutput").innerHTML = verdictCard(result, url,
      "<p class='kv muted'>" + (preset === "urlonly"
        ? "URL-only mode — exactly what the right-click link checker sees. In the extension, open the page and press Rescan for the full 36-signal verdict."
        : "Simulated page signals: <strong>" + esc(preset === "legit" ? "a normal bank login page" : "a phishing-kit page (password form posting off-domain, hidden iframe, brand-mismatched title…)") + "</strong>. The live extension extracts these from the real DOM.") + "</p>");
    renderFeatures(result.features);
  }
  $("scanBtn").addEventListener("click", runScan);
  $("urlInput").addEventListener("keydown", function (e) { if (e.key === "Enter") runScan(); });
  document.querySelectorAll(".preset").forEach(function (b) {
    b.addEventListener("click", function () {
      document.querySelectorAll(".preset").forEach(function (x) { x.classList.remove("active"); });
      b.classList.add("active"); preset = b.dataset.preset;
      if ($("urlInput").value.trim()) runScan();
    });
  });
  document.querySelectorAll(".sample").forEach(function (b) {
    b.addEventListener("click", function () { $("urlInput").value = b.dataset.url; runScan(); });
  });

  /* ---- signals lists ---- */
  function fillSignals(elId, info) {
    $(elId).innerHTML = info.map(function (s) {
      return "<li><code>" + esc(s[0]) + "</code> <span class='muted'>— " + esc(s[1]) + "</span></li>";
    }).join("");
  }
  fillSignals("urlSignals", URL_SIGNAL_INFO);
  fillSignals("pageSignals", PAGE_SIGNAL_INFO);

  /* ---- message text ---- */
  var SCAM = "URGENT NOTICE: Your SBI account will be SUSPENDED within 2 hours due to incomplete KYC. " +
    "Verify your details immediately at http://sbi-kyc-update.xyz/login and share the OTP sent to you. " +
    "Helpline 1800-123-4567";
  $("textSample").addEventListener("click", function () { $("textInput").value = SCAM; });
  $("textCheck").addEventListener("click", async function () {
    var text = $("textInput").value;
    if (!text.trim()) { $("textOutput").innerHTML = "<div class='empty-state'>Paste a message first.</div>"; return; }
    await M.loadModel("shared/model.json");
    var r = M.analyseText(text);
    var sigs = r.textSignals.length
      ? "<div class='text-signals'>" + r.textSignals.map(function (s) {
          return "<span class='sig'>! " + esc(s.title) + " (+" + s.pts + ")</span>"; }).join("") + "</div>"
      : "<p class='kv'>No impersonation / urgency / OTP-pressure signals in the wording.</p>";
    var links = r.urls.length
      ? r.urls.map(function (u) {
          return "<div class='kv'>Link checked (not visited): <code>" + esc(u.url) + "</code> — <strong>" +
            esc(u.verdict) + " (" + Math.round(u.score * 100) + "%)</strong></div>";
        }).join("")
      : "<p class='kv'>No links found in the message.</p>";
    $("textOutput").innerHTML = verdictCard({ verdict: r.verdict, reasons: [] },
      r.urls.length ? r.urls[0].url : "(message wording only)",
      "<div>" + sigs + links + "<p class='kv muted'>" + esc(r.note) + "</p></div>");
  });

  /* ---- QR ---- */
  function decodeImageData(d) {
    if (typeof jsQR === "undefined") return null;
    var c = jsQR(d.data, d.width, d.height, { inversionAttempts: "attemptBoth" });
    return c && c.data ? c.data : null;
  }
  function handleQr(textValue) {
    var t = String(textValue || "").trim();
    if (!t) { $("qrOutput").innerHTML = "<div class='empty-state'>No QR code could be read. Try a sharper, straight-on image.</div>"; return; }
    if (/https?:\/\//i.test(t) || /^[a-z0-9.-]+\.[a-z]{2,}/i.test(t)) {
      $("urlInput").value = t;
      document.querySelectorAll(".preset").forEach(function (x) { x.classList.toggle("active", x.dataset.preset === "urlonly"); });
      preset = "urlonly"; runScan();
      $("qrOutput").innerHTML = "<div class='empty-state'>Decoded QR link sent to the scanner above — <strong>checked, not opened</strong>.</div>";
      document.getElementById("scanner").scrollIntoView({ behavior: "smooth" });
    } else {
      $("textInput").value = t; $("textCheck").click();
      $("qrOutput").innerHTML = "<div class='empty-state'>Decoded QR text analysed as a message below-left.</div>";
    }
  }
  function decodeFile(file) {
    if (!file) return;
    var img = new Image(), url = URL.createObjectURL(file);
    img.onload = function () {
      var canvas = document.createElement("canvas");
      canvas.width = img.naturalWidth; canvas.height = img.naturalHeight;
      var ctx = canvas.getContext("2d", { willReadFrequently: true });
      ctx.drawImage(img, 0, 0);
      handleQr(decodeImageData(ctx.getImageData(0, 0, canvas.width, canvas.height)));
      URL.revokeObjectURL(url);
    };
    img.onerror = function () { $("qrOutput").innerHTML = "<div class='empty-state'>That file could not be read as an image.</div>"; };
    img.src = url;
  }
  var dz = $("dropZone"), fi = $("qrFile");
  dz.addEventListener("click", function () { fi.click(); });
  fi.addEventListener("change", function () { decodeFile(fi.files[0]); });
  ["dragenter", "dragover"].forEach(function (ev) { dz.addEventListener(ev, function (e) { e.preventDefault(); dz.classList.add("drag"); }); });
  ["dragleave", "drop"].forEach(function (ev) { dz.addEventListener(ev, function (e) { e.preventDefault(); dz.classList.remove("drag"); }); });
  dz.addEventListener("drop", function (e) { decodeFile(e.dataTransfer.files && e.dataTransfer.files[0]); });
  document.addEventListener("paste", function (e) {
    var items = (e.clipboardData || {}).items || [];
    for (var i = 0; i < items.length; i++) if (items[i].type.indexOf("image") === 0) { decodeFile(items[i].getAsFile()); return; }
  });

  /* ---- metrics ---- */
  async function loadMetrics() {
    try {
      var res = await fetch("api/metrics");
      if (!res.ok) throw new Error("HTTP " + res.status);
      var m = await res.json();
      var tbody = document.querySelector("#metricsTable tbody");
      var sizes = {
        "LightGBM (candidate A)": m.exports.model_onnx.size_bytes ? Math.round(m.exports.model_onnx.size_bytes / 1024) + " KB (ONNX)" : "—",
        "GradientBoosting-JSON (candidate B, shipped)": Math.round(m.exports.model_json.size_bytes / 1024) + " KB (JSON)",
        "MLP neural net (candidate C, comparison)": "not shipped"
      };
      tbody.innerHTML = Object.keys(m.candidates).map(function (name) {
        var t = m.candidates[name].test;
        var shipped = name.indexOf("shipped") !== -1;
        return "<tr" + (shipped ? " style='background:#ecfdf3'" : "") + "><td>" + esc(name) +
          (shipped ? " <span class='lock-chip'>SHIPPED IN EXTENSION</span>" : "") + "</td>" +
          "<td>" + t.precision + "</td><td><strong>" + t.recall + "</strong></td><td>" + t.f1 + "</td><td>" +
          t.roc_auc + "</td><td>" + m.candidates[name].latency_ms_per_sample + " ms</td><td>" +
          esc(sizes[name] || "—") + "</td></tr>";
      }).join("");
      $("metricsNote").textContent =
        "Held-out test split (n=" + m.candidates[Object.keys(m.candidates)[0]].test.n + ", domain-disjoint). " +
        "Dataset source: " + m.dataset.source + " — " + m.dataset.note + " " + m.quality_target_note;
      var top = m.feature_importance_top10 || [];
      var max = top.length ? top[0].importance : 1;
      $("importanceChart").innerHTML = top.map(function (f) {
        return "<div class='imp-row'><span class='fname'>" + esc(f.feature) + "</span>" +
          "<span class='imp-bar'><i style='width:" + Math.round((f.importance / max) * 100) + "%'></i></span>" +
          "<span class='imp-val'>" + f.importance.toFixed(3) + "</span></div>";
      }).join("");
    } catch (e) {
      document.querySelector("#metricsTable tbody").innerHTML =
        "<tr><td colspan='7' class='muted'>Training metrics unavailable (" + esc(e.message) + "). Run <code>python ml/train.py</code> to generate them.</td></tr>";
      $("importanceChart").innerHTML = "<p class='muted small'>Unavailable.</p>";
    }
  }

  async function init() {
    try {
      var model = await M.loadModel("shared/model.json");
      $("footModel").textContent = "model v" + (model.version || "?") + " · " + model.trees.length +
        " trees · " + F.FEATURE_NAMES.length + " signals · detection never leaves this device";
      $("urlInput").value = "https://paypal-secure-verify.xyz/login.php?next=%2fsecure";
      runScan();
    } catch (e) {
      $("scanOutput").innerHTML = "<div class='empty-state'>Model failed to load (" + esc(e.message) + "). Serve via <code>python3 server.py</code>.</div>";
    }
    loadMetrics();
  }
  document.addEventListener("DOMContentLoaded", init);
})();
