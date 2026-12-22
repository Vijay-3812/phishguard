/* PhishGuard motion preview driver.
 * Popup animations mirror extension/popup/popup.js; the banner uses the
 * production extension/content/banner.js (loaded before this file).
 * The scan-sequence replay is a demo affordance — in the extension, stages
 * follow real milestones with no added delay.
 */
(function () {
  "use strict";
  var CIRC = 2 * Math.PI * 52;
  var GAUGE_MS = 700;
  var COLORS = { safe: "#1CA9E0", suspicious: "#FFB020", phishing: "#FF2E88" };
  var ACCENT = "#1CA9E0";
  var STATES = {
    safe: {
      score: 0.12, label: "Safe", color: COLORS.safe,
      msg: "Looks consistent with a legitimate site",
      host: "icicibank.com", url: "https://www.icicibank.com/personal-banking/login",
      reasons: [
        { sev: 1, title: "Password field present on the bank's own domain", detail: "Form submits same-domain over HTTPS." },
        { sev: 1, title: "No hidden iframes or off-domain form posts", detail: "Page behaviour matches the address." }
      ]
    },
    suspicious: {
      score: 0.58, label: "Suspicious", color: COLORS.suspicious,
      msg: "Pause before you sign in",
      host: "bit.ly", url: "https://bit.ly/3xYzAb1",
      reasons: [
        { sev: 2, title: "Shortened link hides the real destination", detail: "The final site cannot be seen from the link text alone." },
        { sev: 2, title: "Address stuffed with login wording", detail: "3 high-pressure keywords in the URL." },
        { sev: 1, title: "Page asks for a password", detail: "Check the domain carefully before typing." }
      ]
    },
    phishing: {
      score: 0.92, label: "Likely Phishing", color: COLORS.phishing,
      msg: "Do not enter passwords or payment details",
      host: "paypal-secure-verify.xyz", url: "https://paypal-secure-verify.xyz/login.php",
      reasons: [
        { sev: 3, title: "Brand name appears in the address, but this is not that brand's domain", detail: "The address borrows a well-known brand to look trustworthy." },
        { sev: 3, title: "Password/card form sends data to another domain", detail: "Sensitive fields would leave this site when you submit." },
        { sev: 2, title: "Domain ending is commonly abused for phishing", detail: "Cheap endings such as .xyz/.top/.click appear often in scam campaigns." },
        { sev: 1, title: "Many hidden form fields", detail: "9 hidden inputs — kits hide harvested data here." }
      ]
    }
  };
  var current = "safe";
  var gaugeToken = 0, trustToken = 0, replayTimers = [];

  function $(id) { return document.getElementById(id); }
  function all(sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }
  function reduced() {
    return document.documentElement.dataset.pgReduced === "true" ||
      (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
  }
  function easeOutCubic(t) { return 1 - Math.pow(1 - t, 3); }
  function sevIcon(sev) { return sev >= 3 ? "!" : sev === 2 ? "▲" : "●"; }
  function sevClass(sev) { return "sev sev-" + Math.min(3, Math.max(1, sev || 1)); }

  /* --- gauge: WAAPI colour tween + rAF count-up, 700ms ease-out (spec 3) --- */
  function animateRisk(score01, verdictColor) {
    var token = ++gaugeToken;
    var arc = $("pmGaugeArc"), label = $("pmScore");
    arc.style.strokeDasharray = CIRC.toFixed(1);
    if (reduced() || score01 <= 0) {
      arc.style.stroke = verdictColor;
      arc.style.strokeDashoffset = (CIRC * (1 - score01)).toFixed(1);
      label.textContent = Math.round(score01 * 100) + "%";
      return;
    }
    arc.style.stroke = verdictColor;
    if (arc.animate) {
      arc.animate([{ stroke: ACCENT }, { stroke: verdictColor }],
        { duration: GAUGE_MS, easing: "cubic-bezier(.22,1,.36,1)", fill: "backwards" });
    }
    var t0 = performance.now();
    (function frame(now) {
      if (token !== gaugeToken) return;
      var t = Math.min(1, (now - t0) / GAUGE_MS);
      var shown = score01 * easeOutCubic(t);
      arc.style.strokeDashoffset = (CIRC * (1 - shown)).toFixed(1);
      label.textContent = Math.round(shown * 100) + "%";
      if (t < 1) requestAnimationFrame(frame);
    })(t0);
  }

  /* --- verdict shield replay: force-restart CSS animations (spec 4–6) --- */
  function playVerdictState(level) {
    var result = $("pmResult"), icon = $("pmVerdictIcon");
    result.classList.remove("state-safe", "state-suspicious", "state-phishing");
    void icon.offsetWidth;
    result.classList.add("state-" + level);
  }

  function toast(text) {
    var t = $("mockToast");
    t.textContent = text; t.hidden = false;
    clearTimeout(toast._timer);
    toast._timer = setTimeout(function () { t.hidden = true; }, 3400);
  }

  function renderState(key) {
    var st = STATES[key];
    current = key;
    replayTimers.forEach(clearTimeout); replayTimers = [];
    all(".state-btn").forEach(function (b) {
      b.setAttribute("aria-pressed", b.dataset.state === key ? "true" : "false");
    });
    $("pmLoading").hidden = true;
    $("pmResult").hidden = false;
    $("pmHost").textContent = st.host;
    $("mockUrl").textContent = st.url;
    $("pmVerdictLabel").textContent = st.label;
    $("pmVerdictLabel").style.color = st.color;
    $("pmVerdictMsg").textContent = st.msg;
    playVerdictState(key);
    animateRisk(st.score, st.color);
    var list = $("pmReasons"); list.innerHTML = "";
    st.reasons.forEach(function (r, i) {
      var li = document.createElement("li");
      li.style.setProperty("--n", i); /* 80ms stagger via CSS var */
      li.innerHTML = '<span class="' + sevClass(r.sev) + '">' + sevIcon(r.sev) + "</span>" +
        '<div><div class="reason-title"></div><div class="reason-detail"></div></div>';
      li.querySelector(".reason-title").textContent = r.title;
      li.querySelector(".reason-detail").textContent = r.detail;
      list.appendChild(li);
    });
  }

  /* --- scanning replay (demo only; extension stages follow real progress) --- */
  var STAGE_ORDER = ["url", "signals", "scoring"];
  var STAGE_LABELS = { url: "Checking URL", signals: "Reading page signals", scoring: "Scoring" };
  function setStage(stage) {
    var idx = STAGE_ORDER.indexOf(stage);
    $("pmScanStatus").textContent = STAGE_LABELS[stage];
    all(".scan-steps span").forEach(function (el) {
      var i = STAGE_ORDER.indexOf(el.dataset.stage);
      el.classList.toggle("done", i < idx);
      el.classList.toggle("active", i === idx);
    });
  }
  function replayScan() {
    replayTimers.forEach(clearTimeout); replayTimers = [];
    $("pmResult").hidden = true;
    $("pmLoading").hidden = false;
    setStage("url");
    if (reduced()) { renderState(current); return; }
    replayTimers.push(setTimeout(function () { setStage("signals"); }, 520));
    replayTimers.push(setTimeout(function () { setStage("scoring"); }, 1040));
    replayTimers.push(setTimeout(function () { renderState(current); }, 1560));
  }

  /* --- banner preview via production banner.js (spec 8) --- */
  function previewBanner() {
    if (!window.PhishGuardBanner) { toast("banner.js failed to load."); return; }
    var key = current === "safe" ? "phishing" : current; /* safe pages show no banner, by design */
    var st = STATES[key];
    window.PhishGuardBanner.show({
      level: key, label: st.label, pct: Math.round(st.score * 100), message: st.msg,
      topReason: st.reasons[0] ? st.reasons[0].title : null,
      container: $("mockScreen"),
      onLeave: function () { toast("↩ Leave site clicked — in Chrome this navigates you away from the page."); },
      onDismiss: function () { toast("Dismissed. The verdict stays in the popup & badge."); },
      onDetails: function () { toast("Why? opens the full verdict in the popup / checker."); }
    });
    if (current === "safe") toast("Safe pages show no banner — previewing the Phishing banner instead.");
  }

  /* --- trust morph (spec 10) --- */
  function morphTrust(isTrustedNow) {
    var btn = $("pmTrust"), label = btn.querySelector(".trust-label");
    btn.classList.toggle("is-trusted", isTrustedNow);
    var text = isTrustedNow ? "Trusted" : "Trust this site";
    if (reduced() || !label.animate) { trustToken++; label.textContent = text; return; }
    var token = ++trustToken;
    var out = label.animate([{ opacity: 1, transform: "translateY(0)" }, { opacity: 0, transform: "translateY(4px)" }],
      { duration: 120, easing: "cubic-bezier(.65,0,.35,1)", fill: "forwards" });
    out.finished.then(function () {
        out.cancel(); /* drop forwards fill so it cannot hide the label afterwards */
        if (token !== trustToken) return;
        label.textContent = text;
        label.animate([{ opacity: 0, transform: "translateY(-4px)" }, { opacity: 1, transform: "translateY(0)" }],
          { duration: 160, easing: "cubic-bezier(.22,1,.36,1)", fill: "backwards" });
      }).catch(function () { out.cancel(); if (token === trustToken) label.textContent = text; });
  }
  $("pmTrust").addEventListener("click", function () {
    var btn = $("pmTrust"), next = !btn.classList.contains("is-trusted");
    morphTrust(next);
    if (next) setTimeout(function () {
      if (btn.classList.contains("is-trusted")) btn.querySelector(".trust-label").textContent = "Remove trust";
    }, reduced() ? 0 : 320);
  });

  /* --- controls --- */
  all(".state-btn").forEach(function (b) {
    b.addEventListener("click", function () { renderState(b.dataset.state); });
  });
  $("replayScanBtn").addEventListener("click", replayScan);
  $("previewBannerBtn").addEventListener("click", previewBanner);
  $("pmRescan").addEventListener("click", replayScan);
  $("reducedToggle").addEventListener("change", function (e) {
    document.documentElement.dataset.pgReduced = e.target.checked ? "true" : "false";
    if (e.target.checked) { replayTimers.forEach(clearTimeout); replayTimers = []; if (!$("pmLoading").hidden) renderState(current); }
    else renderState(current); /* replay animations in the restored setting */
  });

  renderState("safe");
})();
