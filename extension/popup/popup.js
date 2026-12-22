/* PhishGuard popup: shows the service worker's verdict for the active tab.
 *
 * Motion notes (see popup.css tokens):
 *  - Scanning stages follow real milestones (URL known -> page signals requested
 *    -> waiting on the local model). No artificial delays are added anywhere.
 *  - Risk gauge: WAAPI colour tween (cyan -> verdict) + rAF count-up, 700ms ease-out.
 *  - Verdict shield: CSS/SVG-stroke animations per state (draw / pulse×2 / shake×1).
 *  - Nothing here delays rendering a warning; all animation is transform/opacity/stroke.
 */
(function () {
  "use strict";
  var F = window.PhishGuardFeatures, M = window.PhishGuardModel;
  var CIRC = 2 * Math.PI * 52;
  var GAUGE_MS = 700;
  var LEVEL_COLORS = { safe: "#1CA9E0", suspicious: "#FFB020", phishing: "#FF2E88" };
  var ACCENT = "#1CA9E0";
  var REDUCED = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var currentTab = null, currentResult = null, currentUrl = "", currentSettings = null;
  var trusted = [];
  var hasResultShown = false;
  var gaugeToken = 0, trustAnimToken = 0;

  function $(id) { return document.getElementById(id); }
  function send(msg) { return chrome.runtime.sendMessage(msg); }
  function easeOutCubic(t) { return 1 - Math.pow(1 - t, 3); }

  /* ---------------- scanning stages (real progress only) ---------------- */
  var STAGE_ORDER = ["url", "signals", "scoring"];
  var STAGE_LABELS = { url: "Checking URL", signals: "Reading page signals", scoring: "Scoring" };
  function setScanStage(stage) {
    var idx = STAGE_ORDER.indexOf(stage);
    $("scanStatus").textContent = STAGE_LABELS[stage] || "";
    document.querySelectorAll(".scan-steps span").forEach(function (el) {
      var i = STAGE_ORDER.indexOf(el.dataset.stage);
      el.classList.toggle("done", i < idx);
      el.classList.toggle("active", i === idx);
    });
  }
  function showScanLoading(stage) {
    $("result").hidden = true;
    $("errorBox").hidden = true;
    $("loading").hidden = false;
    if (stage) setScanStage(stage);
  }
  function hideScanLoading() { $("loading").hidden = true; }

  /* ---------------- risk gauge: arc + count-up (700ms ease-out) ---------------- */
  function animateRisk(score01, verdictColor) {
    var token = ++gaugeToken;
    var arc = $("gaugeArc"), label = $("scorePct");
    arc.style.strokeDasharray = CIRC.toFixed(1);
    if (REDUCED || score01 <= 0) {
      arc.style.stroke = verdictColor;
      arc.style.strokeDashoffset = (CIRC * (1 - score01)).toFixed(1);
      label.textContent = Math.round(score01 * 100) + "%";
      return;
    }
    arc.style.stroke = verdictColor; /* final colour underneath the tween */
    if (arc.animate) {
      arc.animate(
        [{ stroke: ACCENT }, { stroke: verdictColor }],
        { duration: GAUGE_MS, easing: "cubic-bezier(.22,1,.36,1)", fill: "backwards" });
    }
    var t0 = performance.now();
    function frame(now) {
      if (token !== gaugeToken) return; /* superseded by a newer render */
      var t = Math.min(1, (now - t0) / GAUGE_MS);
      var shown = score01 * easeOutCubic(t);
      arc.style.strokeDashoffset = (CIRC * (1 - shown)).toFixed(1);
      label.textContent = Math.round(shown * 100) + "%";
      if (t < 1) requestAnimationFrame(frame);
      else { label.textContent = Math.round(score01 * 100) + "%"; }
    }
    requestAnimationFrame(frame);
  }

  /* ---------------- verdict icon replay (draw / pulse×2 / shake×1) ---------------- */
  function playVerdictState(level) {
    var result = $("result"), icon = $("verdictIcon");
    result.classList.remove("state-safe", "state-suspicious", "state-phishing");
    void icon.offsetWidth; /* restart CSS animations */
    result.classList.add("state-" + level);
    result.style.setProperty("--verdict", LEVEL_COLORS[level] || ACCENT);
  }

  function tabIdentity() {
    return new Promise(function (res) {
      chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
        res(tabs && tabs[0] ? tabs[0] : null);
      });
    });
  }
  function sevIcon(sev) { return sev >= 3 ? "!" : sev === 2 ? "▲" : "●"; }
  function sevClass(sev) { return "sev sev-" + Math.min(3, Math.max(1, sev || 1)); }

  function renderResult(result, url, isUrlOnly) {
    currentResult = result; currentUrl = url; hasResultShown = true;
    hideScanLoading();
    $("errorBox").hidden = true; $("result").hidden = false;
    $("hostUrl").textContent = url; $("hostUrl").title = url;
    $("scanKind").textContent = isUrlOnly ? "URL-ONLY CHECK" : "FULL PAGE SCAN";
    var v = result.verdict;
    var color = LEVEL_COLORS[v.level] || v.color;
    $("verdictLabel").textContent = v.label;
    $("verdictLabel").style.color = color;
    $("verdictMsg").textContent = v.message;
    playVerdictState(v.level);
    animateRisk(result.score, color);
    var notes = result.reasons.filter(function (r) { return r.feature === "_adjustment"; })
      .map(function (r) { return r.title; });
    var adjText = notes.filter(function (t) { return /Popular-domain|trusted this site|registered/.test(t); }).join(" · ");
    $("adjustNotes").textContent = adjText;
    var list = $("reasons"); list.innerHTML = "";
    var shown = result.reasons.filter(function (r) { return r.feature !== "_adjustment"; }).slice(0, 6);
    shown.forEach(function (r, i) {
      var li = document.createElement("li");
      li.style.setProperty("--n", i); /* CSS stagger: 80ms × index */
      li.innerHTML = '<span class="' + sevClass(r.severity) + '">' + sevIcon(r.severity) + "</span>" +
        '<div><div class="reason-title"></div><div class="reason-detail"></div></div>';
      li.querySelector(".reason-title").textContent = r.title;
      li.querySelector(".reason-detail").textContent = r.detail || "";
      list.appendChild(li);
    });
    $("noReasons").hidden = shown.length !== 0;
    updateTrustButton();
    renderRdap(result, url);
  }

  /* ---------------- trust button morph ---------------- */
  function setTrustLabelInstant(text) {
    trustAnimToken++; /* cancel any in-flight morph flip */
    $("trustBtn").querySelector(".trust-label").textContent = text;
  }
  function morphTrustLabel(text) {
    var label = $("trustBtn").querySelector(".trust-label");
    if (REDUCED || !label.animate) { setTrustLabelInstant(text); return; }
    var token = ++trustAnimToken;
    var out = label.animate(
      [{ opacity: 1, transform: "translateY(0)" }, { opacity: 0, transform: "translateY(4px)" }],
      { duration: 120, easing: "cubic-bezier(.65,0,.35,1)", fill: "forwards" });
    out.finished.then(function () {
      out.cancel(); /* drop the forwards fill so it can't hide the label afterwards */
      if (token !== trustAnimToken) return;
      label.textContent = text;
      label.animate(
        [{ opacity: 0, transform: "translateY(-4px)" }, { opacity: 1, transform: "translateY(0)" }],
        { duration: 160, easing: "cubic-bezier(.22,1,.36,1)", fill: "backwards" });
    }).catch(function () { out.cancel(); if (token === trustAnimToken) label.textContent = text; });
  }
  function updateTrustButton() {
    var reg = F.registrableDomain(F.parseUrl(currentUrl).hostname);
    var isTr = trusted.indexOf(reg) !== -1;
    $("trustBtn").classList.toggle("is-trusted", isTr);
    setTrustLabelInstant(isTr ? "Remove trust" : "Trust this site");
    $("trustState").hidden = !isTr;
    if (isTr) $("trustState").textContent =
      "You trusted " + reg + ". Its score is lowered by 30 pts — but it is still scanned on every visit.";
  }

  async function renderRdap(result, url) {
    var section = $("rdapSection"), body = $("rdapBody"), btn = $("rdapBtn"), hint = $("rdapHint");
    section.hidden = false; body.hidden = true; btn.hidden = true; hint.textContent = "";
    var settings = currentSettings || {};
    var suspicious = result.verdict.level !== "safe";
    var domain = F.registrableDomain(F.parseUrl(url).hostname);
    var cached = null;
    try {
      var o = await chrome.storage.local.get(["phishguard.rdap." + domain]);
      cached = o["phishguard.rdap." + domain] || null;
    } catch (e) {}
    if (cached && cached.ageDays != null) {
      body.hidden = false;
      body.textContent = "Domain registered " + new Date(cached.registeredAt).toLocaleDateString() +
        " (" + cached.ageDays + " days ago)" + (cached.ageDays < 30 ? " — very new; score adjusted +10 pts." : ".");
      return;
    }
    if (cached) { body.hidden = false; body.textContent = "RDAP returned no registration date for this domain."; return; }
    if (!suspicious) { section.hidden = true; return; }
    if (settings.rdapEnabled) {
      btn.hidden = false;
      hint.textContent = "Opt-in lookup: only the domain name is sent to rdap.org. Nothing else leaves your device.";
    } else {
      hint.textContent = "Domain-age lookup is off (privacy default). Enable it in Settings — it shares only the domain with rdap.org, and only for suspicious pages.";
    }
  }

  async function loadTabScan(tab) {
    var o = await chrome.storage.local.get(["phishguard.tabscans.v1"]);
    var scans = o["phishguard.tabscans.v1"] || {};
    var s = scans[String(tab.id)];
    if (s && s.url === tab.url) return s;
    return null;
  }

  async function scanUrlOnly(url) {
    if (!$("loading").hidden) setScanStage("scoring");
    var resp = await send({ type: "PG_SCAN_URL", url: url });
    if (resp && resp.ok) renderResult(resp.result, url, true);
    return resp;
  }

  async function triggerPageScan(tab) {
    try {
      await chrome.tabs.sendMessage(tab.id, { type: "PG_RESCAN" });
      return true;
    } catch (e) { return false; }
  }

  function waitForTabScan(tab, tries) {
    return new Promise(function (resolve) {
      var attempt = function (n) {
        loadTabScan(tab).then(function (s) {
          if (s) resolve(s);
          else if (n <= 0) resolve(null);
          else setTimeout(function () { attempt(n - 1); }, 350);
        });
      };
      attempt(tries);
    });
  }

  async function refreshRecent() {
    var o = await chrome.storage.local.get(["phishguard.history.v1"]);
    var hist = (o["phishguard.history.v1"] || []).slice(0, 3);
    if (!hist.length) { $("recentWrap").hidden = true; return; }
    $("recentWrap").hidden = false;
    var ul = $("recent"); ul.innerHTML = "";
    hist.forEach(function (h) {
      var li = document.createElement("li");
      li.innerHTML = '<span class="dot" style="background:' + (LEVEL_COLORS[h.level] || "#7C8DA6") + '"></span>' +
        '<span class="rurl"></span><strong></strong>';
      li.querySelector(".rurl").textContent = h.url;
      li.querySelector("strong").textContent = h.score + "%";
      li.addEventListener("click", function () {
        send({ type: "PG_OPEN_CHECKER", prefill: { tab: "link", url: h.url } });
      });
      ul.appendChild(li);
    });
  }

  async function init() {
    setScanStage("url");
    try { currentSettings = (await send({ type: "PG_GET_SETTINGS" })).settings; } catch (e) {}
    try { trusted = (await send({ type: "PG_GET_TRUSTED" })).trusted || []; } catch (e) { trusted = []; }
    var tab = await tabIdentity();
    currentTab = tab;
    if (!tab || !tab.url || /^chrome(-extension)?:\/\//.test(tab.url) || tab.url.indexOf("extension://") !== -1) {
      hideScanLoading(); $("errorBox").hidden = false; $("result").hidden = true;
      if (tab && tab.url) $("fallbackUrl").value = "";
      await refreshRecent();
      return;
    }
    currentUrl = tab.url;
    var existing = await loadTabScan(tab);
    if (existing) renderFromStored(existing, tab.url, tab.id);
    /* Milestone: URL is known; now requesting page signals from the content script. */
    if (!hasResultShown) setScanStage("signals");
    var injected = await triggerPageScan(tab);
    if (injected) {
      /* Milestone: signals sent; the service worker is scoring locally. */
      if (!hasResultShown) setScanStage("scoring");
      var fresh = await waitForTabScan(tab, 8);
      if (fresh) renderFromStored(fresh, tab.url, tab.id);
      else if (!hasResultShown) await scanUrlOnly(tab.url);
    } else {
      /* content script not present (e.g. PDF viewer, store page) -> URL-only verdict */
      await scanUrlOnly(tab.url);
    }
    await refreshRecent();
  }

  function renderFromStored(stored, url, tabId) {
    var th = (currentSettings && currentSettings.thresholds) || M.DEFAULT_THRESHOLDS;
    var verdict = M.verdictFor(stored.score, th);
    renderResult({ score: stored.score, rawScore: stored.score, verdict: verdict,
                   reasons: stored.reasons || [], features: stored.features || {}, isUrlOnly: stored.isUrlOnly },
                 url, !!stored.isUrlOnly);
    void tabId;
  }

  $("rescanBtn").addEventListener("click", async function () {
    if (!currentTab) return;
    showScanLoading("signals");
    var ok = await triggerPageScan(currentTab);
    if (ok) {
      setScanStage("scoring");
      var fresh = await waitForTabScan(currentTab, 8);
      if (fresh) renderFromStored(fresh, currentUrl, currentTab.id);
      else { hideScanLoading(); $("result").hidden = false; }
    } else {
      await scanUrlOnly(currentUrl);
    }
  });

  $("trustBtn").addEventListener("click", async function () {
    var reg = F.registrableDomain(F.parseUrl(currentUrl).hostname);
    var isTr = trusted.indexOf(reg) !== -1;
    var resp = await send({ type: isTr ? "PG_UNTRUST_SITE" : "PG_TRUST_SITE", url: currentUrl });
    if (resp && resp.trusted) trusted = resp.trusted;
    /* Morph feedback first (instant), then the rescan re-renders the settled state. */
    if (!isTr) { $("trustBtn").classList.add("is-trusted"); morphTrustLabel("Trusted"); }
    else { $("trustBtn").classList.remove("is-trusted"); morphTrustLabel("Trust this site"); }
    if (currentTab) {
      var ok = await triggerPageScan(currentTab);
      if (ok) {
        var fresh = await waitForTabScan(currentTab, 8);
        if (fresh) { renderFromStored(fresh, currentUrl, currentTab.id); await refreshRecent(); return; }
      }
    }
    await scanUrlOnly(currentUrl);
  });

  $("checkerBtn").addEventListener("click", function () {
    send({ type: "PG_OPEN_CHECKER", prefill: { tab: "link", url: currentUrl } });
  });
  $("openSettings").addEventListener("click", function () { chrome.runtime.openOptionsPage(); });
  $("copyBtn").addEventListener("click", async function () {
    if (!currentResult) return;
    var v = currentResult.verdict;
    var lines = ["PhishGuard report", "URL: " + currentUrl,
      "Verdict: " + v.label + " (" + v.pct + "% risk)", v.message, ""];
    currentResult.reasons.filter(function (r) { return r.feature !== "_adjustment"; })
      .forEach(function (r) { lines.push("- " + r.title + (r.detail ? " — " + r.detail : "")); });
    lines.push("", "Scanned locally on-device by PhishGuard. No data was uploaded.");
    try {
      await navigator.clipboard.writeText(lines.join("\n"));
      $("copyBtn").textContent = "Copied ✓";
      setTimeout(function () { $("copyBtn").textContent = "Copy report"; }, 1600);
    } catch (e) { $("copyBtn").textContent = "Copy failed"; }
  });
  $("rdapBtn").addEventListener("click", async function () {
    $("rdapBtn").disabled = true; $("rdapBtn").textContent = "Looking up…";
    var resp = await send({ type: "PG_RDAP_LOOKUP", url: currentUrl });
    $("rdapBtn").disabled = false; $("rdapBtn").textContent = "Look up domain age";
    if (resp && resp.ok) {
      var age = resp.result;
      if (currentTab) { var ok = await triggerPageScan(currentTab); void ok; }
      $("rdapBody").hidden = false;
      $("rdapBody").textContent = age.ageDays == null
        ? "RDAP returned no registration date for this domain."
        : "Domain registered " + new Date(age.registeredAt).toLocaleDateString() +
          " (" + age.ageDays + " days ago)" + (age.ageDays < 30 ? " — very new." : ".") +
          " Rescan applies the young-domain adjustment.";
      $("rdapBtn").hidden = true;
    } else {
      $("rdapHint").textContent = (resp && resp.error) || "Lookup failed.";
    }
  });
  $("fallbackBtn").addEventListener("click", function () {
    var u = $("fallbackUrl").value.trim();
    if (u) { showScanLoading("url"); scanUrlOnly(u.indexOf("://") === -1 ? "https://" + u : u); }
  });

  document.addEventListener("DOMContentLoaded", init);
})();
