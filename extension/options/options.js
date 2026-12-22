/* PhishGuard options: thresholds, behaviour toggles, trusted sites, model/privacy info. */
(function () {
  "use strict";
  var F = window.PhishGuardFeatures, M = window.PhishGuardModel;
  var SETTINGS_KEY = "phishguard.settings.v1", TRUSTED_KEY = "phishguard.trusted.v1",
      HISTORY_KEY = "phishguard.history.v1";
  var DEFAULTS = {
    thresholds: { suspicious: 0.40, phishing: 0.75 },
    popularDiscount: true, mutationRescan: true, blockSubmitWarning: true,
    showBanner: true, rdapEnabled: false, bannerPhishingOnly: false
  };
  var settings = JSON.parse(JSON.stringify(DEFAULTS));
  var trusted = [];

  function $(id) { return document.getElementById(id); }
  function readSettings(o) {
    var s = o && o[SETTINGS_KEY];
    settings = Object.assign(JSON.parse(JSON.stringify(DEFAULTS)), s || {},
      { thresholds: Object.assign({}, DEFAULTS.thresholds, (s && s.thresholds) || {}) });
  }
  function paint() {
    $("thSuspicious").value = Math.round(settings.thresholds.suspicious * 100);
    $("thPhishing").value = Math.round(settings.thresholds.phishing * 100);
    $("thSuspiciousVal").textContent = Math.round(settings.thresholds.suspicious * 100);
    $("thPhishingVal").textContent = Math.round(settings.thresholds.phishing * 100);
    $("optBanner").checked = !!settings.showBanner;
    $("optBannerPhishOnly").checked = !!settings.bannerPhishingOnly;
    $("optBlockSubmit").checked = !!settings.blockSubmitWarning;
    $("optMutation").checked = !!settings.mutationRescan;
    $("optPopular").checked = !!settings.popularDiscount;
    $("optRdap").checked = !!settings.rdapEnabled;
    renderTrusted();
  }
  function renderTrusted() {
    var ul = $("trustList"); ul.innerHTML = "";
    trusted.forEach(function (d) {
      var li = document.createElement("li");
      var span = document.createElement("span"); span.textContent = d;
      var btn = document.createElement("button"); btn.type = "button"; btn.title = "Remove " + d; btn.textContent = "×";
      btn.addEventListener("click", function () {
        trusted = trusted.filter(function (x) { return x !== d; });
        chrome.storage.local.set({ [TRUSTED_KEY]: trusted }).then(renderTrusted);
      });
      li.appendChild(span); li.appendChild(btn); ul.appendChild(li);
    });
    $("trustEmpty").hidden = trusted.length !== 0;
  }
  function collect() {
    settings.thresholds.suspicious = parseInt($("thSuspicious").value, 10) / 100;
    settings.thresholds.phishing = parseInt($("thPhishing").value, 10) / 100;
    settings.showBanner = $("optBanner").checked;
    settings.bannerPhishingOnly = $("optBannerPhishOnly").checked;
    settings.blockSubmitWarning = $("optBlockSubmit").checked;
    settings.mutationRescan = $("optMutation").checked;
    settings.popularDiscount = $("optPopular").checked;
    settings.rdapEnabled = $("optRdap").checked;
  }
  function validate() {
    var ok = settings.thresholds.suspicious < settings.thresholds.phishing;
    $("thError").hidden = ok;
    $("saveAll").disabled = !ok;
    return ok;
  }
  ["thSuspicious", "thPhishing"].forEach(function (id) {
    $(id).addEventListener("input", function () {
      $("thSuspiciousVal").textContent = $("thSuspicious").value;
      $("thPhishingVal").textContent = $("thPhishing").value;
      collect(); validate();
    });
  });
  $("saveAll").addEventListener("click", async function () {
    collect();
    if (!validate()) return;
    await chrome.storage.local.set({ [SETTINGS_KEY]: settings, [TRUSTED_KEY]: trusted });
    $("saveMsg").hidden = false;
    setTimeout(function () { $("saveMsg").hidden = true; }, 1800);
  });
  $("trustAdd").addEventListener("click", addTrusted);
  $("trustInput").addEventListener("keydown", function (e) { if (e.key === "Enter") { e.preventDefault(); addTrusted(); } });
  async function addTrusted() {
    var raw = $("trustInput").value.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0].split(":")[0];
    if (!raw || raw.indexOf(".") === -1) return;
    var reg = F.registrableDomain(raw);
    if (trusted.indexOf(reg) === -1) trusted = trusted.concat(reg);
    $("trustInput").value = "";
    await chrome.storage.local.set({ [TRUSTED_KEY]: trusted });
    renderTrusted();
  }
  $("exportHistory").addEventListener("click", async function () {
    var o = await chrome.storage.local.get([HISTORY_KEY]);
    var blob = new Blob([JSON.stringify({ exportedAt: new Date().toISOString(), history: o[HISTORY_KEY] || [] }, null, 2)], { type: "application/json" });
    var a = document.createElement("a");
    a.href = URL.createObjectURL(blob); a.download = "phishguard-scan-history.json"; a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
  });
  $("clearHistory").addEventListener("click", async function () {
    await chrome.storage.local.remove([HISTORY_KEY]);
    $("clearHistory").textContent = "History cleared ✓";
    setTimeout(function () { $("clearHistory").textContent = "Clear scan history"; }, 1600);
  });
  $("openChecker").addEventListener("click", function () {
    chrome.tabs.create({ url: chrome.runtime.getURL("checker/checker.html") });
  });

  async function paintModelInfo() {
    var dl = $("modelInfo");
    try {
      var m = await M.loadModel();
      var rows = [
        ["Model version", m.version || "—"],
        ["Algorithm", "Gradient-boosted decision trees (offline training, local JS inference)"],
        ["Trees / signals", m.trees.length + " trees · " + F.FEATURE_NAMES.length + " features"],
        ["Model file", "shared/model.json (model.onnx LightGBM export also bundled)"],
        ["Verdict bands", "Safe < " + Math.round((m.thresholds || settings.thresholds).suspicious * 100) + "% · Phishing ≥ " + Math.round((m.thresholds || settings.thresholds).phishing * 100) + "%"],
        ["Popular domains", F.POPULAR_DOMAINS.length + " bundled (score lowered, never skipped)"],
        ["Brands monitored", Object.keys(F.BRANDS).length + " (typosquat + mismatch checks)"]
      ];
      dl.innerHTML = rows.map(function (r) {
        return "<dt>" + r[0] + "</dt><dd></dd>";
      }).join("");
      Array.prototype.forEach.call(dl.querySelectorAll("dd"), function (dd, i) { dd.textContent = rows[i][1]; });
    } catch (e) {
      dl.innerHTML = "<dt>Model</dt><dd>Failed to load (" + e.message + ")</dd>";
    }
  }

  document.addEventListener("DOMContentLoaded", async function () {
    var o = await chrome.storage.local.get([SETTINGS_KEY, TRUSTED_KEY]);
    readSettings(o);
    trusted = o[TRUSTED_KEY] || [];
    paint(); validate();
    paintModelInfo();
  });
})();
