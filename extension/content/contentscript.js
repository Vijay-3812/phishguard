/*!
 * PhishGuard content script
 * --------------------------
 * Reads the 18 page signals from the live DOM (blueprint step 1), sends them
 * to the service worker for scoring, and renders the verdict banner.
 * Also implements the blueprint's dynamic-page defences:
 *   - MutationObserver rescan when forms/inputs appear after load
 *   - rescan on password/card focus and on form submit
 *   - a pre-submit warning so the user can go back before credentials leave
 *   - favicon / logo / title brand matching against the real domain
 * Nothing leaves the page except the numeric feature vector.
 */
(function () {
  "use strict";
  if (window.top !== window) return; // main frame only; iframes are counted, not scanned
  if (window.__phishguardInjected) return;
  window.__phishguardInjected = true;

  var F = window.PhishGuardFeatures;
  var HOST = location.hostname || "";
  var REG_DOMAIN = F ? F.registrableDomain(HOST) : HOST;
  var lastVerdict = null, lastSettings = null, scanTimer = null, observer = null;
  var dismissedForUrl = null;

  /* ---------------- page feature extraction (18 signals) ---------------- */
  function isVisible(el) {
    if (!el || el.offsetParent === null && el.getClientRects().length === 0) {
      var st = "";
      try { st = window.getComputedStyle(el).display; } catch (e) {}
      if (st === "none") return false;
    }
    try {
      var cs = window.getComputedStyle(el);
      if (cs.display === "none" || cs.visibility === "hidden") return false;
    } catch (e) {}
    return true;
  }
  function sameDomain(href) {
    try { return F.registrableDomain(new URL(href, location.href).hostname) === REG_DOMAIN; }
    catch (e) { return true; }
  }
  function isPasswordInput(el) {
    return (el.getAttribute("type") || "").toLowerCase() === "password" ||
      /pass(word|wd|phrase)/i.test(el.getAttribute("name") || "") ||
      /pass(word|wd|phrase)/i.test(el.getAttribute("id") || "") ||
      (el.getAttribute("autocomplete") || "").toLowerCase().indexOf("current-password") !== -1 ||
      (el.getAttribute("autocomplete") || "").toLowerCase().indexOf("new-password") !== -1;
  }
  function isCardInput(el) {
    var ac = (el.getAttribute("autocomplete") || "").toLowerCase();
    var name = ((el.getAttribute("name") || "") + " " + (el.getAttribute("id") || "")).toLowerCase();
    var im = (el.getAttribute("inputmode") || "").toLowerCase();
    return ac === "cc-number" || ac === "cc-csc" || ac === "cc-exp" || ac === "cc-exp-month" ||
      /cc[-_]?number|card[-_]?number|credit[-_]?card|cvv|cvc|expiry/i.test(name) || im === "numeric" && /card|cc/i.test(name);
  }
  function formHasSensitive(form) {
    return form.querySelector('input[type="password"], input[autocomplete*="password" i], input[autocomplete^="cc-" i], input[name*="card" i], input[name*="cc" i]');
  }
  function pageBrandMismatch() {
    var official = F.brandOfDomain(HOST);
    var titleBrand = F.detectBrandInText(document.title || "");
    /* logo heuristic: largest image whose alt/src/aria mentions a brand */
    var logoBrand = null, bestArea = 0;
    document.querySelectorAll("img").forEach(function (img) {
      var hint = ((img.alt || "") + " " + (img.src || "")).toLowerCase();
      var b = F.detectBrandInText(hint);
      if (!b) return;
      var area = (img.naturalWidth || img.width || 0) * (img.naturalHeight || img.height || 0);
      if (area > bestArea) { bestArea = area; logoBrand = b; }
    });
    var presented = titleBrand || logoBrand;
    return (presented && presented !== official) ? 1 : 0;
  }
  function faviconMismatch() {
    var link = document.querySelector('link[rel~="icon"], link[rel="shortcut icon"]');
    if (!link || !link.href) return 0;
    try {
      var favHost = new URL(link.href, location.href).hostname;
      if (REG_DOMAIN && F.registrableDomain(favHost) !== REG_DOMAIN) {
        var favBrand = F.brandOfDomain(favHost) || F.detectBrandInText(link.href);
        var ownBrand = F.brandOfDomain(HOST);
        if (favBrand && favBrand !== ownBrand) return 1;
        /* favicon hot-linked from another site while page claims a brand */
        if (pageBrandMismatch()) return 1;
      }
    } catch (e) {}
    return 0;
  }
  function blocksRightClick() {
    if (document.oncontextmenu) return 1;
    return 0;
  }

  function extractPageFeatures() {
    var inputs = Array.prototype.slice.call(document.querySelectorAll("input, select, textarea"));
    var passwordInputs = inputs.filter(isPasswordInput);
    var cardInputs = inputs.filter(isCardInput);
    var forms = Array.prototype.slice.call(document.querySelectorAll("form"));
    var externalFormPosts = 0, insecureActions = 0, hasLoginForm = 0, combo = 0;
    forms.forEach(function (form) {
      var action = form.getAttribute("action") || "";
      var method = (form.getAttribute("method") || "get").toLowerCase();
      var hasPw = !!form.querySelector('input[type="password"]');
      var sensitive = !!formHasSensitive(form);
      if (hasPw || /login|signin|sign-in|auth/i.test(action + " " + (form.id || ""))) hasLoginForm = 1;
      if (action && !sameDomain(action)) externalFormPosts++;
      var insecure = /^http:\/\//i.test(action) || /^javascript:/i.test(action) ||
        (!action && sensitive && location.protocol === "http:");
      if (insecure) insecureActions = 1;
      if (sensitive && ((action && !sameDomain(action)) || insecure)) combo = 1;
      void method;
    });
    var iframes = Array.prototype.slice.call(document.querySelectorAll("iframe"));
    var hiddenIframe = iframes.some(function (fr) {
      var w = fr.getAttribute("width"), h = fr.getAttribute("height");
      return (w !== null && parseInt(w, 10) === 0) || (h !== null && parseInt(h, 10) === 0) ||
        fr.style.display === "none" || !isVisible(fr);
    }) ? 1 : 0;

    var anchors = Array.prototype.slice.call(document.querySelectorAll("a[href]"));
    var externalLinks = 0, emptyLinks = 0;
    anchors.forEach(function (a) {
      var href = (a.getAttribute("href") || "").trim();
      if (!href || href === "#" || /^javascript:/i.test(href)) emptyLinks++;
      else if (!sameDomain(a.href)) externalLinks++;
    });
    var resources = Array.prototype.slice.call(document.querySelectorAll("img[src], script[src], link[href]"));
    var externalRes = 0;
    resources.forEach(function (r) {
      var u = r.src || r.href;
      if (u && !sameDomain(u)) externalRes++;
    });
    var hiddenInputs = inputs.filter(function (i) {
      return (i.getAttribute("type") || "").toLowerCase() === "hidden";
    }).length;

    return {
      has_password_field: passwordInputs.length ? 1 : 0,
      password_field_count: Math.min(passwordInputs.length, 5),
      has_card_field: cardInputs.length ? 1 : 0,
      has_login_form: hasLoginForm,
      form_posts_external_ratio: forms.length ? externalFormPosts / forms.length : 0,
      insecure_form_action: insecureActions,
      is_http_page: location.protocol === "http:" ? 1 : 0,
      iframe_count: Math.min(iframes.length, 10),
      has_hidden_iframe: hiddenIframe,
      brand_mismatch_page: pageBrandMismatch(),
      external_link_ratio: anchors.length ? externalLinks / anchors.length : 0,
      external_resource_ratio: resources.length ? externalRes / resources.length : 0,
      empty_link_ratio: anchors.length ? emptyLinks / anchors.length : 0,
      hidden_input_count: Math.min(hiddenInputs, 30),
      blocks_context_menu: blocksRightClick(),
      favicon_mismatch: faviconMismatch(),
      form_count: Math.min(forms.length, 10),
      combo_risk_flag: combo
    };
  }

  /* ---------------- banner + interstitial (content/banner.js, Shadow DOM) ---------------- */
  function hideBanner() { if (window.PhishGuardBanner) window.PhishGuardBanner.hide(); }
  function showBanner(result) {
    if (!window.PhishGuardBanner || dismissedForUrl === location.href) return;
    var v = result.verdict;
    window.PhishGuardBanner.show({
      level: v.level, label: v.label, pct: v.pct, message: v.message,
      topReason: result.reasons && result.reasons.length ? result.reasons[0].title : null,
      onLeave: function () {
        if (window.history && window.history.length > 1) window.history.back();
        else window.location.href = "https://www.google.com/";
      },
      onDismiss: function () { dismissedForUrl = location.href; },
      onDetails: function () {
        chrome.runtime.sendMessage({ type: "PG_OPEN_CHECKER", prefill: { tab: "link", url: location.href } });
      }
    });
  }
  function showInterstitial(form) {
    if (!window.PhishGuardBanner) return;
    window.PhishGuardBanner.showInterstitial({
      pct: lastVerdict ? lastVerdict.pct : "?",
      reason: lastVerdict && lastVerdict.reasons && lastVerdict.reasons.length ? lastVerdict.reasons[0].title : null,
      onProceed: function () {
        if (!form) return;
        form.dataset.phishguardBypass = "1"; /* bypass our own capture listener once */
        if (typeof form.requestSubmit === "function") form.requestSubmit();
        else form.submit();
      }
    });
  }

  /* ---------------- scan orchestration ---------------- */
  function scan(reason) {
    var pageFeatures;
    try { pageFeatures = extractPageFeatures(); }
    catch (e) { pageFeatures = {}; }
    chrome.runtime.sendMessage({ type: "PG_SCAN_PAGE", url: location.href, pageFeatures: pageFeatures, reason: reason },
      function (resp) {
        if (chrome.runtime.lastError || !resp || !resp.ok) return;
        lastVerdict = resp.result.verdict;
        lastVerdict.reasons = resp.result.reasons;
        lastSettings = resp.settings;
        var show = (resp.settings && resp.settings.showBanner !== false) &&
          !(resp.settings.bannerPhishingOnly && resp.result.verdict.level !== "phishing");
        /* Banner is a warning surface: suspicious/phishing always; safe pages rely on
           the toolbar badge + popup so normal browsing stays clean. */
        if (show && resp.result.verdict.level !== "safe") showBanner(resp.result);
        else hideBanner();
      });
  }
  function scheduleScan(reason) {
    if (scanTimer) clearTimeout(scanTimer);
    scanTimer = setTimeout(function () { scan(reason); }, 700);
  }

  /* MutationObserver: pages that inject a login form after load get rescanned */
  function startObserver() {
    if (observer || !window.MutationObserver) return;
    observer = new MutationObserver(function (mutations) {
      var relevant = false;
      for (var i = 0; i < mutations.length && !relevant; i++) {
        var added = mutations[i].addedNodes;
        for (var j = 0; j < added.length; j++) {
          var n = added[j];
          if (n.nodeType !== 1) continue;
          if (n.tagName === "FORM" || n.tagName === "INPUT" ||
              (n.querySelector && n.querySelector("form, input[type=password], input"))) relevant = true;
        }
      }
      if (relevant) scheduleScan("mutation");
    });
    observer.observe(document.documentElement, { childList: true, subtree: true });
  }

  document.addEventListener("focusin", function (e) {
    var t = e.target;
    if (t && (isPasswordInput(t) || isCardInput(t))) scheduleScan("sensitive-focus");
  }, true);

  document.addEventListener("submit", function (e) {
    var form = e.target;
    if (!form || form.dataset.phishguardBypass === "1") return;
    if (lastSettings && lastSettings.blockSubmitWarning === false) return;
    if (!lastVerdict) { scan("submit"); return; } // too late to block an unscanned page; scan updates banner
    var sensitive = !!formHasSensitive(form);
    if (sensitive && lastVerdict.level === "phishing") {
      e.preventDefault();
      e.stopPropagation();
      showInterstitial(form);
    } else if (lastVerdict.level === "phishing" || lastVerdict.level === "suspicious") {
      scheduleScan("submit");
    }
  }, true);

  document.addEventListener("contextmenu", function () {
    /* retained for feature fidelity: extraction re-reads document.oncontextmenu */
    scheduleScan("contextmenu");
  }, true);

  chrome.runtime.onMessage.addListener(function (msg) {
    if (msg.type === "PG_RESCAN") { dismissedForUrl = null; scan("manual"); }
    else if (msg.type === "PG_GET_FEATURES") {
      try { chrome.runtime.sendMessage({ type: "PG_SCAN_PAGE", url: location.href, pageFeatures: extractPageFeatures() }); } catch (e) {}
    }
    return false;
  });

  function startObserverIfEnabled() {
    try {
      chrome.storage.local.get(["phishguard.settings.v1"], function (o) {
        var s = o && o["phishguard.settings.v1"];
        if (!s || s.mutationRescan !== false) startObserver();
      });
    } catch (e) { startObserver(); }
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", function () { scan("initial"); startObserverIfEnabled(); });
  } else {
    scan("initial"); startObserverIfEnabled();
  }
})();
