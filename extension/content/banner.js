/*!
 * PhishGuard warning banner + pre-submit interstitial (Shadow DOM isolated).
 * -------------------------------------------------------------------------
 * Loaded before contentscript.js via the manifest. Exposes:
 *   PhishGuardBanner.show({ level, label, pct, message, topReason,
 *                           container?, onLeave, onDismiss, onDetails })
 *   PhishGuardBanner.hide()
 *   PhishGuardBanner.showInterstitial({ pct, reason, onBack, onProceed })
 *
 * Motion: the banner slides down from the top (transform only, 280ms ease-out).
 * Buttons are wired synchronously at insertion — they work immediately, even
 * mid-animation. No animation ever delays showing the warning. Under
 * prefers-reduced-motion the banner simply appears in its final position.
 * Page styles cannot reach inside the shadow root; our styles cannot leak out.
 */
(function (global) {
  "use strict";

  var CSS = [
    ":host{all:initial}",
    /* tokens — mirrored from popup.css by design (shadow roots can't share them) */
    ":root{}",
    ".pg-root{",
    " --pg-bg:#0A0A0A;--pg-panel:#151515;--pg-line:#263449;--pg-ink:#E8EEF6;--pg-muted:#A9B6C6;",
    " --pg-accent:#1CA9E0;--pg-safe:#1CA9E0;--pg-suspicious:#FFB020;--pg-phishing:#FF2E88;",
    " --pg-ease-out:cubic-bezier(.22,1,.36,1);--pg-ease-in-out:cubic-bezier(.65,0,.35,1);",
    " font-family:'Atkinson Hyperlegible',system-ui,-apple-system,'Segoe UI',sans-serif;color:var(--pg-ink);",
    "}",
    ".banner{display:flex;gap:12px;align-items:center;padding:12px 16px;",
    " background:linear-gradient(180deg,#151515,#0A0A0A);color:var(--pg-ink);",
    " border-bottom:1px solid var(--pg-line);box-shadow:0 12px 32px rgba(0,0,0,.45);",
    " animation:pg-slide-down 280ms var(--pg-ease-out) both;will-change:transform}",
    ".banner.level-phishing{border-bottom-color:rgba(255,46,136,.65);box-shadow:0 12px 32px rgba(0,0,0,.45),inset 3px 0 0 var(--pg-phishing),0 1px 0 rgba(255,46,136,.35)}",
    ".banner.level-suspicious{border-bottom-color:rgba(255,176,32,.55);box-shadow:0 12px 32px rgba(0,0,0,.45),inset 3px 0 0 var(--pg-suspicious)}",
    "@keyframes pg-slide-down{from{transform:translateY(-102%)}to{transform:translateY(0)}}",
    ".icon{flex:none;width:30px;height:30px}",
    ".icon svg{width:100%;height:100%;overflow:visible}",
    ".icon .shield{fill:none;stroke-width:2.6;stroke-linejoin:round}",
    ".level-phishing .icon .shield{stroke:var(--pg-phishing);fill:rgba(255,46,136,.14)}",
    ".level-suspicious .icon .shield{stroke:var(--pg-suspicious);fill:rgba(255,176,32,.12)}",
    ".icon .bang{fill:none;stroke-width:3.2;stroke-linecap:round}",
    ".level-phishing .icon .bang{stroke:var(--pg-phishing)}",
    ".level-suspicious .icon .bang{stroke:var(--pg-suspicious)}",
    ".icon .dot{stroke:none}",
    ".level-phishing .icon .dot{fill:var(--pg-phishing)}",
    ".level-suspicious .icon .dot{fill:var(--pg-suspicious)}",
    ".level-phishing .icon{filter:drop-shadow(0 0 6px rgba(255,46,136,.5))}",
    ".texts{flex:1;min-width:0}",
    ".title{font-size:15px;font-weight:800;line-height:1.3}",
    ".title .pct{font-variant-numeric:tabular-nums}",
    ".msg{font-size:13px;color:var(--pg-muted);line-height:1.45}",
    ".actions{display:flex;gap:8px;align-items:center;flex:none}",
    "button{font-family:inherit;border-radius:999px;padding:8px 15px;font-size:13px;font-weight:700;cursor:pointer;",
    " transition:transform 120ms var(--pg-ease-out),background-color 120ms,border-color 120ms,box-shadow 120ms}",
    "button:hover{transform:translateY(-1px)}",
    "button:active{transform:scale(.97)}",
    "button:focus-visible{outline:none;box-shadow:0 0 0 2px var(--pg-bg),0 0 0 4px var(--pg-accent)}",
    ".btn-leave{border:1px solid transparent;color:#1A060B}",
    ".level-phishing .btn-leave{background:var(--pg-phishing)}",
    ".level-phishing .btn-leave:hover{background:#FF7AB3}",
    ".level-suspicious .btn-leave{background:var(--pg-suspicious)}",
    ".level-suspicious .btn-leave:hover{background:#FFC95E}",
    ".btn-why{background:transparent;color:var(--pg-accent);border:1px solid rgba(28,169,224,.5)}",
    ".btn-why:hover{background:rgba(28,169,224,.10)}",
    ".btn-dismiss{background:transparent;color:var(--pg-muted);border:1px solid var(--pg-line)}",
    ".btn-dismiss:hover{color:var(--pg-ink);border-color:#3B4F6B}",
    /* interstitial */
    ".scrim{position:absolute;inset:0;background:rgba(4,6,11,.82);display:flex;align-items:center;justify-content:center;padding:20px;",
    " animation:pg-fade 180ms var(--pg-ease-out) both}",
    "@keyframes pg-fade{from{opacity:0}to{opacity:1}}",
    ".card{max-width:520px;width:100%;background:var(--pg-panel);border:1px solid var(--pg-line);border-top:3px solid var(--pg-phishing);",
    " border-radius:16px;padding:26px;color:var(--pg-ink);box-shadow:0 24px 64px rgba(0,0,0,.6);",
    " animation:pg-card-in 200ms var(--pg-ease-out) both}",
    "@keyframes pg-card-in{from{opacity:0;transform:translateY(8px) scale(.98)}to{opacity:1;transform:none}}",
    ".card .icon{width:38px;height:38px;margin-bottom:6px}",
    ".card .icon .shield{stroke:var(--pg-phishing);fill:rgba(255,46,136,.14)}",
    ".card .icon .bang{stroke:var(--pg-phishing)}",
    ".card .icon .dot{fill:var(--pg-phishing);stroke:none}",
    ".card h2{margin:6px 0 8px;font-size:22px;line-height:1.25}",
    ".card p{margin:0;font-size:15px;line-height:1.55;color:var(--pg-muted)}",
    ".card p strong{color:var(--pg-ink)}",
    ".card .row{display:flex;gap:10px;margin-top:20px;flex-wrap:wrap}",
    ".btn-back{background:var(--pg-phishing);color:#1A060B;border:1px solid transparent;padding:12px 20px}",
    ".btn-back:hover{background:#FF7AB3}",
    ".btn-proceed{background:transparent;color:var(--pg-ink);border:1px solid var(--pg-line);padding:12px 20px}",
    ".btn-proceed:hover{border-color:#3B4F6B}",
    "@media (prefers-reduced-motion: reduce){",
    " .banner,.scrim,.card{animation:none !important}",
    " button:hover,button:active{transform:none}",
    "}"
  ].join("\n");

  /* Bundled Atkinson faces when running inside the extension (no-op on web pages). */
  var FONT_FACE = "";
  try {
    if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.getURL) {
      FONT_FACE =
        "@font-face{font-family:'Atkinson Hyperlegible';font-weight:400;src:url('" + chrome.runtime.getURL("fonts/atkinson-hyperlegible-400-latin.woff2") + "') format('woff2')}" +
        "@font-face{font-family:'Atkinson Hyperlegible';font-weight:700;src:url('" + chrome.runtime.getURL("fonts/atkinson-hyperlegible-700-latin.woff2") + "') format('woff2')}";
    }
  } catch (e) { FONT_FACE = ""; }

  var SHIELD_SVG =
    '<svg viewBox="0 0 48 48" aria-hidden="true">' +
    '<path class="shield" d="M24 4 40 10v13c0 10-6.8 17.4-16 21C14.8 40.4 8 33 8 23V10Z"/>' +
    '<path class="bang" d="M24 15v13"/><circle class="dot" cx="24" cy="33.5" r="2.1"/></svg>';

  var currentHost = null, currentInterstitial = null;

  function makeHost(container, zIndex) {
    var host = document.createElement("div");
    host.setAttribute("id", "phishguard-banner-host");
    host.style.cssText = container === document.documentElement
      ? "position:fixed;top:0;left:0;right:0;z-index:" + zIndex + ";"
      : "position:absolute;top:0;left:0;right:0;z-index:" + zIndex + ";";
    var root = host.attachShadow({ mode: "open" });
    var style = document.createElement("style");
    style.textContent = FONT_FACE + CSS;
    root.appendChild(style);
    container.appendChild(host);
    return { host: host, root: root };
  }
  function el(root, tag, className, text) {
    var n = document.createElement(tag);
    if (className) n.className = className;
    if (text != null) n.textContent = text;
    root.appendChild(n);
    return n;
  }

  function hide() {
    if (currentHost) { currentHost.remove(); currentHost = null; }
  }

  function show(opts) {
    opts = opts || {};
    hide();
    var level = opts.level === "suspicious" ? "suspicious" : "phishing";
    var parent = opts.container || document.documentElement;
    var made = makeHost(parent, 2147483646);
    currentHost = made.host;
    var root = made.root;

    var bar = el(root, "div", "pg-root banner level-" + level);
    var icon = document.createElement("div"); icon.className = "icon"; icon.innerHTML = SHIELD_SVG;
    bar.appendChild(icon);

    var texts = document.createElement("div"); texts.className = "texts";
    texts.setAttribute("role", "alert");
    var title = document.createElement("div"); title.className = "title";
    title.textContent = "PhishGuard: " + (opts.label || (level === "phishing" ? "Likely Phishing" : "Suspicious"));
    if (typeof opts.pct === "number") {
      var pct = document.createElement("span"); pct.className = "pct";
      pct.textContent = " — " + opts.pct + "% risk";
      title.appendChild(pct);
    }
    var msg = document.createElement("div"); msg.className = "msg";
    msg.textContent = (opts.message || "") +
      (opts.topReason ? " · Top signal: " + opts.topReason : "");
    texts.appendChild(title); texts.appendChild(msg);
    bar.appendChild(texts);

    var actions = document.createElement("div"); actions.className = "actions";
    function actionBtn(className, label, ariaLabel, handler) {
      var b = document.createElement("button");
      b.type = "button"; b.className = className; b.textContent = label;
      if (ariaLabel) b.setAttribute("aria-label", ariaLabel);
      b.addEventListener("click", handler); /* wired synchronously: works mid-animation */
      actions.appendChild(b);
      return b;
    }
    if (opts.onDetails) actionBtn("btn-why", "Why?", null, function () { opts.onDetails(); });
    actionBtn("btn-leave", "Leave site", "Leave this site now", function () {
      hide();
      if (opts.onLeave) opts.onLeave();
      else if (window.history && window.history.length > 1) window.history.back();
      else window.location.href = "https://www.google.com/";
    });
    actionBtn("btn-dismiss", "Dismiss", "Dismiss PhishGuard warning", function () {
      hide();
      if (opts.onDismiss) opts.onDismiss();
    });
    bar.appendChild(actions);
    return made.host;
  }

  function showInterstitial(opts) {
    opts = opts || {};
    if (currentInterstitial) return;
    var made = makeHost(document.documentElement, 2147483647);
    made.host.style.bottom = "0"; /* stretch host so the absolute scrim covers the viewport */
    currentInterstitial = made.host;
    var root = made.root;

    var scrim = el(root, "div", "pg-root scrim");
    var card = document.createElement("div"); card.className = "card";
    card.setAttribute("role", "alertdialog");
    card.setAttribute("aria-label", "PhishGuard blocked this sign-in");
    var icon = document.createElement("div"); icon.className = "icon"; icon.innerHTML = SHIELD_SVG;
    card.appendChild(icon);

    var h = document.createElement("h2"); h.textContent = "PhishGuard blocked this sign-in";
    card.appendChild(h);
    var p = document.createElement("p");
    p.appendChild(document.createTextNode("This page scored "));
    var strong = document.createElement("strong");
    strong.textContent = (opts.pct != null ? opts.pct : "?") + "% phishing risk";
    p.appendChild(strong);
    p.appendChild(document.createTextNode(" and this form asks for sensitive details" +
      (opts.reason ? " (" + String(opts.reason).toLowerCase() + ")" : "") +
      ". If you did not expect to sign in here, go back now."));
    card.appendChild(p);

    var row = document.createElement("div"); row.className = "row";
    function done(proceed) {
      if (currentInterstitial === made.host) { made.host.remove(); currentInterstitial = null; }
      if (proceed && opts.onProceed) opts.onProceed();
      if (!proceed && opts.onBack) opts.onBack();
    }
    var backBtn = document.createElement("button");
    backBtn.type = "button"; backBtn.className = "btn-back"; backBtn.textContent = "Go back safely";
    backBtn.addEventListener("click", function () { done(false); });
    var proceedBtn = document.createElement("button");
    proceedBtn.type = "button"; proceedBtn.className = "btn-proceed";
    proceedBtn.textContent = "I understand — proceed anyway";
    proceedBtn.addEventListener("click", function () { done(true); });
    row.appendChild(backBtn); row.appendChild(proceedBtn);
    card.appendChild(row);
    scrim.appendChild(card);
    if (backBtn.focus) { try { backBtn.focus({ preventScroll: true }); } catch (e) {} }
  }

  var api = { show: show, hide: hide, showInterstitial: showInterstitial };
  global.PhishGuardBanner = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof self !== "undefined" ? self : this);
