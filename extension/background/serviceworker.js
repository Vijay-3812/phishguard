/*!
 * PhishGuard background service worker (Manifest V3)
 * ---------------------------------------------------
 * Blueprint flow: content script reads page signals -> service worker extracts
 * URL features and combines both -> local model scores 0-100% -> verdict shown.
 *
 * Privacy contract: detection is 100% on-device. The only network call anywhere
 * in the extension is the OPTIONAL, user-triggered RDAP domain-age lookup
 * (settings: off by default; only the domain name is shared, with a disclosure).
 */
importScripts("../shared/features.js", "../shared/model.js");

var F = self.PhishGuardFeatures, M = self.PhishGuardModel;
var SETTINGS_KEY = "phishguard.settings.v1";
var TRUSTED_KEY = "phishguard.trusted.v1";
var HISTORY_KEY = "phishguard.history.v1";
var TABSCAN_KEY = "phishguard.tabscans.v1";
var PENDING_KEY = "phishguard.pendingCheck.v1";

var DEFAULT_SETTINGS = {
  thresholds: { suspicious: 0.40, phishing: 0.75 },
  popularDiscount: true,          // local popular-domain list lowers (never skips) score
  mutationRescan: true,           // MutationObserver rescans after DOM change
  blockSubmitWarning: true,       // warn (and offer to go back) before sensitive submit on phishing pages
  showBanner: true,               // in-page verdict banner
  rdapEnabled: false,             // OPT-IN only; shares the domain with rdap.org
  bannerPhishingOnly: false       // false = banner for suspicious too, true = phishing only
};

var modelReady = null;
function ensureModel() {
  if (!modelReady) modelReady = M.loadModel().catch(function (e) { modelReady = null; throw e; });
  return modelReady;
}

function storageGet(keys, fallback) {
  return chrome.storage.local.get(keys).then(function (o) {
    var out = {};
    Object.keys(keys).forEach(function (k) { out[k] = o[k] !== undefined ? o[k] : fallback[k]; });
    return out;
  });
}
function getSettings() {
  return storageGet([SETTINGS_KEY], {
    [SETTINGS_KEY]: DEFAULT_SETTINGS
  }).then(function (o) { return Object.assign({}, DEFAULT_SETTINGS, o[SETTINGS_KEY] || {},
    { thresholds: Object.assign({}, DEFAULT_SETTINGS.thresholds, (o[SETTINGS_KEY] || {}).thresholds || {}) }); });
}
function getTrusted() {
  return storageGet([TRUSTED_KEY], { [TRUSTED_KEY]: [] }).then(function (o) { return o[TRUSTED_KEY] || []; });
}
async function isTrustedDomain(host) {
  var reg = F.registrableDomain(host);
  var list = await getTrusted();
  return list.indexOf(reg) !== -1;
}
async function pushHistory(entry) {
  var o = await storageGet([HISTORY_KEY], { [HISTORY_KEY]: [] });
  var hist = o[HISTORY_KEY] || [];
  hist.unshift(entry);
  await chrome.storage.local.set({ [HISTORY_KEY]: hist.slice(0, 100) });
}
async function rememberTabScan(tabId, result, url) {
  var o = await storageGet([TABSCAN_KEY], { [TABSCAN_KEY]: {} });
  var scans = o[TABSCAN_KEY] || {};
  scans[String(tabId)] = { url: url, ts: Date.now(), score: result.score,
    level: result.verdict.level, label: result.verdict.label,
    reasons: result.reasons.slice(0, 6), features: result.features, isUrlOnly: result.isUrlOnly };
  await chrome.storage.local.set({ [TABSCAN_KEY]: scans });
}
function setBadge(tabId, level) {
  var map = {
    phishing: { text: "!", color: "#d92d20" },
    suspicious: { text: "?", color: "#dc6803" },
    safe: { text: "✓", color: "#079455" }
  };
  var b = map[level] || map.safe;
  try {
    chrome.action.setBadgeText({ tabId: tabId, text: b.text });
    chrome.action.setBadgeBackgroundColor({ tabId: tabId, color: b.color });
  } catch (e) { /* badge is a convenience, never fatal */ }
}

async function cachedDomainAge(host, settings) {
  if (!settings.rdapEnabled) return null;
  var key = "phishguard.rdap." + F.registrableDomain(host);
  var o = await chrome.storage.local.get([key]);
  var c = o[key];
  return c && c.ageDays != null ? c.ageDays : null;
}

async function scorePage(pageFeatures, url, tabId) {
  await ensureModel();
  var settings = await getSettings();
  var host = F.parseUrl(url).hostname;
  var trusted = settings.popularDiscount ? await isTrustedDomain(host) : false;
  var result = M.analysePage(url, pageFeatures, {
    thresholds: settings.thresholds,
    isPopular: settings.popularDiscount ? F.isPopularDomain(host) : false,
    isTrusted: trusted,
    domainAgeDays: await cachedDomainAge(host, settings)
  });
  result.trusted = trusted;
  result.host = host;
  if (tabId != null) {
    setBadge(tabId, result.verdict.level);
    await rememberTabScan(tabId, result, url);
    await pushHistory({ url: url, score: Math.round(result.score * 100), level: result.verdict.level,
      ts: Date.now(), kind: "page" });
  }
  return result;
}

async function scoreUrlString(url) {
  await ensureModel();
  var settings = await getSettings();
  var host = F.parseUrl(url).hostname;
  var trusted = await isTrustedDomain(host);
  var result = M.analyseUrl(url, { thresholds: settings.thresholds,
    isPopular: settings.popularDiscount ? F.isPopularDomain(host) : false, isTrusted: trusted,
    domainAgeDays: await cachedDomainAge(host, settings) });
  result.trusted = trusted; result.host = host;
  await pushHistory({ url: url, score: Math.round(result.score * 100), level: result.verdict.level,
    ts: Date.now(), kind: "link" });
  return result;
}

async function openChecker(prefill) {
  await chrome.storage.local.set({ [PENDING_KEY]: Object.assign({ ts: Date.now() }, prefill || {}) });
  var url = chrome.runtime.getURL("checker/checker.html");
  var tabs = await chrome.tabs.query({ url: url });
  if (tabs.length) { chrome.tabs.update(tabs[0].id, { active: true }); }
  else chrome.tabs.create({ url: url });
}

/* ---------------- lifecycle ---------------- */
chrome.runtime.onInstalled.addListener(async function () {
  var o = await chrome.storage.local.get([SETTINGS_KEY]);
  if (!o[SETTINGS_KEY]) await chrome.storage.local.set({ [SETTINGS_KEY]: DEFAULT_SETTINGS });
  if (!chrome.contextMenus) return;
  chrome.contextMenus.removeAll(function () {
    chrome.contextMenus.create({ id: "pg-check-link", title: "PhishGuard: Check this link (no visit)",
      contexts: ["link"] });
    chrome.contextMenus.create({ id: "pg-check-page", title: "PhishGuard: Scan this page now",
      contexts: ["page", "action"] });
    chrome.contextMenus.create({ id: "pg-check-selection", title: "PhishGuard: Check selected text / link",
      contexts: ["selection"] });
    chrome.contextMenus.create({ id: "pg-open-checker", title: "PhishGuard: Open Link / Text / QR checker",
      contexts: ["action"] });
  });
});

chrome.contextMenus.onClicked.addListener(async function (info, tab) {
  try {
    if (info.menuItemId === "pg-check-link" && info.linkUrl) {
      var r = await scoreUrlString(info.linkUrl);
      chrome.action.setBadgeText({ tabId: tab && tab.id, text: r.verdict.level === "phishing" ? "!" : r.verdict.level === "suspicious" ? "?" : "✓" });
      await openChecker({ tab: "link", url: info.linkUrl,
        result: { url: info.linkUrl, score: r.score, pct: r.verdict.pct, label: r.verdict.label,
                  level: r.verdict.level, reasons: r.reasons.slice(0, 6) } });
    } else if (info.menuItemId === "pg-check-selection" && info.selectionText) {
      await openChecker({ tab: "text", text: info.selectionText });
    } else if (info.menuItemId === "pg-check-page") {
      if (tab) chrome.tabs.sendMessage(tab.id, { type: "PG_RESCAN" }).catch(function () {});
    } else if (info.menuItemId === "pg-open-checker") {
      await openChecker({ tab: "link" });
    }
  } catch (e) { console.warn("[PhishGuard] context menu error", e); }
});

chrome.webNavigation.onCommitted.addListener(async function (details) {
  if (details.frameId !== 0) return;
  try { if (details.tabId != null) chrome.action.setBadgeText({ tabId: details.tabId, text: "" }); } catch (e) {}
});

/* ---------------- messaging ---------------- */
chrome.runtime.onMessage.addListener(function (msg, sender, sendResponse) {
  (async function () {
    try {
      var tabId = sender.tab && sender.tab.id != null ? sender.tab.id : msg.tabId;
      if (msg.type === "PG_SCAN_PAGE") {
        var res = await scorePage(msg.pageFeatures || {}, msg.url || (sender.tab && sender.tab.url) || "", tabId);
        var settings = await getSettings();
        sendResponse({ ok: true, result: res, settings: settings });
      } else if (msg.type === "PG_SCAN_URL") {
        var r2 = await scoreUrlString(msg.url);
        sendResponse({ ok: true, result: r2 });
      } else if (msg.type === "PG_ANALYSE_TEXT") {
        await ensureModel();
        var settings2 = await getSettings();
        var t = M.analyseText(msg.text || "", { thresholds: settings2.thresholds });
        sendResponse({ ok: true, result: t });
      } else if (msg.type === "PG_TRUST_SITE") {
        var host = F.registrableDomain(F.parseUrl(msg.url).hostname);
        var list = await getTrusted();
        if (list.indexOf(host) === -1) list.push(host);
        await chrome.storage.local.set({ [TRUSTED_KEY]: list });
        sendResponse({ ok: true, trusted: list });
      } else if (msg.type === "PG_UNTRUST_SITE") {
        var host2 = F.registrableDomain(F.parseUrl(msg.url).hostname);
        var list2 = (await getTrusted()).filter(function (d) { return d !== host2; });
        await chrome.storage.local.set({ [TRUSTED_KEY]: list2 });
        sendResponse({ ok: true, trusted: list2 });
      } else if (msg.type === "PG_GET_TRUSTED") {
        sendResponse({ ok: true, trusted: await getTrusted() });
      } else if (msg.type === "PG_RDAP_LOOKUP") {
        var settings3 = await getSettings();
        if (!settings3.rdapEnabled) { sendResponse({ ok: false, error: "RDAP is off. Enable it in PhishGuard Settings (opt-in; shares only the domain)." }); return; }
        var host3 = F.parseUrl(msg.url).hostname;
        var age = await M.lookupDomainAge(host3);
        var cacheKey = "phishguard.rdap." + age.domain;
        var cache = {}; cache[cacheKey] = Object.assign({ ts: Date.now() }, age);
        await chrome.storage.local.set(cache);
        sendResponse({ ok: true, result: age });
      } else if (msg.type === "PG_OPEN_CHECKER") {
        await openChecker(msg.prefill || {});
        sendResponse({ ok: true });
      } else if (msg.type === "PG_GET_SETTINGS") {
        sendResponse({ ok: true, settings: await getSettings() });
      } else if (msg.type === "PG_SET_SETTINGS") {
        await chrome.storage.local.set({ [SETTINGS_KEY]: msg.settings });
        sendResponse({ ok: true });
      } else {
        sendResponse({ ok: false, error: "Unknown message type: " + msg.type });
      }
    } catch (err) {
      sendResponse({ ok: false, error: String(err && err.message || err) });
    }
  })();
  return true; // async response
});

ensureModel().catch(function (e) { console.warn("[PhishGuard] model preload failed, will retry on demand", e); });
