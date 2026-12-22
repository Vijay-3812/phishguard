/* PhishGuard Checker page: link (right-click/popup hand-off), message text, QR. */
(function () {
  "use strict";
  var F = window.PhishGuardFeatures, M = window.PhishGuardModel;
  var SETTINGS_KEY = "phishguard.settings.v1", PENDING_KEY = "phishguard.pendingCheck.v1";
  var settings = { thresholds: M.DEFAULT_THRESHOLDS, popularDiscount: true, rdapEnabled: false };
  var modelInfo = null;

  function $(id) { return document.getElementById(id); }
  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function send(msg) { return window.chrome && chrome.runtime ? chrome.runtime.sendMessage(msg) : Promise.reject(new Error("no extension messaging")); }

  function switchTab(name) {
    document.querySelectorAll(".tab").forEach(function (t) { t.classList.toggle("active", t.dataset.tab === name); });
    document.querySelectorAll(".panel").forEach(function (p) { p.classList.toggle("active", p.id === "panel-" + name); });
  }
  document.querySelectorAll(".tab").forEach(function (t) {
    t.addEventListener("click", function () { switchTab(t.dataset.tab); });
  });

  function verdictCard(result, url, extraHtml) {
    var v = result.verdict;
    var reasons = (result.reasons || []).filter(function (r) { return r.feature !== "_adjustment"; }).slice(0, 6);
    var reasonHtml = reasons.length
      ? "<ul class='reasons'>" + reasons.map(function (r) {
          return "<li><strong>" + esc(r.title) + "</strong>" +
            (r.detail ? " <span class='reason-detail'>" + esc(r.detail) + "</span>" : "") + "</li>";
        }).join("") + "</ul>"
      : "<p class='kv'>No strong risk signals in the URL. (Page-only signals — hidden forms, brand-mismatched logos — need a live page scan from the popup.)</p>";
    var adj = (result.reasons || []).filter(function (r) { return r.feature === "_adjustment"; });
    var adjHtml = adj.length ? "<div class='kv'>" + adj.map(function (r) { return esc(r.title); }).join("<br>") + "</div>" : "";
    return '<article class="result-card ' + v.level + '">' +
      '<div class="result-top"><div class="meter"><i style="width:' + v.pct + '%"></i></div>' +
      '<div><div class="verdict-big" style="color:' + v.color + '">' + esc(v.label) + " — " + v.pct + "% risk</div>" +
      '<div class="result-url">' + esc(url) + "</div></div></div>" +
      "<p class='kv'><strong>" + esc(v.message) + "</strong></p>" + reasonHtml + adjHtml + (extraHtml || "") + "</article>";
  }

  async function checkLink(url, targetEl) {
    var clean = String(url || "").trim();
    if (!clean) return;
    if (clean.indexOf("://") === -1) clean = "https://" + clean;
    targetEl.innerHTML = "<div class='empty'>Checking locally (no network call, no visit)…</div>";
    try {
      await M.loadModel();
      var host = F.parseUrl(clean).hostname;
      var result = M.analyseUrl(clean, {
        thresholds: settings.thresholds,
        isPopular: settings.popularDiscount ? F.isPopularDomain(host) : false
      });
      var rdapHtml = settings.rdapEnabled && result.verdict.level !== "safe"
        ? "<div class='row-end'><button class='btn btn-secondary' data-rdap='" + esc(clean) + "'>Look up domain age (RDAP)</button></div><div data-rdap-out></div>"
        : "";
      targetEl.innerHTML = verdictCard(result, clean, rdapHtml);
      var rb = targetEl.querySelector("[data-rdap]");
      if (rb) rb.addEventListener("click", async function () {
        var out = targetEl.querySelector("[data-rdap-out]");
        out.innerHTML = "<p class='kv'>Querying rdap.org for the domain only…</p>";
        try {
          var age = await M.lookupDomainAge(F.parseUrl(clean).hostname);
          out.innerHTML = "<p class='kv'>Registered: <code>" +
            (age.registeredAt ? new Date(age.registeredAt).toLocaleDateString() + " (" + age.ageDays + " days ago)" : "no date returned") + "</code>" +
            (age.ageDays != null && age.ageDays < 30 ? " — very new domains are a phishing hallmark." : "") + "</p>";
        } catch (e) { out.innerHTML = "<p class='kv'>RDAP lookup failed (" + esc(e.message) + ").</p>"; }
      });
    } catch (e) {
      targetEl.innerHTML = "<div class='empty'>Could not check this link: " + esc(e.message) + "</div>";
    }
  }

  $("linkForm").addEventListener("submit", function (e) {
    e.preventDefault(); checkLink($("linkInput").value, $("linkResult"));
  });
  document.querySelectorAll(".sample").forEach(function (b) {
    b.addEventListener("click", function () {
      $("linkInput").value = b.dataset.url; checkLink(b.dataset.url, $("linkResult"));
    });
  });

  /* ---- message text ---- */
  var SCAM_EXAMPLE = "URGENT NOTICE from SBI: Your account will be SUSPENDED within 2 hours due to incomplete KYC. " +
    "Verify your details immediately at http://sbi-kyc-update.xyz/login — do not ignore this. " +
    "Share the OTP sent to your phone to keep your account active. Helpline: 1800-XXX-XXXX";
  $("textSample").addEventListener("click", function () { $("textInput").value = SCAM_EXAMPLE; });
  $("textCheck").addEventListener("click", async function () {
    var text = $("textInput").value;
    var box = $("textResult");
    if (!text.trim()) { box.innerHTML = "<div class='empty'>Paste a message first.</div>"; return; }
    box.innerHTML = "<div class='empty'>Analysing locally…</div>";
    await M.loadModel();
    var r = M.analyseText(text, { thresholds: settings.thresholds,
      isPopular: settings.popularDiscount ? undefined : false });
    var v = r.verdict;
    var sigHtml = r.textSignals.length
      ? "<div class='text-signals'>" + r.textSignals.map(function (s) {
          return "<span class='sig'>! " + esc(s.title) + " (+" + s.pts + ")</span>"; }).join("") + "</div>"
      : "<p class='kv'>No impersonation/urgency/OTP pressure detected in the wording.</p>";
    var urlsHtml = r.urls.length
      ? r.urls.map(function (u) {
          return "<div class='kv'>Link in message: <code>" + esc(u.url) + "</code> — <strong>" +
            esc(u.verdict) + " (" + Math.round(u.score * 100) + "%)</strong></div>";
        }).join("")
      : "<p class='kv'>No links found in the message.</p>";
    var fake = { verdict: v, score: r.score, reasons: [] };
    box.innerHTML = verdictCard(fake, r.urls.length ? r.urls[0].url : "(message text only)",
      "<div>" + sigHtml + urlsHtml + "<p class='kv muted'>" + esc(r.note) + "</p></div>");
  });

  /* ---- QR (on-device jsQR; image never uploaded) ---- */
  var camStream = null, camTimer = null;
  function decodeImageData(imageData) {
    if (typeof jsQR === "undefined") return null;
    var code = jsQR(imageData.data, imageData.width, imageData.height, { inversionAttempts: "attemptBoth" });
    return code && code.data ? code.data : null;
  }
  function handleDecoded(textValue) {
    stopCamera();
    var trimmed = String(textValue || "").trim();
    if (!trimmed) { $("qrResult").innerHTML = "<div class='empty'>No QR code could be read in that image. Try a sharper, straight-on photo.</div>"; return; }
    var looksUrl = /https?:\/\//i.test(trimmed) || /^[a-z0-9.-]+\.[a-z]{2,}/i.test(trimmed);
    if (looksUrl) {
      switchTab("link"); $("linkInput").value = trimmed;
      checkLink(trimmed, $("linkResult"));
      $("qrResult").innerHTML = "<div class='empty'>Decoded QR contains a link — it was sent to the <strong>Link check</strong> tab above and <strong>not opened</strong>.</div>";
    } else {
      switchTab("text"); $("textInput").value = trimmed; $("textCheck").click();
      $("qrResult").innerHTML = "<div class='empty'>Decoded QR text sent to the <strong>Message text</strong> tab for analysis.</div>";
    }
  }
  function decodeFile(file) {
    if (!file) return;
    var img = new Image();
    var url = URL.createObjectURL(file);
    img.onload = function () {
      var canvas = $("qrCanvas"), ctx = canvas.getContext("2d", { willReadFrequently: true });
      canvas.width = img.naturalWidth; canvas.height = img.naturalHeight;
      ctx.drawImage(img, 0, 0);
      var data = ctx.getImageData(0, 0, canvas.width, canvas.height);
      URL.revokeObjectURL(url);
      handleDecoded(decodeImageData(data));
    };
    img.onerror = function () { $("qrResult").innerHTML = "<div class='empty'>That file could not be read as an image.</div>"; };
    img.src = url;
  }
  var dz = $("dropZone"), fileInput = $("qrFile");
  dz.addEventListener("click", function () { fileInput.click(); });
  dz.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fileInput.click(); } });
  fileInput.addEventListener("change", function () { decodeFile(fileInput.files[0]); });
  ["dragenter", "dragover"].forEach(function (ev) { dz.addEventListener(ev, function (e) { e.preventDefault(); dz.classList.add("drag"); }); });
  ["dragleave", "drop"].forEach(function (ev) { dz.addEventListener(ev, function (e) { e.preventDefault(); dz.classList.remove("drag"); }); });
  dz.addEventListener("drop", function (e) {
    var f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
    decodeFile(f);
  });
  document.addEventListener("paste", function (e) {
    var items = (e.clipboardData || {}).items || [];
    for (var i = 0; i < items.length; i++) {
      if (items[i].type.indexOf("image") === 0) { decodeFile(items[i].getAsFile()); return; }
    }
  });
  function stopCamera() {
    if (camTimer) clearInterval(camTimer); camTimer = null;
    if (camStream) camStream.getTracks().forEach(function (t) { t.stop(); });
    camStream = null; $("qrVideo").hidden = true;
  }
  $("qrCamera").addEventListener("click", async function () {
    if (camStream) { stopCamera(); return; }
    try {
      camStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } });
      var video = $("qrVideo"); video.srcObject = camStream; video.hidden = false; await video.play();
      $("qrResult").innerHTML = "<div class='empty'>Camera on — point it at a QR code. Video stays on this device.</div>";
      var canvas = $("qrCanvas"), ctx = canvas.getContext("2d", { willReadFrequently: true });
      camTimer = setInterval(function () {
        if (video.readyState !== video.HAVE_ENOUGH_DATA) return;
        canvas.width = video.videoWidth; canvas.height = video.videoHeight;
        ctx.drawImage(video, 0, 0);
        var data = ctx.getImageData(0, 0, canvas.width, canvas.height);
        var decoded = decodeImageData(data);
        if (decoded) handleDecoded(decoded);
      }, 350);
    } catch (e) {
      $("qrResult").innerHTML = "<div class='empty'>Camera unavailable (" + esc(e.message) + "). You can still drop or paste a QR image above.</div>";
    }
  });

  $("openOptions").addEventListener("click", function () {
    if (window.chrome && chrome.runtime.openOptionsPage) chrome.runtime.openOptionsPage();
  });

  async function init() {
    try {
      if (window.chrome && chrome.storage) {
        var o = await chrome.storage.local.get([SETTINGS_KEY, PENDING_KEY]);
        if (o[SETTINGS_KEY]) settings = Object.assign(settings, o[SETTINGS_KEY]);
        var pending = o[PENDING_KEY];
        if (pending) {
          await chrome.storage.local.remove(PENDING_KEY);
          if (pending.url) { $("linkInput").value = pending.url; }
          if (pending.text) { $("textInput").value = pending.text; }
          if ((pending.tab || pending.url) && pending.url) switchTab(pending.tab || "link");
          else if (pending.tab) switchTab(pending.tab);
          if (pending.url) setTimeout(function () { checkLink(pending.url, $("linkResult")); }, 150);
          else if (pending.text) setTimeout(function () { $("textCheck").click(); }, 150);
        }
      }
    } catch (e) { /* opened outside the extension (demo): defaults apply */ }
    try {
      var m = await M.loadModel();
      modelInfo = m;
      $("footModel").textContent = "model v" + (m.version || "?") + " · " + m.trees.length + " trees · " + F.FEATURE_NAMES.length + " signals · 100% on-device";
    } catch (e) {
      $("footModel").textContent = "model not loaded (" + e.message + ")";
    }
  }
  document.addEventListener("DOMContentLoaded", init);
})();
