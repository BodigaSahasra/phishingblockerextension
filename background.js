/**
 * Background Service Worker
 *
 * TWO-STAGE DETECTION:
 *  Stage 1 (onBeforeNavigate) — fires BEFORE the page loads.
 *    Checks domain-level session cache first (instant), then runs full ML.
 *    If phishing → redirect to blocked.html.
 *  Stage 2 (content.js PAGE_ANALYSIS) — fires AFTER page DOM is ready.
 *    Blends URL + page-content score.
 *    If phishing → tell content.js to inject the modal overlay.
 *
 * PERSISTENCE (fixes "reopen" bug):
 *  MV3 service workers are killed after ~30 s of inactivity.
 *  We store two sets in chrome.storage.session so state survives restarts:
 *    blockedDomains  — domains we detected as phishing this browser session.
 *    allowedDomains  — domains the user explicitly chose to visit anyway.
 *  On every navigation we check blockedDomains first (fast path) before
 *  running the ML model again, so a phishing site is always re-blocked.
 */

import PhishingML from "./ml-model.js";

const THRESHOLD = 0.35;

// In-memory mirrors — rebuilt from storage.session on startup.
let blockedDomains = new Set();
let allowedDomains = new Set();
let scanResults    = new Map();

// ── Restore persisted sets on SW startup ─────────────────────────────────────
chrome.storage.session.get(["blockedDomains", "allowedDomains"], (data) => {
  if (Array.isArray(data.blockedDomains)) blockedDomains = new Set(data.blockedDomains);
  if (Array.isArray(data.allowedDomains)) allowedDomains = new Set(data.allowedDomains);
});

function saveSession() {
  chrome.storage.session.set({
    blockedDomains: [...blockedDomains],
    allowedDomains: [...allowedDomains]
  });
}

function getDomain(url) {
  try { return new URL(url).hostname.toLowerCase(); } catch { return ""; }
}

function isBrowserPage(url) {
  return !url || (!url.startsWith("http://") && !url.startsWith("https://"));
}

// ── Stage 1 — URL-level block (before the page loads) ────────────────────────
chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  if (details.frameId !== 0) return;
  const url = details.url;
  if (isBrowserPage(url)) return;
  if (url.startsWith(chrome.runtime.getURL(""))) return; // extension own pages

  const domain = getDomain(url);
  if (!domain) return;

  // ── Fast path: domain already in our session cache ────────────────────────
  if (allowedDomains.has(domain)) return;   // user said "continue anyway"
  if (blockedDomains.has(domain)) {
    // Re-block without re-running ML
    redirectToBlocked(details.tabId, url,
      scanResults.get(domain) || { percentage: 80, triggerDetails: ["Previously detected phishing domain"] });
    return;
  }

  // ── Full ML analysis ──────────────────────────────────────────────────────
  let result;
  try { result = PhishingML.analyze(url, null); } catch (e) { return; }
  if (!result) return;

  // Cache for popup
  scanResults.set(domain, {
    url,
    probability:    result.probability,
    percentage:     result.percentage,
    isPhishing:     result.isPhishing,
    triggerDetails: result.triggerDetails,
    timestamp:      Date.now()
  });

  if (result.isPhishing) {
    blockedDomains.add(domain);
    saveSession();
    redirectToBlocked(details.tabId, url, result);
  }
});

function redirectToBlocked(tabId, url, result) {
  const details = result.triggerDetails || result.details || [];
  const blocked = chrome.runtime.getURL("blocked.html") +
    "?url="     + encodeURIComponent(url) +
    "&score="   + (result.percentage || 80) +
    "&details=" + encodeURIComponent(JSON.stringify(details));
  chrome.tabs.update(tabId, { url: blocked });
}

// ── Stage 2 — Message handler ─────────────────────────────────────────────────
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {

  // Page-content analysis (from content.js, after DOM is ready)
  if (message.type === "PAGE_ANALYSIS") {
    const { url, pageFeatures } = message;
    const domain = getDomain(url);

    // Re-read session storage in case SW just restarted
    chrome.storage.session.get(["blockedDomains", "allowedDomains"], (data) => {
      const bDomains = new Set(data.blockedDomains || []);
      const aDomains = new Set(data.allowedDomains || []);

      if (aDomains.has(domain)) { sendResponse({ isPhishing: false }); return; }

      // Already known phishing — skip re-analysis, show modal immediately
      if (bDomains.has(domain)) {
        const cached = scanResults.get(domain) || {};
        sendResponse({
          isPhishing:     true,
          percentage:     cached.percentage || 80,
          triggerDetails: cached.triggerDetails || ["Previously detected phishing domain"]
        });
        return;
      }

      let urlResult;
      try { urlResult = PhishingML.analyze(url, null); } catch (e) { sendResponse({ isPhishing: false }); return; }

      const pageScore = computePageScore(pageFeatures);
      const blended   = Math.min(1, urlResult.probability + pageScore * 0.4);
      const details   = [...urlResult.triggerDetails];

      if (pageFeatures.formWithExternalAction)   details.push("Form submits to external server");
      if (pageFeatures.passwordFieldOnHTTP)       details.push("Password field on insecure HTTP");
      if (pageFeatures.phishingKeywords)          details.push("Phishing keywords in page text");
      if (pageFeatures.hiddenElements > 5)        details.push("Many hidden page elements");
      if (pageFeatures.lowTextRatio)              details.push("Very low text-to-HTML ratio");
      if (pageFeatures.suspiciousFormCount > 1)   details.push("Multiple suspicious login forms");

      const isPhishing = blended >= THRESHOLD;
      const percentage = Math.round(blended * 100);

      scanResults.set(domain, { url, probability: blended, percentage, isPhishing, triggerDetails: details, timestamp: Date.now() });

      if (isPhishing) {
        blockedDomains.add(domain);
        saveSession();
      }

      sendResponse({ isPhishing, percentage, triggerDetails: details });
    });

    return true; // async
  }

  // User clicked "Continue Anyway" — allow this domain for the whole session
  if (message.type === "ALLOW_DOMAIN") {
    const domain = getDomain(message.url);
    if (domain) {
      allowedDomains.add(domain);
      blockedDomains.delete(domain); // remove from blocklist
      saveSession();
    }
    sendResponse({ allowed: true });
    return true;
  }

  // User clicked "Block Website" — keep domain in blocklist
  if (message.type === "BLOCK_DOMAIN") {
    const domain = getDomain(message.url);
    if (domain) {
      blockedDomains.add(domain);
      allowedDomains.delete(domain);
      saveSession();
    }
    sendResponse({ blocked: true });
    return true;
  }

  if (message.type === "GET_SCAN_RESULT") {
    sendResponse(scanResults.get(getDomain(message.url)) || null);
    return true;
  }

  if (message.type === "GET_ALL_RESULTS") {
    sendResponse([...scanResults.values()].sort((a, b) => b.timestamp - a.timestamp).slice(0, 50));
    return true;
  }

  if (message.type === "SET_PROTECTION") { sendResponse({ ok: true }); return true; }
  if (message.type === "SET_THRESHOLD")  { sendResponse({ ok: true }); return true; }
});

function computePageScore(pf) {
  let s = 0;
  if (pf.formWithExternalAction)  s += 0.22;
  if (pf.passwordFieldOnHTTP)     s += 0.28;
  if (pf.phishingKeywords)        s += 0.22;
  if (pf.lowTextRatio)            s += 0.10;
  if (pf.hiddenElements > 5)      s += 0.10;
  if (pf.suspiciousFormCount > 1) s += 0.15;
  return Math.min(1, s);
}
