/**
 * Popup Script
 * Handles the extension popup UI: shows current tab status, scan history,
 * toggle switch, and sensitivity slider.
 */

(function () {
  "use strict";

  let currentTabURL  = "";
  let currentTabId   = null;
  let protectionOn   = true;
  let threshold      = 35;

  const el = id => document.getElementById(id);

  // ── Load saved settings ──────────────────────────────────────────────────
  chrome.storage.local.get(["protectionEnabled", "threshold"], (data) => {
    if (data.protectionEnabled !== undefined) {
      protectionOn = data.protectionEnabled;
      el("toggleProtection").checked = protectionOn;
      updateToggleLabel(protectionOn);
    }
    if (data.threshold !== undefined) {
      threshold = data.threshold;
      el("thresholdSlider").value = threshold;
      el("thresholdDisplay").textContent = threshold + "%";
      updateSliderGradient(threshold);
    }
  });

  // ── Get current tab info ─────────────────────────────────────────────────
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    if (tabs && tabs[0]) {
      currentTabId  = tabs[0].id;
      currentTabURL = tabs[0].url || "";

      if (!currentTabURL.startsWith("http://") && !currentTabURL.startsWith("https://")) {
        el("siteDomain").textContent = "Browser page";
        el("siteVerdict").textContent = "Not a web page";
        el("siteVerdict").className = "site-verdict verdict-unknown";
        el("siteIcon").textContent = "🌐";
        return;
      }

      let hostname = currentTabURL;
      try {
        hostname = new URL(currentTabURL).hostname;
      } catch (e) {}

      el("siteDomain").textContent = hostname;
      el("siteVerdict").textContent = "Fetching scan result…";

      // Ask background for result
      chrome.runtime.sendMessage({ type: "GET_SCAN_RESULT", url: currentTabURL }, (result) => {
        if (result) {
          renderCurrentSite(result);
        } else {
          el("siteVerdict").textContent = "Not yet scanned — click Re-scan";
          el("siteVerdict").className = "site-verdict verdict-unknown";
          el("siteIcon").textContent = "🔍";
        }
      });
    }
  });

  // ── Render current site ──────────────────────────────────────────────────
  function renderCurrentSite(result) {
    const score = result.percentage || 0;
    el("scoreText").textContent = `Threat score: ${score}%`;
    el("miniBar").style.width = Math.min(score, 100) + "%";

    if (score >= threshold) {
      el("siteIcon").textContent = "🚫";
      el("siteVerdict").textContent = "Phishing / Suspicious — Blocked";
      el("siteVerdict").className = "site-verdict verdict-danger";
      el("miniBar").className = "mini-bar-fill fill-danger";
    } else if (score >= threshold * 0.6) {
      el("siteIcon").textContent = "⚠️";
      el("siteVerdict").textContent = "Slightly suspicious — use caution";
      el("siteVerdict").className = "site-verdict verdict-warn";
      el("miniBar").className = "mini-bar-fill fill-warn";
    } else {
      el("siteIcon").textContent = "✅";
      el("siteVerdict").textContent = "Safe — no threats detected";
      el("siteVerdict").className = "site-verdict verdict-safe";
      el("miniBar").className = "mini-bar-fill fill-safe";
    }
  }

  // ── Scan button ──────────────────────────────────────────────────────────
  el("scanBtn").addEventListener("click", () => {
    if (!currentTabURL.startsWith("http")) return;

    el("scanBtn").textContent = "Scanning…";
    el("scanBtn").disabled = true;

    // Trigger content script re-run by reloading
    chrome.tabs.reload(currentTabId, {}, () => {
      setTimeout(() => {
        el("scanBtn").innerHTML = '<span>🔍</span> Re-scan This Page';
        el("scanBtn").disabled = false;
        // Re-fetch result
        chrome.runtime.sendMessage({ type: "GET_SCAN_RESULT", url: currentTabURL }, (result) => {
          if (result) renderCurrentSite(result);
        });
      }, 2000);
    });
  });

  // ── Protection toggle ────────────────────────────────────────────────────
  el("toggleProtection").addEventListener("change", (e) => {
    protectionOn = e.target.checked;
    chrome.storage.local.set({ protectionEnabled: protectionOn });
    updateToggleLabel(protectionOn);

    const dot = el("statusDot");
    dot.style.background = protectionOn ? "#68d391" : "#fc8181";

    // Notify background
    chrome.runtime.sendMessage({ type: "SET_PROTECTION", enabled: protectionOn });
  });

  function updateToggleLabel(on) {
    el("toggleSublabel").textContent = on
      ? "All sites are being scanned"
      : "Protection is paused";
  }

  // ── Threshold slider ─────────────────────────────────────────────────────
  el("thresholdSlider").addEventListener("input", (e) => {
    threshold = parseInt(e.target.value, 10);
    el("thresholdDisplay").textContent = threshold + "%";
    updateSliderGradient(threshold);
    chrome.storage.local.set({ threshold });
    chrome.runtime.sendMessage({ type: "SET_THRESHOLD", threshold });
  });

  function updateSliderGradient(val) {
    const pct = ((val - 10) / (80 - 10)) * 100;
    el("thresholdSlider").style.background =
      `linear-gradient(to right, #e53e3e ${pct}%, #e2e8f0 ${pct}%)`;
  }

  // Initialize gradient
  updateSliderGradient(threshold);

  // ── History ──────────────────────────────────────────────────────────────
  chrome.runtime.sendMessage({ type: "GET_ALL_RESULTS" }, (results) => {
    if (!results || results.length === 0) return;

    const list = el("historyList");
    list.innerHTML = "";

    results.forEach(item => {
      const score = item.percentage || 0;
      let icon, scoreClass;

      if (score >= threshold) {
        icon = "🚫";
        scoreClass = "score-danger";
      } else if (score >= threshold * 0.6) {
        icon = "⚠️";
        scoreClass = "score-warn";
      } else {
        icon = "✅";
        scoreClass = "score-safe";
      }

      let domain = item.url;
      try { domain = new URL(item.url).hostname; } catch (e) {}

      const li = document.createElement("li");
      li.className = "history-item";
      li.innerHTML = `
        <span class="history-icon">${icon}</span>
        <span class="history-domain" title="${escapeHTML(item.url)}">${escapeHTML(domain)}</span>
        <span class="history-score ${scoreClass}">${score}%</span>
      `;
      list.appendChild(li);
    });
  });

  function escapeHTML(str) {
    const d = document.createElement("div");
    d.textContent = str;
    return d.innerHTML;
  }
})();
