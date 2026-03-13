// /**
//  * Content Script
//  * Runs after DOM is ready. Extracts page features, asks the background for a
//  * phishing verdict, and — if dangerous — INJECTS a blocking modal overlay
//  * directly into the page instead of doing a full redirect.
//  * The user MUST click "Block Website" or "Continue Anyway" before the page
//  * becomes interactive.
//  */

// (function () {
//   "use strict";

//   const currentURL = window.location.href;

//   // Skip non-http pages and the extension's own blocked.html
//   if (!currentURL.startsWith("http://") && !currentURL.startsWith("https://")) return;

//   // ── 1. Freeze the page immediately while we analyze ───────────────────────
//   // A lightweight overlay is placed first to prevent interaction during check
//   const lockId = "__pb_lock__";
//   if (!document.getElementById(lockId)) {
//     const lock = document.createElement("div");
//     lock.id = lockId;
//     lock.style.cssText = [
//       "position:fixed", "inset:0", "z-index:2147483646",
//       "background:rgba(0,0,0,0)", "pointer-events:none"
//     ].join(";");
//     document.documentElement.appendChild(lock);
//   }

//   // ── 2. Feature extraction ─────────────────────────────────────────────────
//   function extractPageFeatures() {
//     const features = {};
//     try {
//       const forms = document.querySelectorAll("form");
//       let externalFormAction = 0;
//       let suspiciousFormCount = 0;
//       const host = window.location.hostname;

//       forms.forEach(form => {
//         const action = (form.getAttribute("action") || "").toLowerCase();
//         if (action.startsWith("http") && !action.includes(host)) externalFormAction++;
//         const hasPwd  = form.querySelector('input[type="password"]');
//         const hasTxt  = form.querySelector('input[type="text"], input[type="email"]');
//         if (hasPwd && hasTxt) suspiciousFormCount++;
//       });

//       features.formWithExternalAction = externalFormAction > 0;
//       features.suspiciousFormCount    = suspiciousFormCount;
//       features.passwordFieldOnHTTP    = !!document.querySelector('input[type="password"]') &&
//                                         window.location.protocol === "http:";

//       const links = document.querySelectorAll("a[href]");
//       let extLinks = 0;
//       links.forEach(l => {
//         const h = l.getAttribute("href") || "";
//         if (h.startsWith("http") && !h.includes(host)) extLinks++;
//       });
//       features.manyExternalLinks = extLinks;

//       let hidden = 0;
//       document.querySelectorAll("div,span,p,input,form,iframe").forEach(el => {
//         if (el.style.display === "none" || el.style.visibility === "hidden" ||
//             el.style.opacity === "0" || el.hasAttribute("hidden")) hidden++;
//       });
//       features.hiddenElements = hidden;

//       const KEYWORDS = [
//         "verify your account","confirm your identity","update your payment",
//         "your account has been suspended","unusual activity","click here to verify",
//         "enter your password","enter your credit card","social security",
//         "verify now","account locked","you have been selected",
//         "congratulations you won","claim your prize","dear customer",
//         "security alert","your password expired","billing information",
//         "payment required","validate your account","reactivate your account",
//         "compromised","unauthorized access"
//       ];
//       const bodyText = (document.body ? (document.body.innerText || document.body.textContent) : "").toLowerCase();
//       features.phishingKeywords = KEYWORDS.some(kw => bodyText.includes(kw));

//       const htmlLen = document.documentElement.innerHTML.length || 1;
//       features.lowTextRatio = (bodyText.length / htmlLen) < 0.05;
//       features.noFavicon = !document.querySelector('link[rel*="icon"]');
//     } catch (e) { /* silent */ }
//     return features;
//   }

//   // ── 3. Ask background for verdict ─────────────────────────────────────────
//   function runAnalysis() {
//     const pageFeatures = extractPageFeatures();

//     chrome.runtime.sendMessage(
//       { type: "PAGE_ANALYSIS", url: currentURL, pageFeatures },
//       (response) => {
//         // Remove the invisible lock overlay regardless
//         const lock = document.getElementById(lockId);
//         if (lock) lock.remove();

//         if (response && response.isPhishing) {
//           showModal(response);
//         }
//       }
//     );
//   }

//   // ── 4. Modal overlay ───────────────────────────────────────────────────────
//   function showModal(result) {
//     // Prevent duplicate modals
//     if (document.getElementById("__pb_modal__")) return;

//     const score   = result.percentage || 0;
//     const details = result.triggerDetails || [];
//     let domain = currentURL;
//     try { domain = new URL(currentURL).hostname; } catch (e) {}

//     // Risk level label
//     let riskLevel = "High";
//     if (score >= 80) riskLevel = "Critical";
//     else if (score >= 60) riskLevel = "Very High";

//     // Determine primary reason for display
//     const primaryReason = details.length > 0 ? details[0] : "Multiple suspicious patterns detected";

//     const style = document.createElement("style");
//     style.textContent = `
//       #__pb_modal__ {
//         position: fixed !important;
//         inset: 0 !important;
//         z-index: 2147483647 !important;
//         display: flex !important;
//         align-items: center !important;
//         justify-content: center !important;
//         padding: 20px !important;
//         font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif !important;
//         background: rgba(0, 0, 0, 0.55) !important;
//         backdrop-filter: blur(6px) !important;
//         -webkit-backdrop-filter: blur(6px) !important;
//         animation: __pb_fadein__ 0.25s ease !important;
//         pointer-events: auto !important;
//       }
//       #__pb_card__ {
//         pointer-events: auto !important;
//       }
//       @keyframes __pb_fadein__ {
//         from { opacity: 0; }
//         to   { opacity: 1; }
//       }
//       #__pb_card__ {
//         background: #ffffff !important;
//         border-radius: 16px !important;
//         box-shadow: 0 24px 64px rgba(0,0,0,0.35) !important;
//         width: 100% !important;
//         max-width: 440px !important;
//         overflow: hidden !important;
//         animation: __pb_slideup__ 0.3s cubic-bezier(0.34,1.56,0.64,1) !important;
//       }
//       @keyframes __pb_slideup__ {
//         from { transform: translateY(24px) scale(0.96); opacity: 0; }
//         to   { transform: translateY(0) scale(1); opacity: 1; }
//       }
//       #__pb_header__ {
//         background: #fff !important;
//         border-bottom: 1px solid #fee2e2 !important;
//         padding: 28px 28px 20px !important;
//         text-align: center !important;
//       }
//       #__pb_warn_icon__ {
//         font-size: 40px !important;
//         display: block !important;
//         margin-bottom: 10px !important;
//         animation: __pb_pulse_icon__ 1.5s ease-in-out infinite !important;
//       }
//       @keyframes __pb_pulse_icon__ {
//         0%,100% { transform: scale(1); }
//         50%      { transform: scale(1.08); }
//       }
//       #__pb_title__ {
//         font-size: 20px !important;
//         font-weight: 800 !important;
//         color: #dc2626 !important;
//         margin: 0 0 4px !important;
//         letter-spacing: -0.3px !important;
//       }
//       #__pb_subtitle__ {
//         font-size: 13px !important;
//         color: #6b7280 !important;
//         margin: 0 !important;
//       }
//       #__pb_body__ {
//         padding: 20px 28px !important;
//       }
//       #__pb_details_box__ {
//         background: #f9fafb !important;
//         border: 1px solid #e5e7eb !important;
//         border-radius: 10px !important;
//         padding: 14px 16px !important;
//         margin-bottom: 16px !important;
//       }
//       #__pb_details_title__ {
//         font-size: 12px !important;
//         font-weight: 700 !important;
//         color: #374151 !important;
//         text-transform: uppercase !important;
//         letter-spacing: 0.6px !important;
//         margin: 0 0 10px !important;
//       }
//       .pb_row {
//         display: flex !important;
//         justify-content: space-between !important;
//         align-items: flex-start !important;
//         padding: 5px 0 !important;
//         font-size: 13px !important;
//         border-bottom: 1px solid #f3f4f6 !important;
//       }
//       .pb_row:last-child { border-bottom: none !important; }
//       .pb_row_label {
//         color: #6b7280 !important;
//         font-weight: 600 !important;
//         flex-shrink: 0 !important;
//         margin-right: 8px !important;
//       }
//       .pb_row_value {
//         color: #111827 !important;
//         text-align: right !important;
//         word-break: break-all !important;
//       }
//       .pb_badge {
//         display: inline-block !important;
//         padding: 1px 8px !important;
//         border-radius: 999px !important;
//         font-size: 11px !important;
//         font-weight: 700 !important;
//         background: #fee2e2 !important;
//         color: #991b1b !important;
//       }
//       #__pb_score_row__ {
//         display: flex !important;
//         align-items: center !important;
//         gap: 10px !important;
//         margin-bottom: 16px !important;
//       }
//       #__pb_score_track__ {
//         flex: 1 !important;
//         height: 8px !important;
//         background: #fee2e2 !important;
//         border-radius: 999px !important;
//         overflow: hidden !important;
//       }
//       #__pb_score_fill__ {
//         height: 100% !important;
//         border-radius: 999px !important;
//         background: linear-gradient(90deg, #f59e0b, #dc2626) !important;
//         transition: width 0.9s ease !important;
//         width: 0% !important;
//       }
//       #__pb_score_pct__ {
//         font-size: 15px !important;
//         font-weight: 800 !important;
//         color: #dc2626 !important;
//         flex-shrink: 0 !important;
//         min-width: 36px !important;
//         text-align: right !important;
//       }
//       #__pb_reasons__ {
//         margin-bottom: 20px !important;
//       }
//       #__pb_reasons_title__ {
//         font-size: 12px !important;
//         font-weight: 700 !important;
//         color: #374151 !important;
//         text-transform: uppercase !important;
//         letter-spacing: 0.6px !important;
//         margin: 0 0 8px !important;
//       }
//       #__pb_reasons_list__ {
//         list-style: none !important;
//         margin: 0 !important;
//         padding: 0 !important;
//         max-height: 100px !important;
//         overflow-y: auto !important;
//         display: flex !important;
//         flex-direction: column !important;
//         gap: 5px !important;
//       }
//       .pb_reason {
//         display: flex !important;
//         align-items: flex-start !important;
//         gap: 7px !important;
//         font-size: 12px !important;
//         color: #4b5563 !important;
//       }
//       .pb_reason_dot {
//         width: 5px !important;
//         height: 5px !important;
//         border-radius: 50% !important;
//         background: #dc2626 !important;
//         flex-shrink: 0 !important;
//         margin-top: 4px !important;
//       }
//       #__pb_actions__ {
//         display: flex !important;
//         gap: 10px !important;
//         padding: 0 28px 24px !important;
//       }
//       .pb_btn {
//         flex: 1 !important;
//         padding: 11px 16px !important;
//         border-radius: 10px !important;
//         border: none !important;
//         font-size: 14px !important;
//         font-weight: 700 !important;
//         cursor: pointer !important;
//         transition: all 0.18s !important;
//         font-family: inherit !important;
//         pointer-events: auto !important;
//         user-select: none !important;
//         -webkit-user-select: none !important;
//       }
//       .pb_btn:active { transform: scale(0.97) !important; }
//       #__pb_btn_block__ {
//         background: #1f2937 !important;
//         color: #ffffff !important;
//       }
//       #__pb_btn_block__:hover {
//         background: #111827 !important;
//         box-shadow: 0 4px 12px rgba(0,0,0,0.25) !important;
//         transform: translateY(-1px) !important;
//       }
//       #__pb_btn_allow__ {
//         background: #dc2626 !important;
//         color: #ffffff !important;
//       }
//       #__pb_btn_allow__:hover {
//         background: #b91c1c !important;
//         box-shadow: 0 4px 12px rgba(220,38,38,0.3) !important;
//         transform: translateY(-1px) !important;
//       }
//       #__pb_footer__ {
//         text-align: center !important;
//         font-size: 11px !important;
//         color: #9ca3af !important;
//         padding: 0 28px 16px !important;
//       }
//     `;
//     document.head.appendChild(style);

//     const overlay = document.createElement("div");
//     overlay.id = "__pb_modal__";

//     overlay.innerHTML = `
//       <div id="__pb_card__">
//         <div id="__pb_header__">
//           <span id="__pb_warn_icon__">⚠️</span>
//           <p id="__pb_title__">Security Warning</p>
//           <p id="__pb_subtitle__">This website may be unsafe or fraudulent.</p>
//         </div>

//         <div id="__pb_body__">
//           <div id="__pb_details_box__">
//             <p id="__pb_details_title__">Website Details</p>
//             <div class="pb_row">
//               <span class="pb_row_label">Domain:</span>
//               <span class="pb_row_value" id="__pb_domain__"></span>
//             </div>
//             <div class="pb_row">
//               <span class="pb_row_label">Risk Level:</span>
//               <span class="pb_row_value"><span class="pb_badge" id="__pb_risk__"></span></span>
//             </div>
//             <div class="pb_row">
//               <span class="pb_row_label">Reason:</span>
//               <span class="pb_row_value" id="__pb_reason__"></span>
//             </div>
//           </div>

//           <div id="__pb_score_row__">
//             <div id="__pb_score_track__">
//               <div id="__pb_score_fill__"></div>
//             </div>
//             <span id="__pb_score_pct__">${score}%</span>
//           </div>

//           <div id="__pb_reasons__">
//             <p id="__pb_reasons_title__">Detected Signals</p>
//             <ul id="__pb_reasons_list__"></ul>
//           </div>
//         </div>

//         <div id="__pb_actions__">
//           <button class="pb_btn" id="__pb_btn_block__">Block Website</button>
//           <button class="pb_btn" id="__pb_btn_allow__">Continue Anyway</button>
//         </div>

//         <div id="__pb_footer__">Phishing Blocker ML — protecting your security</div>
//       </div>
//     `;

//     document.documentElement.appendChild(overlay);

//     // Populate dynamic content
//     document.getElementById("__pb_domain__").textContent = domain;
//     document.getElementById("__pb_risk__").textContent = riskLevel;
//     document.getElementById("__pb_reason__").textContent = primaryReason;

//     // Animate score bar
//     setTimeout(() => {
//       const fill = document.getElementById("__pb_score_fill__");
//       if (fill) fill.style.width = Math.min(score, 100) + "%";
//     }, 80);

//     // Reasons list
//     const list = document.getElementById("__pb_reasons_list__");
//     const reasonsToShow = details.length > 0 ? details : ["Multiple suspicious URL patterns detected"];
//     list.innerHTML = reasonsToShow.map(d => `
//       <li class="pb_reason">
//         <span class="pb_reason_dot"></span>
//         <span>${escapeHTML(d)}</span>
//       </li>
//     `).join("");

//     // Keep the page frozen behind the modal
//     document.body.style.pointerEvents = "none";
//     overlay.style.pointerEvents = "auto";

//     // Helper: send a message without ever throwing — navigation must always work
//     function safeSend(msg) {
//       try { chrome.runtime.sendMessage(msg, () => { void chrome.runtime.lastError; }); } catch (e) {}
//     }

//     function dismissModal() {
//       try { overlay.remove(); }   catch (e) {}
//       try { style.remove(); }     catch (e) {}
//       try { document.body.style.overflow      = ""; } catch (e) {}
//       try { document.body.style.pointerEvents = ""; } catch (e) {}
//     }

//     // ── Block Website ──────────────────────────────────────────────────────
//     document.getElementById("__pb_btn_block__").addEventListener("click", () => {
//       safeSend({ type: "BLOCK_DOMAIN", url: currentURL });

//       if (window.history.length > 1) {
//         window.history.back();
//       } else {
//         // No previous page — show a "you're safe" confirmation inside the modal
//         const card = document.getElementById("__pb_card__");
//         if (card) {
//           card.innerHTML = `
//             <div style="padding:44px 28px;text-align:center;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;">
//               <span style="font-size:52px;display:block;margin-bottom:16px;">✅</span>
//               <p style="font-size:20px;font-weight:800;color:#16a34a;margin:0 0 8px;">
//                 You're Protected
//               </p>
//               <p style="font-size:13px;color:#6b7280;margin:0 0 24px;line-height:1.5;">
//                 This phishing site has been blocked.<br>
//                 You can safely close this tab.
//               </p>
//               <button onclick="window.close()"
//                 style="padding:11px 28px;background:#16a34a;color:#fff;border:none;
//                        border-radius:10px;font-size:14px;font-weight:700;cursor:pointer;
//                        font-family:inherit;pointer-events:auto;">
//                 Close Tab
//               </button>
//             </div>
//           `;
//         }
//       }
//     });

//     // ── Continue Anyway ────────────────────────────────────────────────────
//     document.getElementById("__pb_btn_allow__").addEventListener("click", () => {
//       safeSend({ type: "ALLOW_DOMAIN", url: currentURL });
//       dismissModal();
//     });
//   }

//   function escapeHTML(str) {
//     const d = document.createElement("div");
//     d.textContent = str;
//     return d.innerHTML;
//   }

//   // ── Run ────────────────────────────────────────────────────────────────────
//   if (document.readyState === "loading") {
//     document.addEventListener("DOMContentLoaded", runAnalysis);
//   } else {
//     runAnalysis();
//   }

// })();
/**
 * Content Script
 * Analyzes page content and injects a phishing warning modal if needed.
 */

(function () {
  "use strict";

  const currentURL = window.location.href;

  if (!currentURL.startsWith("http://") && !currentURL.startsWith("https://")) return;

  const LOCK_ID = "__pb_lock__";
  const MODAL_ID = "__pb_modal__";

  // --------------------------------------------------
  // Freeze page while scanning
  // --------------------------------------------------

  function createLock() {
    if (document.getElementById(LOCK_ID)) return;

    const lock = document.createElement("div");
    lock.id = LOCK_ID;
    lock.style.position = "fixed";
    lock.style.inset = "0";
    lock.style.zIndex = "2147483646";
    lock.style.background = "rgba(0,0,0,0)";
    document.documentElement.appendChild(lock);
  }

  function removeLock() {
    const lock = document.getElementById(LOCK_ID);
    if (lock) lock.remove();
  }

  createLock();

  // --------------------------------------------------
  // Feature extraction
  // --------------------------------------------------

  function extractPageFeatures() {

    const features = {};

    try {

      const forms = document.querySelectorAll("form");
      let externalFormAction = 0;
      let suspiciousFormCount = 0;

      const host = location.hostname;

      forms.forEach(form => {

        const action = (form.getAttribute("action") || "").toLowerCase();

        if (action.startsWith("http") && !action.includes(host)) {
          externalFormAction++;
        }

        const hasPwd = form.querySelector('input[type="password"]');
        const hasTxt = form.querySelector('input[type="text"], input[type="email"]');

        if (hasPwd && hasTxt) suspiciousFormCount++;

      });

      features.formWithExternalAction = externalFormAction > 0;
      features.suspiciousFormCount = suspiciousFormCount;

      features.passwordFieldOnHTTP =
        !!document.querySelector('input[type="password"]') &&
        location.protocol === "http:";

      const links = document.querySelectorAll("a[href]");

      let extLinks = 0;

      links.forEach(link => {

        const href = link.getAttribute("href") || "";

        if (href.startsWith("http") && !href.includes(host)) extLinks++;

      });

      features.manyExternalLinks = extLinks;

      let hidden = 0;

      document.querySelectorAll("*").forEach(el => {

        const style = window.getComputedStyle(el);

        if (
          style.display === "none" ||
          style.visibility === "hidden" ||
          style.opacity === "0"
        ) hidden++;

      });

      features.hiddenElements = hidden;

      const KEYWORDS = [
        "verify your account",
        "confirm your identity",
        "update your payment",
        "your account has been suspended",
        "unusual activity",
        "click here to verify",
        "enter your password",
        "enter your credit card",
        "social security",
        "verify now",
        "account locked"
      ];

      const bodyText = (document.body?.innerText || "").toLowerCase();

      features.phishingKeywords =
        KEYWORDS.some(word => bodyText.includes(word));

      const htmlLen = document.documentElement.innerHTML.length || 1;

      features.lowTextRatio =
        (bodyText.length / htmlLen) < 0.05;

      features.noFavicon =
        !document.querySelector('link[rel*="icon"]');

    } catch (e) {}

    return features;

  }

  // --------------------------------------------------
  // Request analysis from background
  // --------------------------------------------------

  function runAnalysis() {

    const pageFeatures = extractPageFeatures();

    chrome.runtime.sendMessage(
      {
        type: "PAGE_ANALYSIS",
        url: currentURL,
        pageFeatures
      },
      (response) => {

        removeLock();

        if (response && response.isPhishing) {

          showModal(response);

        }

      }
    );

  }

  // --------------------------------------------------
  // Modal creation
  // --------------------------------------------------

  function showModal(result) {

    if (document.getElementById(MODAL_ID)) return;

    const score = result.percentage || 0;
    const details = result.triggerDetails || [];

    let domain = location.hostname;

    const overlay = document.createElement("div");
    overlay.id = MODAL_ID;

    overlay.style.position = "fixed";
    overlay.style.inset = "0";
    overlay.style.zIndex = "2147483647";
    overlay.style.display = "flex";
    overlay.style.alignItems = "center";
    overlay.style.justifyContent = "center";
    overlay.style.background = "rgba(0,0,0,0.6)";
    overlay.style.backdropFilter = "blur(5px)";

    const modal = document.createElement("div");

    modal.style.width = "420px";
    modal.style.background = "#fff";
    modal.style.borderRadius = "14px";
    modal.style.padding = "28px";
    modal.style.fontFamily = "system-ui";
    modal.style.boxShadow = "0 30px 60px rgba(0,0,0,0.4)";

    modal.innerHTML = `

      <div style="text-align:center;margin-bottom:20px;">
        <div style="font-size:40px">⚠️</div>
        <h2 style="margin:6px 0;color:#dc2626;">Security Warning</h2>
        <p style="font-size:13px;color:#6b7280;">
          This website may be unsafe or fraudulent
        </p>
      </div>

      <div style="background:#f9fafb;padding:12px;border-radius:8px;font-size:13px;margin-bottom:14px;">
        <b>Domain:</b> ${domain}
      </div>

      <div style="margin-bottom:14px;">
        <div style="height:8px;background:#fee2e2;border-radius:99px;overflow:hidden;">
          <div style="
            width:${score}%;
            height:100%;
            background:linear-gradient(90deg,#f59e0b,#dc2626);
          "></div>
        </div>
        <div style="text-align:right;font-size:12px;color:#dc2626;margin-top:4px;">
          ${score}% risk
        </div>
      </div>

      <ul style="font-size:12px;color:#4b5563;margin-bottom:20px;max-height:100px;overflow:auto;">
        ${
          details.map(d => `<li style="margin-bottom:4px">• ${escapeHTML(d)}</li>`).join("")
        }
      </ul>

      <div style="display:flex;gap:10px">
        <button id="pb_block"
          style="flex:1;background:#1f2937;color:#fff;border:none;padding:10px;border-radius:8px;font-weight:700;cursor:pointer">
          Block Website
        </button>

        <button id="pb_allow"
          style="flex:1;background:#dc2626;color:#fff;border:none;padding:10px;border-radius:8px;font-weight:700;cursor:pointer">
          Continue Anyway
        </button>
      </div>

    `;

    overlay.appendChild(modal);

    // document.documentElement.appendChild(overlay);
    document.body.appendChild(overlay);

    document.body.style.overflow = "hidden";

    // --------------------------------------------------
    // Button handlers
    // --------------------------------------------------

    document.getElementById("pb_allow").onclick = () => {

      safeSend({
        type: "ALLOW_DOMAIN",
        url: currentURL
      });

      dismiss();

    };

    document.getElementById("pb_block").onclick = () => {

      safeSend({
        type: "BLOCK_DOMAIN",
        url: currentURL
      });

      if (history.length > 1) {

        history.back();

      } else {

        window.close();

      }

    };

    function dismiss() {

      overlay.remove();
      document.body.style.overflow = "";

    }

  }

  // --------------------------------------------------
  // Safe message send
  // --------------------------------------------------

  function safeSend(msg) {

    try {

      chrome.runtime.sendMessage(msg, () => {
        void chrome.runtime.lastError;
      });

    } catch (e) {}

  }

  // --------------------------------------------------
  // HTML escape
  // --------------------------------------------------

  function escapeHTML(str) {

    const div = document.createElement("div");
    div.textContent = str;
    return div.innerHTML;

  }

  // --------------------------------------------------
  // Run
  // --------------------------------------------------

  if (document.readyState === "loading") {

    document.addEventListener("DOMContentLoaded", runAnalysis);

  } else {

    runAnalysis();

  }

})();