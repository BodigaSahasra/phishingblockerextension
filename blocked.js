(function () {
      const params     = new URLSearchParams(window.location.search);
      const blockedURL = decodeURIComponent(params.get("url")  || "");
      const score      = parseInt(params.get("score") || "0",   10);
      let   details    = [];

      try { details = JSON.parse(decodeURIComponent(params.get("details") || "[]")); } catch (e) {}

      // Domain
      let domain = blockedURL;
      try { domain = new URL(blockedURL).hostname; } catch (e) {}
      document.getElementById("domainValue").textContent = domain || "Unknown";

      // Risk badge
      const badge = document.getElementById("riskBadge");
      if (score >= 80) {
        badge.textContent = "Critical";
        badge.classList.add("extreme");
      } else if (score >= 60) {
        badge.textContent = "Very High";
      } else {
        badge.textContent = "High";
      }

      // Primary reason
      const primary = details.length > 0 ? details[0] : "Phishing / Fake Login Page";
      document.getElementById("primaryReason").textContent = primary;

      // Score bar
      document.getElementById("scorePct").textContent = score + "%";
      setTimeout(() => {
        document.getElementById("scoreFill").style.width = Math.min(score, 100) + "%";
      }, 100);

      // Reasons list
      const list = document.getElementById("reasonsList");
      const items = details.length > 0 ? details : ["Multiple suspicious URL patterns detected"];
      list.innerHTML = items.map(d =>
        `<li class="reason-item"><span class="reason-dot"></span><span>${esc(d)}</span></li>`
      ).join("");

      function esc(s) {
        const d = document.createElement("div");
        d.textContent = s;
        return d.innerHTML;
      }

      // Helper: send without ever throwing — navigation must always proceed
      function safeSend(msg, cb) {
        try {
          chrome.runtime.sendMessage(msg, () => {
            void chrome.runtime.lastError; // suppress unchecked error warning
            if (cb) cb();
          });
        } catch (e) {
          if (cb) cb(); // still proceed even if messaging fails
        }
      }

      // ── Block Website ────────────────────────────────────────────────────
      document.getElementById("btnBlock").addEventListener("click", () => {
        safeSend({ type: "BLOCK_DOMAIN", url: blockedURL });
        if (window.history.length > 1) {
          window.history.back();
        } else {
          showSafeScreen();
        }
      });

      // ── Continue Anyway ───────────────────────────────────────────────────
      document.getElementById("btnAllow").addEventListener("click", () => {
        if (!blockedURL) return;
        // Navigate to the site regardless of whether the message succeeds
        safeSend({ type: "ALLOW_DOMAIN", url: blockedURL }, () => {
          window.location.href = blockedURL;
        });
      });

      // ── Safe confirmation screen (no history to go back to) ───────────────
      function showSafeScreen() {
        document.querySelector(".modal").innerHTML = `
          <div style="padding:40px 28px; text-align:center;">
            <span style="font-size:52px; display:block; margin-bottom:16px;">✅</span>
            <h2 style="font-size:20px; font-weight:800; color:#16a34a; margin-bottom:8px;">
              You're Protected
            </h2>
            <p style="font-size:13px; color:#6b7280; margin-bottom:24px; line-height:1.5;">
              The phishing site was blocked.<br>
              You can safely close this tab.
            </p>
            <button onclick="window.close()"
              style="padding:11px 28px; background:#16a34a; color:#fff;
                     border:none; border-radius:10px; font-size:14px;
                     font-weight:700; cursor:pointer;">
              Close Tab
            </button>
          </div>
        `;
      }

    })();