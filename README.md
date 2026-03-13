# 🛡️ Phishing Blocker — Browser Extension

A browser extension that uses **Machine Learning** to detect and block phishing websites in real-time, analyzing both URL structure and page content.

---

## How It Works

```
User visits website
        ↓
Extension intercepts the URL
        ↓
Feature Extraction (35+ signals from URL + page)
        ↓
ML Model Scoring (weighted feature analysis)
        ↓
If phishing probability > threshold (default 35%)
        ↓
Page is blocked → Warning shown
        ↓
User chooses: [Cancel — Go Back]  or  [Allow Once]
```

---

## Features Analyzed

### URL Features (20+)
- IP address used instead of domain name
- Brand name impersonated in domain (paypal, amazon, google, etc.)
- Suspicious TLDs (.tk, .ml, .xyz, .click, etc.)
- URL length, number of dots, hyphens, @ symbols
- Heavy URL encoding (% characters)
- Typosquatting / lookalike patterns
- Redirect parameters in URL
- Deep subdomain chains
- HTTPS vs HTTP

### Page Content Features (8+)
- Forms that submit to external servers
- Password fields on HTTP pages
- Phishing keywords in page text
- Hidden elements
- Many external links
- Low text-to-HTML ratio
- Missing favicon
- Multiple suspicious login forms

---

## Installation (Chrome / Edge / Brave)

1. **Download** this folder to your computer
2. **Generate icons** (see Icons section below) OR use placeholder PNGs
3. Open your browser and go to: `chrome://extensions`
4. Enable **Developer Mode** (toggle in the top right)
5. Click **"Load unpacked"**
6. Select the `phishing-blocker-extension` folder
7. The extension is now active! You'll see the shield icon in your toolbar.

---

## Generating Icons

The extension needs three icon files:
- `icons/icon16.png` (16×16)
- `icons/icon48.png` (48×48)
- `icons/icon128.png` (128×128)

**Option A — Open `generate-icons.html` in your browser:**
1. Open the file `generate-icons.html` in Chrome/Edge
2. It will automatically download all three icon files
3. Move them into the `icons/` folder

**Option B — Use any red shield image** (resized to the above sizes and saved as PNGs).

---

## Using the Extension

### Popup (click the shield icon)
- **Current Page** — shows the threat score for the page you're on
- **Re-scan** — forces a fresh scan
- **Protection toggle** — pause/resume scanning
- **Sensitivity slider** — adjust the blocking threshold (10%–80%)
- **Recent Scans** — history of analyzed pages

### Blocked Page
When a phishing site is detected you'll see:
- A **risk score bar** (percentage)
- The **blocked URL**
- A list of **specific reasons** it was flagged
- Two buttons:
  - **Cancel — Go Back** (recommended)
  - **Allow Once** (bypasses the block for this visit only)

---

## Adjusting Sensitivity

Use the slider in the popup:
- **Lower % = more strict** (blocks more sites, may have false positives)
- **Higher % = more lenient** (fewer blocks, may miss some phishing sites)
- Default: **35%** (balanced)

---

## Files

| File | Purpose |
|------|---------|
| `manifest.json` | Extension configuration |
| `ml-model.js` | ML feature extraction + scoring engine |
| `background.js` | Intercepts navigation, runs URL analysis |
| `content.js` | Analyzes page content after load |
| `blocked.html` | Warning page shown when phishing is detected |
| `popup.html/js` | Extension toolbar popup UI |
| `icons/` | Extension icons (you need to add these) |

---

## Privacy

- **100% offline** — no data is sent to any server
- All analysis happens locally in your browser
- No URLs, browsing history, or personal data is collected or transmitted
