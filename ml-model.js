/**
 * Phishing ML Model
 * Weighted feature scoring + fuzzy brand-impersonation detection.
 * Returns a probability score between 0 and 1.
 */

const PhishingML = (() => {

  // ── Feature Weights ───────────────────────────────────────────────────────
  const WEIGHTS = {
    urlLength:              { threshold: 75,  weight: 0.08 },
    domainLength:           { threshold: 20,  weight: 0.05 },
    numDots:                { threshold: 4,   weight: 0.06 },
    numHyphens:             { threshold: 3,   weight: 0.05 },
    numAtSymbols:           { threshold: 0,   weight: 0.10 },
    numSlashes:             { threshold: 6,   weight: 0.04 },
    numUnderscores:         { threshold: 2,   weight: 0.03 },
    numPercents:            { threshold: 2,   weight: 0.04 },
    numAmpersands:          { threshold: 3,   weight: 0.03 },
    numEquals:              { threshold: 4,   weight: 0.03 },
    numQuestionMarks:       { threshold: 1,   weight: 0.03 },
    hasIPv4:                { weight: 0.20 },
    hasIPv6:                { weight: 0.18 },
    noHttps:                { weight: 0.08 },
    suspiciousTLD:          { weight: 0.12 },
    brandKeywordInDomain:   { weight: 0.15 },
    // Fuzzy brand impersonation — catches digit/letter swaps like fa0cebook, paypa1, amaz0n
    brandFuzzyMatch:        { weight: 0.40 },
    typosquatting:          { weight: 0.14 },
    hasRedirect:            { weight: 0.12 },
    deepSubdomain:          { threshold: 3,   weight: 0.09 },
    hasHexEncoding:         { weight: 0.07 },
    doubleSlashRedirect:    { weight: 0.10 },
    maliciousScheme:        { weight: 0.25 },
    formWithExternalAction: { weight: 0.15 },
    passwordFieldOnHTTP:    { weight: 0.18 },
    noFavicon:              { weight: 0.04 },
    manyExternalLinks:      { threshold: 10,  weight: 0.07 },
    hiddenElements:         { threshold: 3,   weight: 0.08 },
    phishingKeywords:       { weight: 0.13 },
    lowTextRatio:           { weight: 0.05 },
    suspiciousFormCount:    { threshold: 2,   weight: 0.08 }
  };

  // Brands targeted by phishers (used for exact + fuzzy matching)
  const BRAND_NAMES = [
    "paypal", "amazon", "google", "apple", "microsoft", "facebook",
    "instagram", "netflix", "ebay", "chase", "wellsfargo", "citibank",
    "hsbc", "barclays", "lloyds", "halifax", "natwest", "santander",
    "dropbox", "onedrive", "icloud", "outlook", "office365", "linkedin",
    "twitter", "whatsapp", "telegram", "coinbase", "binance", "blockchain"
  ];

  // Keywords that suggest phishing even if not a brand name
  const SUSPICIOUS_KEYWORDS = [
    "bank", "crypto", "wallet", "secure", "verify", "update",
    "confirm", "account", "login", "signin", "support", "helpdesk"
  ];

  const SUSPICIOUS_TLDS = new Set([
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "link",
    "online", "site", "website", "pw", "cc", "ws", "buzz", "info",
    "biz", "name", "pro", "tel", "mobi", "review", "party", "download",
    "trade", "win", "loan", "work", "date", "racing", "men", "accountant",
    "science", "faith", "gdn", "stream", "bid", "webcam"
  ]);

  const PHISHING_PAGE_KEYWORDS = [
    "verify your account", "confirm your identity", "update your payment",
    "your account has been suspended", "unusual activity", "click here to verify",
    "enter your password", "enter your credit card", "ssn", "social security",
    "verify now", "act now", "limited time", "account locked",
    "you have been selected", "congratulations you won", "claim your prize",
    "dear customer", "dear user", "security alert", "your password expired",
    "billing information", "payment required", "validate your account",
    "reactivate your account", "compromised", "unauthorized access"
  ];

  // ── Levenshtein distance (handles digit-for-letter swaps) ─────────────────
  function levenshtein(a, b) {
    if (a === b) return 0;
    const m = a.length, n = b.length;
    if (m === 0) return n;
    if (n === 0) return m;
    const dp = [];
    for (let i = 0; i <= m; i++) {
      dp[i] = [i];
      for (let j = 1; j <= n; j++) {
        dp[i][j] = i === 0 ? j :
          a[i-1] === b[j-1]
            ? dp[i-1][j-1]
            : 1 + Math.min(dp[i-1][j], dp[i][j-1], dp[i-1][j-1]);
      }
    }
    return dp[m][n];
  }

  // Normalise digit/letter homoglyphs so "fa0cebook" → "facebook"
  function normalise(s) {
    return s
      .replace(/0/g, "o")
      .replace(/1/g, "i")
      .replace(/3/g, "e")
      .replace(/4/g, "a")
      .replace(/5/g, "s")
      .replace(/6/g, "g")
      .replace(/8/g, "b")
      .replace(/vv/g, "w")
      .replace(/rn/g, "m");
  }

  // ── Feature Extractors ────────────────────────────────────────────────────
  function extractURLFeatures(url) {
    const features = {};
    let parsedURL;
    try { parsedURL = new URL(url); } catch (e) { return { parseError: true }; }

    const fullURL    = url.toLowerCase();
    const hostname   = parsedURL.hostname.toLowerCase();
    const pathname   = parsedURL.pathname.toLowerCase();
    const domainParts = hostname.split(".");
    const tld        = domainParts[domainParts.length - 1] || "";
    // Second-level domain (e.g. "fa0cebook" from "fa0cebook.com")
    const sld        = domainParts.length >= 2 ? domainParts[domainParts.length - 2] : hostname;

    // Length
    features.urlLength    = fullURL.length;
    features.domainLength = hostname.length;

    // Character counts
    features.numDots          = (fullURL.match(/\./g)  || []).length;
    features.numHyphens       = (fullURL.match(/-/g)   || []).length;
    features.numAtSymbols     = (fullURL.match(/@/g)   || []).length;
    features.numSlashes       = (fullURL.match(/\//g)  || []).length;
    features.numUnderscores   = (fullURL.match(/_/g)   || []).length;
    features.numPercents      = (fullURL.match(/%/g)   || []).length;
    features.numAmpersands    = (fullURL.match(/&/g)   || []).length;
    features.numEquals        = (fullURL.match(/=/g)   || []).length;
    features.numQuestionMarks = (fullURL.match(/\?/g)  || []).length;

    // IP address
    features.hasIPv4 = /(\d{1,3}\.){3}\d{1,3}/.test(hostname);
    features.hasIPv6 = hostname.startsWith("[") && hostname.includes(":");

    // HTTPS
    features.noHttps = parsedURL.protocol !== "https:";

    // Suspicious TLD
    features.suspiciousTLD = SUSPICIOUS_TLDS.has(tld);

    // ── Exact brand keyword in domain (subdomain tricks) ─────────────────
    const allBrands = [...BRAND_NAMES, ...SUSPICIOUS_KEYWORDS];
    features.brandKeywordInDomain = allBrands.some(brand => {
      if (!hostname.includes(brand)) return false;
      return sld !== brand; // legitimate if brand IS the SLD (e.g. paypal.com)
    });

    // ── Fuzzy brand-impersonation (catches digit-for-letter swaps) ────────
    // Normalise sld and compare against every known brand name.
    // A match within edit-distance 2 that isn't the real brand = impersonation.
    const normSld = normalise(sld);
    features.brandFuzzyMatch = BRAND_NAMES.some(brand => {
      if (sld === brand) return false;          // exact → legitimate
      if (hostname.endsWith("." + brand + "." + tld)) return false; // subdomain of real brand
      // Match on normalised SLD (digit homoglyphs collapsed)
      if (normSld === brand) return true;       // perfect after normalisation (e.g. fa0cebook → facebook)
      // Levenshtein within 2 edits on similar-length names
      const lenDiff = Math.abs(sld.length - brand.length);
      if (lenDiff > 3) return false;
      return levenshtein(normSld, brand) <= 1;
    });

    // ── Classic typosquatting patterns ────────────────────────────────────
    features.typosquatting = /[0o][0o]|[1i][1i]|rn|vv|goog1e|paypa1|micros0ft|amaz0n|fac3book|tw1tter/.test(hostname);

    // Redirect in URL
    features.hasRedirect = /redirect|forward|goto|url=|link=|return=|next=|target=/.test(fullURL);

    // Deep subdomain
    features.deepSubdomain = domainParts.length;

    // Hex encoding
    features.hasHexEncoding = /%[0-9a-f]{2}/i.test(url) && (url.match(/%[0-9a-f]{2}/gi) || []).length > 5;

    // Double slash in path
    features.doubleSlashRedirect = pathname.includes("//");

    // Malicious scheme
    features.maliciousScheme = /^(javascript:|data:|vbscript:)/i.test(url);

    return features;
  }

  function extractPageFeatures(documentRef) {
    const features = {};
    try {
      const forms = documentRef.querySelectorAll("form");
      let externalFormAction = 0, suspiciousFormCount = 0;
      const currentHost = documentRef.location ? documentRef.location.hostname : "";

      forms.forEach(form => {
        const action = (form.getAttribute("action") || "").toLowerCase();
        if (action.startsWith("http") && !action.includes(currentHost)) externalFormAction++;
        const hasPwd = form.querySelector('input[type="password"]');
        const hasTxt = form.querySelector('input[type="text"], input[type="email"]');
        if (hasPwd && hasTxt) suspiciousFormCount++;
      });

      features.formWithExternalAction = externalFormAction > 0;
      features.suspiciousFormCount    = suspiciousFormCount;

      const protocol = documentRef.location ? documentRef.location.protocol : "https:";
      features.passwordFieldOnHTTP = !!documentRef.querySelector('input[type="password"]') && protocol === "http:";

      const links = documentRef.querySelectorAll("a[href]");
      let extLinks = 0;
      links.forEach(l => {
        const h = l.getAttribute("href") || "";
        if (h.startsWith("http") && !h.includes(currentHost)) extLinks++;
      });
      features.manyExternalLinks = extLinks;

      const allEls = documentRef.querySelectorAll("*");
      let hiddenCount = 0;
      allEls.forEach(el => {
        const s = window.getComputedStyle ? window.getComputedStyle(el) : {};
        if (s.display === "none" || s.visibility === "hidden" || el.style.display === "none") hiddenCount++;
      });
      features.hiddenElements = hiddenCount;

      const bodyText = (documentRef.body ? documentRef.body.innerText || documentRef.body.textContent : "").toLowerCase();
      features.phishingKeywords = PHISHING_PAGE_KEYWORDS.some(kw => bodyText.includes(kw));

      const htmlLength = documentRef.documentElement ? documentRef.documentElement.innerHTML.length : 1;
      features.lowTextRatio = htmlLength > 0 && (bodyText.length / htmlLength) < 0.05;
      features.noFavicon    = !documentRef.querySelector('link[rel*="icon"]');
    } catch (e) {}
    return features;
  }

  // ── Scoring Engine ────────────────────────────────────────────────────────
  function computeScore(urlFeatures, pageFeatures = {}) {
    if (urlFeatures.parseError) return { score: 0, details: [] };

    let totalScore = 0;
    const details  = [];

    function add(triggered, weight, label) {
      if (triggered) { totalScore += weight; details.push(label); }
    }

    add(urlFeatures.urlLength    > WEIGHTS.urlLength.threshold,    WEIGHTS.urlLength.weight,    `Long URL (${urlFeatures.urlLength} chars)`);
    add(urlFeatures.domainLength > WEIGHTS.domainLength.threshold,  WEIGHTS.domainLength.weight, `Long domain name`);
    add(urlFeatures.numDots      > WEIGHTS.numDots.threshold,       WEIGHTS.numDots.weight,      `Excessive dots in URL`);
    add(urlFeatures.numHyphens   > WEIGHTS.numHyphens.threshold,    WEIGHTS.numHyphens.weight,   `Many hyphens in URL`);
    add(urlFeatures.numAtSymbols > WEIGHTS.numAtSymbols.threshold,  WEIGHTS.numAtSymbols.weight, `"@" symbol in URL`);
    add(urlFeatures.numSlashes   > WEIGHTS.numSlashes.threshold,    WEIGHTS.numSlashes.weight,   `Deep URL path`);
    add(urlFeatures.numUnderscores > WEIGHTS.numUnderscores.threshold, WEIGHTS.numUnderscores.weight, `Underscores in domain`);
    add(urlFeatures.numPercents  > WEIGHTS.numPercents.threshold,   WEIGHTS.numPercents.weight,  `Heavy URL encoding`);
    add(urlFeatures.numAmpersands > WEIGHTS.numAmpersands.threshold, WEIGHTS.numAmpersands.weight, `Multiple query parameters`);
    add(urlFeatures.numEquals    > WEIGHTS.numEquals.threshold,     WEIGHTS.numEquals.weight,    `Many query parameters`);
    add(urlFeatures.numQuestionMarks > WEIGHTS.numQuestionMarks.threshold, WEIGHTS.numQuestionMarks.weight, `Multiple query strings`);
    add(urlFeatures.hasIPv4,  WEIGHTS.hasIPv4.weight,  `IP address used instead of domain`);
    add(urlFeatures.hasIPv6,  WEIGHTS.hasIPv6.weight,  `IPv6 address used instead of domain`);
    add(urlFeatures.noHttps,  WEIGHTS.noHttps.weight,  `Not using HTTPS`);
    add(urlFeatures.suspiciousTLD, WEIGHTS.suspiciousTLD.weight, `Suspicious top-level domain`);
    add(urlFeatures.brandKeywordInDomain, WEIGHTS.brandKeywordInDomain.weight, `Brand name used in domain`);

    // Fuzzy brand impersonation — highest priority signal
    add(urlFeatures.brandFuzzyMatch, WEIGHTS.brandFuzzyMatch.weight,
        `Domain impersonates a known brand (digit/letter substitution)`);

    add(urlFeatures.typosquatting,      WEIGHTS.typosquatting.weight,     `Lookalike / typosquatting pattern`);
    add(urlFeatures.hasRedirect,        WEIGHTS.hasRedirect.weight,       `Redirect parameter in URL`);
    add(urlFeatures.deepSubdomain       > WEIGHTS.deepSubdomain.threshold, WEIGHTS.deepSubdomain.weight, `Deeply nested subdomains`);
    add(urlFeatures.hasHexEncoding,     WEIGHTS.hasHexEncoding.weight,    `Hexadecimal encoding in URL`);
    add(urlFeatures.doubleSlashRedirect, WEIGHTS.doubleSlashRedirect.weight, `Double slash redirect trick`);
    add(urlFeatures.maliciousScheme,    WEIGHTS.maliciousScheme.weight,   `Malicious URI scheme`);

    // Page features
    add(pageFeatures.formWithExternalAction, WEIGHTS.formWithExternalAction.weight, `Form submits to external server`);
    add(pageFeatures.passwordFieldOnHTTP,    WEIGHTS.passwordFieldOnHTTP.weight,    `Password field on HTTP page`);
    add(pageFeatures.noFavicon,              WEIGHTS.noFavicon.weight,              `No favicon`);
    add(pageFeatures.manyExternalLinks       > WEIGHTS.manyExternalLinks.threshold,  WEIGHTS.manyExternalLinks.weight, `Many external links`);
    add(pageFeatures.hiddenElements          > WEIGHTS.hiddenElements.threshold,     WEIGHTS.hiddenElements.weight,    `Hidden page elements`);
    add(pageFeatures.phishingKeywords,       WEIGHTS.phishingKeywords.weight,       `Phishing keywords in page`);
    add(pageFeatures.lowTextRatio,           WEIGHTS.lowTextRatio.weight,           `Very low text content`);
    add(pageFeatures.suspiciousFormCount     > WEIGHTS.suspiciousFormCount.threshold, WEIGHTS.suspiciousFormCount.weight, `Multiple suspicious login forms`);

    const maxScore = Object.values(WEIGHTS).reduce((s, w) => s + (w.weight || 0), 0);
    const probability = Math.min(1, totalScore / maxScore * 2.2); // normalise

    return { score: totalScore, probability, details };
  }

  // ── Public API ────────────────────────────────────────────────────────────
  function analyze(url, documentRef) {
    const urlFeatures  = extractURLFeatures(url);
    const pageFeatures = documentRef ? extractPageFeatures(documentRef) : {};
    const { probability, details } = computeScore(urlFeatures, pageFeatures);
    const THRESHOLD = 0.35;
    return {
      probability,
      percentage:     Math.round(probability * 100),
      isPhishing:     probability >= THRESHOLD,
      triggerDetails: details
    };
  }

  return { analyze, extractURLFeatures, extractPageFeatures };
})();

export default PhishingML;
