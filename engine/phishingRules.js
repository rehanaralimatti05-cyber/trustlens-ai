/**
 * TrustLens AI 2.0 — Deterministic Phishing & Fraud Detection Rules
 *
 * Non-negotiable detection principles:
 * 1. Suspicious TLD alone never classifies a website as HIGH RISK.
 * 2. HTTPS alone never grants safety points or marks a website safe.
 * 3. A trusted brand keyword never makes an unrelated domain trustworthy.
 * 4. Exact trusted-domain matching with verified subdomain boundaries (no blind suffix whitelisting).
 * 5. Unavailable external reputation is treated as UNKNOWN, never safe.
 * 6. Confirmed malicious signals are clearly separated from heuristic suspicion.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  root.TrustLensPhishingRules = api;
})(typeof globalThis !== "undefined" ? globalThis : window, function () {
  "use strict";

  // Exact verified domains ONLY (matched via host === d || host.endsWith("." + d))
  // Never whitelist entire TLD suffixes blindly.
  const VERIFIED_TRUSTED_DOMAINS = new Set([
    // Global Search, Tech & Developer Platforms
    "google.com", "google.co.in", "youtube.com", "gmail.com", "android.com",
    "github.com", "gitlab.com", "stackoverflow.com", "npmjs.com", "pypi.org",
    "microsoft.com", "microsoftonline.com", "live.com", "office.com", "outlook.com", "apple.com", "icloud.com",
    "cloudflare.com", "mozilla.org", "wikipedia.org", "wikimedia.org", "archive.org",
    "openai.com", "anthropic.com", "zoom.us", "slack.com", "notion.so", "dropbox.com",
    "adobe.com", "canva.com", "figma.com",
    // Social & Media
    "instagram.com", "facebook.com", "whatsapp.com", "linkedin.com", "x.com", "twitter.com",
    "reddit.com", "netflix.com", "spotify.com", "discord.com", "telegram.org",
    // E-Commerce & Services
    "amazon.com", "amazon.in", "flipkart.com", "myntra.com", "swiggy.com", "zomato.com",
    "irctc.co.in", "makemytrip.com", "bookmyshow.com", "uber.com", "olacabs.com",
    // Indian & Global Banks / Payment Infrastructure (exact domains)
    "sbi.co.in", "onlinesbi.sbi", "hdfcbank.com", "icicibank.com", "axisbank.com",
    "kotak.com", "kotakbank.com", "pnbindia.in", "bankofbaroda.in", "canarabank.com",
    "unionbankofindia.co.in", "indusind.com", "yesbank.in", "idfcfirstbank.com",
    "npci.org.in", "rbi.org.in", "paytm.com", "phonepe.com", "razorpay.com", "billdesk.com",
    "paypal.com", "stripe.com", "chase.com", "bankofamerica.com", "wellsfargo.com",
    // Specific Verified Indian Government Portals (exact domains, NOT blanket .gov.in)
    "uidai.gov.in", "incometax.gov.in", "digilocker.gov.in", "parivahan.gov.in",
    "epfindia.gov.in", "cybercrime.gov.in", "mygov.in", "india.gov.in", "indiapost.gov.in",
    "cowin.gov.in", "passportindia.gov.in", "eci.gov.in", "mca.gov.in", "gst.gov.in"
  ]);

  // Core brand-to-official-domains map (expanded further in Phase 2 BrandShield)
  const BRAND_DOMAIN_MAP = [
    { brand: "paypal", aliases: ["paypal", "paypa1", "paypai"], official: ["paypal.com", "paypal.me"] },
    { brand: "google", aliases: ["google", "g00gle", "googie"], official: ["google.com", "google.co.in", "googleapis.com", "gstatic.com", "youtube.com", "gmail.com"] },
    { brand: "microsoft", aliases: ["microsoft", "micros0ft", "office365", "onedrive"], official: ["microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com"] },
    { brand: "apple", aliases: ["appleid", "icloud", "apple-support"], official: ["apple.com", "icloud.com"] },
    { brand: "amazon", aliases: ["amazon", "amaz0n"], official: ["amazon.com", "amazon.in", "amazon.co.uk", "aws.amazon.com"] },
    { brand: "netflix", aliases: ["netflix", "netf1ix"], official: ["netflix.com"] },
    { brand: "facebook", aliases: ["facebook", "faceb00k"], official: ["facebook.com", "fb.com", "meta.com"] },
    { brand: "instagram", aliases: ["instagram", "instagr4m"], official: ["instagram.com"] },
    { brand: "whatsapp", aliases: ["whatsapp", "whatsap"], official: ["whatsapp.com", "wa.me"] },
    { brand: "sbi", aliases: ["onlinesbi", "sbiyono", "sbi-yono", "sbi-kyc", "sbi-pan", "sbi-qr", "sbi-refund", "sbi-verify", "sbi-update", "yono-sbi"], official: ["sbi.co.in", "onlinesbi.sbi", "yonobusiness.sbi"] },
    { brand: "hdfc", aliases: ["hdfcbank", "hdfc-bank", "hdfcnetbanking", "hdfc-kyc"], official: ["hdfcbank.com"] },
    { brand: "icici", aliases: ["icicibank", "icici-bank", "icici-kyc"], official: ["icicibank.com"] },
    { brand: "axisbank", aliases: ["axisbank", "axis-bank"], official: ["axisbank.com"] },
    { brand: "paytm", aliases: ["paytm"], official: ["paytm.com", "paytmbank.com"] },
    { brand: "phonepe", aliases: ["phonepe"], official: ["phonepe.com"] },
    { brand: "uidai", aliases: ["uidai", "myaadhaar", "aadhaar-update"], official: ["uidai.gov.in"] },
    { brand: "indiapost", aliases: ["indiapost", "india-post"], official: ["indiapost.gov.in"] },
    { brand: "incometax", aliases: ["incometax", "efiling-incometax"], official: ["incometax.gov.in", "incometaxindia.gov.in"] },
    { brand: "chase", aliases: ["chasebank", "chase-security"], official: ["chase.com"] },
    { brand: "wellsfargo", aliases: ["wellsfargo"], official: ["wellsfargo.com"] },
    { brand: "flipkart", aliases: ["flipkart"], official: ["flipkart.com"] },
    { brand: "irctc", aliases: ["irctc"], official: ["irctc.co.in"] },
    { brand: "metamask", aliases: ["metamask"], official: ["metamask.io"] },
    { brand: "binance", aliases: ["binance"], official: ["binance.com"] }
  ];

  const SUSPICIOUS_TLDS = new Set([
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "buzz", "work", "click",
    "country", "stream", "gdn", "mom", "kim", "fit", "loan", "men",
    "cfd", "sbs", "icu", "vip", "rest", "bar", "shop", "online", "site", "info", "club"
  ]);

  const URL_SHORTENERS = new Set([
    "bit.ly", "tinyurl.com", "is.gd", "cutt.ly", "t.co", "rb.gy",
    "shorturl.at", "ow.ly", "rebrand.ly", "tiny.cc", "buff.ly", "s.id",
    "lnkd.in", "goo.gl", "v.gd", "clck.ru", "t.ly", "short.io"
  ]);

  const FREE_HOSTING_PLATFORMS = new Set([
    "netlify.app", "vercel.app", "pages.dev", "web.app", "firebaseapp.com",
    "github.io", "ngrok-free.app", "trycloudflare.com", "workers.dev", "surge.sh", "onrender.com"
  ]);

  const HOST_CREDENTIAL_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification", "account", "banking",
    "secure", "security", "update", "password", "wallet", "renew", "confirm",
    "kyc", "pan", "aadhaar", "claim", "refund", "reward", "cashback", "parcel",
    "courier", "billing", "invoice", "unlock", "suspend", "recover", "auth",
    "support-desk", "helpdesk", "airdrop", "prize", "lottery", "winner"
  ];

  const PATH_CREDENTIAL_PATTERNS = [
    /(?:^|[\/\-_])(login|signin|sign-in|verify|verification|webscr|update-?billing|kyc|pan-?update|aadhaar|otp|wallet-?connect|recover|authenticate|credential|bank-?login|secure-?bank|netbanking)(?:$|[\/\-_.\?])/i
  ];

  const DANGEROUS_EXECUTABLE_EXTS = [
    ".apk", ".exe", ".msi", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".hta", ".jar", ".dmg", ".iso"
  ];

  const REDIRECT_PARAM_REGEX = /[?&](redirect|redirect_uri|redirect_url|next|url|return|returnurl|return_url|goto|dest|destination|target|continue|redir|out|link)=(https?%3A%2F%2F|https?:\/\/|\/\/)/i;

  function matchesExactOrSubdomain(hostname, domain) {
    if (!hostname || !domain) return false;
    return hostname === domain || hostname.endsWith("." + domain);
  }

  function isExactTrustedDomain(hostname) {
    if (!hostname) return false;
    for (const d of VERIFIED_TRUSTED_DOMAINS) {
      if (matchesExactOrSubdomain(hostname, d)) return true;
    }
    return false;
  }

  function levenshtein(a, b) {
    if (a === b) return 0;
    if (!a.length) return b.length;
    if (!b.length) return a.length;
    const dp = Array.from({ length: a.length + 1 }, () => new Array(b.length + 1).fill(0));
    for (let i = 0; i <= a.length; i++) dp[i][0] = i;
    for (let j = 0; j <= b.length; j++) dp[0][j] = j;
    for (let i = 1; i <= a.length; i++) {
      for (let j = 1; j <= b.length; j++) {
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      }
    }
    return dp[a.length][b.length];
  }

  function detectBrandImpersonation(norm) {
    const host = norm.hostname;
    const regDomain = norm.registrableDomain;
    const regSld = regDomain ? regDomain.split(".")[0] : "";
    const sub = norm.subdomain || "";
    if (!host || norm.isIpHost) return null;

    // 1. Misleading registrable-domain boundary: e.g. paypal.com.verify-account.xyz or appleid.apple.com.login.net
    for (const entry of BRAND_DOMAIN_MAP) {
      const isOfficial = entry.official.some((d) => matchesExactOrSubdomain(host, d));
      if (isOfficial) continue;

      for (const offDom of entry.official) {
        if (sub && (sub === offDom || sub.includes(offDom))) {
          return {
            brand: entry.brand,
            type: "MISLEADING_DOMAIN_BOUNDARY",
            officialDomains: entry.official,
            detail: `The official domain "${offDom}" appears inside a subdomain, while the actual destination domain is "${regDomain}".`
          };
        }
      }

      // 2. Direct brand alias in untrusted hostname or subdomain
      for (const alias of entry.aliases) {
        const escaped = alias.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const tokenRx = new RegExp(`(^|[.\\-])${escaped}([.\\-]|$)`, "i");
        if (tokenRx.test(host) || (alias.length >= 5 && host.includes(alias))) {
          return {
            brand: entry.brand,
            type: "BRAND_IMPERSONATION",
            officialDomains: entry.official,
            detail: `Hostname references "${entry.brand}" but routes to "${regDomain}" instead of official domain(s): ${entry.official.join(", ")}.`
          };
        }
      }

      // 3. Lookalike typosquatting on registrable SLD (e.g. paypa1, g00gle, amaz0n, flipkrt)
      if (regSld.length >= 5 && entry.brand.length >= 5) {
        const dist = levenshtein(regSld, entry.brand);
        if (dist === 1) {
          return {
            brand: entry.brand,
            type: "TYPOSQUATTING",
            officialDomains: entry.official,
            detail: `Domain "${regDomain}" differs by only 1 character from "${entry.brand}" (potential typosquatting).`
          };
        }
      }
    }

    return null;
  }

  function evaluateRules(norm, options) {
    const opts = options || {};
    const externalReputation = opts.externalReputation || null; // { status: 'CONFIRMED_MALICIOUS'|'SUSPICIOUS'|'NO_THREAT_FOUND'|'UNKNOWN', provider, detail }
    const signals = [];

    const addSignal = (sig) => {
      signals.push({
        code: sig.code,
        title: sig.title,
        detail: sig.detail || sig.title,
        weight: sig.weight || 0,
        category: sig.category || "structure", // structure | similarity | redirect | threat_intel | credential
        severity: sig.severity || (sig.confirmedMalicious ? "critical" : (sig.weight >= 24 ? "high" : (sig.weight >= 12 ? "medium" : "low"))),
        confirmedMalicious: Boolean(sig.confirmedMalicious)
      });
    };

    // 0. Dangerous non-web URI scheme (javascript:, data:, vbscript:, file:)
    if (norm.isDangerousScheme) {
      addSignal({
        code: "DANGEROUS_URI_SCHEME",
        title: `Dangerous URI scheme (${norm.scheme}:)`,
        detail: `Links using "${norm.scheme}:" can execute scripts or access local resources instead of navigating to a standard website.`,
        weight: 85,
        category: "threat_intel",
        severity: "critical",
        confirmedMalicious: true
      });
      return {
        signals,
        isExactTrusted: false,
        brandMatch: null,
        hasConfirmedMalicious: true,
        hostKeywords: [],
        pathHasCredentialCue: false,
        isShortener: false
      };
    }

    // 0b. Malformed URL
    if (norm.isMalformed || !norm.isValid) {
      addSignal({
        code: "MALFORMED_URL",
        title: "Malformed or invalid URL structure",
        detail: norm.errorReason || "The URL could not be safely parsed into a valid web address.",
        weight: 42,
        category: "structure",
        severity: "medium"
      });
      return {
        signals,
        isExactTrusted: false,
        brandMatch: null,
        hasConfirmedMalicious: false,
        hostKeywords: [],
        pathHasCredentialCue: false,
        isShortener: false
      };
    }

    const host = norm.hostname;
    const pathLower = (norm.path || "").toLowerCase();
    const fullLower = (norm.sanitizedUrl || "").toLowerCase();
    const isExactTrusted = isExactTrustedDomain(host);
    const isShortener = URL_SHORTENERS.has(norm.registrableDomain) || URL_SHORTENERS.has(host);

    // 1. Confirmed External Threat Intelligence Match
    if (externalReputation && externalReputation.status === "CONFIRMED_MALICIOUS") {
      addSignal({
        code: "KNOWN_MALICIOUS_REPUTATION",
        title: `Confirmed malicious URL (${externalReputation.provider || "Threat Intelligence"})`,
        detail: externalReputation.detail || "This URL or domain is listed in a verified phishing/malware threat intelligence feed.",
        weight: 95,
        category: "threat_intel",
        severity: "critical",
        confirmedMalicious: true
      });
    } else if (externalReputation && externalReputation.status === "SUSPICIOUS") {
      addSignal({
        code: "SUSPICIOUS_REPUTATION",
        title: `Suspicious reputation signal (${externalReputation.provider || "Threat Intelligence"})`,
        detail: externalReputation.detail || "External threat intelligence flagged this domain as suspicious.",
        weight: 35,
        category: "threat_intel",
        severity: "high"
      });
    }

    // 2. Raw IP or Obfuscated IP Hostname
    if (norm.isIpHost) {
      addSignal({
        code: "IP_HOST",
        title: norm.isObfuscatedIp ? "Obfuscated numeric IP address hostname" : "Raw IP address used instead of a domain name",
        detail: `Destination uses raw IP (${host}) rather than a registered domain name, bypassing normal domain accountability.`,
        weight: 42,
        category: "structure",
        severity: "high"
      });
    }

    // 3. Punycode / IDN Homograph / Unicode Confusables
    if (norm.hasPunycode || norm.hasUnicodeConfusables || norm.hasNonAsciiHost) {
      addSignal({
        code: "HOMOGRAPH_PUNYCODE",
        title: "Punycode / Unicode confusable characters in hostname",
        detail: "Domain contains internationalized Punycode (xn--) or look-alike non-Latin characters commonly used to spoof trusted brands.",
        weight: 45,
        category: "similarity",
        severity: "high"
      });
    }

    if (norm.hasZeroWidthChars) {
      addSignal({
        code: "ZERO_WIDTH_OBFUSCATION",
        title: "Invisible zero-width Unicode characters detected",
        detail: "Hidden formatting or zero-width characters can disguise the true URL text.",
        weight: 32,
        category: "similarity",
        severity: "high"
      });
    }

    // 4. Embedded '@' Credential Diversion
    if (norm.hasAtSymbol || norm.hasUserInfo) {
      addSignal({
        code: "AT_SYMBOL_DIVERSION",
        title: "Embedded '@' credential/authority diversion",
        detail: `Text before '@' is ignored as userinfo while browsers actually connect to "${host}".`,
        weight: 40,
        category: "redirect",
        severity: "high"
      });
    }

    // 5. Brand Impersonation & Misleading Registrable-Domain Boundaries
    const brandMatch = isExactTrusted ? null : detectBrandImpersonation(norm);
    if (brandMatch) {
      const isBoundary = brandMatch.type === "MISLEADING_DOMAIN_BOUNDARY";
      addSignal({
        code: brandMatch.type,
        title: isBoundary
          ? `Misleading domain boundary impersonating ${brandMatch.brand.toUpperCase()}`
          : `Possible ${brandMatch.brand.toUpperCase()} brand impersonation`,
        detail: brandMatch.detail,
        weight: isBoundary ? 48 : 36,
        category: "similarity",
        severity: "high"
      });
    }

    // 5b. Free Static Hosting Platform Abused for Brand/Credential Phishing
    if (FREE_HOSTING_PLATFORMS.has(norm.registrableDomain) && !isExactTrusted) {
      const subLower = (norm.subdomain || "").toLowerCase();
      const hasSubCredKw = HOST_CREDENTIAL_KEYWORDS.some((kw) => subLower.includes(kw));
      const hasPathCredKw = PATH_CREDENTIAL_PATTERNS.some((re) => re.test(pathLower));
      if (brandMatch || (hasSubCredKw && hasPathCredKw)) {
        addSignal({
          code: "FREE_HOSTING_CREDENTIAL_ABUSE",
          title: `Credential/brand phishing hosted on free platform (${norm.registrableDomain})`,
          detail: `Attackers frequently host fake login or KYC pages on free hosting (${norm.registrableDomain}) to get free HTTPS certificates.`,
          weight: 24,
          category: "structure",
          severity: "high"
        });
      }
    }

    // 6. Direct APK & Dangerous File Downloads
    const matchedExecExt = DANGEROUS_EXECUTABLE_EXTS.find((ext) => pathLower.endsWith(ext) || pathLower.includes(ext + "/"));
    if (matchedExecExt) {
      const isApk = matchedExecExt === ".apk";
      addSignal({
        code: isApk ? "DIRECT_APK_DOWNLOAD" : "DANGEROUS_FILE_EXTENSION",
        title: isApk
          ? "Direct Android APK installer download link"
          : `Direct executable/installer file download (${matchedExecExt})`,
        detail: isApk
          ? "Untrusted links distributing .apk files are a primary vector for banking trojans and KYC malware."
          : `Direct download of "${matchedExecExt}" executables from web links poses a severe malware risk.`,
        weight: isExactTrusted ? 18 : (isApk ? 44 : 34),
        category: "threat_intel",
        severity: isExactTrusted ? "medium" : "high"
      });
    }

    // 7. Excessive Subdomains
    if (!norm.isIpHost && norm.subdomainCount >= 3 && !isExactTrusted) {
      addSignal({
        code: "EXCESSIVE_SUBDOMAINS",
        title: `Excessive nested subdomains (${norm.subdomainCount} levels)`,
        detail: `Deep subdomain chains ("${norm.subdomain}") are frequently used to push the true registrable domain ("${norm.registrableDomain}") out of view.`,
        weight: 22,
        category: "structure",
        severity: "medium"
      });
    }

    // 8. High Hostname Entropy (DGA / Randomized Domain)
    const firstLabel = host.split(".")[0] || "";
    const isLikelyDga = !isExactTrusted && !norm.isIpHost && (
      (norm.hostnameEntropy >= 3.95 && host.length >= 18 && /[a-z0-9]{14,}/.test(firstLabel) && !norm.isSharedHosting) ||
      (norm.hostnameEntropy >= 4.2 && firstLabel.length >= 16)
    );
    if (isLikelyDga) {
      addSignal({
        code: "HIGH_ENTROPY_DGA",
        title: `High hostname randomness (Entropy: ${norm.hostnameEntropy.toFixed(2)})`,
        detail: "The hostname exhibits high character randomness consistent with algorithmically generated domains (DGA).",
        weight: 24,
        category: "structure",
        severity: "medium"
      });
    }

    // 9. URL Shortener Identification
    if (isShortener) {
      addSignal({
        code: "URL_SHORTENER",
        title: `Shortened URL hides final destination (${norm.registrableDomain})`,
        detail: "URL shorteners mask the real destination host until redirected. Inspect the expanded destination before visiting.",
        weight: 38,
        category: "redirect",
        severity: "medium"
      });
    }

    // 10. Suspicious Redirect Indicators (checked EVEN on trusted domains for open-redirect abuse)
    const hasRedirectParam = REDIRECT_PARAM_REGEX.test(norm.query || "");
    const hasDoubleSlashPath = norm.path && norm.path.slice(1).includes("//");
    if (hasRedirectParam || hasDoubleSlashPath) {
      addSignal({
        code: "SUSPICIOUS_REDIRECT_PATTERN",
        title: hasRedirectParam ? "External redirect parameter in URL query" : "Double-slash redirect pattern in URL path",
        detail: hasRedirectParam
          ? "The URL contains a redirect query parameter pointing to another web address, which attackers abuse via open redirects."
          : "An unexpected '//' appears inside the URL path, sometimes used to obfuscate redirects.",
        weight: isExactTrusted ? 20 : 26,
        category: "redirect",
        severity: "medium"
      });
    }

    // 11. URL Encoding / Double-Encoding Anomalies
    if (norm.encoding.hasDoubleEncoding || norm.encoding.percentEncodedCount >= 8) {
      addSignal({
        code: "OBFUSCATED_ENCODING",
        title: norm.encoding.hasDoubleEncoding ? "Double URL-encoding obfuscation detected" : "Heavy percent-encoding in URL",
        detail: "Excessive or nested % encoding is often used to evade security filters and hide destination paths.",
        weight: 18,
        category: "structure",
        severity: "medium"
      });
    }

    // 12. Non-Standard Port
    if (norm.hasNonStandardPort && host !== "localhost") {
      addSignal({
        code: "NON_STANDARD_PORT",
        title: `Non-standard network port (:${norm.port})`,
        detail: `Standard web services run on ports 80/443; port :${norm.port} is unusual for consumer sites.`,
        weight: 16,
        category: "structure",
        severity: "medium"
      });
    }

    // 13. Security / Login / KYC Keywords (strict host vs. path separation)
    const hostKeywords = HOST_CREDENTIAL_KEYWORDS.filter((kw) => host.includes(kw));
    const pathHasCredentialCue = PATH_CREDENTIAL_PATTERNS.some((rx) => rx.test(pathLower));

    if (!isExactTrusted && hostKeywords.length > 0) {
      const weight = hostKeywords.length >= 2 ? 26 : 18;
      addSignal({
        code: "HOST_CREDENTIAL_KEYWORDS",
        title: `Sensitive security/account terms in domain (${hostKeywords.slice(0, 3).join(", ")})`,
        detail: "Unverified domains embedding login, KYC, banking, or verification words in the hostname are strongly associated with credential phishing.",
        weight,
        category: "credential",
        severity: hostKeywords.length >= 2 ? "high" : "medium"
      });
    }

    // Credential collection path on untrusted / shared-hosting / IP / HTTP domain
    if (!isExactTrusted && pathHasCredentialCue && (norm.isSharedHosting || norm.isIpHost || !norm.isHttps || hostKeywords.length > 0 || brandMatch)) {
      addSignal({
        code: "CREDENTIAL_COLLECTION_PATTERN",
        title: norm.isIpHost
          ? "Credential/banking login path served directly from a raw IP"
          : "Credential-collection path on unverified or shared host",
        detail: norm.isSharedHosting
          ? `A login or verification path is hosted on shared hosting (${norm.sharedHostingPlatform}), which anyone can register freely.`
          : "A credential or verification endpoint appears alongside other high-risk host indicators.",
        weight: norm.isIpHost ? 28 : 18,
        category: "credential",
        severity: norm.isIpHost ? "high" : "medium"
      });
    }

    // 14. Suspicious TLD Analysis (NEVER high risk on its own — max weight 14!)
    const isSuspiciousTld = !norm.isIpHost && SUSPICIOUS_TLDS.has(norm.tld);
    if (isSuspiciousTld && !isExactTrusted) {
      addSignal({
        code: "SUSPICIOUS_TLD",
        title: `Higher-abuse top-level domain (.${norm.tld})`,
        detail: `The .${norm.tld} TLD is frequently used in low-cost phishing campaigns, though legitimate sites also use it. Treated as a mild indicator only.`,
        weight: 14,
        category: "structure",
        severity: "low"
      });
    }

    // 15. Unencrypted HTTP (NOTE: HTTPS never reduces score or marks safe!)
    if (!norm.isHttps && host !== "localhost" && !host.startsWith("127.")) {
      addSignal({
        code: "UNENCRYPTED_HTTP",
        title: "Unencrypted HTTP connection (no TLS)",
        detail: "Traffic over HTTP is not encrypted in transit. Avoid entering passwords or payment information.",
        weight: pathHasCredentialCue || hostKeywords.length > 0 ? 18 : 10,
        category: "structure",
        severity: pathHasCredentialCue ? "medium" : "low"
      });
    }

    // 16. Excessive URL length
    if (norm.sanitizedUrl.length > 140 && !isExactTrusted) {
      addSignal({
        code: "EXCESSIVE_URL_LENGTH",
        title: `Unusually long URL (${norm.sanitizedUrl.length} characters)`,
        detail: "Very long URLs are sometimes used to obscure the domain or embed tracking/phishing payloads.",
        weight: 10,
        category: "structure",
        severity: "low"
      });
    }

    // 17. Shared Hosting Informational Notice (when credential/brand signals present)
    if (norm.isSharedHosting && (brandMatch || hostKeywords.length > 0 || pathHasCredentialCue)) {
      addSignal({
        code: "SHARED_HOSTING_LURE",
        title: `Hosted on free/shared platform (${norm.sharedHostingPlatform})`,
        detail: `Anyone can publish pages under ${norm.sharedHostingPlatform}. Official banks and major services do not host login portals here.`,
        weight: 16,
        category: "similarity",
        severity: "medium"
      });
    }

    const hasConfirmedMalicious = signals.some((s) => s.confirmedMalicious);

    return {
      signals,
      isExactTrusted,
      brandMatch,
      hasConfirmedMalicious,
      hostKeywords,
      pathHasCredentialCue,
      isShortener,
      isSuspiciousTld
    };
  }

  return {
    evaluateRules,
    isExactTrustedDomain,
    detectBrandImpersonation,
    VERIFIED_TRUSTED_DOMAINS,
    BRAND_DOMAIN_MAP,
    SUSPICIOUS_TLDS,
    URL_SHORTENERS
  };
});
