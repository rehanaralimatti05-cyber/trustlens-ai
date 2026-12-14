/**
 * TrustLens AI 2.0 — URL Normalization, Canonicalization & Privacy Redaction
 * Safely parses malformed inputs, handles IDN/Punycode/Unicode confusables,
 * extracts registrable domains (eTLD+1), analyzes encoding anomalies, and
 * redacts sensitive parameters before display, logging, or external lookup.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  root.TrustLensUrlNormalizer = api;
})(typeof globalThis !== "undefined" ? globalThis : window, function () {
  "use strict";

  const SENSITIVE_PARAM_KEYS = new Set([
    "token", "access_token", "id_token", "refresh_token", "auth_token", "csrf_token",
    "password", "passwd", "pwd", "pass", "passcode",
    "auth", "authorization", "bearer", "jwt",
    "otp", "one_time_password", "pin", "mpin", "upi_pin", "cvv", "cvc",
    "secret", "client_secret", "api_key", "apikey", "key", "private_key",
    "session", "sessionid", "session_id", "sid", "phpsessid", "jsessionid",
    "aadhaar", "pan", "ssn", "card", "cardnumber", "account_no"
  ]);

  const MULTI_PART_PUBLIC_SUFFIXES = new Set([
    "co.in", "gov.in", "nic.in", "ac.in", "edu.in", "org.in", "net.in", "res.in", "mil.in", "gen.in", "firm.in",
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "net.uk", "nhs.uk",
    "com.au", "net.au", "org.au", "gov.au", "edu.au",
    "com.br", "org.br", "gov.br", "net.br",
    "co.jp", "or.jp", "ne.jp", "go.jp", "ac.jp",
    "co.za", "org.za", "gov.za",
    "com.sg", "org.sg", "gov.sg", "edu.sg",
    "com.my", "org.my", "gov.my",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
    "com.hk", "org.hk", "gov.hk",
    "com.mx", "org.mx", "gob.mx",
    "co.nz", "org.nz", "govt.nz",
    "co.kr", "or.kr", "go.kr",
    "com.tr", "org.tr", "gov.tr",
    "com.ar", "com.co", "com.pk", "com.bd", "com.np", "com.lk", "com.ph", "co.id", "co.th", "com.vn", "com.tw", "com.ua", "co.il"
  ]);

  const SHARED_HOSTING_SUFFIXES = new Set([
    "netlify.app", "vercel.app", "github.io", "gitlab.io", "pages.dev",
    "web.app", "firebaseapp.com", "blogspot.com", "wordpress.com",
    "herokuapp.com", "azurewebsites.net", "cloudfront.net", "s3.amazonaws.com",
    "ngrok.io", "ngrok-free.app", "trycloudflare.com", "workers.dev",
    "duckdns.org", "no-ip.org", "ddns.net", "wixsite.com", "weebly.com",
    "sites.google.com", "forms.gle", "docs.google.com", "000webhostapp.com",
    "glitch.me", "replit.dev", "onrender.com", "fly.dev", "surge.sh"
  ]);

  const DANGEROUS_SCHEMES = new Set(["javascript", "data", "vbscript", "file", "blob", "about"]);

  // Common Cyrillic, Greek, and Fullwidth confusables used in homograph attacks
  const CONFUSABLE_REGEX = /[\u0400-\u04FF\u0370-\u03FF\uFF00-\uFFEF\u200B-\u200F\uFEFF\u00A0\u202A-\u202E]/;
  const ZERO_WIDTH_REGEX = /[\u200B-\u200F\uFEFF\u202A-\u202E]/;
  const NON_ASCII_REGEX = /[^\u0000-\u007F]/;

  const IPV4_STANDARD_REGEX = /^((25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(25[0-5]|2[0-4]\d|[01]?\d\d?)$/;
  const IPV4_OBFUSCATED_REGEX = /^(0x[0-9a-f]+|0[0-7]+|\d{8,10})$/i;
  const IPV4_MIXED_OCTET_REGEX = /^((0x[0-9a-f]+|0[0-7]+|\d+)\.){1,3}(0x[0-9a-f]+|0[0-7]+|\d+)$/i;

  function computeShannonEntropy(str) {
    if (!str || str.length === 0) return 0;
    const freq = Object.create(null);
    for (let i = 0; i < str.length; i++) {
      const ch = str[i];
      freq[ch] = (freq[ch] || 0) + 1;
    }
    let entropy = 0;
    const len = str.length;
    const keys = Object.keys(freq);
    for (let i = 0; i < keys.length; i++) {
      const p = freq[keys[i]] / len;
      entropy -= p * Math.log2(p);
    }
    return Math.round(entropy * 1000) / 1000;
  }

  function isSensitiveParamName(key) {
    if (!key) return false;
    const norm = key.toLowerCase().trim().replace(/[-\s]/g, "_");
    if (SENSITIVE_PARAM_KEYS.has(norm)) return true;
    return /(token|password|passwd|pwd|secret|api_?key|session|otp|auth|bearer|jwt|pin|cvv)/i.test(norm);
  }

  function extractRegistrableDomain(hostname, isIp) {
    if (!hostname || isIp) {
      return {
        registrableDomain: hostname || "",
        publicSuffix: "",
        subdomain: "",
        subdomainCount: 0,
        isSharedHosting: false,
        sharedHostingPlatform: null
      };
    }

    const cleanHost = hostname.replace(/\.+$/, "").toLowerCase();
    const parts = cleanHost.split(".").filter(Boolean);
    if (parts.length <= 1) {
      return {
        registrableDomain: cleanHost,
        publicSuffix: "",
        subdomain: "",
        subdomainCount: 0,
        isSharedHosting: false,
        sharedHostingPlatform: null
      };
    }

    const lastTwo = parts.slice(-2).join(".");
    const lastThree = parts.length >= 3 ? parts.slice(-3).join(".") : "";

    // Check shared hosting platforms (e.g. attacker.netlify.app)
    let isSharedHosting = false;
    let sharedHostingPlatform = null;
    if (SHARED_HOSTING_SUFFIXES.has(lastTwo)) {
      isSharedHosting = true;
      sharedHostingPlatform = lastTwo;
    } else if (lastThree && SHARED_HOSTING_SUFFIXES.has(lastThree)) {
      isSharedHosting = true;
      sharedHostingPlatform = lastThree;
    }

    let suffixParts = 1;
    if (MULTI_PART_PUBLIC_SUFFIXES.has(lastTwo) && parts.length >= 3) {
      suffixParts = 2;
    }

    const registrableParts = parts.slice(-(suffixParts + 1));
    const registrableDomain = registrableParts.join(".");
    const publicSuffix = parts.slice(-suffixParts).join(".");
    const subParts = parts.slice(0, parts.length - (suffixParts + 1));
    // Ignore bare "www" when counting deceptive subdomains
    const meaningfulSubs = subParts.filter((s) => s !== "www");

    return {
      registrableDomain,
      publicSuffix,
      subdomain: subParts.join("."),
      subdomainCount: meaningfulSubs.length,
      totalSubdomainLabels: subParts.length,
      isSharedHosting,
      sharedHostingPlatform
    };
  }

  function redactQueryString(rawQuery) {
    if (!rawQuery) return { redactedQuery: "", redactedParams: [] };
    const stripped = rawQuery.startsWith("?") ? rawQuery.slice(1) : rawQuery;
    if (!stripped) return { redactedQuery: "", redactedParams: [] };

    const redactedParams = [];
    const pairs = stripped.split("&");
    const out = pairs.map((pair) => {
      const eqIdx = pair.indexOf("=");
      if (eqIdx === -1) return pair;
      const rawKey = pair.slice(0, eqIdx);
      let decodedKey = rawKey;
      try {
        decodedKey = decodeURIComponent(rawKey);
      } catch (_) {}
      if (isSensitiveParamName(decodedKey)) {
        redactedParams.push(decodedKey);
        return `${rawKey}=[REDACTED]`;
      }
      return pair;
    });

    return {
      redactedQuery: "?" + out.join("&"),
      redactedParams
    };
  }

  function redactFragment(rawHash) {
    if (!rawHash || !rawHash.includes("=")) {
      return { redactedHash: rawHash || "", redactedParams: [] };
    }
    const stripped = rawHash.startsWith("#") ? rawHash.slice(1) : rawHash;
    const { redactedQuery, redactedParams } = redactQueryString("?" + stripped);
    return {
      redactedHash: "#" + redactedQuery.slice(1),
      redactedParams
    };
  }

  function analyzeEncoding(rawInput) {
    const percentMatches = rawInput.match(/%[0-9a-fA-F]{2}/g) || [];
    const hasDoubleEncoding = /%25[0-9a-fA-F]{2}/i.test(rawInput);
    const hasEncodedAt = /%40/i.test(rawInput);
    const hasEncodedSlash = /%2f|%5c/i.test(rawInput);
    const hasInvalidPercent = /%(?![0-9a-fA-F]{2})/.test(rawInput);
    return {
      percentEncodedCount: percentMatches.length,
      hasDoubleEncoding,
      hasEncodedAt,
      hasEncodedSlash,
      hasInvalidPercent
    };
  }

  function normalizeUrl(rawInput) {
    const original = typeof rawInput === "string" ? rawInput : String(rawInput || "");
    const trimmed = original.trim();

    if (!trimmed) {
      return {
        isValid: false,
        isMalformed: true,
        errorReason: "Empty URL input",
        rawInput: "",
        canonicalUrl: "",
        sanitizedUrl: "",
        externalLookupUrl: "",
        scheme: "",
        isDangerousScheme: false,
        isHttps: false,
        hostname: "",
        rawHostname: "",
        registrableDomain: "",
        publicSuffix: "",
        tld: "",
        subdomain: "",
        subdomainCount: 0,
        isSharedHosting: false,
        sharedHostingPlatform: null,
        port: "",
        hasNonStandardPort: false,
        path: "",
        query: "",
        sanitizedQuery: "",
        hash: "",
        hasUserInfo: false,
        hasAtSymbol: false,
        isIpHost: false,
        isObfuscatedIp: false,
        isIpv6: false,
        hasPunycode: false,
        hasNonAsciiHost: false,
        hasUnicodeConfusables: false,
        hasZeroWidthChars: false,
        hostnameEntropy: 0,
        encoding: analyzeEncoding(""),
        redactedParams: [],
        redactedCount: 0
      };
    }

    const hasZeroWidthChars = ZERO_WIDTH_REGEX.test(trimmed);
    const encoding = analyzeEncoding(trimmed);

    // Check explicit scheme
    const controlStripped = trimmed.replace(/[\u0000-\u001F\u007F]/g, "");
    const schemeMatch = controlStripped.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
    const explicitScheme = schemeMatch ? schemeMatch[1].toLowerCase() : "";

    if (explicitScheme && DANGEROUS_SCHEMES.has(explicitScheme)) {
      return {
        isValid: false,
        isMalformed: false,
        errorReason: `Dangerous non-web URI scheme (${explicitScheme}:)`,
        rawInput: trimmed,
        canonicalUrl: trimmed,
        sanitizedUrl: `${explicitScheme}:[BLOCKED_PAYLOAD]`,
        externalLookupUrl: "",
        scheme: explicitScheme,
        isDangerousScheme: true,
        isHttps: false,
        hostname: "",
        rawHostname: "",
        registrableDomain: "",
        publicSuffix: "",
        tld: "",
        subdomain: "",
        subdomainCount: 0,
        isSharedHosting: false,
        sharedHostingPlatform: null,
        port: "",
        hasNonStandardPort: false,
        path: "",
        query: "",
        sanitizedQuery: "",
        hash: "",
        hasUserInfo: false,
        hasAtSymbol: trimmed.includes("@"),
        isIpHost: false,
        isObfuscatedIp: false,
        isIpv6: false,
        hasPunycode: false,
        hasNonAsciiHost: NON_ASCII_REGEX.test(trimmed),
        hasUnicodeConfusables: CONFUSABLE_REGEX.test(trimmed),
        hasZeroWidthChars,
        hostnameEntropy: 0,
        encoding,
        redactedParams: [],
        redactedCount: 0
      };
    }

    // Check raw authority before URL() converts IDN to punycode
    const withProtocol = /^https?:\/\//i.test(controlStripped)
      ? controlStripped
      : (explicitScheme ? controlStripped : "https://" + controlStripped);

    const authorityMatch = withProtocol.match(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]*)/);
    const rawAuthority = authorityMatch ? authorityMatch[1] : "";
    const rawHostPart = rawAuthority.includes("@")
      ? rawAuthority.split("@").pop()
      : rawAuthority;
    const rawHostnameNoPort = rawHostPart.startsWith("[")
      ? rawHostPart.slice(0, rawHostPart.indexOf("]") + 1)
      : rawHostPart.split(":")[0];

    const hasNonAsciiHost = NON_ASCII_REGEX.test(rawHostnameNoPort);
    const hasUnicodeConfusables = CONFUSABLE_REGEX.test(rawHostnameNoPort) || CONFUSABLE_REGEX.test(trimmed);
    const hasAtSymbol = rawAuthority.includes("@") || /%40/i.test(rawAuthority);

    let parsed = null;
    try {
      parsed = new URL(withProtocol);
    } catch (_) {
      return {
        isValid: false,
        isMalformed: true,
        errorReason: "Malformed URL syntax — cannot be safely parsed",
        rawInput: trimmed,
        canonicalUrl: "",
        sanitizedUrl: trimmed.replace(/(token|password|passwd|pwd|auth|otp|secret|api_?key|session|jwt|bearer)=[^&\s]+/gi, "$1=[REDACTED]"),
        externalLookupUrl: "",
        scheme: explicitScheme || "unknown",
        isDangerousScheme: false,
        isHttps: explicitScheme === "https",
        hostname: rawHostnameNoPort.toLowerCase(),
        rawHostname: rawHostnameNoPort,
        registrableDomain: "",
        publicSuffix: "",
        tld: "",
        subdomain: "",
        subdomainCount: 0,
        isSharedHosting: false,
        sharedHostingPlatform: null,
        port: "",
        hasNonStandardPort: false,
        path: "",
        query: "",
        sanitizedQuery: "",
        hash: "",
        hasUserInfo: hasAtSymbol,
        hasAtSymbol,
        isIpHost: false,
        isObfuscatedIp: false,
        isIpv6: false,
        hasPunycode: /xn--/i.test(rawHostnameNoPort),
        hasNonAsciiHost,
        hasUnicodeConfusables,
        hasZeroWidthChars,
        hostnameEntropy: computeShannonEntropy(rawHostnameNoPort),
        encoding,
        redactedParams: [],
        redactedCount: 0
      };
    }

    const scheme = parsed.protocol.replace(":", "").toLowerCase();
    const isHttps = scheme === "https";
    const hostname = (parsed.hostname || "").toLowerCase().replace(/\.+$/, "");

    // Validate hostname isn't malformed/empty or missing dots (except localhost or IPv6)
    const isIpv6 = hostname.startsWith("[") && hostname.endsWith("]");
    const isStandardIpv4 = IPV4_STANDARD_REGEX.test(hostname);
    const isObfuscatedIp = !isStandardIpv4 && (
      IPV4_OBFUSCATED_REGEX.test(rawHostnameNoPort) ||
      IPV4_MIXED_OCTET_REGEX.test(rawHostnameNoPort)
    );
    const isIpHost = isStandardIpv4 || isIpv6 || isObfuscatedIp;

    const isInvalidHost = !hostname ||
      (/\s/.test(rawHostnameNoPort)) ||
      (!isIpHost && hostname !== "localhost" && !hostname.includes(".")) ||
      hostname.includes("..");

    const hasPunycode = hostname.includes("xn--") || rawHostnameNoPort.toLowerCase().includes("xn--");
    const hasUserInfo = Boolean(parsed.username || parsed.password || hasAtSymbol);

    const port = parsed.port || "";
    const hasNonStandardPort = Boolean(port && port !== "80" && port !== "443");

    const path = parsed.pathname || "/";
    const rawQuery = parsed.search || "";
    const rawHash = parsed.hash || "";

    const qRedacted = redactQueryString(rawQuery);
    const hRedacted = redactFragment(rawHash);
    const allRedacted = [...qRedacted.redactedParams, ...hRedacted.redactedParams];
    if (parsed.password) allRedacted.push("userinfo_password");
    if (parsed.username) allRedacted.push("userinfo_username");

    const hostWithPort = port ? `${hostname}:${port}` : hostname;
    const sanitizedUserInfo = hasUserInfo ? "[REDACTED_USER]@" : "";
    const sanitizedUrl = `${scheme}://${sanitizedUserInfo}${hostWithPort}${path}${qRedacted.redactedQuery}${hRedacted.redactedHash}`;
    // Privacy-preserving external lookup URL: never transmit private query strings or fragments
    const externalLookupUrl = `${scheme}://${hostWithPort}${path}`;

    const domainInfo = extractRegistrableDomain(hostname, isIpHost);
    const tld = isIpHost ? "" : (hostname.split(".").pop() || "");
    const hostnameEntropy = computeShannonEntropy(hostname.replace(/^www\./, ""));

    return {
      isValid: !isInvalidHost && (scheme === "http" || scheme === "https"),
      isMalformed: isInvalidHost,
      errorReason: isInvalidHost ? "Invalid or incomplete hostname structure" : null,
      rawInput: trimmed,
      canonicalUrl: parsed.href,
      sanitizedUrl,
      externalLookupUrl,
      scheme,
      isDangerousScheme: false,
      isHttps,
      hostname,
      rawHostname: rawHostnameNoPort,
      registrableDomain: domainInfo.registrableDomain,
      publicSuffix: domainInfo.publicSuffix,
      tld,
      subdomain: domainInfo.subdomain,
      subdomainCount: domainInfo.subdomainCount,
      isSharedHosting: domainInfo.isSharedHosting,
      sharedHostingPlatform: domainInfo.sharedHostingPlatform,
      port,
      hasNonStandardPort,
      path,
      query: rawQuery,
      sanitizedQuery: qRedacted.redactedQuery,
      hash: rawHash,
      hasUserInfo,
      hasAtSymbol,
      isIpHost,
      isObfuscatedIp,
      isIpv6,
      hasPunycode,
      hasNonAsciiHost,
      hasUnicodeConfusables,
      hasZeroWidthChars,
      hostnameEntropy,
      encoding,
      redactedParams: allRedacted,
      redactedCount: allRedacted.length
    };
  }

  return {
    normalizeUrl,
    extractRegistrableDomain,
    computeShannonEntropy,
    isSensitiveParamName,
    SENSITIVE_PARAM_KEYS,
    SHARED_HOSTING_SUFFIXES
  };
});
