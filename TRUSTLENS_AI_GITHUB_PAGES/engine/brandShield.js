/**
 * TrustLens AI 2.0 — BrandShield Website Identity Verification Module
 * Offline-first brand-domain mapping, impersonation, typosquatting, homograph,
 * and misleading registrable-domain boundary detection for Indian & global brands.
 */
(function (root, factory) {
  const api = factory(root.TrustLensUrlNormalizer || (typeof require === "function" ? require("./urlNormalizer.js") : null));
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  root.TrustLensBrandShield = api;
})(typeof globalThis !== "undefined" ? globalThis : window, function (urlNormalizer) {
  "use strict";

  // Curated verifiable brand-to-official-domain registry (Indian & International)
  const BRAND_REGISTRY = [
    // Indian Banking & Payments
    { brand: "State Bank of India (SBI)", aliases: ["sbi", "onlinesbi", "yonosbi", "state bank of india", "statebankofindia"], domains: ["sbi.co.in", "onlinesbi.sbi", "sbicard.com"], category: "Indian Banking" },
    { brand: "HDFC Bank", aliases: ["hdfc", "hdfcbank"], domains: ["hdfcbank.com", "hdfc.com"], category: "Indian Banking" },
    { brand: "ICICI Bank", aliases: ["icici", "icicibank"], domains: ["icicibank.com"], category: "Indian Banking" },
    { brand: "Axis Bank", aliases: ["axisbank"], domains: ["axisbank.com"], category: "Indian Banking" },
    { brand: "Kotak Mahindra Bank", aliases: ["kotak", "kotakbank"], domains: ["kotak.com", "kotakbank.com"], category: "Indian Banking" },
    { brand: "Punjab National Bank (PNB)", aliases: ["pnbindia", "netpnb"], domains: ["pnbindia.in", "netpnb.com"], category: "Indian Banking" },
    { brand: "NPCI / UPI / BHIM", aliases: ["npci", "bhimupi"], domains: ["npci.org.in", "bhimupi.org.in"], category: "Indian Payments" },
    { brand: "Paytm", aliases: ["paytm"], domains: ["paytm.com", "paytmbank.com"], category: "Indian Payments" },
    { brand: "PhonePe", aliases: ["phonepe"], domains: ["phonepe.com"], category: "Indian Payments" },
    { brand: "Google Pay", aliases: ["gpay", "googlepay"], domains: ["pay.google.com", "google.com"], category: "Indian Payments" },
    // Indian Government & Logistics
    { brand: "India Post", aliases: ["indiapost", "indrapost", "india post"], domains: ["indiapost.gov.in"], category: "Indian Government" },
    { brand: "Income Tax India", aliases: ["incometax", "efiling", "income tax"], domains: ["incometax.gov.in", "incometaxindia.gov.in"], category: "Indian Government" },
    { brand: "UIDAI / Aadhaar", aliases: ["uidai", "aadhaar", "aadhar"], domains: ["uidai.gov.in"], category: "Indian Government" },
    { brand: "IRCTC", aliases: ["irctc"], domains: ["irctc.co.in"], category: "Indian Government" },
    { brand: "EPFO", aliases: ["epfindia", "epfo"], domains: ["epfindia.gov.in"], category: "Indian Government" },
    // Global Tech, Cloud, Finance & Media
    { brand: "Google", aliases: ["google", "gmail", "goog1e", "g00gle"], domains: ["google.com", "google.co.in", "gmail.com", "googleapis.com", "youtube.com"], category: "Technology" },
    { brand: "Microsoft", aliases: ["microsoft", "office365", "outlook", "onedrive", "micros0ft"], domains: ["microsoft.com", "microsoftonline.com", "live.com", "office.com", "outlook.com", "azure.com"], category: "Technology" },
    { brand: "Apple", aliases: ["apple", "appleid", "icloud"], domains: ["apple.com", "icloud.com"], category: "Technology" },
    { brand: "Amazon", aliases: ["amazon", "amaz0n", "aws"], domains: ["amazon.com", "amazon.in", "amazon.co.uk", "aws.amazon.com"], category: "E-Commerce" },
    { brand: "PayPal", aliases: ["paypal", "paypa1", "paypai"], domains: ["paypal.com", "paypal.me"], category: "Payments" },
    { brand: "Netflix", aliases: ["netflix", "netf1ix"], domains: ["netflix.com"], category: "Streaming" },
    { brand: "GitHub", aliases: ["github"], domains: ["github.com", "githubusercontent.com"], category: "Technology" },
    { brand: "WhatsApp / Meta", aliases: ["whatsapp", "facebook", "instagram"], domains: ["whatsapp.com", "facebook.com", "instagram.com", "meta.com"], category: "Social" },
    { brand: "Chase Bank", aliases: ["chase"], domains: ["chase.com"], category: "Global Banking" },
    { brand: "Wells Fargo", aliases: ["wellsfargo"], domains: ["wellsfargo.com"], category: "Global Banking" },
    { brand: "Norton / GeekSquad", aliases: ["norton", "geeksquad", "mcafee"], domains: ["norton.com", "bestbuy.com", "mcafee.com"], category: "Security" }
  ];

  function levenshtein(a, b) {
    const m = a.length, n = b.length;
    if (m === 0) return n;
    if (n === 0) return m;
    const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
    for (let i = 0; i <= m; i++) dp[i][0] = i;
    for (let j = 0; j <= n; j++) dp[0][j] = j;
    for (let i = 1; i <= m; i++) {
      for (let j = 1; j <= n; j++) {
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      }
    }
    return dp[m][n];
  }

  function normalizeLookalikes(str) {
    return String(str || "")
      .toLowerCase()
      .replace(/0/g, "o")
      .replace(/1/g, "l")
      .replace(/3/g, "e")
      .replace(/5/g, "s")
      .replace(/rn/g, "m")
      .replace(/vv/g, "w")
      .replace(/[\u0430]/g, "a")
      .replace(/[\u0435]/g, "e")
      .replace(/[\u043E]/g, "o")
      .replace(/[\u0440]/g, "p")
      .replace(/[\u0441]/g, "c")
      .replace(/[\u0445]/g, "x");
  }

  function isOfficialDomain(host, domains) {
    const h = String(host || "").toLowerCase();
    return domains.some((d) => h === d || h.endsWith("." + d));
  }

  function verifyBrandIdentity(rawUrl, claimedBrandHint) {
    const norm = urlNormalizer ? urlNormalizer.normalizeUrl(rawUrl) : {
      host: String(rawUrl || "").toLowerCase(),
      registrableDomain: String(rawUrl || "").toLowerCase(),
      hasPunycode: false,
      hasConfusableUnicode: false,
      path: ""
    };

    const host = String(norm.host || norm.hostname || "").toLowerCase();
    const regDomain = String(norm.registrableDomain || host).toLowerCase();
    const regLabel = regDomain.split(".")[0] || "";
    const punyStem = regLabel.startsWith("xn--") ? regLabel.slice(4).replace(/-[a-z0-9]+$/, "") : regLabel;
    const hostFolded = normalizeLookalikes(host);
    const regFolded = normalizeLookalikes(punyStem);
    const fullTarget = `${host} ${(norm.path || "").toLowerCase()}`;
    const hintLower = String(claimedBrandHint || "").toLowerCase();
    const hintCompact = hintLower.replace(/[^a-z0-9]/g, "");

    const evidence = [];
    let matchedBrand = null;
    let status = "UNCLASSIFIED"; // OFFICIAL_MATCH | IMPERSONATION_SUSPECTED | UNCLASSIFIED
    let riskScore = 0;

    // 1. Check exact official match first
    for (const entry of BRAND_REGISTRY) {
      if (isOfficialDomain(host, entry.domains)) {
        return {
          status: "OFFICIAL_MATCH",
          brand: entry.brand,
          category: entry.category,
          officialDomains: entry.domains,
          actualDomain: regDomain,
          riskScore: 0,
          evidence: [`Host "${host}" matches verified official domain boundary for ${entry.brand}.`]
        };
      }
    }

    // 2. Check impersonation against registry (host tokens, subdomain boundaries, typosquatting, homographs, or claimed brand hint)
    for (const entry of BRAND_REGISTRY) {
      const allTokens = entry.aliases.concat(entry.domains.map((d) => d.split(".")[0]));
      let hitReason = null;

      // A. Claimed brand hint (e.g., from email Display Name) doesn't match actual domain
      if (hintLower && entry.aliases.some((a) => a.length >= 3 && (hintLower.includes(a) || hintCompact.includes(a.replace(/[^a-z0-9]/g, ""))))) {
        hitReason = `Claimed identity references "${entry.brand}", but actual domain "${regDomain}" is not an official ${entry.brand} domain (${entry.domains.join(", ")}).`;
        riskScore = Math.max(riskScore, 85);
      }

      // B. Brand keyword embedded in subdomain or host outside official boundary
      if (!hitReason) {
        for (const alias of entry.aliases) {
          if (alias.length < 3) continue;
          const exactTokenRegex = new RegExp(`(^|[.-])${alias}([.-]|$)`);
          if (exactTokenRegex.test(host) || hostFolded.includes(alias)) {
            if (host.includes(alias + ".") && !isOfficialDomain(host, entry.domains)) {
              hitReason = `Misleading domain boundary: "${entry.brand}" appears in subdomain/prefix of unrelated domain "${regDomain}".`;
              riskScore = Math.max(riskScore, 82);
            } else {
              hitReason = `Host "${host}" embeds "${entry.brand}" branding on an unofficial domain "${regDomain}" (official: ${entry.domains.join(", ")}).`;
              riskScore = Math.max(riskScore, 74);
            }
            break;
          }
        }
      }

      // C. Typosquatting / Levenshtein distance <= 1 on registrable label (for brands >= 5 chars)
      if (!hitReason && regLabel.length >= 5) {
        for (const alias of allTokens) {
          if (alias.length < 5) continue;
          const dist = levenshtein(regFolded, alias);
          if (dist === 1 || (dist === 0 && regLabel !== alias)) {
            hitReason = `Lookalike / typosquatting domain "${regDomain}" closely mimics "${entry.brand}" (${entry.domains[0]}).`;
            riskScore = Math.max(riskScore, 86);
            break;
          }
        }
      }

      // D. Path-level brand lure on suspicious host
      if (!hitReason && entry.aliases.some((a) => a.length >= 4 && fullTarget.includes("/" + a))) {
        hitReason = `URL path references "${entry.brand}" on unverified domain "${regDomain}".`;
        riskScore = Math.max(riskScore, 45);
      }

      if (hitReason) {
        matchedBrand = entry;
        status = "IMPERSONATION_SUSPECTED";
        evidence.push(hitReason);
        if (norm.hasPunycode || norm.hasConfusableUnicode) {
          evidence.push("Unicode homograph / Punycode obfuscation detected alongside brand impersonation.");
          riskScore = Math.min(100, riskScore + 15);
        }
        break;
      }
    }

    return {
      status,
      brand: matchedBrand ? matchedBrand.brand : null,
      category: matchedBrand ? matchedBrand.category : null,
      officialDomains: matchedBrand ? matchedBrand.domains : [],
      actualDomain: regDomain,
      riskScore,
      evidence
    };
  }

  return {
    BRAND_REGISTRY,
    verifyBrandIdentity,
    levenshtein,
    normalizeLookalikes
  };
});
