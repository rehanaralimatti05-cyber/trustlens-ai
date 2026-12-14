/**
 * TrustLens AI 2.0 — Upgraded Message (IndiaShield), Email Spoof, and UPI Fraud Analyzers
 * Offline-first, explainable, zero-cloud-upload detection with strict false-positive controls.
 */
(function (root, factory) {
  const urlEngine = root.TrustLensEngine || (typeof require === "function" ? require("./index.js") : null);
  const brandShield = root.TrustLensBrandShield || (typeof require === "function" ? require("./brandShield.js") : null);
  const api = factory(urlEngine, brandShield);
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  root.TrustLensScamAnalyzers = api;
})(typeof globalThis !== "undefined" ? globalThis : window, function (urlEngine, brandShield) {
  "use strict";

  const URL_EXTRACT_REGEX = /(?:https?:\/\/|www\.)[^\s<>"'()]+/gi;

  function extractUrls(text) {
    const matches = String(text || "").match(URL_EXTRACT_REGEX) || [];
    return [...new Set(matches.map((u) => u.replace(/[.,;:!?]+$/, "")))];
  }

  function extractEmailDomain(addr) {
    const m = String(addr || "").match(/[a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
    return m ? m[1].toLowerCase() : "";
  }

  function getRegistrable(domain) {
    const parts = String(domain || "").toLowerCase().split(".").filter(Boolean);
    if (parts.length <= 2) return parts.join(".");
    const lastTwo = parts.slice(-2).join(".");
    if (["co.in", "org.in", "gov.in", "nic.in", "co.uk", "ac.in"].includes(lastTwo) && parts.length >= 3) {
      return parts.slice(-3).join(".");
    }
    return lastTwo;
  }

  // =========================================================================
  // 1. MESSAGE & INDIASHIELD ANALYZER (Multilingual + Hinglish + Low FPR)
  // =========================================================================
  const MESSAGE_RULES = [
    {
      id: "DIGITAL_ARREST",
      category: "Digital Arrest / Authority Coercion Scam",
      weight: 55,
      regex: /(digital arrest|cbi\b|narcotics|customs seize|arrest warrant|police action|illegal parcel|fedex.*aadhaar|cyber cell.*arrest|डिजिटल अरेस्ट)/i,
      reason: "Authority intimidation or 'Digital Arrest' coercion pattern detected."
    },
    {
      id: "KYC_BANK_SUSPENSION",
      category: "Bank KYC / Account Suspension Scam",
      weight: 44,
      regex: /(kyc\s*(update|pending|expired|verify|blocked|suspended)|(update|verify|renew|complete|link)\s*(your\s*)?(pan|kyc|aadhaar|e-?kyc)(\s*(kyc|card|details))?|pan\s*(update|renew|blocked|kyc)|account\s*(is|will\s*be|has\s*been|getting)?\s*(blocked|suspended|deactivated|frozen|closed)|खाता\s*बंद|केवाईसी|ಖಾತೆ\s*ಬ್ಲಾಕ್)/i,
      reason: "Urgent bank KYC / account suspension threat detected."
    },
    {
      id: "UPI_CASHBACK_REFUND_TRAP",
      category: "Fake UPI Cashback / Refund Scam",
      weight: 48,
      regex: /(enter\s*(your\s*)?(upi\s*)?pin\s*to\s*(receive|claim|get)|scan\s*qr\s*to\s*(receive|claim)|cashback\s*(reward|claim)|claim\s*refund|refund\s*advance|upi\s*pin.*refund)/i,
      reason: "Deceptive cashback/refund lure asking for UPI PIN or QR scan (receiving money never requires a PIN)."
    },
    {
      id: "OTP_REMOTE_ACCESS",
      category: "OTP Harvesting / Remote Access Scam",
      weight: 50,
      regex: /(share\s*(your\s*)?otp|tell\s*(me\s*)?otp|send\s*otp|anydesk|teamviewer|quicksupport|rustdesk|screen\s*share.*bank)/i,
      reason: "Request to share OTP or install remote-access software detected."
    },
    {
      id: "COURIER_DELIVERY_FEE",
      category: "Fake Courier / India Post Delivery Scam",
      weight: 40,
      regex: /(india\s*post.*(fee|address|pay|claim|parcel)|redelivery\s*fee|pay\s*(inr|rs\.?|₹)\s*\d+.*(parcel|package|delivery)|address\s*incomplete.*(click|pay))/i,
      reason: "Fake parcel / redelivery fee phishing lure detected."
    },
    {
      id: "JOB_TELEGRAM_SCAM",
      category: "Part-Time Job / Task Investment Scam",
      weight: 42,
      regex: /(part[- ]?time\s*(remote\s*)?(work|job)|earn\s*(rs\.?|inr|₹)\s*[\d,]+\s*(daily|per\s*day)|liking\s*youtube\s*videos|join\s*(our\s*)?telegram\s*(group|channel)|registration\s*fee.*job)/i,
      reason: "Unrealistic daily-income part-time job / Telegram task lure detected."
    },
    {
      id: "LOTTERY_PRIZE",
      category: "Lottery / Lucky Draw Fraud",
      weight: 48,
      regex: /(kbc\s*(lucky\s*draw|lottery|winner)|won\s*(rs\.?|inr|₹)\s*[\d,]+|claim\s*(your\s*)?(cash\s*)?(lottery|prize)|lucky\s*draw\s*winner)/i,
      reason: "Advance-fee lottery or lucky-draw prize claim scam detected."
    },
    {
      id: "ELECTRICITY_SCAM",
      category: "Electricity Disconnection Panic Scam",
      weight: 45,
      regex: /(electricity\s*(connection|power|supply)\s*(will\s*be\s*)?disconnected|power\s*bill.*disconnected\s*tonight|unpaid\s*electricity\s*bill.*immediately)/i,
      reason: "Fake urgent utility disconnection threat detected."
    },
    {
      id: "WRONG_TRANSFER_SCAM",
      category: "Fake Wrong-Transfer UPI Scam",
      weight: 46,
      regex: /(galti\s*se.*(bhej|transfer|send|paise|rupay|gpay|phonepe|paytm|upi)|wapas\s*(bhej|transfer|kar\s*de).*(gpay|phonepe|paytm|upi|number|paise|hospital|emergency)|(sent|transferred)\s*(rs\.?|inr|₹)?\s*[\d,]+\s*(by\s*mistake|accidentally).*(send\s*back|return|refund)|(by\s*mistake|accidentally)\s*(sent|transferred).*(send\s*back|return|refund))/i,
      reason: "Social-engineering 'accidental UPI transfer — send money back urgently' scam pattern detected."
    },
    {
      id: "INVESTMENT_STOCK_SCAM",
      category: "Fake Stock-Tip / Investment VIP Scam",
      weight: 46,
      regex: /(sebi\s*(registered\s*)?(research\s*)?analyst.*(tips|vip|group|dm|profit|return)|(guaranteed|assured|daily)\s*(\d{2,4}%|high)\s*(return|profit|intraday|roi)|\d{2,4}%\s*(intraday|daily|weekly|monthly)\s*(stock|trading|crypto|forex|profit|return)|join\s*(our\s*)?(vip|free|premium)\s*(stock|trading|crypto|forex|intraday)\s*(tips|group|channel)|stock\s*tips.*(vip\s*group|whatsapp|telegram))/i,
      reason: "Unrealistic guaranteed-return stock/crypto VIP group investment scam detected."
    },
    {
      id: "FAKE_LOAN_FEE_SCAM",
      category: "Fake Instant Loan / Advance-Fee Scam",
      weight: 42,
      regex: /((instant|pre[- ]?approved)\s*(personal\s*)?loan.*(no\s*cibil|without\s*cibil|processing\s*fee|advance\s*fee|register\s*now)|loan\s*approved.*pay\s*(processing|verification|insurance)\s*fee)/i,
      reason: "Fake pre-approved loan / advance processing-fee scam pattern detected."
    },
    {
      id: "URGENCY_PRESSURE",
      category: "Urgency Manipulation",
      weight: 16,
      regex: /(within\s*24\s*hours|immediately|urgent\s*action|final\s*notice|act\s*now|avoid\s*permanent|tonight\s*at\s*\d)/i,
      reason: "Artificial urgency / panic time-pressure language detected."
    }
  ];

  // Legitimate transactional / conversational guards to suppress false positives
  const LEGIT_TRANSACTION_GUARD = /(debited\s*from\s*a\/c|credited\s*to\s*a\/c|if\s*not\s*done\s*by\s*you.*helpline|if\s*not\s*done\s*by\s*you|order\s*#?[\w-]+\s*has\s*been\s*(shipped|delivered)|track\s*inside\s*the\s*(amazon|flipkart|swiggy|zomato)\s*app|do\s*not\s*share\s*(this\s*)?otp)/i;

  // Semantic Behavioral Social-Engineering Pillars (catches unseen / zero-day phrasing)
  const PILLAR_FINANCIAL = /(rs\.?\s*\d+|inr\s*\d+|₹\s*\d+|\$\s*\d+|\b\d{3,6}\s*(rupees|rs|inr|bucks)\b|\b(transfer|send|pay|bhej|amount|money|cash|funds)\s*(?:rs\.?|inr|₹)?\s*\d{3,6}\b|\b(gpay|phonepe|paytm|upi|bank|account|card|wallet|otp|pin|password|cvv|aadhaar|pan|crypto|profit|refund|cashback|salary|loan|money|cash)\b)/i;
  const PILLAR_PRESSURE = /(urgent|urgently|immediately|right\s*now|within\s*\d+\s*(min|hour|hr)|tonight|last\s*chance|expires|jaldi|turant|abhi|hospital|emergency|police|legal\s*action|penalty|fine|suspended|blocked|don'?t\s*tell|secret|guaranteed|double\s*your)/i;
  const PILLAR_ACTION = /(\b(send|transfer|pay|bhej|wapas|click|tap|install|download|share|verify|confirm|scan|enter|dm|join|claim|register)\b)/i;

  function analyzeMessage(rawText) {
    const text = String(rawText || "").trim();
    if (!text) {
      return { score: 0, riskLevel: "LOW_RISK", scamCategory: "None", indicators: [], extractedUrls: [], highestUrlScore: 0 };
    }

    const urls = extractUrls(text);
    const indicators = [];
    let score = 0;
    let primaryCategory = "General Safe Message";
    let maxRuleWeight = 0;

    for (const rule of MESSAGE_RULES) {
      if (rule.regex.test(text)) {
        score += rule.weight;
        indicators.push(rule.reason);
        if (rule.weight > maxRuleWeight) {
          maxRuleWeight = rule.weight;
          primaryCategory = rule.category;
        }
      }
    }

    // Evaluate any embedded URLs using the core TrustLensEngine
    let highestUrlScore = 0;
    const urlResults = [];
    for (const u of urls) {
      const r = urlEngine ? urlEngine.analyzeUrl(u) : { score: 0, riskLevel: "LOW_RISK", sanitizedUrl: u };
      urlResults.push(r);
      if (r.score > highestUrlScore) highestUrlScore = r.score;
    }

    if (highestUrlScore >= 70) {
      score = Math.max(score + 40, 68);
      indicators.push(`Embedded link flagged HIGH RISK (${highestUrlScore}/100) by TrustLens URL Engine.`);
    } else if (highestUrlScore >= 35) {
      score = Math.max(score + 22, 38);
      indicators.push(`Embedded link flagged SUSPICIOUS (${highestUrlScore}/100) by TrustLens URL Engine.`);
    }

    // Semantic Behavioral Social-Engineering Detection (catches novel / unseen phrasing without exact templates)
    const isLegitGuarded = LEGIT_TRANSACTION_GUARD.test(text);
    if (!isLegitGuarded && maxRuleWeight < 40) {
      const hasFin = PILLAR_FINANCIAL.test(text);
      const hasPres = PILLAR_PRESSURE.test(text);
      const hasAct = PILLAR_ACTION.test(text);
      if (hasFin && hasPres && hasAct) {
        score += 38;
        indicators.push("Behavioral Social-Engineering Pattern: combines financial/credential target + psychological urgency/pressure + immediate action demand.");
        if (primaryCategory === "General Safe Message") {
          primaryCategory = "Suspected Social-Engineering Lure (Behavioral)";
        }
      }
    }

    // Reduce false positives on standard legitimate bank/delivery notifications with no malicious link
    if (isLegitGuarded && highestUrlScore < 35 && maxRuleWeight < 40) {
      score = Math.max(0, score - 25);
    }

    score = Math.min(100, Math.max(0, Math.round(score)));
    const riskLevel = score >= 65 ? "HIGH_RISK" : (score >= 35 ? "SUSPICIOUS" : "LOW_RISK");
    if (riskLevel === "LOW_RISK") {
      primaryCategory = "No Scam Indicators Detected";
    }

    return {
      score,
      riskLevel,
      scamCategory: primaryCategory,
      indicators,
      extractedUrls: urls,
      urlResults,
      highestUrlScore
    };
  }

  // =========================================================================
  // 2. EMAIL HEADER & BRAND SPOOF ANALYZER
  // =========================================================================
  function parseHeaderLine(text, headerName) {
    const re = new RegExp(`^${headerName}:\\s*(.+)$`, "im");
    const m = String(text || "").match(re);
    return m ? m[1].trim() : "";
  }

  function analyzeEmail(rawText) {
    const text = String(rawText || "").trim();
    if (!text) {
      return { score: 0, riskLevel: "LOW_RISK", isSpoofed: false, fromSummary: "Not provided", replyToSummary: "Not provided", authStatus: "Not present in pasted text", urgencySummary: "Low", links: [], indicators: [] };
    }

    const fromRaw = parseHeaderLine(text, "From");
    const replyToRaw = parseHeaderLine(text, "Reply-To");
    const returnPathRaw = parseHeaderLine(text, "Return-Path");
    const subjectRaw = parseHeaderLine(text, "Subject");
    const authRaw = parseHeaderLine(text, "Authentication-Results");

    const fromDomain = extractEmailDomain(fromRaw);
    const replyDomain = extractEmailDomain(replyToRaw);
    const returnDomain = extractEmailDomain(returnPathRaw);

    const fromReg = getRegistrable(fromDomain);
    const replyReg = getRegistrable(replyDomain);
    const returnReg = getRegistrable(returnDomain);

    // Display name is text before '<' in From header
    const displayName = fromRaw.includes("<") ? fromRaw.split("<")[0].replace(/["']/g, "").trim() : "";

    let score = 0;
    const indicators = [];
    let fromSummary = fromDomain || "Not specified";
    let replyToSummary = replyDomain ? `Matches sender (${replyDomain})` : "Not specified";

    // A. Return-Path vs From domain mismatch
    if (fromReg && returnReg && fromReg !== returnReg) {
      score += 42;
      fromSummary = `${fromDomain} ➔ via ${returnDomain} (MISMATCH)`;
      indicators.push(`Sender mismatch: From domain "${fromReg}" differs from Return-Path "${returnReg}".`);
    }

    // B. Reply-To vs From domain mismatch
    if (fromReg && replyReg && fromReg !== replyReg) {
      score += 38;
      replyToSummary = `MISMATCH: ${replyDomain}`;
      indicators.push(`Reply-To hijacking indicator: replies route to unrelated domain "${replyReg}".`);
    }

    // C. BrandShield display-name vs actual From domain impersonation
    if (brandShield && fromDomain) {
      const bCheck = brandShield.verifyBrandIdentity("https://" + fromDomain, displayName || subjectRaw);
      if (bCheck.status === "IMPERSONATION_SUSPECTED") {
        score += 45;
        fromSummary = `${displayName || fromDomain} ➔ unofficial "${fromReg}"`;
        indicators.push(...bCheck.evidence);
      }
    }

    // D. Authentication-Results (SPF/DKIM/DMARC) — ONLY when supplied in pasted headers
    let authStatus = "Not present in pasted text (cannot verify SPF/DKIM/DMARC)";
    if (authRaw) {
      const lowAuth = authRaw.toLowerCase();
      const spfFail = /spf=(fail|softfail|temperror|permerror)/.test(lowAuth);
      const dkimFail = /dkim=(fail|neutral|none)/.test(lowAuth);
      const dmarcFail = /dmarc=(fail|reject|quarantine)/.test(lowAuth);
      if (spfFail || dkimFail || dmarcFail) {
        score += 35;
        authStatus = "AUTH FAILURE detected in Authentication-Results header";
        indicators.push("Supplied Authentication-Results header shows SPF/DKIM/DMARC failure.");
      } else if (/spf=pass/.test(lowAuth) && /dkim=pass/.test(lowAuth)) {
        authStatus = "SPF & DKIM pass reported in supplied header";
      }
    }

    // E. Subject / Body Urgency & Billing/Invoice Coercion
    const urgencyPatterns = [
      /(account\s*(suspended|blocked|locked|disabled|terminated)|final\s*notice|payment\s*declined|within\s*24\s*hours|urgent\s*action)/i,
      /(auto[- ]?debit|invoice\s*[\$₹€]\s*[\d,.]+|charged\s*[\$₹€]?[\d,.]+|call\s*immediately\s*to\s*cancel|verify\s*refund)/i,
      /(verify\s*(your\s*)?(account|card|kyc|identity)\s*(now|immediately)|click\s*immediately)/i
    ];
    let urgencyHits = 0;
    for (const p of urgencyPatterns) {
      if (p.test(subjectRaw + "\n" + text)) urgencyHits++;
    }
    if (urgencyHits >= 2) {
      score += 30;
      indicators.push("High-pressure panic & billing/account-suspension coercion detected.");
    } else if (urgencyHits === 1) {
      score += 18;
      indicators.push("Urgent action or billing pressure language detected.");
    }

    // F. Embedded Links scanned with TrustLensEngine
    const links = extractUrls(text);
    let maxLinkScore = 0;
    for (const u of links) {
      const r = urlEngine ? urlEngine.analyzeUrl(u) : { score: 0 };
      if (r.score > maxLinkScore) maxLinkScore = r.score;
    }
    if (maxLinkScore >= 70) {
      score += 40;
      indicators.push(`Embedded destination URL scored HIGH RISK (${maxLinkScore}/100).`);
    } else if (maxLinkScore >= 35) {
      score += 22;
      indicators.push(`Embedded destination URL scored SUSPICIOUS (${maxLinkScore}/100).`);
    }

    score = Math.min(100, Math.max(0, Math.round(score)));
    const riskLevel = score >= 65 ? "HIGH_RISK" : (score >= 40 ? "SUSPICIOUS" : "LOW_RISK");
    const urgencySummary = urgencyHits >= 2 ? "High (Panic / Coercion Lure)" : (urgencyHits === 1 ? "Moderate" : "Low");

    return {
      score,
      riskLevel,
      isSpoofed: score >= 45,
      fromSummary,
      replyToSummary,
      authStatus,
      urgencySummary,
      links,
      maxLinkScore,
      indicators
    };
  }

  // =========================================================================
  // 3. UPI & PAYMENT QR FRAUD GUARD
  // =========================================================================
  function parseUpiParams(rawInput) {
    const raw = String(rawInput || "").trim();
    const out = { raw, isUpiUri: false, intentType: "VPA / Handle", pa: "", pn: "", am: "", tn: "", cu: "INR" };
    if (/^upi:\/\//i.test(raw)) {
      out.isUpiUri = true;
      const qIdx = raw.indexOf("?");
      const intentPart = raw.slice(6, qIdx === -1 ? raw.length : qIdx).toLowerCase();
      out.intentType = intentPart === "pay" ? "Payment Debit Request (upi://pay)" : `UPI Intent (upi://${intentPart})`;
      if (qIdx !== -1) {
        const sp = new URLSearchParams(raw.slice(qIdx + 1));
        out.pa = (sp.get("pa") || "").trim();
        out.pn = (sp.get("pn") || "").trim();
        out.am = (sp.get("am") || "").trim();
        out.tn = (sp.get("tn") || "").trim();
        out.cu = (sp.get("cu") || "INR").trim();
      }
    } else if (raw.includes("@")) {
      out.pa = raw;
    }
    return out;
  }

  function analyzeUpi(rawInput) {
    const p = parseUpiParams(rawInput);
    let score = 0;
    const warnings = [];

    if (!p.pa || !/^[a-zA-Z0-9._-]{2,}@[a-zA-Z0-9.-]{2,}$/.test(p.pa)) {
      score += 55;
      warnings.push("Missing or invalid Payee VPA (pa) parameter.");
    }

    const vpaPrefix = (p.pa || "").split("@")[0] || "";
    const combined = `${vpaPrefix} ${p.pn} ${p.tn}`.toLowerCase();

    if (/(refund|cashback|credit|receive|prize|lottery|winner|reward|kbc|lucky\s*draw|free\s*gift|gift\s*card|scratch\s*card|jackpot|bonus|scan\s*to\s*(get|receive|claim)|get\s*money|claim\s*money)/i.test(combined)) {
      score += 70;
      warnings.push("CRITICAL: Payment debit intent claims to be a Refund, Cashback, Gift, or Prize! Receiving money NEVER requires paying or entering your UPI PIN.");
    }
    if (/(pin\s*required|enter\s*pin|verify\s*pin|otp)/i.test(combined)) {
      score += 55;
      warnings.push("CRITICAL: Transaction note mentions entering a UPI PIN / OTP — classic social-engineering trap.");
    }
    if (/(olx|army|defense|defence|advance|deposit|processing\s*fee)/i.test(combined)) {
      score += 65;
      warnings.push("Advance-fee / OLX / Army impersonation fraud indicators detected in payee or note.");
    }
    if (/(kyc|unblock|verify|verification|helpdesk|support|customer\s*care|officer|sbi|hdfc|icici|rbi)/i.test(combined)) {
      score += 70;
      warnings.push("Bank / KYC / Support impersonation detected in UPI payee details. Legitimate banks never collect UPI payments to unblock or verify KYC.");
    }

    const amountNum = parseFloat(p.am);
    if (!Number.isNaN(amountNum) && amountNum >= 10000) {
      score += 18;
      warnings.push(`High transaction amount (₹${amountNum.toLocaleString("en-IN")}) — verify recipient independently before authorizing.`);
    }

    score = Math.min(100, Math.max(0, Math.round(score)));
    const riskLevel = score >= 65 ? "HIGH_RISK" : (score >= 35 ? "SUSPICIOUS" : "LOW_RISK");

    return {
      score,
      riskLevel,
      isFraudRisk: score >= 50,
      params: p,
      warnings,
      goldenRule: "Receiving money does NOT require entering your UPI PIN."
    };
  }

  return {
    analyzeMessage,
    analyzeEmail,
    analyzeUpi,
    parseUpiParams,
    extractUrls
  };
});
