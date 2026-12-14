/**
 * TrustLens AI 2.0 — Explainable 5-Dimension Risk Engine
 *
 * Outputs:
 * - Composite risk score (0–100)
 * - Risk classification: LOW_RISK (0–34), SUSPICIOUS (35–69), HIGH_RISK (70–100)
 * - 5 Dimension scores: urlStructure, domainSimilarity, redirectRisk, threatIntel, mlPrediction
 * - Detection evidence (signals) separated into confirmed malicious vs heuristic suspicion
 * - Confidence / evidence-quality indicator
 * - Recommended user action (never claims "guaranteed safe")
 *
 * Non-negotiable invariant:
 * A confirmed malicious threat finding ALWAYS forces HIGH_RISK (>= 90) and can
 * never be diluted by weighted averaging.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  root.TrustLensRiskEngine = api;
})(typeof globalThis !== "undefined" ? globalThis : window, function () {
  "use strict";

  function clamp(num, min, max) {
    return Math.max(min, Math.min(max, Math.round(num)));
  }

  function classifyScamCategory(norm, ruleEval) {
    const signals = ruleEval.signals || [];
    const codes = new Set(signals.map((s) => s.code));
    const lower = (norm.sanitizedUrl || "").toLowerCase();

    if (codes.has("DANGEROUS_URI_SCHEME")) return "Script / URI Payload Injection";
    if (codes.has("KNOWN_MALICIOUS_REPUTATION")) return "Confirmed Phishing / Malware Threat";
    if (codes.has("DIRECT_APK_DOWNLOAD") || codes.has("DANGEROUS_FILE_EXTENSION")) return "Malicious App / Malware Download";
    if (codes.has("HOMOGRAPH_PUNYCODE") || codes.has("ZERO_WIDTH_OBFUSCATION")) return "Homograph / Punycode Spoofing";
    if (codes.has("MISLEADING_DOMAIN_BOUNDARY") || codes.has("BRAND_IMPERSONATION") || codes.has("TYPOSQUATTING")) {
      return "Brand Impersonation Phishing";
    }
    if (lower.includes("kyc") || lower.includes("aadhaar") || lower.includes("pan")) return "KYC / Identity Fraud";
    if (lower.includes("parcel") || lower.includes("courier") || lower.includes("post")) return "Courier / Delivery Scam";
    if (lower.includes("job") || lower.includes("telegram") || lower.includes("salary")) return "Job / Task Fraud";
    if (lower.includes("refund") || lower.includes("cashback") || lower.includes("lottery") || lower.includes("prize")) {
      return "Refund / Cashback / Lottery Scam";
    }
    if (codes.has("IP_HOST")) return "Raw IP Credential Phishing";
    if (codes.has("URL_SHORTENER") || codes.has("SUSPICIOUS_REDIRECT_PATTERN")) return "Masked / Unverified Redirect";
    if (codes.has("MALFORMED_URL")) return "Invalid / Malformed Link";
    if (signals.length === 0) return "No Phishing Category Triggered";
    return "Suspicious / Unverified Website";
  }

  function assessRisk(norm, ruleEval, mlResult, options) {
    const opts = options || {};
    const externalReputation = opts.externalReputation || null;
    const signals = ruleEval.signals || [];
    const codes = new Set(signals.map((s) => s.code));

    // Determine Threat Intelligence status honestly (Unavailable = UNKNOWN, never safe!)
    let reputationStatus = "UNKNOWN_OFFLINE";
    let reputationProvider = "Local-Only Mode (No External Lookup)";
    let threatIntelScore = null; // null explicitly indicates unknown/unavailable

    if (externalReputation && externalReputation.status === "CONFIRMED_MALICIOUS") {
      reputationStatus = "CONFIRMED_MALICIOUS";
      reputationProvider = externalReputation.provider || "External Threat Intelligence";
      threatIntelScore = 98;
    } else if (externalReputation && externalReputation.status === "SUSPICIOUS") {
      reputationStatus = "SUSPICIOUS";
      reputationProvider = externalReputation.provider || "External Threat Intelligence";
      threatIntelScore = 68;
    } else if (externalReputation && externalReputation.status === "NO_THREAT_FOUND") {
      reputationStatus = "NO_THREAT_FOUND";
      reputationProvider = externalReputation.provider || "External Threat Intelligence";
      threatIntelScore = 10;
    }

    // 1. URL Structure Dimension (0–100)
    let urlStructure = 6;
    if (codes.has("MALFORMED_URL")) urlStructure += 45;
    if (codes.has("IP_HOST")) urlStructure += 58;
    if (codes.has("EXCESSIVE_SUBDOMAINS")) urlStructure += 30;
    if (codes.has("HIGH_ENTROPY_DGA")) urlStructure += 34;
    if (codes.has("NON_STANDARD_PORT")) urlStructure += 22;
    if (codes.has("OBFUSCATED_ENCODING")) urlStructure += 24;
    if (codes.has("SUSPICIOUS_TLD")) urlStructure += 14;
    if (codes.has("UNENCRYPTED_HTTP")) urlStructure += 12;
    if (codes.has("EXCESSIVE_URL_LENGTH")) urlStructure += 10;
    if (codes.has("DANGEROUS_URI_SCHEME")) urlStructure = 96;
    urlStructure = clamp(urlStructure, 0, 100);

    // 2. Domain Similarity Dimension (0–100)
    let domainSimilarity = 4;
    if (codes.has("HOMOGRAPH_PUNYCODE")) domainSimilarity += 65;
    if (codes.has("ZERO_WIDTH_OBFUSCATION")) domainSimilarity += 40;
    if (codes.has("MISLEADING_DOMAIN_BOUNDARY")) domainSimilarity += 68;
    if (codes.has("BRAND_IMPERSONATION")) domainSimilarity += 52;
    if (codes.has("TYPOSQUATTING")) domainSimilarity += 55;
    if (codes.has("SHARED_HOSTING_LURE")) domainSimilarity += 24;
    if (codes.has("HOST_CREDENTIAL_KEYWORDS")) domainSimilarity += 26;
    domainSimilarity = clamp(domainSimilarity, 0, 100);

    // 3. Redirect Risk Dimension (0–100)
    let redirectRisk = 4;
    if (codes.has("AT_SYMBOL_DIVERSION")) redirectRisk += 60;
    if (codes.has("URL_SHORTENER")) redirectRisk += 42;
    if (codes.has("SUSPICIOUS_REDIRECT_PATTERN")) redirectRisk += 40;
    if (opts.redirectInfo && opts.redirectInfo.crossDomainRedirect) redirectRisk += 30;
    if (opts.redirectInfo && opts.redirectInfo.httpsDowngrade) redirectRisk += 40;
    redirectRisk = clamp(redirectRisk, 0, 100);

    // 4. ML Prediction Dimension (0–100, kept strictly separate from rule score)
    const mlProbability = mlResult && typeof mlResult.probability === "number" ? mlResult.probability : 0.1;
    const mlPrediction = clamp(mlProbability * 100, 1, 99);

    // 5. Rule Evidence Total (sum of deterministic weights)
    const heuristicSum = signals.reduce((acc, s) => acc + (s.confirmedMalicious ? 0 : s.weight), 0);
    const highSeverityCount = signals.filter((s) => s.severity === "high" || s.severity === "critical").length;

    // Combine deterministic rules + ML probability cleanly without allowing HTTPS to falsely drop risk
    // and without allowing a single suspicious TLD alone to trigger HIGH_RISK.
    let compositeScore;
    if (norm.isDangerousScheme) {
      compositeScore = 96;
    } else if (norm.isMalformed || !norm.isValid) {
      compositeScore = 48;
    } else if (ruleEval.isExactTrusted && signals.length === 0) {
      // Exact verified domain with zero warning signals (still never 0/100 "guaranteed safe")
      compositeScore = clamp(Math.min(12, Math.round(mlPrediction * 0.15) + 4), 4, 15);
    } else {
      // Weighted synthesis of deterministic evidence (70%) and on-device ML (30%)
      const ruleCapped = clamp(heuristicSum, 0, 96);
      // If the ONLY signal is SUSPICIOUS_TLD (or UNENCRYPTED_HTTP alone), cap contribution so it cannot auto-flag HIGH_RISK
      const onlyMildSignal = signals.length === 1 && (codes.has("SUSPICIOUS_TLD") || codes.has("UNENCRYPTED_HTTP") || codes.has("EXCESSIVE_URL_LENGTH"));
      if (onlyMildSignal) {
        compositeScore = clamp(Math.round(ruleCapped * 0.85 + Math.min(mlPrediction, 35) * 0.2), 10, 28);
      } else {
        compositeScore = clamp(ruleCapped * 0.72 + mlPrediction * 0.28, 4, 98);
        // Elevate when multiple strong heuristic signals converge or unexpanded shortener hides destination
        if (highSeverityCount >= 2 || heuristicSum >= 70) {
          compositeScore = Math.max(compositeScore, 76);
        } else if (heuristicSum >= 40 || codes.has("URL_SHORTENER")) {
          compositeScore = Math.max(compositeScore, 38);
        }
      }
    }

    // NON-NEGOTIABLE OVERRIDE: Confirmed malicious threat findings ALWAYS trigger HIGH_RISK
    if (ruleEval.hasConfirmedMalicious || reputationStatus === "CONFIRMED_MALICIOUS") {
      compositeScore = Math.max(compositeScore, 92);
    }

    const riskLevel = compositeScore >= 70
      ? "HIGH_RISK"
      : (compositeScore >= 35 ? "SUSPICIOUS" : "LOW_RISK");

    // Confidence / Evidence Quality Indicator
    let confidence;
    if (ruleEval.hasConfirmedMalicious || reputationStatus === "CONFIRMED_MALICIOUS") {
      confidence = {
        level: "HIGH",
        reason: "Confirmed malicious indicator detected."
      };
    } else if (reputationStatus === "UNKNOWN_OFFLINE") {
      confidence = {
        level: signals.length >= 2 ? "MEDIUM" : "LIMITED",
        reason: "Local on-device analysis only; external threat intelligence was not queried (reputation unknown)."
      };
    } else {
      confidence = {
        level: "HIGH",
        reason: `Combined local heuristics, on-device ML, and external reputation (${reputationProvider}).`
      };
    }

    // Recommended Action & Honest Non-Guarantee Summary
    let recommendedAction;
    let summaryExplanation;
    if (riskLevel === "HIGH_RISK") {
      recommendedAction = "Do NOT open this link or enter any passwords, OTPs, or UPI/bank details. Go back immediately.";
      summaryExplanation = ruleEval.hasConfirmedMalicious
        ? "Confirmed malicious threat indicators were detected for this link."
        : "Multiple high-risk phishing or fraud indicators were detected in this URL.";
    } else if (riskLevel === "SUSPICIOUS") {
      recommendedAction = "Proceed with extreme caution. Independently verify the official website before signing in or making any payment.";
      summaryExplanation = "Suspicious URL characteristics were found. This link cannot be assumed safe.";
    } else {
      recommendedAction = "No strong phishing signals were found locally. Still verify the domain name before entering sensitive credentials.";
      summaryExplanation = reputationStatus === "UNKNOWN_OFFLINE"
        ? "No strong phishing indicators were detected by local analysis (external reputation unavailable). This is not a guarantee of safety."
        : "No strong phishing indicators were detected. Note that no automated scanner can guarantee 100% safety.";
    }

    const scamCategory = classifyScamCategory(norm, ruleEval);

    return {
      score: compositeScore,
      riskLevel,
      scamCategory,
      isConfirmedMalicious: Boolean(ruleEval.hasConfirmedMalicious || reputationStatus === "CONFIRMED_MALICIOUS"),
      reputationStatus,
      reputationProvider,
      confidence,
      recommendedAction,
      summaryExplanation,
      mlProbability,
      mlModelName: mlResult ? mlResult.modelName : "On-Device Classifier",
      inferenceMs: mlResult ? mlResult.inferenceMs : 0,
      breakdown: {
        urlStructure,
        domainSimilarity,
        redirectRisk,
        threatIntel: threatIntelScore, // null when unknown/offline!
        mlPrediction
      },
      signals
    };
  }

  return {
    assessRisk,
    classifyScamCategory
  };
});
