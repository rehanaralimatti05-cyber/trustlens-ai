/**
 * TrustLens AI 2.0 — Unified Core Detection Engine Facade
 * Works identically in Web App / PWA, Chrome Extension, and Node.js test suites.
 */
(function (root, factory) {
  let normalizer, rules, ml, risk, safeDom;
  if (typeof module !== "undefined" && module.exports) {
    safeDom = require("./safeDom.js");
    normalizer = require("./urlNormalizer.js");
    rules = require("./phishingRules.js");
    ml = require("./onDeviceMl.js");
    risk = require("./riskEngine.js");
  } else {
    safeDom = root.TrustLensSafeDom;
    normalizer = root.TrustLensUrlNormalizer;
    rules = root.TrustLensPhishingRules;
    ml = root.TrustLensOnDeviceMl;
    risk = root.TrustLensRiskEngine;
  }

  const api = factory(normalizer, rules, ml, risk, safeDom);
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  root.TrustLensEngine = api;
})(typeof globalThis !== "undefined" ? globalThis : window, function (normalizer, rules, ml, risk, safeDom) {
  "use strict";

  function analyzeUrl(rawUrl, options) {
    const norm = normalizer.normalizeUrl(rawUrl);
    const ruleEval = rules.evaluateRules(norm, options);
    const mlResult = ml.predict(norm, ruleEval);
    const assessment = risk.assessRisk(norm, ruleEval, mlResult, options);

    return {
      // Normalized & privacy-redacted metadata
      rawUrl: norm.sanitizedUrl || norm.rawInput, // Always redacted by default for safety
      canonicalUrl: norm.canonicalUrl,
      sanitizedUrl: norm.sanitizedUrl,
      externalLookupUrl: norm.externalLookupUrl,
      scheme: norm.scheme,
      protocol: norm.scheme ? norm.scheme.toUpperCase() : "UNKNOWN",
      isHttps: norm.isHttps,
      isValid: norm.isValid,
      isMalformed: norm.isMalformed,
      isDangerousScheme: norm.isDangerousScheme,
      host: norm.hostname || norm.rawHostname || "invalid-url",
      registrableDomain: norm.registrableDomain,
      subdomain: norm.subdomain,
      subdomainCount: norm.subdomainCount,
      isSharedHosting: norm.isSharedHosting,
      sharedHostingPlatform: norm.sharedHostingPlatform,
      isIp: norm.isIpHost,
      hasPunycode: norm.hasPunycode || norm.hasUnicodeConfusables || norm.hasNonAsciiHost,
      hasUnicodeConfusables: norm.hasUnicodeConfusables,
      hasAtSymbol: norm.hasAtSymbol,
      entropy: norm.hostnameEntropy,
      redactedCount: norm.redactedCount,
      redactedParams: norm.redactedParams,
      isExactTrusted: ruleEval.isExactTrusted,

      // Risk assessment
      score: assessment.score,
      riskLevel: assessment.riskLevel,
      scamCategory: assessment.scamCategory,
      isConfirmedMalicious: assessment.isConfirmedMalicious,
      reputationStatus: assessment.reputationStatus,
      reputationProvider: assessment.reputationProvider,
      confidence: assessment.confidence,
      recommendedAction: assessment.recommendedAction,
      summaryExplanation: assessment.summaryExplanation,
      mlProbability: assessment.mlProbability,
      mlModelName: assessment.mlModelName,
      inferenceMs: assessment.inferenceMs,
      breakdown: assessment.breakdown,
      signals: assessment.signals,

      // Timestamp
      analyzedAt: new Date().toISOString()
    };
  }

  return {
    version: "2.0.0-phase1",
    analyzeUrl,
    normalizeUrl: normalizer.normalizeUrl,
    evaluateRules: rules.evaluateRules,
    predictMl: ml.predict,
    loadModelWeights: ml.loadModelWeights,
    getModelInfo: ml.getModelInfo,
    safeDom
  };
});
