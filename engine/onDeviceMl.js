/**
 * TrustLens AI 2.0 — On-Device ML Inference Engine (Offline-First)
 * Extracts the 22 lexical/structural features and runs calibrated logistic inference
 * with zero network dependency. Produces an ML probability SEPARATE from the final
 * composite security risk score.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  root.TrustLensOnDeviceMl = api;
})(typeof globalThis !== "undefined" ? globalThis : window, function () {
  "use strict";

  // Default calibrated weights synced with ml_pipeline/model_weights.json.
  // Note: isHttps weight is held neutral (0.0) so HTTPS alone never lowers risk.
  const DEFAULT_MODEL = {
    version: "2.0.0-phase1-calibrated",
    modelName: "TrustLens On-Device Logistic Calibrator",
    isProvisionalUntilRetrain: true,
    featureNames: [
      "urlLength", "hostnameLength", "pathLength", "queryLength", "dotCount",
      "subdomainCount", "hyphenCount", "digitCountHostname", "specialCharCount",
      "hasAtSymbol", "isIpHostname", "hasNonStandardPort", "isHttps",
      "hasPunycodeOrHomoglyph", "suspiciousKeywordCount", "hasExcessiveSubdomains",
      "pathDepth", "hostnameEntropy", "isSuspiciousTld", "hasDoubleSlashInPath",
      "hasHyphenInDomain", "sensitiveParamCount"
    ],
    means: [
      42.5, 18.2, 15.4, 8.5, 2.1,
      0.8, 0.4, 1.2, 3.8,
      0.02, 0.04, 0.03, 0.72,
      0.03, 0.35, 0.05,
      2.1, 3.1, 0.06, 0.02,
      0.38, 0.08
    ],
    stds: [
      28.4, 11.5, 16.2, 14.1, 1.3,
      0.9, 0.8, 2.4, 4.1,
      0.14, 0.19, 0.17, 0.45,
      0.17, 0.82, 0.22,
      1.4, 0.78, 0.24, 0.14,
      0.48, 0.35
    ],
    weights: [
      0.22, 0.28, 0.14, 0.10, 0.35,
      0.55, 0.36, 0.25, 0.20,
      1.65, 2.10, 0.90, 0.00,
      1.95, 1.35, 1.05,
      0.16, 0.55, 0.50, 0.85,
      0.42, 0.55
    ],
    bias: -1.95
  };

  let activeModel = Object.assign({}, DEFAULT_MODEL);

  function loadModelWeights(modelJson) {
    if (!modelJson || !Array.isArray(modelJson.weights) || !Array.isArray(modelJson.means) || !Array.isArray(modelJson.stds)) {
      return false;
    }
    if (modelJson.weights.length !== modelJson.means.length || modelJson.weights.length !== modelJson.stds.length) {
      return false;
    }
    const sanitizedWeights = modelJson.weights.slice();
    // Enforce non-negotiable invariant: HTTPS alone must never reduce phishing probability
    const httpsIdx = Array.isArray(modelJson.feature_names || modelJson.featureNames)
      ? (modelJson.feature_names || modelJson.featureNames).indexOf("isHttps")
      : 12;
    if (httpsIdx >= 0 && sanitizedWeights[httpsIdx] < 0) {
      sanitizedWeights[httpsIdx] = 0;
    }

    activeModel = {
      version: modelJson.version || "2.0.0-loaded",
      modelName: modelJson.model_name || modelJson.modelName || "TrustLens On-Device Classifier",
      isProvisionalUntilRetrain: Boolean(modelJson.isProvisionalUntilRetrain),
      featureNames: modelJson.feature_names || modelJson.featureNames || DEFAULT_MODEL.featureNames,
      means: modelJson.means.slice(),
      stds: modelJson.stds.slice(),
      weights: sanitizedWeights,
      bias: typeof modelJson.bias === "number" ? modelJson.bias : DEFAULT_MODEL.bias,
      metrics: modelJson.metrics || null
    };
    return true;
  }

  function extractFeatures(norm, ruleEval) {
    const urlStr = norm.sanitizedUrl || norm.rawInput || "";
    const host = norm.hostname || "";
    const path = norm.path || "/";
    const query = norm.sanitizedQuery || "";

    const dotCount = (host.match(/\./g) || []).length;
    const hyphenCount = (host.match(/-/g) || []).length;
    const digitCountHost = (host.match(/\d/g) || []).length;
    const specialCharCount = (urlStr.match(/[-_@?=&#%~+]/g) || []).length;
    const pathDepth = path.split("/").filter(Boolean).length;

    const hostKwCount = ruleEval && Array.isArray(ruleEval.hostKeywords) ? ruleEval.hostKeywords.length : 0;
    const brandBonus = ruleEval && ruleEval.brandMatch ? 1 : 0;

    return [
      urlStr.length,                                           // 0 urlLength
      host.length,                                             // 1 hostnameLength
      path.length,                                             // 2 pathLength
      query.length,                                            // 3 queryLength
      dotCount,                                                // 4 dotCount
      norm.subdomainCount || 0,                                // 5 subdomainCount
      hyphenCount,                                             // 6 hyphenCount
      digitCountHost,                                          // 7 digitCountHostname
      specialCharCount,                                        // 8 specialCharCount
      norm.hasAtSymbol ? 1 : 0,                                // 9 hasAtSymbol
      norm.isIpHost ? 1 : 0,                                   // 10 isIpHostname
      norm.hasNonStandardPort ? 1 : 0,                         // 11 hasNonStandardPort
      norm.isHttps ? 1 : 0,                                    // 12 isHttps (neutral weight)
      (norm.hasPunycode || norm.hasUnicodeConfusables) ? 1 : 0,// 13 hasPunycodeOrHomoglyph
      hostKwCount + brandBonus,                                // 14 suspiciousKeywordCount
      (norm.subdomainCount || 0) >= 3 ? 1 : 0,                 // 15 hasExcessiveSubdomains
      pathDepth,                                               // 16 pathDepth
      norm.hostnameEntropy || 0,                               // 17 hostnameEntropy
      ruleEval && ruleEval.isSuspiciousTld ? 1 : 0,            // 18 isSuspiciousTld
      path.slice(1).includes("//") ? 1 : 0,                    // 19 hasDoubleSlashInPath
      hyphenCount > 0 ? 1 : 0,                                 // 20 hasHyphenInDomain
      norm.redactedCount || 0                                  // 21 sensitiveParamCount
    ];
  }

  function predict(norm, ruleEval) {
    const t0 = typeof performance !== "undefined" && performance.now ? performance.now() : Date.now();

    if (!norm || norm.isDangerousScheme) {
      return {
        probability: 0.99,
        modelName: activeModel.modelName,
        modelVersion: activeModel.version,
        featureVector: [],
        inferenceMs: 0.1
      };
    }

    if (norm.isMalformed || !norm.isValid) {
      return {
        probability: 0.55,
        modelName: activeModel.modelName,
        modelVersion: activeModel.version,
        featureVector: [],
        inferenceMs: 0.1
      };
    }

    const features = extractFeatures(norm, ruleEval);
    let logit = activeModel.bias;
    const n = Math.min(features.length, activeModel.weights.length);

    for (let i = 0; i < n; i++) {
      const val = Number.isFinite(features[i]) ? features[i] : activeModel.means[i];
      const std = activeModel.stds[i] > 1e-6 ? activeModel.stds[i] : 1.0;
      const z = Math.max(-3.0, Math.min(3.0, (val - activeModel.means[i]) / std));
      logit += z * activeModel.weights[i];
    }

    const rawProb = 1 / (1 + Math.exp(-Math.max(-20, Math.min(20, logit))));
    const clampedProb = Math.round(Math.max(0.01, Math.min(0.99, rawProb)) * 1000) / 1000;

    const t1 = typeof performance !== "undefined" && performance.now ? performance.now() : Date.now();
    const inferenceMs = Math.max(0.05, Math.round((t1 - t0) * 100) / 100);

    return {
      probability: clampedProb,
      modelName: activeModel.modelName,
      modelVersion: activeModel.version,
      featureVector: features,
      inferenceMs
    };
  }

  function getModelInfo() {
    return {
      version: activeModel.version,
      modelName: activeModel.modelName,
      featureCount: activeModel.weights.length,
      isProvisionalUntilRetrain: activeModel.isProvisionalUntilRetrain,
      metrics: activeModel.metrics || null
    };
  }

  return {
    extractFeatures,
    predict,
    loadModelWeights,
    getModelInfo
  };
});
