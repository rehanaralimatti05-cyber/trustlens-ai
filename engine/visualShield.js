/**
 * TrustLens AI 2.0 — VisualShield (Client-Side Screenshot Phishing Analyzer)
 *
 * Analyzes uploaded website/app screenshots 100% locally without opening or executing
 * the target website and without uploading images to any external server.
 * Note: Screenshot analysis is an indicator, not definitive proof of malicious behavior.
 */
(function (root, factory) {
  const urlEngine = root.TrustLensEngine || (typeof require === "function" ? require("./index.js") : null);
  const brandShield = root.TrustLensBrandShield || (typeof require === "function" ? require("./brandShield.js") : null);
  const scamAnalyzers = root.TrustLensScamAnalyzers || (typeof require === "function" ? require("./scamAnalyzers.js") : null);
  const api = factory(urlEngine, brandShield, scamAnalyzers);
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  root.TrustLensVisualShield = api;
})(typeof globalThis !== "undefined" ? globalThis : window, function (urlEngine, brandShield, scamAnalyzers) {
  "use strict";

  const LOGIN_FORM_REGEX = /\b(sign\s*in|log\s*in|username|password|enter\s*pin|mpin|cvv|card\s*number|netbanking|customer\s*id|debit\s*card)\b/i;
  const OTP_TRAP_REGEX = /\b(enter\s*otp|verify\s*otp|one[- ]?time\s*password|upi\s*pin|enter\s*upi\s*pin|scan\s*qr\s*to\s*(receive|claim))\b/i;
  const PAYMENT_LURE_REGEX = /\b(pay\s*now|claim\s*cashback|claim\s*refund|processing\s*fee|unblock\s*account|kyc\s*expired|account\s*suspended|prize\s*money)\b/i;

  function analyzePixelStats(imageData, width, height) {
    if (!imageData || !imageData.data || !width || !height) {
      return { redAlertRatio: 0, darkUiRatio: 0, highContrastRatio: 0, aspectType: "unknown" };
    }
    const data = imageData.data;
    const step = Math.max(4, Math.floor(data.length / (4 * 4000)) * 4);
    let sampled = 0, redAlert = 0, darkPx = 0, highContrast = 0;

    for (let i = 0; i < data.length; i += step) {
      const r = data[i], g = data[i + 1], b = data[i + 2];
      sampled++;
      if (r > 180 && g < 75 && b < 75) redAlert++;
      if (r < 45 && g < 55 && b < 70) darkPx++;
      if ((r > 235 && g > 235 && b > 235) || (r < 25 && g < 25 && b < 25)) highContrast++;
    }

    const ratio = width / Math.max(1, height);
    return {
      redAlertRatio: +(redAlert / Math.max(1, sampled)).toFixed(4),
      darkUiRatio: +(darkPx / Math.max(1, sampled)).toFixed(4),
      highContrastRatio: +(highContrast / Math.max(1, sampled)).toFixed(4),
      aspectType: ratio < 0.75 ? "Mobile Screenshot" : (ratio > 1.25 ? "Desktop Screenshot" : "Square Capture")
    };
  }

  function analyzeScreenshotData({ visibleText = "", claimedUrl = "", qrPayloads = [], fileName = "", pixelStats = null } = {}) {
    let score = 0;
    const indicators = [];
    const text = String(visibleText || "").trim();
    const decodedQrResults = [];

    // 0. Inspect any QR codes decoded natively from the screenshot (UPI intents or URLs)
    for (const payload of Array.isArray(qrPayloads) ? qrPayloads : []) {
      const p = String(payload || "").trim();
      if (!p) continue;
      if (/^upi:\/\//i.test(p) && scamAnalyzers) {
        const upiRes = scamAnalyzers.analyzeUpi(p);
        decodedQrResults.push({ type: "UPI_QR", payload: p, score: upiRes.score, riskLevel: upiRes.riskLevel });
        if (upiRes.score >= 35) {
          score = Math.max(score, upiRes.score);
          indicators.push(`Embedded UPI QR code flagged ${upiRes.riskLevel} (${upiRes.score}/100).`);
        }
      } else if (/^https?:\/\//i.test(p) && urlEngine) {
        const uRes = urlEngine.analyzeUrl(p);
        decodedQrResults.push({ type: "URL_QR", payload: uRes.sanitizedUrl || p, score: uRes.score, riskLevel: uRes.riskLevel });
        if (uRes.score >= 35) {
          score = Math.max(score, uRes.score);
          indicators.push(`Embedded QR destination URL flagged ${uRes.riskLevel} (${uRes.score}/100).`);
        }
      }
    }

    // 1. Login form / credential harvesting cues
    if (LOGIN_FORM_REGEX.test(text)) {
      score += 24;
      indicators.push("Credential / login form fields detected in screenshot text.");
    }

    // 2. Suspicious OTP / UPI PIN request cues
    if (OTP_TRAP_REGEX.test(text)) {
      score += 36;
      indicators.push("OTP or UPI PIN request detected — verify exact destination domain before entering sensitive codes.");
    }

    // 3. Fake payment / KYC urgency cues
    if (PAYMENT_LURE_REGEX.test(text)) {
      score += 32;
      indicators.push("Urgent payment, cashback, refund, or KYC suspension lure detected in screenshot text.");
    }

    // 4. Cross-check claimed brand/text against visible URL via BrandShield
    let brandResult = null;
    if (brandShield && claimedUrl) {
      brandResult = brandShield.verifyBrandIdentity(claimedUrl, text);
      if (brandResult.status === "IMPERSONATION_SUSPECTED") {
        score += 45;
        indicators.push(...brandResult.evidence);
      } else if (brandResult.status === "OFFICIAL_MATCH") {
        indicators.push(`Visible URL matches official domain for ${brandResult.brand}.`);
      }
    }

    // 5. Run IndiaShield message analyzer on extracted screenshot text
    if (scamAnalyzers && text.length >= 12) {
      const msgRes = scamAnalyzers.analyzeMessage(text);
      if (msgRes.score >= 35) {
        score = Math.max(score, msgRes.score);
        for (const ind of msgRes.indicators || []) {
          if (!indicators.includes(ind)) indicators.push(ind);
        }
      }
    }

    // 6. Visual pixel heuristics (e.g., high urgency red-alert banner density)
    if (pixelStats) {
      if (pixelStats.redAlertRatio >= 0.06) {
        score += 12;
        indicators.push(`High red-alert / warning banner color density (${(pixelStats.redAlertRatio * 100).toFixed(1)}%) detected in screenshot.`);
      }
    }

    score = Math.min(100, Math.max(0, Math.round(score)));
    const riskLevel = score >= 65 ? "HIGH_RISK" : (score >= 35 ? "SUSPICIOUS" : "LOW_RISK");

    return {
      score,
      riskLevel,
      fileName: fileName || "uploaded_screenshot",
      aspectType: pixelStats ? pixelStats.aspectType : "N/A",
      brandStatus: brandResult ? brandResult.status : "UNCHECKED",
      decodedQrResults,
      indicators: indicators.length ? indicators : ["No obvious phishing text or visual warning indicators detected locally."],
      disclaimer: "Screenshot analysis is an indicator, not proof of malicious behavior. Always verify the address bar domain independently."
    };
  }

  async function detectQrFromImageBitmap(imageSource) {
    if (typeof BarcodeDetector === "undefined" || !imageSource) return [];
    try {
      const detector = new BarcodeDetector({ formats: ["qr_code"] });
      const codes = await detector.detect(imageSource);
      return codes.map((c) => c.rawValue).filter(Boolean);
    } catch (_) {
      return [];
    }
  }

  return {
    analyzePixelStats,
    analyzeScreenshotData,
    detectQrFromImageBitmap
  };
});
