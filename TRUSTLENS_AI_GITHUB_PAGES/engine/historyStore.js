/**
 * TrustLens AI 2.0 — Privacy-First IndexedDB Personal Threat History & Scam Incident Report Generator
 *
 * Stores ONLY sanitized metadata locally (never full sensitive URLs with tokens or complete private messages).
 * Supports IndexedDB with automatic localStorage fallback, search/filter, delete, clear-all,
 * and structured Scam Incident Report export (TXT & JSON).
 */
(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  root.TrustLensHistoryStore = api;
})(typeof globalThis !== "undefined" ? globalThis : window, function () {
  "use strict";

  const DB_NAME = "TrustLensSecurityDB";
  const STORE_NAME = "scans";
  const DB_VERSION = 1;
  const FALLBACK_KEY = "trustlens_scan_history";

  function openDb() {
    return new Promise((resolve, reject) => {
      if (typeof indexedDB === "undefined") {
        return reject(new Error("IndexedDB unavailable"));
      }
      const req = indexedDB.open(DB_NAME, DB_VERSION);
      req.onupgradeneeded = (e) => {
        const db = e.target.result;
        if (!db.objectStoreNames.contains(STORE_NAME)) {
          const store = db.createObjectStore(STORE_NAME, { keyPath: "id" });
          store.createIndex("timestamp", "timestamp", { unique: false });
          store.createIndex("riskLevel", "riskLevel", { unique: false });
          store.createIndex("category", "category", { unique: false });
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error || new Error("IndexedDB open failed"));
    });
  }

  function sanitizeRecord(rec) {
    const cleanTarget = String(rec.target || "").replace(/([?&](?:token|password|passwd|pwd|auth|otp|secret|api_key|apikey|session|pin|cvv)=)[^&#]*/gi, "$1[REDACTED]").slice(0, 160);
    return {
      id: rec.id || `scan_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
      timestamp: rec.timestamp || new Date().toISOString(),
      category: rec.category || "URL",
      target: cleanTarget,
      riskLevel: rec.riskLevel || "LOW_RISK",
      score: Number(rec.score || 0),
      evidence: Array.isArray(rec.evidence) ? rec.evidence.slice(0, 5) : [],
      userAction: rec.userAction || "Reviewed"
    };
  }

  async function addScan(record) {
    const safeRec = sanitizeRecord(record);
    try {
      const db = await openDb();
      await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, "readwrite");
        tx.objectStore(STORE_NAME).put(safeRec);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
      });
      db.close();
    } catch (_) {
      // Fallback to localStorage
      try {
        const arr = JSON.parse(localStorage.getItem(FALLBACK_KEY) || "[]");
        arr.unshift(safeRec);
        localStorage.setItem(FALLBACK_KEY, JSON.stringify(arr.slice(0, 100)));
      } catch (__) {}
    }
    return safeRec;
  }

  async function getAllScans(filters = {}) {
    let items = [];
    try {
      const db = await openDb();
      items = await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, "readonly");
        const req = tx.objectStore(STORE_NAME).getAll();
        req.onsuccess = () => resolve(req.result || []);
        req.onerror = () => reject(req.error);
      });
      db.close();
    } catch (_) {
      try {
        items = JSON.parse(localStorage.getItem(FALLBACK_KEY) || "[]");
      } catch (__) {
        items = [];
      }
    }

    items.sort((a, b) => String(b.timestamp || "").localeCompare(String(a.timestamp || "")));

    const q = String(filters.query || "").trim().toLowerCase();
    const risk = String(filters.riskLevel || "").toUpperCase();
    const cat = String(filters.category || "").toUpperCase();

    return items.filter((it) => {
      if (risk && risk !== "ALL" && String(it.riskLevel || "").toUpperCase() !== risk) return false;
      if (cat && cat !== "ALL" && String(it.category || "").toUpperCase() !== cat) return false;
      if (q && !(`${it.target} ${it.category} ${it.riskLevel} ${(it.evidence || []).join(" ")}`).toLowerCase().includes(q)) return false;
      return true;
    });
  }

  async function deleteScan(id) {
    try {
      const db = await openDb();
      await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, "readwrite");
        tx.objectStore(STORE_NAME).delete(id);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
      });
      db.close();
    } catch (_) {
      try {
        const arr = JSON.parse(localStorage.getItem(FALLBACK_KEY) || "[]").filter((x) => x.id !== id);
        localStorage.setItem(FALLBACK_KEY, JSON.stringify(arr));
      } catch (__) {}
    }
  }

  async function clearAll() {
    try {
      const db = await openDb();
      await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, "readwrite");
        tx.objectStore(STORE_NAME).clear();
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
      });
      db.close();
    } catch (_) {}
    try {
      localStorage.removeItem(FALLBACK_KEY);
    } catch (_) {}
  }

  function buildIncidentReport(scan, userNotes = "") {
    const safe = sanitizeRecord(scan || {});
    const jsonObj = {
      reportType: "TrustLens AI Scam Incident Report (Informational — Not Legally Certified)",
      generatedAt: new Date().toISOString(),
      suspiciousTarget: safe.target,
      scanCategory: safe.category,
      scanTimestamp: safe.timestamp,
      riskClassification: safe.riskLevel,
      riskScore: `${safe.score}/100`,
      detectionFindings: safe.evidence,
      userEvidenceNotes: String(userNotes || "").trim() || "None provided",
      officialReportingResources: [
        { name: "National Cyber Crime Reporting Portal (India)", url: "https://cybercrime.gov.in", helpline: "1930" },
        { name: "Chakshu — Report Suspected Fraud Communications (DoT India)", url: "https://sancharsaathi.gov.in/sfc/" },
        { name: "CERT-In Incident Reporting", url: "https://www.cert-in.org.in/" }
      ]
    };

    const txtLines = [
      "============================================================",
      "TRUSTLENS AI — SCAM INCIDENT REPORT",
      "(Informational report only — not legally certified)",
      "============================================================",
      `Generated At:         ${jsonObj.generatedAt}`,
      `Scan Timestamp:       ${jsonObj.scanTimestamp}`,
      `Category:             ${jsonObj.scanCategory}`,
      `Suspicious Target:    ${jsonObj.suspiciousTarget}`,
      `Risk Classification:  ${jsonObj.riskClassification} (${jsonObj.riskScore})`,
      "",
      "Detection Findings:",
      ...(safe.evidence.length ? safe.evidence.map((e, i) => `  ${i + 1}. ${e}`) : ["  - No specific findings recorded"]),
      "",
      `User Evidence Notes:  ${jsonObj.userEvidenceNotes}`,
      "",
      "Official Reporting Portals:",
      "  - India National Cyber Crime Portal: https://cybercrime.gov.in (Helpline: 1930)",
      "  - Sanchar Saathi Chakshu:            https://sancharsaathi.gov.in/sfc/",
      "  - CERT-In:                           https://www.cert-in.org.in/",
      "============================================================"
    ];

    return {
      json: JSON.stringify(jsonObj, null, 2),
      txt: txtLines.join("\n"),
      data: jsonObj
    };
  }

  // Zero-Knowledge Cross-Device Sync (PBKDF2 + AES-256-GCM Encrypted Vault Export/Import)
  function getSubtleCrypto() {
    if (typeof globalThis !== "undefined" && globalThis.crypto && globalThis.crypto.subtle) {
      return { subtle: globalThis.crypto.subtle, getRandomValues: (arr) => globalThis.crypto.getRandomValues(arr) };
    }
    if (typeof require === "function") {
      const nodeCrypto = require("crypto");
      if (nodeCrypto.webcrypto && nodeCrypto.webcrypto.subtle) {
        return { subtle: nodeCrypto.webcrypto.subtle, getRandomValues: (arr) => nodeCrypto.webcrypto.getRandomValues(arr) };
      }
    }
    throw new Error("Web Crypto API unavailable");
  }

  function toBase64(bytes) {
    if (typeof Buffer !== "undefined") return Buffer.from(bytes).toString("base64");
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  function fromBase64(b64) {
    if (typeof Buffer !== "undefined") return new Uint8Array(Buffer.from(b64, "base64"));
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function deriveVaultKey(passphrase, saltBytes) {
    const { subtle } = getSubtleCrypto();
    const enc = new TextEncoder();
    const baseKey = await subtle.importKey("raw", enc.encode(String(passphrase || "")), "PBKDF2", false, ["deriveKey"]);
    return subtle.deriveKey(
      { name: "PBKDF2", salt: saltBytes, iterations: 100000, hash: "SHA-256" },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  async function exportEncryptedVault(passphrase, customScans) {
    if (!passphrase || String(passphrase).length < 8) {
      throw new Error("Vault passphrase must be at least 8 characters.");
    }
    const { subtle, getRandomValues } = getSubtleCrypto();
    const scans = Array.isArray(customScans) ? customScans.map(sanitizeRecord) : await getAllScans();
    const salt = getRandomValues(new Uint8Array(16));
    const iv = getRandomValues(new Uint8Array(12));
    const key = await deriveVaultKey(passphrase, salt);
    const plaintext = new TextEncoder().encode(JSON.stringify({ version: 1, exportedAt: new Date().toISOString(), scans }));
    const ciphertext = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext));
    return JSON.stringify({
      format: "TRUSTLENS_ENCRYPTED_VAULT_V1",
      kdf: "PBKDF2-SHA256-100000",
      cipher: "AES-256-GCM",
      salt: toBase64(salt),
      iv: toBase64(iv),
      ciphertext: toBase64(ciphertext)
    }, null, 2);
  }

  async function importEncryptedVault(vaultJson, passphrase, persist = true) {
    const { subtle } = getSubtleCrypto();
    const parsed = typeof vaultJson === "string" ? JSON.parse(vaultJson) : vaultJson;
    if (!parsed || parsed.format !== "TRUSTLENS_ENCRYPTED_VAULT_V1") {
      throw new Error("Invalid TrustLens encrypted vault format.");
    }
    const salt = fromBase64(parsed.salt);
    const iv = fromBase64(parsed.iv);
    const ciphertext = fromBase64(parsed.ciphertext);
    const key = await deriveVaultKey(passphrase, salt);
    const plainBuf = await subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
    const payload = JSON.parse(new TextDecoder().decode(plainBuf));
    const importedScans = Array.isArray(payload.scans) ? payload.scans.map(sanitizeRecord) : [];
    if (persist) {
      for (const s of importedScans) await addScan(s);
    }
    return { count: importedScans.length, scans: importedScans };
  }

  return {
    addScan,
    getAllScans,
    deleteScan,
    clearAll,
    buildIncidentReport,
    exportEncryptedVault,
    importEncryptedVault
  };
});
