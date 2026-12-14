/**
 * TrustLens AI 2.0 — Strict Local Gmail & Salted SHA-256 Password Auth Manager
 * - Enforces valid @gmail.com address and strong password (8+ chars, letter + number).
 * - Never stores plaintext passwords (salted SHA-256 via Web Crypto API / Node crypto).
 * - 100% on-device local storage; zero credential transmission to external servers.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  root.TrustLensAuth = api;
})(typeof globalThis !== "undefined" ? globalThis : window, function () {
  "use strict";

  const ACCOUNTS_KEY = "trustlens_accounts_v2";
  const GMAIL_REGEX = /^[a-zA-Z0-9](?:[a-zA-Z0-9._%+-]{1,62}[a-zA-Z0-9])?@gmail\.com$/i;

  function validateGmail(rawEmail) {
    const email = String(rawEmail || "").trim().toLowerCase();
    if (!email) return { ok: false, error: "Please enter your Gmail address (example@gmail.com)." };
    if (!GMAIL_REGEX.test(email)) {
      return { ok: false, error: "Please enter a valid @gmail.com address (e.g. yourname@gmail.com)." };
    }
    return { ok: true, email };
  }

  function validatePassword(rawPassword) {
    const pass = String(rawPassword || "");
    if (!pass) return { ok: false, error: "Please enter your password." };
    if (pass.length < 8) {
      return { ok: false, error: "Password must be at least 8 characters long." };
    }
    if (!/[A-Za-z]/.test(pass) || !/[0-9]/.test(pass)) {
      return { ok: false, error: "Password must include at least one letter and one number." };
    }
    return { ok: true };
  }

  function generateSalt() {
    if (typeof crypto !== "undefined" && crypto.getRandomValues) {
      const buf = new Uint8Array(16);
      crypto.getRandomValues(buf);
      return Array.from(buf).map((b) => b.toString(16).padStart(2, "0")).join("");
    }
    return Math.random().toString(36).slice(2) + Date.now().toString(36);
  }

  async function hashPassword(password, salt) {
    const input = `${salt}:${password}`;
    if (typeof crypto !== "undefined" && crypto.subtle && typeof TextEncoder !== "undefined") {
      const data = new TextEncoder().encode(input);
      const digest = await crypto.subtle.digest("SHA-256", data);
      return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
    }
    if (typeof require === "function") {
      const nodeCrypto = require("crypto");
      return nodeCrypto.createHash("sha256").update(input).digest("hex");
    }
    throw new Error("Secure hashing unavailable in this environment.");
  }

  function loadAccounts(storage) {
    const store = storage || (typeof localStorage !== "undefined" ? localStorage : null);
    if (!store) return {};
    try {
      const raw = store.getItem(ACCOUNTS_KEY);
      const parsed = raw ? JSON.parse(raw) : {};
      return parsed && typeof parsed === "object" ? parsed : {};
    } catch (_) {
      return {};
    }
  }

  function saveAccounts(accounts, storage) {
    const store = storage || (typeof localStorage !== "undefined" ? localStorage : null);
    if (!store) return;
    try {
      store.setItem(ACCOUNTS_KEY, JSON.stringify(accounts));
    } catch (_) {}
  }

  async function registerAccount(rawEmail, rawPassword, storage) {
    const g = validateGmail(rawEmail);
    if (!g.ok) return { ok: false, field: "email", error: g.error };

    const p = validatePassword(rawPassword);
    if (!p.ok) return { ok: false, field: "password", error: p.error };

    const accounts = loadAccounts(storage);
    if (accounts[g.email]) {
      return {
        ok: false,
        field: "email",
        code: "ALREADY_EXISTS",
        error: "An account for this Gmail already exists. Switch to Sign In."
      };
    }

    const salt = generateSalt();
    const hash = await hashPassword(rawPassword, salt);
    const displayName = g.email.split("@")[0];
    accounts[g.email] = {
      email: g.email,
      name: displayName,
      salt,
      hash,
      createdAt: new Date().toISOString()
    };
    saveAccounts(accounts, storage);

    return {
      ok: true,
      user: { name: displayName, email: g.email, provider: "Gmail (Local Verified)" }
    };
  }

  async function signInAccount(rawEmail, rawPassword, storage) {
    const g = validateGmail(rawEmail);
    if (!g.ok) return { ok: false, field: "email", error: g.error };

    if (!rawPassword) {
      return { ok: false, field: "password", error: "Please enter your password." };
    }

    const accounts = loadAccounts(storage);
    const record = accounts[g.email];
    if (!record) {
      return {
        ok: false,
        field: "email",
        code: "NOT_FOUND",
        error: "No registered account found for this Gmail. Click 'Register Gmail' below to set up your credentials first."
      };
    }

    const attemptHash = await hashPassword(rawPassword, record.salt);
    if (attemptHash !== record.hash) {
      return {
        ok: false,
        field: "password",
        code: "WRONG_PASSWORD",
        error: "Incorrect password. Please check your password and try again."
      };
    }

    return {
      ok: true,
      user: { name: record.name, email: record.email, provider: "Gmail (Local Verified)" }
    };
  }

  return {
    validateGmail,
    validatePassword,
    hashPassword,
    registerAccount,
    signInAccount
  };
});
