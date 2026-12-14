/**
 * TrustLens AI 2.0 — Safe DOM & Navigation Helpers
 * Eliminates innerHTML XSS vectors and validates outbound URLs before opening.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  root.TrustLensSafeDom = api;
})(typeof globalThis !== "undefined" ? globalThis : window, function () {
  "use strict";

  const HTML_ESCAPE_MAP = {
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
    "`": "&#96;",
    "/": "&#x2F;"
  };

  function escapeHtml(value) {
    if (value === null || value === undefined) return "";
    return String(value).replace(/[&<>"'`/]/g, (ch) => HTML_ESCAPE_MAP[ch] || ch);
  }

  function createEl(tag, options) {
    const el = document.createElement(tag);
    if (!options) return el;
    if (options.className) el.className = options.className;
    if (options.id) el.id = options.id;
    if (options.text !== undefined && options.text !== null) {
      el.textContent = String(options.text);
    }
    if (options.style && typeof options.style === "object") {
      Object.keys(options.style).forEach((k) => {
        el.style[k] = options.style[k];
      });
    }
    if (options.attrs && typeof options.attrs === "object") {
      Object.keys(options.attrs).forEach((k) => {
        if (!/^on/i.test(k)) {
          el.setAttribute(k, String(options.attrs[k]));
        }
      });
    }
    if (options.onClick && typeof options.onClick === "function") {
      el.addEventListener("click", options.onClick);
    }
    if (Array.isArray(options.children)) {
      options.children.forEach((child) => {
        if (child !== null && child !== undefined) {
          el.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
        }
      });
    }
    return el;
  }

  function clearChildren(el) {
    if (!el) return;
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  /**
   * Validates that a URL uses an allowed http: or https: web scheme.
   * Explicitly blocks javascript:, data:, vbscript:, file:, blob:, about:.
   */
  function getSafeLaunchUrl(rawUrl) {
    if (!rawUrl || typeof rawUrl !== "string") return null;
    const trimmed = rawUrl.trim();
    if (!trimmed) return null;

    // Reject explicit dangerous schemes even with leading whitespace/control chars
    const cleaned = trimmed.replace(/[\u0000-\u001F\u007F]/g, "");
    const schemeMatch = cleaned.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
    if (schemeMatch) {
      const scheme = schemeMatch[1].toLowerCase();
      if (scheme !== "http" && scheme !== "https") {
        return null;
      }
    }

    const candidate = /^https?:\/\//i.test(cleaned) ? cleaned : "https://" + cleaned;
    try {
      const parsed = new URL(candidate);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        return null;
      }
      if (!parsed.hostname) return null;
      return parsed.href;
    } catch (_) {
      return null;
    }
  }

  return {
    escapeHtml,
    createEl,
    clearChildren,
    getSafeLaunchUrl
  };
});
