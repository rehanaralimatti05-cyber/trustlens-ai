# TrustLens AI 2.0 — "See the Risk Before You Click."

A privacy-first, offline-capable, explainable AI digital fraud and phishing protection platform built for Web/PWA, Chrome Extension (MV3), Android (Kotlin), and Python ML evaluation.

## Quick Start (Local Server)
```powershell
node phishguard_server.js
```
Open **http://localhost:8080/** in Chrome or Edge.

## Run Automated Tests & Benchmarks
```powershell
# 27 automated unit, security, i18n, and module tests
node --test tests/test_phase1_engine.mjs tests/test_phase1_security.mjs tests/test_phase1_i18n.mjs tests/test_phase2_modules.mjs

# 25,000-sample stress benchmark (5,000 unique cases per section)
node tests/benchmark_25k.mjs
```

## Core Architecture (`engine/`)
- `urlNormalizer.js` — Canonical parsing, Punycode/IDN & Cyrillic homograph detection, sensitive query parameter redaction (`token`, `password`, `otp`, `secret`, `api_key`, `session`).
- `phishingRules.js` — Deterministic phishing rules (raw IP, `@` credential diversion, brand boundary spoofs, suspicious APKs, shorteners, free-hosting credential abuse).
- `brandShield.js` — Curated Indian & global brand-domain registry with Levenshtein typosquatting and claimed-identity verification.
- `onDeviceMl.js` & `riskEngine.js` — Offline ML probability + 5-dimension explainable risk score (`0–100`: `LOW_RISK`, `SUSPICIOUS`, `HIGH_RISK`).
- `scamAnalyzers.js` — IndiaShield multilingual SMS/chat analyzer (KYC, Digital Arrest, Wrong-Transfer Hinglish, Stock/VIP tips, UPI Cashback, Courier, Lottery), Email Spoof Inspector (`From`/`Reply-To`/`Return-Path` + honest SPF/DKIM/DMARC), and UPI Fraud Guard.
- `i18n.js` — Full 15-language localization (`450 keys × 15 languages = 6,750 strings`, including Urdu RTL).
- `authManager.js` — Local Gmail + strong password authentication using Web Crypto salted `SHA-256`.
- `threat_intel_proxy.js` — Optional SSRF-hardened backend proxy for external threat feeds (blocks `localhost`, RFC1918, and cloud metadata IPs).

## Project Deliverables (`docs/`)
- `docs/TrustLens_AI_Presentation.pptx` — 12-slide Full-HD Keynote Presentation
- `docs/TrustLens_AI_Project_Report.pdf` — Formatted Project Report Whitepaper
- `docs/TrustLens_AI_Promo_20s.mp4` — 20-second HD Promo Video with soundtrack
- `docs/benchmark_25k_results.json` — Deterministic 25,000-sample benchmark results
