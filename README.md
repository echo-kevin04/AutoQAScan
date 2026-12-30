# AutoQAScan — Automated Web & APK QA Inspection Platform

[![CI Tests](https://github.com/echo-kevin04/AutoQAScan/actions/workflows/ci.yml/badge.svg)](https://github.com/echo-kevin04/AutoQAScan/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Playwright](https://img.shields.io/badge/Playwright-Real%20Browser-2EAD33)
![Bilingual](https://img.shields.io/badge/UI-English%20%2F%20中文-2563EB)
![License: MIT](https://img.shields.io/badge/License-MIT-059669)

[English](README.md) · [简体中文](README_ZH.md)

---

## Overview

**AutoQAScan** is a local-first automated QA inspection and test-asset generation workbench supporting both **Web applications** (real headless Playwright multi-page crawler) and **Android `.apk` packages** (pure-Python binary AXML & DEX static analyzer with zero `adb` dependency). The UI defaults to English and includes a top-bar `EN / 中文` switcher.

## Architecture

```mermaid
flowchart LR
    A["Input: Web URL / .apk Package"] --> B{"Inspection Engine"}
    B -->|Web Mode| C["Playwright Multi-Page Headless Crawl (6 Dimensions)"]
    B -->|APK Mode| D["Pure-Python Binary AXML + DEX Static Audit"]
    C --> E["Quality Gate Verdict (PASS / WARN / FAIL) + Evidence"]
    D --> E
    E --> F["SQLite Run History & Regression Diff"]
    E --> G["Exports: Excel Cases / CSV / Pytest Script / HTML Report"]
    E --> H["Optional BYO AI Engine: Root-Cause & Scenario Expansion"]
```

## Capabilities & Scope Boundaries

- **Web Automated Audit (6 dimensions)**:
  1. Runtime stability & availability (`pageerror`, `console.error`, blank-page check, HTTP status >= 400, real viewport PNG screenshots).
  2. Link & API health (same-origin BFS crawl, dead-link checks, XHR/Fetch status and P50/P95 latency).
  3. Non-destructive form boundary probes (safe GET search forms only; skips mutating POST forms).
  4. HTTP security headers & Cookie baseline (`CSP`, `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `HttpOnly`, mixed content).
  5. Performance baseline (Navigation Timing `TTFB`, `DOMContentLoaded`, `load`, large asset > 1 MB alerts).
  6. Accessibility & DOM hygiene (missing `<title>`, `img[alt]`, form labels, empty button names, duplicate IDs).
- **APK Static Audit (6 dimensions, zero `adb`)**:
  - Pure-Python Android Binary XML (`AXML`) parser extracting `package`, `versionName`, `versionCode`, `minSdk`, `targetSdk`, `debuggable`, `allowBackup`, `usesCleartextTraffic`, permissions, and all components (`activity`/`service`/`receiver`/`provider`).
  - Dangerous permission inventory, unprotected exported component checks, V1 signature checks, DEX plaintext `http://` / private IP / secret pattern scanning, and package size breakdown.
- **Explicit Testing Boundary**:
  - Automated black-box checks cover technical baselines only. Domain-specific business logic (discount rules, multi-role approval matrices, payment reconciliation) and real-device ANR/compatibility require PRD-backed test cases and manual/specialized testing.

## Screenshots

| Web Automated Inspection & Quality Gate | APK Binary Static Security Audit |
| :---: | :---: |
| ![AutoQAScan Web Scan](docs/screenshots/autoqascan_web.png) | ![AutoQAScan APK Audit](docs/screenshots/autoqascan_apk.png) |

## Quick Start

```bash
pip install -r requirements.txt
python server.py --port 8790
```

Open `http://127.0.0.1:8790/` (Windows users may double-click `start.bat`) and use the built-in practice buttons for an instant offline demo.

> On Windows with Chrome or Edge installed, Playwright automatically reuses the system browser without downloading extra Chromium binaries. On Linux CI environments, run `playwright install chromium`.

## Automated Tests

```bash
pytest -v
```
