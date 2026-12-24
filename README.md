# Dean Price — Personal Web Application

[![CI](https://github.com/DeanPriceCom/deanprice.com/actions/workflows/ci.yml/badge.svg)](https://github.com/DeanPriceCom/deanprice.com/actions/workflows/ci.yml)
[![Go Test](https://img.shields.io/badge/Go-1.24-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![TinyGo](https://img.shields.io/badge/Compiled_with-TinyGo-blue)](https://tinygo.org)
[![WebAssembly](https://img.shields.io/badge/WebAssembly-WASM-654FF0?logo=webassembly&logoColor=white)](https://webassembly.org)
[![Cloudflare](https://img.shields.io/badge/Cloudflare-Pages_&_Edge_Functions-F38020?logo=cloudflare&logoColor=white)](https://pages.cloudflare.com/)

A deliberately over-engineered personal identity card and systems sandbox. Engineered to explore the limits of TinyGo WebAssembly binary compression (sub-50 KB), Cloudflare Edge stream rewriting, and client-side scraper mitigation—without sacrificing millisecond render times or accessibility.

🌐 **Live Website:** [https://www.deanprice.com](https://www.deanprice.com/)

---

## 💡 Design Philosophy & Threat Model

> **"Why does a personal contact card need WebAssembly and edge middleware?"**  
> It doesn't. This project is an intentional exercise in extreme constraint optimisation—treating a simple contact card as a sandbox to explore how far the modern web platform, TinyGo compiler, and CDN edge can be pushed.

### Threat Model & Boundaries
* **In Scope (Primary Goal):** Economic and computational asymmetry against automated scrapers. Neutralises traditional static HTML harvesters (`curl`, Scrapy, BeautifulSoup, regex extractors) that do not execute WebAssembly, at 0ms latency cost and with zero intrusive CAPTCHAs or UI friction for human visitors.
* **Explicit Non-Goal:** Cryptographic defence against full-DOM headless browsers (Playwright/Puppeteer). In client-side web architecture, any resource rendered in a user's browser is fundamentally inspectable by an emulated browser engine. The defence targets bulk automated harvesting, not targeted manual reverse-engineering.

---

## 🏛️ Architectural Highlights

### 1. Micro-WebAssembly Runtime (TinyGo)
* Compiled with **TinyGo** (`-opt=z -no-debug -panic=trap`) and post-optimised with Binaryen's `wasm-opt -Oz` into a <!-- wasm-size -->**41.8 KB micro-WASM binary** (17.5 KB gzipped)<!-- /wasm-size -->, compared to ~2.5 MB standard Go.
* Eliminates standard Go's heavy OS-thread runtime, reflection, and panic unwinding overhead, executing contact resolution and DOM hydration in **<2 ms** directly inside the browser's native WebAssembly engine.

### 2. Domain-Bound Obfuscation & Scraper Resistance
* **Algorithm:** 64-bit Donald Knuth Linear Congruential Generator (LCG) coupled with Sebastiano Vigna & Guy Steele's **SplitMix64** non-linear bit diffusion.
* **Compile-Time Stripped Origin Binding:** Production (`!dev`) `main.wasm` binaries strip local dev hosts (`localhost`, `file://`, private IPs, `.local`, `.lan`, `.ts.net`) at compile time via Go/TinyGo build tags (`-tags dev` is opt-in for local development with dummy contacts only), and serve synthetic placeholders from `internal/defaults` on all `deanprice-com.pages.dev` / `*.deanprice-com.pages.dev` URLs without touching production ciphertexts. This tightens browser origin-binding against static harvesting, local execution, and unspoofed public mirrors (not a cryptographic defense against custom JS harnesses).
* **Deterministic Build-Time Seed Injection:** Production contact values and master seeds are injected exclusively at compile time via Cloudflare Pages Production environment variables, guarded by CI assertions and `//go:build !dev` generated-file isolation to ensure **zero plaintexts or master seeds exist in the repository** and **real secrets can never enter `-tags dev` or Preview builds**.
* **Open-Source Reference Library:** Extracted as a standalone, zero-dependency MIT Go/TinyGo module at [`deanprice.com/wasm-contact-cipher`](https://pkg.go.dev/deanprice.com/wasm-contact-cipher) ([GitHub](https://github.com/DeanPriceCom/wasm-contact-cipher) · [DOI: 10.5281/zenodo.23826355](https://doi.org/10.5281/zenodo.23826355) · [Software Heritage](https://archive.softwareheritage.org/browse/origin/directory/?origin_url=https://github.com/DeanPriceCom/wasm-contact-cipher)).
* **Technical Note (2026):** *Client-Side WebAssembly Keystream Obfuscation: Mitigating Static Contact Harvesting with Domain-Bound Micro-Binaries* ([Abstract & PDF](https://www.deanprice.com/papers/wasm-keystream-obfuscation/) · [Zenodo · DOI: 10.5281/zenodo.24431839](https://doi.org/10.5281/zenodo.24431839)).

### 3. Edge-Driven Regional Localisation
* Cloudflare Pages Middleware (`functions/_middleware.js`) dynamically injects a `<meta name="cf-country">` tag at the CDN edge using streaming `HTMLRewriter`.
* Automatically selects regional dialling numbers with zero UI dropdowns, international dial code confusion, or client-side network waterfalls.
* Cloudflare Pages `_routes.json` restricts Edge Functions execution strictly to HTML document routes (`/`, `/index.html`), dynamic `/robots.txt`, and the `/api/report` telemetry endpoint, serving all static assets, the Go vanity module handshake (`/wasm-contact-cipher`), and static technical papers (`/papers/*`) directly from the global CDN at 0ms Worker cost.

### 4. Sub-2ms Synchronous DOM Hydration & Static Honeypots
* Automated web crawlers and scrapers that parse static HTML are diverted to public honeypot decoy addresses embedded in the raw markup.
* **Capturing Phase Pre-WASM Guard:** Intercepts `click`, `auxclick`, `contextmenu`, and `dragstart` during the initial WASM compilation window, preventing race conditions, mobile long-press leaks, and rapid right-click honeypot harvesting.
* **Sub-2ms DOM Hydration:** Real human visitors benefit from immediate DOM hydration upon WebAssembly runtime initialisation (<2 ms), providing seamless WCAG accessibility for screen readers (NVDA/JAWS/VoiceOver rotor), keyboard navigation, and native context menus.
* Includes a pre-rendered, accessible fallback shield toggled via the HTML5 `hidden` attribute if WebAssembly execution is blocked by client-side filters.

### 5. Progressive Web App (PWA) & Security Headers
* Strict **Content Security Policy (CSP Level 3)** with build-time SHA-256 script hashing and **Trusted Types** policy enforcement (`trusted-types swPolicy 'allow-duplicates'`).
* Resilient Service Worker using **Network-First navigation with background cache revalidation and offline fallback**, preventing stale online geo-routing and version skew while providing offline availability.
* Service Worker cache invalidation keyed directly to Cloudflare deployment commit SHAs (`CF_PAGES_COMMIT_SHA`).

### 6. Standalone Cloudflare Workers & Telemetry Hardening
* **MTA-STS Policy Worker ([`workers/mta-sts/`](workers/mta-sts/README.md)):** Dedicated RFC 8461 HTTPS policy host serving `/.well-known/mta-sts.txt` with strict CRLF formatting and canonical HSTS.
* **Twilio Voicemail Worker ([`workers/voicemail/`](workers/voicemail/README.md)):** HMAC-SHA1-verified Twilio voicemail ingestion pipeline with SSRF-hardened recording fetches and email dispatch.
* **Telemetry Rate Limiting (`POST /api/report`):** `functions/api/report.js` pairs browser `Origin` validation (on custom telemetry) and first-party `document-uri` filtering (on CSP/Reporting API payloads) with isolate-level deduplication. Because `request.cf.botManagement.score` is only populated on Cloudflare Enterprise plans, configure a **Cloudflare Dashboard WAF Rate Limiting rule** targeting `POST /api/report` (included on the Cloudflare Free plan) to defend against direct CLI/script floods.

---

## 🧪 Local Testing & Verification

Run the full test suite across all production domains, dev environments, edge functions, and standalone workers:

```bash
# 1. Regenerate ciphertexts and synchronize CSP headers
go generate .

# 2. Run Go unit tests with cache bypassed (production-strict + local dev tags)
go test -v -count=1 ./...
go test -v -count=1 -tags dev ./...

# 3. Run Edge Function & Cloudflare Worker unit tests
node --test scripts/edge.test.mjs workers/voicemail/test/index.test.js workers/mta-sts/test/index.test.js

# 4. Compile WASM for local browser preview on localhost (dummy secrets only)
bash scripts/build.sh --dev
```

---

## 📄 Licence
Copyright © 2026 Dean Price. All rights reserved.
