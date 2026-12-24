/**
 * First-Party Error & CSP Function Beacon
 * Endpoint: POST /api/report
 *
 * Receives:
 * 1. W3C Reporting API (application/reports+json)
 * 2. Legacy CSP Reports (application/csp-report)
 * 3. Client & SW Telemetry (application/json or text/plain from navigator.sendBeacon/fetch)
 */

const MAX_PAYLOAD_BYTES = 10 * 1024; // 10 KB
const MAX_BATCH_REPORTS = 5;

const COLOR_MAP = {
  red: 14427686,    // 0xDC2626 - Uncaught Errors & WASM Panics
  amber: 16096779,  // 0xF59E0B - CSP & Policy Violations
  yellow: 16498468, // 0xFBBF24 - Unhandled Rejections
  gray: 7041664     // 0x6B7280 - Generic / Informational
};

const DEDUPE_TTL_MS = 60 * 1000;
const MAX_CACHE_ENTRIES = 100;
const MAX_WEBHOOKS_PER_WINDOW = 5;
const recentReports = new Map();
const webhookTimestamps = [];

export function _resetStateForTesting() {
  recentReports.clear();
  webhookTimestamps.length = 0;
}

function asString(val, fallback = "") {
  if (typeof val === "string") return val;
  if (val === null || val === undefined) return fallback;
  if (typeof val === "number" || typeof val === "boolean" || typeof val === "bigint") {
    return String(val);
  }
  try {
    return JSON.stringify(val) || fallback;
  } catch {
    return String(val);
  }
}

function isDuplicateReport(report) {
  const msg = asString(report.message);
  const dedupeKey = `${asString(report.type)}:${asString(report.url)}:${msg.slice(0, 100)}`;
  const now = Date.now();
  const lastSeen = recentReports.get(dedupeKey);

  if (lastSeen && (now - lastSeen) < DEDUPE_TTL_MS) {
    return true; // Duplicate within 60s cooldown; do not update lastSeen so it re-alerts if error persists
  }

  recentReports.set(dedupeKey, now);
  if (recentReports.size > MAX_CACHE_ENTRIES) {
    const oldestKey = recentReports.keys().next().value;
    if (oldestKey) recentReports.delete(oldestKey);
  }
  return false;
}

function isWebhookRateLimited() {
  const now = Date.now();
  while (webhookTimestamps.length > 0 && (now - webhookTimestamps[0]) >= DEDUPE_TTL_MS) {
    webhookTimestamps.shift();
  }
  if (webhookTimestamps.length >= MAX_WEBHOOKS_PER_WINDOW) {
    return true;
  }
  webhookTimestamps.push(now);
  return false;
}

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const KNOWN_EXTENSION_POLICIES = /^(?:AGPolicy|goog#html|lit-html|emscripten#workerPolicy|adblock|nordpass|bitwarden|lastpass|react-devtools)/i;

const PAGES_DEV_ROOT = "deanprice-com.pages.dev";
const PAGES_DEV_SUFFIX = ".deanprice-com.pages.dev";
const PERMISSION_STORAGE_NOISE_REGEX = /denied permission|securityerror|operation is insecure|access to storage is not allowed|the operation is not supported|quotaexceedederror|invalidstateerror/i;
const TRANSIENT_NETWORK_NOISE_REGEX = /failed to fetch|networkerror|load failed|aborterror/i;
const INJECTED_URI_SCHEME_REGEX = /^(?:(?:[a-z][a-z0-9-]{0,20}-)?extension(?::|$)|(?:iabjs|webkit-masked-url|android-app|capacitor|ionic|user-script|chrome|edge|opera|brave|vivaldi|resource)(?::|$)|file:\/\/\/android_(?:asset|res)\/)/i;
const INJECTED_TEXT_SCHEME_REGEX = /(?:^|[\s(@"'`[])(?:(?:chrome|moz|ms-browser|safari|safari-web)-extension:|(?:[a-z][a-z0-9-]{0,20}-)?extension:\/\/|(?:iabjs|webkit-masked-url|android-app|capacitor|ionic|chrome|edge|opera|brave|vivaldi|resource):\/\/|user-script:|file:\/\/\/android_(?:asset|res)\/)/i;
const WEBVIEW_BRIDGE_NOISE_REGEX = /\bjava object is gone\b/i;
const URI_SCHEME_PREFIX_REGEX = /^(?:[a-z][a-z0-9+.-]*:|\/\/)/i;
const BARE_URI_PREFIX_REGEX = /^(?:[a-z][a-z0-9+.-]*:\/\/|\/\/)/i;
const WASM_FILENAME_REGEX = /^wasm:\/\/wasm\/[^\s:]+$/i;
const LOC_SUFFIX_REGEX = /(?::wasm-function\[\d+\]:0x[0-9a-f]+|(?::\d+){1,2})$/i;
const HTTP_AUTHORITY_PATH_REGEX = /^https?:\/\/[^/?#\\]+\//i;
const GECKO_ASYNC_CAUSE_REGEX = /^(?:(?:async|promise callback|settimeout handler|setinterval handler|requestanimationframe handler)\*\s*)+/i;
const GECKO_DESCRIPTOR_WORDS = new Set(["async", "async*", "get", "set", "bound"]);

function isPagesDevHost(host) {
  if (!host || typeof host !== "string") return false;
  const h = host.toLowerCase().trim();
  if (h === PAGES_DEV_ROOT) return true;
  if (h.length <= PAGES_DEV_SUFFIX.length || !h.endsWith(PAGES_DEV_SUFFIX)) return false;
  const prefix = h.slice(0, -PAGES_DEV_SUFFIX.length);
  return prefix.length > 0 && !prefix.includes(".");
}

function isCanonicalHost(host) {
  if (!host || typeof host !== "string") return false;
  const cleanHost = host.toLowerCase().trim().replace(/^www\./, "");
  return (
    cleanHost === "deanprice.com" ||
    cleanHost === "deanprice.uk" ||
    cleanHost === "deanprice.tr" ||
    cleanHost === "deanprice.ie"
  );
}

function isLoopbackHost(host) {
  if (!host || typeof host !== "string") return false;
  const h = host.toLowerCase().trim();
  return h === "localhost" || h === "127.0.0.1" || h === "[::1]";
}

function isFirstPartyHttpsOrigin(parsed) {
  if (!parsed || parsed.protocol !== "https:" || parsed.port !== "") return false;
  if (parsed.username || parsed.password) return false;
  const host = parsed.hostname.toLowerCase();
  return isCanonicalHost(host) || isPagesDevHost(host);
}

function isAllowedTelemetryOrigin(origin, allowLoopback = false) {
  if (!origin || typeof origin !== "string") return false;
  if (!/^https?:\/\//i.test(origin)) return false;

  try {
    const parsed = new URL(origin);
    if (parsed.origin !== origin) return false;
    if (parsed.username || parsed.password) return false;
    if (isFirstPartyHttpsOrigin(parsed)) return true;
    return allowLoopback && (parsed.protocol === "http:" || parsed.protocol === "https:") && isLoopbackHost(parsed.hostname);
  } catch {
    return false;
  }
}

function isAllowedCorsOrigin(origin) {
  return isAllowedTelemetryOrigin(origin, true);
}

function getBrowserReportType(request) {
  const raw = asString(request.headers.get("content-type")).split(";")[0].trim().toLowerCase();
  if (raw === "application/reports+json") return "reports+json";
  if (raw === "application/csp-report") return "csp-report";
  return "";
}

function isFirstPartySource(filename, allowLoopback = false) {
  if (!filename || typeof filename !== "string") return false;
  const f = filename.trim();
  if (!f || /[\t\r\n\\]/.test(f)) return false;
  if (f.startsWith("/") && !f.startsWith("//")) return true;
  if (!/^https?:\/\//i.test(f)) return false;

  try {
    const parsed = new URL(f);
    if (parsed.username || parsed.password) return false;
    if (isFirstPartyHttpsOrigin(parsed)) return true;
    return allowLoopback && (parsed.protocol === "http:" || parsed.protocol === "https:") && isLoopbackHost(parsed.hostname);
  } catch {
    return false;
  }
}

function stripLeadingSpaces(str) {
  let i = 0;
  while (i < str.length && str.charCodeAt(i) === 32) i++;
  return i === 0 ? str : str.slice(i);
}

function hasBalancedParens(str) {
  let depth = 0;
  for (let i = 0; i < str.length; i++) {
    const ch = str.charCodeAt(i);
    if (ch === 40) depth++;
    else if (ch === 41 && --depth < 0) return false;
  }
  return depth === 0;
}

function isValidGeckoPrefix(prefix) {
  if (!prefix) return true;
  const trimmed = prefix.trim().replace(GECKO_ASYNC_CAUSE_REGEX, "").trim();
  if (!trimmed) return true;
  const lower = trimmed.toLowerCase();
  if (lower === "global code" || lower === "module code" || lower === "eval code") {
    return true;
  }
  const words = trimmed.split(/\s+/);
  for (let i = 0; i < words.length - 1; i++) {
    if (!GECKO_DESCRIPTOR_WORDS.has(words[i].toLowerCase())) {
      return false;
    }
  }
  const fnWord = words[words.length - 1];
  return !fnWord.includes(":") && !fnWord.includes("//");
}

function analyzeStackOrigins(stack, allowLoopback = false) {
  const result = {
    hasFirstParty: false,
    hasWasm: false,
    hasExternal: false
  };
  const stackStr = asString(stack);
  if (!stackStr) return result;

  const lines = stackStr.split(/\r\n?|\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;

    let token = "";
    let isFramed = false;

    if (line.startsWith("at ")) {
      let rest = stripLeadingSpaces(line.slice(3));
      if (rest.startsWith("async ")) {
        rest = stripLeadingSpaces(rest.slice(6));
      }
      if (!rest) continue;

      if (rest.endsWith(")")) {
        const openIdx = rest.lastIndexOf(" (");
        if (openIdx > 0 && hasBalancedParens(rest.slice(0, openIdx))) {
          token = rest.slice(openIdx + 2, -1);
          isFramed = true;
        } else if (rest.startsWith("(")) {
          token = rest.slice(1, -1);
          isFramed = true;
        } else {
          token = rest;
          isFramed = false;
        }
      } else {
        token = rest;
        isFramed = false;
      }
    } else if (!/\s/.test(line) && BARE_URI_PREFIX_REGEX.test(line)) {
      token = line;
      isFramed = false;
    } else {
      const atIdx = line.indexOf("@");
      if (atIdx !== -1) {
        const prefix = line.slice(0, atIdx);
        if (isValidGeckoPrefix(prefix)) {
          token = line.slice(atIdx + 1);
          isFramed = true;
        }
      }
    }

    if (!token || /\s/.test(token) || !URI_SCHEME_PREFIX_REGEX.test(token)) continue;

    const locMatch = token.match(LOC_SUFFIX_REGEX);
    if (!locMatch && !isFramed) continue;

    const frameUrl = locMatch ? token.slice(0, locMatch.index) : token;
    if (/^wasm:\/\/wasm\//i.test(frameUrl)) {
      result.hasWasm = true;
      continue;
    }

    if (HTTP_AUTHORITY_PATH_REGEX.test(frameUrl)) {
      try {
        const parsed = new URL(frameUrl);
        if (
          isFirstPartyHttpsOrigin(parsed) ||
          (allowLoopback && !parsed.username && !parsed.password && isLoopbackHost(parsed.hostname))
        ) {
          result.hasFirstParty = true;
          continue;
        }
      } catch {
        // Ignore malformed frame URLs and fall through to external
      }
    }

    result.hasExternal = true;
  }
  return result;
}

function resolveCorsOrigin(request) {
  const origin = request.headers.get("origin");
  if (origin && isAllowedCorsOrigin(origin)) {
    return origin;
  }
  return "https://www.deanprice.com";
}

async function readBoundedBody(request, maxBytes) {
  if (!request.body || typeof request.body.getReader !== "function") {
    const text = await request.text();
    const byteLen = new TextEncoder().encode(text).byteLength;
    if (byteLen > maxBytes) {
      return { tooLarge: true, text: "" };
    }
    return { tooLarge: false, text };
  }

  const reader = request.body.getReader();
  const chunks = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          try { await reader.cancel(); } catch (_) {}
          return { tooLarge: true, text: "" };
        }
        chunks.push(value);
      }
    }
  } finally {
    try { reader.releaseLock(); } catch (_) {}
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  const text = new TextDecoder("utf-8").decode(combined);
  return { tooLarge: false, text };
}

function truncate(str, maxLen) {
  if (!str) return "";
  const s = asString(str);
  return s.length > maxLen ? s.slice(0, maxLen - 3) + "..." : s;
}

function isExtensionOrNoise(filename, message, blockedURI, stack, sample, directive, allowLoopback = false) {
  const msgStr = asString(message);
  if (msgStr === "Script error.") return true;

  const fileStr = asString(filename);
  const blockedStr = asString(blockedURI);
  const stackStr = asString(stack);
  const sampleStr = asString(sample);
  const dirStr = asString(directive);

  const uriTargets = [fileStr, blockedStr];
  for (const u of uriTargets) {
    const trimmed = u.trim();
    if (!trimmed) continue;
    if (
      INJECTED_URI_SCHEME_REGEX.test(trimmed) ||
      trimmed.includes("cloudflareinsights.com") ||
      trimmed.includes(":2096") ||
      (trimmed.includes("wasm_exec.js") && /unexpected token/i.test(trimmed))
    ) {
      return true;
    }
  }

  // Note: sampleStr intentionally omitted from targets to prevent content false-positives
  const textTargets = [msgStr, stackStr];
  for (const s of textTargets) {
    if (!s) continue;
    if (
      INJECTED_TEXT_SCHEME_REGEX.test(s) ||
      WEBVIEW_BRIDGE_NOISE_REGEX.test(s) ||
      s.includes("cloudflareinsights.com") ||
      s.includes(":2096") ||
      (s.includes("wasm_exec.js") && /unexpected token/i.test(s))
    ) {
      return true;
    }
  }

  const isTrustedTypes =
    dirStr.startsWith("trusted-types") ||
    dirStr.startsWith("require-trusted-types-for") ||
    blockedStr === "trusted-types-policy" ||
    blockedStr === "trusted-types-sink";

  if (isTrustedTypes) {
    // 1. Drop known third-party extension policy names (only evaluated for policy creations)
    const isPolicyCreation =
      blockedStr === "trusted-types-policy" ||
      (dirStr.startsWith("trusted-types") && blockedStr !== "trusted-types-sink");

    if (isPolicyCreation && sampleStr) {
      if (KNOWN_EXTENSION_POLICIES.test(sampleStr) || UUID_REGEX.test(sampleStr)) {
        return true;
      }
    }

    // 2. Drop any Trusted Types violation originating from missing, anonymous, or third-party sources
    if (!isFirstPartySource(fileStr, allowLoopback)) {
      return true;
    }
  }

  return false;
}

function isHeadlessClient(request) {
  const ua = asString(request.headers.get("user-agent"));
  const chUa = asString(request.headers.get("sec-ch-ua"));
  return /HeadlessChrome/i.test(ua) || /HeadlessChrome/i.test(chUa);
}

function isPreWasmUnsafeEvalClient(clientInfo) {
  const ua = asString(clientInfo && clientInfo.userAgent);
  const chUa = asString(clientInfo && clientInfo.secChUa);

  // 1. Chromium / Blink family ('wasm-unsafe-eval' shipped in Chrome 97)
  const chromeMatch = ua.match(/(?:Chrome|Chromium)\/(\d+)/i);
  if (chromeMatch) {
    return parseInt(chromeMatch[1], 10) < 97;
  }
  const webViewMatch = ua.match(/WebView\/(\d+)/i);
  if (webViewMatch) {
    return parseInt(webViewMatch[1], 10) < 97;
  }

  // 2. Firefox / Gecko ('wasm-unsafe-eval' shipped in Firefox 102)
  const firefoxMatch = ua.match(/\bFirefox\/(\d+)/i);
  if (firefoxMatch) {
    return parseInt(firefoxMatch[1], 10) < 102;
  }

  // 3. Apple WebKit / Safari ('wasm-unsafe-eval' shipped in Safari/iOS 16.0)
  const iosMatch = ua.match(/(?:iPhone OS|CPU OS)\s+(\d+)(?:[_\d]*)/i);
  if (iosMatch) {
    return parseInt(iosMatch[1], 10) < 16;
  }
  if (/\bSafari\//i.test(ua) && !/\bAndroid\b/i.test(ua)) {
    const safariVersionMatch = ua.match(/\bVersion\/(\d+)/i);
    if (safariVersionMatch) {
      return parseInt(safariVersionMatch[1], 10) < 16;
    }
  }

  // 4. Client Hints fallback when User-Agent lacks a recognizable engine version
  const chMatch = chUa.match(/"(?:Chromium|Google Chrome|Microsoft Edge)";\s*v="(\d+)"/i);
  if (chMatch) {
    return parseInt(chMatch[1], 10) < 97;
  }

  return false;
}

function isLegacyWasmEvalCsp(directive, blocked, isLegacyWasmClient) {
  return (
    isLegacyWasmClient &&
    /^script-src\b/i.test(asString(directive)) &&
    /^(?:wasm-)?eval$/i.test(asString(blocked).trim())
  );
}

function normalizeReports(rawJson, clientInfo = {}) {
  const reports = [];
  const isLegacyWasmClient = isPreWasmUnsafeEvalClient(clientInfo);
  const allowLoopback = Boolean(clientInfo && clientInfo.isLocal);
  const expectedReportType = asString(clientInfo && clientInfo.expectedReportType);

  if (expectedReportType === "reports+json" && !Array.isArray(rawJson)) {
    return reports;
  }
  if (
    expectedReportType === "csp-report" &&
    !(
      rawJson &&
      typeof rawJson === "object" &&
      !Array.isArray(rawJson) &&
      rawJson["csp-report"] &&
      typeof rawJson["csp-report"] === "object" &&
      !Array.isArray(rawJson["csp-report"])
    )
  ) {
    return reports;
  }

  // 1. W3C Reporting API (Array)
  if (Array.isArray(rawJson)) {
    const items = rawJson.slice(0, MAX_BATCH_REPORTS);
    for (const item of items) {
      if (item && item.type === "csp-violation" && item.body && typeof item.body === "object") {
        const body = item.body;
        const sourceFile = asString(body.sourceFile);
        const blockedURL = asString(body.blockedURL);
        const directive = asString(body.effectiveDirective || body.violatedDirective);
        const sample = asString(body.sample);
        const documentURL = asString(body.documentURL);
        const lineNumber = asString(body.lineNumber);
        const columnNumber = asString(body.columnNumber);

        if (documentURL.trim() && !isFirstPartySource(documentURL, allowLoopback)) continue;
        if (isLegacyWasmEvalCsp(directive, blockedURL, isLegacyWasmClient)) continue;
        if (isExtensionOrNoise(sourceFile, "", blockedURL, "", sample, directive, allowLoopback)) continue;
        reports.push({
          category: "csp",
          type: "csp_violation",
          url: documentURL,
          directive: directive,
          blocked: blockedURL,
          sample: sample,
          message: `CSP Violation: ${directive || "directive"} blocked ${blockedURL || "resource"}`,
          details: `Directive: ${directive}\nBlocked URL: ${blockedURL}\nSource: ${sourceFile}:${lineNumber}:${columnNumber}${sample ? `\nSample: ${sample}` : ""}`,
          severity: "amber"
        });
      }
    }
    return reports;
  }

  // 2. Legacy CSP Report
  if (
    rawJson &&
    typeof rawJson === "object" &&
    !Array.isArray(rawJson) &&
    rawJson["csp-report"] &&
    typeof rawJson["csp-report"] === "object" &&
    !Array.isArray(rawJson["csp-report"])
  ) {
    const csp = rawJson["csp-report"];
    const blockedURI = asString(csp["blocked-uri"]);
    const sourceFile = asString(csp["source-file"] || csp["source_file"]);
    const directive = asString(csp["violated-directive"] || csp["effective-directive"]);
    const sample = asString(csp["script-sample"] || csp["sample"]);
    const documentURI = asString(csp["document-uri"]);

    if (documentURI.trim() && !isFirstPartySource(documentURI, allowLoopback)) {
      return reports;
    }

    if (
      !isLegacyWasmEvalCsp(directive, blockedURI, isLegacyWasmClient) &&
      !isExtensionOrNoise(sourceFile, "", blockedURI, "", sample, directive, allowLoopback)
    ) {
      reports.push({
        category: "csp",
        type: "legacy_csp_report",
        url: documentURI,
        directive: directive,
        blocked: blockedURI,
        sample: sample,
        message: `CSP Violation: ${directive || "directive"} blocked ${blockedURI}`,
        details: `Directive: ${directive}\nBlocked URI: ${blockedURI}\nDocument: ${documentURI}${sample ? `\nSample: ${sample}` : ""}`,
        severity: "amber"
      });
    }
    return reports;
  }

  // 3. Custom Telemetry (Runtime errors, WASM traps, Service Worker errors)
  if (rawJson && typeof rawJson === "object") {
    const type = asString(rawJson.type);
    const message = asString(rawJson.message || rawJson.reason || rawJson.detail);
    const filename = asString(rawJson.filename);
    const lineno = asString(rawJson.lineno, "0") || "0";
    const colno = asString(rawJson.colno, "0") || "0";
    const stack = asString(rawJson.stack);
    const url = asString(rawJson.url, "/") || "/";

    // Drop empty noise or scanner probes lacking any diagnostic details
    if (!message && !stack) return reports;

    const resolvedType = type || "unknown_error";
    const resolvedMessage = message || "Unknown error";

    if (isExtensionOrNoise(filename, resolvedMessage, url, stack, "", "", allowLoopback)) return reports;
    if (resolvedType === "unknown_error" && resolvedMessage === "Unknown error" && !stack) return reports;
    if (resolvedType === "sw_registration_failure" && (
      /rejected|not supported|security|trustedscripturl|trusted types/i.test(resolvedMessage) ||
      PERMISSION_STORAGE_NOISE_REGEX.test(resolvedMessage) ||
      TRANSIENT_NETWORK_NOISE_REGEX.test(resolvedMessage)
    )) return reports;
    if (resolvedType === "sw_install_failure" && (
      PERMISSION_STORAGE_NOISE_REGEX.test(resolvedMessage) ||
      TRANSIENT_NETWORK_NOISE_REGEX.test(resolvedMessage)
    )) return reports;
    if (resolvedType === "unhandled_rejection" && /^rejected$/i.test(resolvedMessage.trim())) return reports;
    if (resolvedType === "wasm_codegen_blocked" && isLegacyWasmClient) return reports;
    if (resolvedType === "wasm_hydration_error" && TRANSIENT_NETWORK_NOISE_REGEX.test(resolvedMessage)) return reports;

    const isExemptFirstPartyDiag =
      resolvedType === "wasm_hydration_error" ||
      resolvedType === "wasm_codegen_blocked" ||
      resolvedType === "sw_registration_failure" ||
      resolvedType === "sw_install_failure";

    if (!isExemptFirstPartyDiag) {
      const trimmedFilename = filename.trim();
      const isFirstPartyFile = isFirstPartySource(trimmedFilename, allowLoopback);
      const isWasmFile = WASM_FILENAME_REGEX.test(trimmedFilename);

      if (trimmedFilename && !isFirstPartyFile && !isWasmFile && URI_SCHEME_PREFIX_REGEX.test(trimmedFilename)) {
        return reports;
      }

      const stackOrigins = analyzeStackOrigins(stack, allowLoopback);
      if (!isFirstPartyFile && !isWasmFile && stackOrigins.hasExternal && !stackOrigins.hasFirstParty && !stackOrigins.hasWasm) {
        return reports;
      }

      // Intentionally excludes isWasmFile / stackOrigins.hasWasm: originless wasm://wasm/...
      // frames can also come from browser extensions, while first-party WASM hydration/codegen
      // diagnostics are exempt above and TinyGo -panic=trap ("RuntimeError: unreachable") does
      // not match PERMISSION_STORAGE_NOISE_REGEX or TRANSIENT_NETWORK_NOISE_REGEX.
      const hasFirstPartyOrigin = isFirstPartyFile || stackOrigins.hasFirstParty;
      if (!hasFirstPartyOrigin && (
        PERMISSION_STORAGE_NOISE_REGEX.test(resolvedMessage) ||
        TRANSIENT_NETWORK_NOISE_REGEX.test(resolvedMessage) ||
        PERMISSION_STORAGE_NOISE_REGEX.test(stack) ||
        TRANSIENT_NETWORK_NOISE_REGEX.test(stack)
      )) {
        return reports;
      }
    }

    let severity = "red";
    if (resolvedType === "unhandled_rejection") {
      severity = "yellow";
    } else if (resolvedType === "wasm_codegen_blocked") {
      severity = "gray";
    }

    const loc = filename ? `${filename}:${lineno}:${colno}` : "unknown";
    reports.push({
      category: "runtime",
      type: resolvedType,
      url: url,
      message: resolvedMessage,
      location: loc,
      details: stack ? `Location: ${loc}\n\nStack:\n${stack}` : `Location: ${loc}\nMessage: ${resolvedMessage}`,
      severity: severity
    });
  }

  return reports;
}

function sanitizeInlineCode(str, maxLen) {
  const s = asString(str)
    .replace(/[\x00-\x1f\x7f]+/g, " ")
    .replace(/`/g, "'")
    .trim();
  return truncate(s, maxLen);
}

function sanitizeCodeBlock(str, maxLen) {
  const s = asString(str)
    .replace(/\r\n?/g, "\n")
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, "")
    .replace(/```/g, "'''");
  return truncate(s, maxLen);
}

function extractClientInfo(request) {
  const ua = asString(request.headers.get("user-agent")).trim();
  const chUa = asString(request.headers.get("sec-ch-ua")).trim();
  const client = {};
  if (ua) client.userAgent = truncate(ua, 250);
  if (chUa) client.secChUa = truncate(chUa, 150);
  return client;
}

async function sendDiscordNotification(webhookUrl, report) {
  if (!webhookUrl) return;

  const color = COLOR_MAP[report.severity] || COLOR_MAP.gray;
  const icon = report.severity === "gray" ? "ℹ️" : "🚨";
  const fields = [
    { name: "Type", value: `\`${sanitizeInlineCode(report.type, 100)}\``, inline: true },
    { name: "URL / Path", value: `\`${sanitizeInlineCode(report.url || "/", 100)}\``, inline: true }
  ];

  if (report.location) {
    fields.push({ name: "Location", value: `\`${sanitizeInlineCode(report.location, 150)}\``, inline: false });
  }
  if (report.directive) {
    fields.push({ name: "Directive", value: `\`${sanitizeInlineCode(report.directive, 150)}\``, inline: true });
  }
  if (report.blocked) {
    fields.push({ name: "Blocked Resource", value: `\`${sanitizeInlineCode(report.blocked, 200)}\``, inline: false });
  }
  if (report.sample) {
    fields.push({ name: "Sample", value: `\`${sanitizeInlineCode(report.sample, 200)}\``, inline: false });
  }
  if (report.userAgent) {
    fields.push({ name: "User-Agent", value: `\`${sanitizeInlineCode(report.userAgent, 250)}\``, inline: false });
  }
  if (report.secChUa) {
    fields.push({ name: "Sec-CH-UA", value: `\`${sanitizeInlineCode(report.secChUa, 150)}\``, inline: false });
  }

  const detailContent = sanitizeCodeBlock(report.details || report.message, 1000);
  if (detailContent) {
    fields.push({
      name: "Details",
      value: `\`\`\`\n${detailContent}\n\`\`\``,
      inline: false
    });
  }

  const payload = {
    username: "DeanPrice.com Sentinel",
    allowed_mentions: { parse: [] },
    embeds: [
      {
        title: `${icon} ${sanitizeInlineCode(report.message, 248)}`,
        color: color,
        fields: fields,
        timestamp: new Date().toISOString(),
        footer: {
          text: "deanprice.com zero-cost observability"
        }
      }
    ]
  };

  try {
    const res = await fetch(webhookUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(5000)
    });
    if (!res.ok) {
      console.warn(`[report.js] Webhook dispatch returned HTTP ${res.status}: ${res.statusText}`);
    }
  } catch (err) {
    // Prevent unhandled webhook failures from crashing the worker
    console.warn("[report.js] Webhook dispatch error:", err);
  }
}

export async function onRequestPost(context) {
  const request = context.request;

  // 1. Response headers with dynamic X-Robots-Tag (satisfies crawler isolation without touching _headers)
  const responseHeaders = {
    "X-Robots-Tag": "noindex, nofollow, noarchive",
    "Cache-Control": "no-store, no-cache, must-revalidate",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
    "Access-Control-Allow-Origin": resolveCorsOrigin(request),
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Vary": "Origin"
  };

  // 2. Non-Standard Port Firewall with Localhost Exemption
  const reqUrl = new URL(request.url);
  const isLocal = isLoopbackHost(reqUrl.hostname);
  if (!isLocal && reqUrl.port && reqUrl.port !== "80" && reqUrl.port !== "443") {
    return new Response(null, { status: 204, headers: responseHeaders });
  }

  // 3. Content-Length header check (fast fail before reading body)
  const contentLength = request.headers.get("content-length");
  if (contentLength && parseInt(contentLength, 10) > MAX_PAYLOAD_BYTES) {
    return new Response("Payload Too Large", {
      status: 413,
      headers: responseHeaders
    });
  }

  // 4. Drop automated scraper spam if detected by Cloudflare bot management or HeadlessChrome headers.
  // Note: request.cf.botManagement.score is only populated on Cloudflare Enterprise plans (no-op on
  // Free/Pro/Business); enforce edge rate limiting via a Cloudflare Dashboard WAF Rate Limiting rule on /api/report.
  const botScore = request.cf?.botManagement?.score;
  if ((typeof botScore === "number" && botScore < 30) || isHeadlessClient(request)) {
    return new Response(null, { status: 204, headers: responseHeaders });
  }

  // 4.5. Drop cross-origin custom telemetry from foreign browser origins (blocks distributed
  // third-party sendBeacon floods that bypass per-IP WAF rate limits; absent Origin passes through).
  const expectedReportType = getBrowserReportType(request);
  if (!expectedReportType) {
    const originHeader = asString(request.headers.get("origin")).trim();
    if (originHeader && (originHeader.toLowerCase() === "null" || !isAllowedTelemetryOrigin(originHeader, isLocal))) {
      return new Response(null, { status: 204, headers: responseHeaders });
    }
  }

  // 5. Bounded stream read (guards against missing/spoofed Content-Length or chunked abuse)
  let rawBody = "";
  try {
    const bodyResult = await readBoundedBody(request, MAX_PAYLOAD_BYTES);
    if (bodyResult.tooLarge) {
      return new Response("Payload Too Large", {
        status: 413,
        headers: responseHeaders
      });
    }
    rawBody = bodyResult.text;
  } catch (_) {
    return new Response(null, { status: 204, headers: responseHeaders });
  }

  if (!rawBody || !rawBody.trim()) {
    return new Response(null, { status: 204, headers: responseHeaders });
  }

  let parsed = null;
  try {
    parsed = JSON.parse(rawBody);
  } catch (_) {
    // Non-JSON or malformed payload; ignore safely
    return new Response(null, { status: 204, headers: responseHeaders });
  }

  const clientInfo = extractClientInfo(request);
  clientInfo.isLocal = isLocal;
  clientInfo.expectedReportType = expectedReportType;
  const reports = normalizeReports(parsed, clientInfo);
  const webhookUrl = context.env?.DISCORD_WEBHOOK_URL || context.env?.ALERT_WEBHOOK_URL;

  for (const report of reports) {
    if (clientInfo.userAgent) report.userAgent = clientInfo.userAgent;
    if (clientInfo.secChUa) report.secChUa = clientInfo.secChUa;

    // Stream structured JSON to Cloudflare Real-Time Tail Logs
    console.error(`[telemetry] ${JSON.stringify(report)}`);

    // Asynchronously dispatch Discord alert if configured, not duplicate, and within isolate rate limit
    if (webhookUrl && context.waitUntil && !isDuplicateReport(report) && !isWebhookRateLimited()) {
      context.waitUntil(sendDiscordNotification(webhookUrl, report));
    }
  }

  return new Response(null, {
    status: 204,
    headers: responseHeaders
  });
}

export async function onRequestOptions(context) {
  return new Response(null, {
    status: 204,
    headers: {
      "Access-Control-Allow-Origin": resolveCorsOrigin(context.request),
      "Access-Control-Allow-Methods": "POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
      "Access-Control-Max-Age": "86400",
      "Vary": "Origin",
      "X-Robots-Tag": "noindex, nofollow, noarchive",
      "Cache-Control": "no-store, no-cache, must-revalidate",
      "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload"
    }
  });
}

export async function onRequest() {
  return new Response("Method Not Allowed", {
    status: 405,
    headers: {
      "Allow": "POST, OPTIONS",
      "Content-Type": "text/plain; charset=utf-8",
      "X-Robots-Tag": "noindex, nofollow, noarchive",
      "Cache-Control": "no-store, no-cache, must-revalidate",
      "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload"
    }
  });
}
