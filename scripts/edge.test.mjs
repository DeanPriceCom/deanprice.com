import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

import {
  onRequest as onReportFallback,
  onRequestPost,
  onRequestOptions,
  _resetStateForTesting,
} from "../functions/api/report.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");

function makeContext(request, env = { DISCORD_WEBHOOK_URL: "https://discord.example/webhook" }) {
  const pending = [];
  return {
    request,
    env,
    waitUntil(p) {
      pending.push(p);
    },
    async flush() {
      await Promise.all(pending);
    },
  };
}

async function withMockedReportEnv(fn) {
  const origFetch = globalThis.fetch;
  const origError = console.error;
  const origWarn = console.warn;
  const webhookCalls = [];

  console.error = () => {};
  console.warn = () => {};
  globalThis.fetch = async (url, init) => {
    webhookCalls.push({ url, init });
    return new Response(null, { status: 204 });
  };
  _resetStateForTesting();

  try {
    await fn(webhookCalls);
  } finally {
    globalThis.fetch = origFetch;
    console.error = origError;
    console.warn = origWarn;
    _resetStateForTesting();
  }
}

describe("functions/api/report.js", () => {
  it("returns 413 and aborts early for oversized streaming body without Content-Length", async () => {
    await withMockedReportEnv(async () => {
      const chunk = new Uint8Array(4096).fill(65);
      let sent = 0;
      const stream = new ReadableStream({
        pull(controller) {
          if (sent < 4) {
            sent++;
            controller.enqueue(chunk);
          } else {
            controller.close();
          }
        },
      });
      const req = new Request("https://www.deanprice.com/api/report", {
        method: "POST",
        body: stream,
        duplex: "half",
      });
      const res = await onRequestPost(makeContext(req));
      assert.equal(res.status, 413, "Expected 413 for >10KB stream without Content-Length");
      assert.ok(sent <= 3, "Expected stream reader to abort early as soon as 10KB was exceeded");
    });
  });

  it("coerces non-string JSON schema fields without throwing TypeError", async () => {
    await withMockedReportEnv(async (webhookCalls) => {
      const payloads = [
        { type: "unhandled_rejection", message: 12345 },
        { type: "uncaught_error", message: { nested: "obj" }, stack: [1, 2, 3], filename: 999 },
        { "csp-report": { "blocked-uri": 123, "violated-directive": true, "source-file": "https://www.deanprice.com/index.html" } },
      ];
      for (const p of payloads) {
        const req = new Request("https://www.deanprice.com/api/report", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(p),
        });
        const ctx = makeContext(req);
        const res = await onRequestPost(ctx);
        await ctx.flush();
        assert.equal(res.status, 204);
      }
      assert.equal(webhookCalls.length, 3, "Expected coerced non-string reports to dispatch cleanly");
    });
  });

  it("caps W3C Reporting API batch arrays at MAX_BATCH_REPORTS (5)", async () => {
    await withMockedReportEnv(async (webhookCalls) => {
      const batch = Array.from({ length: 20 }, (_, i) => ({
        type: "csp-violation",
        body: {
          documentURL: "https://www.deanprice.com/",
          effectiveDirective: "script-src",
          blockedURL: `https://evil.example/script-${i}.js`,
          sourceFile: "https://www.deanprice.com/index.html",
        },
      }));
      const req = new Request("https://www.deanprice.com/api/report", {
        method: "POST",
        headers: { "Content-Type": "application/reports+json" },
        body: JSON.stringify(batch),
      });
      const ctx = makeContext(req);
      const res = await onRequestPost(ctx);
      await ctx.flush();
      assert.equal(res.status, 204);
      assert.equal(webhookCalls.length, 5, "Expected batch array to be capped at 5 webhook notifications");
    });
  });

  it("enforces per-isolate global webhook rate limit (5 per window)", async () => {
    await withMockedReportEnv(async (webhookCalls) => {
      for (let i = 0; i < 8; i++) {
        const req = new Request("https://www.deanprice.com/api/report", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ type: "runtime_err", message: `Unique failure ${i}` }),
        });
        const ctx = makeContext(req);
        const res = await onRequestPost(ctx);
        await ctx.flush();
        assert.equal(res.status, 204);
      }
      assert.equal(webhookCalls.length, 5, "Expected per-isolate rate limiter to cap unique webhooks at 5");
    });
  });

  it("suppresses duplicate reports within cooldown window", async () => {
    await withMockedReportEnv(async (webhookCalls) => {
      for (let i = 0; i < 3; i++) {
        const req = new Request("https://www.deanprice.com/api/report", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ type: "wasm_trap", message: "Identical trap" }),
        });
        const ctx = makeContext(req);
        await onRequestPost(ctx);
        await ctx.flush();
      }
      assert.equal(webhookCalls.length, 1, "Expected duplicate reports to only trigger 1 webhook");
    });
  });

  it("strictly validates CORS origins (HTTPS-only prod, unstripped single-label .pages.dev, loopback allowed)", async () => {
    const allowedOrigins = [
      "https://www.deanprice.com",
      "https://deanprice.com",
      "https://deanprice.uk",
      "https://www.deanprice.tr",
      "https://deanprice.ie",
      "https://deanprice-com.pages.dev",
      "https://preview.deanprice-com.pages.dev",
      "http://localhost:8080",
      "http://127.0.0.1:8080",
      "http://[::1]:8080",
    ];
    for (const origin of allowedOrigins) {
      const req = new Request("https://www.deanprice.com/api/report", {
        method: "OPTIONS",
        headers: { Origin: origin },
      });
      const res = await onRequestOptions({ request: req });
      assert.equal(
        res.headers.get("Access-Control-Allow-Origin"),
        origin,
        `Expected allowed origin ${origin}`
      );
    }

    const rejectedOrigins = [
      "https://other-tenant.pages.dev",
      "https://evil-scraper.com",
      "https://sub.deanprice.com",
      "https://www.preview.deanprice-com.pages.dev",
      "https://a.b.deanprice-com.pages.dev",
      "https://.deanprice-com.pages.dev",
      "http://www.deanprice.com",
      "http://preview.deanprice-com.pages.dev",
      "https://www.deanprice.com:2096",
      "https://www.deanprice.com/path",
      "https://user@www.deanprice.com",
      "/evil",
    ];
    for (const origin of rejectedOrigins) {
      const req = new Request("https://www.deanprice.com/api/report", {
        method: "OPTIONS",
        headers: { Origin: origin },
      });
      const res = await onRequestOptions({ request: req });
      assert.equal(
        res.headers.get("Access-Control-Allow-Origin"),
        "https://www.deanprice.com",
        `Expected rejected origin ${origin} to fall back to canonical origin`
      );
    }
  });

  it("exempts IPv6 localhost non-standard port while dropping non-local non-standard ports", async () => {
    await withMockedReportEnv(async (webhookCalls) => {
      const ipv6LocalReq = new Request("http://[::1]:8080/api/report", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ type: "runtime_err", message: "IPv6 local test" }),
      });
      const ctxLocal = makeContext(ipv6LocalReq);
      assert.equal((await onRequestPost(ctxLocal)).status, 204);
      await ctxLocal.flush();
      assert.equal(webhookCalls.length, 1, "Expected http://[::1]:8080/api/report to dispatch");

      const nonLocalPortReq = new Request("https://www.deanprice.com:2096/api/report", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ type: "runtime_err", message: "Non-standard port probe" }),
      });
      const ctxPort = makeContext(nonLocalPortReq);
      assert.equal((await onRequestPost(ctxPort)).status, 204);
      await ctxPort.flush();
      assert.equal(webhookCalls.length, 1, "Expected non-local :2096 request to be dropped");
    });
  });

  it("drops protocol-relative Trusted Types reports and hardens Discord embeds & mentions", async () => {
    await withMockedReportEnv(async (webhookCalls) => {
      const ttProtocolRel = {
        "csp-report": {
          "blocked-uri": "trusted-types-sink",
          "violated-directive": "require-trusted-types-for",
          "source-file": "//evil.com/injected.js",
          "document-uri": "https://www.deanprice.com/",
        },
      };
      const ctxDrop = makeContext(
        new Request("https://www.deanprice.com/api/report", {
          method: "POST",
          headers: { "Content-Type": "application/csp-report" },
          body: JSON.stringify(ttProtocolRel),
        })
      );
      await onRequestPost(ctxDrop);
      await ctxDrop.flush();
      assert.equal(webhookCalls.length, 0, "Expected protocol-relative //evil.com Trusted Types report to be dropped");

      const hostileMessage = `Alert @everyone\n\r\x07 \`title\` ${"A".repeat(320)}`;
      const breakoutStack = "frame1\r\n``\x00`break1\r``\r`break2\n```break3```";
      const ctxSanitize = makeContext(
        new Request("https://www.deanprice.com/api/report", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            type: "err`inject\nline2",
            message: hostileMessage,
            stack: breakoutStack,
            url: "/path`test",
          }),
        })
      );
      await onRequestPost(ctxSanitize);
      await ctxSanitize.flush();
      assert.equal(webhookCalls.length, 1, "Expected sanitized report to dispatch");

      const body = JSON.parse(webhookCalls[0].init.body);
      assert.deepEqual(body.allowed_mentions, { parse: [] }, "Expected allowed_mentions.parse to be empty");

      const embed = body.embeds[0];
      assert.ok(embed.title.length <= 256, `Expected embed title <= 256 code units, got ${embed.title.length}`);
      assert.ok(!/[\x00-\x1f\x7f`]/.test(embed.title), "Expected embed title to strip control chars, newlines, and backticks");

      const typeField = embed.fields.find((f) => f.name === "Type").value;
      const detailsField = embed.fields.find((f) => f.name === "Details").value;
      assert.equal(typeField, "`err'inject line2`");
      const innerDetails = detailsField.slice(4, -4);
      assert.ok(!innerDetails.includes("```"), "Expected control-char + triple-backtick breakouts to be neutralized");
      assert.ok(!innerDetails.includes("\x00"), "Expected NUL bytes stripped from Details code block");
      assert.ok(!innerDetails.includes("\r"), "Expected bare CR normalized out of Details code block");
    });
  });

  it("uses gray severity and records User-Agent / Sec-CH-UA on wasm_codegen_blocked and modern CSP reports", async () => {
    await withMockedReportEnv(async (webhookCalls) => {
      const codegenReq = new Request("https://www.deanprice.com/api/report", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "User-Agent": "Mozilla/5.0 Chrome/131.0.0.0 `Mobile`",
          "Sec-CH-UA": '"Chromium";v="131"',
        },
        body: JSON.stringify({
          type: "wasm_codegen_blocked",
          message: "WebAssembly.compileStreaming(): Wasm code generation disallowed by embedder",
          url: "/",
        }),
      });
      const ctxCodegen = makeContext(codegenReq);
      assert.equal((await onRequestPost(ctxCodegen)).status, 204);
      await ctxCodegen.flush();
      assert.equal(webhookCalls.length, 1);

      const codegenEmbed = JSON.parse(webhookCalls[0].init.body).embeds[0];
      assert.equal(codegenEmbed.color, 7041664);
      assert.ok(codegenEmbed.title.startsWith("ℹ️ "));
      assert.equal(
        codegenEmbed.fields.find((f) => f.name === "User-Agent").value,
        "`Mozilla/5.0 Chrome/131.0.0.0 'Mobile'`"
      );
      assert.equal(
        codegenEmbed.fields.find((f) => f.name === "Sec-CH-UA").value,
        '`"Chromium";v="131"`'
      );

      const cspReq = new Request("https://www.deanprice.com/api/report", {
        method: "POST",
        headers: {
          "Content-Type": "application/csp-report",
          "User-Agent": "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/131.0.6778.100 Mobile Safari/537.36",
        },
        body: JSON.stringify({
          "csp-report": {
            "document-uri": "https://www.deanprice.com/",
            "violated-directive": "script-src",
            "blocked-uri": "eval",
          },
        }),
      });
      const ctxCsp = makeContext(cspReq);
      assert.equal((await onRequestPost(ctxCsp)).status, 204);
      await ctxCsp.flush();
      assert.equal(webhookCalls.length, 2);

      const cspEmbed = JSON.parse(webhookCalls[1].init.body).embeds[0];
      assert.equal(
        cspEmbed.fields.find((f) => f.name === "User-Agent").value,
        "`Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/131.0.6778.100 Mobile Safari/537.36`"
      );
      assert.equal(cspEmbed.fields.find((f) => f.name === "Sec-CH-UA"), undefined);
    });
  });

  it("drops HeadlessChrome telemetry while preserving genuine browser SW 403 alerts", async () => {
    await withMockedReportEnv(async (webhookCalls) => {
      const spoofedHeadlessReq = new Request("https://www.deanprice.ie/api/report", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/102.0.0.0 Safari/537.36",
          "Sec-CH-UA": '"Not=A?Brand";v="99", "HeadlessChrome";v="151", "Chromium";v="151"',
        },
        body: JSON.stringify({
          type: "sw_registration_failure",
          message: "Failed to register a ServiceWorker: A bad HTTP response code (403) was received when fetching the script.",
          url: "/",
        }),
      });
      const ctxSpoofed = makeContext(spoofedHeadlessReq);
      assert.equal((await onRequestPost(ctxSpoofed)).status, 204);
      await ctxSpoofed.flush();
      assert.equal(webhookCalls.length, 0);

      const uaHeadlessReq = new Request("https://www.deanprice.com/api/report", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36",
        },
        body: JSON.stringify({ type: "runtime_err", message: "Headless noise" }),
      });
      const ctxUa = makeContext(uaHeadlessReq);
      assert.equal((await onRequestPost(ctxUa)).status, 204);
      await ctxUa.flush();
      assert.equal(webhookCalls.length, 0);

      const genuine403Req = new Request("https://www.deanprice.ie/api/report", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
          "Sec-CH-UA": '"Google Chrome";v="131", "Chromium";v="131"',
        },
        body: JSON.stringify({
          type: "sw_registration_failure",
          message: "Failed to register a ServiceWorker: A bad HTTP response code (403) was received when fetching the script.",
          url: "/",
        }),
      });
      const ctxGenuine = makeContext(genuine403Req);
      assert.equal((await onRequestPost(ctxGenuine)).status, 204);
      await ctxGenuine.flush();
      assert.equal(webhookCalls.length, 1);
    });
  });

  it("suppresses expected WASM/eval noise on pre-'wasm-unsafe-eval' engines while alerting on real CSP injections", async () => {
    await withMockedReportEnv(async (webhookCalls) => {
      const legacyCases = [
        {
          label: "Android 11 Chrome 91 wasm_codegen_blocked",
          contentType: "application/json",
          ua: "Mozilla/5.0 (Linux; Android 11; V2055A) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.101 Mobile Safari/537.36",
          body: { type: "wasm_codegen_blocked", message: "WebAssembly.compileStreaming(): Wasm code generation disallowed by embedder", url: "/" },
        },
        {
          label: "Android 11 Chrome 91 legacy CSP eval",
          contentType: "application/csp-report",
          ua: "Mozilla/5.0 (Linux; Android 11; V2055A) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.101 Mobile Safari/537.36",
          body: { "csp-report": { "document-uri": "https://www.deanprice.com/", "violated-directive": "script-src", "blocked-uri": "eval" } },
        },
        {
          label: "Firefox 101 legacy CSP eval",
          contentType: "application/csp-report",
          ua: "Mozilla/5.0 (X11; Linux x86_64; rv:101.0) Gecko/20100101 Firefox/101.0",
          body: { "csp-report": { "document-uri": "https://www.deanprice.com/", "violated-directive": "script-src 'self' 'wasm-unsafe-eval'", "blocked-uri": "eval" } },
        },
        {
          label: "macOS Safari 15.5 legacy CSP eval",
          contentType: "application/csp-report",
          ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.5 Safari/605.1.15",
          body: { "csp-report": { "document-uri": "https://www.deanprice.com/", "violated-directive": "script-src", "blocked-uri": "eval" } },
        },
        {
          label: "iOS 15.6 CriOS wasm_codegen_blocked",
          contentType: "application/json",
          ua: "Mozilla/5.0 (iPhone; CPU iPhone OS 15_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/105.0.5195.100 Mobile/15E148 Safari/604.1",
          body: { type: "wasm_codegen_blocked", message: "Wasm code generation disallowed by embedder", url: "/" },
        },
        {
          label: "Chrome 96 W3C CSP eval",
          contentType: "application/reports+json",
          ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/96.0.4664.45 Safari/537.36",
          body: [{ type: "csp-violation", body: { documentURL: "https://www.deanprice.com/", effectiveDirective: "script-src", blockedURL: "eval" } }],
        },
      ];

      for (const tc of legacyCases) {
        const ctx = makeContext(
          new Request("https://www.deanprice.com/api/report", {
            method: "POST",
            headers: { "Content-Type": tc.contentType, "User-Agent": tc.ua },
            body: JSON.stringify(tc.body),
          })
        );
        assert.equal((await onRequestPost(ctx)).status, 204);
        await ctx.flush();
        assert.equal(webhookCalls.length, 0, `Expected suppression for ${tc.label}`);
      }

      const ctxReal = makeContext(
        new Request("https://www.deanprice.com/api/report", {
          method: "POST",
          headers: {
            "Content-Type": "application/csp-report",
            "User-Agent": "Mozilla/5.0 (Linux; Android 11; V2055A) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.101 Mobile Safari/537.36",
          },
          body: JSON.stringify({
            "csp-report": {
              "document-uri": "https://www.deanprice.com/",
              "violated-directive": "script-src",
              "blocked-uri": "https://evil.example/inject.js",
            },
          }),
        })
      );
      assert.equal((await onRequestPost(ctxReal)).status, 204);
      await ctxReal.flush();
      assert.equal(webhookCalls.length, 1);
    });
  });

  it("scopes permission/storage/network filtering to preserve first-party failures while resisting stack spoofing", async () => {
    const shouldDispatch = [
      {
        label: "first-party uncaught SecurityError",
        body: { type: "uncaught_error", message: "SecurityError: blocked", filename: "https://www.deanprice.com/wasm_exec.js" },
      },
      {
        label: "first-party uncaught Failed to fetch",
        body: { type: "uncaught_error", message: "TypeError: Failed to fetch", filename: "https://www.deanprice.com/wasm_exec.js" },
      },
      {
        label: "first-party V8 unhandled_rejection SecurityError",
        body: {
          type: "unhandled_rejection",
          reason: "SecurityError: blocked",
          stack: "SecurityError: blocked\n    at initWasm (https://www.deanprice.com/:850:5)",
        },
      },
      {
        label: "first-party Gecko/Safari unhandled_rejection SecurityError",
        body: {
          type: "unhandled_rejection",
          reason: "SecurityError: blocked",
          stack: "initWasm@https://www.deanprice.com/:850:5",
        },
      },
      {
        label: "first-party Safari global code unhandled_rejection SecurityError",
        body: {
          type: "unhandled_rejection",
          reason: "SecurityError: blocked",
          stack: "global code@https://www.deanprice.com/:850:5",
        },
      },
      {
        label: "first-party V8 anonymous async unhandled_rejection SecurityError",
        body: {
          type: "unhandled_rejection",
          reason: "SecurityError: blocked",
          stack: "SecurityError: blocked\n    at async https://www.deanprice.com/:850:5",
        },
      },
      {
        label: "wasm_hydration_error SecurityError",
        body: { type: "wasm_hydration_error", message: "SecurityError: wasm trapped" },
      },
      {
        label: "sw_install_failure HTTP 404",
        body: { type: "sw_install_failure", detail: "Failed to precache /main.wasm: HTTP 404", url: "/sw.js" },
      },
    ];

    for (const tc of shouldDispatch) {
      await withMockedReportEnv(async (webhookCalls) => {
        const ctx = makeContext(
          new Request("https://www.deanprice.com/api/report", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(tc.body),
          })
        );
        assert.equal((await onRequestPost(ctx)).status, 204);
        await ctx.flush();
        assert.equal(webhookCalls.length, 1, `Expected dispatch for ${tc.label}`);
      });
    }

    const shouldSuppress = [
      {
        label: "sw_registration_failure SecurityError",
        body: { type: "sw_registration_failure", message: "SecurityError: The operation is insecure." },
      },
      {
        label: "sw_registration_failure QuotaExceededError",
        body: { type: "sw_registration_failure", message: "QuotaExceededError: storage full" },
      },
      {
        label: "sw_install_failure raw Failed to fetch",
        body: { type: "sw_install_failure", detail: "Failed to fetch", url: "/sw.js" },
      },
      {
        label: "sw_install_failure QuotaExceededError",
        body: { type: "sw_install_failure", detail: "QuotaExceededError: quota exceeded", url: "/sw.js" },
      },
      {
        label: "sw_install_failure SecurityError",
        body: { type: "sw_install_failure", detail: "SecurityError: The operation is insecure.", url: "/sw.js" },
      },
      {
        label: "anonymous unknown_error Failed to fetch",
        body: { message: "Failed to fetch" },
      },
      {
        label: "anonymous unhandled_rejection Failed to fetch",
        body: { type: "unhandled_rejection", reason: "Failed to fetch" },
      },
      {
        label: "anonymous unhandled_rejection storage denied",
        body: { type: "unhandled_rejection", reason: "access to storage is not allowed" },
      },
      {
        label: "V8 header-line spoofed stack",
        body: {
          type: "unhandled_rejection",
          reason: "Failed to fetch",
          stack: "TypeError: Failed to fetch https://www.deanprice.com/\n    at https://evil.com/x.js:1:1",
        },
      },
      {
        label: "query-string spoofed stack",
        body: {
          type: "unhandled_rejection",
          reason: "Failed to fetch",
          stack: "TypeError: Failed to fetch\n    at fn (https://evil.com/?next=https://www.deanprice.com/:1:1)",
        },
      },
      {
        label: "userinfo spoofed stack",
        body: {
          type: "unhandled_rejection",
          reason: "Failed to fetch",
          stack: "TypeError: Failed to fetch\n    at https://evil@www.deanprice.com/app.js:1:1",
        },
      },
      {
        label: "non-default port spoofed stack",
        body: {
          type: "unhandled_rejection",
          reason: "Failed to fetch",
          stack: "TypeError: Failed to fetch\n    at https://www.deanprice.com:8443/app.js:1:1",
        },
      },
      {
        label: "multi-label pages.dev spoofed stack",
        body: {
          type: "unhandled_rejection",
          reason: "Failed to fetch",
          stack: "TypeError: Failed to fetch\n    at https://www.preview.deanprice-com.pages.dev/app.js:1:1",
        },
      },
      {
        label: "nested-paren spoofed stack",
        body: {
          type: "unhandled_rejection",
          reason: "Failed to fetch",
          stack: "TypeError: Failed to fetch\n    at fn (https://evil.com/?a=(https://www.deanprice.com/:1:1))",
        },
      },
      {
        label: "error-message @ spoofed stack",
        body: {
          type: "unhandled_rejection",
          reason: "Failed to fetch",
          stack: "Error: user@https://www.deanprice.com/:1:1\n    at https://evil.com/x.js:1:1",
        },
      },
      {
        label: "authority-port without path spoofed stack",
        body: {
          type: "unhandled_rejection",
          reason: "Failed to fetch",
          stack: "TypeError: Failed to fetch\n    at https://www.deanprice.com:8443",
        },
      },
      {
        label: "wasm_hydration_error transient Failed to fetch",
        body: {
          type: "wasm_hydration_error",
          message: "TypeError: Failed to fetch",
        },
      },
    ];

    for (const tc of shouldSuppress) {
      await withMockedReportEnv(async (webhookCalls) => {
        const ctx = makeContext(
          new Request("https://www.deanprice.com/api/report", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(tc.body),
          })
        );
        assert.equal((await onRequestPost(ctx)).status, 204);
        await ctx.flush();
        assert.equal(webhookCalls.length, 0, `Expected suppression for ${tc.label}`);
      });
    }
  });

  it("suppresses in-app browser, WebView bridge, external-script, and prod-loopback noise while preserving first-party & WASM failures", async () => {
    const fbIabHeaders = {
      "Content-Type": "application/json",
      "User-Agent": "Mozilla/5.0 (Linux; Android 16; SM-S908E Build/BP2A.250605.031.A3) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/159.0.8154.104 Mobile Safari/537.36 [FB_IAB/FB4A;FBAV/591.1.0.61.56;IABMV/1;] FBNV/500",
      "Sec-CH-UA": '"Android WebView";v="159", "Not/A)Brand";v="8", "Chromium";v="159"',
    };

    const suppressCases = [
      {
        label: "Facebook Android IAB iabjs:// postMessage bridge teardown",
        headers: fbIabHeaders,
        body: {
          type: "uncaught_error",
          message: "Uncaught Error: Error invoking postMessage: Java object is gone",
          filename: "iabjs://navigation_performance_logger_android",
          lineno: 1,
          colno: 11722,
          stack: "Error: Error invoking postMessage: Java object is gone\n    at sendDataToNative (iabjs://navigation_performance_logger_android:1:11722)\n    at sendJsBlockingTimeMessage (iabjs://navigation_performance_logger_android:1:16303)\n    at iabjs://navigation_performance_logger_android:1:20760",
          url: "/",
        },
      },
      {
        label: "Android WebView Java bridge teardown without sourceURL",
        headers: fbIabHeaders,
        body: {
          type: "uncaught_error",
          message: "Uncaught Error: Error invoking postMessage: Java object is gone",
          filename: "https://www.deanprice.com/",
          lineno: 1,
          colno: 120,
          url: "/",
        },
      },
      {
        label: "iOS WKWebView user-script uncaught_error",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "uncaught_error",
          message: "TypeError: undefined is not an object",
          filename: "user-script:1",
          lineno: 1,
          colno: 42,
          stack: "sendMetric@user-script:1:42",
          url: "/",
        },
      },
      {
        label: "iOS webkit-masked-url unhandled_rejection",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "TypeError: null is not an object",
          stack: "@webkit-masked-url://hidden/:1:15",
          url: "/",
        },
      },
      {
        label: "unknown in-app browser scheme filename",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "uncaught_error",
          message: "ReferenceError: bridge is not defined",
          filename: "snapjs://perf_logger",
          lineno: 1,
          colno: 88,
          stack: "ReferenceError: bridge is not defined\n    at report (snapjs://perf_logger:1:88)",
          url: "/",
        },
      },
      {
        label: "third-party injected HTTPS script uncaught_error",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "uncaught_error",
          message: "TypeError: Cannot read properties of null",
          filename: "https://gc.kis.v2.scr.kaspersky-labs.com/injected.js",
          lineno: 1,
          colno: 400,
          url: "/",
        },
      },
      {
        label: "external wrapper filename dropped unconditionally",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "uncaught_error",
          message: "TypeError: bad state",
          filename: "https://proxy.example/wrap.js",
          stack: "TypeError: bad state\n    at wrap (https://proxy.example/wrap.js:1:10)\n    at initWasm (https://www.deanprice.com/wasm_exec.js:410:12)",
          url: "/",
        },
      },
      {
        label: "protocol-relative filename",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "uncaught_error",
          message: "TypeError: bad read",
          filename: "//evil.example/x.js",
          url: "/",
        },
      },
      {
        label: "invalid wasm://fake filename",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "uncaught_error",
          message: "RuntimeError: fake",
          filename: "wasm://fake",
          url: "/",
        },
      },
      {
        label: "V8 third-party-only unhandled_rejection stack",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "TypeError: Cannot read properties of undefined",
          stack: "TypeError: Cannot read properties of undefined\n    at track (https://third-party.example/inject.js:1:250)",
          url: "/",
        },
      },
      {
        label: "Firefox callback third-party-only unhandled_rejection stack",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "TypeError: callback failure",
          stack: "track/<@https://third-party.example/inject.js:1:42",
          url: "/",
        },
      },
      {
        label: "Safari async third-party-only unhandled_rejection stack",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "TypeError: async metric failure",
          stack: "async sendMetric@https://third-party.example/inject.js:1:42",
          url: "/",
        },
      },
      {
        label: "framed scoped-CDN URL containing @",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "TypeError: scoped pkg failure",
          stack: "fn@https://unpkg.com/@scope/pkg/inject.js:1:10",
          url: "/",
        },
      },
      {
        label: "bare scoped-CDN URL containing @",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "TypeError: bare scoped pkg failure",
          stack: "https://unpkg.com/@scope/pkg/inject.js:1:10",
          url: "/",
        },
      },
      {
        label: "V8 non-parenthesized trailing ) cannot strip leading char to spoof first-party",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "TypeError: Failed to fetch",
          stack: "TypeError: Failed to fetch\n    at ahttps://www.deanprice.com/:1:1)",
          url: "/",
        },
      },
      {
        label: "V8 anonymous nested-paren space spoof",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "TypeError: Failed to fetch",
          stack: "TypeError: Failed to fetch\n    at (https://evil.com/?a= (https://www.deanprice.com/:1:1))",
          url: "/",
        },
      },
      {
        label: "V8 named nested-paren space spoof",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "TypeError: Failed to fetch",
          stack: "TypeError: Failed to fetch\n    at fn (https://evil.com/?a= (https://www.deanprice.com/:1:1))",
          url: "/",
        },
      },
      {
        label: "V8 parenthesized function name (fn) external stack",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "TypeError: x",
          stack: "TypeError: x\n    at (fn) (https://third-party.example/x.js:1:1)",
          url: "/",
        },
      },
      {
        label: "Firefox setTimeout handler* external stack",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "TypeError: x",
          stack: "setTimeout handler*track@https://third-party.example/x.js:1:1",
          url: "/",
        },
      },
      {
        label: "Firefox setTimeout handler* spoofed Error: user@ stack",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "Failed to fetch",
          stack: "setTimeout handler*Error: user@https://www.deanprice.com/:1:1",
          url: "/",
        },
      },
      {
        label: "single-word Gecko colon prefix Error:user@ spoofed stack",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "Failed to fetch",
          stack: "Error:user@https://www.deanprice.com/:1:1",
          url: "/",
        },
      },
      {
        label: "production loopback runtime filename",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "uncaught_error",
          message: "TypeError: local agent error",
          filename: "http://127.0.0.1:49152/agent.js",
          url: "/",
        },
      },
      {
        label: "production loopback runtime stack",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "TypeError: local agent rejection",
          stack: "TypeError: local agent rejection\n    at agent (http://127.0.0.1:49152/agent.js:1:5)",
          url: "/",
        },
      },
      {
        label: "production loopback Trusted Types source-file",
        headers: { "Content-Type": "application/csp-report" },
        body: {
          "csp-report": {
            "document-uri": "https://www.deanprice.com/",
            "violated-directive": "require-trusted-types-for",
            "blocked-uri": "trusted-types-sink",
            "source-file": "http://127.0.0.1:49152/agent.js",
          },
        },
      },
      {
        label: "iabjs:// W3C CSP report",
        headers: { "Content-Type": "application/reports+json" },
        body: [{
          type: "csp-violation",
          body: {
            documentURL: "https://www.deanprice.com/",
            effectiveDirective: "connect-src",
            blockedURL: "https://connect.facebook.net/ping",
            sourceFile: "iabjs://navigation_performance_logger_android",
            lineNumber: 1,
            columnNumber: 500,
          },
        }],
      },
      {
        label: "CSP3 bare iabjs blockedURL",
        headers: { "Content-Type": "application/reports+json" },
        body: [{
          type: "csp-violation",
          body: {
            documentURL: "https://www.deanprice.com/",
            effectiveDirective: "script-src",
            blockedURL: "iabjs",
          },
        }],
      },
      {
        label: "CSP3 bare user-script blockedURL",
        headers: { "Content-Type": "application/reports+json" },
        body: [{
          type: "csp-violation",
          body: {
            documentURL: "https://www.deanprice.com/",
            effectiveDirective: "script-src",
            blockedURL: "user-script",
          },
        }],
      },
      {
        label: "CSP3 bare webkit-masked-url blockedURL",
        headers: { "Content-Type": "application/reports+json" },
        body: [{
          type: "csp-violation",
          body: {
            documentURL: "https://www.deanprice.com/",
            effectiveDirective: "script-src",
            blockedURL: "webkit-masked-url",
          },
        }],
      },
      {
        label: "CSP3 bare chrome-extension blockedURL",
        headers: { "Content-Type": "application/reports+json" },
        body: [{
          type: "csp-violation",
          body: {
            documentURL: "https://www.deanprice.com/",
            effectiveDirective: "script-src",
            blockedURL: "chrome-extension",
          },
        }],
      },
      {
        label: "CSP3 bare chrome blockedURL",
        headers: { "Content-Type": "application/reports+json" },
        body: [{
          type: "csp-violation",
          body: {
            documentURL: "https://www.deanprice.com/",
            effectiveDirective: "script-src",
            blockedURL: "chrome",
          },
        }],
      },
      {
        label: "CSP3 bare resource blockedURL",
        headers: { "Content-Type": "application/reports+json" },
        body: [{
          type: "csp-violation",
          body: {
            documentURL: "https://www.deanprice.com/",
            effectiveDirective: "script-src",
            blockedURL: "resource",
          },
        }],
      },
      {
        label: "CSP3 bare edge blockedURL",
        headers: { "Content-Type": "application/reports+json" },
        body: [{
          type: "csp-violation",
          body: {
            documentURL: "https://www.deanprice.com/",
            effectiveDirective: "script-src",
            blockedURL: "edge",
          },
        }],
      },
      {
        label: "CSP3 bare extension blockedURL",
        headers: { "Content-Type": "application/reports+json" },
        body: [{
          type: "csp-violation",
          body: {
            documentURL: "https://www.deanprice.com/",
            effectiveDirective: "script-src",
            blockedURL: "extension",
          },
        }],
      },
      {
        label: "CSP2 colon-only chrome: blocked-uri",
        headers: { "Content-Type": "application/csp-report" },
        body: {
          "csp-report": {
            "document-uri": "https://www.deanprice.com/",
            "violated-directive": "script-src",
            "blocked-uri": "chrome:",
          },
        },
      },
      {
        label: "CSP2 colon-only chrome-extension: blocked-uri",
        headers: { "Content-Type": "application/csp-report" },
        body: {
          "csp-report": {
            "document-uri": "https://www.deanprice.com/",
            "violated-directive": "script-src",
            "blocked-uri": "chrome-extension:",
          },
        },
      },
      {
        label: "CSP moz-extension:// sourceFile",
        headers: { "Content-Type": "application/reports+json" },
        body: [{
          type: "csp-violation",
          body: {
            documentURL: "https://www.deanprice.com/",
            effectiveDirective: "script-src",
            blockedURL: "inline",
            sourceFile: "moz-extension://abc/x.js",
          },
        }],
      },
      {
        label: "user-script Legacy CSP report",
        headers: { "Content-Type": "application/csp-report" },
        body: {
          "csp-report": {
            "document-uri": "https://www.deanprice.com/",
            "violated-directive": "script-src",
            "blocked-uri": "inline",
            "source-file": "user-script:1",
          },
        },
      },
    ];

    for (const tc of suppressCases) {
      await withMockedReportEnv(async (webhookCalls) => {
        const ctx = makeContext(
          new Request(tc.endpoint || "https://www.deanprice.com/api/report", {
            method: "POST",
            headers: tc.headers,
            body: JSON.stringify(tc.body),
          })
        );
        assert.equal((await onRequestPost(ctx)).status, 204);
        await ctx.flush();
        assert.equal(webhookCalls.length, 0, `Expected suppression for ${tc.label}`);
      });
    }

    const dispatchCases = [
      {
        label: "first-party index.html uncaught_error",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "uncaught_error",
          message: "TypeError: Cannot read properties of null",
          filename: "https://www.deanprice.com/",
          lineno: 712,
          colno: 14,
          stack: "TypeError: Cannot read properties of null\n    at initWasm (https://www.deanprice.com/:712:14)",
          url: "/",
        },
      },
      {
        label: "first-party wasm_exec.js uncaught_error",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "uncaught_error",
          message: "ReferenceError: Go is not defined",
          filename: "https://www.deanprice.com/wasm_exec.js",
          lineno: 42,
          colno: 9,
          url: "/",
        },
      },
      {
        label: "first-party prose mentioning WebAssembly extension:",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "uncaught_error",
          message: "CompileError: WebAssembly extension: bulk-memory unsupported",
          filename: "https://www.deanprice.com/wasm_exec.js",
          lineno: 10,
          colno: 5,
          stack: "CompileError: WebAssembly extension: bulk-memory unsupported\n    at initWasm (https://www.deanprice.com/wasm_exec.js:10:5)",
          url: "/",
        },
      },
      {
        label: "Firefox initWasm/< callback SecurityError rejection",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "SecurityError: blocked",
          stack: "initWasm/<@https://www.deanprice.com/:850:5",
          url: "/",
        },
      },
      {
        label: "Firefox async*initWasm/</< SecurityError rejection",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "SecurityError: blocked",
          stack: "async*initWasm/</<@https://www.deanprice.com/:850:5",
          url: "/",
        },
      },
      {
        label: "Firefox async* gen SecurityError rejection",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "SecurityError: blocked",
          stack: "async* gen@https://www.deanprice.com/:850:5",
          url: "/",
        },
      },
      {
        label: "Safari async initWasm SecurityError rejection",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "SecurityError: blocked",
          stack: "async initWasm@https://www.deanprice.com/:850:5",
          url: "/",
        },
      },
      {
        label: "V8 parenthesized method name a (b) SecurityError rejection",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "SecurityError: blocked",
          stack: "SecurityError: blocked\n    at a (b) (https://www.deanprice.com/app.js:2:35)",
          url: "/",
        },
      },
      {
        label: "first-party document URL containing @ in query string",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "SecurityError: blocked",
          stack: "initWasm@https://www.deanprice.com/?e=a@b.com:850:5",
          url: "/",
        },
      },
      {
        label: "WASM binary trap in V8 bare unhandled_rejection stack",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "RuntimeError: unreachable",
          stack: "RuntimeError: unreachable\n    at wasm://wasm/0002d3a6:wasm-function[17]:0x1a2b",
          url: "/",
        },
      },
      {
        label: "WASM binary trap in V8 named unhandled_rejection stack",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "RuntimeError: unreachable",
          stack: "RuntimeError: unreachable\n    at main.wasm.main.trap (wasm://wasm/main.wasm-e0def15a:wasm-function[0]:0x21)",
          url: "/",
        },
      },
      {
        label: "Firefox WASM frame in unhandled_rejection stack",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "SecurityError: wasm trap",
          stack: "main@https://www.deanprice.com/main.wasm:wasm-function[17]:0x1a2b",
          url: "/",
        },
      },
      {
        label: "Firefox promise callback* SecurityError rejection",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "SecurityError: blocked",
          stack: "promise callback*initWasm@https://www.deanprice.com/:850:5",
          url: "/",
        },
      },
      {
        label: "Firefox anonymous promise callback* SecurityError rejection",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "SecurityError: blocked",
          stack: "promise callback*@https://www.deanprice.com/:850:5",
          url: "/",
        },
      },
      {
        label: "Firefox setTimeout handler* SecurityError rejection",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "SecurityError: blocked",
          stack: "setTimeout handler*runtime.sleepTicks@https://www.deanprice.com/wasm_exec.js:295:12",
          url: "/",
        },
      },
      {
        label: "Firefox chained promise callback*setTimeout handler* SecurityError rejection",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "SecurityError: blocked",
          stack: "promise callback*setTimeout handler*initWasm@https://www.deanprice.com/:850:5",
          url: "/",
        },
      },
      {
        label: "Firefox mixed external + promise callback* first-party stack",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "TypeError: x",
          stack: "wrap@https://third-party.example/x.js:1:1\npromise callback*initWasm@https://www.deanprice.com/:850:5",
          url: "/",
        },
      },
      {
        label: "V8 parenthesized function name (fn) SecurityError rejection",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "SecurityError: blocked",
          stack: "SecurityError: blocked\n    at (fn) (https://www.deanprice.com/app.js:1:1)",
          url: "/",
        },
      },
      {
        label: "V8 unframed bare URL ending in ) dispatches fail-open",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "TypeError: bad",
          stack: "TypeError: bad\n    at https://evil.com/?a=(1)",
          url: "/",
        },
      },
      {
        label: "single-word Gecko colon prefix mailto:user@ dispatches fail-open",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "TypeError: bad",
          stack: "mailto:user@https://evil.com/x.js:1:1",
          url: "/",
        },
      },
      {
        label: "first-party filename with bare Error:500 and wa.me lines in stack",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "uncaught_error",
          message: "Error: bad response",
          filename: "https://www.deanprice.com/",
          stack: "Error:500\nhttps://wa.me/447700900000",
          url: "/",
        },
      },
      {
        label: "frameless unhandled_rejection with bare Error:500 and wa.me lines in stack",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "Error: bad response",
          stack: "Error:500\nhttps://wa.me/447700900000",
          url: "/",
        },
      },
      {
        label: "loopback filename and stack on local IPv6 dev endpoint",
        endpoint: "http://[::1]:8080/api/report",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "uncaught_error",
          message: "SecurityError: local test",
          filename: "http://[::1]:8080/wasm_exec.js",
          stack: "SecurityError: local test\n    at initWasm (http://[::1]:8080/wasm_exec.js:10:5)",
          url: "/",
        },
      },
      {
        label: "loopback stack without filename on local IPv6 dev endpoint",
        endpoint: "http://[::1]:8080/api/report",
        headers: { "Content-Type": "application/json" },
        body: {
          type: "unhandled_rejection",
          reason: "SecurityError: local stack test",
          stack: "SecurityError: local stack test\n    at initWasm (http://[::1]:8080/wasm_exec.js:10:5)",
          url: "/",
        },
      },
      {
        label: "loopback Trusted Types source-file on local IPv6 dev endpoint",
        endpoint: "http://[::1]:8080/api/report",
        headers: { "Content-Type": "application/csp-report" },
        body: {
          "csp-report": {
            "document-uri": "http://[::1]:8080/",
            "violated-directive": "require-trusted-types-for",
            "blocked-uri": "trusted-types-sink",
            "source-file": "http://[::1]:8080/wasm_exec.js",
          },
        },
      },
      {
        label: "genuine first-party W3C CSP injection",
        headers: { "Content-Type": "application/reports+json" },
        body: [{
          type: "csp-violation",
          body: {
            documentURL: "https://www.deanprice.com/",
            effectiveDirective: "script-src",
            blockedURL: "https://evil.example/inject.js",
            sourceFile: "https://www.deanprice.com/",
            lineNumber: 1,
            columnNumber: 1,
          },
        }],
      },
      {
        label: "CSP blockedURL containing ?ref=chrome://settings",
        headers: { "Content-Type": "application/reports+json" },
        body: [{
          type: "csp-violation",
          body: {
            documentURL: "https://www.deanprice.com/",
            effectiveDirective: "script-src",
            blockedURL: "https://evil.example/x.js?ref=chrome://settings",
            sourceFile: "https://www.deanprice.com/",
          },
        }],
      },
      {
        label: "CSP blockedURL containing foo-extension:bar.js",
        headers: { "Content-Type": "application/reports+json" },
        body: [{
          type: "csp-violation",
          body: {
            documentURL: "https://www.deanprice.com/",
            effectiveDirective: "script-src",
            blockedURL: "https://evil.example/foo-extension:bar.js",
            sourceFile: "https://www.deanprice.com/",
          },
        }],
      },
      {
        label: "CSP blockedURL on chrome-extension-helper.example host",
        headers: { "Content-Type": "application/reports+json" },
        body: [{
          type: "csp-violation",
          body: {
            documentURL: "https://www.deanprice.com/",
            effectiveDirective: "script-src",
            blockedURL: "https://chrome-extension-helper.example/x.js",
            sourceFile: "https://www.deanprice.com/",
          },
        }],
      },
    ];

    for (const tc of dispatchCases) {
      await withMockedReportEnv(async (webhookCalls) => {
        const ctx = makeContext(
          new Request(tc.endpoint || "https://www.deanprice.com/api/report", {
            method: "POST",
            headers: tc.headers,
            body: JSON.stringify(tc.body),
          })
        );
        assert.equal((await onRequestPost(ctx)).status, 204);
        await ctx.flush();
        assert.equal(webhookCalls.length, 1, `Expected dispatch for ${tc.label}`);
      });
    }
  });

  it("parses pathological ~9.8 KB stacks in linear time without ReDoS (< 50 ms each)", async () => {
    const cases = [
      { label: "at + spaces + x", stack: "at" + " ".repeat(9600) + "x" },
      { label: "at + tabs + x", stack: "at" + "\t".repeat(4800) + "x" },
      { label: "repeated space-parens", stack: "at " + " (".repeat(4800) + ")" },
      { label: "repeated @ signs", stack: "a" + "@".repeat(9600) + "b" },
    ];

    for (const tc of cases) {
      await withMockedReportEnv(async () => {
        const req = new Request("https://www.deanprice.com/api/report", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            type: "unhandled_rejection",
            reason: "Failed to fetch",
            stack: tc.stack,
          }),
        });
        const ctx = makeContext(req);
        const start = performance.now();
        const res = await onRequestPost(ctx);
        await ctx.flush();
        const elapsedMs = performance.now() - start;
        assert.equal(res.status, 204);
        assert.ok(elapsedMs < 50, `Expected linear-time parsing (< 50 ms) for ${tc.label}, took ${elapsedMs.toFixed(2)} ms`);
      });
    }
  });

  it("drops foreign/null/prod-loopback Origin on custom telemetry while allowing first-party, absent Origin, and local loopback", async () => {
    const blockedCases = [
      {
        label: "foreign https Origin on prod",
        endpoint: "https://www.deanprice.com/api/report",
        origin: "https://evil.example",
      },
      {
        label: "opaque null Origin on prod",
        endpoint: "https://www.deanprice.com/api/report",
        origin: "null",
      },
      {
        label: "loopback Origin against prod host",
        endpoint: "https://www.deanprice.com/api/report",
        origin: "http://localhost:8080",
      },
    ];

    for (const tc of blockedCases) {
      await withMockedReportEnv(async (webhookCalls) => {
        const req = new Request(tc.endpoint, {
          method: "POST",
          headers: { "Content-Type": "text/plain", Origin: tc.origin },
          body: JSON.stringify({ type: "wasm_hydration_error", message: "Spoofed beacon" }),
        });
        const ctx = makeContext(req);
        assert.equal((await onRequestPost(ctx)).status, 204);
        await ctx.flush();
        assert.equal(webhookCalls.length, 0, `Expected drop for ${tc.label}`);
      });
    }

    const allowedCases = [
      {
        label: "canonical www Origin",
        endpoint: "https://www.deanprice.com/api/report",
        headers: { "Content-Type": "text/plain", Origin: "https://www.deanprice.com" },
      },
      {
        label: "canonical apex Origin",
        endpoint: "https://www.deanprice.com/api/report",
        headers: { "Content-Type": "text/plain", Origin: "https://deanprice.com" },
      },
      {
        label: "alias ccTLD Origin",
        endpoint: "https://www.deanprice.com/api/report",
        headers: { "Content-Type": "text/plain", Origin: "https://deanprice.uk" },
      },
      {
        label: "absent Origin",
        endpoint: "https://www.deanprice.com/api/report",
        headers: { "Content-Type": "application/json" },
      },
      {
        label: "loopback Origin against loopback endpoint",
        endpoint: "http://localhost:8080/api/report",
        headers: { "Content-Type": "application/json", Origin: "http://localhost:8080" },
      },
    ];

    for (const tc of allowedCases) {
      await withMockedReportEnv(async (webhookCalls) => {
        const req = new Request(tc.endpoint, {
          method: "POST",
          headers: tc.headers,
          body: JSON.stringify({ type: "wasm_hydration_error", message: `Allowed: ${tc.label}` }),
        });
        const ctx = makeContext(req);
        assert.equal((await onRequestPost(ctx)).status, 204);
        await ctx.flush();
        assert.equal(webhookCalls.length, 1, `Expected dispatch for ${tc.label}`);
        assert.ok(webhookCalls[0].init.signal instanceof AbortSignal, `Expected AbortSignal timeout on Discord fetch for ${tc.label}`);
      });
    }
  });

  it("binds browser-report Content-Types to CSP/Reporting payload shapes and rejects non-first-party document URLs", async () => {
    const droppedCases = [
      {
        label: "custom telemetry smuggled under application/csp-report",
        contentType: "application/csp-report",
        body: { type: "wasm_hydration_error", message: "Smuggled custom telemetry" },
      },
      {
        label: "custom telemetry smuggled under application/reports+json",
        contentType: "application/reports+json; charset=utf-8",
        body: { type: "wasm_hydration_error", message: "Smuggled custom telemetry" },
      },
      {
        label: "array-shaped csp-report object",
        contentType: "application/csp-report",
        body: { "csp-report": [] },
      },
      {
        label: "third-party document-uri in legacy CSP report",
        contentType: "application/csp-report",
        body: {
          "csp-report": {
            "document-uri": "https://evil.example/trap",
            "violated-directive": "script-src 'none'",
            "blocked-uri": "inline",
          },
        },
      },
      {
        label: "third-party documentURL in W3C Reporting API batch",
        contentType: "application/reports+json",
        body: [
          {
            type: "csp-violation",
            body: {
              documentURL: "https://evil.example/trap",
              effectiveDirective: "script-src",
              blockedURL: "inline",
            },
          },
        ],
      },
    ];

    for (const tc of droppedCases) {
      await withMockedReportEnv(async (webhookCalls) => {
        const req = new Request("https://www.deanprice.com/api/report", {
          method: "POST",
          headers: { "Content-Type": tc.contentType, Origin: "https://evil.example" },
          body: JSON.stringify(tc.body),
        });
        const ctx = makeContext(req);
        assert.equal((await onRequestPost(ctx)).status, 204);
        await ctx.flush();
        assert.equal(webhookCalls.length, 0, `Expected drop for ${tc.label}`);
      });
    }

    // Valid first-party CSP / W3C reports still dispatch even when Origin is absent or null
    const validReports = [
      {
        label: "first-party legacy CSP report with null Origin",
        contentType: "application/csp-report",
        headers: { "Content-Type": "application/csp-report", Origin: "null" },
        body: {
          "csp-report": {
            "document-uri": "https://www.deanprice.com/",
            "violated-directive": "script-src 'self'",
            "blocked-uri": "https://cdn.example/bad.js",
          },
        },
      },
      {
        label: "first-party W3C Reporting API report",
        contentType: "application/reports+json",
        headers: { "Content-Type": "application/reports+json" },
        body: [
          {
            type: "csp-violation",
            body: {
              documentURL: "https://deanprice.uk/",
              effectiveDirective: "script-src",
              blockedURL: "https://cdn.example/bad.js",
            },
          },
        ],
      },
    ];

    for (const tc of validReports) {
      await withMockedReportEnv(async (webhookCalls) => {
        const req = new Request("https://www.deanprice.com/api/report", {
          method: "POST",
          headers: tc.headers,
          body: JSON.stringify(tc.body),
        });
        const ctx = makeContext(req);
        assert.equal((await onRequestPost(ctx)).status, 204);
        await ctx.flush();
        assert.equal(webhookCalls.length, 1, `Expected dispatch for ${tc.label}`);
      });
    }
  });

  it("returns 405 Method Not Allowed on GET /api/report", async () => {
    const res = await onReportFallback({
      request: new Request("https://www.deanprice.com/api/report", { method: "GET" }),
    });
    assert.equal(res.status, 405);
    assert.equal(res.headers.get("Allow"), "POST, OPTIONS");
    assert.equal(res.headers.get("X-Robots-Tag"), "noindex, nofollow, noarchive");
  });
});

describe("functions/_middleware.js", () => {
  it("enforces alias noindex, CORS stripping, and unstripped single-label .pages.dev matching", async () => {
    const origHTMLRewriter = globalThis.HTMLRewriter;
    globalThis.HTMLRewriter = class {
      constructor() {
        this.handlers = [];
      }
      on(selector, handler) {
        this.handlers.push({ selector, handler });
        return this;
      }
      transform(response) {
        return new Response(response.body, { status: response.status, headers: response.headers });
      }
    };

    try {
      const { onRequest } = await import("../functions/_middleware.js");
      const htmlNext = async () =>
        new Response("<html><head></head><body></body></html>", {
          headers: { "Content-Type": "text/html", "Access-Control-Allow-Origin": "*" },
        });

      for (const aliasUrl of [
        "https://www.deanprice.tr/",
        "https://deanprice-com.pages.dev/",
        "https://preview.deanprice-com.pages.dev/",
      ]) {
        const res = await onRequest({ request: new Request(aliasUrl), next: htmlNext });
        assert.equal(res.headers.get("X-Robots-Tag"), "noindex, nofollow, noarchive, nosnippet", `Expected alias noindex on ${aliasUrl}`);
        assert.equal(res.headers.get("Access-Control-Allow-Origin"), null);
        assert.equal(res.headers.get("Strict-Transport-Security"), "max-age=31536000; includeSubDomains; preload");
      }

      const resPrimary = await onRequest({
        request: new Request("https://www.deanprice.com/"),
        next: htmlNext,
      });
      assert.equal(resPrimary.headers.get("X-Robots-Tag"), null);
      assert.equal(resPrimary.headers.get("Access-Control-Allow-Origin"), null);

      for (const nonAliasUrl of [
        "https://sub.deanprice.tr/",
        "https://www.preview.deanprice-com.pages.dev/",
        "https://a.b.deanprice-com.pages.dev/",
      ]) {
        const res = await onRequest({ request: new Request(nonAliasUrl), next: htmlNext });
        assert.equal(res.headers.get("X-Robots-Tag"), null, `Expected NO alias noindex on ${nonAliasUrl}`);
        assert.equal(res.headers.get("Access-Control-Allow-Origin"), null);

        let nextCalled = false;
        const robotsRes = await onRequest({
          request: new Request(`${nonAliasUrl}robots.txt`),
          next: async () => {
            nextCalled = true;
            return new Response("primary-robots", { status: 200 });
          },
        });
        assert.equal(nextCalled, true, `Expected /robots.txt to pass through on non-alias host ${nonAliasUrl}`);
        assert.equal(await robotsRes.text(), "primary-robots");
      }
    } finally {
      globalThis.HTMLRewriter = origHTMLRewriter;
    }
  });
});

describe("sw.js", () => {
  const swSource = fs.readFileSync(path.join(repoRoot, "sw.js"), "utf8");

  function loadServiceWorker({ fetchImpl, cachesImpl, onLine = true }) {
    const listeners = {};
    let skipWaitingCalled = false;
    const reports = [];

    const sandbox = {
      URL,
      Response,
      Request,
      Headers,
      console: { log() {}, warn() {}, error() {} },
      setTimeout,
      clearTimeout,
      navigator: { onLine },
      fetch: (url, init) => {
        if (url === "/api/report") {
          reports.push({ url, body: JSON.parse(init.body) });
          return Promise.resolve(new Response(null, { status: 204 }));
        }
        return fetchImpl(url, init);
      },
      caches: cachesImpl,
      self: {
        location: { origin: "https://www.deanprice.com" },
        skipWaiting: () => {
          skipWaitingCalled = true;
        },
        clients: { claim: () => {} },
        addEventListener(type, fn) {
          listeners[type] = fn;
        },
      },
    };

    const ctx = vm.createContext(sandbox);
    vm.runInContext(swSource, ctx, { filename: "sw.js" });

    return {
      listeners,
      reports,
      get skipWaitingCalled() {
        return skipWaitingCalled;
      },
    };
  }

  it("isolates navigation cache and bypasses edge/static routes", async () => {
    const putCalls = [];
    let currentFetch = async () => new Response("# LLMs", { status: 200, headers: { "Content-Type": "text/plain" } });

    const sw = loadServiceWorker({
      fetchImpl: (req) => currentFetch(req),
      cachesImpl: {
        open: async () => ({
          put: async (key, resp) => {
            putCalls.push({ key, ct: resp.headers.get("content-type") });
          },
          match: async () => null,
        }),
        keys: async () => [],
        match: async () => null,
      },
    });

    // 1. /llms.txt navigation must NOT overwrite '/'
    let respondPromise;
    let responding = true;
    let waitUntilCalledSync = false;
    const waitPromises = [];
    sw.listeners.fetch({
      request: { method: "GET", url: "https://www.deanprice.com/llms.txt", mode: "navigate" },
      respondWith(p) {
        respondPromise = p;
      },
      waitUntil(p) {
        if (responding) waitUntilCalledSync = true;
        waitPromises.push(p);
      },
    });
    await respondPromise;
    await Promise.all(waitPromises);
    assert.equal(putCalls.length, 0);

    // 2. '/' HTML navigation updates '/' and registers waitUntil synchronously
    currentFetch = async () => new Response("<!DOCTYPE html>", { status: 200, headers: { "Content-Type": "text/html; charset=utf-8" } });
    waitUntilCalledSync = false;
    waitPromises.length = 0;
    sw.listeners.fetch({
      request: { method: "GET", url: "https://www.deanprice.com/", mode: "navigate" },
      respondWith(p) {
        respondPromise = p;
      },
      waitUntil(p) {
        if (responding) waitUntilCalledSync = true;
        waitPromises.push(p);
      },
    });
    await respondPromise;
    responding = false;
    await Promise.all(waitPromises);
    assert.equal(putCalls.length, 1);
    assert.equal(putCalls[0].key, "/");
    assert.ok(waitUntilCalledSync);

    // 3. Platform, easter-egg, Go vanity, and paper routes bypass SW completely
    for (const bypassURL of [
      "https://www.deanprice.com/cdn-cgi/speculation",
      "https://www.deanprice.com/easter-egg",
      "https://www.deanprice.com/wasm-contact-cipher?go-get=1",
      "https://www.deanprice.com/wasm-contact-cipher/examples/wasm?go-get=1",
      "https://www.deanprice.com/papers",
      "https://www.deanprice.com/papers/wasm-keystream-obfuscation/",
      "https://www.deanprice.com/papers/wasm-keystream-obfuscation/client-side-webassembly-keystream-obfuscation.pdf",
    ]) {
      let intercepted = false;
      sw.listeners.fetch({
        request: { method: "GET", url: bypassURL, mode: "navigate" },
        respondWith() {
          intercepted = true;
        },
        waitUntil() {},
      });
      assert.equal(intercepted, false, `Expected SW bypass for ${bypassURL}`);
    }
  });

  it("precaches atomically on 200 OK without reporting errors", async () => {
    let openCalls = 0;
    const cachedAssets = [];
    const sw = loadServiceWorker({
      fetchImpl: async () => new Response("ok", { status: 200 }),
      cachesImpl: {
        open: async () => {
          openCalls++;
          return {
            put: async (asset) => {
              cachedAssets.push(asset);
            },
          };
        },
      },
    });

    let installPromise;
    sw.listeners.install({
      waitUntil(p) {
        installPromise = p;
      },
    });
    await installPromise;
    assert.equal(openCalls, 1);
    assert.equal(cachedAssets.length, 8);
    assert.equal(sw.skipWaitingCalled, true);
    assert.equal(sw.reports.length, 0);
  });

  it("reports HTTP 404 and HTTP 206 precache failures without opening or partially writing cache", async () => {
    for (const badStatus of [404, 206]) {
      let openCalls = 0;
      const sw = loadServiceWorker({
        fetchImpl: async (asset) => {
          if (asset === "/main.wasm") {
            return new Response("bad", { status: badStatus });
          }
          return new Response("ok", { status: 200 });
        },
        cachesImpl: {
          open: async () => {
            openCalls++;
            return { put: async () => {} };
          },
        },
      });

      let installPromise;
      sw.listeners.install({
        waitUntil(p) {
          installPromise = p;
        },
      });
      await assert.rejects(installPromise, new RegExp(`HTTP ${badStatus}`));
      assert.equal(openCalls, 0, `Expected caches.open NOT to be called on HTTP ${badStatus}`);
      assert.equal(sw.reports.length, 1, `Expected sw_install_failure beacon on HTTP ${badStatus}`);
      assert.equal(sw.reports[0].body.type, "sw_install_failure");
      assert.ok(sw.reports[0].body.detail.includes(`/main.wasm`));
      assert.ok(sw.reports[0].body.detail.includes(`HTTP ${badStatus}`));
    }
  });

  it("suppresses telemetry on redirected responses, network fetch drops, and client storage/quota errors", async () => {
    const silentCases = [
      {
        label: "redirected root response",
        fetchImpl: async (asset) => {
          const resp = new Response("ok", { status: 200 });
          if (asset === "/") {
            Object.defineProperty(resp, "redirected", { value: true });
          }
          return resp;
        },
        cachesImpl: { open: async () => ({ put: async () => {} }) },
        expectOpenCalls: 0,
      },
      {
        label: "network drop fetch rejection",
        fetchImpl: async (asset) => {
          if (asset === "/main.wasm") {
            throw new TypeError("Failed to fetch");
          }
          return new Response("ok", { status: 200 });
        },
        cachesImpl: { open: async () => ({ put: async () => {} }) },
        expectOpenCalls: 0,
      },
      {
        label: "caches.open SecurityError",
        fetchImpl: async () => new Response("ok", { status: 200 }),
        cachesImpl: {
          open: async () => {
            const err = new Error("The operation is insecure.");
            err.name = "SecurityError";
            throw err;
          },
        },
        expectOpenCalls: 1,
      },
      {
        label: "cache.put QuotaExceededError",
        fetchImpl: async () => new Response("ok", { status: 200 }),
        cachesImpl: {
          open: async () => ({
            put: async () => {
              const err = new Error("Quota exceeded");
              err.name = "QuotaExceededError";
              throw err;
            },
          }),
        },
        expectOpenCalls: 1,
      },
    ];

    for (const tc of silentCases) {
      let openCalls = 0;
      const wrappedCaches = {
        open: async (...args) => {
          openCalls++;
          return tc.cachesImpl.open(...args);
        },
      };
      const sw = loadServiceWorker({ fetchImpl: tc.fetchImpl, cachesImpl: wrappedCaches });

      let installPromise;
      sw.listeners.install({
        waitUntil(p) {
          installPromise = p;
        },
      });
      await assert.rejects(installPromise);
      assert.equal(openCalls, tc.expectOpenCalls, `Unexpected caches.open count for ${tc.label}`);
      assert.equal(sw.reports.length, 0, `Expected ZERO /api/report beacons for ${tc.label}`);
    }
  });
});

describe("index.html wasm-engine script", () => {
  const htmlSource = fs.readFileSync(path.join(repoRoot, "index.html"), "utf8");
  const scriptMatch = htmlSource.match(/<script id="wasm-engine">([\s\S]*?)<\/script>/);
  assert.ok(scriptMatch, "Expected <script id=\"wasm-engine\"> in index.html");
  const wasmEngineScript = scriptMatch[1];

  function createIndexHarness({
    overscroll = true,
    findLast = true,
    transformStream = true,
    abortSignalTimeout = true,
    wasmContacts = {
      email: "mailto:hello@example.com",
      phone: "tel:+447700900000",
      whatsapp: "https://wa.me/447700900000",
    },
    runWasm = false,
  } = {}) {
    const windowListeners = {};
    const beacons = [];
    const elementsById = {
      pagecontainer: { style: {} },
      wasmshield: { hidden: true },
      "shield-legacy": { hidden: true },
      "shield-blocked": { hidden: true },
      "shield-js": { hidden: true },
      iconrow: {
        classes: new Set(),
        classList: {
          add(c) {
            this._parent.classes.add(c);
          },
        },
      },
    };
    elementsById.iconrow.classList._parent = elementsById.iconrow;

    const contactEls = {
      email: { attrs: { tabindex: "-1", "aria-disabled": "true" } },
      phone: { attrs: { tabindex: "-1", "aria-disabled": "true" } },
      whatsapp: { attrs: { tabindex: "-1", "aria-disabled": "true" } },
    };
    for (const el of Object.values(contactEls)) {
      el.setAttribute = (k, v) => {
        el.attrs[k] = v;
      };
      el.removeAttribute = (k) => {
        delete el.attrs[k];
      };
    }

    const sandbox = {
      URLSearchParams,
      console: { log() {}, warn() {}, error() {} },
      CSS: {
        supports: (prop, val) => prop === "overscroll-behavior" && val === "contain" && overscroll,
      },
      navigator: {
        userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
        webdriver: false,
        onLine: true,
        sendBeacon(url, body) {
          beacons.push({ url, body: JSON.parse(body) });
          return true;
        },
      },
      location: {
        origin: "https://www.deanprice.com",
        protocol: "https:",
        hostname: "www.deanprice.com",
        pathname: "/",
        search: "",
        host: "www.deanprice.com",
      },
      document: {
        readyState: "complete",
        documentElement: { dataset: {} },
        head: { appendChild() {} },
        addEventListener() {},
        getElementById: (id) => elementsById[id] || null,
        querySelector: () => null,
        querySelectorAll: (sel) => {
          const m = sel.match(/^\[data-contact="([^"]+)"\]$/);
          return m && contactEls[m[1]] ? [contactEls[m[1]]] : [];
        },
      },
      addEventListener(type, fn) {
        windowListeners[type] = fn;
      },
      fetch: () => Promise.resolve({ arrayBuffer: async () => new ArrayBuffer(0) }),
    };

    if (transformStream) {
      sandbox.TransformStream = function TransformStream() {};
    }
    function MockAbortSignal() {}
    if (abortSignalTimeout) {
      MockAbortSignal.timeout = function timeout() {};
    }
    sandbox.AbortSignal = MockAbortSignal;

    sandbox.Go = class {
      constructor() {
        this.importObject = { env: {}, gojs: {} };
      }
      run() {
        if (runWasm) {
          g.getWasmContact = (channel) => wasmContacts[channel];
        }
        return new Promise(() => {});
      }
    };

    const ctx = vm.createContext(sandbox);
    const g = vm.runInContext("globalThis", ctx);
    g.window = g;
    if (!findLast) {
      vm.runInContext("delete Array.prototype.findLast;", ctx);
    }
    if (runWasm) {
      g.WebAssembly = {
        instantiateStreaming: () => Promise.resolve({ instance: {} }),
        instantiate: () => Promise.resolve({ instance: {} }),
      };
    } else {
      g.WebAssembly = {
        instantiateStreaming: () => new Promise(() => {}),
        instantiate: () => new Promise(() => {}),
      };
    }

    vm.runInContext(wasmEngineScript, ctx, { filename: "index.html#wasm-engine" });

    return { g, elementsById, contactEls, windowListeners, beacons };
  }

  it("matches exact 'wasm-unsafe-eval' engine cutoffs (Chrome 97+, Firefox 102+, Safari 16.0+)", () => {
    const matrix = [
      { label: "Chrome 96", overscroll: true, findLast: false, transformStream: true, abortSignalTimeout: false, expectSupported: false },
      { label: "Chrome 97-102", overscroll: true, findLast: true, transformStream: true, abortSignalTimeout: false, expectSupported: true },
      { label: "Chrome 103+", overscroll: true, findLast: true, transformStream: true, abortSignalTimeout: true, expectSupported: true },
      { label: "Firefox 101", overscroll: true, findLast: false, transformStream: false, abortSignalTimeout: true, expectSupported: false },
      { label: "Firefox 102-103", overscroll: true, findLast: false, transformStream: true, abortSignalTimeout: true, expectSupported: true },
      { label: "Firefox 104+", overscroll: true, findLast: true, transformStream: true, abortSignalTimeout: true, expectSupported: true },
      { label: "Safari 15.6", overscroll: false, findLast: true, transformStream: true, abortSignalTimeout: false, expectSupported: false },
      { label: "Safari 16.0+", overscroll: true, findLast: true, transformStream: true, abortSignalTimeout: true, expectSupported: true },
    ];

    for (const tc of matrix) {
      const h = createIndexHarness(tc);
      assert.equal(
        h.g.supportsWasmUnsafeEval,
        tc.expectSupported,
        `Unexpected supportsWasmUnsafeEval for ${tc.label}`
      );
      assert.equal(
        h.elementsById["shield-legacy"].hidden,
        tc.expectSupported,
        `Unexpected #shield-legacy state for ${tc.label}`
      );
    }
  });

  it("enforces per-channel URI prefixes and non-empty URI bodies during hydration", async () => {
    // 1. Valid per-channel hydration succeeds
    const ok = createIndexHarness({ runWasm: true });
    await new Promise((r) => setImmediate(r));
    assert.equal(ok.elementsById.iconrow.classes.has("ready"), true);
    assert.equal(ok.elementsById.wasmshield.hidden, true);
    assert.equal(ok.contactEls.email.attrs.href, "mailto:hello@example.com");
    assert.equal(ok.contactEls.phone.attrs.href, "tel:+447700900000");
    assert.equal(ok.contactEls.whatsapp.attrs.href, "https://wa.me/447700900000");

    // 2. Cross-channel mismatch (email returning tel:) triggers #shield-blocked
    const cross = createIndexHarness({
      runWasm: true,
      wasmContacts: {
        email: "tel:+447700900000",
        phone: "tel:+447700900000",
        whatsapp: "https://wa.me/447700900000",
      },
    });
    await new Promise((r) => setImmediate(r));
    assert.equal(cross.elementsById.iconrow.classes.has("ready"), false);
    assert.equal(cross.elementsById.wasmshield.hidden, false);
    assert.equal(cross.elementsById["shield-blocked"].hidden, false);

    // 3. Bare scheme ("mailto:") fails hydration and triggers #shield-blocked
    const bare = createIndexHarness({
      runWasm: true,
      wasmContacts: {
        email: "mailto:",
        phone: "tel:+447700900000",
        whatsapp: "https://wa.me/447700900000",
      },
    });
    await new Promise((r) => setImmediate(r));
    assert.equal(bare.elementsById.iconrow.classes.has("ready"), false);
    assert.equal(bare.elementsById.wasmshield.hidden, false);
    assert.equal(bare.elementsById["shield-blocked"].hidden, false);
  });

  it("forwards stack on unhandledrejection and suppresses extension/IAB/WebView stacks", () => {
    const h = createIndexHarness();
    const firstPartyErr = new Error("SecurityError: blocked");
    firstPartyErr.stack = "SecurityError: blocked\n    at initWasm (https://www.deanprice.com/:850:5)";
    h.windowListeners.unhandledrejection({ reason: firstPartyErr });
    assert.equal(h.beacons.length, 1);
    assert.equal(h.beacons[0].url, "/api/report");
    assert.equal(h.beacons[0].body.type, "unhandled_rejection");
    assert.equal(h.beacons[0].body.stack, firstPartyErr.stack);

    const noisyRejections = [
      {
        label: "chrome-extension stack",
        err: Object.assign(new Error("Permission denied"), {
          stack: "Error: Permission denied\n    at chrome-extension://abcdef/content.js:12:3",
        }),
      },
      {
        label: "Facebook Android IAB iabjs:// stack",
        err: Object.assign(new Error("Error invoking postMessage: Java object is gone"), {
          stack: "Error: Error invoking postMessage: Java object is gone\n    at sendDataToNative (iabjs://navigation_performance_logger_android:1:11722)",
        }),
      },
      {
        label: "WebKit user-script stack",
        err: Object.assign(new Error("Script failure"), {
          stack: "run@user-script:1:42",
        }),
      },
      {
        label: "WebKit masked URL stack",
        err: Object.assign(new Error("Script failure"), {
          stack: "@webkit-masked-url://hidden/:1:10",
        }),
      },
    ];

    for (const tc of noisyRejections) {
      h.windowListeners.unhandledrejection({ reason: tc.err });
      assert.equal(h.beacons.length, 1, `Expected ${tc.label} rejection to be suppressed on client`);
    }
  });

  it("restricts uncaught_error beacons to same-origin/WASM scripts and suppresses IAB/WebView bridge noise", () => {
    const h = createIndexHarness();

    const noisyErrors = [
      {
        label: "Facebook Android IAB iabjs:// error",
        event: {
          message: "Uncaught Error: Error invoking postMessage: Java object is gone",
          filename: "iabjs://navigation_performance_logger_android",
          lineno: 1,
          colno: 11722,
          error: Object.assign(new Error("Error invoking postMessage: Java object is gone"), {
            stack: "Error: Error invoking postMessage: Java object is gone\n    at sendDataToNative (iabjs://navigation_performance_logger_android:1:11722)",
          }),
        },
      },
      {
        label: "Android WebView bridge teardown without sourceURL",
        event: {
          message: "Uncaught Error: Error invoking postMessage: Java object is gone",
          filename: "https://www.deanprice.com/",
          lineno: 1,
          colno: 10,
          error: null,
        },
      },
      {
        label: "chrome-extension error",
        event: {
          message: "TypeError: bad read",
          filename: "chrome-extension://abcdef/content.js",
          lineno: 1,
          colno: 1,
          error: null,
        },
      },
      {
        label: "third-party injected HTTPS script",
        event: {
          message: "TypeError: bad read",
          filename: "https://third-party.example/inject.js",
          lineno: 1,
          colno: 1,
          error: null,
        },
      },
      {
        label: "origin prefix spoofing filename",
        event: {
          message: "TypeError: bad read",
          filename: "https://www.deanprice.com.evil.example/x.js",
          lineno: 1,
          colno: 1,
          error: null,
        },
      },
      {
        label: "non-matching port origin filename",
        event: {
          message: "TypeError: bad read",
          filename: "https://www.deanprice.com:8443/wasm_exec.js",
          lineno: 1,
          colno: 1,
          error: null,
        },
      },
      {
        label: "userinfo origin spoofing filename",
        event: {
          message: "TypeError: bad read",
          filename: "https://www.deanprice.com@evil.com/x.js",
          lineno: 1,
          colno: 1,
          error: null,
        },
      },
      {
        label: "protocol-relative filename",
        event: {
          message: "TypeError: bad read",
          filename: "//evil.example/x.js",
          lineno: 1,
          colno: 1,
          error: null,
        },
      },
      {
        label: "backslash protocol-relative filename",
        event: {
          message: "TypeError: bad read",
          filename: "/\\evil.com/x.js",
          lineno: 1,
          colno: 1,
          error: null,
        },
      },
      {
        label: "invalid wasm://fake filename",
        event: {
          message: "RuntimeError: fake",
          filename: "wasm://fake",
          lineno: 1,
          colno: 1,
          error: null,
        },
      },
      {
        label: "WebKit user-script filename",
        event: {
          message: "TypeError: bad read",
          filename: "user-script:1",
          lineno: 1,
          colno: 1,
          error: null,
        },
      },
    ];

    for (const tc of noisyErrors) {
      h.windowListeners.error(tc.event);
      assert.equal(h.beacons.length, 0, `Expected ${tc.label} to be suppressed on client`);
    }

    const validErrors = [
      { label: "root document", filename: "https://www.deanprice.com/", message: "TypeError: root bug" },
      { label: "root with query", filename: "https://www.deanprice.com/?country=GB", message: "TypeError: query bug" },
      { label: "wasm_exec.js", filename: "https://www.deanprice.com/wasm_exec.js", message: "ReferenceError: glue bug" },
      { label: "relative script path", filename: "/wasm_exec.js", message: "RangeError: rel bug" },
      { label: "wasm:// frame", filename: "wasm://wasm/0002d3a6", message: "RuntimeError: unreachable" },
      {
        label: "Firefox WebAssembly.instantiate filename",
        filename: "https://www.deanprice.com/ line 857 > WebAssembly.instantiate",
        message: "RuntimeError: unreachable",
      },
      {
        label: "first-party prose mentioning WebAssembly extension:",
        filename: "https://www.deanprice.com/wasm_exec.js",
        message: "CompileError: WebAssembly extension: bulk-memory unsupported",
      },
    ];

    for (const tc of validErrors) {
      const fresh = createIndexHarness();
      fresh.windowListeners.error({
        message: tc.message,
        filename: tc.filename,
        lineno: 10,
        colno: 5,
        error: new Error(tc.message),
      });
      assert.equal(fresh.beacons.length, 1, `Expected genuine ${tc.label} error to be reported`);
      assert.equal(fresh.beacons[0].body.type, "uncaught_error");
      assert.equal(fresh.beacons[0].body.filename, tc.filename);
    }

    // Verify protocol + '//' + host fallback when location.origin is absent
    const legacyLoc = createIndexHarness();
    delete legacyLoc.g.location.origin;
    legacyLoc.windowListeners.error({
      message: "TypeError: fallback origin bug",
      filename: "https://www.deanprice.com/wasm_exec.js",
      lineno: 12,
      colno: 4,
      error: new Error("TypeError: fallback origin bug"),
    });
    assert.equal(legacyLoc.beacons.length, 1, "Expected protocol+host fallback to report same-origin script");

    // Verify opaque "null" origin rejects origin-compared filenames (including literal "null/x.js" and "null")
    const opaqueOrigin = createIndexHarness();
    opaqueOrigin.g.location.origin = "null";
    for (const filename of ["null/x.js", "null", "https://www.deanprice.com/wasm_exec.js"]) {
      opaqueOrigin.windowListeners.error({
        message: "TypeError: opaque origin bug",
        filename,
        lineno: 1,
        colno: 1,
        error: null,
      });
    }
    assert.equal(opaqueOrigin.beacons.length, 0, "Expected opaque origin 'null' to suppress origin-compared filenames");
  });
});
