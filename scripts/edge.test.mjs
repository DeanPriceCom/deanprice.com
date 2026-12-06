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
      location: { hostname: "www.deanprice.com", pathname: "/", search: "", host: "www.deanprice.com" },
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

  it("forwards stack on unhandledrejection and suppresses extension stacks", () => {
    const h = createIndexHarness();
    const firstPartyErr = new Error("SecurityError: blocked");
    firstPartyErr.stack = "SecurityError: blocked\n    at initWasm (https://www.deanprice.com/:850:5)";
    h.windowListeners.unhandledrejection({ reason: firstPartyErr });
    assert.equal(h.beacons.length, 1);
    assert.equal(h.beacons[0].url, "/api/report");
    assert.equal(h.beacons[0].body.type, "unhandled_rejection");
    assert.equal(h.beacons[0].body.stack, firstPartyErr.stack);

    const extErr = new Error("Permission denied");
    extErr.stack = "Error: Permission denied\n    at chrome-extension://abcdef/content.js:12:3";
    h.windowListeners.unhandledrejection({ reason: extErr });
    assert.equal(h.beacons.length, 1, "Expected extension stack rejection to be suppressed on client");
  });
});
