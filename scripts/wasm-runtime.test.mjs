import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { randomFillSync } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const wasmExecSource = fs.readFileSync(path.join(repoRoot, "wasm_exec.js"), "utf8");

function isEnvEnabled(raw) {
  const v = String(raw ?? "").trim().toLowerCase();
  return v !== "" && v !== "0" && v !== "false" && v !== "no" && v !== "off";
}

const IS_CI = isEnvEnabled(process.env.CI) || isEnvEnabled(process.env.GITHUB_ACTIONS);

const DEFAULTS = {
  email: "mailto:hello@example.com",
  phoneGB: "tel:+447700900000",
  phoneIE: "tel:+353877000000",
  phoneTR: "tel:+905320000000",
  waGB: "https://wa.me/447700900000",
  waIE: "https://wa.me/353877000000",
  waTR: "https://wa.me/905320000000",
};

function cleanDigits(phone) {
  return String(phone).replace(/[^0-9]/g, "");
}

function makeCanaryExpected() {
  const email = process.env.CANARY_EMAIL || "canary@example.invalid";
  const phoneGB = process.env.CANARY_PHONE_GB || "+447700900111";
  const phoneIE = process.env.CANARY_PHONE_IE || "+353877000111";
  const phoneTR = process.env.CANARY_PHONE_TR || "+905320000111";
  return {
    email: email.startsWith("mailto:") ? email : `mailto:${email}`,
    phoneGB: phoneGB.startsWith("tel:") ? phoneGB : `tel:${phoneGB}`,
    phoneIE: phoneIE.startsWith("tel:") ? phoneIE : `tel:${phoneIE}`,
    phoneTR: phoneTR.startsWith("tel:") ? phoneTR : `tel:${phoneTR}`,
    waGB: `https://wa.me/${cleanDigits(phoneGB)}`,
    waIE: `https://wa.me/${cleanDigits(phoneIE)}`,
    waTR: `https://wa.me/${cleanDigits(phoneTR)}`,
  };
}

function resolveBinary(envName, fallbackRelative = null) {
  const raw = process.env[envName] || fallbackRelative;
  if (!raw) {
    if (IS_CI) {
      throw new Error(`CI requires ${envName} to be set`);
    }
    return null;
  }
  const resolved = path.resolve(repoRoot, raw);
  if (!fs.existsSync(resolved)) {
    if (IS_CI) {
      throw new Error(`CI requires WASM binary at ${resolved} (${envName})`);
    }
    return null;
  }
  return fs.readFileSync(resolved);
}

async function runWasmInContext(wasmBytes, { hostname, cfCountry = "" }) {
  const sandbox = {
    TextEncoder,
    TextDecoder,
    performance,
    console: { log() {}, warn() {}, error() {} },
    setTimeout(fn, ms) {
      const handle = setTimeout(fn, ms);
      if (typeof handle.unref === "function") handle.unref();
      return handle;
    },
    clearTimeout,
    crypto: {
      getRandomValues(arr) {
        randomFillSync(Buffer.from(arr.buffer, arr.byteOffset, arr.byteLength));
        return arr;
      },
    },
    document: {
      querySelector(sel) {
        if (sel === "meta[name=cf-country]" && cfCountry !== null) {
          return { content: cfCountry };
        }
        return null;
      },
    },
    location: { hostname },
  };

  const ctx = vm.createContext(sandbox);
  const g = vm.runInContext("globalThis", ctx);
  g.global = g;
  g.window = g;
  g.self = g;

  vm.runInContext(wasmExecSource, ctx, { filename: "wasm_exec.js" });

  const go = new g.Go();
  if (go.importObject.env) go.importObject.env["syscall/js.finalizeRef"] = () => {};
  if (go.importObject.gojs) go.importObject.gojs["syscall/js.finalizeRef"] = () => {};

  const vmBytes = new g.Uint8Array(wasmBytes);
  const { instance } = await g.WebAssembly.instantiate(vmBytes, go.importObject);

  let trapError = null;
  g.Promise.resolve(go.run(instance)).catch((err) => {
    trapError = err;
  });

  await Promise.resolve();
  await new Promise((r) => setImmediate(r));

  assert.equal(trapError, null, `Unexpected WASM runtime trap for host=${hostname}: ${trapError}`);
  assert.equal(typeof g.getWasmContact, "function", "Expected global getWasmContact function");

  return {
    getContact(channel) {
      const val = g.getWasmContact(channel);
      assert.equal(trapError, null, `Unexpected WASM trap after getWasmContact(${channel})`);
      return val;
    },
  };
}

function assertFailClosed(val, label) {
  assert.equal(typeof val, "string", `Expected string return for ${label}`);
  assert.ok(
    !val.startsWith("mailto:") && !val.startsWith("tel:") && !val.startsWith("https://wa.me/"),
    `Expected fail-closed garbled output for ${label}, got ${JSON.stringify(val)}`
  );
}

async function assertFullContactMatrix(wasmBytes, expected) {
  const canonicalCases = [
    { hostname: "deanprice.com", cfCountry: "GB", phone: expected.phoneGB, wa: expected.waGB },
    { hostname: "www.deanprice.com", cfCountry: "IE", phone: expected.phoneIE, wa: expected.waIE },
    { hostname: "www.deanprice.com", cfCountry: "TR", phone: expected.phoneTR, wa: expected.waTR },
    { hostname: "deanprice.com", cfCountry: "US", phone: expected.phoneIE, wa: expected.waIE },
    { hostname: "deanprice.com", cfCountry: "T1", phone: expected.phoneGB, wa: expected.waGB },
    { hostname: "deanprice.com", cfCountry: "", phone: expected.phoneGB, wa: expected.waGB },
    { hostname: "deanprice.com", cfCountry: null, phone: expected.phoneGB, wa: expected.waGB },
    // Regional ccTLD aliases deterministically override conflicting cf-country
    { hostname: "deanprice.uk", cfCountry: "TR", phone: expected.phoneGB, wa: expected.waGB },
    { hostname: "www.deanprice.uk", cfCountry: "IE", phone: expected.phoneGB, wa: expected.waGB },
    { hostname: "deanprice.tr", cfCountry: "GB", phone: expected.phoneTR, wa: expected.waTR },
    { hostname: "www.deanprice.tr", cfCountry: "IE", phone: expected.phoneTR, wa: expected.waTR },
    { hostname: "deanprice.ie", cfCountry: "GB", phone: expected.phoneIE, wa: expected.waIE },
    { hostname: "www.deanprice.ie", cfCountry: "TR", phone: expected.phoneIE, wa: expected.waIE },
  ];

  for (const tc of canonicalCases) {
    const rt = await runWasmInContext(wasmBytes, { hostname: tc.hostname, cfCountry: tc.cfCountry });
    assert.equal(rt.getContact("email"), expected.email, `email mismatch on ${tc.hostname} (${tc.cfCountry})`);
    assert.equal(rt.getContact("phone"), tc.phone, `phone mismatch on ${tc.hostname} (${tc.cfCountry})`);
    assert.equal(rt.getContact("whatsapp"), tc.wa, `whatsapp mismatch on ${tc.hostname} (${tc.cfCountry})`);
  }
}

async function assertPagesDevPlaceholders(wasmBytes) {
  const pagesHosts = ["deanprice-com.pages.dev", "preview.deanprice-com.pages.dev"];
  const regions = [
    { cfCountry: "GB", phone: DEFAULTS.phoneGB, wa: DEFAULTS.waGB },
    { cfCountry: "IE", phone: DEFAULTS.phoneIE, wa: DEFAULTS.waIE },
    { cfCountry: "TR", phone: DEFAULTS.phoneTR, wa: DEFAULTS.waTR },
  ];

  for (const hostname of pagesHosts) {
    for (const r of regions) {
      const rt = await runWasmInContext(wasmBytes, { hostname, cfCountry: r.cfCountry });
      assert.equal(rt.getContact("email"), DEFAULTS.email, `pages.dev email mismatch on ${hostname}`);
      assert.equal(rt.getContact("phone"), r.phone, `pages.dev phone mismatch on ${hostname} (${r.cfCountry})`);
      assert.equal(rt.getContact("whatsapp"), r.wa, `pages.dev whatsapp mismatch on ${hostname} (${r.cfCountry})`);
    }
  }
}

const HOSTILE_HOSTS = [
  "evil-scraper.com",
  "sub.deanprice.com",
  "www.preview.deanprice-com.pages.dev",
  "a.b.deanprice-com.pages.dev",
  ".deanprice-com.pages.dev",
];

const DEV_HOSTS = [
  "localhost",
  "127.0.0.1",
  "192.168.1.10",
  "node.ts.net",
];

describe("Compiled TinyGo WASM runtime verification", () => {
  it("executes production (!dev) main.wasm in V8 and enforces strict domain locking", async (t) => {
    const wasmBytes = resolveBinary("WASM_PROD_PATH", "main.wasm");
    if (!wasmBytes) {
      t.skip("main.wasm not present locally (compile with tinygo or set WASM_PROD_PATH)");
      return;
    }

    await assertFullContactMatrix(wasmBytes, DEFAULTS);
    await assertPagesDevPlaceholders(wasmBytes);

    for (const host of [...DEV_HOSTS, ...HOSTILE_HOSTS]) {
      const rt = await runWasmInContext(wasmBytes, { hostname: host, cfCountry: "GB" });
      for (const ch of ["email", "phone", "whatsapp"]) {
        assertFailClosed(rt.getContact(ch), `prod !dev ${host}/${ch}`);
      }
    }
  });

  it("proves canary-secret (!dev) WASM decrypts canary contacts on canonical hosts and isolates *.pages.dev", async (t) => {
    const wasmBytes = resolveBinary("WASM_CANARY_PATH");
    if (!wasmBytes) {
      t.skip("WASM_CANARY_PATH not set locally");
      return;
    }

    const canary = makeCanaryExpected();
    assert.notEqual(canary.email, DEFAULTS.email, "Canary email must differ from defaults");

    await assertFullContactMatrix(wasmBytes, canary);
    await assertPagesDevPlaceholders(wasmBytes);

    for (const host of [...DEV_HOSTS, ...HOSTILE_HOSTS]) {
      const rt = await runWasmInContext(wasmBytes, { hostname: host, cfCountry: "GB" });
      for (const ch of ["email", "phone", "whatsapp"]) {
        assertFailClosed(rt.getContact(ch), `canary !dev ${host}/${ch}`);
      }
    }
  });

  it("proves -tags dev WASM resolves defaults on local dev hosts, excludes canary secrets, and fails closed on hostile hosts", async (t) => {
    const wasmBytes = resolveBinary("WASM_DEV_PATH");
    if (!wasmBytes) {
      t.skip("WASM_DEV_PATH not set locally");
      return;
    }

    for (const host of DEV_HOSTS) {
      const rtGB = await runWasmInContext(wasmBytes, { hostname: host, cfCountry: "GB" });
      assert.equal(rtGB.getContact("email"), DEFAULTS.email, `-tags dev must return default email on ${host}`);
      assert.equal(rtGB.getContact("phone"), DEFAULTS.phoneGB, `-tags dev phone GB mismatch on ${host}`);
      assert.equal(rtGB.getContact("whatsapp"), DEFAULTS.waGB, `-tags dev wa GB mismatch on ${host}`);

      const rtIE = await runWasmInContext(wasmBytes, { hostname: host, cfCountry: "IE" });
      assert.equal(rtIE.getContact("phone"), DEFAULTS.phoneIE, `-tags dev phone IE mismatch on ${host}`);
      assert.equal(rtIE.getContact("whatsapp"), DEFAULTS.waIE, `-tags dev wa IE mismatch on ${host}`);

      const rtTR = await runWasmInContext(wasmBytes, { hostname: host, cfCountry: "TR" });
      assert.equal(rtTR.getContact("phone"), DEFAULTS.phoneTR, `-tags dev phone TR mismatch on ${host}`);
      assert.equal(rtTR.getContact("whatsapp"), DEFAULTS.waTR, `-tags dev wa TR mismatch on ${host}`);
    }

    // Verify canonical production host also resolves DEFAULTS (proving //go:build !dev excluded canary data.go)
    for (const r of [
      { cfCountry: "GB", phone: DEFAULTS.phoneGB, wa: DEFAULTS.waGB },
      { cfCountry: "IE", phone: DEFAULTS.phoneIE, wa: DEFAULTS.waIE },
      { cfCountry: "TR", phone: DEFAULTS.phoneTR, wa: DEFAULTS.waTR },
    ]) {
      const rtProdHost = await runWasmInContext(wasmBytes, { hostname: "deanprice.com", cfCountry: r.cfCountry });
      assert.equal(rtProdHost.getContact("email"), DEFAULTS.email, `-tags dev canonical host must return default email (${r.cfCountry})`);
      assert.equal(rtProdHost.getContact("phone"), r.phone, `-tags dev canonical host phone mismatch (${r.cfCountry})`);
      assert.equal(rtProdHost.getContact("whatsapp"), r.wa, `-tags dev canonical host wa mismatch (${r.cfCountry})`);
    }

    for (const host of HOSTILE_HOSTS) {
      const rt = await runWasmInContext(wasmBytes, { hostname: host, cfCountry: "GB" });
      for (const ch of ["email", "phone", "whatsapp"]) {
        assertFailClosed(rt.getContact(ch), `-tags dev hostile ${host}/${ch}`);
      }
    }
  });
});
