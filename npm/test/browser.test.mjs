// Loads the browser build (dist/index.mjs) in headless Chromium and signs and
// verifies with each algorithm. Run `npm run build` first.
//
// CI uses Playwright's bundled Chromium (`npx playwright install chromium`).
// Set CAT_BROWSER_CHANNEL=chrome to use a locally installed Chrome instead.

import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";

const root = join(fileURLToPath(import.meta.url), "..", "..", "dist");
const types = { ".mjs": "text/javascript", ".js": "text/javascript", ".wasm": "application/wasm", ".html": "text/html" };

// Throwaway test keys, the same ones src/tests.rs uses.
const ES256 = {
  priv: "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg7BOlgwBOMKscTUCaG3RmlSCgUznDdxMn+9Pvoqp4pUOhRANCAARWMcvR3DnF1U15IvgcOyAxr3pJPfOHcF7ESuY+H+ya3LCH03PC1d99/XgN1ldF+wmMxVhY0w9iop10N6tNZDTg",
  pub: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEVjHL0dw5xdVNeSL4HDsgMa96ST3zh3BexErmPh/smtywh9NzwtXfff14DdZXRfsJjMVYWNMPYqKddDerTWQ04A==",
};

let server;
let browser;
let origin;

before(async () => {
  server = createServer(async (req, res) => {
    const path = new URL(req.url, "http://localhost").pathname;
    if (path === "/") {
      res.writeHead(200, { "content-type": "text/html" });
      return res.end("<!doctype html><title>test</title>");
    }
    const file = normalize(join(root, path));
    if (!file.startsWith(root)) {
      res.writeHead(403);
      return res.end();
    }
    try {
      const body = await readFile(file);
      res.writeHead(200, { "content-type": types[extname(file)] ?? "application/octet-stream" });
      res.end(body);
    } catch {
      res.writeHead(404);
      res.end();
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  origin = `http://127.0.0.1:${server.address().port}`;
  browser = await chromium.launch({ channel: process.env.CAT_BROWSER_CHANNEL || undefined });
});

after(async () => {
  await browser?.close();
  server?.close();
});

test("the web build signs and verifies in a browser", async () => {
  const page = await browser.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(e));
  await page.goto(origin);

  const result = await page.evaluate(async (keys) => {
    // No init() call: index.mjs awaits it.
    const cat = await import("/index.mjs");
    const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
    const hmac = new TextEncoder().encode("browser-test-hmac-key-of-32-bytes!");
    const out = {};

    const hs = cat.signToken({ alg: "HS256", iss: "browser", expiresIn: 60 }, hmac);
    out.hs256 = cat.verifyToken(hs, "HS256", hmac, { issuer: "browser" }).issuer;

    const es = cat.signToken({ alg: "ES256", iss: "browser" }, b64(keys.priv));
    out.es256 = cat.verifyToken(es, "ES256", b64(keys.pub)).issuer;

    // PS256 needs crypto.getRandomValues for its salt. A throwaway 2048-bit
    // key from WebCrypto keeps the page self-contained.
    const pair = await crypto.subtle.generateKey(
      { name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
      true,
      ["sign", "verify"],
    );
    const priv = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
    const pub = new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey));
    const ps = cat.signToken({ alg: "PS256", iss: "browser" }, priv);
    out.ps256 = cat.verifyToken(ps, "PS256", pub).issuer;

    // The clock is Date.now(), not a stub.
    out.clockSkew = Math.abs(cat.currentTimestamp() - Date.now() / 1000);

    try {
      cat.verifyToken(hs, "HS256", hmac, { now: cat.currentTimestamp() + 120 });
    } catch (e) {
      out.expiredCode = e.code;
    }
    out.encoded = cat.base64UrlEncode(hs).length > 0;
    return out;
  }, ES256);

  assert.deepEqual(errors, []);
  assert.equal(result.hs256, "browser");
  assert.equal(result.es256, "browser");
  assert.equal(result.ps256, "browser");
  assert.ok(result.clockSkew <= 1, `clock skew ${result.clockSkew}`);
  assert.equal(result.expiredCode, "Expired");
  assert.equal(result.encoded, true);
});
