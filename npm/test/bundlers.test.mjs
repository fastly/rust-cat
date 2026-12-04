// Bundles an app that imports the package with Vite and with webpack, then
// runs each bundle in headless Chromium. The package is installed from its
// `npm pack` tarball, as users get it. Run `npm run build` first.

import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { build as viteBuild } from "vite";
import webpack from "webpack";
import { launch, serve } from "./browser-util.mjs";

const npmDir = join(fileURLToPath(import.meta.url), "..", "..");

// The app: sign and verify HS256 and ES256 (throwaway keys from src/tests.rs),
// and report through window.__result.
const APP = `
import { signToken, verifyToken, currentTimestamp } from "@fastly/common-access-token";

const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const ES256_PRIV = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg7BOlgwBOMKscTUCaG3RmlSCgUznDdxMn+9Pvoqp4pUOhRANCAARWMcvR3DnF1U15IvgcOyAxr3pJPfOHcF7ESuY+H+ya3LCH03PC1d99/XgN1ldF+wmMxVhY0w9iop10N6tNZDTg";
const ES256_PUB = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEVjHL0dw5xdVNeSL4HDsgMa96ST3zh3BexErmPh/smtywh9NzwtXfff14DdZXRfsJjMVYWNMPYqKddDerTWQ04A==";

try {
  const key = new TextEncoder().encode("bundler-test-hmac-key-of-32-bytes!");
  const hs = signToken({ alg: "HS256", iss: "bundled", expiresIn: 60 }, key);
  const es = signToken({ alg: "ES256", iss: "bundled" }, b64(ES256_PRIV));
  window.__result = {
    hs256: verifyToken(hs, "HS256", key).issuer,
    es256: verifyToken(es, "ES256", b64(ES256_PUB)).issuer,
    clockSkew: Math.abs(currentTimestamp() - Date.now() / 1000),
  };
} catch (e) {
  window.__result = { error: String(e) };
}
`;

let project;
let browser;

before(async () => {
  // A throwaway project with the packed package in node_modules.
  project = mkdtempSync(join(tmpdir(), "cat-bundlers-"));
  const packed = execFileSync("npm", ["pack", "--pack-destination", project, "--json"], {
    cwd: npmDir,
    encoding: "utf8",
  });
  const tarball = join(project, JSON.parse(packed)[0].filename);
  execFileSync("tar", ["-xzf", tarball, "-C", project]);
  const installed = join(project, "node_modules", "@fastly");
  mkdirSync(installed, { recursive: true });
  renameSync(join(project, "package"), join(installed, "common-access-token"));
  writeFileSync(join(project, "main.js"), APP);
  browser = await launch();
});

after(async () => {
  await browser?.close();
  if (project) rmSync(project, { recursive: true, force: true });
});

/** Loads `dir` in the browser and returns window.__result. */
async function run(dir) {
  const server = await serve(dir);
  const page = await browser.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  try {
    await page.goto(server.origin);
    await page.waitForFunction(() => window.__result, null, { timeout: 15_000 });
    const result = await page.evaluate(() => window.__result);
    assert.deepEqual(errors, []);
    return result;
  } finally {
    await page.close();
    await server.close();
  }
}

/** Every bundled file's text, to check which build was bundled. */
function bundledText(dir) {
  return readdirSync(dir, { recursive: true })
    .filter((f) => /\.m?js$/.test(f))
    .map((f) => readFileSync(join(dir, f), "utf8"))
    .join("\n");
}

function checkResult(result) {
  assert.equal(result.error, undefined, result.error);
  assert.equal(result.hs256, "bundled");
  assert.equal(result.es256, "bundled");
  assert.ok(result.clockSkew <= 1);
}

test("Vite", async () => {
  writeFileSync(
    join(project, "index.html"),
    `<!doctype html><title>vite</title><script type="module" src="/main.js"></script>`,
  );
  const outDir = join(project, "dist-vite");
  await viteBuild({
    root: project,
    configFile: false,
    logLevel: "warn",
    build: { outDir, emptyOutDir: true },
  });
  assert.ok(readdirSync(join(outDir, "assets")).some((f) => f.endsWith(".wasm")), "wasm emitted");
  assert.doesNotMatch(bundledText(outDir), /readFileSync/, "the Node.js build was bundled");
  checkResult(await run(outDir));
});

test("webpack", async () => {
  const outDir = join(project, "dist-webpack");
  const stats = await new Promise((resolve, reject) =>
    webpack(
      {
        mode: "production",
        context: project,
        entry: "./main.js",
        output: { path: outDir, filename: "main.js", clean: true },
        performance: { hints: false },
      },
      (err, stats) => (err ? reject(err) : resolve(stats)),
    ),
  );
  assert.ok(!stats.hasErrors(), stats.toString("errors-only"));
  writeFileSync(join(outDir, "index.html"), `<!doctype html><title>webpack</title><script src="main.js"></script>`);
  assert.ok(readdirSync(outDir).some((f) => f.endsWith(".wasm")), "wasm emitted");
  assert.doesNotMatch(bundledText(outDir), /readFileSync/, "the Node.js build was bundled");
  checkResult(await run(outDir));
});
