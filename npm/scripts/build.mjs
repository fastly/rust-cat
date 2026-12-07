// Builds the npm package into npm/dist:
//
//   node.cjs    wasm-bindgen --target nodejs glue (CommonJS; reads the .wasm
//               synchronously from disk)
//   web.mjs     wasm-bindgen --target web glue (fetches the .wasm next to it)
//   index.mjs   imports web.mjs and awaits its init() with top-level await, so
//               browser and bundler users never call init() themselves
//   index.d.ts  the TypeScript declarations, shared by both
//   common_access_token_wasm_bg.wasm, which both glue files load
//
// wasm-bindgen emits the same .wasm for both targets (the build checks), so
// the package ships it once. package.json's "exports" sends Node.js to
// node.cjs and everything else to index.mjs.
//
// Needs the wasm32-unknown-unknown Rust target and wasm-bindgen-cli at the
// same version as the wasm-bindgen crate in Cargo.lock. Release builds also
// need wasm-opt, from the binaryen dev dependency (`npm install`).
//
//   node scripts/build.mjs          size-optimized (the wasm-release profile)
//   node scripts/build.mjs --dev    debug build, faster to compile

import { execFileSync } from "node:child_process";
import { copyFileSync, existsSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const npmDir = join(dirname(fileURLToPath(import.meta.url)), "..");
const repoDir = join(npmDir, "..");
const dist = join(npmDir, "dist");
const crate = "common-access-token-wasm";
const stem = "common_access_token_wasm";
const dev = process.argv.includes("--dev");
const profile = dev ? "debug" : "wasm-release";

function run(cmd, args, options = {}) {
  console.log(`> ${cmd} ${args.join(" ")}`);
  return execFileSync(cmd, args, { cwd: repoDir, stdio: "inherit", ...options });
}

function output(cmd, args) {
  return execFileSync(cmd, args, { cwd: repoDir, encoding: "utf8" }).trim();
}

// 1. Compile the binding crate.
// --locked: build exactly the dependencies in the committed Cargo.lock.
run("cargo", [
  "build",
  "--locked",
  "-p",
  crate,
  "--target",
  "wasm32-unknown-unknown",
  ...(dev ? [] : ["--profile", "wasm-release"]),
]);
const wasm = join(repoDir, "target", "wasm32-unknown-unknown", profile, `${stem}.wasm`);

// 2. wasm-bindgen's CLI must match the crate version exactly, or the generated
//    glue doesn't fit the compiled module.
const wanted = output("cargo", ["pkgid", "--locked", "-p", "wasm-bindgen"]).replace(/.*@/, "");
let installed;
try {
  installed = output("wasm-bindgen", ["--version"]).split(" ")[1];
} catch {
  installed = undefined;
}
if (installed !== wanted) {
  console.error(
    `wasm-bindgen ${wanted} is needed (found ${installed ?? "none"}). Install it with:\n` +
      `  cargo install wasm-bindgen-cli --version ${wanted} --locked`,
  );
  process.exit(1);
}

// 3. Generate the JS glue for each target, then keep one .wasm.
rmSync(dist, { recursive: true, force: true });
const tmp = join(dist, ".tmp");
for (const target of ["nodejs", "web"]) {
  run("wasm-bindgen", [wasm, "--target", target, "--out-dir", join(tmp, target)]);
}
const bg = `${stem}_bg.wasm`;
if (!readFileSync(join(tmp, "nodejs", bg)).equals(readFileSync(join(tmp, "web", bg)))) {
  console.error("wasm-bindgen emitted different .wasm files for nodejs and web; ship both");
  process.exit(1);
}
// The glue references its .d.ts in a comment for Deno; point it at index.d.ts.
const glue = (target) =>
  readFileSync(join(tmp, target, `${stem}.js`), "utf8").replace(
    `@ts-self-types="./${stem}.d.ts"`,
    `@ts-self-types="./index.d.ts"`,
  );
writeFileSync(join(dist, "node.cjs"), glue("nodejs"));
writeFileSync(join(dist, "web.mjs"), glue("web"));
renameSync(join(tmp, "nodejs", bg), join(dist, bg));
// Both targets export the same API, and the nodejs declarations have no
// init() extras, so they serve as the package's types. wasm-bindgen declares
// Token[Symbol.dispose]; the reference makes that compile for projects whose
// `lib` predates explicit resource management.
writeFileSync(
  join(dist, "index.d.ts"),
  `/// <reference lib="esnext.disposable" />\n` +
    readFileSync(join(tmp, "nodejs", `${stem}.d.ts`), "utf8"),
);
rmSync(tmp, { recursive: true });
writeFileSync(
  join(dist, "index.mjs"),
  `// Loads the WebAssembly module (fetched next to this file) before any export
// is used, so importers don't have to call init().
import init from "./web.mjs";

await init();

export * from "./web.mjs";
`,
);
copyFileSync(join(repoDir, "LICENSE"), join(npmDir, "LICENSE"));

// 4. Shrink the .wasm, dropping function names and the producers section.
//    wasm-opt reads the enabled features from the target_features section.
if (!dev) {
  const wasmOpt = join(npmDir, "node_modules", ".bin", "wasm-opt");
  if (!existsSync(wasmOpt)) {
    // Without it the release build would ship ~400 KiB of function names.
    console.error("wasm-opt not found: run `npm install` (or build with --dev)");
    process.exit(1);
  }
  run(wasmOpt, ["-Oz", "--strip-debug", "--strip-producers", join(dist, bg), "-o", join(dist, bg)]);
}

const bytes = readFileSync(join(dist, bg));
console.log(
  `${bg}: ${(bytes.length / 1024).toFixed(0)} KiB, ` +
    `${(gzipSync(bytes, { level: 9 }).length / 1024).toFixed(0)} KiB gzipped`,
);
