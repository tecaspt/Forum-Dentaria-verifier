// Bundles app-prover.mts + the patched attestor-core client into dist/prover.mjs, copies the
// runtime files for ONE target platform next to it, and writes dist/app-config.json.
//
// Usage: ATTESTOR_CORE=/path/to/patched/attestor-core node build-prover.mjs
//   FD_TARGET_PLATFORM / FD_TARGET_ARCH  target (default: this machine), e.g. win32 x64
//   GNARK_LIBS     extra dir with <platform>-<arch>-lib{prove,verify}.so (CI-built from source)
//   FD_POLICY      pinned OMD policy JSON (default ../../ops/verification/omd-regex.json)
//   FD_PROVER_OUT  output directory (default ../app/dist, i.e. verifier/app/dist)
//   FD_APP_CONFIG  app configuration JSON (default ../app/app.config.json)
//   FD_ESBUILD    optional path to the esbuild module for standalone/public builds
//   FD_DEV_BUILD=1 DEV ONLY: allow the synthetic mock (extra CA, dev config overrides)
import { cpSync, mkdirSync, rmSync, readdirSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { createHash } from "node:crypto";
import { createRequire } from "node:module";
const requireHere = createRequire(import.meta.url);
const requireApp = createRequire(new URL("../app/package.json", import.meta.url));
const esbuild = process.env.FD_ESBUILD
	? requireHere(process.env.FD_ESBUILD)
	: (() => { try { return requireApp("esbuild"); } catch { return requireHere("esbuild"); } })();
const { build } = esbuild;
const core = process.env.ATTESTOR_CORE;
if (!core) throw new Error("ATTESTOR_CORE not set");
const here = new URL(".", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1");
const dist = resolve(process.env.FD_PROVER_OUT || join(here, "../app/dist"));
const platform = process.env.FD_TARGET_PLATFORM || process.platform;
const arch = process.env.FD_TARGET_ARCH || process.arch;
const dev = process.env.FD_DEV_BUILD === "1";
if (!["linux", "darwin", "win32"].includes(platform) || !["x64", "arm64"].includes(arch)) throw new Error(`unsupported target ${platform}/${arch}`);
rmSync(dist, { recursive: true, force: true }); mkdirSync(dist, { recursive: true });
const nm = join(core, "node_modules");
const external = ["re2", "bufferutil", "utf-8-validate"]; // not shipped (optional; re2 has a JS fallback)
// koffi stays a separate (native) package, shipped as dist/vendor/koffi: electron-builder drops
// nested node_modules folders, so the bundle imports it by relative path instead of by name.
const koffiPath = { name: "koffi-path", setup(b) {
  b.onResolve({ filter: /^koffi$/ }, () => ({ path: "./vendor/koffi/index.js", external: true }));
} };
// zk-symmetric-crypto finds its native libs/keys relative to its own file (import.meta.url).
// Inside the bundle, point those URLs at dist/zk/<same relative path> and fix the
// file:// -> path conversion (the upstream string replace breaks on Windows).
const zkLib = join(nm, "@reclaimprotocol/zk-symmetric-crypto/lib") + "/";
const zkPaths = { name: "zk-paths", setup(b) {
  b.onLoad({ filter: /zk-symmetric-crypto[\\/]lib[\\/].*\.js$/ }, async args => {
    const rel = "lib/" + args.path.slice(zkLib.length).split("\\").join("/");
    let src = readFileSync(args.path, "utf8");
    src = src.split("import.meta.url.replace('file://', '')").join(`__fdPath(__fdZkUrl(${JSON.stringify(rel)}))`);
    src = src.split("import.meta.url").join(`__fdZkUrl(${JSON.stringify(rel)})`);
    return { contents: src, loader: "js" };
  });
} };
await build({
  entryPoints: [join(here, "app-prover.mts")], outfile: join(dist, "prover.mjs"), bundle: true, format: "esm",
  platform: "node", target: "node20", external, nodePaths: [nm], alias: { "attestor-core": core },
  plugins: [zkPaths, koffiPath],
  banner: { js: "import { createRequire as __cr } from 'node:module'; import { fileURLToPath as __fdPath } from 'node:url'; const require = __cr(import.meta.url); const __fdZkUrl = rel => new URL('./zk/' + rel, import.meta.url).href;" },
  define: { __FD_DEV__: dev ? "true" : "false" },
  logLevel: "warning",
});
// Runtime files next to the bundle
const zk = join(nm, "@reclaimprotocol/zk-symmetric-crypto");
// Only the non-OPRF gnark keys (OPRF/toprf is disabled on our attestor), pinned by hash: these are
// the files of zk-symmetric-crypto 7e9026f (poc/reclaim-toprf-harness/regen/key-hashes.txt).
// ZK_RESOURCES: a resources/gnark dir (e.g. the pinned source checkout in CI).
const KEY_SHA256 = {
  "pk.chacha20": "e74dbfb793af8e3b62f8be035fa20764e1076ac415057204dbc1336e3079d12f",
  "pk.aes128": "91c509d3324b7c0c8eaf7cba9b0910a4d880533d1e613d37b48b8747c8f2412b",
  "pk.aes256": "bc8277d9f9a3e06b411210a5b78fc05146529971ef93e7a58d48cd7c24e17586",
  "r1cs.chacha20": "517cdf7642c84dcb165a29f0accea413178fc11b21d8998461156a1acce6ebbd",
  "r1cs.aes128": "8ef58f13706568eed44f9aa40b97da7c2f2a7f1bce47b7bfe52f7df860a049fb",
  "r1cs.aes256": "7f589a6d1a24efa6d01f663c11b671e0abef196c15cadb93d2c6b226df7bf0dd",
};
const keyDir = process.env.ZK_RESOURCES || join(zk, "resources/gnark");
mkdirSync(join(dist, "zk/resources/gnark"), { recursive: true });
for (const [f, want] of Object.entries(KEY_SHA256)) {
  const buf = readFileSync(join(keyDir, f));
  if (createHash("sha256").update(buf).digest("hex") !== want) throw new Error("gnark key hash mismatch: " + f);
  writeFileSync(join(dist, "zk/resources/gnark", f), buf);
}
// Native gnark libs for the target only. The loader (lib/gnark/utils.js) loads BOTH libprove and
// libverify, named <process.platform>-<go arch>-lib*.so (x64 -> x86_64), also on Windows/macOS.
// GNARK_LIBS (CI-built from source) wins over the prebuilt ones shipped in the npm package.
const goArch = arch === "x64" ? "x86_64" : arch;
mkdirSync(join(dist, "zk/bin/gnark"), { recursive: true });
for (const mod of ["libprove", "libverify"]) {
  const name = `${platform}-${goArch}-${mod}.so`;
  const src = [process.env.GNARK_LIBS, join(zk, "bin/gnark")].filter(Boolean).map(d => join(d, name)).find(existsSync);
  if (!src) throw new Error(`gnark ${mod} missing for ${platform}/${arch} (${name}); build it from source and set GNARK_LIBS`);
  cpSync(src, join(dist, "zk/bin/gnark", name));
}
// stwo engine helper loaded at runtime by the bundled wrapper (unused with gnark, but imported)
mkdirSync(join(dist, "zk/lib/stwo"), { recursive: true });
for (const f of ["s2circuits.cjs", "s2circuits_bg.wasm"]) cpSync(join(zk, "lib/stwo", f), join(dist, "zk/lib/stwo", f));
// koffi: JS + the one native binary for the target (the package ships ~18 platforms, 77 MB)
const koffiSrc = join(nm, "koffi"), koffiOut = join(dist, "vendor/koffi");
mkdirSync(koffiOut, { recursive: true });
for (const f of ["index.js", "indirect.js", "package.json", "LICENSE.txt", "index.d.ts"]) if (existsSync(join(koffiSrc, f))) cpSync(join(koffiSrc, f), join(koffiOut, f));
if (existsSync(join(koffiSrc, "lib"))) cpSync(join(koffiSrc, "lib"), join(koffiOut, "lib"), { recursive: true });
const triplet = `${platform}_${arch}`;
if (!existsSync(join(koffiSrc, "build/koffi", triplet, "koffi.node"))) throw new Error("koffi binary missing for " + triplet);
mkdirSync(join(koffiOut, "build/koffi", triplet), { recursive: true });
cpSync(join(koffiSrc, "build/koffi", triplet, "koffi.node"), join(koffiOut, "build/koffi", triplet, "koffi.node"));

// App config: forum allowlist + attestor (app.config.json) + the pinned OMD policy, embedded.
const appConfigFile = resolve(process.env.FD_APP_CONFIG || join(here, "../app/app.config.json"));
const cfg = JSON.parse(readFileSync(appConfigFile, "utf8"));
const privatePolicy = join(here, "../../ops/verification/omd-regex.json");
const publicPolicy = join(here, "../policy/omd-regex.json");
const policyFile = resolve(process.env.FD_POLICY || (existsSync(privatePolicy) ? privatePolicy : publicPolicy));
const pol = JSON.parse(readFileSync(policyFile, "utf8"));
for (const k of ["startUrl", "url", "matchRegex", "redactionRegex"]) if (typeof pol[k] !== "string" || !pol[k]) throw new Error("policy: " + k);
for (const o of cfg.forums) { const u = new URL(o); if (u.origin !== o || (u.protocol !== "https:" && !dev)) throw new Error("forum origin must be an https origin: " + o); }
const att = new URL(cfg.attestorUrl);
if (att.protocol !== "wss:" && !dev) throw new Error("attestorUrl must be wss:// in release builds");
const appConfig = {
  dev, forums: cfg.forums, attestorUrl: cfg.attestorUrl, purpose: cfg.purpose, allowedHosts: cfg.allowedHosts,
  startUrl: pol.startUrl || pol.url, accountUrl: pol.url, matchRegex: pol.matchRegex, redactionRegex: pol.redactionRegex,
  policySha256: createHash("sha256").update(readFileSync(policyFile)).digest("hex"),
};
for (const u of [appConfig.startUrl, appConfig.accountUrl]) if (!appConfig.allowedHosts.includes(new URL(u).host)) throw new Error("OMD URL host not in allowedHosts: " + u);
writeFileSync(join(dist, "app-config.json"), JSON.stringify(appConfig, null, 1) + "\n");
console.log(`prover bundle ready: ${dist} (${platform}/${arch}${dev ? ", DEV BUILD" : ""})`);
