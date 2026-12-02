// DEV ONLY: drives the member-side viewer page (viewer.js) in a real headless Chromium
// against a local fd-verify-service + synthetic OMD mock. Checks: frames are drawn on the
// canvas, the phone text box and Enter button reach the remote browser, and the login is
// detected (the service moves to proving). No attestor needed: proving is expected to fail.
// Usage: node viewer-chromium.mjs <mock-key.pem> <mock-cert.pem>
import {spawn} from "node:child_process";
import {mkdtempSync, rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {createHmac, randomBytes} from "node:crypto";
import {createService} from "../server.mjs";

const [key, cert] = process.argv.slice(2);
const sleep = ms => new Promise(r => setTimeout(r, ms));
const MOCK = 18543, SVC = 18544, FORUM = "http://127.0.0.1:3999";
const mock = spawn(process.execPath, [new URL("./mock-omd.mjs", import.meta.url).pathname, String(MOCK), key, cert], {stdio: "ignore"});
const secret = randomBytes(32).toString("hex");
const svc = createService({forums: [FORUM], startUrl: `https://localhost:${MOCK}/login`, accountUrl: `https://localhost:${MOCK}/area-reservada/perfil`,
  loggedInCheck: "document.getElementById('perfil')", allowedHosts: [`localhost:${MOCK}`], purpose: "x", attestorUrl: "ws://127.0.0.1:1/ws",
  matchRegex: "x", redactionRegex: "x", attestorCore: "/nonexistent", linkSecret: secret, insecureCookies: true, devIgnoreCertErrors: true, port: SVC});
await new Promise(r => svc.listen(SVC, "127.0.0.1", r));
await sleep(500);

const profile = mkdtempSync(join(tmpdir(), "fd-viewer-"));
const chrome = spawn("chromium", ["--headless=new", "--remote-debugging-pipe", `--user-data-dir=${profile}`, "--no-first-run", "--disable-gpu", "--window-size=430,1000", "about:blank"], {stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"]});
let id = 0, buf = ""; const waiting = new Map();
chrome.stdio[4].on("data", d => { buf += d; let i; while ((i = buf.indexOf("\0")) >= 0) { const m = JSON.parse(buf.slice(0, i)); buf = buf.slice(i + 1); if (m.id && waiting.has(m.id)) { const w = waiting.get(m.id); waiting.delete(m.id); m.error ? w.rej(new Error(JSON.stringify(m.error))) : w.res(m.result); } } });
const cdp = (method, params = {}, sessionId) => new Promise((res, rej) => { const m = {id: ++id, method, params, ...(sessionId ? {sessionId} : {})}; waiting.set(m.id, {res, rej}); chrome.stdio[3].write(JSON.stringify(m) + "\0"); });
let ok = false;
try {
  const {targetId} = await cdp("Target.createTarget", {url: "about:blank"});
  const {sessionId: s} = await cdp("Target.attachToTarget", {targetId, flatten: true});
  const ev = async e => (await cdp("Runtime.evaluate", {expression: e, awaitPromise: true, returnByValue: true}, s)).result.value;
  const waitFor = async (e, ms) => { for (let t = 0; t < ms; t += 250) { if (await ev(e)) return true; await sleep(250); } return false; };
  const c = randomBytes(16).toString("hex"), exp = Math.floor(Date.now() / 1000) + 600;
  const sig = createHmac("sha256", Buffer.from(secret, "hex")).update(`fd-provider-link-v1\0${c}\0${FORUM}\0${exp}`).digest("base64url");
  await cdp("Page.navigate", {url: `http://127.0.0.1:${SVC}/v?c=${c}&f=${encodeURIComponent(FORUM)}&e=${exp}&s=${sig}`}, s);
  // a frame was drawn: some canvas pixel is not transparent
  const drawn = "(() => { const c = document.getElementById('c'); if (!c) return false; const d = c.getContext('2d').getImageData(0, 0, c.width, c.height).data; let n = 0; for (let i = 3; i < d.length; i += 4000) if (d[i]) n++; return n > 10; })()";
  if (!await waitFor(drawn, 20000)) throw new Error("no frame drawn on the canvas");
  console.log("viewer: remote frames drawn on canvas");
  // tap the remote input field (it has autofocus anyway), then type via the phone text box
  await ev(`(() => { const k = document.getElementById('k'); k.focus(); k.value = 'sess-A-54321'; k.dispatchEvent(new Event('input')); return true; })()`);
  await sleep(500);
  await ev("document.getElementById('enter').click(), true");
  if (!await waitFor("/prova|Não foi possível/.test(document.getElementById('s').textContent)", 20000)) throw new Error("login via viewer not detected; status: " + await ev("document.getElementById('s').textContent"));
  console.log("viewer: typed login reached the remote browser; status now:", await ev("document.getElementById('s').textContent"));
  ok = true;
} catch (e) { console.error("VIEWER TEST FAILED:", e.message); }
finally { chrome.kill(); mock.kill(); svc.close(); for (const x of svc.svc.sessions.values()) x.end("fim"); await sleep(500); rmSync(profile, {recursive: true, force: true}); }
console.log(ok ? "VIEWER PASS" : "VIEWER FAIL"); process.exit(ok ? 0 : 1);
