// fd-verify-service: no-install OMD verification by remote browser (docs/VERIFICATION_OFFLOAD.md).
// One fresh headless Chromium per session (throwaway profile, killed afterwards), streamed to
// the member's own browser as JPEG frames (SSE) with input sent back (fetch). When the
// configured account page loads, the session cookie is taken from THAT browser's cookie store,
// the browser is destroyed, the proof client runs, and only the signed claim goes to the forum.
//
// Dependency-free (Node 22 + Chromium). Never logs frames, input, cookies or page content.
// O1 (trusted) runs this as is; O2 runs the same image inside an attested confidential VM.
//
// Usage: node server.mjs <config.json>
import {createServer} from "node:http";
import {spawn} from "node:child_process";
import {MARKUP_PROBE} from "./markup-probe.mjs";
import {mkdtempSync, rmSync, readFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join, dirname} from "node:path";
import {randomBytes, timingSafeEqual, createHmac} from "node:crypto";
import {fileURLToPath} from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const viewerJs = readFileSync(join(here, "viewer.js"), "utf8");

/** "fdt1:<32 hex>:<exp>:<64 hex>" — the per-challenge code the forum prints for this service. */
export const TICKET_RE = /^fdt1:([0-9a-f]{32}):(\d{1,12}):([0-9a-f]{64})$/;
/**
 * The code a member pastes in self-hosted mode. Format and expiry are checked; the MAC is not
 * (that check needs FD_TOPRF_TICKET_SECRET, which only the forum and the attestor hold; the attestor
 * checks it when the prover presents the code). The code only lets this one challenge reach the
 * attestor, and the forum still verifies the resulting proof. Returns {challenge, exp} or null.
 */
export function parseTicket(code, now = Math.floor(Date.now() / 1000)) {
  const m = TICKET_RE.exec(String(code ?? "").trim());
  if (!m) return null;
  const exp = Number(m[2]);
  if (!Number.isSafeInteger(exp) || exp < now || exp > now + 900) return null;
  return {challenge: m[1], exp};
}

// A self-hosted copy shares no secret with anyone: the member authenticates to the attestor with
// the same per-challenge ticket the desktop app uses, so no link secret and no signing key exist.
export function isSelfHosted(cfg = {}) {
  return cfg.selfHosted === true || ["1", "true", "yes"].includes(String(process.env.FDV_SELF_HOSTED ?? "").trim().toLowerCase());
}

export function loadConfig(cfg) {
  const req = (k, t = "string") => { if (typeof cfg[k] !== t) throw new Error("config: " + k); return cfg[k]; };
  for (const k of ["startUrl", "accountUrl", "purpose", "attestorUrl", "matchRegex", "redactionRegex"]) req(k);
  if (!Array.isArray(cfg.forums) || !cfg.forums.length) throw new Error("config: forums");
  if (!Array.isArray(cfg.allowedHosts) || !cfg.allowedHosts.length) throw new Error("config: allowedHosts");
  const selfHosted = isSelfHosted(cfg);
  // Hosted mode only: signed links need the secret shared with the forum. A self-hosted copy has
  // no shared secret at all — it authenticates to the attestor with the code the member pastes —
  // so linkSecret/authKeyFile are ignored there and never read.
  const linkSecret = selfHosted ? "" : (cfg.linkSecret ?? process.env.FDV_LINK_SECRET ?? "");
  if (!selfHosted && !/^[0-9a-f]{64}$/.test(linkSecret)) throw new Error("FDV_LINK_SECRET (64 hex, shared with the forum) required");
  return {maxSessions: 2, sessionTtlS: 600, chromium: "chromium", port: 8443,
    proverCmd: [process.execPath, "--experimental-strip-types", "--no-warnings", join(here, "../prover/prove.mts")], ...cfg,
    // Last on purpose: these two are this function's decision, not the file's.
    selfHosted, linkSecret, host: cfg.host || "127.0.0.1"};  // local-only unless configured otherwise
}

const KEYS = {Enter: [13, "\r"], Backspace: [8], Tab: [9], Escape: [27], ArrowLeft: [37], ArrowUp: [38], ArrowRight: [39], ArrowDown: [40], Delete: [46]};

class BrowserSession {
  constructor(svc, {challenge, forum}) {
    this.svc = svc; this.cfg = svc.cfg; this.challenge = challenge; this.forum = forum;
    this.id = randomBytes(16).toString("hex"); this.secret = randomBytes(32).toString("base64url");
    this.listeners = new Set(); this.state = "starting"; this.lastFrame = null;
    this.cdpId = 0; this.waiting = new Map(); this.buf = "";
    this.deadline = setTimeout(() => this.end("expirou"), this.cfg.sessionTtlS * 1000);
  }
  async start({width = 412, height = 820} = {}) {
    this.profile = mkdtempSync(join(tmpdir(), "fdv-"));
    const args = ["--headless=new", "--remote-debugging-pipe", `--user-data-dir=${this.profile}`, "--no-first-run",
      "--no-default-browser-check", "--disable-extensions", "--disable-sync", "--disable-background-networking",
      "--disable-component-update", "--disable-default-apps", "--block-new-web-contents", "--disable-gpu",
      "--password-store=basic", "--disable-features=Translate,AutofillServerCommunication,MediaRouter",
      `--window-size=${width},${height}`, "about:blank"];
    if (this.cfg.devIgnoreCertErrors) args.push("--ignore-certificate-errors"); // DEV ONLY (synthetic mock)
    this.proc = spawn(this.cfg.chromium, args, {stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"]});
    this.proc.on("exit", () => { if (this.state !== "proving" && this.state !== "done" && this.state !== "ended") this.end("navegador terminou"); });
    this.proc.stdio[4].on("data", d => this.onData(d));
    for (const st of [this.proc.stdio[3], this.proc.stdio[4]]) st.on("error", () => this.end("navegador terminou"));
    this.proc.on("error", () => this.end("navegador indisponível"));
    const {targetId} = await this.cdp("Target.createTarget", {url: "about:blank"});
    const {sessionId} = await this.cdp("Target.attachToTarget", {targetId, flatten: true});
    this.sid = sessionId;
    const s = (m, p) => this.cdp(m, p, sessionId);
    await s("Page.enable"); await s("Network.enable");
    // Look like a normal Chrome (sites may serve headless browsers a different page).
    const {userAgent} = await this.cdp("Browser.getVersion");
    await s("Network.setUserAgentOverride", {userAgent: userAgent.replace(/HeadlessChrome/g, "Chrome")});
    await s("Emulation.setDeviceMetricsOverride", {width, height, deviceScaleFactor: 1, mobile: width < 700});
    // Only allowlisted hosts may be loaded as documents (top level and frames).
    await s("Fetch.enable", {patterns: [{resourceType: "Document", requestStage: "Request"}]});
    await s("Page.startScreencast", {format: "jpeg", quality: 60, maxWidth: width, maxHeight: height, everyNthFrame: 1});
    this.state = "browsing";
    this.poll = setInterval(() => this.checkReady(), 4000);
    await s("Page.navigate", {url: this.cfg.startUrl});
  }
  onData(d) {
    this.buf += d; let i;
    while ((i = this.buf.indexOf("\0")) >= 0) {
      const m = JSON.parse(this.buf.slice(0, i)); this.buf = this.buf.slice(i + 1);
      if (m.id && this.waiting.has(m.id)) { const w = this.waiting.get(m.id); this.waiting.delete(m.id); m.error ? w.rej(new Error(m.error.message)) : w.res(m.result); }
      else if (m.method) this.onEvent(m).catch(e => {
        // Navigations race with in-flight CDP calls (context destroyed, superseded interception):
        // those are harmless. Only a dead browser ends the session. Log the method only (no content).
        if (!this.proc || this.proc.exitCode !== null) return this.end("erro");
        console.error("cdp event error (ignored):", m.method, String(e?.message || e).replace(/https?:\/\/\S+/g, "<url>").slice(0, 80));
      });
    }
  }
  cdp(method, params = {}, sessionId) {
    if (!this.proc || this.proc.exitCode !== null) return Promise.reject(new Error("browser gone"));
    return new Promise((res, rej) => { const m = {id: ++this.cdpId, method, params, ...(sessionId ? {sessionId} : {})}; this.waiting.set(m.id, {res, rej}); this.proc.stdio[3].write(JSON.stringify(m) + "\0"); });
  }
  hostAllowed(u) { try { const x = new URL(u); return x.protocol === "https:" && this.cfg.allowedHosts.includes(x.host); } catch { return false; } }
  async onEvent(m) {
    const s = (meth, p) => this.cdp(meth, p, this.sid);
    if (m.method === "Page.screencastFrame") {
      await s("Page.screencastFrameAck", {sessionId: m.params.sessionId});
      this.lastFrame = m.params.data;
      this.emit("frame", m.params.data);
    } else if (m.method === "Fetch.requestPaused") {
      if (this.hostAllowed(m.params.request.url)) await s("Fetch.continueRequest", {requestId: m.params.requestId});
      else await s("Fetch.failRequest", {requestId: m.params.requestId, errorReason: "BlockedByClient"});
    } else if (m.method === "Page.loadEventFired" && this.state === "browsing") {
      await this.checkReady();
    }
  }
  // Readiness does not depend on which OMD page is on screen: while the user browses omd.pt,
  // fetch the account URL in-page (their own session, the same bytes the proof will request)
  // and test the pinned regex. Runs on every page load and every 4 s (logins via JS/AJAX don't
  // always fire a load). Only a state name and fixed yes/no flags leave the browser.
  async checkReady() {
    if (this.state !== "browsing" || this.checking) return;
    this.checking = true;
    try {
      const acct = JSON.stringify(this.cfg.accountUrl), rx = JSON.stringify(this.cfg.matchRegex);
      const {result} = await this.cdp("Runtime.evaluate", {awaitPromise: true, returnByValue: true, expression: `(async () => { try {
        const A = new URL(${acct});
        if (location.origin !== A.origin) return "other";
        const r = await fetch(${acct}, {credentials: "include", cache: "no-store"});
        const raw = await r.text(), strip = p => p.replace(/\\/+$/, ""), F = new URL(r.url);
        const samePath = F.origin === A.origin && strip(F.pathname) === strip(A.pathname);
        if (r.ok && samePath && new RegExp(${rx}).test(raw)) return "ready";
        if (raw.includes("omd-loginform") || /type=["']?password/i.test(raw) && !samePath) return "login";
        return {state: "account", flags: {
          status2xx: r.ok, redirected: r.redirected, samePath, finalSegments: F.pathname.split("/").filter(Boolean).length, finalHasQuery: F.search.length > 1,
          passwordField: /type=["']?password/i.test(raw),
          rawLabelUtf8: raw.includes("Cédula profissional nº"), rawLabelEntities: /C&eacute;dula|n&ordm;|n&#186;|C&#233;dula/.test(raw),
          rawNbspAfterLabel: /nº(&nbsp;|\\u00a0|&#160;)\\d/.test(raw), rawCedSpanClass: raw.includes('class="d-block d-md-inline-block">C'),
          rawLabelAnyCase: /c(é|&eacute;|e)dula\\s+profissional/i.test(raw), associado: /associad[oa]/i.test(raw),
          domMatch: new RegExp(${rx}).test(document.documentElement.outerHTML), rawLong: raw.length > 5000 }};
      } catch (e) { return {state: "error", flags: {name: String(e && e.name)}}; } })()`}, this.sid);
      const st = typeof result?.value === "string" ? result.value : result?.value?.state || "none";
      const changed = st !== this.lastPageState;
      if (changed) { this.lastPageState = st; console.error("page state:", st); } // state name only
      if (st === "ready" && this.state === "browsing") return await this.finish();
      if (st === "account" || st === "error") {
        const f = result.value.flags || {}, line = Object.entries(f).map(([k, v]) => k + "=" + (typeof v === "boolean" ? (v ? 1 : 0) : String(v).replace(/[^A-Za-z0-9]/g, "").slice(0, 20))).join(" ");
        if (line !== this.lastDiag && (this.diagCount = (this.diagCount || 0) + 1) <= 4) { this.lastDiag = line; console.error("account page not ready:", line); }
        if (st === "account" && changed) {
          this.emit("status", "Sessão iniciada, mas a página de conta da OMD não tem o formato esperado. Avise o administrador do fórum.");
          if (!this.probed) { this.probed = true;
            // Same sanitized shape report the owner ran by hand (no words, digits -> 9, no values).
            try {
              const {result: pr} = await this.cdp("Runtime.evaluate", {expression: MARKUP_PROBE, awaitPromise: true, returnByValue: true}, this.sid);
              if (typeof pr?.value === "string" && !/[0-8@]/.test(JSON.stringify(JSON.parse(pr.value).markup_windows).replace(/<[^>]*>/g, ""))) console.error("markup probe:", pr.value.slice(0, 4000));
              else console.error("markup probe: unavailable");
            } catch { console.error("markup probe: failed"); }
          }
        }
      }
    } catch { /* navigation in progress: next tick retries */ } finally { this.checking = false; }
  }
  emit(type, data) { for (const l of this.listeners) l(type, data); }
  async input(ev) {
    if (this.state !== "browsing") return;
    const s = (m, p) => this.cdp(m, p, this.sid);
    const num = v => Math.max(0, Math.min(4000, Math.round(Number(v) || 0)));
    if (ev.t === "mouse" && ["mousePressed", "mouseReleased", "mouseMoved"].includes(ev.type))
      await s("Input.dispatchMouseEvent", {type: ev.type, x: num(ev.x), y: num(ev.y), button: ev.type === "mouseMoved" ? "none" : "left", clickCount: ev.type === "mouseMoved" ? 0 : 1});
    else if (ev.t === "wheel")
      await s("Input.dispatchMouseEvent", {type: "mouseWheel", x: num(ev.x), y: num(ev.y), deltaX: Math.max(-2000, Math.min(2000, Number(ev.dx) || 0)), deltaY: Math.max(-2000, Math.min(2000, Number(ev.dy) || 0))});
    else if (ev.t === "text" && typeof ev.text === "string" && ev.text.length <= 256)
      await s("Input.insertText", {text: ev.text});
    else if (ev.t === "key" && Object.hasOwn(KEYS, ev.key)) {
      const [code, text] = KEYS[ev.key];
      await s("Input.dispatchKeyEvent", {type: "keyDown", key: ev.key, code: ev.key, windowsVirtualKeyCode: code, ...(text ? {text} : {})});
      await s("Input.dispatchKeyEvent", {type: "keyUp", key: ev.key, code: ev.key, windowsVirtualKeyCode: code});
    } else if (ev.t === "back") await s("Runtime.evaluate", {expression: "history.back()"});
  }
  async finish() {
    clearInterval(this.poll);
    this.state = "proving";
    this.emit("status", "A gerar a prova criptográfica (cerca de 1 minuto)…");
    let cookieStr;
    try {
      const {cookies} = await this.cdp("Network.getCookies", {urls: [this.cfg.accountUrl]}, this.sid);
      cookieStr = cookies.map(c => `${c.name}=${c.value}`).join("; ");
    } finally { this.killBrowser(); }
    const job = {cookieStr, url: this.cfg.accountUrl, matchRegex: this.cfg.matchRegex, redactionRegex: this.cfg.redactionRegex,
      nonce: this.challenge, purpose: this.cfg.purpose, attestorUrl: this.cfg.attestorUrl,
      // Self-hosted: the attestor sees the same per-challenge ticket the desktop app sends.
      // Hosted: the provider's own signing key. Never both.
      ...(this.ticket ? {ticket: this.ticket} : {authKeyFile: this.cfg.authKeyFile}),
      authId: this.cfg.authId, hostWhitelist: [new URL(this.cfg.accountUrl).hostname], extraRootCaFile: this.cfg.devExtraRootCaFile};
    cookieStr = null;
    const submission = await new Promise(resolve => {
      const p = spawn(this.cfg.proverCmd[0], this.cfg.proverCmd.slice(1), {stdio: ["pipe", "pipe", this.cfg.devProverLog ? "pipe" : "ignore"], env: {PATH: process.env.PATH, ATTESTOR_CORE: this.cfg.attestorCore, ...(this.cfg.devProverLog ? {FD_PROVER_DEBUG: "1"} : {})}});
      if (this.cfg.devProverLog) import("node:fs").then(fs => p.stderr.pipe(fs.createWriteStream(this.cfg.devProverLog))); // DEV ONLY (synthetic)
      let out = ""; p.stdout.on("data", d => out += d);
      p.on("exit", code => { const line = out.split("\n").find(l => l.startsWith("FD_SUBMISSION ")); resolve(code === 0 && line ? line.slice(14) : null); });
      p.stdin.end(JSON.stringify(job));
    });
    job.cookieStr = null;
    if (!submission) return this.end("Não foi possível gerar a prova.");
    if (this.cfg.devDumpSubmission) (await import("node:fs")).writeFileSync(this.cfg.devDumpSubmission, submission); // DEV ONLY (synthetic)
    let concluir;
    try {
      // optional internal address for a forum on the same host (no hairpin NAT needed)
      const r = await fetch(((this.cfg.forumInternal || {})[this.forum] || this.forum) + "/api/inscricao/prova", {method: "POST", headers: {"content-type": "application/json"}, body: submission, redirect: "error"});
      const j = await r.json();
      if (r.ok && typeof j.concluir === "string" && j.concluir.startsWith(this.forum + "/membros/concluir#t=")) concluir = j.concluir;
    } catch {}
    if (!concluir) return this.end("O fórum recusou a prova ou o código expirou.");
    this.state = "done";
    this.emit("done", concluir);
    this.cleanup();
  }
  killBrowser() {
    try { this.proc?.kill("SIGKILL"); } catch {}
    setTimeout(() => { try { rmSync(this.profile, {recursive: true, force: true}); } catch {} }, 500);
  }
  end(reason) {
    if (this.state === "ended") return;
    this.state = "ended";
    for (const w of this.waiting.values()) w.rej(new Error("ended"));
    this.waiting.clear();
    this.emit("error", reason);
    this.killBrowser();
    this.cleanup();
  }
  cleanup() {
    clearTimeout(this.deadline); clearInterval(this.poll);
    this.svc.sessions.delete(this.id);
    setTimeout(() => { for (const l of this.listeners) l("close"); this.listeners.clear(); }, 1000);
  }
}

const SEC = {"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY", "Cache-Control": "no-store",
  "Cross-Origin-Opener-Policy": "same-origin", "Content-Security-Policy": "default-src 'none'; script-src 'self'; connect-src 'self'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"};
// Same rules as SEC, but the start page posts to itself (self-hosted mode only).
const SEC_FORM = {...SEC, "Content-Security-Policy": SEC["Content-Security-Policy"].replace("form-action 'none'", "form-action 'self'")};
const esc = s => String(s).replace(/[&<>"']/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
const PAGE_CSS = "body{margin:0;font:15px system-ui,sans-serif;background:#f4f4f2;color:#1b1b1b}header{padding:8px 12px;background:#fff;border-bottom:1px solid #ddd}#s{margin:4px 0 0;color:#555}canvas{display:block;max-width:100%;margin:0 auto;background:#fff;touch-action:none}@media(prefers-color-scheme:dark){body{background:#0f1a1c;color:#dbe7e6}header{background:#132225;border-bottom-color:#24393c}#s{color:#a9c1c2}}";
const BAR_CSS = ".bar{display:flex;gap:6px;padding:6px 12px;flex-wrap:wrap}.bar input{flex:1;min-width:160px;font-size:16px;padding:6px}.bar button{font-size:15px;padding:6px 10px}";
const START_CSS = "main{padding:16px 12px;max-width:640px}label{display:block;font-weight:600;margin:14px 0 6px}input,select{font:inherit;font-size:16px;padding:8px;width:100%;max-width:560px;box-sizing:border-box}button{font:inherit;font-size:16px;padding:8px 16px;margin-top:14px}code{overflow-wrap:anywhere}.err{color:#a12}@media(prefers-color-scheme:dark){.err{color:#f88}}";
const startPage = (cfg, note = "") => `<!doctype html><html lang="pt-PT"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Verificação OMD</title><style>${PAGE_CSS}${START_CSS}</style></head>
<body><header><strong>Verificador OMD — cópia neste computador</strong></header><main>
<p>Cole o código que o fórum lhe mostrou e escolha o fórum. Este serviço escuta apenas neste computador e abre um navegador temporário só para a verificação.</p>
${note ? `<p class="err" role="alert">${esc(note)}</p>` : ""}
<form method="POST" action="/iniciar"><label for="t">Código do fórum</label>
<input id="t" name="t" required autocomplete="off" autocapitalize="off" spellcheck="false" inputmode="text" pattern="fdt1:[0-9a-f]{32}:[0-9]{1,12}:[0-9a-f]{64}" placeholder="fdt1:…"><p class="muted">Formato <code>fdt1:…</code>, válido durante 10 minutos.</p>
${cfg.forums.length > 1 ? `<label for="f">Fórum</label><select id="f" name="f">${cfg.forums.map(f => `<option value="${esc(f)}">${esc(f)}</option>`).join("")}</select>` : `<input type="hidden" name="f" value="${esc(cfg.forums[0])}">`}
<button type="submit">Começar a verificação</button></form>
<p class="muted">O código é emitido pelo fórum e já contém o desafio desta verificação. Nada é enviado para um servidor do fórum antes de a prova estar feita.</p></main></body></html>`;

export function createService(cfg) {
  const svc = {cfg: loadConfig(cfg), sessions: new Map(), byChallenge: new Map()};
  const send = (res, status, body, type = "text/html; charset=utf-8", h = {}) => { res.writeHead(status, {"Content-Type": type, ...SEC, ...h}); res.end(body); };
  const cookie = (req, name) => (String(req.headers.cookie || "").split(/;\s*/).find(c => c.startsWith(name + "=")) || "").slice(name.length + 1);
  const authed = (req, sess) => { const v = Buffer.from(cookie(req, "fdv_" + sess.id)); const w = Buffer.from(sess.secret); return v.length === w.length && timingSafeEqual(v, w); };
  /** Shared by GET /v (hosted) and POST /iniciar (self-hosted): one session per challenge. */
  const startSession = async (res, c, f, w, hgt, ticket = "") => {
    for (const [k, t] of svc.byChallenge) if (t < Date.now() - 3600e3) svc.byChallenge.delete(k);
    if (svc.byChallenge.has(c)) return send(res, 409, "Este código já foi usado. Recomece no fórum.", "text/plain; charset=utf-8");
    if (svc.sessions.size >= svc.cfg.maxSessions) return send(res, 503, "Serviço ocupado. Tente dentro de alguns minutos.", "text/plain; charset=utf-8");
    const sess = new BrowserSession(svc, {challenge: c, forum: f});
    if (ticket) sess.ticket = ticket;
    svc.sessions.set(sess.id, sess);
    svc.byChallenge.set(c, Date.now());
    try { await sess.start({width: w, height: hgt}); }
    catch { sess.end("navegador indisponível"); return send(res, 503, "Serviço indisponível. Tente mais tarde.", "text/plain; charset=utf-8"); }
    return send(res, 200, `<!doctype html><html lang="pt-PT"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Verificação OMD</title>
<style>${PAGE_CSS}${BAR_CSS}</style></head>
<body><header><strong>Verificação OMD — navegador remoto</strong><p id="s" role="status" aria-live="polite">Inicie sessão na OMD como habitualmente. Esta sessão termina em 10 minutos.</p></header>
<div class="bar"><label for="k" class="sr">Escrever</label><input id="k" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="Toque aqui para escrever"><button id="enter" type="button">Enter</button><button id="bs" type="button">Apagar</button><button id="tab" type="button">Tab</button><button id="back" type="button">Voltar</button></div>
<canvas id="c" width="${w}" height="${hgt}" data-session="${esc(sess.id)}"></canvas><script src="/viewer.js"></script></body></html>`, "text/html; charset=utf-8",
      {"Set-Cookie": `fdv_${sess.id}=${sess.secret}; HttpOnly; SameSite=Strict; Path=/s/${sess.id}; Max-Age=${svc.cfg.sessionTtlS}${svc.cfg.insecureCookies ? "" : "; Secure"}`});
  };
  const readForm = async (req) => {
    let body = ""; for await (const c of req) { body += c; if (body.length > 4096) break; }
    return Object.fromEntries(new URLSearchParams(body));
  };
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, "http://x");
    try {
      if (req.method === "GET" && url.pathname === "/viewer.js") return send(res, 200, viewerJs, "text/javascript; charset=utf-8");
      // Self-hosted start page: the member pastes the code the forum showed them.
      if (svc.cfg.selfHosted && req.method === "GET" && url.pathname === "/")
        return send(res, 200, startPage(svc.cfg), "text/html; charset=utf-8", {"Content-Security-Policy": SEC_FORM["Content-Security-Policy"]});
      if (svc.cfg.selfHosted && req.method === "POST" && url.pathname === "/iniciar") {
        const f = await readForm(req);
        const code = String(f.t || "").trim();
        const t = parseTicket(code);
        // The forum is only ever taken from the configured list: a made-up value can never aim the
        // session somewhere else. With one forum configured the hidden field can only be missing or
        // tampered with, and then the request is refused rather than quietly accepted.
        const forum = svc.cfg.forums.includes(f.f || "") ? f.f : "";
        if (!t || !forum) return send(res, 400, startPage(svc.cfg, "Código inválido ou expirado. Volte ao fórum e peça um novo código."), "text/html; charset=utf-8", {"Content-Security-Policy": SEC_FORM["Content-Security-Policy"]});
        const w = Math.max(320, Math.min(1280, Number(f.w) || 412)), hgt = Math.max(480, Math.min(1000, Number(f.h) || 820));
        return startSession(res, t.challenge, forum, w, hgt, code);
      }
      if (req.method === "GET" && url.pathname === "/v") {
        const c = url.searchParams.get("c") || "", f = url.searchParams.get("f") || "";
        if (!/^[0-9a-f]{32}$/.test(c) || !svc.cfg.forums.includes(f)) return send(res, 400, "Pedido inválido.", "text/plain; charset=utf-8");
        if (svc.cfg.selfHosted) return send(res, 403, "Esta cópia do verificador aceita apenas o código do fórum, na página inicial.", "text/plain; charset=utf-8");
        // Only challenges the forum issued (HMAC by the shared link secret), not expired.
        const e = Number(url.searchParams.get("e")), now = Math.floor(Date.now() / 1000);
        const want = Buffer.from(createHmac("sha256", Buffer.from(svc.cfg.linkSecret, "hex")).update(`fd-provider-link-v1\0${c}\0${f}\0${e}`).digest("base64url"));
        const got = Buffer.from(url.searchParams.get("s") || "");
        if (!Number.isSafeInteger(e) || e < now || e > now + 900 || got.length !== want.length || !timingSafeEqual(got, want))
          return send(res, 403, "Ligação inválida ou expirada. Recomece no fórum.", "text/plain; charset=utf-8");
        const w = Math.max(320, Math.min(1280, Number(url.searchParams.get("w")) || 412)), hgt = Math.max(480, Math.min(1000, Number(url.searchParams.get("h")) || 820));
        return startSession(res, c, f, w, hgt);
      }
      const m = url.pathname.match(/^\/s\/([0-9a-f]{32})\/(frames|input)$/);
      if (m) {
        const sess = svc.sessions.get(m[1]);
        if (!sess || !authed(req, sess)) return send(res, 404, "", "text/plain");
        if (m[2] === "frames" && req.method === "GET") {
          res.writeHead(200, {"Content-Type": "text/event-stream", ...SEC});
          const l = (type, data) => { if (type === "close") return res.end(); res.write(`event: ${type}\ndata: ${type === "frame" ? data : JSON.stringify(data)}\n\n`); };
          sess.listeners.add(l); if (sess.lastFrame) l("frame", sess.lastFrame);
          req.on("close", () => sess.listeners.delete(l));
          return;
        }
        if (m[2] === "input" && req.method === "POST") {
          let body = ""; for await (const c of req) { body += c; if (body.length > 4096) return send(res, 413, "", "text/plain"); }
          let ev; try { ev = JSON.parse(body); } catch { return send(res, 400, "", "text/plain"); }
          await sess.input(ev).catch(() => {});
          return send(res, 204, "", "text/plain");
        }
      }
      return send(res, 404, "Não encontrado.", "text/plain; charset=utf-8");
    } catch { if (!res.headersSent) send(res, 500, "Erro.", "text/plain; charset=utf-8"); else res.end(); }
  });
  server.svc = svc;
  return server;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const cfg = JSON.parse(readFileSync(process.argv[2], "utf8"));
  const server = createService(cfg);
  const c = server.svc.cfg;
  server.listen(c.port, c.host, () => console.log(`fd-verify-service on http://${c.host}:${c.port}${c.selfHosted ? " — cole o código do fórum nesta máquina" : ""} (no request logging)`));
}
