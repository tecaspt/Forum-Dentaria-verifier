// DEV ONLY e2e driver acting as the member: forum registration page → provider remote
// browser (types the synthetic username) → proof → forum token → passkey (software) → session.
import assert from "node:assert/strict";
import {SoftAuthenticator} from "../../../tests/helpers/soft-authenticator.mjs";
const [forum, provider] = process.argv.slice(2);
const cookieOf = (res, name) => (res.headers.getSetCookie().find(c => c.startsWith(name + "=")) || "").split(";")[0];
const t0 = Date.now();

const reg = await fetch(forum + "/membros/registar");
const pre = cookieOf(reg, "fd_pre");
const html = await reg.text();
const link = html.match(/href="([^"]*\/v\?c=[0-9a-f]{32}[^"]*)"/)[1].replace(/&amp;/g, "&");
console.log("forum challenge issued; provider link found");

const v = await fetch(link.replace(/^https?:\/\/[^/]+/, provider));
assert.equal(v.status, 200);
const vcookie = v.headers.getSetCookie()[0].split(";")[0];
const sid = (await v.text()).match(/data-session="([0-9a-f]{32})"/)[1];
assert.equal((await fetch(link.replace(/^https?:\/\/[^/]+/, provider))).status, 409, "challenge single use at the provider");
const forged = link.replace(/^https?:\/\/[^/]+/, provider).replace(/c=[0-9a-f]{32}/, "c=" + "ab".repeat(16));
assert.equal((await fetch(forged)).status, 403, "made-up challenge rejected (bad signature)");
assert.equal((await fetch(forged.replace(/&s=[^&]*/, ""))).status, 403, "unsigned link rejected");
assert.equal((await fetch(`${provider}/s/${sid}/frames`)).status, 404, "stream needs the session cookie");

const ac = new AbortController();
const events = [];
const sse = await fetch(`${provider}/s/${sid}/frames`, {headers: {cookie: vcookie}, signal: ac.signal});
(async () => { const dec = new TextDecoder(); let buf = ""; try { for await (const chunk of sse.body) { buf += dec.decode(chunk); let i; while ((i = buf.indexOf("\n\n")) >= 0) { const block = buf.slice(0, i); buf = buf.slice(i + 2); const type = (block.match(/^event: (.*)$/m) || [])[1]; const data = (block.match(/^data: (.*)$/m) || [])[1]; events.push({type, data}); } } } catch {} })();
const waitFor = async (pred, ms) => { for (let t = 0; t < ms; t += 250) { const e = events.find(pred); if (e) return e; await new Promise(r => setTimeout(r, 250)); } throw new Error("timeout; last events: " + events.slice(-3).map(e => e.type + ":" + String(e.data).slice(0, 80)).join(" | ")); };
await waitFor(e => e.type === "frame", 20000);
console.log("first frame received");
await new Promise(r => setTimeout(r, 1000));
const input = ev => fetch(`${provider}/s/${sid}/input`, {method: "POST", headers: {cookie: vcookie, "content-type": "application/json"}, body: JSON.stringify(ev)});
await input({t: "text", text: "sess-A-54321"});
await input({t: "key", key: "Enter"});
console.log("typed synthetic login; waiting for proof…");
const done = await waitFor(e => e.type === "done" || e.type === "error", 300000);
ac.abort();
assert.equal(done.type, "done", "provider error: " + done.data);
const concluir = JSON.parse(done.data);
const token = concluir.match(/#t=([A-Za-z0-9_-]{43})$/)[1];
console.log(`proof accepted by forum after ${Math.round((Date.now() - t0) / 1000)} s`);

const origin = new URL(forum).origin;
const api = (p, body) => fetch(forum + p, {method: "POST", headers: {"content-type": "application/json", cookie: pre, origin}, body: JSON.stringify(body)});
const {options, kind} = await (await api("/membros/concluir/opcoes", {t: token})).json();
assert.equal(kind, "enroll");
const done2 = await api("/membros/concluir/registo", {t: token, credential: new SoftAuthenticator().create(options, {origin})});
assert.equal(done2.status, 200);
const conta = await (await fetch(forum + "/membros/conta", {headers: {cookie: cookieOf(done2, "fd_m")}})).text();
assert.match(conta, /Sessão iniciada/);
console.log("E2E OFFLOAD PASS: member enrolled via remote browser, passkey created, session open");

// ---- app path: forum access ticket instead of a signing key (what the verifier app does) ----
import {spawn} from "node:child_process";
const prove = job => new Promise(resolve => {
  // FD_APP_PROVER=1: use the bundled desktop-app prover (verifier/app/dist, dev build) instead
  const args = process.env.FD_APP_PROVER ? [new URL("../../app/dev/prove-cli.mjs", import.meta.url).pathname]
    : ["--experimental-strip-types", "--no-warnings", new URL("../../prover/prove.mts", import.meta.url).pathname];
  const p = spawn(process.execPath, args,
    {stdio: ["pipe", "pipe", "pipe"], env: {PATH: process.env.PATH, ATTESTOR_CORE: process.env.ATTESTOR_CORE, FD_PROVER_DEBUG: "1", FD_DEV_EXTRA_CA: process.env.MOCK_CA || ""}});
  let out = "", err = ""; p.stdout.on("data", d => out += d); p.stderr.on("data", d => err += d);
  p.on("exit", code => { const line = out.split("\n").find(l => l.startsWith("FD_SUBMISSION ")); resolve({ok: code === 0 && !!line, sub: line && line.slice(14), err}); });
  p.stdin.end(JSON.stringify(job));
});
const reg2 = await fetch(forum + "/membros/registar");
const pre2 = cookieOf(reg2, "fd_pre");
const m2 = (await reg2.text()).match(/forumdentaria-verify:\/\/enroll\?c=([0-9a-f]{32})&amp;o=[^&]+&amp;k=(fdt1:[^"&]+)"/);
assert.ok(m2, "app deep link with ticket");
const P = JSON.parse(process.env.APP_JOB_PARAMS);
const baseJob = {cookieStr: "poc_session=sess-B-54322", url: P.url, matchRegex: P.responseMatches[0].value, redactionRegex: P.responseRedactions[0].regex,
  nonce: m2[1], purpose: "fd-enroll-dev", attestorUrl: "ws://localhost:18001/ws", extraRootCaFile: process.env.MOCK_CA};
const forgedTicket = m2[2].replace(/[0-9a-f]{4}$/, "0000");
const bad = await prove({...baseJob, ticket: forgedTicket});
assert.equal(bad.ok, false, "forged ticket must be refused by the attestor");
assert.match(bad.err, /ticket|authenticat/i);
console.log("app path: forged access ticket refused by attestor");
const good = await prove({...baseJob, ticket: m2[2]});
assert.ok(good.ok, "ticket proof failed: " + good.err.split("\n").filter(l => !l.startsWith("Initialized")).join(" ").slice(0, 300));
// the claim carries only the attestor's keyed nullifier, never the (synthetic) number
const sub2 = JSON.parse(good.sub), ctx2 = JSON.parse(sub2.claim.context);
assert.match(ctx2.extractedParameters.cedula, /^[0-9a-f]{64}$/);
assert.ok(!good.sub.includes("54322"), "plaintext cédula must not reach the forum");
if (process.env.FD_NULLIFIER_KEY) {
  const {createHmac} = await import("node:crypto");
  assert.equal(ctx2.extractedParameters.cedula, createHmac("sha256", Buffer.from(process.env.FD_NULLIFIER_KEY, "hex")).update("fd-nullifier-v1\x00cedula\x0054322").digest("hex"));
}
console.log("app path: claim carries only the keyed nullifier (HMAC by the attestor)");
const r2 = await fetch(forum + "/api/inscricao/prova", {method: "POST", headers: {"content-type": "application/json"}, body: good.sub});
assert.equal(r2.status, 200);
const t2 = (await r2.json()).concluir.match(/#t=([A-Za-z0-9_-]{43})$/)[1];
const api2 = (p, body) => fetch(forum + p, {method: "POST", headers: {"content-type": "application/json", cookie: pre2, origin}, body: JSON.stringify(body)});
const o2 = await (await api2("/membros/concluir/opcoes", {t: t2})).json();
assert.equal(o2.kind, "enroll", "different synthetic cédula → new member");
assert.equal((await api2("/membros/concluir/registo", {t: t2, credential: new SoftAuthenticator().create(o2.options, {origin})})).status, 200);
console.log("E2E APP-PATH PASS: ticket-authenticated proof (no embedded key) enrolled a second member");
process.exit(0);
