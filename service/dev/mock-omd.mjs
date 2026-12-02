// DEV ONLY: synthetic stand-in for the OMD site, with a login form and a cookie-gated
// account page rendering "Cédula profissional nº N" in the real page's markup shape (plus a decoy). Fictitious values only.
// Usage: node mock-omd.mjs <port> <key.pem> <cert.pem>
import {readFileSync} from "node:fs";
import {createServer} from "node:https";

const [port, key, cert] = process.argv.slice(2);
const SESSIONS = {"sess-A-54321": "54321", "sess-B-54322": "54322", "sess-C-07001": "07001"};
const page = (title, body) => `<!doctype html><html lang="pt"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>${title} (SINTÉTICO)</title></head><body style="font:18px sans-serif;margin:24px">${body}</body></html>`;
function account(cedula) {
  const rows = []; let i = 0;
  rows.push("<p>Código postal 12345-678 · Telefone 912345678 · Ref. 99999</p>");
  while (rows.join("\n").length < 100000) { rows.push(`<div class="row" id="r${i}"><span>Formação contínua — módulo ${i}</span><span>Créditos: ${(i * 7) % 100}</span><span>Lorem ipsum dolor sit amet, consectetur adipiscing elit.</span></div>`); i++; }
  const half = Math.floor(rows.length / 2);
  return '<!doctype html><html lang="pt"><head><meta charset="utf-8"><title>Área reservada (SINTÉTICO)</title></head><body>\n' + rows.slice(0, half).join("\n")
    // decoy: member-typed text imitating the label (must NOT be what the proof captures)
    + `\n<p>Morada: <span class="d-block d-md-inline-block">Cédula profissional nº 11111</span></p>`
    // same shape as the real page (owner's sanitized probe v5)
    + `\n<div id="perfil"><div><div><div class="cmd-profile">\n      <span class="name">Nome Sintético</span>\n      <span class="d-none d-md-inline-block separator">|</span>\n      <span class="d-block d-md-inline-block">Cédula profissional nº ${cedula}</span>\n    </div>\n  </div>\n</div></div>\n<div class="cmd-update-block mb-4"></div>\n` + rows.slice(half).join("\n") + "\n</body></html>\n";
}
createServer({key: readFileSync(key), cert: readFileSync(cert)}, async (req, res) => {
  const url = new URL(req.url, "https://localhost");
  const cookies = Object.fromEntries((req.headers.cookie || "").split(";").map(c => c.trim().split("=")).filter(p => p.length === 2));
  if (url.pathname === "/login" && req.method === "GET")
    return res.writeHead(200, {"content-type": "text/html; charset=utf-8"}).end(page("Entrar", `<h1>Área reservada — SINTÉTICO</h1><form method="post" action="/login"><label>Utilizador <input name="u" autofocus style="font-size:20px"></label> <button>Entrar</button></form><iframe src="https://blocked.invalid/" title="teste de bloqueio" width="10" height="10"></iframe>`));
  if (url.pathname === "/login" && req.method === "POST") {
    let b = ""; for await (const c of req) b += c;
    const u = new URLSearchParams(b).get("u");
    if (!SESSIONS[u]) return res.writeHead(303, {location: "/login"}).end();
    return res.writeHead(303, {location: "/area-reservada/perfil?login=ok", "set-cookie": `poc_session=${u}; Path=/; Secure; HttpOnly; SameSite=Lax`}).end();
  }
  if (url.pathname === "/area-reservada/perfil" && req.method === "GET") {
    const ced = SESSIONS[cookies.poc_session];
    if (!ced) return res.writeHead(302, {location: "/login"}).end();
    const body = Buffer.from(account(ced), "utf8");
    return res.writeHead(200, {"content-type": "text/html; charset=utf-8", "content-length": body.length}).end(body);
  }
  res.writeHead(404).end();
}).listen(+port, "127.0.0.1");
