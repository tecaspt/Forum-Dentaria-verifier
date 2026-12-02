// Viewer for fd-verify-service: draws streamed frames and forwards input. No third-party code.
(function () {
  "use strict";
  var canvas = document.getElementById("c"), ctx = canvas.getContext("2d");
  var id = canvas.getAttribute("data-session"), base = "/s/" + id;
  var status = document.getElementById("s"), box = document.getElementById("k");
  var send = function (ev) { return fetch(base + "/input", {method: "POST", credentials: "same-origin", headers: {"content-type": "application/json"}, body: JSON.stringify(ev)}).catch(function () {}); };
  var es = new EventSource(base + "/frames");
  es.addEventListener("frame", function (e) { var img = new Image(); img.onload = function () { ctx.drawImage(img, 0, 0); }; img.src = "data:image/jpeg;base64," + e.data; });
  es.addEventListener("status", function (e) { status.textContent = JSON.parse(e.data); });
  es.addEventListener("error", function (e) { if (e.data) { status.textContent = JSON.parse(e.data) + " Volte ao fórum e recomece."; es.close(); } });
  es.addEventListener("done", function (e) { es.close(); status.textContent = "Prova enviada. A regressar ao fórum…"; location.assign(JSON.parse(e.data)); });
  var pos = function (e) { var r = canvas.getBoundingClientRect(); return {x: (e.clientX - r.left) * canvas.width / r.width, y: (e.clientY - r.top) * canvas.height / r.height}; };
  canvas.addEventListener("pointerdown", function (e) { var p = pos(e); send({t: "mouse", type: "mousePressed", x: p.x, y: p.y}); });
  canvas.addEventListener("pointerup", function (e) { var p = pos(e); send({t: "mouse", type: "mouseReleased", x: p.x, y: p.y}); });
  canvas.addEventListener("wheel", function (e) { e.preventDefault(); var p = pos(e); send({t: "wheel", x: p.x, y: p.y, dx: e.deltaX, dy: e.deltaY}); }, {passive: false});
  // Typing: desktop keyboard anywhere (except the text box), or the text box on phones.
  document.addEventListener("keydown", function (e) {
    if (e.target === box) return;
    if (e.key.length === 1 && !e.ctrlKey && !e.metaKey) { send({t: "text", text: e.key}); e.preventDefault(); }
    else if (["Enter", "Backspace", "Tab", "Escape", "ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown", "Delete"].indexOf(e.key) >= 0) { send({t: "key", key: e.key}); e.preventDefault(); }
  });
  box.addEventListener("input", function () { if (box.value) { send({t: "text", text: box.value}); box.value = ""; } });
  box.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === "Backspace" || e.key === "Tab") { if (e.key !== "Backspace" || !box.value) { send({t: "key", key: e.key}); e.preventDefault(); } } });
  document.getElementById("enter").onclick = function () { send({t: "key", key: "Enter"}); };
  document.getElementById("bs").onclick = function () { send({t: "key", key: "Backspace"}); };
  document.getElementById("tab").onclick = function () { send({t: "key", key: "Tab"}); };
  document.getElementById("back").onclick = function () { send({t: "back"}); };
})();
