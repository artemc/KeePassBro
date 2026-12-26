"""The phone page: static files served by ``keepassbro.phone``."""

import struct
import zlib

_HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#14171c"><title>KeePassBro</title>
<link rel="manifest" href="manifest.json"><link rel="icon" href="icon192.png">
<link rel="apple-touch-icon" href="icon192.png"><link rel="stylesheet" href="style.css">
</head><body>
<main id="home" hidden><h1 id="hello"></h1><p id="code" hidden></p><p id="hint"></p></main>
<main id="ask" hidden>
<h1><span id="left"></span><span id="agent"></span><span id="place"></span> <span id="action"></span></h1>
<p id="root" hidden>RUNS AS ROOT</p>
<dl id="main"></dl>
<details><summary>Details</summary><dl id="more"></dl><pre id="script" hidden></pre></details>
</main>
<p id="final" role="status" hidden></p>
<p id="note" role="alert"></p>
<div class="go" id="homego" hidden><button class="main" id="connect">Connect this phone</button></div>
<div class="go" id="askgo" hidden>
<button class="main" data-choice="once">Allow once</button>
<button data-choice="hour">Allow for 1 hour</button>
<button id="deny">Deny</button></div>
<script src="app.js"></script></body></html>
"""

_CSS = """
*{box-sizing:border-box}[hidden]{display:none!important}
body{margin:0 auto;max-width:520px;min-height:100vh;min-height:100dvh;display:flex;flex-direction:column;
background:#14171c;color:#e8eaed;font:17px/1.45 system-ui,sans-serif;
padding:max(24px,env(safe-area-inset-top)) 20px max(24px,env(safe-area-inset-bottom))}
h1{font-size:22px;font-weight:400;line-height:1.3;margin:0 0 24px;overflow-wrap:anywhere}
#place{font-weight:700}
#left{float:right;margin-left:12px;color:#9aa0a8;font-size:17px;font-variant-numeric:tabular-nums}
#root{color:#ff8f85;font-weight:700;margin:0 0 18px}
dl{margin:0}dt{color:#9aa0a8;font-size:14px}dd{margin:0 0 18px;overflow-wrap:anywhere;white-space:pre-wrap}
.mono,pre{font-family:ui-monospace,monospace;font-size:16px}
.secret{color:#e0b055}.warn{color:#f2d04b}
summary{color:#9aa0a8;min-height:44px;padding-top:8px}
pre{margin:0;font-size:13px;overflow-wrap:anywhere;white-space:pre-wrap;border-left:2px solid #3d444e;padding-left:10px}
#code{font-size:56px;font-weight:700;letter-spacing:.12em;margin:0 0 12px;font-variant-numeric:tabular-nums}
#hint{color:#9aa0a8;margin:0}
.go{margin-top:auto;display:grid;gap:12px;padding-top:24px}
button{font:inherit;font-weight:600;min-height:54px;border-radius:12px;border:1px solid #3d444e;
background:#232830;color:#e8eaed}
button.main{background:#e8eaed;color:#14171c;border-color:#e8eaed}button:disabled{opacity:.5}
button:focus-visible,summary:focus-visible{outline:3px solid #62b8c9;outline-offset:2px}
#note{color:#ff8f85;margin:16px 0 0}#note:empty{display:none}
#final{font-size:24px;margin:auto 0;text-align:center}
"""

_JS = """"use strict";
const $ = id => document.getElementById(id);
const FINAL = {allowed_once: "Allowed once", allowed_hour: "Allowed for 1 hour",
  denied: "Denied", expired: "Request expired"};
let current = null, ends = 0, busy = false, holdUntil = 0, pushChecked = false;

async function api(path, body) {
  const answer = await fetch("api/" + path,
    body === undefined ? {} : {method: "POST", body: JSON.stringify(body)});
  let data;
  try { data = await answer.json(); } catch { throw Error("KeePassBro is not running."); }
  if (!answer.ok) throw Error(data.error || "KeePassBro is not running.");
  return data;
}
const encode = data => btoa(String.fromCharCode(...new Uint8Array(data)))
  .replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
const decode = text => Uint8Array.from(
  atob(text.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
function show(...ids) {
  for (const id of ["home", "homego", "ask", "askgo", "final"]) $(id).hidden = !ids.includes(id);
}
const note = text => { $("note").textContent = text || ""; };

function home(state) {
  const texts = {
    connected: ["Waiting for requests", ""],
    pair: ["Get requests on this phone", ""],
    confirm: ["Connecting this phone", "Compare the code with the one in the terminal and confirm there."],
    stranger: ["This phone is not connected", "To connect it, start keepassbro agent with --phone."],
  }[state.phase];
  $("hello").textContent = texts[0]; $("hint").textContent = texts[1];
  $("code").hidden = state.phase !== "confirm"; $("code").textContent = state.code || "";
  if (state.phase === "pair") show("home", "homego"); else show("home");
  if (state.phase === "connected" && !pushChecked) { pushChecked = true; keepPush(state.push_key); }
}

async function subscribe(key) {
  const worker = await navigator.serviceWorker.ready;
  let push = await worker.pushManager.getSubscription();
  // An address made for another broker key would refuse our messages.
  if (push && encode(push.options.applicationServerKey) !== key) { await push.unsubscribe(); push = null; }
  return push || worker.pushManager.subscribe({userVisibleOnly: true, applicationServerKey: decode(key)});
}
async function keepPush(key) {
  try {
    if (Notification.permission !== "granted") throw Error();
    await api("push", {push: await subscribe(key)});
  } catch { note("Notifications are off. Allow them for this page in the browser settings."); }
}

function finish(state) {
  current = null; note(); $("final").textContent = FINAL[state] || FINAL.expired;
  show("final"); holdUntil = Date.now() + 3000;
}
function field(list, label, value, kind) {
  const name = document.createElement("dt"), text = document.createElement("dd");
  name.textContent = label; text.textContent = value; text.className = kind || "";
  list.append(name, text);
}
async function open_(id) {
  const request = await api("request/" + encodeURIComponent(id));
  if (current === id) return;
  if (request.state !== "waiting") return finish(request.state);
  $("agent").textContent = request.agent; $("place").textContent = request.place ? " [" + request.place + "]" : "";
  $("action").textContent = request.action; $("root").hidden = !request.root;
  for (const [list, rows] of [["main", request.main], ["more", request.details]]) {
    $(list).replaceChildren(); for (const row of rows) field($(list), ...row);
  }
  $("script").hidden = !request.script; $("script").textContent = request.script || "";
  document.querySelector("details").open = false;
  document.querySelector("[data-choice=hour]").hidden = !request.choices.includes("hour");
  note(); current = id; ends = Date.now() + request.left * 1000; tick(); show("ask", "askgo"); scrollTo(0, 0);
}
function tick() {
  if (!current) return;
  const left = Math.max(0, Math.ceil((ends - Date.now()) / 1000));
  $("left").textContent = Math.floor(left / 60) + ":" + String(left % 60).padStart(2, "0");
}
setInterval(tick, 500);

let refreshing = false;
async function refresh() {
  if (busy || refreshing || document.hidden || Date.now() < holdUntil) return;
  refreshing = true;
  try {
    if (current) {
      const request = await api("request/" + encodeURIComponent(current));
      if (busy) return;
      if (request.state !== "waiting") finish(request.state); else ends = Date.now() + request.left * 1000;
    } else {
      const state = await api("state");
      if (busy) return;
      if (state.waiting) await open_(state.waiting); else { if (pushChecked === false) note(); home(state); }
    }
  } catch (error) {
    if (!current) { show("home"); $("hello").textContent = "Cannot reach KeePassBro";
      $("hint").textContent = "Check that the broker is running and that this phone is at home or on the VPN.";
      $("code").hidden = true; }
  } finally { refreshing = false; }
}
setInterval(refresh, 2000);

async function run(action) {
  busy = true; note();
  for (const button of document.querySelectorAll("button")) button.disabled = true;
  try { await action(); }
  catch (error) { note(error.name === "NotAllowedError" ? "Not confirmed. Try again." : error.message); }
  finally { busy = false; for (const button of document.querySelectorAll("button")) button.disabled = false; }
}

$("connect").onclick = () => run(async () => {
  if (!("PushManager" in window)) throw Error("This browser cannot receive notifications. On an iPhone, add the page to the Home Screen first.");
  if (await Notification.requestPermission() !== "granted")
    throw Error("Notifications are blocked. Allow them for this page in the browser settings.");
  const state = await api("state");
  if (state.phase !== "pair") return home(state);
  const push = await subscribe(state.push_key);
  const start = await api("pair/begin", {}), options = start.options.publicKey;
  options.challenge = decode(options.challenge); options.user.id = decode(options.user.id);
  const made = await navigator.credentials.create({publicKey: options});
  const answer = await api("pair/finish", {token: start.token, push, credential: {
    id: made.id, rawId: encode(made.rawId), type: made.type, response: {
      clientDataJSON: encode(made.response.clientDataJSON),
      attestationObject: encode(made.response.attestationObject)}}});
  home({phase: "confirm", code: answer.code});
});
$("deny").onclick = () => run(async () => finish((await api("deny", {id: current})).state));
for (const button of document.querySelectorAll("[data-choice]")) button.onclick = () => run(async () => {
  const id = current, start = await api("allow/begin", {id, choice: button.dataset.choice});
  if (start.state !== "waiting") return finish(start.state);
  const options = start.options.publicKey;
  options.challenge = decode(options.challenge);
  options.allowCredentials = options.allowCredentials.map(key => ({...key, id: decode(key.id)}));
  const signed = await navigator.credentials.get({publicKey: options});
  finish((await api("allow/finish", {id, credential: {
    id: signed.id, rawId: encode(signed.rawId), type: signed.type, response: {
      clientDataJSON: encode(signed.response.clientDataJSON),
      authenticatorData: encode(signed.response.authenticatorData),
      signature: encode(signed.response.signature)}}})).state);
});

navigator.serviceWorker.addEventListener("message", () => { holdUntil = 0; refresh(); });
document.addEventListener("visibilitychange", refresh);
navigator.serviceWorker.register("sw.js");
refresh();
"""

_WORKER = """"use strict";
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", event => event.waitUntil(clients.claim()));
self.addEventListener("push", event => {
  const message = event.data.json();
  event.waitUntil(self.registration.showNotification("KeePassBro", {
    body: message.text, tag: "request", renotify: true, icon: "icon192.png",
    requireInteraction: true, vibrate: [200, 100, 200]}));
});
self.addEventListener("notificationclick", event => {
  event.notification.close();
  event.waitUntil((async () => {
    const page = (await clients.matchAll({type: "window"}))[0];
    if (!page) return clients.openWindow("./");
    page.postMessage("refresh");
    return page.focus();
  })());
});
const OFFLINE = `<!DOCTYPE html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>KeePassBro</title>
<body bgcolor="#14171c" text="#e8eaed"><font face="sans-serif"><h2>Cannot reach KeePassBro</h2>
<p>Check that the broker is running and that this phone is at home or on the VPN.</p>
<p><a href="./"><font color="#62b8c9">Try again</font></a></p></font></body></html>`;
self.addEventListener("fetch", event => {
  if (event.request.mode !== "navigate") return;
  event.respondWith(fetch(event.request).then(
    answer => answer.status >= 500 ? Promise.reject() : answer
  ).catch(() => new Response(OFFLINE, {headers: {"Content-Type": "text/html; charset=utf-8"}})));
});
"""

_MANIFEST = """{"name": "KeePassBro", "short_name": "KeePassBro", "id": "./", "start_url": "./",
"scope": "./", "display": "standalone", "background_color": "#14171c", "theme_color": "#14171c",
"icons": [{"src": "icon192.png", "sizes": "192x192", "type": "image/png", "purpose": "any maskable"},
{"src": "icon512.png", "sizes": "512x512", "type": "image/png", "purpose": "any maskable"}]}
"""


def _icon(size):
    """Draw a keyhole as PNG: a build of one Python file has no pictures."""
    dark, gold = b"\x14\x17\x1c", b"\xe0\xb0\x55"
    rows = bytearray()
    for row in range(size):
        rows += b"\0"
        y = row / size - 0.5
        for column in range(size):
            x = column / size - 0.5
            hole = x * x + (y + 0.06) ** 2 < 0.011 or (abs(x) < 0.045 and 0 < y < 0.17)
            rows += dark if hole or x * x + y * y > 0.1 else gold

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(bytes(rows)))
        + chunk(b"IEND", b"")
    )


# Path below the page address -> content type and body.
FILES = {
    "/": ("text/html; charset=utf-8", _HTML.encode()),
    "/style.css": ("text/css; charset=utf-8", _CSS.encode()),
    "/app.js": ("text/javascript; charset=utf-8", _JS.encode()),
    "/sw.js": ("text/javascript; charset=utf-8", _WORKER.encode()),
    "/manifest.json": ("application/manifest+json", _MANIFEST.encode()),
    "/icon192.png": ("image/png", _icon(192)),
    "/icon512.png": ("image/png", _icon(512)),
}
