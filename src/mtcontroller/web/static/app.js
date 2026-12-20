"use strict";
// Admin UI – vanilla JS, no external libraries (CSP: only 'self').
// All text from the API is inserted via textContent, never via innerHTML.

const $ = (id) => document.getElementById(id);

// --- translations ---------------------------------------------------------------------------------
// Source texts are in Czech and serve as keys (like gettext). i18n.js loads the language dictionary before
// this script into window.MTC_DICT; without a dictionary (Czech, tests) the source text is returned.
//   __("Uložit")                        plain text
//   __`Smazat ${name}?`                 text with values – the dictionary key is "Smazat {0}?"
const MTC_DICT = (typeof window !== "undefined" && window.MTC_DICT) || null;
const LOCALE = (typeof window !== "undefined" && window.MTC_LOCALE) || "cs-CZ";
function __(strings, ...vals) {
  if (typeof strings === "string") return (MTC_DICT && MTC_DICT[strings]) || strings;
  let key = strings[0];
  for (let i = 1; i < strings.length; i++) key += `{${i - 1}}` + strings[i];
  const out = (MTC_DICT && MTC_DICT[key]) || key;
  return out.replace(/\{(\d+)\}/g, (m, i) => (Number(i) < vals.length ? String(vals[Number(i)]) : m));
}
// Texts composed by the server (errors, alerts, check findings) arrive in Czech – Czech is the source language there too.
// They are translated here with the same dictionary: exact match, otherwise by a template with values ({0}, {1}, …), otherwise by
// parts separated by ": " / "; " / " · " / " – " / " → ". Values extracted from a template are tried to be translated too.
let trIndex = null;
function trBuild() {
  trIndex = { byHead: new Map(), any: [] };
  for (const [key, val] of Object.entries(MTC_DICT || {})) {
    if (!val || !/\{\d+\}/.test(key)) continue;
    const order = [];
    const rx = "^" + key.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/\\\{(\d+)\\\}/g, (m, i) => { order.push(Number(i)); return "([\\s\\S]*?)"; }) + "$";
    const head = key.slice(0, key.search(/\{\d+\}/)).slice(0, 4);
    const item = { key, val, rx, order, re: null, lit: key.replace(/\{\d+\}/g, "").length };
    if (head.length === 4) { if (!trIndex.byHead.has(head)) trIndex.byHead.set(head, []); trIndex.byHead.get(head).push(item); }
    else trIndex.any.push(item);
  }
  const byLit = (a, b) => b.lit - a.lit;                    // templates with the longest fixed text first
  trIndex.any.sort(byLit); for (const l of trIndex.byHead.values()) l.sort(byLit);
}
function trPattern(text, depth, semi) {
  for (const list of [trIndex.byHead.get(text.slice(0, 4)) || [], trIndex.any]) {
    for (const it of list) {
      if (semi && !it.key.includes("; ")) continue;
      if (!it.re) it.re = new RegExp(it.rx);
      const m = it.re.exec(text);
      if (!m) continue;
      const vals = {}; let ok = true;
      it.order.forEach((n, i) => {
        const raw = m[i + 1];
        // a single capitalized word is most likely a name entered by the user (network "Kamery") – do not translate
        const own = !!raw && !raw.includes(" ") && raw[0] !== raw[0].toLowerCase();
        vals[n] = depth < 3 && !own ? trServer(raw, depth + 1) : raw;
        // a template with almost no fixed text ("na {0}") must not swallow a whole untranslated sentence
        if (it.lit <= 8 && vals[n] === raw && raw.split(" ").length > 3) ok = false;
      });
      if (!ok) continue;
      return it.val.replace(/\{(\d+)\}/g, (x, i) => (i in vals ? vals[i] : x));
    }
  }
  return null;
}
function trOne(text, depth) {
  if (MTC_DICT[text]) return MTC_DICT[text];
  const hit = trPattern(text, depth);
  if (hit != null) return hit;
  // the server sometimes starts a text with a capital letter (alert message) – try lowercase too
  const low = text[0].toLowerCase() + text.slice(1);
  if (low !== text) {
    const t = MTC_DICT[low] || trPattern(low, depth);
    if (t) return t[0].toUpperCase() + t.slice(1);
  }
  return null;
}
function trServer(text, depth = 0) {
  if (!MTC_DICT || typeof text !== "string" || text.length < 2 || text.length > 2000) return text;
  if (!trIndex) trBuild();
  if (MTC_DICT[text]) return MTC_DICT[text];
  const split = (sep) => {
    if (!text.includes(sep) || depth > 3) return null;
    const parts = text.split(sep), out = parts.map((p) => trServer(p, depth + 1));
    return out.some((x, i) => x !== parts[i]) ? out.join(sep) : null;
  };
  // a semicolon-separated list is translated item by item before the value of some template swallows it whole;
  // only templates that contain a semicolon themselves take precedence
  if (text.includes("; ")) {
    const own = trPattern(text, depth, true) || trPattern(text[0].toLowerCase() + text.slice(1), depth, true);
    if (own != null) return own;
    const list = split("; ");
    if (list != null) return list;
  }
  const whole = trOne(text, depth);
  if (whole != null) return whole;
  const core = text.trim();                                 // keys of server texts have no surrounding spaces
  if (core !== text) { const t = trServer(core, depth); return t === core ? text : text.replace(core, () => t); }
  for (const sep of [": ", " · ", " – ", " → "]) { const t = split(sep); if (t != null) return t; }
  const par = depth < 3 && /^(.+) \((.+)\)$/.exec(text);     // "uplink (MAC brány v tabulce bridge)"
  if (par) { const a = trServer(par[1], depth + 1), b = trServer(par[2], depth + 1); if (a !== par[1] || b !== par[2]) return `${a} (${b})`; }
  return text;
}
// API response fields that carry text composed by the server (not data entered by the user)
const TR_KEYS = new Set(["detail", "message", "text", "summary", "title", "hint", "why", "error", "reason", "status_text", "problem",
  "advice", "fix", "origin", "step", "steps", "note_auto", "warning", "warnings", "errors", "info", "state_text", "progress", "check", "result",
  "reasons", "notes", "how", "changes", "tx_reason", "vendor", "resolution"]);
function trDeep(v, key) {
  if (typeof v === "string") return key && TR_KEYS.has(key) ? trServer(v) : v;
  if (Array.isArray(v)) { for (let i = 0; i < v.length; i++) v[i] = trDeep(v[i], key); return v; }
  if (v && typeof v === "object") for (const k of Object.keys(v)) v[k] = trDeep(v[k], k);
  return v;
}
let csrf = "";
let me = null;
let tenantId = null;
let sites = [];

// language selection: the list from the server (packaged and custom dictionaries), the choice is remembered in the browser
(async () => {
  const sel = $("lang-sel");
  if (!sel || typeof fetch !== "function") return;
  const cur = (typeof window !== "undefined" && window.MTC_LANG) || "cs";
  let langs = [{ code: "cs", language: "Čeština" }];
  try { const r = await fetch("/i18n/index.json"); if (r.ok) langs = (await r.json()).languages || langs; } catch (e) { /* Czech only */ }
  window.MTC_LANGS = langs;                 // also for choosing the message language of a notification target
  sel.textContent = "";
  for (const l of langs) {
    const o = document.createElement("option"); o.value = l.code;
    // incomplete language: how much of the interface is translated (the rest is in English)
    o.textContent = l.done !== undefined && l.done < 100 ? `${l.language} (${l.done} %)` : l.language; sel.appendChild(o);
  }
  sel.value = cur;
  sel.addEventListener("change", () => {
    try { localStorage.setItem("mtc-lang", sel.value); } catch (e) { /* private mode */ }
    location.reload();
  });
})();

function msg(text, error = false) {
  // the controller error is already shown by the persistent message with details – a second identical one would only pile up
  if (error && typeof faults !== "undefined") for (const o of faults.values()) if (text === o.node.children[0].textContent || text === faultText(o.info)) return;
  const d = document.createElement("div");
  d.textContent = text;
  if (error) d.className = "error";
  $("msg").appendChild(d);
  setTimeout(() => d.remove(), error ? 8000 : 4000);
}

// confirming an action with our own in-page dialog: the browser can suppress the system confirm()
// (Firefox "don't allow further dialogs") and then buttons silently do nothing
let askDone = null;
function ask(text, okLabel = __("Potvrdit")) {
  if (askDone) askDone(false);
  return new Promise((resolve) => {
    const box = $("ask");
    $("ask-text").textContent = text;
    $("ask-ok").textContent = okLabel;
    const done = (v) => { box.hidden = true; askDone = null; resolve(v); };
    askDone = done;
    $("ask-ok").onclick = () => done(true);
    $("ask-cancel").onclick = () => done(false);
    box.hidden = false;
    try { $("ask-ok").focus(); } catch (_e) { /* focus is not essential */ }
  });
}
if (typeof document.addEventListener === "function") {
  document.addEventListener("keydown", (e) => { if (askDone && e.key === "Escape") askDone(false); });
}
// a prompt for a short text (group name…) in the same dialog as ask()
async function askText(text, value = "", okLabel = __("Uložit"), maxLength = 40) {
  const inp = $("ask-input");
  inp.hidden = false; inp.value = value; inp.maxLength = maxLength;
  const p = ask(text, okLabel);
  try { inp.focus(); if (inp.select) inp.select(); } catch (_e) { /* focus is not essential */ }
  inp.onkeydown = (e) => { if (e.key === "Enter") $("ask-ok").onclick(); };
  const ok = await p;
  inp.hidden = true;
  return ok ? inp.value.trim() : null;
}

// the controller password again (before showing a secret); null = cancelled
async function askPassword(text, okLabel = __("Potvrdit")) {
  const inp = $("ask-input");
  inp.type = "password"; inp.autocomplete = "current-password";
  const v = await askText(text, "", okLabel, 200);
  inp.type = "text"; inp.value = "";
  return v;
}

// --- context menu (right button, Menu key / Shift+F10, the ⋯ button) -------------------------
// item: {label, act, danger, disabled, hint, checked} | {sep: true} | {head: "text"}; falsy items are skipped
function ctxMenu(ev, title, items) {
  if (ev && ev.preventDefault) ev.preventDefault();
  if (ev && ev.stopPropagation) ev.stopPropagation();
  const m = $("ctx"); m.textContent = "";
  if (title) m.appendChild(el("div", title, "ctx-title"));
  const buttons = [];
  for (const it of items) {
    if (!it) continue;
    if (it.sep) { m.appendChild(el("div", null, "ctx-sep")); continue; }
    if (it.head) { m.appendChild(el("div", it.head, "ctx-head")); continue; }
    const b = el("button", null, "ctx-item" + (it.danger ? " danger" : "") + (it.checked ? " checked" : ""));
    b.type = "button"; b.setAttribute("role", "menuitem");
    b.append(el("span", it.checked ? "✓" : "", "ctx-mark"), el("span", it.label));
    if (it.key) b.appendChild(el("span", it.key, "ctx-key"));
    b.disabled = !!it.disabled;
    if (it.hint) b.title = it.hint;
    b.addEventListener("click", () => { ctxHide(); it.act(); });
    m.appendChild(b); buttons.push(b);
  }
  if (!buttons.length) return;
  m.hidden = false; ctxOpenedAt = Date.now();
  // position at the cursor, but always fully inside the window
  const W = window.innerWidth || 1e4, H = window.innerHeight || 1e4;
  const w = m.offsetWidth || 220, h = m.offsetHeight || 200;
  let x = ev && ev.clientX != null ? ev.clientX : 0, y = ev && ev.clientY != null ? ev.clientY : 0;
  if ((!x && !y) && ev && ev.currentTarget && ev.currentTarget.getBoundingClientRect) {
    const r = ev.currentTarget.getBoundingClientRect(); x = r.left + 12; y = r.bottom - 4;  // from the keyboard
  }
  m.style.left = Math.max(4, Math.min(x, W - w - 4)) + "px";
  m.style.top = Math.max(4, Math.min(y, H - h - 4)) + "px";
  try { buttons.find((b) => !b.disabled).focus(); } catch (_e) { /* focus is not essential */ }
}
let ctxOpenedAt = 0;
function ctxHide() { const m = $("ctx"); if (m && !m.hidden) m.hidden = true; }
// scrolling the page closes the menu – but not the scroll caused by opening it (row focus)
function ctxHideOnScroll() { if (Date.now() - ctxOpenedAt > 250) ctxHide(); }
// an element with a menu: right button and keyboard (the element must be focusable)
function withCtx(node, title, items) {
  node.addEventListener("contextmenu", (ev) => ctxMenu(ev, typeof title === "function" ? title() : title, items()));
  if (node.tabIndex == null || node.tabIndex < 0) node.tabIndex = 0;
  return node;
}
function moreButton(title, items) {
  const b = el("button", "⋯", "icon-btn more"); b.type = "button"; b.title = __("Akce (nebo pravé tlačítko)");
  b.setAttribute("aria-haspopup", "menu");
  b.addEventListener("click", (ev) => ctxMenu(ev, typeof title === "function" ? title() : title, items()));
  return b;
}
if (typeof document.addEventListener === "function") {
  document.addEventListener("click", (e) => { const m = $("ctx"); if (m && !m.hidden && !m.contains(e.target)) ctxHide(); });
  document.addEventListener("keydown", (e) => {
    const m = $("ctx");
    if (!m || m.hidden) return;
    if (e.key === "Escape") { ctxHide(); e.preventDefault(); return; }
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      const bs = [...m.querySelectorAll("button.ctx-item:not(:disabled)")];
      const i = bs.indexOf(document.activeElement);
      const n = bs[(i + (e.key === "ArrowDown" ? 1 : bs.length - 1)) % bs.length];
      if (n) n.focus();
      e.preventDefault();
    }
  });
  window.addEventListener("resize", ctxHide);
  document.addEventListener("scroll", ctxHideOnScroll, true);
}
function copyText(t, what) { navigator.clipboard.writeText(String(t)).then(() => msg(__`${what} zkopírováno`)); }

// a script error is shown in the UI, not only in the console (otherwise the button "does nothing")
if (typeof window.addEventListener === "function") {
  window.addEventListener("error", (e) => msg(__("Chyba v UI: ") + (e.message || e), true));
  window.addEventListener("unhandledrejection", (e) => msg(__("Chyba v UI: ") + ((e.reason && e.reason.message) || e.reason), true));
}

async function api(method, path, body) {
  const opt = { method, headers: {}, credentials: "same-origin" };
  if (method !== "GET") opt.headers["X-CSRF-Token"] = csrf;
  if (body !== undefined) {
    opt.headers["Content-Type"] = "application/json";
    opt.body = JSON.stringify(body);
  }
  let r;
  try { r = await fetch("/api/admin" + path, opt); } catch (e) { throw fault({ kind: "network", method, path }); }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) {
    if (r.status === 401 && path !== "/login" && !path.startsWith("/mfa")) show("login");
    // 5xx is not a user error: instead of a bare "HTTP 500" an understandable message with details
    if (r.status >= 500) throw fault({ kind: data.kind === "internal" ? "internal" : "gateway", status: r.status, code: data.error_id || "", method, path });
    throw new Error(trServer(data.detail) || ("HTTP " + r.status));
  }
  faultsClear();
  return MTC_DICT ? trDeep(data) : data;
}

// --- controller errors: a message that stays, + details to copy -------------------------------
const faults = new Map();   // key → { info, node, count }
function faultText(f) {
  if (f.kind === "network") return __("Controller neodpovídá. Zkouším to dál – až se ozve, hláška zmizí.");
  if (f.kind === "gateway") return __`Controller se restartuje nebo neběží (HTTP ${f.status}). Až naběhne, hláška zmizí.`;
  return f.code ? __`Controller narazil na vnitřní chybu (kód ${f.code}).` : __`Controller narazil na vnitřní chybu (HTTP ${f.status}).`;
}
function faultDetails(f) {
  const L = [__`Čas: ${f.at}`, __`Akce: ${f.method} ${f.path}`];
  if (f.status) L.push(__`Odpověď: HTTP ${f.status}`);
  if (f.code) L.push(__`Kód chyby: ${f.code}`, __`V logu: journalctl -u mtc-web | grep -A40 ${f.code}`);
  L.push(__`Obrazovka: ${prefs.view || "–"}`, __`Prohlížeč: ${(navigator.userAgent || "").slice(0, 120)}`);
  return L.join("\n");
}
function fault(info) {
  const f = { ...info, at: new Date().toLocaleString("cs-CZ") }, text = faultText(f);
  // a connection outage is one message however many requests fail; an internal error one per action
  const key = f.kind === "internal" ? `${f.method} ${f.path}` : "down", old = faults.get(key);
  if (old) { old.info = f; old.count++; old.text.textContent = text + (old.count > 1 && f.kind === "internal" ? ` (${old.count}×)` : ""); }
  else {
    const d = el("div", null, "error fault"), t = el("span", text), acts = el("span", null, "fault-acts"), rec = { info: f, node: d, text: t, count: 1 };
    const more = el("button", __("Podrobnosti"), "small secondary"); more.type = "button"; more.addEventListener("click", () => faultOpen(rec.info));
    const x = el("button", "×", "fault-x"); x.type = "button"; x.setAttribute("aria-label", __("Zavřít")); x.addEventListener("click", () => { d.remove(); faults.delete(key); });
    acts.append(more, x); d.append(t, acts); d.setAttribute("role", "alert");
    $("msg").appendChild(d); faults.set(key, rec);
    if (faults.size > 3) { const [k, o] = faults.entries().next().value; o.node.remove(); faults.delete(k); }
  }
  const e = new Error(text); e.fault = f; return e;
}
function faultsClear() {
  // the controller answers again → the outage message disappears by itself (internal errors stay until the user closes them)
  const o = faults.get("down"); if (o) { o.node.remove(); faults.delete("down"); }
}
$("fault-close").addEventListener("click", () => { $("fault").hidden = true; });
$("fault-copy").addEventListener("click", () => copyText($("fault-text").textContent, __("Podrobnosti")));
function faultOpen(f) {
  $("fault-title").textContent = f.kind === "internal" ? __("Controller narazil na vnitřní chybu") : __("Controller neodpovídá");
  $("fault-hint").textContent = f.kind === "internal"
    ? __("Není to tvoje chyba. Akce se nejspíš neprovedla – po zavření zkontroluj, v jakém stavu věc je. Podrobnosti níže stačí zkopírovat a poslat; podle kódu se chyba najde v logu controlleru.")
    : f.kind === "gateway" ? __("Služba controlleru zrovna neběží – typicky se restartuje po aktualizaci. Pokud to trvá déle než minutu, zkontroluj na serveru: systemctl status mtc-web")
      : __("Prohlížeč se ke controlleru nedostal. Zkontroluj síť nebo VPN; pokud to jinde funguje, zkontroluj na serveru: systemctl status mtc-web nginx");
  $("fault-text").textContent = faultDetails(f);
  $("fault").hidden = false;
}

function show(which) {
  // the device detail is a panel on the right above the application (as in UniFi) – the application stays visible
  if (which === "detail") { $("detail").hidden = false; return; }
  for (const s of ["login", "mfa", "app"]) $(s).hidden = s !== which;
  $("detail").hidden = true;
  $("nav").hidden = which !== "app";
  $("gs").hidden = which !== "app";
  for (const [k] of VIEWS) { const b = $("nav-" + k); if (b) b.className = "navbtn" + (which === "app" && k === prefs.view ? " active" : ""); }
}

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined && text !== null) e.textContent = String(text);
  if (cls) e.className = cls;
  return e;
}

function fmtTime(t) {
  if (!t) return "–";
  const d = new Date(t);
  const ago = Math.round((Date.now() - d.getTime()) / 1000);
  if (ago < 120) return ago + " s";
  if (ago < 7200) return Math.round(ago / 60) + " min";
  return d.toLocaleString(LOCALE);
}

// --- login -------------------------------------------------------------

async function boot() {
  try {
    me = await api("GET", "/me");
    csrf = me.csrf;
    if (!me.mfa_ok) return startMfa(false);
    return startApp();
  } catch (e) {
    show("login");
  }
}

$("login-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target);
  try {
    const r = await api("POST", "/login", { email: f.get("email"), password: f.get("password") });
    csrf = r.csrf;
    ev.target.reset();
    authErr("login-err", "");
    startMfa(r.mfa === "setup");
  } catch (e) { authErr("login-err", e.message); }
});
// the error directly in the form (for login it is clearer than a popup message)
function authErr(id, text) { const p = $(id); p.textContent = text || ""; p.hidden = !text; }

// QR code from the matrix from the server (rows of 1/0 characters) as SVG – always dark on white, with a quiet zone
function drawQr(box, rows) {
  box.textContent = ""; box.hidden = !rows || !rows.length;
  if (box.hidden || typeof document.createElementNS !== "function") return;
  const NS = "http://www.w3.org/2000/svg", n = rows.length, q = 4;
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", `0 0 ${n + 2 * q} ${n + 2 * q}`); svg.setAttribute("shape-rendering", "crispEdges");
  // fixed dimensions: without them some browsers do not render an SVG with only a viewBox (height 0)
  svg.setAttribute("width", "200"); svg.setAttribute("height", "200");
  const bg = document.createElementNS(NS, "rect");
  bg.setAttribute("width", "100%"); bg.setAttribute("height", "100%"); bg.setAttribute("fill", "#fff");
  let d = "";
  rows.forEach((row, r) => { for (let c = 0; c < n; c++) if (row[c] === "1") d += `M${c + q} ${r + q}h1v1h-1z`; });
  const p = document.createElementNS(NS, "path"); p.setAttribute("d", d); p.setAttribute("fill", "#000");
  svg.append(bg, p); box.appendChild(svg);
}

function mfaMode(setup) {
  $("mfa-setup").hidden = !setup;
  $("mfa-card").className = "auth-card" + (setup ? " wide" : "");
  $("mfa-eyebrow").textContent = setup ? __("První přihlášení") : __("Krok 2 ze 2");
  $("mfa-title").textContent = setup ? __("Nastav ověření ve dvou krocích") : __("Ověření ve dvou krocích");
  $("mfa-lead").textContent = setup ? __("K heslu přibude kód z aplikace v telefonu. Bez něj se do controlleru nikdo nedostane, ani kdyby heslo uniklo.")
    : __("Zadej šestimístný kód z autentizační aplikace.");
}
async function startMfa(setup) {
  show("mfa");
  mfaMode(false); authErr("mfa-err", "");
  if (setup || (me && !me.mfa_ok && !me.mfa_enrolled)) {
    try {
      const s = await api("POST", "/mfa/setup");
      mfaSecret = s.secret;
      $("mfa-secret").textContent = s.secret.replace(/(.{4})/g, "$1 ").trim();
      $("mfa-uri").textContent = s.uri;
      drawQr($("mfa-qr"), s.qr);
      mfaMode(true);
    } catch (e) {
      // "already set up" = the code is enough; anything else (expired session, server error) must be visible – otherwise the QR is missing without an explanation
      if (setup) authErr("mfa-err", __`QR kód se nepodařilo připravit: ${e.message}`);
    }
  }
  const inp = $("mfa-form").elements && $("mfa-form").elements.code;
  if (inp && inp.focus) inp.focus();
}
let mfaSecret = "";
$("mfa-copy").addEventListener("click", () => copyText(mfaSecret, __("Klíč")));
$("mfa-back").addEventListener("click", async () => { await api("POST", "/logout").catch(() => {}); me = null; authErr("login-err", ""); show("login"); });
// code: digits only; after the sixth the form submits itself
$("mfa-form").addEventListener("input", (ev) => {
  const i = ev.target; if (!i || i.name !== "code") return;
  const v = String(i.value || "").replace(/\D/g, "").slice(0, 6);
  if (v !== i.value) i.value = v;
  if (v.length === 6 && typeof $("mfa-form").requestSubmit === "function") $("mfa-form").requestSubmit();
});

$("mfa-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target);
  try {
    await api("POST", "/mfa/verify", { code: f.get("code") });
    ev.target.reset();
    me = await api("GET", "/me");
    csrf = me.csrf;
    authErr("mfa-err", "");
    startApp();
  } catch (e) { authErr("mfa-err", e.message); ev.target.reset(); }
});

// --- aplikace ----------------------------------------------------------------

async function startApp() {
  show("app");
  const who = $("who");
  who.textContent = "";
  const id = el("div", null, "hmenu-h"); id.append(el("strong", me.email), el("small", me.superadmin ? " superadmin" : ""));
  const out = el("button", __("Odhlásit"), "hitem");
  out.type = "button";
  out.onclick = async () => { await api("POST", "/logout").catch(() => {}); location.reload(); };
  const pw = el("button", __("Změnit heslo"), "hitem");
  pw.type = "button";
  pw.onclick = () => { hmenuClose(); showView("users"); $("pw-card").hidden = false; };
  const raBtn = el("button", __("Moje účty na zařízeních"), "hitem");
  raBtn.type = "button";
  raBtn.onclick = () => { hmenuClose(); showView("users"); loadMyAccounts(); };
  // the language belongs to the user: after login the switcher moves into their menu
  const lang = document.querySelector ? document.querySelector(".lang-pick") : null;
  who.append(id, pw, raBtn);
  if (lang) { lang.classList && lang.classList.add("in-menu"); who.appendChild(lang); }
  who.appendChild(out);
  $("umenu-btn").textContent = me.email;
  $("umenu").hidden = false; $("hdr-bell").hidden = false;
  $("hdr-tenant").hidden = false;
  $("tenant-card").hidden = !me.superadmin;
  buildNav();
  showView(prefs.view || "dash");
  if (me.superadmin) { loadSystem(); loadNotifyTargets(); loadBackups(); loadTls(); loadNetsvc(); loadSnmpTpl(); }
  $("alerts-notify").hidden = !me.superadmin;
  await loadTenants();
}

async function loadTenants() {
  const list = await api("GET", "/tenants");
  const sel = $("tenant");
  sel.textContent = "";
  for (const t of list) {
    const o = el("option", __`${t.name} (${t.devices} zař., ${t.tunnel_block})`);
    o.value = t.id;
    sel.appendChild(o);
  }
  if (!list.length) { tenantId = null; return; }
  if (!tenantId || !list.some((t) => t.id === tenantId)) tenantId = list[0].id;
  sel.value = tenantId;
  await loadTenant();
}

$("tenant").addEventListener("change", (ev) => { tenantId = ev.target.value; loadTenant(); });

$("tenant-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  try {
    const t = await api("POST", "/tenants", { name: new FormData(ev.target).get("name") });
    tenantId = t.id;
    ev.target.reset();
    msg(__("Tenant založen, blok ") + t.tunnel_block);
    loadTenants();
  } catch (e) { msg(e.message, true); }
});

async function loadTenant() {
  await loadSites();  // sites first – the site selection for pending devices needs them
  await Promise.all([loadDevices(), loadAudit(), loadPlans(), loadAlerts(), loadUsers()]);
  renderOverview();
  await loadSitePanel();
}

let alertsCache = [];

// --- Save = deploy: a non-blocking progress indicator (plans with automatic revert keep running) ---
const APPLY_FINAL = { applied: __("hotovo"), rolled_back: __("vráceno zařízením"), failed: __("selhalo"), superseded: __("zastaralé"), discarded: __("zahozeno") };
let applyTimer = null;
function showApply(ap) {
  if (!ap) return;
  const items = [...(ap.devices || []), ...(ap.wifi ? [ap.wifi] : [])];
  for (const x of items.filter((i) => i.result === "blocked")) msg(`${x.device || __("zařízení")}: ${x.reason}`, true);
  // dangerous steps are never deployed by themselves: the admin sees them in red and confirms (a technician leaves them)
  const red = items.filter((i) => i.result === "draft" && i.plan_id && i.danger && i.danger.length);
  if (red.length && canManage()) openDanger(red);
  const drafts = items.filter((i) => i.result === "draft" && !(canManage() && red.includes(i)));
  if (drafts.length) msg(__`${drafts.length === 1 ? __("Změna čeká") : __`${drafts.length} změn čeká`} na schválení – ${drafts[0].reason || __("Aktivita → Změny")}`, true);
  loadPlans();
  const going = items.filter((i) => i.result === "applying" && i.plan_id);
  if (!going.length) return;
  const bar = $("apply-bar");
  const n = new Set(going.map((x) => x.device_id)).size;
  const t0 = Date.now();
  bar.hidden = false; bar.className = "apply-bar";
  bar.textContent = __`Aplikuji změny na ${n} ${n === 1 ? __("zařízení") : n < 5 ? __("zařízeních") : __("zařízeních")} (automatický návrat do 5 min při ztrátě spojení)…`;
  clearInterval(applyTimer);
  const ids = going.map((x) => x.plan_id).join(",");
  const tick = async () => {
    let st;
    try { st = await api("GET", `/tenants/${tenantId}/plans/status?ids=${ids}`); } catch (_e) { return; }
    const left = st.filter((x) => !APPLY_FINAL[x.status]);
    const bad = st.filter((x) => ["rolled_back", "failed"].includes(x.status));
    if (left.length && Date.now() - t0 < 8 * 60000) {
      // the safeguard also waits for the devices behind the changed one (guard.py)
      const wait = left.filter((x) => x.guard && x.guard.state !== "ok" && (x.guard.missing || []).length);
      bar.textContent = wait.length
        ? __`Změna na ${wait[0].device} je nasazená – čekám, až se ozvou zařízení za ním: ${wait[0].guard.missing.map((m) => m.name).join(", ")}`
        : __`Aplikuji změny: ${st.length - left.length}/${st.length} hotovo (automatický návrat do 5 min při ztrátě spojení)…`;
      return;
    }
    clearInterval(applyTimer);
    bar.className = "apply-bar " + (bad.length ? "fail" : left.length ? "" : "done");
    bar.textContent = bad.length && bad[0].guard_note ? __`Změna na ${bad[0].device} se vrátila` + " – " + trServer(bad[0].guard_note)
      : bad.length ? __`Změna na ${bad.map((x) => x.device).join(", ")} ${APPLY_FINAL[bad[0].status]} – podrobnosti v Aktivitě → Změny`
      : left.length ? __("Změny se ještě aplikují – průběh v Aktivitě → Změny") : __("Hotovo");
    setTimeout(() => { bar.hidden = true; }, bad.length ? 15000 : 5000);
    loadPlans();
  };
  applyTimer = setInterval(tick, 3000);
}

// --- overview: tiles with click-through to the list of devices and problems (with actions to resolve) ---
let ovDrill = null;          // key of the open tile
let securityCache = null;    // findings of all devices (loaded when the tile opens)
const OV_TILES = [
  // key, description, selection of devices / problems, class by count
  ["online", __("Online"), () => siteDevices().filter((d) => d.state === "adopted"), ""],
  ["offline", __("Offline"), () => siteDevices().filter((d) => d.state === "offline"), "bad"],
  ["pending", __("Čeká na schválení"), () => siteDevices().filter((d) => d.state === "pending"), "warn"],
  ["provisioning", __("Provisioning"), () => siteDevices().filter((d) => d.state === "provisioning"), ""],
  ["critical", __("Kritické alerty"), () => siteAlerts().filter((a) => a.severity === "critical"), "bad"],
  ["warning", __("Varování"), () => siteAlerts().filter((a) => a.severity === "warning"), "warn"],
  ["updates", __("Dostupná aktualizace"), () => siteDevices().filter((d) => d.update_available), ""],
  ["ros", __("Známé problémy verzí"), () => siteDevices().filter((d) => (d.warnings || []).some((w) => w.severity === "critical")), "bad"],
  ["security", __("Bezpečnostní nálezy"), null, "warn"],
];

// devices of the selected site; those pending adoption without a site belong to all
function siteDevices() {
  const sid = siteId();
  return devicesCache.filter((d) => !sid || d.site_id === sid || (d.state === "pending" && !d.site_id));
}
function siteAlerts() {
  const ids = new Set(siteDevices().map((d) => d.id));
  return alertsCache.filter((a) => !a.device_id || ids.has(a.device_id));
}

// "To resolve" in the Overview (mockup 39): instead of tiles with zeros only what really waits; a click opens the click-through with actions
const OV_SEV = { offline: 0, critical: 0, ros: 0, pending: 1, warning: 1, security: 1, provisioning: 2, updates: 2 };
function ovItems() {
  const out = [];
  for (const [key, label, pick, cls] of OV_TILES) {
    if (key === "online") continue;
    const list = pick ? pick() : siteDevices().filter((d) => Number(d.security_issues) > 0);
    const n = pick ? list.length : list.reduce((s, d) => s + (Number(d.security_issues) || 0), 0);
    if (!n) continue;
    let sub = "";
    if (key === "critical" || key === "warning") sub = list.slice(0, 2).map((a) => a.message).join(" · ");
    else if (key === "updates") sub = [...new Set(list.map((d) => d.latest_version).filter(Boolean))].join(", ") + " · " + list.slice(0, 3).map(devName).join(", ");
    else if (key === "ros") sub = ((list[0].warnings || []).find((w) => w.severity === "critical") || {}).text || "";
    else if (key === "pending") sub = list.slice(0, 3).map((d) => `${d.model || ""} ${d.serial || ""}`.trim()).join(", ");
    else sub = list.slice(0, 3).map(devName).join(", ") + (list.length > 3 ? " …" : "");
    out.push({ key, label, n, sub, cls: cls || "info" });
  }
  return out.sort((x, y) => (OV_SEV[x.key] ?? 3) - (OV_SEV[y.key] ?? 3));
}
function renderOverview() {
  // an empty site: first steps instead of zeros
  $("onboard").hidden = !(siteId() && devicesLoaded && !siteDevices().length);
  const box = $("overview"); box.textContent = "";
  const items = ovItems();
  for (const it of items) {
    const t = el("button", null, "dz-todo" + (ovDrill === it.key ? " open" : ""));
    t.type = "button"; t.setAttribute("aria-expanded", ovDrill === it.key ? "true" : "false");
    const txt = el("span", null, "dz-todo-t");
    txt.append(el("b", `${it.label} · ${it.n}`), el("small", it.sub, "muted"));
    t.append(el("i", "", "dz-dot " + (it.cls === "bad" ? "bad" : it.cls === "warn" ? "warn" : "info")), txt, el("span", ovDrill === it.key ? "▴" : "▾", "dz-todo-go muted"));
    t.addEventListener("click", () => { ovDrill = ovDrill === it.key ? null : it.key; renderOverview(); });
    box.appendChild(t);
  }
  if (!items.length) box.appendChild(el("p", "✓ " + __("Vše v pořádku"), "dz-allok"));
  $("dash-todo-n").textContent = items.length ? String(items.length) : "";
  const st = $("dash-state");
  st.textContent = items.length ? "● " + __`k řešení: ${items.length}` : "● " + __("vše v pořádku");
  st.className = "dz-state " + (items.some((i) => i.cls === "bad") ? "bad" : items.length ? "warn" : "ok");
  renderDrill();
}

const devName = (d) => d.identity || d.serial;
// local mode = the controller in the LAN, without tunnels (tunnel_ip is then the device management address)
const isLocal = () => !!(me && me.mode === "local");
function devOf(id) { return devicesCache.find((d) => d.id === id) || { id }; }

// action button in a problem row
function actBtn(label, fn, cls = "secondary") {
  const b = el("button", label, "small " + cls); b.type = "button";
  b.addEventListener("click", async (ev) => { if (ev.stopPropagation) ev.stopPropagation(); b.disabled = true; try { await fn(); } finally { b.disabled = false; } });
  return b;
}

// group "device + its problems"
function drillDevice(d, lines) {
  const g = el("div", null, "dr-dev");
  const h = el("div", null, "dr-head");
  h.append(el("span", "", "dr-dot " + (d.state || "")), el("b", devName(d)));
  if (d.identity && d.serial) h.appendChild(el("span", d.serial, "muted small mono"));
  if (d.site) h.appendChild(el("span", d.site, "wpill"));
  if (d.state !== "pending") {
    const open = actBtn(__("Detail"), () => openDetail(d.id), "secondary"); h.appendChild(open);
    if (d.serial) h.appendChild(moreButton(devName(d), () => deviceMenu(devOf(d.id).serial ? devOf(d.id) : d)));
    withCtx(g, devName(d), () => deviceMenu(devOf(d.id).serial ? devOf(d.id) : d));
  }
  g.appendChild(h);
  for (const ln of lines) g.appendChild(ln);
  return g;
}
// problem row: severity, text, advice, action
function drillLine(sev, text, hint, actions) {
  const r = el("div", null, "dr-line");
  r.appendChild(el("span", { critical: __("kritické"), warning: __("varování"), info: "info" }[sev] || "", "dr-sev " + (sev || "none")));
  const t = el("div", null, "dr-text"); t.appendChild(el("span", text));
  if (hint) t.appendChild(el("div", hint, "dr-hint"));
  r.appendChild(t);
  const a = el("div", null, "dr-acts"); for (const b of actions || []) if (b) a.appendChild(b);
  r.appendChild(a);
  return r;
}

// what to do with an alert by kind
function alertReactions(a) {
  const d = devOf(a.device_id);
  const cmd = (kind, label) => actBtn(label, () => sendCommand(d, kind, label), "small");
  const ack = a.acknowledged_at ? null : actBtn(__("Potvrdit"), async () => {
    try { await api("POST", `/tenants/${tenantId}/alerts/${a.id}/ack`); await loadAlerts(); renderOverview(); } catch (e) { msg(e.message, true); }
  });
  const R = {
    offline: [__("Zkontroluj napájení a připojení k internetu – zařízení se po obnovení ozve samo."), []],
    tunnel_down: [__("Tunel ke controlleru nejede; zařízení se přepne na záložní koncentrátor samo."), []],
    backup_stale: [__("Záloha je stará – vyžádej novou."), [actBtn(__("Zálohovat teď"), async () => {
      try { await api("POST", `/tenants/${tenantId}/devices/${a.device_id}/backup`, {}); msg(__("Záloha vyžádána")); } catch (e) { msg(e.message, true); } }, "small")]],
    wifi_package: [__("Rádio potřebuje jiný Wi-Fi balíček."), [cmd("wifi_package", __("Vyměnit Wi-Fi balíček"))]],
    package_version: [__("Balíčky mají různé verze – RouterOS je po restartu vypne."), [d.update_available ? actBtn(__`Aktualizovat → ${d.latest_version}`, () => upgradeDevice(d), "small") : null]],
    ros_issue: [__("Verze RouterOS má známý problém."), [d.update_available ? actBtn(__`Aktualizovat → ${d.latest_version}`, () => upgradeDevice(d), "small") : null]],
    upgrade_failed: [__("Aktualizace se nepovedla – zkus ji znovu, případně ručně přes Winbox."), [d.update_available ? actBtn(__("Zkusit znovu"), () => upgradeDevice(d), "small") : null]],
    security_exposed: [__("Router je otevřený z internetu."), [actBtn(__("Bezpečnostní nálezy"), () => { ovDrill = "security"; renderOverview(); }, "small")]],
    rest_unreachable: [__("Controller se k zařízení nedostane přes REST – obnov provisioning."), [cmd("provision", __("Znovu provisioning"))]],
    rest_pin_mismatch: [__("Certifikát REST se změnil – obnov provisioning (nový otisk)."), [cmd("provision", __("Znovu provisioning"))]],
    cert_changed: [__("Certifikát zařízení se změnil – pokud jsi ho neměnil, prověř to."), [cmd("provision", __("Znovu provisioning"))]],
    change_unconfirmed: [__("Změna čeká na potvrzení."), [actBtn(__("Změny"), () => openSub("activity", "plans"), "small")]],
    change_rolled_back: [__("Zařízení změnu samo vrátilo (nepotvrdila se)."), [actBtn(__("Změny"), () => openSub("activity", "plans"), "small")]],
    change_not_applied: [__("Zařízení změnu potvrdilo, ale kontrola v konfiguraci ji nenašla – podívej se do Historie změn u zařízení, co se neprojevilo."), [actBtn(__("Změny"), () => openSub("activity", "plans"), "small")]],
    rogue_dhcp: [__("Na síti odpovídá cizí DHCP server – Nastavení lokality → Sítě."), []],
    port_loop: [__("Smyčka na portu – v detailu port vypni nebo zapni STP."), []],
    port_flapping: [__("Port často padá – zkontroluj kabel a protějšek."), []],
    port_errors: [__("Chyby na portu – kabel, konektor nebo duplex."), []],
    port_half_duplex: [__("Port jede v half-duplexu – zkontroluj autonegociaci."), []],
    port_util_high: [__("Port je dlouho vytížený skoro na maximum linky – kdo ho vytěžuje, ukáže Provoz. Práh se nastavuje ve Firewall → Zabezpečení → Hlídání provozu."),
      [actBtn(__("Provoz"), () => openSub("traffic", "flow"), "small")]],
    flow_scan: [__("Klient zkouší spoustu portů nebo adres – tak vypadá skenování sítě. Bývá to napadený počítač, nebo někdo, kdo síť zkoumá schválně (i správce s nástrojem na audit). Zjisti, kdo to je, a když to nečekáš, odpoj ho."), [actBtn(__("Provoz"), () => openSub("activity", "flow"), "small")]],
    flow_brute: [__("Někdo se v krátké době mnohokrát připojuje na službu vzdálené správy – tak vypadá hádání hesla. Služby správy nemají být dostupné z internetu; omez je na VPN nebo vybrané adresy."), [actBtn(__("Provoz"), () => openSub("activity", "flow"), "small")]],
    flow_group: [__("Klient ze skupiny, která nemá mluvit do internetu, tam mluví. U kamer a strojů to bývá cloud výrobce nebo aktualizace – rozhodni, jestli to chceš, a případně to zakaž ve firewallu. Pravidlo skupiny změníš ve Skupiny…"), [actBtn(__("Provoz"), () => openSub("activity", "flow"), "small")]],
    flow_volume: [__("Klient odeslal mnohem víc dat než obvykle. Může to být záloha nebo nahrávání, ale i únik dat – podívej se, kam to šlo."), [actBtn(__("Provoz"), () => openSub("activity", "flow"), "small")]],
    group_client_offline: [__("Klient z hlídané skupiny se přestal ozývat. Zkontroluj napájení a kabel, port je uvedený v hlášení. Hlídání skupiny vypneš v Zařízení nebo Klienti → Skupiny…"), [actBtn(__("Klienti"), () => showView("clients"), "small")]],
    vlan_conflict: [__("Nastavení VLAN na zařízení si odporuje: pvid portu a tabulka VLAN na bridge musí říkat totéž. Oprav jedno z nich – buď pvid portu, nebo řádek v /interface bridge vlan. Controller to hlásí i u sledovaných zařízení, sám nic nemění."), []],
    link_down: [__("Bezdrátový spoj je dole – zkontroluj napájení a směrování protistrany."), [actBtn(__("Spoje"), () => openSub("links", "links"), "small")]],
    link_degraded: [__("Bezdrátový spoj je horší než obvykle – na kartě spoje je vidět, co a kdy se změnilo."), [actBtn(__("Spoje"), () => openSub("links", "links"), "small")]],
    mac_flap: [__("Stejná MAC adresa se střídavě objevuje na různých portech. Bývá to smyčka (kabel zapojený dvakrát), dvě zařízení se stejnou MAC, nebo klient připojený drátem i jinou cestou. Na časové ose mapy uvidíš, kdy to začalo."), [actBtn(__("Mapa"), () => openSub("map", "infra"), "small")]],
    loop_suspect: [__("Víc klientů najednou přeskakuje mezi porty – nejspíš smyčka v síti. Zkontroluj naposledy zapojené kabely a nespravované switche; na portech pomůže zapnout ochranu proti smyčce (loop protect) nebo RSTP."), [actBtn(__("Mapa"), () => openSub("map", "infra"), "small"), actBtn("STP", () => openSub("map", "stp"), "small")]],
    ext_down: [__("Cizí zařízení (Ubiquiti) neodpovídá na dotazy controlleru – napájení, kabel, nebo změněné heslo či certifikát."), [actBtn(__("Cizí zařízení"), () => openSub("devices", "ext"), "small")]],
    ext_link_down: [__("Bezdrátový spoj cizích zařízení nemá protistranu – zkontroluj napájení a namíření druhého konce."), [actBtn(__("Spoje"), () => openSub("links", "links"), "small")]],
    ext_signal: [__("Signál spoje je horší, než má na tu vzdálenost a výkon být – nejčastěji namíření nebo překážka ve výhledu."), [actBtn(__("Spoje"), () => openSub("links", "links"), "small")]],
    ext_channel: [__("Dva spoje v lokalitě vysílají na překrývajících se kanálech a ruší se – přelaď jeden z nich v airOS."), [actBtn(__("Spoje"), () => openSub("links", "links"), "small")]],
    ext_firmware: [__("Konce spoje mají různý firmware – sjednoť ho v airOS."), [actBtn(__("Cizí zařízení"), () => openSub("devices", "ext"), "small")]],
    stp_protocol: [__("Switche v lokalitě nemají stejný protokol STP. Sjednoť protocol-mode na bridge všech switchů."), [actBtn(__("STP v mapě"), () => openSub("map", "stp"), "small")]],
    mstp_region: [__("MSTP funguje jako jeden celek jen mezi switchi se stejným jménem regionu, revizí a přiřazením VLAN k instancím. Switch s jiným nebo prázdným jménem je pro ostatní cizí region."), [actBtn(__("STP v mapě"), () => openSub("map", "stp"), "small")]],
    mstp_revision: [__("Revize MSTP regionu musí být na všech switchích stejná, jinak se chovají jako různé regiony."), [actBtn(__("STP v mapě"), () => openSub("map", "stp"), "small")]],
    stp_cost_mode: [__("Některé switche počítají cenu portu krátkým způsobem (short) a jiné dlouhým (long). Ceny cest pak nejsou srovnatelné. Sjednoť port-cost-mode na bridge všech switchů."), [actBtn(__("STP v mapě"), () => openSub("map", "stp"), "small")]],
    stp_flapping: [__("Strom STP se nepřestává přestavovat. V klidné síti počítadlo změn topologie stojí; každá změna znamená zahození naučených MAC adres na všech switchích a krátké rozesílání provozu na všechny porty. Jdi po portu, kterým změny přicházejí, od switche ke switchi: na konci bývá port bez nastaveného edge, kterému padá linka, nebo spoj, přes který se ztrácejí BPDU (rádio, špatný kabel)."), [actBtn(__("STP v mapě"), () => openSub("map", "stp"), "small")]],
    ext_value: [__("Hodnota čtená přes SNMP je mimo meze nastavené v šabloně."), [actBtn(__("Cizí zařízení"), () => openSub("devices", "ext"), "small")]],
    ext_memory: [__("Cizímu zařízení dochází paměť – pomůže restart v jeho rozhraní."), [actBtn(__("Cizí zařízení"), () => openSub("devices", "ext"), "small")]],
    unmanaged_switch: [__("Na portu přibylo zařízení, které větví síť a controller ho nespravuje. Pokud o něm víš, schval ho – přestane se hlásit."), [actBtn(__("Nespravované switche"), () => openSub("devices", "unm"), "small")]],
    sfp_power: [__("Optický výkon na SFP klesl proti obvyklému – vyčisti konektory, zkontroluj vlákno a modul."), []],
    cpu_high: [__("Vysoké vytížení CPU."), []], memory_high: [__("Málo volné paměti."), []],
    anomaly: [__("Zařízení se chová jinak než obvykle v tuto hodinu (porovnání s posledními 14 dny) – podívej se na časovou osu, co se změnilo."), []],
    ntp_unsynced: [__("Čas není synchronizovaný – Nastavení lokality → Systém a nasazení."), []],
    dhcp_pool_full: [__("DHCP pool je skoro plný – zvětši rozsah nebo zkrať lease."), []],
    config_drift: [__("Konfigurace se liší od záměru – Nastavení lokality → Sítě → Sladit řízená zařízení."), []],
  }[a.kind] || ["", []];
  return [R[0], [...R[1], ack]];
}

async function renderDrill() {
  const box = $("ov-drill");
  if (!ovDrill) { box.hidden = true; return; }
  const tile = OV_TILES.find((t) => t[0] === ovDrill);
  box.hidden = false; box.textContent = "";
  const head = el("div", null, "dr-title");
  head.appendChild(el("h2", tile[1]));
  const close = el("button", "×", "icon-btn"); close.type = "button"; close.title = __("Zavřít");
  close.addEventListener("click", () => { ovDrill = null; renderOverview(); });
  head.appendChild(close);
  box.appendChild(head);
  const list = el("div", null, "dr-list");
  box.appendChild(list);
  const empty = (t) => list.appendChild(el("p", t, "muted"));
  const key = ovDrill;
  if (["online", "offline", "pending", "provisioning"].includes(key)) {
    const devs = tile[2]();
    for (const d of devs) {
      let line;
      if (key === "pending") line = drillLine(null, `${d.model || ""} · ${d.ros_version || ""}`, __("Schval a rovnou zadej jméno, lokalitu a roli:"), [approveControls(d), forgetButton(d)]);
      else if (key === "offline") line = drillLine("warning", __`Naposledy ${fmtTime(d.last_checkin_at)} · ${isLocal() ? "IP" : __("tunel")} ${d.tunnel_ip || "–"}`,
        __("Zkontroluj napájení a internet. Pokud zařízení už neexistuje, zapomeň ho."), [forgetButton(d)]);
      else if (key === "provisioning") line = drillLine(null, __("Čeká na první check-in po schválení"), __("Zařízení si nastavení vyzvedne do minuty."), []);
      else line = drillLine(null, `${d.model || ""} · RouterOS ${d.ros_version || "?"} · check-in ${fmtTime(d.last_checkin_at)}`, d.note || "", []);
      list.appendChild(drillDevice(d, [line]));
    }
    if (!devs.length) empty(__("Žádné zařízení."));
  } else if (key === "critical" || key === "warning") {
    const by = {};
    for (const a of tile[2]()) (by[a.device_id] = by[a.device_id] || []).push(a);
    for (const [id, as] of Object.entries(by)) {
      const d = { ...devOf(id), identity: as[0].identity, serial: as[0].serial, site: as[0].site };
      list.appendChild(drillDevice(d, as.map((a) => { const [hint, acts] = alertReactions(a); return drillLine(a.severity, a.message, hint, acts); })));
    }
    if (!Object.keys(by).length) empty(__("Žádné otevřené alerty. 🎉"));
  } else if (key === "updates") {
    const devs = tile[2]();
    for (const d of devs) {
      const crit = (d.warnings || []).filter((w) => w.severity === "critical");
      list.appendChild(drillDevice(d, [drillLine(crit.length ? "critical" : "info", __`RouterOS ${d.ros_version} → ${d.latest_version} (kanál ${d.update_channel || "?"})`,
        crit.length ? crit.map((w) => w.text).join(" · ") : __("Před aktualizací se udělá záloha; zařízení se restartuje."),
        [actBtn(__`Aktualizovat → ${d.latest_version}`, () => upgradeDevice(d), "small")])]));
    }
    if (devs.length > 1) list.appendChild(el("p", __("Víc zařízení na lokalitě? Nastavení lokality → Systém a nasazení postupuje od konce sítě k bráně."), "muted small"));
    if (!devs.length) empty(__("Všechna zařízení jsou aktuální."));
  } else if (key === "ros") {
    const devs = tile[2]();
    for (const d of devs) {
      list.appendChild(drillDevice(d, (d.warnings || []).map((w) => drillLine(w.severity, w.text, w.source ? __`zdroj: ${w.source}` : "",
        [d.update_available ? actBtn(__`Aktualizovat → ${d.latest_version}`, () => upgradeDevice(d), "small") : null]))));
    }
    if (!devs.length) empty(__("Žádná zařízení se známým problémem verze."));
  } else if (key === "security") {
    list.appendChild(el("p", __("Načítám nálezy…"), "muted"));
    try { securityCache = await api("GET", `/tenants/${tenantId}/security`); } catch (e) { list.textContent = ""; return empty(e.message); }
    if (ovDrill !== key) return;
    list.textContent = "";
    for (const d of securityCache) {
      const fix = d.findings.filter((f) => f.fixable).map((f) => f.code);
      const lines = d.findings.map((f) => drillLine(f.severity, f.text, f.fix ? __("Oprava: ") + f.fix : "", [
        f.fixable ? actBtn(d.managed === false ? __("Kopírovat příkazy") : f.fix_label, () => hardeningFix(d, [f.code]), "small") : null,
        f.fix && !f.fixable ? actBtn(__("Kopírovat příkaz"), () => copyText(f.fix, __("Příkaz")), "small secondary") : null,
      ]));
      if (fix.length > 1) lines.push(drillLine(null, d.managed === false ? __`Příkazy pro všechny opravy (${fix.length})` : __`Opravit vše automaticky (${fix.length})`,
        d.managed === false ? __("Sledované zařízení controller nemění – příkazy vložíš v terminálu WinBoxu.") : __("Jeden plán s automatickým návratem, když se zařízení neozve."),
        [actBtn(d.managed === false ? __("Kopírovat příkazy") : __("Opravit vše"), () => hardeningFix(d, fix), "small")]));
      if (d.plan_open) lines.unshift(drillLine("info", __("Oprava už čeká ve Změnách"), "", [actBtn(__("Změny"), () => openSub("activity", "plans"), "small")]));
      list.appendChild(drillDevice(d, lines));
    }
    if (!securityCache.length) empty(__("Bez nálezů ✓"));
  }
}

// fixing a finding: a plan with revert → approve right away (or it waits for a second approver);
// a monitored device is not changed by the controller – only the commands to paste into the terminal
async function hardeningFix(d, codes) {
  if (d.managed === false) {
    try {
      const r = await api("POST", `/tenants/${tenantId}/devices/${d.id}/hardening-fix`, { codes, preview: true });
      copyText(r.script, __("Příkazy pro opravu"));
      msg(__`${devName(d)} je sledované – controller ho nemění. Příkazy jsou ve schránce, vlož je v terminálu WinBoxu.`);
    } catch (e) { msg(e.message, true); }
    return;
  }
  if (!(await ask(__`${devName(d)}: opravit ${codes.length === 1 ? __("nález") : codes.length + __(" nálezy")}?\n\nVznikne plán změny s automatickým návratem: když se zařízení po změně do 5 minut neozve, vrátí se samo.`, __("Opravit")))) return;
  try {
    const r = await api("POST", `/tenants/${tenantId}/devices/${d.id}/hardening-fix`, { codes });
    try {
      await api("POST", `/tenants/${tenantId}/plans/${r.plan_id}/approve`);
      msg(__`${devName(d)}: ${r.labels.join(", ")} – posílám na zařízení`); watchDevice(d.id, devName(d));
    } catch (e) { msg(__`Plán #${r.plan_id} vytvořen, čeká na schválení: ${e.message}`); }
    loadPlans(); renderDrill(); if (prefs.view === "firewall" && !$("setsec-wrap").hidden) loadSetSecurity();
  } catch (e) { msg(e.message, true); }
}

async function loadSites() {
  sites = await api("GET", `/tenants/${tenantId}/sites`);
  const ul = $("sites"), ts = $("token-site");
  ul.textContent = ""; ts.textContent = "";
  for (const s of sites) {
    // click = open the site (Overview and topology)
    const li = el("li", null, "clickable");
    li.append(el("b", s.name), el("span", __` – ${s.devices} zař.`, "muted"));
    li.addEventListener("click", () => { $("site-sel").value = s.id; showView("dash"); loadSitePanel(); });
    ul.appendChild(li);
    const o = el("option", s.name); o.value = s.id; ts.appendChild(o);
  }
  const busiestSite = sites.reduce((a, s) => (!a || (s.devices || 0) > (a.devices || 0) ? s : a), null);
  if (busiestSite) ts.value = busiestSite.id;
  if (!sites.length) ul.appendChild(el("li", __("Zatím žádná lokalita"), "muted"));
}

$("site-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  try {
    await api("POST", `/tenants/${tenantId}/sites`, { name: new FormData(ev.target).get("name") });
    ev.target.reset();
    loadSites();
  } catch (e) { msg(e.message, true); }
});

// --- Add device: one dialog – command, waiting for the report, then adoption right away -----------
let addTimer = null, addKnown = null, addSince = null, devicesLoaded = false;
$("ob-net").addEventListener("click", () => openSub("settings", "net"));
$("ob-wifi").addEventListener("click", () => openSub("settings", "wifi"));
$("ob-add").addEventListener("click", () => openAdd());
async function newToken() {
  const site = $("token-site").value;
  if (!site) return msg(__("Nejdřív založ lokalitu"), true);
  try {
    const t = await api("POST", `/tenants/${tenantId}/adoption-tokens`, { site_id: site });
    $("token-cmd").textContent = t.command;
    $("token-exp").textContent = new Date(t.expires_at).toLocaleString(LOCALE);
    $("token-out").hidden = false;
  } catch (e) { msg(e.message, true); }
  addAutoShow(sites.find((x) => x.id === site));
}
function addAutoShow(st) {
  $("add-auto").checked = !!(st && st.auto_adopt);
  const ser = (st && st.auto_adopt_serials) || [];
  $("add-auto-st").textContent = st && st.auto_adopt
    ? __`Zapnuto do ${fmtTime(st.auto_adopt_until)}` + (ser.length ? " · " + __`jen ${ser.length} sériových čísel` : " · " + __("jakékoli zařízení s klíčem lokality")) + "."
    : __("Vypnuto. Zapíná se vždy jen na omezenou dobu – kdo zná klíč lokality (je ve výchozí konfiguraci připravených zařízení), dostal by jinak do správy jakékoli zařízení.");
  if (st && st.auto_adopt) $("add-auto-ser").value = ser.join(", ");
}
$("token-form").addEventListener("submit", (ev) => { ev.preventDefault(); newToken(); });
$("token-site").addEventListener("change", newToken);

async function openAdd() {
  if (!canOperate()) return msg(__("Přidávat zařízení může technik nebo správce"), true);
  $("token-site").value = siteId() || (sites[0] || {}).id || "";
  $("token-site-f").hidden = sites.length < 2;
  $("add-auto-f").hidden = !canManage();
  $("add-wait").textContent = __("Čekám na zařízení…"); $("add-wait").className = "add-wait muted";
  $("add-dlg").hidden = false;
  addKnown = new Set(devicesCache.map((d) => d.id)); addSince = new Date().toISOString();
  await newToken();
  clearInterval(addTimer);
  addTimer = setInterval(addPoll, 4000);
}
async function addPoll() {
  if ($("add-dlg").hidden) return clearInterval(addTimer);
  try { await loadDevices(); } catch (_e) { return; }
  const d = devicesCache.find((x) => !addKnown.has(x.id));
  if (!d) return addRejected();
  addKnown.add(d.id);
  const w = $("add-wait"); w.textContent = ""; w.className = "add-wait found";
  w.appendChild(el("b", __`Ohlásilo se: ${d.model || __("zařízení")} (${d.serial}) `));
  if (d.state === "pending") w.appendChild(actBtn(__("Adoptovat…"), () => { addClose(); openAdopt(d); }, "primary"));
  else w.appendChild(el("span", __("– adoptuje se automaticky"), "muted"));
}
// a rejected report (typically a device already under management): show the reason instead of an endless "Waiting…"
async function addRejected() {
  let r;
  try { r = await api("GET", `/tenants/${tenantId}/adoption-rejections?since=${encodeURIComponent(addSince)}`); } catch (_e) { return; }
  if (!r.length) return;
  const x = r[0], w = $("add-wait"); w.textContent = ""; w.className = "add-wait rej";
  const name = x.identity ? `${x.identity} (${x.serial})` : x.serial;
  w.appendChild(el("b", __`Ohlásilo se ${name}, ale controller ho odmítl: zařízení už je ve správě.`));
  w.appendChild(el("p", x.device_id
    ? __("Je v tomto zákazníkovi – znovu ho přidávat není potřeba. Když nekomunikuje, otevři ho a použij Zapomenout; pak příkaz vlož znovu.")
    : __("Je ve správě u jiného zákazníka. Nejdřív ho tam odeber ze správy."), "muted small"));
  if (x.device_id) w.appendChild(actBtn(__("Otevřít zařízení"), () => { addClose(); openDetail(x.device_id); }, "small"));
}
function addClose() { $("add-dlg").hidden = true; clearInterval(addTimer); }
$("add-close").addEventListener("click", addClose);
$("add-dev").addEventListener("click", openAdd);
$("add-auto").addEventListener("change", async (ev) => {
  const site = $("token-site").value, on = ev.target.checked;
  const hours = Number($("add-auto-h").value), serials = $("add-auto-ser").value;
  if (on && !(await ask(__("Zapnout automatickou adopci v této lokalitě? Každé zařízení, které se ohlásí platným příkazem nebo klíčem lokality, se schválí bez tvého potvrzení.") + "\n\n"
                        + __("Klíč lokality je ve výchozí konfiguraci každého připraveného zařízení – kdo ho získá, dostane své zařízení do správy (ve vzdáleném režimu i s tunelem na koncentrátor). Proto se adopce zapíná jen na zvolenou dobu a jde ji omezit na vyjmenovaná sériová čísla.")))) { ev.target.checked = false; return; }
  try {
    const r = await api("PUT", `/tenants/${tenantId}/sites/${site}/auto-adopt`, { enabled: on, hours, serials });
    const st = sites.find((x) => x.id === site);
    if (st) Object.assign(st, { auto_adopt: r.enabled, auto_adopt_until: r.until, auto_adopt_serials: r.serials });
    addAutoShow(st);
    msg(on ? __`Automatická adopce zapnuta do ${fmtTime(r.until)}` : __("Automatická adopce vypnuta"));
  } catch (e) { ev.target.checked = !on; msg(e.message, true); }
});

// unmanaged MikroTiks that managed devices see as neighbours → offer adding
// counts on the Devices tabs: pending approval (Add) and devices with an update (Updates)
function devTabCounts() {
  const mine = siteDevices();
  const nP = mine.filter((d) => d.state === "pending").length, nU = mine.filter((d) => d.update_available && d.state === "adopted").length;
  $("prep-n").hidden = !nP; $("prep-n").textContent = String(nP);
  $("devupd-n").hidden = !nU; $("devupd-n").textContent = String(nU);
}
// Add → "Found in the network": MNDP/LLDP neighbours that are not in the controller (from the site topology)
const FOUND_UBNT = /ubiquiti|unifi|airos|^u(ap|6|7|sw)|nanostation|litebeam|powerbeam|airmax|rocket/i;
async function addFoundCard(box) {
  const sid = siteId(); if (!sid) return;
  let t;
  try { t = await api("GET", `/tenants/${tenantId}/sites/${sid}/topology`); } catch (_e) { return; }
  if (sid !== siteId()) return;
  const isMt = (n) => /mikrotik/i.test(String(n.platform || "")), isUb = (n) => FOUND_UBNT.test(`${n.platform || ""} ${n.model || ""}`);
  const found = (t.nodes || []).filter((n) => !n.managed && (isMt(n) || isUb(n)));
  const sec = el("section", null, "so-block add-card");
  sec.appendChild(el("h3", __`Našlo se v síti (${found.length})`));
  if (!found.length) { sec.appendChild(el("p", __("Sousedé zařízení (MNDP/LLDP) neukazují žádný MikroTik ani Ubiquiti, který by ještě nebyl v controlleru."), "muted small")); box.appendChild(sec); return; }
  const tbl = el("table", null, "so-t"), hr = el("tr");
  for (const c of [__("Zařízení"), __("Platforma"), __("Adresa"), ""]) hr.appendChild(el("th", c));
  tbl.appendChild(hr);
  for (const n of found) {
    const tr = el("tr"), act = el("td");
    if (canOperate()) {
      if (isMt(n)) act.appendChild(actBtn(__("Přidat…"), openAdd, "small"));
      else act.appendChild(actBtn(__("Přidat jen pro čtení…"), () => extAddFound(n.address), "small secondary"));
    }
    tr.append(el("td", n.label), el("td", [n.model || n.platform, n.version].filter(Boolean).join(" · "), "muted"), el("td", n.address || "–"), act);
    tbl.appendChild(tr);
  }
  sec.append(tbl, el("p", __("Nic se nepřidá samo. MikroTik dostane příkaz pro terminál a pak čeká na schválení; Ubiquiti se přidá jen pro čtení s potvrzeným certifikátem."), "muted small"));
  box.appendChild(sec);
}
async function extAddFound(address) {
  openSub("devices", "ext");
  await loadExt();
  extForm(null);
  if (ext.form && address) { ext.form.address = String(address).split(",")[0]; extFormRender(); }
}

$("token-copy").addEventListener("click", () => {
  navigator.clipboard.writeText($("token-cmd").textContent).then(() => msg(__("Zkopírováno")));
});


// removal only in the controller – when the device does not carry out "Remove" (unreachable, stuck)
function forgetButton(d) {
  const b = el("button", d.state === "pending" ? __("Zahodit") : __("Zapomenout"), "small danger");
  b.title = __("Odebrat jen z controlleru, bez úklidu na zařízení");
  b.onclick = () => forgetDevice(d);
  return b;
}

// device actions for the right button on a row (the same as the buttons in the row)
function deviceMenu(d) {
  if (d.state === "pending") return [{ label: __("Zahodit"), danger: true, act: () => forgetDevice(d) }];
  const live = d.state !== "removed";
  return [
    { label: __("Otevřít detail"), key: "Enter", act: () => openDetail(d.id) },
    d.update_available && d.state === "adopted" ? { label: __`Aktualizovat → ${d.latest_version}`, act: () => upgradeDevice(d) } : null,
    { sep: true },
    { label: __("Přejmenovat…"), disabled: !canOperate() || d.state === "removed", act: () => renameDevice(d) },
    { label: __("Nastavit jako CAPsMAN lokality…"), disabled: !canManage() || !d.site_id,
      hint: d.managed ? "" : __("CAPsMAN může běžet jen na řízeném zařízení"), act: () => setCapsmanHost(d.id, d.site_id) },
    { label: d.note ? __("Upravit poznámku…") : __("Přidat poznámku…"), disabled: !canOperate(), act: () => editNote(d) },
    { sep: true },
    { label: __("Kopírovat sériové číslo"), copy: true, act: () => copyText(d.serial, __("Sériové číslo")) },
    d.tunnel_ip ? { label: isLocal() ? __("Kopírovat IP správy") : __("Kopírovat IP v tunelu"), copy: true, act: () => copyText(d.tunnel_ip, "IP") } : null,
    { sep: true },
    { label: __("Znovu zřídit správu…"), disabled: !live || !canManage(), hint: __("po obnově ze zálohy nebo po resetu"), act: () => reprovisionDevice(d) },
    { label: __("Restart"), disabled: !live, act: () => sendCommand(d, "reboot", __("Restart")) },
    { sep: true },
    { label: __("Odebrat"), danger: true, disabled: !live, act: () => sendCommand(d, "deprovision", __("Odebrat")) },
    live ? { label: __("Zapomenout"), danger: true, act: () => forgetDevice(d) } : null,
  ];
}

// management again after a restore from a backup or a reset: new service account + REST certificate (as at adoption)
async function reprovisionDevice(d) {
  const name = d.identity || d.serial;
  if (!(await ask(__`Znovu zřídit správu zařízení ${name}?\n\nPoužij po obnově ze zálohy nebo po resetu: certifikát správy a servisní účet v záloze nejsou. Zařízení zůstane v lokalitě i se záměrem, dostane nový servisní účet a certifikát jako při adopci. Čekající příkazy a nedokončené plány se zruší.`, __("Znovu zřídit správu")))) return;
  try { await api("POST", `/tenants/${tenantId}/devices/${d.id}/reprovision`, {}); msg(__`${name}: zřizuji správu – dokončí se při dalším check-inu`); loadDevices(); }
  catch (e) { msg(e.message, true); }
}

// restore script from a backup (backup.restore_script): admin password, steps, download
let rst = null;
function restorePw() {
  const a = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789", b = new Uint32Array(16);
  crypto.getRandomValues(b);
  return Array.from(b, (x) => a[x % a.length]).join("");
}
function openRestore(deviceId, backupId, name, takenAt) {
  rst = { deviceId, backupId };
  $("rst-what").textContent = __`${name} · záloha z ${new Date(takenAt).toLocaleString(LOCALE)}`;
  $("rst-pw").value = restorePw();
  $("rst-cmd").textContent = `/system reset-configuration no-defaults=yes skip-backup=yes run-after-reset=obnova-${backupId}.rsc`;
  $("rst-dlg").hidden = false;
}
$("rst-go").addEventListener("click", async () => {
  if (!rst) return;
  try {
    const r = await fetch(`/api/admin/tenants/${tenantId}/devices/${rst.deviceId}/backups/${rst.backupId}/restore-script`, {
      method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify({ admin_password: $("rst-pw").value }) });
    if (!r.ok) { const d = await r.json().catch(() => ({})); throw new Error(trServer(d.detail) || ("HTTP " + r.status)); }
    const a = el("a"); a.href = URL.createObjectURL(await r.blob()); a.download = `obnova-${rst.backupId}.rsc`; a.click();
  } catch (e) { msg(e.message, true); }
});
$("rst-close").addEventListener("click", () => { $("rst-dlg").hidden = true; });

// renaming in RouterOS (/system identity); in the controller the name changes after the device confirms
async function renameDevice(d, name) {
  if (name === undefined) {
    name = await askText(__`Nové jméno pro ${d.identity || d.serial} (pošle se do RouterOS):`, d.identity_pending || d.identity || "", __("Přejmenovat"), 63);
    if (name === null) return false;
  }
  try {
    const r = await api("POST", `/tenants/${tenantId}/devices/${d.id}/identity`, { name });
    if (r.unchanged) { msg(__("Jméno je stejné")); return true; }
    msg(__`Přejmenování na ${r.name} posláno` + ((r.aps || []).length ? __` – ${r.aps.length} AP dostane nové jméno CAPsMANu` : ""));
    loadDevices(); watchDevice(d.id, r.name);
    return true;
  } catch (e) { msg(e.message, true); return false; }
}

async function editNote(d) {
  const note = await askText(__`Poznámka k ${d.identity || d.serial} (umístění, kontakt…):`, d.note || "", __("Uložit"), 500);
  if (note === null) return;
  try { await api("PATCH", `/tenants/${tenantId}/devices/${d.id}`, { note }); msg(__("Poznámka uložena")); loadDevices(); }
  catch (e) { msg(e.message, true); }
}

async function forgetDevice(d) {
  const name = d.identity || d.serial;
  const text = d.state === "pending"
    ? __`Zahodit čekající zařízení ${name}? Lze ho kdykoli adoptovat znovu.`
    : __`Zapomenout zařízení ${name}?\n\nOdebere ho jen z controlleru – zařízení nic nedostane. Použij, když „Odebrat“ nejde, ` +
      __("protože zařízení neodpovídá. Klíče se zneplatní, fronta příkazů a plány se zruší, účet na koncentrátoru se vypne. ") +
      __("Zařízení pak jde znovu adoptovat (adopce stávající objekty mtc přepíše).");
  if (!(await ask(text, d.state === "pending" ? __("Zahodit") : __("Zapomenout")))) return;
  try { await api("POST", `/tenants/${tenantId}/devices/${d.id}/forget`, {}); msg(__`${name}: odebráno z controlleru`); loadDevices(); }
  catch (e) { msg(e.message, true); }
}

// one-step adoption: name, role, AP group – the controller does the rest (takeover, Wi-Fi) by itself
function approveControls(d) {
  const b = el("button", __("Adoptovat…"), "small primary"); b.type = "button";
  b.disabled = !canOperate();
  b.onclick = () => openAdopt(d);
  return b;
}

// default role by model: AP series (cAP, wAP, hAP…) → AP + switch, routers → monitor only
function suggestMode(d, hasNets) {
  const m = String(d.model || "");
  if (/^(cAP|wAP|hAP|Audience|Chateau|wsAP|mAP)/i.test(m)) return hasNets ? "ap" : "switch";
  if (/^(CCR|RB5009|RB4011|RB3011|RB1100|hEX|RB750|RB760|L009|RB2011UiAS-IN)/i.test(m)) return "monitor";
  return "switch";
}

let adoptDev = null;
async function openAdopt(d) {
  adoptDev = d;
  $("ad-sub").textContent = `${d.serial}${d.model ? " · " + d.model : ""}${d.ros_version ? " · " + d.ros_version : ""}`;
  $("ad-name").value = d.identity && d.identity !== "MikroTik" ? d.identity : ""; $("ad-name").placeholder = __("např. SW-sklad");
  const ss = $("ad-site"); ss.textContent = "";
  for (const st of sites) { const o = el("option", st.name); o.value = st.id; ss.appendChild(o); }
  ss.value = d.site_id || siteId() || (sites[0] || {}).id || "";
  $("ad-site-f").hidden = sites.length < 2 || !!d.site_id;
  await adoptSiteChanged(true);
  $("adopt-dlg").hidden = false;
  try { $("ad-name").focus(); } catch (_e) { /* focus is not essential */ }
}
async function adoptSiteChanged(suggest) {
  let it = null;
  try { it = await api("GET", `/tenants/${tenantId}/sites/${$("ad-site").value}/intent`); } catch (_e) { it = null; }
  const nets = !!(it && it.intent && it.intent.networks.length);
  const groups = (it && it.intent && (it.intent.wifi || {}).groups) || [];
  const g = $("ad-group"); g.textContent = "";
  const o0 = el("option", __("bez skupiny (všechna SSID)")); o0.value = ""; g.appendChild(o0);
  for (const x of groups) { const o = el("option", x.name); o.value = x.id; g.appendChild(o); }
  adoptState.groups = groups.length; adoptState.nets = nets;
  if (suggest) { const m = suggestMode(adoptDev, nets); for (const k of ["switch", "ap", "monitor"]) $("ad-m-" + k).checked = k === m; }
  adoptModeChanged();
}
const adoptState = { groups: 0, nets: false };
function adoptMode() { return ["switch", "ap", "monitor"].find((k) => $("ad-m-" + k).checked) || "switch"; }
function adoptModeChanged() {
  const m = adoptMode();
  $("ad-group-f").hidden = m !== "ap" || !adoptState.groups;
  $("ad-note").textContent = m === "monitor" ? __("Konfigurace zařízení se nezmění.")
    : !adoptState.nets ? __("Lokalita zatím nemá sítě – převzetí počká, až je založíš (Nastavení lokality → Sítě).")
    : __("Po schválení: správa, inventura") + (m === "ap" ? __(", ovladač Wi-Fi") : "") + __(" a převzetí do řízení podle sítí lokality. ") +
      __("Tovární a jednoduchou konfiguraci controller přepíše sám (záloha a návrat při výpadku); vlastní konfiguraci (firewall, víc bridgů) nejdřív ukáže a zeptá se.");
}
for (const k of ["switch", "ap", "monitor"]) $("ad-m-" + k).addEventListener("change", adoptModeChanged);
$("ad-site").addEventListener("change", () => adoptSiteChanged(false));
function adoptClose() { $("adopt-dlg").hidden = true; adoptDev = null; }
$("ad-close").addEventListener("click", adoptClose);
$("ad-cancel").addEventListener("click", adoptClose);
$("ad-ok").addEventListener("click", async () => {
  const d = adoptDev; if (!d) return;
  const mode = adoptMode();
  const body = { site_id: $("ad-site").value, mode, identity: $("ad-name").value.trim() || null,
                 ap_group: mode === "ap" && $("ad-group").value ? $("ad-group").value : null };
  try {
    const r = await api("POST", `/tenants/${tenantId}/devices/${d.id}/approve`, body);
    if (r.concentrator_errors.length) msg(__("Schváleno, ale koncentrátor: ") + r.concentrator_errors.join("; "), true);
    else msg(mode === "monitor" ? __("Schváleno – zařízení se bude jen sledovat") : __("Schváleno – controller zařízení nastaví sám, průběh je u zařízení"));
    adoptClose(); loadDevices();
  } catch (e) { msg(e.message, true); }
});

// progress of one-step adoption (device row, panel)
const FLOW_STEP = { provision: __("zakládám správu"), inventory: __("inventura"), wifi_pkg: __("ovladač Wi-Fi"), takeover: __("převzetí"),
  takeover_wait: __("převzetí"), wifi: __("Wi-Fi"), needs_confirm: __("čeká na rozhodnutí"), failed: __("nepovedlo se"), done: __("hotovo") };
function flowActive(d) { return d.adopt_flow && d.adopt_flow.step !== "done"; }
function flowChip(d) {
  const f = d.adopt_flow;
  const cls = f.step === "failed" ? "bad" : f.step === "needs_confirm" ? "warn" : "run";
  const c = el("span", (f.step === "failed" || f.step === "needs_confirm" ? "⚠ " : "⟳ ") + (FLOW_STEP[f.step] || f.step), "flow-chip " + cls);
  c.title = f.msg || "";
  return c;
}
async function adoptDecide(d, action) {
  const t = { overwrite: __`Přepsat konfiguraci ${d.identity || d.serial} načisto? Před resetem se udělá záloha; když se zařízení neozve, samo se z ní vrátí.`,
              monitor: __`Ponechat ${d.identity || d.serial} jen ke sledování? Konfigurace se nezmění.`, retry: __("Zkusit adopci znovu od inventury?") }[action];
  if (!(await ask(t))) return;
  try { await api("POST", `/tenants/${tenantId}/devices/${d.id}/adopt`, { action }); msg(__("Uloženo")); loadDevices(); if (detailId === d.id) openDetail(d.id); }
  catch (e) { msg(e.message, true); }
}
async function startManage(d, target) {
  if (!(await ask(__`Převzít ${d.identity || d.serial} do řízení jako ${target === "ap" ? "AP + switch" : "switch"}? ` +
                  __("Porty a VLAN pak nastavuje controller podle sítí lokality. Vlastní konfiguraci (firewall, víc bridgů) ") +
                  __("nejdřív ukáže a zeptá se; jinak převezme sám se zálohou a návratem při výpadku.")))) return;
  try { await api("POST", `/tenants/${tenantId}/devices/${d.id}/adopt`, { action: "manage", target }); msg(__("Převzetí běží – průběh je u zařízení")); await loadDevices(); openDetail(d.id); }
  catch (e) { msg(e.message, true); }
}
function flowBanner(d) {
  const f = d.adopt_flow;
  const b = el("div", null, "banner " + (f.step === "failed" ? "warn" : f.step === "needs_confirm" ? "warn" : "info"));
  b.appendChild(el("b", __`Adopce: ${FLOW_STEP[f.step] || f.step}. `));
  b.appendChild(document.createTextNode(f.msg || ""));
  if (f.step === "needs_confirm" && f.removed && f.removed.length) b.appendChild(el("div", __("Smaže se: ") + f.removed.slice(0, 8).join(" · "), "muted small"));
  if (f.step === "needs_confirm" && f.as_is && f.as_is.length)
    b.appendChild(el("div", __`Porty ${f.as_is.join(", ")} dnes nesou něco jiného – před přepsáním je můžeš převzít do záměru (Řízení zařízení).`, "muted small"));
  const acts = el("div", null, "intent-acts");
  if (f.step === "needs_confirm") acts.append(actBtn(__("Přepsat načisto"), () => adoptDecide(d, "overwrite"), "primary"), actBtn(__("Ponechat ke sledování"), () => adoptDecide(d, "monitor")));
  if (f.step === "failed") acts.append(actBtn(__("Zkusit znovu"), () => adoptDecide(d, "retry"), ""), actBtn(__("Ponechat ke sledování"), () => adoptDecide(d, "monitor")));
  if (acts.children.length) b.appendChild(acts);
  return b;
}

async function sendCommand(d, kind, label, extra) {
  if (!(await ask(`${label}: ${d.serial}?`))) return;
  try {
    await api("POST", `/tenants/${tenantId}/devices/${d.id}/commands`, Object.assign({ kind }, extra || {}));
    msg(__`${label}: posílám na zařízení`);
    watchDevice(d.id, d.identity || d.serial);
  } catch (e) { msg(e.message, true); }
}

async function upgradeDevice(d) {
  const warn = (d.warnings || []).filter((x) => x.severity !== "info").map((x) => "• " + x.text);
  const text = __`Aktualizovat RouterOS na ${d.serial} z ${d.ros_version} na ${d.latest_version}?\n` +
    __("Zařízení si verzi stáhne a restartuje se (výpadek ~2–5 min). Předtím se doporučuje záloha.") +
    (warn.length ? __("\n\nZnámé problémy současné verze:\n") + warn.join("\n") : "");
  if (!(await ask(text))) return;
  api("POST", `/tenants/${tenantId}/devices/${d.id}/commands`, { kind: "upgrade", version: d.latest_version })
    .then(() => msg(__`Aktualizace ${d.serial} na ${d.latest_version} naplánována – provede se při dalším check-inu`))
    .catch((e) => msg(e.message, true));
}

async function loadAudit() {
  const list = await api("GET", `/tenants/${tenantId}/audit`);
  const tb = $("audit");
  tb.textContent = "";
  for (const a of list.slice(0, 50)) {
    const tr = el("tr");
    tr.append(el("td", new Date(a.at).toLocaleString(LOCALE)), el("td", a.user || "–"),
              el("td", a.action), el("td", a.target || ""), el("td", a.ip || ""));
    tb.appendChild(tr);
  }
}

$("refresh").addEventListener("click", () => loadTenant());

// --- site: NTP policy, plans, topology ------------------------------------------

let devicesCache = [];

function siteId() { return $("site-sel").value; }

async function loadSitePanel() {
  const sel = $("site-sel");
  const prev = sel.value;
  sel.textContent = "";
  for (const s of sites) { const o = el("option", s.name); o.value = s.id; sel.appendChild(o); }
  // default site: the one with the most devices (not the first alphabetically)
  const busiest = sites.reduce((a, s) => (!a || (s.devices || 0) > (a.devices || 0) ? s : a), null);
  sel.value = prev && sites.some((s) => s.id === prev) ? prev : (busiest ? busiest.id : "");
  $("ntp-result").textContent = "";
  if (!sites.length) return;
  // an open site section is reloaded (another site's data must not stay visible)
  renderOverview(); renderDevices();
  if (SITE_VIEWS.includes(prefs.view)) { const t = subOf(prefs.view); if (t) { activateSub(prefs.view, t[0]); t[3](); } }
}

// site NTP policy (Settings → System and deployment)
async function loadNtpPolicy() {
  const prim = $("ntp-primary");
  prim.textContent = "";
  const siteDevs = devicesCache.filter((x) => x.site_id === siteId() && x.state !== "pending");
  for (const d of siteDevs) {
    const o = el("option", `${d.identity || d.serial} (${d.model || "?"})`); o.value = d.id; prim.appendChild(o);
  }
  prim.value = siteDevs[0] ? siteDevs[0].id : "";
  const pol = (await api("GET", `/tenants/${tenantId}/sites/${siteId()}/policy/ntp`)).policy;
  const f = $("ntp-form");
  if (pol) {
    prim.value = pol.primary_device_id;
    f.upstream.value = pol.upstream.join(", ");
    f.timezone.value = pol.timezone;
  } else { f.upstream.value = ""; f.timezone.value = ""; }
}

$("site-sel").addEventListener("change", () => loadSitePanel());

$("ntp-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  const upstream = f.upstream.value.split(",").map((x) => x.trim()).filter(Boolean);
  try {
    await api("POST", `/tenants/${tenantId}/sites/${siteId()}/policy/ntp`, {
      primary_device_id: f.primary_device_id.value, upstream: upstream.length ? upstream : undefined,
      timezone: f.timezone.value.trim() || undefined });
    msg(__("NTP politika uložena"));
  } catch (e) { msg(e.message, true); }
});

$("ntp-plan").addEventListener("click", async () => {
  try {
    const res = await api("POST", `/tenants/${tenantId}/sites/${siteId()}/plans/ntp`);
    const out = $("ntp-result");
    out.textContent = "";
    const ul = el("ul");
    for (const r of res) {
      const what = r.result === "plan" ? r.summary : r.result === "ok" ? __("beze změn") : __`přeskočeno – ${r.reason}`;
      ul.appendChild(el("li", `${r.identity || r.serial}: ${what}`));
    }
    out.appendChild(ul);
    await approveAll(res.filter((r) => r.plan_id));
  } catch (e) { msg(e.message, true); }
});

// --- dangerous changes: red steps in the preview, confirmed by a person (never deployed by themselves) -------
const dng = { items: [] };
function dngClose() { $("dng-dlg").hidden = true; }
// the steps of a plan: the dangerous ones in red with the reason, the others plain
function dangerList(changes, danger) {
  const why = new Map((danger || []).map((d) => [d.change, d.why]));
  const ul = el("ul", null, "dng-list");
  for (const c of changes || []) {
    const li = el("li", null, why.has(c) ? "dng-red" : "");
    if (why.has(c)) {
      const t = el("div", null, "dng-t");
      t.append(el("b", trServer(c)), el("span", trServer(why.get(c)).replace(/^./, (m) => m.toUpperCase()) + "."));
      li.append(el("i", "!", "dng-ico"), t, el("span", __("nebezpečná"), "dng-tag"));
    } else li.appendChild(el("span", trServer(c)));
    ul.appendChild(li);
  }
  return ul;
}
function dangerRules() {
  const d = el("details", null, "dng-rules");
  d.appendChild(el("summary", __("Co je nebezpečná změna?")));
  d.appendChild(el("p", __("Změna, která může odříznout síťové zařízení nebo všechno za ním. V náhledu je červená a controller ji nikdy nenasadí sám – ani při uložení, ani automatickým sladěním, ani hromadně."), "muted small"));
  for (const [h, rows] of [
    [__("Switch a access point"), [__("cokoli na uplinku: nativní síť, odebrání sítě, vypnutí portu"), __("síť správy: bridge, VLAN správy, adresa správy"),
      __("port, za kterým je switch nebo AP: změna nativní sítě, odebrání sítě, vypnutí"), __("LACP: vytvoření, zrušení, změna členů"), __("odebrání sítě, ve které jsou právě klienti")]],
    [__("Brána"), [__("adresa sítě nebo zrušení sítě a jejího DHCP serveru"), __("odkud jde brána spravovat"), __("zrušení VPN serveru i s klienty")]],
    [__("Nikdy červené"), [__("přidání sítě na port nebo trunk"), __("port koncového zařízení: síť, profil, PoE, popis"), __("DHCP rozsah a rezervace, DNS záznamy, Wi-Fi sítě")]],
  ]) {
    d.appendChild(el("b", h));
    const ul = el("ul"); for (const r of rows) ul.appendChild(el("li", r)); d.appendChild(ul);
  }
  d.appendChild(el("p", __("Jeden nebezpečný krok podrží celou změnu zařízení. Bezpečné kroky se od ní neoddělují, aby zařízení nezůstalo v půli cesty."), "muted small"));
  return d;
}
// items: [{device_id, device, plan_id, changes, danger, mng_port}]
function openDanger(items) {
  dng.items = items;
  const one = items.length === 1, box = $("dng-body"); box.textContent = "";
  $("dng-title").textContent = one ? __`Změna na ${items[0].device} se nenasadila sama` : __`Změny na ${items.length} zařízeních se nenasadily samy`;
  box.appendChild(el("p", __("Některé kroky můžou odříznout síťové zařízení nebo všechno za ním. Takové kroky controller nikdy nenasadí bez tvého potvrzení."), "muted"));
  for (const it of items) {
    box.appendChild(el("h4", __`${it.device} – kroků: ${(it.changes || []).length}, nebezpečných: ${it.danger.length}`));
    box.appendChild(dangerList(it.changes, it.danger));
  }
  const safe = el("div", null, "dng-safe"), ul = el("ul");
  safe.appendChild(el("b", __("Pojistky")));
  ul.appendChild(el("li", __("Po nasazení controller 5 minut hlídá spojení se zařízením. Když ho ztratí, zařízení se samo vrátí.")));
  ul.appendChild(el("li", __("Pojistka hlídá i zařízení za ním: když se po změně přestanou hlásit, změnu nepotvrdí a ta se vrátí.")));
  ul.appendChild(el("li", __("Provoz klientů pojistka nevidí. Ten po nasazení zkontroluj sám.")));
  for (const it of items) ul.appendChild(el("li", it.mng_port ? __`MNG port ${it.mng_port} na ${it.device} se nemění. V nouzi: notebook, WinBox, Neighbors.`
    : __`${it.device} nemá MNG port (Nouzový přístup) – v nouzi se na něj dostaneš jen z portu v síti správy.`));
  safe.appendChild(ul); box.append(safe, dangerRules());
  $("dng-ok").checked = false; $("dng-go").disabled = true;
  $("dng-go").textContent = one ? __`Nasadit na ${items[0].device}` : __`Nasadit na ${items.length} zařízení`;
  $("dng-dlg").hidden = false;
}
$("dng-ok").addEventListener("change", () => { $("dng-go").disabled = !$("dng-ok").checked; });
$("dng-x").addEventListener("click", dngClose);
$("dng-later").addEventListener("click", () => { dngClose(); msg(__("Změna čeká na schválení v Aktivita → Změny")); });
$("dng-plans").addEventListener("click", () => { dngClose(); openSub("activity", "plans"); });
$("dng-go").addEventListener("click", async () => {
  if (!$("dng-ok").checked) return;
  $("dng-go").disabled = true;
  const devices = [];
  for (const it of dng.items) {
    const d = { device_id: it.device_id, device: it.device, plan_id: it.plan_id };
    try { await api("POST", `/tenants/${tenantId}/plans/${it.plan_id}/approve`, { danger_ok: true }); d.result = "applying"; }
    catch (e) { d.result = "blocked"; d.reason = e.message; }
    devices.push(d);
  }
  dngClose();
  showApply({ devices });
});

// plans created by the "Deploy" button: an admin approves them right away (with automatic revert), a technician leaves them for approval
async function approveAll(items) {
  if (!items.length) return 0;
  if (!canManage()) { msg(__`${items.length} ${items.length === 1 ? __("změna čeká") : __("změn čeká")} na schválení správcem (Aktivita → Změny)`); loadPlans(); return items.length; }
  const devices = [];
  for (const x of items) {
    const it = { device_id: x.device_id || x.id || String(x.plan_id), device: x.device || x.identity || x.serial, plan_id: x.plan_id };
    if (x.danger && x.danger.length) Object.assign(it, { result: "draft", danger: x.danger, changes: x.changes, mng_port: x.mng_port });
    else {
      try { await api("POST", `/tenants/${tenantId}/plans/${x.plan_id}/approve`, {}); it.result = "applying"; }
      catch (e) { it.result = "draft"; it.reason = e.message; }
    }
    devices.push(it);
  }
  showApply({ devices });
  return items.length;
}

const PLAN_MODULE = { ntp: "NTP", ports: "port", dhcp: "DHCP", takeover: __("převzetí do řízení"), switch: __("sladění se záměrem"), dhcp_snooping: "DHCP snooping",
  capsman: __("Wi-Fi (CAPsMAN)") };

async function loadPlans() {
  const list = await api("GET", `/tenants/${tenantId}/plans?status=draft`);
  const box = $("plans");
  box.textContent = "";
  plansOpen = list.length; activityBadge();
  if (!list.length) { box.appendChild(el("p", __("Žádné plány nečekají na schválení."), "muted")); return; }
  for (const p of list) {
    const div = el("div", null, "plan");
    div.appendChild(el("strong", `${p.identity || p.serial} (${p.site || "–"}) – ${(PLAN_MODULE[p.module] || p.module).toUpperCase()}`));
    const red = (p.changes && Array.isArray(p.changes.danger) && p.changes.danger) || [];
    if (red.length) {
      div.className = "plan plan-red";
      div.append(" ", el("span", __("nebezpečná · čeká na potvrzení"), "dng-tag"));
      div.appendChild(dangerList(p.changes.changes, red));
    } else div.appendChild(el("div", p.summary));
    div.appendChild(el("pre", p.script));
    const chk = cmdcheckBox(p.cmd_check);
    div.appendChild(chk);
    const ck = el("button", __("Zkontrolovat příkazy"), "small secondary");
    ck.onclick = async () => {
      try { const r = await api("POST", `/tenants/${tenantId}/plans/${p.id}/check`); chk.replaceWith(cmdcheckBox(r)); }
      catch (e) { msg(e.message, true); }
    };
    const ok = el("button", __("Schválit a aplikovat"), "small");
    ok.onclick = async () => {
      if (red.length) return openDanger([{ device_id: p.device_id, device: p.identity || p.serial, plan_id: p.id, changes: p.changes.changes, danger: red, mng_port: p.mng_port }]);
      if (!(await ask(__("Aplikovat plán na zařízení? Controller ho pošle hned (když zařízení přes tunel neodpoví, nejpozději při dalším check-inu do minuty).")))) return;
      try { await api("POST", `/tenants/${tenantId}/plans/${p.id}/approve`); msg(__("Plán schválen – posílám na zařízení")); loadPlans(); watchDevice(p.device_id, p.identity || p.serial); }
      catch (e) { msg(e.message, true); }
    };
    const no = el("button", __("Zahodit"), "small secondary");
    no.onclick = async () => { try { await api("POST", `/tenants/${tenantId}/plans/${p.id}/discard`); loadPlans(); } catch (e) { msg(e.message, true); } };
    div.append(ok, " ", ck, " ", no);
    withCtx(div, __`Plán #${p.id} · ${p.identity || p.serial}`, () => [
      { label: __("Schválit a aplikovat"), act: () => ok.onclick() },
      { label: __("Zahodit"), danger: true, act: () => no.onclick() },
      { sep: true },
      { label: __("Otevřít zařízení"), act: () => openDetail(p.device_id) },
      { label: __("Kopírovat skript"), act: () => copyText(p.script, __("Skript")) },
    ]);
    box.appendChild(div);
  }
}
$("plans-refresh").addEventListener("click", () => loadPlans());

const SVG = "http://www.w3.org/2000/svg";
function svgEl(tag, attrs, text) {
  const e = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  if (text !== undefined) e.textContent = text;
  return e;
}

async function loadTopology() {
  try {
    const t = await api("GET", `/tenants/${tenantId}/sites/${siteId()}/topology`);
    await loadWlMap();
    // a link the neighbours (LLDP/MNDP) did not report is added to the topology from the measured wireless links
    const have = new Set(t.edges.map((e) => [e.a, e.b].sort().join("|"))), ids = new Set(t.nodes.map((n) => n.id));
    for (const [k, l] of Object.entries(infraWl)) if (!have.has(k) && ids.has(l.a.device_id) && ids.has(l.b.device_id))
      t.edges.push({ a: l.a.device_id, b: l.b.device_id, ports: { [l.a.device_id]: l.a.iface, [l.b.device_id]: l.b.iface } });
    drawTopology(t);
  } catch (e) { msg(e.message, true); }
}

// Topology as a tree from left to right: every device has its own row, the label is inside the box
// and link ports are above the horizontal segment at the child – nothing overlaps even with dozens of neighbours.
const TOPO = { boxW: 190, boxH: 26, colW: 380, rowH: 36, pad: 16 };

function drawTopology(t) {
  const svg = $("topo");
  svg.textContent = "";
  if (!t.nodes.length) { svg.appendChild(svgEl("text", { x: 20, y: 30 }, __("Zatím žádná data o sousedech."))); return; }
  const byId = Object.fromEntries(t.nodes.map((n) => [n.id, n]));
  const adj = {};
  for (const n of t.nodes) adj[n.id] = [];
  // the skeleton is built only from confirmed links; "pending" (a possible new connection) is only drawn in addition
  for (const e of t.edges) { if (e.pending || !adj[e.a] || !adj[e.b]) continue; adj[e.a].push([e.b, e]); adj[e.b].push([e.a, e]); }
  const nat = (a, b) => String(a.label).localeCompare(String(b.label), LOCALE, { numeric: true });
  // skeleton: BFS from the managed device with the most links; unconnected parts as further trees below
  const parent = {}, kids = {}, via = {}, seen = new Set(), roots = [];
  // the root is determined by the server (gateway / tree root) – "the node with the most links" changed with every thinner inventory
  const starts = [...t.nodes].sort((x, y) => (y.id === t.root ? 1 : 0) - (x.id === t.root ? 1 : 0) || (y.managed ? 1 : 0) - (x.managed ? 1 : 0) || adj[y.id].length - adj[x.id].length || nat(x, y));
  for (const r of starts) {
    if (seen.has(r.id)) continue;
    roots.push(r.id); seen.add(r.id);
    const queue = [r.id];
    while (queue.length) {
      const cur = queue.shift();
      kids[cur] = [];
      const next = adj[cur].filter(([nb]) => !seen.has(nb)).sort((x, y) =>
        (byId[y[0]].managed ? 1 : 0) - (byId[x[0]].managed ? 1 : 0) || nat(byId[x[0]], byId[y[0]]));
      for (const [nb, e] of next) {
        if (seen.has(nb)) continue;
        seen.add(nb); parent[nb] = cur; via[nb] = e; kids[cur].push(nb); queue.push(nb);
      }
    }
  }
  // layout: leaf = the next free row, parent in the middle of its children
  const pos = {};
  let row = 0, depthMax = 0;
  const place = (id, depth) => {
    depthMax = Math.max(depthMax, depth);
    if (!kids[id].length) { pos[id] = { d: depth, r: row++ }; return; }
    for (const k of kids[id]) place(k, depth + 1);
    pos[id] = { d: depth, r: (pos[kids[id][0]].r + pos[kids[id][kids[id].length - 1]].r) / 2 };
  };
  for (const r of roots) { place(r, 0); row += 0.5; }
  const X = (id) => TOPO.pad + pos[id].d * TOPO.colW, Y = (id) => TOPO.pad + pos[id].r * TOPO.rowH + TOPO.boxH / 2;
  const W = TOPO.pad * 2 + depthMax * TOPO.colW + TOPO.boxW, H = TOPO.pad * 2 + Math.max(1, row - 0.5) * TOPO.rowH;
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  svg.setAttribute("width", W); svg.setAttribute("height", H);
  const short = (v, n) => (String(v).length > n ? String(v).slice(0, n - 1) + "…" : String(v));
  // skeleton links: from the parent's right edge along a shared vertical to the child's left edge
  for (const id of Object.keys(parent)) {
    const p = parent[id], e = via[id];
    const x1 = X(p) + TOPO.boxW, y1 = Y(p), x2 = X(id), y2 = Y(id), bus = x1 + 22;
    svg.appendChild(svgEl("path", { d: `M${x1} ${y1}H${bus}V${y2}H${x2}`, class: "link" }));
    // an outage only on the segment to the child – the shared vertical belongs to the others too
    if (byId[id].state === "offline" || byId[p].state === "offline") svg.appendChild(svgEl("path", { d: `M${bus} ${y2}H${x2}`, class: "link down" }));
    const xl = byId[p].xt && byId[p].xt.type === "link" ? byId[p].xt : null;
    if (xl) {
      // behind a foreign link node there is air: dotted in the state colour
      const st = xl.bad ? "degraded" : "ok";
      svg.appendChild(svgEl("path", { d: `M${bus} ${y2}H${x2}`, class: "link wless s-" + st }));
      svg.appendChild(svgEl("text", { x: bus + 12, y: y2 + 15, class: "wl-mark s-" + st }, "≋"));
    }
    const wlk = wlOf(p, id);
    if (wlk) {
      // wireless link: the segment to the child dotted in the state colour, the ≋ mark, a click opens the link card
      svg.appendChild(svgEl("path", { d: `M${bus} ${y2}H${x2}`, class: "link wless s-" + wlk.state }));
      svg.appendChild(svgEl("text", { x: bus + 12, y: y2 + 15, class: "wl-mark s-" + wlk.state }, wlForeign(wlk) ? "⇄" : "≋"));
      const hit = svgEl("path", { d: `M${bus} ${y2}H${x2}`, class: "link hit" });
      hit.appendChild(svgEl("title", {}, wlTitle(wlk)));
      hit.addEventListener("click", () => openLink(wlk.id));
      svg.appendChild(hit);
    }
    const pp = e.ports[p], pc = e.ports[id];
    const label = [pp, pc].filter(Boolean).map((v) => short(v, 16)).join(" → ");
    if (label) {
      const tx = svgEl("text", { x: x2 - 8, y: y2 - 5, class: "port", "text-anchor": "end" }, label);
      tx.appendChild(svgEl("title", {}, `${byId[p].label} ${pp || "?"} → ${byId[id].label} ${pc || "?"}`));
      svg.appendChild(tx);
    }
  }
  // other links (loops, backup lines): dashed as an arc
  for (const e of t.edges) {
    if (via[e.a] === e || via[e.b] === e || !pos[e.a] || !pos[e.b]) continue;
    const xa = X(e.a) + TOPO.boxW, ya = Y(e.a), xb = X(e.b) + TOPO.boxW, yb = Y(e.b), out = Math.max(xa, xb) + 40;
    const wx = wlOf(e.a, e.b);
    const ln = svgEl("path", { d: `M${xa} ${ya}C${out} ${ya} ${out} ${yb} ${xb} ${yb}`, class: wx ? "link wless s-" + wx.state : e.pending ? "link extra pending" : "link extra" });
    ln.appendChild(svgEl("title", {}, wx ? wlTitle(wx) : e.pending
      ? __`možné nové zapojení: ${byId[e.b].label} ${e.ports[e.b] || ""} → ${byId[e.a].label} ${e.ports[e.a] || ""} – potvrdí se, až vyjde znovu`
      : __`další spoj: ${byId[e.a].label} ${e.ports[e.a] || ""} ↔ ${byId[e.b].label} ${e.ports[e.b] || ""}`));
    if (wx) { ln.addEventListener("click", () => openLink(wx.id)); ln.setAttribute("class", "link wless clickable s-" + wx.state); }
    svg.appendChild(ln);
  }
  for (const n of t.nodes) {
    const x = X(n.id), y = Y(n.id) - TOPO.boxH / 2;
    const cls = n.xt ? "ext xt clickable" + (n.xt.bad ? " bad" : "") : !n.managed ? "ext" : n.state === "offline" ? "offline" : "managed";
    const g = svgEl("g", { class: "node " + cls });
    g.appendChild(svgEl("rect", { x, y, width: TOPO.boxW, height: TOPO.boxH, rx: 7 }));
    g.appendChild(svgEl("circle", { cx: x + 12, cy: y + TOPO.boxH / 2, r: 4 }));
    g.appendChild(svgEl("text", { x: x + 23, y: y + TOPO.boxH / 2 + 4 }, short(n.xt ? extIcon(n.xt) + n.label : n.label, 24)));
    g.appendChild(svgEl("title", {}, n.xt ? extMapTitle(n.xt) : [n.label, n.model, n.address, n.managed ? (n.state === "offline" ? "offline" : "online") : __("nespravované")]
      .filter(Boolean).join(" – ")));
    if (n.xt) g.addEventListener("click", () => extMapOpen(n.xt));
    if (n.managed) g.addEventListener("click", () => openDetail(n.id));
    svg.appendChild(g);
  }
}

const SEV_LABEL = { critical: __("kritické"), warning: __("varování"), info: "info" };

// alert kinds in human words (group header, mute menu)
const ALERT_KIND = {
  offline: __("Zařízení offline"), tunnel_down: __("Tunel nespojen"), rest_unreachable: __("REST nedostupné"), rest_pin_mismatch: __("Nesouhlasí certifikát REST"),
  wifi_package: __("Wi-Fi ovladač"), package_version: __("Verze balíčků"), cpu_high: __("Vytížení CPU"), memory_high: __("Obsazená paměť"),
  backup_stale: __("Stará záloha"), ros_issue: __("Známá chyba RouterOS"), port_flapping: __("Kmitající port"), port_errors: __("Chyby na portu"),
  port_half_duplex: __("Poloviční duplex"), port_util_high: __("Vytížený port"), vlan_conflict: __("Rozpor v nastavení VLAN"), group_client_offline: __("Klient ze skupiny se neozývá"), flow_scan: __("Provoz: skenování sítě"), flow_brute: __("Provoz: hádání hesla"), flow_group: __("Provoz: porušené pravidlo skupiny"), flow_volume: __("Provoz: nezvyklý objem"), port_loop: __("Smyčka na portu"), cert_changed: __("Změna certifikátu"), config_drift: __("Změna konfigurace mimo controller"),
  change_rolled_back: __("Změna vrácena"), change_unconfirmed: __("Nepotvrzená změna"), change_not_applied: __("Změna se neprojevila"), dhcp_pool_full: __("Plný DHCP rozsah"), security_exposed: __("Bezpečnostní nález"),
  ext_down: __("Cizí zařízení neodpovídá"), ext_link_down: __("Cizí spoj je dole"), ext_signal: __("Signál pod očekávaným"), ext_channel: __("Spoje na stejném kanálu"),
  ext_firmware: __("Různý firmware na spoji"), ext_memory: __("Málo paměti v cizím zařízení"), ext_value: __("Hodnota mimo meze"),
  stp_protocol: __("Různý protokol STP"), mstp_region: __("MSTP: různé jméno regionu"), mstp_revision: __("MSTP: různá revize regionu"), stp_cost_mode: __("STP: různé počítání ceny portu"), stp_flapping: __("STP: topologie se pořád mění"),
  ntp_unsynced: __("Čas není synchronizován"), rogue_dhcp: __("Cizí DHCP server"), rogue_ap: __("Cizí AP"), upgrade_failed: __("Aktualizace selhala"), anomaly: __("Neobvyklé hodnoty"),
};
const alertKind = (k) => ALERT_KIND[k] || String(k).replace(/_/g, " ");
const MUTE_LEN = [[1, __("1 hodinu")], [24, __("1 den")], [168, __("1 týden")], [720, __("30 dní")]];
const alertsUi = { open: new Set(), muted: false };
const alertMuted = (a) => !!a.muted_until && new Date(a.muted_until).getTime() > Date.now();

// --- incidents: outages merged by topology (cause + consequences) -------------------------
let incidentsCache = [];
const incUi = { single: false, done: false };
const INC_CAUSE = { link_down: __("spoj je dole"), no_response: __("zařízení neodpovídá"), gateway: __("brána nebo internet"), unknown: __("příčina se upřesňuje") };
const incOpen = () => incidentsCache.filter((i) => !i.resolved_at);
// alerts visible in an open incident are not repeated in the table below it
const incHides = (a) => !incUi.single && !!a.incident_id && incOpen().some((i) => i.id === a.incident_id);
function incDur(i) {
  const m = Math.max(1, Math.round((new Date(i.resolved_at || Date.now()) - new Date(i.opened_at)) / 60000));
  return m < 120 ? __`${m} min` : __`${Math.floor(m / 60)} h ${m % 60} min`;
}
// tree of affected devices: above the cause its parent with the port, below it the consequences indented by connection
function incTree(i) {
  const box = el("div", null, "inc-tree"), d = i.detail || {}, mem = d.members || [], ids = new Set(mem.map((m) => m.id));
  const back = new Set(i.members.filter((m) => m.resolved_at).map((m) => m.device_id));
  const depth = (m) => { let n = 0, cur = m; const seen = new Set(); while (cur && ids.has(cur.parent) && !seen.has(cur.id)) { seen.add(cur.id); cur = mem.find((x) => x.id === cur.parent); n++; } return n; };
  const line = (label, tag, cls, level) => {
    const r = el("div", null, "inc-node " + cls); r.style.paddingLeft = (level * 22) + "px";
    r.append(el("span", null, "inc-dot"), el("b", label)); if (tag) r.appendChild(el("span", tag, "inc-tag")); box.appendChild(r);
  };
  if (d.parent) line(d.parent.label || "?", d.parent.port ? __`dostupné · port ${d.parent.port}` : __("dostupné"), "ok", 0);
  // order by tree: every device right below its parent
  const walk = (parent, level) => { for (const m of mem.filter((x) => x.parent === parent && x.role !== "root")) { line(m.label || "?", back.has(m.id) ? __("už běží") : __("následek"), back.has(m.id) ? "ok" : "effect", level); walk(m.id, level + 1); } };
  const root = mem.find((m) => m.role === "root");
  if (root) { line(root.label || "?", back.has(root.id) ? __("už běží") : __("příčina"), back.has(root.id) ? "ok" : "root", d.parent ? 1 : 0); walk(root.id, d.parent ? 2 : 1); }
  for (const m of mem.filter((x) => x.role !== "root" && !ids.has(x.parent))) line(m.label || "?", __("následek"), "effect", depth(m) + 1);
  return box;
}
function incCard(i) {
  const done = !!i.resolved_at, card = el("section", null, "inc-card" + (done ? " done" : "") + (i.acknowledged_at ? " ack" : ""));
  const head = el("div", null, "inc-head");
  head.append(el("b", `${i.site}: ${i.title}`, "inc-title"), el("span", done ? __("vyřešeno") : SEV_LABEL[i.severity] || i.severity, "inc-pill " + (done ? "ok" : "bad")),
              el("span", done ? __`trvalo ${incDur(i)}` : __`trvá ${incDur(i)}`, "inc-pill"), el("span", INC_CAUSE[i.cause] || i.cause, "inc-pill"));
  const acts = el("span", null, "inc-acts");
  if (!done) {
    acts.appendChild(actBtn(__("Ukázat na mapě"), () => { const s = $("site-sel"); if (s.value !== i.site_id) { s.value = i.site_id; s.dispatchEvent(new Event("change")); } showView("topology"); }, "small secondary"));
    if (i.acknowledged_at) acts.appendChild(el("span", __`potvrdil ${i.acknowledged_by || ""}`, "muted"));
    else if (canOperate()) acts.appendChild(actBtn(__("Potvrdit"), () => alertDo("POST", `/incidents/${i.id}/ack`), "small"));
  }
  head.appendChild(acts);
  card.append(head, el("p", done ? i.resolution : i.message, "inc-msg"));
  if (!done && !i.notified_open) card.appendChild(el("p", __("Notifikace se pošle po čekání na souvislosti."), "muted small"));
  const body = el("div", null, "inc-body"), tl = el("div", null, "inc-tl");
  // how it went in sequence: when each device stopped reporting and when it came back
  const ev = [];
  for (const m of i.members) { ev.push([m.opened_at, m.role === "root" ? "root" : "effect", __`${m.label} se přestal hlásit` + (m.role === "root" ? __` (příčina)` : "")]); if (m.resolved_at) ev.push([m.resolved_at, "ok", __`${m.label} se vrátil`]); }
  ev.sort((a, b) => new Date(a[0]) - new Date(b[0]));
  for (const [at, cls, text] of ev) { const r = el("div", null, "inc-ev " + cls); r.append(el("span", new Date(at).toLocaleTimeString(LOCALE), "muted"), el("span", null, "inc-dot"), el("span", text)); tl.appendChild(r); }
  body.append(incTree(i), tl); card.appendChild(body);
  return card;
}
function renderIncidents() {
  const box = $("incidents"), open = incOpen(), done = incidentsCache.filter((i) => i.resolved_at);
  box.textContent = "";
  $("inc-bar").hidden = !incidentsCache.length && !canManage();
  const mode = $("inc-mode"); mode.textContent = "";
  for (const [single, label] of [[false, __("Incidenty")], [true, __("Jednotlivě")]]) {
    const b = el("button", label, incUi.single === single ? "active" : ""); b.type = "button"; b.setAttribute("aria-pressed", String(incUi.single === single));
    b.addEventListener("click", () => { incUi.single = single; renderIncidents(); renderAlerts(); }); mode.appendChild(b);
  }
  mode.hidden = !open.length;
  const inside = open.reduce((n, i) => n + i.members.filter((m) => !m.resolved_at).length, 0);
  $("inc-sum").textContent = open.length ? __`Incidenty: ${open.length} · sloučená upozornění: ${inside}` : "";
  $("inc-conf-btn").hidden = !siteId();
  if (!incUi.single) for (const i of open) box.appendChild(incCard(i));
  if (done.length) {
    const b = el("button", (incUi.done ? "▾ " : "▸ ") + __`Vyřešené incidenty za 7 dní (${done.length})`, "al-toggle"); b.type = "button"; b.setAttribute("aria-expanded", String(incUi.done));
    b.addEventListener("click", () => { incUi.done = !incUi.done; renderIncidents(); }); box.appendChild(b);
    if (incUi.done) for (const i of done) box.appendChild(incCard(i));
  }
}
// merge settings for the selected site
async function loadIncidentConf() {
  const box = $("inc-conf"), site = siteId();
  $("incset-card").hidden = !site; $("maintset-card").hidden = !site || !canOperate(); box.textContent = "";
  if (!site) return;
  let d;
  try { d = await api("GET", `/tenants/${tenantId}/sites/${site}/incident-conf`); } catch (e) { box.appendChild(el("p", e.message, "muted")); return; }
  if (site !== siteId()) return;
  box.appendChild(el("div", __("Slučování výpadků do incidentů"), "so-h"));
  box.appendChild(el("p", __("Když spadne zařízení a s ním vše za ním, přijde jedna zpráva s příčinou místo upozornění za každé zařízení. Platí pro vybranou lokalitu."), "muted"));
  const v = Object.assign({}, d.settings), edit = canManage();
  const sw = (key, label, hint) => {
    const row = el("label", null, "poll-row"), c = el("input"); c.type = "checkbox"; c.checked = v[key]; c.disabled = !edit;
    c.addEventListener("change", () => { v[key] = c.checked; });
    const t = el("span", null, "poll-lab"); t.append(el("b", label), el("small", hint, "muted")); row.append(t, c); box.appendChild(row);
  };
  const num = (key, label, hint) => {
    const row = el("label", null, "poll-row"), i = el("input"); i.type = "number"; i.min = d.limits[key][0]; i.max = d.limits[key][1]; i.value = v[key]; i.disabled = !edit;
    i.addEventListener("input", () => { v[key] = Number(i.value); });
    const t = el("span", null, "poll-lab"); t.append(el("span", label), el("small", hint + " " + __`Výchozí ${d.defaults[key]}, rozsah ${d.limits[key][0]}–${d.limits[key][1]}.`, "muted")); row.append(t, i); box.appendChild(row);
  };
  sw("merge", __("Slučovat do incidentů"), __("vypnuto = každé zařízení se hlásí zvlášť jako dřív"));
  num("wait_s", __("Počkat na souvislosti (sekundy)"), __("O tolik se zdrží první zpráva o výpadku, aby v ní už byla příčina i následky. 0 = nečekat."));
  sw("effects", __("Následky hlásit i zvlášť"), __("kromě zprávy o incidentu přijde i upozornění za každé zařízení za příčinou"));
  num("remind_h", __("Připomenout, když incident trvá (hodiny)"), __("0 = nepřipomínat."));
  if (!edit) return;
  const acts = el("div", null, "poll-acts");
  acts.append(actBtn(__("Uložit"), async () => {
    try { await api("PUT", `/tenants/${tenantId}/sites/${site}/incident-conf`, v); msg(__("Nastavení slučování uloženo")); loadIncidentConf(); } catch (e) { msg(e.message, true); }
  }, "primary"), actBtn(__("Výchozí hodnoty"), async () => {
    try { await api("PUT", `/tenants/${tenantId}/sites/${site}/incident-conf`, {}); loadIncidentConf(); } catch (e) { msg(e.message, true); }
  }, "secondary"));
  box.appendChild(acts);
}
$("inc-conf-btn").addEventListener("click", () => openSub("settings", "setnt"));
$("setnt-maint").addEventListener("click", () => { $("maint-dlg").hidden = false; renderMaintList(); });

async function loadAlerts() {
  [alertsCache, incidentsCache] = await Promise.all([api("GET", `/tenants/${tenantId}/alerts`),
    api("GET", `/tenants/${tenantId}/incidents?all=1`).catch(() => [])]);
  renderIncidents();
  renderAlerts();
  loadMaint();
  if (ovDrill) renderOverview();
}
async function alertDo(method, path, body, done) {
  try { await api(method, `/tenants/${tenantId}${path}`, body); if (done) msg(done); await loadAlerts(); } catch (e) { msg(e.message, true); }
}
function alertMuteMenu(ev, a, kindOnly) {
  const k = alertKind(a.kind), mute = (scope, h) => () => alertDo("POST", `/alerts/${a.id}/mute`, { scope, hours: h }, __("Ztlumeno"));
  const pick = (scope, lens) => MUTE_LEN.filter(([h]) => lens.includes(h)).map(([h, lab]) => ({ label: __`na ${lab}`, act: mute(scope, h) }));
  ctxMenu(ev, __("Ztlumit"), [
    ...(kindOnly ? [] : [{ head: __("Jen tohle upozornění") }, ...pick("alert", [1, 24, 168]),
      { head: __`${k} na zařízení ${a.identity || a.serial}` }, ...pick("device", [24, 168])]),
    { head: __`${k} na všech zařízeních` }, ...pick("kind", [24, 168, 720]),
  ]);
}
function alertRow(a, cls) {
  const tr = el("tr", null, cls || "");
  tr.append(el("td", SEV_LABEL[a.severity] || a.severity, "sev-" + (a.severity === "critical" ? "error" : a.severity)),
            el("td", a.identity || a.serial), el("td", a.site || "–"), el("td", a.message, "wrap"), el("td", fmtTime(a.opened_at)));
  const act = el("td", null, "al-acts");
  if (alertMuted(a)) {
    act.appendChild(el("span", __`ztlumeno do ${maintTime(a.muted_until)}`, "muted"));
    if (canOperate() && a.mute_id) act.appendChild(actBtn(__("Zrušit ztlumení"), () => alertDo("DELETE", `/alert-mutes/${a.mute_id}`, undefined, __("Ztlumení zrušeno")), "small secondary"));
  } else {
    if (a.acknowledged_at) act.appendChild(el("span", __`potvrdil ${a.acknowledged_by || ""}`, "muted"));
    else act.appendChild(actBtn(__("Potvrdit"), () => alertDo("POST", `/alerts/${a.id}/ack`), "small secondary"));
    if (canOperate()) { const m = actBtn(__("Ztlumit…"), () => {}, "small secondary"); m.addEventListener("click", (ev) => alertMuteMenu(ev, a, false)); act.appendChild(m); }
  }
  tr.appendChild(act);
  return tr;
}
function renderAlerts() {
  const tb = $("alerts"); tb.textContent = "";
  const shown = alertsCache.filter((a) => !incHides(a)), inc = incUi.single ? [] : incOpen();
  const live = shown.filter((a) => !alertMuted(a)), muted = shown.filter(alertMuted);
  // the bell counts only what waits for a human: unmuted and unacknowledged; an incident counts as one thing
  const incTodo = inc.filter((i) => !i.acknowledged_at);
  const todo = [...live.filter((a) => !a.acknowledged_at), ...incTodo], crit = todo.filter((a) => a.severity === "critical").length;
  $("alerts-count").textContent = [todo.length ? __`${todo.length} k řešení` + (crit ? __` (${crit} kritických)` : "") : __("nic k řešení"),
    live.length + inc.length - todo.length ? __`${live.length + inc.length - todo.length} potvrzených` : "", muted.length ? __`${muted.length} ztlumených` : ""].filter(Boolean).join(" · ");
  alertsOpen = [todo.length, crit]; activityBadge();
  const head = (key, title, n, acts) => {
    const tr = el("tr", null, "al-group" + (key === "muted" ? " al-muted-h" : "")), td = el("td"), open = key === "muted" ? alertsUi.muted : alertsUi.open.has(key);
    td.colSpan = 5;
    const b = el("button", (open ? "▾ " : "▸ ") + title, "al-toggle"); b.type = "button"; b.setAttribute("aria-expanded", String(open));
    b.addEventListener("click", () => { if (key === "muted") alertsUi.muted = !open; else if (open) alertsUi.open.delete(key); else alertsUi.open.add(key); renderAlerts(); });
    td.appendChild(b);
    const ac = el("td", null, "al-acts"); for (const x of acts) ac.appendChild(x);
    tr.append(td, ac); tb.appendChild(tr);
    return open;
  };
  // three or more alerts of the same kind and severity = one group (expands on click)
  const groups = new Map();
  for (const a of live) { const k = a.kind + "|" + a.severity; if (!groups.has(k)) groups.set(k, []); groups.get(k).push(a); }
  for (const [key, arr] of groups) {
    if (arr.length < 3) { for (const a of arr) tb.appendChild(alertRow(a)); continue; }
    const devs = new Set(arr.map((a) => a.device_id)).size, pend = arr.filter((a) => !a.acknowledged_at), acts = [];
    if (pend.length) acts.push(actBtn(__`Potvrdit vše (${pend.length})`, async () => {
      try { for (const a of pend) await api("POST", `/tenants/${tenantId}/alerts/${a.id}/ack`); } catch (e) { msg(e.message, true); }
      loadAlerts();
    }, "small secondary"));
    if (canOperate()) { const m = actBtn(__("Ztlumit druh…"), () => {}, "small secondary"); m.addEventListener("click", (ev) => alertMuteMenu(ev, arr[0], true)); acts.push(m); }
    const title = `${arr.length}× ${alertKind(arr[0].kind)} · ${SEV_LABEL[arr[0].severity] || arr[0].severity} · ` + (devs === 1 ? (arr[0].identity || arr[0].serial) : __`${devs} zařízení`);
    if (head(key, title, arr.length, acts)) for (const a of arr) tb.appendChild(alertRow(a, "al-in"));
  }
  if (muted.length && head("muted", __`Ztlumené (${muted.length}) – nepočítají se a neposílají`, muted.length, [])) for (const a of muted) tb.appendChild(alertRow(a, "al-in al-muted"));
  if (!alertsCache.length) { const tr = el("tr"), td = el("td", __("Žádné otevřené upozornění."), "muted"); td.colSpan = 6; tr.appendChild(td); tb.appendChild(tr); }
}
$("alerts-refresh").addEventListener("click", () => loadAlerts());

// --- site maintenance window (alerts are not sent during it) -----------------------------
let maintData = null;
// the end of the window is in the future → always a concrete time, not "X min ago"
const maintTime = (iso) => new Date(iso).toLocaleString(LOCALE, { day: "numeric", month: "numeric", hour: "2-digit", minute: "2-digit" });

async function loadMaint() {
  const bar = $("maint-bar"); bar.textContent = ""; bar.hidden = true;
  $("maint-btn").hidden = !siteId() || !canOperate();
  if (!siteId()) return;
  try { maintData = await api("GET", `/tenants/${tenantId}/sites/${siteId()}/maintenance`); } catch (e) { return; }
  const a = maintData.active;
  if (!a && !maintData.upgrade) return;
  bar.hidden = false;
  bar.appendChild(el("span", a ? __`Servisní okno do ${maintTime(a.to)}${a.note ? ` – ${a.note}` : ""}. Upozornění z lokality se neposílají.`
                               : __("Běží postupná aktualizace – upozornění z lokality se zatím neposílají.")));
  if (a && canOperate()) {
    const b = el("button", __("Ukončit"), "small secondary"); b.type = "button";
    b.onclick = () => endMaint(a.id);
    bar.appendChild(b);
  }
}

async function endMaint(id) {
  try { await api("DELETE", `/tenants/${tenantId}/sites/${siteId()}/maintenance/${id}`); msg(__("Servisní okno ukončeno")); loadMaint(); renderMaintList(); }
  catch (e) { msg(e.message, true); }
}

function renderMaintList() {
  const ul = $("maint-list"); ul.textContent = "";
  for (const w of (maintData && maintData.windows) || []) {
    const li = el("li", `${w.active ? __("běží") : "od " + maintTime(w.from)} do ${maintTime(w.to)}${w.note ? ` – ${w.note}` : ""} `);
    const b = el("button", w.active ? __("Ukončit") : __("Zrušit"), "small secondary"); b.type = "button";
    b.onclick = async () => { await endMaint(w.id); await loadMaint(); renderMaintList(); };
    li.appendChild(b); ul.appendChild(li);
  }
}

$("maint-btn").addEventListener("click", () => { $("maint-dlg").hidden = false; renderMaintList(); });
$("maint-close").addEventListener("click", () => { $("maint-dlg").hidden = true; });
$("maint-start").addEventListener("click", async () => {
  try {
    maintData = await api("POST", `/tenants/${tenantId}/sites/${siteId()}/maintenance`,
                          { minutes: Number($("maint-len").value), note: $("maint-note").value.trim() });
    $("maint-dlg").hidden = true; $("maint-note").value = "";
    msg(__("Servisní okno zahájeno – upozornění z lokality se neposílají")); loadMaint();
  } catch (e) { msg(e.message, true); }
});

let clientsCache = [];
// state of the Clients view: connection type, timeline period, selected moment (null = now)
const clView = { kind: "all", hours: 24, at: null, timeline: null };
const clIsWifi = (c) => !!(c.wifi || c.ssid || c.signal || c.was_wifi);
const clClock = (t) => new Date(t).toLocaleString(LOCALE, { day: "numeric", month: "numeric", hour: "2-digit", minute: "2-digit" });

async function loadClients() {
  if (clView.site !== siteId()) { clView.site = siteId(); clView.timeline = null; clView.at = null; }
  try {
    const q = clView.at ? `?at=${encodeURIComponent(clView.at)}` : $("clients-history").checked ? "?history=1" : "";
    [clientsCache] = await Promise.all([api("GET", `/tenants/${tenantId}/sites/${siteId()}/clients${q}`), loadGroups()]);
    clFilterOptions();
    renderClients();
  } catch (e) { msg(e.message, true); }
  if (!clView.timeline) loadClientTimeline();
}
$("clients-history").addEventListener("change", () => loadClients());

async function loadClientTimeline() {
  try { clView.timeline = await api("GET", `/tenants/${tenantId}/sites/${siteId()}/clients/timeline?hours=${clView.hours}`); }
  catch (e) { clView.timeline = null; }
  const tl = clView.timeline, sl = $("cl-slider");
  const n = tl ? tl.points.length : 0;
  sl.max = String(Math.max(0, n - 1));
  if (!clView.at) sl.value = sl.max;
  $("cl-time-note").textContent = !tl || !tl.since ? __("Historie připojení se teprve začíná zaznamenávat (každých 5 minut).")
    : new Date(tl.since) > new Date(tl.from) ? __`Historie připojení se zaznamenává od ${clClock(tl.since)}.` : "";
  drawClientChart();
  clTimeLabel();
}

// bar chart of the client count: Wi-Fi darker part, cable lighter; click = jump to the moment
function drawClientChart() {
  const box = $("cl-chart"); box.textContent = "";
  const tl = clView.timeline;
  if (!tl || !tl.points.length || typeof document.createElementNS !== "function") return;
  const W = 1000, H = 120, n = tl.points.length, bw = W / n;
  const max = Math.max(1, ...tl.points.map((p) => p.total));
  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none" });
  const sel = Number($("cl-slider").value);
  tl.points.forEach((p, i) => {
    const wifi = clView.kind === "wired" ? 0 : p.wifi, wired = clView.kind === "wifi" ? 0 : p.total - p.wifi;
    const h1 = (wifi / max) * (H - 6), h2 = (wired / max) * (H - 6), x = i * bw;
    const g = svgEl("g", { class: "bar" + (clView.at && i === sel ? " sel" : "") });
    g.appendChild(svgEl("rect", { x, y: 0, width: bw, height: H, class: "hit" }));
    if (h2) g.appendChild(svgEl("rect", { x: x + bw * 0.12, y: H - h1 - h2, width: bw * 0.76, height: h2, class: "wired" }));
    if (h1) g.appendChild(svgEl("rect", { x: x + bw * 0.12, y: H - h1, width: bw * 0.76, height: h1, class: "wifi" }));
    g.appendChild(svgEl("title", {}, __`${clClock(p.t)} – ${p.total} klientů (${p.wifi} Wi-Fi, ${p.total - p.wifi} kabel)`));
    g.addEventListener("click", () => { $("cl-slider").value = String(i); clSeek(); });
    svg.appendChild(g);
  });
  box.appendChild(svg);
}

function clTimeLabel() {
  const tl = clView.timeline, i = Number($("cl-slider").value);
  const p = tl && tl.points[i];
  $("cl-now").hidden = !clView.at;
  $("cl-time-label").textContent = clView.at ? clClock(clView.at) : __("Teď");
  $("cl-time-sum").textContent = !p ? "" : clView.at
    ? __`připojeno ${p.total} klientů – ${p.wifi} Wi-Fi, ${p.total - p.wifi} kabel`
    : __`nejvíc za období: ${Math.max(...tl.points.map((x) => x.total))} klientů`;
  $("clients-history").disabled = !!clView.at;
}

let clSeekTimer = null;
function clSeek() {
  const tl = clView.timeline, i = Number($("cl-slider").value);
  if (!tl || !tl.points.length) return;
  clView.at = i >= tl.points.length - 1 ? null : tl.points[i].t;   // far right = now
  clTimeLabel(); drawClientChart();
  clearTimeout(clSeekTimer);
  clSeekTimer = setTimeout(() => loadClients(), 250);
}
$("cl-slider").addEventListener("input", clSeek);
$("cl-now").addEventListener("click", () => { $("cl-slider").value = $("cl-slider").max; clSeek(); });
for (const h of [24, 168, 720]) {
  $("cl-range-" + h).addEventListener("click", () => {
    clView.hours = h; clView.at = null;
    for (const x of [24, 168, 720]) $("cl-range-" + x).className = x === h ? "active" : "";
    loadClientTimeline(); loadClients();
  });
}
for (const k of ["all", "wifi", "wired"]) {
  $("cl-kind-" + k).addEventListener("click", () => {
    clView.kind = k;
    for (const x of ["all", "wifi", "wired"]) $("cl-kind-" + x).className = x === k ? "active" : "";
    drawClientChart(); renderClients();
  });
}

// client filters in the left panel: where the client is connected, Wi-Fi network, VLAN, vendor (with counts)
// groups (tags): state and helper functions; the rest in the "groups" block below
let groupsCache = [];
async function loadGroups() {
  try { groupsCache = await api("GET", `/tenants/${tenantId}/groups`); } catch (_e) { groupsCache = []; }
}
const grpVisible = () => groupsCache.filter((g) => !g.site_id || g.site_id === siteId());
const grpKey = (kind) => kind === "device" ? "devices" : "clients";
const grpOf = (kind, ref) => grpVisible().filter((g) => g[grpKey(kind)].includes(ref));
const grpFacet = (kind, ref) => { if (!grpVisible().length) return null; const g = grpOf(kind, ref); return g.length ? g.map((x) => x.id) : "none"; };
const grpFacetName = (v) => v === "none" ? __("bez skupiny") : (groupsCache.find((g) => g.id === v) || {}).name || v;
const CL_FACETS = [
  ["state", __("Stav"), (c) => c.online === false ? "off" : "on", (v) => v === "on" ? __("Online") : __("Offline")],
  ["dev", __("Připojeno k"), (c) => c.device || null],
  ["ssid", __("Wi-Fi síť"), (c) => (c.wifi ? c.wifi.ssid : c.ssid) || null],
  ["vlan", __("Síť (VLAN)"), (c) => c.vlan ? String(c.vlan) : null, (v) => "VLAN " + v],
  ["vendor", __("Výrobce"), (c) => c.vendor || null],
  ["grp", __("Skupina"), (c) => grpFacet("client", c.mac), grpFacetName]];
clView.f = {};
const clKindOk = (c) => clView.kind === "all" || (clView.kind === "wifi") === clIsWifi(c);
function clFilterOptions() {
  facetGroups($("cl-facets"), "cl", clientsCache, CL_FACETS, clView.f, () => renderClients(), clKindOk);
  $("cl-clear").disabled = !facetAny(clView.f) && !$("clients-filter").value;
}
$("cl-clear").addEventListener("click", () => { clView.f = {}; $("clients-filter").value = ""; renderClients(); });

function isNew(c) {
  return c.first_seen && Date.now() - new Date(c.first_seen).getTime() < 24 * 3600 * 1000;
}

let csearchTimer = null;
$("csearch").addEventListener("input", () => {
  clearTimeout(csearchTimer);
  csearchTimer = setTimeout(async () => {
    const q = $("csearch").value.trim();
    const ul = $("csearch-out"); ul.textContent = "";
    if (q.length < 2 || !tenantId) return;
    let list;
    try { list = await api("GET", `/tenants/${tenantId}/clients?q=${encodeURIComponent(q)}`); } catch (e) { return msg(e.message, true); }
    for (const c of list) {
      ul.appendChild(el("li", `${c.hostname || "?"} ${c.ip || ""} ${c.mac} – ${c.site}: ${c.device || "?"} ${c.port || ""}` +
                              (c.vlan ? ` VLAN ${c.vlan}` : "") + (c.ssid ? ` (${c.ssid})` : "") +
                              (c.online ? __(" · připojen") : __` · naposledy ${fmtTime(c.last_seen)}`), c.online ? "" : "muted"));
    }
    if (!list.length) ul.appendChild(el("li", __("Nic nenalezeno (historie se plní každých 5 min)"), "muted"));
  }, 300);
});
$("clients-filter").addEventListener("input", () => renderClients());

// --- clients: label, icon, logo (vendor or custom) -------------------------------------------
const CLIENT_ICONS = { phone: "📱", tablet: "📲", laptop: "💻", desktop: "🖥️", printer: "🖨️", camera: "📷", tv: "📺",
  nas: "🗄️", server: "🧮", iot: "🔌", voip: "☎️", speaker: "🔊", game: "🎮", watch: "⌚", car: "🚗", ap: "📡",
  router: "🛜", switch: "🔀", light: "💡", sensor: "🌡️", lock: "🔒", other: "❔" };
const ICON_LABEL = { phone: __("telefon"), tablet: "tablet", laptop: "notebook", desktop: __("počítač"), printer: __("tiskárna"), camera: __("kamera"),
  tv: "TV", nas: "NAS", server: "server", iot: "IoT", voip: __("IP telefon"), speaker: __("reproduktor"), game: __("konzole"), watch: __("hodinky"),
  car: "auto", ap: "AP", router: "router", switch: "switch", light: __("světlo"), sensor: __("senzor"), lock: __("zámek"), other: __("jiné") };

const logoUrl = (ref) => `/api/admin/tenants/${tenantId}/client-logos/${ref}`;
function vendorInitials(v) {
  const w = String(v || "").replace(/[,.].*$/, "").split(/\s+/).filter(Boolean);
  return (w.length > 1 ? w[0][0] + w[1][0] : (w[0] || "?").slice(0, 2)).toUpperCase();
}
function vendorHue(v) { let h = 0; for (const ch of String(v || "")) h = (h * 31 + ch.charCodeAt(0)) % 360; return h; }
// client avatar: client logo → vendor logo → icon → vendor initials
function clientAvatar(c, size) {
  const a = el("span", null, "cav" + (size ? " " + size : ""));
  if (c.logo) {
    const img = el("img"); img.src = logoUrl(c.logo); img.alt = ""; img.loading = "lazy"; a.appendChild(img);
  } else if (c.icon && CLIENT_ICONS[c.icon]) {
    a.textContent = CLIENT_ICONS[c.icon]; a.className += " ico";
  } else {
    a.textContent = c.vendor && !/náhodná|random/i.test(c.vendor) ? vendorInitials(c.vendor) : "?";
    a.className += " ini"; a.style.setProperty && a.style.setProperty("--h", vendorHue(c.vendor_key || c.vendor));
  }
  a.title = [c.vendor, c.icon ? ICON_LABEL[c.icon] : ""].filter(Boolean).join(" · ");
  return a;
}
const clientName = (c) => c.label || c.hostname || c.ip || c.mac;

function clientMenu(c) {
  return [
    { label: __("Upravit popisek, ikonu a logo…"), key: "Enter", act: () => openClient(c) },
    { label: __("Statická IP a DHCP options…"), disabled: !canOperate(), act: () => clientDhcp(c) },
    { sep: true },
    { label: __("Kopírovat MAC"), act: () => copyText(c.mac, "MAC") },
    c.ip ? { label: __("Kopírovat IP"), act: () => copyText(c.ip, "IP") } : null,
    c.device_id ? { label: __`Otevřít ${c.device || __("zařízení")}`, act: () => openDetail(c.device_id) } : null,
    { sep: true },
    { label: __("Rozbor připojení"), act: () => openInsight(c.mac) },
  ];
}

// signal strength: four bars like on a phone
function signalBars(dbm) {
  const v = Number(dbm), lvl = !isFinite(v) ? 0 : v >= -60 ? 4 : v >= -67 ? 3 : v >= -75 ? 2 : 1;
  const w = el("span", null, "sig sig-" + lvl);
  for (let i = 1; i <= 4; i++) w.appendChild(el("i", null, i <= lvl ? "on" : ""));
  w.title = `${dbm} dBm`;
  return w;
}

function renderClients() {
  const q = $("clients-filter").value.trim().toLowerCase();
  clFilterOptions();
  const tb = $("clients");
  tb.textContent = "";
  const list = clientsCache.filter((c) => {
    const wifi = clIsWifi(c), ssid = c.wifi ? c.wifi.ssid : c.ssid;
    if (clView.kind === "wifi" && !wifi) return false;
    if (clView.kind === "wired" && wifi) return false;
    if (!facetOk(CL_FACETS, clView.f, c)) return false;
    return !q || [c.label, c.hostname, c.ip, c.mac, c.device, c.port, c.vlan, ssid, c.vendor, c.note]
      .some((v) => v && String(v).toLowerCase().includes(q));
  });
  const nWifi = list.filter(clIsWifi).length;
  $("cl-count").textContent = `${list.length}${list.length !== clientsCache.length ? ` z ${clientsCache.length}` : ""}` +
    (clView.kind === "all" && list.length ? __` · ${nWifi} Wi-Fi · ${list.length - nWifi} kabel` : "");
  for (const c of list.slice(0, 1000)) {
    const tr = el("tr", null, "clickable" + (c.online === false ? " muted" : ""));
    const ssid = c.wifi ? c.wifi.ssid : c.ssid, signal = c.wifi ? c.wifi.signal : c.signal;
    const av = el("td", null, "cav-td"); av.appendChild(clientAvatar(c));
    const name = el("td");
    name.appendChild(el("b", clientName(c)));
    if (isNew(c)) name.appendChild(el("span", __(" nový"), "badge"));
    if (c.label && c.hostname && c.label !== c.hostname) name.appendChild(el("div", c.hostname, "muted small"));
    if (c.note) name.appendChild(el("div", c.note, "muted small"));
    const gch = grpChips("client", c.mac); if (gch) name.appendChild(gch);
    // connection: Wi-Fi = AP and network, cable = switch and port
    const conn = el("td");
    const wifi = clIsWifi(c);
    conn.appendChild(el("span", wifi ? __("Wi-Fi") : __("Kabel"), "cl-kind " + (wifi ? "wifi" : "wired")));
    conn.appendChild(document.createTextNode(" " + (c.device || "?")));
    const where = el("div", wifi ? (ssid || "") : (c.port || "") + (c.uncertain ? " ?" : ""), "muted small");
    if (!wifi && c.unmanaged) {
      where.appendChild(el("span", " · " + __("za nespravovaným switchem"), "cl-usw"));
      where.title = c.shared ? __("Na stejném portu visí i spravované zařízení – mezi nimi je nespravovaný switch nebo cizí spoj.")
        : __`Tento port sdílí ${c.port_clients} klientů – za portem je nespravovaný switch.`;
    } else if (!wifi && c.uncertain) where.title = __("Poloha je nejistá: klient je vidět jako koncový na více zařízeních, nebo jen na portech mezi zařízeními.");
    conn.appendChild(where);
    const sig = el("td");
    if (signal) { sig.appendChild(signalBars(signal)); sig.appendChild(el("span", ` ${signal} dBm`, "muted small")); }
    const macTd = el("td", c.mac, "mono");
    if (c.vendor) macTd.appendChild(el("div", c.vendor, "muted small"));
    const more = el("td"); more.appendChild(moreButton(clientName(c), () => clientMenu(c)));
    const last = clView.at ? (c.ended_at ? `do ${clClock(c.ended_at)}` : __("stále připojen")) : c.online ? __("teď") : fmtTime(c.last_seen);
    tr.append(av, name, conn, el("td", c.ip || ""), el("td", c.vlan ? `VLAN ${c.vlan}` : ""), sig, macTd,
              el("td", c.first_seen ? fmtTime(c.first_seen) : "–"), el("td", last), more);
    tr.addEventListener("click", (ev) => { if (ev.target.tagName !== "BUTTON") openClient(c); });
    withCtx(tr, clientName(c), () => clientMenu(c));
    tb.appendChild(tr);
  }
  if (!list.length) {
    const tr = el("tr");
    const td = el("td", clientsCache.length ? __("Filtru nic neodpovídá") : clView.at ? __("V tu dobu nebyl připojený žádný klient (nebo se historie ještě nezaznamenávala)")
      : __("Žádní klienti (inventura klientů běží každých 5 min)"), "muted");
    td.colSpan = 10; tr.appendChild(td); tb.appendChild(tr);
  }
}

// --- editor klienta ---
let clEdit = null;   // {c, icon, upload: "client"|"vendor"}
function openClient(c) {
  clEdit = { c, icon: c.icon || "" };
  $("cl-title").textContent = clientName(c);
  $("cl-sub").textContent = [c.mac, c.ip, c.vendor].filter(Boolean).join(" · ");
  $("cl-avatar").textContent = ""; $("cl-avatar").appendChild(clientAvatar(c, "big"));
  $("cl-label").value = c.label || ""; $("cl-label").placeholder = c.hostname || __("např. Tiskárna 2. patro");
  $("cl-note").value = c.note || "";
  grpPicker($("cl-groups"), "client", c.mac, () => renderClients());
  $("cl-addr").textContent = [c.ip ? `IP ${c.ip}` : __("IP zatím neznámá"), c.vlan ? `VLAN ${c.vlan}` : "",
    c.device ? `${c.device}${c.port ? " · " + c.port : ""}` : ""].filter(Boolean).join(" · ");
  $("cl-logo-vendor").hidden = !c.vendor_key;
  $("cl-logo-vendor").textContent = c.vendor_key ? __`Nahrát logo výrobce (${c.vendor.replace(/[,.].*$/, "")})…` : "";
  $("cl-logo-del").hidden = !c.logo;
  $("cl-warn").textContent = "";
  for (const id of ["cl-save", "cl-logo-client", "cl-logo-vendor", "cl-logo-del", "cl-dhcp", "cl-fix"]) $(id).disabled = !canOperate();
  $("cl-fix").hidden = true; $("cl-fw").hidden = true; $("cl-fix-res").textContent = ""; $("cl-fix-res").className = "muted small";
  if (c.ip && siteId()) clLeaseLoad(c);
  clIcons();
  $("cl-flow").disabled = !c.ip;
  $("cl-dlg").hidden = false;
  try { $("cl-label").focus(); } catch (_e) { /* focus is not essential */ }
}
function clIcons() {
  const g = $("cl-icons"); g.textContent = "";
  const none = el("button", "auto", "icon-pick" + (clEdit.icon ? "" : " on")); none.type = "button"; none.title = __("podle výrobce / loga");
  none.addEventListener("click", () => { clEdit.icon = ""; clIcons(); });
  g.appendChild(none);
  for (const [k, e] of Object.entries(CLIENT_ICONS)) {
    const b = el("button", e, "icon-pick" + (clEdit.icon === k ? " on" : "")); b.type = "button"; b.title = ICON_LABEL[k];
    b.setAttribute("aria-label", ICON_LABEL[k]);
    b.addEventListener("click", () => { clEdit.icon = k; clIcons(); });
    g.appendChild(b);
  }
}
function clClose() { $("cl-dlg").hidden = true; clEdit = null; }
// --- from the client card into sections: Connection analysis (signal, roaming, path, record) and Traffic (how much and where) -------
// The client panel holds only client information and settings; charts and timelines have one place.
async function openInsight(mac) {
  if (!mac) return;
  $("cl-dlg").hidden = true; clEdit = null; closeDetail();
  cv.want = mac;
  openSub("clients", "insight");
}
function openClientFlow(c) {
  if (!c || !c.ip) { msg(__("Klient nemá známou IP – provoz z toků brány nejde dohledat."), true); return; }
  $("cl-dlg").hidden = true; clEdit = null; closeDetail();
  flowv.client = c.ip; flowv.from = flowv.to = null;
  openSub("traffic", "flow");
}
$("cl-insight").addEventListener("click", () => { if (clEdit) openInsight(clEdit.c.mac); });
$("cl-flow").addEventListener("click", () => { if (clEdit) openClientFlow(clEdit.c); });
// fixed IP (fix) and address lists for the firewall: both are a property of the lease on the DHCP server serving the client
async function clLeaseLoad(c) {
  const res = $("cl-fix-res"); res.textContent = __("Hledám DHCP server…");
  let r;
  try { r = await api("GET", `/tenants/${tenantId}/sites/${siteId()}/clients/${encodeURIComponent(c.mac)}/dhcp`); }
  catch (e) { if (clEdit && clEdit.c.mac === c.mac) res.textContent = e.message; return; }
  if (!clEdit || clEdit.c.mac !== c.mac) return;
  const L = r.lease || { static: false, address: c.ip, address_lists: "", lists: [] };
  clEdit.dhcp = r;
  res.textContent = __`DHCP server ${r.server} na ${r.device}`;
  $("cl-fixchk").checked = !!L.static;
  $("cl-fixlab").textContent = __`Fix – pevná IP ${L.address || c.ip} (rezervace v DHCP)`;
  $("cl-lists").value = L.address_lists || "";
  const chips = $("cl-list-chips"); chips.textContent = "";
  const have = (L.address_lists || "").split(",");
  for (const n of (L.lists || []).filter((x) => !have.includes(x))) {
    const b = el("button", "+ " + n, "chip small"); b.type = "button"; b.title = __("Přidat do listu");
    b.addEventListener("click", () => {
      const cur = $("cl-lists").value.split(",").map((x) => x.trim()).filter(Boolean);
      if (!cur.includes(n)) cur.push(n);
      $("cl-lists").value = cur.join(","); $("cl-fixchk").checked = true;
    });
    chips.appendChild(b);
  }
  for (const id of ["cl-fixchk", "cl-lists"]) $(id).disabled = !canOperate();
  $("cl-fw").hidden = false; $("cl-fix").hidden = !canOperate();
}
$("cl-fix").addEventListener("click", async () => {
  const c = clEdit && clEdit.c, r = clEdit && clEdit.dhcp; if (!c || !r) return;
  const L = r.lease || {}, fix = $("cl-fixchk").checked, al = $("cl-lists").value.replace(/\s+/g, "");
  const res = $("cl-fix-res"); res.className = "muted small";
  const desired = {};
  if (!fix && L.static) {
    if (!(await ask(__`Zrušit rezervaci ${L.address} pro ${c.mac}? Klient dostane adresu z poolu a vypadne i z address-listů.`, __("Zrušit rezervaci")))) return;
    desired.remove = true;
  } else if (!fix && al) {
    res.textContent = __("Address-list na DHCP leasu jde jen s pevnou IP – zaškrtni Fix."); res.className = "sev-error small"; return;
  } else if (fix) {
    if (!L.static) desired.address = L.address || c.ip;
    if (al !== (L.address_lists || "")) desired.address_lists = al;
  }
  if (!Object.keys(desired).length) { res.textContent = __("Beze změny."); return; }
  res.textContent = __("Ukládám…");
  try {
    const out = await api("POST", `/tenants/${tenantId}/devices/${r.device_id}/dhcp/${encodeURIComponent(r.server)}/lease`,
                          { mac: c.mac, desired, apply: canManage() });
    res.textContent = (out.command_id ? __`Změna na ${r.device} se nastavuje (automatický návrat do 5 min při ztrátě spojení)`
                                      : __("Uloženo jako změna ke schválení")) +
      (out.warnings && out.warnings.length ? " · " + out.warnings.join(" · ") : "");
  } catch (e) { res.textContent = e.message; res.className = "sev-error small"; }
});
$("cl-close").addEventListener("click", clClose);
$("cl-cancel").addEventListener("click", clClose);
$("cl-save").addEventListener("click", async () => {
  const c = clEdit.c;
  try {
    await api("PUT", `/tenants/${tenantId}/client-notes/${encodeURIComponent(c.mac)}`,
              { label: $("cl-label").value, note: $("cl-note").value, icon: clEdit.icon });
    msg(__`${c.mac}: uloženo`); clClose(); reloadClientViews();
  } catch (e) { $("cl-warn").textContent = ""; $("cl-warn").appendChild(el("li", e.message, "sev-error")); }
});
$("cl-dhcp").addEventListener("click", () => { const c = clEdit.c; clClose(); clientDhcp(c); });
$("cl-logo-client").addEventListener("click", () => { clEdit.upload = "client"; $("cl-file").click(); });
$("cl-logo-vendor").addEventListener("click", () => { clEdit.upload = "vendor"; $("cl-file").click(); });
$("cl-logo-del").addEventListener("click", async () => {
  const c = clEdit.c, ref = String(c.logo || "").split("?")[0];
  if (!ref) return;
  const isVendor = ref.startsWith("vendor/");
  if (!(await ask(isVendor ? __`Odebrat logo výrobce ${c.vendor}? Zmizí u všech jeho klientů.` : __("Odebrat logo tohoto klienta?"), __("Odebrat")))) return;
  try { await api("DELETE", logoUrl(ref).replace("/api/admin", "")); msg(__("Logo odebráno")); clClose(); reloadClientViews(); }
  catch (e) { msg(e.message, true); }
});
$("cl-file").addEventListener("change", async () => {
  const f = $("cl-file").files && $("cl-file").files[0];
  $("cl-file").value = "";
  if (!f || !clEdit) return;
  const c = clEdit.c, scope = clEdit.upload;
  try {
    const data = await shrinkImage(f);
    const key = scope === "client" ? c.mac : c.vendor;
    await api("PUT", `/tenants/${tenantId}/client-logos/${scope}/${encodeURIComponent(key)}`, { data });
    msg(scope === "vendor" ? __`Logo výrobce ${c.vendor} nahráno` : __("Logo klienta nahráno"));
    clClose(); reloadClientViews();
  } catch (e) { msg(e.message, true); }
});
// shrink the image to max. 128 px (PNG, or WebP when the PNG would be big) – base64 without the header goes to the server
function shrinkImage(file) {
  return new Promise((resolve, reject) => {
    if (file.size > 5 * 1024 * 1024) return reject(new Error(__("obrázek je moc velký (max. 5 MB)")));
    const url = URL.createObjectURL(file);
    const img = new Image();
    img.onload = () => {
      const k = Math.min(1, 128 / Math.max(img.width, img.height));
      const cv = document.createElement("canvas");
      cv.width = Math.max(1, Math.round(img.width * k)); cv.height = Math.max(1, Math.round(img.height * k));
      cv.getContext("2d").drawImage(img, 0, 0, cv.width, cv.height);
      URL.revokeObjectURL(url);
      let out = cv.toDataURL("image/png");
      if (out.length > 80000) out = cv.toDataURL("image/webp", 0.85);
      resolve(out.split(",")[1]);
    };
    img.onerror = () => { URL.revokeObjectURL(url); reject(new Error(__("soubor není obrázek"))); };
    img.src = url;
  });
}
function reloadClientViews() {
  if (!$("view-clients").hidden) loadClients();
  if (!$("view-dash").hidden && !$("infra-wrap").hidden) loadInfra();
}

// client static IP and DHCP options: find its DHCP server and open the lease editor on the Networks tab
async function clientDhcp(c) {
  let r;
  try { r = await api("GET", `/tenants/${tenantId}/sites/${siteId()}/clients/${encodeURIComponent(c.mac)}/dhcp`); }
  catch (e) { return msg(e.message, true); }
  showView("settings"); activateSub("settings", "net");
  await loadNetworks();
  await loadLeases(r.device_id, r.server);
  if (!leaseCtx) return;
  $("lease-q").value = c.mac;
  leaseCtx.filter = "all";
  leaseCtx.edit = leaseCtx.v.leases.some((x) => x.mac === c.mac) ? { mac: c.mac } : { mac: "", ip: leaseCtx.v.suggest, presetMac: c.mac };
  renderLeases();
  try { $("lease-wrap").scrollIntoView({ behavior: "smooth", block: "start" }); } catch (_e) { /* scroll only */ }
}

// --- Clients → Addresses (IPAM, mockup 40): site and customer subnets, address map, conflicts, reservations -----------
const ipm = { scope: "site", cidr: null, data: null, sel: null, tenant: null, f: null, want: null, form: null };
const IP_KIND = {
  infra: __("brána / infrastruktura"), static: __("rezervace (statický lease)"), dynamic: __("DHCP dynamicky"),
  manual: __("ručně nastavená (jen v ARP)"), reserved: __("vyhrazená v controlleru"), conflict: __("konflikt"), free: __("volná"), pool: __("volná v DHCP poolu"),
};
const IP_SHORT = { infra: __("infrastruktura"), static: __("rezervace"), dynamic: __("dynamicky"), manual: __("ručně"), reserved: __("vyhrazená"), conflict: __("konflikt") };
const IP_NET_KIND = { dhcp: "DHCP", relay: __("DHCP relay"), manual: __("ručně"), wan: __("veřejné / WAN"), note: __("jen v evidenci") };
const IP_WARN = { conflict: __("konflikty"), manual_in_pool: __("ručně v poolu"), stale: __("nevídané 90 dní"), reserved: __("vyhrazené") };
const ipInt = (ip) => String(ip).split(".").reduce((a, x) => a * 256 + (Number(x) || 0), 0);
const ipStr = (n) => [24, 16, 8, 0].map((b) => Math.floor(n / 2 ** b) % 256).join(".");
function ipInCidr(ip, cidr) {
  const [net, len] = String(cidr).split("/"), size = 2 ** (32 - Number(len));
  const base = Math.floor(ipInt(net) / size) * size, n = ipInt(ip);
  return n >= base && n < base + size;
}
async function loadIpam() {
  if (!tenantId || !siteId()) return;
  $("ip-scope-site").className = ipm.scope === "site" ? "active" : ""; $("ip-scope-all").className = ipm.scope === "all" ? "active" : "";
  for (const id of ["ip-map-card", "ip-list-card", "ip-detail", "ip-free", "ip-find"]) $(id).hidden = ipm.scope !== "site";
  $("ip-tenant").hidden = ipm.scope !== "all";
  $("ip-subnets").hidden = $("ip-add-net").hidden = ipm.scope !== "site";
  if (ipm.scope === "all") return loadIpTenant();
  const site = siteId();
  let d;
  try { d = await api("GET", `/tenants/${tenantId}/sites/${site}/ipam${ipm.cidr ? "?cidr=" + encodeURIComponent(ipm.cidr) : ""}`); }
  catch (e) { if (ipm.cidr) { ipm.cidr = null; return loadIpam(); } return msg(e.message, true); }
  if (site !== siteId()) return;
  if (ipm.want && d.selected && !ipInCidr(ipm.want, d.selected.cidr)) {
    const hit = d.subnets.find((x) => ipInCidr(ipm.want, x.cidr));
    if (hit && hit.cidr !== ipm.cidr) { ipm.cidr = hit.cidr; return loadIpam(); }
  }
  ipm.data = d; ipm.cidr = d.selected ? d.selected.cidr : null;
  if (ipm.want) { ipm.sel = ipm.want; ipm.want = null; }
  else if (!ipm.sel || !d.selected || !ipInCidr(ipm.sel, d.selected.cidr)) ipm.sel = null;
  renderIpam();
}
function renderIpam() {
  const d = ipm.data; if (!d) return;
  // subnets on the left
  const box = $("ip-subnets"); box.textContent = "";
  if (!d.subnets.length) box.appendChild(el("p", __("Žádná podsíť – zařízení lokality zatím nemají v inventuře adresy rozhraní."), "muted small"));
  for (const n of d.subnets) {
    const b = el("button", null, "ip-net" + (n.cidr === ipm.cidr ? " sel" : "")); b.type = "button";
    const h = el("div", null, "ip-net-h"); h.append(el("b", n.name || n.cidr), el("span", n.vlan_id ? "VLAN " + n.vlan_id : "", "muted"), el("small", IP_NET_KIND[n.kind] || n.kind, "muted ip-net-k"));
    const pct = n.pct;
    const r = el("div", null, "ip-net-r"); r.append(el("span", n.cidr, "mono"), el("span", pct != null ? pct + " %" : "", "ip-net-p"));
    const bar = el("span", null, "dz-track ip-net-bar"), fill = el("i", "", pct >= (d.pool_rule || {}).pct ? "bad" : pct >= 75 ? "warn" : ""); fill.style.width = Math.min(100, pct || 0) + "%"; bar.appendChild(fill);
    b.append(h, r, bar);
    if (n.pool_pct != null && d.pool_rule && n.pool_pct >= d.pool_rule.pct) b.appendChild(el("small", __`pool dochází (${n.pool_pct} % z poolu)`, "dz-warn-t"));
    if (n.kind === "note" && n.note) b.appendChild(el("small", n.note, "muted"));
    b.title = n.pool_pct != null ? __`obsazeno ${n.used} z ${n.size} adres · DHCP pool ${n.pool_pct} %` : __`obsazeno ${n.used} z ${n.size} adres`;
    b.addEventListener("click", () => { ipm.cidr = n.cidr; ipm.sel = null; ipm.f = null; loadIpam(); });
    box.appendChild(b);
  }
  $("ip-add-net").hidden = !canManage();
  const s = d.selected;
  $("ip-map-card").hidden = $("ip-list-card").hidden = !s;
  if (!s) { for (const id of ["ip-detail", "ip-free"]) $(id).textContent = ""; renderIpFind(); return; }
  const net = d.subnets.find((x) => x.cidr === s.cidr) || { name: s.cidr };
  // header and map
  const head = $("ip-head"); head.textContent = "";
  head.append(el("b", (net.name || s.cidr) + (net.vlan_id ? " · VLAN " + net.vlan_id : "")), el("span", s.cidr, "mono"),
    el("span", [s.gateway ? __`brána ${s.gateway}` + (net.router ? ` (${net.router})` : "") : null, s.pool.length ? __`DHCP pool ${s.pool.join(", ")}` : null,
      __`${s.used} obsazeno z ${s.size} · ${s.pct} %`].filter(Boolean).join(" · "), "muted"));
  if (s.servers.length) {
    const go = el("button", __("DHCP server a options →"), "ux-link dz-more"); go.type = "button";
    go.addEventListener("click", async () => { showView("settings"); activateSub("settings", "net"); await loadNetworks(); await loadLeases(s.servers[0].device_id, s.servers[0].server); });
    head.appendChild(go);
  }
  const map = $("ip-map"); map.textContent = "";
  const legend = $("ip-legend"); legend.textContent = "";
  if (!s.map) map.appendChild(el("p", __("Mapa adres jen pro podsítě do /22 – tady použij tabulku a hledání."), "muted small"));
  else {
    const first = ipInt(s.map.first), by = new Map(s.addresses.map((a) => [a.ip, a]));
    s.map.cells.forEach((k, i) => {
      const ip = ipStr(first + i), a = by.get(ip);
      const c = el("button", String((first + i) % 256), "ip-cell k-" + k + (ip === ipm.sel ? " sel" : "")); c.type = "button";
      c.title = `${ip} · ${IP_KIND[k] || k}` + (a && a.name ? ` · ${a.name}` : "");
      c.addEventListener("click", () => { ipm.sel = ip; renderIpam(); });
      map.appendChild(c);
    });
    for (const k of ["infra", "static", "dynamic", "manual", "reserved", "conflict", "free", "pool"]) {
      const l = el("span", null, "ip-lg"); l.append(el("i", "", "ip-cell k-" + k), el("span", IP_KIND[k])); legend.appendChild(l);
    }
  }
  // filtry a tabulka
  const chips = $("ip-chips"); chips.textContent = "";
  const sm = s.summary, counts = { conflict: sm.conflicts, manual_in_pool: sm.manual_in_pool, stale: sm.stale, reserved: sm.reserved };
  for (const [k, lab] of Object.entries(IP_WARN)) {
    if (!counts[k]) continue;
    const b = el("button", `${lab} ${counts[k]}`, "chip small" + (ipm.f === k ? " on" : "")); b.type = "button";
    b.addEventListener("click", () => { ipm.f = ipm.f === k ? null : k; renderIpam(); });
    chips.appendChild(b);
  }
  const rows = s.addresses.filter((a) => !ipm.f || (ipm.f === "reserved" ? a.kind === "reserved" || a.reserve : a.warnings.includes(ipm.f)));
  $("ip-n").textContent = String(rows.length);
  const t = el("table", null, "so-t ip-t"), th = el("tr");
  for (const h of [__("Stav"), "IP", "MAC", __("Jméno"), __("Kde"), __("Naposledy"), __("Poznámka")]) th.appendChild(el("th", h));
  const thead = el("thead"); thead.appendChild(th); t.appendChild(thead);
  const tb = el("tbody");
  for (const a of rows) {
    const k = a.conflict ? "conflict" : a.kind;
    const tr = el("tr", null, (a.conflict ? "bad" : "") + (a.ip === ipm.sel ? " sel" : ""));
    const st = el("td"); st.appendChild(el("span", IP_SHORT[k] || k, "ip-pill k-" + k)); tr.appendChild(st);
    tr.appendChild(el("td", a.ip, "mono"));
    const mac = el("td", null, "mono");
    mac.appendChild(document.createTextNode(a.conflict ? __`${a.conflict.length} MAC` : (a.macs[0] || "–")));
    if (a.random) mac.appendChild(el("small", " " + __("náhodná"), "muted"));
    tr.appendChild(mac);
    tr.appendChild(el("td", a.name || (a.reserve ? a.reserve.note : "") || "–"));
    tr.appendChild(el("td", a.where ? [a.where.device, a.where.port || a.where.ssid].filter(Boolean).join(" · ") : "–"));
    const seen = el("td", a.seen ? fmtTime(a.seen) : "–", a.warnings.includes("stale") ? "dz-warn-t" : "");
    tr.appendChild(seen);
    tr.appendChild(el("td", a.note || (a.reserve && a.kind !== "reserved" ? __("vyhrazená:") + " " + a.reserve.note : ""), "muted"));
    tr.addEventListener("click", () => { ipm.sel = a.ip; renderIpam(); });
    tb.appendChild(tr);
  }
  t.appendChild(tb);
  const tw = $("ip-table"); tw.textContent = ""; tw.appendChild(t);
  if (!rows.length) tw.appendChild(el("p", __("Nic neodpovídá filtru."), "muted small"));
  renderIpDetail(); renderIpFree(); renderIpFind();
}
// detail of the selected address: who has it, a conflict with a proposed solution, actions
function renderIpDetail() {
  const box = $("ip-detail"), s = ipm.data.selected; box.textContent = "";
  box.appendChild(el("div", __("Adresa"), "dz-head"));
  if (!ipm.sel) { box.appendChild(el("p", __("Klikni na adresu v mapě nebo v tabulce."), "muted small")); return; }
  const a = s.addresses.find((x) => x.ip === ipm.sel);
  const h = el("div", null, "ip-d-h"); h.appendChild(el("b", ipm.sel));
  const k = a ? (a.conflict ? "conflict" : a.kind) : null;
  h.appendChild(el("span", k ? IP_SHORT[k] : __("volná"), "ip-pill k-" + (k || "free")));
  box.appendChild(h);
  const acts = el("div", null, "ip-acts");
  const op = canOperate();
  if (!a) {
    const inPool = s.pool.some((r) => { const [x, y] = r.split("-"); return ipInt(ipm.sel) >= ipInt(x) && ipInt(ipm.sel) <= ipInt(y); });
    box.appendChild(el("p", inPool ? __("Volná, ale v DHCP poolu – server ji může kdykoli přidělit. Pro pevnou adresu vyber raději adresu mimo pool.") : __("Nikdo ji teď nemá a není vyhrazená."), "muted small"));
    if (op) acts.append(actBtn(__("Vyhradit…"), () => ipReserveForm(ipm.sel), "small"), s.servers.length ? actBtn(__("Rezervovat v DHCP…"), () => ipDhcpReserve(ipm.sel, ""), "small secondary") : null);
  } else {
    if (a.conflict) {
      box.appendChild(el("p", __("Stejná IP na víc MAC adresách (ARP, leases a klienti za poslední hodinu):"), "muted small"));
      for (const m of a.conflict) {
        const c = el("div", null, "ip-mac");
        c.append(el("b", m.name || "?"), el("span", m.mac, "mono"), el("small", [m.where, m.seen ? fmtTime(m.seen) : null].filter(Boolean).join(" · "), "muted"));
        box.appendChild(c);
      }
      if (s.free.length) box.appendChild(el("p", __`Návrh: jednomu z nich dej rezervaci ${s.free[0]} (mimo pool, nevídaná 30 dní) a přenastav ho.`, "small"));
    } else {
      const kv = (k2, v) => { if (!v) return; const r = el("div", null, "pm-kv"); r.append(el("span", k2, "muted"), el("span", v)); box.appendChild(r); };
      kv(__("Jméno"), a.name); kv("MAC", a.macs.join(", ") + (a.vendor ? ` · ${a.vendor}` : ""));
      kv(__("Kde"), a.where ? [a.where.device, a.where.port || a.where.ssid].filter(Boolean).join(" · ") : "");
      kv(__("Naposledy"), a.seen ? fmtTime(a.seen) : ""); kv(__("Poznámka"), a.note);
      kv(__("DHCP server"), a.server ? a.server.server : "");
    }
    if (a.warnings.includes("manual_in_pool")) box.appendChild(el("p", "▲ " + __("Ručně nastavená IP leží v DHCP poolu – server ji může přidělit jinému."), "dz-warn-t small"));
    if (a.warnings.includes("stale")) box.appendChild(el("p", "▲ " + __("Rezervace, kterou controller 90 dní neviděl – zvaž uvolnění (nic se nemaže samo)."), "dz-warn-t small"));
    if (a.reserve) {
      box.appendChild(el("p", __`Vyhrazeno ${a.reserve.from}–${a.reserve.to}: ${a.reserve.note || "–"}` + (a.reserve.until ? " · " + __`do ${a.reserve.until}` : ""), "small"));
      if (op) acts.appendChild(actBtn(__("Zrušit vyhrazení"), async () => {
        if (!(await ask(__`Zrušit vyhrazení ${a.reserve.from}–${a.reserve.to}? Jde jen o záznam v controlleru.`, __("Zrušit vyhrazení")))) return;
        try { await api("DELETE", `/tenants/${tenantId}/ipam/reserve/${a.reserve.id}`); msg(__("Vyhrazení zrušeno")); loadIpam(); } catch (e) { msg(e.message, true); }
      }, "small secondary"));
    }
    const mac = a.conflict ? null : a.macs[0];
    if (op && mac && (a.kind === "dynamic" || a.kind === "manual") && s.servers.length) acts.appendChild(actBtn(__("Rezervovat v DHCP…"), () => clientDhcp({ mac }), "small"));
    if (mac) {
      const go = el("button", __("Klient →"), "small secondary"); go.type = "button";
      go.addEventListener("click", () => openInsight(mac)); acts.appendChild(go);
    }
  }
  box.appendChild(acts);
  if (op) box.appendChild(el("p", __("Rezervace v DHCP jde přes náhled změny s pojistkou (jen řízená brána). Ručně nastavenou IP na zařízení klienta controller nezmění."), "muted small"));
  if (ipm.form) box.appendChild(ipm.form);
}
// DHCP reservation: the lease editor in Settings → Networks with the address prefilled
async function ipDhcpReserve(ip, mac) {
  const s = ipm.data.selected, srv = s.servers[0]; if (!srv) return;
  showView("settings"); activateSub("settings", "net");
  await loadNetworks(); await loadLeases(srv.device_id, srv.server);
  if (!leaseCtx) return;
  leaseCtx.edit = { mac: "", ip, presetMac: mac || "" };
  renderLeases();
}
function ipReserveForm(from) {
  const f = el("form", null, "ip-form");
  const inp = (label, attrs) => { const l = el("label", label + " "), i = el("input"); Object.assign(i, attrs); l.appendChild(i); f.appendChild(l); return i; };
  const a = inp(__("Od"), { value: from, required: true }), b = inp(__("Do (volitelně)"), { value: "" }), n = inp(__("Poznámka"), { maxLength: 200 }), u = inp(__("Platí do (volitelně)"), { type: "date" });
  const row = el("div", null, "ip-form-acts"), ok = el("button", __("Vyhradit"), "small primary"), no = el("button", __("Zrušit"), "small secondary");
  ok.type = "submit"; no.type = "button"; row.append(ok, no); f.appendChild(row);
  f.appendChild(el("p", __("Jen záznam v controlleru (kdo, proč, do kdy) – do zařízení se nic nezapisuje."), "muted small"));
  no.addEventListener("click", () => { ipm.form = null; renderIpDetail(); });
  f.addEventListener("submit", async (e) => {
    if (e && e.preventDefault) e.preventDefault();
    try {
      await api("POST", `/tenants/${tenantId}/sites/${siteId()}/ipam/reserve`, { ip_from: a.value.trim(), ip_to: b.value.trim() || null, note: n.value.trim(), until: u.value || null });
      ipm.form = null; msg(__("Adresa vyhrazena")); loadIpam();
    } catch (err) { msg(err.message, true); }
  });
  ipm.form = f; renderIpDetail();
}
function renderIpFree() {
  const box = $("ip-free"), s = ipm.data.selected; box.textContent = "";
  box.appendChild(el("div", __("Volné adresy"), "dz-head"));
  box.appendChild(el("p", __("Mimo DHCP pool a nikdo je 30 dní neměl (ARP, leases, klienti)."), "muted small"));
  if (!s.free.length) { box.appendChild(el("p", __("V podsíti není volná adresa mimo pool."), "dz-warn-t small")); return; }
  const r = el("div", null, "ip-freelist");
  for (const ip of s.free) { const b = el("button", ip, "chip small mono"); b.type = "button"; b.addEventListener("click", () => { ipm.sel = ip; renderIpam(); }); r.appendChild(b); }
  box.appendChild(r);
}
// findings: conflicts, manual IPs in the pool, old reservations, a full pool, overlap with another site
function renderIpFind() {
  const box = $("ip-find"), d = ipm.data; box.textContent = "";
  box.appendChild(el("div", __("Zjištění"), "dz-head"));
  const items = [];
  for (const o of d.overlaps || []) items.push(["bad", __("Překryv podsítí"), __`${o.cidr} (${o.name}) se překrývá s ${o.other.cidr} v lokalitě ${o.other.site} – vadí, až se lokality propojí VPN`]);
  for (const n of d.subnets) if (n.pool_pct != null && d.pool_rule && d.pool_rule.enabled && n.pool_pct >= d.pool_rule.pct) items.push(["warn", __`Pool ${n.name || n.cidr} dochází`, __`${n.pool_pct} % (práh ${d.pool_rule.pct} % – Nastavení → Upozornění)`]);
  const s = d.selected;
  if (s) {
    if (s.summary.conflicts) items.push(["bad", __`Konflikty adres: ${s.summary.conflicts}`, __("stejná IP na víc MAC")]);
    if (s.summary.manual_in_pool) items.push(["warn", __`Ručně nastavená IP v DHCP poolu: ${s.summary.manual_in_pool}`, __("DHCP ji může přidělit jinému")]);
    if (s.summary.stale) items.push(["info", __`Rezervace nevídané 90 dní: ${s.summary.stale}`, __("uvolnit? (jen návrh, nic se nesmaže samo)")]);
  }
  if (!items.length) { box.appendChild(el("p", "✓ " + __("Bez zjištění"), "dz-allok small")); return; }
  for (const [c, t, sub] of items) {
    const r = el("div", null, "ip-find-r"); const tx = el("span"); tx.append(el("b", t), el("small", sub, "muted"));
    r.append(el("i", "", "dz-dot " + c), tx); box.appendChild(r);
  }
}
// the whole customer: plan (supernets), overlaps and subnets of all sites
async function loadIpTenant() {
  let d;
  try { d = await api("GET", `/tenants/${tenantId}/ipam`); } catch (e) { return msg(e.message, true); }
  ipm.tenant = d;
  const box = $("ip-tenant"); box.textContent = "";
  const plan = el("section", null, "dz-card"); plan.appendChild(el("div", __("Plán zákazníka"), "dz-head"));
  plan.appendChild(el("p", __("Rozsah, ze kterého se přidělují podsítě lokalitám. Pomůže najít volný blok a odhalit překryvy před propojením lokalit."), "muted small"));
  for (const p of d.plans) {
    const r = el("div", null, "ip-plan");
    const h = el("div", null, "ip-net-h"); h.append(el("b", p.name || p.cidr), el("span", p.cidr, "mono"), el("span", __`obsazeno ${p.used_pct} %`, "muted"));
    if (canManage()) h.appendChild(actBtn(__("Odebrat"), async () => {
      if (!(await ask(__`Odebrat plán ${p.cidr} z evidence?`, __("Odebrat")))) return;
      try { await api("DELETE", `/tenants/${tenantId}/ipam/subnets/${p.id}`); loadIpam(); } catch (e) { msg(e.message, true); }
    }, "small secondary"));
    const bar = el("div", null, "ip-plan-bar"), size = 2 ** (32 - Number(p.cidr.split("/")[1])), base = ipInt(p.cidr.split("/")[0]);
    for (const b of p.blocks) {
      const bs = 2 ** (32 - Number(b.cidr.split("/")[1])), i = el("i", "", "ip-plan-b"); i.title = `${b.site}: ${b.cidr}`;
      i.style.left = ((ipInt(b.cidr.split("/")[0]) - base) / size * 100) + "%"; i.style.width = Math.max(0.6, bs / size * 100) + "%"; bar.appendChild(i);
    }
    r.append(h, bar, el("small", (p.sites.length ? p.sites.join(" · ") : __("zatím žádná lokalita")) + (p.next ? " · " + __`další volná /24: ${p.next}` : ""), "muted"));
    plan.appendChild(r);
  }
  if (!d.plans.length) plan.appendChild(el("p", __("Zatím žádný plán."), "muted small"));
  if (canManage()) {
    const f = el("form", null, "ip-form ip-form-row"), c = el("input"), n = el("input");
    c.placeholder = "10.20.0.0/16"; c.required = true; c.setAttribute("aria-label", __("Rozsah plánu")); n.placeholder = __("Název"); n.maxLength = 60; n.setAttribute("aria-label", __("Název plánu"));
    const ok = el("button", __("Přidat plán"), "small"); ok.type = "submit"; f.append(c, n, ok);
    f.addEventListener("submit", async (e) => {
      if (e && e.preventDefault) e.preventDefault();
      try { await api("POST", `/tenants/${tenantId}/ipam/subnets`, { cidr: c.value.trim(), name: n.value.trim() }); loadIpam(); } catch (err) { msg(err.message, true); }
    });
    plan.appendChild(f);
  }
  box.appendChild(plan);
  const ov = el("section", null, "dz-card"); ov.appendChild(el("div", __("Překryvy mezi lokalitami"), "dz-head"));
  if (!d.overlaps.length) ov.appendChild(el("p", "✓ " + __("Podsítě lokalit se nepřekrývají."), "dz-allok small"));
  for (const o of d.overlaps) ov.appendChild(el("div", `${o.a.site} ${o.a.cidr} (${o.a.name}) ↔ ${o.b.site} ${o.b.cidr} (${o.b.name})`, "ip-find-r dz-bad-t"));
  box.appendChild(ov);
  const all = el("section", null, "dz-card"); all.appendChild(el("div", __`Podsítě všech lokalit (${d.subnets.length})`, "dz-head"));
  const t = el("table", null, "so-t ip-t"), th = el("tr");
  for (const h of [__("Lokalita"), __("Název"), "VLAN", __("Podsíť"), __("Typ"), "DHCP pool"]) th.appendChild(el("th", h));
  const thead = el("thead"); thead.appendChild(th); t.appendChild(thead);
  const tb = el("tbody");
  for (const n of d.subnets) {
    const tr = el("tr");
    for (const v of [n.site, n.name, n.vlan_id || "–", n.cidr, IP_NET_KIND[n.kind] || n.kind, n.pool_pct != null ? n.pool_pct + " %" : "–"]) tr.appendChild(el("td", String(v)));
    tr.addEventListener("click", () => ipGoSite(n.site_id, n.cidr, null));
    tb.appendChild(tr);
  }
  t.appendChild(tb); all.appendChild(t); box.appendChild(all);
}
// going to a site and subnet (from search or from the customer view)
function ipGoSite(site, cidr, ip) {
  ipm.scope = "site"; ipm.cidr = cidr; ipm.sel = null; ipm.want = ip; ipm.f = null;
  const sel = $("site-sel");
  if (site && sel.value !== site) { sel.value = site; sel.dispatchEvent(new Event("change")); }
  else loadIpam();
}
$("ip-scope-site").addEventListener("click", () => { ipm.scope = "site"; loadIpam(); });
$("ip-scope-all").addEventListener("click", () => { ipm.scope = "all"; loadIpam(); });
let ipSearchT = null;
$("ip-q").addEventListener("input", () => {
  clearTimeout(ipSearchT);
  const q = $("ip-q").value.trim(), box = $("ip-results");
  if (q.length < 2) { box.hidden = true; box.textContent = ""; return; }
  ipSearchT = setTimeout(async () => {
    let d;
    try { d = await api("GET", `/tenants/${tenantId}/ipam?q=${encodeURIComponent(q)}`); } catch (e) { return msg(e.message, true); }
    if ($("ip-q").value.trim() !== q) return;
    box.textContent = ""; box.hidden = false;
    if (!d.results.length) box.appendChild(el("p", __("Nic nenalezeno."), "muted small"));
    for (const r of d.results) {
      const b = el("button", null, "ip-res"); b.type = "button";
      b.append(el("b", r.ip || "–", "mono"), el("span", [r.name, r.mac].filter(Boolean).join(" · ")), el("small", r.site + (r.src === "reserve" ? " · " + __("vyhrazená") : ""), "muted"));
      b.addEventListener("click", () => { box.hidden = true; ipGoSite(r.site_id, null, r.ip); });
      box.appendChild(b);
    }
  }, 250);
});
$("ip-add-net").addEventListener("click", () => { $("ip-net-form").hidden = !$("ip-net-form").hidden; });
$("ip-nf-cancel").addEventListener("click", () => { $("ip-net-form").hidden = true; });
$("ip-net-form").addEventListener("submit", async (e) => {
  if (e && e.preventDefault) e.preventDefault();
  const v = $("ip-nf-vlan").value;
  try {
    await api("POST", `/tenants/${tenantId}/sites/${siteId()}/ipam/subnets`, { cidr: $("ip-nf-cidr").value.trim(), name: $("ip-nf-name").value.trim(), vlan_id: v ? Number(v) : null, note: $("ip-nf-note").value.trim() });
    $("ip-net-form").hidden = true; ipm.cidr = $("ip-nf-cidr").value.trim(); msg(__("Podsíť přidána do evidence")); loadIpam();
  } catch (err) { msg(err.message, true); }
});
$("ip-csv").addEventListener("click", () => {
  const s = ipm.data && ipm.data.selected; if (!s) return;
  const q = (v) => '"' + String(v ?? "").replace(/"/g, '""') + '"';
  const lines = [["IP", __("Stav"), "MAC", __("Jméno"), __("Kde"), __("Naposledy"), __("Poznámka")].map(q).join(",")]
    .concat(s.addresses.map((a) => [a.ip, IP_KIND[a.conflict ? "conflict" : a.kind], a.macs.join(" "), a.name, a.where ? [a.where.device, a.where.port || a.where.ssid].filter(Boolean).join(" ") : "",
      a.seen ? new Date(a.seen).toISOString() : "", a.note || (a.reserve ? a.reserve.note : "")].map(q).join(",")));
  const a = el("a"); a.href = URL.createObjectURL(new Blob(["﻿" + lines.join("\r\n")], { type: "text/csv;charset=utf-8" }));
  a.download = `adresy-${s.cidr.replace(/[./]/g, "-")}.csv`; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
});

// --- Wi-Fi lokality --------------------------------------------------------------------

async function loadWifi() {
  try { renderWifi(await api("GET", `/tenants/${tenantId}/sites/${siteId()}/wifi`)); } catch (e) { msg(e.message, true); }
  loadRoaming();
}

// site CAPsMAN: where it runs and how to set it up (selection from the site's managed devices)
async function renderCapsmanCard() {
  const box = $("capsman-card"); box.textContent = "";
  let v;
  try { v = await api("GET", `/tenants/${tenantId}/sites/${siteId()}/intent`); } catch (_e) { return; }
  const host = v.intent && v.intent.wifi && v.intent.wifi.capsman_device_id;
  const hd = host && v.devices.find((d) => d.id === host);
  const managed = v.devices.filter((d) => d.managed);
  const t = el("div", null, "cm-text");
  if (hd) t.append(el("b", "📡 CAPsMAN lokality: " + hd.name), el("span", __(" · rádia AP řídí odsud; SSID a nasazení v Nastavení lokality → Wi-Fi"), "muted"));
  else if (!v.intent) t.append(el("b", __("CAPsMAN zatím není")), el("span", __(" – nejdřív nadefinuj sítě lokality (Nastavení lokality → Sítě)."), "muted"));
  else if (!managed.length) t.append(el("b", __("CAPsMAN zatím není")), el("span", __(" – může běžet jen na řízeném zařízení. Převezmi switch do řízení (detail → Řízení) nebo ho nasaď s výchozí konfigurací „switch + CAPsMAN“."), "muted"));
  else t.append(el("b", __("CAPsMAN zatím není")), el("span", __(" – vyber řízené zařízení, nejlépe páteřní switch."), "muted"));
  box.appendChild(t);
  if (v.intent && managed.length && canManage()) {
    const sel = el("select");
    const o0 = el("option", hd ? __("— vypnout CAPsMAN —") : __("— vyber zařízení —")); o0.value = ""; sel.appendChild(o0);
    for (const d of managed) { const o = el("option", `${d.name}${d.model ? " (" + d.model + ")" : ""}`); o.value = d.id; sel.appendChild(o); }
    sel.value = host || "";
    const b = el("button", hd ? __("Změnit") : __("Nastavit jako CAPsMAN"), "small"); b.type = "button";
    b.addEventListener("click", () => setCapsmanHost(sel.value || null));
    box.append(sel, b);
  }
}

async function setCapsmanHost(deviceId, siteOverride) {
  const sid = siteOverride || siteId();
  let v;
  try { v = await api("GET", `/tenants/${tenantId}/sites/${sid}/intent`); } catch (e) { return msg(e.message, true); }
  if (!v.intent) return msg(__("Lokalita nemá záměr – nejdřív nadefinuj sítě (Nastavení lokality → Sítě)"), true);
  const d = deviceId && v.devices.find((x) => x.id === deviceId);
  if (deviceId && (!d || !d.managed)) return msg(__("CAPsMAN může běžet jen na řízeném zařízení – nejdřív ho převezmi (detail → Řízení)"), true);
  const text = deviceId ? __`Nastavit ${d.name} jako CAPsMAN lokality?\n\nRádia všech AP s rolí „AP + switch“ pak řídí tento CAPsMAN. ` +
    __("Na zařízení se nic nezmění, dokud v Nastavení lokality → Wi-Fi nedáš „Nasadit Wi-Fi“.") : __("Vypnout CAPsMAN v záměru lokality?");
  if (!(await ask(text, deviceId ? __("Nastavit") : __("Vypnout")))) return;
  const wifi = { ...(v.intent.wifi || {}), capsman_device_id: deviceId || null };
  try {
    const r = await api("PUT", `/tenants/${tenantId}/sites/${sid}/intent`, { ...v.intent, wifi });
    msg(deviceId ? __`${d.name} je CAPsMAN lokality` : __("CAPsMAN vypnut v záměru"));
    showApply(r.apply);
    if (!$("view-settings").hidden && !$("wifiset-wrap").hidden) { renderCapsmanCard(); loadIntent(); }
  } catch (e) { msg(e.message, true); }
}

// foreign and spoofed APs from the radio scan (Air Marshal)
// --- channel and power optimization by measuring the surroundings ----------------------------------------
let rfoptData = null;

async function loadRfopt() {
  const box = $("rfopt-card"); box.textContent = ""; box.hidden = true;
  let v;
  try { v = await api("GET", `/tenants/${tenantId}/sites/${siteId()}/wifi/optimize`); } catch (e) { return; }
  rfoptData = v;
  box.hidden = false;
  const head = el("div", null, "rogue-head");
  head.appendChild(el("h3", __("Kanály a výkon")));
  if (canOperate()) {
    const b = el("button", __("Optimalizovat kanály"), "small primary"); b.type = "button";
    b.onclick = openRfopt;
    head.appendChild(b);
  }
  box.appendChild(head);
  const scanned = v.aps.filter((a) => a.scanned_at).length;
  box.appendChild(el("p", v.pinned
    ? __`Kanály jsou nastavené podle měření okolí z ${fmtTime(v.pinned.at)}.`
    : __`Kanály se rozdělují jen podle počtu AP. Měření okolí má ${scanned} z ${v.aps.length} AP` +
      (v.changes && scanned ? __` – optimalizace navrhuje ${v.changes} ${v.changes === 1 ? __("změnu") : v.changes < 5 ? __("změny") : __("změn")}.` : "."),
    "muted small"));
}

function renderRfopt() {
  const v = rfoptData;
  if (!v) return;
  const scanned = v.aps.filter((a) => a.scanned_at).length;
  $("rfopt-scan-state").textContent = __`Měření má ${scanned} z ${v.aps.length} AP` + (v.missing.length ? __` (chybí: ${v.missing.join(", ")})` : "");
  $("rfopt-sum").textContent = scanned
    ? __`Rušení ${v.before} → ${v.after} · ${v.changes ? `${v.changes} ${v.changes === 1 ? __("změna kanálu") : v.changes < 5 ? __("změny kanálu") : __("změn kanálu")}` : __("kanály beze změny")}`
    : __("Zatím bez měření – spusť „Změřit okolí“.");
  const tb = $("rfopt-rows"); tb.textContent = "";
  for (const i of v.items) {
    const tr = el("tr", null, i.change ? "" : "muted");
    const now = i.now.freq ? `${i.now.channel} / ${i.now.width} MHz` : "?";
    const tx = el("td", i.tx_power != null ? `${i.tx_power} dBm` : "max");
    tx.title = i.tx_reason || "";
    if (/výkon −/.test(i.tx_reason || "")) tx.className = "plan-new";
    const fr = el("td", String(i.foreign));
    if (i.strongest) fr.title = __`nejsilnější: ${i.strongest.ssid || __("(skryté)")} ${i.strongest.signal} dBm, kanál ${i.strongest.channel}`;
    tr.append(el("td", `${i.device || "?"}${i.scanned ? "" : __(" (bez měření)")}`), el("td", i.band === "5" ? "5 GHz" : "2,4 GHz"),
              el("td", now), el("td", `${i.new.channel} / ${i.new.width} MHz${i.new.dfs ? " · DFS" : ""}`, i.change ? "plan-new" : ""),
              el("td", `${i.now.cost != null ? i.now.cost : "?"} → ${i.new.cost}`), fr, tx);
    tb.appendChild(tr);
  }
  const ul = $("rfopt-notes"); ul.textContent = "";
  for (const n of v.notes) ul.appendChild(el("li", n));
  $("rfopt-reset").hidden = !v.pinned;
  $("rfopt-apply").disabled = !scanned;
}

async function refreshRfopt() {
  try {
    rfoptData = await api("GET", `/tenants/${tenantId}/sites/${siteId()}/wifi/optimize?lower_tx=${$("rfopt-tx").checked ? 1 : 0}`);
    renderRfopt();
  } catch (e) { msg(e.message, true); }
}

function openRfopt() { $("rfopt-dlg").hidden = false; renderRfopt(); }
$("rfopt-close").addEventListener("click", () => { $("rfopt-dlg").hidden = true; loadRfopt(); });
$("rfopt-tx").addEventListener("change", refreshRfopt);
$("rfopt-scan").addEventListener("click", async () => {
  const aps = (rfoptData ? rfoptData.aps : []).filter((a) => a.online);
  if (!aps.length) return msg(__("Žádné AP není online"), true);
  if (!(await ask(__`Změřit okolí ze ${aps.length} AP? Jedno po druhém, klienti se na každém na pár sekund odpojí.`))) return;
  const b = $("rfopt-scan"); b.disabled = true;
  let n = 0;
  for (const a of aps) {
    n += 1;
    $("rfopt-scan-state").textContent = __`Měřím ${a.device} (${n}/${aps.length})…`;
    try { await api("POST", `/tenants/${tenantId}/sites/${siteId()}/wifi/rogue`, { device_id: a.device_id }); }
    catch (e) { msg(`${a.device}: ${e.message}`, true); }
  }
  b.disabled = false;
  refreshRfopt();
});
$("rfopt-apply").addEventListener("click", async () => {
  const ch = rfoptData ? rfoptData.changes : 0;
  if (!(await ask(__`Nasadit optimalizované kanály${$("rfopt-tx").checked ? __(" a výkon") : ""}? ` +
                  (ch ? __("Při přeladění se klienti na dotčených AP krátce odpojí.") : __("Kanály se nemění, připne se jen současný stav."))))) return;
  try {
    const r = await api("POST", `/tenants/${tenantId}/sites/${siteId()}/wifi/optimize`, { lower_tx: $("rfopt-tx").checked });
    $("rfopt-dlg").hidden = true;
    msg(__`Optimalizace nasazena: rušení ${r.before} → ${r.after}`); showApply(r.apply); loadRfopt();
  } catch (e) { msg(e.message, true); }
});
$("rfopt-reset").addEventListener("click", async () => {
  if (!(await ask(__("Zrušit optimalizaci? Kanály se vrátí k rozdělení podle počtu AP.")))) return;
  try {
    const r = await api("POST", `/tenants/${tenantId}/sites/${siteId()}/wifi/optimize`, { action: "reset" });
    $("rfopt-dlg").hidden = true; showApply(r.apply); loadRfopt();
  } catch (e) { msg(e.message, true); }
});

async function loadRogue(radios) {
  const box = $("rogue-card"); box.textContent = "";
  const aps = new Map();
  for (const r of radios || []) if (r.device_id && !r.master) aps.set(r.device_id, r.device || r.device_id);
  const head = el("div", null, "rogue-head");
  head.appendChild(el("h3", __("Cizí a podvržená AP")));
  if (aps.size && canOperate()) {
    const sel = el("select"); sel.setAttribute("aria-label", __("AP ke skenu"));
    for (const [id, name] of aps) { const o = el("option", name); o.value = id; sel.appendChild(o); }
    const b = el("button", __("Skenovat okolí"), "small secondary"); b.type = "button";
    b.title = __("Rádia AP na ~8 s přepnou do skenu – klienti na nich se na chvíli odpojí");
    b.onclick = async () => {
      if (!(await ask(__`Skenovat okolí z ${aps.get(sel.value)}? Klienti na jeho rádiích se na pár sekund odpojí.`))) return;
      b.disabled = true;
      try {
        const r = await api("POST", `/tenants/${tenantId}/sites/${siteId()}/wifi/rogue`, { device_id: sel.value });
        msg(__`Sken: ${r.found} sítí – podvržených ${r.rogue}, sousedních ${r.neighbor}, našich ${r.own}`, r.rogue > 0);
        for (const e of r.errors || []) msg(e, true);
        loadRogue(radios);
      } catch (e) { msg(e.message, true); } finally { b.disabled = false; }
    };
    head.append(sel, b);
  }
  box.appendChild(head);
  let v;
  try { v = await api("GET", `/tenants/${tenantId}/sites/${siteId()}/wifi/rogue`); } catch (e) { return; }
  const list = v.bss || [];
  const rogue = list.filter((b) => b.kind === "rogue");
  const neigh = list.filter((b) => b.kind === "neighbor");
  if (!list.length) {
    box.appendChild(el("p", __("Zatím bez skenu. Spusť sken ručně, nebo zapni noční sken v Nastavení lokality → Wi-Fi."), "muted small"));
    return;
  }
  box.appendChild(el("p", __`${rogue.filter((b) => !b.acknowledged).length} podvržených (cizí AP s naším SSID) · ${neigh.length} sousedních sítí` +
                     __` · poslední sken ${fmtTime(list.reduce((a, b) => (a > b.last_seen ? a : b.last_seen), ""))}`,
                     rogue.some((b) => !b.acknowledged) ? "sev-error" : "muted"));
  const t = el("table", null, "mini");
  const th = el("tr"); for (const h of ["", "SSID", "BSSID", __("Kanál"), __("Signál"), __("Zabezpečení"), __("Viděl"), ""]) th.appendChild(el("th", h));
  t.appendChild(th);
  for (const b of [...rogue, ...neigh.slice(0, 30)]) {
    const tr = el("tr", null, b.kind === "rogue" && !b.acknowledged ? "rogue-row" : "");
    tr.append(el("td", b.kind === "rogue" ? (b.acknowledged ? __("známé") : __("⚠ podvržené")) : __("soused")), el("td", b.ssid || __("(skryté)")),
              el("td", b.bssid, "mono"), el("td", b.frequency ? `${chanNum(b.frequency)} · ${b.frequency}` : "–"),
              el("td", b.signal != null ? `${b.signal} dBm` : "–"), el("td", b.security || "–", "muted"), el("td", b.seen_by_name || ""));
    const td = el("td");
    if (b.kind === "rogue" && canManage()) {
      const a = el("button", b.acknowledged ? __("Zrušit označení") : __("Označit jako známé"), "small secondary"); a.type = "button";
      a.onclick = async () => {
        try { await api("POST", `/tenants/${tenantId}/sites/${siteId()}/wifi/rogue`, { bssid: b.bssid, ack: !b.acknowledged }); loadRogue(radios); }
        catch (e) { msg(e.message, true); }
      };
      td.appendChild(a);
    }
    tr.appendChild(td);
    t.appendChild(tr);
  }
  box.appendChild(t);
}

function renderWifi(w) {
  renderCapsmanCard();
  loadRfopt();
  loadRogue(w.radios);
  const sm = w.summary;
  $("wifi-summary").textContent = __`${sm.aps} zařízení, ${sm.radios} rádií, ${sm.clients} klientů` +
    (sm.ssids.length ? ` · SSID: ${sm.ssids.join(", ")}` : "");
  const ul = $("wifi-warn"); ul.textContent = "";
  for (const x of w.warnings) ul.appendChild(el("li", x.text, "sev-" + (x.severity === "info" ? "info" : "warning")));
  const tb = $("wifi-radios"); tb.textContent = "";
  for (const r of w.radios) {
    const tr = el("tr");
    if (r.disabled) tr.className = "muted";
    const sig = r.signal_avg != null ? `${r.signal_avg} / ${r.signal_min} dBm` : "";
    tr.append(el("td", r.device || "?"),
              el("td", r.interface + (r.master ? __` (virt. na ${r.master})` : "") + (r.capsman ? " · CAPsMAN" : "") +
                       (r.backbone ? " · " + __("bezdrátový spoj – mimo plán kanálů") : "") +
                       (r.disabled ? __(" · vypnuté") : !r.running ? __(" · neběží") : "")),
              el("td", r.ssid || ""), el("td", r.mode || ""), el("td", r.band || ""),
              el("td", r.freq_now ? `${chanNum(r.freq_now)} · ${r.freq_now} MHz${r.frequency === "auto" ? " (auto)" : ""}` : r.frequency || ""),
              el("td", r.width_now ? `${r.width_now} MHz` : r.width || ""), el("td", String(r.clients)),
              el("td", sig + (r.weak_clients ? __` (${r.weak_clients} slabých)` : ""),
                 r.signal_min != null && r.signal_min < -75 ? "warn" : ""));
    tb.appendChild(tr);
  }
  if (!w.radios.length) { const tr = el("tr"); const td = el("td", __("Žádná Wi-Fi rádia (inventura běží každých 5 min)"), "muted"); td.colSpan = 9; tr.appendChild(td); tb.appendChild(tr); }
  renderChannelPlan(w.channel_plan);
  const ct = $("wifi-caps"); ct.textContent = "";
  $("wifi-caps-h").hidden = $("wifi-caps-t").hidden = !w.caps.length;
  for (const c of w.caps) {
    const tr = el("tr");
    tr.append(el("td", c.controller || ""), el("td", c.identity || c.name || ""), el("td", c.address || ""),
              el("td", c.board || ""), el("td", c.version || ""), el("td", c.state || ""));
    ct.appendChild(tr);
  }
}

function chanNum(f) { return f < 3000 ? (f - 2407) / 5 : (f - 5000) / 5; }

function renderChannelPlan(p) {
  $("wifi-plan-wrap").hidden = !p || !p.items.length;
  if (!p || !p.items.length) return;
  const zm = p.changes === 1 ? __("změna") : p.changes < 5 ? __("změny") : __("změn");
  $("wifi-plan-sum").textContent = `· ${p.changes ? `${p.changes} ${zm}` : __("beze změn")}` +
    (p.before != null ? __` · překryvy kanálů ${p.before} → ${p.after}` : "");
  const tb = $("wifi-plan"); tb.textContent = "";
  for (const i of p.items) {
    const tr = el("tr", null, i.change ? "" : "muted");
    const now = i.now.freq ? `${i.now.channel} / ${i.now.width} MHz${i.now.auto ? " (auto)" : ""}` : "?";
    const nw = el("td", `${i.new.channel} / ${i.new.width} MHz${i.new.dfs ? " · DFS" : ""}`, i.change ? "plan-new" : "");
    const cmd = el("td");
    if (i.change && i.command) {
      const b = el("button", __("Kopírovat"), "small secondary"); b.type = "button";
      b.title = i.command;
      b.addEventListener("click", async () => {
        try { await navigator.clipboard.writeText(i.command); msg(__("Příkaz zkopírován")); } catch (e) { msg(i.command); }
      });
      cmd.appendChild(b);
    }
    tr.append(el("td", i.device || "?"), el("td", i.interface), el("td", i.band === "5" ? "5 GHz" : "2,4 GHz"),
              el("td", now), nw, el("td", i.change ? i.reasons.join("; ") : __("ponechat")), cmd);
    tb.appendChild(tr);
  }
  const ul = $("wifi-plan-notes"); ul.textContent = "";
  for (const n of p.notes) ul.appendChild(el("li", n));
}

// --- system state (superadmin) -------------------------------------------------------------

// --- notification targets (System → Notifications) ----------------------------------------------------
let ntData = { targets: [], tenants: [], language: "cs" }, ntEdit = null, ntTenantBoxes = [];
// which form fields belong to which target kind
const NT_FIELDS = { "nt-f-chat": ["telegram"], "nt-f-thread": ["telegram"], "nt-f-url": ["nextcloud_talk", "json", "email"], "nt-f-from": ["email"], "nt-f-to": ["email"] };
const NT_KIND = { telegram: "Telegram", slack: "Slack", nextcloud_talk: "Nextcloud Talk", email: __("E-mail"), json: __("Webhook") };
const NT_SECRET = { telegram: __("Token bota"), slack: __("Adresa webhooku"), nextcloud_talk: __("Tajemství bota"), email: __("Heslo k SMTP (nepovinné)"), json: __("Tajemství podpisu") };
const NT_HELP = {
  telegram: __("Bota založ v Telegramu u @BotFather a token vlož sem. Bota přidej do skupiny (nebo mu napiš) a ID konverzace zjistíš třeba přes @userinfobot; u skupin je záporné."),
  slack: __("Ve Slacku vytvoř příchozí webhook (Incoming Webhook) pro kanál a jeho celou adresu vlož do pole Adresa webhooku. Stejně funguje Mattermost a Rocket.Chat."),
  nextcloud_talk: __("Bota nainstaluj na serveru: occ talk:bot:install \"MikroTik\" \"<tajemství>\" \"https://adresa-controlleru\", povol ho v konverzaci a jako adresu zadej …/ocs/v2.php/apps/spreed/api/v1/bot/<token konverzace>/message."),
  email: __("Adresa serveru: smtps://uživatel@server:465 nebo smtp://uživatel@server:587 (šifrování je povinné)."),
  json: __("Na adresu se pošle JSON s upozorněním; hlavička X-MTC-Signature nese podpis HMAC-SHA256 těla tímto tajemstvím."),
};
const ntWhere = (t) => { const c = t.config || {}; return t.kind === "telegram" ? `Telegram · ${c.chat_id || ""}` : t.kind === "slack" ? "Slack" : t.kind === "email" ? (c.mail_to || []).join(", ") : `${NT_KIND[t.kind]} · ${(c.url || "").replace(/^https:\/\//, "").split("/")[0]}`; };
function ntState(t) {
  const s = t.status || {};
  if (!t.enabled) return [__("vypnuto"), "muted"];
  if (s.last_error) return [__`chyba: ${trServer(s.last_error)}`, "sev-error"];
  if (s.last_ok_at) return [__`v pořádku · naposledy ${new Date(s.last_ok_at).toLocaleString(LOCALE)}`, "sev-ok"];
  return [t.source === "file" ? "" : __("zatím nic neposláno – pošli zkoušku"), "muted"];
}
async function loadNotifyTargets() {
  try { ntData = await api("GET", "/system/notify-targets"); } catch (e) { return; }
  $("notify-card").hidden = false;
  const tb = $("nt-list"); tb.textContent = "";
  $("nt-empty").hidden = ntData.targets.length > 0;
  const sev = { info: __("info"), warning: __("varování"), critical: __("kritické") };
  for (const t of ntData.targets) {
    const tr = el("tr"), [label, cls] = ntState(t), c = t.config || {};
    const who = (c.tenants || []).length ? " · " + (c.tenants || []).map((id) => (ntData.tenants.find((x) => x.id === id) || {}).name || "?").join(", ") : "";
    tr.append(el("td", t.name), el("td", ntWhere(t) + who), el("td", sev[c.min_severity || "warning"]), el("td", label, cls));
    const act = el("td", null, "row-actions");
    if (t.source === "file") act.appendChild(el("span", __("z config.toml – jen ke čtení"), "muted small"));
    else {
      act.append(actBtn(__("Poslat zkoušku"), async () => {
        try { await api("POST", `/system/notify-targets/${t.id}/test`, {}); msg(__`${t.name}: zkušební zpráva odeslána`); } catch (e) { msg(e.message, true); }
        loadNotifyTargets();
      }, "small"), actBtn(__("Upravit"), () => ntOpen(t), "small secondary"), actBtn(__("Smazat"), async () => {
        if (!confirm(__`Smazat cíl ${t.name}?`)) return;
        try { await api("DELETE", `/system/notify-targets/${t.id}`); msg(__("Cíl smazán")); } catch (e) { msg(e.message, true); }
        loadNotifyTargets();
      }, "small danger"));
    }
    tr.appendChild(act); tb.appendChild(tr);
  }
}
function ntKindUi() {
  const k = $("nt-kind").value;
  for (const [id, kinds] of Object.entries(NT_FIELDS)) $(id).hidden = !kinds.includes(k);
  $("nt-secret-l").textContent = NT_SECRET[k]; $("nt-help").textContent = NT_HELP[k];
  $("nt-url-l").textContent = k === "email" ? __("Adresa SMTP serveru") : __("Adresa (https://…)");
}
function ntOpen(t) {
  ntEdit = t || null;
  const c = (t && t.config) || {};
  $("nt-title").textContent = t ? __`Upravit: ${t.name}` : __("Nový cíl notifikací");
  $("nt-kind").value = t ? t.kind : "telegram"; $("nt-kind").disabled = !!t;
  $("nt-name").value = t ? t.name : ""; $("nt-chat").value = c.chat_id || ""; $("nt-thread").value = c.thread_id || "";
  $("nt-url").value = c.url || ""; $("nt-from").value = c.mail_from || ""; $("nt-to").value = (c.mail_to || []).join(", ");
  $("nt-secret").value = ""; $("nt-sev").value = c.min_severity || "warning"; $("nt-enabled").checked = t ? t.enabled : true;
  const lang = $("nt-lang"); lang.textContent = "";
  const add = (v, text) => { const o = el("option", text); o.value = v; lang.appendChild(o); };
  add("", __`jako controller (${ntData.language})`);
  for (const l of (window.MTC_LANGS || [])) add(l.code, l.language);
  if (c.language && !(window.MTC_LANGS || []).some((l) => l.code === c.language)) add(c.language, c.language);
  lang.value = c.language || "";
  const box = $("nt-tenants"); box.textContent = ""; ntTenantBoxes = [];
  for (const x of ntData.tenants) {
    const l = el("label", null, "check"), i = el("input"); i.type = "checkbox"; i.value = x.id; i.checked = (c.tenants || []).includes(x.id);
    l.append(i, el("span", " " + x.name)); box.appendChild(l); ntTenantBoxes.push(i);
  }
  $("nt-tenants-box").hidden = ntData.tenants.length < 2;
  $("nt-keepsecret").hidden = !(t && t.has_secret);
  ntKindUi();
  $("nt-dlg").hidden = false;
}
function ntClose() { $("nt-dlg").hidden = true; ntEdit = null; }
$("nt-kind").addEventListener("change", ntKindUi);
$("nt-add").addEventListener("click", () => ntOpen(null));
$("nt-close").addEventListener("click", ntClose);
$("nt-cancel").addEventListener("click", ntClose);
$("nt-save").addEventListener("click", async () => {
  const k = $("nt-kind").value;
  const body = { name: $("nt-name").value.trim(), min_severity: $("nt-sev").value, language: $("nt-lang").value, enabled: $("nt-enabled").checked,
                 tenants: ntTenantBoxes.filter((i) => i.checked).map((i) => i.value) };
  if (k === "telegram") Object.assign(body, { chat_id: $("nt-chat").value.trim(), thread_id: $("nt-thread").value ? Number($("nt-thread").value) : null });
  if (k !== "telegram" && k !== "slack") body.url = $("nt-url").value.trim();
  if (k === "email") Object.assign(body, { mail_from: $("nt-from").value.trim(), mail_to: $("nt-to").value });
  if ($("nt-secret").value) body.secret = $("nt-secret").value;
  try {
    if (ntEdit) await api("PATCH", `/system/notify-targets/${ntEdit.id}`, body);
    else await api("POST", "/system/notify-targets", { kind: k, ...body });
    ntClose(); msg(__("Cíl uložen – pošli zkušební zprávu"));
  } catch (e) { msg(e.message, true); return; }
  loadNotifyTargets();
});
$("alerts-notify").addEventListener("click", () => openSub("settings", "setnt"));

async function loadSystem() {
  let s;
  try { s = await api("GET", "/system"); } catch (e) { return; }
  $("system-card").hidden = false;
  const w = s.worker;
  const wtxt = !w ? __("worker zatím nezapsal stav – běží? (systemctl status mtc-worker)")
    : w.stale ? __`worker NEBĚŽÍ – poslední kolo před ${Math.round(w.age_seconds / 60)} min (journalctl -u mtc-worker)`
    : __`worker běží (kolo ${w.tick}, před ${w.age_seconds} s)`;
  const dev = Object.entries(s.devices || {}).map(([k, v]) => `${k} ${v}`).join(", ") || __("žádná");
  const p = $("system-summary"); p.textContent = "";
  p.append(el("span", wtxt, !w || w.stale ? "sev-error" : ""),
           __` · zařízení: ${dev} · fronta příkazů: ${(s.commands.queued || 0)} čeká, ${(s.commands.sent || 0)} odesláno` +
           __` · otevřené alerty: ${Object.values(s.alerts || {}).reduce((a, b) => a + b, 0)}` +
           __` · DB ${(s.db_bytes / 1048576).toFixed(1)} MB · verze ${s.version}`);
  const tb = $("system-steps"); tb.textContent = "";
  for (const [name, st] of Object.entries((w && w.steps) || {})) {
    const tr = el("tr");
    tr.append(el("td", name), el("td", `${st.ms} ms`),
              el("td", st.error ? st.error : (st.result === null || st.result === undefined ? "ok" : String(st.result)),
                 st.error ? "sev-error" : ""));
    tb.appendChild(tr);
  }
}

$("system-refresh").addEventListener("click", () => loadSystem());

// command check against the console dictionary (cmdcheck.py) – the mode is set by the operator
const CMDCHECK_MODE = { block: __("zastavit plán s chybou"), warn: __("jen upozornit"), off: __("vypnuto") };
async function loadCmdcheck() {
  let c;
  try { c = await api("GET", "/system/cmdcheck"); } catch (_e) { return; }
  $("cmdcheck-card").hidden = false;
  const seg = $("cmdcheck-seg"); seg.textContent = "";
  for (const [k, lab] of Object.entries(CMDCHECK_MODE)) {
    const b = el("button", lab, c.mode === k ? "active" : ""); b.type = "button";
    b.addEventListener("click", async () => {
      try { await api("PUT", "/system/cmdcheck", { mode: k }); msg(__("Kontrola příkazů uložena")); loadCmdcheck(); } catch (e) { msg(e.message, true); }
    });
    seg.appendChild(b);
  }
}
// check result at the plan
function cmdcheckBox(r) {
  const box = el("div", null, "plan-check");
  if (!r) return box;
  if (r.errors && r.errors.length) {
    box.appendChild(el("b", __`Kontrola příkazů: ${r.errors.length} ${r.errors.length === 1 ? __("chyba") : __("chyb")}`, "sev-error"));
    const ul = el("ul");
    for (const e of r.errors.slice(0, 20)) {
      const what = e.kind === "arg" ? __`${e.path}: neznámý parametr „${e.name}“` : e.kind === "node" ? __`${e.path}: „${e.name}“ není menu ani příkaz` : __`${e.path}: neznámá položka „${e.name}“`;
      const li = el("li"); li.append(el("span", `${e.where === "revert" ? __("návrat") : __("změna")}: ${what}`), el("code", e.line)); ul.appendChild(li);
    }
    box.appendChild(ul);
  } else if (r.unchecked) {
    box.appendChild(el("span", __`Kontrola příkazů: ${r.checked} v pořádku, ${r.unchecked} nezkontrolováno (slovník zařízení není k dispozici${r.reason ? ": " + r.reason : ""})`, "muted"));
  } else {
    box.appendChild(el("span", __`Kontrola příkazů: ${r.checked} příkazů v pořádku (RouterOS ${r.version || "?"})`, "sev-ok"));
  }
  return box;
}

// --- controller backups (superadmin) ------------------------------------------------------

const BK_DAYS = [__("Po"), __("Út"), __("St"), __("Čt"), __("Pá"), __("So"), __("Ne")];
const BT_HELP = {
  nextcloud: __("Heslo aplikace vytvoříš v Nextcloudu: Nastavení → Zabezpečení → Vytvořit nové heslo aplikace."),
  gdrive: __("Google Cloud Console → API a služby: zapni Google Drive API, OAuth klient typu „TVs and Limited Input devices“. ")
    + __("Aplikaci přepni do produkce, jinak přihlášení po 7 dnech vyprší. Controller uvidí jen soubory, které sám vytvoří."),
  dropbox: __("Dropbox App Console → Create app: „Scoped access“, „App folder“, v Permissions zaškrtni files.content.write a files.content.read. ")
    + __("Stačí App key, tajemství aplikace se nezadává. Zálohy budou ve složce Aplikace/<název aplikace>."),
  onedrive: __("Microsoft Entra → Registrace aplikací: účty v libovolné organizaci i osobní, „Povolit toky veřejného klienta“ = Ano, ")
    + __("oprávnění Files.ReadWrite.AppFolder. Zálohy budou ve složce Aplikace/<název aplikace>."),
};
// retention in words: "14 latest + 12 monthly"
function retText(keep, weekly, monthly) {
  return [__`${keep} posledních`, weekly ? __`${weekly} týdenních` : "", monthly ? __`${monthly} měsíčních` : ""].filter(Boolean).join(" + ");
}
function bkRetSum() {
  const k = Number($("bk-keep").value) || 0, w = Number($("bk-weekly").value) || 0, m = Number($("bk-monthly").value) || 0;
  const yrs = m / 12;
  const reach = m ? (m % 12 === 0 ? (yrs === 1 ? __("1 rok") : yrs < 5 ? __`${yrs} roky` : __`${yrs} let`) : __`${m} měsíců`) : w ? __`${w} týdnů` : __`${k} záloh`;
  $("bk-ret-sum").textContent = __`Na serveru zůstane nejvýš ${k + w + m} záloh (${retText(k, w, m)}), nejstarší sahá asi ${reach} zpět. `
    + (w || m ? __("Z každého týdne a měsíce se nechává první záloha.") : "");
}
let bkTargets = [];
let btEdit = null;
const btPolls = {};

function bkDaysInit() {
  const box = $("bk-days");
  if (box.children.length) return;
  BK_DAYS.forEach((d, i) => {
    const l = el("label"); const c = el("input"); c.type = "checkbox"; c.id = "bk-day-" + (i + 1);
    l.append(c, d); box.appendChild(l);
  });
}

async function loadBackups() {
  let b;
  try { b = await api("GET", "/system/backups"); } catch (e) { return; }
  $("backup-card").hidden = false;
  bkDaysInit();
  const st = b.status || {};
  const last = b.backups[0];
  const plan = b.plan || {};
  const when = plan.enabled ? `${plan.days.length === 7 ? __("denně") : plan.days.map((d) => BK_DAYS[d - 1]).join(", ")} v ${plan.time}` : __("automaticky vypnuto");
  const txt = b.pending ? __("Záloha čeká na spuštění…")
    : st.state === "running" ? __("Záloha právě běží…")
    : st.state === "error" ? __`Poslední záloha selhala: ${st.error || "?"}`
    : last ? __`Poslední záloha ${fmtTime(last.at)} · ${when} · ponechává se ${retText(plan.keep || b.keep, plan.weekly, plan.monthly)} v ${b.dir}`
    : __`Zatím žádná záloha · ${when} · ponechává se ${retText(plan.keep || b.keep, plan.weekly, plan.monthly)} v ${b.dir}`;
  const p = $("backup-summary"); p.textContent = "";
  p.appendChild(el("span", txt, st.state === "error" ? "sev-error" : ""));
  const limit = (b.max_gap_hours || 24) + 6;
  const old = plan.enabled && last && (Date.now() - new Date(last.at).getTime()) > limit * 3600000;
  if (old) p.append(" ", el("span", __("· poslední záloha je starší, než plán dovoluje"), "sev-warning"));
  const al = $("backup-alerts"); al.textContent = "";
  for (const a of Object.values(b.alerts || {})) al.appendChild(el("li", a.message, a.severity === "critical" ? "sev-error" : "sev-warning"));
  // plan
  $("bk-en").checked = !!plan.enabled; $("bk-time").value = plan.time || "02:30"; $("bk-keep").value = plan.keep || 14;
  $("bk-weekly").value = plan.weekly || 0; $("bk-monthly").value = plan.monthly || 0; bkRetSum();
  for (let d = 1; d <= 7; d++) $("bk-day-" + d).checked = (plan.days || []).includes(d);
  // targets
  bkTargets = b.targets || [];
  renderTargets();
  const tb = $("backup-list"); tb.textContent = "";
  for (const x of b.backups) {
    const a = el("a", __("Stáhnout"));
    a.href = "/api/admin/system/backups/" + encodeURIComponent(x.name);
    a.setAttribute("download", x.name);
    const tr = el("tr");
    const dl = el("td"); dl.appendChild(a);
    tr.append(el("td", x.name, "mono"), el("td", fmtBytes(x.size)), el("td", fmtTime(x.at)), dl);
    tb.appendChild(tr);
  }
  $("backup-now").disabled = !!b.pending || st.state === "running";
  const uploading = bkTargets.some((t) => t.status.force);
  if (b.pending || st.state === "running" || uploading) setTimeout(() => { if (!$("backup-card").hidden) loadBackups(); }, 5000);
}

function targetState(t) {
  const s = t.status || {};
  if (!t.enabled) return [__("vypnuto"), "muted"];
  if (t.auth) return [null, ""];
  if (t.kind !== "nextcloud" && !t.authorized) return [s.auth_error ? __`nepřihlášeno – ${s.auth_error}` : __("nepřihlášeno"), "sev-warning"];
  if (s.force) return [__("odesílá se…"), ""];
  if (s.last_error) return [__`chyba: ${s.last_error}`, "sev-error"];
  if (s.last_ok_at) return [__("v pořádku"), "sev-ok"];
  return [__("čeká na první zálohu"), "muted"];
}

function renderTargets() {
  const tb = $("bt-list"); tb.textContent = "";
  for (const t of bkTargets) {
    const tr = el("tr");
    const where = t.status.where || (t.kind === "nextcloud" ? `${t.config.url} · ${t.config.folder}`
      : t.kind === "gdrive" ? __`Google Drive · ${t.config.folder}`
      : t.kind === "dropbox" ? __`Dropbox · složka aplikace${t.config.folder ? "/" + t.config.folder : ""}` : __("OneDrive · složka aplikace"));
    const [label, cls] = targetState(t);
    const stTd = el("td", label, cls);
    if (t.auth && t.auth.paste) {
      // Dropbox: open the link, approve and paste here the code Dropbox shows
      const a = el("a", __("1. Otevři Dropbox a povol přístup")); a.href = t.auth.url; a.target = "_blank"; a.rel = "noopener";
      const inp = el("input"); inp.placeholder = __("2. sem vlož kód z Dropboxu"); inp.className = "bt-paste"; inp.setAttribute("aria-label", __("Kód z Dropboxu"));
      const ok = el("button", __("Dokončit"), "small"); ok.type = "button";
      ok.addEventListener("click", async () => {
        try { await api("POST", `/system/backup-targets/${t.id}/code`, { code: inp.value.trim() }); msg(__`${t.name}: přihlášeno`); } catch (e) { msg(e.message, true); }
        loadBackups();
      });
      const box = el("div", null, "bt-pastebox"); box.append(a, inp, ok); stTd.textContent = ""; stTd.appendChild(box);
    } else if (t.auth) {
      stTd.append(__("Zadej kód "), el("span", t.auth.user_code, "bt-code"), " na ");
      const a = el("a", t.auth.url); a.href = t.auth.url; a.target = "_blank"; a.rel = "noopener";
      stTd.append(a);
      pollTarget(t);
    }
    const s = t.status || {};
    const lastTd = el("td", s.last_ok_at ? fmtTime(s.last_ok_at) : "–");
    if (s.last_file) lastTd.title = s.last_file + (s.last_size ? ` (${fmtBytes(s.last_size)})` : "");
    const acts = el("div", null, "bt-acts");
    const btn = (label, fn, sec = true) => { const x = el("button", label, "small" + (sec ? " secondary" : "")); x.type = "button";
      x.addEventListener("click", fn); acts.appendChild(x); return x; };
    if (t.kind !== "nextcloud" && !t.auth) btn(t.authorized ? __("Přihlásit znovu") : __("Přihlásit"), () => targetAuth(t), !!t.authorized);
    if (t.kind === "nextcloud" || t.authorized) {
      btn(__("Test spojení"), () => targetCheck(t)).title = __("Zkusí přihlášení a složku, nic nenahrává");
      btn(__("Ověřit zálohu"), () => targetVerify(t), false).title = __("Zkontroluje, že poslední záloha v úložišti opravdu je a má správnou velikost");
      btn(__("Odeslat teď"), () => targetAction(t, "upload", __("Poslední záloha se odešle")));
    }
    btn(__("Upravit"), () => openTarget(t));
    btn("×", () => deleteTarget(t)).title = __("Smazat cíl");
    const actTd = el("td"); actTd.appendChild(acts);
    const nameTd = el("td", `${t.name} `);
    nameTd.append(el("span", `${t.kind_label} · ${retText(t.keep, t.weekly, t.monthly)}`, "muted"), el("br"), el("span", where, "muted small"));
    const v = s.verified, vTd = el("td", !v ? __("zatím neověřeno") : v.ok ? __`✓ záloha je v úložišti (${v.count} celkem)`
      : v.missing ? __("✗ poslední záloha v úložišti chybí") : v.size_ok === false ? __("✗ záloha má jinou velikost než na serveru") : __("na serveru zatím žádná záloha není"),
      !v ? "muted" : v.ok ? "sev-ok" : v.newest ? "sev-error" : "muted");
    if (v) { vTd.appendChild(el("small", " " + fmtTime(s.verified_at), "muted")); vTd.title = [v.newest, v.bytes ? __`v úložišti ${fmtBytes(v.bytes)}` : ""].filter(Boolean).join("\n"); }
    tr.append(nameTd, stTd, lastTd, vTd, actTd);
    tb.appendChild(tr);
  }
  $("bt-quick").hidden = bkTargets.length > 0;
  if (!bkTargets.length) {
    const tr = el("tr"); const td = el("td", __("Zatím se zálohuje jen na tento server. Přidej externí úložiště tlačítky nahoře."), "muted");
    td.colSpan = 5; tr.appendChild(td); tb.appendChild(tr);
  }
}

async function targetVerify(t) {
  try {
    const v = await api("POST", `/system/backup-targets/${t.id}/verify`, {});
    if (v.ok) msg(__`${t.name}: záloha ${v.newest} v úložišti je a velikost sedí (celkem ${v.count} záloh)`);
    else msg(v.missing ? __`${t.name}: poslední záloha ${v.newest} v úložišti chybí – zkus „Odeslat teď“` : v.newest ? __`${t.name}: záloha v úložišti má jinou velikost – odešli ji znovu` : __("Na serveru zatím žádná záloha není – nejdřív klikni na Zálohovat teď"), true);
  } catch (e) { msg(e.message, true); }
  loadBackups();
}
async function targetAction(t, action, okMsg) {
  try { await api("POST", `/system/backup-targets/${t.id}/${action}`, {}); if (okMsg) msg(okMsg); } catch (e) { msg(e.message, true); }
  loadBackups();
}
async function targetCheck(t) {
  try { const r = await api("POST", `/system/backup-targets/${t.id}/check`, {}); msg(__("Spojení v pořádku: ") + r.where); }
  catch (e) { msg(e.message, true); }
  loadBackups();
}
async function targetAuth(t) {
  try { await api("POST", `/system/backup-targets/${t.id}/auth`, {}); } catch (e) { msg(e.message, true); }
  loadBackups();
}
function pollTarget(t) {
  if (btPolls[t.id]) return;
  btPolls[t.id] = setTimeout(async () => {
    delete btPolls[t.id];
    if ($("backup-card").hidden) return;
    let r;
    try { r = await api("POST", `/system/backup-targets/${t.id}/poll`, {}); } catch (e) { msg(e.message, true); return; }
    if (r.state === "done") { msg(__`${t.name}: přihlášeno`); loadBackups(); }
    else if (r.state === "error") { msg(`${t.name}: ${r.error}`, true); loadBackups(); }
    else pollTarget(t);
  }, Math.max(5, (t.auth && t.auth.interval) || 5) * 1000);
}
async function deleteTarget(t) {
  if (!await ask(__`Smazat cíl ${t.name}? Zálohy, které už v cloudu jsou, zůstanou.`, __("Smazat"))) return;
  try { await api("DELETE", `/system/backup-targets/${t.id}`); msg(__("Cíl smazán")); } catch (e) { msg(e.message, true); }
  loadBackups();
}

function btKindUi() {
  const k = $("bt-kind").value;
  const show = (cls, on) => { for (const x of document.getElementsByClassName(cls)) x.hidden = !on; };
  show("bt-nc", k === "nextcloud"); show("bt-oauth", k !== "nextcloud"); show("bt-gd", k === "gdrive");
  show("bt-od", k === "onedrive"); show("bt-folder", k !== "onedrive");
  $("bt-cid-l").textContent = k === "onedrive" ? __("Application (client) ID") : k === "dropbox" ? __("App key") : __("Client ID");
  $("bt-folder").placeholder = k === "dropbox" ? __("volitelná podsložka") : "MikroTik-Controller";
  $("bt-help").textContent = BT_HELP[k];
}
function openTarget(t, kind) {
  btEdit = t || null;
  const c = (t && t.config) || {};
  $("bt-title").textContent = t ? __`Upravit: ${t.name}` : __("Nové externí úložiště");
  $("bt-kind").value = t ? t.kind : kind || "nextcloud"; $("bt-kind").disabled = !!t;
  $("bt-name").value = t ? t.name : ""; $("bt-keep").value = t ? t.keep : 14;
  $("bt-weekly").value = t ? t.weekly || 0 : 0; $("bt-monthly").value = t ? t.monthly || 0 : 0;
  $("bt-url").value = c.url || ""; $("bt-user").value = c.user || ""; $("bt-pass").value = "";
  $("bt-cid").value = c.client_id || ""; $("bt-csec").value = ""; $("bt-tenant").value = c.tenant || "";
  $("bt-folder").value = c.folder || "";
  $("bt-keepsecret").hidden = !t;
  btKindUi();
  $("bt-dlg").hidden = false;
}
function closeTarget() { $("bt-dlg").hidden = true; btEdit = null; }
$("bt-kind").addEventListener("change", btKindUi);
$("bt-add").addEventListener("click", () => openTarget(null));
for (const b of $("bt-quick").getElementsByTagName ? $("bt-quick").getElementsByTagName("button") : [])
  b.addEventListener("click", () => openTarget(null, b.getAttribute("data-kind")));
$("bt-close").addEventListener("click", closeTarget);
$("bt-cancel").addEventListener("click", closeTarget);
$("bt-save").addEventListener("click", async () => {
  const k = $("bt-kind").value;
  const body = { name: $("bt-name").value.trim(), keep: Number($("bt-keep").value), weekly: Number($("bt-weekly").value) || 0,
                 monthly: Number($("bt-monthly").value) || 0 };
  if (k === "nextcloud") Object.assign(body, { url: $("bt-url").value.trim(), user: $("bt-user").value.trim(),
    password: $("bt-pass").value, folder: $("bt-folder").value.trim() });
  if (k === "gdrive") Object.assign(body, { client_id: $("bt-cid").value.trim(), client_secret: $("bt-csec").value,
    folder: $("bt-folder").value.trim() });
  if (k === "onedrive") Object.assign(body, { client_id: $("bt-cid").value.trim(), tenant: $("bt-tenant").value.trim() || "common" });
  if (k === "dropbox") Object.assign(body, { client_id: $("bt-cid").value.trim(), folder: $("bt-folder").value.trim() });
  if (btEdit && k === "nextcloud" && !body.password) delete body.password;
  if (btEdit && k === "gdrive" && !body.client_secret) delete body.client_secret;
  try {
    if (btEdit) await api("PATCH", `/system/backup-targets/${btEdit.id}`, body);
    else {
      const r = await api("POST", "/system/backup-targets", { kind: k, ...body });
      if (k !== "nextcloud") await api("POST", `/system/backup-targets/${r.id}/auth`, {});
    }
    closeTarget();
    msg(k === "nextcloud" ? __("Cíl uložen – ověř spojení") : k === "dropbox" ? __("Uloženo – dokonči přihlášení: odkaz a pole pro kód jsou v tabulce") : __("Uloženo – dokonči přihlášení kódem v tabulce"));
  } catch (e) { msg(e.message, true); return; }
  loadBackups();
});

for (const id of ["bk-keep", "bk-weekly", "bk-monthly"]) $(id).addEventListener("input", bkRetSum);
for (const b of $("bk-plan").getElementsByTagName ? $("bk-plan").getElementsByTagName("button") : []) {
  const ret = b.getAttribute && b.getAttribute("data-ret");
  if (ret) b.addEventListener("click", () => { [$("bk-keep").value, $("bk-weekly").value, $("bk-monthly").value] = ret.split(","); bkRetSum(); });
}
$("bk-plan").addEventListener("submit", async (e) => {
  e.preventDefault();
  const days = [1, 2, 3, 4, 5, 6, 7].filter((d) => $("bk-day-" + d).checked);
  try {
    await api("PUT", "/system/backup-plan", { enabled: $("bk-en").checked, time: $("bk-time").value, days,
                                              keep: Number($("bk-keep").value), weekly: Number($("bk-weekly").value) || 0,
                                              monthly: Number($("bk-monthly").value) || 0 });
    msg(__("Plán záloh uložen"));
  } catch (err) { msg(err.message, true); }
  loadBackups();
});

$("backup-now").addEventListener("click", async () => {
  try { await api("POST", "/system/backups", {}); msg(__("Záloha spuštěna")); } catch (e) { msg(e.message, true); }
  loadBackups();
});

// --- HTTPS certificate (superadmin) ---------------------------------------------------------

// --- time and DNS for managed devices (NTP always from the controller) ----------------------------------
async function loadNetsvc() {
  let r;
  try { r = await api("GET", "/system/netsvc"); } catch (_e) { return; }
  $("ns-card").hidden = false;
  $("ns-ip").textContent = r.controller_ip;
  $("ns-ntp").value = r.netsvc.ntp_upstream.join(", ");
  $("ns-dns").value = r.netsvc.dns.join(", ");
  const st = r.status || {};
  $("ns-state").textContent = r.pending ? __("nastavuji NTP server…")
    : st.at ? (st.ok ? __`NTP server běží (${fmtTime(st.at)}), povoleno pro ${(st.allow || []).join(", ")}` : __`chyba: ${st.error}`) : "";
  $("ns-state").className = st.ok === false ? "sev-error small" : "muted small";
  if (r.pending) setTimeout(loadNetsvc, 3000);
}
$("ns-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const split = (v) => v.split(/[ ,;]+/).filter(Boolean);
  try {
    await api("PUT", "/system/netsvc", { ntp_upstream: split($("ns-ntp").value), dns: split($("ns-dns").value) });
    msg(__("Uloženo – NTP controlleru se přenastaví, DNS dostanou řízená zařízení při dalším sladění"));
    loadNetsvc();
  } catch (e) { msg(e.message, true); }
});

// --- Logs and diagnostics: the whole site (logs with filters and a timeline, findings, interfaces and VLANs, tools) ------
const LG_LEVEL = { err: __("chyba"), warn: __("varování"), info: __("info") };
const LG_GRP = { login: __("Přihlášení"), iface: __("Rozhraní a linky"), dhcp: "DHCP", wifi: "Wi-Fi", firewall: __("Firewall"), system: __("Systém a skripty") };
const lg = { dev: new Set(), lvl: new Set(["err", "warn"]), grp: new Set(), q: "", until: null, rows: [], data: null, sel: null, ax: null,
             axSite: null, timer: null, seq: 0, more: false, merge: true, live: true };
// jump from the device panel: the Logs section with the device preselected
function jumpLogs(devId) {
  closeDetail();
  lg.dev = new Set(devId ? [devId] : []); lg.lvl = new Set(["err", "warn", "info"]);
  openSub("logs", "logs");
}
function lgQuery(extra) {
  const p = [];
  if (lg.dev.size) p.push("dev=" + [...lg.dev].join(","));
  if (lg.lvl.size && lg.lvl.size < 3) p.push("lvl=" + [...lg.lvl].join(","));
  if (lg.grp.size) p.push("grp=" + [...lg.grp].join(","));
  if (lg.q) p.push("q=" + encodeURIComponent(lg.q));
  if (lg.until) p.push("until=" + encodeURIComponent(new Date(lg.until).toISOString()));
  if (extra) p.push(extra);
  return p.length ? "?" + p.join("&") : "";
}
async function loadSiteLogs(quiet) {
  if (!tenantId || !siteId()) return;
  const site = siteId(), seq = ++lg.seq;
  if (!lg.ax || lg.axSite !== site) {
    lg.axSite = site;
    lg.ax = timeAxis($("lg-tl"), {
      prefix: "lg-ax", maxHours: 24 * 30, title: __("Tažením, kolečkem nebo klikem se posuneš v čase – tabulka ukáže logy do té chvíle"),
      load: (back) => api("GET", `/tenants/${tenantId}/sites/${site}/logs?axis=1&hours=24${back ? "&back=" + back : ""}`),
      text: (e) => `${e.device}: ${e.text}`, sev: (e) => e.sev,
      onTime: (t) => { lg.until = t; loadSiteLogs(); },
    });
  } else if (!quiet && !lg.until) lg.ax.reload();
  let d;
  try { d = await api("GET", `/tenants/${tenantId}/sites/${site}/logs${lgQuery()}`); } catch (e) { if (!quiet) msg(e.message, true); return; }
  if (seq !== lg.seq || site !== siteId()) return;
  lg.data = d; lg.rows = d.logs || []; lg.more = lg.rows.length >= 300;
  renderLgFacets(); lgRender();
  clearTimeout(lg.timer);
  // live: new records every 15 s, only when the section is visible and the axis is at "now"
  lg.timer = setTimeout(() => {
    if (prefs.view === "logs" && !$("lgl-wrap").hidden && lg.live && !lg.until) loadSiteLogs(true);
  }, 15000);
}
function renderLgFacets() {
  const box = $("lg-facets"), d = lg.data || {}, f = d.facets || { device: {}, level: {}, grp: {} };
  box.textContent = "";
  const group = (title, items, set) => {
    const g = el("div", null, "lg-facet"); g.appendChild(el("div", title, "lg-fh"));
    for (const [k, label, n, dot] of items) {
      const row = el("label", null, "lg-fi"), cb = el("input"); cb.type = "checkbox"; cb.checked = set.has(k);
      cb.addEventListener("change", () => { if (cb.checked) set.add(k); else set.delete(k); lg.sel = null; loadSiteLogs(); });
      row.appendChild(cb);
      if (dot) row.appendChild(el("i", null, "lg-dot " + dot));
      row.append(el("span", label), el("span", n ? fmtCount(n) : "–", "muted"));
      g.appendChild(row);
    }
    box.appendChild(g);
  };
  group(__("Zařízení"), (d.devices || []).map((x) => [x.id, x.name, f.device[x.id] || 0]), lg.dev);
  group(__("Úroveň"), Object.entries(LG_LEVEL).map(([k, v]) => [k, v, f.level[k] || 0, "lv-" + k]), lg.lvl);
  group(__("Téma"), Object.entries(LG_GRP).map(([k, v]) => [k, v, f.grp[k] || 0]), lg.grp);
  box.appendChild(el("p", __("Počty za 24 h"), "muted small"));
}
// merging repeats: the same device and the same text in a row → one row "×N over …"
function lgMerged() {
  const out = [];
  for (const r of lg.rows) {
    const last = out[out.length - 1];
    if (lg.merge && last && last.device_id === r.device_id && last.message === r.message) { last.n += 1; last.first = r.at; continue; }
    out.push({ ...r, n: 1, first: r.at });
  }
  return out;
}
function lgSpan(a, b) {
  const m = Math.max(1, Math.round((new Date(a).getTime() - new Date(b).getTime()) / 60000));
  return m < 120 ? __`${m} min` : __`${Math.round(m / 60)} h`;
}
function lgRender() {
  const tb = $("lg-body"), d = lg.data || {}, rows = lgMerged();
  tb.textContent = "";
  const off = (d.devices || []).filter((x) => x.level === "off");
  const nl = $("lg-nolog"); nl.textContent = "";
  if (off.length) {
    const n = el("div", null, "lg-note");
    const names = off.slice(0, 4).map((x) => x.name).join(", ") + (off.length > 4 ? "…" : "");
    n.appendChild(el("span", __`Logy neposílá ${off.length} z ${(d.devices || []).length} zařízení (${names}) – controller od nich vidí jen to, co přečte při inventuře.`));
    if (canManage()) {
      const b = el("button", __("Zapnout posílání chyb a varování"), "small"); b.type = "button";
      b.addEventListener("click", async () => {
        b.disabled = true;
        let ok = 0;
        for (const x of off) { try { await api("POST", `/tenants/${tenantId}/devices/${x.id}/syslog`, { level: "errors" }); ok++; } catch (e) { msg(e.message, true); } }
        msg(__`Posílání logů se zapíná na ${ok} zařízeních`); loadSiteLogs();
      });
      n.appendChild(b);
    }
    nl.appendChild(n);
  }
  const n = fmtCount(lg.rows.length), keep = d.retention_days || 30;
  $("lg-sum").textContent = lg.until
    ? __`Logy do ${fmtClock(lg.until)}: ${n} záznamů, ${rows.length} řádků po sloučení · uchovává se ${keep} dní`
    : __`${n} záznamů, ${rows.length} řádků po sloučení · uchovává se ${keep} dní`;
  if (!rows.length) tb.appendChild(emptyRow(5, lg.q || lg.dev.size || lg.grp.size ? __("Filtru nic neodpovídá.") : __("Žádné záznamy.")));
  for (const r of rows) {
    const tr = el("tr", null, "lg-row" + (lg.sel === r.id ? " sel" : ""));
    const msgTd = el("td", null, "lg-msg"); msgTd.appendChild(el("span", r.message));
    if (r.n > 1) msgTd.appendChild(el("span", __`×${r.n} za ${lgSpan(r.at, r.first)}`, "lg-rep"));
    const dev = el("a", r.device); dev.href = "#";
    dev.addEventListener("click", (e) => { e.preventDefault(); e.stopPropagation(); openDetail(r.device_id); });
    const devTd = el("td"); devTd.appendChild(dev);
    tr.append(el("td", fmtClock(r.at), "muted lg-when"), devTd, el("td", null), el("td", LG_GRP[r.grp] || r.grp, "muted"), msgTd);
    tr.children[2].appendChild(el("span", LG_LEVEL[r.level] || r.level, "lg-lv lv-" + r.level));
    tr.addEventListener("click", () => { lg.sel = lg.sel === r.id ? null : r.id; lgRender(); });
    tb.appendChild(tr);
    if (lg.sel === r.id) tb.appendChild(lgDetail(r));
  }
  $("lg-more").hidden = !lg.more;
}
function fmtClock(t) {
  const d = new Date(t), today = new Date().toDateString() === d.toDateString();
  return d.toLocaleString(LOCALE, today ? { hour: "2-digit", minute: "2-digit", second: "2-digit" } : { day: "numeric", month: "numeric", hour: "2-digit", minute: "2-digit" });
}
function lgDetail(r) {
  const tr = el("tr", null, "lg-detail"), td = el("td"); td.colSpan = 5;
  td.appendChild(el("div", r.n > 1 ? __`${r.topics || "–"} · ${new Date(r.at).toLocaleString(LOCALE)} · ${r.n}× od ${fmtClock(r.first)}`
    : `${r.topics || "–"} · ${new Date(r.at).toLocaleString(LOCALE)}`, "muted small"));
  const acts = el("div", null, "lg-acts");
  const add = (label, fn) => { const b = el("button", label, "small secondary"); b.type = "button"; b.addEventListener("click", (e) => { e.stopPropagation(); fn(); }); acts.appendChild(b); };
  add(__("Co se dělo ±5 min na všech zařízeních"), () => {
    lg.dev.clear(); lg.grp.clear(); lg.lvl = new Set(["err", "warn", "info"]); lg.q = ""; $("lg-q").value = ""; lg.sel = null;
    lg.ax.go(new Date(r.at).getTime() + 5 * 60000);
  });
  add(__("Hledat stejný text"), () => { lg.q = r.message.slice(0, 60); $("lg-q").value = lg.q; lg.sel = null; loadSiteLogs(); });
  add(__("Jen toto zařízení"), () => { lg.dev = new Set([r.device_id]); lg.sel = null; loadSiteLogs(); });
  add(__("Otevřít zařízení"), () => openDetail(r.device_id));
  add(__("Kopírovat"), () => copyText(`${new Date(r.at).toISOString()} ${r.device} ${r.topics} ${r.message}`, __("Řádek")));
  td.appendChild(acts); tr.appendChild(td);
  return tr;
}
$("lg-q").addEventListener("input", () => {
  clearTimeout(lg.qt);
  lg.qt = setTimeout(() => { lg.q = $("lg-q").value.trim(); lg.sel = null; loadSiteLogs(); }, 300);
});
$("lg-clear").addEventListener("click", () => {
  lg.dev.clear(); lg.grp.clear(); lg.lvl = new Set(["err", "warn"]); lg.q = ""; $("lg-q").value = ""; lg.sel = null;
  if (lg.ax && lg.ax.time() != null) lg.ax.live(); else loadSiteLogs();
});
$("lg-merge").addEventListener("change", () => { lg.merge = $("lg-merge").checked; lgRender(); });
$("lg-live").addEventListener("change", () => { lg.live = $("lg-live").checked; if (lg.live) loadSiteLogs(true); });
$("lg-more").addEventListener("click", async () => {
  const last = lg.rows[lg.rows.length - 1]; if (!last) return;
  let d;
  try { d = await api("GET", `/tenants/${tenantId}/sites/${siteId()}/logs${lgQuery("before=" + last.id)}`); } catch (e) { return msg(e.message, true); }
  lg.rows = lg.rows.concat(d.logs || []); lg.more = (d.logs || []).length >= 300;
  $("lg-live").checked = false; lg.live = false; lgRender();
});
$("lg-csv").addEventListener("click", () => {
  const q = (v) => '"' + String(v ?? "").replace(/"/g, '""') + '"';
  const lines = [[__("Čas"), __("Zařízení"), __("Úroveň"), __("Téma"), __("Témata RouterOS"), __("Zpráva")].map(q).join(",")]
    .concat(lg.rows.map((r) => [new Date(r.at).toISOString(), r.device, LG_LEVEL[r.level], LG_GRP[r.grp], r.topics, r.message].map(q).join(",")));
  const a = el("a"); a.href = URL.createObjectURL(new Blob(["﻿" + lines.join("\r\n")], { type: "text/csv;charset=utf-8" }));
  a.download = `logy-${new Date().toISOString().slice(0, 16).replace(/[:T]/g, "-")}.csv`; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
});

// Interfaces and VLANs: ports that need attention, and VLAN/bridge findings from all devices
async function loadLgIfc() {
  if (!tenantId || !siteId()) return;
  const site = siteId(), box = $("lgi-body");
  box.textContent = ""; box.appendChild(el("p", __("Načítám…"), "muted"));
  let pr, dg;
  try { [pr, dg] = await Promise.all([api("GET", `/tenants/${tenantId}/sites/${site}/ports`), api("GET", `/tenants/${tenantId}/sites/${site}/diag`)]); }
  catch (e) { box.textContent = ""; box.appendChild(el("p", e.message, "muted")); return; }
  if (site !== siteId()) return;
  box.textContent = "";
  const why = (w) => (Array.isArray(w) ? w : []).map((x) => (typeof x === "string" ? x : x.text || "")).filter(Boolean).join(", ");
  const bad = [];
  for (const d of pr.devices || []) for (const p of d.ports || []) {
    const h = p.health || {};
    if (h.level && h.level !== "ok") bad.push({ d, p, h });
  }
  bad.sort((a, b) => (a.h.level === "critical" ? 0 : 1) - (b.h.level === "critical" ? 0 : 1));
  const s1 = el("section", null, "so-block"), h1 = el("div", null, "so-h"); h1.appendChild(el("b", __("Porty, které potřebují pozornost"))); s1.appendChild(h1);
  const t1 = el("table", null, "ptable"), b1 = el("tbody");
  for (const { d, p, h } of bad) {
    const tr = el("tr"), go = el("a", __("Porty →")); go.href = "#";
    go.addEventListener("click", (e) => { e.preventDefault(); jumpPorts(d.device_id, p.port); });
    const td = el("td"); td.appendChild(go);
    tr.append(el("td", d.device), el("td", p.port, "mono"), el("td", null), el("td", why(h.why) || "–"), td);
    tr.children[2].appendChild(el("span", h.level === "critical" ? __("vážné") : __("varování"), "lg-lv " + (h.level === "critical" ? "lv-err" : "lv-warn")));
    b1.appendChild(tr);
  }
  if (!bad.length) b1.appendChild(emptyRow(5, __("Všechny porty jsou v pořádku.")));
  t1.appendChild(b1); s1.appendChild(t1); box.appendChild(s1);
  const s2 = el("div", null, "so-block"), h2 = el("div", null, "so-h"); h2.appendChild(el("b", __("VLAN a bridge – co nesedí"))); s2.appendChild(h2);
  const t2 = el("table", null, "ptable"), b2 = el("tbody");
  const vl = (dg.vlan || []).filter((f) => f.severity !== "info").concat((dg.vlan || []).filter((f) => f.severity === "info"));
  for (const f of vl) {
    const tr = el("tr"), go = el("a", __("Zařízení →")); go.href = "#";
    go.addEventListener("click", (e) => { e.preventDefault(); openDetail(f.device_id); });
    const td = el("td"); td.appendChild(go);
    tr.append(el("td", f.device), el("td", null), el("td", f.text), td);
    tr.children[1].appendChild(el("span", f.severity === "error" ? __("chyba") : f.severity === "warning" ? __("varování") : __("info"),
      "lg-lv " + (f.severity === "error" ? "lv-err" : f.severity === "warning" ? "lv-warn" : "lv-info")));
    b2.appendChild(tr);
  }
  if (!vl.length) b2.appendChild(emptyRow(4, __("Žádné nálezy VLAN ani bridge.")));
  t2.appendChild(b2); s2.appendChild(t2); box.appendChild(s2);
}

// Tools: ping and traceroute from any device of the site
async function loadLgTools() {
  if (!tenantId || !siteId()) return;
  let d;
  try { d = lg.data && lg.axSite === siteId() ? lg.data : await api("GET", `/tenants/${tenantId}/sites/${siteId()}/logs?limit=1`); } catch (e) { return msg(e.message, true); }
  const sel = $("lgt-dev"), cur = sel.value; sel.textContent = "";
  for (const x of d.devices || []) { const o = el("option", x.name); o.value = x.id; sel.appendChild(o); }
  if (cur) sel.value = cur;
  $("lgt-run").disabled = !canOperate();
}
$("lgt-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const tool = $("lgt-tool").value, out = $("lgt-out"), b = $("lgt-run");
  out.hidden = false; out.textContent = __("Běží…"); b.disabled = true;
  try {
    const r = await api("POST", `/tenants/${tenantId}/devices/${$("lgt-dev").value}/tools/${tool}`, { address: $("lgt-addr").value.trim() });
    const ms = (v) => (v == null ? "*" : `${v} ms`);
    out.textContent = tool === "ping"
      ? (r.replies || []).map((x) => `${x.host || ""}  ${x.ttl ? "ttl " + x.ttl + "  " : ""}${x.time_ms == null ? (x.status || "timeout") : ms(x.time_ms)}`).join("\n")
        + "\n" + __`odesláno ${r.sent}, přijato ${r.received}, ztráta ${r.loss_pct ?? "?"} %, průměr ${ms(r.avg_ms)}`
      : (r.hops || []).map((h) => `${String(h.hop).padStart(2)}  ${(h.address || "*").padEnd(40)}  ${ms(h.avg_ms)}  ${h.status || ""}`).join("\n") || __("Bez odpovědi.");
  } catch (e) { out.textContent = e.message; }
  b.disabled = !canOperate();
});
$("lgt-more").addEventListener("click", () => { const id = $("lgt-dev").value; if (id) { openDetail(id).then(() => openDetailTab("tools")); } });

// --- device panel: Overview → what wants attention; Statistics and history → uplink traffic and the latest from the log ----------
const devLog = { id: null, data: null, at: 0 };
async function devLogs(id) {
  if (devLog.id === id && Date.now() - devLog.at < 30000) return devLog.data;
  const site = (detailData && detailData.device && detailData.device.site_id) || siteId();
  try { devLog.data = await api("GET", `/tenants/${tenantId}/sites/${site}/logs?dev=${id}&lvl=err,warn&limit=5`); } catch (_e) { devLog.data = null; }
  devLog.id = id; devLog.at = Date.now();
  return devLog.data;
}
async function loadDevAttn(id) {
  const box = $("d-attn"), d = detailData; box.textContent = "";
  if (!d || d.device.id !== id) return;
  const add = (cls, strong, text, link, go) => {
    const a = el("button", null, "d-attn-i " + cls); a.type = "button";
    a.append(el("b", strong), el("span", text), el("span", link, "d-attn-go"));
    a.addEventListener("click", go); box.appendChild(a);
  };
  const sec = (d.security || []).filter((f) => f.severity === "critical" || f.severity === "warning");
  if (sec.length) add(sec.some((f) => f.severity === "critical") ? "bad" : "warn", __`${sec.length} nálezů`, sec[0].text, __("Zabezpečení →"),
    () => { closeDetail(); openSub("firewall", "sec"); });
  const lg_ = await devLogs(id);
  if (detailId !== id) return;
  const f = (lg_ && lg_.facets && lg_.facets.level) || {}, nErr = f.err || 0, nWarn = f.warn || 0;
  if (nErr || nWarn) add(nErr ? "bad" : "warn", nErr ? __`${nErr} chyb` : __`${nWarn} varování`, __("v logu za 24 h"), __("Logy →"), () => jumpLogs(id));
}
async function loadDevStats(id) {
  const box = $("d-stats"), d = detailData; box.textContent = "";
  if (!d || d.device.id !== id) return;
  const up = (d.interfaces || []).find((i) => isUplink(i));
  if (up) {
    const s = el("div", null, "so-block"), h = el("div", null, "so-h"); h.appendChild(el("b", __`Provoz uplinku (${up.name}) – 24 h`));
    const go = el("button", __("V Provozu →"), "ux-link"); go.type = "button"; go.addEventListener("click", () => { closeDetail(); showView("traffic", true); });
    h.appendChild(go); s.appendChild(h); box.appendChild(s);
    try {
      const r = await api("GET", `/tenants/${tenantId}/devices/${id}/traffic?interface=${encodeURIComponent(up.name)}&hours=24`);
      if (detailId !== id) return;
      const pts = (r && r.points) || [], t = (p) => new Date(p.t).getTime(), until = Date.now(), from = until - 24 * 3600000;
      const dn = pts.map((p) => [t(p), Number(p.tx) || 0]), upl = pts.map((p) => [t(p), Number(p.rx) || 0]);
      const mx = Math.max(1, ...dn.map((p) => p[1]), ...upl.map((p) => p[1]));
      s.appendChild(pts.length ? cvChart({ label: up.name, from, until, right: [fmtBps(mx), fmtBps(mx / 2), "0"],
        series: [{ pts: dn, lo: 0, hi: mx, cls: "act", fill: true, gap: 4 * 3600000 }, { pts: upl, lo: 0, hi: mx, cls: "sig", gap: 4 * 3600000 }] })
        : el("p", __("Zatím bez dat o provozu."), "muted small"));
    } catch (_e) { s.appendChild(el("p", __("Provoz nejde načíst."), "muted small")); }
  }
  const lg_ = await devLogs(id);
  if (detailId !== id) return;
  const s2 = el("div", null, "so-block"), h2 = el("div", null, "so-h"); h2.appendChild(el("b", __("Z logu – chyby a varování")));
  const go2 = el("button", __("Logy →"), "ux-link"); go2.type = "button"; go2.addEventListener("click", () => jumpLogs(id)); h2.appendChild(go2); s2.appendChild(h2);
  const rows = (lg_ && lg_.logs) || [];
  if (!rows.length) s2.appendChild(el("p", lg_ ? __("Žádné chyby ani varování.") : __("Logy nejde načíst."), "muted small"));
  for (const r of rows) { const row = el("div", null, "d-logrow"); row.append(el("span", fmtClock(r.at), "muted"), el("span", r.message)); s2.appendChild(row); }
  box.appendChild(s2);
}
// a monitored device: the controller only reads it – changes in WinBox, or a takeover (clean configuration)
function monitoredBanner(text) {
  const b = el("div", null, "banner info");
  b.appendChild(el("span", text + " "));
  if (canManage() && detailData && detailData.device && detailData.device.state === "adopted") {
    const t = el("button", __("Převzít do řízení…"), "small"); t.type = "button";
    t.onclick = () => $("d-ctl-open").click();
    b.appendChild(t);
  }
  return b;
}

function setDevMode(managed) {
  $("d-mode-txt").textContent = managed ? __("Řízené – controller nastavuje porty, VLAN, NTP a Wi-Fi.")
    : __("Sledované – controller jen čte. Převzetím do řízení začne controller nastavovat porty, VLAN, NTP a Wi-Fi.");
  $("d-ctl-open").textContent = managed ? __("Řízení zařízení…") : __("Převzít do řízení…");
  // emergency access is for switches (an AP has no spare port, a gateway has its administration zone)
  const dv = detailData && detailData.device;
  $("d-mng-open").hidden = !dv || dv.role === "gateway" || dv.role === "ap" || !["adopted", "offline"].includes(dv.state);
  $("d-mng-open").textContent = detailData && detailData.mng_port ? __`Nouzový přístup: ${detailData.mng_port}…` : __("Nouzový přístup…");
}
// Settings → Actions: the same actions as in ⋯ (without "Open detail"), dangerous ones at the bottom in red
function renderDevActs() {
  const box = $("d-acts-list"); box.textContent = "";
  const d = detailData; if (!d) return;
  const row = devicesCache.find((x) => x.id === d.device.id);
  const items = [
    canOperate() && { label: __("WinBox přes controller"), act: () => openWinbox(d.device.id) },
    { label: __("Logy a diagnostika"), act: () => jumpLogs(d.device.id) },
    ...(row ? deviceMenu(row).filter((x) => x && !x.sep && ![__("Otevřít detail"), __("Přejmenovat…"), __("Přidat poznámku…"), __("Upravit poznámku…")].includes(x.label) && !x.copy && !/^Aktualizovat/.test(x.label)) : []),
  ].filter(Boolean);
  items.sort((a, b) => (a.danger ? 1 : 0) - (b.danger ? 1 : 0));
  for (const it of items) {
    const b = el("button", it.label, "d-act" + (it.danger ? " danger" : "")); b.type = "button"; b.disabled = !!it.disabled;
    if (it.hint) b.title = it.hint;
    b.addEventListener("click", () => it.act()); box.appendChild(b);
  }
}
// the Device management window: takeover into management and exceptions (wizard outside the panel)
$("d-ctl-open").addEventListener("click", () => {
  $("ctl-dlg-body").appendChild($("d-ctl-fold"));
  $("ctl-title").textContent = __`Řízení zařízení – ${detailData ? detailData.device.identity || detailData.device.serial : ""}`;
  $("ctl-dlg").hidden = false;
  if (detailId) loadControl(detailId);
});
$("ctl-x").addEventListener("click", () => { $("ctl-dlg").hidden = true; });

// --- emergency access: the protected MNG port of a switch ---------------------------------------------------
const mng = { dev: null, data: null, pick: null };
function mngClose() { $("mng-dlg").hidden = true; }
async function openMng(devId) {
  let r;
  try { r = await api("GET", `/tenants/${tenantId}/devices/${devId}/mng-port`); } catch (e) { return msg(e.message, true); }
  mng.dev = devId; mng.data = r; mng.pick = r.mng_port;
  $("mng-title").textContent = __`Nouzový přístup – ${r.device}`;
  $("mng-dlg").hidden = false;
  renderMng();
}
function mngPortBtn(p) {
  const r = mng.data, sel = p.port === mng.pick;
  // the label is the number on the faceplate (from the factory port name – a port can be renamed)
  const b = el("button", (p.sfp ? "S" : "") + (String(p.default || p.port).match(/(\d+)\D*$/) || [0, p.port])[1],
    "mng-p " + (sel ? "sel" : p.state === "mng" ? "free" : p.state));
  b.type = "button"; b.setAttribute("aria-pressed", sel ? "true" : "false");
  b.setAttribute("aria-label", p.port);
  b.title = p.port + (p.state === "blocked" ? " – " + (p.why === "uplink" ? __("uplink, nelze vybrat") : __`člen LACP ${p.bond}, nelze vybrat`)
    : p.state === "used" ? " – " + (p.connected ? __`zapojeno: ${p.connected}` : __("něco je zapojeno")) : "");
  b.disabled = p.state === "blocked" || !!r.refused || !canOperate();
  b.addEventListener("click", () => { mng.pick = p.port; renderMng(); });
  return b;
}
function renderMng() {
  const r = mng.data, box = $("mng-body"); box.textContent = "";
  const save = $("mng-save");
  save.textContent = r.managed ? __("Uložit a nasadit") : __("Uložit");
  save.disabled = !!r.refused || !canOperate() || (mng.pick || null) === (r.mng_port || null);
  box.appendChild(el("p", __("Když se switch po chybné změně odřízne, potřebuješ jeden port, který controller nikdy nezmění. Vyber volný port – zapojíš do něj notebook a ve WinBoxu se na switch dostaneš přes MAC adresu."), "muted"));
  if (r.refused) { box.appendChild(el("div", r.refused.charAt(0).toUpperCase() + r.refused.slice(1) + ".", "banner info")); return; }
  box.appendChild(el("h4", __("Port pro nouzový přístup (MNG)")));
  const strip = el("div", null, "mng-strip");
  const cu = r.ports.filter((p) => !p.sfp), sfp = r.ports.filter((p) => p.sfp);
  // like on the device: odd ports in the top row, even ones below (one row up to 12 ports)
  const two = cu.length > 12, grid = el("div", null, "mng-grid");
  const rows = two ? [cu.filter((_p, i) => i % 2 === 0), cu.filter((_p, i) => i % 2 === 1)] : [cu];
  for (const row of rows) { const line = el("div", null, "mng-row"); for (const p of row) line.appendChild(mngPortBtn(p)); grid.appendChild(line); }
  strip.appendChild(grid);
  if (sfp.length) { const g = el("div", null, "mng-grid mng-sfp"), line = el("div", null, "mng-row"); for (const p of sfp) line.appendChild(mngPortBtn(p)); g.appendChild(line); strip.appendChild(g); }
  box.appendChild(strip);
  const lg = el("div", null, "mng-legend");
  for (const [cls, text] of [["sel", __("MNG port")], ["free", __("volný – lze vybrat")], ["used", __("něco je zapojeno")], ["blocked", __("uplink nebo LACP – nelze")]]) {
    const it = el("span"); it.append(el("i", "", "mng-key " + cls), document.createTextNode(text)); lg.appendChild(it);
  }
  box.appendChild(lg);
  const cur = el("div", null, "mng-cur"), txt = el("div", null, "mng-cur-t");
  const picked = r.ports.find((p) => p.port === mng.pick);
  if (mng.pick) {
    txt.append(el("b", __`Vybráno: ${mng.pick}`),
      el("span", __`Přístup do sítě ${r.network.name} (VLAN ${r.network.vlan_id}) bez tagu.` + " " + (picked && picked.state === "used"
        ? (picked.connected ? __`Na portu je dnes ${picked.connected} – přestane fungovat ve své síti.` : __("Na portu je dnes něco zapojeno – přestane fungovat ve své síti."))
        : __("Port je volný, nic se nepřeruší.")), "muted small"));
    const none = el("button", __("Bez MNG portu"), "small secondary"); none.type = "button"; none.disabled = !canOperate();
    none.addEventListener("click", () => { mng.pick = null; renderMng(); });
    cur.append(txt, none);
  } else {
    txt.append(el("b", __("Bez MNG portu")), el("span", __("Switch nemá vyhrazený port. V nouzi se na něj dostaneš jen z portu, který je zrovna v síti správy."), "muted small"));
    cur.appendChild(txt);
  }
  box.appendChild(cur);
  box.appendChild(el("h4", __("Co controller nastaví")));
  const ul = el("ul", null, "mng-list");
  for (const t of [
    __`Port bude přístupový do sítě správy (${r.network.name}, VLAN ${r.network.vlan_id}) a dostane komentář „mtc MNG“.`,
    __("Port je chráněný: sladění, hromadné změny, profily portů ani LACP ho nezmění. Změnit jde jen tady."),
    __("MAC WinBox půjde jen ze sítě správy. MAC-Telnet zůstane vypnutý."),
    __("Sousedé (MNDP, LLDP) zůstanou zapnutí – switch uvidíš ve WinBoxu v Neighbors."),
  ]) ul.appendChild(el("li", t));
  box.appendChild(ul);
  if (!r.managed) box.appendChild(el("div", __("Zařízení je sledované – port se nastaví až při převzetí do řízení (čistá konfigurace)."), "banner info"));
  box.appendChild(el("p", __("Access pointy volný port nemají. K nim se v nouzi dostaneš ze sítě správy z nadřazeného switche – jeho MNG portem."), "muted small"));
}
$("mng-x").addEventListener("click", mngClose);
$("mng-cancel").addEventListener("click", mngClose);
$("mng-print").addEventListener("click", () => printSheet(mng.dev));
$("mng-save").addEventListener("click", async () => {
  const b = $("mng-save"); b.disabled = true;
  try {
    const r = await api("PUT", `/tenants/${tenantId}/devices/${mng.dev}/mng-port`, { port: mng.pick });
    msg(r.mng_port ? __`MNG port: ${r.mng_port}` : __("MNG port zrušen"));
    showApply(r.apply); mngClose();
    if (detailId === mng.dev) openDetail(detailId);
  } catch (e) { msg(e.message, true); b.disabled = false; }
});
$("d-mng-open").addEventListener("click", () => detailId && openMng(detailId));
$("d-sheet").addEventListener("click", () => detailId && printSheet(detailId));

// --- the printable settings sheet (state from the last inventory, no secrets) --------------------------------
const SH_MODE = { access: __("přístupový"), trunk: __("trunk"), off: __("vypnuto"), routed: __("mimo bridge") };
function shRange(ports) { return ports.length > 2 ? `${ports[0]} – ${ports[ports.length - 1]}` : ports.join(", "); }
function shDate(t) { return t ? new Date(t).toLocaleString(LOCALE, { day: "numeric", month: "numeric", year: "numeric", hour: "2-digit", minute: "2-digit" }) : "–"; }
function shTable(heads, rows, cls) {
  const t = el("table", null, cls), hr = el("tr");
  for (const h of heads) hr.appendChild(el("th", h));
  t.appendChild(hr);
  for (const r of rows) { const tr = el("tr"); for (const c of r) tr.appendChild(c && typeof c === "object" ? c : el("td", c == null || c === "" ? "–" : String(c))); t.appendChild(tr); }
  return t;
}
function renderSheet(s) {
  const box = $("print-area"); box.textContent = "";
  const d = s.device, m = s.mgmt, netName = (vid) => { const n = s.networks.find((x) => x.vlan_id === vid); return n && n.name ? `${n.name} (${vid})` : vid == null ? "–" : `VLAN ${vid}`; };
  const head = el("div", null, "sh-head"), left = el("div"), right = el("div", null, "sh-when");
  left.append(el("div", __("List nastavení zařízení"), "sh-kicker"), el("h1", d.name));
  right.append(el("div", __`Vytištěno ${shDate(Date.now())}`), el("div", __`Stav podle inventury z ${shDate(d.inventory_at)}`));
  head.append(left, right); box.appendChild(head);
  const grid = el("div", null, "sh-grid");
  for (const [k, v] of [
    [__("Model"), d.model], [__("Sériové číslo"), d.serial], ["RouterOS", d.ros_version],
    [__("Lokalita"), [d.site, d.tenant].filter(Boolean).join(" · ")],
    [__("IP správy"), m.address ? m.address + (m.mode === "dhcp" ? " (DHCP)" : "") : null], [__("Brána, DNS"), [m.gateway, ...(m.dns || [])].filter(Boolean).join(", ")],
    [__("MAC adresa"), d.mac], ["Uplink", s.uplink ? s.uplink.port + (s.uplink.to ? " → " + s.uplink.to : "") : null],
  ]) { const c = el("div"); c.append(el("span", k), el("b", v || "–")); grid.appendChild(c); }
  box.appendChild(grid);
  const help = el("div", null, "sh-help"), ol = el("ol");
  help.appendChild(el("h2", __("Když se na zařízení nedostaneš")));
  ol.appendChild(el("li", s.mng_port ? __`Zapoj notebook kabelem do portu ${s.mng_port} (MNG port – síť správy bez tagu).`
    : m.vlan_id ? __`Zapoj notebook do portu v síti správy (${netName(m.vlan_id)}). Vyhrazený MNG port zařízení nemá.` : __("Zapoj notebook do portu v síti správy. Vyhrazený MNG port zařízení nemá.")));
  ol.appendChild(el("li", s.mac_winbox === "none" ? __`MAC WinBox je na zařízení vypnutý – ve WinBoxu se připoj na adresu ${m.address || "–"}.`
    : __`Otevři WinBox, záložka Neighbors. Zařízení se objeví jako ${d.name} – klikni na jeho MAC adresu, ne na IP.`));
  ol.appendChild(el("li", __("Přihlas se účtem správce. Heslo na tomto listu není – je ve správci hesel.")));
  ol.appendChild(el("li", __("Nejde-li ani to: tovární reset a obnova skriptem z controlleru (detail zařízení → Zálohy → Obnova ze zálohy).")));
  help.appendChild(ol); box.appendChild(help);
  box.appendChild(el("h2", __("Porty")));
  box.appendChild(shTable([__("Port"), __("Režim"), __("Síť bez tagu"), __("Tagované sítě"), __("Co je zapojeno"), __("Poznámka")], s.ports.map((r) => {
    const note = [r.mng ? __("MNG – nouzový přístup, chráněný") : "", r.uplink ? __("uplink") : "", r.comment].filter(Boolean).join(" · ");
    const name = el("td"); name.appendChild(el("b", r.lacp ? `${r.ports[0]} (${r.slaves.join(" + ")})` : shRange(r.ports)));
    return [name, r.mng ? "MNG" : r.lacp ? "LACP · " + SH_MODE[r.mode] : SH_MODE[r.mode] || r.mode, r.untagged == null ? "" : netName(r.untagged),
            r.tagged.join(", "), r.connected || (r.ports.length > 1 ? __("volné") : ""), note];
  }), "sh-t"));
  if (s.networks.length) {
    box.appendChild(el("h2", __("Sítě lokality")));
    box.appendChild(shTable([__("Síť"), "VLAN", __("Rozsah")], s.networks.map((n) => { const c = el("td"); c.appendChild(el("b", n.name || "–")); return [c, n.vlan_id, n.subnet]; }), "sh-t sh-nets"));
  }
  const foot = el("div", null, "sh-foot");
  foot.append(el("span", [d.managed ? __("Řízené zařízení") : __("Sledované zařízení"),
    s.last_change ? __`poslední změna z controlleru ${shDate(s.last_change.at)}: ${s.last_change.summary}` : "",
    d.backup_at ? __`poslední záloha ${shDate(d.backup_at)}` : "",
    s.mac_winbox ? "MAC WinBox: " + (s.mac_winbox === "mtc-mgmt" ? __("jen ze sítě správy") : s.mac_winbox === "none" ? __("vypnutý") : s.mac_winbox) : ""].filter(Boolean).join(" · ")),
    el("span", "Mikrotik-UI"));
  box.appendChild(foot);
}
async function printSheet(devId) {
  let s;
  try { s = await api("GET", `/tenants/${tenantId}/devices/${devId}/sheet`); } catch (e) { return msg(e.message, true); }
  renderSheet(s);
  if (typeof window.print === "function") window.print();
}

// --- WinBox through the controller -------------------------------------------------------------------------
function emptyRow(n, text) { const tr = el("tr"), td = el("td", text, "muted"); td.colSpan = n; tr.appendChild(td); return tr; }
const wb = { dev: null, ses: null, timer: null, pwShown: false };
// absolute time (the end of the session is in the future – fmtTime computes "ago")
const wbAt = (t) => (t ? new Date(t).toLocaleString(LOCALE, { day: "numeric", month: "numeric", hour: "2-digit", minute: "2-digit" }) : "–");
const WB_END = { manual: __("ukončeno"), expired: __("vypršelo"), idle: __("nečinnost"), disabled: __("vypnuto") };
function closeWinbox() { $("wb-dlg").hidden = true; clearInterval(wb.timer); wb.timer = null; wb.ses = null; }
async function openWinbox(devId) {
  wb.dev = devId; wb.ses = null; wb.pwShown = false;
  $("wb-dlg").hidden = false; $("wb-reason").value = "";
  let r;
  try { r = await api("GET", `/tenants/${tenantId}/devices/${devId}/winbox`); } catch (e) { msg(e.message, true); return closeWinbox(); }
  $("wb-off").hidden = r.enabled;
  if (r.mine) { try { wb.ses = await api("GET", `/tenants/${tenantId}/winbox/${r.mine}`); } catch (_e) { wb.ses = null; } }
  $("wb-ask").hidden = !r.enabled || !!wb.ses;
  $("wb-reason").placeholder = r.require_reason ? __("např. kontrola VPN – tiket 4812") : __("nepovinné");
  wbRender();
  const h = $("wb-hist"); h.textContent = "";
  const rows = (r.live || []).filter((x) => !wb.ses || x.id !== wb.ses.id).concat(r.past || []);
  if (rows.length) {
    h.appendChild(el("h4", __("Relace na tomto zařízení")));
    const t = el("table", null, "ptable"), tb = el("tbody");
    for (const x of rows.slice(0, 8)) {
      const tr = el("tr");
      tr.append(el("td", fmtTime(x.created_at)), el("td", x.user_email || "–"), el("td", x.grp === "read" ? __("čtení") : __("plná")),
        el("td", x.status === "closed" ? (WB_END[x.close_reason] || x.close_reason || "–") : __`běží do ${wbAt(x.expires_at)}`), el("td", x.reason || "–", "muted"));
      tb.appendChild(tr);
    }
    t.appendChild(tb); h.appendChild(t);
  }
}
function wbRender() {
  const s = wb.ses;
  $("wb-ses").hidden = !s; $("wb-acts").hidden = !s;
  clearInterval(wb.timer); wb.timer = null;
  if (!s) return;
  $("wb-connect").textContent = s.connect; $("wb-user").textContent = s.username;
  $("wb-pass").textContent = wb.pwShown ? s.password : "••••••••••••";
  $("wb-show").textContent = wb.pwShown ? __("Skrýt") : __("Ukázat");
  $("wb-grp").textContent = s.grp === "read" ? __("jen čtení (skupina read)") : __("plná (skupina full)");
  $("wb-from").textContent = s.allow_ip;
  const tick = () => {
    const left = Math.max(0, Math.round((new Date(s.expires_at).getTime() - Date.now()) / 60000));
    $("wb-until").textContent = __`${wbAt(s.expires_at)} (zbývá ${left} min) · zavře se i po nečinnosti`;
    $("wb-ext").disabled = new Date(s.expires_at).getTime() >= new Date(s.max_until).getTime() - 60000;
  };
  tick(); wb.timer = setInterval(tick, 30000);
}
$("wb-x").addEventListener("click", () => closeWinbox());
$("wb-open").addEventListener("click", async () => {
  const b = $("wb-open"); b.disabled = true; b.textContent = __("Připravuji…");
  try {
    wb.ses = await api("POST", `/tenants/${tenantId}/devices/${wb.dev}/winbox`, { reason: $("wb-reason").value.trim() });
    $("wb-ask").hidden = true; wbRender();
    msg(__("WinBox je připravený – připoj se na uvedenou adresu a port"));
  } catch (e) { msg(e.message, true); }
  b.disabled = false; b.textContent = __("Otevřít WinBox");
});
$("wb-show").addEventListener("click", () => { wb.pwShown = !wb.pwShown; wbRender(); });
$("wb-c1").addEventListener("click", () => wb.ses && copyText(wb.ses.connect, __("Adresa")));
$("wb-c2").addEventListener("click", () => wb.ses && copyText(wb.ses.username, __("Uživatel")));
$("wb-c3").addEventListener("click", () => wb.ses && copyText(wb.ses.password, __("Heslo")));
$("wb-ext").addEventListener("click", async () => {
  try { const r = await api("POST", `/tenants/${tenantId}/winbox/${wb.ses.id}/extend`); wb.ses.expires_at = r.expires_at; wbRender(); msg(__("Relace prodloužena")); }
  catch (e) { msg(e.message, true); }
});
$("wb-end").addEventListener("click", async () => {
  if (!(await ask(__("Ukončit relaci? Uživatel se ze zařízení smaže a otevřený WinBox se odpojí."), __("Ukončit relaci")))) return;
  try { await api("DELETE", `/tenants/${tenantId}/winbox/${wb.ses.id}`); msg(__("Relace ukončena")); openWinbox(wb.dev); }
  catch (e) { msg(e.message, true); }
});

// settings and overview of sessions of all customers (operator)
async function loadWinboxSettings() {
  let r;
  try { r = await api("GET", "/system/winbox"); } catch (_e) { return; }
  $("wbs-card").hidden = false;
  const c = r.winbox;
  $("wbs-on").checked = c.enabled; $("wbs-from").value = c.port_from; $("wbs-to").value = c.port_to;
  $("wbs-len").value = c.session_min; $("wbs-max").value = c.max_hours; $("wbs-idle").value = c.idle_min;
  $("wbs-reason").checked = c.require_reason; $("wbs-ro").checked = c.tech_read_only;
  const live = $("wbs-live"); live.textContent = "";
  for (const x of r.live || []) {
    const tr = el("tr"), end = el("button", "×", "small secondary danger"); end.type = "button"; end.title = __("Ukončit relaci");
    end.addEventListener("click", async () => {
      if (!(await ask(__`Ukončit relaci ${x.user_email || ""} na ${x.device || ""}?`, __("Ukončit relaci")))) return;
      try { await api("DELETE", `/tenants/${x.tenant_id}/winbox/${x.id}`); loadWinboxSettings(); } catch (e) { msg(e.message, true); }
    });
    const td = el("td"); td.appendChild(end);
    tr.append(el("td", x.user_email || "–"), el("td", x.device || "–"), el("td", x.allow_ip, "mono"), el("td", String(x.port)),
      el("td", wbAt(x.expires_at)), el("td", x.reason || "–", "muted"), td);
    live.appendChild(tr);
  }
  if (!(r.live || []).length) live.appendChild(emptyRow(7, __("Žádná relace neběží.")));
  const past = $("wbs-past"); past.textContent = "";
  for (const x of r.past || []) {
    const tr = el("tr");
    tr.append(el("td", fmtTime(x.created_at)), el("td", x.user_email || "–"), el("td", x.device || "–"),
      el("td", x.grp === "read" ? __("čtení") : __("plná")), el("td", WB_END[x.close_reason] || x.close_reason || "–"), el("td", x.reason || "–", "muted"));
    past.appendChild(tr);
  }
  if (!(r.past || []).length) past.appendChild(emptyRow(6, __("Zatím žádná relace.")));
}
$("wbs-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const n = (id) => Number($(id).value);
  try {
    await api("PUT", "/system/winbox", { enabled: $("wbs-on").checked, port_from: n("wbs-from"), port_to: n("wbs-to"),
      session_min: n("wbs-len"), max_hours: n("wbs-max"), idle_min: n("wbs-idle"),
      require_reason: $("wbs-reason").checked, tech_read_only: $("wbs-ro").checked });
    msg(__("Uloženo")); loadWinboxSettings();
  } catch (e) { msg(e.message, true); }
});

const TLS_KIND = { own_ca: __("CA controlleru"), letsencrypt: "Let's Encrypt", custom: __("vlastní") };
const TLS_SLOT = { admin: __("administrace"), checkin: "check-in" };
let tlsLocal = false;

async function loadTls() {
  let t;
  try { t = await api("GET", "/system/tls"); } catch (e) { return; }
  $("tls-card").hidden = false;
  tlsLocal = t.local;
  $("tls-slots").hidden = t.local;
  const tb = $("tls-list"); tb.textContent = "";
  for (const slot of t.local ? ["admin"] : ["admin", "checkin"]) {
    const i = t.slots[slot];
    const tr = el("tr");
    const name = t.local ? __("správa i check-in") : TLS_SLOT[slot];
    if (!i || i.error) {
      tr.append(el("td", name), el("td", i ? i.error : __("chybí"), "sev-error"), el("td", ""), el("td", ""), el("td", ""));
    } else {
      const exp = el("td", __`${new Date(i.not_after).toLocaleDateString(LOCALE)} (${i.days_left} dní)`, i.days_left < 14 ? "sev-error" : i.days_left < 30 ? "sev-warning" : "");
      tr.append(el("td", name), el("td", TLS_KIND[i.kind] || (i.self_signed ? "self-signed" : "?")),
                el("td", i.names.join(", "), "mono"), el("td", i.issuer), exp);
    }
    tb.appendChild(tr);
  }
  const st = t.status || {};
  const p = $("tls-summary"); p.textContent = "";
  const own = Object.values(t.slots).some((i) => i && i.kind === "own_ca");
  const txt = t.pending ? __("Změna certifikátu probíhá…")
    : st.state === "error" ? __`Poslední změna selhala (běží předchozí certifikát): ${st.error || "?"}`
    : st.state === "done" ? __`Naposledy změněno ${fmtTime(st.at)}` + (st.warnings && st.warnings.length ? " – " + st.warnings.join("; ") : "")
    : own ? __("Běží certifikát z CA controlleru – prohlížeč ho bez importu CA označí za nedůvěryhodný. Nastav Let's Encrypt nebo vlastní.")
    : "";
  p.appendChild(el("span", txt, st.state === "error" ? "sev-error" : ""));
  $("tls-apply").disabled = !!t.pending;
  if (t.pending) setTimeout(() => { if (!$("tls-card").hidden) loadTls(); }, 4000);
}

const TLS_RADIOS = ["tls-a-le", "tls-a-custom", "tls-a-own"];
function tlsAction() { const r = TLS_RADIOS.find((id) => $(id).checked); return r ? $(r).value : "letsencrypt"; }
function tlsForm() {
  const a = tlsAction();
  $("tls-le").hidden = a !== "letsencrypt";
  $("tls-custom").hidden = a !== "custom";
}
for (const id of TLS_RADIOS) $(id).addEventListener("change", tlsForm);
for (const [f, t] of [["tls-cert-file", "tls-cert"], ["tls-key-file", "tls-key"]]) {
  $(f).addEventListener("change", async () => { const x = $(f).files[0]; if (x) $(t).value = await x.text(); });
}
$("tls-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const action = tlsAction();
  const slots = tlsLocal ? ["admin"] : ["admin", "checkin"].filter((s) => $("tls-slot-" + s).checked);
  const body = { action, slots };
  if (action === "letsencrypt") body.email = $("tls-email").value.trim();
  if (action === "custom") { body.cert = $("tls-cert").value; body.key = $("tls-key").value; }
  if (action !== "own_ca" && (tlsLocal || slots.includes("checkin"))
      && !await ask(__("Zařízení se hlásí přes tento certifikát. Bez důvěry ve veřejné CA (RouterOS 7.19+) se přestanou hlásit. Pokračovat?"), __("Pokračovat"))) return;
  try {
    const r = await api("POST", "/system/tls", body);
    $("tls-warn").textContent = (r.warnings || []).join("; ");
    $("tls-key").value = ""; $("tls-key-file").value = "";
    msg(__("Žádost o certifikát odeslána"));
  } catch (err) { msg(err.message, true); }
  loadTls();
});

// --- tenant users and own password -----------------------------------------------------

const ROLE_LABEL = { tenant_admin: __("správce"), technician: __("technik"), readonly: __("jen čtení") };

function canManage() {
  return me && (me.superadmin || (me.tenants || {})[tenantId] === "tenant_admin");
}
// a technician may change operational things (AP group, port exceptions), not the intent and passwords
function canOperate() {
  return canManage() || (me && (me.tenants || {})[tenantId] === "technician");
}

async function loadUsers() {
  $("users-card").hidden = !canManage();
  if (!canManage()) return;
  const rs = $("user-role");
  if (!rs.children.length) for (const [r, l] of Object.entries(ROLE_LABEL)) { const o = el("option", l); o.value = r; rs.appendChild(o); }
  rs.value = "technician";
  let list;
  try { list = await api("GET", `/tenants/${tenantId}/users`); } catch (e) { return msg(e.message, true); }
  const tb = $("users"); tb.textContent = "";
  for (const u of list) {
    const tr = el("tr");
    const sel = el("select");
    for (const [r, l] of Object.entries(ROLE_LABEL)) { const o = el("option", l); o.value = r; sel.appendChild(o); }
    sel.value = u.role;
    const self = u.email === me.email;
    sel.disabled = self;
    sel.addEventListener("change", async () => {
      try { await api("PATCH", `/tenants/${tenantId}/users/${u.id}`, { role: sel.value }); msg(__("Role změněna")); }
      catch (e) { msg(e.message, true); loadUsers(); }
    });
    const act = el("td");
    if (!self) {
      const b = el("button", __("Odebrat"), "small danger");
      b.onclick = async () => {
        if (!(await ask(__`Odebrat ${u.email} z tenanta?`))) return;
        try { await api("DELETE", `/tenants/${tenantId}/users/${u.id}`); loadUsers(); } catch (e) { msg(e.message, true); }
      };
      act.appendChild(b);
    }
    if (me.superadmin && u.mfa) {
      const b = el("button", __("Reset MFA"), "small secondary");
      b.onclick = async () => {
        if (!(await ask(__`Resetovat MFA pro ${u.email}? Při dalším přihlášení si ho nastaví znovu.`))) return;
        try { await api("POST", `/users/${u.id}/reset-mfa`); loadUsers(); } catch (e) { msg(e.message, true); }
      };
      act.append(" ", b);
    }
    const td = el("td"); td.appendChild(sel);
    // the personal account on the devices: a superadmin sets it up, a tenant admin can have a new password made
    const acc = el("td"), a = u.ros_account;
    acc.appendChild(el("span", a ? `${a.name} · ${a.group} · ${a.ok}/${a.ok + a.pending_n}` : "–", a ? "" : "muted"));
    if (a && a.skipped) acc.appendChild(el("small", __`(+${a.skipped} sledovaných bez účtu)`, "muted ra-sub"));
    if (me.superadmin) acc.append(" ", actBtn(a ? __("Upravit…") : __("Založit…"), () => openRosAccount(u.id), "small secondary"));
    else if (a) acc.append(" ", actBtn(__("Nové heslo"), async () => {
      if (!(await ask(__`Vygenerovat pro ${u.email} nové heslo na zařízení tohoto tenanta? Staré přestane platit. Nové uvidí jen on ve svém profilu.`))) return;
      try { await api("POST", `/users/${u.id}/ros-account/reset`, { tenant_id: tenantId }); msg(__("Nové heslo se rozesílá na zařízení")); } catch (e) { msg(e.message, true); }
    }, "small secondary"));
    tr.append(el("td", u.email + (u.locked ? __(" (zamčeno)") : "") + (u.is_active ? "" : __(" (neaktivní)"))), td,
              el("td", u.mfa ? __("ano") : __("zatím ne")), el("td", fmtTime(u.last_login)), acc, act);
    tb.appendChild(tr);
  }
  loadMyAccounts(); loadRosSettings();
}

// --- personal RouterOS accounts of controller users -------------------------------------------------------------
const ra = { user: null, data: null, scope: [], sel: [], modes: [] };
function raClose() { $("ra-dlg").hidden = true; }
function raDevices(t) {
  if (!t.in_scope) return __("účet tu není");
  const parts = [__`${t.ok} z ${t.ok + t.pending_n}`];
  if (t.pending_n) parts.push(__`čeká: ${t.pending.join(", ")}` + (t.pending_n > t.pending.length ? "…" : ""));
  if (t.skipped) parts.push(__`${t.skipped} sledovaných bez účtu`);
  return parts.join(" · ");
}
async function openRosAccount(userId) {
  let r;
  try { r = await api("GET", `/users/${userId}/ros-account`); } catch (e) { return msg(e.message, true); }
  ra.user = userId; ra.data = r;
  $("ra-title").textContent = __`${r.email} – účet na MikroTicích`;
  const box = $("ra-body"); box.textContent = "";
  box.appendChild(el("p", __("Osobní účet pro WinBox a záchranu, když controller nejede. Změny pak v historii zařízení uvidíš pod jeho jménem, ne pod „admin“."), "muted"));
  const on = el("label", null, "dng-ok"), cb = el("input"); cb.type = "checkbox"; cb.id = "ra-on"; cb.checked = r.exists ? r.enabled : true;
  on.append(cb, el("span", __("Zakládat tomuto uživateli účet na zařízeních"))); ra.on = cb;
  box.appendChild(on);
  const nm = el("label", null, "pe-field"), inp = el("input"); inp.type = "text"; inp.id = "ra-name"; inp.value = r.name; inp.maxLength = 32;
  nm.append(el("span", __("Jméno účtu v RouterOS")), inp); ra.name = inp;
  box.append(nm, el("p", __("Navrženo z e-mailu, jde změnit. Stejné u všech tenantů. Nejde „admin“ ani účet controlleru."), "muted small"));
  box.appendChild(el("h4", __("Kde účet bude")));
  ra.scope = []; ra.sel = [];
  const sc = el("div", null, "ra-scope");
  for (const [v, title, sub] of [["all", __("Všude, kam má přístup"), __("Řídí se rolemi v controlleru. Přidáš tenanta, účet se založí; odebereš, zmizí.")],
                                 ["selected", __("Jen u vybraných tenantů"), __("Zaškrtneš v tabulce níž. Ostatní zařízení účet nedostanou.")]]) {
    const l = el("label", null, "dng-ok"), rb = el("input"); rb.type = "radio"; rb.name = "ra-scope"; rb.value = v; rb.checked = r.scope === v;
    rb.addEventListener("change", raScope); ra.scope.push(rb);
    const t = el("span"); t.append(el("b", title), el("br"), el("span", sub, "muted small")); l.append(rb, t); sc.appendChild(l);
  }
  box.appendChild(sc);
  box.appendChild(el("h4", __("Stav podle tenantů")));
  const tb = el("table", null, "ra-t"), hr = el("tr");
  for (const h of ["", __("Tenant"), __("Role → skupina"), __("Zařízení")]) hr.appendChild(el("th", h));
  tb.appendChild(hr);
  for (const t of r.tenants) {
    const tr = el("tr"), c = el("td"), ch = el("input"); ch.type = "checkbox"; ch.className = "ra-sel"; ch.value = t.tenant_id; ch.checked = t.selected;
    ch.setAttribute("aria-label", t.tenant); c.appendChild(ch); ra.sel.push(ch);
    tr.append(c, el("td", t.tenant), el("td", t.group), el("td", r.exists ? raDevices(t) : "–"));
    tb.appendChild(tr);
  }
  box.appendChild(tb);
  if (!r.tenants.length) box.appendChild(el("p", __("Uživatel zatím nemá roli v žádném tenantovi."), "muted"));
  const pw = el("div", null, "dng-safe"), pt = el("div");
  pt.append(el("b", __("Heslo")), el("br"), el("span", __("Generuje controller, pro každého tenanta jiné. Vidí ho jen majitel účtu ve svém profilu. Ty ho neuvidíš, můžeš jen vygenerovat nové."), "muted small"));
  pw.appendChild(pt);
  if (r.exists) pw.appendChild(actBtn(__("Vygenerovat nová hesla…"), async () => {
    if (!(await ask(__`Vygenerovat pro ${r.email} nová hesla u všech tenantů? Stará přestanou platit, jakmile si je zařízení převezmou.`))) return;
    try { const x = await api("POST", `/users/${userId}/ros-account/reset`, {}); msg(__`Nová hesla: ${x.tenants} tenantů`); } catch (e) { msg(e.message, true); }
  }, "small secondary"));
  box.appendChild(pw);
  $("ra-save").disabled = !r.can_edit;
  $("ra-dlg").hidden = false;
  raScope();
}
function raScope() {
  const sel = ra.scope.find((x) => x.checked);
  for (const ch of ra.sel) ch.disabled = !sel || sel.value !== "selected";
}
$("ra-x").addEventListener("click", raClose);
$("ra-cancel").addEventListener("click", raClose);
$("ra-save").addEventListener("click", async () => {
  const sel = ra.scope.find((x) => x.checked);
  const body = { enabled: ra.on.checked, name: ra.name.value.trim().toLowerCase(), scope: sel ? sel.value : "all",
                 tenants: ra.sel.filter((x) => x.checked).map((x) => x.value) };
  try {
    await api("PUT", `/users/${ra.user}/ros-account`, body);
    msg(__("Účet uložen – zařízení ho dostanou při dalším hlášení")); raClose(); loadUsers();
  } catch (e) { msg(e.message, true); }
});

// the owner: the accounts per tenant; a password is shown only after the controller password again
async function loadMyAccounts() {
  const box = $("ra-mine"); if (!box) return;
  let r;
  try { r = await api("GET", "/me/ros-accounts"); } catch (e) { box.textContent = e.message; return; }
  box.textContent = "";
  if (!r.exists || !r.enabled) {
    box.appendChild(el("p", r.exists ? __("Tvůj účet na zařízeních je vypnutý.") : __("Osobní účet na zařízeních zatím nemáš. Zakládá ho superadmin."), "muted"));
    if (r.can_edit) box.appendChild(actBtn(r.exists ? __("Upravit…") : __("Založit můj účet…"), () => openRosAccount(me.id), "small"));
    return;
  }
  const intro = el("p", null, "muted"); intro.append(__("Tvoje přihlášení do WinBoxu: jméno") + " ", el("b", r.name), ", " + __("heslo podle tenanta. Funguje i bez controlleru, třeba z MNG portu."));
  box.appendChild(intro);
  const tb = el("table", null, "ra-t"), hr = el("tr");
  for (const h of [__("Tenant"), __("Skupina"), __("Heslo"), "", __("Zařízení")]) hr.appendChild(el("th", h));
  tb.appendChild(hr);
  for (const t of r.tenants) {
    const tr = el("tr"), pw = el("td", t.has_password ? "••••••••••••" : __("zatím není"), "ra-pw"), acts = el("td");
    if (t.has_password) acts.appendChild(actBtn(__("Zobrazit"), async () => {
      const p = await askPassword(__`Heslo do controlleru (zobrazení hesla pro ${t.tenant} se zapíše do auditu):`, __("Zobrazit"));
      if (!p) return;
      try {
        const x = await api("POST", "/me/ros-accounts/reveal", { tenant_id: t.tenant_id, password: p });
        pw.textContent = x.password; acts.textContent = "";
        acts.appendChild(actBtn(__("Kopírovat"), () => copyText(x.password, __("Heslo")), "small secondary"));
        setTimeout(() => { pw.textContent = "••••••••••••"; loadMyAccounts(); }, 60000);   // hidden again after a minute
      } catch (e) { msg(e.message, true); }
    }, "small secondary"));
    const dv = el("td", raDevices(t));
    dv.appendChild(el("small", t.shown_at ? __`heslo zobrazeno ${fmtTime(t.shown_at)}` : __("heslo zatím nezobrazeno"), "muted ra-sub"));
    tr.append(el("td", t.tenant), el("td", t.group), pw, acts, dv);
    tb.appendChild(tr);
    if (t.command) {
      const cr = el("tr"), cc = el("td"); cc.colSpan = 5; cc.className = "muted small ra-cmd";
      cc.append(__`Na ${t.skipped} sledovaných zařízeních účet controller nezakládá. Příkaz do WinBoxu (heslo doplň):` + " ", el("code", t.command));
      cr.appendChild(cc); tb.appendChild(cr);
    }
  }
  box.appendChild(tb);
  const acts = el("div", null, "intent-acts");
  const change = async (own) => {
    let nw = null;
    if (own) { nw = await askText(__("Vlastní heslo na zařízení (12–64 znaků, bez diakritiky; ne stejné jako do controlleru):"), "", __("Dál"), 64); if (!nw) return; }
    else if (!(await ask(__("Vygenerovat nová hesla u všech tenantů? Stará přestanou platit, jakmile si je zařízení převezmou.")))) return;
    const p = await askPassword(__("Heslo do controlleru:"), __("Potvrdit"));
    if (!p) return;
    try { await api("POST", "/me/ros-accounts/password", { password: p, new: nw }); msg(__("Heslo změněno – zařízení ho dostanou při dalším hlášení")); loadMyAccounts(); }
    catch (e) { msg(e.message, true); }
  };
  acts.append(actBtn(__("Nastavit vlastní…"), () => change(true), "small secondary"), actBtn(__("Vygenerovat nová…"), () => change(false), "small secondary"));
  if (r.can_edit) acts.appendChild(actBtn(__("Upravit účet…"), () => openRosAccount(me.id), "small secondary"));
  box.append(acts, el("p", __("Správce tvoje hesla nevidí, může ti jen vygenerovat nová. Každé zobrazení a změna se zapíše do auditu."), "muted small"));
}

// monitored devices: where the controller may make the accounts (superadmin)
const RA_MODE = [["", __("podle globálního")], ["on", __("povoleno")], ["off", __("zakázáno")]];
async function loadRosSettings() {
  const card = $("ra-set-card"); if (!card) return;
  card.hidden = !(me && me.superadmin);
  if (card.hidden) return;
  let r;
  try { r = await api("GET", "/ros-accounts/settings"); } catch (e) { return msg(e.message, true); }
  $("ra-glob").checked = r.monitored;
  const tb = $("ra-sites"); tb.textContent = ""; ra.modes = [];
  for (const s of r.sites) {
    const tr = el("tr"), c = el("td"), sel = el("select"), eff = el("td");
    for (const [v, l] of RA_MODE) { const o = el("option", l); o.value = v; sel.appendChild(o); }
    sel.value = s.mode === true ? "on" : s.mode === false ? "off" : "";
    sel.setAttribute("aria-label", s.site); ra.modes.push([s.site_id, sel]);
    const show = () => { const on = sel.value === "on" || (sel.value === "" && $("ra-glob").checked); eff.textContent = on ? __("účty se založí") : __("bez účtů"); };
    sel.addEventListener("change", show); $("ra-glob").addEventListener("change", show); show();
    c.appendChild(sel);
    tr.append(el("td", s.site), el("td", s.tenant), el("td", String(s.monitored)), c, eff);
    tb.appendChild(tr);
  }
}
$("ra-set-save").addEventListener("click", async () => {
  const sites = {};
  for (const [sid, sel] of ra.modes) sites[sid] = sel.value === "on" ? true : sel.value === "off" ? false : null;
  try { await api("PUT", "/ros-accounts/settings", { monitored: $("ra-glob").checked, sites }); msg(__("Uloženo")); loadRosSettings(); loadUsers(); }
  catch (e) { msg(e.message, true); }
});

$("user-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target);
  try {
    const r = await api("POST", `/tenants/${tenantId}/users`, { email: f.get("email"), role: f.get("role") });
    const t = $("user-temp");
    t.hidden = !r.temp_password;
    t.textContent = r.temp_password
      ? __`Nový účet ${r.email}: dočasné heslo ${r.temp_password} – předej ho bezpečně, zobrazí se jen teď. MFA si nastaví při prvním přihlášení.`
      : "";
    if (!r.temp_password) msg(__`${r.email} přidán do tenanta`);
    ev.target.reset();
    loadUsers();
  } catch (e) { msg(e.message, true); }
});

$("pw-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target);
  try {
    await api("POST", "/me/password", { old: f.get("old"), new: f.get("new") });
    msg(__("Heslo změněno, ostatní relace odhlášeny"));
    ev.target.reset();
    $("pw-card").hidden = true;
  } catch (e) { msg(e.message, true); }
});

// --- display preferences (only in this browser) --------------------------------------------

const prefs = (() => { try { return JSON.parse(localStorage.getItem("mtc-view") || "{}"); } catch (e) { return {}; } })();
function savePrefs() { try { localStorage.setItem("mtc-view", JSON.stringify(prefs)); } catch (e) { /* no storage */ } }

// --- navigation: left panel with sections, site and detail tabs -----------------------------

// site: five sections as in UniFi; at the bottom the whole tenant (sites, users, system)
// [key, label in the icon bar, full name (tooltip)]
const VIEWS = [["dash", __("Přehled"), __("Přehled lokality")], ["map", __("Mapa"), __("Mapa lokality")], ["devices", __("Zařízení")], ["ports", __("Porty")], ["links", __("Spoje"), __("Bezdrátové spoje")], ["clients", __("Klienti")],
  ["traffic", __("Provoz"), __("Provoz a dostupnost")], ["logs", __("Logy"), __("Logy a diagnostika")], ["firewall", __("Firewall")],
  ["alerts", __("Upozornění"), __("Upozornění, změny a audit")], ["settings", __("Nastavení")]];
const SITE_VIEWS = ["dash", "map", "devices", "ports", "links", "clients", "traffic", "logs", "firewall", "alerts", "settings"];
// Traffic and Alerts share one page block (the former Activity), each section shows its own tabs from it
const VIEW_DOM = { traffic: "activity", alerts: "activity" };
const VIEW_TITLE = { traffic: __("Provoz"), alerts: __("Upozornění") };
// former sections (stored choices, links in the code): where they lead today – [section, tab]
const VIEW_OLD = { tenant: ["settings", "sites"], users: ["settings", "users"], backups: ["settings", "cbk"], system: ["settings", "sysst"] };
const ACT_OLD = { flow: "traffic", avail: "traffic" };       // tabs of the former Activity, the others belong to Alerts
const navBadges = {};

// ikony navigace (16 px, obrys)
const NAV_ICON = {
  dash: "M2 9l6-6 6 6M4 8v5h8V8", map: "M8 2.2a1.6 1.6 0 1 0 0 3.2 1.6 1.6 0 0 0 0-3.2zM3.3 10.6a1.6 1.6 0 1 0 0 3.2 1.6 1.6 0 0 0 0-3.2zM12.7 10.6a1.6 1.6 0 1 0 0 3.2 1.6 1.6 0 0 0 0-3.2zM8 5.4v2.8M8 8.2 3.9 10.8M8 8.2l4.1 2.6", devices: "M2 4h12v5H2zM2 11h12M5 6.5h.01M8 6.5h.01", clients: "M3 3h10v7H3zM1.5 13h13",
  ports: "M2 4h12v8H2zM5 7v3M8 7v3M11 7v3",
  logs: "M3.5 1.8h6.5l2.5 2.5v9.9h-9zM5.5 6.5h5M5.5 9h5M5.5 11.5h3",
  links: "M1.8 6.6a9 9 0 0 1 12.4 0M4.2 9.1a5.6 5.6 0 0 1 7.6 0M6.5 11.5a2.3 2.3 0 0 1 3 0M8 13.6h.01",
  settings: "M3 4h10M3 8h10M3 12h10M6 2.5v3M10 6.5v3M5 10.5v3", activity: "M1.5 8h3l2-5 3 10 2-5h3", traffic: "M1.5 8h3l2-5 3 10 2-5h3",
  firewall: "M2.5 2.5h4.5v4.5H2.5zM9 2.5h4.5v4.5H9zM2.5 9h4.5v4.5H2.5zM9 9h4.5v4.5H9z",
  alerts: "M4 11V7.5a4 4 0 0 1 8 0V11l1.2 1.6H2.8zM6.6 14h2.8",
  tenant: "M2 14V4l5-2v12M7 6l7 2v6M1 14h14", users: "M8 8a3 3 0 100-6 3 3 0 000 6zM2.5 14c.6-3 2.7-4.5 5.5-4.5s4.9 1.5 5.5 4.5",
  system: "M3 3h10v4H3zM3 9h10v4H3zM5.5 5h.01M5.5 11h.01",
  backups: "M4.5 12.5a3 3 0 0 1-.4-6 4 4 0 0 1 7.7-.6 3.2 3.2 0 0 1-.3 6.6zM8 11V7.5M6.3 9 8 7.3 9.7 9",
};
function navIcon(key) {
  const NS = "http://www.w3.org/2000/svg";
  if (typeof document.createElementNS !== "function") return el("span");
  const svg = document.createElementNS(NS, "svg"); svg.setAttribute("viewBox", "0 0 16 16"); svg.setAttribute("aria-hidden", "true");
  const p = document.createElementNS(NS, "path"); p.setAttribute("d", NAV_ICON[key] || ""); svg.appendChild(p);
  return svg;
}

function buildNav() {
  const nav = $("nav-items"); nav.textContent = "";
  for (const [key, label, full] of VIEWS) {
    if (key === "alerts") nav.appendChild(el("div", null, "nav-sep"));
    const b = el("button", null, "navbtn"); b.type = "button"; b.id = "nav-" + key; b.title = full || label;
    const lab = el("span", null, "nlabel");
    lab.append(navIcon(key), document.createTextNode(label));
    b.appendChild(lab);
    const badge = el("span", "", "nbadge"); badge.hidden = true;
    b.appendChild(badge); navBadges[key] = badge;
    // switching the section in the left menu closes the device panel (it belongs to the section it was opened from)
    b.addEventListener("click", () => { hmenuClose(); if (detailId) closeDetail(); if ($("app").hidden) { show("app"); loadDevices(); } showView(key, true); });
    nav.appendChild(b);
  }
  setMenuRoles();
}
// settings items only for the operator (controller backups, certificate, time, templates, system state)
const SET_SUPER = ["setcbk-btn", "settls-btn", "setwb-btn", "setsnmp-btn", "setsys-btn"];
function setMenuRoles() { for (const id of SET_SUPER) $(id).hidden = !(me && me.superadmin); }

// dropdown menus in the header (customer management, user): one open, a click outside or Esc closes it
const HMENUS = [["umenu-btn", "umenu-list"]];
function hmenuClose() { for (const [b, l] of HMENUS) { $(l).hidden = true; $(b).setAttribute("aria-expanded", "false"); } }
for (const [b, l] of HMENUS) $(b).addEventListener("click", (e) => {
  e.stopPropagation(); const open = $(l).hidden; hmenuClose();
  if (open) { $(l).hidden = false; $(b).setAttribute("aria-expanded", "true"); }
});
for (const [, l] of HMENUS) $(l).addEventListener("click", (e) => e.stopPropagation());
if (typeof document.addEventListener === "function") {
  document.addEventListener("click", hmenuClose);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") hmenuClose(); });
}
$("hdr-bell").addEventListener("click", () => openSub("activity", alertsOpen[0] ? "alerts" : plansOpen ? "plans" : "tl"));

// section subtabs: [key, button, panel, loader]; loaders are defined below (evaluated when called)
const SUBTABS = {
  dash: [["dash", null, null, () => loadDash()]],
  map: [["infra", "infra-btn", "infra-wrap", () => loadInfra()], ["topo", "topo-btn", "topo-wrap", () => loadTopology()],
        ["stp", "stp-btn", "stp-wrap", () => loadStp()]],
  devices: [["list", "devlist-btn", "devlist-wrap", () => loadDevices()],
            ["prep", "prep-btn", "prep-wrap", () => { $("token-site").value = siteId(); loadPrep(); loadDeploy(); }],
            ["upd", "devupd-btn", "devupd-wrap", () => loadUpgrade()],
            ["ext", "ext-btn", "ext-wrap", () => loadExt()], ["unm", "unm-btn", "unm-wrap", () => loadUnm()]],
  links: [["links", null, null, () => loadLinks()]],
  clients: [["insight", "clv-btn", "clv-wrap", () => loadClientView()], ["clients", "cll-btn", "cl-ux", () => loadClients()],
            ["ipam", "ipam-btn", "ipam-wrap", () => loadIpam()]],
  ports: [["ports", null, null, () => loadPortMap()]],
  logs: [["logs", "lgl-btn", "lgl-wrap", () => loadSiteLogs()],
         ["ifc", "lgi-btn", "lgi-wrap", () => loadLgIfc()], ["tools", "lgt-btn", "lgt-wrap", () => loadLgTools()]],
  settings: [["net", "net-btn", "net-wrap", () => { loadNetworks(); loadProfiles(); }], ["wifi", "wifi-btn", "wifiset-wrap", () => { loadIntent(); loadWifi(); }],
             ["inet", "inet-btn", "inet-wrap", () => loadSetInternet()],
             ["vpn", "vpn-btn", "vpn-wrap", () => loadSetVpn()],
             ["devbk", "devbk-btn", "devbk-wrap", () => loadDevBackups()],
             ["upd", "upd-btn", "upd-wrap", () => loadUpgrade()],
             ["logdata", "logdata-btn", "logdata-wrap", () => { loadPolling(); loadDataCare(); }],
             ["ov", "setov-btn", "setov-wrap", () => loadSetOverview()]],
  activity: [["tl", "tl-btn", "tl-wrap", () => loadTimeline()], ["avail", "avail-btn", "avail-wrap", () => loadAvail()], ["flow", "flow-btn", "flow-wrap", () => loadFlow()], ["vpnlog", "vpnlog-btn", "vpnlog-wrap", () => loadVpnLog()], ["alerts", "alerts-btn", "alerts-wrap", () => loadAlerts()], ["plans", "plans-btn", "plans-wrap", () => loadPlans()],
             ["audit", "audit-btn", "audit-wrap", () => loadAudit()]],
};
// regrouping: Activity splits into Traffic and Alerts, Firewall is its own section, controller management is in Settings
{
  const act = SUBTABS.activity; delete SUBTABS.activity;
  const pick = (keys) => keys.map((k) => act.find((t) => t[0] === k));
  SUBTABS.traffic = pick(["flow", "vpnlog", "avail"]);
  SUBTABS.alerts = pick(["alerts", "tl", "plans", "audit"]);
  SUBTABS.firewall = [["fw", "fwz-btn", "setfw-wrap", () => loadSetFirewall()], ["check", "fwc-btn", "fwc-wrap", () => loadFwCheck()],
                      ["sec", "fws-btn", "setsec-wrap", () => loadSetSecurity()]];
  SUBTABS.settings = SUBTABS.settings.concat([
    ["setnt", "setnt-btn", "setnt-wrap", () => { loadNotifyTargets(); loadIncidentConf(); }],
    ["users", "setusers-btn", "view-users", () => loadUsers()],
    ["sites", "setsites-btn", "view-tenant", () => {}],
    ["cbk", "setcbk-btn", "view-backups", () => loadBackups()],
    ["tls", "settls-btn", "tlsset-wrap", () => loadTls()],
    ["timedns", "settime-btn", "timedns-wrap", () => { loadNetsvc(); if (siteId()) { loadNtpPolicy(); loadDnsSite(); } }],
    ["remote", "setwb-btn", "setwb-wrap", () => loadWinboxSettings()],
    ["snmpt", "setsnmp-btn", "snmpt-wrap", () => loadSnmpTpl()],
    ["sysst", "setsys-btn", "view-system", () => { loadSystem(); loadCmdcheck(); }]]);
}
// settings tabs that do not need a selected site (controller and customer management)
const SUB_GLOBAL = new Set(["setnt", "users", "sites", "cbk", "tls", "timedns", "remote", "snmpt", "sysst"]);
const subAllowed = (t) => !SET_SUPER.includes(t[1]) || !!(me && me.superadmin);
function subOf(view) {
  const tabs = SUBTABS[view]; if (!tabs) return null;
  const want = (prefs.sub || {})[view];
  return tabs.find((t) => t[0] === want && subAllowed(t)) || tabs[0];
}
function activateSub(view, key) {
  prefs.sub = { ...(prefs.sub || {}), [view]: key }; savePrefs();
  // section above the shared block: hide the tabs and panels of the other section
  for (const [other, tabs] of Object.entries(SUBTABS)) {
    if (other === view || !VIEW_DOM[view] || VIEW_DOM[other] !== VIEW_DOM[view]) continue;
    for (const [, btn, pane] of tabs) { if (pane) $(pane).hidden = true; if (btn) $(btn).hidden = true; }
  }
  for (const [k, btn, pane] of SUBTABS[view]) {
    if (pane) $(pane).hidden = k !== key;
    if (btn) { $(btn).className = k === key ? "active" : ""; if (VIEW_DOM[view]) $(btn).hidden = false; }
  }
}
function subLoad(view, t) { if (t && tenantId && (siteId() || !SITE_VIEWS.includes(view) || SUB_GLOBAL.has(t[0]))) t[3](); }
function openSub(view, key) {
  if (view === "activity") view = ACT_OLD[key] || "alerts";
  if (VIEW_OLD[view]) [view, key] = VIEW_OLD[view];
  if (view === "settings" && key === "fw") { showView("firewall", true); return; }
  if (prefs.view !== view) showView(view);
  const t = SUBTABS[view].find((x) => x[0] === key && subAllowed(x)) || SUBTABS[view][0];
  activateSub(view, t[0]);
  subLoad(view, t);
}
for (const [view, tabs] of Object.entries(SUBTABS)) for (const [k, btn] of tabs) if (btn) $(btn).addEventListener("click", () => openSub(view, k));

function showView(key, load) {
  if (key === "activity") key = "alerts";
  if (VIEW_OLD[key]) { openSub(VIEW_OLD[key][0], VIEW_OLD[key][1]); return; }
  if (!VIEWS.some(([k]) => k === key)) key = "dash";
  if (key !== "map" && mapFullOn()) mapFull(false);   // the full-area map belongs to the Map section
  prefs.view = key; savePrefs();
  const dom = "view-" + (VIEW_DOM[key] || key), seen = new Set();
  for (const [k] of VIEWS) {
    const id = "view-" + (VIEW_DOM[k] || k);
    if (!seen.has(id)) { seen.add(id); const v = $(id); if (v) v.hidden = id !== dom; }
    const b = $("nav-" + k); if (b) b.className = "navbtn" + (k === key ? " active" : "");
  }
  if (VIEW_TITLE[key]) $("act-title").textContent = VIEW_TITLE[key];
  $("nav-site").hidden = !SITE_VIEWS.includes(key);
  const t = subOf(key);
  if (t) { activateSub(key, t[0]); if (load) subLoad(key, t); }
  if (key === "dash") renderOverview();
}
// search in the settings side menu: keeps only items containing the query, and group headings that have something to show
const SET_GROUPS = [["set-h-site", ["net-btn", "wifi-btn", "inet-btn", "vpn-btn", "devbk-btn", "upd-btn", "logdata-btn", "settime-btn"]], ["set-h-watch", ["setnt-btn"]],
  ["set-h-ctl", ["setusers-btn", "setsites-btn", "setcbk-btn", "settls-btn", "setwb-btn", "setsnmp-btn", "setsys-btn"]]];
$("set-search").addEventListener("input", () => {
  const q = gsNorm($("set-search").value.trim());
  for (const [head, ids] of SET_GROUPS) {
    let any = false;
    for (const id of ids) {
      const n = $(id), ok = (!q || gsNorm(n.textContent).includes(q)) && !(SET_SUPER.includes(id) && !(me && me.superadmin));
      n.hidden = !ok; any = any || ok;
    }
    $(head).hidden = !any;
  }
});

// --- Site overview: gateway and link summary, traffic with latency and loss, top APs and clients, what is being watched ---
const dash = { hours: 24, data: null, traffic: null, wan: null, layers: { traffic: true, rtt: true, loss: true } };
const DASH_RANGES = [[1, __("1 h")], [24, __("24 h")], [168, __("7 dní")], [720, __("30 dní")]];
async function loadDash() {
  if (!tenantId || !siteId()) return;
  const site = siteId();
  let d;
  try { d = await api("GET", `/tenants/${tenantId}/sites/${site}/dash?hours=${dash.hours}`); } catch (e) { return msg(e.message, true); }
  if (site !== siteId()) return;
  dash.data = d; dash.traffic = null;
  const g = d.gateway, w = g && (g.wans.find((x) => x.interface === dash.wan) || g.wans.find((x) => x.active) || g.wans[0]);
  dash.wan = w ? w.interface : null;
  renderDash();
  if (!w) return;
  try {
    const t = await api("GET", `/tenants/${tenantId}/devices/${g.id}/traffic?hours=${dash.hours}&interface=${encodeURIComponent(w.interface)}`);
    if (dash.data === d) { dash.traffic = t.points || []; renderDash(); }
  } catch (_e) { /* the chart stays without traffic */ }
}
// site health in five parts: Internet · Gateway · Switches · Wi-Fi · Clients (colour + one sentence why)
function dashHealth(d) {
  const sel = $("site-sel"), opt = sel.options && sel.options[sel.selectedIndex];
  $("dash-site").textContent = opt ? opt.textContent : "";
  const c = d.counts || {}, r = d.roles || {}, g = d.gateway, devs = (c.managed || 0) + (c.watched || 0);
  $("dash-sum").textContent = "· " + __`${devs} zařízení · ${c.clients || 0} klientů`;
  $("dash-upd").textContent = __`aktualizováno ${new Date().toLocaleTimeString(LOCALE, { hour: "2-digit", minute: "2-digit" })}`;
  const box = $("dash-health"); box.textContent = "";
  const tile = (title, state, value, note, act) => {
    const b = el("button", null, "dz-hl " + state); b.type = "button";
    const h = el("span", null, "dz-hl-t"); h.append(el("i", "", "dz-dot " + state), document.createTextNode(title));
    b.append(h, el("b", value), el("small", note || "", "muted"));
    b.addEventListener("click", act); box.appendChild(b);
  };
  const pct = (v) => v.toLocaleString(LOCALE, { maximumFractionDigits: 1 }) + " %";
  // Internet
  if (!g) tile(__("Internet"), "none", __("bez brány"), __("lokalita nemá spravovanou bránu"), () => openSub("settings", "inet"));
  else {
    const w = g.wans.find((x) => x.active), av = d.probe.availability;
    const rtts = (d.probe.targets || []).map((t) => t.rtt_avg).filter((v) => v != null);
    const rtt = rtts.length ? Math.min(...rtts) : null;
    const st = !w || (av != null && av < 95) ? "bad" : av != null && av < 99 ? "warn" : "ok";
    const val = w ? [w.comment || w.interface, av != null ? pct(av) : null, rtt != null ? wlN(rtt, "ms") : null].filter(Boolean).join(" · ") : __("žádná aktivní linka");
    const other = g.wans.filter((x) => x !== w);
    tile(__("Internet"), st, val, other.length ? __`záloha: ${other.map((x) => x.interface).join(", ")}` : __("jedna linka"), () => openSub("settings", "inet"));
    // Gateway
    const gst = g.state === "offline" ? "bad" : g.cpu != null && g.cpu >= 90 ? "warn" : "ok";
    tile(__("Brána"), gst, g.state === "offline" ? __`${g.name} · offline` : g.name + (g.cpu != null ? ` · CPU ${g.cpu} %` : ""),
      [(g.version || "").split(" ")[0], g.uptime ? __`běží ${g.uptime}` : ""].filter(Boolean).join(" · "), () => openDetail(g.id));
  }
  const roleTile = (role, title, valFn, noteFn) => {
    const x = r[role]; if (!x || !x.total) return;
    const off = x.offline || [];
    const st = off.length ? (role === "switch" ? "bad" : "warn") : "ok";
    tile(title, st, valFn(x, off), noteFn(x, off), () => { devView.f = { role: [role] }; devView.state = "all"; saveDevView(); openSub("devices", "list"); });
  };
  const portIssues = (d.ports || []).length;
  roleTile("switch", __("Switche"), (x, off) => __`${x.total - off.length} z ${x.total}`,
    (x, off) => off.length ? __`${off[0].name} se neozývá` : portIssues ? __`porty s chybami: ${portIssues}` : __("bez problémů"));
  const a = d.wifi_auth || { ok: 0, fail: 0 }, tot = a.ok + a.fail, authPct = tot ? Math.round(a.ok / tot * 100) : null;
  roleTile("ap", __("Wi-Fi"), (x, off) => off.length ? __`${x.total} AP · ${off.length} offline` : __`${x.total} AP`,
    (x, off) => off.length ? __`${off[0].name} se neozývá` : authPct != null ? __`ověření ${authPct} %` : __`${c.wifi || 0} klientů`);
  const weak = ((d.signal_hist || []).find((b) => b.from == null) || {}).clients || 0;
  tile(__("Klienti"), authPct != null && authPct < 90 ? "warn" : "ok", String(c.clients || 0) + (weak ? " · " + __`${weak} slabý signál` : ""),
    __`drátoví ${c.wired || 0} · Wi-Fi ${c.wifi || 0}`, () => openSub("clients", "clients"));
  // VPN: how many are connected now, per server; suspicion and expiring validity in orange
  const v = d.vpn;
  if (v) {
    const parts = v.servers.map((s) => `${s.name} ${s.connected}`).join(" · ");
    const warn = [v.suspect ? __`${v.suspect} podezření` : "", v.expiring ? __`končí platnost ${v.expiring}` : ""].filter(Boolean).join(" · ");
    tile("VPN", v.suspect ? "warn" : "ok", __`${v.connected} připojení`, warn ? `${parts} · ${warn}` : parts, () => openSub("settings", "vpn"));
  }
}
// Devices: managed / monitored only / offline / foreign – a click opens the list with a filter
function dashDevs(d) {
  const box = $("dash-devs"), c = d.counts || {}; box.textContent = "";
  box.appendChild(el("b", String((c.managed || 0) + (c.watched || 0)), "dz-big"));
  const row = (dot, label, n, act) => {
    const b = el("button", null, "dz-crow"); b.type = "button";
    b.append(el("i", "", dot), el("span", label), el("b", String(n)));
    b.addEventListener("click", act); box.appendChild(b);
  };
  const go = (f, st) => () => { devView.f = f; devView.state = st || "all"; saveDevView(); openSub("devices", "list"); };
  row("mg-dot full", __("řízená"), c.managed || 0, go({ manage: ["full"] }));
  row("mg-dot watch", __("jen sledovaná"), c.watched || 0, go({ manage: ["watch"] }));
  if (c.offline) row("dz-dot bad", __("offline"), c.offline, go({}, "offline"));
  if (c.foreign) row("dz-dot warn", __("cizí (airOS, SNMP)"), c.foreign, () => openSub("devices", "ext"));
}
// internet links below the chart; a click selects the link for the chart
function dashLinks(d) {
  const box = $("dash-wans"); box.textContent = "";
  const g = d.gateway; if (!g) return;
  if (!g.wans.length) { box.appendChild(el("p", __("Brána nemá v inventuře výchozí routu – linku k internetu se nepodařilo určit."), "muted wl-note")); return; }
  for (const w of g.wans) {
    const b = el("button", null, "dz-link" + (w.interface === dash.wan ? " sel" : "")); b.type = "button";
    b.title = __`Brána poskytovatele ${w.gateway || "–"} · klik = graf této linky`;
    b.append(el("b", w.interface + (w.comment ? " · " + w.comment : "")), el("span", w.active ? __("aktivní") : __("neaktivní"), w.active ? "dz-ok-t" : "muted"),
      el("span", w.address || "–", "mono"), el("span", __`${fmtBytes(w.month_bytes)} za měsíc`, "muted dz-link-m"));
    b.addEventListener("click", () => { dash.wan = w.interface; loadDash(); });
    box.appendChild(b);
  }
  const t = d.probe.targets || [];
  if (t.length) {
    const p = el("div", null, "dz-probe muted");
    p.appendChild(document.createTextNode(__`Dostupnost ${dashRangeLabel()}:` + " " + (d.probe.availability != null ? d.probe.availability.toLocaleString(LOCALE, { maximumFractionDigits: 2 }) + " %" : "–") + " · "));
    t.forEach((x, i) => p.appendChild(el("span", (i ? " · " : "") + x.target + " " + (x.loss >= 100 ? __("neodpovídá") : wlN(x.rtt_avg, "ms")), x.loss >= 100 ? "dz-bad-t" : "")));
    const last = (dash.traffic || []).slice(-1)[0];
    if (last) p.append(document.createTextNode(" · " + __("teď") + " "), el("span", "↓ " + fmtBps(last.rx), "dz-rx"), document.createTextNode(" "), el("span", "↑ " + fmtBps(last.tx), "dz-tx"));
    box.appendChild(p);
  } else box.appendChild(el("p", __("Odezva internetu se začne měřit do 5 minut (brána pinguje 1.1.1.1 a 8.8.8.8)."), "muted wl-note"));
}
// Clients and Wi-Fi experience: signal distribution instead of an average per AP (an average hides a few weak clients)
function dashClients(d) {
  const c = d.counts || {}, box = $("dash-cl"); box.textContent = "";
  box.appendChild(el("b", String(c.clients || 0), "dz-big"));
  for (const [dot, label, n, f] of [["dz-dot info", __("drátoví"), c.wired || 0, "wired"], ["dz-dot wifi", "Wi-Fi", c.wifi || 0, "wifi"]]) {
    const b = el("button", null, "dz-crow"); b.type = "button"; b.append(el("i", "", dot), el("span", label), el("b", String(n)));
    b.addEventListener("click", () => openSub("clients", "clients")); b.title = f; box.appendChild(b);
  }
  const wb = $("dash-wifi"); wb.textContent = "";
  const hist = d.signal_hist || [], max = Math.max(1, ...hist.map((h) => h.clients));
  if (!hist.some((h) => h.clients)) { wb.appendChild(el("p", __("Teď není připojený žádný Wi-Fi klient."), "muted")); }
  else {
    const bars = el("div", null, "dz-hist");
    for (const h of hist) {
      const col = el("button", null, "dz-hcol"); col.type = "button";
      const lab = h.from == null ? `< ${h.to}` : h.to == null ? `≥ ${h.from}` : `${h.from}…${h.to}`;
      col.title = __`${h.clients} klientů se signálem ${lab} dBm`;
      const bar = el("i", "", h.from == null ? "bad" : h.from <= -75 || (h.to != null && h.to <= -67) ? "warn" : "ok");
      bar.style.height = Math.max(3, Math.round(h.clients / max * 54)) + "px";
      col.append(el("small", String(h.clients)), bar, el("span", lab.replace(/-/g, "−")));
      col.addEventListener("click", () => openSub("clients", "insight"));
      bars.appendChild(col);
    }
    const side = el("div", null, "dz-wside");
    const a = d.wifi_auth, tot = a.ok + a.fail;
    if (tot) { const pct = Math.round(a.ok / tot * 100); const s = el("span", __("Ověření") + " "); s.appendChild(el("b", `${pct} %`, pct < 90 ? "dz-warn-t" : "dz-ok-t")); side.appendChild(s); }
    const weak = (hist.find((h) => h.from == null) || {}).clients || 0;
    const s2 = el("span", __("Slabý signál") + " "); s2.appendChild(el("b", String(weak), weak ? "dz-warn-t" : "")); side.appendChild(s2);
    const wr = el("div", null, "dz-wrow"); wr.append(bars, side); wb.appendChild(wr);
    if (!tot) wb.appendChild(el("p", __("Úspěšnost ověření: zapni u AP sběr Wi-Fi událostí (syslog)."), "muted small"));
  }
}
const dashRangeLabel = () => (DASH_RANGES.find(([h]) => h === dash.hours) || [0, ""])[1];
// chart: link traffic (Mb/s on the right), latency (ms on the left), loss (bars, 100 % = full height), an availability strip at the bottom
function dashChart(d) {
  const box = $("dash-chart"); box.textContent = "";
  const W = Math.max(520, Math.floor(box.clientWidth || 900)), H = 230, L = 40, R = 56, T = 14, B = 34;
  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, class: "dz-svg", role: "img", "aria-label": __("Provoz, odezva a ztrátovost internetu") });
  const t1 = Date.now(), t0 = t1 - dash.hours * 3600e3, X = (t) => L + (W - L - R) * Math.max(0, Math.min(1, (t - t0) / (t1 - t0)));
  const tr = (dash.traffic || []).map((p) => ({ t: new Date(p.t).getTime(), rx: p.rx || 0, tx: p.tx || 0 }));
  const pr = (d.probe.points || []).map((p) => ({ t: new Date(p.at).getTime(), loss: p.loss, rtt: p.rtt }));
  const nice = (v, steps) => steps.find((s) => s >= v) || steps[steps.length - 1];
  const maxBps = nice(Math.max(1e5, ...tr.map((p) => Math.max(p.rx, p.tx))), [1e5, 2e5, 5e5, 1e6, 2e6, 5e6, 1e7, 2e7, 5e7, 1e8, 2e8, 5e8, 1e9, 2.5e9, 1e10]);
  const maxMs = nice(Math.max(20, ...pr.map((p) => p.rtt || 0)), [10, 20, 40, 80, 160, 320, 640, 2000]);
  const Y = (v, max) => T + (H - T - B) * (1 - Math.max(0, Math.min(1, v / max)));
  for (let k = 0; k <= 4; k++) {
    const y = T + (H - T - B) * k / 4;
    svg.appendChild(svgEl("line", { x1: L, y1: y, x2: W - R, y2: y, class: k === 4 ? "ax" : "grid" }));
    if (dash.layers.rtt && pr.length) svg.appendChild(svgEl("text", { x: L - 6, y: y + 4, class: "lab end" }, String(Math.round(maxMs * (4 - k) / 4))));
    if (dash.layers.traffic) svg.appendChild(svgEl("text", { x: W - R + 6, y: y + 4, class: "lab" }, k === 4 ? "0" : fmtBps(maxBps * (4 - k) / 4).replace("b/s", "b")));
  }
  if (dash.layers.rtt && pr.length) svg.appendChild(svgEl("text", { x: L - 6, y: 9, class: "lab end" }, "ms"));
  const path = (pts, f, max) => pts.map((p, i) => `${i ? "L" : "M"}${X(p.t).toFixed(1)} ${Y(f(p), max).toFixed(1)}`).join("");
  if (dash.layers.loss) for (const p of pr) if (p.loss > 0) {
    const h = (H - T - B) * Math.min(100, p.loss) / 100;
    svg.appendChild(svgEl("rect", { x: X(p.t) - 1.5, y: H - B - h, width: 3, height: h, class: "loss" }));
  }
  if (dash.layers.traffic && tr.length > 1) {
    svg.appendChild(svgEl("path", { d: path(tr, (p) => p.rx, maxBps) + `L${X(tr[tr.length - 1].t).toFixed(1)} ${H - B}L${X(tr[0].t).toFixed(1)} ${H - B}Z`, class: "rx-fill" }));
    svg.appendChild(svgEl("path", { d: path(tr, (p) => p.rx, maxBps), class: "rx" }));
    svg.appendChild(svgEl("path", { d: path(tr, (p) => p.tx, maxBps), class: "tx" }));
  }
  if (dash.layers.rtt && pr.length > 1) svg.appendChild(svgEl("path", { d: path(pr.filter((p) => p.rtt != null), (p) => p.rtt, maxMs), class: "rtt" }));
  const n = dash.hours <= 1 ? 4 : 6;
  for (let k = 0; k <= n; k++) {
    const t = t0 + (t1 - t0) * k / n;
    const lab = k === n ? __("teď") : new Date(t).toLocaleString(LOCALE, dash.hours > 48 ? { day: "numeric", month: "numeric" } : { hour: "2-digit", minute: "2-digit" });
    svg.appendChild(svgEl("text", { x: X(t), y: H - B + 15, class: "lab " + (k === n ? "end" : k ? "mid" : "") }, lab));
  }
  if (pr.length) {
    svg.appendChild(svgEl("rect", { x: X(pr[0].t), y: H - 7, width: Math.max(1, W - R - X(pr[0].t)), height: 4, rx: 2, class: "avail" }));
    const bw = Math.max(3, (W - L - R) * (dash.hours <= 48 ? 300e3 : 3600e3) / (t1 - t0));
    for (const p of pr) if (p.loss >= 100) svg.appendChild(svgEl("rect", { x: X(p.t) - bw / 2, y: H - 7, width: bw, height: 4, class: "avail-down" }));
  }
  if (!tr.length && !pr.length) svg.appendChild(svgEl("text", { x: W / 2, y: H / 2, class: "lab mid" }, d.gateway ? __("Zatím žádná data – první body přijdou do několika minut.") : __("Bez spravované brány není co kreslit.")));
  box.appendChild(svg);
}
function dashBars(box, rows, cls) {
  box.textContent = "";
  const max = Math.max(1, ...rows.map((r) => r.value));
  for (const r of rows) {
    const line = el(r.act ? "button" : "div", null, "dz-bar"); if (r.act) { line.type = "button"; line.addEventListener("click", r.act); }
    const bar = el("span", null, "dz-track"), fill = el("i", "", cls || ""); fill.style.width = Math.max(2, Math.round(r.value / max * 100)) + "%"; bar.appendChild(fill);
    const nm = el("span", r.name, "dz-name"); if (r.title) nm.title = r.title;
    line.append(nm, bar, el("span", r.text, "dz-val muted"));
    box.appendChild(line);
  }
}
function renderDash() {
  const d = dash.data; if (!d) return;
  dashHealth(d); dashDevs(d); dashLinks(d); dashClients(d);
  const rg = $("dash-range"); rg.textContent = "";
  for (const [h, lab] of DASH_RANGES) { const b = el("button", lab, h === dash.hours ? "active" : ""); b.type = "button"; b.addEventListener("click", () => { dash.hours = h; loadDash(); }); rg.appendChild(b); }
  const ly = $("dash-layers"); ly.textContent = "";
  for (const [k, lab, cls] of [["traffic", __("Provoz"), "rx"], ["rtt", __("Odezva"), "rtt"], ["loss", __("Ztrátovost"), "loss"]]) {
    const l = el("label", null, "dz-check"), i = el("input"); i.type = "checkbox"; i.checked = dash.layers[k];
    i.addEventListener("change", () => { dash.layers[k] = i.checked; dashChart(dash.data); });
    l.append(i, el("i", "", "dz-key " + cls), el("span", lab)); ly.appendChild(l);
  }
  $("dash-chart-t").textContent = d.gateway && dash.wan ? __`Internet · ${dash.wan}` : __("Internet");
  dashChart(d);
  const empty = (box, t) => { box.textContent = ""; box.appendChild(el("p", t, "muted")); };
  if (d.top_aps.length) dashBars($("dash-aps"), d.top_aps.map((a) => ({ name: a.name, value: a.bytes, text: `${fmtBytes(a.bytes)} · ${a.clients}`, title: __`${a.clients} klientů teď`, act: () => openDetail(a.device_id) })));
  else empty($("dash-aps"), __("Žádné AP s provozem."));
  if ((d.top_switches || []).length) dashBars($("dash-switches"), d.top_switches.map((a) => ({ name: a.name, value: a.bytes, text: fmtBytes(a.bytes), title: __`provoz po kabelu · ${a.ports} portů s provozem`, act: () => openDetail(a.device_id) })), "tx");
  else empty($("dash-switches"), __("Žádný provoz na kabelových portech."));
  if (d.top_clients.length) dashBars($("dash-clients"), d.top_clients.map((c) => ({ name: c.name, value: c.bytes, text: fmtBytes(c.bytes), title: `${c.device} · ${c.port}`, act: () => openInsight(c.mac) })), "tx");
  else empty($("dash-clients"), __("Zatím nic – počítají se drátoví klienti, kteří jsou na portu sami."));
  const w = $("dash-watch"); w.textContent = "";
  const row = (cls, name, val, act) => { const b = el("button", null, "dz-watch"); b.type = "button"; b.append(el("i", "", "dz-dot " + cls), el("span", name, "dz-name"), el("span", val, "muted")); b.addEventListener("click", act); w.appendChild(b); };
  for (const p of d.ports) row(p.level === "critical" ? "bad" : "warn", `${p.device} · ${p.port}`, p.errors_24h || !(p.why || []).length ? __`${p.errors_24h} chyb / 24 h` : p.why.includes("flap") ? __("linka padá") : p.why.includes("sfp") ? __("SFP mimo meze") : __("ke kontrole"), () => openSub("ports", "ports"));
  for (const l of d.links) row(l.state === "ok" ? "ok" : l.state === "unknown" ? "" : l.state === "degraded" ? "warn" : "bad", l.name + (wlForeign(l) ? " · " + __("hlídaný úsek") : ""), l.score != null ? `${l.score} / 100` : (WL_STATE[l.state] || [l.state])[0], () => openLink(l.id));
  if (!d.ports.length && !d.links.length) w.appendChild(el("p", __("Žádný bezdrátový spoj ani port s chybami."), "muted"));
  const svc = d.services || [];
  $("dash-svc-card").hidden = !svc.length;
  if (svc.length) dashBars($("dash-svc"), svc.map((x) => ({ name: x.name || __("ostatní"), value: x.bytes, text: fmtBytes(x.bytes), act: () => openSub("traffic", "flow") })), "ok");
}
$("dash-todo-all").addEventListener("click", () => openSub("alerts", "alerts"));
$("dash-dev-all").addEventListener("click", () => openSub("devices", "list"));
$("dash-cl-all").addEventListener("click", () => openSub("clients", "clients"));
$("dash-wifi-all").addEventListener("click", () => openSub("clients", "insight"));
if (typeof window !== "undefined" && window.addEventListener) {
  let dashResize = null;
  window.addEventListener("resize", () => { clearTimeout(dashResize); dashResize = setTimeout(() => { if (dash.data && prefs.view === "dash") dashChart(dash.data); }, 150); });
}

// --- Settings: left menu, Settings overview and Internet (mockups 9 and 10) ------------------------------------
const SET_ICON = {
  "setov-btn": "M1.5 8s2.4-4.5 6.5-4.5S14.5 8 14.5 8 12.1 12.5 8 12.5 1.5 8 1.5 8zM8 6.2a1.8 1.8 0 1 0 0 3.6 1.8 1.8 0 0 0 0-3.6z",
  "wifi-btn": NAV_ICON.links, "net-btn": "M6 2h4v3H6zM8 5v3M3 13v-3h10v3M8 8v2", "prof-btn": NAV_ICON.ports,
  "inet-btn": "M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2zM2 8h12M8 2c2 2 2 10 0 12M8 2c-2 2-2 10 0 12",
  "vpn-btn": "M4.5 7.5V5.5a3.5 3.5 0 0 1 7 0v2M3 7.5h10v6.5H3zM8 10v1.5",
  "devbk-btn": NAV_ICON.backups, "upd-btn": "M8 2.5v7M5.2 6.8 8 9.6l2.8-2.8M3 12.5h10", "logdata-btn": "M3 4.2c0-1 2.2-1.8 5-1.8s5 .8 5 1.8-2.2 1.8-5 1.8-5-.8-5-1.8zM3 4.2v7.6c0 1 2.2 1.8 5 1.8s5-.8 5-1.8V4.2M3 8c0 1 2.2 1.8 5 1.8s5-.8 5-1.8", "poll-btn": "M8 2.2a5.8 5.8 0 1 0 5.8 5.8M8 4.6V8l2.3 1.5M11.6 2.2h2.2v2.2", "data-btn": "M3 4.2c0-1 2.2-1.8 5-1.8s5 .8 5 1.8-2.2 1.8-5 1.8-5-.8-5-1.8zM3 4.2v7.6c0 1 2.2 1.8 5 1.8s5-.8 5-1.8V4.2M3 8c0 1 2.2 1.8 5 1.8s5-.8 5-1.8", "sys-btn": NAV_ICON.system,
  "setfw-btn": "M2.5 2.5h4.5v4.5H2.5zM9 2.5h4.5v4.5H9zM2.5 9h4.5v4.5H2.5zM9 9h4.5v4.5H9z",
  "setsec-btn": "M8 1.8 13 3.6v4c0 3-2.1 5.3-5 6.6-2.9-1.3-5-3.6-5-6.6v-4zM5.8 8l1.6 1.6 2.9-3.2",
};
Object.assign(SET_ICON, { "setnt-btn": NAV_ICON.alerts, "sys-btn": "M8 2.5v7M5.2 6.8 8 9.6l2.8-2.8M3 12.5h10", "setusers-btn": NAV_ICON.users, "setsites-btn": NAV_ICON.tenant,
  "setcbk-btn": NAV_ICON.backups, "settls-btn": "M4 7.5V5.5a4 4 0 0 1 8 0v2M3 7.5h10v6H3z", "settime-btn": "M8 2.2a5.8 5.8 0 1 0 0 11.6A5.8 5.8 0 0 0 8 2.2zM8 4.8V8l2.2 1.4", "setwb-btn": "M2 3h12v8H2zM5.5 14h5M8 11v3M5 6l2 1.5L5 9M8.5 9H11",
  "setsnmp-btn": NAV_ICON.ports, "setsys-btn": NAV_ICON.system });
for (const [id, d] of Object.entries(SET_ICON)) {
  const b = $(id), NS = "http://www.w3.org/2000/svg";
  if (!b || typeof document.createElementNS !== "function") continue;
  const label = b.textContent;
  const svg = document.createElementNS(NS, "svg"); svg.setAttribute("viewBox", "0 0 16 16"); svg.setAttribute("aria-hidden", "true");
  const p = document.createElementNS(NS, "path"); p.setAttribute("d", d); svg.appendChild(p);
  b.textContent = ""; b.append(svg, document.createTextNode(label));
}
NAV_ICON.globe = SET_ICON["inet-btn"]; NAV_ICON.net = SET_ICON["net-btn"]; NAV_ICON.zone = SET_ICON["setfw-btn"];
NAV_ICON.rules = "M3 4h10M3 8h10M3 12h6"; NAV_ICON.route = "M4 13V7a3 3 0 0 1 3-3h6M10.5 1.5 13 4l-2.5 2.5";
const setov = { wifi: null, nets: null, dash: null };
async function setovFetch() {
  const base = `/tenants/${tenantId}/sites/${siteId()}`, get = (u) => api("GET", base + u).catch(() => null);
  [setov.wifi, setov.nets, setov.dash] = await Promise.all([get("/wifi"), get("/networks"), get("/dash?hours=24")]);
}
function setBlock(box, title, icon, cols, rows, links, empty) {
  const s = el("section", null, "so-block"), h = el("div", null, "so-h");
  h.append(navIcon(icon), el("b", title)); s.appendChild(h);
  if (!rows.length) s.appendChild(el("p", empty, "muted"));
  else {
    const t = el("table", null, "so-t"), tr = el("tr");
    for (const c of cols) tr.appendChild(el("th", c));
    const th = el("thead"); th.appendChild(tr); t.appendChild(th);
    const tb = el("tbody");
    for (const r of rows) { const x = el("tr"); if (r.cls) x.className = r.cls; for (const c of r) { const td = el("td"); if (c && typeof c === "object") td.appendChild(c); else td.textContent = c == null || c === "" ? "–" : String(c); x.appendChild(td); } tb.appendChild(x); }
    t.appendChild(tb); s.appendChild(t);
  }
  const l = el("div", null, "so-links");
  for (const [label, fn] of links) { const b = el("button", label, "ux-link"); b.type = "button"; b.addEventListener("click", fn); l.appendChild(b); }
  s.appendChild(l); box.appendChild(s);
}
const soName = (ok, text) => { const s = el("span"); s.append(el("i", "", "dz-dot " + (ok ? "ok" : "bad")), document.createTextNode(" " + text)); return s; };
const soBand = (f) => (!f ? null : f < 3000 ? "2,4 GHz" : f < 5925 ? "5 GHz" : "6 GHz");
// internet link rows from the Site overview (gateway, default routes) – availability and latency are known only for the active link
function soWanRows(d, full) {
  const g = d && d.gateway; if (!g) return [];
  const pr = d.probe || { targets: [] }, rtt = pr.targets.filter((t) => t.loss < 100 && t.rtt_avg != null).map((t) => t.rtt_avg);
  return g.wans.map((w) => {
    const row = [soName(w.active, w.interface + (w.comment ? " · " + w.comment : "")), w.address || "–"];
    if (full) row.push(w.gateway || "–");
    row.push(w.active ? __("aktivní") : __("záloha / neaktivní"),
      w.active && pr.availability != null ? pr.availability.toLocaleString(LOCALE, { maximumFractionDigits: 2 }) + " %" : "–",
      w.active && rtt.length ? wlN(Math.min(...rtt), "ms", 0) : "–");
    if (full) row.push(fmtBytes(w.month_bytes));
    return row;
  });
}
async function loadSetOverview() {
  if (!tenantId || !siteId()) return;
  const site = siteId();
  await setovFetch();
  if (site !== siteId()) return;
  const box = $("setov-body"); box.textContent = "";
  // Wi-Fi: networks (SSIDs) composed from radios in AP mode
  const by = new Map();
  for (const r of ((setov.wifi || {}).radios || [])) {
    if (!r.ssid || r.disabled || (r.mode && !String(r.mode).startsWith("ap"))) continue;
    const x = by.get(r.ssid) || { aps: new Set(), bands: new Set(), clients: 0 };
    x.aps.add(r.device_id); const b = soBand(r.freq_now || Number(r.frequency)); if (b) x.bands.add(b); x.clients += r.clients || 0;
    by.set(r.ssid, x);
  }
  setBlock(box, "Wi-Fi", "links", [__("Název"), __("Vysílají AP"), __("Pásmo"), __("Klienti")],
    [...by.entries()].sort((a, b) => a[0].localeCompare(b[0])).map(([ssid, x]) => [soName(true, ssid), String(x.aps.size), [...x.bands].sort().join(" · ") || "–", String(x.clients)]),
    [[__("Spravovat"), () => openSub("settings", "wifi")]], __("V lokalitě zatím žádné AP nevysílá."));
  const nets = ((setov.nets || {}).networks || []);
  setBlock(box, __("Sítě"), "net", [__("Název"), "VLAN", __("Brána"), __("Podsíť"), "DHCP", __("Přiděleno"), __("Volných")],
    nets.map((n) => { const dh = n.dhcp || {}; return [soName(true, n.comment || n.name), n.vlan_id, n.router, n.subnet,
      dh.mode === "server" ? __("Server") : dh.mode === "relay" ? __("Relay") : "–", dh.mode === "server" && dh.size != null ? `${dh.used} / ${dh.size}` : "–", n.available]; }),
    [[__("Spravovat"), () => openSub("settings", "net")]], __("Na zařízeních lokality není žádná síť s adresou."));
  setBlock(box, "Internet", "globe", [__("Linka"), __("Adresa"), __("Stav"), __("Dostupnost 24 h"), __("Odezva")], soWanRows(setov.dash, false),
    [[__("Podrobnosti"), () => openSub("settings", "inet")]], __("Bez spravované brány (zařízení s rolí Brána) linky k internetu neznáme."));
}
async function loadSetInternet() {
  if (!tenantId || !siteId()) return;
  const site = siteId();
  await setovFetch();
  let ports = null;
  const g = setov.dash && setov.dash.gateway;
  if (g) try { ports = (await api("GET", `/tenants/${tenantId}/sites/${site}/ports`)).devices.find((d) => d.device_id === g.id) || null; } catch (_e) { /* no ports */ }
  if (site !== siteId()) return;
  const box = $("inet-body"); box.textContent = "";
  setBlock(box, __("Linky k internetu"), "globe", [__("Linka"), __("Adresa"), __("Brána poskytovatele"), __("Stav"), __("Dostupnost 24 h"), __("Odezva"), __("Data za měsíc")], soWanRows(setov.dash, true),
    [[__("Graf provozu a odezvy"), () => showView("dash", true)]], __("Bez spravované brány (zařízení s rolí Brána) linky k internetu neznáme."));
  if (!g) return;
  const wan = new Set(g.wans.map((w) => w.interface));
  const rows = ((ports && ports.ports) || []).map((p) => {
    const who = p.peer ? `${p.peer.device || "?"}${p.peer.port ? " · " + p.peer.port : ""}` : (p.clients && p.clients.length ? (p.clients.length === 1 ? (p.clients[0].hostname || p.clients[0].mac) : __`${p.clients.length} klientů`) : p.neighbor || "–");
    return [soName(!!p.running, p.port + (p.comment ? " · " + p.comment : "")), wan.has(p.port) ? __("Internet (WAN)") : __("Vnitřní síť"), p.running ? (PM_SPEED[pmSpeed(p)] || p.rate || __("linka")) : "–", who];
  });
  setBlock(box, __`Porty brány ${g.name}`, "ports", [__("Port"), __("Použití"), __("Rychlost"), __("Připojeno")], rows,
    [[__("Otevřít v Portech"), () => { pm.dev = g.id; openSub("ports", "ports"); }]], __("Porty brány zatím nejsou v inventuře."));
  let w = null;
  try { w = await api("GET", `/tenants/${tenantId}/sites/${site}/wan`); } catch (e) { box.appendChild(el("p", e.message, "dz-bad")); }
  if (site !== siteId() || !w) return;
  renderWanConf(box, w);
  const wsBox = el("div", null, "ws"); box.appendChild(wsBox);
  loadWanScen(wsBox, site);
}

// Settings → Internet: multiple links by scenario (wanscen.py, mockups 41/42) – A, B, C; link state and failover test
let ws = { box: null, site: null, st: null, cfg: null };
const WS_SC = { A: [__("Hlavní + záloha"), __("Vše hlavní linkou, při výpadku další podle pořadí."), __("2–3 linky")],
  B: [__("Rozložení zátěže"), __("Klienti rozdělení mezi linky podle vah, k tomu jedna záloha."), __("2–4 linky + 1 záloha")],
  C: [__("Sítě podle linek"), __("Každá síť svou linkou, při výpadku jinou (nebo počká)."), __("2–3 linky")] };
const WS_ROLE = { main: __("v pořadí"), lb: __("v rozložení"), backup: __("záloha"), off: __("nepoužívat") };
async function loadWanScen(box, site) {
  ws.box = box; ws.site = site; box.textContent = "";
  let st;
  try { st = await api("GET", `/tenants/${tenantId}/sites/${site}/wan/scenario`); }
  catch (e) { if (site === siteId()) box.appendChild(el("p", e.message, "muted wl-note")); return; }
  if (site !== siteId()) return;
  ws.st = st;
  ws.cfg = st.config ? JSON.parse(JSON.stringify(st.config)) : wsDefault(st);
  renderWanScen();
}
function wsDefault(st) {
  const links = st.detect.links.map((l, i) => ({ iface: l.iface, name: "", role: i < 2 ? "main" : "off", down: 100, up: 20, weight: 1, targets: (st.targets[i] || []).slice() }));
  return { scenario: "A", links, probe: { loss: 60, back: 180 }, split: "src", lb_nets: [], nets: [], servers: [], public_dns: false };
}
function wsInput(v, on, cls = "ws-in", type = "text") {
  const i = el("input", null, cls); i.type = type; i.value = v == null ? "" : String(v);
  i.addEventListener("change", () => on(type === "number" ? Number(i.value) : i.value.trim())); return i;
}
function wsSelect(opts, v, on) {
  const s = el("select", null, "ws-in");
  for (const [k, lab] of opts) { const o = el("option", lab); o.value = k; if (String(k) === String(v)) o.selected = true; s.appendChild(o); }
  s.addEventListener("change", () => on(s.value)); return s;
}
function wsTable(cols, rows) {
  const t = el("table", null, "so-t"), th = el("thead"), hr = el("tr");
  for (const c of cols) hr.appendChild(el("th", c));
  th.appendChild(hr); t.appendChild(th);
  const b = el("tbody");
  for (const r of rows) { const tr = el("tr"); for (const c of r) { const td = el("td"); if (c && typeof c === "object") td.appendChild(c); else td.textContent = c == null ? "" : String(c); tr.appendChild(td); } b.appendChild(tr); }
  t.appendChild(b);
  const w = el("div", null, "ws-tw"); w.appendChild(t); return w;   // a wide table only scrolls on mobile
}
function wsLinkState(l) {
  const up = l.probes.filter((p) => p.status === "up").length;
  if (!l.on) return up ? ["warn", __("vrací se (sondy odpovídají)")] : ["bad", __("dole – vypnutá scénářem")];
  if (l.probes.length && !up) return ["bad", __("sondy neodpovídají")];
  return ["ok", l.active ? __("v provozu") : __("připravená")];
}
function renderWanScen() {
  const box = ws.box, st = ws.st, c = ws.cfg, sc = c.scenario;
  box.textContent = "";
  const blk = el("section", null, "so-block ws-block"), h = el("div", null, "so-h");
  h.append(navIcon("globe"), el("b", __("Více linek podle scénáře")), el("span", __`brána ${st.gateway.name}`, "muted")); blk.appendChild(h);
  const tagIface = {};
  if (st.config) st.config.links.filter((l) => l.role !== "off").forEach((l, i) => { tagIface["wan" + (i + 1)] = l; });
  if (st.config && st.config.scenario === "B") {
    const act = st.config.links.filter((l) => l.role === "lb").concat(st.config.links.filter((l) => l.role === "backup"));
    act.forEach((l, i) => { tagIface["wan" + (i + 1)] = l; });
  }
  // state of the scenario's links on the gateway (mockup 42)
  if (st.deployed) {
    const cards = el("div", null, "ws-cards");
    for (const l of st.links) {
      const cf = tagIface[l.tag] || {}, [cls, lab] = wsLinkState(l), card = el("div", null, "ws-card");
      const head = el("div", null, "ws-card-h"); head.append(el("b", `${l.tag} · ${cf.iface || "?"}`), el("span", lab, "pill ws-" + cls)); card.appendChild(head);
      if (cf.name) card.appendChild(el("span", cf.name, "muted"));
      for (const p of l.probes) card.appendChild(el("span", `${p.host}: ${p.status || "?"}${p.loss != null ? " · " + __("ztráta") + " " + p.loss + " %" : ""}${p.rtt ? " · " + p.rtt : ""}`, "ws-probe " + (p.status === "up" ? "dz-ok" : "dz-bad")));
      const tb = actBtn(__("Vyzkoušet přepnutí"), () => wsTest(l.tag, cf.iface), "small secondary");
      tb.disabled = !l.on; tb.title = __("Brána linku vypne jako při výpadku; sondy dál měří a po době návratu ji zapne sama.");
      card.appendChild(tb); cards.appendChild(card);
    }
    blk.appendChild(cards);
    blk.appendChild(el("p", __("Přepíná brána sama (Netwatch + skript mtc-wan každých 10 s), funguje i bez controlleru. Události najdeš v logu brány: „mtc-wan: wanN down / up“."), "muted small"));
  }
  if (st.plan) blk.appendChild(el("p", __`Změna linek čeká ve Změnách (#${st.plan.id}, ${st.plan.status}).`, "ws-note"));
  for (const b of st.detect.blockers) blk.appendChild(el("p", "⚠ " + b, "ws-bad"));
  // scenario selection (only A, B, C – more will come later)
  const pick = el("div", null, "ws-pick");
  for (const k of ["A", "B", "C"]) {
    const b = el("button", null, "ws-sc" + (sc === k ? " on" : "")); b.type = "button";
    b.append(el("b", `${k} · ${WS_SC[k][0]}`), el("span", WS_SC[k][1]), el("span", WS_SC[k][2], "muted"));
    b.addEventListener("click", () => {
      c.scenario = k;
      for (const l of c.links) if (l.role !== "off") l.role = k === "B" ? (l.role === "backup" ? "backup" : "lb") : (l.role === "lb" ? "main" : l.role);
      renderWanScen();
    });
    pick.appendChild(b);
  }
  blk.appendChild(pick);
  // linky
  const detected = {}; for (const l of st.detect.links) detected[l.iface] = l;
  for (const l of st.detect.links) if (!c.links.some((x) => x.iface === l.iface)) c.links.push({ iface: l.iface, name: "", role: "off", down: 100, up: 20, weight: 1, targets: [] });
  const roles = sc === "B" ? ["lb", "backup", "off"] : ["main", "backup", "off"];
  const lrows = c.links.map((l, i) => {
    const d = detected[l.iface];
    const ord = el("span", null, "ws-ord");
    if (i > 0) ord.appendChild(actBtn("↑", () => { c.links.splice(i - 1, 0, c.links.splice(i, 1)[0]); renderWanScen(); }, "small secondary"));
    return [ord, el("b", l.iface), d ? `${WC_KIND[d.kind] || d.kind}${d.address ? " · " + d.address : ""}` : __("na bráně není"),
      wsInput(l.name, (v) => { l.name = v; }),
      wsInput(l.down, (v) => { l.down = v; }, "ws-in ws-num", "number"), wsInput(l.up, (v) => { l.up = v; }, "ws-in ws-num", "number"),
      sc === "B" ? wsInput(l.weight, (v) => { l.weight = v; }, "ws-in ws-num", "number") : "–",
      wsSelect(roles.map((r) => [r, WS_ROLE[r]]), roles.includes(l.role) ? l.role : (sc === "B" ? "lb" : "main"), (v) => { l.role = v; renderWanScen(); }),
      wsInput((l.targets || []).join(", "), (v) => { l.targets = v.split(",").map((x) => x.trim()).filter(Boolean); })];
  });
  blk.appendChild(el("h4", __("Linky"), "wc-h"));
  blk.appendChild(wsTable(["", __("Rozhraní"), __("Připojení"), __("Název (poskytovatel)"), __("↓ Mb/s"), __("↑ Mb/s"), __("Váha"), __("Role"), __("Cíle sondy")], lrows));
  blk.appendChild(el("p", sc === "B" ? __("Váha = podíl klientů na lince (např. 500 : 250 Mb/s → 2 : 1). Jedno stahování jde vždy jen jednou linkou.") :
    __("Pořadí = pořadí linek (šipkou nahoru). Cíle sondy: veřejné adresy, každá linka vlastní; brána k nim jde jen svou linkou."), "muted small"));
  // B: split
  if (sc === "B") {
    blk.appendChild(el("h4", __("Rozdělení provozu"), "wc-h"));
    const seg = el("div", null, "seg");
    for (const [k, lab] of [["src", __("podle adresy klienta")], ["conn", __("podle spojení")]]) { const b = el("button", lab, c.split === k ? "active" : ""); b.type = "button"; b.addEventListener("click", () => { c.split = k; renderWanScen(); }); seg.appendChild(b); }
    const chips = el("div", null, "pw-chips");
    for (const n of st.detect.local) {
      const on = c.lb_nets.includes(n), b = el("button", n, "pw-chip" + (on ? " on" : "")); b.type = "button";
      b.addEventListener("click", () => { c.lb_nets = on ? c.lb_nets.filter((x) => x !== n) : [...c.lb_nets, n]; renderWanScen(); }); chips.appendChild(b);
    }
    blk.append(seg, el("p", __("Sítě v rozložení (nic nevybráno = všechny vnitřní sítě):"), "muted small"), chips,
      el("p", c.split === "src" ? __("Každý klient jde stále stejnou linkou – přihlášení a bankovnictví se neodhlašují kvůli měnící se IP.") : __("Každé spojení zvlášť – víc vyrovnané, ale weby vidí klienta z různých IP."), "muted small"));
  }
  // C: networks by link
  if (sc === "C") {
    blk.appendChild(el("h4", __("Sítě podle linek"), "wc-h"));
    const act = c.links.filter((l) => l.role !== "off");
    const nrows = st.detect.local.map((n) => {
      const r = c.nets.find((x) => x.net === n);
      const sel = wsSelect([["", __("jako ostatní (pořadí)")]].concat(act.map((l) => [l.iface, l.iface + (l.name ? " · " + l.name : "")])), r ? r.iface : "", (v) => {
        c.nets = c.nets.filter((x) => x.net !== n); if (v) c.nets.push({ net: n, iface: v, fallback: true }); renderWanScen();
      });
      let fb = "–";
      if (r) fb = wsSelect([["1", __("jinou linkou")], ["0", __("počkat (bez internetu)")]], r.fallback ? "1" : "0", (v) => { r.fallback = v === "1"; });
      return [el("code", n), sel, fb];
    });
    blk.appendChild(wsTable([__("Síť"), __("Linka"), __("Když linka spadne")], nrows));
  }
  wsAddons(blk, st, c);
  // monitoring
  blk.appendChild(el("h4", __("Hlídání internetu"), "wc-h"));
  const pr = el("div", null, "ws-row");
  const fld = (lab, inp) => { const f = el("label", null, "ws-fld"); f.append(el("span", lab, "muted"), inp); return f; };
  pr.append(fld(__("Linka je dole při ztrátě (%)"), wsInput(c.probe.loss, (v) => { c.probe.loss = v; }, "ws-in ws-num", "number")),
    fld(__("Návrat po (s bez výpadku)"), wsInput(c.probe.back, (v) => { c.probe.back = v; }, "ws-in ws-num", "number")));
  const dns = el("input"); dns.type = "checkbox"; dns.checked = !!c.public_dns; dns.addEventListener("change", () => { c.public_dns = dns.checked; });
  const dl = el("label", null, "ws-chk"); dl.append(dns, el("span", __("Veřejné DNS (1.1.1.1, 9.9.9.9) místo DNS poskytovatele")));
  pr.appendChild(dl); blk.appendChild(pr);
  // servery s pevnou linkou
  blk.appendChild(el("h4", __("Servery s pevnou linkou"), "wc-h"));
  const act = c.links.filter((l) => l.role !== "off");
  const srows = c.servers.map((v, i) => [wsInput(v.name, (x) => { v.name = x; }), wsInput(v.ip, (x) => { v.ip = x; }),
    wsSelect(act.map((l) => [l.iface, l.iface]), v.iface, (x) => { v.iface = x; }),
    wsInput(Array.isArray(v.out_ports) ? v.out_ports.join(",") : v.out_ports, (x) => { v.out_ports = x; }),
    wsSelect([["wait", __("počkat")], ["other", __("jinou linkou")]], v.on_down, (x) => { v.on_down = x; }),
    actBtn("×", () => { c.servers.splice(i, 1); renderWanScen(); }, "small secondary")]);
  if (srows.length) blk.appendChild(wsTable([__("Název"), __("Adresa"), __("Pevná linka"), __("Odchozí porty jen pevnou"), __("Když pevná linka spadne"), ""], srows));
  blk.appendChild(actBtn(__("+ Přidat server"), () => { c.servers.push({ name: "", ip: "", iface: (act[0] || {}).iface, out_ports: "25", on_down: "wait" }); renderWanScen(); }, "small secondary"));
  blk.appendChild(el("p", __("Odpovědi na spojení zvenku jdou vždy linkou, kterou přišly. Odchozí porty (pošta 25) jen pevnou linkou – IP s reverzním záznamem a v SPF. „Počkat“: pošta zůstane ve frontě serveru."), "muted small"));
  // akce
  const acts = el("div", null, "ws-acts");
  const pv = actBtn(__("Náhled změny…"), wsPreview, ""); pv.disabled = st.detect.blockers.length > 0; acts.appendChild(pv);
  if (st.deployed) acts.appendChild(actBtn(__("Odebrat scénář…"), wsRemove, "secondary"));
  blk.appendChild(acts);
  blk.appendChild(el("p", __("Změna jde přes náhled a schválení s pojistkou: když se brána do 5 minut neozve, vrátí se sama. Zatím neověřeno na skutečné bráně s více linkami – nejdřív na testovacím MikroTiku."), "ws-note"));
  box.appendChild(blk);
}
function wsOut() {
  const c = JSON.parse(JSON.stringify(ws.cfg));
  for (const v of c.servers) if (Array.isArray(v.out_ports)) v.out_ports = v.out_ports.join(",");
  for (const v of c.inbound || []) if (Array.isArray(v.ports)) v.ports = v.ports.join(",");
  for (const v of c.services || []) if (Array.isArray(v.dst)) v.dst = v.dst.join(", ");
  return c;
}

// Settings → Time and DNS: static DNS records on the gateway (dnsrec.py) and a check whether networks and VPN see them (mockup 47)
let dnsSt = null, dnsEdit = null;
async function loadDnsSite() {
  const site = siteId(), box = $("dnsst-body");
  if (!tenantId || !site) { box.textContent = ""; return; }
  let v;
  try { v = await api("GET", `/tenants/${tenantId}/sites/${site}/dns`); }
  catch (e) { box.textContent = ""; box.appendChild(el("p", e.message, "dz-bad")); return; }
  if (site !== siteId()) return;
  dnsSt = v; dnsEdit = null; renderDnsSite();
}
const DNS_RES = { ok: ["ok", __("záznamy fungují")], public: ["warn", __("veřejné DNS – záznamy brány tu nefungují")],
  other: ["bad", __("jiný server DNS – záznamy brány nevidí")], none: ["bad", __("bez DNS")], nodhcp: ["muted", __("bez DHCP na bráně – nejde ověřit")] };
function renderDnsSite() {
  const v = dnsSt, box = $("dnsst-body"); box.textContent = "";
  const blk = el("section", null, "so-block ws-block"), h = el("div", null, "so-h");
  h.append(navIcon("globe"), el("b", __("Statické záznamy DNS na bráně")), el("span", v.gateway ? __`brána ${v.gateway.name}` : "", "muted"));
  blk.appendChild(h);
  if (!v.editable) { blk.appendChild(el("p", v.reason || __("Statické záznamy jdou jen na bráně, kterou controller řídí."), "ws-note")); box.appendChild(blk); return; }
  const list = dnsEdit || v.records;
  const rows = list.map((r, i) => {
    if (!dnsEdit) return [el("code", r.name), r.type, el("code", r.value), r.note || "", el("span", __("controller"), "pill ws-ok")];
    return [wsInput(r.name, (x) => { r.name = x; }, "ws-in ws-wide"), wsSelect([["A", "A"], ["CNAME", "CNAME"]], r.type, (x) => { r.type = x; }),
      wsInput(r.value, (x) => { r.value = x; }), wsInput(r.note || "", (x) => { r.note = x; }), actBtn("×", () => { dnsEdit.splice(i, 1); renderDnsSite(); }, "small secondary")];
  });
  for (const m of dnsEdit ? [] : v.manual || []) {
    const take = actBtn(__("Převzít"), () => { dnsEdit = v.records.map((x) => ({ ...x })).concat([{ name: m.name, type: m.type, value: m.value, note: m.comment }]); renderDnsSite(); }, "small secondary");
    rows.push([el("code", m.name), m.type, el("code", m.value), m.comment || "", el("span", null, "ws-ord")]);
    rows[rows.length - 1][4].append(el("span", m.disabled ? __("ruční · vypnutý") : __("ruční"), "pill ws-muted"), take);
  }
  if (rows.length) blk.appendChild(wsTable([__("Jméno"), __("Typ"), __("Hodnota"), __("Poznámka"), ""], rows));
  else blk.appendChild(el("p", __("Zatím žádné záznamy."), "muted"));
  const acts = el("div", null, "ws-acts");
  if (dnsEdit) {
    acts.append(actBtn(__("+ Přidat záznam"), () => { dnsEdit.push({ name: "", type: "A", value: "", note: "" }); renderDnsSite(); }, "small secondary"),
      actBtn(__("Uložit a nasadit"), dnsSave, "small"), actBtn(__("Zrušit"), () => { dnsEdit = null; renderDnsSite(); }, "small secondary"));
  } else acts.appendChild(actBtn(v.records.length ? __("Upravit záznamy") : __("+ Přidat záznam"), () => {
    dnsEdit = v.records.map((x) => ({ ...x })); if (!dnsEdit.length) dnsEdit.push({ name: "", type: "A", value: "", note: "" }); renderDnsSite(); }, "small"));
  blk.appendChild(acts);
  blk.appendChild(el("p", __("Brána odpovídá na tato jména klientům ve všech sítích i ve VPN. Záznamy controller označí komentářem mtc-dns; ruční záznamy na bráně ukáže a nechá být (Převzít = spravovat controllerem). Změna jde přes náhled s pojistkou."), "muted small"));
  if (v.manual === null) blk.appendChild(el("p", __("Brána zatím nenahlásila své záznamy DNS (načtou se s pomalou částí inventury) – nasazení počká."), "ws-note"));
  box.appendChild(blk);
  // DNS check in the networks
  const c = v.check, cb = el("section", null, "so-block ws-block"), ch = el("div", null, "so-h");
  ch.append(navIcon("rules"), el("b", __("Kontrola DNS v sítích")));
  cb.appendChild(ch);
  if (c.rows.length) cb.appendChild(wsTable([__("Síť"), __("DNS, které klienti dostávají"), __("Výsledek"), ""], c.rows.map((r) => {
    const [cls, lab] = DNS_RES[r.result] || ["muted", r.result];
    const res = el("span", null, "ws-cst");
    res.appendChild(el("span", r.acked && cls !== "ok" ? __("potvrzeno jako záměr") : lab, "pill ws-" + (r.acked ? "muted" : cls)));
    if (r.fw === false) res.appendChild(el("span", __("firewall nepouští DNS na bránu"), "pill ws-bad"));
    const act = r.result === "ok" && r.fw !== false ? "" : r.acked
      ? actBtn(__("Zrušit potvrzení"), () => dnsPatch({ unack: r.key }), "small secondary")
      : r.result !== "nodhcp" ? actBtn(__("Je to záměr"), () => dnsPatch({ ack: r.key, value: r.dns.join(",") }), "small secondary") : "";
    const nm = el("span", null, "ws-where");
    nm.append(el("span", (r.kind === "vpn" ? "VPN " : "") + r.name + (r.vlan ? ` · VLAN ${r.vlan}` : "")), el("code", r.network));
    return [nm, r.dns.length ? r.dns.join(", ") + (r.dns[0] === r.gateway ? " " + __("(brána)") : "") : "–", res, act];
  })));
  const on = el("input"); on.type = "checkbox"; on.checked = c.alert;
  on.addEventListener("change", () => dnsPatch({ alert: on.checked }));
  const lab = el("label", null, "ws-chk"); lab.append(on, el("span", __("upozornit, když síť dostává jiné DNS než bránu (jen když lokalita má záznamy)")));
  cb.appendChild(lab);
  if (c.allow_remote === false) cb.appendChild(el("p", __("Brána nepřijímá dotazy DNS ze sítí (allow-remote-requests=no) – statické záznamy nikdo nevidí."), "ws-note"));
  cb.appendChild(el("p", __("Z DHCP sítí (dns-server) a nastavení VPN serverů; brána musí přijímat dotazy a firewall pouštět DNS ze zóny. Neshodu jde u sítě potvrdit jako záměr (hosté s veřejným DNS)."), "muted small"));
  box.appendChild(cb);
}
async function dnsSave() {
  try {
    const r = await api("PUT", `/tenants/${tenantId}/sites/${siteId()}/dns`, { records: dnsEdit.filter((x) => x.name.trim() || x.value.trim()) });
    const d = (r.apply && r.apply.devices || [])[0];
    msg(d && d.result === "applying" ? __("Záznamy uloženy – posílám na bránu") : d && d.reason ? __`Záznamy uloženy: ${d.reason}` : __("Záznamy uloženy"));
    if (d && d.result === "applying") watchDevice(d.device_id, d.device || "");
    loadPlans(); loadDnsSite();
  } catch (e) { msg(e.message, true); }
}
async function dnsPatch(body) {
  try { await api("PATCH", `/tenants/${tenantId}/sites/${siteId()}/dns`, body); loadDnsSite(); } catch (e) { msg(e.message, true); }
}

// Traffic → VPN: who had access when – connection history with a filter, CSV export (history / audit / both; the export goes into the audit)
const vpnLog = { from: "", to: "", server: "", client: "", kind: "both", data: null };
async function loadVpnLog() {
  if (!tenantId || !siteId()) return;
  const site = siteId(), box = $("vpnlog-body"), qs = new URLSearchParams();
  for (const k of ["from", "to", "server", "client"]) if (vpnLog[k]) qs.set(k, vpnLog[k]);
  let d;
  try { d = await api("GET", `/tenants/${tenantId}/sites/${site}/vpn/history?${qs}`); }
  catch (e) { box.textContent = ""; box.appendChild(el("p", e.message, "dz-bad")); return; }
  if (site !== siteId()) return;
  vpnLog.data = d; vpnLog.from = d.from; vpnLog.to = d.to; renderVpnLog();
}
function renderVpnLog() {
  const d = vpnLog.data, box = $("vpnlog-body"); box.textContent = "";
  const blk = el("section", null, "so-block ws-block"), h = el("div", null, "so-h");
  h.append(navIcon("rules"), el("b", __("Připojení VPN")), el("span", __("kdo měl kdy přístup · drží se 90 dní"), "muted"));
  blk.appendChild(h);
  if (!d.servers.length) { blk.appendChild(el("p", __("Lokalita nemá VPN server – založíš ho v Nastavení → VPN."), "muted")); box.appendChild(blk); return; }
  const fld = (lab, inp) => { const x = el("label", null, "ws-fld"); x.append(el("span", lab, "muted"), inp); return x; };
  const date = (k) => { const i = el("input", null, "ws-in"); i.type = "date"; i.value = vpnLog[k]; i.addEventListener("change", () => { vpnLog[k] = i.value; loadVpnLog(); }); return i; };
  const row = el("div", null, "ws-row");
  row.append(fld(__("Od"), date("from")), fld(__("Do"), date("to")),
    fld(__("Server"), wsSelect([["", __("všechny")], ...d.servers.map((x) => [x.id, x.name])], vpnLog.server, (x) => { vpnLog.server = x; loadVpnLog(); })),
    fld(__("Klient"), wsSelect([["", __("všichni")], ...d.clients.map((x) => [x.id, x.person + (x.device ? " · " + x.device : "") + (x.state === "revoked" ? " " + __("(zrušen)") : "")])], vpnLog.client, (x) => { vpnLog.client = x; loadVpnLog(); })));
  const seg = el("div", null, "seg");
  for (const [k, lab] of [["sessions", __("historie připojení")], ["audit", __("audit změn VPN")], ["both", __("obojí")]]) {
    const b = el("button", lab, vpnLog.kind === k ? "active" : ""); b.type = "button";
    b.addEventListener("click", () => { vpnLog.kind = k; renderVpnLog(); }); seg.appendChild(b);
  }
  row.append(fld(__("Export"), seg), actBtn(__("Stáhnout CSV"), vpnLogCsv, ""));
  blk.appendChild(row);
  if (d.sessions.length) {
    blk.appendChild(wsTable([__("Klient"), __("Server"), __("Od – do"), __("Odkud"), __("Data ↓ / ↑"), ""], d.sessions.map((x) => {
      const fl = x.flag ? el("span", __("podezření"), "pill ws-bad") : "";
      const t0 = new Date(x.started_at), t1 = new Date(x.last_seen);
      return [x.person + (x.device ? " · " + x.device : ""), x.server, `${t0.toLocaleString()} – ${t0.toDateString() === t1.toDateString() ? t1.toLocaleTimeString() : t1.toLocaleString()}`,
        [x.cc, x.asn, x.endpoint].filter(Boolean).join(" · ") || "–", `${fmtBytes(Number(x.rx) || 0)} / ${fmtBytes(Number(x.tx) || 0)}`, fl];
    })));
    if (d.sessions.length >= 1000) blk.appendChild(el("p", __("Zobrazeno prvních 1000 připojení – zkrať období nebo zpřesni filtr; export obsahuje všechna."), "muted small"));
  } else blk.appendChild(el("p", __("V tomto období žádná připojení."), "muted"));
  blk.appendChild(el("p", __("Export: připojení (od–do, odkud, data) a audit (kdo klienta přidal, změnil, zrušil, poslal odkaz). „Odkud“ je údaj o poloze – export se zapíše do auditu (kdo a co stáhl)."), "muted small"));
  box.appendChild(blk);
}
async function vpnLogCsv() {
  let r;
  try {
    r = await api("POST", `/tenants/${tenantId}/sites/${siteId()}/vpn/export`, { kind: vpnLog.kind, from: vpnLog.from, to: vpnLog.to,
      server_id: vpnLog.server || null, client_id: vpnLog.client || null });
  } catch (e) { msg(e.message, true); return; }
  const q = (v) => '"' + String(v ?? "").replace(/"/g, '""') + '"';
  const iso = (t) => (t ? new Date(t).toISOString() : "");
  const head = [__("Typ"), __("Čas"), __("Do"), __("Klient"), __("Zařízení"), __("Server"), __("Adresa"), __("Země"), "AS",
    __("Přijato (B)"), __("Odesláno (B)"), __("Podezření"), __("Uživatel"), __("Akce"), __("Podrobnosti"), "IP"];
  const lines = [head.map(q).join(",")];
  for (const x of r.sessions || []) lines.push([__("připojení"), iso(x.started_at), iso(x.last_seen), x.person, x.device, x.server, x.endpoint, x.cc, x.asn,
    x.rx, x.tx, x.flag || "", "", "", "", ""].map(q).join(","));
  for (const x of r.audit || []) lines.push([__("audit"), iso(x.at), "", (x.after || {}).person || "", (x.after || {}).device || "", (x.after || {}).server || "", "", "", "",
    "", "", "", x.user || "", x.action, JSON.stringify(x.after || {}), x.ip || ""].map(q).join(","));
  const a = el("a"); a.href = URL.createObjectURL(new Blob(["\ufeff" + lines.join("\r\n")], { type: "text/csv;charset=utf-8" }));
  a.download = `vpn-${vpnLog.kind}-${vpnLog.from}-${vpnLog.to}.csv`; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  msg(__`Staženo: ${(r.sessions || []).length + (r.audit || []).length} řádků (zapsáno do auditu)`);
}

// Settings → VPN: WireGuard for clients (vpn.py, mockup 44) – servers, clients, key and QR in the browser
let vpnSt = null, vpnEdit = null;
const VPN_MODE = { split: __("jen sítě firmy"), full: __("veškerý provoz") };
const VPN_EP = { ddns: __("DDNS (MikroTik IP Cloud)"), name: __("vlastní jméno DNS"), ip: __("IP adresa") };
// gateway IP Cloud (DDNS name, the public address by the cloud against the link addresses – a difference = CGNAT / provider NAT)
function vpnCloudBox(blk) {
  const c = vpnSt.cloud, uses = vpnSt.servers.some((s) => s.endpoint_mode === "ddns");
  if (!c || (!uses && !c.enabled)) return;
  const box = el("div", null, "ws-add-box"), h = el("div", null, "ws-row");
  h.append(el("b", __("IP Cloud brány")), c.known === false ? el("span", __("brána ho zatím nenahlásila"), "pill ws-muted")
    : el("span", c.enabled ? __("zapnutý") : __("vypnutý"), "pill " + (c.enabled ? "ws-ok" : uses ? "ws-warn" : "ws-muted")));
  if (c.dns_name) h.appendChild(el("code", c.dns_name));
  if (c.dns_name) h.appendChild(actBtn(__("Kopírovat"), () => copyText(c.dns_name, __("Jméno")), "small secondary"));
  box.appendChild(h);
  if (c.public || (c.links || []).length) {
    const lk = (c.links || []).map((x) => `${x.iface} ${x.address}` + (x.kind === "cgnat" ? " (CGNAT)" : "")).join(", ");
    const row = el("div", null, "ws-row");
    row.append(el("span", __`Veřejná adresa podle cloudu: ${c.public || "–"}`), el("span", __`Adresy linek: ${lk || "–"}`, "muted"));
    if (c.behind_nat === false) row.appendChild(el("span", __("shoda"), "pill ws-ok"));
    if (c.behind_nat === true) row.appendChild(el("span", __("za NAT (CGNAT nebo router poskytovatele)"), "pill ws-bad"));
    box.appendChild(row);
  }
  box.appendChild(el("p", uses
    ? __("Brána sama hlásí svou veřejnou adresu cloudu MikroTiku a jméno se během pár minut přepíše i při výpadku linky. Když se adresa podle cloudu liší od adresy na lince, je brána za NAT poskytovatele a zvenku se na port nedostaneš.")
    : __("Žádný server IP Cloud nepoužívá. Brána ale dál komunikuje se serverem MikroTiku – pokud ho nepotřebuješ, vypni ho."), "muted small"));
  if (c.enabled && !uses) box.appendChild(actBtn(__("Vypnout IP Cloud"), vpnCloudOff, "small secondary"));
  blk.appendChild(box);
}
async function vpnCloudOff() {
  if (!(await ask(__("Vypnout IP Cloud na bráně? DDNS jméno pak přestane ukazovat na bránu. Jde přes náhled s pojistkou."), __("Vypnout")))) return;
  try {
    const r = await api("POST", `/tenants/${tenantId}/sites/${siteId()}/vpn/cloud-off`);
    msg(r.approve_error ? __`Plán #${r.plan_id} čeká na schválení: ${r.approve_error}` : __("Vypínám IP Cloud na bráně"));
    loadPlans(); loadSetVpn();
  } catch (e) { msg(e.message, true); }
}
async function vpnPortTest(s) {
  msg(__`Zkouším port ${s.port}/udp zvenku…`);
  try { await api("POST", `/tenants/${tenantId}/sites/${siteId()}/vpn/servers/${s.id}/port-test`); loadSetVpn(); }
  catch (e) { msg(e.message, true); }
}
function vpnPortBox(s) {
  const t = s.port_test, box = el("div", null, "ws-add-box"), h = el("div", null, "ws-row");
  h.append(el("b", __`Test portu zvenku · ${s.name}`), el("span", __`${t.port}/udp · ${new Date(t.at).toLocaleString()}`, "muted"),
    actBtn(__("Vyzkoušet znovu"), () => vpnPortTest(s), "small secondary"));
  box.appendChild(h);
  const what = (r) => r.kind === "cgnat" ? __("za NAT poskytovatele (CGNAT) – zvenku se na ni nedostaneš")
    : r.kind === "elsewhere" ? __("adresa není na bráně ani podle IP Cloud – jméno ukazuje jinam, nebo je brána za routerem poskytovatele (controller sem nic neposílá)")
    : !r.address ? __("jméno nejde přeložit (DNS)")
    : r.arrived === t.sent ? __("port je zvenku vidět")
    : r.arrived > 0 ? __("část paketů se ztratila – zkus znovu")
    : r.kind === "cloud" ? __("nedorazilo – před bránou je NAT; jde jen přes přesměrování portu u poskytovatele")
    : __("nedorazilo – port blokuje poskytovatel nebo firewall před bránou");
  box.appendChild(wsTable([__("Linka · adresa"), __("Výsledek"), __("Co to znamená")], t.results.map((r) => {
    const res = r.arrived == null ? el("span", __("nezkoušeno"), "pill ws-muted")
      : el("span", __`dorazilo ${r.arrived} ze ${t.sent}`, "pill " + (r.arrived === t.sent ? "ws-ok" : r.arrived ? "ws-warn" : "ws-bad"));
    return [`${r.label} · ${r.address || "–"}`, res, what(r)];
  })));
  box.appendChild(el("p", t.same_net
    ? __("Pozor: controller stojí v síti za touto bránou – pakety nešly přes internet a výsledek nic neříká. Zkus to z mobilních dat aplikací WireGuard.")
    : __("Controller poslal na každou adresu 3 pakety UDP a podíval se do čítače pravidla vstupu na bráně, kolik jich dorazilo. Jen na tlačítko – sám ven nic neposílá."), t.same_net ? "ws-note" : "muted small"));
  return box;
}
async function loadSetVpn() {
  if (!tenantId || !siteId()) return;
  const site = siteId(), box = $("vpn-body");
  let v, l;
  try { [v, l] = await Promise.all([api("GET", `/tenants/${tenantId}/sites/${site}/vpn`), api("GET", `/tenants/${tenantId}/sites/${site}/s2s`)]); }
  catch (e) { box.textContent = ""; box.appendChild(el("p", e.message, "dz-bad")); return; }
  if (site !== siteId()) return;
  // IPsec separately – its failure must not hide the WireGuard part
  let ip;
  try { ip = await api("GET", `/tenants/${tenantId}/sites/${site}/ipsec`); } catch (e) { ip = { error: e.message }; }
  if (site !== siteId()) return;
  vpnSt = v; s2sSt = l; ipsecSt = ip; renderVpn();
}
// --- WireGuard between sites (s2s.py, mockup 48) ---
let vpnTab = "clients", s2sSt = null, s2sEdit = null;
const S2S_MODE = { ddns: __("DDNS (IP Cloud)"), name: __("jméno DNS"), ip: __("IP adresa"), none: __("žádná (za CGNAT)") };
const S2S_STATUS = { up: [__("běží"), "ok"], backup: [__("po záložní cestě"), "warn"], down: [__("neběží"), "bad"], off: [__("vypnutý"), "muted"] };
function vpnTabs(box) {
  const seg = el("div", null, "seg vpn-tabs");
  for (const [k, lab] of [["clients", __("Klienti (WireGuard)")], ["s2s", __("Mezi lokalitami")], ["ipsec", "IPsec"]]) {
    const b = el("button", lab, vpnTab === k ? "active" : ""); b.type = "button";
    b.addEventListener("click", () => { vpnTab = k; renderVpn(); }); seg.appendChild(b);
  }
  box.appendChild(seg);
}
function s2sHs(st) {
  if (!st.peer) return el("span", __("čeká na klíč"), "pill ws-warn");
  if (st.handshake_s == null) return el("span", __("nespojeno"), "pill ws-bad");
  const t = st.handshake_s < 120 ? __`${st.handshake_s} s` : __`${Math.round(st.handshake_s / 60)} min`;
  return el("span", (st.off ? __("vypnutá hlídáním") + " · " : "") + t, "pill ws-" + (st.off ? "warn" : st.up ? "ok" : "bad"));
}
function renderS2s(box) {
  const v = s2sSt;
  const blk = el("section", null, "so-block ws-block"), h = el("div", null, "so-h");
  h.append(navIcon("globe"), el("b", __("WireGuard mezi lokalitami")), el("span", __("hlavní i záložní spoj mezi MikroTiky"), "muted"));
  blk.appendChild(h);
  if (!v) { blk.appendChild(el("p", __("Načítám…"), "muted")); box.appendChild(blk); return; }
  if (!v.managed) { blk.appendChild(el("p", __("Spoj jde jen mezi branami, které controller řídí (převzetí v roli Brána)."), "ws-note")); box.appendChild(blk); return; }
  if (!v.links.length) blk.appendChild(el("p", __("Zatím žádný spoj s jinou lokalitou."), "muted"));
  for (const l of v.links) {
    const card = el("div", null, "ws-add-box"), hd = el("div", null, "ws-who");
    const [lab, cls] = S2S_STATUS[l.status] || [l.status, "muted"];
    const acts = el("button", "⋯", "icon-btn ws-more"); acts.type = "button"; acts.title = __("Akce");
    acts.addEventListener("click", (ev) => ctxMenu(ev, l.name, [
      { label: __("Upravit…"), act: () => { s2sEdit = JSON.parse(JSON.stringify(l)); renderVpn(); } },
      { sep: true },
      { label: __("Zrušit spoj"), danger: true, act: () => s2sDelete(l) }]));
    hd.append(acts, el("b", l.name), el("span", `${l.site_a.name} ↔ ${l.site_b.name}`, "muted"), el("span", lab, "pill ws-" + cls),
      el("code", l.zone));
    card.appendChild(hd);
    const rows = [];
    l.paths.forEach((p, i) => {
      for (const s of ["a", "b"]) {
        const site = s === "a" ? l.site_a.name : l.site_b.name, x = p[s];
        const addr = x.mode === "ddns" ? (p.ddns[s] || __("čeká na jméno IP Cloud")) : x.mode === "none" ? __("jen volá ven") : x.host;
        const where = el("span", null, "ws-where");
        where.append(el("span", addr), el("code", S2S_MODE[x.mode] || x.mode));
        rows.push([s === "a" ? (i ? __("záložní") : __("hlavní")) + " · " + p.iface : "", site, x.wan || __("výchozí trasa"), where,
          `${x.port}/udp`, s2sHs(p.state[s]), s === "a" ? p.net : ""]);
      }
    });
    card.appendChild(wsTable([__("Cesta · tunel"), __("Strana"), __("Linka"), __("Adresa pro protistranu"), __("Port"), __("Spojení"), __("Síť tunelu")], rows));
    const mon = l.monitor === "fast" ? __`rychlé: ping každých ${l.probe_s} s, výpadek po ${l.loss} ztrátách, návrat po ${l.back_s} s` : __("standardní: check-gateway=ping (≈ 20 s)");
    card.appendChild(el("p", __`Hlídání ${mon} · MTU ${l.mtu} · udržovat spojení ${l.keepalive ? l.keepalive + " s" : __("vypnuto")} · seznamy adres ${l.lists.join(", ")}`, "muted small"));
    blk.appendChild(card);
  }
  if (s2sEdit) blk.appendChild(s2sForm(s2sEdit));
  else {
    const can = v.sites.filter((x) => x.managed);
    const b = actBtn(__("+ Nový spoj"), () => { s2sEdit = { name: "", site_b: (can[0] || {}).id || "", monitor: "fast", probe_s: 1, loss: 3, back_s: 10, mtu: 1420, keepalive: 25, enabled: true,
      paths: [{ a: { mode: "ddns", wan: "", port: 51830 }, b: { mode: "ddns", wan: "", port: 51830 } }], me: "a" }; renderVpn(); }, "small secondary");
    if (!can.length) { b.disabled = true; b.title = __("Žádná jiná lokalita nemá řízenou bránu."); }
    blk.appendChild(b);
  }
  blk.appendChild(el("p", __("Dvě linky = dva tunely; provoz jde hlavní cestou a při výpadku záložní. Trasy, seznamy adres (s2s-…), výjimka z NAT před maškarádou, MSS a pravidlo pro port vznikají na obou branách najednou, komentář mtc-s2s. Klíče vznikají na branách a neopouštějí je – controller rozdá jen veřejné klíče, takže spojení naskočí až po druhém sladění. Kam smí provoz z protistrany, nastavíš v matici zón (zóna S2S-…)."), "muted small"));
  box.appendChild(blk);
}
function s2sSideForm(l, p, s, i) {
  const x = p[s], v = s2sSt, row = el("div", null, "ws-row");
  const fld = (lab, inp) => { const f = el("label", null, "ws-fld"); f.append(el("span", lab, "muted"), inp); return f; };
  const siteId_ = s === "a" ? (l.site_a ? l.site_a.id : siteId()) : (l.site_b && l.site_b.id) || l.site_b;
  const mine = siteId_ === siteId();
  const wans = mine ? v.wans : ((v.sites.find((z) => z.id === siteId_) || {}).wans || []);
  const name = mine ? __("tato lokalita") : ((v.sites.find((z) => z.id === siteId_) || {}).name || "");
  const seg = el("div", null, "seg");
  for (const k of ["ddns", "name", "ip", "none"]) {
    const b = el("button", S2S_MODE[k], x.mode === k ? "active" : ""); b.type = "button";
    b.addEventListener("click", () => { x.mode = k; renderVpn(); }); seg.appendChild(b);
  }
  row.append(el("b", name, "s2s-side"), fld(__("Linka"), wsSelect([["", __("výchozí trasa")], ...wans.map((w) => [w, w])], x.wan || "", (y) => { x.wan = y; })),
    fld(__("Adresa pro protistranu"), seg));
  if (x.mode === "name" || x.mode === "ip") row.appendChild(fld(x.mode === "ip" ? __("IPv4 linky") : __("Jméno DNS"), wsInput(x.host, (y) => { x.host = y; }, "ws-in ws-wide")));
  row.appendChild(fld(__("Port (UDP)"), wsInput(x.port || 51830 + i, (y) => { x.port = y; }, "ws-in ws-num", "number")));
  return row;
}
function s2sForm(l) {
  const v = s2sSt, f = el("div", null, "ws-add-box");
  const fld = (lab, inp) => { const x = el("label", null, "ws-fld"); x.append(el("span", lab, "muted"), inp); return x; };
  f.appendChild(el("b", l.id ? __`Upravit spoj ${l.name}` : __("Nový spoj WireGuard mezi lokalitami")));
  const row = el("div", null, "ws-row");
  row.appendChild(fld(__("Název"), wsInput(l.name, (x) => { l.name = x; })));
  if (!l.id) row.appendChild(fld(__("S lokalitou"), wsSelect(v.sites.filter((x) => x.managed).map((x) => [x.id, x.name]), l.site_b, (x) => { l.site_b = x; renderVpn(); })));
  f.appendChild(row);
  l.paths.forEach((p, i) => {
    f.appendChild(el("h4", i ? __("Záložní cesta") : __("Hlavní cesta"), "wc-h"));
    f.append(s2sSideForm(l, p, "a", i), s2sSideForm(l, p, "b", i));
  });
  const pa = el("div", null, "ws-acts");
  if (l.paths.length < 2) pa.appendChild(actBtn(__("+ Záložní cesta (druhá linka)"), () => { l.paths.push({ a: { mode: "ddns", wan: "", port: 51831 }, b: { mode: "ddns", wan: "", port: 51831 } }); renderVpn(); }, "small secondary"));
  else pa.appendChild(actBtn(__("Odebrat záložní cestu"), () => { l.paths.pop(); renderVpn(); }, "small secondary"));
  f.appendChild(pa);
  const mrow = el("div", null, "ws-row"), seg = el("div", null, "seg");
  for (const [k, lab] of [["fast", __("rychlé (≈ 3 s)")], ["standard", __("standardní (≈ 20 s)")]]) {
    const b = el("button", lab, l.monitor === k ? "active" : ""); b.type = "button";
    b.addEventListener("click", () => { l.monitor = k; renderVpn(); }); seg.appendChild(b);
  }
  mrow.appendChild(fld(__("Hlídání"), seg));
  if (l.monitor === "fast") mrow.append(fld(__("Ping každých (s)"), wsInput(l.probe_s, (x) => { l.probe_s = x; }, "ws-in ws-num", "number")),
    fld(__("Výpadek po ztrátách"), wsInput(l.loss, (x) => { l.loss = x; }, "ws-in ws-num", "number")),
    fld(__("Návrat po (s) v pořádku"), wsInput(l.back_s, (x) => { l.back_s = x; }, "ws-in ws-num", "number")));
  const orow = el("div", null, "ws-row");
  const en = el("input"); en.type = "checkbox"; en.checked = l.enabled !== false; en.addEventListener("change", () => { l.enabled = en.checked; });
  const enl = el("label", null, "ws-chk"); enl.append(en, el("span", __("Spoj zapnutý")));
  orow.append(fld(__("MTU"), wsInput(l.mtu, (x) => { l.mtu = x; }, "ws-in ws-num", "number")),
    fld(__("Udržovat spojení (s, 0 = vypnuto)"), wsInput(l.keepalive, (x) => { l.keepalive = x; }, "ws-in ws-num", "number")), enl);
  f.append(mrow, orow);
  f.appendChild(el("p", __("U jména (DDNS i vlastního) brána každých 30 s ověří, kam jméno ukazuje, a při změně přepíše adresu protistrany sama. Strana za CGNAT jen volá ven; udržování spojení drží díru v NAT. Linka jde vybrat, když má brána nastavený scénář linek (Nastavení → Internet). Rychlé hlídání pinguje protistranu v tunelu a vypne trasy cesty; když nejede žádná cesta, provoz do sítí protistrany se zahodí – neodteče do internetu."), "muted small"));
  const acts = el("div", null, "ws-acts");
  acts.append(actBtn(__("Uložit a nasadit na obě brány"), () => s2sSave(l), ""), actBtn(__("Zrušit"), () => { s2sEdit = null; renderVpn(); }, "secondary"));
  f.appendChild(acts);
  return f;
}
async function s2sSave(l) {
  const side = (x) => ({ mode: x.mode, host: x.mode === "name" || x.mode === "ip" ? x.host || "" : "", wan: x.wan || null, port: Number(x.port) || null });
  const body = { name: l.name, site_b: l.id ? undefined : l.site_b, monitor: l.monitor, probe_s: Number(l.probe_s), loss: Number(l.loss), back_s: Number(l.back_s),
    mtu: Number(l.mtu), keepalive: Number(l.keepalive), enabled: l.enabled !== false, paths: l.paths.map((p) => ({ a: side(p.a), b: side(p.b) })) };
  try {
    const r = await api(l.id ? "PUT" : "POST", `/tenants/${tenantId}/sites/${siteId()}/s2s${l.id ? "/" + l.id : ""}`, body);
    const devs = Object.values(r.apply || {}).flatMap((a) => a.devices || []);
    const go = devs.filter((d) => d && d.result === "applying");
    msg(go.length ? __`Spoj uložen – posílám na brány (${go.length})` : __("Spoj uložen"));
    for (const d of go) watchDevice(d.device_id, d.device || "");
    s2sEdit = null; loadPlans(); loadSetVpn();
  } catch (e) { msg(e.message, true); }
}
async function s2sDelete(l) {
  if (!(await ask(__`Zrušit spoj ${l.name}? Z obou bran zmizí tunely, trasy, seznamy adres a pravidla spoje. Klíče zaniknou – nový spoj dostane nové.`, __("Zrušit spoj")))) return;
  try { await api("DELETE", `/tenants/${tenantId}/sites/${siteId()}/s2s/${l.id}`); msg(__("Spoj zrušen – posílám na brány")); loadPlans(); loadSetVpn(); }
  catch (e) { msg(e.message, true); }
}
// --- IPsec to third-party peers (ipsec.py, mockup 49) ---
let ipsecSt = null, ipsecEdit = null, ipsecPsk = null;
const IPSEC_EXCH = { ike2: "IKEv2", main: __("IKEv1 main"), aggressive: __("IKEv1 aggressive") };
const IPSEC_AUTH = { psk: "PSK", cert: __("certifikáty"), psk_xauth: __("PSK + XAuth") };
const IPSEC_ID = { auto: __("automaticky"), address: __("adresa"), fqdn: __("jméno (FQDN)"), email: __("e-mail") };
const IPSEC_PRESET = { modern: __("moderní"), compatible: __("kompatibilní"), azure: "Azure", aws: "AWS", fortigate: "Fortigate", cisco_asa: "Cisco ASA" };
const IPSEC_STATUS = { up: [__("běží"), "ok"], partial: [__("částečně"), "warn"], down: [__("neběží"), "bad"], waiting: [__("čeká na bránu"), "warn"], off: [__("vypnutý"), "muted"] };
function ipsecSeg(opts, v, on) {
  const seg = el("div", null, "seg");
  for (const [k, lab] of opts) {
    const b = el("button", lab, String(v) === String(k) ? "active" : ""); b.type = "button";
    b.addEventListener("click", () => { on(k); renderVpn(); }); seg.appendChild(b);
  }
  return seg;
}
function ipsecChips(all, sel, weak, on) {
  const box = el("div", null, "chips");
  for (const k of all) {
    const b = el("button", k + (weak.includes(k) ? " ⚠" : ""), "gchip" + (sel.includes(k) ? " on" : "")); b.type = "button";
    if (weak.includes(k)) b.title = __("slabá volba – jen pro starou protistranu");
    b.addEventListener("click", () => { on(sel.includes(k) ? sel.filter((x) => x !== k) : [...sel, k]); renderVpn(); });
    box.appendChild(b);
  }
  return box;
}
function ipsecFld(lab, inp) { const f = el("label", null, "ws-fld"); f.append(el("span", lab, "muted"), inp); return f; }
function ipsecChk(lab, v, on) {
  const i = el("input"); i.type = "checkbox"; i.checked = !!v; i.addEventListener("change", () => { on(i.checked); renderVpn(); });
  const l = el("label", null, "ws-chk"); l.append(i, el("span", lab)); return l;
}
function ipsecHours(s) { s = Number(s) || 0; return s % 86400 === 0 ? __`${s / 86400} d` : s % 3600 === 0 ? __`${s / 3600} h` : __`${Math.round(s / 60)} min`; }
function ipsecWeak(t) {
  const w = new Set(ipsecSt.choices.weak), out = [];
  for (const x of [...t.p1.enc, t.p1.hash, ...t.p1.dh, ...t.p2.enc, ...t.p2.auth, t.p2.pfs]) if (w.has(x) && !out.includes(x)) out.push(x);
  if (t.exchange === "aggressive" && t.auth !== "cert") out.push("aggressive");
  return out;
}
function ipsecNew() {
  const p = ipsecSt.presets[ipsecSt.default_preset];
  return { name: "", peer_host: "", vendor: "", exchange: p.exchange, passive: false, auth: "psk", psk_mode: "new", psk: "",
    my_id_type: "auto", my_id: "", their_id_type: "auto", their_id: "", xauth_user: "", xauth_password: "", their_ca: null,
    p1: JSON.parse(JSON.stringify(p.p1)), p2: JSON.parse(JSON.stringify(p.p2)), pairs: [{ local: ipsecSt.site_nets[0] || "", remote: "", as: null }],
    allow_weak: false, mss: true, enabled: true, preset: ipsecSt.default_preset };
}
function ipsecApplyPreset(t, k) {
  const p = ipsecSt.presets[k];
  if (!p) { t.preset = "custom"; return; }
  t.preset = k; t.vendor = k; t.exchange = p.exchange; t.p1 = JSON.parse(JSON.stringify(p.p1)); t.p2 = JSON.parse(JSON.stringify(p.p2));
}
function renderIpsec(box) {
  const v = ipsecSt;
  const blk = el("section", null, "so-block ws-block"), h = el("div", null, "so-h");
  h.append(navIcon("globe"), el("b", __("Tunely IPsec")), el("span", v && v.gateway ? __`brána ${v.gateway.name}` : __("k cizím routerům a cloudům"), "muted"));
  blk.appendChild(h);
  if (!v) { blk.appendChild(el("p", __("Načítám…"), "muted")); box.appendChild(blk); return; }
  if (v.error) { blk.appendChild(el("p", v.error, "dz-bad")); box.appendChild(blk); return; }
  if (!v.managed) { blk.appendChild(el("p", __("IPsec jde jen na bráně, kterou controller řídí (převzetí v roli Brána)."), "ws-note")); box.appendChild(blk); return; }
  if (ipsecPsk) {
    const pb = el("div", null, "ws-note ipsec-psk");
    pb.append(el("b", __`PSK tunelu ${ipsecPsk.name}:`), el("code", ipsecPsk.psk),
      actBtn(__("Kopírovat"), () => copyText(ipsecPsk.psk, "PSK"), "small secondary"),
      el("span", __("Předej ho protistraně bezpečnou cestou. Ukáže se jen teď – v controlleru je uložený šifrovaně."), "muted small"),
      actBtn(__("Mám ho"), () => { ipsecPsk = null; renderVpn(); }, "small"));
    blk.appendChild(pb);
  }
  if (!v.tunnels.length) blk.appendChild(el("p", __("Zatím žádný tunel IPsec."), "muted"));
  else {
    const rows = v.tunnels.map((t) => {
      const [lab, cls] = IPSEC_STATUS[t.status] || [t.status, "muted"];
      const st = el("span", null, "ws-where");
      const extra = t.status === "partial" ? ` · ${t.state.pairs_up}/${t.state.pairs}` : t.status === "up" && t.state.uptime ? ` · ${t.state.uptime}` : "";
      st.appendChild(el("span", lab + extra, "pill ws-" + cls));
      if (t.why) st.appendChild(el("span", t.why, "muted small"));
      if (t.weak.length) st.appendChild(el("span", __`slabé: ${t.weak.join(", ")}`, "pill ws-warn"));
      const acts = el("button", "⋯", "icon-btn ws-more"); acts.type = "button"; acts.title = __("Akce");
      acts.addEventListener("click", (ev) => ctxMenu(ev, t.name, [
        { label: __("Upravit…"), act: () => { ipsecEdit = { ...JSON.parse(JSON.stringify(t)), psk_mode: "keep", psk: "", xauth_password: "", their_ca: null, preset: t.vendor || "custom" }; renderVpn(); } },
        t.auth === "cert" ? { label: __("Obnovit certifikát brány"), act: () => ipsecRenew(t) } : null,
        { sep: true },
        { label: __("Zrušit tunel"), danger: true, act: () => ipsecDelete(t) }]));
      const auth = IPSEC_AUTH[t.auth] + (t.exchange !== "ike2" ? " · " + IPSEC_EXCH[t.exchange] : "");
      return [el("b", t.name), `${t.peer_host}${t.vendor ? " · " + (IPSEC_PRESET[t.vendor] || t.vendor) : ""}`, auth, String(t.pairs.length), st, acts];
    });
    blk.appendChild(wsTable([__("Tunel"), __("Protistrana"), __("Ověření"), __("Páry sítí"), __("Stav"), ""], rows));
  }
  const our = v.our_address.ddns || v.our_address.public;
  const info = el("p", null, "muted small");
  info.append(el("span", !our ? __("Naši veřejnou adresu brána zatím nehlásí (IP Cloud vypnutý).")
    : v.our_address.ddns ? __`Naše adresa pro protistranu: ${our} (IP Cloud).` : __`Naše adresa pro protistranu: ${our}.`));
  if (v.ca.on_gateway) info.append(" ", actBtn(__("Stáhnout naši CA (.crt)"), ipsecCaDownload, "small secondary"));
  blk.appendChild(info);
  if (ipsecEdit) blk.appendChild(ipsecForm(ipsecEdit));
  else blk.appendChild(actBtn(__("+ Nový tunel"), () => { ipsecEdit = ipsecNew(); renderVpn(); }, "small secondary"));
  blk.appendChild(el("p", __("Pro spoj MikroTik ↔ MikroTik je jednodušší WireGuard (záložka Mezi lokalitami); IPsec je pro cizí routery, firewally a cloudy. Vše na bráně má komentář mtc-ipsec a jde přes náhled s pojistkou."), "muted small"));
  box.appendChild(blk);
}
function ipsecForm(t) {
  const v = ipsecSt, f = el("div", null, "ws-add-box");
  f.appendChild(el("b", t.id ? __`Upravit tunel ${t.name}` : __("Nový tunel IPsec")));
  // peer and authentication
  f.appendChild(el("h4", __("Protistrana a ověření"), "wc-h"));
  let row = el("div", null, "ws-row");
  row.append(ipsecFld(__("Název"), wsInput(t.name, (x) => { t.name = x; })),
    ipsecFld(__("Adresa protistrany"), wsInput(t.peer_host, (x) => { t.peer_host = x; }, "ws-in ws-wide")),
    ipsecFld(__("Režim"), ipsecSeg(Object.entries(IPSEC_EXCH), t.exchange, (x) => { t.exchange = x; t.preset = "custom"; })),
    ipsecFld(__("Kdo navazuje"), ipsecSeg([["no", __("obě strany")], ["yes", __("jen oni (pasivně)")]], t.passive ? "yes" : "no", (x) => { t.passive = x === "yes"; })));
  f.appendChild(row);
  row = el("div", null, "ws-row");
  row.appendChild(ipsecFld(__("Ověření"), ipsecSeg(Object.entries(IPSEC_AUTH), t.auth, (x) => { t.auth = x; })));
  const idf = (lab, tk, vk) => {
    const w = el("div", null, "ws-row");
    w.appendChild(ipsecFld(lab, ipsecSeg(Object.entries(IPSEC_ID), t[tk], (x) => { t[tk] = x; })));
    if (t[tk] !== "auto") w.appendChild(ipsecFld(__("hodnota"), wsInput(t[vk], (x) => { t[vk] = x; })));
    return w;
  };
  f.append(row, idf(__("Naše ID"), "my_id_type", "my_id"), idf(__("Jejich ID"), "their_id_type", "their_id"));
  if (t.auth !== "cert") {
    row = el("div", null, "ws-row");
    const modes = t.id ? [["keep", __("ponechat")], ["new", __("vygenerovat nový")], ["own", __("vložit jejich")]] : [["new", __("vygeneruje controller")], ["own", __("vložit jejich")]];
    row.appendChild(ipsecFld("PSK", ipsecSeg(modes, t.psk_mode, (x) => { t.psk_mode = x; })));
    if (t.psk_mode === "own") row.appendChild(ipsecFld(__("PSK (8–128 znaků)"), wsInput(t.psk, (x) => { t.psk = x; }, "ws-in ws-wide", "password")));
    if (t.auth === "psk_xauth") row.append(ipsecFld(__("XAuth uživatel"), wsInput(t.xauth_user, (x) => { t.xauth_user = x; })),
      ipsecFld(t.has_xauth ? __("XAuth heslo (prázdné = ponechat)") : __("XAuth heslo"), wsInput(t.xauth_password, (x) => { t.xauth_password = x; }, "ws-in", "password")));
    f.appendChild(row);
  } else {
    const cbox = el("div", null, "ws-row");
    const ta = el("textarea", null, "ws-in ipsec-pem"); ta.rows = 4; ta.placeholder = "-----BEGIN CERTIFICATE-----";
    ta.value = t.their_ca || ""; ta.addEventListener("change", () => { t.their_ca = ta.value.trim(); });
    const file = el("input"); file.type = "file"; file.accept = ".crt,.pem,.cer";
    file.addEventListener("change", async () => { const x = file.files[0]; if (x) { t.their_ca = (await x.text()).trim(); renderVpn(); } });
    const have = t.peer_ca ? __`nahraná: ${t.peer_ca.subject}, platí do ${String(t.peer_ca.not_after).slice(0, 10)}` : __("zatím žádná");
    cbox.append(ipsecFld(__`CA protistrany (${have})`, ta), ipsecFld(__("nebo soubor"), file));
    f.appendChild(cbox);
    f.appendChild(el("p", __("CA lokality a certifikát brány vzniknou na bráně – soukromé klíče ji neopustí. Protistraně dej naši CA (tlačítko Stáhnout naši CA), jejich CA nahraj sem. Upozornění přijde 30 dní před koncem platnosti."), "muted small"));
  }
  // encryption
  f.appendChild(el("h4", __("Šifrování"), "wc-h"));
  f.appendChild(ipsecFld(__("Předvolba (vyplní obě fáze)"), ipsecSeg([...Object.entries(IPSEC_PRESET), ["custom", __("vlastní")]], t.preset || "custom", (x) => ipsecApplyPreset(t, x))));
  const c = v.choices, weak = c.weak, cust = () => { t.preset = "custom"; };
  const p1 = el("div", null, "ipsec-phase");
  p1.append(el("b", __("Fáze 1 (IKE · profil)")),
    ipsecFld(__("Šifrování"), ipsecChips(c.p1_enc, t.p1.enc, weak, (x) => { t.p1.enc = x; cust(); })),
    ipsecFld(__("Skupina DH"), ipsecChips(c.p1_dh, t.p1.dh, weak, (x) => { t.p1.dh = x; cust(); })));
  let r1 = el("div", null, "ws-row");
  r1.append(ipsecFld(__("Hash"), wsSelect(c.p1_hash.map((x) => [x, x + (weak.includes(x) ? " ⚠" : "")]), t.p1.hash, (x) => { t.p1.hash = x; cust(); renderVpn(); })),
    ipsecFld("PRF", wsSelect(c.p1_prf.map((x) => [x, x === "auto" ? __("auto (podle hashe)") : x]), t.p1.prf, (x) => { t.p1.prf = x; cust(); })),
    ipsecFld(__("Životnost (s)"), wsInput(t.p1.lifetime_s, (x) => { t.p1.lifetime_s = x; cust(); }, "ws-in ws-num", "number")),
    ipsecFld(__("DPD každých (s, 0 = vypnuto)"), wsInput(t.p1.dpd_s, (x) => { t.p1.dpd_s = x; cust(); }, "ws-in ws-num", "number")),
    ipsecFld(__("DPD výpadek po"), wsInput(t.p1.dpd_fail, (x) => { t.p1.dpd_fail = x; cust(); }, "ws-in ws-num", "number")),
    ipsecChk("NAT-T", t.p1.natt, (x) => { t.p1.natt = x; cust(); }));
  p1.appendChild(r1);
  const aeadOnly = t.p2.enc.length && t.p2.enc.every((x) => c.aead.includes(x));
  const p2 = el("div", null, "ipsec-phase");
  p2.append(el("b", __("Fáze 2 (ESP · návrh)")), ipsecFld(__("Šifrování"), ipsecChips(c.p2_enc, t.p2.enc, weak, (x) => { t.p2.enc = x; cust(); })));
  if (!aeadOnly) p2.appendChild(ipsecFld(__("Ověření (u CBC / CTR)"), ipsecChips(c.p2_auth, t.p2.auth, weak, (x) => { t.p2.auth = x; cust(); })));
  else p2.appendChild(el("p", __("GCM a ChaCha20 ověřují samy – další ověření se nepoužije."), "muted small"));
  let r2 = el("div", null, "ws-row");
  r2.append(ipsecFld("PFS", wsSelect(c.pfs.map((x) => [x, x === "none" ? __("vypnuto") : x + (weak.includes(x) ? " ⚠" : "")]), t.p2.pfs, (x) => { t.p2.pfs = x; cust(); renderVpn(); })),
    ipsecFld(__("Životnost (s)"), wsInput(t.p2.lifetime_s, (x) => { t.p2.lifetime_s = x; cust(); }, "ws-in ws-num", "number")),
    ipsecFld(__("Úroveň politiky"), ipsecSeg([["unique", __("unique (pár = vlastní SA)")], ["require", "require"], ["use", "use"]], t.p2.level, (x) => { t.p2.level = x; cust(); })));
  p2.appendChild(r2);
  const ph = el("div", null, "ipsec-phases"); ph.append(p1, p2); f.appendChild(ph);
  f.appendChild(el("p", __`Životnost fáze 1 ${ipsecHours(t.p1.lifetime_s)}, fáze 2 ${ipsecHours(t.p2.lifetime_s)}. Více voleb = brána nabídne všechny a domluví se na první společné. Fáze 1 umí na RouterOS jen AES-CBC a 3DES/DES; GCM a ChaCha20 jsou jen ve fázi 2. Předvolby jsou výchozí nastavení dodavatele – ověř je s protistranou.`, "muted small"));
  const wk = ipsecWeak(t);
  if (wk.length) {
    const w = el("div", null, "ws-note");
    w.append(el("span", __`Slabé volby: ${wk.join(", ")}. Jen pro starou protistranu – tunel dostane varování.`), ipsecChk(__("Povolit slabé volby"), t.allow_weak, (x) => { t.allow_weak = x; }));
    f.appendChild(w);
  }
  // network pairs
  f.appendChild(el("h4", __("Páry sítí a směrování"), "wc-h"));
  const prow = t.pairs.map((p, i) => {
    const loc = wsSelect([...v.site_nets.map((n) => [n, n]), ...(p.local && !v.site_nets.includes(p.local) ? [[p.local, p.local]] : [])], p.local, (x) => { p.local = x; });
    const mode = p.as ? (p.as === "auto" ? "auto" : "own") : "none";
    const tr = el("span", null, "ws-where");
    tr.appendChild(wsSelect([["none", "–"], ["auto", __("automaticky (10.99.x)")], ["own", __("vlastní…")]], mode, (x) => { p.as = x === "none" ? null : x === "auto" ? "auto" : (p.as && p.as !== "auto" ? p.as : ""); renderVpn(); }));
    if (mode === "own") tr.appendChild(wsInput(p.as, (x) => { p.as = x; }, "ws-in ws-num"));
    const rm = el("button", "×", "icon-btn"); rm.type = "button"; rm.title = __("Odebrat pár");
    rm.addEventListener("click", () => { t.pairs.splice(i, 1); renderVpn(); });
    const st = t.state && t.state.pair_state ? t.state.pair_state[`${p.as || p.local}>${p.remote}`] : null;
    return [loc, "↔", wsInput(p.remote, (x) => { p.remote = x; }), tr, st ? el("span", st, "pill ws-" + (st === "established" ? "ok" : "warn")) : "", t.pairs.length > 1 ? rm : ""];
  });
  f.appendChild(wsTable([__("Naše síť"), "", __("Jejich síť"), __("Překlad (při překryvu)"), __("Stav"), ""], prow));
  f.appendChild(actBtn(__("+ Přidat pár sítí"), () => { t.pairs.push({ local: v.site_nets[0] || "", remote: "", as: null }); renderVpn(); }, "small secondary"));
  f.appendChild(el("p", __("Každý pár = jedna politika. Překlad: naši síť ukážeme protistraně pod jiným rozsahem (netmap) – když se jejich sítě překrývají s našimi. Adresní listy ipsec-…-local a -remote se plní samy."), "muted small"));
  // NAT and firewall
  f.appendChild(el("h4", __("NAT a firewall"), "wc-h"));
  f.appendChild(wsTable([__("Pravidlo (vznikne samo)"), __("Proč")], [
    [__("NAT: výjimka pár → pár před maškarádou"), __("jinak IPsec nejede")],
    [__("forward: provoz párů s ipsec-policy před FastTrackem"), __("šifrovaný provoz mimo FastTrack")],
    [__("input: UDP 500 / 4500 a ESP jen z adresy protistrany"), __("IKE nikdo jiný nezkouší")],
    [__("forward: z jejich sítí jen do našich sítí z párů"), __("úzký přístup")]]));
  row = el("div", null, "ws-row");
  row.append(ipsecChk(__("MSS clamp (1360) – proti zaseknutým spojením"), t.mss, (x) => { t.mss = x; }), ipsecChk(__("Tunel zapnutý"), t.enabled !== false, (x) => { t.enabled = x; }));
  f.appendChild(row);
  const acts = el("div", null, "ws-acts");
  acts.append(actBtn(__("Uložit a nasadit na bránu"), () => ipsecSave(t), ""), actBtn(__("Zrušit"), () => { ipsecEdit = null; renderVpn(); }, "secondary"));
  f.appendChild(acts);
  return f;
}
async function ipsecSave(t) {
  const body = { name: t.name, peer_host: t.peer_host, vendor: t.preset && t.preset !== "custom" ? t.preset : (t.vendor || ""), exchange: t.exchange, passive: !!t.passive,
    auth: t.auth, my_id_type: t.my_id_type, my_id: t.my_id, their_id_type: t.their_id_type, their_id: t.their_id, p1: t.p1, p2: t.p2,
    pairs: t.pairs.map((p) => ({ local: p.local, remote: p.remote, as: p.as || null })), allow_weak: !!t.allow_weak, mss: t.mss !== false, enabled: t.enabled !== false };
  if (t.auth !== "cert") body.psk = t.psk_mode === "own" ? t.psk : t.psk_mode === "new" ? "new" : null;
  if (t.auth === "psk_xauth") { body.xauth_user = t.xauth_user; body.xauth_password = t.xauth_password || null; }
  if (t.auth === "cert" && t.their_ca != null) body.their_ca = t.their_ca;
  try {
    const r = await api(t.id ? "PUT" : "POST", `/tenants/${tenantId}/sites/${siteId()}/ipsec${t.id ? "/" + t.id : ""}`, body);
    const go = ((r.apply || {}).devices || []).filter((d) => d && d.result === "applying");
    msg(go.length ? __("Tunel uložen – posílám na bránu") : __("Tunel uložen"));
    for (const d of go) watchDevice(d.device_id, d.device || "");
    if (r.psk) ipsecPsk = { name: t.name, psk: r.psk };
    ipsecEdit = null; loadPlans(); loadSetVpn();
  } catch (e) { msg(e.message, true); }
}
async function ipsecDelete(t) {
  if (!(await ask(__`Zrušit tunel ${t.name}? Z brány zmizí profil, návrh, protistrana, politiky, adresní listy a pravidla tunelu.`, __("Zrušit tunel")))) return;
  try { await api("DELETE", `/tenants/${tenantId}/sites/${siteId()}/ipsec/${t.id}`); msg(__("Tunel zrušen – posílám na bránu")); loadPlans(); loadSetVpn(); }
  catch (e) { msg(e.message, true); }
}
async function ipsecRenew(t) {
  if (!(await ask(__`Vytvořit nový certifikát brány pro tunel ${t.name}? Tunel se krátce přeruší; protistrana certifikát ověří podle naší CA, takže u ní se nic měnit nemusí.`, __("Obnovit certifikát")))) return;
  try { await api("POST", `/tenants/${tenantId}/sites/${siteId()}/ipsec/${t.id}/renew-cert`); msg(__("Nový certifikát – posílám na bránu")); loadPlans(); loadSetVpn(); }
  catch (e) { msg(e.message, true); }
}
async function ipsecCaDownload() {
  try {
    const r = await fetch(`/api/admin/tenants/${tenantId}/sites/${siteId()}/ipsec/ca`, { credentials: "same-origin" });
    if (!r.ok) { const d = await r.json().catch(() => ({})); throw new Error(trServer(d.detail) || ("HTTP " + r.status)); }
    const a = el("a"); a.href = URL.createObjectURL(await r.blob()); a.download = "mtc-ipsec-ca.crt"; a.click();
  } catch (e) { msg(e.message, true); }
}
function vpnSecs(t) {
  // RouterOS duration "1d2h3m4s" → seconds (null = never)
  if (!t) return null;
  let s = 0;
  for (const [, n, u] of String(t).matchAll(/(\d+)([wdhms])/g)) s += Number(n) * { w: 604800, d: 86400, h: 3600, m: 60, s: 1 }[u];
  return s || null;
}
function vpnClientState(c) {
  if (c.state === "revoked") return ["bad", c.on_gateway ? __("zrušen – na bráně ještě je") : __("zrušen")];
  if (!c.on_gateway) return ["warn", __("čeká na bránu")];
  if (c.disabled) return ["bad", __("vypnutý (platnost vypršela)")];
  const s = vpnSecs(c.last_handshake);
  if (s === null) return ["muted", __("zatím nepřipojen")];
  if (s < 180) return ["ok", __`připojen · ${c.last_handshake}`];
  return ["muted", __`naposledy před ${c.last_handshake}`];
}
function renderVpn() {
  const v = vpnSt, box = $("vpn-body");
  box.textContent = "";
  vpnTabs(box);
  if (vpnTab === "s2s") { renderS2s(box); return; }
  if (vpnTab === "ipsec") { renderIpsec(box); return; }
  const blk = el("section", null, "so-block ws-block"), h = el("div", null, "so-h");
  h.append(navIcon("globe"), el("b", __("Servery WireGuard")), el("span", v.gateway ? __`brána ${v.gateway.name}` : "", "muted"));
  blk.appendChild(h);
  if (!v.editable) { blk.appendChild(el("p", v.reason || __("VPN jde jen na bráně, kterou controller řídí."), "ws-note")); box.appendChild(blk); return; }
  const rows = v.servers.map((s) => {
    const st = !s.on_gateway ? el("span", __("čeká na bránu"), "pill ws-warn") : s.running ? el("span", __("běží"), "pill ws-ok") : el("span", __("neběží"), "pill ws-bad");
    const acts = el("button", "⋯", "icon-btn ws-more"); acts.type = "button"; acts.title = __("Akce");
    acts.addEventListener("click", (ev) => ctxMenu(ev, s.name, [
      { label: __("Upravit…"), act: () => { vpnEdit = { ...s }; renderVpn(); } },
      s.on_gateway ? { label: __("Vyzkoušet port zvenku"), act: () => vpnPortTest(s) } : null,
      { sep: true },
      { label: __("Zrušit server"), danger: true, act: () => vpnServerDelete(s) }]));
    const ep = el("span", null, "ws-where");
    ep.append(s.endpoint_now ? el("span", `${s.endpoint_now}:${s.port}`) : el("span", __("čeká na jméno IP Cloud"), "pill ws-warn"),
      el("code", VPN_EP[s.endpoint_mode] || ""));
    const nm = el("span", null, "ws-who"), nw = el("span", null, "ws-where"), pl = el("span", null, "ws-where");
    nw.append(el("b", s.name), el("code", s.iface)); nm.append(acts, nw); pl.append(el("span", s.pool), el("code", s.zone));
    return [nm, `${s.port}/udp`, ep, pl, VPN_MODE[s.mode], String(s.clients), st];
  });
  if (rows.length) blk.appendChild(wsTable([__("Server · rozhraní"), __("Port"), __("Adresa pro připojení"), __("Adresy klientů · zóna firewallu"), __("Co jde přes VPN"), __("Klienti"), __("Stav")], rows));
  else blk.appendChild(el("p", __("Na bráně zatím není žádný server WireGuard."), "muted"));
  blk.appendChild(el("p", __("Každý server má vlastní rozhraní, port a adresy klientů. Název serveru je zóna firewallu (VPN-…) – co smí, nastavíš v matici Firewall → Kdo smí kam. Klienti jsou automaticky v seznamech adres wg-SERVER a wg-SERVER-KLIENT pro výjimky."), "muted small"));
  vpnCloudBox(blk);
  for (const s of v.servers) if (s.port_test) blk.appendChild(vpnPortBox(s));
  if (vpnEdit) blk.appendChild(vpnServerForm(vpnEdit));
  else blk.appendChild(actBtn(__("+ Nový server"), () => { const f = v.servers[0] || {}; vpnEdit = { name: "", port: 51820 + v.servers.length, pool: "", endpoint_mode: f.endpoint_mode || "ddns", endpoint: f.endpoint || "", dns: "", mtu: 1420, mode: "split", admin: false, mail_via: f.mail_via || "" }; renderVpn(); }, "small secondary"));
  box.appendChild(blk);
  // klienti
  const cb = el("section", null, "so-block ws-block"), ch = el("div", null, "so-h");
  const act = v.clients.filter((c) => c.state === "active"), old = act.filter((c) => c.outdated);
  ch.append(navIcon("users"), el("b", __("Klienti")), el("span", __`${act.length} aktivních`, "muted"));
  cb.appendChild(ch);
  let last = null;
  const crow = v.clients.map((c) => {
    const [cls, lab] = vpnClientState(c), st = el("span", null, "ws-cst");
    st.appendChild(el("span", lab, "pill ws-" + cls));
    if (c.flag) { const f = el("span", __("podezření"), "pill ws-bad"); f.title = c.flag.text; st.appendChild(f); }
    if (c.disabled_by) st.appendChild(el("span", c.disabled_by === "gateway" ? __("klíč vypnula brána") : __("klíč vypnut"), "pill ws-bad"));
    if (c.outdated) { const o = el("span", __("zastaralá konfigurace"), "pill ws-warn"); o.title = __`Teď smí: ${c.allowed_now.join(", ")}`; st.appendChild(o); }
    if (c.replaces) st.appendChild(el("span", __("nahrazuje starou"), "pill ws-muted"));
    const who = el("span", null, "ws-who");
    who.append(el("b", c.person === last ? "" : c.person), el("span", c.device ? " · " + c.device : "", "muted"));
    if (c.state === "active") {
      const acts = el("button", "⋯", "icon-btn ws-more"); acts.type = "button"; acts.title = __("Akce");
      acts.addEventListener("click", (ev) => vpnClientMenu(ev, c));
      who.prepend(acts);
    }
    last = c.person;
    const extra = [c.expires_at ? __`do ${new Date(c.expires_at).toLocaleDateString()}` : __("bez omezení")];
    if (c.limit_mbps) extra.push(__`${c.limit_mbps} Mb/s`);
    if (c.hours) extra.push(`${c.hours.from}–${c.hours.to}${c.hours.enforce ? " 🔒" : ""}`);
    if (c.rotate_at) extra.push(__`nový klíč ${new Date(c.rotate_at).toLocaleDateString()}`);
    const where = el("span", null, "ws-where");
    where.append(el("span", `${c.server} · ${c.address}`), c.list ? el("code", c.list) : "");
    return [who, st, where, c.endpoint || "–",
      c.rx != null ? `${fmtBytes(Number(c.rx) || 0)} / ${fmtBytes(Number(c.tx) || 0)}` : "–", extra.join(" · ")];
  });
  if (crow.length) cb.appendChild(wsTable([__("Klient · zařízení"), __("Stav"), __("Server · adresa · seznam adres"), __("Odkud"), __("Data ↓ / ↑"), __("Platnost · limit · doba")], crow));
  else cb.appendChild(el("p", __("Zatím žádní klienti."), "muted"));
  const bar = el("div", null, "ws-acts");
  const add = actBtn(__("+ Přidat klienta"), () => vpncOpen(), "small"); add.disabled = !v.servers.some((s) => s.public_key);
  if (add.disabled) add.title = __("Nejdřív server, který už je na bráně (brána vytvoří jeho klíč).");
  bar.appendChild(add);
  if (old.length) bar.appendChild(actBtn(__`Poslat novou konfiguraci všem zastaralým (${old.length})`, () => vpnRenewAll(old), "small secondary"));
  cb.appendChild(bar);
  cb.appendChild(el("p", __("Klient má v konfiguraci přesně sítě, kam smí. Když se pravidla nebo sítě změní, je konfigurace zastaralá – nová konfigurace znamená nový klíč (soukromý klíč controller nemá); starý se zruší sám, až se klient připojí novým (nejdéle 7 dní)."), "muted small"));
  if (v.invites.length) {
    cb.appendChild(el("h4", __("Odeslané odkazy (čekají na otevření)"), "wc-h"));
    cb.appendChild(wsTable([__("Pro"), __("E-mail"), __("Platí do"), __("Špatné kódy"), ""], v.invites.map((i) => {
      const mail = !i.email ? "–" : el("span", null, "ws-where");
      if (i.email) mail.append(el("span", i.email), i.mail_error ? el("span", __("neodešel"), "pill ws-bad") : i.mailed_at ? el("span", __("odeslán"), "pill ws-ok") : "");
      if (i.mail_error) mail.title = i.mail_error;
      const acts = el("span", null, "ws-ord");
      if (i.has_code) {
        const kb = actBtn(__("Ukázat kód"), async () => {
          try { const r = await api("POST", `/tenants/${tenantId}/sites/${siteId()}/vpn/invites/${i.id}/code`); kb.replaceWith(el("span", __`kód: ${r.code}`, "vpnc-code")); }
          catch (e) { msg(e.message, true); }
        }, "");
        acts.appendChild(kb);
      }
      acts.appendChild(actBtn(__("Zrušit odkaz"), async () => { try { await api("DELETE", `/tenants/${tenantId}/sites/${siteId()}/vpn/invites/${i.id}`); loadSetVpn(); } catch (e) { msg(e.message, true); } }, "small secondary"));
      return [i.person + (i.device ? " · " + i.device : "") + (i.auto ? " " + __("(výměna klíče)") : i.replaces ? " " + __("(nová konfigurace)") : ""),
        mail, new Date(i.valid_until).toLocaleString(), String(i.attempts), acts];
    })));
  }
  box.appendChild(cb);
  // connection history (90 days, then deleted – location data)
  const hb = el("section", null, "so-block ws-block"), hh = el("div", null, "so-h");
  hh.append(navIcon("rules"), el("b", __("Historie připojení")), el("span", __("posledních 100 · drží se 90 dní"), "muted"));
  hb.appendChild(hh);
  if (v.sessions.length) {
    hb.appendChild(wsTable([__("Klient"), __("Od – do"), __("Odkud"), __("Data ↓ / ↑"), ""], v.sessions.map((x) => {
      const fl = x.flag ? el("span", __("podezření"), "pill ws-bad") : "";
      if (x.flag) fl.title = x.flag;
      const t0 = new Date(x.started_at), t1 = new Date(x.last_seen);
      return [x.person + (x.device ? " · " + x.device : ""), `${t0.toLocaleString()} – ${t1.toLocaleTimeString()}`,
        [x.endpoint, x.cc, x.asn].filter(Boolean).join(" · ") || "–", `${fmtBytes(Number(x.rx) || 0)} / ${fmtBytes(Number(x.tx) || 0)}`, fl];
    })));
  } else hb.appendChild(el("p", __("Zatím žádná připojení."), "muted"));
  hb.appendChild(el("p", __("„Odkud“ je údaj o poloze zaměstnance – zaměstnanci by o záznamu měli vědět. Podezření: dvě místa najednou, nová země, dlouho nepoužitý klíč odjinud, mimo obvyklou dobu, neobvyklý provoz z adresy klienta."), "muted small"));
  box.appendChild(hb);
}
function vpnClientMenu(ev, c) {
  const who = c.person + (c.device ? " · " + c.device : "");
  const mine = vpnSt.clients.filter((x) => x.person === c.person && x.state === "active");
  ctxMenu(ev, who, [
    { label: __("Upravit platnost, limit, dobu a e-mail…"), act: () => vpncOpen({ edit: c }) },
    { label: __("Nová konfigurace – odkazem…"), act: () => vpncOpen({ replaces: c, link: true }) },
    { label: __("Nová konfigurace – QR tady…"), act: () => vpncOpen({ replaces: c, link: false }) },
    (vpnSt.mail_targets || []).length ? { label: __("Nová konfigurace – odkaz e-mailem…"), act: () => vpncOpen({ replaces: c, link: true, mail: true }) } : null,
    c.flag ? { label: __("Podezření prověřeno"), act: () => vpnPatch(c, { flag: null }, __("Podezření uzavřeno")) } : null,
    c.disabled_by ? { label: __("Znovu povolit klíč"), act: () => vpnPatch(c, { enabled: true }, __("Povoluji klíč na bráně")) }
      : { label: __("Vypnout klíč (podezření)"), act: () => vpnPatch(c, { enabled: false }, __("Vypínám klíč na bráně")) },
    { sep: true },
    { label: __("Zrušit"), danger: true, act: () => vpnRevoke([c.id], who) },
    mine.length > 1 ? { label: __`Zrušit všechna zařízení (${mine.length})`, danger: true, act: () => vpnRevoke(mine.map((x) => x.id), __`${c.person} – všechna zařízení`) } : null,
  ]);
}
async function vpnPatch(c, body, ok) {
  try {
    const r = await api("PATCH", `/tenants/${tenantId}/sites/${siteId()}/vpn/clients/${c.id}`, body);
    msg(r.approve_error ? __`Plán #${r.plan_id} čeká na schválení: ${r.approve_error}` : ok);
    loadPlans(); loadSetVpn();
  } catch (e) { msg(e.message, true); }
}
async function vpnRenewAll(list) {
  if (!(await ask(__`Vytvořit nové odkazy pro ${list.length} klientů se zastaralou konfigurací? Každý dostane odkaz a ověřovací kód, které jim předáš.`, __("Vytvořit odkazy")))) return;
  const out = [];
  for (const c of list) {
    try { const r = await api("POST", `/tenants/${tenantId}/sites/${siteId()}/vpn/invites`, { replaces: c.id }); out.push(r); }
    catch (e) { msg(`${c.person}: ${e.message}`, true); }
  }
  vpncShowLinks(out); loadSetVpn();
}
function vpncShowLinks(list) {
  const b = $("vpnc-body"); b.textContent = "";
  $("vpnc-title").textContent = __("Odkazy pro předání");
  b.appendChild(el("p", list.every((r) => r.mailed)
    ? __("Odkaz už odešel e-mailem. Ověřovací kód řekni jinou cestou (telefonem). Odkaz platí 24 hodin a jen jednou. Kód už znovu neuvidíš.")
    : __("Odkaz pošli e-mailem nebo zprávou, ověřovací kód řekni jinou cestou (telefonem). Odkaz platí 24 hodin a jen jednou. Kódy už znovu neuvidíš."), "ws-note"));
  for (const r of list) {
    const row = el("div", null, "vpnc-link");
    row.append(el("b", r.person + (r.device ? " · " + r.device : "")));
    if (r.mailed === true) row.appendChild(el("span", __`odkaz odeslán na ${r.email}`, "pill ws-ok"));
    if (r.mailed === false) row.appendChild(el("span", __`e-mail neodešel: ${r.mail_error}`, "pill ws-bad"));
    row.append(el("code", r.url), el("span", __`kód: ${r.code}`, "vpnc-code"),
      actBtn(__("Kopírovat odkaz"), () => copyText(r.url, __("Odkaz")), "small secondary"));
    b.appendChild(row);
  }
  $("vpnc-dlg").hidden = false;
}
function vpnServerForm(s) {
  const f = el("div", null, "ws-add-box"), row = el("div", null, "ws-row"), row2 = el("div", null, "ws-row");
  const fld = (lab, inp) => { const x = el("label", null, "ws-fld"); x.append(el("span", lab, "muted"), inp); return x; };
  f.appendChild(el("b", s.id ? __`Upravit server ${s.name}` : __("Nový server WireGuard")));
  row.append(fld(__("Název"), wsInput(s.name, (x) => { s.name = x; })),
    fld(__("Port (UDP)"), wsInput(s.port, (x) => { s.port = x; }, "ws-in ws-num", "number")),
    fld(__("Adresy klientů (pool)"), wsInput(s.pool, (x) => { s.pool = x; })));
  // connect address: DDNS via the gateway IP Cloud / own name / IP
  s.endpoint_mode = s.endpoint_mode || "name";
  const erow = el("div", null, "ws-row"), seg = el("div", null, "seg");
  for (const k of ["ddns", "name", "ip"]) {
    const x = el("button", VPN_EP[k], s.endpoint_mode === k ? "active" : ""); x.type = "button";
    x.addEventListener("click", () => { s.endpoint_mode = k; renderVpn(); }); seg.appendChild(x);
  }
  erow.appendChild(fld(__("Adresa pro připojení"), seg));
  if (s.endpoint_mode === "ddns") {
    const c = vpnSt.cloud || {};
    erow.appendChild(el("span", c.enabled && c.dns_name ? __`IP Cloud: ${c.dns_name}` : __("jméno dosadí brána, až se IP Cloud zapne"), "muted"));
  } else erow.appendChild(fld(s.endpoint_mode === "ip" ? __("Veřejná IPv4 brány") : __("Jméno DNS (musí ukazovat na veřejnou IP brány)"),
    wsInput(s.endpoint, (x) => { s.endpoint = x; }, "ws-in ws-wide")));
  row2.append(fld(__("Co jde přes VPN"), wsSelect([["split", VPN_MODE.split], ["full", VPN_MODE.full]], s.mode, (x) => { s.mode = x; })),
    fld(__("DNS pro klienty"), wsInput(s.dns, (x) => { s.dns = x; })),
    fld(__("MTU"), wsInput(s.mtu, (x) => { s.mtu = x; }, "ws-in ws-num", "number")));
  const chk = (lab, key, dflt) => {
    const i = el("input"); i.type = "checkbox"; i.checked = s[key] === undefined ? dflt : !!s[key];
    i.addEventListener("change", () => { s[key] = i.checked; });
    const l = el("label", null, "ws-chk"); l.append(i, el("span", lab)); return l;
  };
  const row3 = el("div", null, "ws-row");
  row3.append(chk(__("DNS a čas brány"), "svc_dns", true), chk(__("Ping brány"), "svc_ping", true), chk(__("Smí spravovat bránu (WinBox, SSH)"), "admin", false),
    fld(__("Při podezření na zneužití klíče"), wsSelect([["alert", __("jen upozornit")], ["disable", __("upozornit a vypnout klíč")]], s.on_misuse || "alert", (x) => { s.on_misuse = x; })));
  const mt = vpnSt.mail_targets || [], row4 = el("div", null, "ws-row");
  row4.appendChild(fld(__("Odkazy e-mailem posílat přes"), mt.length
    ? wsSelect([["", __("první e-mailový cíl")], ...mt.map((n) => [n, n])], s.mail_via || "", (x) => { s.mail_via = x; })
    : el("span", __("není nastavený e-mailový cíl (Nastavení → Upozornění)"), "muted")));
  f.append(row, erow, row2, row3, row4);
  if (s.endpoint_mode === "ddns") f.appendChild(el("p", __("Zapnutí DDNS je změna na bráně (/ip cloud set ddns-enabled=yes) – jde přes náhled s pojistkou jako ostatní. Brána pak komunikuje se serverem MikroTiku (cloud.mikrotik.com). Vypnout ho jde tady, až ho žádný server nepoužívá."), "ws-note"));
  f.appendChild(el("p", __("Pool je neveřejná podsíť /16–/29, nesmí se překrývat se sítěmi lokality. DNS prázdné = brána. MTU 1420, přes mobilní data a PPPoE spíš 1380."), "muted small"));
  const acts = el("div", null, "ws-acts");
  acts.append(actBtn(__("Uložit a nasadit"), () => vpnServerSave(s), ""), actBtn(__("Zrušit"), () => { vpnEdit = null; renderVpn(); }, "secondary"));
  f.appendChild(acts);
  return f;
}
async function vpnServerSave(s) {
  const body = { name: s.name, port: Number(s.port), pool: s.pool, endpoint_mode: s.endpoint_mode || "name", endpoint: s.endpoint_mode === "ddns" ? "" : s.endpoint,
    mail_via: s.mail_via || "", dns: s.dns, mtu: Number(s.mtu), mode: s.mode, admin: !!s.admin,
    svc_dns: s.svc_dns !== false, svc_ping: s.svc_ping !== false, on_misuse: s.on_misuse || "alert" };
  try {
    const r = await api(s.id ? "PUT" : "POST", `/tenants/${tenantId}/sites/${siteId()}/vpn/servers${s.id ? "/" + s.id : ""}`, body);
    const d = (r.apply && r.apply.devices || [])[0];
    msg(d && d.result === "applying" ? __("Server uložen – posílám na bránu") : d && d.reason ? __`Server uložen: ${d.reason}` : __("Server uložen"));
    if (d && d.result === "applying") watchDevice(d.device_id, d.device || "");
    vpnEdit = null; loadPlans(); loadSetVpn();
  } catch (e) { msg(e.message, true); }
}
async function vpnServerDelete(s) {
  if (!(await ask(__`Zrušit server ${s.name}? Z brány zmizí rozhraní ${s.iface}, jeho pravidla a zóna přestane mít člena.`, __("Zrušit server")))) return;
  try { await api("DELETE", `/tenants/${tenantId}/sites/${siteId()}/vpn/servers/${s.id}`); msg(__("Server zrušen – posílám na bránu")); loadPlans(); loadSetVpn(); }
  catch (e) { msg(e.message, true); }
}
async function vpnRevoke(ids, label) {
  if (!(await ask(__`Zrušit VPN: ${label}? Klíč se smaže z brány, připojení se hned přeruší. Nové připojení bude chtít nový klíč.`, __("Zrušit")))) return;
  try {
    const r = await api("POST", `/tenants/${tenantId}/sites/${siteId()}/vpn/revoke`, { ids });
    msg(r.approve_error ? __`Plán #${r.plan_id} čeká na schválení: ${r.approve_error}` : __("Ruším klíč na bráně"));
    loadPlans(); loadSetVpn();
  } catch (e) { msg(e.message, true); }
}
// add-client dialog: the keys are created here in the browser, the controller gets only the public key and the PSK
let vpnc = null;
function vpncClose() { vpnc = null; $("vpnc-body").textContent = ""; $("vpnc-dlg").hidden = true; }
// o = {edit: client} edit | {replaces: client, link} new configuration | nothing = new client
function vpncOpen(o = {}) {
  const srv = vpnSt.servers.filter((s) => s.public_key);
  const base = o.edit || o.replaces || {};
  vpnc = { mode: o.edit ? "edit" : o.link === false ? "here" : o.link ? "link" : "here", edit: o.edit || null, replaces: o.replaces || null,
    server_id: base.server_id || (srv[0] || {}).id, person: base.person || "", device: base.device || "",
    expires: base.expires_at ? String(base.expires_at).slice(0, 10) : "", limit: base.limit_mbps || "",
    hours: base.hours ? { ...base.hours } : null, email: base.email || "", rotate: base.rotate_days || null };
  if (o.mail) vpnc.mode = "mail";
  $("vpnc-title").textContent = o.edit ? __("Upravit klienta VPN") : o.replaces ? __("Nová konfigurace klienta") : __("Přidat klienta VPN");
  vpncForm();
  $("vpnc-dlg").hidden = false;
}
function vpncForm() {
  const b = $("vpnc-body"); b.textContent = "";
  const fld = (lab, inp) => { const x = el("label", null, "ws-fld"); x.append(el("span", lab, "muted"), inp); return x; };
  const fixed = !!(vpnc.edit || vpnc.replaces);
  if (!vpnc.edit) {
    const seg = el("div", null, "seg");
    const noMail = !(vpnSt.mail_targets || []).length;
    for (const [k, lab] of [["here", __("QR teď na místě")], ["link", __("odkaz – zkopíruji")], ["mail", __("odkaz e-mailem")]]) {
      const x = el("button", lab, vpnc.mode === k ? "active" : ""); x.type = "button";
      if (k === "mail" && noMail) { x.disabled = true; x.title = __("Nejdřív nastav e-mailový cíl v Nastavení → Upozornění."); }
      x.addEventListener("click", () => { vpnc.mode = k; vpncForm(); }); seg.appendChild(x);
    }
    b.appendChild(fld(__("Předání"), seg));
  }
  const row = el("div", null, "ws-row");
  if (fixed) row.appendChild(el("b", vpnc.person + (vpnc.device ? " · " + vpnc.device : "")));
  else {
    const srv = vpnSt.servers.filter((s) => s.public_key);
    row.append(fld(__("Člověk"), wsInput(vpnc.person, (x) => { vpnc.person = x; })), fld(__("Zařízení"), wsInput(vpnc.device, (x) => { vpnc.device = x; })),
      fld(__("Server"), wsSelect(srv.map((s) => [s.id, s.name]), vpnc.server_id, (x) => { vpnc.server_id = x; })));
  }
  b.appendChild(row);
  // client e-mail (optional): where to send the link; the verification code always goes another way
  const mrow = el("div", null, "ws-row"), em = wsInput(vpnc.email, (x) => { vpnc.email = x; }, "ws-in ws-wide");
  em.type = "email"; em.placeholder = "jana@firma.cz";
  mrow.appendChild(fld(vpnc.mode === "mail" ? __("E-mail (kam poslat odkaz)") : __("E-mail (nepovinný)"), em));
  const ron = el("input"); ron.type = "checkbox"; ron.checked = !!vpnc.rotate;
  ron.addEventListener("change", () => { vpnc.rotate = ron.checked ? 180 : null; vpncForm(); });
  const rl = el("label", null, "ws-chk"); rl.append(ron, el("span", __("vyměnit klíč každých")));
  const rd = wsInput(vpnc.rotate || 180, (x) => { vpnc.rotate = x; }, "ws-in ws-num", "number"); rd.disabled = !vpnc.rotate;
  const rw = el("div", null, "ws-row"); rw.append(rl, rd, el("span", __("dní"), "muted"));
  mrow.appendChild(rw);
  b.appendChild(mrow);
  if (vpnc.rotate) b.appendChild(el("p", __("Po uplynutí přijde klientovi e-mailem odkaz na nový klíč, ověřovací kód uvidíš v Odeslaných odkazech (a v upozornění). Starý klíč zanikne, až se připojí novým. Výchozí stav: vypnuto."), "muted small"));
  if (!vpnc.replaces) {
    const r2 = el("div", null, "ws-row");
    const exp = el("input", null, "ws-in"); exp.type = "date"; exp.value = vpnc.expires; exp.addEventListener("change", () => { vpnc.expires = exp.value; });
    r2.append(fld(__("Platnost do (prázdné = bez omezení)"), exp), fld(__("Limit rychlosti (Mb/s, prázdné = bez)"), wsInput(vpnc.limit, (x) => { vpnc.limit = x; }, "ws-in ws-num", "number")));
    b.appendChild(r2);
    // usual connection time
    const hrow = el("div", null, "ws-row"), on = el("input"); on.type = "checkbox"; on.checked = !!vpnc.hours;
    on.addEventListener("change", () => { vpnc.hours = on.checked ? { days: ["mon", "tue", "wed", "thu", "fri"], from: "07:00", to: "18:00", enforce: false } : null; vpncForm(); });
    const hl = el("label", null, "ws-chk"); hl.append(on, el("span", __("Obvyklá doba připojení")));
    hrow.appendChild(hl);
    if (vpnc.hours) {
      const h = vpnc.hours, chips = el("div", null, "pw-chips");
      const DN = { mon: __("Po"), tue: __("Út"), wed: __("St"), thu: __("Čt"), fri: __("Pá"), sat: __("So"), sun: __("Ne") };
      for (const d of Object.keys(DN)) {
        const x = el("button", DN[d], "pw-chip" + (h.days.includes(d) ? " on" : "")); x.type = "button";
        x.addEventListener("click", () => { h.days = h.days.includes(d) ? h.days.filter((y) => y !== d) : [...h.days, d]; vpncForm(); });
        chips.appendChild(x);
      }
      const tf = el("input", null, "ws-in"); tf.type = "time"; tf.value = h.from; tf.addEventListener("change", () => { h.from = tf.value; });
      const tt = el("input", null, "ws-in"); tt.type = "time"; tt.value = h.to; tt.addEventListener("change", () => { h.to = tt.value; });
      const en = el("input"); en.type = "checkbox"; en.checked = !!h.enforce; en.addEventListener("change", () => { h.enforce = en.checked; });
      const el2 = el("label", null, "ws-chk"); el2.append(en, el("span", __("mimo dobu nepustit (jinak jen upozornit)")));
      hrow.append(chips, fld(__("od"), tf), fld(__("do"), tt), el2);
    }
    b.appendChild(hrow);
  } else b.appendChild(el("p", __("Nový klíč se stejnými sítěmi, platností a limitem. Starý klíč platí, dokud se klient nepřipojí novým (nejdéle 7 dní), pak se sám zruší."), "muted small"));
  if (vpnc.mode === "here") b.appendChild(el("p", __("Soukromý klíč a předsdílený klíč vzniknou v tomto prohlížeči. Controller ani brána soukromý klíč nikdy neuvidí – konfiguraci proto ukážu jen teď, jednou."), "ws-note"));
  if (vpnc.mode === "link") b.appendChild(el("p", __("Vznikne odkaz na 24 hodin a jedno otevření a ověřovací kód. Odkaz pošli zaměstnanci, kód mu řekni jinou cestou. Klíč vznikne v jeho prohlížeči."), "ws-note"));
  if (vpnc.mode === "mail") b.appendChild(el("p", __("Odkaz odejde e-mailem, ověřovací kód v něm není – ukážu ti ho a řekneš ho jinou cestou (telefonem). Kdo e-mail zachytí, sám se nepřipojí."), "ws-note"));
  const go = actBtn(vpnc.mode === "edit" ? __("Uložit") : vpnc.mode === "link" ? __("Vytvořit odkaz") : vpnc.mode === "mail" ? __("Poslat odkaz") : __("Vytvořit klíč a QR"), vpncGo, "");
  go.id = "vpnc-go"; b.appendChild(go);
}
function vpncExtras() {
  const o = { expires: vpnc.expires || null, limit_mbps: vpnc.limit ? Number(vpnc.limit) : null, hours: vpnc.hours };
  return o;
}
function vpncMail() {
  return { email: vpnc.email.trim() || null, rotate_days: vpnc.rotate ? Number(vpnc.rotate) : null };
}
async function vpncGo() {
  if (vpnc.mode === "edit") { await vpnPatch(vpnc.edit, { ...vpncExtras(), ...vpncMail() }, __("Uloženo")); vpncClose(); return; }
  if (vpnc.mode === "mail" && !vpnc.email.trim()) { msg(__("Vyplň e-mail klienta"), true); return; }
  if (!vpnc.replaces && !vpnc.person.trim()) { msg(__("Vyplň jméno"), true); return; }
  $("vpnc-go").disabled = true;
  if (vpnc.mode === "link" || vpnc.mode === "mail") {
    try {
      const body = { ...(vpnc.replaces ? { replaces: vpnc.replaces.id } : { server_id: vpnc.server_id, person: vpnc.person, device: vpnc.device, ...vpncExtras() }),
        ...vpncMail(), mail: vpnc.mode === "mail" };
      const r = await api("POST", `/tenants/${tenantId}/sites/${siteId()}/vpn/invites`, body);
      vpncShowLinks([r]); loadSetVpn();
    } catch (e) { msg(e.message, true); $("vpnc-go").disabled = false; }
    return;
  }
  await vpncCreate();
}
async function vpncCreate() {
  if (!window.wgkit) { msg(__("Chybí knihovna pro klíče (wgkit.js)"), true); return; }
  const keys = window.wgkit.keypair();
  let r;
  const body = { server_id: vpnc.replaces ? vpnc.replaces.server_id : vpnc.server_id, person: vpnc.person, device: vpnc.device,
    public_key: keys.publicKey, psk: keys.psk, ...vpncMail() };
  if (vpnc.replaces) Object.assign(body, { replaces: vpnc.replaces.id, expires: vpnc.expires || null, limit_mbps: vpnc.limit || null, hours: vpnc.hours });
  else Object.assign(body, vpncExtras());
  try { r = await api("POST", `/tenants/${tenantId}/sites/${siteId()}/vpn/clients`, body); }
  catch (e) { msg(e.message, true); $("vpnc-go").disabled = false; return; }
  const s = vpnSt.servers.find((x) => x.id === body.server_id);
  const conf = ["[Interface]", `PrivateKey = ${keys.privateKey}`, `Address = ${r.address}/32`, `DNS = ${r.dns}`, `MTU = ${r.mtu}`, "",
    "[Peer]", `PublicKey = ${s.public_key}`, `PresharedKey = ${keys.psk}`, `AllowedIPs = ${r.allowed.join(", ")}`,
    `Endpoint = ${r.endpoint}`, "PersistentKeepalive = 25", ""].join("\n");
  const b = $("vpnc-body"); b.textContent = "";
  const wrap = el("div", null, "vpnc-done"), side = el("div", null, "vpnc-side");
  const cv = el("canvas", null, "vpnc-qr");
  try {
    const m = window.wgkit.qrMatrix(conf), n = m.length, sc = 6, q = 4;
    cv.width = cv.height = (n + 2 * q) * sc;
    const g = cv.getContext && cv.getContext("2d");
    if (g) { g.fillStyle = "#fff"; g.fillRect(0, 0, cv.width, cv.height); g.fillStyle = "#000"; m.forEach((row, y) => row.forEach((on, x) => { if (on) g.fillRect((x + q) * sc, (y + q) * sc, sc, sc); })); }
  } catch (e) { side.appendChild(el("p", e.message, "dz-bad")); }
  const name = `${(r.slug || "vpn").slice(0, 30)}.conf`;
  const dl = actBtn(__("Stáhnout .conf"), () => {
    const a = el("a"); a.href = URL.createObjectURL(new Blob([conf], { type: "text/plain" })); a.download = name; a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }, "");
  side.append(el("b", __("Naskenuj v aplikaci WireGuard")), dl, actBtn(__("Kopírovat text"), () => copyText(conf, __("Konfigurace")), "secondary"),
    el("p", __`Adresa ${r.address} · seznam adres wg-…-${r.slug}`, "muted small"),
    el("p", r.approve_error ? __`Plán #${r.plan_id} čeká na schválení: ${r.approve_error}` : __("Klient se právě přidává na bránu (pojistka 5 minut)."), "muted small"),
    el("p", __("Po zavření okna už konfiguraci nikdo neukáže. Ztracená = nový klient a starý zrušit."), "ws-note"));
  wrap.append(cv, side); b.appendChild(wrap);
  loadPlans(); loadSetVpn();
}

// extras D–G to scenario A/B/C (mockup 43)
const WS_ADD = {
  D: [__("Úsporná záloha"), __("Na záložní linku jen vybrané sítě, volitelně omezená rychlost.")],
  E: [__("Příchozí jinou linkou"), __("Server zvenku přes adresu vybrané linky, odpovědi stejnou linkou.")],
  F: [__("Služby podle linky"), __("Podle cíle (adresy, domény) vybranou linkou – banka, M365, VPN.")],
  G: [__("VPN přes obě linky"), __("Dva tunely WireGuard do centrály, každý svou linkou; trasy přecházejí.")] };
function wsAddOn(c, k) {
  return k === "D" ? !!c.saver : k === "E" ? !!(c.inbound && c.inbound.length) : k === "F" ? !!(c.services && c.services.length) : !!c.vpn;
}
function wsAddons(blk, st, c) {
  c.inbound = c.inbound || []; c.services = c.services || [];
  const act = c.links.filter((l) => l.role !== "off"), linkOpts = act.map((l) => [l.iface, l.iface + (l.name ? " · " + l.name : "")]);
  const backups = act.filter((l) => l.role === "backup");
  blk.appendChild(el("h4", __("Doplňky ke scénáři"), "wc-h"));
  const pick = el("div", null, "ws-pick ws-add");
  for (const k of ["D", "E", "F", "G"]) {
    const on = wsAddOn(c, k), b = el("button", null, "ws-sc" + (on ? " on" : "")); b.type = "button";
    b.append(el("b", `${k} · ${WS_ADD[k][0]}`), el("span", WS_ADD[k][1]));
    const why = k === "D" && !backups.length ? __("nejdřív dej jedné lince roli záloha")
      : k === "G" && (st.detect.tunnels || []).length < 2 ? (st.detect.wg_known ? __("na bráně musí být aspoň dva tunely WireGuard") : __("tunely zatím nejsou v inventuře – počkej na úplné načtení brány")) : "";
    if (why && !on) { b.disabled = true; b.appendChild(el("span", why, "muted")); }
    b.addEventListener("click", () => {
      if (k === "D") c.saver = on ? null : { iface: backups[0].iface, nets: [], limit: 0 };
      if (k === "E") c.inbound = on ? [] : [{ name: "", iface: (act[1] || act[0]).iface, proto: "tcp", ports: "443", to_ip: "" }];
      if (k === "F") c.services = on ? [] : [{ name: "", iface: act[0].iface, dst: "", fallback: true }];
      if (k === "G") {
        const t = st.detect.tunnels;
        c.vpn = on ? null : { tunnels: t.slice(0, 2).map((x, i) => ({ iface: x.iface, link: (act[i] || act[0]).iface, probe: "" })), nets: [] };
      }
      renderWanScen();
    });
    pick.appendChild(b);
  }
  blk.appendChild(pick);
  if (c.saver) {
    const sv = c.saver, box = el("div", null, "ws-add-box");
    box.appendChild(el("b", __("D · Úsporná záloha")));
    const row = el("div", null, "ws-row");
    const f1 = el("label", null, "ws-fld"); f1.append(el("span", __("Záložní linka"), "muted"), wsSelect(backups.map((l) => [l.iface, l.iface + (l.name ? " · " + l.name : "")]), sv.iface, (v) => { sv.iface = v; }));
    const f2 = el("label", null, "ws-fld"); f2.append(el("span", __("Omezit rychlost (Mb/s, 0 = ne)"), "muted"), wsInput(sv.limit || 0, (v) => { sv.limit = v; }, "ws-in ws-num", "number"));
    row.append(f1, f2); box.appendChild(row);
    box.appendChild(el("p", __("Sítě, které na zálohu smí (ostatní jsou při výpadku bez internetu):"), "muted small"));
    const chips = el("div", null, "pw-chips");
    for (const n of st.detect.local) {
      const on = sv.nets.includes(n), b = el("button", n, "pw-chip" + (on ? " on" : "")); b.type = "button";
      b.addEventListener("click", () => { sv.nets = on ? sv.nets.filter((x) => x !== n) : [...sv.nets, n]; renderWanScen(); }); chips.appendChild(b);
    }
    box.appendChild(chips);
    box.appendChild(el("p", __("Správa brány a tunel ke controlleru jdou přes zálohu vždy (provoz brány se neomezuje). Měsíční limit dat zatím není."), "muted small"));
    blk.appendChild(box);
  }
  if (c.inbound.length) {
    const box = el("div", null, "ws-add-box");
    box.appendChild(el("b", __("E · Příchozí jinou linkou")));
    box.appendChild(wsTable([__("Název"), __("Přichází přes"), __("Protokol"), __("Porty"), __("Na server"), ""], c.inbound.map((r, i) => [
      wsInput(r.name, (v) => { r.name = v; }), wsSelect(linkOpts, r.iface, (v) => { r.iface = v; }),
      wsSelect([["tcp", "TCP"], ["udp", "UDP"]], r.proto, (v) => { r.proto = v; }),
      wsInput(Array.isArray(r.ports) ? r.ports.join(",") : r.ports, (v) => { r.ports = v; }), wsInput(r.to_ip, (v) => { r.to_ip = v; }),
      actBtn("×", () => { c.inbound.splice(i, 1); renderWanScen(); }, "small secondary")])));
    box.appendChild(actBtn(__("+ Přidat přesměrování"), () => { c.inbound.push({ name: "", iface: act[0].iface, proto: "tcp", ports: "", to_ip: "" }); renderWanScen(); }, "small secondary"));
    box.appendChild(el("p", __("Odpovědi jdou vždy linkou, kterou spojení přišlo. Na lince za CGNAT nebo za routerem poskytovatele přesměrování nepůjde – náhled upozorní."), "muted small"));
    blk.appendChild(box);
  }
  if (c.services.length) {
    const box = el("div", null, "ws-add-box");
    box.appendChild(el("b", __("F · Služby podle linky")));
    box.appendChild(wsTable([__("Služba"), __("Linka"), __("Cíle (adresy, podsítě, domény)"), __("Když linka spadne"), ""], c.services.map((r, i) => [
      wsInput(r.name, (v) => { r.name = v; }), wsSelect(linkOpts, r.iface, (v) => { r.iface = v; }),
      wsInput(Array.isArray(r.dst) ? r.dst.join(", ") : r.dst, (v) => { r.dst = v; }, "ws-in ws-wide"),
      wsSelect([["1", __("jinou linkou")], ["0", __("počkat")]], r.fallback === false ? "0" : "1", (v) => { r.fallback = v === "1"; }),
      actBtn("×", () => { c.services.splice(i, 1); renderWanScen(); }, "small secondary")])));
    box.appendChild(actBtn(__("+ Přidat službu"), () => { c.services.push({ name: "", iface: act[0].iface, dst: "", fallback: true }); renderWanScen(); }, "small secondary"));
    box.appendChild(el("p", __("Rozhoduje cíl, ne síť. Domény překládá brána na adresy – u služeb s mnoha adresami (CDN) to není úplně přesné; spolehlivější jsou sítě (C)."), "muted small"));
    blk.appendChild(box);
  }
  if (c.vpn) {
    const v = c.vpn, box = el("div", null, "ws-add-box"), tun = st.detect.tunnels || [];
    box.appendChild(el("b", __("G · VPN přes obě linky")));
    box.appendChild(wsTable([__("Tunel (WireGuard)"), __("Adresa tunelu"), __("Jde linkou"), __("Sonda – druhý konec tunelu"), __("Pořadí")], v.tunnels.map((t, i) => {
      const info = tun.find((x) => x.iface === t.iface) || {};
      return [wsSelect(tun.map((x) => [x.iface, x.iface]), t.iface, (x) => { t.iface = x; renderWanScen(); }), (info.addresses || []).join(", ") || "–",
        wsSelect(linkOpts, t.link, (x) => { t.link = x; }), wsInput(t.probe, (x) => { t.probe = x; }), i === 0 ? __("hlavní") : __("záloha")];
    })));
    const f = el("label", null, "ws-fld"); f.append(el("span", __("Sítě centrály (oddělené čárkou)"), "muted"),
      wsInput(v.nets.join(", "), (x) => { v.nets = x.split(",").map((y) => y.trim()).filter(Boolean); }, "ws-in ws-wide"));
    box.appendChild(f);
    box.appendChild(el("p", __("Tunely běží stále po obou linkách; trasa do centrály jde prvním, při výpadku sondy přejde na druhý. Centrálu zatím nastavuješ ručně – controller nastaví jen pobočku."), "muted small"));
    blk.appendChild(box);
  }
}
async function wsPreview() {
  let r;
  try { r = await api("POST", `/tenants/${tenantId}/sites/${ws.site}/wan/scenario`, { config: wsOut(), preview: true }); }
  catch (e) { msg(e.message, true); return; }
  const b = $("ws-dlg-body"); b.textContent = "";
  b.appendChild(wsTable([__("Co"), __("Nově")], r.changes.map((x) => [x.field, x.after])));
  for (const w of r.warnings) b.appendChild(el("p", "⚠ " + w, "ws-note"));
  const det = el("details"), sm = el("summary", __("Skript pro bránu")); det.appendChild(sm);
  det.appendChild(el("pre", r.script, "ws-pre")); b.appendChild(det);
  const det2 = el("details"); det2.appendChild(el("summary", __("Návrat (spustí se sám, když se brána neozve)"))); det2.appendChild(el("pre", r.revert, "ws-pre")); b.appendChild(det2);
  if (ws.st.gateway && ws.st.gateway.managed === false) {
    // a monitored gateway is not changed by the controller: the script to paste in WinBox
    b.appendChild(el("p", __("Brána je sledovaná – controller ji nemění. Skript výše vlož v terminálu WinBoxu, nebo bránu převezmi do řízení (čistá konfigurace)."), "ws-note"));
    b.appendChild(actBtn(__("Kopírovat skript"), () => copyText(r.script, __("Skript pro bránu")), "secondary"));
    $("ws-dlg").hidden = false;
    return;
  }
  const go = actBtn(__("Použít na bráně"), async () => {
    $("ws-dlg").hidden = true;
    try {
      const p = await api("POST", `/tenants/${tenantId}/sites/${ws.site}/wan/scenario`, { config: wsOut() });
      try { await api("POST", `/tenants/${tenantId}/plans/${p.plan_id}/approve`); msg(__("Scénář linek posílám na bránu")); watchDevice(ws.st.gateway.id, ws.st.gateway.name); }
      catch (e) { msg(__`Plán #${p.plan_id} vytvořen, čeká na schválení: ${e.message}`); }
      loadPlans(); loadWanScen(ws.box, ws.site);
    } catch (e) { msg(e.message, true); }
  }, "");
  b.appendChild(go);
  $("ws-dlg").hidden = false;
}
async function wsPlanAction(body, okText) {
  try {
    const p = await api("POST", `/tenants/${tenantId}/sites/${ws.site}/wan/scenario`, body);
    try { await api("POST", `/tenants/${tenantId}/plans/${p.plan_id}/approve`); msg(okText); watchDevice(ws.st.gateway.id, ws.st.gateway.name); }
    catch (e) { msg(__`Plán #${p.plan_id} vytvořen, čeká na schválení: ${e.message}`); }
    loadPlans(); loadWanScen(ws.box, ws.site);
  } catch (e) { msg(e.message, true); }
}
async function wsTest(tag, iface) {
  if (!(await ask(__`Vyzkoušet přepnutí: brána vypne linku ${tag} (${iface || "?"}) jako při výpadku. Spojení přes ni se přeruší, provoz přejde na další linku. Sondy dál měří a linka se po době návratu zapne sama.`, __("Vyzkoušet")))) return;
  wsPlanAction({ action: "test", tag }, __`Zkouška přepnutí ${tag} – posílám na bránu`);
}
async function wsRemove() {
  if (!(await ask(__("Odebrat scénář linek? Brána vrátí původní nastavení linek (výchozí trasy, DHCP/PPPoE klienti, DNS) a smaže vše s komentářem mtc-wan."), __("Odebrat")))) return;
  wsPlanAction({ action: "remove" }, __("Odebírám scénář linek"));
}

// Settings → Internet: how the gateway selects a link (wanconf.py) – read-only from the inventory
const WC_KIND = { dhcp: __("DHCP"), pppoe: "PPPoE", static: __("pevná adresa"), lte: "LTE", tunnel: __("tunel") };
const WC_SECTION = { routing_rules: __("pravidlo směrování"), fw_mangle: "mangle", fw_filter: __("filtr"), fw_nat: "NAT" };
function wcWatch(w) {
  if (w.watch === "recursive") return __`vzdálený cíl ${w.watch_target} (rekurzivní trasa)`;
  if (w.watch === "netwatch") return __`sonda Netwatch na ${w.watch_target}`;
  if (w.watch === "gateway") return __`jen brána poskytovatele ${w.watch_target || ""}`.trim();
  if (w.watch === "link") return __("jen stav linky");
  return "–";
}
function wcRole(w, a) {
  if (!w.up) return soName(false, __("mimo provoz"));
  if (w.role === "active") return soName(true, a.mode === "balance" ? __("aktivní (dělí se)") : __("aktivní"));
  if (w.role === "backup") return soName(true, a.mode === "balance" ? __("aktivní (dělí se)") : __("záloha"));
  return soName(true, __("jen pro vybraný provoz"));
}
function wcPath(path, active) {
  if (!path.length) return __("žádná výchozí trasa");
  return path.map((x) => x.wan + (x.wan === active && path.length > 1 ? " ●" : "")).join(" → ");
}
function renderWanConf(box, w) {
  const a = w.analysis, g = w.gateway;
  if (!g) return;
  if (!a) { box.appendChild(el("p", __`Brána ${g.name} zatím nemá trasy v inventuře – zkus to za pár minut.`, "muted wl-note")); return; }
  const s = el("section", null, "so-block wc"), h = el("div", null, "so-h");
  h.append(navIcon("globe"), el("b", __("Jak brána vybírá linku"))); s.appendChild(h);
  const order = a.order.join(" → ");
  const mode = { none: __("Brána nemá výchozí trasu do internetu."), single: __`Jedna linka: ${a.order[0]}. Záloha není nastavená.`,
    failover: __`Záloha podle pořadí: ${order}. Teď jde provoz přes ${a.active || "–"}.`,
    balance: a.pcc.length ? __`Provoz se dělí mezi linky ${a.order.join(", ")} podle pravidel PCC v mangle.` : __`Provoz se dělí mezi linky ${a.order.join(", ")} (stejná vzdálenost tras).` }[a.mode];
  s.appendChild(el("p", mode, "wc-mode"));
  const find = el("div", null, "fwc-find");
  if (!a.findings.length) find.appendChild(el("p", "✓ " + __("V nastavení linek a směrování kontrola nenašla nic k řešení."), "dz-ok"));
  for (const f of a.findings) {
    const c = el("div", null, "fwc-f " + f.severity); c.appendChild(el("p", f.text));
    if (f.section) {
      const refs = el("div", null, "fwc-refs"), label = `${WC_SECTION[f.section] || f.section} ${f.index}`;
      if (f.section === "fw_filter") { const b = el("button", label, "ux-link"); b.type = "button"; b.addEventListener("click", () => fwcJump(f.index)); refs.appendChild(b); }
      else refs.appendChild(el("span", label, "muted"));
      c.appendChild(refs);
    }
    find.appendChild(c);
  }
  s.appendChild(find);
  const t = (cols, rows) => {
    const tb = el("table", null, "so-t"), hr = el("tr");
    for (const c of cols) hr.appendChild(el("th", c));
    const th = el("thead"); th.appendChild(hr); tb.appendChild(th);
    const body = el("tbody");
    for (const r of rows) { const x = el("tr"); for (const c of r) { const td = el("td"); if (c && typeof c === "object") td.appendChild(c); else td.textContent = c == null || c === "" ? "–" : String(c); x.appendChild(td); } body.appendChild(x); }
    tb.appendChild(body); return tb;
  };
  s.appendChild(el("h4", __("Linky"), "wc-h"));
  s.appendChild(t([__("Linka"), __("Druh"), __("Stav"), __("Vzdálenost"), __("Hlídání"), __("Překlad adres")],
    a.wans.map((x) => [x.name + (x.port && x.port !== x.name ? ` (${x.port})` : ""), WC_KIND[x.kind] || x.kind, wcRole(x, a), x.distance == null ? "–" : String(x.distance), wcWatch(x),
      el("span", x.nat.length ? __("maškaráda") : x.kind === "tunnel" ? "–" : __("chybí"), x.nat.length ? "dz-ok" : x.kind === "tunnel" ? "muted" : "dz-bad")])));
  s.appendChild(el("h4", __("Kdo jde kudy"), "wc-h"));
  const rows = a.policies.map((p) => [el("code", p.who), `${WC_SECTION[p.kind === "rule" ? "routing_rules" : "fw_mangle"]} ${p.index}`, p.table || "–",
    p.table === "main" ? __("jako ostatní provoz") : wcPath(p.path, a.active),
    p.action === "drop" || p.action === "unreachable" ? __("zahodit") : p.table === "main" ? "–" : p.fallback ? __("hlavní tabulka") : p.path.length > 1 ? __("záloha v tabulce") : __("bez internetu")]);
  rows.push([__("ostatní provoz"), __("hlavní tabulka"), "main", wcPath(a.order.map((x) => ({ wan: x })), a.active), a.order.length > 1 ? __("další linka v pořadí") : __("bez internetu")]);
  s.appendChild(t([__("Provoz"), __("Podle"), __("Tabulka"), __("Kudy"), __("Když linka vypadne")], rows));
  if (a.probes.length) {
    s.appendChild(el("h4", __("Sondy Netwatch"), "wc-h"));
    const ACT = { route: __("přepne trasy"), interface: __("vypne/zapne rozhraní"), firewall: __("změní firewall"), script: __("spustí skript") };
    s.appendChild(t([__("Sonda"), __("Typ"), __("Stav"), __("Měří linku"), __("Při změně")], a.probes.map((p) => [
      p.name === p.host ? p.host : `${p.name} (${p.host})`, p.type, p.disabled ? __("vypnutá") : soName(p.status === "up", { up: __("funguje"), down: __("nefunguje"), unknown: __("neznámý") }[p.status] || p.status || "?"),
      p.wan ? p.wan : p.internal ? __("žádnou (vnitřní cíl)") : el("span", __("tu, která je aktivní"), p.acts.length ? "dz-warn" : "muted"),
      p.acts.length ? p.acts.map((x) => ACT[x] || x).join(", ") : Object.keys(p.scripts).length ? __("jen zapíše nebo oznámí") : "–"])));
  }
  const note = a.partial.length ? __("Směrování, značky a sondy brána ještě neposlala – načtou se při příští plné inventuře (nejdéle do hodiny).")
    : g.config_at ? __`Nastavení směrování se čte jednou za hodinu (poslední čtení: ${fmtTime(g.config_at)}). Jen přehled – záložní linka a směrování sítí se odsud zatím nastavit nedají.` : __("Jen přehled – záložní linka a směrování sítí se odsud zatím nastavit nedají.");
  s.appendChild(el("p", note, "muted small wc-note"));
  box.appendChild(s);
}

// Settings → Firewall: zones, matrix and rules of the site gateway (mockup 11). Read-only – no editing yet.
const setfw = { fw: null, gw: null, zp: null, sel: null, state: "all", mark: null };
const FW_STATES = [["all", __("Vše")], ["on", __("Zapnutá")], ["off", __("Vypnutá")]];
const fwStateOk = (r) => setfw.state === "all" || (setfw.state === "off") === !!r.disabled;
const fwZones = (z) => (z == null ? __("kdekoli") : z.length ? z.join(", ") : "–");
// rule row: a disabled one is shaded and has a tag
function fwRow(r, cols) {
  const row = cols(r);
  if (r.disabled) { row.cls = "fw-off"; const s = el("span"); s.append(document.createTextNode(String(r.index) + " "), el("i", __("vypnuté"), "fw-offtag")); row[0] = s; }
  if (setfw.mark === r.index && r.kind !== undefined) row.cls = (row.cls ? row.cls + " " : "") + "fw-mark";   // the rule the check pointed to
  return row;
}
// --- Devices → Preparation (prep.py): configuration wizard for a unit not yet under management ---------------
const pw = { site: null, ctx: null, plans: [], cur: null, step: 0, sel: new Set(), last: null, drag: false, review: null };
const PW_STEPS = [[__("Zařízení"), __("jméno, model, sériové číslo")], [__("Porty"), __("VLAN, trunk, STP, PoE")], [__("Správa"), __("VLAN správy, IP, DNS")], [__("Kontrola a skript"), __("stáhnout nebo vložit do terminálu")]];
const PW_COLORS = ["#2f7bf6", "#7a52d6", "#d98a00", "#2fa866", "#d6457a", "#0f9db5", "#8a6d3b", "#5b6577"];
const PW_STATUS = { draft: __("rozpracováno"), ready: __("připraveno"), deployed: __("nasazeno") };
async function loadPrep() {
  if (!tenantId || !siteId()) return;
  const site = siteId();
  if (pw.site !== site) { pw.site = site; pw.cur = null; pw.ctx = null; }
  let d;
  try { d = await api("GET", `/tenants/${tenantId}/sites/${site}/prep`); } catch (e) { msg(e.message, true); return; }
  if (site !== siteId()) return;
  pw.ctx = d.context; pw.plans = d.plans;
  if (pw.cur) pwRender(); else pwList();
}
function pwNets() { return [...pw.ctx.networks.map((n) => ({ vid: n.vid, name: n.name })), ...((pw.cur && pw.cur.extra_vlans) || [])].sort((a, b) => a.vid - b.vid); }
function pwColor(vid) { const i = pwNets().findIndex((n) => n.vid === vid); return i < 0 ? "#9aa3b2" : PW_COLORS[i % PW_COLORS.length]; }
function pwVlanName(vid) { const n = pwNets().find((x) => x.vid === vid); return n ? `${n.name} (${vid})` : `VLAN ${vid}`; }
const PW_STAGE = { draft: __("rozpracováno – něco brání vygenerování"), ready: __("připraveno – skript zatím nikdo nestáhl"), fetched: __("skript stažen – čeká se, až se zařízení ohlásí"),
  checked_in: __("zařízení se ohlásilo – čeká na schválení"), adopted: __("ve správě") };
const PW_STAGES = ["ready", "fetched", "checked_in", "adopted"];
function pwRange(ports) {
  // "ether1–ether10, ether23" → "1–10, 23"; SFP ports as S1–S4
  const short = (p) => (/^ether\d+$/.test(p) ? p.slice(5) : /^sfp-sfpplus\d+$/.test(p) ? "S" + p.slice(11) : p);
  const idx = ports.map((p) => pw.cur.port_names.indexOf(p)).sort((a, b) => a - b), out = [];
  for (let i = 0; i < idx.length; i++) {
    let j = i; while (j + 1 < idx.length && idx[j + 1] === idx[j] + 1 && /^ether/.test(pw.cur.port_names[idx[j + 1]]) === /^ether/.test(pw.cur.port_names[idx[i]])) j++;
    out.push(j > i ? `${short(pw.cur.port_names[idx[i]])}–${short(pw.cur.port_names[idx[j]])}` : short(pw.cur.port_names[idx[i]])); i = j;
  }
  return out.join(", ");
}
function addPending(box) {
  const pend = siteDevices().filter((d) => d.state === "pending");
  if (!pend.length) return;
  const sec = el("section", null, "so-block add-card add-pending");
  sec.appendChild(el("h3", __`Čeká na schválení (${pend.length})`));
  const t = el("table", null, "so-t"), hr = el("tr");
  for (const c of [__("Zařízení"), __("Sériové číslo"), "RouterOS", __("Ohlásilo se"), ""]) hr.appendChild(el("th", c));
  t.appendChild(hr);
  for (const d of pend) {
    const tr = el("tr"), act = el("td", null, "pw-acts");
    if (canOperate()) { act.appendChild(actBtn(__("Adoptovat…"), () => openAdopt(d), "small")); act.appendChild(forgetButton(d)); }
    tr.append(el("td", d.identity && d.identity !== "MikroTik" ? `${d.identity} · ${d.model || ""}` : d.model || "–"), el("td", d.serial, "mono"),
      el("td", d.ros_version || "–"), el("td", d.last_checkin_at ? fmtTime(d.last_checkin_at) : "–", "muted"), act);
    t.appendChild(tr);
  }
  sec.append(t, el("p", __("Zařízení se ohlásilo s klíčem lokality. Adopcí mu dáš jméno, lokalitu a roli; Zahodit ho z controlleru odebere."), "muted small"));
  box.appendChild(sec);
}
function addWays(box) {
  const sec = el("section", null, "so-block add-card");
  sec.appendChild(el("h3", __("Přidat zařízení")));
  const row = el("div", null, "add-ways");
  const way = (icon, title, text, acts) => {
    const w = el("div", null, "add-way");
    w.append(el("span", icon, "add-ico"), el("b", title), el("span", text, "muted small"));
    const a = el("div", null, "add-acts"); for (const [lab, fn, cls] of acts) a.appendChild(actBtn(lab, fn, cls || "small")); w.appendChild(a);
    row.appendChild(w);
  };
  const can = canManage(), op = canOperate();
  way("📦", __("Nový kus z krabice"), __("Před montáží: porty a VLAN, výchozí konfigurace podle role (Netinstall nebo příkaz) a hesla ze štítků."),
    [can && [__("Připravit porty a VLAN…"), () => pwNew(null)], [__("Výchozí konfigurace a štítky ↓"), () => { const d = $("deploy-wrap"); d.open = true; if (d.scrollIntoView) d.scrollIntoView({ behavior: "smooth" }); }, "small secondary"]].filter(Boolean));
  way("🔌", __("Běžící MikroTik"), __("Jeden příkaz do terminálu (Winbox, SSH, konzole). Příkaz konfiguraci nemění – zařízení se ohlásí a počká na schválení, kde zvolíš roli."),
    op ? [[__("Příkaz pro terminál…"), openAdd]] : []);
  way("👁", __("Cizí zařízení"), __("Ubiquiti airOS nebo SNMP – jen pro čtení, s potvrzeným certifikátem."),
    op ? [[__("Přidat cizí…"), () => extAddFound("")]] : []);
  sec.appendChild(row); box.appendChild(sec);
}
function pwList() {
  const box = $("prep-body"), side = $("prep-side"); box.textContent = ""; side.textContent = ""; box.className = "ux-main pw";
  addPending(box); addWays(box);
  box.appendChild(el("h3", __("Připravená zařízení"), "add-h"));
  // left: how adding proceeds (the same for all three ways)
  side.appendChild(el("div", __("Jak to probíhá"), "pw-name"));
  const ol = el("ol", null, "add-steps");
  for (const [t, d] of [[__("Kam a jako co"), __("lokalita, role, skupina; porty a VLAN u nového kusu")], [__("Jak ho nahraješ"), __("Netinstall, příkaz do terminálu nebo soubor")],
    [__("Zapojit a schválit"), __("ohlásí se sám a objeví se nahoře v Čeká na schválení")], [__("Hotovo"), __("podle role při schválení: jen sledované, nebo ho controller převezme do řízení")]]) {
    const li = el("li"); li.append(el("b", t), el("span", d, "muted small")); ol.appendChild(li);
  }
  side.appendChild(ol);
  // below the list: adding a running device (adoption), preparation before mounting and passwords from labels – one place for "add"
  // found in the network before the long (collapsed) guide to the default configuration; the card fills in when the topology arrives
  const extra = () => { const f = el("div"); box.append(f, $("deploy-wrap")); addFoundCard(f); };
  if (!pw.plans.length) { box.appendChild(el("p", __("Zatím nic připraveného."), "muted wl-note")); extra(); return; }
  const t = el("table", null, "so-t pw-table"), hr = el("tr");
  for (const c of [__("Jméno"), __("Model"), __("Sériové číslo"), __("Kde to je"), ""]) hr.appendChild(el("th", c));
  t.appendChild(hr);
  for (const p of pw.plans) {
    const tr = el("tr"), acts = el("td", null, "pw-acts"), cmp = el("tr", null, "pw-cmp"), cmpTd = el("td");
    cmpTd.colSpan = 5; cmp.appendChild(cmpTd); cmp.hidden = true;   // the comparison with the design is printed here
    // deployment phases: four dots (prepared → downloaded → reported → under management) + in words where it is now
    const stage = p.stage || (p.status === "deployed" ? "adopted" : p.status), std = el("td", null, "pw-stage"), dots = el("span", null, "pw-dots"), at = PW_STAGES.indexOf(stage);
    for (let i = 0; i < PW_STAGES.length; i++) dots.appendChild(el("i", "", i <= at ? "on" : ""));
    std.append(dots, el("span", PW_STAGE[stage] || PW_STATUS[p.status] || p.status, stage === "draft" ? "pw-st draft" : ""));
    tr.append(el("td", p.name), el("td", p.model), el("td", p.serial || "–"), std);
    if (p.device_id) {
      acts.appendChild(actBtn(__("Zařízení"), () => openDetail(p.device_id), "small secondary"));
      acts.appendChild(actBtn(__("Porovnat s návrhem"), () => pwCompare(p, cmp), "small"));
    }
    if (p.status !== "draft") acts.appendChild(actBtn(__("Štítek"), () => pwPrint(p), "small secondary"));
    if (canManage()) {
      if (p.status !== "deployed") acts.appendChild(actBtn(__("Upravit"), () => pwEdit(p), "small"));
      acts.appendChild(actBtn(__("Kopie"), () => pwNew(p), "small secondary"));
      acts.appendChild(actBtn(__("Smazat"), async () => { if (!(await ask(__`Smazat připravené zařízení ${p.name}?`, __("Smazat")))) return; try { await api("DELETE", `/tenants/${tenantId}/sites/${siteId()}/prep/${p.id}`); loadPrep(); } catch (e) { msg(e.message, true); } }, "small secondary"));
    }
    tr.appendChild(acts); t.append(tr, cmp);
  }
  box.appendChild(t); extra();
}
// design × reality: a row below the design with differences (or with a confirmation that it matches)
async function pwCompare(p, row) {
  let r;
  try { r = await api("GET", `/tenants/${tenantId}/sites/${siteId()}/prep/${p.id}/compare`); } catch (e) { msg(e.message, true); return; }
  const keep = pw.cur; pw.cur = pwFrom(p);
  const td = row.children[0]; td.textContent = ""; row.hidden = false;
  const vl = (a) => (a && a.length ? a.join(", ") : __("žádné"));
  const say = (d) => d.what === "identity" ? __`Jméno zařízení: v návrhu ${d.want}, na zařízení ${d.have}`
    : d.what === "disabled" ? (d.want ? __("má být vypnutý, je zapnutý") : __("má být zapnutý, je vypnutý"))
    : d.what === "bridge" ? __("není v bridgi")
    : d.what === "bond" ? __`LACP bond: v návrhu porty ${vl(d.want)}, na zařízení ${vl(d.have)}`
    : d.what === "pvid" ? __`VLAN bez tagu: v návrhu ${d.want}, na zařízení ${d.have == null ? "?" : d.have}`
    : __`tagované VLAN: v návrhu ${vl(d.want)}, na zařízení ${vl(d.have)}`;
  if (!r.known) td.appendChild(el("p", __("Zatím není s čím porovnat – controller ještě nemá inventuru zařízení. Zkus to po schválení a první inventuře."), "muted"));
  else if (!r.diffs.length) td.appendChild(el("p", "✓ " + __`Zařízení odpovídá návrhu (zkontrolováno ${r.checked} portů: vypnutí, VLAN bez tagu, tagované VLAN).`, "pw-cmp-ok"));
  else {
    td.appendChild(el("p", __`Na zařízení je ${r.diffs.length} věcí jinak než v návrhu:`, "pw-cmp-bad"));
    const ul = el("ul");
    for (const d of r.diffs) { const li = el("li"); if (d.port) li.appendChild(el("b", (pw.cur.port_names.includes(d.port) ? pwRange([d.port]) : d.port) + " – ")); li.appendChild(document.createTextNode(say(d))); ul.appendChild(li); }
    td.append(ul, el("p", __("Controller nic nevrací ani nepřepisuje – jen ukazuje rozdíl. Návrh je záznam toho, co bylo připraveno; pozdější změny přes controller jsou v pořádku."), "muted small"));
  }
  pw.cur = keep;
}
// label to print: what is on which port – for mounting and for the rack
function pwPrint(p) {
  const keep = pw.cur, c = pwFrom(p), box = $("print-area"); pw.cur = c; box.textContent = "";
  box.append(el("h1", c.name), el("p", [c.model, c.serial, new Date().toLocaleDateString(LOCALE)].filter(Boolean).join(" · ")));
  const groups = new Map();
  for (const port of c.port_names) { const x = c.ports[port], bd = pwBondOf(port); const k = x ? JSON.stringify([x.mode, x.vlan, x.tagged, x.comment || "", bd ? c.bonds.indexOf(bd) : -1]) : "unset"; if (!groups.has(k)) groups.set(k, []); groups.get(k).push(port); }
  const t = el("table"), hr = el("tr"); for (const h of [__("Porty"), __("Nastavení"), __("Popis")]) hr.appendChild(el("th", h)); t.appendChild(hr);
  for (const [k, ports] of groups) {
    const x = k === "unset" ? null : c.ports[ports[0]], tr = el("tr");
    tr.append(el("td", pwRange(ports)), el("td", (pwBondOf(ports[0]) ? "LACP " + pwBondName(pwBondOf(ports[0])) + " · " : "") + (x ? pwDescribe(x) : (c.unset === "off" ? __("vypnutý") : pwVlanName(c.unset_vlan) + " " + __("bez tagu")))), el("td", (x && x.comment) || ""));
    t.appendChild(tr);
  }
  box.append(t, el("p", __`Správa: ${pwVlanName(Number(c.mgmt.vid))}, ${c.mgmt.mode === "static" ? c.mgmt.address : "DHCP"} · STP: ${c.stp.mode.toUpperCase()}${c.stp.mode === "mstp" && c.stp.region ? " " + c.stp.region : ""}` + " · IPv6: " + (c.ipv6.mode === "static" ? c.ipv6.address : c.ipv6.mode === "auto" ? __("automaticky") : __("vypnuto"))));
  pw.cur = keep;
  if (typeof window.print === "function") window.print();
}
function pwBlank() {
  const m = pw.ctx.models[0] || { model: "", ports: [], poe: [] };
  const st = pw.ctx.stp || { mode: "rstp", region: "", revision: 0 };
  return { id: null, name: "", model: m.model, serial: "", port_names: m.ports.slice(), poe_ports: m.poe.slice(), ports: {}, extra_vlans: [], unset: "off", unset_vlan: null,
    stp: { mode: st.mode, region: st.region || "", revision: st.revision || 0 }, bonds: [], ipv6: { mode: "off", address: "", gateway: "" },
    mgmt: { vid: pw.ctx.mgmt_vlan || (pw.ctx.networks[0] || {}).vid || 1, native: pw.ctx.mgmt_native, mode: "dhcp", address: "", gateway: "", dns: "" } };
}
function pwFrom(p) {
  const d = JSON.parse(JSON.stringify(p.data)), m = d.mgmt || {}, st = d.stp || {};
  return { ipv6: { mode: (d.ipv6 || {}).mode || "off", address: (d.ipv6 || {}).address || "", gateway: (d.ipv6 || {}).gateway || "" },
    bonds: (d.bonds || []).map((b) => ({ ports: b.ports.slice(), lacp_rate: b.lacp_rate || "30secs" })),
    stp: { mode: st.mode === "mstp" ? "mstp" : "rstp", region: st.region || "", revision: st.revision || 0 }, id: p.id, name: d.name, model: d.model, serial: d.serial || "", port_names: d.port_names, poe_ports: d.poe_ports || [], ports: d.ports || {}, extra_vlans: d.extra_vlans || [],
    unset: d.unset || "off", unset_vlan: d.unset_vlan || null, mgmt: { vid: m.vid, native: m.native !== false, mode: m.mode || "dhcp", address: m.address || "", gateway: m.gateway || "", dns: (m.dns || []).join(", ") } };
}
function pwNew(copy) { pw.cur = copy ? { ...pwFrom(copy), id: null, name: "", serial: "" } : pwBlank(); pw.step = 0; pw.sel = new Set(); pw.review = null; pwRender(); }
function pwEdit(p) { pw.cur = pwFrom(p); pw.step = 1; pw.sel = new Set(); pw.review = null; pwRender(); }
function pwPayload() {
  const c = pw.cur, m = c.mgmt;
  return { name: c.name.trim(), model: c.model, serial: c.serial.trim() || null, port_names: c.port_names, poe_ports: c.poe_ports, ports: c.ports, extra_vlans: c.extra_vlans,
    unset: c.unset, unset_vlan: c.unset === "default" ? Number(c.unset_vlan) : undefined,
    stp: { mode: c.stp.mode, region: c.stp.region.trim(), revision: Number(c.stp.revision) || 0 },
    bonds: c.bonds.map((b) => ({ ports: b.ports, lacp_rate: b.lacp_rate })),
    ipv6: { mode: c.ipv6.mode, address: c.ipv6.address.trim(), gateway: c.ipv6.gateway.trim() },
    mgmt: { vid: Number(m.vid), native: !!m.native, mode: m.mode, address: m.address.trim(), gateway: m.gateway.trim(), dns: m.dns.split(/[\s,;]+/).filter(Boolean) } };
}
function pwCarriers() {
  const c = pw.cur, mg = Number(c.mgmt.vid);
  return c.port_names.filter((p) => { const x = c.ports[p]; return x && (x.mode === "trunk" || ((x.mode === "access" || x.mode === "hybrid") && (x.vlan === mg || (x.tagged || []).includes(mg)))); });
}
function pwRender() {
  const box = $("prep-body"), side = $("prep-side"), c = pw.cur; box.textContent = ""; side.textContent = "";
  box.className = "ux-main pw wizard" + (pw.step === 1 ? " with-panel" : "");
  side.append(el("div", __("Připravit zařízení"), "pw-eyebrow"), el("div", c.name || __("nové zařízení"), "pw-name"), el("div", c.model || "", "muted small"));
  PW_STEPS.forEach(([t, sub], i) => {
    const b = el("button", null, "pw-step " + (i < pw.step ? "done" : i === pw.step ? "now" : "todo")); b.type = "button";
    b.append(el("i", i < pw.step ? "✓" : String(i + 1)), el("span")); b.children[1].append(el("b", t), el("small", sub));
    b.addEventListener("click", () => { if (i <= pw.step || pwCanLeave()) pwGo(i); });
    side.appendChild(b);
  });
  side.appendChild(el("p", __("Návrh se uloží v posledním kroku. Až se zařízení na lokalitě ohlásí, controller ho s návrhem spáruje."), "pw-note"));
  const main = el("div", null, "pw-main"), body = el("div", null, "pw-body"), foot = el("div", null, "pw-foot");
  [pwStepDevice, pwStepPorts, pwStepMgmt, pwStepReview][pw.step](body);
  const back = actBtn(pw.step ? "← " + PW_STEPS[pw.step - 1][0] : __("Zpět na seznam"), () => { if (pw.step) pwGo(pw.step - 1); else { pw.cur = null; loadPrep(); } }, "secondary");
  foot.appendChild(back);
  if (pw.step === 1) foot.appendChild(el("span", __`Nastaveno ${Object.keys(c.ports).length} z ${c.port_names.length} portů`, "muted small"));
  if (pw.step < 3) { const next = actBtn(__`Pokračovat: ${PW_STEPS[pw.step + 1][0]}` + " →", () => { if (pwCanLeave()) pwGo(pw.step + 1); }, "pw-next"); foot.appendChild(next); }
  else { const done = actBtn(__("Hotovo"), () => { pw.cur = null; loadPrep(); }, "pw-next"); foot.appendChild(done); }
  main.append(body, foot); box.appendChild(main);
  if (pw.step === 1) box.appendChild(pwPortPanel());
}
function pwCanLeave() {
  const c = pw.cur;
  if (pw.step === 0) {
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,59}$/.test(c.name.trim())) { msg(__("Jméno: písmena bez diakritiky, číslice, tečka, pomlčka, podtržítko."), true); return false; }
    if (!c.port_names.length) { msg(__("Vyber model nebo zadej počet portů."), true); return false; }
  }
  if (pw.step === 1 && !pwCarriers().length) { msg(__("VLAN správy nevede ven žádným portem – nastav trunk nebo port ve VLAN správy."), true); return false; }
  return true;
}
async function pwGo(i) {
  pw.step = i; pw.sel = new Set();
  if (i === 3) { pw.review = null; pwRender(); await pwSave(); }
  pwRender();
}
async function pwSave() {
  const c = pw.cur, base = `/tenants/${tenantId}/sites/${siteId()}/prep`;
  try {
    const r = c.id ? await api("PUT", `${base}/${c.id}`, pwPayload()) : await api("POST", base, pwPayload());
    c.id = r.id || c.id;
    pw.review = await api("GET", `${base}/${c.id}/review`);
  } catch (e) { pw.review = { error: e.message }; }
}
function pwField(label, node, hint) { const l = el("label", null, "pw-field"); l.append(el("span", label), node); if (hint) l.appendChild(el("small", hint, "muted")); return l; }
function pwInput(val, on, attrs) { const i = el("input"); i.value = val == null ? "" : val; for (const [k, v] of Object.entries(attrs || {})) i.setAttribute(k, v); i.addEventListener("input", () => on(i.value)); return i; }
function pwSelect(opts, val, on) { const s = el("select"); for (const [v, t] of opts) { const o = el("option", t); o.value = v; s.appendChild(o); } s.value = String(val == null ? "" : val); s.addEventListener("change", () => on(s.value)); return s; }
function pwStepDevice(body) {
  const c = pw.cur, card = el("section", null, "pw-card");
  card.appendChild(el("h3", __("Zařízení")));
  card.appendChild(pwField(__("Jméno zařízení"), pwInput(c.name, (v) => { c.name = v; }, { placeholder: "sw-sklad-2", maxlength: "60", autocomplete: "off" }), __("Nastaví se jako identita. Bez diakritiky a mezer.")));
  const known = pw.ctx.models.some((m) => m.model === c.model), opts = pw.ctx.models.map((m) => [m.model, `${m.model} · ${m.ports.length} ${__("portů")}${m.source === "device" ? " · " + __("podle zařízení v síti") : ""}`]);
  opts.push(["", __("Jiný model – zadat počet portů")]);
  card.appendChild(pwField(__("Model"), pwSelect(opts, known ? c.model : "", (v) => {
    const m = pw.ctx.models.find((x) => x.model === v);
    if (m) { c.model = m.model; c.port_names = m.ports.slice(); c.poe_ports = m.poe.slice(); } else { c.model = ""; c.port_names = []; c.poe_ports = []; }
    for (const p of Object.keys(c.ports)) if (!c.port_names.includes(p)) delete c.ports[p];
    pwRender();
  })));
  if (!known) {
    const row = el("div", null, "pw-row"), g = { e: c.port_names.filter((p) => /^ether/.test(p)).length || 8, s: c.port_names.filter((p) => /^sfp-sfpplus/.test(p)).length, poe: c.poe_ports.length > 0 };
    const apply = () => { c.port_names = [...Array.from({ length: g.e }, (_, i) => `ether${i + 1}`), ...Array.from({ length: g.s }, (_, i) => `sfp-sfpplus${i + 1}`)]; c.poe_ports = g.poe ? c.port_names.filter((p) => /^ether/.test(p)) : []; };
    row.append(pwField(__("Název modelu"), pwInput(c.model, (v) => { c.model = v; }, { placeholder: "CRS310-8G+2S+", maxlength: "80" })),
      pwField(__("Portů ether"), pwInput(g.e, (v) => { g.e = Math.min(48, Math.max(1, Number(v) || 1)); apply(); }, { type: "number", min: "1", max: "48" })),
      pwField(__("Portů SFP+"), pwInput(g.s, (v) => { g.s = Math.min(16, Math.max(0, Number(v) || 0)); apply(); }, { type: "number", min: "0", max: "16" })));
    const cb = el("input"); cb.type = "checkbox"; cb.checked = g.poe; cb.addEventListener("change", () => { g.poe = cb.checked; apply(); });
    const l = el("label", null, "pw-check"); l.append(cb, el("span", __("porty ether umí PoE"))); row.appendChild(l);
    if (!c.port_names.length) apply();
    card.append(row, el("p", __("Porty se pojmenují ether1…N a sfp-sfpplus1…M jako ve výchozím stavu RouterOS. U modelu s jinými jmény portů skript nesedí – přidej nejdřív jeden kus do správy, controller si porty zapamatuje."), "muted small"));
  }
  card.appendChild(pwField(__("Sériové číslo (nepovinné)"), pwInput(c.serial, (v) => { c.serial = v; }, { placeholder: "HGB09ABC12", maxlength: "20", autocomplete: "off" }), __("Se sériovým číslem se návrh spáruje přesně s tímhle kusem. Bez něj se zařízením téhož modelu, pokud je takový návrh na lokalitě jediný.")));
  card.appendChild(el("p", pw.ctx.managed ? __("Role switch. Sítě a VLAN se berou z nastavení lokality.") : __("Role switch. Lokalita ještě není v řízení – sítě a VLAN jsou ty, které controller zjistil na zařízeních."), "muted small"));
  body.appendChild(card);
}
// LACP bond in the design: members are always selected and configured together
const pwBondOf = (p) => pw.cur.bonds.find((b) => b.ports.includes(p));
const pwBondName = (b) => "bond" + (pw.cur.bonds.indexOf(b) + 1);
const pwGroup = (p) => { const b = pwBondOf(p); return b ? b.ports : [p]; };
function pwSelWhole() { for (const b of pw.cur.bonds) if (b.ports.some((x) => pw.sel.has(x))) for (const x of b.ports) pw.sel.add(x); }
function pwPortEl(p) {
  const c = pw.cur, x = c.ports[p], bond = pwBondOf(p), b = el("button", /^ether\d+$/.test(p) ? p.slice(5) : /^sfp-sfpplus\d+$/.test(p) ? "S" + p.slice(11) : p, "pw-port" + (pw.sel.has(p) ? " sel" : "") + (x ? " " + x.mode : " unset"));
  b.type = "button"; b.title = p + (x ? " · " + pwDescribe(x) : " · " + __("nenastaveno")); b.setAttribute("data-port", p);
  if (x && (x.mode === "access" || x.mode === "hybrid")) b.style.background = pwColor(x.vlan);
  const tags = x && x.mode === "trunk" ? pwNets().map((n) => n.vid) : (x && x.tagged) || [];
  if (tags.length) { const st = el("span", null, "pw-tags"); for (const v of tags.slice(0, 5)) { const i = el("i"); i.style.background = pwColor(v); st.appendChild(i); } b.appendChild(st); }
  if (x && x.edge && x.mode !== "off") b.appendChild(el("em", "E"));
  if (bond) { b.className += " bond"; b.appendChild(el("u", "L" + (c.bonds.indexOf(bond) + 1))); b.title += " · LACP " + pwBondName(bond) + " (" + pwRange(bond.ports) + ")"; }
  const toggle = () => { const g = pwGroup(p); if (pw.sel.has(p)) g.forEach((x) => pw.sel.delete(x)); else g.forEach((x) => pw.sel.add(x)); };
  b.addEventListener("mousedown", (ev) => {
    ev.preventDefault();
    if (ev.shiftKey && pw.last) { const a = c.port_names.indexOf(pw.last), z = c.port_names.indexOf(p); for (let i = Math.min(a, z); i <= Math.max(a, z); i++) pw.sel.add(c.port_names[i]); pwSelWhole(); }
    else if (ev.ctrlKey || ev.metaKey) toggle();
    else { pw.sel = new Set(pwGroup(p)); pw.drag = true; }   // a click on a bond member selects the whole bond
    pw.last = p; pwRender();
  });
  b.addEventListener("mouseenter", (ev) => { if (ev.buttons !== 1) pw.drag = false; if (pw.drag && !pw.sel.has(p)) { pw.sel.add(p); pwSelWhole(); pw.last = p; pwRender(); } });
  // keyboard and touch: Enter / space / tap adds or removes a port (the whole bond) from the selection
  b.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); toggle(); pw.last = p; pwRender(); } });
  return b;
}
function pwDescribe(x) {
  if (x.mode === "off") return __("vypnutý");
  if (x.mode === "trunk") return __("trunk – všechny VLAN lokality");
  return pwVlanName(x.vlan) + " " + __("bez tagu") + ((x.tagged || []).length ? " · " + x.tagged.map(pwVlanName).join(", ") + " " + __("s tagem") : "");
}
function pwStepPorts(body) {
  const c = pw.cur, card = el("section", null, "pw-card");
  const h = el("div", null, "pw-ch"); h.append(el("h3", __("Porty")), el("span", __("Táhni myší přes porty · Ctrl+klik přidá · Shift+klik vybere rozsah"), "muted small"));
  const quick = el("span", null, "pw-quick");
  for (const [lab, fn] of [[__("Vybrat vše"), () => new Set(c.port_names)], [__("Jen nenastavené"), () => new Set(c.port_names.filter((p) => !c.ports[p]))], [__("Zrušit výběr"), () => new Set()]]) quick.appendChild(actBtn(lab, () => { pw.sel = fn(); pwRender(); }, "small secondary"));
  h.appendChild(quick); card.appendChild(h);
  // MikroTik front panel: even ports on top, odd ones at the bottom (port 1 bottom left)
  const dia = el("div", null, "pw-diagram"), eth = c.port_names.filter((p) => /^(ether|combo)/.test(p)), rest = c.port_names.filter((p) => !/^(ether|combo)/.test(p));
  const grp = (title, ports, two) => {
    const g = el("div", null, "pw-grp"); g.appendChild(el("small", title));
    if (two) { const a = el("div", null, "pw-prow"), b2 = el("div", null, "pw-prow"); ports.forEach((p, i) => (i % 2 ? a : b2).appendChild(pwPortEl(p))); g.append(a, b2); }
    else { const a = el("div", null, "pw-prow"); ports.forEach((p) => a.appendChild(pwPortEl(p))); g.appendChild(a); }
    return g;
  };
  if (eth.length) dia.appendChild(grp(`1–${eth.length}` + (c.poe_ports.length ? " · PoE" : ""), eth, eth.length > 8));
  if (rest.length) dia.appendChild(grp("SFP", rest, eth.length > 8 && rest.length > 1));
  card.appendChild(dia);
  const lg = el("div", null, "pw-legend");
  for (const n of pwNets()) { const s = el("span"), i = el("i"); i.style.background = pwColor(n.vid); s.append(i, document.createTextNode(`${n.name} (${n.vid})`)); lg.appendChild(s); }
  lg.appendChild(el("span", __("barva = VLAN bez tagu · proužky = tagované VLAN · E = STP edge · L1 = LACP bond"), "muted"));
  card.appendChild(lg); body.appendChild(card);
  // what is set: groups of ports with the same settings
  const groups = new Map();
  for (const p of c.port_names) { const x = c.ports[p], bd = pwBondOf(p); const k = x ? JSON.stringify([x.mode, x.vlan, x.tagged, !!x.edge, bd ? "" : x.poe || "", x.comment || "", bd ? c.bonds.indexOf(bd) : -1]) : "unset"; if (!groups.has(k)) groups.set(k, []); groups.get(k).push(p); }
  const t = el("section", null, "pw-card"); t.appendChild(el("h3", __("Co je nastavené")));
  const tb = el("table", null, "so-t");
  for (const [k, ports] of groups) {
    const x = k === "unset" ? null : c.ports[ports[0]], tr = el("tr"), sw = el("i", "", "pw-sw");
    sw.style.background = x && (x.mode === "access" || x.mode === "hybrid") ? pwColor(x.vlan) : x && x.mode === "trunk" ? "#1d2433" : "#d5dae3";
    const first = el("td", null, "pw-gp"); first.append(sw, document.createTextNode(pwRange(ports)));
    const gb = pwBondOf(ports[0]);
    const extra = x ? [gb ? "LACP " + pwBondName(gb) : "", x.edge && x.mode !== "off" ? "STP edge" : "", x.poe && !gb ? "PoE " + x.poe : "", x.comment || ""].filter(Boolean).join(" · ") : (c.unset === "off" ? __("port zůstane vypnutý") : __`zapnutý ve VLAN ${c.unset_vlan || "?"}`);
    const pick = el("button", __("Vybrat"), "ux-link"); pick.type = "button"; pick.addEventListener("click", () => { pw.sel = new Set(ports); pwRender(); });
    const last = el("td", null, "pw-acts"); last.appendChild(pick);
    tr.append(first, el("td", x ? pwDescribe(x) : __("nenastaveno")), el("td", extra, "muted"), last); tb.appendChild(tr);
  }
  t.appendChild(tb);
  const un = el("div", null, "pw-row");
  un.appendChild(pwField(__("Nenastavené porty"), pwSelect([["off", __("vypnout (bezpečnější)")], ["default", __("nechat zapnuté ve VLAN…")]], c.unset, (v) => { c.unset = v; if (v === "default" && !c.unset_vlan) c.unset_vlan = (pwNets()[0] || {}).vid; pwRender(); })));
  if (c.unset === "default") un.appendChild(pwField("VLAN", pwSelect(pwNets().map((n) => [n.vid, `${n.name} (${n.vid})`]), c.unset_vlan, (v) => { c.unset_vlan = Number(v); pwRender(); })));
  t.appendChild(un); body.appendChild(t);
  const car = pwCarriers(), ok = el("div", null, "pw-check-b " + (car.length ? "ok" : "bad"));
  ok.append(el("b", car.length ? "✓ " + __("Správa bude dostupná.") : "▲ " + __("Správa nevede ven.")),
    document.createTextNode(" " + (car.length ? __`VLAN správy (${c.mgmt.vid}) vede ven přes ${pwRange(car)}.` : __`VLAN správy (${c.mgmt.vid}) není na žádném portu – switch by se po zapojení neohlásil. Nastav trunk nebo port ve VLAN správy.`)));
  body.appendChild(ok);
}
function pwPortPanel() {
  const c = pw.cur, side = el("aside", null, "pw-panel"), sel = [...pw.sel].filter((p) => c.port_names.includes(p));
  side.append(el("div", __("Vybráno"), "pw-eyebrow"), el("div", sel.length ? __`${sel.length} portů` + " · " + pwRange(sel) : __("žádný port"), "pw-name"));
  if (!sel.length) { side.appendChild(el("p", __("Vyber porty ve schématu – tažením, s Ctrl nebo Shift."), "muted")); pwAddVlan(side); return side; }
  // pending selection settings: based on the first selected port
  const f = pw.form && pw.formKey === sel.join() ? pw.form : (pw.form = { mode: "access", vlan: (pwNets().find((n) => n.vid !== Number(c.mgmt.vid)) || pwNets()[0] || {}).vid, tagged: [], edge: true, poe: "", comment: "", ...(c.ports[sel[0]] ? JSON.parse(JSON.stringify(c.ports[sel[0]])) : {}) });
  // a selection that is exactly one whole bond is edited as a bond; otherwise LACP is offered by a checkbox
  const selBond = c.bonds.find((b) => b.ports.length === sel.length && b.ports.every((x) => sel.includes(x)));
  if (pw.formKey !== sel.join()) f.bond = !!selBond;
  pw.formKey = sel.join(); if (f.mode === "hybrid") f.mode = "access"; f.tagged = f.tagged || [];
  if (selBond) side.appendChild(el("div", "LACP " + pwBondName(selBond) + " · " + __("porty se nastavují společně"), "pw-bondh"));
  if (pw.ctx.profiles.length) side.appendChild(pwField(__("Profil portu"), pwSelect([["", __("— vlastní nastavení —")], ...pw.ctx.profiles.map((p) => [p.id, p.name])], "", (v) => {
    const p = pw.ctx.profiles.find((x) => String(x.id) === v); if (!p) return;
    Object.assign(f, p.trunk ? { mode: "trunk", tagged: [], edge: p.edge === "yes", poe: p.poe || "" }
      : { mode: "access", vlan: p.pvid || f.vlan, tagged: p.tagged.filter((t) => t !== (p.pvid || f.vlan)), edge: p.edge !== "no", poe: p.poe || "" }); pwRender();
  })));
  const seg = el("div", null, "seg");
  for (const [k, lab] of [["access", __("VLAN")], ["trunk", __("Trunk")], ["off", __("Vypnout")]]) { const b = el("button", lab, f.mode === k ? "active" : ""); b.type = "button"; b.addEventListener("click", () => { f.mode = k; if (k === "trunk") f.edge = false; if (k === "access") f.edge = true; pwRender(); }); seg.appendChild(b); }
  side.appendChild(pwField(__("Režim"), seg));
  if (f.mode === "access") {
    const noNative = f.native === false || f.vlan === "" || f.vlan == null;
    side.appendChild(pwField(__("VLAN bez tagu"), pwSelect([...pwNets().map((n) => [n.vid, `${n.name} (${n.vid})`]), ["", __("žádná – jen tagované (server s VLANy)")]],
      noNative ? "" : f.vlan, (v) => { if (v === "") { f.vlan = ""; f.native = false; } else { f.vlan = Number(v); f.native = true; f.tagged = f.tagged.filter((t) => t !== f.vlan); } pwRender(); })));
    const chips = el("div", null, "pw-chips");
    for (const n of pwNets().filter((x) => x.vid !== f.vlan)) {
      const on = f.tagged.includes(n.vid), b = el("button", `${n.name} · ${n.vid}`, "pw-chip" + (on ? " on" : "")); b.type = "button"; if (on) b.style.background = pwColor(n.vid);
      b.addEventListener("click", () => { f.tagged = on ? f.tagged.filter((t) => t !== n.vid) : [...f.tagged, n.vid].sort((a, z) => a - z); pwRender(); }); chips.appendChild(b);
    }
    side.appendChild(pwField(__("Tagované VLAN"), chips));
  } else if (f.mode === "trunk") side.appendChild(el("p", c.mgmt.native ? __`Trunk nese všechny VLAN lokality s tagem, VLAN správy (${c.mgmt.vid}) bez tagu.` : __("Trunk nese všechny VLAN lokality s tagem."), "muted small"));
  if (f.mode !== "off") {
    const cb = el("input"); cb.type = "checkbox"; cb.checked = !!f.edge; cb.addEventListener("change", () => { f.edge = cb.checked; });
    const l = el("label", null, "pw-check"); l.append(cb, el("span", __("STP edge – koncové zařízení, port naskočí hned"))); side.appendChild(l);
    if (sel.some((p) => c.poe_ports.includes(p))) side.appendChild(pwField("PoE", pwSelect([["", "auto"], ["off", __("vypnuto")], ["forced-on", __("vždy zapnuto")]], f.poe === "auto-on" ? "" : f.poe || "", (v) => { f.poe = v; })));
    side.appendChild(pwField(__("Popis"), pwInput(f.comment || "", (v) => { f.comment = v; }, { maxlength: "40", placeholder: __("Kancelář 1. patro") })));
    if (sel.length >= 2) {
      const bc = el("input"); bc.type = "checkbox"; bc.checked = !!f.bond && sel.length <= 8; bc.disabled = sel.length > 8; bc.addEventListener("change", () => { f.bond = bc.checked; });
      const bl = el("label", null, "pw-check"); bl.append(bc, el("span", __`Spojit do LACP bondu (802.3ad) – ${sel.length} portů jako jedna linka`)); side.appendChild(bl);
      side.appendChild(el("p", sel.length > 8 ? __("Bond může mít nejvýš 8 portů.") : __("Protistrana musí mít LACP taky, jinak linka nepojede. Pro Hyper-V SET bond nepoužívej – tam stačí dva samostatné porty se stejnými VLAN."), "muted small"));
    }
  }
  const row = el("div", null, "pw-row");
  row.append(actBtn(__`Použít na ${sel.length} portů`, () => {
    for (const p of sel) {
      const tagOnly = f.mode === "access" && (f.vlan === "" || f.vlan == null || f.native === false);
      if (tagOnly && !f.tagged.length) { msg(__("Bez VLAN bez tagu vyber aspoň jednu tagovanou VLAN."), true); return; }
      const x = f.mode === "off" ? { mode: "off" } : f.mode === "trunk" ? { mode: "trunk", edge: !!f.edge }
        : tagOnly ? { mode: "hybrid", native: false, tagged: f.tagged.slice(), edge: !!f.edge }
        : { mode: f.tagged.length ? "hybrid" : "access", vlan: Number(f.vlan), tagged: f.tagged.slice(), edge: !!f.edge };
      if (x.mode === "access") delete x.tagged;
      if (f.mode !== "off") { if (f.poe && c.poe_ports.includes(p)) x.poe = f.poe; if ((f.comment || "").trim()) x.comment = f.comment.trim(); }
      c.ports[p] = x;
    }
    // the selection always contains whole bonds → the new settings replace (or remove) the old ones it touches
    c.bonds = c.bonds.filter((b) => !b.ports.some((x) => sel.includes(x)));
    if (f.bond && f.mode !== "off" && sel.length >= 2 && sel.length <= 8) c.bonds.push({ ports: c.port_names.filter((x) => sel.includes(x)), lacp_rate: "30secs" });
    pw.form = null; pw.formKey = null; pwRender();
  }, "pw-apply"), actBtn(__("Vyčistit"), () => { for (const p of sel) delete c.ports[p]; c.bonds = c.bonds.filter((b) => !b.ports.some((x) => sel.includes(x))); pw.form = null; pw.formKey = null; pwRender(); }, "secondary"));
  side.appendChild(row);
  pwAddVlan(side);
  return side;
}
function pwAddVlan(side) {
  const c = pw.cur, box = el("div", null, "pw-addv"), st = { vid: "", name: "" };
  box.appendChild(el("small", __("Chybí ti VLAN? Přidej ji jen pro tohle zařízení:"), "muted"));
  const row = el("div", null, "pw-row");
  row.append(pwInput("", (v) => { st.vid = v; }, { type: "number", min: "1", max: "4094", placeholder: "ID", "aria-label": __("Číslo VLAN") }), pwInput("", (v) => { st.name = v; }, { maxlength: "40", placeholder: __("název"), "aria-label": __("Název VLAN") }),
    actBtn(__("Přidat"), () => {
      const vid = Number(st.vid);
      if (!(vid >= 1 && vid <= 4094) || pwNets().some((n) => n.vid === vid)) { msg(__("VLAN musí být číslo 1–4094, které v seznamu ještě není."), true); return; }
      c.extra_vlans.push({ vid, name: st.name.trim() || `VLAN ${vid}` }); pwRender();
    }, "small secondary"));
  box.appendChild(row); side.appendChild(box);
}
function pwStepMgmt(body) {
  const c = pw.cur, m = c.mgmt, card = el("section", null, "pw-card");
  card.appendChild(el("h3", __("Správa zařízení")));
  card.appendChild(pwField(__("VLAN správy"), pwSelect(pwNets().map((n) => [n.vid, `${n.name} (${n.vid})`]), m.vid, (v) => { m.vid = Number(v); pwRender(); }), __("V téhle VLAN má switch svou adresu a hlásí se controlleru.")));
  const cb = el("input"); cb.type = "checkbox"; cb.checked = !!m.native; cb.addEventListener("change", () => { m.native = cb.checked; });
  const l = el("label", null, "pw-check"); l.append(cb, el("span", __("na trunku jde VLAN správy bez tagu (nativní)"))); card.appendChild(l);
  card.appendChild(el("p", __("Musí to sedět s protější stranou trunku: když sousední switch posílá VLAN správy s tagem, nech nezaškrtnuté."), "muted small"));
  const seg = el("div", null, "seg");
  for (const [k, lab] of [["dhcp", "DHCP"], ["static", __("Pevná adresa")]]) { const b = el("button", lab, m.mode === k ? "active" : ""); b.type = "button"; b.addEventListener("click", () => { m.mode = k; pwRender(); }); seg.appendChild(b); }
  card.appendChild(pwField(__("Adresa"), seg));
  if (m.mode === "static") {
    const net = pw.ctx.networks.find((n) => n.vid === Number(m.vid)) || {};
    if (!m.gateway && net.gateway) m.gateway = net.gateway;
    if (!m.dns && (net.dns || []).length) m.dns = net.dns.join(", ");
    const row = el("div", null, "pw-row");
    row.append(pwField(__("Adresa s maskou"), pwInput(m.address, (v) => { m.address = v; }, { placeholder: net.subnet ? net.subnet.replace(/\.\d+\//, ".20/") : "10.0.0.20/24" })),
      pwField(__("Brána"), pwInput(m.gateway, (v) => { m.gateway = v; }, { placeholder: "10.0.0.1" })), pwField("DNS", pwInput(m.dns, (v) => { m.dns = v; }, { placeholder: "10.0.0.1, 1.1.1.1" })));
    card.appendChild(row);
  } else card.appendChild(el("p", __("Ve VLAN správy musí běžet DHCP server. Doporučuji na něm adresu pro tohle zařízení rezervovat."), "muted small"));
  card.appendChild(el("p", __("NTP, časové pásmo a vypnutí zbytečných služeb (Telnet, FTP, www, api) se nastaví samy podle controlleru."), "muted small"));
  body.appendChild(card);
  // IPv6 on the switch: off (default) / automatically from the network / manually on the management interface
  const v6c = el("section", null, "pw-card"), v6 = c.ipv6, v6seg = el("div", null, "seg");
  v6c.appendChild(el("h3", "IPv6"));
  for (const [k, lab] of [["off", __("Vypnuto")], ["auto", __("Automaticky")], ["static", __("Ručně")]]) { const b = el("button", lab, v6.mode === k ? "active" : ""); b.type = "button"; b.addEventListener("click", () => { v6.mode = k; pwRender(); }); v6seg.appendChild(b); }
  v6c.appendChild(pwField(__("IPv6 na switchi"), v6seg));
  if (v6.mode === "off") v6c.appendChild(el("p", __("Switch nebude mít žádnou IPv6 adresu, ani link-local. Provoz IPv6 mezi porty tím není dotčen – týká se jen switche samotného. Bezpečnější volba, pokud switch přes IPv6 nespravuješ."), "muted small"));
  else if (v6.mode === "auto") v6c.appendChild(el("p", __("Switch si vezme adresu z ohlášení routeru (SLAAC) ve VLAN správy. Sám neroutuje a nic neohlašuje."), "muted small"));
  else {
    const row = el("div", null, "pw-row");
    row.append(pwField(__("IPv6 adresa s prefixem"), pwInput(v6.address, (v) => { v6.address = v; }, { placeholder: "2001:db8:93::20/64", autocomplete: "off" })),
      pwField(__("IPv6 brána (nepovinná)"), pwInput(v6.gateway, (v) => { v6.gateway = v; }, { placeholder: "2001:db8:93::1", autocomplete: "off" })));
    v6c.append(row, el("p", __("Adresa se nastaví na rozhraní správy. Ohlášení routeru se ignorují."), "muted small"));
  }
  body.appendChild(v6c);
  // spanning tree: must match the rest of the network (the default is what the controller sees on the site's devices)
  const sc = el("section", null, "pw-card"), st = c.stp, sseg = el("div", null, "seg");
  sc.appendChild(el("h3", __("Spanning tree")));
  for (const k of ["rstp", "mstp"]) { const b = el("button", k.toUpperCase(), st.mode === k ? "active" : ""); b.type = "button"; b.addEventListener("click", () => { st.mode = k; pwRender(); }); sseg.appendChild(b); }
  sc.appendChild(pwField(__("Režim"), sseg, __("Stejný jako na ostatních switchích lokality.")));
  if (st.mode === "mstp") {
    const row = el("div", null, "pw-row");
    row.append(pwField(__("Jméno regionu"), pwInput(st.region, (v) => { st.region = v; }, { maxlength: "32", autocomplete: "off" })),
      pwField(__("Revize regionu"), pwInput(st.revision, (v) => { st.revision = v; }, { type: "number", min: "0", max: "65535" })));
    sc.append(row, el("p", __("Jméno i revize musí být na všech switchích regionu stejné. Všechny VLAN zůstanou v základní instanci (CIST); mapování VLAN do dalších instancí průvodce nenastavuje."), "muted small"));
  }
  body.appendChild(sc);
}
function pwStepReview(body) {
  const c = pw.cur, r = pw.review, card = el("section", null, "pw-card");
  card.appendChild(el("h3", __("Kontrola a skript")));
  if (!r) { card.appendChild(el("p", __("Ukládám návrh a připravuji skript…"), "muted")); body.appendChild(card); return; }
  if (r.error) { card.appendChild(drillLine("critical", __("Návrh se nepodařilo uložit"), r.error, [])); body.appendChild(card); return; }
  for (const b of r.blockers) card.appendChild(drillLine("critical", b.charAt(0).toUpperCase() + b.slice(1), "", []));
  for (const w of r.warnings) card.appendChild(drillLine("warning", w.charAt(0).toUpperCase() + w.slice(1), "", []));
  const t = el("table", null, "so-t");
  for (const g of r.summary) {
    const tr = el("tr"), what = g.mode === "off" ? __("vypnutý") : g.mode === "trunk" ? __("trunk – všechny VLAN lokality") : `${r.vlan_names[g.vlan] || "VLAN"} (${g.vlan}) ${__("bez tagu")}` + (g.tagged.length ? " · " + g.tagged.map((v) => `${r.vlan_names[v] || "VLAN"} (${v})`).join(", ") + " " + __("s tagem") : "");
    tr.append(el("td", pwRange(g.ports), "pw-gp"), el("td", what), el("td", [g.bond ? "LACP " + g.bond : "", g.edge ? "STP edge" : "", g.poe ? "PoE " + g.poe : "", g.comment || ""].filter(Boolean).join(" · "), "muted")); t.appendChild(tr);
  }
  card.appendChild(t); body.appendChild(card);
  if (!r.script) return;
  const out = el("section", null, "pw-card"); out.appendChild(el("h3", __("Jak konfiguraci dostat do zařízení")));
  const ol = el("ol", null, "pw-how");
  // two ways: a unit on the desk without a connection to the controller (file) × a unit in the network from where it sees the controller (command)
  const file = `mtc-${c.name}.rsc`;
  const reset = `{ :local p ""; :if ([:len [/file find name="flash" type="directory"]] > 0) do={ :set p "flash/" }; /system reset-configuration no-defaults=yes keep-users=yes skip-backup=no run-after-reset=($p . "${file}") }`;
  const li2 = el("li"); li2.append(el("b", __("Zařízení leží na stole a na controller nevidí")), el("span", __("Stáhni soubor a nahraj ho do zařízení (Winbox → Files; pokud tam je složka flash, tak do ní). Pak vlož do terminálu příkaz – zařízení se resetuje a nastaví podle souboru. Controller k tomu není potřeba; ohlásí se mu až po zapojení na lokalitě.")));
  const a = el("a", file, "pw-dl"); a.href = `/api/admin/tenants/${tenantId}/sites/${siteId()}/prep/${c.id}/file`; a.setAttribute("download", file);
  li2.append(a, el("code", reset, "pw-code"), actBtn(__("Kopírovat příkaz pro reset"), () => copyText(reset, __("Příkaz")), "small"));
  const li1 = el("li"); li1.append(el("b", __("Zařízení je v síti, odkud na controller vidí")), el("span", __("Vlož do terminálu RouterOS. Příkaz si skript stáhne z controlleru sám a resetuje zařízení na něj. Bez spojení s controllerem skript nestáhne a skončí chybou.")));
  li1.append(el("code", r.one_liner, "pw-code"), actBtn(__("Kopírovat příkaz"), () => copyText(r.one_liner, __("Příkaz")), "small"));
  out.appendChild(el("p", __("Obojí smaže stávající konfiguraci zařízení."), "muted small"));
  ol.append(li2, li1); out.appendChild(ol);
  out.appendChild(el("p", __("Po zapojení na lokalitě se zařízení samo ohlásí a objeví se v Zařízení mezi čekajícími na schválení, spárované s tímhle návrhem."), "muted small"));
  // how to reach the switch right after setup: MAC Winbox reaches only into the management VLAN, and from the port where it is untagged
  const mg = Number(c.mgmt.vid), direct = c.port_names.filter((p) => { const x = c.ports[p]; return x && (((x.mode === "access" || x.mode === "hybrid") && x.vlan === mg) || (x.mode === "trunk" && c.mgmt.native)); });
  out.appendChild(el("p", (direct.length ? __`Bez adresy se na switch dostaneš Winboxem přes MAC (Neighbors) jen z portu, kde je VLAN správy (${mg}) bez tagu: ${pwRange(direct)}.`
    : __`VLAN správy (${mg}) není na žádném portu bez tagu – Winboxem přes MAC se na switch dostaneš jen s tagovanou VLAN ${mg} na počítači.`)
    + " " + __("Z ostatních portů switch vidět není. Záloha je sériová konzole; MAC Telnet je kvůli bezpečnosti vypnutý."), "pw-check-b ok"));
  const det = el("details", null, "pw-script"), sm = el("summary", __("Zobrazit celý skript")); det.append(sm, el("pre", r.script)); out.appendChild(det);
  body.appendChild(out);
}

// --- Clients → Connection analysis (clientview.py): filters, list, timeline, path, client / AP / site ---
const cv = { site: null, clients: [], sel: null, hours: 24, q: "", data: null, tab: "log", seq: 0, at: null, cursors: [], logRows: [], ax: null,
  f: { state: new Set(["online"]), conn: new Set(["wifi"]), ap: new Set(), ssid: new Set(), vlan: new Set(), vendor: new Set() } };
const CV_GROUPS = [["state", __("Stav")], ["conn", __("Připojení")], ["ap", __("Přístupové body")], ["ssid", __("Wi-Fi sítě")], ["vlan", __("Sítě (VLAN)")], ["vendor", __("Výrobce")]];
const cvName = (c) => c.label || c.hostname || c.mac;
function cvKeys(c) {
  return { state: c.online ? "online" : "offline", conn: c.ssid ? "wifi" : "wired", ap: c.ssid ? c.device || "" : "", ssid: c.ssid || "", vlan: c.vlan || "", vendor: c.vendor || "" };
}
const CV_LABEL = { online: __("Online"), offline: __("Offline"), wifi: __("Wi-Fi"), wired: __("Kabel") };
function cvMatch(c, skip) {
  const k = cvKeys(c);
  for (const [g] of CV_GROUPS) if (g !== skip && cv.f[g].size && !cv.f[g].has(k[g])) return false;
  if (cv.q) { const q = cv.q.toLowerCase(); if (![c.label, c.hostname, c.mac, c.ip, c.vendor, c.device].some((x) => String(x || "").toLowerCase().includes(q))) return false; }
  return true;
}
async function loadClientView() {
  if (!tenantId || !siteId()) return;
  const site = siteId();
  if (cv.site !== site) { cv.site = site; cv.sel = null; cv.data = null; cv.clients = []; }
  try { cv.clients = await api("GET", `/tenants/${tenantId}/sites/${site}/clients?history=1`); } catch (e) { msg(e.message, true); return; }
  if (site !== siteId()) return;
  cvRenderList();
}
function cvRenderList() {
  const fb = $("cv-facets"); fb.textContent = "";
  for (const [g, title] of CV_GROUPS) {
    // counts at the options: clients that pass the other filter groups
    const counts = new Map();
    for (const c of cv.clients) if (cvMatch(c, g)) { const k = cvKeys(c)[g]; if (k) counts.set(k, (counts.get(k) || 0) + 1); }
    for (const k of cv.f[g]) if (!counts.has(k)) counts.set(k, 0);
    if (!counts.size) continue;
    const box = el("div", null, "cv-group"); box.appendChild(el("b", title));
    const keys = [...counts.keys()].sort((a, b) => (g === "state" || g === "conn" ? 0 : counts.get(b) - counts.get(a)) || String(a).localeCompare(String(b), LOCALE));
    for (const k of keys.slice(0, g === "vendor" ? 8 : 20)) {
      const lab = el("label"), cb = el("input"); cb.type = "checkbox"; cb.checked = cv.f[g].has(k);
      cb.addEventListener("change", () => { if (cb.checked) cv.f[g].add(k); else cv.f[g].delete(k); cvRenderList(); });
      lab.append(cb, el("span", `${CV_LABEL[k] || k} (${counts.get(k)})`)); box.appendChild(lab);
    }
    fb.appendChild(box);
  }
  // a client from a link (card, Overview, roaming) hidden by the filters: the filters are cleared so it is visible
  if (cv.want && cv.clients.some((c) => c.mac === cv.want) && !cv.clients.some((c) => c.mac === cv.want && cvMatch(c))) {
    cv.q = ""; for (const g of Object.keys(cv.f)) cv.f[g].clear();
    return cvRenderList();
  }
  const list = $("cv-list"); list.textContent = "";
  const rows = cv.clients.filter((c) => cvMatch(c)).sort((a, b) => (b.online ? 1 : 0) - (a.online ? 1 : 0) || cvName(a).localeCompare(cvName(b), LOCALE));
  $("cv-count").textContent = __`${rows.length} klientů`;
  for (const c of rows.slice(0, 300)) {
    const b = el("button", null, "cv-row" + (c.mac === cv.sel ? " active" : "")); b.type = "button"; b.title = `${c.mac}${c.ip ? " · " + c.ip : ""}`;
    b.append(el("i", "", "dz-dot " + (c.online ? "ok" : "")), clientAvatar(c, "sm"), el("span", cvName(c)));
    b.addEventListener("click", () => cvSelect(c.mac));
    list.appendChild(b);
  }
  if (!rows.length) list.appendChild(el("p", __("Filtrům neodpovídá žádný klient."), "muted wl-note"));
  if (cv.want && rows.some((c) => c.mac === cv.want)) { const w = cv.want; cv.want = null; if (w !== cv.sel || !cv.data) cvSelect(w); }
  else if ((!cv.sel || !rows.some((c) => c.mac === cv.sel)) && rows.length) cvSelect(rows[0].mac);
  else if (!rows.length) { cv.sel = null; cv.data = null; $("cv-main").textContent = ""; $("cv-tl").textContent = ""; }
}
async function cvSelect(mac) {
  cv.sel = mac; const seq = ++cv.seq, site = siteId();
  for (const b of $("cv-list").children) b.className = "cv-row" + (b.title.startsWith(mac) ? " active" : "");
  let d = null;
  try { d = await api("GET", `/tenants/${tenantId}/sites/${site}/client-insight?mac=${encodeURIComponent(mac)}&hours=${cv.hours}`); } catch (e) { msg(e.message, true); }
  if (seq !== cv.seq || site !== siteId() || !d) return;
  cv.data = d; cv.extra = {}; cvRender();
  // extras from other endpoints: AP radio / client port traffic and client NetFlow
  const c = d.client, jobs = [];
  if (d.ap && d.ap.radio) jobs.push(api("GET", `/tenants/${tenantId}/devices/${d.ap.id}/traffic?interface=${encodeURIComponent(d.ap.radio)}&hours=${cv.hours}`).then((r) => { cv.extra.radio = r; }).catch(() => {}));
  if (!c.ssid && c.device_id && c.port && c.port !== "?") jobs.push(api("GET", `/tenants/${tenantId}/devices/${c.device_id}/traffic?interface=${encodeURIComponent(c.port)}&hours=${cv.hours}`).then((r) => { cv.extra.port = r; }).catch(() => {}));
  if (c.ip) jobs.push(api("GET", `/tenants/${tenantId}/sites/${site}/traffic?hours=${cv.hours}&client=${encodeURIComponent(c.ip)}`).then((r) => { cv.extra.flow = r; }).catch(() => {}));
  if (jobs.length) { await Promise.all(jobs); if (seq === cv.seq) cvRender(); }
}
// chart on the shared timeline: series = [{pts: [[ms, value]], lo, hi, cls, fill, step}], marks = [{t, n}], gaps = [[ms, ms]]
function cvChart(o) {
  const W = o.width || 760, H = 108, X0 = 6, X1 = W - 40, Y0 = 8, Y1 = H - 16, t0 = o.from, t1 = o.until;
  const g = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, class: "cv-chart", role: "img", "aria-label": o.label, preserveAspectRatio: "none" });
  const x = (t) => X0 + (X1 - X0) * Math.min(1, Math.max(0, (t - t0) / (t1 - t0 || 1)));
  for (const [a, b] of o.gaps || []) g.appendChild(svgEl("rect", { x: x(a), y: Y0, width: Math.max(0, x(b) - x(a)), height: Y1 - Y0, class: "gap" }));
  for (let k = 0; k < 3; k++) {
    const y = Y0 + (Y1 - Y0) * k / 2;
    g.appendChild(svgEl("line", { x1: X0, y1: y, x2: X1, y2: y, class: k === 2 ? "axis" : "grid" }));
    if (o.right && o.right[k] != null) g.appendChild(svgEl("text", { x: X1 + 5, y: y + 3, class: "lab" }, o.right[k]));
  }
  for (const s of o.series) {
    if (!s.pts.length) continue;
    const y = (v) => Y0 + (Y1 - Y0) * (1 - (Math.min(s.hi, Math.max(s.lo, v)) - s.lo) / (s.hi - s.lo || 1));
    // the line breaks where data is missing for more than 3 steps (the client was not connected, measurement did not run)
    const dts = s.pts.slice(1).map((q, i) => q[0] - s.pts[i][0]).sort((u, v) => u - v);
    const gap = Math.max(s.gap || 20 * 60000, 3 * (dts[Math.floor(dts.length / 2)] || 0)), runs = [[]];
    for (let i = 0; i < s.pts.length; i++) { if (i && s.pts[i][0] - s.pts[i - 1][0] > gap) runs.push([]); runs[runs.length - 1].push(s.pts[i]); }
    for (const r of runs) {
      let d = "";
      r.forEach(([t, v], i) => { d += (i ? (s.step ? `H${x(t).toFixed(1)}V${y(v).toFixed(1)}` : `L${x(t).toFixed(1)},${y(v).toFixed(1)}`) : `M${x(t).toFixed(1)},${y(v).toFixed(1)}`); });
      if (r.length === 1) d += `h1`;
      if (s.fill) g.appendChild(svgEl("path", { d: `${d}L${x(r[r.length - 1][0]).toFixed(1)},${Y1}L${x(r[0][0]).toFixed(1)},${Y1}Z`, class: "fill " + s.cls }));
      g.appendChild(svgEl("path", { d, class: "ln " + s.cls }));
    }
  }
  for (const m of o.marks || []) {
    g.appendChild(svgEl("line", { x1: x(m.t), y1: 18, x2: x(m.t), y2: Y1, class: "mark" }));
    g.appendChild(svgEl("circle", { cx: x(m.t), cy: 11, r: 7, class: "mark" }));
    g.appendChild(svgEl("text", { x: x(m.t), y: 14, class: "markn" }, String(m.n)));
  }
  const day = t1 - t0 > 36 * 3600000;
  for (let k = 0; k <= 6; k++) {
    const t = t0 + (t1 - t0) * k / 6;
    g.appendChild(svgEl("text", { x: x(t), y: H - 3, class: "lab " + (k === 6 ? "end" : k ? "mid" : "") },
      k === 6 && Date.now() - t1 < 600000 ? __("teď") : new Date(t).toLocaleString(LOCALE, day ? { day: "numeric", month: "numeric", hour: "2-digit" } : { hour: "2-digit", minute: "2-digit" })));
  }
  // time cursor from the timeline (dragging along the axis): a vertical line and the time, for series with fmt also the value at that moment
  if (o.cursors) {
    const ln = svgEl("line", { x1: 0, y1: Y0, x2: 0, y2: Y1, class: "cur" }), tx = svgEl("text", { x: 0, y: Y0 + 8, class: "curt" }, "");
    ln.setAttribute("display", "none"); tx.setAttribute("display", "none"); g.append(ln, tx);
    o.cursors.push((t) => {
      const on = t != null && t >= t0 && t <= t1; for (const e of [ln, tx]) e.setAttribute("display", on ? "inline" : "none"); if (!on) return;
      const px = x(t).toFixed(1); for (const a of ["x1", "x2"]) ln.setAttribute(a, px);
      const vals = o.series.filter((sr) => sr.fmt && sr.pts.length).map((sr) => {
        const near = sr.pts.reduce((b, q) => Math.abs(q[0] - t) < Math.abs(b[0] - t) ? q : b);
        return Math.abs(near[0] - t) <= (sr.gap || 20 * 60000) ? sr.fmt(near[1]) : null;
      }).filter(Boolean);
      tx.textContent = [new Date(t).toLocaleString(LOCALE, { day: "numeric", month: "numeric", hour: "2-digit", minute: "2-digit" }), ...vals].join(" · ");
      const right = x(t) > (X0 + X1) / 2; tx.setAttribute("x", (x(t) + (right ? -5 : 5)).toFixed(1)); tx.setAttribute("text-anchor", right ? "end" : "start");
    });
  }
  return g;
}
function cvStat(cls, label, val) {
  const s = el("span", null, "cv-stat"); if (cls) s.appendChild(el("i", "", "k " + cls));
  s.append(document.createTextNode(label + " "), el("b", val)); return s;
}
function cvPanel(title, stats, chart, foot) {
  const s = el("section", null, "cv-panel"), h = el("div", null, "cv-ph"); h.appendChild(el("b", title));
  for (const x of stats) if (x) h.appendChild(x);
  s.appendChild(h); if (chart) s.appendChild(chart); if (foot) s.appendChild(foot); return s;
}
// events for the record and marks in charts: transitions between APs, connects, disconnects, failed logins
function cvEvents(d) {
  const j = d.journey, lanes = {}; for (const l of j.lanes) lanes[l.key] = l;
  const ap = (k) => (lanes[k] ? `${lanes[k].ap} ${lanes[k].radio}${lanes[k].band ? " (" + lanes[k].band.replace(".", ",") + " GHz)" : ""}` : "?");
  const sig = (v) => (v == null ? "" : ` · ${v} dBm`), out = [], roamAt = new Set();
  for (const r of j.roams) {
    roamAt.add(new Date(r.at).getTime());
    out.push({ at: r.at, kind: "roam", text: __`Přechod z ${ap(r.from)} na ${ap(r.to)}` + (r.how === "ft" ? " · " + __("rychlý přechod (802.11r)") : r.how === "reconnect" ? " · " + __("s novým přihlášením") : r.how === "inferred" ? " · " + __("čas podle inventury") : "") });
  }
  for (const e of j.events) {
    const t = new Date(e.at).getTime();
    if (e.kind === "disconnected") out.push({ at: e.at, kind: "down", text: __`Odpojeno od ${ap(e.lane)}` + (e.reason ? " · " + e.reason : "") + sig(e.signal) });
    else if (e.kind === "auth_fail") out.push({ at: e.at, kind: "fail", text: __`Neúspěšné přihlášení na ${ap(e.lane)}` + (e.reason ? " · " + e.reason : "") });
    else if (!roamAt.has(t)) out.push({ at: e.at, kind: "up", text: __`Připojeno na ${ap(e.lane)}` + sig(e.signal) + (e.ft ? " · " + __("rychlý přechod (802.11r)") : "") });
  }
  return out.sort((a, b) => new Date(b.at) - new Date(a.at));
}
function cvMarks(evs, from, until) {
  // marks close to each other (within 2 % of the chart width) are merged into one with a count
  const tol = (until - from) * 0.02, out = [];
  for (const e of evs.filter((x) => x.kind !== "up").map((x) => new Date(x.at).getTime()).sort((a, b) => a - b)) {
    const last = out[out.length - 1];
    if (last && e - last.t <= tol) last.n++; else out.push({ t: e, n: 1 });
  }
  return out;
}
function cvRender() {
  const d = cv.data, main = $("cv-main"); main.textContent = "";
  cv.cursors = []; cv.logRows = [];
  if (!d) return;
  const c = d.client, j = d.journey, from = new Date(j.from).getTime(), until = new Date(j.until).getTime();
  const evs = cvEvents(d), marks = cvMarks(evs, from, until), ms = (t) => new Date(t).getTime();
  cvTimeline(evs);
  // path to the internet
  const path = el("section", null, "cv-panel cv-path");
  d.path.forEach((h, i) => {
    const n = el(h.kind === "device" && h.id ? "button" : "div", null, "cv-hop " + h.kind + (h.state === "offline" ? " off" : ""));
    if (n.tagName === "BUTTON") { n.type = "button"; n.addEventListener("click", () => openDetail(h.id)); }
    if (h.kind === "client") n.appendChild(clientAvatar(c, "sm")); else n.appendChild(navIcon(h.kind === "wan" ? "globe" : "devices"));
    n.append(el("b", h.name || "?"), el("span", h.kind === "wan" && h.availability != null ? __`dostupnost ${h.availability} %` : h.l1 || "", "muted"), el("span", h.l2 || "", "muted"));
    path.appendChild(n);
    if (i < d.path.length - 1) { const w = el("div", null, "cv-wire" + (h.wireless ? " air" : "")); w.append(el("span", h.link || ""), el("i")); path.appendChild(w); }
  });
  main.appendChild(path);
  // klient
  const a = d.ap, w = d.wifi, band = (x) => (x.band ? `${String(x.band).replace(".", ",")} GHz` : "");
  const sigPts = j.samples.filter((s) => s.signal != null).map((s) => [ms(s.at), s.signal]);
  const actPts = d.activity.map((x) => [ms(x.at), x.down + x.up]), actMax = Math.max(1, ...actPts.map((p) => p[1]));
  const total = d.activity.reduce((n, x) => n + x.down + x.up, 0);
  const gaps = []; let prev = from;
  for (const s of j.segments) { if (ms(s.start) - prev > 6 * 60000) gaps.push([prev, ms(s.start)]); prev = Math.max(prev, ms(s.end)); }
  if (j.segments.length && until - prev > 10 * 60000) gaps.push([prev, until]);
  if (c.ssid || j.samples.length) {
    main.appendChild(cvPanel(__("Klient"), [
      a && a.channel ? cvStat(null, __("Kanál"), `${a.channel} · ${band(a)}${a.width ? " · " + a.width + " MHz" : ""}`) : null,
      w && w.signal != null ? cvStat("sig", __("Signál"), `${w.signal} dBm`) : null,
      w && (w.tx_rate || w.rx_rate) ? cvStat(null, __("Rychlost"), `↓ ${String(w.tx_rate || "–").split("-")[0]} / ↑ ${String(w.rx_rate || "–").split("-")[0]}`) : null,
      cvStat("act", cv.hours === 24 ? __("Přeneseno 24 h") : __("Přeneseno"), d.activity.length ? fmtBytes(total) : "–")],
      cvChart({ cursors: cv.cursors, label: __("Signál a přenesená data klienta"), from, until, gaps, marks, right: ["−40", "−67", "−95 dBm"],
        series: [{ pts: actPts, lo: 0, hi: actMax, cls: "act", fill: true }, { pts: sigPts, lo: -95, hi: -40, cls: "sig", fmt: (v) => `${Math.round(v)} dBm` }] }),
      el("p", sigPts.length ? __("šedě = klient nebyl připojený · kroužky = přechody mezi AP a odpojení") : __("Za zvolené období nejsou vzorky signálu – klient nebyl na Wi-Fi vidět."), "muted small")));
  } else {
    const pts = cv.extra.port && cv.extra.port.points || [];
    const dn = pts.map((p) => [ms(p.t), Number(p.tx) || 0]), up = pts.map((p) => [ms(p.t), Number(p.rx) || 0]), mx = Math.max(1, ...dn.map((p) => p[1]), ...up.map((p) => p[1]));
    main.appendChild(cvPanel(__("Klient"), [cvStat(null, __("Port"), `${c.port || "?"} · ${c.device || "?"}`), c.vlan ? cvStat(null, "VLAN", c.vlan) : null,
      pts.length ? cvStat("act", __("Teď"), `↓ ${fmtBps(dn[dn.length - 1][1])} / ↑ ${fmtBps(up[up.length - 1][1])}`) : null],
      cvChart({ cursors: cv.cursors, label: __("Provoz portu klienta"), from, until, right: [fmtBps(mx), fmtBps(mx / 2), "0"], series: [{ pts: dn, lo: 0, hi: mx, cls: "act", fill: true, gap: 4 * 3600000, fmt: (v) => "↓ " + fmtBps(v) }, { pts: up, lo: 0, hi: mx, cls: "sig", gap: 4 * 3600000, fmt: (v) => "↑ " + fmtBps(v) }] }),
      el("p", __("Klient na kabelu: provoz portu, na kterém je připojený (fialová = ke klientovi, zelená = od klienta)."), "muted small")));
  }
  // AP
  if (a) {
    const cl = a.series.map((p) => [ms(p.at), p.clients]), cmax = Math.max(4, ...cl.map((p) => p[1]));
    const rp = cv.extra.radio && cv.extra.radio.points || [], rt = rp.map((p) => [ms(p.t), (Number(p.tx) || 0) + (Number(p.rx) || 0)]), rmax = Math.max(1, ...rt.map((p) => p[1]));
    const foot = el("div", null, "cv-others");
    if (a.others.length) {
      foot.appendChild(el("span", __("Další AP za období:"), "muted"));
      for (const o of a.others) { const t = el("span", null, "cv-other"); t.append(el("b", `${o.ap} ${o.radio}`), el("span", ` ${o.band ? o.band.replace(".", ",") + " GHz · " : ""}${o.times}×${o.last_signal != null ? " · " + o.last_signal + " dBm" : ""}`, o.last_signal != null && o.last_signal <= -75 ? "bad" : "muted")); foot.appendChild(t); }
    }
    main.appendChild(cvPanel(`AP ${a.name || ""}`, [cvStat(null, __("Rádio"), `${a.radio}${a.channel ? " · " + __("kanál") + " " + a.channel : ""}`), cvStat("cli", __("Klientů"), String(a.clients)),
      rt.length ? cvStat("act", __("Provoz rádia"), fmtBps(rt[rt.length - 1][1])) : null, a.channel ? cvStat(null, __("Cizích sítí na kanálu"), String(a.foreign)) : null],
      cvChart({ cursors: cv.cursors, label: __("Počet klientů a provoz rádia AP"), from, until, marks, right: [String(cmax), String(Math.round(cmax / 2)), "0"],
        series: [{ pts: rt, lo: 0, hi: rmax, cls: "act", fill: true, gap: 4 * 3600000 }, { pts: cl, lo: 0, hi: cmax, cls: "cli", step: true, gap: cv.hours > 48 ? 3 * 3600000 : 20 * 60000 }] }), a.others.length ? foot : null));
  }
  // lokalita
  const sp = d.site.points, rtt = sp.filter((p) => p.rtt != null).map((p) => [ms(p.at), p.rtt]), loss = sp.map((p) => [ms(p.at), p.loss || 0]);
  const rmx = Math.max(20, ...rtt.map((p) => p[1])), lastR = rtt.length ? rtt[rtt.length - 1][1] : null, lastL = loss.length ? loss[loss.length - 1][1] : null;
  main.appendChild(cvPanel(__("Lokalita"), [cvStat("rtt", __("Odezva"), lastR == null ? "–" : `${Math.round(lastR)} ms`), cvStat("loss", __("Ztrátovost"), lastL == null ? "–" : `${Math.round(lastL)} %`),
    cvStat("sig", __("Dostupnost"), d.site.availability == null ? "–" : `${d.site.availability} %`)],
    sp.length ? cvChart({ cursors: cv.cursors, label: __("Odezva a ztrátovost internetu"), from, until, right: [`${Math.round(rmx)} ms`, String(Math.round(rmx / 2)), "0"],
      series: [{ pts: rtt, lo: 0, hi: rmx, cls: "rtt", gap: cv.hours > 48 ? 3 * 3600000 : 20 * 60000, fmt: (v) => `${Math.round(v)} ms` }, { pts: loss, lo: 0, hi: 100, cls: "loss", gap: cv.hours > 48 ? 3 * 3600000 : 20 * 60000, fmt: (v) => `${Math.round(v)} %` }] }) : null,
    sp.length ? null : el("p", __("Měření internetu zatím nemá data (potřebuje bránu s rolí Brána)."), "muted small")));
  // connection record / traffic
  const log = el("section", null, "cv-panel cv-log"), seg = el("div", null, "seg");
  for (const [k, lab] of [["log", __("Záznam připojení")], ["flow", __("Provoz (NetFlow)")]]) { const b = el("button", lab, cv.tab === k ? "active" : ""); b.type = "button"; b.addEventListener("click", () => { cv.tab = k; cvRender(); }); seg.appendChild(b); }
  const edit = actBtn(__("Karta klienta"), () => { const full = cv.clients.find((x) => x.mac === c.mac); if (full) openClient(full); }, "small secondary");
  const lh = el("div", null, "cv-ph"); lh.append(seg, edit); log.appendChild(lh);
  if (cv.tab === "log") {
    for (const f of j.findings || []) if (f.severity !== "ok") log.appendChild(drillLine(f.severity, f.text.charAt(0).toUpperCase() + f.text.slice(1), f.fix, []));
    if (!evs.length) log.appendChild(el("p", c.ssid || j.samples.length ? __("Za zvolené období žádné přechody ani odpojení.") : __("Klient na kabelu – záznam Wi-Fi připojení se ho netýká."), "muted wl-note"));
    else {
      const t = el("table", null, "so-t");
      for (const e of evs.slice(0, 200)) { const tr = el("tr"); tr.append(el("td", e.text, "cv-ev " + e.kind), el("td", new Date(e.at).toLocaleString(LOCALE), "muted cv-when")); t.appendChild(tr); cv.logRows.push({ tr, t: new Date(e.at).getTime() }); }
      log.appendChild(t);
    }
  } else {
    const fl = cv.extra.flow;
    if (!fl || !fl.total || !fl.total.flows) log.appendChild(el("p", c.ip ? __("Pro tohoto klienta nejsou data z brány. Sběr provozu (NetFlow) zapneš v Aktivita → Provoz.") : __("Klient nemá známou IP adresu."), "muted wl-note"));
    else {
      const tot = (r) => r.up + r.down;
      setBlock(log, __("Služby"), "rules", [__("Služba"), __("Staženo"), __("Odesláno")], fl.services.map((x) => [x.name === "ostatní" ? __("ostatní") : x.name, fmtBytes(x.down), fmtBytes(x.up)]), [], "");
      setBlock(log, __("Kam provoz směřuje"), "globe", [__("Adresa"), __("Služba"), __("Celkem")], fl.peers.map((x) => [x.ip, x.service, fmtBytes(tot(x))]), [], "");
    }
  }
  main.appendChild(log);
  cvCursor(cv.at);
}
// client timeline: a shared component; moving in time shows the cursor in the charts and the nearest event in the record.
// Charts cover 24 h; when the axis goes further into the past, they extend themselves to 48 h and then to 7 days.
function cvTimeline(evs) {
  if (!cv.ax) cv.ax = timeAxis($("cv-tl"), {
    prefix: "cv-ax", maxHours: 168, title: __("Tažením, kolečkem nebo klikem se posuneš v čase; klik na čas nahoře = zpět na teď"),
    text: (e) => e.text, sev: (e) => (e.kind === "down" || e.kind === "fail" ? "critical" : "info"),
    onTime: (t) => {
      const back = t ? (Date.now() - t) / 3600000 : 0, h = back < 22 ? 24 : back < 46 ? 48 : 168;
      cv.at = t;
      if (h !== cv.hours && cv.sel) { cv.hours = h; cvSelect(cv.sel); } else cvCursor(t);
    },
  });
  cv.ax.setEvents(evs);
}
// time cursor: the timeline, all analysis charts and the nearest event in the record
function cvCursor(t) {
  cv.at = t;
  for (const f of cv.cursors || []) f(t);
  let best = null;
  if (t != null) for (const r of cv.logRows || []) if (!best || Math.abs(r.t - t) < Math.abs(best.t - t)) best = r;
  const tol = cv.hours * 3600000 * 0.02;
  for (const r of cv.logRows || []) r.tr.className = r === best && Math.abs(r.t - t) <= tol ? "cur" : "";
}
// hiding analysis columns (filters, client list): a tab on the column's right edge, the choice is remembered
for (const [k, show, hide] of [["side", __("Zobrazit filtry"), __("Skrýt filtry")], ["list", __("Zobrazit seznam klientů"), __("Skrýt seznam klientů")]]) {
  const b = $("cv-tog-" + k), box = $("clv-wrap"), key = "mtc.cv." + k;
  const set = (on) => {
    box.className = box.className.split(" ").filter((x) => x && x !== "no" + k).concat(on ? [] : ["no" + k]).join(" ");
    b.textContent = on ? "‹" : "›"; b.title = on ? hide : show; b.setAttribute("aria-label", b.title); b.setAttribute("aria-expanded", on ? "true" : "false");
  };
  b.addEventListener("click", () => {
    const on = box.className.split(" ").includes("no" + k); set(on);
    try { localStorage.setItem(key, on ? "1" : "0"); } catch (_e) { /* convenience only */ }
  });
  try { if (localStorage.getItem(key) === "0") set(false); } catch (_e) { /* convenience only */ }
}
$("cv-q").addEventListener("input", () => { cv.q = $("cv-q").value.trim(); cvRenderList(); });
$("cv-clear").addEventListener("click", () => { for (const [g] of CV_GROUPS) cv.f[g].clear(); cv.q = ""; $("cv-q").value = ""; cvRenderList(); });

// --- Traffic: selected devices, traffic on ports and who with whom (port counters + NetFlow from the gateway) ---------------
// On the left what to watch (devices, port type, network, state, direction), next to it a uniform timeline, in the middle the edge chart,
// the port table and cards from flows, on the right the selected port. The range is 24 h ending at the axis time (live = now); dragging
// in the chart selects a narrower range.
const flowv = { data: null, pt: null, client: null, group: null, from: null, to: null, at: null, seq: 0,
  dev: new Set(), role: new Set(), vlan: new Set(), state: new Set(), dir: "both", q: "", sort: "util", split: false,
  port: null, portData: null, more: false };
const PT_ROLE = { wan: __("internet (WAN)"), infra: __("mezi zařízeními"), ap: __("k AP"), client: __("ke klientům"), none: __("nic nepřipojeno") };
const PT_STATE = { hot: __("využití nad 70 %"), err: __("s chybami nebo dropy"), down: __("bez linky"), idle: __("bez provozu") };
const PT_DIR = [["both", __("oba směry")], ["down", __("stažení")], ["up", __("odeslání")]];
function ptWindow() {
  if (flowv.from && flowv.to) return [new Date(flowv.from).getTime(), new Date(flowv.to).getTime()];
  const end = flowv.at || Date.now();
  return [end - 24 * 3600000, end];
}
function ptRoleKey(p) { return p.role === "uplink" ? "infra" : p.role; }
function ptStates(p) {
  const out = [];
  if ((p.util || 0) >= 70) out.push("hot");
  if (p.errors || p.drops) out.push("err");
  if (!p.running) out.push("down");
  else if (!p.down_bytes && !p.up_bytes) out.push("idle");
  return out;
}
function ptVlans(p) { return [...new Set([p.pvid, ...(p.tagged || [])].filter((v) => v != null))]; }
async function loadFlow() {
  if (!tenantId || !siteId()) return;
  const site = siteId(), box = $("flow-body"), seq = ++flowv.seq;
  if (!flowv.data && !flowv.pt) { box.textContent = ""; box.appendChild(el("p", __("Načítám provoz…"), "muted wl-note")); }
  if (flowv.group && !grpVisible().some((g) => g.id === flowv.group)) flowv.group = null;   // a group of another site
  if (flowv.site !== site) { flowv.site = site; flowv.dev.clear(); flowv.port = null; flowv.portData = null; flowv.at = null; flowv.from = flowv.to = null; }
  ptAxis(site);
  const [a, b] = ptWindow(), iso = (t) => encodeURIComponent(new Date(t).toISOString());
  const custom = flowv.at || (flowv.from && flowv.to);
  const span = custom ? `&from=${iso(a)}&to=${iso(b)}` : "";
  const hours = custom ? Math.min(720, Math.max(24, Math.ceil((Date.now() - a) / 3600000) + 1)) : 24;
  const dev = flowv.dev.size ? `&dev=${[...flowv.dev].join(",")}` : "";
  const q = (flowv.client ? `&client=${encodeURIComponent(flowv.client)}` : "") + (flowv.group ? `&group=${flowv.group}` : "") + span + dev;
  let d = null, pt = null, err = null;
  try {
    [d, pt] = await Promise.all([
      api("GET", `/tenants/${tenantId}/sites/${site}/traffic?hours=${hours}` + q).catch((e) => { err = e.message; return null; }),
      api("GET", `/tenants/${tenantId}/sites/${site}/port-traffic` + (span + dev ? "?" + (span + dev).slice(1) : "")).catch(() => null),
      groupsCache.length ? null : loadGroups()]);
  } catch (e) { err = e.message; }
  if (site !== siteId() || seq !== flowv.seq) return;
  flowv.data = d; flowv.pt = pt;
  if (!d && !pt) { box.textContent = ""; box.appendChild(el("p", err || __("Provoz se nepodařilo načíst."), "muted wl-note")); return; }
  renderPtFacets(); renderFlow();
  if (flowv.port) loadPtPort(); else $("pt-port").hidden = true;
}
// section timeline: the same as in the map, ports and log; moving in time recomputes the range
function ptAxis(site) {
  if (flowv.ax && flowv.axFor === site) return;
  flowv.axFor = site;
  flowv.ax = timeAxis($("pt-tl"), {
    prefix: "pt-ax", maxHours: 24 * 30, title: __("Tažením, kolečkem nebo klikem se posuneš v čase – provoz se ukáže za 24 h do té chvíle"),
    load: (back) => api("GET", `/tenants/${tenantId}/sites/${site}/timeline?hours=24${back ? "&back=" + back : ""}&limit=3000&cats=alert,port`),
    text: (e) => tlText(e), sev: (e) => e.sev,
    onTime: (t) => { flowv.at = t; flowv.from = flowv.to = null; loadFlow(); },
  });
}
async function flowToggle(g, on) {
  const text = on
    ? __`Zapnout sběr provozu na bráně ${g.name}?\n\nBrána začne posílat přehled spojení (NetFlow) tunelem na controller. Uvidíš, který klient kolik přenesl, kam a jakou službou – ne obsah. Na bráně se zapne traffic-flow a přidá cíl; nic jiného se nemění.`
    : __`Vypnout sběr provozu na bráně ${g.name}?\n\nNasbíraná data zůstanou do konce doby uchování.`;
  if (!(await ask(text, on ? __("Zapnout") : __("Vypnout")))) return;
  try {
    await api("POST", `/tenants/${tenantId}/devices/${g.id}/flow`, { enabled: on });
    msg(on ? __`${g.name}: sběr provozu se zapíná, první data do několika minut` : __`${g.name}: sběr provozu se vypíná`);
    loadFlow();
  } catch (e) { msg(e.message, true); }
}
// left panel: devices (the selection goes to the server), port type, network, state and direction (they filter the table)
function renderPtFacets() {
  const box = $("pt-facets"), pt = flowv.pt; box.textContent = "";
  const ports = (pt && pt.ports) || [];
  const group = (title, items, set, reload) => {
    if (!items.length) return;
    const g = el("div", null, "lg-facet"); g.appendChild(el("div", title, "lg-fh"));
    for (const [k, label, n] of items) {
      const row = el("label", null, "lg-fi"), cb = el("input"); cb.type = "checkbox"; cb.checked = set.has(k);
      cb.addEventListener("change", () => {
        if (cb.checked) set.add(k); else set.delete(k);
        flowv.more = false;
        if (reload) { flowv.port = null; loadFlow(); } else { renderPtFacets(); renderFlow(); }
      });
      row.append(cb, el("span", label), el("span", n == null ? "" : String(n), "muted"));
      g.appendChild(row);
    }
    box.appendChild(g);
  };
  const ROLE = { gateway: __("brána"), switch: __("switch"), ap: __("AP"), ptp: __("spoj") };
  group(__("Zařízení"), ((pt && pt.devices) || []).map((d) => [d.id, d.name, ROLE[d.role] || ""]), flowv.dev, true);
  const cnt = (f) => { const m = {}; for (const p of ports) for (const k of f(p)) m[k] = (m[k] || 0) + 1; return m; };
  const roles = cnt((p) => [ptRoleKey(p)]), vl = cnt(ptVlans), stc = cnt(ptStates);
  group(__("Typ portu"), Object.keys(PT_ROLE).filter((k) => roles[k] || flowv.role.has(k)).map((k) => [k, PT_ROLE[k], roles[k] || 0]), flowv.role);
  group(__("Síť (VLAN)"), Object.keys(vl).map(Number).sort((x, y) => x - y).map((v) => [v, "VLAN " + v, vl[v]]), flowv.vlan);
  group(__("Stav portu"), Object.keys(PT_STATE).map((k) => [k, PT_STATE[k], stc[k] || 0]), flowv.state);
  const g = el("div", null, "lg-facet"); g.appendChild(el("div", __("Směr"), "lg-fh"));
  const seg = el("div", null, "seg pt-dir");
  for (const [k, lab] of PT_DIR) {
    const b = el("button", lab, flowv.dir === k ? "active" : ""); b.type = "button";
    b.addEventListener("click", () => { flowv.dir = k; renderPtFacets(); renderFlow(); }); seg.appendChild(b);
  }
  g.appendChild(seg); box.appendChild(g);
  if (pt) box.appendChild(el("p", pt.resolution === "1h" ? __("Úsek z hodinových součtů") : __("Úsek z 5minutových vzorků"), "muted small"));
}
function ptFiltered() {
  const q = flowv.q.toLowerCase();
  return ((flowv.pt && flowv.pt.ports) || []).filter((p) =>
    (!flowv.role.size || flowv.role.has(ptRoleKey(p)))
    && (!flowv.vlan.size || ptVlans(p).some((v) => flowv.vlan.has(v)))
    && (!flowv.state.size || ptStates(p).some((s) => flowv.state.has(s)))
    && (!q || [p.device, p.port, p.comment, p.connected && p.connected.name, p.connected && p.connected.ip, p.connected && p.connected.mac]
      .some((x) => x && String(x).toLowerCase().includes(q))));
}
const PT_SORT = {
  util: (p) => -(p.util || 0) * 1e15 - (p.down_bytes + p.up_bytes),
  down: (p) => -p.down_peak, up: (p) => -p.up_peak, err: (p) => -(p.errors + p.drops),
  port: (p) => 0,
};
function ptSpark(vals) {
  const W = 84, H = 18, mx = Math.max(1, ...vals);
  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, class: "pt-spark", "aria-hidden": "true" });
  if (vals.length > 1) svg.appendChild(svgEl("polyline", { points: vals.map((v, i) => `${(i * W / (vals.length - 1)).toFixed(1)},${(H - 1 - (H - 2) * v / mx).toFixed(1)}`).join(" ") }));
  return svg;
}
function ptUtil(u) {
  const s = el("span", null, "pt-util" + (u >= 85 ? " bad" : u >= 70 ? " warn" : ""));
  const bar = el("span", null, "pt-ubar"), fill = el("i"); fill.style.width = Math.min(100, u || 0) + "%"; bar.appendChild(fill);
  s.append(bar, el("b", u == null ? "–" : u + " %")); return s;
}
// edge chart (gateway WAN, otherwise uplinks of the selected devices); dragging selects a narrower range
function ptChart(pt) {
  const [a, b] = [new Date(pt.from).getTime(), new Date(pt.to).getTime()];
  const pick = (pts) => pts.map((p) => [new Date(p.t).getTime(), p]);
  let series;
  const want = (k) => flowv.dir === "both" || flowv.dir === k;
  if (flowv.split && Object.keys(pt.per_device || {}).length > 1) {
    const cls = ["cli", "act", "sig", "rtt", "loss"], names = Object.fromEntries((pt.devices || []).map((d) => [d.id, d.name]));
    series = Object.entries(pt.per_device).map(([id, pts], i) => ({ id, name: names[id] || id, cls: cls[i % cls.length],
      pts: pick(pts).map(([t, p]) => [t, (want("down") ? p.down : 0) + (want("up") ? p.up : 0)]) }));
  } else {
    series = [];
    if (want("down")) series.push({ name: __("stažení"), cls: "cli", fill: true, pts: pick(pt.series).map(([t, p]) => [t, p.down]) });
    if (want("up")) series.push({ name: __("odeslání"), cls: "act", pts: pick(pt.series).map(([t, p]) => [t, p.up]) });
  }
  const mx = Math.max(1, ...series.flatMap((s) => s.pts.map((q) => q[1])));
  for (const s of series) { s.lo = 0; s.hi = mx; s.gap = 30 * 60000; s.fmt = (v) => s.name + " " + fmtBps(v); }
  const svg = cvChart({ label: __("Provoz v čase"), from: a, until: b, right: [fmtBps(mx), fmtBps(mx / 2), "0"], series, cursors: [] });
  const wrap = el("div", null, "pt-chart"), sel = el("div", null, "pt-sel"); sel.hidden = true;
  wrap.append(svg, sel);
  const X0 = 6 / 760, X1 = 720 / 760;
  const frac = (ev) => { const r = svg.getBoundingClientRect(); return Math.min(1, Math.max(0, ((ev.clientX - r.left) / (r.width || 1) - X0) / (X1 - X0))); };
  const show = (f0, f1) => { sel.hidden = false; sel.style.left = ((X0 + f0 * (X1 - X0)) * 100) + "%"; sel.style.width = ((f1 - f0) * (X1 - X0) * 100) + "%"; };
  let drag = null;
  svg.addEventListener("pointerdown", (ev) => { drag = frac(ev); if (svg.setPointerCapture) svg.setPointerCapture(ev.pointerId); });
  svg.addEventListener("pointermove", (ev) => { if (drag != null) { const f = frac(ev); show(Math.min(drag, f), Math.max(drag, f)); } });
  svg.addEventListener("pointerup", (ev) => {
    if (drag == null) return;
    const f = frac(ev), f0 = Math.min(drag, f), f1 = Math.max(drag, f); drag = null;
    if (f1 - f0 < 0.01) { sel.hidden = true; return; }                       // a mere click selects nothing
    const step = 300000;
    flowv.from = new Date(Math.floor((a + f0 * (b - a)) / step) * step).toISOString();
    flowv.to = new Date(Math.ceil((a + f1 * (b - a)) / step) * step).toISOString();
    loadFlow();
  });
  const lg = el("div", null, "cv-stats pt-legend");
  for (const s of series) lg.appendChild(cvStat(s.cls, s.name, ""));
  lg.appendChild(el("span", __("součet hran vybraných zařízení – provoz přes dva switche se nepočítá dvakrát · tažením v grafu vybereš úsek"), "muted small"));
  if (Object.keys(pt.per_device || {}).length > 1) {
    const t = el("button", flowv.split ? __("Sečíst zařízení") : __("Rozložit po zařízeních"), "ux-link"); t.type = "button";
    t.addEventListener("click", () => { flowv.split = !flowv.split; renderFlow(); }); lg.appendChild(t);
  }
  wrap.appendChild(lg);
  return wrap;
}
// port table: sorted by utilization (or the chosen column), click → port on the right, click on connected → client/device
// optional port table columns (Port, Connected and Utilization always stay); the choice is remembered in the browser
const PTT_COLS = [["dev", __("Zařízení")], ["net", __("Síť")], ["down", __("↓ špička")], ["up", __("↑ špička")], ["spark", __("Průběh")], ["err", __("Chyby")]];
function ptHidden() {
  if (!flowv.hide) { let v = []; try { v = JSON.parse(localStorage.getItem("mtc.pt.hide") || "[]"); } catch (_e) { v = []; } flowv.hide = new Set(Array.isArray(v) ? v : []); }
  return flowv.hide;
}
function ptColsMenu(ev) {
  const hid = ptHidden();
  ctxMenu(ev, __("Sloupce tabulky portů"), PTT_COLS.map(([k, lab]) => ({ label: lab, checked: !hid.has(k), act: () => {
    if (hid.has(k)) hid.delete(k); else hid.add(k);
    try { localStorage.setItem("mtc.pt.hide", JSON.stringify([...hid])); } catch (_e) { /* only for this window */ }
    renderFlow();
  } })));
}
function ptTable(rows) {
  const sec = el("section", null, "so-block pt-ports"), h = el("div", null, "so-h");
  const hid = ptHidden(), show = (k) => !hid.has(k) && !(k === "down" && flowv.dir === "up") && !(k === "up" && flowv.dir === "down");
  const cb = el("button", hid.size ? __`Sloupce (${PTT_COLS.length - hid.size}/${PTT_COLS.length})` : __("Sloupce"), "ux-link pt-colbtn"); cb.type = "button";
  cb.title = __("Skrýt nebo ukázat sloupce"); cb.setAttribute("aria-haspopup", "menu");
  cb.addEventListener("click", (ev) => ptColsMenu(ev));
  h.append(el("b", __("Provoz na portech")), el("span", __`${rows.length} portů`, "muted"), cb);
  sec.appendChild(h);
  if (!rows.length) { sec.appendChild(el("p", flowv.pt && flowv.pt.ports.length ? __("Filtrům neodpovídá žádný port.") : __("Pro vybraná zařízení zatím nejsou čítače portů – přibudou s další inventurou."), "muted small")); return sec; }
  const wrap = el("div", null, "ptable-wrap"), t = el("table", null, "pt-table"), thead = el("thead"), hr = el("tr");
  // [column key, sorting, label]
  const cols = [["dev", "", __("Zařízení")], ["port", "port", __("Port")], ["who", "", __("Připojeno")], ["net", "", __("Síť")], ["down", "down", __("↓ špička")],
    ["up", "up", __("↑ špička")], ["util", "util", __("Využití")], ["spark", "", __("Průběh")], ["err", "err", __("Chyby")]].filter(([k]) => show(k));
  for (const [, k, lab] of cols) {
    const th = el("th", lab);
    if (k) {
      th.className = "sortable" + (flowv.sort === k ? " sorted" : ""); th.title = __("Seřadit");
      th.addEventListener("click", () => { flowv.sort = k; renderFlow(); });
    }
    hr.appendChild(th);
  }
  thead.appendChild(hr); t.appendChild(thead);
  const tb = el("tbody");
  const f = PT_SORT[flowv.sort] || PT_SORT.util;
  const sorted = flowv.sort === "port" ? rows : rows.slice().sort((x, y) => f(x) - f(y));
  const shown = flowv.more ? sorted : sorted.slice(0, 60);
  for (const p of shown) {
    const key = p.device_id + "|" + p.port, tr = el("tr", null, "lg-row" + (flowv.port === key ? " sel" : ""));
    tr.addEventListener("click", () => { flowv.port = key; renderFlow(); loadPtPort(); });
    const cell = {};
    cell.dev = () => el("td", p.device, "muted");
    cell.port = () => { const td = el("td"); td.append(el("b", p.port), el("span", p.rate ? " · " + p.rate.replace("bps", "") : "", "muted")); if (p.comment) td.title = p.comment; return td; };
    cell.who = () => {
      const td = el("td"), c = p.connected;
      if (c) {
        const a = el("button", (p.role === "uplink" || p.role === "infra" ? "→ " : "") + c.name, "ux-link"); a.type = "button";
        a.addEventListener("click", (ev) => {
          if (ev && ev.stopPropagation) ev.stopPropagation();
          const dv = c.managed && devicesCache.find((x) => x.identity === c.name);
          if (dv) openDetail(dv.id); else if (c.mac) jumpClient(c.mac, { mac: c.mac, ip: c.ip, hostname: c.name });
        });
        td.appendChild(a);
      } else td.appendChild(el("span", p.role === "wan" ? PT_ROLE.wan : "–", "muted"));
      return td;
    };
    cell.net = () => el("td", p.tagged && p.tagged.length ? __("trunk") : p.pvid != null ? "VLAN " + p.pvid : "–");
    cell.down = () => el("td", fmtBps(p.down_peak));
    cell.up = () => el("td", fmtBps(p.up_peak));
    cell.util = () => { const td = el("td"); td.appendChild(ptUtil(p.util)); return td; };
    cell.spark = () => { const td = el("td"); td.appendChild(ptSpark(p.spark || [])); return td; };
    cell.err = () => el("td", p.errors || p.drops ? [p.errors ? __`${fmtCount(p.errors)} chyb` : "", p.drops ? __`${fmtCount(p.drops)} dropů` : ""].filter(Boolean).join(" · ") : "–", p.errors ? "pt-bad" : p.drops ? "pt-warn" : "muted");
    tr.append(...cols.map(([k]) => cell[k]()));
    tb.appendChild(tr);
  }
  t.appendChild(tb); wrap.appendChild(t); sec.appendChild(wrap);
  if (sorted.length > shown.length) {
    const m = el("button", __`Zobrazit všech ${sorted.length}`, "small secondary"); m.type = "button";
    m.addEventListener("click", () => { flowv.more = true; renderFlow(); }); sec.appendChild(m);
  }
  sec.appendChild(el("p", __("Špička = nejvyšší 5minutový průměr v úseku; využití = špička proti rychlosti linky. Stažení je směr k připojenému zařízení, u WAN a uplinků směr dovnitř."), "muted small"));
  return sec;
}
function renderFlow() {
  const box = $("flow-body"), d = flowv.data, pt = flowv.pt; box.textContent = "";
  const head = el("div", null, "fl-head");
  if (grpVisible().length) {
    const gs = el("select"); gs.setAttribute("aria-label", __("Skupina"));
    for (const [v, lab] of [["", __("Všechny skupiny")], ...grpVisible().map((g) => [g.id, g.name])]) { const o = el("option", lab); o.value = v; o.selected = v === (flowv.group || ""); gs.appendChild(o); }
    gs.addEventListener("change", () => { flowv.group = gs.value || null; loadFlow(); });
    head.appendChild(gs);
  }
  for (const g of (d && d.gateways) || []) {
    const st = el("span", null, "fl-gw");
    st.append(el("i", "", "dz-dot " + (g.enabled ? (g.last_hour ? "ok" : "warn") : "")), document.createTextNode(" " + g.name + " · " + (g.enabled ? (g.last_hour ? __("sbírá") + (g.flows_per_s ? " · " + __`${g.flows_per_s} toků/s` : "") : __("zapnuto, čeká na data")) : __("sběr vypnutý"))));
    if (canManage()) st.appendChild(actBtn(g.enabled ? __("Vypnout") : __("Zapnout sběr"), () => flowToggle(g, !g.enabled), g.enabled ? "small secondary" : "small"));
    head.appendChild(st);
  }
  box.appendChild(head);
  // active filters as tags with a cross
  const chips = el("div", null, "fl-filter");
  const chip = (text, clear) => { const c = el("span", null, "fl-chip"), x = el("button", "×", "grp-x"); x.type = "button"; x.title = __("zrušit filtr"); x.setAttribute("aria-label", x.title); x.addEventListener("click", clear); c.append(el("b", text), x); chips.appendChild(c); };
  const fdt = (t) => new Date(t).toLocaleString(LOCALE, { day: "numeric", month: "numeric", hour: "2-digit", minute: "2-digit" });
  if (flowv.client) chip(__`Klient ${flowv.client}`, () => { flowv.client = null; loadFlow(); });
  if (flowv.from && flowv.to) chip(__`Úsek ${fdt(flowv.from)} – ${fdt(flowv.to)}`, () => { flowv.from = flowv.to = null; loadFlow(); });
  else if (flowv.at) chip(__`24 h do ${fdt(flowv.at)}`, () => { flowv.at = null; if (flowv.ax) flowv.ax.live(); loadFlow(); });
  if (flowv.dev.size && pt) chip(pt.devices.filter((x) => flowv.dev.has(x.id)).map((x) => x.name).join(", "), () => { flowv.dev.clear(); flowv.port = null; loadFlow(); });
  for (const k of flowv.role) chip(PT_ROLE[k], () => { flowv.role.delete(k); renderPtFacets(); renderFlow(); });
  for (const k of flowv.state) chip(PT_STATE[k], () => { flowv.state.delete(k); renderPtFacets(); renderFlow(); });
  for (const v of flowv.vlan) chip("VLAN " + v, () => { flowv.vlan.delete(v); renderPtFacets(); renderFlow(); });
  if (chips.children.length) box.appendChild(chips);
  // traffic detections have one place: Firewall → Security; here only a count with a link
  if (d && (d.findings || []).length) {
    const crit = d.findings.some((f) => f.severity === "critical");
    const b = el("button", null, "fl-findlink " + (crit ? "critical" : "warning")); b.type = "button";
    b.append(el("i", "", "dz-dot " + (crit ? "bad" : "warn")), el("b", __`${d.findings.length} zjištění z provozu`), el("span", __("Firewall → Zabezpečení →"), "muted"));
    b.addEventListener("click", () => openSub("firewall", "sec"));
    box.appendChild(b);
  }
  // summary: from edge counters (always), clients from flows (when collected)
  const t = pt && pt.totals, kpi = el("div", null, "pt-kpi");
  const tile = (lab, val, cls) => { const k = el("div", null, cls || ""); k.append(el("span", lab, "muted"), el("b", val)); kpi.appendChild(k); };
  if (t) {
    tile(__("Staženo"), fmtBytes(t.down)); tile(__("Odesláno"), fmtBytes(t.up)); tile(__("Špička"), fmtBps(t.peak));
    tile(__("Porty nad 70 %"), String(t.hot), t.hot ? "warn" : ""); tile(__("Porty s chybami"), String(t.errors), t.errors ? "bad" : "");
  }
  if (d && d.total && d.total.flows) tile(__("Klientů"), String(d.total.clients));
  if (kpi.children.length) box.appendChild(kpi);
  if (pt) {
    const sec = el("section", null, "so-block pt-sum");
    if (pt.series.length) sec.appendChild(ptChart(pt));
    else sec.appendChild(el("p", __("Pro vybraná zařízení není hrana do internetu ani uplink s čítači – vyber bránu nebo switch s uplinkem."), "muted small"));
    box.appendChild(sec);
    box.appendChild(ptTable(ptFiltered()));
  }
  // who with whom: from the gateway flows
  if (d) renderFlowCards(box, d);
}
function renderFlowCards(box, d) {
  const on = d.gateways.filter((g) => g.enabled);
  if (!d.gateways.length) { box.appendChild(el("p", __("Kdo kolik přenesl a kam se zjistí z toků (NetFlow) brány. Tahle lokalita nemá spravované zařízení s rolí Brána."), "muted wl-note")); return; }
  if (!on.length && !d.total.flows) {
    box.appendChild(el("p", __("Sběr provozu je vypnutý. Po zapnutí brána posílá přehled spojení (NetFlow) tunelem na controller a tady uvidíš, který klient kolik přenesl, kam a jakou službou. Obsah provozu se nesleduje."), "muted wl-note"));
    box.appendChild(el("p", __("Brána vidí jen provoz, který přes ni prochází – provoz mezi zařízeními ve stejné síti ne."), "muted wl-note"));
    return;
  }
  if (on.some((g) => !g.last_hour)) box.appendChild(el("div", "▲ " + __("Brána má sběr zapnutý, ale data zatím nepřišla. První součty se zapisují po 5 minutách. Když nepřijdou ani potom, koncentrátor nejspíš toky nepropouští – nahraj na něj znovu skript koncentrátoru z této verze."), "dz-banner"));
  const tot = (r) => r.up + r.down, none = __("Za zvolené období žádný provoz.");
  const row = el("div", null, "dz-row");
  const card = (title, sub, rows, cls) => {
    const c = el("section", null, "dz-card fl-card"), h = el("h3", title), b = el("div");
    if (sub) h.appendChild(el("small", sub, "muted"));
    if (rows.length) dashBars(b, rows, cls); else b.appendChild(el("p", none, "muted"));
    c.append(h, b); row.appendChild(c);
  };
  if (!flowv.client)
    card(__("Nejaktivnější klienti"), null, d.clients.map((c) => ({ name: c.hostname || c.mac || c.ip, value: tot(c), text: fmtBytes(tot(c)),
      title: `${c.ip} · ↓ ${fmtBytes(c.down)} · ↑ ${fmtBytes(c.up)} · ${c.flows.toLocaleString(LOCALE)} ${__("spojení")}`, act: () => { flowv.client = c.ip; loadFlow(); } })));
  // peer: the name the clients asked for (gateway DNS), a client of the same site, otherwise the address
  const peerName = (p) => (p.cc ? p.cc + " · " : "") + (p.domain || p.local || p.ip);
  const peerNet = (p) => [p.cc, p.asn].filter(Boolean).join(" · ");
  card(__("Kam provoz směřuje"), null, d.peers.map((p) => ({ name: peerName(p), value: tot(p), text: fmtBytes(tot(p)), title: `${p.name ? p.name + " · " : ""}${p.ip}${peerNet(p) ? " · " + peerNet(p) : ""} · ${p.service} · ↓ ${fmtBytes(p.down)} · ↑ ${fmtBytes(p.up)} · ${__`${p.clients} klientů`}` })), "tx");
  card(__("Služby"), null, d.services.map((s2) => ({ name: s2.name === "ostatní" ? __("ostatní") : s2.name, value: tot(s2), text: fmtBytes(tot(s2)), title: `↓ ${fmtBytes(s2.down)} · ↑ ${fmtBytes(s2.up)} · ${__`${s2.clients} klientů`}` })), "ok");
  box.appendChild(row);
  if (flowv.client) {
    // one client: comparison with a usual day and with whom it talked
    const b = d.baseline;
    if (b && b.days) {
      const odd = b.last24_up > 3 * b.day_up && b.last24_up - b.day_up > 100e6;
      const line = el("div", null, "fl-base" + (odd ? " warn" : ""));
      line.append(el("b", odd ? __("Odesílá výrazně víc než obvykle") : __("Proti obvyklému dni")),
        el("span", __`za 24 hodin odesláno ${fmtBytes(b.last24_up)}, staženo ${fmtBytes(b.last24_down)} · obvykle ${fmtBytes(b.day_up)} a ${fmtBytes(b.day_down)} za den` + (b.new_peers ? " · " + __`nových cílů: ${b.new_peers}` : "")));
      box.appendChild(line);
    }
    const when = (r) => { const f = (t) => new Date(t).toLocaleString(LOCALE, { day: "numeric", month: "numeric", hour: "2-digit", minute: "2-digit" }); return r.first === r.last ? f(r.first) : f(r.first) + " – " + f(r.last); };
    setBlock(box, __("S kým mluvil"), "globe", [__("Protistrana"), __("Adresa"), __("Země a síť"), __("Služba"), __("Staženo"), __("Odesláno"), __("Spojení"), __("Kdy")],
      (d.conversations || []).map((r) => {
        const who = el("span"); who.appendChild(el("b", r.name || r.local || r.ip));
        if (r.fresh) who.appendChild(el("span", __("nový cíl"), "pill warn"));
        return [who, r.name || r.local ? r.ip : "", peerNet(r) || (r.local ? __("v lokalitě") : ""), r.service, fmtBytes(r.down), fmtBytes(r.up), r.flows.toLocaleString(LOCALE), when(r)];
      }), [], none);
  }
  box.appendChild(el("p", __`Toky (kdo, kam, služba) se ukládají po 5 minutách ${d.five_keep_hours || 48} hodin, starší po hodinách; uchovávají se ${d.retention_days} dní. Klienti jsou přesně za úsek, cíle a služby za hodiny, do kterých zasahuje. Služba se odhaduje z portu.` + " " + (d.names ? __("Jména cílů jsou z DNS paměti brány – jen pro adresy, na které se klienti ptali přes bránu.") : __("Jména cílů vidí jen správce."))
    + " " + (d.geo ? __`Země a sítě: ${d.geo}.` : __("Země a sítě cílů se ukážou po nahrání databáze DB-IP (příkaz mtc-admin geoip-import).")), "muted small wl-note"));
}
// selected port panel: traffic in the range, who loads the port, links to Ports and Analysis
async function loadPtPort() {
  const box = $("pt-port"), key = flowv.port; if (!key) { box.hidden = true; return; }
  const [dev, port] = key.split("|"), site = siteId(), [a, b] = ptWindow(), iso = (t) => encodeURIComponent(new Date(t).toISOString());
  box.hidden = false;
  if (!flowv.portData || flowv.portData.key !== key) { box.textContent = ""; box.appendChild(el("p", __("Načítám port…"), "muted small")); }
  let d;
  try { d = await api("GET", `/tenants/${tenantId}/sites/${site}/port-traffic/port?device=${dev}&port=${encodeURIComponent(port)}&from=${iso(a)}&to=${iso(b)}`); }
  catch (e) { box.textContent = ""; box.appendChild(el("p", e.message, "muted small")); return; }
  if (flowv.port !== key || site !== siteId()) return;
  flowv.portData = { key, d };
  renderPtPort();
}
function renderPtPort() {
  const box = $("pt-port"), pd = flowv.portData; box.textContent = "";
  if (!pd) return;
  const d = pd.d, row = ((flowv.pt && flowv.pt.ports) || []).find((p) => p.device_id + "|" + p.port === pd.key) || {};
  const h = el("div", null, "pt-ph"), x = el("button", "×", "icon-btn"); x.type = "button"; x.title = __("Zavřít");
  x.addEventListener("click", () => { flowv.port = null; flowv.portData = null; box.hidden = true; renderFlow(); });
  h.append(el("b", `${row.device || ""} · ${d.port}`), row.util != null ? ptUtil(row.util) : el("span"), x);
  box.appendChild(h);
  const vl = d.tagged && d.tagged.length ? __`trunk (${d.tagged.join(", ")})` : d.pvid != null ? "VLAN " + d.pvid : "";
  box.appendChild(el("p", [d.rate, PT_ROLE[d.role === "uplink" ? "infra" : d.role], vl, d.connected ? "→ " + d.connected.name : ""].filter(Boolean).join(" · "), "muted small"));
  const last = d.series[d.series.length - 1];
  const kv = el("div", null, "pt-kpi small");
  for (const [lab, v] of [[__("↓ teď"), last ? fmtBps(last.down) : "–"], [__("↑ teď"), last ? fmtBps(last.up) : "–"], [__("↓ špička"), fmtBps(row.down_peak || 0)], [__("↑ špička"), fmtBps(row.up_peak || 0)]]) {
    const k = el("div"); k.append(el("span", lab, "muted"), el("b", v)); kv.appendChild(k);
  }
  box.appendChild(kv);
  if (d.series.length) {
    const t = (p) => new Date(p.t).getTime(), mx = Math.max(1, ...d.series.map((p) => Math.max(p.down, p.up)));
    box.appendChild(cvChart({ label: d.port, width: 300, from: new Date(d.from).getTime(), until: new Date(d.to).getTime(), right: [fmtBps(mx), fmtBps(mx / 2), "0"],
      series: [{ pts: d.series.map((p) => [t(p), p.down]), lo: 0, hi: mx, cls: "cli", fill: true, gap: 30 * 60000 },
        { pts: d.series.map((p) => [t(p), p.up]), lo: 0, hi: mx, cls: "act", gap: 30 * 60000 }] }));
  } else box.appendChild(el("p", __("V úseku bez vzorků."), "muted small"));
  box.appendChild(el("h4", __("Kdo port vytěžuje")));
  if (!d.clients.length) box.appendChild(el("p", d.connected && d.connected.source === "neighbor" ? __("Za portem je další zařízení – klienty uvidíš u něj.") : __("Na portu nebyl v úseku vidět žádný klient."), "muted small"));
  for (const c of d.clients.slice(0, 12)) {
    const r = el("button", null, "pt-cl"); r.type = "button";
    r.append(el("span", c.hostname || c.ip || c.mac), el("span", c.down != null ? fmtBytes(c.down + c.up) : c.ip || "", "muted"));
    r.addEventListener("click", () => jumpClient(c.mac, c)); box.appendChild(r);
  }
  if (d.clients.length > 12) box.appendChild(el("p", __`a ${d.clients.length - 12} dalších`, "muted small"));
  if (d.clients.length && !d.flows) box.appendChild(el("p", __("Objem po klientech se ukáže, když brána sbírá toky (NetFlow)."), "muted small"));
  const links = el("div", null, "pt-links");
  const go = (lab, fn) => { const b = el("button", lab, "ux-link"); b.type = "button"; b.addEventListener("click", fn); links.appendChild(b); };
  const ur = flowv.pt && flowv.pt.util_rule;
  if (ur) go(ur.enabled ? __`Upozorní, když je port nad ${ur.pct} % déle než ${ur.minutes} min – změnit…` : __("Upozornění na vytížený port je vypnuté – zapnout…"),
    () => openSub("firewall", "sec"));
  go(__("Port v Portech (nastavení, historie) →"), () => jumpPorts(d.device_id, d.port));
  const dv = devicesCache.find((x) => x.id === d.device_id);
  if (dv) go(__("Panel zařízení →"), () => openDetail(dv.id));
  box.appendChild(links);
}
$("pt-q").addEventListener("input", () => { flowv.q = $("pt-q").value.trim(); flowv.more = false; renderFlow(); });
$("pt-clear").addEventListener("click", () => {
  const reload = flowv.dev.size > 0;
  for (const s of [flowv.dev, flowv.role, flowv.vlan, flowv.state]) s.clear();
  flowv.q = ""; $("pt-q").value = ""; flowv.dir = "both";
  if (reload) loadFlow(); else { renderPtFacets(); renderFlow(); }
});

// --- Settings → Security: site score and findings (seccheck.py) ------------------------------------
const setsec = { data: null, sev: "all" };
const SEC_CATS = { exposure: __("Vystavení do internetu"), access: __("Přístup ke správě"), updates: __("Aktualizace"),
  backup: __("Zálohy"), time: __("Čas a logy"), controller: __("Účty controlleru") };
const SEC_LEVEL = { ok: __("V pořádku"), warning: __("Chce pozornost"), critical: __("Vážné nedostatky"), none: __("Zatím nezkontrolováno") };
const SEC_SEVS = [["all", __("Vše")], ["critical", __("Kritické")], ["warning", __("Varování")], ["info", __("Informace")]];
async function loadSetSecurity() {
  if (!tenantId || !siteId()) return;
  const site = siteId(), box = $("setsec-body");
  if (!setsec.data) { box.textContent = ""; box.appendChild(el("p", __("Kontroluji…"), "muted wl-note")); }
  let d = null, err = null;
  try { d = await api("GET", `/tenants/${tenantId}/sites/${site}/security`); } catch (e) { err = e.message; }
  if (site !== siteId()) return;
  setsec.data = d;
  if (!d) { box.textContent = ""; box.appendChild(el("p", err || __("Kontrolu se nepodařilo načíst."), "muted wl-note")); return; }
  renderSetSecurity();
}
function secLine(f, d) {
  const acts = [];
  if (d && f.fixable) acts.push(actBtn(d.managed === false ? __("Kopírovat příkazy") : f.fix_label, () => hardeningFix(d, [f.code]), "small"));
  else if (f.fix) acts.push(actBtn(__("Kopírovat příkaz"), () => copyText(f.fix, __("Příkaz")), "small secondary"));
  if (f.code === "mfa_missing") acts.push(actBtn(__("Uživatelé"), () => showView("users"), "small secondary"));
  if (d && f.category === "backup") acts.push(actBtn(__("Zálohy zařízení"), () => openSub("settings", "devbk"), "small secondary"));
  const hint = f.users ? f.users.join(", ") : f.fix ? __("Oprava: ") + f.fix : "";
  return drillLine(f.severity, f.text.charAt(0).toUpperCase() + f.text.slice(1), hint, acts);
}
// Traffic watch (NetFlow): switches and detection thresholds for the site
async function loadFlowWatch(box) {
  const site = siteId();
  let d;
  try { d = await api("GET", `/tenants/${tenantId}/sites/${site}/flow-watch`); } catch (e) { box.appendChild(el("p", e.message, "muted")); return; }
  if (site !== siteId()) return;
  box.textContent = "";
  box.appendChild(el("div", __("Hlídání provozu"), "so-h"));
  box.appendChild(el("p", __("Zjištění z toků brány (kdo s kým a kolik, ne obsah) a z čítačů portů. Nic neblokuje – jen hlásí."), "muted"));
  const v = Object.assign({}, d.settings), edit = canManage();
  const sw = (key, label, hint) => {
    const row = el("label", null, "poll-row"), c = el("input"); c.type = "checkbox"; c.checked = v[key]; c.disabled = !edit;
    c.addEventListener("change", () => { v[key] = c.checked; });
    const t = el("span", null, "poll-lab"); t.append(el("b", label), el("small", hint, "muted")); row.append(t, c); box.appendChild(row);
  };
  const num = (key, label, hint) => {
    const row = el("label", null, "poll-row"), i = el("input"); i.type = "number"; i.min = d.limits[key][0]; i.max = d.limits[key][1]; i.value = v[key]; i.disabled = !edit;
    i.addEventListener("input", () => { v[key] = Number(i.value); });
    const t = el("span", null, "poll-lab"); t.append(el("span", label), el("small", hint + " " + __`Výchozí ${d.defaults[key]}, rozsah ${d.limits[key][0]}–${d.limits[key][1]}.`, "muted")); row.append(t, i); box.appendChild(row);
  };
  sw("scan", __("Skenování sítě"), __("klient zkouší mnoho portů nebo adres"));
  num("scan_ports", __("Různých portů od jednoho klienta za 5 minut"), __("Nižší číslo = citlivější, víc planých poplachů."));
  num("sweep_peers", __("Různých adres na jednom portu za 5 minut"), __("Běžné služby (web, DNS, čas) se nepočítají."));
  sw("brute", __("Hádání hesla"), __("mnoho spojení z jedné adresy na vzdálenou správu (SSH, RDP, WinBox…)"));
  num("brute_flows", __("Spojení z jedné adresy na jeden port za 5 minut"), __("Zvyš, když ti to hlásí vlastní dohledový nebo zálohovací server."));
  sw("volume", __("Nezvyklý objem"), __("klient odeslal mnohem víc než obvykle"));
  num("volume_times", __("Kolikrát víc než obvyklý den"), "");
  num("volume_extra_mb", __("A zároveň aspoň o tolik MB víc"), __("Aby se nehlásily malé rozdíly u klientů, kteří skoro nic neposílají."));
  sw("port_util", __("Vytížený port"), __("port dlouho jede skoro na maximum linky (z čítačů portů, funguje i bez sběru toků)"));
  num("port_util_pct", __("Využití linky aspoň (%)"), __("Počítá se průměr každého 5minutového vzorku, ne krátké špičky."));
  num("port_util_min", __("Déle než (minut)"), "");
  sw("pool_full", __("Zaplněný DHCP pool"), __("pool DHCP serveru je skoro plný – noví klienti nedostanou adresu (Klienti → Adresy)"));
  num("pool_full_pct", __("Obsazeno aspoň (%)"), "");
  if (!edit) return;
  const acts = el("div", null, "poll-acts");
  acts.append(actBtn(__("Uložit"), async () => {
    try { await api("PUT", `/tenants/${tenantId}/sites/${site}/flow-watch`, v); msg(__("Hlídání provozu uloženo")); loadFlowWatch(box); } catch (e) { msg(e.message, true); }
  }, "primary"), actBtn(__("Výchozí hodnoty"), async () => {
    try { await api("PUT", `/tenants/${tenantId}/sites/${site}/flow-watch`, {}); loadFlowWatch(box); } catch (e) { msg(e.message, true); }
  }, "secondary"), el("span", __("Nové prahy začnou platit do minuty."), "muted small"));
  box.appendChild(acts);
}

function renderSetSecurity() {
  const box = $("setsec-body"), d = setsec.data; box.textContent = "";
  if (!d) return;
  const head = el("section", null, "so-block sec-head");
  const sc = el("div", d.score == null ? "–" : String(d.score), "sec-score " + d.level);
  const info = el("div", null, "sec-info");
  info.appendChild(el("b", SEC_LEVEL[d.level] || ""));
  const c = d.counts;
  info.appendChild(el("div", c.critical + c.warning + c.info
    ? __`${c.critical} kritických · ${c.warning} varování · ${c.info} informací`
    : __("Bez nálezů ✓"), "muted"));
  info.appendChild(el("div", __("Skóre 0–100 z nálezů na zařízeních. Kontroluje se nastavení, které controller čte z inventury – provoz v síti nesleduje."), "muted small"));
  if (d.unchecked) info.appendChild(el("div", "▲ " + __`${d.unchecked} zařízení bez inventury nastavení – do skóre se nepočítají.`, "dz-banner"));
  head.append(sc, info); box.appendChild(head);
  const cats = el("div", null, "sec-cats");
  for (const [key, label] of Object.entries(SEC_CATS)) {
    const k = d.categories[key] || {}, n = (k.critical || 0) + (k.warning || 0) + (k.info || 0);
    const t = el("div", null, "sec-cat " + (k.critical ? "critical" : k.warning ? "warning" : n ? "info" : "ok"));
    t.append(el("span", label), el("b", n ? String(n) : "✓"));
    cats.appendChild(t);
  }
  box.appendChild(cats);
  const seg = el("div", null, "seg sec-seg");
  for (const [key, label] of SEC_SEVS) {
    const b = el("button", label, setsec.sev === key ? "active" : ""); b.type = "button";
    b.addEventListener("click", () => { setsec.sev = key; renderSetSecurity(); });
    seg.appendChild(b);
  }
  box.appendChild(seg);
  const show = (f) => setsec.sev === "all" || f.severity === setsec.sev;
  const site = d.site.filter(show);
  if (site.length) {
    const s = el("section", null, "so-block sec-dev"), h = el("div", null, "so-h");
    h.append(navIcon("users"), el("b", __("Controller"))); s.appendChild(h);
    for (const f of site) s.appendChild(secLine(f, null));
    box.appendChild(s);
  }
  let shown = 0;
  for (const x of d.devices) {
    const dev = { ...x, identity: x.name }, fs = dev.findings.filter(show);
    if (!fs.length && (setsec.sev !== "all" || dev.checked)) continue;
    shown++;
    const s = el("section", null, "so-block sec-dev"), h = el("div", null, "so-h");
    const name = el("button", dev.name, "ux-link"); name.type = "button"; name.addEventListener("click", () => openDetail(dev.id));
    h.append(el("i", dev.score == null ? "?" : String(dev.score), "sec-badge " + dev.level), name,
      el("span", [dev.model, dev.ros_version ? "RouterOS " + dev.ros_version : null].filter(Boolean).join(" · "), "muted"));
    s.appendChild(h);
    if (!dev.checked) s.appendChild(el("p", __("Controller ze zařízení nečte nastavení (není spravované přes API) – zkontrolovat jde jen verze a zálohy."), "muted"));
    if (dev.plan_open) s.appendChild(drillLine("info", __("Oprava už čeká ve Změnách"), "", [actBtn(__("Změny"), () => openSub("activity", "plans"), "small")]));
    for (const f of fs) s.appendChild(secLine(f, dev));
    const fix = fs.filter((f) => f.fixable).map((f) => f.code);
    if (fix.length > 1 && !dev.plan_open) s.appendChild(drillLine(null, dev.managed === false ? __`Příkazy pro všechny opravy (${fix.length})` : __`Opravit vše automaticky (${fix.length})`,
      dev.managed === false ? __("Sledované zařízení controller nemění – příkazy vložíš v terminálu WinBoxu.") : __("Jeden plán s automatickým návratem, když se zařízení neozve."),
      [actBtn(dev.managed === false ? __("Kopírovat příkazy") : __("Opravit vše"), () => hardeningFix(dev, fix), "small")]));
    box.appendChild(s);
  }
  const clean = d.devices.filter((x) => x.checked && !x.findings.length).length;
  if (clean && setsec.sev === "all") box.appendChild(el("p", __`${clean} zařízení bez nálezů ✓`, "muted wl-note"));
  if (!shown && !site.length && setsec.sev !== "all") box.appendChild(el("p", __("Žádné nálezy této závažnosti."), "muted wl-note"));
  const ff = el("section", null, "so-block"); ff.id = "fw-findings"; box.appendChild(ff);
  loadFlowFindings(ff);
  const fw = el("section", null, "so-block"); fw.id = "fw-watch"; box.appendChild(fw);
  loadFlowWatch(fw);
}
// Traffic detections (formerly at the top of Traffic): scanning, password guessing, group rules, volume, busy ports
async function loadFlowFindings(box) {
  const site = siteId();
  let d;
  try { d = await api("GET", `/tenants/${tenantId}/sites/${site}/flow-findings`); } catch (e) { box.appendChild(el("p", e.message, "muted")); return; }
  if (site !== siteId()) return;
  box.textContent = "";
  box.appendChild(el("div", __`Zjištění z provozu (${d.findings.length})`, "so-h"));
  if (!d.findings.length) { box.appendChild(el("p", __("Teď nic – žádné skenování, hádání hesel, porušené pravidlo skupiny, nezvyklý objem ani dlouho vytížený port."), "muted small")); return; }
  for (const f of d.findings) {
    const r = el("button", null, "fl-finding " + f.severity); r.type = "button";
    r.append(el("i", "", "dz-dot " + (f.severity === "critical" ? "bad" : "warn")), el("span", f.text[0].toUpperCase() + f.text.slice(1)));
    // set flowv.site in advance, otherwise the first Traffic load would reset the port/client selection
    if (f.port) { r.title = __("Port v Provozu"); r.addEventListener("click", () => { flowv.site = site; flowv.port = f.device_id + "|" + f.port; flowv.portData = null; openSub("traffic", "flow"); }); }
    else { r.title = __("Zobrazit provoz klienta"); r.addEventListener("click", () => { flowv.site = site; flowv.client = f.client; openSub("traffic", "flow"); }); }
    box.appendChild(r);
  }
}

async function loadSetFirewall() {
  if (!tenantId || !siteId()) return;
  const site = siteId();
  await setovFetch();
  const g = setov.dash && setov.dash.gateway;
  let fw = null;
  if (g) try { fw = (await api("GET", `/tenants/${tenantId}/devices/${g.id}`)).firewall || null; } catch (_e) { /* no firewall */ }
  let zp = null;
  try { zp = await api("GET", `/tenants/${tenantId}/sites/${site}/zone-policy`); } catch (_e) { /* no managed gateway */ }
  if (site !== siteId()) return;
  setfw.gw = g || null; setfw.fw = fw; setfw.zp = zp; setfw.sel = null;
  renderSetFirewall();
}

// --- Firewall: editing a matrix cell of the managed gateway (exceptions = chain mtc-SRC-DST on the gateway) ----------------------
const ZC_SVC = { any: __("cokoli"), web: __("web (80, 443)"), print: __("tisk (9100, 631, 515)"), dns: "DNS (53)", ntp: __("čas NTP (123)"),
  ssh: "SSH (22)", rdp: __("vzdálená plocha RDP (3389)"), smb: __("sdílení souborů SMB (445)"), mail: __("pošta (25, 465, 587, 993, 995)"), icmp: "ping (ICMP)" };
const zc = { src: null, dst: null, mode: "drop", exc: [], cell: null };
function zcSvcName(k) { return ZC_SVC[k] || k; }
function zcModes() {
  return [["accept", __("Povolit vše"), __("celá zóna smí kamkoli do cílové zóny")], ["drop", __("Zakázat vše"), __("nová spojení se zahodí")],
    ["drop+", __("Zakázat, s výjimkami"), __("povolí se jen vyjmenované cíle a služby")], ["accept+", __("Povolit, s výjimkami"), __("zakáže se jen vyjmenované")]];
}
function zcOpen(src, dst) {
  const c = setfw.zp.cells[`${src}>${dst}`];
  if (!c) return;
  Object.assign(zc, { src, dst, cell: c, mode: c.action + (c.exceptions.length ? "+" : ""), exc: c.exceptions.map((e) => ({ ...e })) });
  $("zc-title").textContent = `${src} → ${dst}`;
  $("zc-sub").textContent = __`Výchozí nastavení: ${c.default === "accept" ? __("povoleno") : __("zakázáno")}.` + (c.custom ? " " + __("Teď je upravené.") : "");
  const svc = $("zc-svc"); svc.textContent = "";
  for (const k of [...setfw.zp.services, "custom"]) { const o = el("option", k === "custom" ? __("vlastní…") : zcSvcName(k)); o.value = k; svc.appendChild(o); }
  svc.value = "any";
  for (const id of ["zc-src", "zc-dst", "zc-custom", "zc-note"]) $(id).value = "";
  $("zc-f-custom").hidden = true; $("zc-prev").hidden = true; $("zc-reset").hidden = !c.custom;
  zcRender();
  $("zc-dlg").hidden = false;
  zcVpnLists(src);
}
function zcClose() { $("zc-dlg").hidden = true; }
function zcRender() {
  const box = $("zc-opts"); box.textContent = "";
  for (const [v, t, hint] of zcModes()) {
    const l = el("label", null, "zc-opt" + (zc.mode === v ? " on" : "")), i = el("input"); i.type = "radio"; i.name = "zc-mode"; i.value = v; i.checked = zc.mode === v;
    i.addEventListener("change", () => { zc.mode = v; $("zc-prev").hidden = true; zcRender(); });
    const tx = el("span"); tx.append(el("b", t), el("small", hint, "muted"));
    l.append(i, tx); box.appendChild(l);
  }
  const plus = zc.mode.endsWith("+");
  $("zc-exc-box").hidden = !plus;
  const list = $("zc-exc"); list.textContent = "";
  if (plus) {
    if (!zc.exc.length) list.appendChild(el("p", __("Zatím žádná výjimka."), "muted small"));
    else {
      const t = el("table", null, "so-t"), hr = el("tr");
      for (const c of [__("Odkud"), __("Kam"), __("Služba"), __("Poznámka"), ""]) hr.appendChild(el("th", c));
      const th = el("thead"); th.appendChild(hr); t.appendChild(th);
      const tb = el("tbody");
      zc.exc.forEach((e, i) => {
        const tr = el("tr");
        for (const v of [e.src || __("celá zóna"), e.dst || __("celá zóna"), zcSvcName(e.service), e.note || "–"]) tr.appendChild(el("td", v));
        const td = el("td"), b = el("button", "×", "icon-btn"); b.type = "button"; b.title = __("Odebrat výjimku");
        b.addEventListener("click", () => { zc.exc.splice(i, 1); $("zc-prev").hidden = true; zcRender(); });
        td.appendChild(b); tr.appendChild(td); tb.appendChild(tr);
      });
      t.appendChild(tb); list.appendChild(t);
    }
  }
}
// VPN zone source: offer the address lists of the server and its clients (list:wg-…)
async function zcVpnLists(src) {
  const dl = $("zc-src-list"); dl.textContent = "";
  if (!src.startsWith("VPN-")) return;
  let v;
  try { v = await api("GET", `/tenants/${tenantId}/sites/${siteId()}/vpn`); } catch (_e) { return; }
  const s = v.servers.find((x) => x.zone === src);
  if (!s) return;
  const add = (val, lab) => { const o = el("option", lab); o.value = val; dl.appendChild(o); };
  add(`list:${s.iface}`, __`celý server ${s.name}`);
  for (const c of v.clients) if (c.server_id === s.id && c.state === "active" && c.list) add(`list:${c.list}`, `${c.person}${c.device ? " · " + c.device : ""}`);
}
function zcBody() {
  const plus = zc.mode.endsWith("+");
  return { action: zc.mode.replace("+", ""), exceptions: plus ? zc.exc : [] };
}
async function zcSend(cell, preview) {
  return api("PUT", `/tenants/${tenantId}/sites/${siteId()}/zone-policy`, { src: zc.src, dst: zc.dst, cell, preview });
}
function zcCheck() {
  if (zc.mode.endsWith("+") && !zc.exc.length) { msg(__("Přidej aspoň jednu výjimku, nebo zvol povolit / zakázat vše."), true); return false; }
  return true;
}
$("zc-svc").addEventListener("change", () => { $("zc-f-custom").hidden = $("zc-svc").value !== "custom"; });
$("zc-add").addEventListener("click", () => {
  const svc = $("zc-svc").value === "custom" ? $("zc-custom").value.trim().toLowerCase() : $("zc-svc").value;
  const e = { src: $("zc-src").value.trim() || null, dst: $("zc-dst").value.trim() || null, service: svc || "any", note: $("zc-note").value.trim() || null };
  if (!e.src && !e.dst && e.service === "any") { msg(__("Výjimka potřebuje aspoň odkud, kam nebo službu."), true); return; }
  zc.exc.push(e);
  for (const id of ["zc-src", "zc-dst", "zc-custom", "zc-note"]) $(id).value = "";
  $("zc-prev").hidden = true;
  zcRender();
});
$("zc-preview").addEventListener("click", async () => {
  if (!zcCheck()) return;
  let r;
  try { r = await zcSend(zcBody(), true); } catch (e) { msg(e.message, true); return; }
  const box = $("zc-prev"); box.textContent = ""; box.hidden = false;
  box.appendChild(el("b", __("Co se na bráně změní")));
  const ul = el("ul");
  for (const c of r.changes.length ? r.changes : [__("nic – brána už to tak má")]) ul.appendChild(el("li", trServer(c)));
  box.appendChild(ul);
  for (const [label, text] of [[__("Příkazy"), r.apply], [__("Návrat, když se brána neozve"), r.revert]]) {
    if (!text) continue;
    const d = el("details"); d.append(el("summary", label), el("pre", text)); box.appendChild(d);
  }
  if (r.changes.some((c) => !String(c).startsWith("firewall"))) box.appendChild(el("p", __("Brána má i jiné neuložené rozdíly proti nastavení lokality – nasadí se spolu s touto změnou."), "dz-warn small"));
});
async function zcSave(cell) {
  let r;
  try { r = await zcSend(cell, false); } catch (e) { msg(e.message, true); return; }
  const d = ((r.apply || {}).devices || [])[0] || {};
  if (d.result === "applying") msg(__("Uloženo a nasazuje se na bránu. Když se do 5 minut neozve, vrátí se sama."));
  else if (d.result === "draft") msg(__`Uloženo jako plán ke schválení: ${trServer(d.reason || "")}`);
  else if (d.result === "blocked") msg(__`Uloženo, ale na bránu to teď nejde: ${trServer(d.reason || "")}`, true);
  else msg(__("Uloženo, brána už to tak má."));
  zcClose();
  loadSetFirewall();
}
$("zc-save").addEventListener("click", () => { if (zcCheck()) zcSave(zcBody()); });
$("zc-reset").addEventListener("click", () => zcSave(null));
$("zc-close").addEventListener("click", zcClose);
$("zc-cancel").addEventListener("click", zcClose);
function renderZoneEdit(box) {
  const zp = setfw.zp;
  if (!zp || !zp.gateway) return;
  const s = el("section", null, "so-block"), h = el("div", null, "so-h");
  h.append(navIcon("zone"), el("b", __("Kdo smí kam")), el("span", __("řádek = odkud, sloupec = kam · klik na pole otevře úpravu"), "muted"));
  s.appendChild(h);
  if (!zp.editable) { s.appendChild(el("p", trServer(zp.reason || ""), "muted")); box.appendChild(s); return; }
  const inner = zp.zones.filter((z) => z !== "WAN");
  const t = el("table", null, "fwz"), hr = el("tr"); hr.appendChild(el("th", ""));
  for (const z of zp.zones) hr.appendChild(el("th", "→ " + z));
  const th = el("thead"); th.appendChild(hr); t.appendChild(th);
  const tb = el("tbody");
  for (const src of inner) {
    const tr = el("tr"); tr.appendChild(el("th", src));
    for (const dst of zp.zones) {
      const td = el("td");
      if (src === dst) { td.appendChild(el("span", __("uvnitř zóny"), "muted small")); tr.appendChild(td); continue; }
      const c = zp.cells[`${src}>${dst}`];
      if (!c) { tr.appendChild(td); continue; }
      const b = el("button", null, "fwz-c zc-e " + (c.action === "accept" ? "fwz-allow" : "fwz-block") + (c.custom ? " zc-custom" : "")); b.type = "button";
      b.append(document.createTextNode(c.action === "accept" ? __("Povolit") : __("Zakázat")));
      if (c.exceptions.length) b.appendChild(el("b", ` (${c.exceptions.length})`));
      b.title = c.custom ? __("upraveno") : __("výchozí");
      b.addEventListener("click", () => zcOpen(src, dst));
      td.appendChild(b); tr.appendChild(td);
    }
    tb.appendChild(tr);
  }
  t.appendChild(tb); s.appendChild(t);
  s.appendChild(el("p", __("Číslo v závorce = počet výjimek, tečka = upravené proti výchozímu stavu. Odpovědi na povolená spojení procházejí vždy, spojení z internetu se povolují přesměrováním portů. Výjimky má každý směr ve vlastním řetězci (mtc-ZDROJ-CÍL)."), "muted"));
  for (const w of zp.warnings || []) s.appendChild(el("div", "▲ " + trServer(w), "dz-banner"));
  box.appendChild(s);
}
const FW_HITS = (n) => (n == null ? "–" : n.toLocaleString(LOCALE));
// --- Firewall → Overview and check: summary, findings, what is visible from the internet, a "would it pass?" test -----------
const fwc = { gw: null, data: null };
async function loadFwCheck() {
  if (!tenantId || !siteId()) return;
  const site = siteId();
  await setovFetch();
  const g = setov.dash && setov.dash.gateway;
  let d = null;
  if (g) try { d = await api("GET", `/tenants/${tenantId}/devices/${g.id}/fwcheck`); } catch (e) { msg(e.message, true); }
  if (site !== siteId()) return;
  fwc.gw = g || null; fwc.data = d;
  renderFwCheck();
}
function fwcJump(index) {
  // shows the rule in the list on the Rules between zones tab
  setfw.mark = index; setfw.state = "all"; setfw.sel = null;
  openSub("firewall", "fw");
  if (setfw.fw) renderSetFirewall();
}
function renderFwCheck() {
  const sum = $("fwc-sum"), find = $("fwc-find"), exp = $("fwc-exp"), g = fwc.gw, d = fwc.data;
  sum.textContent = ""; find.textContent = ""; exp.textContent = ""; $("fwt-out").textContent = "";
  $("fwt-form").hidden = !g;
  if (!g) { find.appendChild(el("p", __("Bez spravované brány (zařízení s rolí Brána) není odkud firewall načíst."), "muted wl-note")); return; }
  if (!d || !d.summary) { find.appendChild(el("p", __`Brána ${g.name} zatím nemá firewall v inventuře – zkus to za pár minut.`, "muted wl-note")); return; }
  const s = d.summary, crit = d.findings.filter((f) => f.level === "critical").length;
  const tile = (k, v, cls) => { const t = el("div", null, "fwc-tile"); t.append(el("span", k, "muted"), el("b", v, cls || "")); sum.appendChild(t); };
  tile(__("Zapnutých pravidel"), String(s.rules));
  tile(__("Zahozeno od startu"), s.counters ? s.dropped_packets.toLocaleString(LOCALE) : "–");
  tile(__("Otevřeno z internetu"), __`${s.exposed} přesměrování`, s.exposed ? "dz-warn" : "");
  tile(__("Nálezy"), String(d.findings.length), crit ? "dz-bad" : d.findings.length ? "dz-warn" : "dz-ok");
  if (d.uptime_days != null) sum.appendChild(el("span", __`Počítadla pravidel běží od startu brány (${Math.floor(d.uptime_days)} dní).`, "muted small fwc-note"));
  if (!d.findings.length) find.appendChild(el("p", "✓ " + __("Kontrola nenašla nic k řešení."), "dz-ok"));
  for (const f of d.findings) {
    const c = el("div", null, "fwc-f " + f.level), body = el("div");
    body.append(el("b", f.title), el("p", f.text));
    const refs = el("div", null, "fwc-refs");
    for (const i of f.rules.slice(0, 12)) { const b = el("button", __`pravidlo ${i}`, "ux-link"); b.type = "button"; b.addEventListener("click", () => fwcJump(i)); refs.appendChild(b); }
    for (const i of f.nat) refs.appendChild(el("span", __`NAT ${i}`, "muted"));
    if (refs.children.length) body.appendChild(refs);
    c.appendChild(body); find.appendChild(c);
  }
  if (!d.exposed.length) exp.appendChild(el("p", __("Z internetu není dovnitř přesměrováno nic."), "muted"));
  else {
    const t = el("table", null, "so-t"), hr = el("tr");
    for (const h of [__("Z internetu"), __("Kam dovnitř"), __("Kdo smí"), __("Komentář")]) hr.appendChild(el("th", h));
    const th = el("thead"); th.appendChild(hr); t.appendChild(th);
    const tb = el("tbody");
    for (const p of d.exposed) {
      const tr = el("tr");
      tr.append(el("td", `${p.protocol || __("vše")} ${p.ports || ""}`.trim()), el("td", p.target), el("td", p.open ? __("kdokoli") : __("jen vyjmenované adresy"), p.open ? "dz-warn" : "dz-ok"), el("td", p.comment || "–"));
      tb.appendChild(tr);
    }
    t.appendChild(tb); exp.appendChild(t);
  }
}
const FWT_UNKNOWN = { "ipsec-policy": "IPsec", time: __("čas"), "connection-mark": __("značka spojení"), "packet-mark": __("značka paketu"), "src-address-list": __("neznámý seznam adres"),
  "dst-address-list": __("neznámý seznam adres"), "layer7-protocol": __("obsah"), content: __("obsah"), limit: __("omezení počtu"), "connection-limit": __("omezení počtu"), "src-port": __("zdrojový port") };
function renderFwTrace(t) {
  const out = $("fwt-out"); out.textContent = "";
  const ok = t.verdict === "allow", box = el("div", null, "fwt-res " + (ok ? "ok" : "bad"));
  const where = t.rule == null ? __("Žádné pravidlo ho nezastaví – platí výchozí povolení RouterOS.")
    : __`Rozhodne pravidlo ${t.rule}: ${trServer(t.rule_summary || "")}` + (t.rule_comment ? ` (${t.rule_comment})` : "");
  box.append(el("b", ok ? __("Prošlo by.") : __("Neprošlo by.")), el("span", " " + where));
  out.appendChild(box);
  const path = el("p", null, "muted small");
  path.textContent = (t.chain === "input" ? __`Provoz na samotný router, přichází přes ${t.in_interface || "?"}` : __`Průchod bránou: ${t.in_interface || "?"} → ${t.out_interface || "?"}`)
    + (t.src_zone || t.dst_zone ? ` · ${__("zóny")} ${t.src_zone || "?"} → ${t.chain === "input" ? __("router") : t.dst_zone || "?"}` : "");
  out.appendChild(path);
  for (const s of t.steps || []) out.appendChild(el("p", trServer(s), "muted small"));
  if (t.rule != null) { const b = el("button", __("Ukázat pravidlo v seznamu"), "ux-link"); b.type = "button"; b.addEventListener("click", () => fwcJump(t.rule)); out.appendChild(b); }
  if ((t.maybe || []).length) {
    const p = el("p", null, "fwt-maybe");
    p.textContent = __("Dřív by mohla zasáhnout pravidla s podmínkou, kterou z inventury nejde ověřit: ")
      + t.maybe.map((m) => `${m.rule} (${m.why.map((w) => FWT_UNKNOWN[w] || w).join(", ")})`).join(", ") + ".";
    out.appendChild(p);
  }
}
$("fwt-proto").addEventListener("change", () => { $("fwt-port-f").hidden = $("fwt-proto").value === "icmp"; });
$("fwt-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!fwc.gw) return;
  const proto = $("fwt-proto").value;
  try {
    renderFwTrace(await api("POST", `/tenants/${tenantId}/devices/${fwc.gw.id}/fwcheck`,
      { src: $("fwt-src").value.trim(), dst: $("fwt-dst").value.trim(), protocol: proto, port: proto === "icmp" ? null : Number($("fwt-port").value) }));
  } catch (err) { $("fwt-out").textContent = ""; $("fwt-out").appendChild(el("p", err.message, "dz-bad")); }
});
function renderSetFirewall() {
  const box = $("setfw-body"), fw = setfw.fw, g = setfw.gw; box.textContent = "";
  if (!g) { box.appendChild(el("p", __("Bez spravované brány (zařízení s rolí Brána) není odkud firewall načíst."), "muted wl-note")); return; }
  if (!fw) { box.appendChild(el("p", __`Brána ${g.name} zatím nemá firewall v inventuře – zkus to za pár minut.`, "muted wl-note")); return; }
  const intro = el("p", null, "muted wl-note");
  const dev = el("button", g.name, "ux-link"); dev.type = "button"; dev.addEventListener("click", () => openDetail(g.id));
  const editable = setfw.zp && setfw.zp.editable;
  intro.append(document.createTextNode(__("Firewall brány") + " "), dev, document.createTextNode(" · " + (editable
    ? __`${fw.rules.length} pravidel, ${fw.zones.length} zón. Nahoře nastavení, které controller na bráně drží; matice zón pod ním ukazuje, co brána podle svých pravidel opravdu dělá.`
    : __`${fw.rules.length} pravidel, ${fw.zones.length} zón. Zóna = seznam rozhraní na bráně. Zatím jen čtení – úpravy pravidel odsud zatím nejdou.`)));
  box.appendChild(intro);
  renderZoneEdit(box);
  for (const n of fw.notes || []) box.appendChild(el("div", "▲ " + n, "dz-banner"));
  const sub = fw.subnets || {};
  setBlock(box, __("Zóny"), "zone", [__("Zóna"), __("Rozhraní"), __("Podsítě")], fw.zones.map((z) => [z, (fw.members[z] || []).join(", ") || __("bez členů"), (sub[z] || []).join(", ") || __("bez adresy")]), [],
    __("Brána nemá žádné seznamy rozhraní – matici nejde sestavit, pravidla jsou níže."));
  if (fw.zones.length) {
    const s = el("section", null, "so-block"), h = el("div", null, "so-h");
    h.append(navIcon("zone"), el("b", __("Matice zón")), el("span", __("řádek = odkud, sloupec = kam · klik na buňku ukáže její pravidla"), "muted"));
    s.appendChild(h);
    const t = el("table", null, "fwz"), hr = el("tr"); hr.appendChild(el("th", ""));
    for (const z of [...fw.zones, __("Brána")]) hr.appendChild(el("th", z));
    const th = el("thead"); th.appendChild(hr); t.appendChild(th);
    const tb = el("tbody");
    for (const src of fw.zones) {
      const tr = el("tr"); tr.appendChild(el("th", src));
      for (const dst of [...fw.zones, null]) {
        const c = dst ? fw.matrix[src][dst] : fw.router[src], key = src + "|" + (dst || "");
        const b = el("button", null, "fwz-c fwz-" + c.decision + (setfw.sel === key ? " sel" : "")); b.type = "button";
        b.append(document.createTextNode(c.decision === "allow" ? __("Povolit") : __("Blokovat")));
        if (c.exceptions.length) b.appendChild(el("b", ` (${c.exceptions.length})`));
        b.title = trServer(c.note || "");
        b.addEventListener("click", () => { setfw.sel = setfw.sel === key ? null : key; renderSetFirewall(); });
        const td = el("td"); td.appendChild(b); tr.appendChild(td);
      }
      tb.appendChild(tr);
    }
    t.appendChild(tb); s.appendChild(t);
    const rt = fw.return_traffic || {};
    s.appendChild(el("p", __("Číslo v závorce = výjimky, které se k té dvojici zón vážou místem: seznamem rozhraní, rozhraním, adresou nebo seznamem adres. Pravidlo s adresou se přiřadí zóně, do jejíž podsítě adresa patří; zóna bez adresy se pozná jen podle rozhraní. Skoky do vlastních řetězců se procházejí."), "muted"));
    const gen = [...((fw.general || {}).forward || []), ...((fw.general || {}).input || [])];
    if (gen.length) {
      const p = el("p", null, "muted"), b = el("button", __`Obecná pravidla (${gen.length})`, "ux-link fw-inl"); b.type = "button";
      b.addEventListener("click", () => { setfw.sel = setfw.sel === "*" ? null : "*"; renderSetFirewall(); });
      p.append(b, document.createTextNode(" " + __("nemají určení místa, platí pro všechny dvojice zón a do počtů v matici se nepočítají.")));
      s.appendChild(p);
    }
    s.appendChild(el("p", __`Odpovědi na navázaná spojení: ${rt.forward ? __("povolené") : __("pravidlo chybí")}. Neplatné pakety: ${fw.drop_invalid && fw.drop_invalid.forward ? __("zahazují se") : __("nezahazují se")}.`, "muted"));
    box.appendChild(s);
  }
  const bar = el("div", null, "fw-bar"), seg = el("div");
  segmented(seg, FW_STATES.map(([v, l]) => [v, v === "all" ? l : `${l} (${[...fw.rules, ...(fw.nat || [])].filter((r) => (v === "off") === !!r.disabled).length})`]), setfw.state, (v) => { setfw.state = v; renderSetFirewall(); });
  bar.append(el("span", __("Pravidla a NAT:"), "muted"), seg); box.appendChild(bar);
  // rules: a selected cell = its exceptions and the deciding rule, otherwise all
  let list = fw.rules, title = __`Všechna pravidla (${fw.rules.length})`;
  if (setfw.sel === "*") {
    const idx = new Set([...((fw.general || {}).forward || []), ...((fw.general || {}).input || [])]);
    list = fw.rules.filter((r) => idx.has(r.index));
    title = __`Obecná pravidla (${list.length}) – platí pro všechny zóny`;
  } else if (setfw.sel && fw.zones.length) {
    const [src, dst] = setfw.sel.split("|"), c = dst ? fw.matrix[src][dst] : fw.router[src];
    const idx = new Set([...c.exceptions, ...(c.rule != null ? [c.rule] : [])]);
    list = fw.rules.filter((r) => idx.has(r.index));
    title = `${src} → ${dst || __("Brána")}: ` + (c.decision === "allow" ? __("povoleno") : __("blokováno")) + (c.note ? ` (${trServer(c.note)})` : "");
  }
  const act = (r) => el("span", r.action, ["accept", "fasttrack-connection"].includes(r.action) ? "dz-ok-t" : ["drop", "reject", "tarpit"].includes(r.action) ? "dz-bad-t" : "");
  setBlock(box, title, "rules", ["#", __("Řetězec"), __("Akce"), __("Ze zóny"), __("Do zóny"), __("Podmínky"), __("Komentář"), __("Zásahů")],
    list.filter(fwStateOk).map((r) => fwRow(r, (x) => [x.index, x.chain, act(x), fwZones(x.src_zones), x.chain === "input" || x.base === "input" ? __("Brána") : fwZones(x.dst_zones), x.summary, x.comment || "–", FW_HITS(x.packets)])),
    setfw.sel ? [[__("Zobrazit všechna pravidla"), () => { setfw.sel = null; renderSetFirewall(); }]] : [],
    setfw.state !== "all" ? __("Žádné pravidlo neodpovídá filtru.") : __("Pro tuhle dvojici zón není žádné vlastní pravidlo – platí obecná pravidla a výchozí povolení."));
  if (fw.nat && fw.nat.length) setBlock(box, __`Překlad adres (NAT, ${fw.nat.length})`, "route", ["#", __("Řetězec"), __("Akce"), __("Podmínky"), __("Komentář"), __("Zásahů")],
    fw.nat.filter(fwStateOk).map((r) => fwRow(r, (x) => [x.index, x.chain, x.action, x.summary, x.comment || "–", FW_HITS(x.packets)])), [], __("Žádné pravidlo neodpovídá filtru."));
}

// --- quick search in the header (Ctrl+K): where things are + devices ----------------------------------------------
// [label, where it is, keywords, view, subtab]
const GS_PLACES = [
  [__("Mapa lokality"), __("Mapa"), "mapa infrastruktura wan map overview", "map", "infra"],
  [__("Topologie"), __("Mapa"), "topologie strom spoje topology links", "map", "topo"],
  ["STP", __("Mapa"), "stp rstp root smycka loop", "map", "stp"],
  [__("Firewall: zóny, matice a pravidla brány"), __("Firewall"), "firewall zony matice pravidla nat filter zone policy", "firewall", null],
  [__("Zabezpečení: nálezy a skóre zařízení, hlídání provozu"), __("Firewall"), "zabezpeceni bezpecnost nalezy skore hardening security", "firewall", "sec"],
  [__("Internet: linky, dostupnost, porty brány"), __("Nastavení"), "internet wan linka zaloha poskytovatel isp brana porty", "settings", "inet"],
  [__("Přehled: internet, odezva, nejvytíženější AP a klienti"), __("Přehled"), "prehled internet wan odezva ztratovost dostupnost linka dashboard", "dash", null],
  [__("Seznam zařízení"), __("Zařízení"), "zarizeni adopce pridat switch ap devices adopt", "devices", "list"],
  [__("Porty všech switchů"), __("Porty"), "porty poe vlan ports", "ports"],
  [__("Porty: schéma, VLAN, provoz"), __("Porty"), "porty port poe vlan rychlost linka schema ports speed stats provoz", "ports", null],
  [__("Bezdrátové spoje: signál, ztrátovost, anomálie"), __("Spoje"), "spoje spoj ptp link signal ztratovost odezva ruseni bezdratovy wireless 60ghz", "links", "links"],
  [__("Cizí zařízení: Ubiquiti airOS a SNMP jen pro čtení"), __("Zařízení"), "cizi zarizeni ubiquiti ubnt airos nanostation spoj signal kapacita third party snmp swos ups sablona", "devices", "ext"],
  [__("Nespravované switche a hlídané úseky"), __("Zařízení"), "nespravovany switch hub cizi usek ping d-link ubnt unmanaged", "devices", "unm"],
  [__("Zálohy zařízení: výběr, pravidla, verze"), __("Nastavení"), "zaloha zalohy zarizeni konfigurace export verze obnova retence backup restore", "settings", "devbk"],
  [__("Klienti"), __("Klienti"), "klienti wifi mac ip clients history historie", "clients", null],
  [__("Sítě (VLAN, podsítě)"), __("Nastavení"), "site vlan podsit dhcp subnet networks zamer", "settings", "net"],
  [__("Wi-Fi (SSID, hesla, kanály)"), __("Nastavení"), "wifi ssid heslo capsman kanaly channels password", "settings", "wifi"],
  [__("Profily portů"), __("Nastavení → Sítě a DHCP"), "profily portu trunk access port profiles", "settings", "net"],
  [__("Aktualizace RouterOS a firmware"), __("Nastavení"), "aktualizace upgrade update routerboot firmware automaticke", "settings", "upd"],
  [__("Přidat zařízení, příprava, výchozí konfigurace, hesla ze štítků"), __("Zařízení"), "adopce pridat netinstall vychozi konfigurace priprava hesla stitky adopt defaults", "devices", "prep"],
  [__("Logy a data: čtení dat, uchování, soukromí"), __("Nastavení"), "logy data cteni polling uchovani soukromi retence", "settings", "logdata"],
  [__("Časová osa"), __("Upozornění"), "casova osa timeline udalosti historie co se stalo vypadek events", "activity", "tl"],
  [__("Dostupnost zařízení"), __("Provoz"), "dostupnost uptime vypadky sla availability outages", "activity", "avail"],
  [__("Alerty"), __("Upozornění"), "alerty upozorneni problemy alerts servisni okno maintenance", "activity", "alerts"],
  [__("Změny (plány ke schválení)"), __("Upozornění"), "zmeny plany schvaleni prevzeti changes plans approve", "activity", "plans"],
  [__("Audit"), __("Upozornění"), "audit log kdo co historie", "activity", "audit"],
  [__("Všechny lokality"), __("Lokality"), "lokality sites tenant", "tenant", null],
  [__("Uživatelé a přístupy"), __("Uživatelé"), "uzivatele hesla mfa role users", "users", null],
  [__("Certifikát HTTPS"), __("Nastavení"), "system certifikat https tls lets encrypt ca", "settings", "tls"],
  [__("Čas a DNS (NTP sledovaných i řízených zařízení)"), __("Nastavení"), "system cas dns ntp time", "settings", "timedns"],
  [__("WinBox přes controller (vzdálený přístup)"), __("Nastavení"), "winbox vzdaleny pristup relay", "settings", "remote"],
  [__("Stav systému a workeru"), __("Nastavení"), "system stav worker verze databaze", "settings", "sysst"],
  [__("Šablony SNMP"), __("Nastavení"), "snmp sablony oid cizi zarizeni", "settings", "snmpt"],
  [__("Notifikace: Telegram, Slack, e-mail, Nextcloud Talk, webhook"), __("Nastavení"), "notifikace upozorneni telegram slack email mail talk webhook kam posilat cile notify slucovani incidenty servisni okno", "settings", "setnt"],
  [__("Zálohy controlleru: plán, retence, Nextcloud, Google Drive, Dropbox"), __("Zálohy"), "zaloha zalohy backup retence rotace plan cloud nextcloud dropbox google drive onedrive obnova", "backups", null],
];
const gsNorm = (x) => String(x || "").toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "");
let gsItems = [], gsSel = 0;

function gsSearch(qs) {
  const words = gsNorm(qs).split(/\s+/).filter(Boolean);
  const out = [];
  if (!words.length) return out;
  const hit = (text) => words.every((w) => text.includes(w));
  for (const d of devicesCache) {
    if (hit(gsNorm([d.identity, d.serial, d.model, d.note, d.tunnel_ip, d.role].join(" "))))
      out.push({ label: d.identity || d.serial, where: __("zařízení") + (d.model ? " · " + d.model : ""), go: () => openDetail(d.id) });
  }
  // gateway, WAN, firewall: the settings are in the gateway detail (Management tab)
  const gw = devicesCache.find((d) => d.role === "gateway");
  if (gw && hit("brana gateway wan internet pppoe firewall zony zones dhcp server nat"))
    out.push({ label: __("Brána: internet (WAN), DHCP, firewall"), where: (gw.identity || gw.serial) + " → " + __("Řízení"),
               go: async () => { await openDetail(gw.id); openDetailTab("manage"); } });
  for (const [label, where, kw, view, sub] of GS_PLACES) {
    if (["tls", "remote", "sysst", "snmpt", "cbk"].includes(sub) && !(me && me.superadmin)) continue;
    if (hit(gsNorm(label + " " + where) + " " + kw))
      out.push({ label, where, go: () => { if ($("app").hidden) show("app"); if (sub) openSub(view, sub); else showView(view, true); } });
  }
  return out.slice(0, 12);
}

function gsRender() {
  const ul = $("gs-list"); ul.textContent = "";
  gsItems = gsSearch($("gs-in").value);
  gsSel = Math.min(gsSel, Math.max(gsItems.length - 1, 0));
  ul.hidden = !$("gs-in").value.trim();
  if (!gsItems.length) { ul.appendChild(el("li", __("Nic nenalezeno"), "muted")); return; }
  gsItems.forEach((it, i) => {
    const li = el("li", null, i === gsSel ? "sel" : "");
    li.append(el("span", it.label), el("small", it.where));
    li.addEventListener("mousedown", (e) => { e.preventDefault(); gsGo(i); });
    ul.appendChild(li);
  });
}

function gsGo(i) {
  const it = gsItems[i]; if (!it) return;
  $("gs-in").value = ""; $("gs-list").hidden = true; $("gs-in").blur();
  it.go();
}

$("gs-in").addEventListener("input", () => { gsSel = 0; gsRender(); });
$("gs-in").addEventListener("focus", gsRender);
$("gs-in").addEventListener("blur", () => { $("gs-list").hidden = true; });
$("gs-in").addEventListener("keydown", (e) => {
  if (e.key === "ArrowDown" || e.key === "ArrowUp") {
    e.preventDefault();
    if (gsItems.length) { gsSel = (gsSel + (e.key === "ArrowDown" ? 1 : gsItems.length - 1)) % gsItems.length; gsRender(); }
  } else if (e.key === "Enter") { e.preventDefault(); gsGo(gsSel); }
  else if (e.key === "Escape") { e.stopPropagation(); $("gs-in").value = ""; $("gs-list").hidden = true; $("gs-in").blur(); }
});
if (typeof document.addEventListener === "function") document.addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && String(e.key).toLowerCase() === "k" && !$("gs").hidden) { e.preventDefault(); $("gs-in").focus(); $("gs-in").select(); }
});

// --- site timeline: all events on one axis (finding the cause of a problem) ------------------------

const TL_CATS = [["alert", __("Alerty")], ["topo", __("Topologie")], ["port", __("Porty")], ["client", __("Klienti")], ["wifi", "Wi-Fi"],
                 ["change", __("Změny konfigurace")], ["audit", __("Zásahy správce")]];
const TL_RANGES = [[1, __("1 h")], [6, __("6 h")], [24, __("24 h")], [168, __("7 dní")], [720, __("30 dní")]];
const tl = { hours: 24, until: null, minutes: null, cats: new Set(TL_CATS.map((c) => c[0])), device: "", mac: "", macName: "", q: "", data: null };

function tlText(e) {
  const dev = e.device || "";
  if (e.cat === "alert") return (e.kind === "resolved" ? __("pominulo: ") : "") + (e.text || e.a || "");
  if (e.cat === "port") return `${e.port}: ${e.text || ""}`;
  if (e.cat === "client") {
    const where = [e.via, e.port].filter(Boolean).join(" · ");
    return (e.kind === "connected" ? __`${e.client} se připojil` : __`${e.client} se odpojil`) + (where ? ` – ${where}` : "");
  }
  if (e.cat === "wifi") return e.kind === "roamed" ? __`${e.client} přešel na ${dev}` + (e.a ? ` (${e.a} dBm)` : "")
    : __`${e.client}: neúspěšné přihlášení k Wi-Fi` + (e.text ? ` (${e.text})` : "");
  if (e.cat === "topo") {
    const via = (w) => String(w).replace(/ ⋯$/, " " + __("(přes nespravovaný switch)"));
    if (e.kind === "restart") {
      // a restart ordered from the controller: one event instead of the port events, map changes and alerts it caused
      const what = e.a === "upgrade" ? (e.b ? __`Aktualizace ${e.node} na ${e.b} – restart` : __`Aktualizace ${e.node} – restart`)
        : e.a === "firmware" ? __`Aktualizace RouterBOOT na ${e.node} – restart`
        : e.a === "wifi_package" ? __`Instalace Wi-Fi balíčku na ${e.node} – restart` : __`Restart ${e.node} z controlleru`;
      return what + (e.below ? __`, bez spojení i ${e.below} zařízení za ním` : "")
        + (e.hidden ? __` · skryto ${e.hidden} souvisejících událostí` : "");
    }
    if (e.kind === "added") return e.to ? __`${e.node} se objevil v mapě – připojen k ${via(e.to)}` : __`${e.node} se objevil v mapě`;
    if (e.kind === "removed") return e.from ? __`${e.node} zmizel z mapy (byl u ${via(e.from)})` : __`${e.node} zmizel z mapy`;
    return __`${e.node} je připojen jinde: ${via(e.to || "?")} (dříve ${via(e.from || "?")})`;
  }
  if (e.cat === "ext") {
    const where = [e.via, e.port].filter(Boolean).join(" · ");
    return (e.kind === "added" ? __`${e.node} se připojil` : __`${e.node} se odpojil`) + (where ? ` – ${where}` : "");
  }
  if (e.cat === "change") return (e.kind === "applied" ? __("změna provedena: ") : e.kind === "failed" ? __("změna selhala: ") : __("změna vrácena zpět: ")) + (e.text || "");
  return `${e.user || ""}: ${e.kind}`;
}

async function loadTimeline() {
  if (!tenantId || !siteId()) return;
  const qs = [tl.minutes ? "minutes=" + tl.minutes : "hours=" + tl.hours];
  if (tl.until) qs.push("until=" + encodeURIComponent(tl.until));
  if (tl.cats.size < TL_CATS.length) qs.push("cats=" + ([...tl.cats].join(",") || "none"));
  if (tl.device) qs.push("device=" + encodeURIComponent(tl.device));
  if (tl.mac) qs.push("mac=" + encodeURIComponent(tl.mac));
  try { tl.data = await api("GET", `/tenants/${tenantId}/sites/${siteId()}/timeline?${qs.join("&")}`); }
  catch (e) { return msg(e.message, true); }
  renderTimeline();
}

function tlZoom(untilIso, minutes) { tl.until = untilIso; tl.minutes = minutes; loadTimeline(); }

function renderTimeline() {
  const d = tl.data; if (!d) return;
  segmented($("tl-range"), TL_RANGES, tl.minutes ? null : tl.hours, (h) => { tl.hours = h; tl.minutes = null; tl.until = null; loadTimeline(); });
  // devices
  const ds = $("tl-device"); ds.textContent = "";
  const all = el("option", __("všechna zařízení")); all.value = ""; ds.appendChild(all);
  for (const x of d.devices) { const o = el("option", x.name); o.value = x.id; ds.appendChild(o); }
  ds.value = tl.device;
  // kategorie
  const cb = $("tl-cats"); cb.textContent = "";
  for (const [k, label] of TL_CATS) {
    const b = el("button", label, "tl-cat tl-c-" + k + (tl.cats.has(k) ? " on" : "")); b.type = "button";
    b.setAttribute("aria-pressed", tl.cats.has(k) ? "true" : "false");
    b.addEventListener("click", () => { if (tl.cats.has(k)) tl.cats.delete(k); else tl.cats.add(k); loadTimeline(); });
    cb.appendChild(b);
  }
  // tags of active restrictions (client, time selection)
  const chips = $("tl-chips"); chips.textContent = "";
  const chip = (text, off) => { const b = el("button", text + " ×", "tl-chip"); b.type = "button"; b.addEventListener("click", off); chips.appendChild(b); };
  if (tl.mac) chip(__`klient ${tl.macName || tl.mac}`, () => { tl.mac = ""; tl.macName = ""; loadTimeline(); });
  if (tl.minutes) chip(__("vybraný úsek"), () => { tl.minutes = null; tl.until = null; loadTimeline(); });
  // chart: column = time slot, height = number of events, colour = worst severity; click zooms in
  const ch = $("tl-chart"); ch.textContent = "";
  const max = Math.max(1, ...d.buckets.map((b) => b.n));
  const stepMin = Math.max(1, Math.round(d.step_seconds / 60));
  d.buckets.forEach((b, i) => {
    const col = el("button", null, "tl-col tl-s-" + b.sev + (b.n ? "" : " empty")); col.type = "button";
    const bar = el("span"); bar.style.height = (b.n ? Math.max(8, Math.round(100 * b.n / max)) : 2) + "%"; col.appendChild(bar);
    const t0 = new Date(b.at), t1 = new Date(t0.getTime() + d.step_seconds * 1000);
    col.title = `${fmtTime(b.at)} – ${t1.toLocaleTimeString(LOCALE, { hour: "2-digit", minute: "2-digit" })}: ${b.n}`;
    col.disabled = !b.n || stepMin <= 2;
    col.addEventListener("click", () => tlZoom(t1.toISOString(), Math.max(2, stepMin)));
    ch.appendChild(col);
  });
  $("tl-from").textContent = fmtTime(d.since); $("tl-to").textContent = fmtTime(d.until);
  // seznam po dnech
  const q = gsNorm(tl.q).trim();
  const list = $("tl-list"); list.textContent = "";
  let day = "", shown = 0;
  for (const e of d.events) {
    const text = tlText(e);
    if (q && !gsNorm([text, e.device, e.client, e.mac, e.port, e.user].join(" ")).includes(q)) continue;
    const at = new Date(e.at), dkey = at.toLocaleDateString(LOCALE, { weekday: "long", day: "numeric", month: "long" });
    if (dkey !== day) { day = dkey; list.appendChild(el("h4", dkey, "tl-day")); }
    const row = el("div", null, "tl-row tl-s-" + e.sev);
    row.append(el("time", at.toLocaleTimeString(LOCALE, { hour: "2-digit", minute: "2-digit", second: "2-digit" })), el("span", "", "tl-dot"));
    row.appendChild(el("span", (TL_CATS.find((c) => c[0] === e.cat) || [0, e.cat])[1], "tl-tag tl-c-" + e.cat));
    const body = el("span", null, "tl-body");
    if (e.device_id && e.cat !== "wifi") {
      const a = el("a", e.device); a.href = "#"; a.title = __("Otevřít zařízení");
      a.addEventListener("click", (ev) => { ev.preventDefault(); openDetail(e.device_id); });
      body.append(a, document.createTextNode(" · "));
    }
    body.appendChild(document.createTextNode(text));
    if (e.user && e.cat === "change") body.appendChild(el("small", " – " + e.user, "muted"));
    row.appendChild(body);
    const acts = el("span", null, "tl-acts");
    if (e.mac && !tl.mac) {
      const b = el("button", __("jen klient"), "small secondary"); b.type = "button"; b.title = __("Ukázat jen události tohoto klienta");
      b.addEventListener("click", () => { tl.mac = e.mac; tl.macName = e.client || e.mac; loadTimeline(); });
      acts.appendChild(b);
    }
    const around = el("button", __("okolí ±5 min"), "small secondary"); around.type = "button";
    around.title = __("Co všechno se dělo 5 minut před a po – napříč zařízeními i klienty");
    around.addEventListener("click", () => {
      tl.device = ""; tl.mac = ""; tl.macName = ""; tl.q = ""; $("tl-q").value = ""; tl.cats = new Set(TL_CATS.map((c) => c[0]));
      tlZoom(new Date(at.getTime() + 5 * 60000).toISOString(), 10);
    });
    acts.appendChild(around);
    row.appendChild(acts);
    list.appendChild(row);
    shown++;
  }
  if (!shown) list.appendChild(el("p", __("V tomto úseku se nic nestalo."), "muted"));
  $("tl-info").textContent = d.total > d.events.length ? __`zobrazeno posledních ${d.events.length} z ${d.total} událostí – zpřesni filtr nebo klikni na sloupec`
    : __`${shown} událostí`;
}

$("tl-device").addEventListener("change", () => { tl.device = $("tl-device").value; loadTimeline(); });
$("tl-q").addEventListener("input", () => { tl.q = $("tl-q").value; renderTimeline(); });
$("tl-refresh").addEventListener("click", () => { if (!tl.minutes) tl.until = null; loadTimeline(); });
// from the device detail: the timeline only for this device
function openTimelineFor(deviceId) {
  tl.device = deviceId || ""; tl.mac = ""; tl.macName = ""; tl.minutes = null; tl.until = null;
  if (!$("detail").hidden) closeDetail();
  if ($("app").hidden) show("app");
  openSub("activity", "tl");
}
// ⋯ next to the device name: less frequent actions (timeline, backup, jumps to sections, diagnostics)
$("d-more").addEventListener("click", (ev) => {
  const d = detailData;
  if (!d) return;
  const row = devOf(detailId);
  const base = row && row.id === detailId ? deviceMenu(row).filter((x) => !x || x.label !== __("Otevřít detail")) : [];
  ctxMenu(ev, d.device.identity || d.device.serial, [
    { label: __("Časová osa"), hint: __("Co se na zařízení dělo – události na časové ose"), act: () => openTimelineFor(detailId) },
    canOperate() && { label: __("WinBox přes controller"), hint: __("Dočasný přístup jen z tvé adresy, po čase se sám zruší"), act: () => openWinbox(detailId) },
    { label: __("Zálohovat teď"), act: () => $("d-backup").click() },
    { label: __("Nástroje (ping, test rychlosti)"), act: () => openDetailTab("tools") },
    { label: __("Logy a diagnostika"), hint: __("Logy, nálezy, rozhraní a nástroje – sekce pro celou lokalitu s tímto zařízením"), act: () => jumpLogs(detailId) },
    { label: __("Diagnostika zařízení"), hint: __("Bezpečnost, VLAN a rozhraní, logy jen tohoto zařízení"), act: () => openDetailTab("diag") },
    { sep: true },
    { label: __("Porty – nastavení a podrobnosti"), act: () => jumpPorts(detailId) },
    hasWifi(d) && { label: __("Nastavení Wi-Fi"), act: () => jumpWifi() },
    base.length ? { sep: true } : null,
    ...base,
  ]);
});
// jump from the panel to the left section: the panel closes, the section opens right away with this device (and port)
function jumpPorts(devId, port) {
  closeDetail();
  pm.dev = devId || ""; pm.sel = devId && port ? devId + "|" + port : null; pm.chartFor = null;
  showView("ports", true);
}
// click on a client MAC/IP (port table etc.): the Clients section filtered to the client and its card right away
async function jumpClient(mac, fallback) {
  closeDetail();
  if (prefs.view !== "clients") showView("clients");
  activateSub("clients", "clients");
  $("clients-filter").value = "";
  await loadClients();
  const c = clientsCache.find((x) => x.mac === mac);
  if (c) { $("clients-filter").value = mac; renderClients(); }
  // a client from a port that is not (yet) in the site list: a card at least from the port data
  if (c || fallback) openClient(c || fallback); else msg(__("Klient už v seznamu není."), true);
}
function jumpWifi() {
  closeDetail();
  openSub("settings", "wifi");
}
$("d-goports").addEventListener("click", () => jumpPorts(detailId));
$("d-gowifi").addEventListener("click", jumpWifi);

// --- device availability (Activity → Availability): a strip of days, percentages, outages ---------------------------

let availDays = 30;
function fmtSpan(sec) {
  if (!sec) return "–";
  if (sec < 90) return __`${Math.round(sec)} s`;
  if (sec < 5400) return __`${Math.round(sec / 60)} min`;
  if (sec < 172800) return __`${(sec / 3600).toFixed(1)} h`;
  return __`${(sec / 86400).toFixed(1)} d`;
}
const availClass = (p) => p === null || p === undefined ? "none" : p >= 99.9 ? "ok" : p >= 99 ? "warn" : "bad";
const fmtPct = (p) => p === null || p === undefined ? "–" : (p >= 99.995 ? "100" : p.toFixed(p >= 99 ? 2 : 1)) + " %";

async function loadAvail() {
  if (!tenantId || !siteId()) return;
  let d;
  try { d = await api("GET", `/tenants/${tenantId}/sites/${siteId()}/availability?days=${availDays}`); }
  catch (e) { return msg(e.message, true); }
  segmented($("avail-range"), [[7, __("7 dní")], [30, __("30 dní")], [90, __("90 dní")]], availDays, (v) => { availDays = v; loadAvail(); });
  $("avail-sum").textContent = d.avg_pct === null ? "" : __`průměr lokality ${fmtPct(d.avg_pct)}`;
  const tb = $("avail-rows"); tb.textContent = "";
  const first = new Date(d.first_day + "T00:00:00Z");
  for (const x of d.devices) {
    const tr = el("tr"); tr.className = "clickable";
    const name = el("td"); name.append(el("strong", x.name), el("small", " " + (x.model || ""), "muted"));
    const strip = el("div", null, "avail-strip");
    x.daily.forEach((p, i) => {
      const c = el("span", null, "av-" + availClass(p));
      const day = new Date(first.getTime() + i * 86400000).toLocaleDateString(LOCALE, { day: "numeric", month: "numeric" });
      c.title = day + ": " + (p === null ? __("zařízení ještě nebylo přidané") : fmtPct(p));
      strip.appendChild(c);
    });
    const stripTd = el("td"); stripTd.appendChild(strip);
    const pct = el("td", fmtPct(x.pct), "num av-t-" + availClass(x.pct));
    const last = x.last[0];
    const lastTd = el("td", !last ? "–" : fmtTime(last.from) + " · " + (last.to ? fmtSpan(last.seconds) : __("trvá")), last && !last.to ? "av-t-bad" : "");
    tr.append(name, stripTd, pct, el("td", String(x.outages), "num"), el("td", fmtSpan(x.down_seconds), "num"),
              el("td", fmtSpan(x.longest_seconds), "num"), lastTd);
    tr.addEventListener("click", () => { tl.hours = Math.max(tl.hours, availDays >= 30 ? 720 : 168); openTimelineFor(x.id); });
    tb.appendChild(tr);
  }
  if (!d.devices.length) { const td = el("td", __("V lokalitě zatím nejsou žádná zařízení."), "muted"); td.colSpan = 7; const tr = el("tr"); tr.appendChild(td); tb.appendChild(tr); }
}

let plansOpen = 0, alertsOpen = [0, 0];
function activityBadge() { setBadge("alerts", plansOpen + alertsOpen[0], alertsOpen[1] ? "bad" : "warn"); }

function setBadge(key, n, cls) {
  if (key === "alerts") { const hb = $("hdr-bell-n"); hb.textContent = n ? String(n) : ""; hb.hidden = !n; hb.className = "hbell-n" + (cls ? " nb-" + cls : ""); }
  const b = navBadges[key]; if (!b) return;
  b.textContent = n ? String(n) : ""; b.hidden = !n; b.className = "nbadge" + (cls ? " nb-" + cls : "");
}

// device panel: Overview · Ports · Wi-Fi · Diagnostics and logs (that one has its own subtabs)
// panel tabs: Overview, Management, Changes. Ports and Wi-Fi have their sections on the left; diagnostics and logs are for now
// in the ⋯ menu (they will move into their own section on the left)
const DETAIL_TABS = ["over", "ports", "manage", "wifi", "chg", "diag"];
const DIAG_TABS = ["sec", "vlan", "tools", "logs"];
const DETAIL_LOADERS = { over: (id) => { loadControl(id); loadDevAttn(id); if (detailData && hasWifi(detailData)) loadDevWifi(id); },
  manage: (id) => { loadControl(id); renderDevActs(); },
  chg: (id) => { loadChanges(id); loadDevStats(id); }, logs: (id) => loadLogs(id), tools: (id) => loadBw(id) };
function showDetailTab(key) {
  if (DIAG_TABS.includes(key)) { prefs.diagTab = key; key = "diag"; }
  if (key === "ports" || key === "wifi") key = "over";
  if (!DETAIL_TABS.includes(key) || ($("dt-" + key).hidden && key !== "diag")) key = "over";
  prefs.detailTab = key; savePrefs();
  for (const k of DETAIL_TABS) { $("dp-" + k).hidden = k !== key; $("dt-" + k).className = k === key ? "active" : ""; }
  const dk = DIAG_TABS.includes(prefs.diagTab) ? prefs.diagTab : "sec";
  for (const k of DIAG_TABS) { $("dp-" + k).hidden = k !== dk; $("dt-" + k).className = k === dk ? "active" : ""; }
  return key === "diag" ? dk : key;
}
function openDetailTab(key) {
  const shown = showDetailTab(key);
  if (DETAIL_LOADERS[shown] && detailId) DETAIL_LOADERS[shown](detailId);
}
for (const k of [...DETAIL_TABS, ...DIAG_TABS]) $("dt-" + k).addEventListener("click", () => openDetailTab(k));
// detail panel: narrow next to the list, a button widens it (the choice is remembered)
function detailWide(on) {
  $("detail").className = "dev-drawer" + (on ? " wide" : "");
  $("d-wide").setAttribute("aria-pressed", String(!!on)); $("d-wide").title = on ? __("Zúžit panel") : __("Rozšířit panel");
}
$("d-wide").addEventListener("click", () => { prefs.detailWide = !prefs.detailWide; savePrefs(); detailWide(prefs.detailWide); });
detailWide(!!prefs.detailWide);

// segmented-control style switch: options = [[value, label], …]
function segmented(box, options, value, onChange) {
  box.textContent = "";
  box.className = "seg";
  for (const [v, label, disabled] of options) {
    const b = el("button", label, v === value ? "active" : "");
    b.type = "button";
    b.disabled = !!disabled;
    b.addEventListener("click", () => { if (v !== value) onChange(v); });
    box.appendChild(b);
  }
}

// --- port panel with views (link, native VLAN, VLAN, PoE, errors) ----------------------------

const PORT_RE = /^(ether|sfp|combo|qsfp)/;
const PORT_VIEWS = [["link", __("Přehled")], ["pvid", __("Native VLAN")], ["vlan", __("VLAN tagování")], ["poe", "PoE"],
  ["err", __("Chyby")], ["anom", __("Anomálie")]];
const PORT_OPTS = [["portDev", __("Připojená zařízení")], ["portTable", __("Tabulka portů")]];
let portCtx = null;

function portNum(name) {
  const m = String(name).match(/(\d+)(?!.*\d)/);
  return m ? Number(m[1]) : 0;
}

function shortName(s, n = 9) {
  s = String(s || "");
  return s.length > n ? s.slice(0, n - 1) + "…" : s;
}

function vlanSet(list) {
  const out = new Set();
  for (const x of list || []) for (const part of String(x).split(",")) if (part) out.add(part.trim());
  return out;
}

function portOpt(key) { return prefs[key] !== false; }

function renderPorts(devId, d) {
  const phys = (d.interfaces || []).filter((i) => i.type === "ether" && PORT_RE.test(i.name));
  const bySfp = (sfp) => phys.filter((i) => /^(sfp|qsfp)/.test(i.name) === sfp).sort((a, b) => portNum(a.name) - portNum(b.name));
  if (!portCtx || portCtx.devId !== devId) { portPick.clear(); portMulti = false; profCache = null; $("port-sel").hidden = true; }
  const bonds = d.bonds || [];
  const bondOf = {};
  for (const b of bonds) for (const m of b.slaves) bondOf[m] = b.name;
  portCtx = { devId, phys, cu: bySfp(false), sfp: bySfp(true), vnames: d.vlan_names || {}, bonds, bondOf, siteVlans: d.site_vlans,
              managed: !!(d.device && d.device.managed_at),
              bondIfaces: (d.interfaces || []).filter((i) => i.type === "bond") };
  drawPorts();
}

function drawPortOpts() {
  const box = $("d-ports-opts"); box.textContent = "";
  for (const [key, label] of PORT_OPTS) {
    const b = el("button", label, "toggle" + (portOpt(key) ? " on" : ""));
    b.type = "button";
    b.setAttribute("aria-pressed", portOpt(key) ? "true" : "false");
    b.addEventListener("click", () => { prefs[key] = !portOpt(key); savePrefs(); drawPorts(); });
    box.appendChild(b);
  }
  const m = el("button", __("Vybrat více portů"), "toggle" + (portMulti ? " on" : ""));
  m.type = "button"; m.setAttribute("aria-pressed", portMulti ? "true" : "false");
  m.title = __("Hromadná úprava, profil na víc portů, LACP (taky Ctrl/Shift + klik)");
  m.addEventListener("click", () => { portMulti = !portMulti; if (!portMulti) portPick.clear(); drawPorts(); drawPortPick(); });
  box.appendChild(m);
}

function drawPorts() {
  const c = portCtx;
  const view = PORT_VIEWS.some(([v]) => v === prefs.portView) ? prefs.portView : "link";
  segmented($("d-ports-views"), PORT_VIEWS, view, (v) => { prefs.portView = v; savePrefs(); drawPorts(); });
  drawPortOpts();
  const box = $("d-ports"); box.textContent = "";
  $("d-vlan-filter").hidden = view !== "vlan";
  portLegend(view);
  drawPortTable();
  drawSiteVlans(box);
  if (!c.phys.length) { box.appendChild(el("p", __("Žádné fyzické porty v inventuře"), "muted")); return; }
  if (view === "vlan") return drawVlanMatrix(box);
  const row = el("div", null, "port-row");
  const labels = portOpt("portDev");
  const two = c.cu.length > 8;
  for (const group of [c.cu, c.sfp]) if (group.length) row.appendChild(portGroup(group, (i) => portTile(i, view), labels, two));
  box.appendChild(row);
  drawBonds(box);
}

// --- site VLANs missing on a monitored switch: a note (the controller does not change it) ---------
function drawSiteVlans(box) {
  const sv = portCtx.siteVlans;
  if (!sv || (!sv.missing.length && sv.vlan_filtering)) return;
  const b = el("div", null, "banner warn");
  const parts = [];
  if (sv.missing.length) parts.push(__`na zařízení chybí VLAN ${sv.missing.join(", ")}`);
  if (!sv.vlan_filtering) parts.push(__`bridge ${sv.bridge} nemá zapnuté vlan-filtering`);
  b.appendChild(el("span", __`Lokalita má ${sv.site_vlans.length} sítí – ${parts.join(", ")}. `));
  // only a monitored device gets this (a managed one receives the site VLANs with the reconcile)
  b.appendChild(el("span", __("Sledované zařízení controller nemění – VLAN doplň ve WinBoxu, nebo zařízení převezmi do řízení.")));
  box.appendChild(b);
}

// --- LACP bonds: a row below the ports, click = VLAN settings on the bond, right button = actions --------
function drawBonds(box) {
  const c = portCtx;
  if (!c.bonds.length) return;
  if (!profCache) api("GET", `/tenants/${tenantId}/port-profiles`).then((r) => { profCache = r; }).catch(() => { profCache = []; });
  const wrap = el("div", null, "bond-row");
  wrap.appendChild(el("span", "LACP", "bond-h"));
  for (const b of c.bonds) {
    const iface = c.bondIfaces.find((i) => i.name === b.name) || { name: b.name };
    const chip = el("button", null, "bond-chip " + (b.running ? "up" : "down") + (trafficState.iface === b.name ? " selected" : ""));
    chip.type = "button";
    chip.append(el("b", b.name), el("span", ` · ${b.slaves.map((m) => portNum(m)).join(", ")}`, "muted"));
    if (b.mlag_id) chip.appendChild(el("span", ` · MLAG ${b.mlag_id}`, "muted"));
    chip.title = __`${b.name} (802.3ad) – porty ${b.slaves.join(", ")}${b.running ? "" : __(" – NEBĚŽÍ (protistrana bez LACP?)")}\nklik = VLAN a profil bondu · pravé tlačítko = akce`;
    chip.addEventListener("click", () => selectPortTraffic(b.name));
    chip.addEventListener("contextmenu", (ev) => ctxMenu(ev, `${b.name} · ${b.slaves.join(", ")}`, bondMenu(b, iface)));
    wrap.appendChild(chip);
  }
  box.appendChild(wrap);
}

function bondMenu(b, iface) {
  const can = canManage();
  const profs = profCache || [];
  if (!profCache) api("GET", `/tenants/${tenantId}/port-profiles`).then((r) => { profCache = r; }).catch(() => { profCache = []; });
  return [
    !b.running ? { label: __("⚠ bond neběží – protistrana musí mít LACP (802.3ad)"), disabled: true } : null,
    { label: __("VLAN a nastavení bondu…"), key: "Enter", act: () => selectPortTraffic(b.name) },
    { label: __("Graf provozu"), act: () => showTraffic(detailId, b.name) },
    profs.length ? { head: __("Profil (VLAN)") } : null,
    ...(portCtx.managed ? profs.slice(0, 8) : []).map((pf) => ({ label: pf.name, disabled: !can, act: () => bulkPorts([b.name], { profile_id: pf.id }) })),
    { sep: true },
    !portCtx.managed ? { label: __("Sledované zařízení – bond se mění ve WinBoxu"), disabled: true } : b.mtc ? { label: __("Zrušit bond (porty zpět do bridge)"), danger: true, disabled: !can, act: () => removeBond(b) }
          : { label: __("Bond nevytvořil controller – ruší se v RouterOS"), disabled: true },
  ];
}

async function removeBond(b) {
  if (!(await ask(__`Zrušit bond ${b.name}? Porty ${b.slaves.join(", ")} se vrátí do bridge s VLAN bondu. Vypni LACP i na protistraně.`))) return;
  try {
    const r = await api("POST", `/tenants/${tenantId}/devices/${detailId}/bonds`, { kind: "bond_remove", name: b.name, apply: true });
    msg(__`Odesláno: ${r.summary}`); showApply(r.apply); loadPlans();
  } catch (e) { msg(e.message, true); }
}

function vlanTitle(vid) {
  const v = portCtx.vnames[vid];
  return v && v.name ? `${v.name} (${vid})` : `VLAN ${vid}`;
}

function drawVlanMatrix(box) {
  const c = portCtx;
  const vids = new Set();
  for (const i of c.phys) {
    const p = i.port || {};
    for (const v of [...vlanSet(p.tagged), ...vlanSet(p.untagged)]) vids.add(v);
    if (p.pvid) vids.add(String(p.pvid));
  }
  const q = $("d-vlan-filter").value.trim().toLowerCase();
  const hit = (v) => !q || v.includes(q) || vlanTitle(v).toLowerCase().includes(q)
    || String((c.vnames[v] || {}).subnet || "").includes(q);
  const list = [...vids].filter(hit).sort((a, b) => (parseInt(a, 10) || 0) - (parseInt(b, 10) || 0));
  if (!list.length) { box.appendChild(el("p", vids.size ? __("Žádná VLAN neodpovídá filtru") : __("Porty nejsou v bridgi s VLAN"), "muted")); return; }
  for (const vid of list) {
    const members = c.phys.filter((i) => vlanMember(i, vid)).length;
    const r = el("div", null, "vlan-row");
    const head = el("div", null, "vlan-head");
    const name = el("div", vlanTitle(vid), "vlan-name");
    name.appendChild(el("span", ` · ${nPorts(members)}`, "muted"));
    head.appendChild(name);
    const sub = (c.vnames[vid] || {}).subnet;
    if (sub) head.appendChild(el("span", sub, "vlan-subnet"));
    r.appendChild(head);
    const row = el("div", null, "port-row");
    for (const group of [c.cu, c.sfp]) if (group.length) row.appendChild(portGroup(group, (i) => vlanTile(i, vid), false, c.cu.length > 8));
    r.appendChild(row);
    box.appendChild(r);
  }
}

function vlanMember(i, vid) {
  const p = i.port || {};
  if (vlanSet(p.tagged).has(vid)) return "tagged";
  if (vlanSet(p.untagged).has(vid) || String(p.pvid) === vid) return "native";
  return null;
}

function portGroup(ports, tileFn, withLabels, twoRowPanel = false) {
  // more than 8 ports: as on the MikroTik front panel – even on top, odd at the bottom (port 1 is bottom left);
  // otherwise one row. SFPs next to a two-row panel also go into two rows (26 on top, 25 at the bottom).
  const twoRows = ports.length > 8 || (twoRowPanel && ports.length > 1);
  const top = twoRows ? ports.filter((_, k) => k % 2 === 1) : ports;
  const bottom = twoRows ? ports.filter((_, k) => k % 2 === 0) : [];
  const g = el("div", null, "port-group" + (withLabels ? "" : " compact"));
  g.style.gridTemplateColumns = `repeat(${Math.max(top.length, bottom.length)}, 52px)`;
  const place = (node, row, col) => { node.style.gridRow = String(row); node.style.gridColumn = String(col); g.appendChild(node); };
  const off = withLabels ? 1 : 0;
  top.forEach((i, k) => { if (withLabels) place(portLabel(i, "above"), 1, k + 1); place(tileWrap(i, tileFn), 1 + off, k + 1); });
  bottom.forEach((i, k) => { place(tileWrap(i, tileFn), 2 + off, k + 1); if (withLabels) place(portLabel(i, "below"), 4, k + 1); });
  return g;
}

function tileWrap(i, tileFn) {
  const t = tileFn(i);
  t.type = "button";
  if (/^(sfp|qsfp)/.test(i.name)) { t.className += " sfp"; t.appendChild(el("span", /plus/.test(i.name) ? "SFP+" : "SFP", "tag")); }
  t.appendChild(el("span", String(portNum(i.name)), "num"));
  t.title = portTooltip(i) + __("\nCtrl/Shift + klik = výběr více portů · pravé tlačítko = akce");
  t.addEventListener("contextmenu", (ev) => ctxMenu(ev, portMenuTitle(i), portMenu(i)));
  t.addEventListener("click", (ev) => {
    if (ev.ctrlKey || ev.metaKey || ev.shiftKey || portMulti) { togglePortPick(i.name); return; }
    selectPortTraffic(i.name);
  });
  if (trafficState.iface === i.name || (portCtx && portCtx.bondOf && portCtx.bondOf[i.name] && trafficState.iface === portCtx.bondOf[i.name])) t.className += " selected";
  if (portPick.has(i.name)) t.className += " picked";
  return t;
}

// --- icons of connected devices (simple SVG, colour from CSS) ---
const DEV_ICONS = {
  router: [["rect", { x: 3, y: 9, width: 18, height: 8, rx: 2 }], ["circle", { cx: 7, cy: 13, r: 1 }], ["circle", { cx: 11, cy: 13, r: 1 }],
    ["path", { d: "M8 9 6 4M16 9l2-5" }]],
  switch: [["rect", { x: 2, y: 8, width: 20, height: 8, rx: 1.5 }], ["path", { d: "M5 12h2M9 12h2M13 12h2M17 12h2" }]],
  ap: [["circle", { cx: 12, cy: 12, r: 8.5 }], ["circle", { cx: 12, cy: 12, r: 2.5 }]],
  camera: [["rect", { x: 3, y: 6, width: 13, height: 8, rx: 2 }], ["circle", { cx: 9.5, cy: 10, r: 2 }],
    ["path", { d: "M16 9l5-2v7l-5-2M8 14v5h6" }]],
  pc: [["rect", { x: 3, y: 4, width: 18, height: 12, rx: 1.5 }], ["path", { d: "M9 20h6M12 16v4" }]],
  server: [["rect", { x: 4, y: 3, width: 16, height: 5, rx: 1 }], ["rect", { x: 4, y: 10, width: 16, height: 5, rx: 1 }],
    ["rect", { x: 4, y: 17, width: 16, height: 4, rx: 1 }], ["path", { d: "M7 5.5h1M7 12.5h1" }]],
  nas: [["rect", { x: 6, y: 2.5, width: 12, height: 19, rx: 2 }], ["path", { d: "M9 7h6M9 11h6M9 15h6" }]],
  printer: [["rect", { x: 3, y: 9, width: 18, height: 8, rx: 1.5 }], ["path", { d: "M7 9V3h10v6M7 14h10v7H7z" }]],
  phone: [["rect", { x: 4, y: 4, width: 16, height: 16, rx: 2 }], ["path", { d: "M8 8h8M8 12h2M12 12h2M16 12h0M8 16h2M12 16h2" }]],
  tv: [["rect", { x: 2, y: 5, width: 20, height: 12, rx: 1.5 }], ["path", { d: "M8 21h8" }]],
  unknown: [["circle", { cx: 12, cy: 12, r: 8.5 }], ["path", { d: "M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.7.4-1 .9-1 1.7M12 16.5v.5" }]],
};
const KIND_LABEL = { router: "router", switch: "switch", ap: "AP", camera: __("kamera"), pc: __("počítač"), server: "server",
  nas: "NAS", printer: __("tiskárna"), phone: __("telefon"), tv: "TV", unknown: __("zařízení") };

function devIcon(kind, cls = "") {
  const s = svgEl("svg", { viewBox: "0 0 24 24", class: "dev-ico " + (kind || "unknown") + " " + cls, "aria-hidden": "true" });
  for (const [tag, attrs] of DEV_ICONS[kind] || DEV_ICONS.unknown) s.appendChild(svgEl(tag, attrs));
  return s;
}

function portLabel(i, pos) {
  const n = i.connected, p = i.port || {};
  const c = el("div", null, "port-label " + pos);
  const w = p.poe_power && Number(p.poe_power) > 0 ? `${Number(p.poe_power).toFixed(2)} W` : "";
  if (!n) { c.appendChild(el("span", w, "poe-w")); return c; }
  const name = el("span", shortName(n.name), n.managed ? "managed" : "");
  const ico = el("span", null, "dev" + (n.managed ? " managed" : "") + (i.running ? "" : " gone"));
  ico.appendChild(devIcon(n.kind));
  if (pos === "above") c.append(el("span", w, "poe-w"), name, ico); else c.append(ico, name, el("span", w, "poe-w"));
  c.title = [n.name, KIND_LABEL[n.kind] || "", n.model || "", n.ip || "", n.mac || "",
    n.count > 1 ? __`${n.count} MAC adres za portem` : ""].filter(Boolean).join("\n");
  return c;
}

function linkClass(i) {
  const p = i.port || {};
  if (i.disabled) return "off";
  if (!i.running || (p.link && p.link !== "link-ok")) return "down";
  return p.rate && !/G/.test(p.rate) ? "fe" : "gbe";
}

function isUplink(i) {
  const p = i.port || {}, n = i.connected;
  return p.stp_role === "root-port" || (!p.stp_role && !!n && n.managed && n.kind === "router");
}

function portTile(i, view) {
  const p = i.port || {};
  const lc = linkClass(i);
  const t = el("button", null, "port");
  if (view === "link") {
    // overview: colour = link, badges in the corners = PoE, uplink, STP, errors/anomalies
    t.className += " " + lc;
    for (const b of portBadges(i)) {
      const s = el("span", b.text, "pb " + b.pos + " " + b.cls);
      s.setAttribute("aria-label", b.title);
      t.appendChild(s);
    }
    const lv = portLevel(i);
    if (lv) t.className += " lv-" + lv;
  } else if (view === "pvid") {
    t.className += " plain" + (lc === "down" || lc === "off" ? " dim" : "");
    t.appendChild(el("span", p.pvid ? String(p.pvid) : "–", "big"));
  } else if (view === "poe") {
    const w = Number(p.poe_power) || 0;
    if (w > 0) t.className += w >= 15 ? " poe3" : w >= 5 ? " poe2" : " poe1";
    else t.className += p.poe ? " plain" : " down";
    t.appendChild(el("span", w > 0 ? w.toFixed(1) : (p.poe ? "0" : ""), "big small"));
  } else if (view === "err") {
    const e = (Number(i.rx_error) || 0) + (Number(i.tx_error) || 0);
    const ld = Number(i.link_downs) || 0;
    t.className += e > 100 ? " err2" : e > 0 ? " err1" : lc === "down" || lc === "off" ? " down" : " plain";
    if (e) t.appendChild(el("span", e > 999 ? Math.round(e / 1000) + "k" : String(e), "big small"));
    // 1–2 link drops since boot are normal (plugging in), more is worth attention
    if (ld >= 3) t.appendChild(el("span", `↯${ld}`, "ico br"));
  } else if (view === "anom") {
    const a = i.anomaly ? i.anomaly.score : 0;
    t.className += a >= 50 ? " err2" : a >= 20 ? " err1" : a > 0 ? " poe1" : lc === "down" || lc === "off" ? " down" : " plain";
    t.appendChild(el("span", a ? String(a) : "0", "big small"));
  }
  return t;
}

// port state for the overview: problems (STP, loop, errors, anomalies, half-duplex) and information (PoE, uplink)
function portIssues(i) {
  const p = i.port || {}, a = i.anomaly, out = [];
  const e = (Number(i.rx_error) || 0) + (Number(i.tx_error) || 0);
  if (p.loop) out.push(["bad", __("smyčka – loop protect port vypnul")]);
  if (p.poe && /fault|overload|short|error/i.test(p.poe)) out.push(["bad", __`PoE porucha (${p.poe})`]);
  if (p.stp_forwarding === false && i.running) out.push(["warn", __`STP blokuje (${STP_LABEL[p.stp_role] || p.stp_role || "?"})`]);
  if (p.full_duplex === false && i.running) out.push(["warn", "half-duplex"]);
  if (e > 100) out.push(["bad", __`${e} chyb RX/TX`]); else if (e > 0) out.push(["warn", __`${e} chyb RX/TX`]);
  if (a && a.score >= 50) out.push(["bad", __`anomálie ${a.score}: ${a.reasons.join(", ")}`]);
  else if (a && a.score >= 20) out.push(["warn", __`anomálie ${a.score}: ${a.reasons.join(", ")}`]);
  if ((Number(i.link_downs) || 0) >= 3) out.push(["warn", __`${i.link_downs}× výpadek linky`]);
  return out;
}

function portLevel(i) {
  const is = portIssues(i);
  return is.some(([l]) => l === "bad") ? "bad" : is.length ? "warn" : "";
}

function portBadges(i) {
  const p = i.port || {}, out = [];
  const w = Number(p.poe_power) || 0;
  const poeOn = w > 0 || (p.poe && /powered-on/.test(p.poe));
  if (p.poe && /fault|overload|short|error/i.test(p.poe)) out.push({ pos: "tl", cls: "bad", text: "⚡", title: __("PoE porucha") });
  else if (poeOn) out.push({ pos: "tl", cls: w >= 15 ? "poe3" : "poe", text: "⚡", title: `PoE ${w ? w.toFixed(1) + " W" : __("zapnuto")}` });
  if (isUplink(i)) out.push({ pos: "tr", cls: "up", text: "↑", title: "uplink" });
  else if (portCtx && portCtx.bondOf && portCtx.bondOf[i.name]) out.push({ pos: "tr", cls: "bond", text: "⛓", title: __`v bondu ${portCtx.bondOf[i.name]}` });
  if (p.loop) out.push({ pos: "br", cls: "bad", text: "↻", title: __("smyčka") });
  else if (p.stp_forwarding === false && i.running) out.push({ pos: "br", cls: "stp", text: "⊘", title: __("STP blokuje") });
  const lv = portLevel(i);
  if (lv && !p.loop) out.push({ pos: "bl2", cls: lv, text: "!", title: portIssues(i).map(([, t]) => t).join(", ") });
  if (p.full_duplex === false && i.running) out.push({ pos: "mid", cls: "hd", text: "HD", title: "half-duplex" });
  return out;
}

function vlanTile(i, vid) {
  const m = vlanMember(i, vid);
  return el("button", null, "port " + (m === "tagged" ? "vt" : m === "native" ? "vn" : "down"));
}

function portTooltip(i) {
  const p = i.port || {}, n = i.connected, a = i.anomaly;
  return [
    i.name + (i.comment ? ` – ${i.comment}` : ""),
    ...portIssues(i).map(([l, t]) => (l === "bad" ? "⛔ " : "⚠ ") + t),
    i.disabled ? __("vypnutý") : (i.running ? __`linka ${p.rate || "ok"}${p.full_duplex === false ? " half-duplex" : ""}` : __("bez linky")),
    p.pvid ? `PVID ${p.pvid}` + (p.tagged && p.tagged.length ? __`, tagované ${p.tagged.join(",")}` : "") : "",
    p.stp_role ? `STP ${p.stp_role}${p.stp_forwarding === false ? __(" (blokuje)") : ""}` : "",
    p.poe ? `PoE ${p.poe}${p.poe_power ? " " + p.poe_power + " W" : ""}` : "",
    p.loop ? __("SMYČKA – loop protect port vypnul") : "",
    p.sfp_rx_power ? `SFP RX ${p.sfp_rx_power} dBm` : "",
    n ? __`připojeno: ${n.name}${n.ip ? " " + n.ip : ""}` : "",
    a ? __`anomálie ${a.score}: ${a.reasons.join(", ")}` : "",
    __`chyby RX/TX ${i.rx_error || 0}/${i.tx_error || 0}, výpadky linky ${i.link_downs || 0}`,
  ].filter(Boolean).join("\n");
}

const LEGENDS = {
  link: [["gbe", "GbE+"], ["fe", "FE"], ["down", __("bez linky")], ["off", __("vypnutý")], [null, "⚡ PoE"], [null, "↑ uplink"],
    [null, __("⊘ STP blokuje")], [null, __("↻ smyčka")], ["lv-warn", __("! varování")], ["lv-bad", __("! problém (chyby, anomálie, PoE porucha)")]],
  pvid: [["plain", __("číslo = native VLAN (PVID)")], ["dim", __("port bez linky")]],
  vlan: [["vt", __("tagovaná")], ["vn", __("native (netagovaná)")], ["down", __("není členem")]],
  poe: [["poe1", "< 5 W"], ["poe2", "5–15 W"], ["poe3", "≥ 15 W"], ["plain", __("PoE bez odběru")], ["down", __("bez PoE")]],
  err: [["plain", __("bez chyb")], ["err1", __("chyby")], ["err2", __("> 100 chyb")], [null, __("↯ výpadky linky (od 3)")]],
  anom: [["plain", __("0 = v pořádku")], ["poe1", "1–19"], ["err1", "20–49"], ["err2", "50–100"], [null, __("skóre za 24 h: výpadky, chyby, duplex")]],
};

function portLegend(view) {
  const lg = $("d-ports-legend"); lg.textContent = "";
  for (const [cls, label] of LEGENDS[view]) {
    const s = el("span");
    if (cls) s.appendChild(el("i", null, "sw " + cls));
    s.appendChild(document.createTextNode(label));
    lg.appendChild(s);
  }
  if (view === "poe") {
    const total = portCtx.phys.reduce((a, i) => a + (Number((i.port || {}).poe_power) || 0), 0);
    lg.appendChild(el("b", __`celkem ${total.toFixed(1)} W`));
  }
  if (view === "anom") {
    const worst = portCtx.phys.reduce((a, i) => Math.max(a, i.anomaly ? i.anomaly.score : 0), 0);
    lg.appendChild(el("b", __`nejhorší port ${worst}`));
  }
  if (view === "link") {
    const bad = portCtx.phys.filter((i) => portLevel(i)).length;
    if (bad) lg.appendChild(el("b", __`${bad} ${bad === 1 ? __("port potřebuje") : __("porty potřebují")} pozornost`));
  }
  lg.appendChild(el("span", __("klik = nastavení a graf · pravé tlačítko = akce"), "muted"));
}

// --- port table (like UniFi) ---
const PT_COLS = [
  ["port", __("Port"), (i) => portNum(i.name) + (/^(sfp|qsfp)/.test(i.name) ? 1000 : 0)],
  ["name", __("Název"), (i) => i.comment || ""],
  ["anom", __("Anomálie"), (i) => (i.anomaly ? i.anomaly.score : 0)],
  ["stp", "STP", (i) => (i.port || {}).stp_role || ""],
  ["conn", __("Připojeno"), (i) => (i.connected ? i.connected.name : "")],
  ["poe", "PoE", (i) => Number((i.port || {}).poe_power) || ((i.port || {}).poe ? 0.001 : -1)],
  ["speed", __("Rychlost"), (i) => (i.running ? rateNum((i.port || {}).rate) : -1)],
  ["mac", "MAC", (i) => (i.connected ? i.connected.mac || "" : "")],
  ["ip", "IP", (i) => ipNum(i.connected && i.connected.ip)],
  ["prof", __("Profil"), (i) => i.profile || ""],
  ["pvid", __("Native VLAN"), (i) => Number((i.port || {}).pvid) || 0],
  ["tag", __("Tagované"), (i) => ((i.port || {}).tagged || []).join(",")],
];
const STP_LABEL = { "root-port": "root port", "designated-port": "designated", "alternate-port": "alternate",
  "backup-port": "backup", disabled: __("vypnuto") };

function rateNum(r) {
  const m = String(r || "").match(/^([\d.]+)([MG])/);
  return m ? Number(m[1]) * (m[2] === "G" ? 1000 : 1) : 0;
}

function ipNum(ip) {
  const p = String(ip || "").split(".");
  return p.length === 4 ? p.reduce((a, x) => a * 256 + (Number(x) || 0), 0) : 0;
}

function drawPortTable() {
  const wrap = $("d-ptable-wrap");
  wrap.hidden = !portOpt("portTable") || !portCtx.phys.length;
  if (wrap.hidden) return;
  const sort = PT_COLS.some(([k]) => k === prefs.ptSort) ? prefs.ptSort : "port";
  const desc = !!prefs.ptDesc;
  const h = $("d-ptable-h"); h.textContent = "";
  for (const [key, label] of PT_COLS) {
    const th = el("th", label + (key === sort ? (desc ? " ▾" : " ▴") : ""), key === sort ? "sorted" : "");
    th.addEventListener("click", () => {
      if (prefs.ptSort === key) prefs.ptDesc = !desc; else { prefs.ptSort = key; prefs.ptDesc = key === "anom" || key === "poe"; }
      savePrefs(); drawPortTable();
    });
    h.appendChild(th);
  }
  const fn = PT_COLS.find(([k]) => k === sort)[2];
  const rows = [...portCtx.cu, ...portCtx.sfp].sort((a, b) => {
    const x = fn(a), y = fn(b);
    const r = typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y), LOCALE);
    return (desc ? -r : r) || portNum(a.name) - portNum(b.name);
  });
  const tb = $("d-ptable-b"); tb.textContent = "";
  for (const i of rows) {
    const p = i.port || {}, n = i.connected, a = i.anomaly;
    const tr = el("tr", null, trafficState.iface === i.name || (portCtx && portCtx.bondOf && portCtx.bondOf[i.name] && trafficState.iface === portCtx.bondOf[i.name]) ? "selected" : "");
    const pc = el("td", null, "pt-port");
    const sq = el("span", String(portNum(i.name)), "pt-sq " + linkClass(i));
    pc.append(sq, el("span", i.name, "muted"));
    if (detailData && detailData.mng_port === i.name) pc.appendChild(el("span", "MNG", "badge mngb"));
    tr.appendChild(pc);
    tr.appendChild(el("td", i.comment || ""));
    const ac = el("td", a ? String(a.score) : "0", "pt-anom " + (!a ? "ok" : a.score >= 50 ? "bad" : a.score >= 20 ? "warn" : "low"));
    if (a) ac.title = a.reasons.join(", ");
    tr.appendChild(ac);
    tr.appendChild(el("td", p.stp_role ? (STP_LABEL[p.stp_role] || p.stp_role) + (p.edge ? " · edge" : "") : "–",
      p.stp_forwarding === false ? "warn" : ""));
    const cc = el("td", null, "pt-conn");
    if (n) { cc.appendChild(devIcon(n.kind, "sm")); cc.appendChild(el("span", n.name, n.managed ? "managed" : "")); }
    tr.appendChild(cc);
    const w = Number(p.poe_power) || 0;
    tr.appendChild(el("td", p.poe ? (w > 0 ? `${w.toFixed(1)} W` : (/off/.test(p.poe) ? __("vyp.") : "0 W")) : "–"));
    const sp = el("td", i.disabled ? __("vypnutý") : i.running ? (p.rate || __("linka")) + (p.full_duplex === false ? " HD" : "") : "–",
      i.running ? (linkClass(i) === "fe" ? "fe" : "gbe") : "muted");
    tr.appendChild(sp);
    tr.appendChild(el("td", n && n.mac ? n.mac.toLowerCase() : "", "mono"));
    tr.appendChild(el("td", n && n.ip ? n.ip : ""));
    tr.appendChild(el("td", i.profile || "–", i.profile ? "" : "muted"));
    tr.appendChild(el("td", p.pvid ? vlanTitle(String(p.pvid)) : "–"));
    tr.appendChild(el("td", (p.tagged || []).join(", ") || "–", (p.tagged || []).length ? "" : "muted"));
    tr.addEventListener("click", () => selectPortTraffic(i.name));
    tr.addEventListener("contextmenu", (ev) => ctxMenu(ev, portMenuTitle(i), portMenu(i)));
    tb.appendChild(tr);
  }
}

$("d-vlan-filter").addEventListener("input", () => { if (portCtx) drawPorts(); });

// --- traffic chart (whole device / port; traffic, errors, drops) ------------------------------

const TR_METRICS = [["bps", __("Provoz")], ["err", __("Chyby")], ["drop", __("Zahozené")]];
const TR_DIRS = [["all", __("Vše")], ["rx", __("↓ Přijato")], ["tx", __("↑ Odesláno")]];
const TR_RANGES = [[6, "6H"], [24, "1D"], [168, "1T"], [720, "1M"], [8760, "1R"]];
const trafficState = {
  iface: "*", lastPort: null,
  metric: prefs.trMetric || "bps", dir: prefs.trDir || "all", hours: Number(prefs.trHours) || 24,
};
let trafficData = null;

function fmtBps(v) {
  if (v == null) return "–";
  const u = [["G", 1e9], ["M", 1e6], ["k", 1e3]];
  for (const [n, f] of u) if (v >= f) return (v / f).toFixed(v / f >= 10 ? 0 : 1) + ` ${n}b/s`;
  return `${Math.round(v)} b/s`;
}

function fmtVal(v) {
  if (trafficState.metric === "bps") return fmtBps(v);
  return v == null ? "–" : `${Math.round(v)}`;
}

function selectPortTraffic(name, member) {
  // a click on a LACP bond member selects the bond: all its ports are highlighted and VLANs are set together.
  // The port itself (description, PoE) is opened from the right button → Edit port.
  if (!member && portCtx && portCtx.bondOf && portCtx.bondOf[name]) name = portCtx.bondOf[name];
  trafficState.lastPort = name;
  showTraffic(detailId, name);
  loadPortEditor(name);
}

// --- selecting multiple ports: bulk edit, profile, LACP ------------------------------------------

const portPick = new Set();
let portMulti = false;
let profCache = null;

function togglePortPick(name) {
  if (portPick.has(name)) portPick.delete(name); else portPick.add(name);
  drawPorts();
  drawPortPick();
}

// Czech declension by count; the translation has its own text for each form
const nPorts = (n) => (n === 1 ? __`${n} port` : n >= 2 && n <= 4 ? __`${n} porty` : __`${n} portů`);
const nSw = (n) => (n === 1 ? __`${n} switch` : __`${n} switche`);
const nSwitches = (n) => (n === 1 ? __`${n} switchi` : __`${n} switchích`);

function clearPortPick() { portPick.clear(); portMulti = false; if (portCtx) drawPorts(); drawPortPick(); }

async function drawPortPick() {
  const box = $("port-sel");
  box.textContent = "";
  box.hidden = !portPick.size && !portMulti;
  if (box.hidden) return;
  const names = [...portPick].sort((a, b) => portNum(a) - portNum(b));
  const head = el("div", null, "ps-head");
  head.append(el("b", names.length ? __`Vybráno ${names.length}: ${names.join(", ")}` : __("Klikni na porty, které chceš vybrat")));
  const x = el("button", __("Zrušit výběr"), "small secondary"); x.type = "button"; x.onclick = clearPortPick;
  head.appendChild(x);
  box.appendChild(head);
  if (!names.length) return;
  if (!portCtx.managed) {
    box.appendChild(monitoredBanner(__("Sledované zařízení controller nemění – hromadné změny portů a LACP dělej ve WinBoxu, nebo zařízení převezmi do řízení.")));
    return;
  }
  if (!profCache) { try { profCache = await api("GET", `/tenants/${tenantId}/port-profiles`); } catch (e) { profCache = []; } }
  const bar = el("div", null, "ps-bar");
  const sel = el("select"); sel.setAttribute("aria-label", __("Profil"));
  const o0 = el("option", __("— profil —")); o0.value = ""; sel.appendChild(o0);
  for (const pf of profCache) { const o = el("option", pf.name); o.value = String(pf.id); sel.appendChild(o); }
  const useP = el("button", __("Použít profil"), "small"); useP.type = "button";
  useP.onclick = () => { if (!sel.value) return msg(__("Vyber profil"), true); bulkPorts(names, { profile_id: Number(sel.value) }); };
  bar.append(sel, useP);
  const act = (label, desired, cls = "small secondary") => {
    const b = el("button", label, cls); b.type = "button";
    b.onclick = () => bulkPorts(names, { desired });
    bar.appendChild(b);
  };
  act(__("PoE zapnout"), { poe: "auto-on" }); act(__("PoE vypnout"), { poe: "off" });
  act(__("Porty vypnout"), { disabled: true }); act(__("Porty zapnout"), { disabled: false });
  if (names.length >= 2) {
    const lacp = el("button", __("LACP z vybraných"), "small"); lacp.type = "button";
    lacp.onclick = () => openLacp(names);
    bar.appendChild(lacp);
  }
  box.appendChild(bar);
}

// --- port context menu: everything about the port in one place, without searching the tabs -------------

function portMenuTitle(i) {
  const n = i.connected;
  return `${i.name}${i.comment ? " – " + i.comment : ""}${n ? " · " + n.name : ""}`;
}

function portCmd(i, kind, question) {
  return async () => {
    if (!(await ask(question))) return;
    try { await api("POST", `/tenants/${tenantId}/devices/${detailId}/commands`, { kind, port: i.name }); msg(__("Odesláno zařízení")); }
    catch (e) { msg(e.message, true); }
  };
}

function portDesired(i, desired, what) {
  return async () => {
    if (!(await ask(__`${what} na ${i.name}? Změna se použije s automatickým návratem.`))) return;
    try {
      const r = await api("POST", `/tenants/${tenantId}/devices/${detailId}/ports/${encodeURIComponent(i.name)}/plan`,
                          { desired, apply: true });
      msg(__`Odesláno: ${r.summary}`); for (const w of r.warnings || []) msg(w, true); loadPlans();
    } catch (e) { msg(e.message, true); }
  };
}

async function portTool(i, tool, params) {
  await loadPortEditor(i.name);
  const out = $("port-edit").querySelector(".tool-out");
  if (out) runTool(tool, params, out);
}

function portMenu(i) {
  const p = i.port || {}, n = i.connected, can = canManage();
  const uplink = isUplink(i);
  const poeOn = p.poe && !/off/.test(p.poe);
  const profs = profCache || [];
  if (!profCache) api("GET", `/tenants/${tenantId}/port-profiles`).then((r) => { profCache = r; }).catch(() => { profCache = []; });
  const issues = portIssues(i);
  return [
    ...issues.map(([l, t]) => ({ label: (l === "bad" ? "⛔ " : "⚠ ") + t, disabled: true })),
    issues.length ? { sep: true } : null,
    { label: __("Upravit port…"), key: "Enter", act: () => selectPortTraffic(i.name, true) },
    { label: __("Graf provozu"), act: () => { showTraffic(detailId, i.name); const t = $("d-traffic"); if (t && t.scrollIntoView) t.scrollIntoView({ behavior: "smooth", block: "start" }); } },
    profs.length ? { head: __("Profil") } : null,
    ...profs.slice(0, 8).map((pf) => ({ label: pf.name, checked: i.profile === pf.name, disabled: !can,
                                        act: () => bulkPorts([i.name], { profile_id: pf.id }) })),
    { head: __("Port") },
    i.disabled
      ? { label: __("Zapnout port"), disabled: !can, act: portDesired(i, { disabled: false }, __("Zapnout port")) }
      : { label: __("Vypnout port"), disabled: !can, danger: uplink, hint: uplink ? __("uplink – zařízení bude nedostupné, změna se vrátí") : "",
          act: portDesired(i, { disabled: true }, uplink ? __("Vypnout UPLINK (zařízení se odpojí, změna se sama vrátí)") : __("Vypnout port")) },
    { label: __("Restart linky"), disabled: !can || i.disabled,
      act: portCmd(i, "port_bounce", __`Restartovat linku ${i.name}? Port se na 5 s vypne.` + (uplink ? __(" Je to uplink – zařízení bude chvíli nedostupné.") : "")) },
    p.poe != null ? { head: "PoE" } : null,
    p.poe != null && poeOn ? { label: __("Restart PoE (power-cycle)"), disabled: !can,
      act: portCmd(i, "poe_cycle", __`Vypnout a zapnout napájení na ${i.name}? Zařízení na portu se restartuje.`) } : null,
    p.poe != null ? (poeOn ? { label: __("Vypnout PoE"), disabled: !can, act: portDesired(i, { poe: "off" }, __("Vypnout PoE")) }
                           : { label: __("Zapnout PoE"), disabled: !can, act: portDesired(i, { poe: "auto-on" }, __("Zapnout PoE")) }) : null,
    { head: __("Diagnostika") },
    n && n.ip ? { label: __`Ping ${n.ip}`, act: () => portTool(i, "ping", { address: n.ip, count: 4 }) } : null,
    n && n.mac && !n.managed ? { label: __("Probudit (Wake-on-LAN)"), act: () => portTool(i, "wol", { mac: n.mac }) } : null,
    { label: __("Test kabelu"), disabled: !can, act: async () => {
      if (await ask(__`Test kabelu na ${i.name}? Na některých switchích se linka během testu na chvíli přeruší.`)) portTool(i, "cable_test", { port: i.name });
    } },
    { label: __("Blikat LED (15 s)"), act: () => portTool(i, "blink", { port: i.name, seconds: 15 }) },
    { sep: true },
    { label: portPick.has(i.name) ? __("Odebrat z výběru") : __("Přidat do výběru (hromadně, LACP)"), act: () => togglePortPick(i.name) },
    n && n.mac ? { label: __("Kopírovat MAC ") + n.mac.toLowerCase(), act: () => copyText(n.mac.toLowerCase(), "MAC") } : null,
  ];
}

// --- LACP dialog: any ports (need not be adjacent), only 802.3ad, VLANs right on the bond ----
let lacpNames = [];
async function openLacp(names) {
  lacpNames = names;
  if (!profCache) { try { profCache = await api("GET", `/tenants/${tenantId}/port-profiles`); } catch (_e) { profCache = []; } }
  $("lacp-ports").textContent = names.join(", ");
  const sel = $("lacp-prof"); sel.textContent = "";
  for (const pf of profCache || []) { const o = el("option", pf.name); o.value = String(pf.id); sel.appendChild(o); }
  $("lacp-v-prof").disabled = !(profCache || []).length;
  $("lacp-v-copy").checked = true;
  $("lacp-copy-from").textContent = names[0];
  $("lacp-pvid").value = ""; $("lacp-tagged").value = "";
  lacpUi();
  $("lacp-dlg").hidden = false;
}
function lacpUi() {
  $("lacp-prof").disabled = !$("lacp-v-prof").checked;
  $("lacp-manual").hidden = !$("lacp-v-man").checked;
}
for (const id of ["lacp-v-copy", "lacp-v-prof", "lacp-v-man"]) $(id).addEventListener("change", lacpUi);
$("lacp-cancel").addEventListener("click", () => { $("lacp-dlg").hidden = true; });
$("lacp-ok").addEventListener("click", async () => {
  const body = { kind: "lacp", ports: lacpNames, apply: true, hash: $("lacp-hash").value, lacp_rate: $("lacp-rate").value };
  if ($("lacp-v-prof").checked) body.profile_id = Number($("lacp-prof").value);
  if ($("lacp-v-man").checked) {
    const tagged = $("lacp-tagged").value.split(/[ ,;]+/).filter(Boolean);
    body.vlan = { tagged };
    if ($("lacp-pvid").value) body.vlan.pvid = Number($("lacp-pvid").value);
  }
  if (!(await ask(__`Spojit ${lacpNames.join(", ")} do LACP bondu (802.3ad)? Protistrana musí mít LACP taky; ` +
                  __("když se zařízení do 5 minut neozve, změna se sama vrátí.")))) return;
  try {
    const r = await api("POST", `/tenants/${tenantId}/devices/${detailId}/bonds`, body);
    $("lacp-dlg").hidden = true;
    msg(__`Odesláno: ${r.summary}`); for (const w of r.warnings || []) msg(w, true);
    showApply(r.apply); clearPortPick(); loadPlans();
  } catch (e) { msg(e.message, true); }
});

async function bulkPorts(names, body) {
  const what = body.profile_id ? __`profil „${(profCache.find((p) => p.id === body.profile_id) || {}).name}“` : __("změnu");
  if (!(await ask(__`Použít ${what} na ${nPorts(names.length)}? ` +
                  __("Jeden plán s automatickým návratem.")))) return;
  try {
    const r = await api("POST", `/tenants/${tenantId}/ports/bulk`, { targets: [{ device_id: detailId, ports: names }], ...body, apply: true });
    for (const x of r.results) {
      if (x.error) msg(x.error, true);
      else { msg(__`Odesláno: ${x.summary || __("VLAN portů podle sítí lokality")}`); for (const w of x.warnings || []) msg(w, true); showApply(x.apply); }
    }
    clearPortPick(); loadPlans();
  } catch (e) { msg(e.message, true); }
}

async function runTool(tool, params, out, devId) {
  out.hidden = false; out.textContent = __("Běží…");
  try {
    const r = await api("POST", `/tenants/${tenantId}/devices/${devId || detailId}/tools/${tool}`, params);
    out.textContent = toolText(r);
  } catch (e) { out.textContent = e.message; }
}

function toolText(r) {
  if (r.tool === "ping") {
    const lines = r.replies.map((x) => `${x.seq ?? ""}  ${x.host || ""}  ${x.time_ms != null ? x.time_ms + " ms" : x.status || "timeout"}`);
    lines.push(__`odesláno ${r.sent}, přijato ${r.received}, ztráta ${r.loss_pct ?? "?"} %` +
               (r.avg_ms != null ? __` · min/prům/max ${r.min_ms}/${r.avg_ms}/${r.max_ms} ms` : ""));
    return lines.join("\n");
  }
  if (r.tool === "traceroute") return r.hops.map((h) => `${String(h.hop).padStart(2)}  ${h.address || "*"}  ${h.avg_ms != null ? h.avg_ms + " ms" : ""}  ${h.loss || ""}`).join("\n") || __("bez odpovědi");
  if (r.tool === "cable_test") {
    if (!r.pairs.length) return __`stav: ${r.status || "?"}` + (r.status === "link-ok" ? __(" (linka běží – páry jde měřit jen bez linky)") : "");
    return __`stav: ${r.status || "?"}\n` + r.pairs.map((p, k) => __`pár ${k + 1}: ${p.status}${p.length_m != null ? ` (${p.length_m} m)` : ""}`).join("\n");
  }
  return __("Hotovo");
}

$("d-tools-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const tool = $("d-tool").value, arg = $("d-tool-arg").value.trim();
  runTool(tool, tool === "wol" ? { mac: arg } : { address: arg, count: 4 }, $("d-tool-out"));
});

// --- port editor (changes with automatic revert) ---------------------------------------------

// opts = { dev, box, embedded, after }: without them the editor belongs to the open device detail; the Ports section draws it
// into its right panel (embedded – the panel has its own header and closing)
async function loadPortEditor(port, opts = {}) {
  const devId = opts.dev || detailId, box = opts.box || $("port-edit");
  let st;
  try { st = await api("GET", `/tenants/${tenantId}/devices/${devId}/ports/${encodeURIComponent(port)}`); }
  catch (e) { box.hidden = true; return; }
  box.hidden = false; box.textContent = "";
  const head = el("div", null, "pe-head");
  head.append(el("b", __`Port ${st.port}`), el("span", st.comment ? ` – ${st.comment}` : "", "muted"));
  if (st.mng) head.appendChild(el("span", __("MNG – nouzový přístup"), "badge mngb"));
  if (st.uplink) head.appendChild(el("span", __("uplink – změna může odpojit zařízení (vrátí se samo)"), "badge warnb"));
  if (!opts.embedded) {
    const close = el("button", "×", "small secondary pe-close"); close.type = "button";
    close.onclick = () => { box.hidden = true; };
    head.appendChild(close);
  }
  box.appendChild(head);
  if (st.mng) {
    // the emergency access port is shown, never edited here
    box.appendChild(el("div", __("Tento port je vyhrazený pro nouzový přístup a controller ho nemění. Profil, VLAN ani vypnutí tu proto nastavit nejde."), "banner info"));
    const g = el("div", null, "pe-grid");
    for (const [k, v] of [[__("Síť"), st.pvid ? __`VLAN ${st.pvid}, bez tagu` : "–"], ["MAC WinBox", __("jen ze sítě správy")]]) { const l = el("div", null, "pe-field"); l.append(el("span", k), el("b", v)); g.appendChild(l); }
    box.append(g, el("p", __("Hromadné změny a profily portů tento port přeskočí. Kdyby ho někdo změnil ve WinBoxu, controller to nahlásí a nabídne vrácení."), "muted small"));
    if (canOperate()) { const acts = el("div", null, "intent-acts"); acts.appendChild(actBtn(__("Změnit MNG port…"), () => openMng(devId), "small secondary")); box.appendChild(acts); }
    return;
  }
  if (!st.managed) box.appendChild(monitoredBanner(__("Sledované zařízení controller nemění – port nastav ve WinBoxu, nebo zařízení převezmi do řízení (čistá konfigurace).")));
  const f = el("div", null, "pe-grid");
  const field = (label, input) => { const l = el("label", null, "pe-field"); l.append(el("span", label), input); f.appendChild(l); return input; };
  const enabled = el("input"); enabled.type = "checkbox"; enabled.checked = !st.disabled;
  field(__("Zapnutý"), enabled);
  const comment = el("input"); comment.maxLength = 80; comment.value = st.comment || ""; comment.placeholder = __("např. kamera vjezd");
  if (st.is_bond) {
    comment.disabled = true;
    f.appendChild(el("p", __`LACP bond (802.3ad) z portů ${st.slaves.join(", ")}. VLAN, PVID a profil se nastavují tady na bondu.`, "muted"));
  } else field(__("Popis"), comment);
  let poe = null;
  if (st.poe !== null) {
    poe = el("select");
    for (const [v, l] of [["auto-on", "auto"], ["forced-on", __("vždy zapnuto")], ["off", __("vypnuto")]]) { const o = el("option", l); o.value = v; poe.appendChild(o); }
    poe.value = st.poe;
    field("PoE", poe);
  }
  let loop = null;
  if (st.loop_protect) {
    loop = el("select");
    for (const [v, l] of [["default", __("výchozí")], ["on", __("zapnuto")], ["off", __("vypnuto")]]) { const o = el("option", l); o.value = v; loop.appendChild(o); }
    loop.value = st.loop_protect;
    field(__("Loop protect"), loop);
    if (st.loop_status === "disable") f.appendChild(el("p", __("Loop protect port právě vypnul – za portem je smyčka."), "sev-error"));
  }
  let wdOn = null, wdAddr = null, wdTime = null;
  if (st.poe_watchdog) {
    const w = st.poe_watchdog;
    const wb = el("div", null, "pe-wd");
    wdOn = el("input"); wdOn.type = "checkbox"; wdOn.checked = !!w.enabled;
    wdAddr = el("input"); wdAddr.size = 17; wdAddr.placeholder = __("IP nebo MAC zařízení");
    wdAddr.value = w.address || st.watchdog_suggest || "";
    wdTime = el("input"); wdTime.type = "number"; wdTime.min = 10; wdTime.max = 3600; wdTime.value = w.enabled ? w.timeout : 60;
    const l = el("label", null, "check"); l.append(wdOn, document.createTextNode(__(" restartovat napájení, když ")));
    wb.append(l, wdAddr, document.createTextNode(__(" neodpoví ")), wdTime, document.createTextNode(" s"));
    if (!w.address && st.watchdog_suggest) wb.appendChild(el("span", __` (navrženo podle zařízení na portu)`, "muted"));
    field(__("PoE hlídač"), wb);
  }
  if (st.bond) f.appendChild(el("p", __`Port je v bondu ${st.bond} – VLAN a PVID se nastavují na bondu.`, "muted"));
  let pvid = null, edge = null, tagBox = null, addVlan = null, lockIn = null;
  const tagChecks = [];
  if (st.bridge) {
    pvid = el("input"); pvid.type = "number"; pvid.min = 1; pvid.max = 4094; pvid.value = st.pvid || 1;
    field(__("Native VLAN (PVID)"), pvid);
    edge = el("select");
    for (const [v, l] of [["auto", "auto"], ["yes", __("ano (koncové zařízení)")], ["no", __("ne")]]) { const o = el("option", l); o.value = v; edge.appendChild(o); }
    edge.value = st.edge || "auto";
    field("STP edge", edge);
    tagBox = el("div", null, "pe-tags");
    const all = [...new Set([...(st.known_vlans || []), ...(st.tagged || [])])].sort((a, b) => a - b);
    for (const v of all) {
      const l = el("label", null, "check"); const c = el("input"); c.type = "checkbox"; c.value = v;
      c.checked = (st.tagged || []).includes(v);
      tagChecks.push(c);
      l.append(c, document.createTextNode(` ${v}`)); tagBox.appendChild(l);
    }
    addVlan = el("input"); addVlan.placeholder = __("další VLAN, např. 50,60"); addVlan.size = 14;
    tagBox.appendChild(addVlan);
    field(__("Tagované VLAN"), tagBox);
    if ((st.tagged_locked || []).length)
      f.appendChild(el("p", __`Řádky VLAN ${st.tagged_locked.join("; ")} obsahují víc ID – ty upravuj v RouterOS.`, "muted"));
    if (!st.vlan_filtering) f.appendChild(el("p", __("Bridge nemá zapnuté vlan-filtering – PVID a tagování se zatím neuplatní."), "sev-warning"));
    lockIn = el("input"); lockIn.size = 17; lockIn.placeholder = __("MAC – prázdné = odemčeno"); lockIn.value = st.lock || "";
    field(__("Zámek portu na MAC"), lockIn);
  }
  box.appendChild(f);
  // port profiles: the selection fills in the form, applying goes the same way (a plan with revert)
  if (st.bridge || poe) {
    const pr = el("div", null, "pe-prof");
    pr.appendChild(el("span", __("Profil portu"), "muted"));
    const sel = el("select"); sel.setAttribute("aria-label", __("Profil portu"));
    const o0 = el("option", __("— vlastní nastavení —")); o0.value = ""; sel.appendChild(o0);
    for (const pf of st.profiles || []) { const o = el("option", pf.name); o.value = String(pf.id); sel.appendChild(o); }
    sel.value = st.profile != null ? String(st.profile) : "";
    const del = el("button", __("Smazat profil"), "small secondary"); del.type = "button";
    del.hidden = !sel.value;
    sel.addEventListener("change", () => {
      del.hidden = !sel.value;
      const pf = (st.profiles || []).find((x) => String(x.id) === sel.value);
      if (!pf) return;
      if (pvid && pf.pvid != null) pvid.value = pf.pvid;
      if (edge && pf.edge) edge.value = pf.edge;
      if (poe && pf.poe) poe.value = pf.poe;
      if (tagBox && pf.tagged) {
        // "all VLANs": site networks except the native VLAN
        const want = pf.all_vlans ? (st.site_vlans || []).filter((v) => String(v) !== String(pvid ? pvid.value : pf.pvid)) : pf.tagged;
        for (const c of tagChecks) c.checked = want.includes(c.value);
        addVlan.value = pf.all_vlans ? "" : pf.tagged.filter((v) => !tagChecks.some((c) => c.value === v)).join(",");
      }
      if (wdOn && pf.poe_watchdog != null) { wdOn.checked = pf.poe_watchdog; if (pf.poe_watchdog_timeout) wdTime.value = pf.poe_watchdog_timeout; }
    });
    const upd = el("button", __("Uložit do profilu"), "small secondary"); upd.type = "button";
    upd.title = __("Přepsat vybraný profil nastavením z formuláře");
    upd.onclick = async () => {
      const pf = (st.profiles || []).find((x) => String(x.id) === sel.value);
      if (!pf || !(await ask(__`Přepsat profil „${pf.name}“ tímto nastavením? Porty se tím samy nezmění.`))) return;
      try { await api("PUT", `/tenants/${tenantId}/port-profiles/${pf.id}`, profileBody(pf.name)); msg(__("Profil uložen")); loadPortEditor(port, opts); }
      catch (e) { msg(e.message, true); }
    };
    const builtin = () => ((st.profiles || []).find((x) => String(x.id) === sel.value) || {}).builtin;
    sel.addEventListener("change", () => { upd.hidden = !sel.value || builtin(); del.hidden = !sel.value || builtin(); });
    upd.hidden = !sel.value || builtin(); del.hidden = del.hidden || builtin();
    del.onclick = async () => {
      const pf = (st.profiles || []).find((x) => String(x.id) === sel.value);
      if (!pf || !(await ask(__`Smazat profil „${pf.name}“? Porty se tím nezmění.`))) return;
      try { await api("DELETE", `/tenants/${tenantId}/port-profiles/${pf.id}`); loadPortEditor(port, opts); }
      catch (e) { msg(e.message, true); }
    };
    pr.append(sel, upd, del);
    box.insertBefore(pr, f);
  }
  function profileBody(name) {
    const d = desired();
    const b = { name, pvid: d.pvid, tagged: d.tagged, poe: d.poe, edge: d.edge };
    if (d.poe_watchdog) { b.poe_watchdog = d.poe_watchdog.enabled; if (d.poe_watchdog.enabled) b.poe_watchdog_timeout = d.poe_watchdog.timeout; }
    return b;
  }
  const desired = () => {
    const d = { disabled: !enabled.checked };
    if (!st.is_bond) d.comment = comment.value;
    if (poe) d.poe = poe.value;
    if (loop) d.loop_protect = loop.value;
    if (pvid) d.pvid = Number(pvid.value);
    if (edge) d.edge = edge.value;
    if (tagBox) {
      const t = tagChecks.filter((c) => c.checked).map((c) => c.value);
      for (const v of String(addVlan.value || "").split(/[ ,;]+/)) if (v) t.push(v);
      d.tagged = t;
    }
    if (wdOn) d.poe_watchdog = wdOn.checked ? { enabled: true, address: wdAddr.value.trim(), timeout: Number(wdTime.value) } : { enabled: false };
    if (lockIn) d.lock = lockIn.value.trim();
    return d;
  };
  const send = async (apply, force) => {
    try {
      const r = await api("POST", `/tenants/${tenantId}/devices/${devId}/ports/${encodeURIComponent(port)}/plan`,
                          { desired: force ? { ...desired(), force: true } : desired(), apply });
      msg(apply || r.managed ? __`Odesláno: ${r.summary}. Zařízení změnu provede do minuty; když se do 5 min neozve, samo ji vrátí.`
                : __`Plán uložen: ${r.summary} (čeká na schválení v Aktivitě → Změny)`);
      showApply(r.apply);
      for (const w of r.warnings || []) msg(w, true);
      loadPlans();
      if (opts.after) opts.after();
    } catch (e) {
      // cut-off prediction: the change would break the path to management – it can be forced
      if (!force && /odpojilo od controlleru/.test(e.message) && canManage()) {
        if (await ask(__`${e.message}\n\nPřesto provést?`, __("Přesto provést"))) return send(apply, true);
        return;
      }
      msg(e.message, true);
    }
  };
  const acts = el("div", null, "pe-acts");
  // managed device: Save = deploy (VLANs by site networks), monitored: apply or plan only
  const go = el("button", st.managed ? __("Uložit") : __("Použít (s automatickým návratem)"), "small primary"); go.type = "button";
  go.title = __("Když se zařízení po změně do 5 minut neozve, vrátí ji samo");
  go.onclick = async () => { if (st.managed || (await ask(__("Použít změnu portu? Když se zařízení po změně do 5 minut neozve, vrátí ji samo.")))) send(true); };
  if (st.managed) acts.append(go);
  if (!canManage()) { go.textContent = __("Navrhnout změnu (schválí správce)"); go.onclick = () => send(false); }
  if (st.bridge || poe) {
    const mk = el("button", __("Uložit jako profil…"), "small secondary"); mk.type = "button";
    mk.onclick = async () => {
      const name = prompt(__("Jméno profilu (např. Kamery, AP trunk):"));
      if (!name) return;
      try {
        await api("POST", `/tenants/${tenantId}/port-profiles`, profileBody(name));
        msg(__`Profil „${name}“ uložen`); loadPortEditor(port, opts);
      } catch (e) { msg(e.message, true); }
    };
    acts.appendChild(mk);
  }
  if (st.poe && st.poe !== "off") {
    const pc = el("button", __("Restart PoE (power-cycle)"), "small secondary"); pc.type = "button";
    pc.onclick = async () => {
      if (!(await ask(__`Vypnout a zapnout napájení na ${port} (zařízení na portu se restartuje)?`))) return;
      try { await api("POST", `/tenants/${tenantId}/devices/${devId}/commands`, { kind: "poe_cycle", port }); msg(__("Power-cycle naplánován")); }
      catch (e) { msg(e.message, true); }
    };
    acts.appendChild(pc);
  }
  const toolOut = el("pre", "", "tool-out"); toolOut.hidden = true;
  const bounce = el("button", __("Restart portu"), "small secondary"); bounce.type = "button";
  bounce.title = __("Vypnout a za 5 s zapnout linku (zařízení na portu se znovu připojí)");
  bounce.onclick = async () => {
    if (!(await ask(__`Restartovat linku ${port}? Port se na 5 s vypne.` + (st.uplink ? __(" Je to uplink – zařízení bude chvíli nedostupné.") : "")))) return;
    try { await api("POST", `/tenants/${tenantId}/devices/${devId}/commands`, { kind: "port_bounce", port }); msg(__("Restart portu odeslán")); }
    catch (e) { msg(e.message, true); }
  };
  const cable = el("button", __("Test kabelu"), "small secondary"); cable.type = "button";
  cable.onclick = async () => {
    if (!(await ask(__`Test kabelu na ${port}? Na některých switchích se linka během testu na chvíli přeruší.`))) return;
    runTool("cable_test", { port }, toolOut, devId);
  };
  const blink = el("button", __("Blikat LED"), "small secondary"); blink.type = "button";
  blink.title = __("Port 15 s bliká – najdeš ho v racku");
  blink.onclick = () => runTool("blink", { port, seconds: 15 }, toolOut, devId);
  if (st.is_bond) {
    const b = (portCtx && portCtx.bonds || []).find((x) => x.name === port);
    if (b && b.mtc && st.managed) {
      const rm = el("button", __("Zrušit bond"), "small secondary danger"); rm.type = "button"; rm.onclick = () => removeBond(b);
      acts.appendChild(rm);
    }
  } else acts.append(bounce, cable, blink);
  box.appendChild(acts);
  box.appendChild(toolOut);
  if ((st.history || []).length) {
    box.appendChild(el("h4", __("Historie portu (30 dní)")));
    const ul = el("ul", null, "ph-list");
    for (const e of st.history) ul.appendChild(phItem(e, false));
    box.appendChild(ul);
  }
}

async function showTraffic(devId, name) {
  if (name !== undefined) trafficState.iface = name;
  if (trafficState.iface !== "*") trafficState.lastPort = trafficState.iface;
  drawTrafficBar();
  if (portCtx) drawPorts();
  let r;
  try {
    r = await api("GET", `/tenants/${tenantId}/devices/${devId}/traffic?interface=${encodeURIComponent(trafficState.iface)}&hours=${trafficState.hours}`);
  } catch (e) { return msg(e.message, true); }
  if (detailId !== devId || r.interface !== trafficState.iface) return;
  trafficData = r;
  $("d-traffic").hidden = false;
  drawTraffic();
}

function drawTrafficBar() {
  const s = trafficState;
  const reload = () => { savePrefs(); showTraffic(detailId); };
  segmented($("tr-scope"), [["*", __("Celé zařízení")], [s.lastPort || "", s.lastPort ? __`Port ${s.lastPort}` : __("Port (klikni na port)"), !s.lastPort]],
            s.iface, (v) => { s.iface = v; showTraffic(detailId); });
  segmented($("tr-metric"), TR_METRICS, s.metric, (v) => { s.metric = prefs.trMetric = v; savePrefs(); drawTrafficBar(); drawTraffic(); });
  segmented($("tr-dir"), TR_DIRS, s.dir, (v) => { s.dir = prefs.trDir = v; savePrefs(); drawTrafficBar(); drawTraffic(); });
  segmented($("tr-range"), TR_RANGES, s.hours, (v) => { s.hours = prefs.trHours = v; reload(); });
}

function trafficSeries() {
  const s = trafficState, hourly = trafficData && trafficData.resolution === "1h";
  const keys = s.metric === "bps" ? ["rx", "tx"] : s.metric === "err" ? ["rx_err", "tx_err"] : ["rx_drop", "tx_drop"];
  const out = [];
  if (s.dir !== "tx") out.push({ key: keys[0], cls: "rx", label: __("↓ Přijato"), max: s.metric === "bps" && hourly ? "rx_max" : null });
  if (s.dir !== "rx") out.push({ key: keys[1], cls: "tx", label: __("↑ Odesláno"), max: s.metric === "bps" && hourly ? "tx_max" : null });
  return out;
}

function niceMax(v) {
  if (v <= 0) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 2.5, 5, 10]) if (v <= m * p) return m * p;
  return 10 * p;
}

function drawTraffic() {
  const svg = $("d-traffic-svg"); svg.textContent = "";
  // viewBox = the real width in pixels, so the axis text does not stretch
  const W = Math.max(400, Math.round(svg.clientWidth || (svg.parentNode && svg.parentNode.clientWidth) || 800)), H = 240;
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  const r = trafficData, s = trafficState;
  $("d-traffic-h").textContent = s.iface === "*" ? __("Provoz – celé zařízení (součet fyzických portů)") : __`Provoz – port ${s.iface}`;
  const now = $("tr-now"); now.textContent = "";
  $("tr-tip").hidden = true;
  if (!r) return;
  const pts = r.points || [];
  const series = trafficSeries();
  if (pts.length < 2) {
    svg.style.display = "none";
    $("d-traffic-info").textContent = __("Zatím málo dat – vzorek se ukládá každých 5 minut, první body do ~10 min po adopci.");
    return;
  }
  svg.style.display = "";
  const last = pts[pts.length - 1];
  for (const se of series) now.appendChild(el("span", `${se.label} ${fmtVal(last[se.key])}`, "now-" + se.cls));
  const L = 68, R = 12, T = 12, B = 26;
  const t0 = new Date(pts[0].t).getTime(), t1 = new Date(last.t).getTime();
  let peak = 0;
  for (const q of pts) for (const se of series) peak = Math.max(peak, Number(q[se.key]) || 0, se.max ? Number(q[se.max]) || 0 : 0);
  // counts (errors, drops) only as whole numbers
  const max = s.metric === "bps" ? niceMax(peak) : Math.max(4, Math.ceil(peak / 4) * 4);
  const x = (t) => L + (W - L - R) * (t1 > t0 ? (new Date(t).getTime() - t0) / (t1 - t0) : 0);
  const y = (v) => T + (H - T - B) * (1 - (Number(v) || 0) / max);
  for (const f of [0, 0.25, 0.5, 0.75, 1]) {
    svg.appendChild(svgEl("line", { x1: L, x2: W - R, y1: y(max * f), y2: y(max * f), class: "grid" }));
    svg.appendChild(svgEl("text", { x: L - 6, y: y(max * f) + 4, class: "ylab" }, fmtVal(max * f)));
  }
  const fmtT = (t) => new Date(t).toLocaleString(LOCALE, s.hours > 48 ? { day: "numeric", month: "numeric", hour: "2-digit" }
                                                                         : { hour: "2-digit", minute: "2-digit" });
  for (let k = 0; k <= 4; k++) {
    const tt = t0 + (t1 - t0) * k / 4;
    svg.appendChild(svgEl("text", { x: L + (W - L - R) * k / 4, y: H - 6, class: "xlab" + (k === 0 ? " first" : k === 4 ? " last" : "") }, fmtT(tt)));
  }
  for (const se of series) {
    const line = pts.map((q) => `${x(q.t).toFixed(1)},${y(q[se.key]).toFixed(1)}`);
    svg.appendChild(svgEl("polygon", { points: `${x(pts[0].t).toFixed(1)},${y(0)} ${line.join(" ")} ${x(last.t).toFixed(1)},${y(0)}`, class: "area " + se.cls }));
    if (se.max) svg.appendChild(svgEl("polyline", { points: pts.map((q) => `${x(q.t).toFixed(1)},${y(q[se.max]).toFixed(1)}`).join(" "), class: se.cls + " max" }));
    svg.appendChild(svgEl("polyline", { points: line.join(" "), class: se.cls }));
  }
  const guide = svgEl("line", { x1: 0, x2: 0, y1: T, y2: H - B, class: "guide", visibility: "hidden" });
  svg.appendChild(guide);
  const dots = series.map((se) => { const c = svgEl("circle", { r: 3.5, class: "dot " + se.cls, visibility: "hidden" }); svg.appendChild(c); return c; });
  $("d-traffic-info").textContent = (r.resolution === "1h" ? __("Hodinové průměry") + (s.metric === "bps" ? __(", čárkovaně špičky") : __(" (součet za hodinu)"))
                                                         : __("5min vzorky") + (s.metric === "bps" ? "" : __(" (počet za 5 min)"))) + __` · maximum ${fmtVal(peak)}`;
  const tip = $("tr-tip");
  svg.onmousemove = (ev) => {
    const rect = svg.getBoundingClientRect();
    const vx = (ev.clientX - rect.left) / rect.width * W;
    let best = 0, bd = Infinity;
    pts.forEach((q, k) => { const d = Math.abs(x(q.t) - vx); if (d < bd) { bd = d; best = k; } });
    const q = pts[best], gx = x(q.t);
    guide.setAttribute("x1", gx); guide.setAttribute("x2", gx); guide.setAttribute("visibility", "visible");
    series.forEach((se, k) => { dots[k].setAttribute("cx", gx); dots[k].setAttribute("cy", y(q[se.key])); dots[k].setAttribute("visibility", "visible"); });
    tip.textContent = "";
    tip.appendChild(el("b", new Date(q.t).toLocaleString(LOCALE, { day: "numeric", month: "numeric", hour: "2-digit", minute: "2-digit" })));
    for (const se of series) {
      const row = el("div", null, "tip-" + se.cls);
      row.append(el("span", se.label), el("span", fmtVal(q[se.key]) + (se.max && q[se.max] != null ? __` (špička ${fmtVal(q[se.max])})` : "")));
      tip.appendChild(row);
    }
    tip.hidden = false;
    const px = (gx / W) * rect.width;
    tip.style.left = `${Math.min(px + 14, rect.width - 200)}px`;
  };
  svg.onmouseleave = () => {
    tip.hidden = true;
    guide.setAttribute("visibility", "hidden");
    for (const d of dots) d.setAttribute("visibility", "hidden");
  };
}

// device edit in the detail (site, role, note) – without a handler the form would submit the page and discard everything
$("d-edit").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  if (!detailId) return;
  try {
    await api("PATCH", `/tenants/${tenantId}/devices/${detailId}`,
              { site_id: $("d-edit-site").value, role: $("d-edit-role").value, note: $("d-edit-note").value });
    const dev = (devicesCache || []).find((x) => x.id === detailId) || { id: detailId };
    const nm = $("d-edit-name").value.trim();
    if (nm && nm !== (dev.identity_pending || dev.identity)) await renameDevice(dev, nm);
    msg(__("Uloženo"));
    loadDevices();
    openDetail(detailId);
  } catch (e) { msg(e.message, true); }
});

let resizeTimer = null;
if (typeof window.addEventListener === "function") {
  window.addEventListener("resize", () => {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => { if (trafficData && !$("detail").hidden) drawTraffic(); }, 150);
  });
}

// --- release notes ------------------------------------------------------------------------

async function loadReleaseNotes(id) {
  let n;
  try { n = await api("GET", `/tenants/${tenantId}/devices/${id}/release-notes`); } catch (e) { return; }
  if (detailId !== id || !n.target) return;
  $("d-notes").hidden = false;
  $("d-issues").hidden = false;
  $("d-notes-h").textContent = __`Co přinese ${n.target}` +
    (n.versions.length ? __` (changelogy ${n.versions.map((v) => v.version).join(", ")})` : "");
  const ul = $("d-notes-list"); ul.textContent = "";
  for (const e of n.relevant.slice(0, 200)) {
    const li = el("li", `${e.component ? e.component + " – " : ""}${e.text}`, e.important ? "sev-warning" : "");
    li.title = e.version;
    ul.appendChild(li);
  }
  $("d-notes-more").textContent = !n.versions.length
    ? __("Changelog zatím není stažený (controller ho stahuje jednou denně z download.mikrotik.com).")
    : __`Zobrazeny změny týkající se funkcí tohoto zařízení a důležité změny (!); dalších změn: ${n.other_count}.` +
      (n.complete ? "" : __(" Changelog cílové verze zatím chybí."));
}

// --- staged site update -----------------------------------------------------------

const UPG_STEP = { pending: __("čeká"), backup: __("záloha konfigurace"), running: __("probíhá"), soak: __("sleduje se"), done: __("hotovo"), skipped: __("přeskočeno"), failed: __("chyba"),
  fw_failed: __("RouterBOOT neprošel") };
const UPG_JOB = { running: __("běží"), done: __("dokončeno"), stopped: __("zastaveno"), cancelled: __("zrušeno") };

let upgList = [];      // [{c, on}] in the current order
let upgAuto = [];

async function loadUpgrade() {
  let u;
  try { u = await api("GET", `/tenants/${tenantId}/sites/${siteId()}/upgrade`); } catch (e) { return msg(e.message, true); }
  upgAuto = u.candidates.map((c) => c.device_id);
  upgList = u.candidates.map((c) => ({ c, on: true }));
  renderUpgCands();
  renderAutoUpdate(u.auto);
  renderUpgStats(u);
  const running = u.jobs.some((j) => j.status === "running");
  $("upg-start").hidden = !u.candidates.length || running;
  $("upg-auto").hidden = !u.candidates.length || running;
  const ul = $("upg-jobs"); ul.textContent = "";
  for (const j of u.jobs) {
    const li = el("li", `#${j.id} ${UPG_JOB[j.status] || j.status} – ${fmtTime(j.created_at)} (${j.created_by || "?"})` +
                        (j.message ? `: ${j.message}` : ""), j.status === "stopped" ? "sev-warning" : "");
    if (j.status === "running") {
      const b = el("button", __("Zastavit"), "small danger");
      b.onclick = async () => {
        if (!(await ask(__("Zastavit další kroky? Právě probíhající aktualizace zařízení doběhne.")))) return;
        try { await api("POST", `/tenants/${tenantId}/upgrade-jobs/${j.id}/cancel`); loadUpgrade(); } catch (e) { msg(e.message, true); }
      };
      li.append(" ", b);
    }
    const steps = el("ol");
    for (const st of j.steps) {
      steps.appendChild(el("li", `${st.label}: ${st.kind === "firmware" ? "RouterBOOT " + (st.fw || "") : `${st.from || "?"} → ${st.version}`} – ${UPG_STEP[st.status] || st.status}` +
                                 (st.message ? ` (${st.message})` : "") + (st.backup_done && st.backup_done !== "off" ? " · " + __("záloha OK") : st.backup_done === "off" ? " · " + __("bez zálohy (zálohy zařízení vypnuté)") : ""),
                                 st.status === "failed" ? "sev-error" : st.status === "fw_failed" ? "sev-warning" : ""));
    }
    li.appendChild(steps);
    ul.appendChild(li);
  }
}

// --- automatic and scheduled updates --------------------------------------------------
let auPol = null;
const AU_DAYS = [__("Po"), __("Út"), __("St"), __("Čt"), __("Pá"), __("So"), __("Ne")];

function renderAutoUpdate(a) {
  auPol = a || { enabled: false, days: [1, 2, 3], from: "02:00", to: "05:00", delay_days: 7, canary: 10, scheduled: null, last: null };
  const can = canManage();
  $("upg-auto-form").hidden = !can; $("upg-sched-row").hidden = !can;
  $("au-enabled").checked = !!auPol.enabled;
  $("au-from").value = auPol.from; $("au-to").value = auPol.to; $("au-delay").value = String(auPol.delay_days);
  const box = $("au-days"); box.textContent = "";
  AU_DAYS.forEach((name, i) => {
    const l = el("label", null, "check"); const cb = el("input"); cb.type = "checkbox"; cb.checked = auPol.days.includes(i);
    cb.id = "au-day-" + i;
    l.append(cb, " " + name); box.appendChild(l);
  });
  $("au-opts").className = "au-opts" + (auPol.enabled ? "" : " off");
  $("au-last").textContent = auPol.last ? __`Naposledy ${fmtTime(auPol.last.at)}: ${auPol.last.result}` : "";
  const info = $("upg-sched-info"); info.textContent = "";
  if (auPol.scheduled) {
    const n = auPol.scheduled.order ? __`${auPol.scheduled.order.length} vybraná zařízení` : __("všechna zařízení s aktualizací");
    info.append(__`Naplánováno na ${new Date(auPol.scheduled.at).toLocaleString(LOCALE, { dateStyle: "short", timeStyle: "short" })} (${n}) `);
    const b = el("button", __("Zrušit"), "small secondary"); b.type = "button";
    b.onclick = () => saveAutoUpdate({ scheduled: null }, __("Naplánovaná aktualizace zrušena"));
    info.appendChild(b);
  }
}

function autoUpdateForm() {
  return { enabled: $("au-enabled").checked, days: AU_DAYS.map((_, i) => i).filter((i) => $("au-day-" + i).checked),
           from: $("au-from").value, to: $("au-to").value, delay_days: Number($("au-delay").value),
           canary: $("upg-canary").checked ? 10 : 0, scheduled: auPol ? auPol.scheduled : null };
}

async function saveAutoUpdate(change, done) {
  try {
    const r = await api("PUT", `/tenants/${tenantId}/sites/${siteId()}/autoupdate`, { ...autoUpdateForm(), ...change });
    renderAutoUpdate(r); msg(done);
  } catch (e) { msg(e.message, true); }
}

$("au-enabled").addEventListener("change", () => { $("au-opts").className = "au-opts" + ($("au-enabled").checked ? "" : " off"); });
$("upg-auto-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  saveAutoUpdate({}, $("au-enabled").checked ? __("Automatické aktualizace zapnuty") : __("Automatické aktualizace vypnuty"));
});
$("upg-sched").addEventListener("click", async () => {
  const v = $("upg-sched-at").value;
  if (!v) return msg(__("Zadej datum a čas"), true);
  const chosen = upgList.filter((x) => x.on);
  if (!chosen.length) return msg(__("Vyber aspoň jedno zařízení"), true);
  const when = new Date(v);
  if (!(await ask(__`Naplánovat aktualizaci ${chosen.length} zařízení na ${when.toLocaleString(LOCALE, { dateStyle: "short", timeStyle: "short" })}?` +
                  `\n\n${chosen.map((x, i) => `${i + 1}. ${x.c.label}`).join("\n")}`, __("Naplánovat")))) return;
  saveAutoUpdate({ scheduled: { at: when.toISOString(), order: chosen.map((x) => x.c.device_id) } }, __("Aktualizace naplánována"));
});

function upgManual() {
  const ids = upgList.filter((x) => x.on).map((x) => x.c.device_id);
  return ids.length !== upgAuto.length || ids.some((id, i) => id !== upgAuto[i]);
}

$("upd-go").addEventListener("click", () => openSub("devices", "upd"));
$("upd-rules").addEventListener("click", () => openSub("settings", "upd"));
function renderUpgStats(u) {
  const box = $("upg-stats"); box.textContent = "";
  const mine = siteDevices().filter((d) => d.state === "adopted" || d.state === "offline");
  const vers = new Set(mine.map((d) => (d.ros_version || "").split(" ")[0]).filter(Boolean));
  const run = u.jobs.find((j) => j.status === "running"), last = u.jobs.find((j) => j.status !== "running");
  for (const [lab, v, cls] of [[__("K aktualizaci"), String(u.candidates.length), u.candidates.length ? "acc" : ""], [__("Aktuální"), String(Math.max(0, mine.length - u.candidates.length)), ""],
    [__("Různých verzí"), String(vers.size), vers.size > 1 ? "warn" : ""], [__("Poslední úloha"), run ? __("běží") : last ? `${UPG_JOB[last.status] || last.status} · ${fmtTime(last.created_at)}` : "–", ""]]) {
    const k = el("div", null, cls); k.append(el("span", lab, "muted"), el("b", v)); box.appendChild(k);
  }
  const a = u.auto || {};
  $("upg-pol").textContent = a.enabled ? __`Automaticky v servisním okně ${a.from}–${a.to}, nová verze po ${a.delay_days} dnech.` : __("Automatické aktualizace jsou vypnuté.");
}
// version with channel: long-term highlighted (slower but more stable series), other channels just grey
function upgVer(c) {
  const td = el("td", c.kind === "firmware" ? __`jen RouterBOOT ${c.fw}` : `${c.from} → ${c.version}`);
  if (c.channel) td.appendChild(el("span", c.channel, c.channel === "long-term" ? "pill warn upg-ch" : "muted upg-ch"));
  if (c.fw_blocked) {
    const p = el("span", "device-mode", "pill warn upg-ch");
    p.title = __("RouterBOOT nejspíš zablokuje device-mode (routerboard=no, výchozí od RouterOS 7.17). Povolení: v terminálu /system device-mode update routerboard=yes a do 5 minut krátce stisknout tlačítko reset/mode nebo vypnout napájení.");
    td.appendChild(p);
  }
  return td;
}
function renderUpgCands() {
  const tb = $("upg-cands"); tb.textContent = "";
  let n = 0;
  upgList.forEach((x, i) => {
    const tr = el("tr", null, x.on ? "" : "muted");
    const cb = el("input"); cb.type = "checkbox"; cb.checked = x.on;
    cb.addEventListener("change", () => { x.on = cb.checked; renderUpgCands(); });
    const mv = (d) => {
      const b = el("button", d < 0 ? "↑" : "↓", "small secondary"); b.type = "button";
      b.disabled = i + d < 0 || i + d >= upgList.length;
      b.addEventListener("click", () => { const t = upgList[i]; upgList[i] = upgList[i + d]; upgList[i + d] = t; renderUpgCands(); });
      return b;
    };
    const tdc = el("td"); tdc.appendChild(cb);
    const tdm = el("td"); tdm.append(mv(-1), " ", mv(1));
    const c = x.c;
    const dv = devicesCache.find((d) => d.id === c.device_id), nm = el("td");
    if (dv) { const dot = el("i", "", "mg-dot " + (dv.managed_at ? "full" : "watch")); dot.title = dv.managed_at ? __("Řízené") : __("Jen sledované"); nm.appendChild(dot); }
    nm.appendChild(document.createTextNode(c.label));
    tr.append(tdc, el("td", x.on ? String(++n) : "–"), nm, el("td", c.role),
              el("td", c.depth == null ? "?" : c.depth === 0 ? __("brána") : `${c.depth} ${c.depth === 1 ? __("skok") : c.depth < 5 ? __("skoky") : __("skoků")}`),
              upgVer(c), tdm);
    tb.appendChild(tr);
  });
  if (!upgList.length) {
    const tr = el("tr"); const td = el("td", __("Žádné online zařízení s dostupnou aktualizací"), "muted"); td.colSpan = 7;
    tr.appendChild(td); tb.appendChild(tr);
  }
  $("upg-mode").textContent = upgList.length ? (upgManual() ? __("ruční pořadí / výběr") : __("automaticky od konce sítě")) : "";
  renderUpgPick();
}
// quick selection: all / none and by role (a click on a role adds the whole role; when it is already fully selected, removes it)
const UPG_ROLE = { gateway: __("Brány"), switch: __("Switche"), ap: "AP", ptp: __("Spoje") };
function upgSet(pred, on) { for (const x of upgList) if (pred(x)) x.on = on; renderUpgCands(); }
function renderUpgPick() {
  const on = upgList.filter((x) => x.on).length, all = $("upg-all");
  all.checked = upgList.length > 0 && on === upgList.length; all.indeterminate = on > 0 && on < upgList.length; all.disabled = !upgList.length;
  const box = $("upg-pick"); box.textContent = "";
  box.hidden = !upgList.length;
  if (!upgList.length) return;
  box.appendChild(el("span", __`Vybráno ${on} z ${upgList.length}`, "muted"));
  const btn = (label, title, cls, act) => { const b = el("button", label, "chip small" + cls); b.type = "button"; b.title = title; b.addEventListener("click", act); box.appendChild(b); };
  btn(__("Vše"), __("Vybrat všechna zařízení"), "", () => upgSet(() => true, true));
  btn(__("Nic"), __("Zrušit výběr u všech"), "", () => upgSet(() => true, false));
  const roles = [...new Set(upgList.map((x) => x.c.role))].sort((a, b) => Object.keys(UPG_ROLE).indexOf(a) - Object.keys(UPG_ROLE).indexOf(b));
  for (const r of roles) {
    const mine = upgList.filter((x) => x.c.role === r), sel = mine.filter((x) => x.on).length;
    const full = sel === mine.length;
    btn(`${UPG_ROLE[r] || r} ${sel}/${mine.length}`, full ? __("Odebrat z výběru") : __("Přidat do výběru"), full ? " on" : "",
        () => upgSet((x) => x.c.role === r, !full));
  }
  btn(__("Jen RouterBOOT"), __("Vybrat jen zařízení, kterým chybí jen RouterBOOT"), "", () => { for (const x of upgList) x.on = x.c.kind === "firmware"; renderUpgCands(); });
}
$("upg-all").addEventListener("change", () => upgSet(() => true, $("upg-all").checked));

$("upg-auto").addEventListener("click", () => {
  const by = Object.fromEntries(upgList.map((x) => [x.c.device_id, x.c]));
  upgList = upgAuto.map((id) => ({ c: by[id], on: true }));
  renderUpgCands();
});
$("upg-start").addEventListener("click", async () => {
  const chosen = upgList.filter((x) => x.on);
  if (!chosen.length) return msg(__("Vyber aspoň jedno zařízení"), true);
  const manual = upgManual();
  const canary = $("upg-canary").checked ? 10 : 0;
  if (!(await ask(__`Spustit postupnou aktualizaci ${chosen.length} zařízení (${manual ? __("ruční pořadí") : __("od konce sítě")})?\n` +
                  chosen.map((x, i) => `${i + 1}. ${x.c.label}`).join("\n") +
                  __("\n\nKaždé se restartuje (výpadek ~2–5 min na zařízení).") +
                  (canary && chosen.length > 1 ? __`\nPrvní zařízení se po aktualizaci ${canary} min sleduje; když nebude v pořádku, zbytek zůstane beze změny.` : "") +
                  ($("upg-backup").checked ? __("\nPřed každým zařízením se stáhne záloha konfigurace; bez ní se nepokračuje.") : ""),
                  __("Spustit")))) return;
  try {
    await api("POST", `/tenants/${tenantId}/sites/${siteId()}/upgrade`,
              { ...(manual ? { order: chosen.map((x) => x.c.device_id) } : {}), canary, backup: $("upg-backup").checked });
    msg(__("Postupná aktualizace spuštěna")); loadUpgrade();
  } catch (e) { msg(e.message, true); }
});

// --- infrastruktura lokality (strom WAN → gateway → switche → AP) ----------------------------

let infraData = null;

// --- port profiles (Settings → Profiles) -----------------------------------------------------------

async function loadProfiles() {
  try { profCache = await api("GET", `/tenants/${tenantId}/port-profiles`); } catch (e) { return msg(e.message, true); }
  drawProfiles();
}

function drawProfiles() {
  const box = $("sp-profiles"); box.textContent = "";
  box.appendChild(el("p", __("Jako v UniFi: PoE, native VLAN, tagované VLAN, STP edge a PoE hlídač. Na porty se profil použije v sekci Porty (výběr portů nebo editor portu) a při přípravě zařízení."), "muted small"));
  const tbl = el("table", null, "mini");
  const th = el("tr"); for (const h of [__("Jméno"), __("Native"), __("Tagované"), "PoE", __("Hlídač"), ""]) th.appendChild(el("th", h));
  tbl.appendChild(th);
  for (const pf of profCache || []) {
    const tr = el("tr");
    tr.append(el("td", pf.name), el("td", pf.pvid ?? "–"), el("td", pf.all_vlans ? __("všechny VLAN lokality") : pf.tagged ? pf.tagged.join(", ") || __("žádné") : "–"),
              el("td", pf.poe || "–"), el("td", pf.poe_watchdog ? __`ano (${pf.poe_watchdog_timeout} s)` : pf.poe_watchdog === false ? __("ne") : "–"));
    const td = el("td");
    const e = el("button", __("Upravit"), "small secondary"); e.type = "button"; e.onclick = () => profileForm(pf);
    const d = el("button", __("Smazat"), "small secondary"); d.type = "button";
    d.onclick = async () => {
      if (!(await ask(__`Smazat profil „${pf.name}“? Porty se tím nezmění.`))) return;
      try { await api("DELETE", `/tenants/${tenantId}/port-profiles/${pf.id}`); loadProfiles(); } catch (er) { msg(er.message, true); }
    };
    if (pf.builtin) td.appendChild(el("span", __("vestavěný"), "muted small"));
    else td.append(e, d);
    tr.appendChild(td); tbl.appendChild(tr);
  }
  box.appendChild(tbl);
  const n = el("button", __("Nový profil"), "small"); n.type = "button"; n.onclick = () => profileForm(null);
  box.appendChild(n);
}

function profileForm(pf) {
  const box = $("sp-profiles");
  const old = box.querySelector(".pf-form"); if (old) old.remove();
  const f = el("form", null, "pf-form pe-grid");
  const field = (label, input) => { const l = el("label", null, "pe-field"); l.append(el("span", label), input); f.appendChild(l); return input; };
  const name = field(__("Jméno"), el("input")); name.required = true; name.maxLength = 64; name.value = pf ? pf.name : "";
  const pvid = field(__("Native VLAN (PVID)"), el("input")); pvid.type = "number"; pvid.min = 1; pvid.max = 4094; pvid.value = pf && pf.pvid != null ? pf.pvid : "";
  const tagged = field(__("Tagované VLAN"), el("input")); tagged.placeholder = __("např. 30,40,50"); tagged.value = pf && pf.tagged ? pf.tagged.join(",") : "";
  const poe = field("PoE", el("select"));
  for (const [v, l] of [["", __("neměnit")], ["auto-on", __("zapnuto (auto)")], ["forced-on", __("vždy zapnuto")], ["off", __("vypnuto")]]) { const o = el("option", l); o.value = v; poe.appendChild(o); }
  poe.value = pf && pf.poe ? pf.poe : "";
  const edge = field("STP edge", el("select"));
  for (const [v, l] of [["", __("neměnit")], ["auto", "auto"], ["yes", __("ano (koncové zařízení)")], ["no", __("ne")]]) { const o = el("option", l); o.value = v; edge.appendChild(o); }
  edge.value = pf && pf.edge ? pf.edge : "";
  const wd = field(__("PoE hlídač"), el("select"));
  for (const [v, l] of [["", __("neměnit")], ["1", __("zapnout (restart napájení bez odezvy)")], ["0", __("vypnout")]]) { const o = el("option", l); o.value = v; wd.appendChild(o); }
  wd.value = pf && pf.poe_watchdog != null ? (pf.poe_watchdog ? "1" : "0") : "";
  const wdt = field(__("Hlídač: bez odezvy (s)"), el("input")); wdt.type = "number"; wdt.min = 10; wdt.max = 3600; wdt.value = (pf && pf.poe_watchdog_timeout) || 60;
  const save = el("button", pf ? __("Uložit profil") : __("Vytvořit profil"), "small");
  const cancel = el("button", __("Zrušit"), "small secondary"); cancel.type = "button"; cancel.onclick = () => f.remove();
  const acts = el("div", null, "pe-acts"); acts.append(save, cancel); f.appendChild(acts);
  f.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const body = { name: name.value.trim(), pvid: pvid.value ? Number(pvid.value) : null,
      tagged: tagged.value.trim() ? tagged.value.split(/[ ,;]+/).filter(Boolean) : null, poe: poe.value || null, edge: edge.value || null,
      poe_watchdog: wd.value === "" ? null : wd.value === "1", poe_watchdog_timeout: Number(wdt.value) };
    try {
      if (pf) await api("PUT", `/tenants/${tenantId}/port-profiles/${pf.id}`, body);
      else await api("POST", `/tenants/${tenantId}/port-profiles`, body);
      msg(__("Profil uložen")); loadProfiles();
    } catch (er) { msg(er.message, true); }
  });
  box.appendChild(f);
  name.focus();
}

// --- device backups: which to back up, shared customer rules, versions and comparison ----------------------
let dbk = null;
const DBK_REASON = { scheduled: __("plánovaná"), manual: __("ruční"), request: __("vyžádaná"), "pre-change": __("před změnou") };
function dbkSum() {
  if (!dbk) return;
  const follow = $("dbk-follow").checked, pl = dbk.plan || {};
  const k = follow ? pl.keep : Number($("dbk-keep").value) || 0, w = follow ? pl.weekly : Number($("dbk-weekly").value) || 0, m = follow ? pl.monthly : Number($("dbk-monthly").value) || 0;
  for (const id of ["dbk-every", "dbk-keep", "dbk-weekly", "dbk-monthly"]) $(id).disabled = follow;
  const when = follow ? (pl.enabled ? __`ve stejný čas jako záloha controlleru (${pl.time})` : __("denně (plán zálohy controlleru je vypnutý)")) : $("dbk-every").selectedOptions && $("dbk-every").selectedOptions[0] ? $("dbk-every").selectedOptions[0].textContent : "";
  $("dbk-sum").textContent = __`Každé vybrané zařízení se zálohuje ${when}; u každého zůstane nejvýš ${k + (w || 0) + (m || 0)} verzí (${retText(k, w, m)}).`
    + ($("dbk-changes").checked ? " " + __("Záloha stejná jako poslední verze se neuloží – u zařízení se jen zapíše „bez změny od …“ a stejné starší verze se smažou, takže seznam verzí = seznam změn.") : "");
}
async function loadDevBackups(method, body) {
  if (!tenantId) return;
  try {
    if (method) await api(method, `/tenants/${tenantId}/device-backups`, body);
    dbk = await api("GET", `/tenants/${tenantId}/device-backups?site=${siteId() || ""}`);
  } catch (e) { return msg(e.message, true); }
  const p = dbk.policy, pl = dbk.plan || {};
  $("dbk-follow").checked = p.mode === "follow"; $("dbk-custom").checked = p.mode !== "follow";
  $("dbk-follow-l").textContent = __("Řídit se zálohou controlleru") + (pl.enabled ? ` (${pl.time}, ${retText(pl.keep, pl.weekly, pl.monthly)})` : " " + __("(plán je vypnutý)"));
  $("dbk-every").value = String([6, 12, 24, 168].includes(p.every_hours) ? p.every_hours : 24);
  $("dbk-keep").value = p.keep; $("dbk-weekly").value = p.weekly; $("dbk-monthly").value = p.monthly; $("dbk-changes").checked = !!p.only_changes;
  dbkSum();
  const tb = $("dbk-list"); tb.textContent = "";
  const devs = dbk.devices || [];
  $("dbk-count").textContent = __`${devs.filter((d) => d.enabled).length} z ${devs.length} se zálohuje`;
  $("dbk-all").checked = devs.length > 0 && devs.every((d) => d.enabled);
  for (const d of devs) {
    const tr = el("tr", null, d.enabled ? "" : "off");
    const cb = el("input"); cb.type = "checkbox"; cb.checked = !!d.enabled; cb.setAttribute("aria-label", __`Zálohovat ${d.name}`);
    cb.addEventListener("change", () => loadDevBackups("POST", { device_ids: [d.id], enabled: cb.checked }));
    const c0 = el("td"); c0.appendChild(cb);
    const nm = el("td"); nm.append(el("strong", d.name), el("small", " " + (d.model || ""), "muted"));
    const same = d.versions && d.last_change && d.checked_at && new Date(d.checked_at) > new Date(d.last_change);
    const st = el("td", !d.enabled ? __("nezálohuje se") : d.error ? __("chyba: ") + d.error : !d.reachable || d.state !== "adopted" ? __("zařízení není dostupné")
      : same ? __`bez změny od ${fmtTime(d.last_change)}` : d.versions ? __("v pořádku") : __("čeká na první zálohu"),
                  !d.enabled ? "muted" : d.error ? "sev-error" : d.versions && d.reachable ? "sev-ok" : "muted");
    const acts = el("td"), box = el("div", null, "bt-acts");
    const vb = el("button", __`Verze (${d.versions})`, "small secondary"); vb.type = "button"; vb.disabled = !d.versions;
    vb.addEventListener("click", () => openDevVersions(d));
    const nb = el("button", __("Zálohovat teď"), "small secondary"); nb.type = "button"; nb.disabled = !d.enabled || d.state !== "adopted";
    nb.addEventListener("click", async () => {
      try { await api("POST", `/tenants/${tenantId}/devices/${d.id}/backup`, {}); msg(__`${d.name}: záloha proběhne do minuty`); } catch (e) { msg(e.message, true); }
    });
    box.append(vb, nb); acts.appendChild(box);
    tr.append(c0, nm, el("td", d.managed ? __("řízené") : __("sledované"), "muted"), el("td", d.checked_at || d.backup_at ? fmtTime(d.checked_at || d.backup_at) : "–"),
              el("td", d.versions ? `${d.versions}` + (d.bytes ? ` · ${fmtBytes(d.bytes)}` : "") : "–"), el("td", d.last_change ? fmtTime(d.last_change) : "–"), st, acts);
    tb.appendChild(tr);
  }
  if (!devs.length) { const tr = el("tr"), td = el("td", __("V této lokalitě není žádné adoptované zařízení."), "muted"); td.colSpan = 8; tr.appendChild(td); tb.appendChild(tr); }
}
for (const id of ["dbk-follow", "dbk-custom", "dbk-every", "dbk-keep", "dbk-weekly", "dbk-monthly", "dbk-changes"]) {
  $(id).addEventListener("change", dbkSum); $(id).addEventListener("input", dbkSum);
}
$("dbk-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  await loadDevBackups("PUT", { mode: $("dbk-follow").checked ? "follow" : "custom", every_hours: Number($("dbk-every").value), only_changes: $("dbk-changes").checked,
                                keep: Number($("dbk-keep").value), weekly: Number($("dbk-weekly").value) || 0, monthly: Number($("dbk-monthly").value) || 0 });
  msg(__("Pravidla záloh zařízení uložena"));
});
$("dbk-all").addEventListener("change", () => {
  if (!dbk) return;
  loadDevBackups("POST", { device_ids: dbk.devices.map((d) => d.id), enabled: $("dbk-all").checked });
});
async function openDevVersions(d) {
  let r;
  try { r = await api("GET", `/tenants/${tenantId}/devices/${d.id}/backups`); } catch (e) { return msg(e.message, true); }
  $("dbv-title").textContent = __`Verze záloh: ${d.name}`;
  const tb = $("dbv-list"); tb.textContent = ""; $("dbv-diff").hidden = true;
  for (const v of r.versions) {
    const tr = el("tr");
    const when = el("td"); when.append(document.createTextNode(new Date(v.taken_at).toLocaleString(LOCALE)), el("small", v.latest ? " · " + __("aktuální") : v.changed ? " · " + __("změna") : "", v.latest ? "sev-ok" : "muted"));
    const acts = el("td"), box = el("div", null, "bt-acts");
    if (!v.latest) {
      const cmp = el("button", __("Porovnat s aktuální"), "small secondary"); cmp.type = "button";
      cmp.addEventListener("click", async () => {
        try {
          const x = await api("GET", `/tenants/${tenantId}/devices/${d.id}/backups/${v.id}/diff?against=latest`);
          const pre = $("dbv-diff"); pre.textContent = x.diff || __("Tato verze je stejná jako aktuální konfigurace."); pre.hidden = false;
          for (const row of tb.children) row.className = row === tr ? "selected" : "";
        } catch (e) { msg(e.message, true); }
      });
      box.appendChild(cmp);
    }
    const a = el("a", __("Stáhnout"), "small"); a.href = `/api/admin/tenants/${tenantId}/devices/${d.id}/backups/${v.id}/download`;
    a.title = __("Celý export včetně hesel (jen admin tenanta, auditováno)");
    const ro = el("button", __("Pro obnovu…"), "small secondary"); ro.type = "button";
    ro.title = __("Skript pro obnovu zařízení po resetu");
    ro.addEventListener("click", () => openRestore(d.id, v.id, d.name, v.taken_at));
    box.append(a, ro); acts.appendChild(box);
    tr.append(when, el("td", DBK_REASON[v.reason] || v.reason, "muted"), el("td", fmtBytes(v.size), "muted"), acts);
    tb.appendChild(tr);
  }
  $("dbv-dlg").hidden = false;
}
$("dbv-close").addEventListener("click", () => { $("dbv-dlg").hidden = true; });
$("dbk-ext").addEventListener("click", () => {
  if (me && me.superadmin) { showView("backups", true); return; }
  msg(__("Externí úložiště záloh nastavuje provozovatel controlleru (superadmin) ve Správa → Zálohy."), true);
});

// --- wireless links: list and link card (traffic, signal, rate, loss, interference on one axis) -------
const wl = { links: null, sel: null, hours: 24, data: null, traffic: null, unm: [] };
const wlForeign = (l) => l && l.kind === "foreign";
const UNM_STATE = { new: __("Nový"), known: __("Výchozí stav"), approved: __("Schválený") };
const wlOpt = () => (prefs.wl = prefs.wl || { marks: true, usual: true });
const WL_STATE = { ok: __("V pořádku"), degraded: __("Zhoršený"), bad: __("Špatný"), down: __("Výpadek"), unknown: __("Bez měření") };
const WL_CODE = { down: __("výpadek"), signal: __("propad signálu"), weak: __("slabý signál"), rate: __("pád rychlosti"), loss: __("ztrátovost"),
  noise: __("šum na kanálu"), reconnect: __("přepojení"), flap: __("časté přepojování"), asym: __("nesouměrný signál") };
const wlMb = (v) => v == null ? "–" : (v / 1e6 >= 100 ? Math.round(v / 1e6) : (v / 1e6).toFixed(1).replace(".", ",")) + " Mb/s";
const wlN = (v, unit, d = 0) => v == null ? "–" : Number(v).toFixed(d).replace(".", ",").replace("-", "−") + (unit ? " " + unit : "");
const wlPair = (a, b, unit) => a == null && b == null ? "–" : `${wlN(a)} / ${wlN(b, unit)}`;
function wlWhy(w) {
  const sideName = (x) => wl.data && x.side ? " (" + (x.side === "a" ? wl.data.a.device : wl.data.b.device) + ")" : "";
  return ({
    down: () => wlForeign(wl.data) ? __("úsek je dole – protistrana neodpovídá na ping") : __("spoj je dole – protistrana není připojená"),
    signal: () => __`signál ${wlN(w.now, "dBm")}, obvykle ${wlN(w.usual, "dBm")}` + sideName(w),
    weak: () => __`slabý signál ${wlN(w.now, "dBm")}` + sideName(w),
    rate: () => __`rychlost spoje ${wlMb(w.now)}, obvykle ${wlMb(w.usual)}`,
    loss: () => __`ztrátovost ${wlN(w.now, "%", 1)}`,
    asym: () => __`strany se slyší o ${w.now} dB jinak – zkontroluj nasměrování a výkon`,
    noise: () => __`šum na kanálu ${wlN(w.now, "dBm")}, obvykle ${wlN(w.usual, "dBm")} – pravděpodobně cizí vysílač`,
    flap: () => __`${w.now}× přepojení za 24 h`,
  }[w.code] || (() => w.code))();
}
const wlBadge = (st, score) => el("span", (WL_STATE[st] || st) + (score != null && st !== "down" ? ` · ${score}` : ""), "wl-badge s-" + st);

// Links → Point-to-multipoint (ptmp.py, mockup 50): radio mode, transmitter clients (from registration / manual), client AP
let ptmpSt = null;
const PTMP_ROLE = { auto: __("automaticky"), ptp: __("bod–bod (PtP)"), ptmp_ap: __("bod–více bodů – vysílač"), ptmp_sta: __("klient PtMP"), wifi: __("Wi-Fi pro lidi") };
const ptmpBase = () => `/tenants/${tenantId}/sites/${siteId()}/ptmp`;
async function ptmpCall(method, path, body, done) {
  try { await api(method, ptmpBase() + path, body); if (done) msg(done); loadLinks(); } catch (e) { msg(e.message, true); }
}
function renderPtmp(main) {
  const v = ptmpSt; if (!v || !v.radios.length) return;
  main.appendChild(el("h3", __("Bod–více bodů (vysílače a jejich klienti)"), "wl-h"));
  main.appendChild(el("p", __("Vysílač s víc klienty je v mapě jeden uzel a pod ním klienti; kanály se hlídají po vysílačích. Klienty pozná controller z registrace AP, ručně přiřadíš ty, které AP zrovna nevidí. Rádia spojů se nepřelaďují plánem Wi-Fi."), "muted wl-note"));
  const names = Object.fromEntries(v.radios.map((r) => [r.ref, r.name]));
  for (const ap of v.aps) {
    const box = el("div", null, "ws-add-box"), h = el("div", null, "ws-row");
    const st = { role: ap.set_role, lost: ap.lost_min };
    h.append(el("b", ap.name), el("span", PTMP_ROLE[ap.role] + (ap.set_role === "auto" ? " · " + __("rozpoznáno") : ""), "pill " + (ap.role === "ptmp_ap" ? "ws-ok" : "ws-muted")));
    if (ap.freq) h.appendChild(el("span", `${ap.essid || ""} · ${ap.freq} MHz / ${ap.chanbw || "?"} MHz`, "muted"));
    box.appendChild(h);
    const row = el("div", null, "ws-row");
    const lost = wsInput(st.lost, (x) => { st.lost = x; }, "ws-in ws-num", "number");
    row.append(el("span", __("Režim"), "muted"), wsSelect(["auto", "ptp", "ptmp_ap", "wifi"].map((k) => [k, PTMP_ROLE[k]]), st.role, (x) => { st.role = x; }),
      el("span", __("klient odpadl po"), "muted"), lost, el("span", __("min"), "muted"),
      actBtn(__("Uložit"), () => ptmpCall("PUT", "/role", { ref: ap.ref, role: st.role, lost_min: Number(st.lost) }, __("Uloženo")), "small secondary"));
    box.appendChild(row);
    const rows = ap.stations.map((s) => {
      const state = s.connected ? el("span", __("připojen"), "pill ws-ok")
        : s.last_seen ? el("span", __`odpadl před ${s.ago_min} min`, "pill " + (s.ago_min >= ap.lost_min && ap.role === "ptmp_ap" ? "ws-bad" : "ws-warn"))
        : el("span", __("ještě nepřipojen"), "pill ws-muted");
      return [s.sta_name, el("span", s.manual ? __("ručně") : __("z registrace"), "pill " + (s.manual ? "ws-muted" : "ws-ok")),
        s.signal != null ? `${extDbm(s.signal)}` + (s.remote_signal != null ? ` / ${extDbm(s.remote_signal)}` : "") : "–",
        s.cap != null ? __`${extMb(s.cap)} / ${extMb(s.cap_ul)} Mb/s` : "–", state,
        actBtn("×", () => ptmpCall("DELETE", `/stations?ap_ref=${encodeURIComponent(ap.ref)}&mac=${encodeURIComponent(s.mac)}`, null, __("Klient odebrán")), "small secondary")];
    });
    if (rows.length) box.appendChild(wsTable([__("Klient"), __("Odkud známe"), __("Signál AP / klient"), __("Kapacita"), __("Stav"), ""], rows));
    const add = el("div", null, "ws-row"), pick = { ref: "" };
    const opts = v.radios.filter((r) => r.ref !== ap.ref && !ap.stations.some((s) => s.sta_ref === r.ref)).map((r) => [r.ref, r.name]);
    if (opts.length) {
      add.append(el("span", __("Přiřadit klienta:"), "muted"), wsSelect([["", "—"], ...opts], "", (x) => { pick.ref = x; }),
        actBtn(__("Přiřadit"), () => pick.ref ? ptmpCall("POST", "/stations", { ap_ref: ap.ref, sta_ref: pick.ref }, __("Klient přiřazen")) : msg(__("Vyber rádio klienta"), true), "small"));
      box.appendChild(add);
    }
    main.appendChild(box);
  }
  // clients: for a client radio its AP can be chosen (an alert when it logs in elsewhere)
  const aps = v.aps.filter((a) => a.role === "ptmp_ap");
  if (aps.length) {
    const box = el("div", null, "ws-add-box"), pick = { ref: "", ap: aps[0].ref };
    box.appendChild(el("b", __("AP klienta")));
    const cur = Object.entries(v.roles).filter(([, x]) => x.role === "ptmp_sta" && x.ap_ref);
    if (cur.length) box.appendChild(wsTable([__("Klient"), __("Jeho AP"), ""], cur.map(([ref, x]) => [names[ref] || ref, names[x.ap_ref] || x.ap_ref,
      actBtn("×", () => ptmpCall("PUT", "/role", { ref, role: "auto" }, __("Uloženo")), "small secondary")])));
    const row = el("div", null, "ws-row");
    row.append(wsSelect([["", "—"], ...v.radios.filter((r) => !aps.some((a) => a.ref === r.ref)).map((r) => [r.ref, r.name])], "", (x) => { pick.ref = x; }),
      el("span", "→", "muted"), wsSelect(aps.map((a) => [a.ref, a.name]), pick.ap, (x) => { pick.ap = x; }),
      actBtn(__("Uložit"), () => pick.ref ? ptmpCall("PUT", "/role", { ref: pick.ref, role: "ptmp_sta", ap_ref: pick.ap }, __("Uloženo")) : msg(__("Vyber rádio klienta"), true), "small secondary"));
    box.append(row, el("p", __("Když se klient přihlásí k jinému vysílači, přijde upozornění."), "muted small"));
    main.appendChild(box);
  }
}

async function loadLinks() {
  if (!tenantId || !siteId()) return;
  try { wl.links = (await api("GET", `/tenants/${tenantId}/sites/${siteId()}/links`)).links || []; } catch (e) { return msg(e.message, true); }
  try { ext.view = await api("GET", extBase()); } catch (_e) { ext.view = null; }   // foreign links are extra – the section works without them
  try { ptmpSt = await api("GET", `/tenants/${tenantId}/sites/${siteId()}/ptmp`); } catch (_e) { ptmpSt = null; }
  if (wl.sel && !wl.links.some((l) => l.id === wl.sel)) wl.sel = null;
  if (ext.sel && !((ext.view && ext.view.links) || []).some((l) => l.key === ext.sel)) { ext.sel = null; ext.data = null; }
  if (ext.sel) return loadExtLink();
  if (wl.sel) return loadLink();
  renderLinks();
}

async function loadLink() {
  const id = wl.sel; if (!id) return renderLinks();
  let d;
  try { d = await api("GET", `/tenants/${tenantId}/links/${id}?hours=${wl.hours}`); } catch (e) { wl.sel = null; renderLinks(); return msg(e.message, true); }
  if (wl.sel !== id) return;
  wl.data = d; wl.traffic = null;
  renderLinks();
  try {
    const t = await api("GET", `/tenants/${tenantId}/devices/${d.a.device_id}/traffic?hours=${wl.hours}&interface=${encodeURIComponent(d.a.iface)}`);
    let pts = t.points || [];
    const busy = (x) => x.some((q) => (q.rx || 0) > 0 || (q.tx || 0) > 0);
    if (!busy(pts) && d.b.iface && d.b.iface !== "?") {
      // side A does not count traffic (a 60GHz AP carries it via subordinate station interfaces, the main radio shows zero):
      // the peer's counter is taken, directions swapped, so the chart stays from side A's point of view
      try {
        const o = (await api("GET", `/tenants/${tenantId}/devices/${d.b.device_id}/traffic?hours=${wl.hours}&interface=${encodeURIComponent(d.b.iface)}`)).points || [];
        if (busy(o)) pts = o.map((q) => ({ ...q, rx: q.tx, tx: q.rx }));
      } catch (_e) { /* side A stays */ }
    }
    if (wl.sel === id) { wl.traffic = pts; renderLinks(); }
  } catch (_e) { /* the traffic chart is extra – the card works without it */ }
}

function renderLinks() {
  if (ext.sel && ext.data) return renderExtLink();
  const side = $("wl-side"), main = $("wl-main"); side.textContent = ""; main.textContent = "";
  const links = (wl.links || []).filter((l) => !wlForeign(l));   // watched segments over foreign devices are in Devices → Unmanaged
  if (!wl.sel || !wl.data) {
    side.appendChild(el("p", __("Bezdrátové spoje mezi spravovanými zařízeními. Každých 5 minut se měří signál obou stran, rychlost spoje a pingem přes spoj ztrátovost a odezva."), "muted wl-note"));
    const bad = links.filter((l) => l.state !== "ok" && l.state !== "unknown").length;
    for (const [k, v] of [[__("Spojů"), links.length], [__("Mimo normál"), bad]]) { const r = el("div", null, "pm-kv"); r.append(el("span", k), el("span", String(v))); side.appendChild(r); }
    if (!links.length) { main.appendChild(el("p", __("V této lokalitě zatím žádný bezdrátový spoj mezi spravovanými zařízeními není. Spoj se objeví sám, jakmile jsou obě strany adoptované a vidí se v registraci."), "muted wl-empty")); renderExtLinks(main); renderPtmp(main); return; }
    const t = el("table", null, "wl-t"), th = el("tr");
    for (const h of [__("Spoj"), __("Stav"), __("Signál"), __("Rychlost spoje"), __("Ztrátovost"), __("Odezva"), __("Přepojení 24 h"), __("Měřeno")]) th.appendChild(el("th", h));
    const head = el("thead"); head.appendChild(th); t.appendChild(head);
    const tb = el("tbody");
    for (const l of links) {
      const n = l.now || {}, u = l.usual || {}, tr = el("tr", null, "clickable");
      const nm = el("td"); nm.append(el("strong", l.name), el("small", ` ${l.a.iface} · ${l.b.iface}` + (l.muted ? " · " + __("ztlumený") : ""), "muted"));
      if (wlForeign(l)) nm.appendChild(el("span", __("cizí úsek"), "wl-tag"));
      const st = el("td"); st.appendChild(wlBadge(l.state, l.score));
      const sg = el("td", wlPair(n.signal_a, n.signal_b, "dBm")); if (u.signal_a != null) sg.appendChild(el("small", " " + __`obvykle ${wlPair(u.signal_a, u.signal_b)}`, "muted"));
      tr.append(nm, st, sg, el("td", wlForeign(l) ? "–" : wlMb(n.rate_ab) + " / " + wlMb(n.rate_ba)), el("td", wlN(n.loss, "%", 1), n.loss >= 2 ? "wl-bad" : ""),
                el("td", wlN(n.rtt_avg, "ms", 1)), el("td", String(l.flaps || 0)), el("td", fmtTime(l.sampled_at), "muted"));
      tr.title = (l.why || []).map((w) => wlWhy(w)).join("\n");
      tr.addEventListener("click", () => { wl.sel = l.id; wl.data = null; loadLink(); });
      tb.appendChild(tr);
    }
    t.appendChild(tb); main.appendChild(t);
    renderExtLinks(main);
    renderPtmp(main);
    return;
  }
  const d = wl.data, n = d.now || {}, u = d.usual || {}, o = wlOpt(), fg = wlForeign(d);
  const back = el("button", "‹ " + (fg ? __("Nespravované a hlídané úseky") : __`Všechny spoje (${links.length})`), "ux-link"); back.type = "button";
  back.addEventListener("click", () => { wl.sel = null; wl.data = null; if (fg) openSub("devices", "unm"); else renderLinks(); });
  const title = el("div", null, "wl-title"); title.append(el("strong", d.name), wlBadge(d.state, d.score));
  const ends = el("div", null, "wl-ends");
  for (const [x, cls, role] of [[d.a, "a", fg ? __("měří") : "AP"], [d.b, "b", fg ? __("za úsekem") : __("klient")]]) {
    const b = el("button", null, "wl-end"); b.type = "button";
    b.append(el("i", "", "wl-dot " + cls), el("strong", x.device), el("small", `${role} · ${x.iface}` + (x.state === "adopted" ? "" : " · offline"), "muted"));
    b.addEventListener("click", () => openDetail(x.device_id)); ends.appendChild(b);
  }
  side.append(back, title, ends);
  if (fg) side.appendChild(el("p", __("Mezi těmito zařízeními je něco, co controller nespravuje (switch, cizí bezdrátový spoj). Signál cizího rádia neznáme – hlídá se ztrátovost a odezva pingu přes úsek."), "muted wl-note"));
  const kv = (k, v, sub, cls) => { const r = el("div", null, "wl-kv"); const val = el("span", v, cls || ""); if (sub) val.appendChild(el("small", sub, "muted")); r.append(el("span", k), val); side.appendChild(r); };
  const dev = (code) => (d.why || []).some((w) => w.code === code) ? "wl-warn" : "";
  if (!fg) kv(__("Signál"), wlPair(n.signal_a, n.signal_b, "dBm"), u.signal_a != null ? __`obvykle ${wlPair(u.signal_a, u.signal_b)}` : "", dev("signal") || dev("weak"));
  if (n.snr_a != null || n.snr_b != null) kv("SNR", wlPair(n.snr_a, n.snr_b, "dB"));
  if (!fg) kv(__("Rychlost spoje"), wlMb(n.rate_ab) + " / " + wlMb(n.rate_ba), u.rate_ab != null ? __`obvykle ${wlMb(u.rate_ab)}` : "", dev("rate"));
  kv(__("Ztrátovost"), wlN(n.loss, "%", 1), d.ping_ip ? __`ping 10× na ${d.ping_ip}` : __("bez adresy pro ping"), dev("loss") && "wl-bad");
  kv(__("Odezva"), wlN(n.rtt_avg, "ms", 1), n.rtt_max != null ? __`nejvíc ${wlN(n.rtt_max, "ms", 1)}` : "");
  if (n.ccq_a != null || n.ccq_b != null) kv(d.kind === "w60g" ? __("Kvalita přenosu") : "CCQ", wlPair(n.ccq_a, n.ccq_b, "%"));
  if (n.noise != null) kv(__("Šum na kanálu"), wlN(n.noise, "dBm"), u.noise != null ? __`obvykle ${wlN(u.noise, "dBm")}` : "", dev("noise"));
  kv(fg ? __("Výpadky za 24 h") : __("Přepojení za 24 h"), String(d.flaps || 0), "", dev("flap"));
  kv(__("Měřeno"), fmtTime(d.sampled_at));
  if (!fg && !u.signal_a && !u.rate_ab) side.appendChild(el("p", __`Obvyklý stav se teprve učí (${u.n || 0} měření, potřeba aspoň 36).`, "muted wl-note"));
  const sw = (label, key, get, set) => {
    const l = el("label", null, "ux-switch"), i = el("input"); i.type = "checkbox"; i.checked = get();
    i.addEventListener("change", () => set(i.checked)); l.append(el("span", label), i, el("i")); side.appendChild(l);
  };
  wlBw(side, d);
  sw(__("Značky anomálií"), "marks", () => !!o.marks, (v) => { o.marks = v; savePrefs(); renderLinks(); });
  sw(__("Obvyklý stav (čárkovaně)"), "usual", () => !!o.usual, (v) => { o.usual = v; savePrefs(); renderLinks(); });
  sw(__("Nehlásit upozornění"), "muted", () => !!d.muted, async (v) => {
    try { wl.data = await api("PUT", `/tenants/${tenantId}/links/${d.id}?hours=${wl.hours}`, { muted: v }); const l = links.find((x) => x.id === d.id); if (l) l.muted = v; } catch (e) { msg(e.message, true); }
    renderLinks();
  });

  // main part: period, deviation tags, chart, list of periods
  const top = el("div", null, "wl-top"), chips = el("div", null, "wl-chips"), seg = el("div", null, "seg");
  for (const w of d.why || []) chips.appendChild(el("span", "▲ " + wlWhy(w), "wl-chip " + (w.code === "down" || (w.code === "loss" && w.now >= 10) ? "bad" : "warn")));
  if (!(d.why || []).length && d.state === "ok") chips.appendChild(el("span", fg ? __("Úsek je průchozí, bez ztrát.") : __("Spoj je ve svém normálu."), "muted"));
  for (const [h, t] of [[1, "1 h"], [24, "24 h"], [168, __("7 dní")], [720, __("30 dní")]]) {
    const b = el("button", t, wl.hours === h ? "active" : ""); b.type = "button"; b.setAttribute("aria-pressed", String(wl.hours === h));
    b.addEventListener("click", () => { wl.hours = h; loadLink(); }); seg.appendChild(b);
  }
  top.append(chips, seg); main.appendChild(top);
  const lg = el("div", null, "wl-legend");
  for (const [cls, t] of fg ? [["rx", __("příjem")], ["tx", __("odesílání")], ["loss", __("ztrátovost")], ["rtt", __("odezva")]]
    : [["rx", __("příjem")], ["tx", __("odesílání")], ["a", d.a.device], ["b", d.b.device], ["usual", __("obvyklý stav")], ["loss", __("ztrátovost / šum")], ["rtt", __("odezva")]]) { const x = el("span"); x.append(el("i", "", "wl-l " + cls), document.createTextNode(t)); lg.appendChild(x); }
  main.appendChild(lg);
  const box = el("div", null, "wl-chart"); main.appendChild(box);
  if (!(d.points || []).length) box.appendChild(el("p", __("Za zvolené období není žádné měření."), "muted wl-empty"));
  else wlChart(box, d, o);
  const eps = (d.episodes || []).slice().reverse();
  if (eps.length) {
    const list = el("div", null, "wl-eps");
    for (const e of eps.slice(0, 12)) {
      const r = el("div", null, "wl-ep"), bad = e.codes.includes("down") || (e.worst.loss || 0) >= 10;
      const mins = Math.round((new Date(e.to) - new Date(e.from)) / 60000) + Math.round(d.bucket / 60);
      r.append(el("i", "", "wl-dot " + (bad ? "bad" : "warn")), el("span", new Date(e.from).toLocaleString(LOCALE, { day: "numeric", month: "numeric", hour: "2-digit", minute: "2-digit" }), "muted wl-ep-t"),
               el("span", e.codes.map((c) => WL_CODE[c] || c).join(", ") + (e.worst.signal != null && e.codes.includes("signal") ? ` (${wlN(e.worst.signal, "dBm")})` : "") + (e.worst.loss ? `, ${__("ztráta až")} ${wlN(e.worst.loss, "%", 1)}` : "")),
               el("span", mins >= 120 ? __`trvalo ${Math.round(mins / 60)} h` : __`trvalo ${mins} min`, "muted"));
      list.appendChild(r);
    }
    main.appendChild(list);
  }
}

// Foreign devices (Ubiquiti airOS): the controller only polls for state, changes nothing in them. The list is in Devices → Foreign devices,
// the link card in Links. We know the link's peer even without logging into it – it shows "via" the device that sees it.
const ext = { view: null, sel: null, data: null, hours: 24, form: null, tpls: [], tplCan: false, tplEdit: null };
const EXT_GAP = 6;   // how many dB the signal may be below the expected before it is reported (the same as extdev.SIGNAL_GAP_DB)
const EXT_ROLE = { ap: "AP", sta: __("stanice") };
const extDbm = (v) => v == null ? "–" : String(v).replace("-", "−") + " dBm";
const extMb = (kb) => kb == null ? "–" : String(Math.round(kb / 1000));
const extGapCls = (g) => g == null ? "" : g < EXT_GAP ? "ok" : g < 15 ? "warn" : "bad";
const extGapText = (g) => g == null ? "" : g < EXT_GAP ? __("v normě") : __`o ${g} dB horší`;
const extVals = (n) => n === 1 ? __("1 hodnota") : n < 5 ? __`${n} hodnoty` : __`${n} hodnot`;
const extWhere = (w) => w ? `${w.device} · ${w.port}` : "–";
const extBase = () => `/tenants/${tenantId}/sites/${siteId()}/ext`;
function extPill(text, cls) { return el("span", text, "ext-pill" + (cls ? " " + cls : "")); }
function extFinding(f, withLink) {
  const r = el("div", null, "ext-f " + f.severity);
  r.appendChild(el("span", f.message.charAt(0).toUpperCase() + f.message.slice(1)));
  if (withLink && f.link) { const b = el("button", __("Otevřít spoj"), "ux-link"); b.type = "button"; b.addEventListener("click", () => openExtLink(f.link)); r.appendChild(b); }
  return r;
}
// foreign devices in the Map and Topology (a node with `xt`): label, bubble, where a click leads
const extMapSub = (t) => t.ptmp ? t.sub : t.type === "sta" ? [t.signal != null ? extDbm(t.signal) : null, t.cap != null ? extMb(t.cap) + " Mb/s" : null, t.sub].filter(Boolean).join(" · ")
  : t.type === "link" ? [t.signal != null ? extDbm(t.signal) : null, t.cap != null ? extMb(t.cap) + " Mb/s" : null, t.distance != null ? t.distance + " m" : null].filter(Boolean).join(" · ") || t.sub
  : (t.ports ? __`${t.ports_up} z ${t.ports} portů aktivních` : t.sub);
const extMapTitle = (t) => t.type === "sta" ? [__`Klient bezdrátového spoje ${t.label}`, extMapSub(t), t.bad ? __("Má upozornění.") : null].filter(Boolean).join("\n")
  : t.ptmp ? [__`Vysílač bod–více bodů ${t.label}`, t.sub, t.bad ? __("Má upozornění.") : null, __("Kliknutím otevřeš Spoje.")].filter(Boolean).join("\n")
  : [t.type === "link" ? __`Bezdrátový spoj ${t.label} (cizí zařízení, jen čtení)` : __`${t.label} (cizí zařízení, jen čtení)`, t.sub, t.type === "link" ? extMapSub(t) : null,
  t.uplink ? __`Uplink: ${t.uplink}` : null, (t.down || []).length ? __`Za porty: ${t.down.join(", ")}` : null, t.bad ? __("Má upozornění.") : null, t.type === "link" ? __("Kliknutím otevřeš kartu spoje.") : __("Kliknutím otevřeš cizí zařízení.")].filter(Boolean).join("\n");
const extIcon = (t) => (t.type === "sta" ? "◦ " : t.type === "link" ? "≋ " : "▤ ");
function extMapOpen(t) {
  if (t.ptmp || t.type === "sta") { ext.sel = null; ext.data = null; wl.sel = null; openSub("links", "links"); }
  else if (t.type === "link") openExtLink(t.key); else openSub("devices", "ext");
}
function openExtLink(key) { wl.sel = null; wl.data = null; ext.sel = key; ext.data = null; openSub("links", "links"); }

async function loadExt() {
  if (!tenantId || !siteId()) return;
  try { ext.view = await api("GET", extBase()); } catch (e) { return msg(e.message, true); }
  renderExt();
}
function renderExt() {
  const side = $("ext-list-side"), main = $("ext-main"); side.textContent = ""; main.textContent = "";
  const v = ext.view || { devices: [], links: [], findings: [] };
  side.appendChild(el("p", __("Zařízení jiných výrobců, která controller nespravuje, ale umí se jich zeptat na stav: Ubiquiti airOS 8 (z jednoho zařízení je vidět celý spoj) a cokoli se SNMP v1 nebo v2c podle šablony."), "muted wl-note"));
  for (const [k, n] of [[__("Zařízení"), v.devices.length], [__("Spojů"), v.links.length], [__("K řešení"), v.findings.filter((f) => f.severity !== "info").length]]) { const r = el("div", null, "pm-kv"); r.append(el("span", k), el("span", String(n))); side.appendChild(r); }
  if (canManage()) { const b = el("button", __("Přidat cizí zařízení"), "ux-link"); b.type = "button"; b.addEventListener("click", () => extForm(null)); side.appendChild(b); }
  const ro = el("div", null, "ext-ro"); ro.append(extPill(__("jen čtení")), el("span", __("Cizích zařízení se controller jen ptá na stav. Nic v nich nenastavuje ani neaktualizuje – na změny je odkaz do jejich vlastního rozhraní.")));
  main.appendChild(ro);
  if (!v.devices.length) { main.appendChild(el("p", __("V této lokalitě zatím žádné cizí zařízení není. Přidej jeden konec bezdrátového spoje Ubiquiti (druhý se ukáže sám) nebo zařízení se SNMP."), "muted wl-empty")); return; }
  const t = el("table", null, "wl-t ext-t"), th = el("tr");
  for (const h of [__("Název"), __("Zdroj"), __("Model"), __("IP adresa"), __("Role · spoj"), __("Signál"), __("Kapacita"), __("Připojeno k"), ""]) th.appendChild(el("th", h));
  const head = el("thead"); head.appendChild(th); t.appendChild(head);
  const tb = el("tbody");
  for (const d of v.devices) {
    const tr = el("tr", null, d.link ? "clickable" : ""), nm = el("td");
    nm.append(el("i", "", "ext-dot " + d.state), el("strong", d.name));
    if (d.via) nm.appendChild(el("small", " " + __`přes ${d.via}`, "muted"));
    if (d.state === "error") { nm.appendChild(el("small", " " + __("neodpovídá"), "wl-bad")); tr.title = d.error || ""; }
    const snmp = d.kind === "snmp", src = el("td"); src.appendChild(extPill(snmp ? (d.snmp_version === 1 ? "SNMP v1" : "SNMP v2c") : "airOS", snmp ? "" : "acc"));
    const sg = el("td", d.signal == null ? "–" : extDbm(d.signal));
    if (d.gap != null) { sg.appendChild(el("span", extGapText(d.gap), "ext-gap " + extGapCls(d.gap))); sg.title = __`očekávaný signál ${extDbm(d.expect)}`; }
    const act = el("td", null, "wl-acts");
    if (d.id && canManage()) act.appendChild(actBtn(__("Přístup"), () => extForm(d), "small secondary"));
    tr.append(nm, src, el("td", (d.model || "–") + (d.fw ? " · " + d.fw : "")), el("td", d.ip || d.address || "–"),
              el("td", snmp ? (d.ports ? __`${d.ports_up} z ${d.ports} portů aktivních` : (d.values.length ? extVals(d.values.length) : "–")) : [EXT_ROLE[d.mode] || d.mode || "–", d.essid].filter(Boolean).join(" · ")), sg,
              el("td", d.cap == null ? "–" : __`${extMb(d.cap)} z ${extMb(d.cap_expect)} Mb/s`), el("td", extWhere(d.where), d.where ? "" : "muted"), act);
    if (d.link) tr.addEventListener("click", () => openExtLink(d.link));
    else if (snmp) { tr.className = "clickable"; tr.addEventListener("click", () => extDetail(d)); }
    tb.appendChild(tr);
  }
  t.appendChild(tb); main.appendChild(t);
  if (v.findings.length) {
    main.appendChild(el("h3", __`Co cizí zařízení hlásí · ${v.findings.length}`, "wl-h"));
    const box = el("div", null, "ext-find"); for (const f of v.findings) box.appendChild(extFinding(f, true)); main.appendChild(box);
  }
}

// Right panel: adding or changing access / removal. airOS: test → confirming the certificate fingerprint → login → adding.
// SNMP: community, version and template (what is read) → the test shows what the device returns → adding.
function extClose() { ext.form = null; ext.tplEdit = null; $("ext-side").hidden = true; }
async function extTemplates() {
  try { const r = await api("GET", "/snmp-templates"); ext.tpls = r.templates || []; ext.tplCan = !!r.can_edit; } catch (e) { ext.tpls = ext.tpls || []; msg(e.message, true); }
  return ext.tpls;
}
const extTplName = (t) => `${t.vendor} · ${t.model} · v${t.version}`;
function extForm(dev) {
  const snmp = !!dev && dev.kind === "snmp";
  ext.tplEdit = null;
  ext.form = { dev, kind: snmp ? "snmp" : "airos", step: 0, fp: null, fpText: "", changed: false, summary: null, address: dev ? dev.address : "", username: dev ? dev.username || "" : "",
               password: "", pin: false, busy: false, version: snmp ? String(dev.snmp_version) : "2", template: snmp ? dev.template_id : "" };
  $("ext-side").hidden = false; extFormRender();
  extTemplates().then(() => { if (ext.form && ext.form.dev === dev) extFormRender(); });
}
function extFormRender() {
  const f = ext.form, body = $("ext-side-body"); if (!f) return;
  const snmp = f.kind === "snmp";
  $("ext-side-title").textContent = f.dev ? __`Přístup k ${f.dev.name}` : __("Přidat cizí zařízení");
  body.textContent = "";
  const reset = () => { if (f.step) { f.step = 0; f.fp = null; f.summary = null; f.pin = false; extFormRender(); } };
  const field = (label, key, type, ph) => {
    const l = el("label", label), i = el("input"); i.type = type; i.value = f[key]; if (ph) i.placeholder = ph; i.autocomplete = "off";
    i.addEventListener("input", () => { f[key] = i.value; reset(); });
    l.appendChild(i); return l;
  };
  const kinds = el("div", null, "ext-kinds");
  for (const [k, title, sub] of [["airos", "Ubiquiti airOS", __("webové rozhraní airOS 8 · plné údaje o spoji a protistraně")], ["snmp", "SNMP", __("v1 a v2c · porty a hodnoty podle šablony (SwOS, UPS, rádia)")]]) {
    if (f.dev && k !== f.kind) continue;
    const b = el("button", null, "ext-kind" + (k === f.kind ? " on" : "")); b.type = "button"; b.setAttribute("aria-pressed", String(k === f.kind));
    b.append(el("strong", title), el("span", sub));
    b.addEventListener("click", () => { if (f.kind !== k) { f.kind = k; f.step = 0; f.fp = null; f.summary = null; f.pin = false; extFormRender(); } });
    kinds.appendChild(b);
  }
  body.appendChild(kinds);
  if (f.dev) { const r = el("div", null, "pm-kv"); r.append(el("span", __("Adresa")), el("span", f.dev.address)); body.appendChild(r); }
  else body.appendChild(field(__("Adresa"), "address", "text", "192.168.1.20"));
  if (snmp) {
    const two = el("div", null, "ext-two"), vl = el("label", __("Verze")), vs = el("select");
    for (const [v, t] of [["2", "v2c"], ["1", "v1"]]) { const o = el("option", t); o.value = v; vs.appendChild(o); }
    vs.value = f.version; vs.addEventListener("change", () => { f.version = vs.value; reset(); }); vl.appendChild(vs);
    two.append(vl, field(f.dev ? __("Nová community") : "Community", "password", "password", f.dev ? __("beze změny") : "public"));
    const tl = el("label", __("Šablona")), ts = el("select"), auto = el("option", __("Vybrat podle zařízení")); auto.value = ""; if (!f.dev) ts.appendChild(auto);
    for (const t of ext.tpls || []) { const o = el("option", extTplName(t)); o.value = t.id; ts.appendChild(o); }
    // another template after the test: retry right away (shows values by the new template), do not return the form to the start
    ts.value = f.template; ts.addEventListener("change", () => { f.template = ts.value; const again = f.step === 2; reset(); if (again) extFormGo(); }); tl.appendChild(ts);
    body.append(two, tl, el("p", __("SNMP v1 a v2c posílají community sítí nešifrovaně. Použij community jen pro čtení a nech SNMP dostupné jen ze sítě správy. Uložená je šifrovaně."), "ext-hint"));
    if (f.step === 2 && f.summary) {
      const s = f.summary, ok = el("div", null, "ext-box ok");
      ok.append(el("strong", "✓ " + __("Zařízení odpovídá")), el("br"), document.createTextNode([s.name || "?", s.ports ? __`${s.ports_up} z ${s.ports} portů aktivních` : null, s.uptime != null ? __`běží ${fmtUptime(s.uptime)}` : null].filter(Boolean).join(" · ")));
      if (s.descr) ok.append(el("br"), el("span", s.descr, "ext-hint"));
      if (f.switched) ok.append(el("br"), el("strong", f.switched === "1" ? __("Odpovídá jen na SNMP v1 – verze přepnuta.") : __("Odpovídá jen na SNMP v2c – verze přepnuta.")));
      for (const v of s.values || []) ok.append(el("br"), document.createTextNode(`${v.label}: ${v.state === "missing" ? __("zařízení nevrací") : extVal(v)}`));
      if (!f.template) ok.append(el("br"), el("span", __("Žádná šablona na tohle zařízení nesedí – vyber ji ručně, nebo ji nech založit v Systém → Šablony SNMP."), "wl-bad"));
      else if (f.generic) ok.append(el("br"), el("span", __("Na tohle zařízení žádná zvláštní šablona nesedí – použije se obecná (porty a systém). Vlastní hodnoty (teplota, CPU) přidáš v Systém → Šablony SNMP."), "ext-hint"));
      body.appendChild(ok);
    }
  } else {
    const two = el("div", null, "ext-two"); two.append(field(__("Uživatel"), "username", "text"), field(f.dev ? __("Nové heslo") : __("Heslo"), "password", "password", f.dev ? __("beze změny") : ""));
    body.append(two, el("p", __("Stačí účet jen pro čtení. Heslo se ukládá šifrovaně a v auditu ani logu se neobjeví."), "ext-hint"));
    if (f.step >= 1) {
      const c = el("div", null, "ext-box"); c.append(el("strong", __("Certifikát zařízení")), el("span", " " + __("(vlastní, nepodepsaný)"), "muted"), el("span", "SHA-256 " + f.fpText, "ext-fp"));
      if (f.dev && f.changed) c.appendChild(el("p", __("Zařízení má jiný certifikát, než jaký je připnutý. Přijmi ho jen tehdy, když víš proč (reset, výměna kusu)."), "wl-bad"));
      const l = el("label", null, "row"), i = el("input"); i.type = "checkbox"; i.checked = f.pin; i.disabled = f.step > 1;
      i.addEventListener("change", () => { f.pin = i.checked; extFormRender(); });
      l.append(i, el("span", __("Připnout tento otisk"))); c.append(l, el("span", __("Ověřování se nevypíná. Přihlašovací údaje se pošlou jen zařízení s tímto certifikátem; když se změní, controller se přestane ptát a upozorní tě."), "ext-hint"));
      body.appendChild(c);
    }
    if (f.step === 2 && f.summary) {
      const s = f.summary, ok = el("div", null, "ext-box ok");
      ok.append(el("strong", "✓ " + __("Připojeno")), el("br"), document.createTextNode([s.model, s.fw && "airOS " + s.fw, (EXT_ROLE[s.mode] || s.mode) + (s.essid ? " " + __`sítě ${s.essid}` : "")].filter(Boolean).join(" · ")));
      for (const p of s.peers || []) { ok.append(el("br"), document.createTextNode(__`Protistrana ${p.name || "?"} (${p.ip || "?"}) se přidá sama.`)); }
      if (!(s.peers || []).length) ok.append(el("br"), document.createTextNode(__("Protistrana teď není připojená.")));
      body.appendChild(ok);
    }
  }
  const go = el("div", null, "ext-go");
  const label = snmp ? (f.dev ? __("Uložit") : f.step === 2 ? __("Přidat zařízení") : __("Vyzkoušet připojení"))
    : f.step === 0 ? (f.dev ? __("Načíst certifikát") : __("Vyzkoušet připojení")) : f.step === 1 ? (f.dev ? __("Uložit") : __("Potvrdit otisk a přihlásit")) : ((f.summary && (f.summary.peers || []).length) ? __("Přidat oba konce spoje") : __("Přidat zařízení"));
  const b = el("button", label); b.type = "button"; b.disabled = f.busy || (!snmp && f.step === 1 && !f.pin) || (snmp && !f.dev && f.step === 2 && !f.template);
  b.addEventListener("click", extFormGo);
  const cancel = el("button", __("Zrušit"), "secondary"); cancel.type = "button"; cancel.addEventListener("click", extClose);
  go.append(b, cancel); body.appendChild(go);
  if (f.dev) {
    const rm = el("button", __("Odebrat zařízení"), "ux-link"); rm.type = "button";
    rm.addEventListener("click", async () => {
      if (!(await ask(__`Odebrat ${f.dev.name} z přehledu? Smaže se i průběh jeho spoje. V zařízení samotném se nic nezmění.`, __("Odebrat")))) return;
      try { await api("DELETE", `/tenants/${tenantId}/ext/${f.dev.id}`); } catch (e) { return msg(e.message, true); }
      extClose(); msg(__("Zařízení odebráno.")); loadExt();
    });
    body.appendChild(rm);
  }
}
async function extFormGo() {
  const f = ext.form; if (!f || f.busy) return;
  const snmp = f.kind === "snmp";
  const cred = snmp ? { kind: "snmp", address: f.address, password: f.password, snmp_version: Number(f.version), template_id: f.template || null }
    : { kind: "airos", address: f.address, username: f.username, password: f.password };
  f.busy = true; extFormRender();
  try {
    if (snmp && f.dev) { await api("PUT", `/tenants/${tenantId}/ext/${f.dev.id}`, { password: f.password || null, snmp_version: Number(f.version), template_id: f.template }); extClose(); msg(__("Přístup uložen.")); return loadExt(); }
    else if (snmp && f.step < 2) {
      const r = await api("POST", extBase() + "/probe", cred); f.summary = r.summary; f.generic = !!r.generic && !cred.template_id; if (!f.template && r.template) f.template = r.template;
      // the device answered only to the other version (SwOS and airOS only do v1): switch and say so
      f.switched = r.snmp_version && String(r.snmp_version) !== f.version ? String(r.snmp_version) : null; if (f.switched) f.version = f.switched;
      f.step = 2;
    }
    else if (f.dev) {
      if (f.step === 0) { const r = await api("PUT", `/tenants/${tenantId}/ext/${f.dev.id}`, {}); f.fp = r.fingerprint; f.fpText = r.fingerprint_pretty; f.changed = !!r.changed; f.step = 1; }
      else { await api("PUT", `/tenants/${tenantId}/ext/${f.dev.id}`, { fingerprint: f.fp, username: f.username, password: f.password || null }); extClose(); msg(__("Přístup uložen.")); return loadExt(); }
    } else if (f.step === 0) { const r = await api("POST", extBase() + "/probe", cred); f.fp = r.fingerprint; f.fpText = r.fingerprint_pretty; f.step = 1; }
    else if (f.step === 1) { const r = await api("POST", extBase() + "/probe", { ...cred, fingerprint: f.fp }); f.summary = r.summary; f.step = 2; }
    else { await api("POST", extBase(), snmp ? cred : { ...cred, fingerprint: f.fp }); extClose(); msg(__("Zařízení přidáno. Ptáme se ho každou minutu.")); return loadExt(); }
  } catch (e) { msg(e.message, true); }
  if (ext.form === f) { f.busy = false; extFormRender(); }
}

// Detail of a device read via SNMP: system data, template values, ports with traffic
const extVal = (v) => v.value == null ? "–" : (typeof v.value === "number" ? String(v.value).replace(".", ",").replace("-", "−") : v.value) + (v.unit ? " " + v.unit : "");
function extDetail(d) {
  ext.form = null; ext.tplEdit = null;
  const body = $("ext-side-body"); body.textContent = ""; $("ext-side-title").textContent = d.name; $("ext-side").hidden = false;
  const head = el("div", null, "ext-dh"); head.append(extPill(d.snmp_version === 1 ? "SNMP v1" : "SNMP v2c"), extPill(__("jen čtení")));
  if (d.state === "error") head.appendChild(extPill(__("neodpovídá"), "bad"));
  body.appendChild(head);
  const kv = (k, v) => { if (v == null || v === "") return; const r = el("div", null, "wl-kv"); r.append(el("span", k), el("span", v)); body.appendChild(r); };
  kv(__("Adresa"), d.address); kv(__("Popis zařízení"), d.descr); kv(__("Umístění"), d.location); kv(__("Běží"), d.uptime == null ? null : fmtUptime(d.uptime));
  kv(__("Šablona"), d.template && d.template.vendor ? extTplName(d.template) : null); kv(__("Připojeno k"), d.where ? extWhere(d.where) : null); kv(__("Naposledy"), fmtTime(d.seen_at));
  if (d.state === "error" && d.error) body.appendChild(el("p", d.error, "wl-bad"));
  if (d.stats) kv(__("Poslední čtení"), __`${d.stats.requests} dotazů, ${d.stats.lost} bez odpovědi, ${(d.stats.ms / 1000).toFixed(1)} s`);
  if ((d.partial || []).length) {
    const PART = { ports: __("porty"), fdb: __("tabulka MAC adres"), values: __("hodnoty šablony") };
    body.appendChild(el("p", __`Nepodařilo se přečíst: ${d.partial.map((x) => PART[x] || x).join(", ")}. Platí poslední známý stav.`, "sev-warning small"));
  }
  if (d.values.length) {
    body.appendChild(el("h4", __("Hodnoty ze šablony")));
    for (const v of d.values) {
      const r = el("div", null, "wl-kv"), val = el("span", v.state === "missing" ? __("zařízení nevrací") : extVal(v), v.state === "warn" ? "wl-bad" : v.state === "missing" ? "muted" : "");
      if (v.state === "warn") val.title = __`mimo meze ${v.min == null ? "…" : v.min} – ${v.max == null ? "…" : v.max}`;
      r.append(el("span", v.label), val); body.appendChild(r);
    }
  }
  if (d.ifs.length) {
    body.appendChild(el("h4", __`Porty · ${d.ports_up} z ${d.ports} aktivních`));
    const t = el("table", null, "wl-t ext-ifs"), th = el("tr");
    for (const h of [__("Port"), __("Rychlost"), "↓", "↑", __("Chyby"), "MAC"]) th.appendChild(el("th", h));
    th.children[5].title = __("Kolik MAC adres switch za portem vidí");
    const hd = el("thead"); hd.appendChild(th); t.appendChild(hd);
    const tb = el("tbody");
    for (const i of d.ifs) {
      const tr = el("tr", null, i.up ? "" : "off"), nm = el("td");
      nm.append(el("i", "", "ext-dot " + (i.up ? "ok" : "new")), document.createTextNode(i.name)); if (i.alias && i.alias !== i.name) nm.appendChild(el("small", " " + i.alias, "muted"));
      const errs = (i.in_err || 0) + (i.out_err || 0);
      tr.append(nm, el("td", !i.up ? (i.admin ? "–" : __("vypnutý")) : i.speed ? (i.speed >= 1e9 ? i.speed / 1e9 + " Gb/s" : Math.round(i.speed / 1e6) + " Mb/s") : "–"),
                el("td", i.rx_bps == null ? "–" : fmtBps(i.rx_bps)), el("td", i.tx_bps == null ? "–" : fmtBps(i.tx_bps)), el("td", errs ? String(errs) : "–", errs ? "wl-warn" : "muted"), el("td", i.hosts ? String(i.hosts) : "–", i.hosts ? "" : "muted"));
      tb.appendChild(tr);
    }
    t.appendChild(tb); body.appendChild(t);
  }
  const go = el("div", null, "ext-go");
  if (canManage()) { const b = el("button", __("Přístup a šablona"), "secondary"); b.type = "button"; b.addEventListener("click", () => extForm(d)); go.appendChild(b); }
  // web interface over HTTPS (the password does not go over the network readably); only SwOS does HTTP exclusively – the link says so there
  const swos = /SwOS/i.test(`${d.descr || ""} ${d.model || ""}`);
  const a = el("a", swos ? __("Otevřít zařízení (jen HTTP) ↗") : __("Otevřít zařízení ↗"), "xl-open"); a.href = (swos ? "http://" : "https://") + d.address.replace(/:\d+$/, "") + "/"; a.target = "_blank"; a.rel = "noopener noreferrer";
  if (swos) a.title = __("SwOS nemá HTTPS – heslo půjde po síti nešifrovaně");
  body.append(go, a, el("p", __("Controller zařízení jen čte. Nastavení se dělá v jeho vlastním rozhraní."), "ext-hint"));
}

// System → SNMP templates (superadmin only): vendor, model, version; what is read (ports, values with a unit and limits)
async function loadSnmpTpl() {
  const list = await extTemplates(), tb = $("snmpt-list");
  $("snmpt-card").hidden = !(me && me.superadmin); tb.textContent = "";
  for (const t of list) {
    const tr = el("tr"), act = el("td", null, "wl-acts");
    act.appendChild(actBtn(__("Upravit"), () => snmpTplForm(t), "small secondary"));
    tr.append(el("td", t.vendor), el("td", t.model), el("td", "v" + t.version), el("td", [t.ports ? __("porty") : null, t.items.length ? extVals(t.items.length) : null].filter(Boolean).join(" + ")),
              el("td", t.match_oid || "–", t.match_oid ? "mono" : "muted"), el("td", t.used ? __`${t.used} zařízení` : "–", t.used ? "" : "muted"), act);
    tb.appendChild(tr);
  }
}
function snmpTplForm(t) {
  ext.form = null;
  ext.tplEdit = { id: t ? t.id : null, version: t ? t.version : 0, used: t ? t.used : 0, vendor: t ? t.vendor : "", model: t ? t.model : "", match_oid: t ? t.match_oid || "" : "", ports: t ? t.ports : true,
                  items: t ? t.items.map((i) => ({ ...i, scale: i.scale == null ? "" : String(i.scale), min: i.min == null ? "" : String(i.min), max: i.max == null ? "" : String(i.max) })) : [], busy: false };
  $("ext-side").hidden = false; snmpTplRender();
}
function snmpTplRender() {
  const f = ext.tplEdit, body = $("ext-side-body"); if (!f) return;
  $("ext-side-title").textContent = f.id ? __`Šablona ${f.vendor} · ${f.model}` : __("Nová šablona SNMP");
  body.textContent = "";
  const input = (obj, key, label, ph, cls) => { const l = el("label", label, cls || ""), i = el("input"); i.type = "text"; i.value = obj[key] == null ? "" : obj[key]; if (ph) i.placeholder = ph; i.autocomplete = "off"; i.addEventListener("input", () => { obj[key] = i.value; }); l.appendChild(i); return l; };
  const two = el("div", null, "ext-two"); two.append(input(f, "vendor", __("Výrobce"), "MikroTik"), input(f, "model", __("Model"), "CSS326 (SwOS)"));
  body.append(two, input(f, "match_oid", __("Rozpoznat podle sysObjectID (nepovinné)"), "1.3.6.1.4.1.14988"));
  const pl = el("label", null, "row"), pc = el("input"); pc.type = "checkbox"; pc.checked = f.ports; pc.addEventListener("change", () => { f.ports = pc.checked; });
  pl.append(pc, el("span", __("Číst porty (stav, rychlost, provoz, chyby)"))); body.appendChild(pl);
  body.appendChild(el("h4", __`Hodnoty · ${f.items.length}`));
  f.items.forEach((it, n) => {
    const box = el("div", null, "ext-item"), r1 = el("div", null, "ext-two"), r3 = el("div", null, "ext-two"), rm = el("button", "×", "icon-btn"); rm.type = "button"; rm.title = __("Odebrat hodnotu");
    rm.addEventListener("click", () => { f.items.splice(n, 1); snmpTplRender(); });
    r1.append(input(it, "label", __("Popis"), __("Teplota")), input(it, "unit", __("Jednotka"), "°C", "narrow"));
    r3.append(input(it, "scale", __("Násobitel"), "1", "narrow"), input(it, "min", __("Dolní mez"), "", "narrow"), input(it, "max", __("Horní mez"), "", "narrow"), rm);
    box.append(r1, input(it, "oid", "OID", "1.3.6.1.4.1…"), r3); body.appendChild(box);
  });
  const add = el("button", "+ " + __("Přidat hodnotu"), "ux-link"); add.type = "button"; add.disabled = f.items.length >= 40;
  add.addEventListener("click", () => { f.items.push({ label: "", oid: "", unit: "", scale: "1", min: "", max: "" }); snmpTplRender(); });
  body.append(add, el("p", __("Násobitel převádí hodnotu ze zařízení na jednotku (např. 0,1 pro desetiny stupně). Když je hodnota mimo meze, přijde upozornění. Prázdná mez se nehlídá."), "ext-hint"));
  if (f.id) body.appendChild(el("p", __`Verze ${f.version}. Změna obsahu uloží verzi ${f.version + 1}; zařízení se šablonou (${f.used}) podle ní začnou číst při dalším dotazu.`, "ext-hint"));
  const go = el("div", null, "ext-go"), b = el("button", __("Uložit šablonu")); b.type = "button"; b.disabled = f.busy;
  b.addEventListener("click", async () => {
    f.busy = true; b.disabled = true;
    const data = { vendor: f.vendor, model: f.model, match_oid: f.match_oid, ports: f.ports, items: f.items };
    try { await api(f.id ? "PUT" : "POST", "/snmp-templates" + (f.id ? "/" + f.id : ""), data); } catch (e) { f.busy = false; b.disabled = false; return msg(e.message, true); }
    extClose(); msg(__("Šablona uložena.")); loadSnmpTpl();
  });
  const cancel = el("button", __("Zrušit"), "secondary"); cancel.type = "button"; cancel.addEventListener("click", extClose);
  go.append(b, cancel); body.appendChild(go);
  if (f.id && !f.used) {
    const rm = el("button", __("Smazat šablonu"), "ux-link"); rm.type = "button";
    rm.addEventListener("click", async () => {
      if (!(await ask(__`Smazat šablonu ${f.vendor} · ${f.model}?`, __("Smazat")))) return;
      try { await api("DELETE", "/snmp-templates/" + f.id); } catch (e) { return msg(e.message, true); }
      extClose(); msg(__("Šablona smazána.")); loadSnmpTpl();
    });
    body.appendChild(rm);
  }
}
$("snmpt-new").addEventListener("click", () => snmpTplForm(null));

// Links → list of foreign device links (below the links between MikroTiks) and the link card
function renderExtLinks(main) {
  const links = (ext.view && ext.view.links) || []; if (!links.length) return;
  main.appendChild(el("h3", __("Spoje cizích zařízení (Ubiquiti airOS)"), "wl-h"));
  const t = el("table", null, "wl-t ext-t"), th = el("tr");
  for (const h of [__("Spoj"), __("Stav"), __("Signál AP / stanice"), __("Kapacita ↓ / ↑"), __("Vzdálenost"), __("Kanál")]) th.appendChild(el("th", h));
  const head = el("thead"); head.appendChild(th); t.appendChild(head);
  const tb = el("tbody");
  for (const l of links) {
    const tr = el("tr", null, "clickable"), nm = el("td"), st = el("td"), bad = l.findings.filter((f) => f.severity !== "info");
    nm.append(el("strong", l.essid || "?"), el("small", ` ${l.ap.name || "?"} ↔ ${l.sta.name || "?"}`, "muted"));
    st.appendChild(el("span", bad.length ? (bad.length === 1 ? __("1 upozornění") : __`${bad.length} upozornění`) : __("V pořádku"), "wl-badge s-" + (bad.length ? "degraded" : "ok")));
    tr.title = l.findings.map((f) => f.message).join("\n");
    tr.append(nm, st, el("td", `${extDbm(l.ap.signal)} / ${extDbm(l.sta.signal)}`), el("td", __`${extMb(l.cap_dl)} / ${extMb(l.cap_ul)} Mb/s`),
              el("td", l.distance == null ? "–" : l.distance + " m"), el("td", l.freq ? `${l.freq} MHz · ${l.chanbw || "?"} MHz` : "–"));
    tr.addEventListener("click", () => { ext.sel = l.key; ext.data = null; loadExtLink(); });
    tb.appendChild(tr);
  }
  t.appendChild(tb); main.appendChild(t);
}
async function loadExtLink() {
  const key = ext.sel; if (!key) return renderLinks();
  let d;
  try { d = await api("GET", `${extBase()}/links/${key}?hours=${ext.hours}`); } catch (e) { ext.sel = null; ext.data = null; renderLinks(); return msg(e.message, true); }
  if (ext.sel !== key) return;
  ext.data = d; renderLinks();
}
function extEndCard(e) {
  const c = el("section", null, "xl-end"), h = el("div", null, "xl-end-h"), cls = extGapCls(e.gap);
  h.append(el("strong", e.name || e.mac || "?"), extPill(EXT_ROLE[e.mode] || e.mode, "acc"), el("small", e.ip || ""));
  const sg = el("div", null, "xl-sig " + cls); sg.append(el("b", extDbm(e.signal)), el("span", e.gap == null ? "" : e.gap < EXT_GAP ? __("v normě") : __`o ${e.gap} dB horší, než má být`));
  c.append(h, sg);
  if (e.signal != null && e.expect != null) {
    const pct = (v) => Math.max(0, Math.min(100, (v + 90) / 45 * 100));      // stupnice −90 … −45 dBm
    const bar = el("div", null, "xl-bar " + cls), fill = el("i", "", "fill"), mark = el("u"), lab = el("small", __`očekávaný ${extDbm(e.expect)}`);
    fill.style.width = pct(e.signal) + "%"; mark.style.left = pct(e.expect) + "%"; lab.style.left = pct(e.expect) + "%";
    bar.append(el("i"), fill, mark, lab); c.appendChild(bar);
  }
  const kv = (k, v, warn) => { if (v == null || v === "") return; const r = el("div", null, "wl-kv"); r.append(el("span", k), el("span", v, warn ? "wl-warn" : "")); c.appendChild(r); };
  kv(__("Výkon · zisk antény"), e.txpower == null ? null : `${e.txpower} dBm` + (e.antenna_gain != null ? ` · ${e.antenna_gain} dBi` : ""));
  kv(__("Firmware"), e.fw ? "airOS " + e.fw : null);
  kv(__("Běží"), e.uptime == null ? null : fmtUptime(e.uptime));
  if (e.mem_total) { const mb = Math.round(e.mem_free / 1048576), low = e.mem_free / e.mem_total < 0.15; kv(__("Paměť"), __`volných ${mb} MB z ${Math.round(e.mem_total / 1048576)} MB`, low); }
  if (e.eth) kv(__("Kabel k switchi"), e.eth.plugged ? [e.eth.speed ? (e.eth.speed >= 1000 ? e.eth.speed / 1000 + " Gb/s" : e.eth.speed + " Mb/s") : null, e.eth.cable_len ? __`asi ${e.eth.cable_len} m` : null,
    e.eth.rx_errors ? __`${e.eth.rx_errors} chyb příjmu` : null].filter(Boolean).join(" · ") : __("nepřipojen"), !e.eth.plugged);
  kv(__("Připojeno k"), e.where ? extWhere(e.where) : __("neznámé (MAC na žádném portu)"));
  return c;
}
function extChart(box, d) {
  const pts = d.points || [], W = Math.max(480, box.clientWidth || 720), H = 170, L = 38, R = 12, T = 12, B = 22;
  const vals = pts.flatMap((p) => [p.signal_ap, p.signal_sta]).concat([d.ap.expect, d.sta.expect]).filter((v) => v != null);
  if (!pts.length || !vals.length) { box.appendChild(el("p", __("Za zvolené období zatím není žádné měření – první přijde do pěti minut."), "muted wl-empty")); return; }
  const hi = Math.ceil((Math.max(...vals) + 3) / 5) * 5, lo = Math.floor((Math.min(...vals) - 3) / 5) * 5;
  const t0 = new Date(pts[0].t).getTime(), t1 = Math.max(new Date(pts[pts.length - 1].t).getTime(), t0 + 1);
  const x = (t) => L + (W - L - R) * (new Date(t).getTime() - t0) / (t1 - t0), y = (v) => T + (H - T - B) * (hi - v) / (hi - lo);
  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": __("Průběh signálu obou konců spoje") });
  for (let v = hi; v >= lo; v -= Math.max(5, Math.round((hi - lo) / 20) * 5)) { svg.append(svgEl("line", { x1: L, x2: W - R, y1: y(v), y2: y(v), class: "grid" }), svgEl("text", { x: L - 6, y: y(v) + 3, "text-anchor": "end" }, String(v).replace("-", "−"))); }
  const step = Math.max(8, (W - L - R) / Math.max(1, pts.length - 1));
  for (const p of pts) if (!p.up) svg.appendChild(svgEl("rect", { x: x(p.t) - step / 2, y: T, width: step, height: H - T - B, class: "down" }));
  for (const [k, cls, exp] of [["signal_ap", "", d.ap.expect], ["signal_sta", " sta", d.sta.expect]]) {
    if (exp != null) svg.appendChild(svgEl("line", { x1: L, x2: W - R, y1: y(exp), y2: y(exp), class: "exp" + cls }));
    let run = [];
    const flush = () => { if (run.length) svg.appendChild(svgEl("polyline", { points: run.join(" "), class: "ln" + cls })); run = []; };
    for (const p of pts) { if (p[k] == null) flush(); else run.push(`${x(p.t).toFixed(1)},${y(p[k]).toFixed(1)}`); }
    flush();
  }
  const fmt = (t) => new Date(t).toLocaleString(LOCALE, d.hours > 24 ? { day: "numeric", month: "numeric" } : { hour: "2-digit", minute: "2-digit" });
  svg.append(svgEl("text", { x: L, y: H - 6 }, fmt(pts[0].t)), svgEl("text", { x: W - R, y: H - 6, "text-anchor": "end" }, fmt(pts[pts.length - 1].t)));
  box.appendChild(svg);
}
function renderExtLink() {
  const side = $("wl-side"), main = $("wl-main"), d = ext.data; side.textContent = ""; main.textContent = "";
  const back = el("button", "‹ " + __("Všechny spoje"), "ux-link"); back.type = "button";
  back.addEventListener("click", () => { ext.sel = null; ext.data = null; renderLinks(); });
  const map = el("div", null, "xl-map"); map.appendChild(el("h4", __("Kde spoj v síti leží")));
  const node = (name, w) => { const n = el("div", null, "xl-node"); n.append(el("strong", name || "?"), el("small", w ? extWhere(w) : __("místo neznámé"))); return n; };
  d.others.forEach((o, i) => {
    if (i) map.appendChild(el("div", null, "xl-gap"));
    const hop = el("button", null, "xl-hop" + (o.bad ? " bad" : "") + (o.key === d.key ? " sel" : "")); hop.type = "button";
    hop.appendChild(el("span", [o.essid, o.distance != null ? o.distance + " m" : null, o.signal != null ? extDbm(o.signal) : null, o.cap != null ? extMb(o.cap) + " Mb/s" : null].filter(Boolean).join(" · ")));
    hop.addEventListener("click", () => { ext.sel = o.key; loadExtLink(); });
    map.append(node(o.ap, o.ap_where), hop, node(o.sta, o.sta_where));
  });
  side.append(back, map, el("p", __("Přerušovaná čára je bezdrátový spoj cizích zařízení. Místo na switchi se bere z MAC adresy rádia na portu MikroTiku."), "muted wl-note"));

  const wrap = el("div", null, "xl"), mid = el("div", null, "xl-mid"), right = el("div", null, "xl-right");
  const bad = d.findings.filter((f) => f.severity !== "info"), head = el("div", null, "xl-head"), seg = el("div", null, "seg");
  head.append(el("strong", __`Spoj ${d.essid || "?"}`), extPill(__("airOS · jen čtení")));
  if (bad.length) head.appendChild(extPill(bad.length === 1 ? __("1 upozornění") : __`${bad.length} upozornění`, "warn"));
  for (const [h, t] of [[1, "1 h"], [24, "24 h"], [168, __("7 dní")]]) {
    const b = el("button", t, ext.hours === h ? "active" : ""); b.type = "button"; b.setAttribute("aria-pressed", String(ext.hours === h));
    b.addEventListener("click", () => { ext.hours = h; loadExtLink(); }); seg.appendChild(b);
  }
  head.appendChild(seg);
  const facts = el("div", null, "xl-facts");
  for (const [k, v] of [[__("Vzdálenost"), d.distance != null ? d.distance + " m" : null], [__("Kanál"), d.freq ? `${d.freq} MHz · ${d.chanbw || "?"} MHz` : null],
    [__("Kapacita ↓ / ↑"), d.cap_dl != null ? __`${extMb(d.cap_dl)} / ${extMb(d.cap_ul)} z ${extMb(d.cap_dl_expect)} / ${extMb(d.cap_ul_expect)} Mb/s` : null],
    [__("Kvalita ↓ / ↑"), d.score_dl != null ? `${d.score_dl} % / ${d.score_ul} %` : null], [__("Vytížení"), d.use != null ? d.use + " %" : null], [__("Spojeno"), d.uptime != null ? fmtUptime(d.uptime) : null]]) {
    if (v == null) continue;
    const s = el("span"); s.append(el("span", k + " "), el("strong", v)); facts.appendChild(s);
  }
  const ends = el("div", null, "xl-ends"); ends.append(extEndCard(d.ap), extEndCard(d.sta));
  const card = el("section", null, "xl-card"), ch = el("h4", d.hours === 1 ? __("Signál za hodinu") : d.hours === 24 ? __("Signál za 24 hodin") : __("Signál za 7 dní")), chart = el("div", null, "xl-chart");
  for (const [cls, t] of [["", d.ap.name], [" sta", d.sta.name], [" exp", __("očekávaný")]]) { const s = el("span", null, "xl-leg"); s.append(el("i", "", cls.trim()), document.createTextNode(t || "?")); ch.appendChild(s); }
  card.append(ch, chart);
  mid.append(head, el("div", `${d.ap.name || "?"} ↔ ${d.sta.name || "?"} · ` + __`naposledy ${fmtTime(d.seen_at)}`, "xl-sub"), facts, ends, card);

  right.appendChild(el("h4", __("Co s tím")));
  const fl = el("div", null, "ext-find");
  for (const f of d.findings) fl.appendChild(extFinding(f, false));
  if (!d.findings.length) fl.appendChild(el("p", __("Spoj je v pořádku: signál odpovídá vzdálenosti a výkonu."), "muted"));
  right.appendChild(fl);
  for (const [k, v] of [[__("Hlídá se signál"), __`pod očekávaný o ${EXT_GAP} dB`], [__("Hlídá se pád spoje"), __("po 2 minutách")], [__("Hlídá se souběh kanálů"), __("v lokalitě")]]) { const r = el("div", null, "wl-kv"); r.append(el("span", k), el("span", v)); right.appendChild(r); }
  const al = el("button", __("Upozornění a ztlumení"), "ux-link"); al.type = "button"; al.addEventListener("click", () => openSub("activity", "alerts")); right.appendChild(al);
  for (const e of [d.ap, d.sta]) {
    if (!e.ip) continue;
    const a = el("a", __`Otevřít airOS ${e.name || e.ip} ↗`, "xl-open"); a.href = "https://" + (e.ip.includes(":") ? `[${e.ip}]` : e.ip) + "/"; a.target = "_blank"; a.rel = "noopener noreferrer"; right.appendChild(a);
  }
  right.appendChild(el("p", __("Změny kanálu, výkonu a firmwaru se dělají přímo v airOS. Controller je neprovádí."), "ext-hint"));
  wrap.append(mid, right); main.appendChild(wrap);
  extChart(chart, d);
}

// Devices → Unmanaged: ports behind which something branches (new ones raise an alert until the admin approves them),
// and manually watched segments – ping over an unmanaged device between two managed ones
async function loadUnm() {
  if (!tenantId || !siteId()) return;
  try {
    wl.unm = (await api("GET", `/tenants/${tenantId}/sites/${siteId()}/unmanaged`)).ports || [];
    wl.links = (await api("GET", `/tenants/${tenantId}/sites/${siteId()}/links`)).links || [];
  } catch (e) { return msg(e.message, true); }
  renderUnm();
}
async function wlWatch(aDevice, aIface, bDevice) {
  try { wl.links = (await api("POST", `/tenants/${tenantId}/sites/${siteId()}/links`, { a_device: aDevice, a_iface: aIface, b_device: bDevice })).links || []; }
  catch (e) { return msg(e.message, true); }
  msg(__("Úsek se hlídá – první měření přijde do 5 minut."));
  if (!$("unm-wrap").hidden) renderUnm();
  loadWlMap().then(() => { if (infraData && prefs.view === "map") renderInfra(); });
}
// the "whom to ping over this port" menu: site devices except the one the port belongs to
function wlWatchMenu(ev, aDevice, aIface, only) {
  const devs = devicesCache.filter((d) => d.id !== aDevice && d.site_id === siteId() && d.state !== "pending" && (!only || only.includes(d.id)));
  ctxMenu(ev, __`Hlídat pingem úsek z portu ${aIface} k…`, devs.length ? devs.map((d) => ({ label: d.identity || d.serial, act: () => wlWatch(aDevice, aIface, d.id) }))
    : [{ label: __("V lokalitě není jiné spravované zařízení"), disabled: true }]);
}
function renderUnm() {
  const side = $("unm-side"), main = $("unm-main"); side.textContent = ""; main.textContent = "";
  const rows = wl.unm || [], segs = (wl.links || []).filter(wlForeign);
  side.appendChild(el("p", __("Porty, za kterými je zařízení, které větví síť a controller ho nespravuje (hloupý switch, cizí AP nebo spoj). Co tu bylo při prvním průchodu lokality, je výchozí stav. Co přibude později, ohlásí upozornění – dokud to neschválíš nebo to nezmizí."), "muted wl-note"));
  for (const [k, v] of [[__("Nespravovaných portů"), rows.length], [__("Z toho nových"), rows.filter((u) => u.state === "new").length], [__("Hlídaných úseků"), segs.length]]) { const r = el("div", null, "pm-kv"); r.append(el("span", k), el("span", String(v))); side.appendChild(r); }
  main.appendChild(el("h3", __("Nespravované switche"), "wl-h first"));
  if (!rows.length) main.appendChild(el("p", __("Žádný takový port v lokalitě není."), "muted"));
  else {
    const t = el("table", null, "wl-t"), th = el("tr");
    for (const h of [__("Zařízení a port"), __("Za portem"), __("Stav"), __("Poprvé viděn"), __("Poznámka"), ""]) th.appendChild(el("th", h));
    const head = el("thead"); head.appendChild(th); t.appendChild(head);
    const tb = el("tbody");
    for (const u of rows) {
      const tr = el("tr"), nm = el("td"), who = el("button", u.device, "ux-link"); who.type = "button";
      who.addEventListener("click", () => openDetail(u.device_id));
      nm.append(who, el("small", " " + u.port, "muted"));
      const st = el("td"); st.appendChild(el("span", UNM_STATE[u.state] || u.state, "wl-badge s-" + (u.state === "new" ? "degraded" : u.state === "approved" ? "ok" : "unknown")));
      if (!u.present) st.appendChild(el("small", " " + __("teď není vidět"), "muted"));
      const what = (u.clients === 1 ? __("1 klient") : __`${u.clients} klientů`) + (u.shared ? " + " + __("spravované zařízení") : "");
      const act = el("td", null, "wl-acts"), b = el("button", u.approved ? __("Zrušit schválení") : __("Schválit"), "small"); b.type = "button";
      b.addEventListener("click", async () => {
        let note = u.note;
        if (!u.approved) { note = await askText(__("Schválit nespravované zařízení na tomto portu? Poznámka, co to je a kde (nepovinná):"), u.note || "", __("Schválit"), 200); if (note === null) return; }
        try { wl.unm = (await api("PUT", `/tenants/${tenantId}/sites/${siteId()}/unmanaged/${u.id}`, { approved: !u.approved, note })).ports || []; } catch (e) { return msg(e.message, true); }
        renderUnm();
      });
      act.appendChild(b);
      if (u.shared) {
        const w = el("button", __("Hlídat pingem"), "small"); w.type = "button"; w.title = __("Vybereš spravované zařízení za tímto portem; controller pak přes úsek měří ztrátovost a odezvu.");
        w.addEventListener("click", (ev) => wlWatchMenu(ev, u.device_id, u.port));
        act.appendChild(w);
      }
      tr.append(nm, el("td", what), st, el("td", fmtTime(u.first_seen), "muted"), el("td", u.note || "", "muted"), act);
      tb.appendChild(tr);
    }
    t.appendChild(tb); main.appendChild(t);
  }
  main.appendChild(el("h3", __("Hlídané úseky"), "wl-h"));
  main.appendChild(el("p", __("Úsek mezi dvěma spravovanými zařízeními přes něco, co controller nespravuje (cizí bezdrátový spoj, switch). Signál cizího rádia neznáme – každých 5 minut se měří ztrátovost a odezva pingu. Úsek přidáš tlačítkem „Hlídat pingem“ u portu výše nebo klikem na nespravovaný switch v mapě."), "muted wl-note"));
  if (!segs.length) { main.appendChild(el("p", __("Zatím se nehlídá žádný úsek."), "muted")); return; }
  const t = el("table", null, "wl-t"), th = el("tr");
  for (const h of [__("Úsek"), __("Stav"), __("Ztrátovost"), __("Odezva"), __("Měřeno"), ""]) th.appendChild(el("th", h));
  const head = el("thead"); head.appendChild(th); t.appendChild(head);
  const tb = el("tbody");
  for (const l of segs) {
    const n = l.now || {}, tr = el("tr", null, "clickable"), nm = el("td");
    nm.append(el("strong", l.name), el("small", ` ${l.a.iface} · ` + __`ping na ${l.ping_ip || "?"}`, "muted"));
    const st = el("td"); st.appendChild(wlBadge(l.state, l.score));
    const act = el("td", null, "wl-acts"), rm = el("button", __("Přestat hlídat"), "small"); rm.type = "button";
    rm.addEventListener("click", async (ev) => {
      if (ev.stopPropagation) ev.stopPropagation();
      if (!await ask(__`Přestat hlídat úsek ${l.name}? Smaže se i historie měření.`, __("Přestat hlídat"))) return;
      try { await api("DELETE", `/tenants/${tenantId}/links/${l.id}`); } catch (e) { return msg(e.message, true); }
      loadUnm();
    });
    act.appendChild(rm);
    tr.append(nm, st, el("td", wlN(n.loss, "%", 1), n.loss >= 2 ? "wl-bad" : ""), el("td", wlN(n.rtt_avg, "ms", 1)), el("td", fmtTime(l.sampled_at), "muted"), act);
    tr.addEventListener("click", () => openLink(l.id));
    tb.appendChild(tr);
  }
  t.appendChild(tb); main.appendChild(t);
}

// throughput measurement over the link (an existing test between two devices): the last result + a button
function wlBw(side, d) {
  const box = el("div", null, "wl-bw"); side.appendChild(box);
  const key = d.id, st = (wl.bw = wl.bw && wl.bw.key === key ? wl.bw : { key, last: undefined, running: false });
  const draw = () => {
    box.textContent = "";
    const t = st.last, r = t && t.result;
    const row = el("div", null, "wl-kv"), val = el("span", st.running ? __("měřím…") : r ? `↓ ${fmtBps(r.rx_avg || 0)}  ↑ ${fmtBps(r.tx_avg || 0)}` : t && t.status === "failed" ? __("selhalo") : "–");
    if (t && !st.running) val.appendChild(el("small", t.status === "failed" ? (t.error || "") : fmtTime(t.finished_at || t.started_at), "muted"));
    row.append(el("span", __("Propustnost")), val); box.appendChild(row);
    const b = el("button", __("Změřit propustnost"), "secondary small"); b.type = "button"; b.disabled = st.running || !d.ping_ip || d.state === "down";
    b.title = d.ping_ip ? __("Test rychlosti přes spoj, asi 10 s. Po dobu testu spoj plně zatíží.") : __("Chybí adresa protistrany ve společné síti.");
    b.addEventListener("click", async () => {
      let out;
      try { out = await api("POST", `/tenants/${tenantId}/devices/${d.a.device_id}/bwtest`, { to: d.b.device_id, address: d.ping_ip, duration: 10, direction: "both", protocol: "tcp" }); }
      catch (e) { return msg(e.message, true); }
      st.running = true; draw();
      for (let i = 0; i < 25 && st.running; i++) {
        await new Promise((res) => setTimeout(res, 2000));
        let v; try { v = await api("GET", `/tenants/${tenantId}/devices/${d.a.device_id}/bwtest`); } catch (_e) { continue; }
        const mine = (v.tests || []).find((x) => x.id === out.id);
        if (mine && mine.status !== "running") { st.last = mine; st.running = false; }
      }
      st.running = false;
      if (wl.bw === st && wl.sel === key) draw();
    });
    box.appendChild(b);
  };
  draw();
  if (st.last === undefined) {
    st.last = null;
    api("GET", `/tenants/${tenantId}/devices/${d.a.device_id}/bwtest`).then((v) => {
      st.last = (v.tests || []).find((x) => x.status !== "running" && [x.from_device, x.to_device].includes(d.b.device_id)) || null;
      if (wl.bw === st && wl.sel === key) draw();
    }).catch(() => {});
  }
}

// link chart: bands with a shared timeline; deviations shaded across all bands.
// Drawn in pixels of the real width (the font does not grow with the window), the curves are smoothed.
function wlSmooth(run) {
  // Catmull-Rom → Bézier with mild tension; a line segment for 2 points
  if (run.length < 3) return run.map(([x, y], i) => (i ? "L" : "M") + x.toFixed(1) + " " + y.toFixed(1)).join("");
  let d = `M${run[0][0].toFixed(1)} ${run[0][1].toFixed(1)}`;
  for (let i = 0; i < run.length - 1; i++) {
    const p0 = run[Math.max(0, i - 1)], p1 = run[i], p2 = run[i + 1], p3 = run[Math.min(run.length - 1, i + 2)], k = 0.18;
    d += `C${(p1[0] + (p2[0] - p0[0]) * k).toFixed(1)} ${(p1[1] + (p2[1] - p0[1]) * k).toFixed(1)} ${(p2[0] - (p3[0] - p1[0]) * k).toFixed(1)} ${(p2[1] - (p3[1] - p1[1]) * k).toFixed(1)} ${p2[0].toFixed(1)} ${p2[1].toFixed(1)}`;
  }
  return d;
}
function wlChart(box, d, o) {
  if (typeof document.createElementNS !== "function") return;
  const pts = d.points, u = d.usual || {}, now = d.now || {};
  const W = Math.max(640, Math.round(box.clientWidth || 1000)), X0 = 148, X1 = W - 92;
  const t1 = Date.now(), t0 = t1 - d.hours * 3600e3, gapMs = d.bucket * 2500;
  const X = (t) => X0 + (X1 - X0) * Math.min(1, Math.max(0, (new Date(t).getTime() - t0) / (t1 - t0)));
  const any = (k) => pts.some((p) => p[k] != null);
  const nice = (v) => { const m = Math.pow(10, Math.floor(Math.log10(v || 1))), f = v / m; return (f <= 1 ? 1 : f <= 1.5 ? 1.5 : f <= 2 ? 2 : f <= 3 ? 3 : f <= 5 ? 5 : f <= 7.5 ? 7.5 : 10) * m; };
  const bands = [];
  const tr = wl.traffic || [];
  if (tr.length > 1) bands.push({ title: __("Provoz"), h: 76, now: `↓ ${fmtBps((tr[tr.length - 1] || {}).rx || 0)}   ↑ ${fmtBps((tr[tr.length - 1] || {}).tx || 0)}`,
    lo: 0, hi: nice(Math.max(1e6, ...tr.map((x) => Math.max(x.rx || 0, x.tx || 0)))), fmt: (v) => fmtBps(v),
    series: [{ pts: tr, k: "rx", cls: "rx", area: true }, { pts: tr, k: "tx", cls: "tx", area: true }] });
  const sig = pts.flatMap((p) => [p.signal_a, p.signal_b]).filter((v) => v != null);
  if (sig.length) bands.push({ title: __("Signál"), h: 60, now: wlPair(now.signal_a, now.signal_b, "dBm"), sub: u.signal_a != null ? __`obvykle ${wlPair(u.signal_a, u.signal_b)}` : "",
    lo: Math.min(-80, Math.floor(Math.min(...sig) / 10) * 10), hi: Math.max(-50, Math.ceil(Math.max(...sig) / 10) * 10), fmt: (v) => wlN(v, "dBm"),
    usual: o.usual ? [u.signal_a, u.signal_b] : [], series: [{ pts, k: "signal_a", cls: "a" }, { pts, k: "signal_b", cls: "b" }] });
  const rates = pts.flatMap((p) => [p.rate_ab, p.rate_ba]).filter((v) => v != null);
  if (rates.length) bands.push({ title: __("Rychlost spoje"), h: 44, now: wlMb(now.rate_ab), sub: u.rate_ab != null ? __`obvykle ${wlMb(u.rate_ab)}` : "",
    lo: 0, hi: nice(Math.max(...rates)), fmt: (v) => wlMb(v), usual: o.usual ? [u.rate_ab] : [], series: [{ pts, k: "rate_ab", cls: "a", step: true }, { pts, k: "rate_ba", cls: "b", step: true }] });
  if (any("loss") || any("rtt_avg")) {
    const lmax = nice(Math.max(5, ...pts.map((p) => p.loss || 0))), rmax = nice(Math.max(10, ...pts.map((p) => p.rtt_avg || 0)));
    bands.push({ title: __("Ztrátovost a odezva"), h: 56, now: `${wlN(now.loss, "%", 1)} · ${wlN(now.rtt_avg, "ms", 1)}`, lo: 0, hi: lmax,
      fmt: (v) => `${wlN(v, "%")} · ${wlN(v / lmax * rmax, "ms")}`, series: [{ pts, k: "loss", cls: "loss", area: true }, { pts, k: "rtt_avg", cls: "rtt", lo: 0, hi: rmax }] });
  }
  if (any("ccq_a") || any("ccq_b")) bands.push({ title: d.kind === "w60g" ? __("Kvalita přenosu") : "CCQ", h: 40, now: wlPair(now.ccq_a, now.ccq_b, "%"), lo: 0, hi: 100, fmt: (v) => wlN(v, "%"),
    series: [{ pts, k: "ccq_a", cls: "a" }, { pts, k: "ccq_b", cls: "b" }] });
  if (any("noise")) { const ns = pts.map((p) => p.noise).filter((v) => v != null);
    bands.push({ title: __("Šum na kanálu"), h: 40, now: wlN(now.noise, "dBm"), sub: u.noise != null ? __`obvykle ${wlN(u.noise, "dBm")}` : "", lo: Math.floor((Math.min(...ns) - 3) / 5) * 5, hi: Math.ceil((Math.max(...ns) + 3) / 5) * 5,
      fmt: (v) => wlN(v, "dBm"), usual: o.usual ? [u.noise] : [], series: [{ pts, k: "noise", cls: "loss" }] }); }
  let y = 14; for (const b of bands) { b.y = y; y += b.h + 18; }
  const H = y + 8, bottom = y - 18;
  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, class: "wl-svg", role: "img", "aria-label": __`Průběh spoje ${d.name}` });
  // vertical time guide lines (subtle), labels at the bottom
  const step = d.hours <= 1 ? 600e3 : d.hours <= 24 ? 3 * 3600e3 : d.hours <= 168 ? 86400e3 : 5 * 86400e3;
  for (let t = Math.ceil(t0 / step) * step; t <= t1; t += step) {
    const dt = new Date(t), x = X(t).toFixed(1), lab = d.hours <= 24 ? dt.toLocaleTimeString(LOCALE, { hour: "2-digit", minute: "2-digit" }) : dt.toLocaleDateString(LOCALE, { day: "numeric", month: "numeric" });
    svg.appendChild(svgEl("line", { x1: x, x2: x, y1: 14, y2: bottom, class: "wl-grid" }));
    svg.appendChild(svgEl("text", { x, y: H - 2, class: "wl-ax mid" }, lab));
  }
  if (o.marks) for (const e of d.episodes || []) {
    const bad = e.codes.includes("down") || (e.worst.loss || 0) >= 10, xa = X(e.from) - 1, xb = X(new Date(e.to).getTime() + d.bucket * 1000) + 1;
    svg.appendChild(svgEl("rect", { x: xa.toFixed(1), y: 14, width: Math.max(3, xb - xa).toFixed(1), height: bottom - 14, rx: 2, class: "wl-ep-bg " + (bad ? "bad" : "warn") }));
    svg.appendChild(svgEl("rect", { x: xa.toFixed(1), y: 10, width: Math.max(3, xb - xa).toFixed(1), height: 3, rx: 1.5, class: "wl-ep-mark " + (bad ? "bad" : "warn") }));
  }
  for (const b of bands) {
    const mid = b.y + b.h / 2;
    svg.appendChild(svgEl("line", { x1: X0, x2: X1, y1: b.y + b.h + 0.5, y2: b.y + b.h + 0.5, class: "wl-base" }));
    svg.appendChild(svgEl("line", { x1: X0, x2: X1, y1: mid, y2: mid, class: "wl-grid" }));
    svg.appendChild(svgEl("text", { x: 0, y: b.y + 11, class: "wl-bt" }, b.title));
    svg.appendChild(svgEl("text", { x: 0, y: b.y + 27, class: "wl-bn" }, b.now));
    if (b.sub && b.h >= 44) svg.appendChild(svgEl("text", { x: 0, y: b.y + 41, class: "wl-ax" }, b.sub));
    svg.appendChild(svgEl("text", { x: X1 + 8, y: b.y + 8, class: "wl-ax" }, b.fmt(b.hi)));
    svg.appendChild(svgEl("text", { x: X1 + 8, y: b.y + b.h, class: "wl-ax" }, b.fmt(b.lo)));
    const Y = (v, lo = b.lo, hi = b.hi) => b.y + b.h - Math.min(1, Math.max(0, (v - lo) / ((hi - lo) || 1))) * (b.h - 2);
    for (const v of b.usual || []) if (v != null) svg.appendChild(svgEl("line", { x1: X0, x2: X1, y1: Y(v).toFixed(1), y2: Y(v).toFixed(1), class: "wl-usual" }));
    for (const s of b.series) {
      s.Y = (v) => Y(v, s.lo, s.hi);
      // continuous segments: a gap in the measurements or an outage breaks the line
      let run = [], last = 0;
      const flush = () => {
        if (run.length > 1) {
          const line = s.step ? run.map(([x, yy], i) => (i ? `H${x.toFixed(1)}V${yy.toFixed(1)}` : `M${x.toFixed(1)} ${yy.toFixed(1)}`)).join("") : wlSmooth(run);
          if (s.area) svg.appendChild(svgEl("path", { d: `${line}L${run[run.length - 1][0].toFixed(1)} ${b.y + b.h}L${run[0][0].toFixed(1)} ${b.y + b.h}Z`, class: "wl-a " + s.cls }));
          svg.appendChild(svgEl("path", { d: line, class: "wl-s " + s.cls }));
        } else if (run.length === 1) svg.appendChild(svgEl("circle", { cx: run[0][0].toFixed(1), cy: run[0][1].toFixed(1), r: 1.5, class: "wl-p " + s.cls }));
        run = [];
      };
      for (const p of s.pts) {
        const t = new Date(p.t).getTime(), v = p[s.k];
        if (t < t0) continue;
        if (v == null || (last && t - last > gapMs)) flush();
        if (v != null) { run.push([X(p.t), s.Y(v)]); last = t; }
      }
      flush();
    }
  }
  const cur = svgEl("line", { x1: 0, x2: 0, y1: 14, y2: bottom, class: "wl-cur", visibility: "hidden" }); svg.appendChild(cur);
  const dots = svgEl("g", { visibility: "hidden" }); svg.appendChild(dots);
  box.appendChild(svg);
  const tip = el("div", null, "wl-tip"); tip.hidden = true; box.appendChild(tip);
  const nearest = (arr, t) => { let best = null; for (const p of arr) if (!best || Math.abs(new Date(p.t) - t) < Math.abs(new Date(best.t) - t)) best = p; return best; };
  svg.addEventListener("mousemove", (ev) => {
    const r = svg.getBoundingClientRect(), x = (ev.clientX - r.left) / r.width * W;
    if (x < X0 || x > X1) { tip.hidden = true; cur.setAttribute("visibility", "hidden"); dots.setAttribute("visibility", "hidden"); return; }
    const t = t0 + (x - X0) / (X1 - X0) * (t1 - t0), best = nearest(pts, t);
    if (!best) return;
    const bx = X(best.t); cur.setAttribute("x1", bx); cur.setAttribute("x2", bx); cur.setAttribute("visibility", "visible");
    // dots on the curves at the cursor position
    dots.textContent = ""; dots.setAttribute("visibility", "visible");
    for (const b of bands) for (const s of b.series) {
      const p = s.pts === pts ? best : nearest(s.pts, new Date(best.t).getTime());
      if (p && p[s.k] != null) dots.appendChild(svgEl("circle", { cx: X(p.t).toFixed(1), cy: s.Y(p[s.k]).toFixed(1), r: 3, class: "wl-dotc " + s.cls }));
    }
    tip.textContent = "";
    tip.appendChild(el("strong", new Date(best.t).toLocaleString(LOCALE, { day: "numeric", month: "numeric", hour: "2-digit", minute: "2-digit" })));
    const row = (k, v, cls) => { const rr = el("div", null, "wl-tip-r"); rr.append(el("span", k), el("b", v, cls || "")); tip.appendChild(rr); };
    if (!best.up) row(__("Spoj"), __("dole"), "bad");
    else {
      const tp = tr.length ? nearest(tr, new Date(best.t).getTime()) : null;
      if (tp) row(__("Provoz"), `↓ ${fmtBps(tp.rx || 0)}  ↑ ${fmtBps(tp.tx || 0)}`);
      row(__("Signál"), wlPair(best.signal_a, best.signal_b, "dBm"));
      row(__("Rychlost"), `${wlMb(best.rate_ab)} / ${wlMb(best.rate_ba)}`);
      if (best.loss != null) row(__("Ztrátovost"), wlN(best.loss, "%", 1), best.loss >= 2 ? "bad" : "");
      if (best.rtt_avg != null) row(__("Odezva"), wlN(best.rtt_avg, "ms", 1));
      if (best.noise != null) row(__("Šum"), wlN(best.noise, "dBm"));
    }
    const devs = (d.episodes || []).find((e) => new Date(e.from) <= new Date(best.t) && new Date(best.t) <= new Date(e.to));
    if (devs || best.reconnect) tip.appendChild(el("div", (devs ? devs.codes : ["reconnect"]).map((c) => WL_CODE[c] || c).join(", "), "wl-tip-w"));
    tip.hidden = false;
    const left = (bx / W) * r.width + 14;
    // position via CSSOM – the style attribute would be blocked by the CSP (style-src 'self') and the bubble would fall below the chart
    tip.style.left = (left + 216 > r.width ? left - 244 : left) + "px";
    tip.style.top = Math.max(0, Math.min(r.height - 150, ev.clientY - r.top - 30)) + "px";
  });
  svg.addEventListener("mouseleave", () => { tip.hidden = true; cur.setAttribute("visibility", "hidden"); dots.setAttribute("visibility", "hidden"); });
}
// when the window width changes the chart is redrawn for the new width (the font stays the same size)
if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
  let wlResize = 0;
  window.addEventListener("resize", () => { clearTimeout(wlResize); wlResize = setTimeout(() => { if (wl.sel && wl.data && prefs.view === "links") renderLinks(); }, 150); });
}

// --- Ports section: port diagram with connected devices, filters, VLAN overview and traffic -------------------------
// live = the last state from the server; data = what is drawn (live, or the past state by at)
const pm = { data: null, live: null, at: null, dev: "", f: {}, sel: null, chartFor: null, ax: null, tlFor: null, tab: "set", setFor: null, logFor: null, log: null };
const pmOpt = () => { prefs.pm = prefs.pm || { diagram: true, conn: true, vlan: false, stats: false }; if (prefs.pm.tl === undefined) prefs.pm.tl = true; return prefs.pm; };
function pmSpeed(p) {
  if (p.disabled) return "off";
  if (!p.running) return "down";
  const r = String(p.rate || "");
  return /^10M/i.test(r) ? "10" : /^100M/i.test(r) ? "100" : /^1G/i.test(r) ? "1g" : /^2\.5G/i.test(r) ? "2g5" : /^\d+G/i.test(r) ? "10g" : "up";
}
const PM_SPEED = { 10: "10 Mb/s", 100: "100 Mb/s", "1g": "1 Gb/s", "2g5": "2,5 Gb/s", "10g": "10 Gb/s +", up: __("linka"), down: __("bez linky"), off: __("vypnutý") };
const pmPoe = (p) => !p.poe ? "none" : p.poe_w > 0 ? "on" : p.poe === "off" ? "off" : "idle";
const PM_POE = { on: __("Napájí"), idle: __("Zapnuto, bez odběru"), off: __("PoE vypnuté"), none: __("Bez PoE") };
const pmNet = (vid) => { const n = ((pm.data && pm.data.networks) || []).find((x) => String(x.vid) === String(vid)); return n ? `${n.name} (${vid})` : "VLAN " + vid; };
const pmConn = (p) => p.peer ? "dev" : (p.clients || []).length ? "client" : p.neighbor ? "other" : "none";
const PM_FACETS = [
  ["link", __("Stav"), (x) => x.p.disabled ? "off" : x.p.running ? "up" : "down", (v) => ({ up: __("S linkou"), down: __("Bez linky"), off: __("Vypnutý") })[v], true],
  ["speed", __("Rychlost linky"), (x) => x.p.running && !x.p.disabled ? pmSpeed(x.p) : null, (v) => PM_SPEED[v]],
  ["health", __("Zdraví portu"), (x) => pmHealth(x.p).level || "ok", (v) => PM_HEALTH[v] || v],
  ["poe", "PoE", (x) => pmPoe(x.p), (v) => PM_POE[v]],
  ["conn", __("Připojeno"), (x) => pmConn(x.p), (v) => ({ dev: __("Spravované zařízení"), client: __("Klient"), other: __("Jiný soused"), none: __("Nic") })[v]],
  ["pvid", __("Nativní VLAN"), (x) => x.p.pvid ? String(x.p.pvid) : null, pmNet],
  ["stp", "STP", (x) => x.p.stp_role || null],
  ["profile", __("Profil"), (x) => x.p.bond ? "bond " + x.p.bond : x.p.profile || null]];
// port health: errors by kind (ratio to traffic), link drops, duplex, optics
const PM_ERR = { fcs: "FCS", align: __("zarovnání"), fragment: __("fragmenty"), jabber: "jabber", size: __("délka rámce"), overflow: __("přetečení"),
  late_collision: __("pozdní kolize"), other: __("nosná"), generic: __("chyby (souhrn)") };
const PM_ERR_HINT = { fcs: __("kabel, konektor nebo rušení"), align: __("kabel nebo neshoda duplexu"), fragment: __("kabel, rušení nebo kolize"),
  jabber: __("vadná síťová karta protistrany"), size: __("neshoda MTU"), overflow: __("port nestíhá – přetížení, flow control"),
  late_collision: __("neshoda duplexu nebo příliš dlouhý kabel"), other: __("problém s linkou"), generic: __("kabel, duplex nebo SFP") };
const PM_HEALTH = { critical: __("Vážné chyby"), warning: __("Varování"), note: __("Drobnosti"), ok: __("V pořádku") };
const pmHealth = (p) => p.health || { level: "ok", why: [] };
const pmPct = (r) => r == null ? "" : (r * 100 >= 1 ? (r * 100).toFixed(1) : r * 100 >= 0.1 ? (r * 100).toFixed(2) : (r * 100).toFixed(3)).replace(".", ",") + " %";
function pmWhy(p) {
  const h = pmHealth(p), out = [];
  for (const w of h.why || []) {
    if (w === "errors") out.push(__`${h.errors_1h} chyb za poslední hodinu` + (h.ratio != null ? ` (${pmPct(h.ratio)} ${__("rámců")})` : "") + (h.top ? ` – ${PM_ERR[h.top] || h.top}: ${PM_ERR_HINT[h.top] || ""}` : ""));
    else if (w === "flap") out.push(__`${h.link_downs}× výpadek linky za 24 h – kabel, konektor nebo protějšek`);
    else if (w === "sfp") out.push(__`optický výkon ${h.sfp_rx} dBm, obvykle ${h.sfp_usual} dBm – konektor, vlákno nebo modul`);
    else if (w === "half") out.push(__("half-duplex – neshoda autonegociace s protistranou"));
    else if (w === "slow") out.push(__("jen 100 Mb/s – u gigabitového zařízení typicky vadný pár v kabelu"));
  }
  return out;
}
const pmErrText = (p) => { const h = pmHealth(p); return h.errors_24h ? `${h.errors_24h}` + (h.top ? " · " + (PM_ERR[h.top] || h.top) : "") : h.link_downs ? __`${h.link_downs}× linka` : "–"; };
const pmNum = (name) => String(name || "").replace(/^\D+/, "") || String(name || "");
const pmKey = (d, p) => d.device_id + "|" + p.port;
// what is on the port: a managed device (with its port), client(s), another neighbour
function pmWhat(p) {
  if (p.peer) return p.peer.device + (p.peer.port ? " · " + p.peer.port : "");
  const c = p.clients || [];
  if (c.length) return (c[0].name || c[0].mac) + (c.length > 1 ? ` +${c.length - 1}` : "");
  return p.neighbor || "";
}

// label at a port tile: an icon + the name of what hangs on the port; a click leads to the device / client card,
// hovering shows the full name, IP and MAC (names do not fit into 46 px)
// a client from the port overview → a record for the client card including the connection place (without it the Traffic tab would have nothing to draw from)
const pmClient = (d, p, x) => ({ ...x, hostname: x.hostname || x.name || "", device_id: d ? d.device_id : null, device: d ? d.device : null,
  port: p.port, port_clients: (p.clients || []).length, vlan: x.vlan || p.pvid || null });
function pmLabel(p, pos, d) {
  const cl = p.clients || [];
  if (!p.peer && !cl.length) { const s = el("span", p.neighbor || "", "pm-lab " + pos); if (p.neighbor) s.title = __`${p.neighbor} (nespravovaný soused z LLDP/MNDP)`; return s; }
  const b = el("button", null, "pm-lab pm-who " + pos); b.type = "button";
  let ico, name;
  if (p.peer) {
    const dev = devicesCache.find((x) => x.id === p.peer.device_id) || {};
    ico = el("span", null, "pm-ico dev" + (dev.state === "offline" ? " off" : "")); ico.appendChild(navIcon(dev.role === "ap" ? "links" : dev.role === "gateway" ? "devices" : "ports"));
    name = p.peer.device || "?";
    b.title = [name + (p.peer.port ? " · " + p.peer.port : ""), dev.model, dev.tunnel_ip || dev.ip, dev.state === "offline" ? __("offline") : ""].filter(Boolean).join("\n");
    b.addEventListener("click", () => openDetail(p.peer.device_id));
  } else {
    const c = cl[0];
    ico = clientAvatar(c, "sm"); ico.title = "";
    name = (c.name || c.mac) + (cl.length > 1 ? ` +${cl.length - 1}` : "");
    b.title = cl.slice(0, 12).map((x) => [x.name || x.hostname || x.mac, x.ip, x.mac, x.vendor].filter(Boolean).join(" · ")).join("\n") + (cl.length > 12 ? "\n…" : "");
    b.addEventListener("click", (ev) => {
      const full = (x) => pmClient(d, p, x);
      if (cl.length === 1) return openClient(full(c));
      ctxMenu(ev, __`${p.port}: ${cl.length} klientů`, cl.slice(0, 20).map((x) => ({ label: (x.name || x.mac) + (x.ip ? " · " + x.ip : ""), act: () => openClient(full(x)) })));
    });
  }
  const t = el("span", name, "pm-name");
  if (pos === "top") b.append(t, ico); else b.append(ico, t);
  return b;
}

async function loadPortMap() {
  if (!tenantId || !siteId()) return;
  try { pm.live = await api("GET", `/tenants/${tenantId}/sites/${siteId()}/ports`); } catch (e) { return msg(e.message, true); }
  if (pm.dev && !pm.live.devices.some((d) => d.device_id === pm.dev)) pm.dev = "";
  pmCompose();
  renderPortMap();
}
// --- time travel: ports as they looked at the time selected on the axis ------------------------------------
// The server returns only what was different then (link, speed, PoE, VLAN, neighbour) and who was on which port then;
// connections between managed devices and error counts have no history, so they stay today's / empty.
function pmCompose() {
  const a = pm.at && pm.at.data;
  if (!a || !pm.live) { pm.data = pm.live; return; }
  const view = JSON.parse(JSON.stringify(pm.live));
  for (const d of view.devices) {
    const ov = a.ports[d.device_id] || {}, cl = a.clients[d.device_id] || {};
    for (const p of d.ports) {
      Object.assign(p, ov[p.port] || {});
      p.clients = cl[p.port] || [];
      p.health = { level: "ok", why: [] }; p.poe_w = null;
      if (!p.running || p.disabled) { p.rate = null; p.poe_status = p.poe_status === "powered-on" ? null : p.poe_status; }
    }
  }
  pm.data = view;
}
async function pmAtSet(ms) {
  const t = Math.min(ms, Date.now());
  pm.at = { t, data: pm.at && pm.at.data };
  const mine = pm.at;
  try {
    const d = await api("GET", `/tenants/${tenantId}/sites/${siteId()}/ports/at?t=${encodeURIComponent(new Date(t).toISOString())}`);
    if (pm.at !== mine) return;          // another time in the meantime or a return to now
    mine.data = d; pmCompose(); renderPortMap();
  } catch (e) { msg(e.message, true); }
}
function pmAtClear() {
  pm.at = null;
  if (pm.ax && pm.ax.time() != null) pm.ax.live();      // axis back to now (it reports it, but pm.at is already gone)
  pmCompose(); renderPortMap();
}

// alerts above the diagram: ports with errors and ports behind which a managed device is offline
function pmBanners() {
  const box = $("pm-banners"); box.textContent = "";
  if (pm.at) {
    const when = new Date(pm.at.t).toLocaleString(LOCALE, { day: "numeric", month: "numeric", hour: "2-digit", minute: "2-digit" });
    const bar = el("div", null, "pm-past");
    bar.append(el("b", __`Stav portů k ${when}`), el("span", pm.at.data ? __("Linka, rychlost, PoE, VLAN a připojení klienti jsou z historie. Spojení mezi zařízeními jsou dnešní, chyby se v minulosti neukazují.") : __("Načítám…")),
      actBtn(__("Zpět na teď"), pmAtClear, "small"));
    const since = pm.at.data && pm.at.data.since ? new Date(pm.at.data.since).getTime() : null;
    if (since && pm.at.t < since) bar.appendChild(el("span", __`Historie portů začíná ${new Date(since).toLocaleString(LOCALE, { day: "numeric", month: "numeric", hour: "2-digit", minute: "2-digit" })} – před tím je vidět dnešní stav.`, "pm-past-warn"));
    box.appendChild(bar);
  }
  const off = new Set(devicesCache.filter((d) => d.state === "offline").map((d) => d.id));
  const rows = [];
  for (const { d, p } of pmItems()) {
    const h = pmHealth(p);
    if (h.level === "critical" || (h.level === "warning" && h.errors_24h)) rows.push([h.level === "critical" ? "bad" : "warn", d, p, __`${p.port}: ${h.errors_24h || 0} chyb za 24 h` + (h.top ? ` (${String(h.top).toUpperCase()})` : "")]);
    if (p.peer && p.peer.device_id && off.has(p.peer.device_id)) rows.push(["bad", d, p, __`${p.port}: ${p.peer.device || p.peer.name || "?"} je offline`]);
  }
  for (const [cls, d, p, text] of rows.slice(0, 4)) {
    const b = el("button", "▲ " + (pm.dev ? "" : d.device + " · ") + text, "pm-chip " + cls); b.type = "button";
    b.addEventListener("click", () => { pm.sel = pmKey(d, p); renderPortMap(); });
    box.appendChild(b);
  }
  if (rows.length > 4) box.appendChild(el("span", __`a dalších ${rows.length - 4}`, "muted"));
}
// timeline next to the ports: events of the selected device (ports, alerts, changes), clustered as in the map
// port timeline: the shared timeAxis component; the time under the line = the port state at that moment (pmAtSet)
function pmTimeline(o) {
  const box = $("pm-tl"), on = !!o.tl;
  box.hidden = !on; $("pm-tl-show").hidden = on;
  if (!on) { if (pm.at) { pm.at = null; pmCompose(); } return; }
  if (!pm.ax) {
    pm.tlFor = siteId() + "|" + pm.dev;
    pm.ax = timeAxis($("pm-tl-host"), {
      prefix: "pm-tl", title: __("Tažením, kolečkem nebo klikem se vrátíš v čase – porty ukážou tehdejší stav"),
      load: (back) => api("GET", `/tenants/${tenantId}/sites/${siteId()}/timeline?hours=24${back ? "&back=" + back : ""}&limit=3000&cats=alert,port,change${pm.dev ? "&device=" + pm.dev : ""}`),
      text: (e) => tlText(e), sev: (e) => e.sev,
      onTime: (t) => { if (t) pmAtSet(t); else if (pm.at) pmAtClear(); },
      onEvent: (evs) => {
        const port = (evs.find((e) => e.port) || {}).port;                 // a port event selects it in the diagram right away
        if (port) { pm.sel = (evs.find((e) => e.port).device_id || pm.dev) + "|" + port; renderPortMapKeepPop(); }
      },
    });
  } else if (pm.tlFor !== siteId() + "|" + pm.dev) { pm.tlFor = siteId() + "|" + pm.dev; pm.ax.reload(); }
}
// redraws the ports but keeps the event list from the axis open
function renderPortMapKeepPop() {
  const pop = $("pm-tl-pop"), keep = [...pop.children], top = pop.style.top;
  renderPortMap();
  pop.textContent = ""; for (const c of keep) pop.appendChild(c); pop.hidden = false; pop.style.top = top;
}

function pmItems() {
  const out = [];
  for (const d of (pm.data && pm.data.devices) || []) if (!pm.dev || d.device_id === pm.dev) for (const p of d.ports) out.push({ d, p });
  return out;
}

// port grid of one device: even on top, odd at the bottom (as on the MikroTik front panel); SFPs separately
function pmGrid(d, cell, labels) {
  const face = el("div", null, "pm-face");
  const groups = [d.ports.filter((p) => !p.sfp), d.ports.filter((p) => p.sfp)];
  for (const g of groups) {
    if (!g.length) continue;
    const grp = el("div", null, "pm-grp"), two = g.length > 8;
    for (let i = 0; i < g.length; i += two ? 2 : 1) {
      const col = el("div", null, "pm-col"), lo = g[i], hi = two ? g[i + 1] : null;
      if (!two) { if (labels) col.appendChild(labels(lo, "top")); col.appendChild(cell(lo)); }
      else {
        if (labels) col.appendChild(hi ? labels(hi, "top") : el("span", "", "pm-lab"));
        col.appendChild(hi ? cell(hi) : el("span", "", "pm-gap"));
        col.appendChild(cell(lo)); if (labels) col.appendChild(labels(lo, "bot"));
      }
      grp.appendChild(col);
    }
    face.appendChild(grp);
  }
  // number of columns for CSS: tiles grow as much as the width allows (container query in style.css)
  const cols = groups.reduce((a, g) => a + (g.length > 8 ? Math.ceil(g.length / 2) : g.length), 0);
  if (face.style && face.style.setProperty) { face.style.setProperty("--pm-cols", String(cols || 1)); face.style.setProperty("--pm-grps", String(groups.filter((g) => g.length).length)); }
  return face;
}

function renderPortMap() {
  const o = pmOpt(), data = pm.data; if (!data) return;
  // device selection
  const sel = $("pm-dev"); sel.textContent = "";
  const all = el("option", __("Všechny porty")); all.value = ""; sel.appendChild(all);
  for (const d of data.devices) if (d.ports.length) { const op = el("option", d.device + (d.online ? "" : __(" (offline)"))); op.value = d.device_id; sel.appendChild(op); }
  sel.value = pm.dev;
  for (const k of ["tl", "diagram", "conn", "vlan", "stats"]) $("pm-o-" + k).checked = !!o[k];
  pmTimeline(o);
  pmBanners();
  const cur = data.devices.find((d) => d.device_id === pm.dev);
  const info = $("pm-info"); info.textContent = "";
  if (cur) {
    const used = cur.ports.filter((p) => p.running).length, w = cur.ports.reduce((a, p) => a + (p.poe_w || 0), 0);
    for (const [k, v] of [[__("Model"), cur.model || "–"], [__("Porty s linkou"), `${used} / ${cur.ports.length}`], [__("PoE celkem"), w ? w.toFixed(1) + " W" : "–"]]) {
      const r = el("div", null, "pm-kv"); r.append(el("span", k), el("span", v)); info.appendChild(r);
    }
    const a = el("button", __("Otevřít zařízení"), "ux-link"); a.type = "button"; a.addEventListener("click", () => openDetail(cur.device_id)); info.appendChild(a);
  }
  const items = pmItems();
  facetGroups($("pm-facets"), "pm", items, PM_FACETS, pm.f, () => renderPortMap());
  $("pm-clear").disabled = !facetAny(pm.f);
  const ok = (x) => facetOk(PM_FACETS, pm.f, x);
  const shown = new Set(items.filter(ok).map((x) => pmKey(x.d, x.p)));
  const devs = data.devices.filter((d) => d.ports.length && (!pm.dev || d.device_id === pm.dev));
  // diagram
  const dg = $("pm-diagram"); dg.textContent = ""; dg.hidden = !o.diagram;
  const tile = (d) => (p) => {
    const sp = pmSpeed(p), key = pmKey(d, p);
    const hl = pmHealth(p).level;
    const b = el("button", null, `pm-tile s-${sp}` + (shown.has(key) ? "" : " dim") + (pm.sel === key ? " sel" : "") + (hl && hl !== "ok" ? " h-" + hl : "")); b.type = "button";
    b.appendChild(el("span", pmNum(p.port), "pm-n"));
    const marks = (p.poe_w > 0 ? "ϟ" : "") + (p.stp_role === "root-port" ? "↑" : "") + (p.bond ? "≡" : "");
    if (marks) b.appendChild(el("span", marks, "pm-m"));
    b.title = [`${d.device} · ${p.port}`, p.comment, PM_SPEED[sp], p.poe_w > 0 ? `PoE ${p.poe_w} W` : "", pmWhat(p),
               p.pvid ? __`nativní ${pmNet(p.pvid)}` : "", ...pmWhy(p).map((w) => "⚠ " + w)].filter(Boolean).join("\n");
    b.setAttribute("aria-label", b.title.replace(/\n/g, ", "));
    b.addEventListener("click", () => { pm.sel = pm.sel === key ? null : key; renderPortMap(); });
    b.addEventListener("dblclick", () => openDetail(d.device_id));
    return b;
  };
  for (const d of devs) {
    const box = el("div", null, "pm-dev");
    if (!pm.dev) {
      const h = el("div", null, "pm-dev-h"), a = el("a", d.device); a.href = "#";
      a.addEventListener("click", (e) => { e.preventDefault(); pm.dev = d.device_id; pm.sel = null; renderPortMap(); });
      h.append(a, el("small", " " + [d.model, d.online ? "" : __("offline")].filter(Boolean).join(" · "), "muted")); box.appendChild(h);
    }
    box.appendChild(pmGrid(d, tile(d), o.conn ? (p, pos) => pmLabel(p, pos, d) : null));
    dg.appendChild(box);
  }
  // legenda
  const lg = $("pm-legend"); lg.textContent = ""; lg.hidden = !o.diagram;
  for (const k of ["10", "100", "1g", "2g5", "10g", "down", "off"]) { const s = el("span"); s.append(el("i", "", "pm-tile s-" + k), document.createTextNode(PM_SPEED[k])); lg.appendChild(s); }
  lg.append(el("span", "ϟ " + __("napájí PoE")), el("span", "↑ " + __("uplink")), el("span", "≡ bond"));
  for (const k of ["critical", "warning"]) { const s = el("span"); s.append(el("i", "", "pm-dot h-" + k), document.createTextNode(PM_HEALTH[k])); lg.appendChild(s); }
  pmSide();
  // VLAN: native VLAN of the ports + network by network (tagged / native / none)
  const vb = $("pm-vlan"); vb.textContent = ""; vb.hidden = !o.vlan;
  if (o.vlan) {
    for (const d of devs) {
      const box = el("div", null, "pm-dev");
      box.appendChild(el("h4", (pm.dev ? "" : d.device + " – ") + __("Nativní VLAN portů")));
      box.appendChild(pmGrid(d, (p) => { const c = el("span", p.pvid ? String(p.pvid) : "–", "pm-vbox" + (shown.has(pmKey(d, p)) ? "" : " dim")); c.title = `${p.port}: ${p.pvid ? pmNet(p.pvid) : "–"}`; return c; }));
      const vids = new Set((data.networks || []).map((n) => String(n.vid)));
      for (const p of d.ports) { if (p.pvid) vids.add(String(p.pvid)); for (const t of p.tagged || []) vids.add(String(t)); }
      for (const vid of [...vids].sort((a, b) => Number(a) - Number(b))) {
        const net = (data.networks || []).find((n) => String(n.vid) === vid);
        if (!d.ports.some((p) => String(p.pvid) === vid || (p.tagged || []).map(String).includes(vid))) continue;
        const h = el("div", null, "pm-vh"); h.append(el("span", pmNet(vid)), el("span", net && net.subnet ? net.subnet : "", "muted")); box.appendChild(h);
        box.appendChild(pmGrid(d, (p) => {
          const st = String(p.pvid) === vid ? "native" : (p.tagged || []).map(String).includes(vid) ? "tagged" : "none";
          const c = el("span", "", "pm-vbox v-" + st); c.title = `${p.port}: ` + ({ native: __("nativní (netagovaná)"), tagged: __("tagovaná"), none: __("není na portu") })[st]; return c;
        }));
      }
      vb.appendChild(box);
    }
    const lg2 = el("div", null, "pm-legend");
    for (const [k, t] of [["tagged", __("tagovaná")], ["native", __("nativní")], ["none", __("není na portu")]]) { const s2 = el("span"); s2.append(el("i", "", "pm-vbox v-" + k), document.createTextNode(t)); lg2.appendChild(s2); }
    vb.insertBefore(lg2, vb.children[0] || null);
  }
  // provoz
  const stb = $("pm-stats"); stb.hidden = !o.stats;
  if (o.stats) pmStats(cur);
  // tabulka
  const tb = $("pm-body"); tb.textContent = "";
  let n = 0;
  for (const { d, p } of items) {
    const key = pmKey(d, p);
    if (!shown.has(key)) continue;
    n++;
    const tr = el("tr", null, "clickable" + (pm.sel === key ? " selected" : "") + (p.running ? "" : " off"));
    const pt = el("td"); pt.append(el("i", "", "pm-tile mini s-" + pmSpeed(p)), document.createTextNode(" " + pmNum(p.port)));
    const dv = el("td"); const da = el("a", d.device); da.href = "#"; da.addEventListener("click", (e) => { e.preventDefault(); e.stopPropagation(); openDetail(d.device_id); }); dv.appendChild(da);
    const cn = el("td");
    if (p.peer) { const a = el("a", p.peer.device); a.href = "#"; a.addEventListener("click", (e) => { e.preventDefault(); e.stopPropagation(); openDetail(p.peer.device_id); }); cn.appendChild(a); if (p.peer.port) cn.appendChild(el("span", " · " + p.peer.port, "muted")); }
    else cn.textContent = pmWhat(p) || "–";
    const c0 = (p.clients || [])[0];
    const sp = pmSpeed(p);
    tr.append(pt, dv, el("td", p.comment || p.port, p.comment ? "" : "muted"), el("td", p.stp_role || "–", "muted"), cn,
              el("td", p.poe ? (p.poe_w > 0 ? p.poe_w + " W" : PM_POE[pmPoe(p)]) : "–", p.poe_w > 0 ? "" : "muted"),
              el("td", (sp === "10g" || sp === "up") && p.rate ? p.rate : PM_SPEED[sp], "pm-sp s-" + sp), pmErrCell(p),
              pmClientCell(c0, c0 ? c0.mac + ((p.clients || []).length > 1 ? ` +${p.clients.length - 1}` : "") : "", "mono", c0 && pmClient(d, p, c0)),
              pmClientCell(c0, c0 && c0.ip, "", c0 && pmClient(d, p, c0)),
              el("td", p.mng ? "MNG" : p.bond ? "bond " + p.bond : p.profile || "–", p.mng || p.profile || p.bond ? "" : "muted"),
              el("td", p.pvid ? pmNet(p.pvid) : "–"), el("td", (p.tagged || []).join(", ") || "–", "muted"));
    tr.addEventListener("click", () => { pm.sel = pm.sel === key ? null : key; renderPortMap(); });
    tb.appendChild(tr);
  }
  if (!n) { const tr = el("tr"), td = el("td", __("Žádné porty neodpovídají filtru."), "muted"); td.colSpan = 13; tr.appendChild(td); tb.appendChild(tr); }
  $("pm-count").textContent = n === items.length ? __`${n} portů` : __`${n} z ${items.length} portů`;
}

// client MAC / IP in the port table: a click jumps to Clients onto its card (fixed IP, address lists, traffic)
function pmClientCell(c, text, cls, full) {
  const td = el("td", null, cls || "");
  if (!c || !text) { td.textContent = "–"; return td; }
  const a = el("a", text); a.href = "#"; a.title = __("Otevřít klienta – pevná IP, address-listy, provoz");
  a.addEventListener("click", (e) => { e.preventDefault(); e.stopPropagation(); jumpClient(c.mac, full); });
  td.appendChild(a); return td;
}
function pmErrCell(p) {
  const h = pmHealth(p), td = el("td", null, "pm-err h-" + (h.level || "ok"));
  if (h.level === "critical" || h.level === "warning") td.appendChild(el("i", "", "pm-dot h-" + h.level));
  td.appendChild(document.createTextNode(pmErrText(p)));
  const kinds = Object.entries(h.kinds || {}).sort((a, b) => b[1] - a[1]).map(([k, n]) => `${PM_ERR[k] || k}: ${n}`);
  td.title = [...pmWhy(p), kinds.length ? __("za 24 h – ") + kinds.join(", ") : "", h.drops ? __`zahozeno ${h.drops}` : "", h.pause ? __`pause rámců ${h.pause}` : ""].filter(Boolean).join("\n");
  return td;
}

// --- right panel of the selected port: Settings (port editor) and Statistics with a journal -------------------------
// The port is configured here, without jumping to the device detail. In the past (cursor on the axis) the panel is read-only.
function pmSide() {
  const box = $("pm-side"), data = pm.data;
  let d = null, p = null;
  if (pm.sel && data) { const [id, name] = pm.sel.split("|"); d = data.devices.find((x) => x.device_id === id); p = d && d.ports.find((x) => x.port === name); }
  box.hidden = !p;
  if (!p) { pm.setFor = null; pm.logFor = null; pmPortDetail(); return; }
  const past = !!pm.at, tab = past ? "stat" : pm.tab;
  $("pm-side-title").textContent = `${d.device} · ${p.port}` + (p.comment ? ` – ${p.comment}` : "");
  $("pm-side-t-set").className = tab === "set" ? "active" : ""; $("pm-side-t-stat").className = tab === "stat" ? "active" : "";
  $("pm-side-t-set").disabled = past; $("pm-side-t-set").title = past ? __("V minulosti je port jen ke čtení – vrať se na teď") : "";
  $("pm-side-set").hidden = tab !== "set"; $("pm-side-stat").hidden = tab !== "stat";
  if (tab === "set") {
    // the editor is loaded only when the port changes – redrawing the overview must not delete values being typed
    if (pm.setFor !== pm.sel) {
      pm.setFor = pm.sel; $("pm-side-set").textContent = "";
      loadPortEditor(p.port, { dev: d.device_id, box: $("pm-side-set"), embedded: true, after: () => setTimeout(loadPortMap, 1500) });
    }
    return;
  }
  pm.setFor = null;
  // port overview
  const kv = $("pm-side-kv"); kv.textContent = "";
  const cl = p.clients || [], conn = p.peer ? (p.peer.device || "?") + (p.peer.port ? " · " + p.peer.port : "") : cl.length ? (cl[0].name || cl[0].mac) + (cl.length > 1 ? ` +${cl.length - 1}` : "") : p.neighbor || "–";
  const up = (pm.log || []).find((e) => e.field === "link" && e.new === "up");
  const rows = [[__("Stav"), p.disabled ? __("vypnutý") : p.running ? __("linka nahoře") : __("bez linky")], [__("Připojeno"), conn],
    [__("Nativní VLAN"), p.pvid ? pmNet(p.pvid) : "–"], [__("Tagované VLAN"), (p.tagged || []).join(", ") || "–"],
    [__("Rychlost"), p.running && p.rate ? p.rate : "–"], [__("Duplex"), !p.running || p.full_duplex == null ? "–" : p.full_duplex ? __("plný") : __("poloviční")],
    ["PoE", p.poe ? (p.poe_status || p.poe) + (p.poe_w ? ` · ${p.poe_w} W` : "") : "–"], [__("STP"), p.stp_role || "–"], [__("Profil"), p.profile || "–"]];
  if (!past && p.running && pm.logFor === pm.sel && up) rows.push([__("Linka drží od"), new Date(up.at).toLocaleString(LOCALE, { day: "numeric", month: "numeric", hour: "2-digit", minute: "2-digit" })]);
  for (const [k, v] of rows) { const r = el("div", null, "pm-kv"); r.append(el("span", k), el("span", v)); kv.appendChild(r); }
  pmPortDetail();
  // port journal: changes of link, speed, PoE, VLAN… over 7 days
  const lg = $("pm-side-log");
  const draw = () => {
    lg.textContent = "";
    if (!pm.log) { lg.appendChild(el("p", __("Načítám…"), "muted")); return; }
    if (!pm.log.length) { lg.appendChild(el("p", __("Za posledních 7 dní žádná změna."), "muted")); return; }
    for (const e of pm.log.slice(0, 30)) { const r = el("div", null, "pm-log-row"); r.append(el("time", new Date(e.at).toLocaleString(LOCALE, { day: "numeric", month: "numeric", hour: "2-digit", minute: "2-digit" })), el("span", e.text || e.field));
      if (e.user) r.appendChild(el("small", e.user, "pm-log-who"));   // a change made by a human via the controller
      if (e.field === "action") r.className += " act";
      lg.appendChild(r); }
    if (pm.log.length > 30) lg.appendChild(el("p", __`a dalších ${pm.log.length - 30}`, "muted"));
  };
  if (pm.logFor !== pm.sel) {
    const want = pm.sel; pm.logFor = want; pm.log = null; draw();
    api("GET", `/tenants/${tenantId}/devices/${d.device_id}/port-history?days=7&actions=1&port=${encodeURIComponent(p.port)}`)
      .then((r) => { if (pm.sel === want) { pm.log = r.events || []; pmSide(); } }).catch(() => { if (pm.sel === want) { pm.log = []; draw(); } });
  } else draw();
}
$("pm-side-x").addEventListener("click", () => { pm.sel = null; $("pm-side").hidden = true; renderPortMap(); });
$("pm-side-t-set").addEventListener("click", () => { pm.tab = "set"; pmSide(); });
$("pm-side-t-stat").addEventListener("click", () => { pm.tab = "stat"; pmSide(); });
// timeline hide buttons (the left panel has its own "‹")
$("pm-tl-hide").addEventListener("click", () => { pmOpt().tl = false; savePrefs(); renderPortMap(); });
$("pm-tl-show").addEventListener("click", () => { pmOpt().tl = true; savePrefs(); renderPortMap(); });

// selected port: why it is marked, errors by kind and the hourly error course (48 h)
async function pmPortDetail() {
  const box = $("pm-port"), data = pm.data;
  let d = null, p = null;
  if (pm.sel && data) { const [id, name] = pm.sel.split("|"); d = data.devices.find((x) => x.device_id === id); p = d && d.ports.find((x) => x.port === name); }
  box.hidden = !p;
  if (!p) { pm.errFor = null; return; }
  const h = pmHealth(p), head = () => {
    box.textContent = "";
    const t = el("div", null, "pm-port-h");
    t.append(el("strong", `${d.device} · ${p.port}` + (p.comment ? ` (${p.comment})` : "")), el("span", PM_HEALTH[h.level] || PM_HEALTH.ok, "pm-badge h-" + (h.level || "ok")));
    box.appendChild(t);
    for (const w of pmWhy(p)) box.appendChild(el("p", "⚠ " + w, "pm-why"));
    // who is on the port: the client card and its traffic (for a client alone on the port it is the port traffic)
    const cls = p.clients || [];
    if (cls.length) {
      // MAC address table on the port: who, in which VLAN and how long it is connected
      const t = el("table", null, "so-t pm-mac"), hr = el("tr");
      for (const h of [cls.length === 1 ? __("Na portu") : __`Na portu (${cls.length})`, "VLAN", __("Připojeno"), ""]) hr.appendChild(el("th", h));
      t.appendChild(hr);
      for (const x of cls.slice(0, 12)) {
        const tr = el("tr"), nm = el("button", x.name || x.hostname || x.mac, "ux-link"); nm.type = "button";
        nm.title = [x.ip, x.mac].filter(Boolean).join(" · "); nm.addEventListener("click", () => openClient(pmClient(d, p, x)));
        const c1 = el("td"); c1.append(nm, el("small", [x.ip, x.name || x.hostname ? x.mac : ""].filter(Boolean).join(" · "), "muted"));
        const act = el("td", null, "pm-mac-a"); act.appendChild(actBtn(__("Rozbor"), () => openInsight(x.mac), "small secondary"));
        tr.append(c1, el("td", x.vlan ? String(x.vlan) : p.pvid ? String(p.pvid) : "–"), el("td", x.since && !pm.at ? fmtUptime(Math.max(0, (Date.now() - new Date(x.since).getTime()) / 1000)) : "–"), act);
        t.appendChild(tr);
      }
      box.appendChild(t);
      if (cls.length > 12) box.appendChild(el("p", __`a dalších ${cls.length - 12}`, "muted"));
    }
    const kinds = Object.entries(h.kinds || {}).sort((a, b) => b[1] - a[1]);
    if (kinds.length || h.drops || h.pause || h.collision) {
      const k = el("div", null, "pm-kinds");
      for (const [name, n] of kinds) { const c = el("span"); c.append(el("b", String(n)), document.createTextNode(" " + (PM_ERR[name] || name))); c.title = PM_ERR_HINT[name] || ""; k.appendChild(c); }
      for (const [n, t2] of [[h.drops, __("zahozeno")], [h.collision, __("kolize")], [h.pause, __("pause rámce")]]) if (n) { const c = el("span", null, "muted"); c.append(el("b", String(n)), document.createTextNode(" " + t2)); k.appendChild(c); }
      box.appendChild(k);
    } else if (!(h.why || []).length) box.appendChild(el("p", __("Za posledních 24 h bez chyb."), "muted"));
  };
  head();
  if (pm.errFor === pm.sel && pm.errPts) return pmErrBars(box, pm.errPts);
  const want = pm.sel; pm.errFor = want; pm.errPts = null;
  let r;
  try { r = await api("GET", `/tenants/${tenantId}/devices/${d.device_id}/port-errors?hours=48&interface=${encodeURIComponent(p.port)}`); } catch (e) { return; }
  if (pm.sel !== want) return;
  pm.errPts = r.points || [];
  pmErrBars(box, pm.errPts);
}

function pmErrBars(box, pts) {
  if (!pts.some((x) => x.errors > 0)) return;
  const max = Math.max(...pts.map((x) => x.errors)), by = {};
  for (const x of pts) by[String(x.t).slice(0, 13)] = x;
  const bars = el("div", null, "pm-bars"); bars.setAttribute("role", "img"); bars.setAttribute("aria-label", __("Chyby portu po hodinách (48 h)"));
  const end = new Date(pts[pts.length - 1].t).getTime();
  for (let i = 47; i >= 0; i--) {
    const t = new Date(end - i * 3600e3), x = by[t.toISOString().slice(0, 13)], b = el("i", "", "h-" + (x ? x.level : "ok"));
    b.style.height = (x && x.errors ? Math.max(8, Math.round(100 * x.errors / max)) : 2) + "%";
    b.title = `${fmtTime(t.toISOString())}: ${x ? x.errors : 0} ` + __("chyb");
    bars.appendChild(b);
  }
  const cap = el("div", null, "pm-st-x"); cap.append(el("span", __("před 48 h")), el("span", __`chyby po hodinách, nejvíc ${max}`), el("span", __("teď")));
  box.append(bars, cap);
}

// traffic: the sum of the device's physical ports, or the selected port (last 24 h)
async function pmStats(cur) {
  const box = $("pm-stats");
  if (!cur) { box.textContent = ""; box.appendChild(el("p", __("Provoz se kreslí pro jedno zařízení – vyber ho nahoře v panelu."), "muted")); pm.chartFor = null; return; }
  const port = pm.sel && pm.sel.startsWith(cur.device_id + "|") ? pm.sel.split("|")[1] : "*";
  const want = cur.device_id + "|" + port;
  if (pm.chartFor === want) return;
  pm.chartFor = want;
  let r;
  try { r = await api("GET", `/tenants/${tenantId}/devices/${cur.device_id}/traffic?hours=24&interface=${encodeURIComponent(port)}`); }
  catch (e) { pm.chartFor = null; box.textContent = ""; box.appendChild(el("p", __`Provoz se nepodařilo načíst: ${e.message}`, "muted")); return; }
  if (pm.chartFor !== want) return;
  box.textContent = "";
  const pts = r.points || [];
  const head = el("div", null, "pm-st-h");
  const last = pts[pts.length - 1] || {};
  head.append(el("strong", port === "*" ? __("Provoz všech portů (24 h)") : __`Provoz portu ${port} (24 h)`),
              el("span", "↓ " + fmtBps(last.rx || 0), "pm-rx"), el("span", "↑ " + fmtBps(last.tx || 0), "pm-tx"));
  box.appendChild(head);
  if (pts.length < 2 || typeof document.createElementNS !== "function") { box.appendChild(el("p", __("Zatím není dost měření."), "muted")); return; }
  const W = 1000, H = 190, max = Math.max(1000, ...pts.map((x) => Math.max(x.rx || 0, x.tx || 0)));
  const t0 = new Date(pts[0].t).getTime(), t1 = new Date(pts[pts.length - 1].t).getTime() || t0 + 1;
  const X = (t) => (new Date(t).getTime() - t0) / Math.max(1, t1 - t0) * W, Y = (v) => H - 4 - (v / max) * (H - 14);
  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", class: "pm-chart", role: "img", "aria-label": __("Graf provozu") });
  for (const [k, cls] of [["tx", "pm-a-tx"], ["rx", "pm-a-rx"]]) {
    const line = pts.map((x) => `${X(x.t).toFixed(1)},${Y(x[k] || 0).toFixed(1)}`).join(" ");
    svg.appendChild(svgEl("polygon", { points: `0,${H} ${line} ${W},${H}`, class: cls }));
    svg.appendChild(svgEl("polyline", { points: line, class: cls + " l" }));
  }
  box.appendChild(svg);
  const ax = el("div", null, "pm-st-x"); ax.append(el("span", fmtTime(pts[0].t)), el("span", __`špička ${fmtBps(max)}`), el("span", __("teď"))); box.appendChild(ax);
}

$("pm-dev").addEventListener("change", () => { pm.dev = $("pm-dev").value; pm.sel = null; pm.chartFor = null; renderPortMap(); });
for (const k of ["tl", "diagram", "conn", "vlan", "stats"]) $("pm-o-" + k).addEventListener("change", () => { pmOpt()[k] = $("pm-o-" + k).checked; savePrefs(); pm.chartFor = null; renderPortMap(); });
$("pm-clear").addEventListener("click", () => { pm.f = {}; pm.sel = null; renderPortMap(); });

// --- collapsible left filter panel (layout .ux): a handle on the panel edge, the choice is remembered per section ----
for (const b of document.querySelectorAll ? document.querySelectorAll(".ux-toggle") : []) {
  const box = $(b.dataset.ux), key = "mtc.side." + b.dataset.ux;
  const set = (show) => {
    box.classList.toggle("noside", !show);
    const label = show ? __("Skrýt panel filtrů") : __("Zobrazit panel filtrů");
    b.textContent = show ? "‹" : "›"; b.title = label; b.setAttribute("aria-label", label); b.setAttribute("aria-expanded", show ? "true" : "false");
  };
  b.addEventListener("click", () => {
    const show = box.classList.contains("noside");
    set(show);
    try { localStorage.setItem(key, show ? "1" : "0"); } catch (_e) { /* convenience only */ }
  });
  try { if (localStorage.getItem(key) === "0") set(false); } catch (_e) { /* convenience only */ }
}

// --- SVG map controls: wheel = zoom to the cursor, drag = pan, double click = zoom in, pinch on touch ----
// The content keeps its coordinates (0..W × 0..H); only the viewBox changes by {x, y, k}. The view survives
// data redraws; it is reset only the first time or by the "Fit to window" button.
function mapControl(box, svg) {
  const st = { x: 0, y: 0, k: 1, W: 0, H: 0, set: false, user: false };   // user = the person has already moved the view
  if (!box || !svg || typeof box.getBoundingClientRect !== "function") return { content() {}, fit() {} };
  const size = () => { const r = box.getBoundingClientRect(); return [Math.max(50, r.width), Math.max(50, r.height)]; };
  const apply = () => {
    const [w, h] = size();
    svg.setAttribute("width", w); svg.setAttribute("height", h);
    svg.setAttribute("viewBox", `${st.x} ${st.y} ${w / st.k} ${h / st.k}`);
  };
  const clampK = (k) => Math.min(4, Math.max(0.15, k));
  const zoomAt = (px, py, k) => {            // px, py = the point in the window that should stay in place
    k = clampK(k); st.user = true;
    st.x += px / st.k - px / k; st.y += py / st.k - py / k; st.k = k; apply();
  };
  const fit = () => {
    const [w, h] = size();
    // the real extent of the drawn content (cards may extend left of zero); without it the canvas size
    let x0 = 0, y0 = 0, cw = st.W, chh = st.H;
    try { const bb = svg.getBBox(); if (bb && bb.width > 0 && bb.height > 0) { x0 = bb.x; y0 = bb.y; cw = bb.width; chh = bb.height; } } catch (_e) { /* hidden SVG */ }
    st.k = clampK(Math.min(w / (cw + 48), h / (chh + 48), 1.25));
    st.x = x0 + (cw - w / st.k) / 2; st.y = y0 - 24 / st.k; apply();
  };
  const one = () => { const [w] = size(); st.k = 1; st.x = (st.W - w) / 2; st.y = -10; apply(); };
  const local = (e) => { const r = box.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top]; };
  box.addEventListener("wheel", (e) => {
    e.preventDefault();
    const [px, py] = local(e);
    zoomAt(px, py, st.k * Math.exp(-(e.deltaMode === 1 ? e.deltaY * 30 : e.deltaY) * (e.ctrlKey ? 0.01 : 0.0018)));
  }, { passive: false });
  const pts = new Map();
  let drag = null, moved = false, pinch = null;
  box.addEventListener("pointerdown", (e) => {
    if (e.button !== 0 && e.pointerType === "mouse") return;
    if (e.target && e.target.closest && e.target.closest(".map-ctl, .map-tab")) return;
    pts.set(e.pointerId, local(e));
    if (pts.size === 1) { drag = { p: local(e), x: st.x, y: st.y }; moved = false; }
    if (pts.size === 2) { const [a, b] = [...pts.values()]; pinch = { d: Math.hypot(a[0] - b[0], a[1] - b[1]), k: st.k }; drag = null; }
  });
  box.addEventListener("pointermove", (e) => {
    if (!pts.has(e.pointerId)) return;
    pts.set(e.pointerId, local(e));
    if (pinch && pts.size === 2) {
      const [a, b] = [...pts.values()];
      zoomAt((a[0] + b[0]) / 2, (a[1] + b[1]) / 2, pinch.k * Math.hypot(a[0] - b[0], a[1] - b[1]) / Math.max(1, pinch.d));
      moved = true; return;
    }
    if (!drag) return;
    const [px, py] = local(e), dx = px - drag.p[0], dy = py - drag.p[1];
    if (!moved && Math.hypot(dx, dy) < 5) return;       // a small movement while clicking is not a drag
    if (!moved) { moved = true; box.classList.add("grabbing"); try { box.setPointerCapture(e.pointerId); } catch (_e) { /* not necessary */ } }
    st.x = drag.x - dx / st.k; st.y = drag.y - dy / st.k; st.user = true; apply();
  });
  const end = (e) => {
    pts.delete(e.pointerId);
    if (pts.size < 2) pinch = null;
    if (!pts.size) { drag = null; box.classList.remove("grabbing"); }
  };
  box.addEventListener("pointerup", end); box.addEventListener("pointercancel", end);
  // after a drag the "click" must not open the device over which the drag was released
  box.addEventListener("click", (e) => { if (moved) { e.stopPropagation(); e.preventDefault(); moved = false; } }, true);
  box.addEventListener("dblclick", (e) => {
    if (e.target && e.target.closest && e.target.closest(".map-ctl, .map-tab, .node, .ext")) return;
    const [px, py] = local(e); zoomAt(px, py, st.k * 1.6);
  });
  for (const b of box.querySelectorAll("[data-map]")) b.addEventListener("click", () => {
    const [w, h] = size(), m = b.dataset.map;
    if (m === "in") zoomAt(w / 2, h / 2, st.k * 1.3); else if (m === "out") zoomAt(w / 2, h / 2, st.k / 1.3);
    else if (m === "fit") { fit(); st.user = false; } else { one(); st.user = true; }
  });
  // window resize (also the first display of a hidden tab): while the person has not moved the view, fit to window again
  if (typeof ResizeObserver === "function") new ResizeObserver(() => { if (st.set) { if (st.user) apply(); else fit(); } }).observe(box);
  return {
    // after drawing content of size W × H: fit to window the first time, otherwise keep the view
    // called before the elements are drawn → fit to window only after it (the content extent is measured from what is drawn)
    content(W, H) { st.W = W; st.H = H; st.set = true; if (st.user) apply(); else { fit(); setTimeout(() => { if (!st.user) fit(); }, 0); } },
    fit,
  };
}
const infraMap = mapControl($("infra-canvas"), $("infra-svg"));
$("infra-fit").addEventListener("click", () => { const b = document.querySelector('#infra-canvas [data-map="fit"]'); if (b) b.click(); });

$("infra-list-btn").addEventListener("click", () => {
  const hide = !$("infra-side").hidden;
  setInfraList(!hide);
  try { localStorage.setItem("mtc.infraList", hide ? "0" : "1"); } catch (_e) { /* convenience only */ }
});
function setInfraList(show) {
  $("infra-side").hidden = !show;
  const b = $("infra-list-btn"), label = show ? __("Skrýt seznam zařízení") : __("Zobrazit seznam zařízení");
  b.setAttribute("aria-expanded", show ? "true" : "false");
  b.textContent = show ? "‹" : "›"; b.title = label; b.setAttribute("aria-label", label);
  boxCls("nolist", !show);
}
try { if (localStorage.getItem("mtc.infraList") === "0") setInfraList(false); } catch (_e) { /* convenience only */ }

// --- unified timeline (map, ports, client analysis) -------------------------------------------------------
// One scale everywhere (TAX_PXH px per hour), no period options: now at the top, the past downwards. The axis can be grabbed
// and dragged, scrolled with the wheel or clicked – the time under the line at the top is "where in time I am"; a click on the time returns it
// to now. Events are loaded by days as the axis moves further into the past (o.load), or supplied by the caller
// (setEvents). A time change is reported by o.onTime(ms | null) after a short pause in movement.
const TAX_PXH = 24, TAX_TOP = 24, TAX_GROUP = 14;
function timeAxis(host, o) {
  const id = (k) => (o.prefix ? o.prefix + "-" + k : "");
  const st = { now: Date.now(), off: 0, chunks: new Map(), totals: new Map(), stat: null, timer: null, dragged: false, t: null };
  const maxOff = (o.maxHours || 720) * TAX_PXH;
  host.textContent = "";
  const head = el("div", null, "itl-head"), sum = el("span", "", "muted"); sum.id = id("sum"); head.appendChild(sum);
  const ax = el("div", null, "itl-axis tax-axis"); ax.id = id("axis");
  ax.title = o.title || __("Tažením, kolečkem nebo klikem se posuneš v čase; klik na čas nahoře = zpět na teď");
  const clip = el("div", null, "itl-clip"), move = el("div", null, "itl-move"); move.id = id("move"); clip.appendChild(move);
  const now = el("button", __("TEĎ"), "itl-now"); now.type = "button"; now.id = id("now");
  ax.append(el("div", null, "itl-bar"), clip, now);
  const pop = el("div", null, "itl-pop"); pop.id = id("pop"); pop.hidden = true;
  host.append(head, ax, pop);
  const y = (t) => TAX_TOP + (st.now - t) / 3600000 * TAX_PXH;
  const view = () => Math.max(200, ax.clientHeight || 600);
  const fmt = (t, full) => new Date(t).toLocaleString(LOCALE, full ? { weekday: "short", day: "numeric", month: "numeric", hour: "2-digit", minute: "2-digit" } : { hour: "2-digit", minute: "2-digit" });
  const evs = () => st.stat || [].concat(...st.chunks.values());
  function draw() {
    move.textContent = ""; pop.hidden = true;
    // ticks every 3 hours of local time, a day at midnight
    const d = new Date(st.now); d.setMinutes(0, 0, 0); d.setHours(d.getHours() - d.getHours() % 3);
    const limit = st.now - maxOff / TAX_PXH * 3600000;
    for (let guard = 0; d.getTime() > limit && guard < 400; guard++) {
      const t = d.getTime(), mid = d.getHours() === 0;
      if (st.now - t > 20 * 60000) {
        const lab = el("div", mid ? new Date(t).toLocaleDateString(LOCALE, { weekday: "short", day: "numeric", month: "numeric" }) : fmt(t), "itl-tick" + (mid ? " day" : ""));
        lab.style.top = y(t) + "px"; move.appendChild(lab);
      }
      d.setHours(d.getHours() - 3);
    }
    const rank = { critical: 3, warning: 2, ok: 1, info: 0 }, groups = new Map();
    for (const e of evs()) { const k = Math.round(y(new Date(e.at).getTime()) / TAX_GROUP); if (!groups.has(k)) groups.set(k, []); groups.get(k).push(e); }
    const hm = (e) => new Date(e.at).toLocaleTimeString(LOCALE, { hour: "2-digit", minute: "2-digit" });
    for (const [k, list] of groups) {
      const sev = list.reduce((a, e) => (rank[o.sev(e)] > rank[a] ? o.sev(e) : a), "info");
      const b = el("button", list.length > 1 ? String(list.length) : "", "itl-ev tl-s-" + sev); b.type = "button";
      b.style.top = (k * TAX_GROUP - 9) + "px";
      b.title = list.slice(0, 6).map((e) => `${hm(e)} ${o.text(e)}`).join("\n"); b.setAttribute("aria-label", b.title);
      b.addEventListener("click", (ev) => {
        if (ev && ev.stopPropagation) ev.stopPropagation();
        if (st.dragged) return;                     // the end of a drag is not a click on an event
        pop.textContent = ""; pop.hidden = false;
        pop.style.top = Math.max(30, Math.min(view() - 120, k * TAX_GROUP - st.off + 30)) + "px";
        for (const e of list.slice(0, 8)) { const row = el("div", null, "itl-row tl-s-" + o.sev(e)); row.append(el("time", hm(e)), el("span", o.text(e))); pop.appendChild(row); }
        if (list.length > 8) pop.appendChild(el("div", __`a dalších ${list.length - 8}`, "muted"));
        const go = el("button", __("Posunout osu sem"), "ux-link"); go.type = "button";
        go.addEventListener("click", () => scrub(y(new Date(list[0].at).getTime()) - TAX_TOP, true));
        pop.appendChild(go);
        if (o.onEvent) o.onEvent(list, pop);
      });
      move.appendChild(b);
    }
    const total = st.stat ? st.stat.length : [...st.totals.values()].reduce((a, n) => a + n, 0);
    sum.textContent = total ? __`${total} událostí` : __("bez událostí");
  }
  function place() {
    move.style.transform = `translateY(${-Math.round(st.off)}px)`;
    const t = st.off < 1 ? null : st.now - st.off / TAX_PXH * 3600000;
    now.textContent = t ? fmt(t, st.off > 20 * TAX_PXH) + "  ✕" : __("TEĎ");
    now.className = "itl-now" + (t ? " past" : "");
    now.title = t ? __("Zpět na současný stav") : "";
  }
  function ensure() {
    if (!o.load) return;
    const need = Math.min(maxOff, st.off + view()) / TAX_PXH;
    for (let k = 0; k * 24 < need; k++) {
      if (st.chunks.has(k)) continue;
      st.chunks.set(k, []);
      const mine = st.chunks;
      o.load(k * 24).then((d) => {
        if (st.chunks !== mine) return;
        st.chunks.set(k, d.events || []); st.totals.set(k, d.total || (d.events || []).length); draw();
      }).catch(() => { /* the axis stays without events */ });
    }
  }
  function fire() {
    const t = st.off < 1 ? null : Math.round((st.now - st.off / TAX_PXH * 3600000) / 60000) * 60000;
    if (t === st.t) return;
    st.t = t; if (o.onTime) o.onTime(t);
  }
  function scrub(off, now_) {
    st.off = Math.max(0, Math.min(maxOff, off)); pop.hidden = true;
    place(); ensure();
    clearTimeout(st.timer);
    if (now_) fire(); else st.timer = setTimeout(fire, 180);
  }
  function live() { clearTimeout(st.timer); st.off = 0; st.now = Date.now(); place(); draw(); st.t = undefined; fire(); }
  now.addEventListener("click", (e) => { if (e && e.stopPropagation) e.stopPropagation(); if (st.off) live(); });
  let y0 = null, off0 = 0;
  ax.addEventListener("pointerdown", (e) => {
    if (e.button || (e.target && e.target.closest && e.target.closest(".itl-ev, .itl-now"))) return;
    y0 = e.clientY; off0 = st.off; st.dragged = false;
  });
  ax.addEventListener("pointermove", (e) => {
    if (y0 == null) return;
    const dy = e.clientY - y0;
    if (!st.dragged && Math.abs(dy) < 4) return;
    if (!st.dragged) { st.dragged = true; ax.classList.add("grabbing"); try { ax.setPointerCapture(e.pointerId); } catch (_e) { /* convenience only */ } }
    scrub(off0 - dy);                               // dragging up = into the past (the axis content moves up under the line)
  });
  const end = (e) => {
    if (y0 == null) return;
    // a click without a drag: the time under the cursor moves under the line
    if (!st.dragged && e && e.type === "pointerup" && typeof ax.getBoundingClientRect === "function") {
      const r = ax.getBoundingClientRect(); scrub(st.off + (e.clientY - r.top - TAX_TOP), true);
    }
    y0 = null; ax.classList.remove("grabbing"); setTimeout(() => { st.dragged = false; }, 0);
  };
  ax.addEventListener("pointerup", end); ax.addEventListener("pointercancel", end);
  ax.addEventListener("wheel", (e) => { if (e.preventDefault) e.preventDefault(); scrub(st.off + (e.deltaMode === 1 ? e.deltaY * 20 : e.deltaY) / 2); }, { passive: false });
  place(); draw(); ensure();
  return {
    // new events from the caller (without o.load)
    setEvents(list) { st.stat = list || []; draw(); },
    // reload (another device, new events); the position on the axis stays
    reload() { if (!st.off) st.now = Date.now(); st.chunks = new Map(); st.totals = new Map(); draw(); place(); ensure(); },
    live, time: () => (st.t == null ? null : st.t),
    // the time under the line right now (also during movement, before it is reported)
    at: () => (st.off < 1 ? null : Math.round((st.now - st.off / TAX_PXH * 3600000) / 60000) * 60000),
    // move to a time (ms) without waiting – for the "what happened then" click-through
    go(t) { scrub((st.now - t) / 3600000 * TAX_PXH, true); },
  };
}

// --- timeline next to the map: site events on a vertical axis (now at the top), a click highlights the device in the map ------
// The axis can be grabbed and moved (or with the wheel): the blue line stays, the time moves under it. The map then shows the state
// of that time – what was offline, which alerts were open, the state of measured links. Topology and clients stay today's.
const itl = { at: null, state: null, ax: null, cats: null };
function itlShow(on) {
  $("infra-tl").hidden = !on; $("infra-tl-on").checked = on;
  boxCls("notl", !on);
  const b = $("infra-tl-btn"), label = on ? __("Skrýt časovou osu") : __("Zobrazit časovou osu");
  b.setAttribute("aria-pressed", on ? "true" : "false"); b.title = label; b.setAttribute("aria-label", label);
}
function itlToggle(on) {
  itlShow(on);
  try { localStorage.setItem("mtc.infraTl", on ? "1" : "0"); } catch (_e) { /* convenience only */ }
  if (on) loadInfraTimeline();
  setTimeout(() => infraMap.fit(), 0);
}
$("infra-tl-on").addEventListener("change", () => itlToggle($("infra-tl-on").checked));
$("infra-tl-btn").addEventListener("click", () => itlToggle($("infra-tl").hidden));

// map over the whole area (below the header): the device list and the timeline keep their own buttons, so the three
// can be combined – everything, only the map with the timeline, only the map… Esc or the button returns it.
// layout flags of the map frame (className, not classList – the same in the browser and in the UI test)
function boxCls(name, on) {
  const b = $("infra-box"), set = new Set(String(b.className || "").split(/\s+/).filter(Boolean));
  if (on) set.add(name); else set.delete(name);
  b.className = [...set].join(" ");
}
function mapFullOn() { return String($("infra-box").className || "").split(/\s+/).includes("full"); }
function mapFull(on) {
  boxCls("full", on);
  const b = $("infra-full-btn"), label = on ? __("Zmenšit mapu zpět") : __("Mapa přes celou plochu");
  b.setAttribute("aria-pressed", on ? "true" : "false"); b.textContent = on ? "✕" : "⛶"; b.title = label; b.setAttribute("aria-label", label);
  setTimeout(() => infraMap.fit(), 0);
}
$("infra-full-btn").addEventListener("click", () => mapFull(!mapFullOn()));
try { if (localStorage.getItem("mtc.infraTl") === "0") itlShow(false); } catch (_e) { /* convenience only */ }

// The axis next to the map shows only what concerns the map: topology changes (a device or a link connected elsewhere,
// appeared, disappeared) and map alerts (device / link down, loop, STP). With clients or other devices shown in the map
// also their connecting and disconnecting – nothing else (port speed, CPU, configuration changes belong elsewhere).
function itlCats() {
  const c = ["topo"];
  if (mapClientsOn()) c.push("client");
  if ($("infra-ext").checked) c.push("ext");
  return c.join(",");
}
const itlClientOk = (e) => e.cat !== "client" || !mapTopo() || (e.wifi ? mapf.wifi : mapf.wired);
// map filters changed what belongs on the axis → load it again
function itlSync() {
  const k = itlCats() + (mapTopo() ? `|${mapf.wired}|${mapf.wifi}` : "");
  if (itl.cats === k) return;
  const first = itl.cats == null; itl.cats = k;
  if (!first && itl.ax && !$("infra-tl").hidden) itl.ax.reload();
}

async function loadInfraTimeline() {
  if ($("infra-tl").hidden || !tenantId || !siteId()) return;
  itl.cats = null; itlSync();
  if (itl.ax) return itl.ax.reload();
  itl.ax = timeAxis($("itl-host"), {
    prefix: "itl", title: __("Tažením, kolečkem nebo klikem se vrátíš v čase – mapa ukáže tehdejší stav"),
    load: (back) => api("GET", `/tenants/${tenantId}/sites/${siteId()}/timeline?hours=24${back ? "&back=" + back : ""}&limit=3000&cats=${itlCats()}`)
      .then((d) => ({ ...d, events: (d.events || []).filter(itlClientOk) })),
    text: (e) => (e.device && e.cat !== "topo" ? e.device + ": " : "") + tlText(e), sev: (e) => e.sev,
    onTime: (t) => (t ? itlLoadState(t) : itlLive()),
    onEvent: (evs, pop) => {
      itlHighlight(evs.map((e) => e.device_id).filter(Boolean));
      const go = el("button", __("Co se dělo kolem (±5 min)"), "ux-link"); go.type = "button";
      go.addEventListener("click", () => {
        tl.device = ""; tl.mac = ""; tl.macName = ""; tl.cats = new Set(TL_CATS.map((c) => c[0]));
        tl.until = new Date(new Date(evs[0].at).getTime() + 5 * 60000).toISOString(); tl.minutes = 10;
        openSub("activity", "tl");
      });
      pop.appendChild(go);
    },
  });
}

function itlHighlight(ids) {
  for (const n of $("infra-svg").querySelectorAll ? $("infra-svg").querySelectorAll(".node.hl") : []) n.classList.remove("hl");
  for (const id of ids) {
    const n = $("infra-svg").querySelector ? $("infra-svg").querySelector(`.node[data-dev="${id}"]`) : null;
    if (n) n.classList.add("hl");
  }
}

function itlLive() {
  if (itl.ax && itl.ax.time() != null) return itl.ax.live();     // the axis reports the return and calls itlLive again
  itl.at = null; itl.state = null;
  if (infraData) renderInfra();
}
// the map at time t (ms): device state, alerts and measured links from that time; without t = the time under the axis line
async function itlLoadState(t) {
  t = t || (itl.ax && itl.ax.at());
  if (!t) return itlLive();
  itl.at = t;
  let s;
  try { s = await api("GET", `/tenants/${tenantId}/sites/${siteId()}/infra-at?at=${encodeURIComponent(new Date(t).toISOString())}`); } catch (_e) { return; }
  if (itl.at !== t) return;                        // it moved elsewhere in the meantime
  itl.state = s;
  if (infraData) renderInfra();
}
// projects the past state into the map data (or restores the live one): device state and measured links
function itlApply() {
  const s = itl.at ? itl.state : null;
  for (const n of infraData.nodes) {
    if (n.kind === "hub" || !n.id) continue;
    if (n.liveState === undefined) n.liveState = n.state;
    n.state = !s ? n.liveState : s.offline.includes(n.id) ? "offline" : n.liveState === "offline" ? "adopted" : n.liveState;
  }
  for (const l of Object.values(infraWl)) {
    if (!l.live) l.live = { state: l.state, score: l.score, why: l.why };
    if (s) { l.state = s.links[l.id] || "unknown"; l.score = null; l.why = []; } else Object.assign(l, l.live);
  }
  // the topology snapshot has the device state per 5 minutes; an open "offline" alert is more precise
  if (s && s.infra) for (const n of s.infra.nodes) if (s.offline.includes(n.id)) n.state = "offline";
  return s;
}
let infraWl = {};
// the site's wireless links by device pair – for the map and the topology
async function loadWlMap() {
  infraWl = {};
  try { for (const l of (await api("GET", `/tenants/${tenantId}/sites/${siteId()}/links`)).links || []) infraWl[[l.a.device_id, l.b.device_id].sort().join("|")] = l; } catch (_e) { /* the map works without them too */ }
}
const wlOf = (a, b) => infraWl[[a, b].sort().join("|")];
const wlTitle = (l) => [wlForeign(l) ? __`Cizí úsek ${l.name} (přes nespravované zařízení, měřeno pingem)` : __`Bezdrátový spoj ${l.name}`, (WL_STATE[l.state] || l.state) + (l.score != null ? ` · ${l.score}` : ""), ...(l.why || []).map((w) => wlWhy(w)), __("Kliknutím otevřeš kartu spoje.")].join("\n");
function openLink(id) { wl.sel = id; wl.data = null; openSub("links", "links"); }
async function loadInfra() {
  try { infraData = await api("GET", `/tenants/${tenantId}/sites/${siteId()}/infra`); } catch (e) { return msg(e.message, true); }
  // wireless links: the line in the map gets a colour by state and opens the link card
  await loadWlMap();
  renderInfra();
  loadInfraTimeline();
}
$("infra-ext").addEventListener("change", () => { if (infraData) renderInfra(); });
$("infra-clients").addEventListener("change", () => {
  try { localStorage.setItem("mtc.infraClients", $("infra-clients").checked ? "1" : ""); } catch (_e) { /* convenience only */ }
  if (infraData) renderInfra();
});
try { $("infra-clients").checked = localStorage.getItem("mtc.infraClients") === "1"; } catch (_e) { /* convenience only */ }
const INFRA_CLIENTS_MAX = 10;  // per device; the rest as "+N more"

// The map has two views of the same tree: Infrastructure (devices only, cards with ports on the left) and Topology
// (with clients too, filters on the left). Client filters: a checked type = shown; for networks and Wi-Fi nothing checked = all.
const mapf = { mode: "infra", wired: true, wifi: true, vlans: new Set(), ssids: new Set(), states: new Set(), labels: { port: true, signal: true } };
try { if (localStorage.getItem("mtc.mapMode") === "topo") mapf.mode = "topo"; } catch (_e) { /* convenience only */ }
const mapTopo = () => mapf.mode === "topo";
const mapClientsOn = () => mapTopo() || $("infra-clients").checked;
const mapVlan = (c) => (c.vlan ? String(c.vlan) : "");
function mapClientOk(c) {
  if (!mapTopo()) return true;
  if (c.ssid ? !mapf.wifi : !mapf.wired) return false;
  if (mapf.vlans.size && !mapf.vlans.has(mapVlan(c))) return false;
  if (mapf.ssids.size && !(c.ssid && mapf.ssids.has(c.ssid))) return false;
  return true;
}
const mapDevDim = (n) => mapTopo() && mapf.states.size === 1 && !mapf.states.has(n.state === "offline" ? "offline" : "online");
function mapSetMode(mode) {
  mapf.mode = mode;
  try { localStorage.setItem("mtc.mapMode", mode); } catch (_e) { /* convenience only */ }
  if (infraData) renderInfra(); else renderMapSide();
}
function renderMapSide() {
  segmented($("map-mode"), [["topo", __("Topologie")], ["infra", __("Infrastruktura")]], mapf.mode, mapSetMode);
  $("map-mode").className = "seg map-mode";
  const topo = mapTopo(), box = $("map-filters");
  $("infra-clients-row").hidden = topo; $("infra-list").hidden = topo; box.hidden = !topo;
  box.textContent = "";
  if (!topo || !infraData) return;
  const shown = infraShown();
  const devs = shown.nodes.filter((n) => n.kind !== "hub"), cls = shown.nodes.flatMap((n) => n.clients || []);
  const count = (arr, f) => { const m = new Map(); for (const x of arr) { const k = f(x); if (k != null) m.set(k, (m.get(k) || 0) + 1); } return [...m.entries()].sort((a, b) => String(a[0]).localeCompare(String(b[0]), undefined, { numeric: true })); };
  const group = (title, rows) => {
    if (!rows.length) return;
    const f = el("div", null, "facet"); f.appendChild(el("div", title, "facet-h"));
    for (const [label, n, on, toggle] of rows) {
      const l = el("label", null, "facet-row"), i = el("input"); i.type = "checkbox"; i.checked = on;
      i.addEventListener("change", () => { toggle(i.checked); renderInfra(); });
      l.append(i, el("span", n == null ? label : `${label} (${n})`)); f.appendChild(l);
    }
    box.appendChild(f);
  };
  const setOf = (set, k) => (on) => { if (on) set.add(k); else set.delete(k); };
  group(__("Stav zařízení"), [[__("Online"), devs.filter((n) => n.state !== "offline").length, mapf.states.has("online"), setOf(mapf.states, "online")],
                               [__("Offline"), devs.filter((n) => n.state === "offline").length, mapf.states.has("offline"), setOf(mapf.states, "offline")]]);
  group(__("Klienti"), [[__("Drátoví"), cls.filter((c) => !c.ssid).length, mapf.wired, (on) => { mapf.wired = on; }],
                         ["Wi-Fi", cls.filter((c) => c.ssid).length, mapf.wifi, (on) => { mapf.wifi = on; }]]);
  group(__("Sítě (VLAN)"), count(cls, mapVlan).map(([v, n]) => [v ? `VLAN ${v}` : __("bez VLAN"), n, mapf.vlans.has(v), setOf(mapf.vlans, v)]));
  group(__("Wi-Fi sítě"), count(cls, (c) => c.ssid || null).map(([v, n]) => [v, n, mapf.ssids.has(v), setOf(mapf.ssids, v)]));
  group(__("Popisky"), [[__("Port u klienta"), null, mapf.labels.port, (on) => { mapf.labels.port = on; }],
                         [__("Signál a síť u Wi-Fi klientů"), null, mapf.labels.signal, (on) => { mapf.labels.signal = on; }]]);
  if (mapf.vlans.size || mapf.ssids.size || mapf.states.size || !mapf.wired || !mapf.wifi) {
    const clr = el("button", __("Zrušit filtry"), "ux-link"); clr.type = "button";
    clr.addEventListener("click", () => { mapf.vlans.clear(); mapf.ssids.clear(); mapf.states.clear(); mapf.wired = mapf.wifi = true; renderInfra(); });
    box.appendChild(clr);
  }
}

function miniPorts(ports) {
  const strip = el("div", null, "strip");
  const rows = ports.length > 8 ? 2 : 1;
  strip.style.gridTemplateRows = `repeat(${rows}, 7px)`;
  for (const p of ports) { const q = el("span", null, "pp " + p.cls); q.title = p.name; strip.appendChild(q); }
  return strip;
}

// what the map is drawing right now: live data, or when time travelling the snapshot of that time (topology + clients connected then)
const infraShown = () => (itl.at && itl.state && itl.state.infra ? itl.state.infra : infraData);
function renderInfra() {
  itlSync();
  const warn = $("infra-warn"); warn.textContent = "";
  const past = itlApply();
  const d = infraShown();
  if (past) {
    // the past state: instead of today's alerts what applied then
    const b = el("div", null, "banner info hist"), al = past.alerts || [];
    const when = new Date(past.at).toLocaleString(LOCALE, { weekday: "short", day: "numeric", month: "numeric", hour: "2-digit", minute: "2-digit" });
    b.append(el("b", "◷ " + __`Stav k ${when}`), document.createTextNode(" · " + (al.length ? __`${past.offline.length} zařízení offline, ${al.length} otevřených upozornění` : __("bez otevřených upozornění"))
      + " · " + (past.infra ? __`topologie, porty a klienti jsou z té doby (snímek z ${new Date(past.infra.snapshot_at).toLocaleString(LOCALE, { day: "numeric", month: "numeric", hour: "2-digit", minute: "2-digit" })})`
        : __("z té doby ještě není uložený snímek – topologie a klienti jsou dnešní")) + " "));
    const back = el("button", __("Zpět na teď"), "ux-link"); back.type = "button"; back.addEventListener("click", () => itlLive());
    b.appendChild(back);
    b.title = al.slice(0, 12).map((a) => `${a.device}: ${a.message}`).join("\n");
    warn.appendChild(b);
  }
  for (const w of past ? [] : d.warnings) {
    const b = el("div", null, "banner " + (w.severity === "warning" ? "warn" : "info"));
    b.append(el("b", w.severity === "warning" ? "⚠ " : "ⓘ "), document.createTextNode(w.text));
    warn.appendChild(b);
  }
  // seznam vlevo
  const list = $("infra-list"); list.textContent = "";
  for (const n of d.nodes) {
    if (n.kind === "hub") continue;  // an unmanaged switch only in the tree
    const c = el("div", null, "infra-dev" + (n.state === "offline" ? " offline" : ""));
    const head = el("div", null, "row1");
    head.append(el("b", n.label), el("span", n.model || "", "muted"));
    c.appendChild(head);
    if (n.ports.length) c.appendChild(miniPorts(n.ports));
    const foot = el("div", null, "row2 muted");
    foot.append(el("span", (n.version || "").split(" ")[0]),
                el("span", [n.poe_w ? `PoE ${n.poe_w} W` : "", `CPU ${n.cpu != null ? n.cpu + " %" : "–"}`, `RAM ${n.mem != null ? n.mem + " %" : "–"}`].filter(Boolean).join(" · ")));
    c.appendChild(foot);
    // device clients with MAC (expanded by a click on the count)
    const cl = n.clients || [];
    if (cl.length) {
      const t = el("button", `👥 ${cl.length} ${cl.length === 1 ? __("klient") : cl.length < 5 ? __("klienti") : __("klientů")}`, "linkbtn infra-ccount");
      t.type = "button";
      const ul = el("ul", null, "infra-clients"); ul.hidden = true;
      for (const x of cl) {
        const li = el("li", null, "clickable");
        li.append(clientAvatar(x, "sm"), el("span", clientName(x), "nm"), el("span", x.mac, "mono muted"),
                  el("span", x.ssid || x.port || "", "muted"));
        li.title = [x.vendor, x.ip, x.vlan ? "VLAN " + x.vlan : "", x.note].filter(Boolean).join(" · ");
        li.addEventListener("click", (ev) => { if (ev.stopPropagation) ev.stopPropagation(); openClient(x); });
        withCtx(li, clientName(x), () => clientMenu(x));
        ul.appendChild(li);
      }
      t.addEventListener("click", (ev) => { if (ev.stopPropagation) ev.stopPropagation(); ul.hidden = !ul.hidden; });
      c.append(t, ul);
    }
    c.addEventListener("click", () => openDetail(n.id));
    list.appendChild(c);
  }
  drawInfra();
}

function drawInfra() {
  const d = infraShown(), svg = $("infra-svg"); svg.textContent = "";
  const NW = 250, NH = 66, GX = 76, LV = 180, WH = 56, TOP = 20, EW = 172, EH = 40;
  const showExt = $("infra-ext").checked;
  const byId = {}, kids = {};
  for (const n of d.nodes) { byId[n.id] = n; kids[n.id] = []; }
  for (const n of d.nodes) if (n.parent && byId[n.parent]) kids[n.parent].push(n);
  if (showExt) {
    // unmanaged neighbours as tree leaves; neighbours on the WAN port are represented by the WAN card
    const wanPorts = new Set(d.wans.map((w) => `${w.device_id}|${w.port}`));
    d.externals.filter((e) => byId[e.parent] && !wanPorts.has(`${e.parent}|${e.port}`)).slice(0, 80).forEach((e, k) => {
      kids[e.parent].push({ id: "ext" + k, ext: true, label: e.label, platform: e.platform, parent_port: e.port,
                            level: byId[e.parent].level + 1, parent: e.parent });
    });
  }
  renderMapSide();
  if (mapClientsOn()) {
    // clients as leaves under their device (port / SSID on the link), at most INFRA_CLIENTS_MAX per device
    const cap = mapTopo() ? INFRA_CLIENTS_MAX * 3 : INFRA_CLIENTS_MAX;
    for (const n of d.nodes) {
      const cl = (n.clients || []).filter(mapClientOk);
      cl.slice(0, cap).forEach((c, k) => kids[n.id].push({ id: `cl-${n.id}-${k}`, client: c, parent_port: c.port,
        level: n.level + 1, parent: n.id }));
      if (cl.length > cap) kids[n.id].push({ id: `clm-${n.id}`, more: cl.length - cap, dev: n,
        level: n.level + 1, parent: n.id });
    }
  }
  const leaf = (x) => x.ext || x.client || x.more;
  const all = [...d.nodes, ...Object.values(kids).flat().filter(leaf)];
  for (const n of all) kids[n.id] = kids[n.id] || [];
  // layout: leaves get columns, the parent is in the middle above the children
  let slot = 0;
  const pos = {};
  const place = (n) => {
    const ch = kids[n.id];
    if (!ch.length) { pos[n.id] = slot; slot += leaf(n) ? 0.7 : 1; return; }
    ch.forEach(place);
    pos[n.id] = (pos[ch[0].id] + pos[ch[ch.length - 1].id]) / 2;
  };
  const roots = d.nodes.filter((n) => !n.parent || !byId[n.parent]);
  roots.forEach((r) => { place(r); slot += 0.3; });
  const wanRoot = d.wans.length ? 1 : 0;
  const levels = Math.max(0, ...all.map((n) => n.level));
  const W = Math.max(slot, Math.max(1, d.wans.length) * 1.5) * (NW + GX) + 60;
  const H = TOP + wanRoot * (WH + 90) + (levels + 1) * LV;
  svg.setAttribute("width", W); svg.setAttribute("height", H); svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  infraMap.content(W, H);
  const cx = (n) => 60 + pos[n.id] * (NW + GX) + NW / 2;
  const y = (n) => TOP + wanRoot * (WH + 90) + n.level * LV;
  const g = (cls) => svgEl("g", cls ? { class: cls } : {});
  const num = (p) => String(p || "").replace(/^\D+/, "") || (p ? String(p).slice(0, 12) : "?");   // a renamed port without a number → name
  const badge = (x0, y0, text, kind) => {
    const b = g("pbadge " + kind);
    b.appendChild(svgEl("rect", { x: x0 - 30, y: y0 - 14, width: 60, height: 28, rx: 7 }));
    b.appendChild(svgEl("rect", { x: x0 - 26, y: y0 - 10, width: 20, height: 20, rx: 5, class: "ico" }));
    b.appendChild(svgEl("text", { x: x0 - 16, y: y0 + 5, class: "icot" }, kind === "wan" ? "◎" : kind === "down" ? "↓" : "↑"));
    b.appendChild(svgEl("text", { x: x0 + 12, y: y0 + 5, class: "pnum" }, text));
    return b;
  };
  const curve = (x1, y1, x2, y2, cls) => svgEl("path", { d: `M${x1},${y1} C${x1},${(y1 + y2) / 2} ${x2},${(y1 + y2) / 2} ${x2},${y2}`, class: "link " + cls });
  const links = g(), nodes = g();
  svg.append(links, nodes);
  // WAN on top
  const root = roots[0];
  d.wans.forEach((w, k) => {
    const host = byId[w.device_id] || root;
    const n = d.wans.length;
    const wx = cx(host) + (k - (n - 1) / 2) * 360, wy = TOP;
    const card = g("wan" + (w.active ? "" : " standby"));
    card.appendChild(svgEl("rect", { x: wx - 160, y: wy, width: 320, height: WH, rx: 10, class: "card" }));
    card.appendChild(svgEl("text", { x: wx - 144, y: wy + 23, class: "title" }, w.upstream ? __("Brána lokality · mimo správu") : `WAN · ${w.interface || "?"}`));
    card.appendChild(svgEl("text", { x: wx - 144, y: wy + 43, class: "sub" }, w.upstream ? __`výchozí brána ${w.gateway || "?"}` :
      `${w.address || __("bez adresy")}${w.gateway ? " → " + w.gateway : ""}${w.dhcp ? " (DHCP)" : ""}`));
    card.appendChild(svgEl("text", { x: wx + 144, y: wy + 23, class: "stat " + (w.upstream ? "muted" : w.active ? "ok" : "muted") },
      w.upstream ? "" : w.active ? __("aktivní") : __("záloha")));
    if (w.distance) card.appendChild(svgEl("text", { x: wx + 144, y: wy + 43, class: "stat muted" }, `distance ${w.distance}`));
    nodes.appendChild(card);
    const px = cx(host) + (k - (n - 1) / 2) * 70, py = y(host) - 26;
    if (w.port) {
      links.appendChild(curve(wx, wy + WH, px, py - 14, w.active ? "up" : "standby"));
      nodes.appendChild(badge(px, py, num(w.port), "wan"));
    } else links.appendChild(curve(wx, wy + WH, px, y(host), w.upstream ? "ext" : w.active ? "up" : "standby"));
  });
  for (const n of all) {
    const x = cx(n), top = y(n);
    const ch = kids[n.id];
    ch.forEach((c, k) => {
      const bx = x + (k - (ch.length - 1) / 2) * 70, by = top + NH + 26;
      // from an unmanaged switch node a foreign segment leads to the child (measured by the device above the switch)
      const up = n.kind === "hub" && n.guess ? wlOf(n.parent, c.id) : null;
      const wlk = leaf(c) ? null : wlForeign(up) ? up : n.kind === "hub" ? null : wlOf(n.id, c.id);
      const mark = wlForeign(wlk) ? "⇄" : "≋";
      const xw = n.xt && n.xt.type === "link" && !leaf(c) ? " wless s-" + (n.xt.bad ? "degraded" : "ok") : "";   // behind a foreign link node there is air
      const cv = curve(bx, by + 14, cx(c), leaf(c) ? y(c) : y(c) - 40, (leaf(c) ? (c.client ? "client" : "ext") : c.state === "offline" ? "down" : "up") + (wlk ? " wless s-" + wlk.state : xw));
      links.appendChild(cv);
      if (wlk) {
        // a wider invisible line = a comfortable click target; a label with the link state
        const hit = curve(bx, by + 14, cx(c), y(c) - 40, "hit");
        hit.appendChild(svgEl("title", {}, wlTitle(wlk)));
        hit.addEventListener("click", (e) => { e.stopPropagation(); openLink(wlk.id); });
        links.appendChild(hit);
        nodes.appendChild(svgEl("text", { x: (bx + cx(c)) / 2, y: (by + 14 + y(c) - 40) / 2 + 4, class: "wl-mark s-" + wlk.state }, mark));
      }
      const fromHub = n.kind === "hub";
      if (!c.more && !fromHub && !(c.client && mapTopo() && !mapf.labels.port)) nodes.appendChild(badge(bx, by, (wlk && !wlForeign(wlk)) || (c.client && c.client.ssid) ? "≋" : num(c.parent_port), "down"));
      if (!leaf(c) && c.kind !== "hub") nodes.appendChild(badge(cx(c), y(c) - 26, wlk && !wlForeign(wlk) ? "≋" : c.uplink_port ? num(c.uplink_port) : "?", "up"));
    });
    if (n.client) {
      // client: avatar (logo / icon / vendor initials), name and MAC
      const c = n.client, pill = g("client");
      pill.appendChild(svgEl("title", {}, [clientName(c), c.mac, c.vendor, c.ip, c.ssid ? `${c.ssid} ${c.signal || ""}` : c.port].filter(Boolean).join("\n")));
      pill.appendChild(svgEl("rect", { x: x - EW / 2, y: top, width: EW, height: EH + 6, rx: 8 }));
      if (c.logo) pill.appendChild(svgEl("image", { href: logoUrl(c.logo), x: x - EW / 2 + 6, y: top + 7, width: 32, height: 32, preserveAspectRatio: "xMidYMid meet" }));
      else {
        const cav = svgEl("circle", { cx: x - EW / 2 + 22, cy: top + 23, r: 15, class: "cav-c" });
        // colour by vendor via CSSOM (the style attribute is blocked by the CSP)
        if (cav.style && cav.style.setProperty) cav.style.setProperty("--h", String(vendorHue(c.vendor_key || c.vendor)));
        pill.appendChild(cav);
        pill.appendChild(svgEl("text", { x: x - EW / 2 + 22, y: top + 28, class: c.icon ? "cav-e" : "cav-t" },
          c.icon && CLIENT_ICONS[c.icon] ? CLIENT_ICONS[c.icon] : vendorInitials(c.vendor)));
      }
      pill.appendChild(svgEl("text", { x: x - EW / 2 + 44, y: top + 20, class: "t1 l" }, shortName(clientName(c), 14)));
      const sig = mapTopo() && mapf.labels.signal && c.ssid ? parseInt(c.signal, 10) : NaN;
      if (Number.isNaN(sig)) pill.appendChild(svgEl("text", { x: x - EW / 2 + 44, y: top + 36, class: "t2 l mono" }, c.mac));
      else pill.appendChild(svgEl("text", { x: x - EW / 2 + 44, y: top + 36, class: "t2 l sig-" + (sig < -75 ? "bad" : sig < -67 ? "warn" : "ok") }, shortName(`${sig} dBm · ${c.ssid}`, 20)));
      pill.addEventListener("click", () => openClient(c));
      nodes.appendChild(pill);
      continue;
    }
    if (n.more) {
      const pill = g("ext more");
      pill.appendChild(svgEl("rect", { x: x - EW / 2, y: top, width: EW, height: EH, rx: 8 }));
      pill.appendChild(svgEl("text", { x, y: top + 25, class: "t1" }, __`+ ${n.more} dalších klientů`));
      pill.addEventListener("click", () => { $("clients-filter").value = n.dev.label || ""; openSub("clients", "clients"); });
      nodes.appendChild(pill);
      continue;
    }
    if (n.ext) {
      const pill = g("ext");
      pill.appendChild(svgEl("rect", { x: x - EW / 2, y: top, width: EW, height: EH, rx: 8 }));
      pill.appendChild(svgEl("text", { x, y: top + 17, class: "t1" }, shortName(n.label || "?", 18)));
      pill.appendChild(svgEl("text", { x, y: top + 32, class: "t2" }, n.platform ? shortName(n.platform, 20) : __("nespravované")));
      nodes.appendChild(pill);
      continue;
    }
    if (n.kind === "hub" && n.xt) {
      // a foreign device (read-only): an airOS wireless link or a device read via SNMP; a click opens the link card / the list
      const t = n.xt, link = t.type === "link", box = g("hub xt clickable" + (t.bad ? " bad" : ""));
      box.appendChild(svgEl("title", {}, extMapTitle(t)));
      box.appendChild(svgEl("rect", { x: x - NW / 2, y: top + 8, width: NW, height: NH - 16, rx: 10, class: "card" }));
      box.appendChild(svgEl("text", { x, y: top + 31, class: "title c" }, shortName(extIcon(t) + t.label, 22)));
      box.appendChild(svgEl("text", { x, y: top + 48, class: "sub c" }, shortName(extMapSub(t), 30)));
      box.addEventListener("click", () => extMapOpen(t));
      nodes.appendChild(box);
      continue;
    }
    if (n.kind === "hub") {
      // an unmanaged switch / network: devices see each other on it (MNDP), direct links cannot be determined
      const hub = g("hub");
      const ncl = (n.clients || []).length;
      // why the estimate came about: proof from the MAC tables (clients between devices over several inventories) or more devices behind a port
      const why = n.why || {}, whyTxt = [
        why.shared ? __`Důkaz: ${why.shared} klientů vidí rodič na portu ${why.port} a zároveň spravované zařízení na svém portu nahoru – několik inventur po sobě.` : "",
        why.kids > 1 ? __`Za portem ${why.port} je ${why.kids} spravovaných zařízení vedle sebe.` : ""].filter(Boolean).join("\n");
      hub.appendChild(svgEl("title", {}, n.guess
        ? __("Na tomto portu visí spravované zařízení i drátoví klienti zároveň – mezi nimi je něco, co větví\n(nespravovaný switch, cizí bezdrátový spoj). Controller ho nevidí, jen odvodil z tabulek MAC adres.") + (whyTxt ? "\n\n" + whyTxt : "")
        : __("Zařízení se vidí na stejném portu – je mezi nimi nespravovaný switch nebo síť.\nPro přesnou mapu zapni LLDP.")));
      hub.appendChild(svgEl("rect", { x: x - NW / 2, y: top + 8, width: NW, height: NH - 16, rx: 10, class: "card" }));
      if (n.guess && n.parent && n.parent_port) {
        hub.setAttribute("class", "hub clickable");
        hub.addEventListener("click", (ev) => wlWatchMenu(ev, n.parent, n.parent_port, n.members.filter((m) => m !== n.parent)));
      }
      hub.appendChild(svgEl("text", { x, y: top + 31, class: "title c" }, n.guess ? __("⇄ nespravovaný switch") : __("⇄ nespravovaný switch / síť")));
      hub.appendChild(svgEl("text", { x, y: top + 48, class: "sub c" }, n.guess
        ? __`odhad · ${n.members.length - 1} zařízení` + (ncl ? __`, ${ncl} klientů` : "")
        : __`propojuje ${n.members.length} zařízení`));
      nodes.appendChild(hub);
      continue;
    }
    const card = g("node" + (n.state === "offline" ? " offline" : "") + (mapDevDim(n) ? " dim" : "") + (n.uncertain ? " uncertain" : ""));
    if (n.id) card.setAttribute("data-dev", n.id);
    card.appendChild(svgEl("title", {}, [n.label, n.model, n.version, n.stp_root ? __`STP root, priorita ${n.stp_priority ?? "?"}` : "",
                                         n.poe_w ? `PoE ${n.poe_w} W` : "",
                                         n.uncertain === "stale" ? __("Při poslední inventuře nevrátil sousedy – mapa drží poslední známé zapojení")
                                           : n.uncertain === "held" ? __("Zapojení se možná změnilo – mapa ho potvrdí, až vyjde několikrát po sobě stejně") : ""].filter(Boolean).join("\n")));
    card.appendChild(svgEl("rect", { x: x - NW / 2, y: top, width: NW, height: NH, rx: 10, class: "card" }));
    card.appendChild(svgEl("circle", { cx: x - NW / 2 + 16, cy: top + 22, r: 5, class: "dot " + (n.state || "") }));
    // below the state: a full dot = managed (the controller configures it), a ring = monitored only
    if (n.controlled !== undefined && n.role !== "hub") {
      const m = svgEl("circle", { cx: x - NW / 2 + 16, cy: top + 43, r: 4, class: "mg " + (n.controlled ? "full" : "watch") });
      m.appendChild(svgEl("title", {}, n.controlled ? __("Řízené – controller nastavuje porty, VLAN, NTP a Wi-Fi") : __("Sledované – controller jen čte")));
      card.appendChild(m);
    }
    card.appendChild(svgEl("text", { x: x - NW / 2 + 28, y: top + 27, class: "title" }, shortName(n.label, 18)));
    card.appendChild(svgEl("text", { x: x - NW / 2 + 28, y: top + 48, class: "sub" }, shortName(n.model || n.role || "", 20)));
    card.appendChild(svgEl("text", { x: x + NW / 2 - 12, y: top + 27, class: "stat" }, n.cpu != null ? `${n.cpu} % CPU` : ""));
    card.appendChild(svgEl("text", { x: x + NW / 2 - 12, y: top + 48, class: "stat" }, n.mem != null ? `${n.mem} % RAM` : ""));
    if (n.stp_root) {
      const cr = g("crown");
      cr.appendChild(svgEl("rect", { x: x - NW / 2 - 50, y: top + 4, width: 44, height: NH - 8, rx: 8 }));
      cr.appendChild(svgEl("text", { x: x - NW / 2 - 28, y: top + 27, class: "c1" }, "♛"));
      cr.appendChild(svgEl("text", { x: x - NW / 2 - 28, y: top + 43, class: "c2" }, "STP"));
      cr.appendChild(svgEl("text", { x: x - NW / 2 - 28, y: top + 55, class: "c2" }, "ROOT"));
      card.appendChild(cr);
    }
    card.addEventListener("click", () => openDetail(n.id));
    nodes.appendChild(card);
  }
  if (!d.nodes.length) svg.appendChild(svgEl("text", { x: 20, y: 40, class: "sub" }, __("V lokalitě zatím nejsou spravovaná zařízení s inventurou.")));
}

// --- STP lokality ------------------------------------------------------------------------

// --- site networks and protection against foreign DHCP (DHCP snooping) ---------------------------------

let netData = null;

async function loadNetworks() {
  try { netData = await api("GET", `/tenants/${tenantId}/sites/${siteId()}/networks`); }
  catch (e) { return msg(e.message, true); }
  renderNetworks(netData);
  loadIntent();
}


const yesNo = (v) => el("td", v ? "✓" : "–", v ? "ok" : "muted");

function renderNetworks(n) {
  const ul = $("net-warn"); ul.textContent = "";
  for (const w of n.warnings) ul.appendChild(el("li", w, "sev-warning"));
  const tb = $("net-rows"); tb.textContent = "";
  for (const x of n.networks) {
    const tr = el("tr");
    const nm = el("td", null, "net-name");
    nm.append(el("i", null, "dot " + (x.dhcp.mode ? "on" : "")), document.createTextNode(x.comment ? `${x.comment} (${x.name})` : x.name));
    const d = x.dhcp;
    const leases = d.mode === "server" && d.size != null ? `${d.used} / ${d.size}` : "–";
    const pct = d.mode === "server" && d.size ? d.used / d.size : 0;
    tr.append(nm, el("td", x.vlan_id != null ? String(x.vlan_id) + (x.tagged ? "" : " (untagged)") : "–"),
              el("td", x.router), el("td", x.subnet),
              el("td", d.mode === "server" ? __("Server") : d.mode === "relay" ? __`Relay → ${d.target || "?"}` : "–", d.mode ? "" : "muted"),
              leaseCell(x, leases, pct),
              el("td", x.available != null ? String(x.available) : "–"),
              el("td", x.devices != null ? String(x.devices) : "–"));
    tb.appendChild(tr);
  }
  if (!n.networks.length) { const tr = el("tr"); const td = el("td", __("Žádné sítě s adresou (inventura běží každých 5 min)"), "muted"); td.colSpan = 8; tr.appendChild(td); tb.appendChild(tr); }
  const bt = $("net-bridges"); bt.textContent = "";
  for (const b of n.bridges) {
    const tr = el("tr");
    tr.append(el("td", b.device), el("td", b.bridge), el("td", String(b.ports)),
              el("td", b.protocol || "?", b.protocol === "none" ? "warn" : ""), yesNo(b.vlan_filtering), yesNo(b.igmp_snooping),
              yesNo(b.dhcp_snooping), el("td", b.trusted.join(", ") || "–", b.trusted.length ? "" : "muted"));
    bt.appendChild(tr);
  }
  renderSnooping(n.snooping);
}

// --- leases and static IPs of one DHCP server -------------------------------------------------

function leaseCell(x, text, pct) {
  const td = el("td", null, pct >= 0.9 ? "bad" : pct >= 0.75 ? "warn" : "");
  if (x.dhcp.mode !== "server") { td.textContent = text; return td; }
  const b = el("button", text, "linkbtn"); b.type = "button";
  b.title = __("Leases, statické IP a mapa adres");
  b.addEventListener("click", () => loadLeases(x.router_id, x.dhcp.name, x));
  td.appendChild(b);
  return td;
}

const LEASE_KIND = { static: __("rezervace"), dynamic: __("dynamická"), manual: __("ruční IP") };
const LEASE_FILTERS = [["all", __("Vše")], ["static", __("Rezervace")], ["dynamic", __("Dynamické")], ["manual", __("Ruční IP")], ["warn", __("Problémy")]];
const MAP_LABEL = { gateway: __("brána"), static: __("rezervace"), dynamic: __("dynamická"), manual: __("ruční IP"), pool: __("volná v poolu"),
  free: __("volná mimo pool"), conflict: __("konflikt") };
let leaseCtx = null;

async function loadLeases(devId, server, net) {
  let v;
  try { v = await api("GET", `/tenants/${tenantId}/devices/${devId}/dhcp/${encodeURIComponent(server)}`); }
  catch (e) { return msg(e.message, true); }
  leaseCtx = { devId, server, net: net || (leaseCtx && leaseCtx.net), v, filter: (leaseCtx && leaseCtx.filter) || "all", edit: null };
  renderLeases();
}

$("lease-close").addEventListener("click", () => { $("lease-wrap").hidden = true; leaseCtx = null; });
$("lease-q").addEventListener("input", () => leaseCtx && drawLeaseRows());
$("lease-new").addEventListener("click", () => { if (leaseCtx) { leaseCtx.edit = { mac: "", ip: leaseCtx.v.suggest }; drawLeaseRows(); } });
$("lease-csv").addEventListener("click", () => {
  if (!leaseCtx) return;
  // hostname and description are sent by the client in the network: a cell starting with =, +, -, @ would run as a formula in Excel
  const esc = (x) => { const v = String(x == null ? "" : x); return `"${(/^[=+\-@\t\r]/.test(v) ? "'" + v : v).replace(/"/g, '""')}"`; };
  const lines = [["IP", "MAC", __("Výrobce"), __("Hostname"), __("Typ"), __("Popis"), __("Poznámka"), "DHCP options", __("Kde")].map(esc).join(";")];
  for (const r of leaseCtx.v.leases) {
    lines.push([r.ip, r.mac, r.vendor, r.hostname, LEASE_KIND[r.kind], r.comment, r.note, r.options.join(","), whereText(r)].map(esc).join(";"));
  }
  const a = el("a"); a.href = URL.createObjectURL(new Blob(["\ufeff" + lines.join("\r\n")], { type: "text/csv" }));
  a.download = `leases-${leaseCtx.server}.csv`; a.click();
});

function plural(n, one, few, many) { return `${n} ${n === 1 ? one : n >= 2 && n <= 4 ? few : many}`; }

function whereText(r) {
  const w = r.where;
  if (!w || !w.device) return "";
  return w.ssid ? `${w.device} · ${w.ssid}${w.signal ? " " + w.signal : ""}` : `${w.device} ${w.port || ""}`.trim();
}

function renderLeases() {
  const c = leaseCtx, v = c.v;
  $("lease-wrap").hidden = false;
  const n = c.net;
  $("lease-title").textContent = `${n && n.comment ? n.comment + " · " : ""}${v.subnet || "?"} · DHCP ${v.server} (${v.interface}) na ${v.device}`;
  const sm = v.summary, box = $("lease-sum"); box.textContent = "";
  const chip = (t, cls) => box.appendChild(el("span", t, "sumchip " + (cls || "")));
  chip(plural(sm.static, __("rezervace"), __("rezervace"), __("rezervací")), "static");
  chip(plural(sm.dynamic, __("dynamická"), __("dynamické"), __("dynamických")), "dynamic");
  chip(plural(sm.manual, __("s ruční IP"), __("s ruční IP"), __("s ruční IP")), "manual");
  chip(__`volné v poolu ${sm.pool_free} / ${sm.pool_size}`);
  if (sm.conflicts) chip(plural(sm.conflicts, __("konflikt"), __("konflikty"), __("konfliktů")) + " IP", "conflict");
  chip(__`brána ${v.gateway || "?"} · pool ${v.pool.join(", ") || "–"}${v.lease_time ? __(" · lease ") + v.lease_time : ""}`, "muted");
  const bn = $("lease-banner"); bn.textContent = "";
  if (v.module_mode !== "manage")
    bn.appendChild(el("div", __`${v.device} je sledované – controller ho nemění. Rezervace a nastavení DHCP měň ve WinBoxu, nebo zařízení převezmi do řízení (čistá konfigurace).`, "banner info"));
  if (!v.oui) bn.appendChild(el("div", __("Výrobce podle MAC: na serveru chybí balík ieee-data (apt install ieee-data)."), "banner"));
  for (const p of v.pending) bn.appendChild(el("div", __`Čeká na aplikaci (${p.status}): ${p.summary}`, "banner warn"));
  drawLeaseNet();
  drawLeaseMap();
  segmented($("lease-filter"), LEASE_FILTERS, c.filter, (f) => { c.filter = f; renderLeases(); });
  drawLeaseRows();
}

// DHCP network settings for all clients: DNS, NTP, domain, global DHCP options (/ip dhcp-server network)
function drawLeaseNet() {
  const c = leaseCtx, v = c.v, n = v.network;
  const box = $("lease-net-body"); box.textContent = "";
  $("lease-net").hidden = false;
  if (!n) {
    $("lease-net-sum").textContent = __("– síť DHCP serveru nenalezena");
    box.appendChild(el("p", __`Pro podsíť ${v.subnet || "?"} na zařízení chybí /ip dhcp-server network – klienti nedostanou bránu ani DNS.`, "sev-warning"));
    return;
  }
  $("lease-net-sum").textContent = `– DNS ${n.dns.join(", ") || __("z routeru")}${n.options.length ? __(" · options ") + n.options.join(", ") : ""}`;
  const f = el("div", null, "pe-grid");
  const field = (label, input, hint) => {
    const l = el("label", null, "pe-field"); l.append(el("span", label), input);
    if (hint) l.appendChild(el("small", hint, "muted"));
    f.appendChild(l); return input;
  };
  const dns = field(__("DNS servery"), el("input"), __("prázdné = router sám (brána)")); dns.value = n.dns.join(", "); dns.placeholder = __("např. 192.168.10.1, 1.1.1.1");
  const ntp = field(__("NTP servery"), el("input")); ntp.value = n.ntp.join(", "); ntp.placeholder = __("volitelné");
  const dom = field(__("Doména"), el("input")); dom.value = n.domain; dom.placeholder = __("např. firma.local");
  const optBox = el("div", null, "pe-tags");
  const checks = [];
  for (const o of v.options) {
    const l = el("label", null, "check"); const cb = el("input"); cb.type = "checkbox"; cb.value = o.name;
    cb.checked = n.options.includes(o.name); checks.push(cb);
    l.title = __`kód ${o.code} = ${o.value}`; l.append(cb, document.createTextNode(` ${o.name} (${o.code})`)); optBox.appendChild(l);
  }
  if (!v.options.length) optBox.appendChild(el("span", __("na zařízení zatím nejsou žádné – přidej novou níže"), "muted"));
  field(__("DHCP options pro všechny klienty"), optBox, __("konkrétnímu klientovi přidáš options v jeho rezervaci"));
  // a new option assigned to the network right away
  const nb = el("div", null, "inline newopt");
  const preset = el("select");
  const o0 = el("option", __("+ nová option…")); o0.value = ""; preset.appendChild(o0);
  for (const p of v.presets) { const o = el("option", `${p.code} – ${p.label}`); o.value = String(p.code); preset.appendChild(o); }
  const oc = el("option", __("vlastní kód")); oc.value = "custom"; preset.appendChild(oc);
  const oName = el("input"); oName.placeholder = __("jméno"); oName.size = 10;
  const oCode = el("input"); oCode.type = "number"; oCode.min = 1; oCode.max = 254; oCode.placeholder = __("kód"); oCode.size = 4;
  const oType = el("select");
  for (const [t, l] of [["ip", "IP"], ["text", "text"], ["hex", "hex"]]) { const o = el("option", l); o.value = t; oType.appendChild(o); }
  const oVal = el("input"); oVal.placeholder = __("hodnota"); oVal.size = 18;
  for (const x of [oName, oCode, oType, oVal]) x.hidden = true;
  preset.addEventListener("change", () => {
    const p = v.presets.find((x) => String(x.code) === preset.value);
    for (const x of [oName, oCode, oType, oVal]) x.hidden = !preset.value;
    if (p) { oCode.value = p.code; oType.value = p.type; oName.value = `opt${p.code}`; }
    else if (preset.value === "custom") { oCode.value = ""; oName.value = ""; }
  });
  nb.append(preset, oName, oCode, oType, oVal);
  field(__("Přidat DHCP option"), nb);
  box.appendChild(f);
  const res = el("div", null, "muted");
  const save = el("button", __("Uložit nastavení sítě") + (canManage() ? __(" a použít") : __(" jako plán")), "small"); save.type = "button";
  save.hidden = leaseCtx.v.module_mode !== "manage";
  save.disabled = !canOperate();
  save.addEventListener("click", async () => {
    const list = (s) => s.split(/[,\s]+/).filter(Boolean);
    const desired = { dns: list(dns.value), ntp: list(ntp.value), domain: dom.value.trim(),
      options: checks.filter((x) => x.checked).map((x) => x.value) };
    if (preset.value && oVal.value.trim()) {
      desired.new_options = [{ name: oName.value.trim(), code: Number(oCode.value), type: oType.value, value: oVal.value.trim() }];
      desired.options.push(oName.value.trim());
    }
    try {
      const out = await api("POST", `/tenants/${tenantId}/devices/${c.devId}/dhcp/${encodeURIComponent(c.server)}/network`,
        { desired, apply: canManage() });
      msg((out.command_id ? __("Nastavení sítě odesláno – aplikuje se s automatickým návratem") : __("Plán uložen ke schválení")) +
          (out.warnings && out.warnings.length ? " · " + out.warnings.join(" · ") : ""));
      loadLeases(c.devId, c.server);
    } catch (e) { res.textContent = e.message; res.className = "sev-error"; }
  });
  const bar = el("div", null, "pe-actions"); bar.appendChild(save);
  box.append(bar, res);
}


function drawLeaseMap() {
  const v = leaseCtx.v, box = $("lease-map"); box.textContent = "";
  const lg = $("lease-map-legend"); lg.textContent = "";
  if (!v.map) { box.appendChild(el("p", __("Mapa adres jen pro sítě do /22."), "muted")); return; }
  const base = v.map.first.split(".").map(Number);
  const start = ((base[0] * 256 + base[1]) * 256 + base[2]) * 256 + base[3];
  const ipOf = (k) => { const x = start + k; return [x >>> 24 & 255, x >>> 16 & 255, x >>> 8 & 255, x & 255].join("."); };
  const byIp = {};
  for (const r of v.leases) (byIp[r.ip] = byIp[r.ip] || []).push(r);
  v.map.cells.forEach((st, k) => {
    const ip = ipOf(k);
    const cls = st.endsWith("-conflict") ? "conflict" : st;
    const b = el("button", null, "ipc " + cls); b.type = "button";
    const rs = byIp[ip] || [];
    b.title = `${ip} – ${MAP_LABEL[cls]}` + rs.map((r) => `\n${r.mac} ${r.hostname || ""} ${r.vendor || ""}`).join("");
    b.addEventListener("click", () => {
      if (rs.length) { $("lease-q").value = ip; leaseCtx.filter = "all"; renderLeases(); }
      else if (st !== "gateway") { leaseCtx.edit = { mac: "", ip }; drawLeaseRows(); }
    });
    box.appendChild(b);
  });
  for (const k of ["gateway", "static", "dynamic", "manual", "conflict", "pool", "free"]) {
    const s = el("span"); s.append(el("i", null, "sw ipc " + k), document.createTextNode(MAP_LABEL[k])); lg.appendChild(s);
  }
  lg.appendChild(el("span", __("klik na volnou adresu = nová rezervace"), "muted"));
}

function drawLeaseRows() {
  const c = leaseCtx, tb = $("lease-rows"); tb.textContent = "";
  const qv = $("lease-q").value.trim().toLowerCase();
  if (c.edit && !c.edit.mac) tb.appendChild(leaseEditRow(null));
  for (const r of c.v.leases) {
    if (c.filter === "warn" ? !r.warnings.length : c.filter !== "all" && r.kind !== c.filter) continue;
    const hay = [r.ip, r.mac, r.hostname, r.vendor, r.note, r.comment].join(" ").toLowerCase();
    if (qv && !hay.includes(qv)) continue;
    const tr = el("tr", null, "lease " + r.kind + (r.warnings.length ? " haswarn" : ""));
    const ipc = el("td", null, "mono");
    ipc.appendChild(el("b", r.ip || "–"));
    if (r.reserved_ip && r.reserved_ip !== r.ip) ipc.appendChild(el("span", ` → ${r.reserved_ip}`, "muted"));
    const name = el("td");
    name.appendChild(el("span", r.hostname || "–", r.hostname ? "" : "muted"));
    if (r.comment) name.appendChild(el("div", r.comment, "muted small"));
    const kind = el("td", null);
    kind.appendChild(el("span", LEASE_KIND[r.kind], "kchip " + r.kind));
    if (r.block_access) kind.appendChild(el("span", __("blokován"), "kchip conflict"));
    const note = el("td", r.note || "", "note");
    tr.append(ipc, el("td", r.mac, "mono"), el("td", r.vendor || "–", r.vendor ? "" : "muted"), name, kind,
              el("td", whereText(r) || "–", whereText(r) ? "" : "muted"), note,
              el("td", r.options.join(", ") || "–", r.options.length ? "" : "muted"));
    const act = el("td");
    const eb = el("button", __("Upravit"), "small secondary"); eb.type = "button";
    eb.addEventListener("click", () => { c.edit = c.edit && c.edit.mac === r.mac ? null : { mac: r.mac }; drawLeaseRows(); });
    withCtx(tr, r.ip || r.mac, () => [
      { label: r.kind === "dynamic" ? __("Udělat statickou (rezervace)…") : __("Upravit…"), act: () => { c.edit = { mac: r.mac }; drawLeaseRows(); } },
      { sep: true },
      r.ip ? { label: __("Kopírovat IP"), act: () => copyText(r.ip, "IP") } : null,
      { label: __("Kopírovat MAC"), act: () => copyText(r.mac, "MAC") },
      r.hostname ? { label: __("Kopírovat hostname"), act: () => copyText(r.hostname, __("Hostname")) } : null,
    ]);
    act.appendChild(eb);
    tr.appendChild(act);
    tb.appendChild(tr);
    if (r.warnings.length) {
      const wr = el("tr", null, "lease-warn"); const td = el("td", "⚠ " + r.warnings.join(" · "), "sev-warning"); td.colSpan = 9;
      wr.appendChild(td); tb.appendChild(wr);
    }
    if (c.edit && c.edit.mac === r.mac) tb.appendChild(leaseEditRow(r));
  }
}

function leaseEditRow(r) {
  const c = leaseCtx, v = c.v;
  const tr = el("tr", null, "lease-edit-row"); const td = el("td"); td.colSpan = 9; tr.appendChild(td);
  const f = el("div", null, "pe-grid");
  const field = (label, input) => { const l = el("label", null, "pe-field"); l.append(el("span", label), input); f.appendChild(l); return input; };
  let mac = null;
  if (!r) { mac = field(__("MAC adresa"), el("input")); mac.placeholder = "AA:BB:CC:DD:EE:FF"; mac.size = 18; mac.value = (c.edit && c.edit.presetMac) || ""; }
  const ipBox = el("span", null, "ipbox");
  const ip = el("input"); ip.size = 13; ip.value = (r ? (r.reserved_ip || r.ip) : c.edit.ip) || "";
  const sug = el("button", __("volná mimo pool"), "small secondary"); sug.type = "button";
  sug.addEventListener("click", () => { if (v.suggest) ip.value = v.suggest; });
  ipBox.append(ip, sug);
  field(r && r.kind === "dynamic" ? __("Statická IP (rezervace)") : __("IP adresa"), ipBox);
  const comment = field(__("Popis na MikroTiku"), el("input")); comment.maxLength = 100; comment.value = r ? r.comment : "";
  comment.placeholder = __("jen ASCII, uloží se do leasu");
  const note = field(__("Poznámka (jen controller)"), el("textarea")); note.maxLength = 500; note.rows = 2; note.value = r ? r.note : "";
  const optBox = el("div", null, "pe-tags");
  const optChecks = [];
  for (const o of v.options) {
    const l = el("label", null, "check"); const cb = el("input"); cb.type = "checkbox"; cb.value = o.name;
    cb.checked = !!r && r.options.includes(o.name); optChecks.push(cb);
    l.title = __`kód ${o.code} = ${o.value}`; l.append(cb, document.createTextNode(` ${o.name} (${o.code})`)); optBox.appendChild(l);
  }
  if (!v.options.length) optBox.appendChild(el("span", __("na zařízení zatím nejsou žádné"), "muted"));
  field("DHCP options", optBox);
  // a new option
  const nb = el("div", null, "inline newopt");
  const preset = el("select");
  const o0 = el("option", __("+ nová option…")); o0.value = ""; preset.appendChild(o0);
  for (const p of v.presets) { const o = el("option", `${p.code} – ${p.label}`); o.value = String(p.code); preset.appendChild(o); }
  const oc = el("option", __("vlastní kód")); oc.value = "custom"; preset.appendChild(oc);
  const oName = el("input"); oName.placeholder = __("jméno"); oName.size = 10;
  const oCode = el("input"); oCode.type = "number"; oCode.min = 1; oCode.max = 254; oCode.placeholder = __("kód"); oCode.size = 4;
  const oType = el("select");
  for (const [t, l] of [["ip", "IP"], ["text", "text"], ["hex", "hex"]]) { const o = el("option", l); o.value = t; oType.appendChild(o); }
  const oVal = el("input"); oVal.placeholder = __("hodnota"); oVal.size = 18;
  for (const x of [oName, oCode, oType, oVal]) x.hidden = true;
  preset.addEventListener("change", () => {
    const p = v.presets.find((x) => String(x.code) === preset.value);
    for (const x of [oName, oCode, oType, oVal]) x.hidden = !preset.value;
    if (p) { oCode.value = p.code; oType.value = p.type; oName.value = `opt${p.code}`; }
    else if (preset.value === "custom") { oCode.value = ""; oName.value = ""; }
  });
  nb.append(preset, oName, oCode, oType, oVal);
  field(__("Přidat DHCP option"), nb);
  const al = field(__("Address-listy (firewall)"), el("input")); al.value = r ? r.address_lists : ""; al.placeholder = __("např. tiskarny,iot");
  const blk = el("input"); blk.type = "checkbox"; blk.checked = !!r && r.block_access;
  field(__("Zablokovat přístup"), blk);
  td.appendChild(f);
  const res = el("div", null, "muted");
  const bar = el("div", null, "pe-actions");
  const isStatic = r && r.kind === "static";
  const save = el("button", (isStatic ? __("Uložit") : __("Vytvořit rezervaci")) + (canManage() ? __(" a použít") : __(" jako plán")), "small");
  save.type = "button";
  save.hidden = c.v.module_mode !== "manage";
  const cancel = el("button", __("Zavřít"), "small secondary"); cancel.type = "button";
  cancel.addEventListener("click", () => { c.edit = null; drawLeaseRows(); });
  const fail = (e) => { res.textContent = e.message; res.className = "sev-error"; };
  const saveNote = async (theMac) => {
    if (!theMac || note.value === (r ? r.note : "")) return true;
    try { await api("PUT", `/tenants/${tenantId}/client-notes/${encodeURIComponent(theMac)}`, { note: note.value }); return true; }
    catch (e) { fail(e); return false; }
  };
  const send = async (desired, theMac) => {
    try {
      const out = await api("POST", `/tenants/${tenantId}/devices/${c.devId}/dhcp/${encodeURIComponent(c.server)}/lease`,
        { mac: theMac, desired, apply: canManage() });
      msg((out.command_id ? __("Změna odeslána – aplikuje se s automatickým návratem") : __("Plán uložen ke schválení")) +
          (out.warnings && out.warnings.length ? " · " + out.warnings.join(" · ") : ""));
      c.edit = null; loadLeases(c.devId, c.server);
    } catch (e) { fail(e); }
  };
  save.addEventListener("click", async () => {
    const theMac = r ? r.mac : mac.value.trim();
    if (!(await saveNote(theMac))) return;
    const d = { address: ip.value.trim(), comment: comment.value, options: optChecks.filter((x) => x.checked).map((x) => x.value),
      address_lists: al.value.trim(), block_access: blk.checked };
    if (preset.value && oVal.value.trim()) {
      d.new_options = [{ name: oName.value.trim(), code: Number(oCode.value), type: oType.value, value: oVal.value.trim() }];
      d.options.push(oName.value.trim());
    }
    send(d, theMac);
  });
  if (r && !isStatic) {
    const nb2 = el("button", __("Uložit jen poznámku"), "small secondary"); nb2.type = "button";
    nb2.addEventListener("click", async () => { if (await saveNote(r.mac)) { msg(__("Poznámka uložena")); c.edit = null; loadLeases(c.devId, c.server); } });
    bar.appendChild(nb2);
  }
  bar.prepend(save);
  bar.appendChild(cancel);
  if (r && r.kind === "static") {
    const rm = el("button", __("Zrušit rezervaci"), "small danger"); rm.type = "button";
    rm.addEventListener("click", async () => { if ((await ask(__`Zrušit rezervaci ${r.ip} pro ${r.mac}?`))) send({ remove: true }, r.mac); });
    bar.appendChild(rm);
  }
  td.append(bar, res);
  return tr;
}


const DG_STATUS = { plan: [__("změna"), "warn"], ok: [__("nastaveno"), "ok"], blocked: [__("nelze bezpečně"), "bad"], skip: [__("přeskočeno"), "muted"] };

function renderSnooping(sn) {
  const rg = $("dg-rogue"); rg.textContent = "";
  for (const r of sn.rogue) rg.appendChild(el("li", __`${r.device} ${r.interface}: cizí DHCP server ${r.servers}`, "sev-error"));
  const src = $("dg-sources"); src.textContent = "";
  const names = {};
  for (const d of sn.devices) names[d.device_id] = d.device;
  for (const x of sn.sources) {
    const li = el("li", x.label);
    src.appendChild(li);
  }
  for (const [k, m] of (sn.policy.sources || []).entries()) {
    const li = el("li", __`ručně: ${m.label} – ${names[m.device_id] || "?"} ${m.port}${m.ip ? ` (${m.ip})` : ""} `, "muted");
    const rm = el("button", __("Odebrat"), "small secondary"); rm.type = "button";
    rm.addEventListener("click", () => saveDhcpPolicy((sn.policy.sources || []).filter((_, i) => i !== k)));
    li.appendChild(rm); src.appendChild(li);
  }
  const mi = $("dg-missing"); mi.textContent = "";
  for (const m of sn.missing) {
    mi.appendChild(el("p", __`${m.label}: nevím, kde v síti je (není mezi zařízeními ani klienty). Zadej port, za kterým leží.`, "banner warn"));
  }
  const canM = canManage();
  $("dg-manual").hidden = !canM;
  const sel = $("dg-m-dev"); sel.textContent = "";
  for (const d of sn.devices) { const o = el("option", d.device); o.value = d.device_id; sel.appendChild(o); }
  if (sn.missing.length) $("dg-m-ip").value = sn.missing[0].ip;
  const tb = $("dg-devices"); tb.textContent = "";
  for (const d of sn.devices) {
    const tr = el("tr");
    const [stxt, scls] = DG_STATUS[d.status] || [d.status, ""];
    const tp = el("td");
    for (const t of d.trusted) { const sp = el("span", t.port, "chip"); sp.title = t.why.join("\n"); tp.appendChild(sp); }
    if (!d.trusted.length) tp.appendChild(el("span", "–", "muted"));
    const notes = [...d.reasons, ...d.warnings, ...(d.alerts.length ? [__`DHCP alert na ${d.alerts.join(", ")}`] : [])];
    tr.append(el("td", d.device), el("td", stxt, "dg-" + scls), tp, el("td", d.keep.join(", ") || "–", d.keep.length ? "" : "muted"),
              el("td", d.bridges.map((b) => b.bridge + (b.now ? __(" (už zapnuto)") : "")).join(", ") || "–"),
              el("td", notes.join(" · "), d.status === "blocked" ? "sev-error" : "muted"),
              dgModeCell(d));
    tb.appendChild(tr);
  }
  $("dg-generate").hidden = !sn.devices.some((d) => d.status === "plan");
  $("dg-result").textContent = "";
}

function dgModeCell(d) {
  // a monitored device is only read (changes in WinBox); a managed one is set by the controller
  return el("td", d.module_mode === "manage" ? __("spravuje") : __("jen sleduje"), d.module_mode === "manage" ? "" : "muted");
}

async function saveDhcpPolicy(sources) {
  try {
    await api("POST", `/tenants/${tenantId}/sites/${siteId()}/policy/dhcp_snooping`,
      { sources, rogue_alerts: netData ? netData.snooping.policy.rogue_alerts !== false : true });
    await loadNetworks();
  } catch (e) { msg(e.message, true); }
}

$("dg-manual").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const cur = (netData && netData.snooping.policy.sources) || [];
  const ip = $("dg-m-ip").value.trim();
  saveDhcpPolicy([...cur, { device_id: $("dg-m-dev").value, port: $("dg-m-port").value.trim(),
    label: $("dg-m-label").value.trim() || (ip ? `DHCP server ${ip}` : __("ruční zdroj")), ip: ip || null }]);
});

$("dg-generate").addEventListener("click", async () => {
  try {
    const r = await api("POST", `/tenants/${tenantId}/sites/${siteId()}/plans/dhcp_snooping`);
    const n = await approveAll((r.devices || []).filter((d) => d.plan_id));
    $("dg-result").textContent = n ? "" : __("nic k nasazení (controller mění jen řízená zařízení)");
  } catch (e) { msg(e.message, true); }
});

async function loadStp() {
  try { renderStp(await api("GET", `/tenants/${tenantId}/sites/${siteId()}/stp`)); } catch (e) { msg(e.message, true); }
}

function renderStp(s) {
  $("stp-roots").textContent = s.roots.length
    ? __("Root bridge: ") + s.roots.map((r) => (r.device || __("nespravované zařízení")) + ` (${r.root_id})`).join(", ")
    : __("Žádný bridge se zapnutým STP");
  const ul = $("stp-warn"); ul.textContent = "";
  for (const x of s.warnings) ul.appendChild(el("li", x.text, "sev-" + (x.severity === "info" ? "info" : "warning")));
  const tb = $("stp-bridges"); tb.textContent = "";
  // what must be the same everywhere: a value held by a minority of switches is highlighted
  const act = s.bridges.filter((b) => b.protocol !== "none");
  const usual = (get, rows) => { const n = new Map(); for (const b of rows) { const v = get(b); n.set(v, (n.get(v) || 0) + 1); } return [...n.entries()].sort((x, y) => y[1] - x[1]).map((x) => x[0])[0]; };
  const region = (b) => b.protocol === "mstp" ? `${b.region || __("nenastaveno")} · rev ${b.revision}` : "";
  const uProto = usual((b) => b.protocol, act), uRegion = usual(region, act.filter((b) => b.protocol === "mstp")), uCost = usual((b) => b.cost_mode, act.filter((b) => b.cost_mode));
  for (const b of s.bridges) {
    const tr = el("tr"), on = b.protocol !== "none";
    // topology changes: zero in a calm network; every change = dropping learned MACs on all switches of the tree
    const tc = b.tc_hour == null ? "–" : __`${b.tc_hour}× za hodinu` + (b.tc_day ? " · " + __`${b.tc_day}× za den` : "")
      + (b.tc_last_s == null ? "" : " · " + (b.tc_last_s < 60 ? __("poslední před chvílí") : __`poslední před ${fmtUptime(b.tc_last_s)}`)) + (b.tc_hour >= 6 && b.tc_port ? " · " + __`nejvíc portem ${b.tc_port.port}` : "");
    tr.append(el("td", b.device || "?"), el("td", b.bridge), el("td", b.protocol, !on ? "muted" : b.protocol !== uProto ? "warn" : ""),
              el("td", region(b) || "–", b.protocol !== "mstp" ? "muted" : region(b) !== uRegion ? "warn" : ""),
              el("td", b.cost_mode || "–", !on || !b.cost_mode ? "muted" : b.cost_mode !== uCost ? "warn" : ""),
              el("td", tc, b.tc_hour == null ? "muted" : b.tc_hour >= 60 ? "bad" : b.tc_hour >= 6 ? "warn" : ""),
              el("td", b.root ? __("ano") : (b.root_device || b.root_id || "–")), el("td", b.root_port || "–"),
              el("td", b.root_path_cost != null ? String(b.root_path_cost) : "–"), el("td", b.managed_links.join(", ")));
    tb.appendChild(tr);
  }
  if (!s.bridges.length) { const tr = el("tr"); const td = el("td", __("Žádné bridge (inventura běží každých 5 min)"), "muted"); td.colSpan = 10; tr.appendChild(td); tb.appendChild(tr); }
}

// --- device and client groups (tags) -------------------------------------------------
// A group belongs to the whole customer (site_id null) or to one site; in a site both are offered.
// (the state and helper functions of groups are above at the client filters – the filters need them when the script loads)
function grpPut(g) { const i = groupsCache.findIndex((x) => x.id === g.id); if (i >= 0) groupsCache[i] = g; else groupsCache.push(g); groupsCache.sort((a, b) => a.name.localeCompare(b.name, LOCALE)); }
function grpChip(g, onRemove) {
  const c = el("span", null, "grp-chip " + g.color); c.appendChild(el("span", g.name));
  if (g.watch) c.title = __("hlídaná skupina");
  if (onRemove) {
    const x = el("button", "×", "grp-x"); x.type = "button"; x.title = __`Odebrat ze skupiny ${g.name}`; x.setAttribute("aria-label", x.title);
    x.addEventListener("click", (ev) => { ev.stopPropagation && ev.stopPropagation(); onRemove(); });
    c.appendChild(x);
  }
  return c;
}
// tags into a list row (read-only)
function grpChips(kind, ref) {
  const gs = grpOf(kind, ref); if (!gs.length) return null;
  const box = el("div", null, "grp-chips"); for (const g of gs) box.appendChild(grpChip(g));
  return box;
}
// A field with tags and suggestions: existing groups, and when none matches, creating a new one right from here.
function grpPicker(box, kind, ref, onChange) {
  box.textContent = "";
  const edit = canOperate(), mine = grpOf(kind, ref), me = [{ kind, ref }];
  const done = () => { grpPicker(box, kind, ref, onChange); if (onChange) onChange(); };
  const call = async (fn) => { try { grpPut(await fn()); done(); } catch (e) { msg(e.message, true); } };
  for (const g of mine)
    box.appendChild(grpChip(g, edit ? () => call(() => api("PUT", `/tenants/${tenantId}/groups/${g.id}/members`, { remove: me })) : null));
  if (!edit) { if (!mine.length) box.appendChild(el("span", "–", "muted")); return; }
  const wrap = el("span", null, "grp-in"), inp = el("input"), drop = el("div", null, "grp-drop");
  inp.type = "text"; inp.maxLength = 40; inp.placeholder = __("Přidat do skupiny…"); inp.setAttribute("aria-label", inp.placeholder); inp.autocomplete = "off";
  drop.hidden = true; wrap.append(inp, drop); box.appendChild(wrap);
  let first = null;
  const fill = () => {
    const q = inp.value.trim(), ql = q.toLowerCase(); drop.textContent = ""; first = null;
    const opt = (node, act) => {
      const b = el("button", null, "grp-opt"); b.type = "button"; b.appendChild(node);
      b.addEventListener("mousedown", (ev) => { ev.preventDefault && ev.preventDefault(); act(); });
      drop.appendChild(b); if (!first) first = act;
    };
    const rest = grpVisible().filter((g) => !mine.includes(g) && (!ql || g.name.toLowerCase().includes(ql)));
    for (const g of rest.slice(0, 8)) {
      const row = el("span", null, "grp-optrow");
      row.append(grpChip(g), el("small", __`${g.clients.length} klientů · ${g.devices.length} zařízení` + (g.site_id ? " · " + __("jen tato lokalita") : ""), "muted"));
      opt(row, () => call(() => api("PUT", `/tenants/${tenantId}/groups/${g.id}/members`, { add: me })));
    }
    if (q && !grpVisible().some((g) => g.name.toLowerCase() === ql)) {
      const mk = (site) => call(() => api("POST", `/tenants/${tenantId}/groups`, { name: q, site_id: site, members: me }));
      opt(el("b", __`+ Vytvořit skupinu „${q}“ pro celého zákazníka`), () => mk(null));
      if (siteId()) opt(el("b", __`+ Vytvořit skupinu „${q}“ jen pro tuto lokalitu`), () => mk(siteId()));
    }
    if (!drop.children.length) drop.appendChild(el("p", __("Žádná další skupina – začni psát jméno nové."), "muted small"));
    drop.hidden = false;
  };
  inp.addEventListener("focus", fill);
  inp.addEventListener("input", fill);
  inp.addEventListener("blur", () => { drop.hidden = true; });
  inp.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" && first) { ev.preventDefault(); first(); }
    else if (ev.key === "Escape") { inp.value = ""; drop.hidden = true; ev.stopPropagation(); }
  });
}
// group management: rename, colour, watch, delete
const GRP_COLORS = ["blue", "orange", "green", "purple", "red", "gray"];
let grpEdit = null;
async function openGroups() { grpEdit = null; await loadGroups(); $("grp-dlg").hidden = false; renderGroups(); }
function grpChanged() { renderGroups(); if (!$("view-devices").hidden) renderDevices(); if (!$("view-clients").hidden) renderClients(); }
function renderGroups() {
  const box = $("grp-body"); box.textContent = "";
  if (!groupsCache.length) box.appendChild(el("p", __("Zatím žádná skupina. Založíš ji u klienta nebo zařízení – do pole Skupiny začni psát jméno."), "muted"));
  for (const g of groupsCache) {
    const row = el("div", null, "grp-row"), st = sites.find((x) => x.id === g.site_id);
    const info = el("span", null, "grp-info");
    info.append(grpChip(g), el("small", (g.site_id ? __`lokalita ${st ? st.name : "?"}` : __("celý zákazník")) + " · " + __`${g.devices.length} zařízení · ${g.clients.length} klientů` + (g.watch ? " · " + __("hlídá se") : "") + (g.rule === "no_internet" ? " · " + __("nemá mluvit do internetu") : ""), "muted"));
    row.appendChild(info);
    if (canOperate()) row.appendChild(actBtn(grpEdit && grpEdit.id === g.id ? __("Zavřít") : __("Upravit"), () => { grpEdit = grpEdit && grpEdit.id === g.id ? null : { id: g.id, name: g.name, color: g.color, watch: g.watch, rule: g.rule || "none" }; renderGroups(); }, "small secondary"));
    box.appendChild(row);
    if (!grpEdit || grpEdit.id !== g.id) continue;
    const f = el("div", null, "grp-form"), name = el("input"); name.type = "text"; name.maxLength = 40; name.value = grpEdit.name;
    name.setAttribute("aria-label", __("Jméno skupiny")); name.addEventListener("input", () => { grpEdit.name = name.value; });
    const cols = el("div", null, "grp-colors");
    for (const c of GRP_COLORS) {
      const b = el("button", "", "grp-dot " + c + (grpEdit.color === c ? " on" : "")); b.type = "button"; b.title = c; b.setAttribute("aria-label", c);
      b.addEventListener("click", () => { grpEdit.color = c; renderGroups(); }); cols.appendChild(b);
    }
    const wl = el("label", null, "row"), wc = el("input"); wc.type = "checkbox"; wc.checked = grpEdit.watch; wc.addEventListener("change", () => { grpEdit.watch = wc.checked; });
    wl.append(wc, el("span", __("Hlídat dostupnost klientů – alert, když se klient ze skupiny 15 minut neozve")));
    const rl = el("label", null, "row"), rs = el("select");
    for (const [v, lab] of [["none", __("bez pravidla")], ["no_internet", __("nemá mluvit do internetu")]]) { const o = el("option", lab); o.value = v; o.selected = v === grpEdit.rule; rs.appendChild(o); }
    rs.addEventListener("change", () => { grpEdit.rule = rs.value; });
    rl.append(el("span", __("Pravidlo provozu (jen hlásí, nic neblokuje):")), rs);
    const acts = el("div", null, "intent-acts");
    acts.append(actBtn(__("Uložit"), async () => {
      try { grpPut(await api("PUT", `/tenants/${tenantId}/groups/${g.id}`, { name: grpEdit.name, color: grpEdit.color, watch: grpEdit.watch, rule: grpEdit.rule })); grpEdit = null; grpChanged(); }
      catch (e) { msg(e.message, true); }
    }, "small primary"), actBtn(__("Smazat skupinu"), async () => {
      if (!(await ask(__`Smazat skupinu „${g.name}“? Zařízení a klienti zůstanou, jen o označení přijdou.`, __("Smazat")))) return;
      try { await api("DELETE", `/tenants/${tenantId}/groups/${g.id}`); groupsCache = groupsCache.filter((x) => x.id !== g.id); grpEdit = null; grpChanged(); }
      catch (e) { msg(e.message, true); }
    }, "small danger"));
    f.append(name, cols, wl, rl, acts); box.appendChild(f);
  }
}
$("grp-close").addEventListener("click", () => { $("grp-dlg").hidden = true; });
$("dev-groups").addEventListener("click", openGroups);
$("cl-groups-btn").addEventListener("click", openGroups);

// --- Settings → Data and privacy: retention and privacy of traffic collection, data cleanup --------
const DATA_TYPES = { flow: __("Provoz (NetFlow): součty, zjištění, jména cílů"), port_samples: __("Provoz portů: vzorky a hodinové průměry"),
  device_log: __("Logy zařízení"), port_events: __("Události portů"), config_change: __("Historie změn mimo controller"),
  alerts: __("Vyřešené alerty"), ext_samples: __("Historie cizích zařízení (spoje)") };
const NET_MODES = { no_peers: __("neukládat cíle (jen objem a služba)"), off: __("nesledovat vůbec") };
async function loadDataCare() {
  if (!tenantId || !siteId()) return;
  const site = siteId(), box = $("data-body");
  let conf, data;
  try { [conf, data] = await Promise.all([api("GET", `/tenants/${tenantId}/sites/${site}/flow-conf`), api("GET", `/tenants/${tenantId}/sites/${site}/data`)]); }
  catch (e) { box.textContent = ""; box.appendChild(el("p", e.message, "muted wl-note")); return; }
  if (site !== siteId()) return;
  box.textContent = "";
  const edit = canManage(), v = JSON.parse(JSON.stringify(conf.settings));
  // traffic collection: retention and privacy
  const fc = el("section", null, "so-block");
  fc.appendChild(el("div", __("Sběr provozu: uchování a soukromí"), "so-h"));
  const num = (key, label, hint) => {
    const row = el("label", null, "poll-row"), i = el("input"); i.type = "number"; i.min = conf.limits[key][0]; i.max = conf.limits[key][1]; i.value = v[key]; i.disabled = !edit;
    i.addEventListener("input", () => { v[key] = Number(i.value); });
    const t = el("span", null, "poll-lab"); t.append(el("b", label), el("small", hint + " " + __`Rozsah ${conf.limits[key][0]}–${conf.limits[key][1]}.`, "muted")); row.append(t, i); fc.appendChild(row);
  };
  num("keep_5min_hours", __("Provoz po 5 minutách držet (hodin)"), __("Jemný graf a výběr úseku. Zabírá nejvíc místa."));
  num("keep_days", __("Provoz po hodinách držet (dní)"), __("Kdo, kam a jakou službou. Starší záznamy se mažou samy."));
  { const row = el("label", null, "poll-row"), c = el("input"); c.type = "checkbox"; c.checked = v.audit_views; c.disabled = !edit;
    c.addEventListener("change", () => { v.audit_views = c.checked; });
    const t = el("span", null, "poll-lab"); t.append(el("b", __("Zapisovat nahlížení do auditu")), el("small", __("kdo si zobrazil provoz kterého klienta"), "muted")); row.append(t, c); fc.appendChild(row); }
  fc.appendChild(el("div", __("Sítě se zvláštním režimem"), "so-sub"));
  fc.appendChild(el("p", __("Třeba Wi-Fi pro hosty: buď se u ní neukládá, kam klienti chodí, nebo se nesleduje vůbec. Platí pro nový provoz, už uložená data to nemění – ta smažeš níž."), "muted"));
  const nets = el("div", null, "dc-nets"); fc.appendChild(nets);
  const drawNets = () => {
    nets.textContent = "";
    v.nets.forEach((n, ix) => {
      const row = el("div", null, "dc-net"), i = el("input"), sel = el("select");
      i.type = "text"; i.value = n.cidr; i.placeholder = "192.168.40.0/24"; i.disabled = !edit; i.setAttribute("aria-label", __("Síť (adresa/maska)"));
      i.addEventListener("input", () => { n.cidr = i.value.trim(); });
      for (const [k, lab] of Object.entries(NET_MODES)) { const o = el("option", lab); o.value = k; o.selected = k === n.mode; sel.appendChild(o); }
      sel.disabled = !edit; sel.addEventListener("change", () => { n.mode = sel.value; });
      row.append(i, sel);
      if (edit) row.appendChild(actBtn(__("Odebrat"), () => { v.nets.splice(ix, 1); drawNets(); }, "small secondary"));
      nets.appendChild(row);
    });
    if (!v.nets.length) nets.appendChild(el("p", __("Žádná – sleduje se provoz všech sítí."), "muted"));
  };
  drawNets();
  if (edit) {
    const acts = el("div", null, "poll-acts");
    acts.append(actBtn(__("Přidat síť"), () => { v.nets.push({ cidr: "", mode: "no_peers" }); drawNets(); }, "secondary"),
      actBtn(__("Uložit"), async () => {
        try { await api("PUT", `/tenants/${tenantId}/sites/${site}/flow-conf`, v); msg(__("Nastavení sběru uloženo")); loadDataCare(); } catch (e) { msg(e.message, true); }
      }, "primary"), el("span", __("Sběr si nové nastavení načte do minuty."), "muted small"));
    fc.appendChild(acts);
  }
  box.appendChild(fc);
  // data cleanup
  const dc = el("section", null, "so-block");
  dc.appendChild(el("div", __("Čištění dat"), "so-h"));
  dc.appendChild(el("p", __("Provozní záznamy téhle lokality, které controller sbírá sám. Smazání nejde vrátit. Konfigurace, zálohy ani audit se tu mazat nedají; každé smazání se do auditu zapíše."), "muted"));
  const t = el("table", null, "so-t"), hd = el("tr");
  for (const h of [__("Druh dat"), __("Záznamů"), __("Nejstarší"), ""]) hd.appendChild(el("th", h));
  t.appendChild(hd);
  for (const x of data.types) {
    const r = el("tr"), act = el("td", null, "dc-act");
    if (edit && x.rows) {
      const sel = el("select"); sel.setAttribute("aria-label", __("Jak staré smazat"));
      for (const [d, lab] of [[365, __("starší než rok")], [90, __("starší než 90 dní")], [30, __("starší než 30 dní")], [7, __("starší než 7 dní")], [0, __("všechny")]]) { const o = el("option", lab); o.value = String(d); sel.appendChild(o); }
      sel.value = "90";
      act.append(sel, actBtn(__("Smazat"), async () => {
        const days = Number(sel.value), what = DATA_TYPES[x.type] || x.type;
        if (!(await ask(days ? __`Smazat „${what}“ starší než ${days} dní? Nejde to vrátit.` : __`Smazat všechna data „${what}“ téhle lokality? Nejde to vrátit.`, __("Smazat")))) return;
        try { const res = await api("POST", `/tenants/${tenantId}/sites/${site}/data/purge`, { type: x.type, older_than_days: days }); msg(__`Smazáno ${res.deleted.toLocaleString(LOCALE)} záznamů`); loadDataCare(); }
        catch (e) { msg(e.message, true); }
      }, "small danger"));
    }
    r.append(el("td", DATA_TYPES[x.type] || x.type), el("td", x.rows.toLocaleString(LOCALE)),
             el("td", x.oldest ? new Date(x.oldest).toLocaleDateString(LOCALE) : "–", "muted"), act);
    t.appendChild(r);
  }
  dc.appendChild(t);
  box.appendChild(dc);
}

// --- Settings → Data polling: traffic and inventory polling intervals, device load ---------
let pollData = null;
async function loadPolling() {
  if (!tenantId || !siteId()) return;
  const site = siteId(), box = $("poll-body");
  let d = null, err = null;
  try { d = await api("GET", `/tenants/${tenantId}/sites/${site}/polling`); } catch (e) { err = e.message; }
  if (site !== siteId()) return;
  pollData = d;
  if (!d) { box.textContent = ""; box.appendChild(el("p", err || __("Nastavení se nepodařilo načíst."), "muted wl-note")); return; }
  renderPolling();
}
function pollEvery(s) { return s < 60 ? __`${s} s` : __`${s / 60} min`; }
function renderPolling() {
  const d = pollData, box = $("poll-body"); box.textContent = "";
  const form = el("div", null, "so-block");
  form.appendChild(el("div", __("Jak často controller čte data ze zařízení"), "so-h"));
  const pick = (label, hint, choices, value, fmt) => {
    const row = el("label", null, "poll-row"), sel = el("select");
    for (const c of choices) { const o = el("option", fmt(c)); o.value = String(c); o.selected = c === value; sel.appendChild(o); }
    const t = el("span", null, "poll-lab"); t.append(el("b", label), el("small", hint, "muted"));
    row.append(t, sel); form.appendChild(row);
    return sel;
  };
  const tr = pick(__("Provoz portů"), __("počítadla rozhraní – grafy provozu a žebříčky v přehledu"), d.traffic_choices, d.traffic_s, pollEvery);
  const inv = pick(__("Inventura"), __("všechno ostatní – porty, klienti, sousedé, STP, změny"), d.inventory_choices, d.inventory_min, (m) => pollEvery(m * 60));
  const save = el("button", __("Uložit"), "primary"); save.type = "button";
  save.addEventListener("click", async () => {
    try {
      pollData = await api("PUT", `/tenants/${tenantId}/sites/${siteId()}/polling`, { traffic_s: Number(tr.value), inventory_min: Number(inv.value) });
      msg(__("Intervaly čtení uloženy")); renderPolling();
    } catch (e) { msg(e.message, true); }
  });
  const acts = el("div", null, "poll-acts"); acts.append(save, el("span", __`teď asi ${d.reads_per_hour} čtení za hodinu na celou lokalitu`, "muted small"));
  form.appendChild(acts);
  form.appendChild(el("p", d.separate
    ? __("Provoz se čte samostatným lehkým dotazem. Zařízení, které je vytížené nebo odpovídá pomalu, controller z častějšího čtení na čtvrt hodiny sám vyřadí a čte ho dál jen s inventurou.")
    : __("Provoz se čte spolu s inventurou – žádný dotaz navíc. Samostatně se začne číst, když mu nastavíš kratší interval než inventuře."), "muted"));
  box.appendChild(form);

  const load = el("div", null, "so-block");
  load.appendChild(el("div", __("Zátěž zařízení čtením"), "so-h"));
  const t = el("table", null, "so-t"), hd = el("tr");
  for (const h of [__("Zařízení"), __("Procesor"), __("Čtení provozu"), __("Inventura"), __("Stav")]) hd.appendChild(el("th", h));
  t.appendChild(hd);
  const ms = (v) => v == null ? "–" : v < 1000 ? __`${v} ms` : __`${(v / 1000).toFixed(1)} s`;
  for (const x of d.devices) {
    const r = el("tr");
    r.append(el("td", x.name), el("td", x.cpu == null ? "–" : x.cpu + " %", x.cpu >= 90 ? "bad" : x.cpu >= 70 ? "warn" : ""),
             el("td", ms(x.traffic_ms)), el("td", ms(x.inventory_ms), x.inventory_ms > 20000 ? "warn" : ""),
             el("td", x.slowed ? __`zpomaleno: ${x.why}` : __("v pořádku"), x.slowed ? "warn" : "muted"));
    t.appendChild(r);
  }
  load.appendChild(t);
  if (!d.devices.length) load.appendChild(el("p", __("V lokalitě není žádné adoptované zařízení."), "muted"));
  load.appendChild(el("p", __("Procesor je z posledního ohlášení zařízení. Doba čtení říká, jak dlouho zařízení odpovídalo – když roste, zařízení nestíhá a interval je na něj krátký."), "muted"));
  box.appendChild(load);
}

// --- device configuration change history (device panel → Changes) -----------------------
const chgState = { id: null, src: "", q: "", days: 30, open: {}, data: null };
const CHG_SRC = { controller: __("controller"), outside: __("mimo controller"), auto: __("automatika") };
// verification in the configuration after a change: the device sent a confirmation – did it really take effect? (planverify)
const CHG_VERIFY = {
  pending: [__("kontrola…"), "muted", __("Po další plné inventuře se změna porovná s konfigurací zařízení.")],
  ok: ["✓ " + __("ověřeno"), "ok", __("Změna je v konfiguraci zařízení (kontrola po aplikaci).")],
  failed: ["▲ " + __("neprojevila se"), "bad", __("Zařízení změnu potvrdilo, ale v konfiguraci ji kontrola nenašla.")],
  unverified: [__("neověřeno"), "muted", __("Inventura se po změně do 30 minut nenačetla, kontrola neproběhla.")],
};
const chgVal = (v) => v == null || v === "" ? "–" : typeof v === "object" ? JSON.stringify(v) : String(v);
const CHG_RESULT = { applied: __("použito"), failed: __("selhalo"), rolled_back: __("vráceno zařízením"), confirming: __("čeká na potvrzení") };

async function loadChanges(id) {
  if (!id) return;
  if (chgState.id !== id) { chgState.open = {}; chgState.data = null; }
  let v;
  try { v = await api("GET", `/tenants/${tenantId}/devices/${id}/changes?days=${chgState.days}&src=${chgState.src}&q=${encodeURIComponent(chgState.q)}`); }
  catch (e) { return msg(e.message, true); }
  if (detailId !== id) return;
  chgState.id = id; chgState.data = v;
  renderChanges();
}

function chgWhen(t) {
  const d = new Date(t), now = new Date(), day = (x) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
  const hm = d.toLocaleTimeString(LOCALE, { hour: "2-digit", minute: "2-digit" });
  const diff = Math.round((day(now) - day(d)) / 86400000);
  return diff === 0 ? __`dnes ${hm}` : diff === 1 ? __`včera ${hm}` : d.toLocaleDateString(LOCALE, { day: "numeric", month: "numeric" }) + " " + hm;
}

function renderChanges() {
  const v = chgState.data, id = chgState.id, c = v.counts;
  segmented($("chg-src"), [["", __`Vše · ${c.all}`], ["controller", __`Controller · ${c.controller}`], ["outside", __`Mimo controller · ${c.outside}`], ["auto", __`Automatika · ${c.auto}`]],
            chgState.src, (x) => { chgState.src = x; loadChanges(id); });
  segmented($("chg-days"), [[7, __("7 dní")], [30, __("30 dní")], [0, __("vše")]], chgState.days, (x) => { chgState.days = x; loadChanges(id); });
  const box = $("chg-list"); box.textContent = "";
  for (const it of v.items) {
    const wrap = el("div", null, "chg-item" + (chgState.open[it.key] ? " open" : ""));
    const head = el("button", null, "chg-row"); head.type = "button";
    head.setAttribute("aria-expanded", String(!!chgState.open[it.key]));
    const who = el("span", null, "chg-who"); who.append(el("b", it.who), el("small", it.origin || "", "muted"));
    head.append(el("span", chgWhen(it.at), "chg-at muted"), who, el("span", CHG_SRC[it.source] || it.source, "chg-pill " + it.source),
                el("span", it.summary, "chg-sum"), el("span", it.n ? __`${it.n}× příkaz` : "", "chg-n muted"));
    if (it.verify && CHG_VERIFY[it.verify]) {
      const [txt, cls, tip] = CHG_VERIFY[it.verify], v = el("span", txt, "chg-ver " + cls); v.title = tip; head.appendChild(v);
    }
    head.addEventListener("click", () => { chgState.open[it.key] = !chgState.open[it.key]; renderChanges(); });
    wrap.appendChild(head);
    if (chgState.open[it.key]) {
      const body = el("div", null, "chg-body");
      const meta = [new Date(it.at).toLocaleString(LOCALE)];
      if (it.result) meta.push(__`výsledek: ${CHG_RESULT[it.result] || it.result}`);
      if (it.guard_note) meta.push(trServer(it.guard_note));
      body.appendChild(el("p", meta.join(" · "), "muted small" + (it.result === "failed" || it.result === "rolled_back" ? " sev-warning" : "")));
      if (it.verify === "failed" && (it.verify_left || []).length) {
        body.appendChild(el("p", __("V konfiguraci se neprojevilo:"), "small sev-warning"));
        const ul = el("ul", null, "small chg-left");
        for (const c of it.verify_left) ul.appendChild(el("li", [c.port, c.field].filter(Boolean).join(" · ") + ": " + chgVal(c.before) + " → " + chgVal(c.after)));
        body.appendChild(ul);
      }
      if (it.commands.length) {
        const code = el("div", null, "chg-code");
        for (const ln of it.commands) {
          const row = el("div", null, "chg-ln" + (ln.op === "+" ? " add" : ln.op === "-" ? " del" : ""));
          row.append(el("span", ln.op === " " ? "" : ln.op, "chg-op"), el("span", ln.text));
          code.appendChild(row);
        }
        body.appendChild(code);
        const copy = el("button", __("Zkopírovat příkazy"), "small"); copy.type = "button";
        copy.addEventListener("click", async () => {
          try { await navigator.clipboard.writeText(it.commands.filter((x) => x.op !== "-").map((x) => x.text).join("\n")); msg(__("Příkazy zkopírovány")); }
          catch (e) { msg(__("Schránka není dostupná"), true); }
        });
        body.appendChild(copy);
      } else if (it.backup_id) {
        const pre = el("pre", __("Načítám rozdíl proti předchozí záloze…"));
        body.appendChild(pre);
        api("GET", `/tenants/${tenantId}/devices/${id}/backups/${it.backup_id}/diff`)
          .then((r) => { pre.textContent = r.diff || __("Záloha se od předchozí neliší."); })
          .catch((e) => { pre.textContent = e.message; });
      }
      wrap.appendChild(body);
    }
    box.appendChild(wrap);
  }
  if (!v.items.length) box.appendChild(el("p", chgState.q || chgState.src ? __("Nic neodpovídá filtru.") : __("Zatím žádná zaznamenaná změna."), "muted"));
}
let chgTimer = null;
$("chg-q").addEventListener("input", () => {
  clearTimeout(chgTimer);
  chgTimer = setTimeout(() => { chgState.q = $("chg-q").value.trim(); if (detailId) loadChanges(detailId); }, 300);
});

// --- device detail -----------------------------------------------------------------

let detailId = null;
let detailData = null;

// a device with Wi-Fi radios (or with the AP role) has a Wi-Fi tab in the panel
// isolation of a managed device: itself only to the controller and private networks; an exception with an audit
function isoCell(d) {
  const box = el("span", d.isolation.internet ? __("povolen (výjimka) ") : __("jen controller a privátní sítě "));
  if (canManage()) {
    const allow = !d.isolation.internet;
    box.appendChild(actBtn(allow ? __("Povolit přístup do internetu") : __("Zrušit výjimku"), async () => {
      if (!(await ask(allow ? __("Povolit tomuto zařízení přístup do internetu? (např. dočasně kvůli diagnostice – zapíše se do auditu)")
                            : __("Zrušit výjimku? Zařízení bude zase smět jen na controller a do privátních sítí.")))) return;
      try { const r = await api("PUT", `/tenants/${tenantId}/devices/${d.device.id}/internet`, { allow }); showApply(r.apply); openDetail(d.device.id); }
      catch (e) { msg(e.message, true); }
    }));
  }
  return box;
}

function hasWifi(d) {
  return (d.interfaces || []).some((i) => /^(wifi|wlan|wireless)/.test(String(i.type || "")) || /^(wifi|wlan)\d/.test(String(i.name || "")))
    || (d.device && d.device.role === "ap");
}

// Wi-Fi tab of the device panel: radios of this AP, SSIDs, channels, AP group
async function loadDevWifi(id) {
  const box = $("d-wifi"); box.textContent = "";
  const dev = detailData && detailData.device;
  if (!dev || !dev.site_id) { box.appendChild(el("p", __("Zařízení není v lokalitě."), "muted")); return; }
  let w, it;
  try {
    [w, it] = await Promise.all([api("GET", `/tenants/${tenantId}/sites/${dev.site_id}/wifi`),
                                 api("GET", `/tenants/${tenantId}/sites/${dev.site_id}/intent`).catch(() => null)]);
  } catch (e) { box.appendChild(el("p", e.message, "sev-error")); return; }
  if (id !== detailId) return;
  const mine = w.radios.filter((r) => r.device_id === id);
  const groups = ((it && it.intent && it.intent.wifi) || {}).groups || [];
  const di = it && (it.devices || []).find((x) => x.id === id);
  const grp = di && di.ap_group ? (groups.find((g) => g.id === di.ap_group) || {}).name : null;
  const info = el("dl", null, "dq-info");
  const row = (k, v) => { info.append(el("dt", k), el("dd", v)); };
  row(__("Skupina AP"), grp || (groups.length ? __("bez skupiny (vysílá SSID pro všechna AP)") : "–"));
  row("SSID", [...new Set(mine.map((r) => r.ssid).filter(Boolean))].join(", ") || "–");
  row(__("Klienti"), String(mine.reduce((a, r) => a + (r.clients || 0), 0)));
  box.appendChild(info);
  const t = el("table", null, "ptable");
  const hr = el("tr"); for (const h of [__("Rádio"), "SSID", __("Pásmo"), __("Kanál"), __("Šířka"), __("Výkon"), __("Klienti"), __("Signál prům./min")]) hr.appendChild(el("th", h));
  const th = el("thead"); th.appendChild(hr); t.appendChild(th);
  const tb = el("tbody");
  for (const r of mine) {
    const tr = el("tr", null, r.disabled ? "muted" : "");
    tr.append(el("td", r.interface + (r.master ? __` (virt. na ${r.master})` : "") + (r.capsman ? " · CAPsMAN" : "") + (r.disabled ? __(" · vypnuté") : !r.running ? __(" · neběží") : "")),
              el("td", r.ssid || ""), el("td", r.band || ""),
              el("td", r.freq_now ? `${chanNum(r.freq_now)} · ${r.freq_now} MHz` : r.frequency || ""),
              el("td", r.width_now ? `${r.width_now} MHz` : r.width || ""), el("td", r.tx_power != null ? `${r.tx_power} dBm` : "–"),
              el("td", String(r.clients)), el("td", r.signal_avg != null ? `${r.signal_avg} / ${r.signal_min} dBm` : ""));
    tb.appendChild(tr);
  }
  if (!mine.length) { const tr = el("tr"); const td = el("td", __("Rádia zatím bez dat (inventura běží každých 5 min)"), "muted"); td.colSpan = 8; tr.appendChild(td); tb.appendChild(tr); }
  t.appendChild(tb);
  box.appendChild(t);
  const go = el("button", __("Nastavení Wi-Fi lokality"), "small secondary"); go.type = "button";
  go.onclick = () => { closeDetail(); openSub("settings", "wifi"); };
  box.appendChild(go);
}

function kv(tbody, rows) {
  tbody.textContent = "";
  for (const row of rows) {
    if (!row) continue;
    const [k, v] = row;
    if (v === undefined || v === null || v === "") continue;
    const td = el("td"); if (typeof v === "object") td.appendChild(v); else td.textContent = String(v);
    const tr = el("tr"); tr.append(el("th", k), td); tbody.appendChild(tr);
  }
}

async function openDetail(id) {
  detailId = id;
  let d;
  try { d = await api("GET", `/tenants/${tenantId}/devices/${id}`); } catch (e) { return msg(e.message, true); }
  show("detail");
  detailData = d;
  $("d-ov-wifi").hidden = !hasWifi(d);
  openDetailTab(prefs.detailTab === "diag" ? "over" : prefs.detailTab || "over");
  renderDevices();
  if (!watch || watch.id !== id) { $("d-live").hidden = true; watchDevice(id, null, true); }
  const dev = d.device, sm = d.summary;
  $("d-title").textContent = "";
  {
    const dot = el("i", "", "mg-dot " + (dev.managed_at ? "full" : "watch"));
    dot.title = dev.managed_at ? __("Řízené – controller nastavuje porty, VLAN, NTP a Wi-Fi") : __("Sledované – controller jen čte");
    $("d-title").append(dot, document.createTextNode(dev.identity || dev.serial));
  }
  {
    // subtitle: model · role · state; the most important alerts right away as bars above the tabs
    const sub = $("d-sub"); sub.textContent = "";
    const on = dev.state === "adopted" && !(devOf(id) && devOf(id).online === false);
    const stName = dev.state === "adopted" ? (on ? "online" : "offline") : dev.state;
    sub.append(document.createTextNode([dev.model, dev.role && dev.role !== "unknown" ? dev.role : null].filter(Boolean).join(" · ") + " · "), el("i", "", "dot " + (on ? "ok" : "bad")), el("span", stName, on ? "st-ok" : "st-bad"));
    const bn = $("d-banners"); bn.textContent = "";
    for (const x of (d.warnings || []).slice(0, 2)) bn.appendChild(el("div", x.text, "dd-banner " + (x.severity === "critical" ? "bad" : "warn")));
  }
  renderQuickInfo($("d-quick"), devOf(id).id === id && devOf(id).serial ? devOf(id) : { ...dev, id }, d);
  const w = $("d-warn"); w.textContent = "";
  for (const x of d.warnings) w.appendChild(el("p", (x.severity === "critical" ? "⚠ " : "ⓘ ") + x.text, "sev-" + (x.severity === "critical" ? "error" : "warning")));
  if (dev.inventory_error) w.appendChild(el("p", __("Inventura: ") + dev.inventory_error, "sev-warning"));
  const pk = d.packages;
  if (pk && pk.wifi && !pk.wifi.ok) {
    const p = el("p", __`⚠ Wi-Fi ovladač: ${pk.wifi.problem}`, "sev-warning");
    if (pk.wifi.fix && dev.state === "adopted") {
      const b = el("button", __`Vyměnit na ${pk.wifi.fix.install}`, "small"); b.type = "button";
      b.addEventListener("click", () => sendCommand(dev, "wifi_package",
        __`Stáhnout ${pk.wifi.fix.install}` + (pk.wifi.fix.remove.length ? __`, odinstalovat ${pk.wifi.fix.remove.join(", ")}` : "") +
        __(" a restartovat (Wi-Fi konfigurace rádií se změní, AP pak převezme CAPsMAN)")));
      p.append(" ", b);
    }
    w.appendChild(p);
  }
  if (pk && pk.mismatch && pk.mismatch.length)
    w.appendChild(el("p", __`⚠ Balíčky s jinou verzí než RouterOS (po restartu budou vypnuté): ${pk.mismatch.join(", ")}`, "sev-warning"));
  const listed = (devicesCache || []).find((x) => x.id === id);
  const fl = $("d-flow"); fl.textContent = "";
  if (listed && flowActive(listed)) fl.appendChild(flowBanner(listed));
  const up = $("d-upgrade");
  up.hidden = !(listed && listed.update_available && dev.state === "adopted");
  if (!up.hidden) { up.textContent = __`Aktualizovat → ${listed.latest_version}`; up.onclick = () => upgradeDevice(listed); }
  $("d-notes").hidden = true;
  if (!up.hidden) loadReleaseNotes(id);
  const fw = $("d-firmware");
  fw.hidden = !(dev.state === "adopted" && sm.firmware && sm.firmware_upgrade && sm.firmware_upgrade !== sm.firmware);
  if (!fw.hidden) {
    fw.textContent = `RouterBOOT → ${sm.firmware_upgrade}`;
    fw.onclick = async () => {
      if (!(await ask(__`Aktualizovat RouterBOOT ${sm.firmware} → ${sm.firmware_upgrade}? Zařízení se restartuje.`))) return;
      api("POST", `/tenants/${tenantId}/devices/${id}/commands`, { kind: "firmware" })
        .then(() => msg(__("Aktualizace RouterBOOT naplánována"))).catch((e) => msg(e.message, true));
    };
  }
  const es = $("d-edit-site"); es.textContent = "";
  for (const st of sites) { const o = el("option", st.name); o.value = st.id; es.appendChild(o); }
  es.value = dev.site_id || "";
  const er = $("d-edit-role"); er.textContent = "";
  for (const r of ["unknown", "gateway", "switch", "ap", "ptp"]) { const o = el("option", ROLE_NAME[r]); o.value = r; er.appendChild(o); }
  er.value = dev.role || "unknown";
  $("d-edit-note").value = dev.note || "";
  $("d-edit-name").value = dev.identity_pending || dev.identity || "";
  $("d-edit-name").placeholder = dev.serial;
  $("d-edit-name").title = dev.identity_pending && dev.identity_pending !== dev.identity
    ? __`Nové jméno ${dev.identity_pending} čeká na potvrzení zařízením` : __("Jméno v RouterOS (/system identity)");
  // Settings: managed / monitored in words, a button to the management window
  setDevMode(!!d.device.managed_at);
  const sec = $("d-security"); sec.textContent = "";
  if (!d.security) sec.appendChild(el("li", __("Zatím bez inventury"), "muted"));
  else if (!d.security.length) sec.appendChild(el("li", __("Bez nálezů ✓"), "muted"));
  for (const f of d.security || []) {
    const li = el("li", (f.severity === "critical" ? "⚠ " : "") + f.text,
                  "sev-" + (f.severity === "critical" ? "error" : f.severity));
    if (f.fix) { li.appendChild(document.createTextNode(" → ")); li.appendChild(el("code", f.fix)); }
    sec.appendChild(li);
  }
  renderFirewall(d.firewall);
  phState.port = ""; loadPortHistory(id);
  const da = $("d-alerts"); da.textContent = "";
  for (const a of d.alerts || []) da.appendChild(el("li", a.message, "sev-" + (a.severity === "critical" ? "error" : a.severity)));
  // alerts collapsed into one row – the panel content stays at the top
  const nIss = w.children.length + da.children.length;
  const crit = (d.warnings || []).some((x) => x.severity === "critical") || (d.alerts || []).some((a) => a.severity === "critical");
  $("d-issues").hidden = !nIss;
  $("d-issues-sum").textContent = nIss ? __`⚠ ${nIss} upozornění – zobrazit` : __("Co přinese aktualizace – zobrazit");
  $("d-issues-sum").className = crit ? "sev-error" : "sev-warning";
  grpPicker($("d-groups"), "device", d.id, () => { if (!$("view-devices").hidden) renderDevices(); });
  kv($("d-summary"), [
    [__("Sériové číslo"), dev.serial], ["RouterOS", dev.ros_version], [__("Kanál / dostupná"), sm.update_channel ? `${sm.update_channel} / ${sm.latest_version || "?"}` : null],
    ["RouterBOOT", sm.firmware ? `${sm.firmware}${sm.firmware_upgrade && sm.firmware_upgrade !== sm.firmware ? " → " + sm.firmware_upgrade : ""}` : null],
    [__("Uptime"), sm.uptime], ["CPU", sm.cpu_load != null ? `${sm.cpu_load} %${sm.cpu ? ` (${sm.cpu})` : ""}` : null],
    [__("Paměť"), sm.memory_used_pct != null ? `${sm.memory_used_pct} %` : null], [__("Úložiště"), sm.hdd_used_pct != null ? `${sm.hdd_used_pct} %` : null],
    [__("Role"), ROLE_NAME[dev.role] || dev.role],
    [__("Režim"), (() => { const x = el("a", dev.managed_at ? __("Řízené – controller nastavuje porty, VLAN, NTP a Wi-Fi") : __("Sledované – controller jen čte"));
      x.href = "#"; x.title = __("Otevřít záložku Řízení"); x.addEventListener("click", (e) => { e.preventDefault(); openDetailTab("manage"); }); return x; })()],
    d.isolation ? [__("Internet"), isoCell(d)] : null,
    [__("Lokalita"), dev.site], [__("Poznámka"), dev.note], isLocal() ? [__("Adresa správy"), dev.tunnel_ip || "–"] : [__("Tunel"), __`${dev.tunnel_ip || "–"} přes ${dev.concentrator || "–"}`],
    [__("Check-in"), fmtTime(dev.last_checkin_at)], [__("Inventura"), fmtTime(dev.inventory_at)], [__("Záloha"), fmtTime(dev.backup_at)],
  ]);
  if (d.ntp) kv($("d-ntp"), [[__("Klient"), d.ntp.client_enabled ? __("zapnutý") : __("vypnutý")], [__("Servery"), d.ntp.servers.join(", ") || "–"],
                             [__("Stav"), d.ntp.status], ["NTP server", d.ntp.server_enabled ? __("zapnutý") : __("vypnutý")], [__("Časová zóna"), d.ntp.timezone]]);
  // VLAN
  const vs = $("d-vlan-status"), vl = $("d-vlan"); vl.textContent = "";
  $("d-vlan-preview").hidden = true;
  if (d.vlan) {
    const label = { conforming: __("odpovídá modelu"), simple: __("bez VLAN"), legacy: __("starý způsob – doporučena migrace"), unknown: __("bez dat") };
    vs.textContent = label[d.vlan.status] || d.vlan.status; vs.className = "badge " + d.vlan.status;
    for (const f of d.vlan.findings) {
      const li = el("li", f.text + (f.objects.length ? " – " + f.objects.join(", ") : ""), "sev-" + f.severity);
      vl.appendChild(li);
    }
    $("d-vlan-plan").hidden = d.vlan.status !== "legacy";
  }
  // interfaces and neighbours
  trafficState.iface = "*"; trafficState.lastPort = null; trafficData = null;
  $("port-edit").hidden = true;
  renderPorts(id, d);
  showTraffic(id, "*");
  const it = $("d-ifaces"); it.textContent = "";
  for (const i of d.interfaces) {
    const tr = el("tr");
    tr.className = "clickable";
    tr.title = __("Graf provozu");
    tr.addEventListener("click", () => jumpPorts(detailId, i.name));
    const p = i.port || {};
    let link = "";
    if (p.rate) link = p.rate + (p.full_duplex === false ? " half-duplex" : "");
    else if (p.link && p.link !== "link-ok") link = p.link;
    if (p.sfp_rx_power) link += ` (SFP RX ${p.sfp_rx_power} dBm)`;
    const vlan = [p.pvid && p.pvid !== "1" ? `PVID ${p.pvid}` : (p.pvid ? "PVID 1" : ""),
                  p.untagged && p.untagged.length ? `U ${p.untagged.join(",")}` : "",
                  p.tagged && p.tagged.length ? `T ${p.tagged.join(",")}` : ""].filter(Boolean).join(" · ");
    const poe = p.poe ? p.poe + (p.poe_power ? ` ${p.poe_power} W` : "") : "";
    const stp = p.stp_role ? p.stp_role.replace("-port", "") + (p.stp_forwarding === false ? __(" (blokuje)") : "") + (p.edge ? " · edge" : "") : "";
    tr.append(el("td", i.name), el("td", i.type), el("td", i.disabled ? __("vypnuté") : i.running ? __("běží") : __("neběží"), i.running ? "" : "sev-warning"),
              el("td", link, p.full_duplex === false ? "sev-warning" : ""), el("td", vlan), el("td", stp, p.stp_forwarding === false ? "sev-warning" : ""), el("td", poe),
              el("td", i.mac || ""), el("td", i.link_downs || "0"), el("td", `${i.rx_error || 0} / ${i.tx_error || 0}`), el("td", i.comment || ""));
    it.appendChild(tr);
  }
  $("d-ifaces-n").textContent = `(${d.interfaces.length})`;
  $("d-neigh-n").textContent = `(${(d.neighbors || []).length})`;
  const nt = $("d-neigh"); nt.textContent = "";
  for (const n of d.neighbors) {
    const tr = el("tr");
    tr.append(el("td", n.interface), el("td", n.identity || ""), el("td", n.board || n.platform || ""), el("td", n.address || ""), el("td", n["mac-address"] || ""));
    nt.appendChild(tr);
  }
  // backups
  const bt = $("d-backups"); bt.textContent = ""; $("d-diff").hidden = true;
  for (const b of d.backups) {
    const tr = el("tr");
    tr.append(el("td", new Date(b.taken_at).toLocaleString(LOCALE)), el("td", b.reason), el("td", `${Math.round(b.size_bytes / 1024)} kB`),
              el("td", b.changed ? __("ano") : "–"));
    const act = el("td");
    if (b.changed) {
      const df = el("button", __("Rozdíl"), "small secondary");
      df.onclick = async () => {
        try { const r = await api("GET", `/tenants/${tenantId}/devices/${id}/backups/${b.id}/diff`);
              const pre = $("d-diff"); pre.textContent = r.diff || __("Bez rozdílu."); pre.hidden = false; }
        catch (e) { msg(e.message, true); }
      };
      act.appendChild(df);
    }
    const a = el("a", __(" Stáhnout")); a.href = `/api/admin/tenants/${tenantId}/devices/${id}/backups/${b.id}/download`;
    a.title = __("Celý export včetně hesel (jen admin tenanta, auditováno)");
    const ro = el("button", __("Pro obnovu…"), "small secondary"); ro.type = "button";
    ro.addEventListener("click", () => openRestore(id, b.id, d.identity || d.serial, b.taken_at));
    act.append(a, ro);
    tr.appendChild(act); bt.appendChild(tr);
  }
  if (!d.backups.length) { const tr = el("tr"); const td = el("td", __("Zatím žádná záloha"), "muted"); td.colSpan = 5; tr.appendChild(td); bt.appendChild(tr); }
  // historie
  const ht = $("d-history"); ht.textContent = "";
  const PLAN_ST = { draft: __("návrh"), queued: __("ve frontě"), confirming: __("čeká na potvrzení"), applied: __("provedeno"),
                    rolled_back: __("vráceno zařízením"), failed: __("selhalo"), superseded: __("zastaralý"), discarded: __("zahozen") };
  const hist = d.plans.map((p) => [p.created_at, __`plán ${p.module}: ${p.summary}`, PLAN_ST[p.status] || p.status])
    .concat(d.commands.filter((c) => c.kind !== "confirm_plan").map((c) => [c.created_at, __`příkaz ${c.kind}`, c.status]))
    .sort((a, b) => (a[0] < b[0] ? 1 : -1)).slice(0, 25);
  for (const [t, what, st] of hist) { const tr = el("tr"); tr.append(el("td", new Date(t).toLocaleString(LOCALE)), el("td", what), el("td", st)); ht.appendChild(tr); }
}

function closeDetail() {
  $("detail").hidden = true; $("port-edit").hidden = true; detailId = null; detailData = null;
  stopWatch();
  renderDevices();
}
$("d-close").addEventListener("click", closeDetail);
$("d-backup").addEventListener("click", async () => {
  try { const r = await api("POST", `/tenants/${tenantId}/devices/${detailId}/backup`); msg(r.detail); } catch (e) { msg(e.message, true); }
});
$("d-vlan-plan").addEventListener("click", async () => {
  try {
    const r = await api("GET", `/tenants/${tenantId}/devices/${detailId}/vlan-migration`);
    const p = r.plan;
    const steps = $("d-vlan-steps"), notes = $("d-vlan-notes");
    steps.textContent = ""; notes.textContent = "";
    if (!p.ok) for (const b of p.blockers) notes.appendChild(el("li", __("Nelze automaticky: ") + b, "sev-error"));
    for (const s of p.steps) steps.appendChild(el("li", s));
    for (const w of p.warnings) notes.appendChild(el("li", w));
    $("d-vlan-script").textContent = p.script || "";
    $("d-vlan-preview").hidden = false;
  } catch (e) { msg(e.message, true); }
});
setInterval(() => {
  if (!$("app").hidden && tenantId) Promise.all([loadDevices(), loadAlerts()]).then(renderOverview).catch(() => {});
}, 15000);

// --- detail: logs from the device (syslog through the tunnel) ----------------------------------------------
const LOG_LEVELS = [["off", __("Vypnuto")], ["errors", __("Chyby a varování")], ["info", __("Vše (info)")]];
const LOG_HINT = {
  off: __("Zařízení logy neposílá."),
  errors: __("Jen kritické, chyby a varování – obvykle jednotky kB denně."),
  info: __("I informační zprávy (přihlášení, DHCP, Wi-Fi připojení, linky) – obvykle desítky kB až jednotky MB denně, ") +
        __("podle provozu. Nad 600 řádků za minutu se zbytek zahodí."),
};
const SEV_NAME = ["emerg", "alert", __("kritické"), __("chyba"), __("varování"), "notice", "info", "debug"];
const logState = { id: null, q: "", sev: 7, live: false, timer: null, data: null };

function fmtBytes(n) {
  if (n == null) return "–";
  if (n >= 1e9) return (n / 1e9).toFixed(1) + " GB";
  if (n >= 1e6) return (n / 1e6).toFixed(1) + " MB";
  if (n >= 1e3) return Math.round(n / 1e3) + " kB";
  return n + " B";
}

async function loadLogs(id, more) {
  if (!id) return;
  let qs = `q=${encodeURIComponent(logState.q)}&sev=${logState.sev}`;
  if (more && logState.data && logState.data.logs.length) qs += `&before=${logState.data.logs[logState.data.logs.length - 1].id}`;
  let v;
  try { v = await api("GET", `/tenants/${tenantId}/devices/${id}/logs?${qs}`); } catch (e) { return msg(e.message, true); }
  if (detailId !== id) return;
  if (more && logState.data) v.logs = logState.data.logs.concat(v.logs);
  logState.id = id; logState.data = v;
  renderLogs();
}

function renderLogs() {
  const v = logState.data, id = logState.id;
  segmented($("lg-level"), LOG_LEVELS.map(([k, l]) => [k, l, !canManage()]), v.level, async (lvl) => {
    if (!(await ask(__`${LOG_HINT[lvl]}\n\nZměnit logy zařízení na „${LOG_LEVELS.find((x) => x[0] === lvl)[1]}“?`, __("Změnit")))) return;
    try { await api("POST", `/tenants/${tenantId}/devices/${id}/syslog`, { level: lvl }); msg(__("Nastavení logů posláno na zařízení")); loadLogs(id); }
    catch (e) { msg(e.message, true); }
  });
  const vol = v.volume;
  $("lg-volume").textContent = vol.days.length
    ? __`≈ ${fmtBytes(vol.avg_bytes_per_day)} denně · ${vol.avg_lines_per_day} řádků/den${vol.dropped ? ` · zahozeno ${vol.dropped}` : ""} · uchovává se ${v.retention_days} dní`
    : __`uchovává se ${v.retention_days} dní`;
  $("lg-hint").textContent = LOG_HINT[v.level];
  segmented($("lg-sev"), [[7, __("vše")], [4, __("varování+")], [3, __("chyby+")]], logState.sev, (s) => { logState.sev = s; loadLogs(id); });
  drawLogVolume(vol.days);
  const tb = $("lg-rows"); tb.textContent = "";
  for (const r of v.logs) {
    const tr = el("tr", null, "lg-" + (r.severity <= 3 ? "err" : r.severity === 4 ? "warn" : "info"));
    const t = new Date(r.at);
    tr.append(el("td", t.toLocaleString(LOCALE, { day: "numeric", month: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" }), "mono small"),
              el("td", SEV_NAME[r.severity] || r.severity, "lg-sev"), el("td", r.topics, "muted small"), el("td", r.message, "wrap"));
    tb.appendChild(tr);
  }
  if (!v.logs.length) {
    const tr = el("tr"); const td = el("td", v.level === "off" ? __("Logy jsou vypnuté – zapni je nahoře.") : __("Zatím žádné logy."), "muted");
    td.colSpan = 4; tr.appendChild(td); tb.appendChild(tr);
  }
  $("lg-more").hidden = v.logs.length < 300;
}

// log volume per day – columns (bytes), rows in the tooltip
function drawLogVolume(days) {
  const box = $("lg-chart"); box.textContent = "";
  if (!days.length) return;
  const W = 280, H = 56, max = Math.max(...days.map((d) => d.bytes), 1), bw = W / days.length;
  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H + 14}`, width: W, height: H + 14, class: "lg-bars" });
  days.forEach((d, i) => {
    const h = Math.max(2, (d.bytes / max) * H);
    const r = svgEl("rect", { x: i * bw + 3, y: H - h, width: bw - 6, height: h, rx: 2 });
    r.appendChild(svgEl("title", {}, __`${d.day}: ${fmtBytes(d.bytes)}, ${d.lines} řádků${d.dropped ? `, zahozeno ${d.dropped}` : ""}`));
    svg.appendChild(r);
    svg.appendChild(svgEl("text", { x: i * bw + bw / 2, y: H + 12 }, d.day.slice(8) + "."));
  });
  box.appendChild(svg);
}

$("lg-q").addEventListener("input", () => {
  clearTimeout(logState.qt);
  logState.qt = setTimeout(() => { logState.q = $("lg-q").value.trim(); loadLogs(detailId); }, 300);
});
$("lg-refresh").addEventListener("click", () => loadLogs(detailId));
$("lg-more").addEventListener("click", () => loadLogs(detailId, true));
$("lg-live").addEventListener("change", () => {
  clearInterval(logState.timer);
  if ($("lg-live").checked) logState.timer = setInterval(() => {
    if (detailId && !$("dp-logs").hidden && !$("detail").hidden) loadLogs(detailId); else { clearInterval(logState.timer); $("lg-live").checked = false; }
  }, 5000);
});

// --- detail: speed test between devices ----------------------------------------------------
const bwState = { id: null, v: null, dur: 10, dir: "both", proto: "tcp", poll: null };
const BW_DIR = [["both", __("oba směry")], ["transmit", __("odesílání")], ["receive", __("příjem")]];

async function loadBw(id) {
  if (!id) return;
  let v;
  try { v = await api("GET", `/tenants/${tenantId}/devices/${id}/bwtest`); } catch (e) { return msg(e.message, true); }
  if (detailId !== id) return;
  bwState.id = id; bwState.v = v;
  renderBw();
  const run = v.tests.find((t) => t.status === "running");
  if (run) bwPoll(run.id);
}

function renderBw() {
  const v = bwState.v;
  const to = $("bw-to"), prev = to.value; to.textContent = "";
  const sorted = [...v.targets].sort((a, b) => (b.same_site - a.same_site) || (a.site || "").localeCompare(b.site || ""));
  for (const t of sorted) { const o = el("option", `${t.name}${t.same_site ? "" : " · " + (t.site || __("jiná lokalita"))}`); o.value = t.id; to.appendChild(o); }
  to.value = sorted.some((t) => t.id === prev) ? prev : (sorted[0] ? sorted[0].id : "");
  if (!sorted.length) { const o = el("option", __("— žádné jiné online zařízení —")); o.value = ""; to.appendChild(o); }
  bwAddrs();
  segmented($("bw-dur"), v.durations.map((d) => [d, `${d} s`]), bwState.dur, (d) => { bwState.dur = d; renderBw(); });
  segmented($("bw-dir"), BW_DIR, bwState.dir, (d) => { bwState.dir = d; renderBw(); });
  segmented($("bw-proto"), [["tcp", "TCP"], ["udp", "UDP"]], bwState.proto, (p) => { bwState.proto = p; renderBw(); });
  // data estimate: for every 100 Mb/s of speed
  const mb = bwState.dur * 100e6 / 8 / 1e6 * (bwState.dir === "both" ? 2 : 1);
  $("bw-est").textContent = __`Spotřeba dat ≈ ${Math.round(mb)} MB na každých 100 Mb/s rychlosti linky (pozor na LTE a měřené linky).`;
  $("bw-start").disabled = !canOperate() || !sorted.length;
  const h = $("bw-hist"); h.textContent = "";
  for (const t of v.tests) h.appendChild(bwCard(t));
  if (!v.tests.length) h.appendChild(el("p", __("Zatím žádný test."), "muted"));
}
function bwAddrs() {
  const t = bwState.v.targets.find((x) => x.id === $("bw-to").value);
  const a = $("bw-addr"); a.textContent = "";
  for (const x of (t ? t.addresses : [])) { const o = el("option", `${x.address} (${x.interface})`); o.value = x.address; a.appendChild(o); }
  a.value = t && t.addresses.length ? t.addresses[0].address : "";
}
$("bw-to").addEventListener("change", bwAddrs);

$("bw-start").addEventListener("click", async () => {
  const t = bwState.v.targets.find((x) => x.id === $("bw-to").value);
  if (!t) return;
  if (!(await ask(__`Test rychlosti ${bwState.dur} s k ${t.name} (${$("bw-addr").value})?\n\n${$("bw-est").textContent}`, __("Spustit")))) return;
  try {
    const r = await api("POST", `/tenants/${tenantId}/devices/${bwState.id}/bwtest`,
      { to: t.id, address: $("bw-addr").value, duration: bwState.dur, direction: bwState.dir, protocol: bwState.proto });
    bwPoll(r.id, Date.now());
  } catch (e) { msg(e.message, true); }
});

function bwPoll(testId, started) {
  clearInterval(bwState.poll);
  const live = $("bw-live"); live.hidden = false;
  const t0 = started || Date.now();
  const tick = async () => {
    const s = Math.round((Date.now() - t0) / 1000);
    live.textContent = "";
    const bar = el("div", null, "bw-bar"); const fill = el("i"); fill.style.width = Math.min(100, (s / (bwState.dur + 6)) * 100) + "%";
    bar.appendChild(fill);
    live.append(el("b", __`Test běží… ${s} s`), bar);
    let v;
    try { v = await api("GET", `/tenants/${tenantId}/devices/${bwState.id}/bwtest`); } catch (_e) { return; }
    const t = v.tests.find((x) => x.id === testId);
    if (t && t.status !== "running") {
      clearInterval(bwState.poll); live.hidden = true; bwState.v = v; renderBw();
      msg(t.status === "done" ? __`Test hotový: ↑ ${fmtBps(t.result.tx_avg)} / ↓ ${fmtBps(t.result.rx_avg)}` : __`Test selhal: ${t.error}`, t.status !== "done");
    }
  };
  bwState.poll = setInterval(tick, 2000);
  tick();
}

function bwCard(t) {
  const c = el("div", null, "bw-card " + t.status);
  const head = el("div", null, "bw-head");
  head.append(el("b", `${t.from_name || "?"} → ${t.to_name || "?"}`), el("span", `${t.address} · ${t.params.duration} s · ${t.params.protocol.toUpperCase()}`, "muted small"),
              el("span", fmtTime(t.started_at), "muted small"));
  c.appendChild(head);
  if (t.status === "running") { c.appendChild(el("div", __("běží…"), "muted")); return c; }
  if (t.status === "failed") { c.appendChild(el("div", t.error || __("selhalo"), "sev-error")); return c; }
  const r = t.result;
  const nums = el("div", null, "bw-nums");
  const num = (label, val, sub, cls) => { const d = el("div", null, "bw-num " + (cls || "")); d.append(el("span", label), el("b", val), el("small", sub || "")); nums.appendChild(d); };
  num(__("↑ odesílání"), fmtBps(r.tx_avg), r.tx_max ? `max ${fmtBps(r.tx_max)}` : "", "tx");
  num(__("↓ příjem"), fmtBps(r.rx_avg), r.rx_max ? `max ${fmtBps(r.rx_max)}` : "", "rx");
  num(__("CPU zdroj / cíl"), `${r.cpu_local ?? "–"} % / ${r.cpu_remote ?? "–"} %`, (r.cpu_local >= 90 || r.cpu_remote >= 90) ? __("limitem je CPU") : "", (r.cpu_local >= 90 || r.cpu_remote >= 90) ? "warn" : "");
  if (r.lost && r.lost !== "0") num(__("ztracené pakety"), r.lost, "", "warn");
  c.append(nums, bwChart(r.samples));
  return c;
}

// test progress: sending and receiving per second
function bwChart(samples) {
  const W = 560, H = 120, P = 28;
  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, class: "bw-chart" });
  const max = Math.max(1, ...samples.map((s) => Math.max(s.tx || 0, s.rx || 0)));
  const n = Math.max(1, samples.length - 1);
  const x = (i) => P + (i / n) * (W - P - 6), y = (v) => H - 16 - (v / max) * (H - 26);
  for (const f of [0.5, 1]) {
    svg.appendChild(svgEl("line", { x1: P, x2: W - 6, y1: y(max * f), y2: y(max * f), class: "grid" }));
    svg.appendChild(svgEl("text", { x: 2, y: y(max * f) + 4, class: "ax" }, fmtBps(max * f).replace(" ", "")));
  }
  for (const [k, cls] of [["tx", "tx"], ["rx", "rx"]]) {
    const pts = samples.map((s, i) => (s[k] == null ? null : `${x(i).toFixed(1)},${y(s[k]).toFixed(1)}`)).filter(Boolean);
    if (pts.length > 1) svg.appendChild(svgEl("polyline", { points: pts.join(" "), class: "ln " + cls }));
  }
  svg.appendChild(svgEl("text", { x: W - 6, y: H - 2, class: "ax end" }, `${samples.length} s`));
  return svg;
}

// --- Wi-Fi: roaming and the client timeline ----------------------------------------------------------
const roamState = { hours: 24, data: null };
const RANGES = [[1, "1 h"], [6, "6 h"], [24, "24 h"], [72, __("3 dny")], [168, __("7 dní")]];
const FIND_ICON = { warning: "⚠", info: "ⓘ", ok: "✓" };
const ROAM_HOW = { ft: __("rychlý přechod (FT)"), roam: __("přechod"), reconnect: __("přechod s plným přihlášením"), inferred: __("přechod (odvozený z inventury)") };

async function loadRoaming() {
  let r;
  try { r = await api("GET", `/tenants/${tenantId}/sites/${siteId()}/wifi/roaming?hours=${roamState.hours}`); } catch (e) { return msg(e.message, true); }
  roamState.data = r;
  renderRoaming();
}

const laneName = (lanes, key) => { const l = lanes.find((x) => x.key === key); return l ? `${l.ap} ${l.radio}${l.band ? " · " + l.band + " GHz" : ""}` : key; };

function renderRoaming() {
  const r = roamState.data;
  segmented($("roam-range"), RANGES, roamState.hours, (h) => { roamState.hours = h; loadRoaming(); });
  const lg = r.logging || { on_: 0, n: 0 };
  $("roam-log").textContent = __`Wi-Fi události: ${lg.on_} z ${lg.n} zařízení`;
  const bn = $("roam-banner"); bn.textContent = "";
  if (!lg.on_) {
    const b = el("div", null, "banner info");
    b.appendChild(document.createTextNode(__("Přesné časy roamingu a důvody odpojení přijdou z logů AP. Bez nich je časová osa jen podle inventury (po 5 minutách). ")));
    if (canManage()) {
      const on = el("button", __("Zapnout Wi-Fi události na lokalitě"), "small"); on.type = "button";
      on.onclick = async () => {
        if (!(await ask(__("Zapnout na všech zařízeních s Wi-Fi posílání událostí klientů (připojení, odpojení, roaming)?\n\nData: obvykle desítky kB až jednotky MB denně na AP podle počtu klientů."), __("Zapnout")))) return;
        try { const x = await api("POST", `/tenants/${tenantId}/sites/${siteId()}/syslog`, { wifi: true }); msg(__`Wi-Fi události zapnuté na ${x.devices} zařízeních`); loadRoaming(); }
        catch (e) { msg(e.message, true); }
      };
      b.appendChild(on);
    }
    bn.appendChild(b);
  }
  const box = $("roam-clients"); box.textContent = "";
  for (const c of r.clients.filter((x) => x.score > 0 || x.roams).slice(0, 40)) {
    const row = el("div", null, "roam-row clickable");
    const nm = el("div", null, "roam-nm");
    const txt = el("div", null, "roam-txt"); txt.append(el("b", clientName(c)), el("span", c.mac, "mono muted small"));
    nm.append(clientAvatar(c, "sm"), txt);
    const st = el("div", null, "roam-st");
    st.append(el("span", `↔ ${c.roams}`, "wpill"), el("span", `✕ ${c.disconnects}`, "wpill" + (c.disconnects >= 3 ? " bad" : "")),
              el("span", c.min_signal != null ? `${c.min_signal} dBm` : "–", "wpill" + (c.min_signal != null && c.min_signal <= -75 ? " bad" : "")));
    const fs = el("div", null, "roam-f");
    for (const f of c.findings.slice(0, 3)) fs.appendChild(el("span", `${FIND_ICON[f.severity] || ""} ${f.text}`, "rf " + f.severity));
    row.append(nm, st, fs);
    row.addEventListener("click", () => openInsight(c.mac));
    withCtx(row, clientName(c), () => [{ label: __("Rozbor připojení"), act: () => openInsight(c.mac) },
      { label: __("Upravit klienta…"), act: () => openClient(c) }, { label: __("Kopírovat MAC"), act: () => copyText(c.mac, "MAC") }]);
    box.appendChild(row);
  }
  if (!box.children.length) box.appendChild(el("p", r.clients.length ? __("Žádný klient s problémem v tomto období ✓") : __("Zatím žádná data o Wi-Fi klientech."), "muted"));
  // transition matrix: from → to, count
  const mx = $("roam-matrix"); mx.textContent = "";
  if (!r.matrix.length) { mx.appendChild(el("p", __("Žádné přechody."), "muted")); return; }
  const max = Math.max(...r.matrix.map((x) => x.n));
  const t = el("table", null, "roam-mx");
  for (const x of r.matrix.slice(0, 20)) {
    const tr = el("tr");
    const bar = el("td", null, "mxcell"); const i = el("i", null, "mxbar"); i.style.width = Math.max(6, (x.n / max) * 100) + "%"; bar.appendChild(i);
    tr.append(el("td", laneName(r.lanes, x.from), "small"), el("td", "→", "muted"), el("td", laneName(r.lanes, x.to), "small"),
              el("td", String(x.n), "num"), bar);
    t.appendChild(tr);
  }
  mx.appendChild(t);
}

// --- device overview: optional columns, sorting, filter ---------------------------------------------
const pctCell = (v, warn = 80, bad = 90) => {
  const td = el("td", null, "num");
  if (v == null) { td.textContent = "–"; td.className += " muted"; return td; }
  const bar = el("span", null, "pbar " + (v >= bad ? "bad" : v >= warn ? "warn" : "ok"));
  const i = el("i"); i.style.width = Math.min(100, v) + "%"; bar.appendChild(i);
  td.append(el("span", `${v} %`), bar);
  return td;
};
// key, label, default visibility, value for sorting/filter, cell rendering
const DEV_COLS = [
  ["state", __("Stav"), true, (d) => d.state, (d) => el("td", STATE_NAME[d.state] || d.state, "state " + d.state)],
  ["name", __("Zařízení"), true, (d) => (d.identity || d.serial || "").toLowerCase(), devNameCell],
  ["note", __("Poznámka"), true, (d) => (d.note || "").toLowerCase(), devNoteCell],
  ["model", __("Model"), true, (d) => d.model || "", (d) => el("td", d.model || "–")],
  ["role", __("Role"), false, (d) => d.role || "", (d) => el("td", (d.role || "–") + (d.managed ? __(" · řízené") : ""), d.managed ? "" : "muted")],
  ["ros", "RouterOS", true, (d) => d.ros_version || "", devVersionCell],
  ["site", __("Lokalita"), true, (d) => d.site || "", (d) => el("td", d.site || "–")],
  ["uptime", __("Uptime"), true, (d) => d.uptime_s ?? -1, (d) => el("td", fmtUptime(d.uptime_s), d.uptime_s != null && d.uptime_s < 3600 ? "warn" : "")],
  ["cpu", "CPU", true, (d) => d.cpu ?? -1, (d) => pctCell(d.cpu)],
  ["mem", "RAM", true, (d) => d.mem_pct ?? -1, (d) => pctCell(d.mem_pct)],
  ["uplink", __("Uplink"), true, (d) => rateNum((uplinksCache[d.id] || {}).rate) || -1, devUplinkCell],
  ["parent", __("Připojeno k"), true, (d) => ((uplinksCache[d.id] || {}).parent_label || "").toLowerCase(), devParentCell],
  ["clients", __("Klienti"), true, (d) => Number(d.clients) || 0, (d) => el("td", d.clients ? String(d.clients) : "–", "num")],
  ["alerts", __("Alerty"), false, (d) => Number(d.alerts) || 0, (d) => el("td", d.alerts ? `⚠ ${d.alerts}` : "–", d.alerts ? "num warn" : "num muted")],
  ["security", __("Bezpečnost"), false, (d) => Number(d.security_issues) || 0,
    (d) => el("td", d.security_issues ? String(d.security_issues) : "✓", d.security_issues ? "num warn" : "num ok")],
  ["arch", __("Architektura"), false, (d) => d.arch || "", (d) => el("td", d.arch || "–", "muted")],
  ["tunnel", __("IP správy"), false, (d) => ipSortKey(d.tunnel_ip), (d) => el("td", d.tunnel_ip || "–", "mono")],
  ["sstp", "SSTP", false, (d) => (d.last_status && d.last_status.sstp) || "", (d) => el("td", (d.last_status && d.last_status.sstp) || "–")],
  ["checkin", __("Check-in"), true, (d) => (d.last_checkin_at ? new Date(d.last_checkin_at).getTime() : 0), (d) => el("td", fmtTime(d.last_checkin_at))],
  ["adopted", __("Adoptováno"), false, (d) => (d.adopted_at ? new Date(d.adopted_at).getTime() : 0), (d) => el("td", d.adopted_at ? new Date(d.adopted_at).toLocaleDateString(LOCALE) : "–")],
];
const DEV_STATES = [["all", __("Vše")], ["adopted", __("Online")], ["offline", __("Offline")], ["pending", __("Čekající")], ["problem", __("S problémem")]];
const devView = Object.assign({ cols: null, sort: "name", dir: 1, state: "all", f: {} }, prefs.devView || {});
let uplinksCache = {};
// --- filter groups in the left panel (like UniFi): checkboxes with counts, a group can be collapsed ------------------
// defs: [key, label, fn(item) → value | array of values | null, value name?, always show?]
// Group counts respect the other groups (and `pre`), so they show how many rows the selection really leaves.
const facetVals = (fn, item) => { const v = fn(item); return v === null || v === undefined || v === "" ? [] : Array.isArray(v) ? v : [v]; };
function facetOk(defs, sel, item, skip) {
  for (const [k, , fn] of defs) {
    const want = (sel || {})[k];
    if (k !== skip && want && want.length && !facetVals(fn, item).some((v) => want.includes(v))) return false;
  }
  return true;
}
function facetGroups(box, scope, items, defs, sel, onChange, pre, limit) {
  box.textContent = "";
  prefs.facetClosed = prefs.facetClosed || {};
  for (const [k, label, fn, nameOf, always] of defs) {
    const counts = new Map();
    for (const it of items) if ((!pre || pre(it)) && facetOk(defs, sel, it, k)) for (const v of facetVals(fn, it)) counts.set(v, (counts.get(v) || 0) + 1);
    const cur = sel[k] || [];
    for (const v of cur) if (!counts.has(v)) counts.set(v, 0);
    if (!counts.size || (counts.size < 2 && !cur.length && !always)) continue;
    const id = scope + "." + k, sec = el("div", null, "facet" + (prefs.facetClosed[id] ? " closed" : ""));
    const h = el("button", null, "facet-h"); h.type = "button"; h.setAttribute("aria-expanded", prefs.facetClosed[id] ? "false" : "true");
    h.append(el("span", label), el("span", "", "facet-chev"));
    h.addEventListener("click", () => { prefs.facetClosed[id] = !prefs.facetClosed[id]; savePrefs(); onChange(); });
    sec.appendChild(h);
    const rows = [...counts].sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0]), LOCALE, { numeric: true }));
    const open = (prefs.facetMore || {})[id], max = limit || 8;
    for (const [v, n] of open ? rows : rows.filter((r, i) => i < max || cur.includes(r[0]))) {
      const l = el("label", null, "check"); const cb = el("input"); cb.type = "checkbox"; cb.checked = cur.includes(v);
      cb.addEventListener("change", () => {
        const now = new Set(sel[k] || []);
        if (cb.checked) now.add(v); else now.delete(v);
        sel[k] = [...now]; onChange();
      });
      l.append(cb, el("span", `${nameOf ? nameOf(v) : v} (${n})`));
      sec.appendChild(l);
    }
    if (rows.length > max) {
      const more = el("button", open ? __("méně") : __`dalších ${rows.length - max}…`, "ux-link facet-more"); more.type = "button";
      more.addEventListener("click", () => { prefs.facetMore = prefs.facetMore || {}; prefs.facetMore[id] = !open; savePrefs(); onChange(); });
      sec.appendChild(more);
    }
    box.appendChild(sec);
  }
  box.hidden = !box.children.length;
}
const facetAny = (sel) => Object.values(sel || {}).some((v) => v && v.length);

// device list filters
const ROLE_NAME = { gateway: __("Brána"), switch: "Switch", ap: "Access point", ptp: __("Spoj PtP"), unknown: __("bez role") };
const STATE_NAME = { adopted: "online", offline: "offline", pending: __("čeká na adopci"), provisioning: __("nastavuje se"), removed: __("odebráno") };
const TODO_NAME = { alert: __("Upozornění"), update: __("Dostupná aktualizace"), security: __("Bezpečnostní nález") };
const DEV_FACETS = [
  ["role", __("Typ zařízení"), (d) => d.role || "unknown", (v) => ROLE_NAME[v] || v, true],
  ["manage", __("Správa"), (d) => d.state === "pending" ? null : d.managed_at ? "full" : "watch", (v) => v === "full" ? __("Řízené") : __("Jen sledované"), true],
  ["todo", __("K řešení"), (d) => [Number(d.alerts) > 0 && "alert", d.update_available && "update", Number(d.security_issues) > 0 && "security"].filter(Boolean),
    (v) => TODO_NAME[v] || v],
  ["ros", "RouterOS", (d) => d.ros_version ? String(d.ros_version).split(" ")[0] : null],
  ["model", __("Model"), (d) => d.model || __("neznámý model")],
  ["site", __("Lokalita"), (d) => d.site || __("bez lokality")],
  ["grp", __("Skupina"), (d) => grpFacet("device", d.id), grpFacetName]];
const devFacetOk = (d, skip) => facetOk(DEV_FACETS, devView.f, d, skip);
function renderDevFacets() {
  const box = $("dev-facets"); if (!box) return;
  devView.f = devView.f || {};
  facetGroups(box, "dev", siteDevices(), DEV_FACETS, devView.f, () => { saveDevView(); renderDevices(); }, (d) => devMatchesState(d, devView.state));
  $("dev-clear").disabled = !facetAny(devView.f) && devView.state === "all" && !$("dev-q").value;
  $("dev-topo").checked = !!devView.topo;
}
// sorting by topology: the parent, its children below it (indented by depth); outside the tree at the end
function devTopoOrder(list) {
  const ids = new Set(list.map((d) => d.id)), kids = new Map(), depth = new Map(), out = [];
  const name = (d) => String(d.identity || d.serial || "").toLowerCase();
  for (const d of list) {
    const par = (uplinksCache[d.id] || {}).parent_id;
    const key = par && ids.has(par) && par !== d.id ? par : "";
    if (!kids.has(key)) kids.set(key, []);
    kids.get(key).push(d);
  }
  const walk = (key, lvl) => {
    for (const d of (kids.get(key) || []).sort((a, b) => name(a).localeCompare(name(b), LOCALE, { numeric: true }))) {
      if (depth.has(d.id)) continue;
      depth.set(d.id, lvl); out.push(d); walk(d.id, lvl + 1);
    }
  };
  walk("", 0);
  for (const d of list) if (!depth.has(d.id)) { depth.set(d.id, 0); out.push(d); }    // a cycle in the data: lose nothing
  return [out, depth];
}
function devUplinkCell(d) {
  const u = uplinksCache[d.id];
  if (!u || (!u.rate && !u.uplink_port)) return el("td", u && u.wan ? "WAN" : "–", "muted");
  const td = el("td", u.rate ? u.rate.replace("bps", "") : "", rateNum(u.rate) >= 1000 ? "gbe" : u.rate ? "fe" : "");
  if (u.uplink_port) td.appendChild(el("span", ` ${u.uplink_port}`, "muted small"));
  return td;
}
function devParentCell(d) {
  const u = uplinksCache[d.id];
  if (!u || !u.parent_label) return el("td", u && u.wan ? __("internet (WAN)") : "–", "muted");
  const td = el("td");
  const a = el("a", u.parent_label + (u.parent_port ? ` · port ${portNum(u.parent_port)}` : ""));
  a.href = "#"; a.title = u.parent_port ? `${u.parent_label}, ${u.parent_port}` : u.parent_label;
  a.addEventListener("click", (ev) => { ev.preventDefault(); ev.stopPropagation && ev.stopPropagation();
    const par = devicesCache.find((x) => x.id === u.parent_id); if (par) openQuick(par); });
  td.appendChild(a);
  return td;
}
const visibleCols = () => DEV_COLS.filter(([k, , def]) => (devView.cols ? devView.cols.includes(k) : def));
function saveDevView() { prefs.devView = devView; savePrefs(); }

function ipSortKey(ip) { return ip ? ip.split(".").map((x) => x.padStart(3, "0")).join(".") : ""; }
function fmtUptime(s) {
  if (s == null) return "–";
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return d ? `${d} d ${h} h` : h ? `${h} h ${m} min` : `${m} min`;
}
function devNameCell(d) {
  const who = el("td", null, "dev-who");
  if (d.state !== "pending" && d.state !== "removed") {
    const dot = el("i", "", "mg-dot " + (d.managed_at ? "full" : "watch"));
    dot.title = d.managed_at ? __("Řízené – controller nastavuje porty, VLAN, NTP a Wi-Fi") : __("Sledované – controller jen čte");
    who.appendChild(dot);
  }
  who.appendChild(el("b", d.identity || d.serial));
  if (d.identity_pending && d.identity_pending !== d.identity) {
    const pend = el("span", ` → ${d.identity_pending}`, "id-pending"); pend.title = __("nové jméno čeká na potvrzení zařízením");
    who.appendChild(pend);
  }
  if (d.identity) who.appendChild(el("div", d.serial, "muted small mono"));
  if (flowActive(d)) who.appendChild(flowChip(d));
  const gch = grpChips("device", d.id); if (gch) who.appendChild(gch);
  if (d.state !== "pending" && d.state !== "removed") {
    who.title = __("Dvojklik = přejmenovat");
    who.addEventListener("dblclick", (ev) => { ev.stopPropagation && ev.stopPropagation(); renameDevice(d); });
  }
  return who;
}
function devNoteCell(d) {
  const nt = el("td", d.note || "", "dev-note" + (d.note ? "" : " muted"));
  if (d.note) nt.title = d.note;
  if (d.state !== "pending" && d.state !== "removed") {
    nt.title = (d.note ? d.note + "\n\n" : "") + __("Dvojklik = upravit poznámku");
    nt.addEventListener("dblclick", (ev) => { ev.stopPropagation && ev.stopPropagation(); editNote(d); });
  }
  return nt;
}
function devVersionCell(d) {
  const td = el("td", d.ros_version);
  if (d.update_available) {
    const u = el("span", ` ↑ ${d.latest_version}`, "warn");
    u.title = __`Dostupná aktualizace v kanálu ${d.update_channel || "?"}`;
    td.appendChild(u);
  }
  if (d.warnings && d.warnings.length) {
    const w = el("span", d.warnings.some((x) => x.severity === "critical") ? " ⚠" : " ⓘ", "warn");
    w.title = d.warnings.map((x) => x.text).join("\n");
    td.appendChild(w);
  }
  return td;
}

async function loadDevices() {
  const [list] = await Promise.all([api("GET", `/tenants/${tenantId}/devices`), loadGroups()]);
  devicesCache = list; devicesLoaded = true;
  setBadge("devices", list.filter((d) => d.state === "pending").length, "warn");
  devTabCounts();
  renderDevices();
  // compute uplinks (site tree) in the background – the list shows right away
  api("GET", `/tenants/${tenantId}/uplinks`).then((u) => { uplinksCache = u || {}; renderDevices(); }).catch(() => {});
  if (ovDrill) renderOverview();  // an open click-through from the overview shows the current state
}

function renderDevices() {
  const cols = visibleCols();
  // header with sorting
  const head = $("devices-head"); head.textContent = "";
  for (const [k, label] of cols) {
    // sorting by topology takes precedence over a column – so a click on the header turns it off, otherwise nothing would happen
    const on = devView.sort === k && !devView.topo;
    const th = el("th", null, "sortable" + (on ? " sorted" : ""));
    th.append(document.createTextNode(label), el("span", on ? (devView.dir > 0 ? " ▲" : " ▼") : "", "sort-ind"));
    th.title = __("Seřadit");
    th.setAttribute("aria-sort", on ? (devView.dir > 0 ? "ascending" : "descending") : "none");
    th.addEventListener("click", () => {
      devView.dir = on ? -devView.dir : 1; devView.sort = k;
      devView.topo = false; $("dev-topo").checked = false;
      saveDevView(); renderDevices();
    });
    head.appendChild(th);
  }
  head.appendChild(el("th", ""));
  segmented($("dev-state"), DEV_STATES.map(([k, l]) => [k, `${l}${k === "all" ? "" : " " + devCount(k)}`]), devView.state,
            (st) => { devView.state = st; saveDevView(); renderDevices(); });
  // filter and sorting
  const q = ($("dev-q").value || "").trim().toLowerCase();
  const col = DEV_COLS.find((c) => c[0] === devView.sort) || DEV_COLS[1];
  renderDevFacets();
  const base = siteDevices();
  const list = base.filter((d) => devMatchesState(d, devView.state) && devFacetOk(d) && (!q ||
      [d.identity, d.serial, d.note, d.model, d.site, d.tunnel_ip, d.ros_version, d.role, d.identity_pending]
        .some((v) => v && String(v).toLowerCase().includes(q))))
    .sort((a, b) => { const x = col[3](a), y = col[3](b); return (x < y ? -1 : x > y ? 1 : 0) * devView.dir; });
  let depth = null;
  if (devView.topo) { const [ordered, dep] = devTopoOrder(list); list.length = 0; list.push(...ordered); depth = dep; }
  $("dev-count").textContent = list.length === base.length ? __`${list.length} zařízení` : `${list.length} z ${base.length}`;
  const tb = $("devices"); tb.textContent = "";
  for (const d of list) {
    const tr = el("tr");
    if (d.state !== "pending") {
      tr.className = "clickable";
      // click = device panel on the right (like UniFi)
      tr.addEventListener("click", (ev) => { if (!["BUTTON", "SELECT", "INPUT", "A"].includes(ev.target.tagName)) openDetail(d.id); });
      if (detailId === d.id && !$("detail").hidden) tr.className += " selected";
      tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter" && ev.target === tr) openDetail(d.id); });
    }
    if (depth && depth.get(d.id)) tr.setAttribute("data-depth", String(Math.min(12, depth.get(d.id))));
    withCtx(tr, d.identity || d.serial, () => deviceMenu(d));
    for (const c of cols) tr.appendChild(c[4](d));
    // actions: approval for pending ones, otherwise update and ⋯ (everything else in the menu – right button)
    const act = el("td", null, "dev-act");
    if (d.state === "pending") act.append(approveControls(d), " ", forgetButton(d));
    else {
      if (d.update_available && d.state === "adopted") {
        const b = el("button", `↑ ${d.latest_version}`, "small"); b.title = __`Aktualizovat na ${d.latest_version}`;
        b.onclick = () => upgradeDevice(d);
        act.append(b, " ");
      }
      // quick actions on row hover (like Locate / Restart in UniFi)
      const hov = el("span", null, "row-hover");
      if (d.state === "adopted" && canOperate()) {
        const rb = el("button", __("Restart"), "small secondary"); rb.type = "button"; rb.onclick = () => sendCommand(d, "reboot", __("Restart"));
        hov.appendChild(rb);
      }
      act.append(hov, moreButton(d.identity || d.serial, () => deviceMenu(d)));
    }
    tr.appendChild(act);
    tb.appendChild(tr);
  }
  if (!list.length) {
    const tr = el("tr"); const td = el("td", base.length ? __("Filtru nic neodpovídá") : __("Žádná zařízení v lokalitě"), "muted"); td.colSpan = cols.length + 1;
    tr.appendChild(td); tb.appendChild(tr);
  }
}
// --- device overview (the Overview tab in the device panel): ports, connection, state ------------
// a click on a device anywhere (topology, map, parent) opens the device panel
function openQuick(d) { openDetail(d.id); }

function renderQuickInfo(body, d, r) {
  body.textContent = "";
  // ports: the same overview as on the Ports tab, a click opens the port
  const phys = (r.interfaces || []).filter((i) => i.type === "ether" && PORT_RE.test(i.name));
  if (phys.length) {
    // the same layout as in the Ports section: even on top, odd at the bottom, SFPs separately
    const dev = { ports: phys.slice().sort((a, b) => portNum(a.name) - portNum(b.name)).map((i) => {
      const p = i.port || {};
      return { i, port: i.name, sfp: /^(sfp|qsfp)/.test(i.name), disabled: i.disabled, rate: p.rate, poe_w: Number(p.poe_power) || 0, stp_role: p.stp_role,
               running: !!i.running && (!p.link || p.link === "link-ok") };
    }) };
    const tile = (x) => {
      const lv = portLevel(x.i);
      const b = el("button", null, `pm-tile s-${pmSpeed(x)}` + (lv ? " h-" + (lv === "bad" ? "critical" : "warning") : "")); b.type = "button";
      b.appendChild(el("span", String(portNum(x.port)), "pm-n"));
      const marks = (x.poe_w > 0 ? "ϟ" : "") + (isUplink(x.i) ? "↑" : "");
      if (marks) b.appendChild(el("span", marks, "pm-m"));
      b.title = portTooltip(x.i) + "\n" + __("klik = nastavení a podrobnosti v sekci Porty");
      b.setAttribute("aria-label", b.title.replace(/\n/g, ", "));
      b.addEventListener("click", () => jumpPorts(detailId, x.port));
      return b;
    };
    const strip = el("div", null, "dq-ports");
    strip.appendChild(pmGrid(dev, tile));
    body.appendChild(strip);
    const bad = phys.filter((i) => portLevel(i));
    const w = phys.reduce((a, i) => a + (Number((i.port || {}).poe_power) || 0), 0);
    body.appendChild(el("p", [__`${phys.filter((i) => i.running).length}/${phys.length} portů s linkou`, w ? `PoE ${w.toFixed(1)} W` : "",
      bad.length ? __`⚠ ${bad.length} ${bad.length === 1 ? __("port potřebuje") : __("porty potřebují")} pozornost` : ""].filter(Boolean).join(" · "),
      bad.length ? "small sev-warning" : "small muted"));
  }
  // restart, tools and other actions are in ⋯ next to the device name; here only the main call to action (takeover)
  const acts = el("div", null, "dq-acts");
  // a monitored device: takeover into management by the same chain as at adoption
  if (d.state === "adopted" && !(r.device && r.device.managed_at) && !flowActive(d) && canManage()
      && d.role !== "gateway" && suggestMode(d, true) !== "monitor") {
    if (hasWifi(r)) acts.append(actBtn(__("Převzít do řízení (AP + switch)"), () => startManage(d, "ap")));
    acts.append(actBtn(hasWifi(r) ? __("…jen jako switch") : __("Převzít do řízení"), () => startManage(d, "switch")));
  }
  if (acts.children.length) body.appendChild(acts);
  const grid = el("div", null, "dq-grid");
  body.appendChild(grid);
  const left = el("div"), right = el("div");
  grid.append(left, right);
  const u = uplinksCache[d.id] || {};
  const info = el("dl", null, "dq-info");
  const row = (k, v) => { if (v == null || v === "") return; info.append(el("dt", k)); const dd = el("dd"); if (typeof v === "object") dd.appendChild(v); else dd.textContent = v; info.appendChild(dd); };
  if (u.parent_label) {
    const a = el("a", u.parent_label + (u.parent_port ? ` · port ${portNum(u.parent_port)}` : "")); a.href = "#";
    a.addEventListener("click", (ev) => { ev.preventDefault(); const par = devicesCache.find((x) => x.id === u.parent_id); if (par) openQuick(par); });
    row(__("Připojeno k"), a);
  } else if (u.wan) row(__("Připojeno k"), __("internet (WAN)"));
  if (u.uplink_port) row(__("Přes port"), `${u.uplink_port}${u.rate ? " · " + u.rate : ""} (uplink)`);
  row(isLocal() ? __("IP správy") : __("IP v tunelu"), d.tunnel_ip);
  left.appendChild(info);
  const conn = phys.filter((i) => i.connected).sort((a, b) => portNum(a.name) - portNum(b.name));
  if (conn.length) {
    right.appendChild(el("h4", __("Na portech")));
    const t2 = el("table", null, "dq-conn");
    for (const i of conn) {
      const n = i.connected, tr = el("tr");
      const nm = el("td"); nm.append(devIcon(n.kind, "sm"), el("span", " " + n.name, n.managed ? "managed" : ""));
      tr.append(nm, el("td", n.ip || (n.count > 1 ? `${n.count} MAC` : ""), "muted"), el("td", String(portNum(i.name)), "num"));
      t2.appendChild(tr);
    }
    right.appendChild(t2);
  }
}

// --- unified closing of overlay layers ---------------------------------------------------------------
// Esc always closes only the topmost one (dialog → port editor → client panel → device detail), × is at the top right.
// A click outside the window closes only dialogs without data being typed (true in the third column) – a form would lose its data.
function layerList() {
  return [
    ["fault", () => { $("fault").hidden = true; }, true],
    ["ssid-dlg", sdClose, false], ["bt-dlg", closeTarget, false], ["adopt-dlg", adoptClose, false], ["add-dlg", addClose, true],
    ["lacp-dlg", () => { $("lacp-dlg").hidden = true; }, false],
    ["rfopt-dlg", () => { $("rfopt-dlg").hidden = true; loadRfopt(); }, true],
    ["maint-dlg", () => { $("maint-dlg").hidden = true; }, false],
    ["wb-dlg", () => closeWinbox(), false],
    ["ra-dlg", raClose, false],
    ["dng-dlg", dngClose, false],
    ["mng-dlg", mngClose, false],
    ["ctl-dlg", () => { $("ctl-dlg").hidden = true; }, false],
    ["vpnc-dlg", vpncClose, false],
    ["ws-dlg", () => { $("ws-dlg").hidden = true; }, false],
    ["zc-dlg", zcClose, false],
    ["rst-dlg", () => { $("rst-dlg").hidden = true; }, true],
    ["dbv-dlg", () => { $("dbv-dlg").hidden = true; }, true],
    ["port-edit", () => { $("port-edit").hidden = true; }, false],
["grp-dlg", () => { $("grp-dlg").hidden = true; }, false], ["cl-dlg", clClose, false], ["ext-side", extClose, false], ["pm-side", () => { pm.sel = null; $("pm-side").hidden = true; renderPortMap(); }, false], ["detail", closeDetail, false],
  ];
}
function closeTopLayer() {
  if (askDone || !$("ask").hidden) return false;   // the confirmation prompt has its own handling (Esc = no)
  for (const [id, close] of layerList()) if ($(id) && !$(id).hidden) { close(); return true; }
  if (mapFullOn()) { mapFull(false); return true; }
  return false;
}
for (const [id, close, outside] of layerList()) {
  const box = $(id), x = $(id.replace("-dlg", "") + "-x");
  if (x) x.addEventListener("click", close);
  if (outside && box) box.addEventListener("click", (e) => { if (e.target === box) close(); });
}
if (typeof document.addEventListener === "function") {
  document.addEventListener("keydown", (e) => {
    const m = $("ctx");
    if (e.key !== "Escape" || (m && !m.hidden)) return;
    if (closeTopLayer()) e.preventDefault();
  });
}

function devMatchesState(d, st) {
  if (st === "all") return true;
  if (st === "problem") return d.state === "offline" || Number(d.alerts) > 0 || d.update_available || Number(d.security_issues) > 0 ||
    (d.warnings || []).some((w) => w.severity === "critical");
  return d.state === st;
}
function devCount(st) { return siteDevices().filter((d) => devMatchesState(d, st)).length; }

$("dev-q").addEventListener("input", () => renderDevices());
$("dev-topo").addEventListener("change", () => { devView.topo = $("dev-topo").checked; saveDevView(); renderDevices(); });
$("dev-clear").addEventListener("click", () => { devView.f = {}; devView.state = "all"; $("dev-q").value = ""; saveDevView(); renderDevices(); });
$("dev-cols").addEventListener("click", (ev) => {
  if (ev.stopPropagation) ev.stopPropagation();
  const pop = $("dev-cols-pop");
  if (!pop.hidden) { pop.hidden = true; return; }
  pop.textContent = "";
  const vis = new Set(visibleCols().map((c) => c[0]));
  for (const [k, label] of DEV_COLS) {
    const l = el("label", null, "check"); const cb = el("input"); cb.type = "checkbox"; cb.checked = vis.has(k);
    cb.disabled = k === "name";
    cb.addEventListener("change", () => {
      const cur = new Set(visibleCols().map((c) => c[0]));
      if (cb.checked) cur.add(k); else cur.delete(k);
      devView.cols = DEV_COLS.map((c) => c[0]).filter((x) => cur.has(x));
      saveDevView(); renderDevices();
    });
    l.append(cb, document.createTextNode(" " + label)); pop.appendChild(l);
  }
  const rs = el("button", __("Výchozí sloupce"), "small secondary"); rs.type = "button";
  rs.addEventListener("click", () => { devView.cols = null; saveDevView(); pop.hidden = true; renderDevices(); });
  pop.appendChild(rs);
  pop.hidden = false;
});
if (typeof document.addEventListener === "function") {
  document.addEventListener("click", (e) => { const p = $("dev-cols-pop"); if (p && !p.hidden && !p.contains(e.target) && e.target !== $("dev-cols")) p.hidden = true; });
}

boot();

// --- firewall as zones (UniFi zone-based firewall), read-only so far ----------------------------

const FW_VIEWS = [["matrix", __("Matice zón")], ["filter", __("Pravidla filtru")], ["nat", "NAT"]];
let fwData = null;

function fmtCount(n) {
  if (n == null) return "";
  if (n >= 1e9) return (n / 1e9).toFixed(1) + " G";
  if (n >= 1e6) return (n / 1e6).toFixed(1) + " M";
  if (n >= 1e3) return (n / 1e3).toFixed(1) + " k";
  return String(n);
}

function renderFirewall(fw) {
  fwData = fw;
  const box = $("d-fw"); box.textContent = "";
  const notes = $("d-fw-notes"); notes.textContent = "";
  $("d-fw-detail").hidden = true;
  if (!fw) {
    $("d-fw-views").textContent = "";
    box.appendChild(el("p", __("Zatím bez inventury firewallu"), "muted"));
    return;
  }
  const view = FW_VIEWS.some(([v]) => v === prefs.fw) ? prefs.fw : "matrix";
  segmented($("d-fw-views"), FW_VIEWS, view, (v) => { prefs.fw = v; savePrefs(); renderFirewall(fwData); });
  for (const n of fw.notes || []) notes.appendChild(el("li", "⚠ " + n, "sev-warning"));
  if (view === "matrix") fwMatrix(box, fw);
  else fwRules(box, view === "nat" ? fw.nat : fw.rules, view === "nat");
}

function fwCell(c, src, dst, fw) {
  const td = el("td", "", "fw-cell fw-" + c.decision);
  td.appendChild(el("span", c.decision === "allow" ? __("Povoleno") : __("Blokováno"), "fw-dec"));
  if (c.exceptions.length) td.appendChild(el("small", __` +${c.exceptions.length} výj.`));
  td.title = c.note || (c.rule != null ? __`pravidlo #${c.rule}` : "");
  td.addEventListener("click", () => fwShow(fw, src, dst, c));
  return td;
}

function fwMatrix(box, fw) {
  if (!fw.zones.length) { box.appendChild(el("p", __("Žádné zóny (seznamy rozhraní)"), "muted")); return; }
  const t = el("table", "", "fw-matrix");
  const head = el("tr"); head.appendChild(el("th", "z \\ do", "muted"));
  for (const z of fw.zones) head.appendChild(el("th", z));
  head.appendChild(el("th", __("Router")));
  t.appendChild(head);
  for (const src of fw.zones) {
    const tr = el("tr");
    const th = el("th", src);
    th.title = (fw.members[src] || []).join(", ") || __("bez členů");
    tr.appendChild(th);
    for (const dst of fw.zones) tr.appendChild(fwCell(fw.matrix[src][dst], src, dst, fw));
    tr.appendChild(fwCell(fw.router[src], src, null, fw));
    t.appendChild(tr);
  }
  box.appendChild(t);
  const rt = fw.return_traffic || {};
  box.appendChild(el("p", __`Návratový provoz (established/related): forward ${rt.forward ? __("povolen ✓") : __("chybí")}, ` +
    __`vstup do routeru ${rt.input ? __("povolen ✓") : __("chybí")}. Invalid: ${fw.drop_invalid && fw.drop_invalid.forward ? __("zahazuje se ✓") : __("nezahazuje se")}.`, "muted"));
  box.appendChild(el("p", __("Úpravy pravidel budou následovat s automatickým návratem (commit-confirm). Klikněte na buňku pro pravidla."), "muted"));
}

function fwShow(fw, src, dst, c) {
  $("d-fw-detail").hidden = false;
  $("d-fw-detail-h").textContent = `${src} → ${dst || __("Router")}: ${c.decision === "allow" ? __("povoleno") : __("blokováno")}` +
    (c.note ? ` (${trServer(c.note)})` : "");
  const ol = $("d-fw-detail-list"); ol.textContent = "";
  const byIdx = {};
  for (const r of fw.rules) byIdx[r.index] = r;
  for (const i of c.exceptions) {
    const r = byIdx[i];
    if (r) ol.appendChild(el("li", __`výjimka #${i}: ${r.action} – ${r.summary}${r.comment ? " (" + r.comment + ")" : ""}`));
  }
  const r = c.rule != null ? byIdx[c.rule] : null;
  ol.appendChild(el("li", r ? __`rozhoduje #${r.index}: ${r.action} – ${r.summary}${r.comment ? " (" + r.comment + ")" : ""}`
    : __("rozhoduje výchozí accept RouterOS (žádné pravidlo)"), "fw-" + c.decision));
}

function fwRules(box, rows, nat) {
  if (!rows || !rows.length) { box.appendChild(el("p", __("Žádná pravidla"), "muted")); return; }
  const t = el("table", "", "fw-rules");
  const head = el("tr");
  for (const h of ["#", __("Chain"), __("Akce"), __("Podmínky"), __("Paketů"), __("Komentář")]) head.appendChild(el("th", h));
  t.appendChild(head);
  for (const r of rows) {
    const tr = el("tr", "", r.disabled ? "fw-disabled" : "");
    tr.appendChild(el("td", String(r.index) + (r.dynamic ? " D" : "")));
    tr.appendChild(el("td", r.chain || ""));
    const act = String(r.action || "");
    const cls = /^(drop|reject|tarpit)$/.test(act) ? "block" : /^(accept|fasttrack-connection)$/.test(act) ? "allow" : "other";
    const td = el("td"); td.appendChild(el("span", act, "pill fw-" + cls)); tr.appendChild(td);
    tr.appendChild(el("td", r.summary + (r.invalid ? __(" (neplatné)") : "")));
    tr.appendChild(el("td", fmtCount(r.packets), "num"));
    tr.appendChild(el("td", r.comment || "", "muted"));
    t.appendChild(tr);
  }
  box.appendChild(t);
  if (!nat) box.appendChild(el("p", __("D = dynamické pravidlo (vytvořené RouterOS), přeškrtnuté = vypnuté."), "muted"));
}

// --- port history (Port Time Machine) -------------------------------------------------------

const phState = { days: 7, port: "" };
const PH_CLS = { link: (e) => (e.new === "up" ? "ph-up" : "ph-down"), flaps: () => "ph-down", disabled: () => "ph-cfg",
                 neighbor: (e) => (e.new ? "ph-up" : "ph-down"), loop: (e) => (e.new === "ano" ? "ph-down" : "ph-up") };

function phItem(e, withPort) {
  const li = el("li", null, (PH_CLS[e.field] ? PH_CLS[e.field](e) : "ph-cfg"));
  const t = new Date(e.at);
  li.appendChild(el("span", t.toLocaleTimeString(LOCALE, { hour: "2-digit", minute: "2-digit" }), "ph-time"));
  if (withPort) li.appendChild(el("b", e.port + " "));
  li.appendChild(el("span", e.text));
  li.title = t.toLocaleString(LOCALE);
  return li;
}

async function loadPortHistory(id) {
  const q = `days=${phState.days}` + (phState.port ? `&port=${encodeURIComponent(phState.port)}` : "");
  let h;
  try { h = await api("GET", `/tenants/${tenantId}/devices/${id}/port-history?${q}`); } catch (e) { return; }
  if (detailId !== id) return;
  segmented($("d-ph-range"), [[1, "24 h"], [7, __("7 dní")], [30, __("30 dní")], [90, __("90 dní")]], phState.days,
            (v) => { phState.days = v; loadPortHistory(id); });
  const sel = $("d-ph-port");
  if (!phState.port) {
    sel.textContent = "";
    const o0 = el("option", __("všechny porty")); o0.value = ""; sel.appendChild(o0);
    const ports = [...new Set(h.events.map((e) => e.port))].sort((a, b) => portNum(a) - portNum(b));
    for (const p of ports) { const o = el("option", p); o.value = p; sel.appendChild(o); }
    sel.onchange = () => { phState.port = sel.value; loadPortHistory(id); };
  }
  sel.value = phState.port;
  const n = h.events.length;
  $("d-ph-n").textContent = n ? `(${n} ${n === 1 ? __("změna") : n < 5 ? __("změny") : __("změn")})` : "";
  const box = $("d-ph"); box.textContent = "";
  if (!h.events.length) { box.appendChild(el("p", __("Za zvolené období beze změn (historie se plní s každou inventurou)."), "muted")); return; }
  let day = null, ul = null;
  for (const e of h.events) {
    const dd = new Date(e.at).toLocaleDateString(LOCALE, { weekday: "short", day: "numeric", month: "numeric" });
    if (dd !== day) { day = dd; box.appendChild(el("h4", dd, "ph-day")); ul = el("ul", null, "ph-list"); box.appendChild(ul); }
    ul.appendChild(phItem(e, !phState.port));
  }
}



// --- managed mode: site intent ----------------------------------------------------------------

let intentData = null;
let intentNets = [];

async function loadIntent() {
  try { intentData = await api("GET", `/tenants/${tenantId}/sites/${siteId()}/intent`); }
  catch (e) { return msg(e.message, true); }
  const cur = intentData.intent;
  intentNets = cur ? cur.networks.map((n, i) => ({ ...n, _id: i })) : [];
  intentEd = null;
  $("intent-native").checked = cur ? cur.mgmt_native : true;
  $("intent-auto").checked = cur ? cur.auto_trunk : true;
  $("intent-suggest").hidden = !intentData.suggested || !intentData.suggested.networks.length;
  $("intent-state").textContent = cur ? __`– ${cur.networks.length} sítí` : __("– zatím nenastaven");
  renderIntent(cur ? cur.access_vlan : null);
  // a summary instead of a tag per device (100+ devices would be a wall); the list is in Devices with the Management filter
  const ul = $("intent-devs"); ul.textContent = "";
  const nM = intentData.devices.filter((d) => d.managed).length, nW = intentData.devices.length - nM;
  const go = (v, label, cls) => {
    const b = el("button", null, "mg-sum"); b.type = "button";
    b.append(el("i", "", "mg-dot " + cls), el("b", label));
    b.title = __("Ukázat v Zařízeních");
    b.addEventListener("click", () => { devView.f = { ...(devView.f || {}), manage: [v] }; saveDevView(); openSub("devices", "list"); });
    ul.appendChild(b);
  };
  go("full", __`${nM} řízených`, "full");
  go("watch", __`${nW} jen sledovaných`, "watch");
  ul.appendChild(el("span", __("Řízená zařízení nastavuje controller podle těchto sítí; sledovaná jen čte."), "muted small"));
  $("intent-result").textContent = "";
  const can = canManage();
  for (const id of ["intent-save", "intent-add", "intent-sync", "intent-suggest", "ssid-add", "wifi-deploy", "wifi-save"]) $(id).disabled = !can;
  renderIntentWifi();
}

// --- Wi-Fi: CAPsMAN, SSIDs (cards + editor), AP groups (a board with drag and drop) ---
let wifiGroups = [];          // [{id, name}] – stored with the site intent
const apSel = new Set();      // APs selected on the board (Ctrl+click)
const BAND_LABEL = { "2.4,5": "2,4 + 5 GHz", "5": "5 GHz", "2.4": "2,4 GHz" };
const CHIP_LABEL = { ax: "ax", ac: "ac", legacy: __("starý") };
const sitePath = () => `/tenants/${tenantId}/sites/${siteId()}`;

function wifiPolicy() {
  const cur = intentData.intent;
  return (cur && cur.wifi) || { capsman_device_id: null, max_width: 80, dfs: true, country: (me && me.defaults && me.defaults.country) || "Czech Republic", groups: [] };
}
const netName = (vid) => { const n = intentNets.find((x) => String(x.vlan_id) === String(vid)); return n ? n.name : `VLAN ${vid}`; };
const groupName = (gid) => { const g = wifiGroups.find((x) => x.id === gid); return g ? g.name : "?"; };
const siteAps = () => intentData.devices.filter((d) => d.role === "ap" || (d.wifi && d.role !== "gateway"));

function renderIntentWifi() {
  const w = wifiPolicy();
  wifiGroups = (w.groups || []).map((g) => ({ ...g }));
  const host = $("wifi-host"); host.textContent = "";
  const none = el("option", __("— nevybráno —")); none.value = ""; host.appendChild(none);
  for (const d of intentData.devices.filter((x) => x.managed)) {
    const o = el("option", `${d.name}${d.model ? " (" + d.model + ")" : ""}`); o.value = d.id; host.appendChild(o);
  }
  if (!intentData.devices.some((x) => x.managed)) none.textContent = __("— nejdřív převezmi zařízení do řízení —");
  host.value = w.capsman_device_id || "";
  $("wifi-width").value = String(w.max_width || 80);
  $("wifi-dfs").checked = w.dfs !== false;
  $("wifi-country").value = w.country || (me && me.defaults && me.defaults.country) || "Czech Republic";
  $("wifi-tx").value = w.tx_power || "balanced";
  $("wifi-steer").checked = w.steering !== false;
  $("wifi-rogue").checked = w.rogue_scan === "night";
  $("wifi-result").textContent = "";
  renderSsidCards();
  renderApBoard();
  $("apg-add").disabled = !canManage();
  $("wifi-deploy").disabled = !canManage() || !w.capsman_device_id || !(intentData.ssids || []).length;
  $("wifi-deploy").title = !w.capsman_device_id ? __("nejdřív vyber a ulož zařízení s CAPsMANem") : "";
}

// where the SSID is broadcast – text for the card
function ssidWhere(x) {
  return (x.groups || []).length ? x.groups.map(groupName).join(", ") : __("všechna AP");
}

function ssidMenu(x) {
  const can = canManage();
  return [
    { label: __("Upravit…"), act: () => openSsid(x), key: "Enter" },
    { label: x.enabled ? __("Vypnout") : __("Zapnout"), disabled: !can, act: () => patchSsid(x, { enabled: !x.enabled }) },
    { label: __("Roaming (FT)"), checked: x.ft !== false, disabled: !can, act: () => patchSsid(x, { ft: x.ft === false }) },
    { label: __("Izolace klientů"), checked: !!x.isolation, disabled: !can, act: () => patchSsid(x, { isolation: !x.isolation }) },
    { sep: true },
    { head: __("Vysílat na") },
    { label: __("všech AP"), checked: !(x.groups || []).length, disabled: !can, act: () => patchSsid(x, { groups: [] }) },
    ...wifiGroups.map((g) => ({ label: g.name, checked: (x.groups || []).includes(g.id), disabled: !can,
                                act: () => patchSsid(x, { groups: toggled(x.groups || [], g.id) }) })),
    { sep: true },
    (x.ppsk || []).length ? { label: __("Zobrazit hesla více hesel"), disabled: !can, act: () => revealPpsk(x) } : null,
    { label: __("Duplikovat…"), disabled: !can, act: () => openSsid({ ...x, id: null, ssid: x.ssid + "-2", ppsk: [] }) },
    { label: __("Smazat"), danger: true, disabled: !can, act: () => deleteSsid(x) },
  ];
}
const toggled = (arr, v) => (arr.includes(v) ? arr.filter((a) => a !== v) : [...arr, v]);

function renderSsidCards() {
  const box = $("ssid-cards"); box.textContent = "";
  for (const x of intentData.ssids || []) {
    const card = el("div", null, "ssid-card" + (x.enabled === false ? " off" : ""));
    const head = el("div", null, "sc-head");
    head.append(el("span", "📶", "sc-ico"), el("b", x.ssid), moreButton(x.ssid, () => ssidMenu(x)));
    card.appendChild(head);
    const meta = el("div", null, "sc-meta");
    meta.append(el("span", netName(x.vlan_id), "wpill vlan"), el("span", BAND_LABEL[x.bands] || x.bands, "wpill"));
    if (x.ft !== false) meta.appendChild(el("span", "FT", "wpill ok"));
    if (x.isolation) meta.appendChild(el("span", __("izolace"), "wpill"));
    if (x.enabled === false) meta.appendChild(el("span", __("vypnuto"), "wpill bad"));
    card.appendChild(meta);
    if ((x.ppsk || []).length) {
      const pp = el("div", null, "sc-ppsk");
      pp.append(el("span", __`${x.ppsk.length}× heslo`, "badge-ax"), el("span", " → " + [...new Set(x.ppsk.map((e) => netName(e.vlan_id)))].join(", "), "muted"));
      pp.title = __("Více hesel s VLAN – vysílá se jen na cAP ax");
      card.appendChild(pp);
      // APs with 802.11ac where the SSID should be broadcast: it will not be there
      const ac = siteAps().filter((d) => d.chip !== "ax" && (!(x.groups || []).length || x.groups.includes(d.ap_group)));
      if (ac.length) {
        const wn = el("div", __`⚠ na ${ac.length} AP bez ax se nevysílá`, "sc-warn");
        wn.title = ac.map((d) => d.name).join(", ");
        card.appendChild(wn);
      }
    }
    card.appendChild(el("div", "📍 " + ssidWhere(x), "sc-where"));
    card.addEventListener("click", (ev) => { if (ev.target.tagName !== "BUTTON") openSsid(x); });
    card.addEventListener("keydown", (ev) => { if (ev.key === "Enter") openSsid(x); });
    withCtx(card, x.ssid, () => ssidMenu(x));
    box.appendChild(card);
  }
  const add = el("button", null, "ssid-card add"); add.type = "button";
  add.append(el("span", "+", "sc-plus"), el("span", __("Nová Wi-Fi síť")));
  add.disabled = !canManage();
  add.addEventListener("click", () => openSsid({ vlan_id: intentData.intent ? intentData.intent.access_vlan : null }));
  box.appendChild(add);
}

// a quick change from the menu: the whole SSID again (password and multiple passwords unchanged)
async function patchSsid(x, change) {
  const body = { ssid: x.ssid, vlan_id: x.vlan_id, bands: x.bands, isolation: !!x.isolation, ft: x.ft !== false,
                 enabled: x.enabled !== false, groups: x.groups || [], ...change };
  try {
    const r = await api("PUT", `${sitePath()}/ssids/${x.id}`, body);
    for (const w of r.warnings || []) msg(w);
    msg(__`Wi-Fi ${x.ssid} upravena`); showApply(r.apply); loadIntent();
  } catch (e) { msg(e.message, true); }
}

async function deleteSsid(x) {
  if (!(await ask(__`Smazat Wi-Fi ${x.ssid}? Z AP hned zmizí.`, __("Smazat")))) return false;
  try { const r = await api("DELETE", `${sitePath()}/ssids/${x.id}`); msg(__`Wi-Fi ${x.ssid} smazána`); showApply(r.apply); loadIntent(); return true; }
  catch (e) { msg(e.message, true); return false; }
}

async function revealPpsk(x) {
  try {
    const r = await api("POST", `${sitePath()}/ssids/${x.id}/ppsk/reveal`, {});
    const lines = (r.ppsk || []).map((e) => `${e.name} (${netName(e.vlan_id)}): ${e.psk}`);
    await ask(__`${x.ssid} – hesla (zobrazení je v auditu):\n\n${lines.join("\n")}`, __("Zavřít"));
    return r.ppsk || [];
  } catch (e) { msg(e.message, true); return null; }
}

// --- editor SSID ---
let sd = null;  // {x, bands, groups, ppsk:[{name, vlan_id, psk, saved}], ppskDirty}
function openSsid(x) {
  sd = { x, bands: x.bands || "2.4,5", groups: [...(x.groups || [])], ppskDirty: false,
         ppsk: (x.ppsk || []).map((e) => ({ name: e.name, vlan_id: e.vlan_id, psk: "", saved: true })) };
  $("sd-title").textContent = x.id ? __`Wi-Fi ${x.ssid}` : __("Nová Wi-Fi síť");
  $("sd-ssid").value = x.ssid || "";
  const v = $("sd-vlan"); v.textContent = "";
  for (const n of intentNets) { const o = el("option", `${n.name} (VLAN ${n.vlan_id})`); o.value = String(n.vlan_id); v.appendChild(o); }
  if (x.vlan_id != null) v.value = String(x.vlan_id);
  $("sd-psk").value = ""; $("sd-psk").type = "password";
  $("sd-psk").placeholder = x.id ? __("uloženo (prázdné = beze změny)") : __("8–63 znaků");
  $("sd-en").checked = x.enabled !== false; $("sd-ft").checked = x.ft !== false; $("sd-iso").checked = !!x.isolation;
  $("sd-delete").hidden = !x.id; $("sd-ppsk-reveal").hidden = !x.id || !(x.ppsk || []).length;
  $("sd-csv-box").hidden = true; $("sd-warn").textContent = "";
  for (const id of ["sd-save", "sd-delete", "sd-ppsk-add", "sd-ppsk-csv"]) $(id).disabled = !canManage();
  sdBands(); sdGroups(); sdPpsk();
  $("ssid-dlg").hidden = false;
  try { $("sd-ssid").focus(); } catch (_e) { /* focus is not essential */ }
}
function sdClose() { $("ssid-dlg").hidden = true; sd = null; }
function sdBands() {
  segmented($("sd-bands"), Object.entries(BAND_LABEL), sd.bands, (b) => { sd.bands = b; sdBands(); });
}
function sdGroups() {
  const box = $("sd-groups"); box.textContent = "";
  const all = el("button", __("všechna AP"), "gchip" + (sd.groups.length ? "" : " on")); all.type = "button";
  all.addEventListener("click", () => { sd.groups = []; sdGroups(); });
  box.appendChild(all);
  for (const g of wifiGroups) {
    const b = el("button", g.name, "gchip" + (sd.groups.includes(g.id) ? " on" : "")); b.type = "button";
    const n = siteAps().filter((d) => d.ap_group === g.id).length;
    b.title = __`${n} AP ve skupině`;
    b.addEventListener("click", () => { sd.groups = toggled(sd.groups, g.id); sdGroups(); });
    box.appendChild(b);
  }
  if (!wifiGroups.length) box.appendChild(el("span", __("skupiny AP založíš na tabuli pod kartami"), "muted small"));
}
function sdPpsk() {
  const tb = $("sd-ppsk"); tb.textContent = "";
  for (const e of sd.ppsk) {
    const tr = el("tr");
    const nm = el("input"); nm.value = e.name; nm.maxLength = 40; nm.placeholder = __("např. Účetní");
    nm.addEventListener("input", () => { e.name = nm.value; sd.ppskDirty = true; });
    const vl = el("select");
    for (const n of intentNets) { const o = el("option", `${n.name} (${n.vlan_id})`); o.value = String(n.vlan_id); vl.appendChild(o); }
    vl.value = String(e.vlan_id); vl.addEventListener("change", () => { e.vlan_id = Number(vl.value); sd.ppskDirty = true; });
    const pk = el("input"); pk.type = "password"; pk.autocomplete = "new-password"; pk.maxLength = 63; pk.value = e.psk;
    pk.placeholder = e.saved ? __("uloženo") : __("8–63 znaků");
    pk.addEventListener("input", () => { e.psk = pk.value; sd.ppskDirty = true; });
    const rm = el("button", "×", "icon-btn"); rm.type = "button"; rm.title = __("Odebrat heslo");
    rm.addEventListener("click", () => { sd.ppsk.splice(sd.ppsk.indexOf(e), 1); sd.ppskDirty = true; sdPpsk(); });
    const td = (...xs) => { const c = el("td"); c.append(...xs); return c; };
    tr.append(td(nm), td(vl), td(pk), td(rm));
    tb.appendChild(tr);
  }
  if (!sd.ppsk.length) {
    const tr = el("tr"); const c = el("td", __("Jedno heslo pro všechny (hlavní heslo a VLAN SSID)."), "muted"); c.colSpan = 4;
    tr.appendChild(c); tb.appendChild(tr);
  }
}
$("sd-ppsk-add").addEventListener("click", () => {
  const used = new Set(sd.ppsk.map((e) => e.vlan_id));
  const n = intentNets.find((x) => !used.has(Number(x.vlan_id)) && x.purpose !== "mgmt") || intentNets[0];
  sd.ppsk.push({ name: "", vlan_id: n ? Number(n.vlan_id) : Number($("sd-vlan").value), psk: "", saved: false });
  sd.ppskDirty = true; sdPpsk();
});
$("sd-ppsk-csv").addEventListener("click", () => { $("sd-csv-box").hidden = !$("sd-csv-box").hidden; });
$("sd-csv-ok").addEventListener("click", () => {
  // name;vlan;password (separator ; , or tab); VLAN as a number or a network name
  let n = 0; const bad = [];
  for (const line of $("sd-csv").value.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const [name, vlan, psk] = line.split(/[;,\t]/).map((s) => (s || "").trim());
    const net = intentNets.find((x) => String(x.vlan_id) === vlan || (x.name || "").toLowerCase() === (vlan || "").toLowerCase());
    if (!name || !net) { bad.push(line); continue; }
    const ex = sd.ppsk.find((e) => e.name.toLowerCase() === name.toLowerCase());
    if (ex) { ex.vlan_id = Number(net.vlan_id); if (psk) ex.psk = psk; } else sd.ppsk.push({ name, vlan_id: Number(net.vlan_id), psk: psk || "", saved: false });
    n++;
  }
  sd.ppskDirty = true; sdPpsk();
  $("sd-csv").value = bad.join("\n");
  msg(__`Načteno ${n} hesel` + (bad.length ? __` – ${bad.length} řádků nejde přečíst (zůstaly v poli)` : ""), !!bad.length);
  if (!bad.length) $("sd-csv-box").hidden = true;
});
$("sd-ppsk-reveal").addEventListener("click", async () => {
  const r = await revealPpsk(sd.x);
  if (!r || !sd) return;
  for (const e of sd.ppsk) { const f = r.find((x) => x.name.toLowerCase() === e.name.toLowerCase()); if (f && !e.psk) e.psk = f.psk; }
  sdPpsk();
});
$("sd-psk-eye").addEventListener("click", () => { $("sd-psk").type = $("sd-psk").type === "password" ? "text" : "password"; });
$("sd-close").addEventListener("click", sdClose);
$("sd-cancel").addEventListener("click", sdClose);
$("sd-delete").addEventListener("click", async () => { if (await deleteSsid(sd.x)) sdClose(); });
$("sd-save").addEventListener("click", async () => {
  const x = sd.x;
  const body = { ssid: $("sd-ssid").value.trim(), vlan_id: Number($("sd-vlan").value), bands: sd.bands,
                 isolation: $("sd-iso").checked, ft: $("sd-ft").checked, enabled: $("sd-en").checked,
                 psk: $("sd-psk").value, groups: sd.groups };
  if (sd.ppskDirty || !x.id) body.ppsk = sd.ppsk.map((e) => ({ name: e.name.trim(), vlan_id: Number(e.vlan_id), psk: e.psk }));
  const ul = $("sd-warn"); ul.textContent = "";
  try {
    const r = x.id ? await api("PUT", `${sitePath()}/ssids/${x.id}`, body) : await api("POST", `${sitePath()}/ssids`, body);
    for (const w of r.warnings || []) msg(w);
    msg(__`Wi-Fi ${body.ssid} uložena`); showApply(r.apply);
    sdClose(); loadIntent();
  } catch (e) { ul.appendChild(el("li", e.message, "sev-error")); }
});
if (typeof document.addEventListener === "function") {

}

// --- tabule skupin AP ---
function apMenu(d) {
  const ids = apSel.has(d.id) && apSel.size > 1 ? [...apSel] : [d.id];
  const can = canOperate();
  return [
    { label: __("Otevřít detail"), act: () => openDetail(d.id) },
    { sep: true },
    { head: ids.length > 1 ? __`Přesunout ${ids.length} AP do` : __("Přesunout do") },
    { label: __("bez skupiny"), checked: ids.length === 1 && !d.ap_group, disabled: !can, act: () => moveAps(ids, null) },
    ...wifiGroups.map((g) => ({ label: g.name, checked: ids.length === 1 && d.ap_group === g.id, disabled: !can,
                                act: () => moveAps(ids, g.id) })),
    { label: __("Nová skupina…"), disabled: !canManage(), act: async () => { const g = await addGroup(); if (g) moveAps(ids, g.id); } },
    { sep: true },
    { label: apSel.has(d.id) ? __("Zrušit výběr") : __("Vybrat"), act: () => { apSel.has(d.id) ? apSel.delete(d.id) : apSel.add(d.id); renderApBoard(); } },
  ];
}
function groupMenu(g) {
  const can = canManage();
  const members = siteAps().filter((d) => (d.ap_group || null) === (g ? g.id : null));
  return [
    { label: __("Vybrat všechna AP"), disabled: !members.length, act: () => { for (const d of members) apSel.add(d.id); renderApBoard(); } },
    g ? { label: __("Přejmenovat…"), disabled: !can, act: () => renameGroup(g) } : null,
    g ? { label: __("Nová Wi-Fi jen pro tuto skupinu…"), disabled: !can,
          act: () => openSsid({ vlan_id: intentData.intent ? intentData.intent.access_vlan : null, groups: [g.id] }) } : null,
    g ? { sep: true } : null,
    g ? { label: __("Smazat skupinu"), danger: true, disabled: !can, act: () => deleteGroup(g) } : null,
  ];
}

function renderApBoard() {
  const board = $("apg-board"); board.textContent = "";
  const aps = siteAps();
  for (const id of [...apSel]) if (!aps.some((d) => d.id === id)) apSel.delete(id);
  const cols = [null, ...wifiGroups];
  for (const g of cols) {
    const col = el("div", null, "apg-col" + (g ? "" : " nogroup"));
    const head = el("div", null, "apg-head");
    const members = aps.filter((d) => (d.ap_group || null) === (g ? g.id : null));
    head.append(el("b", g ? g.name : __("Bez skupiny")), el("span", String(members.length), "apg-n"), moreButton(g ? g.name : __("Bez skupiny"), () => groupMenu(g)));
    if (g) head.addEventListener("dblclick", () => renameGroup(g));
    col.appendChild(head);
    // SSIDs broadcast in this group
    const ss = el("div", null, "apg-ssids");
    const here = (intentData.ssids || []).filter((x) => x.enabled !== false && (g ? !(x.groups || []).length || x.groups.includes(g.id) : !(x.groups || []).length));
    for (const x of here) {
      const p = el("span", x.ssid, "wpill" + ((x.groups || []).length ? " vlan" : ""));
      p.title = (x.groups || []).length ? __("jen ve vybraných skupinách") : __("na všech AP");
      p.addEventListener("click", () => openSsid(x));
      withCtx(p, x.ssid, () => ssidMenu(x));
      ss.appendChild(p);
    }
    if (!here.length) ss.appendChild(el("span", __("žádné SSID"), "muted small"));
    col.appendChild(ss);
    const list = el("div", null, "apg-list");
    for (const d of members) list.appendChild(apChip(d));
    if (!members.length) list.appendChild(el("div", g ? __("přetáhni sem AP") : "—", "apg-empty"));
    col.appendChild(list);
    // drag and drop
    col.addEventListener("dragover", (ev) => { ev.preventDefault(); col.className = col.className.replace(/ drop$/, "") + " drop"; });
    col.addEventListener("dragleave", () => { col.className = col.className.replace(/ drop$/, ""); });
    col.addEventListener("drop", (ev) => {
      ev.preventDefault(); col.className = col.className.replace(/ drop$/, "");
      const id = ev.dataTransfer && ev.dataTransfer.getData("text/plain");
      if (!id) return;
      const ids = apSel.has(id) ? [...apSel] : [id];
      if (ids.every((x) => (aps.find((d) => d.id === x) || {}).ap_group === (g ? g.id : undefined) ||
                           ((aps.find((d) => d.id === x) || {}).ap_group || null) === (g ? g.id : null))) return;
      moveAps(ids, g ? g.id : null);
    });
    withCtx(col, g ? g.name : __("Bez skupiny"), () => groupMenu(g));
    board.appendChild(col);
  }
  if (!aps.length) board.appendChild(el("p", __("Na lokalitě zatím není žádné AP s Wi-Fi."), "muted"));
}

function apChip(d) {
  const c = el("div", null, "ap-chip" + (apSel.has(d.id) ? " sel" : "") + (d.state === "offline" ? " offline" : ""));
  c.draggable = canOperate();
  c.append(el("span", "", "ap-dot"), el("span", d.name, "ap-name"));
  if (d.chip) {
    const b = el("span", CHIP_LABEL[d.chip] || d.chip, "ap-std " + d.chip);
    b.title = d.chip === "ax" ? __("802.11ax (wifi-qcom) – umí i více hesel s VLAN")
      : d.chip === "ac" ? __("802.11ac (wifi-qcom-ac) – SSID s více hesly se tu nevysílá") : __("starý ovladač wireless – CAPsMAN v7 nepodporuje");
    c.appendChild(b);
  }
  c.title = `${d.model || ""}${d.managed ? "" : __(" · zatím neřízené")}`.trim();
  c.addEventListener("dragstart", (ev) => { if (ev.dataTransfer) { ev.dataTransfer.setData("text/plain", d.id); ev.dataTransfer.effectAllowed = "move"; } });
  c.addEventListener("click", (ev) => {
    if (ev.ctrlKey || ev.metaKey || ev.shiftKey) { apSel.has(d.id) ? apSel.delete(d.id) : apSel.add(d.id); renderApBoard(); }
    else openDetail(d.id);
  });
  withCtx(c, () => (apSel.has(d.id) && apSel.size > 1 ? __`${apSel.size} vybraných AP` : d.name), () => apMenu(d));
  return c;
}

async function moveAps(ids, group) {
  try {
    const r = await api("POST", `${sitePath()}/ap-groups`, { devices: ids, group });
    msg(`${r.moved || ids.length} AP → ${group ? groupName(group) : __("bez skupiny")}`); showApply(r.apply);
    apSel.clear(); loadIntent();
  } catch (e) { msg(e.message, true); }
}

// groups are part of the intent: the whole Wi-Fi setting is stored
async function saveGroups(groups, done) {
  const w = wifiPolicy();
  const body = { ...intentData.intent, wifi: { ...w, groups } };
  try { const r = await api("PUT", `${sitePath()}/intent`, body); msg(done); showApply(r.apply); loadIntent(); return r; }
  catch (e) { msg(e.message, true); return null; }
}
async function addGroup() {
  if (!intentData.intent) { msg(__("Nejdřív ulož záměr lokality (sítě)"), true); return null; }
  const name = await askText(__("Jméno nové skupiny AP (např. Sklad, 1. patro):"), "", __("Založit"));
  if (!name) return null;
  const r = await saveGroups([...wifiGroups, { name }], __`Skupina ${name} založena`);
  return r && r.intent ? (r.intent.wifi.groups || []).find((g) => g.name === name) || null : null;
}
async function renameGroup(g) {
  const name = await askText(__("Nové jméno skupiny:"), g.name);
  if (!name || name === g.name) return;
  saveGroups(wifiGroups.map((x) => (x.id === g.id ? { ...x, name } : x)), __`Skupina přejmenována na ${name}`);
}
async function deleteGroup(g) {
  const n = siteAps().filter((d) => d.ap_group === g.id).length;
  const s = (intentData.ssids || []).filter((x) => (x.groups || []).includes(g.id)).length;
  if (!(await ask(__`Smazat skupinu ${g.name}?\n\n${n} AP se vrátí mezi AP bez skupiny, ${s} SSID ji přestane uvádět ` +
                  __("(SSID bez jiné skupiny se pak vysílá na všech AP)."), __("Smazat")))) return;
  saveGroups(wifiGroups.filter((x) => x.id !== g.id), __`Skupina ${g.name} smazána`);
}
$("apg-add").addEventListener("click", () => addGroup());

$("ssid-add").addEventListener("click", () => openSsid({ vlan_id: intentData.intent ? intentData.intent.access_vlan : null }));
$("wifi-deploy").addEventListener("click", async () => {
  let w;
  try { w = await api("GET", `${sitePath()}/wifi/preview`); } catch (e) { return msg(e.message, true); }
  const ul = $("wifi-result"); ul.textContent = "";
  for (const b of w.blockers || []) ul.appendChild(el("li", b, "sev-error"));
  for (const r of w.radios || []) {
    const li = el("li", __`${r.device} ${r.interface}: ${r.band} GHz, kanál ${r.channel ?? "?"} / ${r.width} MHz` +
                        __`, výkon ${r.tx_power != null ? r.tx_power + " dBm" : __("max.")} – ${r.ssids.join(", ")}`);
    if (r.tx_reason) li.title = r.tx_reason;
    if (r.group) li.appendChild(el("span", groupName(r.group), "wpill"));
    if (r.chip) li.appendChild(el("span", CHIP_LABEL[r.chip] || r.chip, "ap-std " + r.chip));
    ul.appendChild(li);
  }
  for (const n of w.notes || []) ul.appendChild(el("li", n, "muted"));
  for (const t of w.tables || []) {
    if (t.table.length && t.sha !== t.installed) ul.appendChild(el("li", __`${t.device}: VLAN rádií se na AP doladí samy (${t.table.length} rozhraní)`, "muted"));
  }
  if ((w.blockers || []).length) return;
  if (!(await ask(__`${w.summary}\n\nVytvořit plán pro CAPsMAN? Po schválení se Wi-Fi na AP krátce přenastaví (klienti se znovu připojí).`, __("Vytvořit plán")))) return;
  try {
    const r = await api("POST", `${sitePath()}/wifi/plan`, {});
    msg(__`Plán Wi-Fi #${r.plan_id} čeká na schválení v Aktivitě → Změny.`); loadPlans();
  } catch (e) { msg(e.message, true); }
});

// Site networks: list → click → edit on the right; changes are collected and go to the devices at once via the "Apply" bar
let intentEd = null;          // the network open in the editor (an object from intentNets)
const NET_KEYS = ["name", "vlan_id", "purpose", "subnet", "gateway", "dns"];
const netOrig = (n) => (n._id != null && intentData && intentData.intent ? intentData.intent.networks[n._id] : null);
const netVal = (n, k) => (k === "dns" ? (typeof n.dns === "string" ? n.dns.split(/[,\s]+/).filter(Boolean) : n.dns || []).join(",") : String(n[k] == null ? "" : n[k]).trim());
function netState(n) {
  if (n._del) return "del";
  const o = netOrig(n);
  if (!o) return "new";
  return NET_KEYS.some((k) => netVal(n, k) !== netVal(o, k)) ? "chg" : "";
}
function intentChanges() {
  const out = [];
  for (const n of intentNets) {
    const st = netState(n);
    if (st) out.push(n.name || __("nová síť"));
  }
  const cur = intentData && intentData.intent;
  const opt = cur ? [String(cur.access_vlan) !== $("intent-access").value && __("výchozí síť portů"), cur.mgmt_native !== $("intent-native").checked && __("management na trunkách"),
    cur.auto_trunk !== $("intent-auto").checked && __("rozšiřování trunků")].filter(Boolean) : [];
  return out.concat(opt);
}
function intentBar() {
  const ch = intentChanges(), bar = $("intent-bar");
  bar.hidden = !ch.length;
  $("intent-bar-n").textContent = ch.length === 1 ? __("1 neuložená změna") : ch.length < 5 ? __`${ch.length} neuložené změny` : __`${ch.length} neuložených změn`;
  $("intent-bar-t").textContent = ch.join(" · ");
}
function renderIntent(access) {
  renderIntentRows();
  if (!intentNets.length) {
    const tr = el("tr"); const td = el("td", __("Žádné sítě – přidej je nebo je načti ze stávající sítě."), "muted"); td.colSpan = 6;
    tr.appendChild(td); $("intent-rows").appendChild(tr);
  }
  renderAccess(access);
  renderIntentEd();
  intentBar();
}
function intentEdit(n) { intentEd = n; renderIntent($("intent-access").value); }
function renderIntentEd() {
  const box = $("intent-ed"), n = intentEd; box.textContent = "";
  box.hidden = !n; if (!n) return;
  const can = canManage();
  const h = el("div", null, "intent-ed-h"), x = el("button", "×", "icon-btn"); x.type = "button"; x.title = __("Zavřít");
  x.addEventListener("click", () => { intentEd = null; renderIntent($("intent-access").value); });
  const st = netState(n);
  h.append(el("b", n.name || __("Nová síť")), st ? el("span", st === "new" ? __("nová") : st === "del" ? __("smaže se") : __("upraveno"), "pill " + (st === "del" ? "bad" : "warn")) : el("span"), x);
  box.appendChild(h);
  const field = (label, key, ph, hint) => {
    const l = el("label", null, "pe-field"), i = el("input"); i.value = netVal(n, key).replace(/,/g, ", "); i.placeholder = ph || ""; i.disabled = !can || !!n._del;
    i.addEventListener("input", () => { n[key] = key === "vlan_id" ? i.value.trim() : i.value; renderAccess(); intentRow(); intentBar(); });
    l.append(el("span", label), i); if (hint) l.appendChild(el("small", hint, "muted"));
    return l;
  };
  const two = (a, b) => { const d = el("div", null, "intent-two"); d.append(a, b); return d; };
  box.appendChild(two(field(__("Jméno"), "name", __("např. Kancelář")), field("VLAN", "vlan_id", "10")));
  const pl = el("label", null, "pe-field"), pu = el("select"); pu.disabled = !can || !!n._del;
  for (const [k, label] of Object.entries(intentData.purposes)) { const o = el("option", label); o.value = k; pu.appendChild(o); }
  pu.value = n.purpose || "lan";
  pu.addEventListener("change", () => { n.purpose = pu.value; intentRow(); intentBar(); });
  pl.append(el("span", __("Účel")), pu, el("small", __("Podle účelu ji řízená brána zařadí do zóny firewallu (hosté, IoT a kamery mají vlastní zóny)."), "muted"));
  box.appendChild(pl);
  box.appendChild(two(field(__("Podsíť"), "subnet", "192.168.10.0/24"), field(__("Brána"), "gateway", "192.168.10.1")));
  box.appendChild(field(__("DNS pro klienty"), "dns", __("volitelné, až 3 adresy"), __("Prázdné = brána.")));
  const devs = (intentData.devices || []).length;
  if (n.vlan_id && devs) box.appendChild(el("p", __`Síť nesou řízená zařízení lokality na trunkách (${devs} zařízení v lokalitě).`, "muted small"));
  const acts = el("div", null, "intent-ed-acts");
  if (can) {
    if (n._del) acts.appendChild(actBtn(__("Nemazat"), () => { delete n._del; intentEdit(n); }, "small secondary"));
    else if (netOrig(n)) acts.appendChild(actBtn(__("Smazat síť"), () => { n._del = true; intentEdit(n); }, "small danger"));
    else acts.appendChild(actBtn(__("Zahodit novou síť"), () => { intentNets.splice(intentNets.indexOf(n), 1); intentEd = null; renderIntent($("intent-access").value); }, "small danger"));
    if (st === "chg") acts.appendChild(actBtn(__("Vrátit změny sítě"), () => { Object.assign(n, { ...netOrig(n) }); intentEdit(n); }, "small secondary"));
  }
  acts.appendChild(el("span", "", "grow"));
  acts.appendChild(actBtn(__("Hotovo"), () => { intentEd = null; renderIntent($("intent-access").value); }, "small"));
  box.appendChild(acts);
}
// while typing in the editor only the table and the bar are redrawn, so the field does not lose the cursor
function intentRow() { renderIntentRows(); }
function renderIntentRows() {
  const ed = intentEd;
  const tb = $("intent-rows"); tb.textContent = "";
  const ST = { new: __("nová"), chg: __("upraveno"), del: __("smaže se") };
  for (const n of intentNets) {
    const st = netState(n), tr = el("tr", null, "intent-row" + (ed === n ? " sel" : "") + (st === "del" ? " del" : ""));
    tr.addEventListener("click", () => intentEdit(n));
    const nm = el("td"); nm.append(el("i", "", "net-dot p-" + (n.purpose || "lan")), el("b", n.name || __("(bez jména)")),
      el("span", " " + ((intentData.purposes || {})[n.purpose] || ""), "muted"));
    const tdst = el("td"); if (st) tdst.appendChild(el("span", ST[st], "pill " + (st === "del" ? "bad" : "warn")));
    tr.append(nm, el("td", String(n.vlan_id || "–")), el("td", n.subnet || "–", n.subnet ? "" : "muted"), el("td", n.gateway || "–", n.gateway ? "" : "muted"),
      el("td", netVal(n, "dns").replace(/,/g, ", ") || "–", netVal(n, "dns") ? "" : "muted"), tdst);
    tb.appendChild(tr);
  }
}

function renderAccess(keep) {
  const sel = $("intent-access");
  const prev = keep != null ? String(keep) : sel.value;
  sel.textContent = "";
  for (const n of intentNets.filter((x) => !x._del)) {
    const o = el("option", `${n.name || "?"} (VLAN ${n.vlan_id || "?"})`); o.value = String(n.vlan_id); sel.appendChild(o);
  }
  if ([...sel.children].some((o) => o.value === prev)) sel.value = prev;
}

$("intent-add").addEventListener("click", () => {
  const n = { name: "", vlan_id: "", purpose: intentNets.some((x) => x.purpose === "mgmt") ? "lan" : "mgmt", subnet: "", gateway: "", dns: [] };
  intentNets.push(n); intentEd = n;
  renderIntent($("intent-access").value);
});
for (const id of ["intent-access", "intent-native", "intent-auto"]) $(id).addEventListener("change", () => intentBar());
$("intent-discard").addEventListener("click", async () => {
  if (!(await ask(__("Zahodit neuložené změny sítí?"), __("Zahodit")))) return;
  loadIntent();
});
$("intent-suggest").addEventListener("click", () => {
  const sg = intentData.suggested;
  intentNets = sg.networks.map((n) => ({ ...n }));
  intentEd = null;
  $("intent-native").checked = sg.mgmt_native; $("intent-auto").checked = sg.auto_trunk;
  renderIntent(sg.access_vlan);
  msg(__("Návrh načten ze sítí na zařízeních – zkontroluj jména a účely a ulož."));
});
$("intent-save").addEventListener("click", () => saveIntent());
$("wifi-save").addEventListener("click", () => saveIntent());
async function saveIntent() {
  const body = {
    networks: intentNets.filter((n) => !n._del).map(({ _id, _del, ...n }) => ({ ...n, dns: typeof n.dns === "string" ? n.dns : (n.dns || []).join(",") })),
    access_vlan: $("intent-access").value, mgmt_native: $("intent-native").checked, auto_trunk: $("intent-auto").checked,
    wifi: { capsman_device_id: $("wifi-host").value || null, max_width: Number($("wifi-width").value),
            dfs: $("wifi-dfs").checked, country: $("wifi-country").value.trim(), groups: wifiGroups,
            tx_power: $("wifi-tx").value, steering: $("wifi-steer").checked, rogue_scan: $("wifi-rogue").checked ? "night" : "off" },
  };
  try { const r = await api("PUT", `/tenants/${tenantId}/sites/${siteId()}/intent`, body); msg(__("Sítě lokality uloženy")); showApply(r.apply); loadIntent(); }
  catch (e) { msg(e.message, true); }
}
const SYNC_RESULT = { ok: __("beze změn"), plan: __("plán čeká na schválení"), auto: __("jen přidání VLAN – aplikuje se samo"),
  skipped: __("přeskočeno"), blocked: __("nelze") };
$("intent-sync").addEventListener("click", async () => {
  let r;
  try { r = await api("POST", `/tenants/${tenantId}/sites/${siteId()}/intent/reconcile`, {}); }
  catch (e) { return msg(e.message, true); }
  const ul = $("intent-result"); ul.textContent = "";
  r.devices = r.devices || [];
  for (const d of r.devices) {
    ul.appendChild(el("li", `${d.device}: ${SYNC_RESULT[d.result] || d.result}${d.summary ? " – " + d.summary : ""}${d.reason ? " (" + d.reason + ")" : ""}`,
                      d.result === "blocked" ? "sev-warning" : ""));
  }
  if (!r.devices.length) ul.appendChild(el("li", __("Na lokalitě zatím není žádné řízené zařízení."), "muted"));
  if (r.devices.some((d) => d.result === "plan")) loadPlans();
});

// --- managed mode: takeover and device exceptions -------------------------------------------------------

let ctlData = null;
let ctlOver = {};
const CTL_CLASS = { factory: __("tovární / prázdná konfigurace"), simple: __("jednoduchá (bridge bez VLAN)"),
  conforming: __("bridge s VLAN filtrováním"), custom: __("vlastní konfigurace (router, firewall, tunely…)") };
const MODE_LABEL = { trunk: "trunk", access: __("přístup"), off: __("vypnuto") };

async function loadControl(id) {
  if (!id) return;
  try { ctlData = await api("GET", `/tenants/${tenantId}/devices/${id}/takeover`); }
  catch (e) { return msg(e.message, true); }
  if (id !== detailId) return;
  renderControl();
}

function listInto(ul, items, cls) {
  ul.textContent = "";
  for (const x of items || []) ul.appendChild(el("li", x, cls));
}

function renderControl() {
  const c = ctlData;
  ctlOver = JSON.parse(JSON.stringify((c.device_intent && c.device_intent.ports) || {}));
  const b = $("ctl-badge");
  b.textContent = c.managed ? __("řízené") : __("sledované"); b.className = "badge " + (c.managed ? "managed" : "observed");
  setDevMode(c.managed);
  const intro = c.managed
    ? __`Konfiguraci zařízení nastavuje controller podle záměru lokality (od ${fmtTime(c.managed_at)}). Změny sítí nebo výjimek se projeví sladěním.`
    : __("Převzetí smaže současnou konfiguraci a nasadí ji načisto podle záměru lokality. Předtím se udělá záloha; když se zařízení po převzetí do 12 minut neozve přes tunel, samo se z ní vrátí.");
  $("ctl-intro").textContent = intro;
  listInto($("ctl-blockers"), c.blockers, "sev-error");
  listInto($("ctl-warnings"), c.warnings, "sev-warning");
  const cls = c.classification;
  $("ctl-removed-d").hidden = c.managed || !cls || !cls.removed.length;
  if (cls) {
    listInto($("ctl-removed"), cls.removed);
    $("ctl-removed-n").textContent = __`(${cls.removed.length}) – konfigurace: ${CTL_CLASS[cls.class] || cls.class}`;
  }
  $("ctl-body").hidden = !c.model;
  if (!c.model) return;
  const isGw = !!c.model.gw;
  $("ctl-gw").hidden = !isGw;
  $("ctl-role-row").hidden = isGw;
  $("ctl-mgmt-row").hidden = isGw;
  if (isGw) {
    if (!c.managed) $("ctl-intro").textContent = __("Převzetí smaže současnou konfiguraci routeru a nasadí ji načisto: WAN, sítě lokality s DHCP, NAT a firewall podle zón. Předtím se udělá záloha; když se brána po převzetí do 12 minut neozve controlleru, sama se z ní vrátí.");
    loadGateway(detailId);
  }
  renderCtlPorts();
  const vt = $("ctl-vlans"); vt.textContent = "";
  const name = (p) => { if (p === "bridge") return __("správa zařízení"); const x = c.model.ports.find((q) => q.port === p); return x ? x.name : p; };
  for (const v of c.model.vlans) {
    const tr = el("tr");
    tr.append(el("td", String(v.vid) + (v.vid === c.model.mgmt.vid ? " (mgmt)" : "")), el("td", v.name),
              el("td", v.tagged.map(name).join(", ") || "–", v.tagged.length ? "" : "muted"),
              el("td", v.untagged.map(name).join(", ") || "–", v.untagged.length ? "" : "muted"));
    vt.appendChild(tr);
  }
  const role = $("ctl-role");
  role.textContent = "";
  // role: switch / switch + CAPsMAN (this device controls the site Wi-Fi) / AP (CAP – the radios are controlled by CAPsMAN)
  for (const [v, l] of [["switch", "switch"], ["capsman", __("switch + CAPsMAN (řídí Wi-Fi lokality)")],
                        ["ap", __("AP + switch (CAP – Wi-Fi z CAPsMANu)")]]) { const o = el("option", l); o.value = v; role.appendChild(o); }
  const curRole = (c.device_intent && c.device_intent.role) || c.model.role || "switch";
  role.value = c.capsman_here && curRole !== "ap" ? "capsman" : curRole;
  role.dataset0 = role.value;
  const apOk = c.wifi === true && !!c.capsman && !c.capsman_here;
  role.children[1].disabled = !c.managed;
  role.children[2].disabled = !apOk && role.value !== "ap";
  role.onchange = async () => {
    if (role.value === "capsman" && role.dataset0 !== "capsman") {
      await setCapsmanHost(detailId, c.site_id);
      loadControl(detailId);
    } else if (role.dataset0 === "capsman" && role.value !== "capsman") {
      await setCapsmanHost(null, c.site_id);
      loadControl(detailId);
    }
  };
  const why = $("ctl-role-why"); why.textContent = "";
  why.textContent = c.wifi === false ? __("rádia jen se starým balíkem wireless – AP nejde řídit")
    : role.value === "capsman" ? __("tady běží CAPsMAN lokality – SSID a nasazení v Nastavení lokality → Wi-Fi")
    : !c.managed ? __("CAPsMAN lze nastavit po převzetí do řízení")
    : c.wifi == null ? __("zařízení nemá Wi-Fi – může být jen CAPsMAN, ne AP")
    : !c.capsman ? __("AP (CAP) jde vybrat, až lokalita má CAPsMAN – nastav ho tady (switch + CAPsMAN) nebo na jiném řízeném zařízení")
    : role.value === "ap" ? __`rádia řídí CAPsMAN na ${c.capsman}` : __`CAPsMAN lokality je na ${c.capsman}`;
  const dm = (c.device_intent && c.device_intent.mgmt) || {};
  $("ctl-mgmt-mode").value = dm.mode || "";
  $("ctl-mgmt-addr").value = dm.address || "";
  $("ctl-mgmt-addr").hidden = dm.mode !== "static";
  const m = c.model.mgmt, path = c.model.path || {};
  $("ctl-mgmt-now").textContent = `→ ${m.mode === "static" ? __("statická ") + m.address : "DHCP"} ve VLAN ${m.vid}${m.native ? __(" (na trunkách bez tagu)") : __(" (tagovaně)")}` +
    (path.address ? __`; dnes ${path.address} přes ${path.l3}` : "");
  const rc = $("ctl-reconcile"); rc.textContent = "";
  if (c.reconcile) {
    if (!c.reconcile.changes.length) rc.appendChild(el("li", __("Zařízení odpovídá záměru."), "muted"));
    for (const x of c.reconcile.changes) rc.appendChild(el("li", __("rozdíl: ") + x));
  }
  renderAsIs(c);
  const custom = cls && cls.class === "custom";
  $("ctl-custom-l").hidden = !custom || c.managed;
  $("ctl-custom").checked = false;
  const go = $("ctl-go");
  go.hidden = c.managed;
  go.disabled = !canManage() || (c.blockers || []).length > 0 || !!(c.active_plan && c.active_plan.module === "takeover");
  go.title = c.active_plan ? __`plán #${c.active_plan.id} je ve stavu ${c.active_plan.status}` : "";
}

// ports without a neighbour that the reconcile would turn into the default access (a server trunk) – take them as they are
function renderAsIs(c) {
  // what the device has today and the clean configuration (takeover) or the reconcile would change: a server with VLANs
  // that announces nothing, a bond made by hand – taken into the device intent only by choice
  const box = $("ctl-asis"), list = c.as_is || [], bonds = c.bonds_as_is || [];
  box.textContent = "";
  box.hidden = !list.length && !bonds.length;
  if (box.hidden) return;
  box.appendChild(el("b", c.managed ? __("Porty, které by sladění změnilo jen proto, že se na nich nic neohlásilo")
    : __("Co zařízení dnes má a čistá konfigurace by změnila")));
  const pick = new Set(list.map((x) => x.port)), pickB = new Set(bonds.map((x) => x.name));
  const ul = el("ul");
  const row = (set, key, label, rest) => {
    const li = el("li");
    if (canOperate()) {
      const cb = el("input"); cb.type = "checkbox"; cb.checked = true;
      cb.addEventListener("change", () => { if (cb.checked) set.add(key); else set.delete(key); });
      li.appendChild(cb);
    }
    li.append(el("b", ` ${label}`), rest);
    ul.appendChild(li);
  };
  for (const x of bonds) row(pickB, x.name, x.name, __`: dnes ${x.now} – bez převzetí ho čistá konfigurace zruší`);
  for (const x of list) row(pick, x.port, x.port, c.managed ? __`: dnes ${x.now} – sladění by udělalo ${x.model}` : __`: dnes ${x.now} – čistá konfigurace by udělala ${x.model}`);
  box.appendChild(ul);
  box.appendChild(el("p", __("Typicky server s VLANy (Hyper-V, ESXi, Proxmox), který se neohlašuje přes LLDP/MNDP. Převzetím se jeho dnešní nastavení zapíše jako výjimka portu a sladění ho nechá být."), "muted small"));
  if (!canOperate()) return;
  box.appendChild(actBtn(__("Převzít vybrané do záměru"), async () => {
    if (!pick.size && !pickB.size) return;
    try {
      const r = await api("POST", `/tenants/${tenantId}/devices/${detailId}/ports-as-is`, { ports: [...pick], bonds: [...pickB] });
      msg(__`Převzato jako výjimky: ${r.saved.join(", ")}`);
      loadControl(detailId);
    } catch (e) { msg(e.message, true); }
  }, "small"));
}

function renderCtlPorts() {
  const c = ctlData;
  const tb = $("ctl-ports"); tb.textContent = "";
  const nets = c.model.vlans;
  for (const p of c.model.ports) {
    const tr = el("tr");
    const sel = el("select"); sel.setAttribute("aria-label", __("Nastavení portu ") + p.name);
    const opts = [["", __("automaticky")], ...nets.map((v) => [`access:${v.vid}`, __`přístup – ${v.name} (${v.vid})`]), ["trunk", __("trunk (všechny sítě)")], ["off", __("vypnuto")]];
    for (const [v, label] of opts) { const o = el("option", label); o.value = v; sel.appendChild(o); }
    const o = ctlOver[p.name];
    sel.value = !o ? "" : o.mode === "access" ? `access:${o.vlan || ""}` : o.mode;
    // bond (LACP): the VLAN is set on the bond in Ports, not by a port exception
    sel.disabled = c.model.uplink === p.port || !!p.bond;
    sel.addEventListener("change", () => {
      if (!sel.value) delete ctlOver[p.name];
      else if (sel.value.startsWith("access:")) ctlOver[p.name] = { mode: "access", vlan: Number(sel.value.slice(7)) };
      else ctlOver[p.name] = { mode: sel.value };
    });
    const tds = el("td"); tds.appendChild(sel);
    const net = nets.find((v) => v.vid === p.pvid);
    const res = p.mode === "access" ? __`přístup – ${net ? net.name : "VLAN " + p.pvid}` : p.mode === "trunk"
      ? (c.model.mgmt.native ? __("trunk, mgmt bez tagu") : __("trunk, vše tagované"))
      : p.mode === "hybrid" && p.tagged_only ? __`jen tagované ${(p.tagged || []).join(", ")}`
      : p.mode === "hybrid" ? __`vlastní – ${net ? net.name : "VLAN " + p.pvid} + tagované ${(p.tagged || []).join(", ")}` : __("vypnuto");
    tr.append(el("td", p.bond ? `${p.name} (LACP: ${p.bond.slaves.join(" + ")})` : p.name + (p.name !== p.port ? ` (${p.port})` : "")), tds, el("td", res, "mode-" + p.mode),
              el("td", p.reason + (p.trusted ? " · DHCP trusted" : ""), "muted"));
    tb.appendChild(tr);
  }
}

$("ctl-mgmt-mode").addEventListener("change", () => { $("ctl-mgmt-addr").hidden = $("ctl-mgmt-mode").value !== "static"; });
$("ctl-save").addEventListener("click", async () => {
  const mode = $("ctl-mgmt-mode").value;
  const body = { ports: ctlOver, mgmt: mode ? { mode, address: $("ctl-mgmt-addr").value.trim() } : {},
                 role: $("ctl-role").value === "capsman" ? "switch" : $("ctl-role").value };
  try { const r = await api("PUT", `/tenants/${tenantId}/devices/${detailId}/intent`, body); msg(__("Výjimky uloženy")); showApply(r.apply); loadControl(detailId); }
  catch (e) { msg(e.message, true); }
});
$("ctl-go").addEventListener("click", async () => {
  const c = ctlData;
  const custom = c.classification && c.classification.class === "custom";
  if (custom && !$("ctl-custom").checked) return msg(__("Zařízení má vlastní konfiguraci – nejdřív potvrď, že bude smazána."), true);
  const n = (c.classification ? c.classification.removed.length : 0);
  const differ = (c.as_is || []).map((x) => x.port);
  if (!(await ask(__`Vytvořit plán převzetí? Po schválení se zařízení zazálohuje, resetuje a nastaví podle záměru (výpadek ~2–3 min).` +
                  (n ? __`\n\nZanikne: ${n} položek současné konfigurace.` : "") +
                  (differ.length ? __`\n\nPorty ${differ.join(", ")} dnes nesou něco jiného a změní se – nechceš je nejdřív převzít do záměru?` : ""),
                  __("Vytvořit plán")))) return;
  try {
    const r = await api("POST", `/tenants/${tenantId}/devices/${detailId}/takeover`, { confirm_custom: custom && $("ctl-custom").checked, confirm_ports: true });
    msg(__`Plán převzetí #${r.plan_id} čeká na schválení v Aktivitě → Změny.`);
    loadPlans();
    loadControl(detailId);
  } catch (e) { msg(e.message, true); }
});


// --- managed gateway: WAN, DHCP per network, zone preview -------------------------------------------------------

let gwData = null;
const ZONE_LABEL = { WAN: __("internet"), MGMT: __("správa"), LAN: "LAN", GUEST: __("hosté"), IOT: "IoT", CAM: __("kamery"), VOIP: "VoIP", OTHER: __("jiné") };

async function loadGateway(id) {
  try { gwData = await api("GET", `/tenants/${tenantId}/devices/${id}/gateway`); }
  catch (e) { return msg(e.message, true); }
  if (id !== detailId) return;
  renderGateway();
}

function gwModeFields() {
  const m = $("gw-mode").value;
  $("gw-static").hidden = m !== "static";
  $("gw-pppoe").hidden = m !== "pppoe";
  const v6 = $("gw-v6mode").value;
  $("gw-v6static").hidden = v6 !== "static";
  $("gw-v6req-wrap").hidden = v6 !== "pd";
  for (const x of $("gw-nets").querySelectorAll(".gw-v6")) x.disabled = v6 === "off" || !canManage();
}

function renderGateway() {
  const g = gwData, w = g.wan || {};
  const lock = g.managed && g.configured;   // the WAN of a managed gateway does not change in operation yet
  $("gw-note").textContent = g.other_gateway ? __`Lokalita už má nastavenou bránu ${g.other_gateway}.`
    : lock ? __("WAN řízené brány zatím za provozu změnit nejde (jen při převzetí). DHCP a sítě se mění sladěním.")
    : !g.configured ? __("Zkontroluj, kudy jde internet, a ulož. Bez uložení se použije port dnešní výchozí routy a DHCP.") : "";
  const ps = $("gw-port"); ps.textContent = "";
  for (const p of g.ports) { const o = el("option", p.name + (p.name !== p.port ? ` (${p.port})` : "")); o.value = p.port; ps.appendChild(o); }
  ps.value = w.port || g.wan_guess || (g.ports[0] && g.ports[0].port) || "";
  $("gw-mode").value = w.mode || "dhcp";
  $("gw-vlan").value = w.vlan || "";
  $("gw-addr").value = w.address || ""; $("gw-gate").value = w.gateway || ""; $("gw-dns").value = (w.dns || []).join(", ");
  $("gw-user").value = w.user || ""; $("gw-pass").value = "";
  $("gw-pass").placeholder = w.has_password ? __("uloženo – vyplň jen pro změnu") : "";
  for (const id of ["gw-port", "gw-mode", "gw-vlan", "gw-addr", "gw-gate", "gw-dns", "gw-user", "gw-pass"]) $(id).disabled = lock || !canManage();
  const v6 = g.ipv6 || { mode: "off" }, v6s = g.ipv6_status || {};
  $("gw-v6mode").value = v6.mode || "off"; $("gw-v6req").checked = !!v6.request_address;
  $("gw-v6addr").value = v6.address || ""; $("gw-v6gate").value = v6.gateway || ""; $("gw-v6pfx").value = v6.prefix || "";
  for (const id of ["gw-v6mode", "gw-v6req", "gw-v6addr", "gw-v6gate", "gw-v6pfx"]) $(id).disabled = !canManage();
  $("gw-v6note").textContent = v6.mode === "pd" ? (v6s.prefix ? __`Prefix od poskytovatele: ${v6s.prefix}${v6s.client ? " (" + v6s.client + ")" : ""}` : __("Prefix od poskytovatele zatím není – ukáže se po nasazení a další inventuře."))
    : v6.mode === "static" ? __`Sítě dostanou /64 z ${v6.prefix}.`
    : __("Firewall IPv6 kopíruje matici zón: router přijme jen ICMPv6, DHCPv6 a DNS/NTP z vnitřních sítí, z internetu do sítí nic. Správa brány jen přes IPv4.");
  const tb = $("gw-nets"); tb.textContent = "";
  for (const n of g.networks) {
    const tr = el("tr"); tr.dataset.vid = n.vid;
    const pl = n.plan, o = g.dhcp[String(n.vid)] || {};
    tr.append(el("td", `${n.name} (${n.vid})`));
    if (!pl) {
      const td = el("td", n.subnet ? __("podsíť nejde použít") : __("bez podsítě – brána ji nesměruje (doplň v Nastavení → Sítě)"), "muted");
      td.colSpan = 7; tr.appendChild(td); tb.appendChild(tr); continue;
    }
    const on = el("input"); on.type = "checkbox"; on.className = "gw-on"; on.checked = o.enabled !== false; on.setAttribute("aria-label", __("DHCP server"));
    const rng = (pl.dhcp ? pl.dhcp.ranges : "").split(",");
    const from = el("input"), to = el("input"), lease = el("input");
    from.className = "gw-from"; to.className = "gw-to"; lease.className = "gw-lease";
    from.size = to.size = 13; lease.size = 5;
    from.value = o.start || ""; to.value = o.end || ""; lease.value = o.lease || "";
    from.placeholder = rng[0] ? rng[0].split("-")[0] : ""; to.placeholder = rng.length ? rng[rng.length - 1].split("-").pop() : "";
    lease.placeholder = pl.dhcp ? pl.dhcp.lease : "12h";
    from.setAttribute("aria-label", __("Rozsah od")); to.setAttribute("aria-label", __("Rozsah do")); lease.setAttribute("aria-label", __("Zápůjčka"));
    const cell = (x) => { const td = el("td"); td.appendChild(x); return td; };
    const v6on = el("input"); v6on.type = "checkbox"; v6on.className = "gw-v6"; v6on.checked = o.ipv6 !== false; v6on.setAttribute("aria-label", "IPv6");
    const v6td = cell(v6on);
    const v6a = (g.ipv6_status && g.ipv6_status.nets || {})[String(n.vid)];
    if (v6a) v6td.appendChild(el("span", " " + v6a, "muted"));
    tr.append(el("td", ZONE_LABEL[pl.zone] || pl.zone), el("td", pl.address), v6td, cell(on), cell(from), cell(to), cell(lease));
    for (const x of [on, from, to, lease]) x.disabled = !canManage();
    tb.appendChild(tr);
  }
  // matrix: row = from, column = to
  const box = $("gw-matrix"); box.textContent = "";
  const zones = Object.keys(g.zones || {});
  if (zones.length) {
    const allow = new Set((g.policies || []).filter((p) => p.action === "accept").map((p) => p.src + ">" + p.dst));
    const t = el("table", "", "fw-matrix"), hr = el("tr");
    hr.appendChild(el("th", __("odkud ↓ / kam →")));
    for (const z of zones) hr.appendChild(el("th", ZONE_LABEL[z] || z));
    t.appendChild(hr);
    for (const s of zones) {
      const tr = el("tr"); tr.appendChild(el("th", ZONE_LABEL[s] || s));
      for (const d of zones) {
        const ok = allow.has(s + ">" + d) || (s === d && s !== "WAN");
        const td = el("td", s === d && s === "WAN" ? "–" : ok ? "✓" : "✕", s === d && s === "WAN" ? "muted" : ok ? "fw-allow" : "fw-block");
        td.title = (ZONE_LABEL[s] || s) + " → " + (ZONE_LABEL[d] || d) + ": " + (ok ? __("povoleno") : __("zakázáno"));
        tr.appendChild(td);
      }
      t.appendChild(tr);
    }
    box.appendChild(t);
  }
  $("gw-save").disabled = !canManage() || !!g.other_gateway;
  gwModeFields();
}

$("gw-mode").addEventListener("change", gwModeFields);
$("gw-v6mode").addEventListener("change", gwModeFields);
$("gw-save").addEventListener("click", async () => {
  const wan = { port: $("gw-port").value, mode: $("gw-mode").value, vlan: $("gw-vlan").value.trim() || null };
  if (wan.mode === "static") Object.assign(wan, { address: $("gw-addr").value.trim(), gateway: $("gw-gate").value.trim(),
    dns: $("gw-dns").value.split(/[\s,;]+/).filter(Boolean) });
  if (wan.mode === "pppoe") { wan.user = $("gw-user").value.trim(); if ($("gw-pass").value) wan.password = $("gw-pass").value; }
  const dhcp = {};
  for (const tr of $("gw-nets").querySelectorAll("tr")) {
    const on = tr.querySelector(".gw-on");
    if (!on) continue;
    const o = { enabled: on.checked }, f = tr.querySelector(".gw-from").value.trim(), t = tr.querySelector(".gw-to").value.trim(),
      l = tr.querySelector(".gw-lease").value.trim();
    if (f || t) { o.start = f; o.end = t; }
    if (l) o.lease = l;
    if (!tr.querySelector(".gw-v6").checked) o.ipv6 = false;
    dhcp[tr.dataset.vid] = o;
  }
  const m6 = $("gw-v6mode").value, ipv6 = { mode: m6 };
  if (m6 === "pd") ipv6.request_address = $("gw-v6req").checked;
  if (m6 === "static") Object.assign(ipv6, { address: $("gw-v6addr").value.trim(), gateway: $("gw-v6gate").value.trim(), prefix: $("gw-v6pfx").value.trim() });
  try {
    const r = await api("PUT", `/tenants/${tenantId}/devices/${detailId}/gateway`, { wan, dhcp, ipv6 });
    msg(__("Nastavení brány uloženo")); showApply(r.apply); loadControl(detailId);
  } catch (e) { msg(e.message, true); }
});


// --- change progress on the device (delivery → execution → confirmation → new inventory) ----------------------

const PLAN_STATE = { queued: __("čeká na doručení"), confirming: __("provedeno, čeká na potvrzení spojení"), applied: __("hotovo"),
  failed: __("selhalo"), rolled_back: __("vráceno zpět") };
const CMD_STATE = { queued: __("čeká na doručení"), sent: __("zařízení provádí"), done: __("hotovo"), failed: __("selhalo") };
let watch = null;

function stopWatch() { if (watch) { clearInterval(watch.timer); watch = null; } }

// follows the device's pending changes; quiet = only when something runs (opening the detail)
function watchDevice(id, label, quiet) {
  if (!id) return;
  stopWatch();
  const w = { id, label, t0: Date.now(), seenBusy: false, doneAt: null, invAt: undefined, timer: null };
  watch = w;
  const bar = () => (detailId === id ? $("d-live") : null);
  const setBar = (text, cls) => { const b = bar(); if (!b) return; b.hidden = false; b.className = "live" + (cls ? " " + cls : ""); b.textContent = text; };
  const tick = async () => {
    if (watch !== w) return;
    let a;
    try { a = await api("GET", `/tenants/${tenantId}/devices/${id}/activity`); } catch (_e) { return; }
    if (watch !== w) return;
    if (a.busy) {
      w.seenBusy = true;
      const p = a.plans.find((x) => x.status === "queued" || x.status === "confirming");
      const c = a.commands.find((x) => x.status === "queued" || x.status === "sent");
      const sent = p && p.status === "queued" && c && c.status === "sent";
      const what = p ? `${(PLAN_MODULE[p.module] || p.module)}: ${sent ? __("zařízení provádí změnu") : PLAN_STATE[p.status] || p.status}`
        : c ? `${c.kind}: ${CMD_STATE[c.status] || c.status}` : __("probíhá změna");
      setBar(`${what} (${Math.round((Date.now() - w.t0) / 1000)} s)`);
    } else if (!w.seenBusy) {
      if (quiet) { stopWatch(); return; }
      w.seenBusy = true;  // the change happened before the state was first loaded
    } else if (!w.doneAt) {
      w.doneAt = Date.now(); w.invAt = a.inventory_at;
      const last = a.plans[0];
      const bad = last && (last.status === "failed" || last.status === "rolled_back") ||
        (!last && a.commands[0] && a.commands[0].status === "failed");
      setBar(bad ? __`Změna ${PLAN_STATE[last ? last.status : "failed"]} – podrobnosti v historii zařízení` : __("Změna provedena – načítám nový stav zařízení…"),
             bad ? "fail" : "done");
      msg(bad ? __`${label || __("Zařízení")}: změna ${PLAN_STATE[last ? last.status : "failed"]}` : __`${label || __("Zařízení")}: změna provedena`, !!bad);
      loadPlans();
      if (bar()) openDetail(id);
    } else if ((a.inventory_at && a.inventory_at !== w.invAt) || Date.now() - w.doneAt > 60000) {
      stopWatch();
      if (detailId === id && !$("detail").hidden) { await openDetail(id); setBar(__("Stav zařízení aktuální"), "done"); setTimeout(() => { const b = bar(); if (b) b.hidden = true; }, 4000); }
      return;
    }
    if (Date.now() - w.t0 > 15 * 60000) stopWatch();
  };
  w.timer = setInterval(tick, 2000);
  tick();
}


// --- deployment: default configuration by role and default passwords ---------------------------------------

async function loadDeploy() {
  const tb = $("deploy-roles"); tb.textContent = "";
  $("deploy-rotate").disabled = !canManage();
  if (!canManage()) {
    const tr = el("tr"); const td = el("td", __("Výchozí konfiguraci (obsahuje klíč lokality) vidí jen správce tenanta."), "muted");
    td.colSpan = 3; tr.appendChild(td); tb.appendChild(tr);
  } else {
    let d;
    try { d = await api("GET", `/tenants/${tenantId}/sites/${siteId()}/defaults`); } catch (e) { return msg(e.message, true); }
    renderDeploy(d);
  }
  loadFactoryPasswords();
}

function renderDeploy(d) {
  const tb = $("deploy-roles"); tb.textContent = "";
  for (const r of d.roles) {
    const tr = el("tr");
    const a = el("a", `mtc-default-${r.role}.rsc`);
    a.href = `/api/admin/tenants/${tenantId}/sites/${siteId()}/defaults/${r.role}.rsc`;
    a.setAttribute("download", `mtc-default-${r.role}.rsc`);
    const td1 = el("td"); td1.appendChild(a);
    const pre = el("pre", r.one_liner);
    const cp = el("button", __("Kopírovat"), "small secondary"); cp.type = "button";
    cp.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(r.one_liner); msg(__("Příkaz zkopírován")); } catch (_e) { msg(__("Kopírování nejde – označ text ručně"), true); }
    });
    const td2 = el("td"); td2.append(pre, cp);
    const role = el("td"); role.append(el("strong", r.label), el("div", __`v controlleru: ${r.device_role}`, "muted"));
    tr.append(role, td1, td2);
    tb.appendChild(tr);
  }
}

$("deploy-rotate").addEventListener("click", async () => {
  if (!(await ask(__("Vyměnit klíč lokality? Všechny dříve stažené výchozí konfigurace a příkazy přestanou fungovat ") +
                  __("(zařízení, která se ještě neohlásila, se neohlásí). Adoptovaných zařízení se to netýká."), __("Vyměnit")))) return;
  try { renderDeploy(await api("POST", `/tenants/${tenantId}/sites/${siteId()}/defaults`, {})); msg(__("Klíč lokality vyměněn")); }
  catch (e) { msg(e.message, true); }
});

async function loadFactoryPasswords() {
  let rows;
  try { rows = await api("GET", `/tenants/${tenantId}/factory-passwords`); } catch (e) { return msg(e.message, true); }
  const tb = $("fpw-rows"); tb.textContent = "";
  for (const r of rows) {
    const tr = el("tr");
    const dev = r.device_id ? `${r.identity || "?"} (${r.state})` : __("zatím neadoptované");
    const pw = el("td");
    const show = el("button", __("Zobrazit"), "small secondary"); show.type = "button"; show.disabled = !canManage();
    show.addEventListener("click", async () => {
      try {
        const x = await api("POST", `/tenants/${tenantId}/factory-passwords/${encodeURIComponent(r.serial)}/reveal`, {});
        pw.textContent = ""; pw.appendChild(el("span", x.password, "pw-shown"));
        setTimeout(() => { pw.textContent = ""; pw.appendChild(show); }, 20000);
      } catch (e) { msg(e.message, true); }
    });
    pw.appendChild(show);
    const del = el("button", "×", "small secondary"); del.type = "button"; del.title = __("Smazat"); del.disabled = !canManage();
    del.addEventListener("click", async () => {
      if (!(await ask(__`Smazat uložené heslo pro ${r.serial}?`, __("Smazat")))) return;
      try { await api("DELETE", `/tenants/${tenantId}/factory-passwords/${encodeURIComponent(r.serial)}`); loadFactoryPasswords(); }
      catch (e) { msg(e.message, true); }
    });
    const tdd = el("td"); tdd.appendChild(del);
    tr.append(el("td", r.serial), el("td", r.note || "–", r.note ? "" : "muted"), el("td", dev, r.device_id ? "" : "muted"), pw, tdd);
    tb.appendChild(tr);
  }
  if (!rows.length) { const tr = el("tr"); const td = el("td", __("Zatím žádná hesla."), "muted"); td.colSpan = 5; tr.appendChild(td); tb.appendChild(tr); }
  for (const id of ["fpw-import"]) $(id).disabled = !canManage();
}

$("fpw-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("POST", `/tenants/${tenantId}/factory-passwords`,
              { serial: $("fpw-serial").value, password: $("fpw-pass").value, note: $("fpw-note").value });
    $("fpw-serial").value = ""; $("fpw-pass").value = ""; $("fpw-note").value = "";
    msg(__("Heslo uloženo (šifrovaně)")); loadFactoryPasswords();
  } catch (err) { msg(err.message, true); }
});
$("fpw-import").addEventListener("click", async () => {
  try {
    const r = await api("POST", `/tenants/${tenantId}/factory-passwords/import`, { csv: $("fpw-csv").value });
    $("fpw-import-res").textContent = __`importováno ${r.imported}` + (r.errors.length ? __`, chyby: ${r.errors.join("; ")}` : "");
    if (!r.errors.length) $("fpw-csv").value = "";
    loadFactoryPasswords();
  } catch (e) { msg(e.message, true); }
});
