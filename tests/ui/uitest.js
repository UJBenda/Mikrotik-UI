// Minimal DOM + fetch for running app.js in Node (only for the rendering test).
"use strict";
const fs = require("fs");
const vm = require("vm");
const [appPath, htmlPath, apiPath] = process.argv.slice(2);
const html = fs.readFileSync(htmlPath, "utf8");
const api = JSON.parse(fs.readFileSync(apiPath, "utf8"));
const errors = [];
const requests = [];
const byId = {};

class El {
  constructor(tag, id) {
    this.tagName = String(tag).toUpperCase(); this.id = id || ""; this.children = []; this._text = "";
    this.hidden = false; this.className = ""; this.attrs = {}; this.listeners = {}; this.value = ""; this.style = {};
    this.colSpan = 1; this.title = ""; this.href = ""; this.onclick = null;
  }
  set textContent(v) { this._text = v === null || v === undefined ? "" : String(v); this.children = []; }
  get textContent() { return this._text + this.children.map((c) => (c instanceof El ? c.textContent : String(c))).join(""); }
  set innerHTML(v) { throw new Error("innerHTML nesmí být použito (XSS): " + this.id); }
  // elements created by the script with an id are reachable via getElementById (navigation)
  set id(v) { this._id = v; if (v) byId[v] = this; }
  get id() { return this._id || ""; }
  appendChild(c) { this.children.push(c); return c; }
  insertBefore(c, ref) { const i = this.children.indexOf(ref); this.children.splice(i < 0 ? this.children.length : i, 0, c); return c; }
  append(...cs) { for (const c of cs) this.children.push(typeof c === "string" ? c : c); }
  prepend(...cs) { this.children.unshift(...cs); }
  remove() {}
  setAttribute(k, v) { this.attrs[k] = String(v); }
  addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); }
  async fire(ev, extra = {}) {
    const e = { preventDefault() {}, target: this, ...extra };
    for (const fn of this.listeners[ev] || []) await fn(e);
    if (ev === "click" && this.onclick) await this.onclick(e);
  }
  reset() {}
}

for (const m of html.matchAll(/<(\w+)[^>]*\sid="([^"]+)"/g)) byId[m[2]] = new El(m[1], m[2]);
// form fields as form properties (f.upstream.value)
for (const m of html.matchAll(/<form[^>]*id="([^"]+)"[\s\S]*?<\/form>/g)) {
  const form = byId[m[1]];
  for (const f of m[0].matchAll(/name="([^"]+)"/g)) form[f[1]] = new El("input");
}

const document = {
  getElementById: (id) => byId[id] || null,
  createElement: (t) => new El(t),
  createElementNS: (_ns, t) => new El(t),
  createTextNode: (t) => String(t),
};

function route(method, url, body) {
  requests.push(method + " " + url);
  const p = url.replace(/^\/api\/admin/, "/api/admin").replace(/\/ports\/at\?t=.*$/, "/ports/at")   // the time in the query changes
    .replace(/\/infra-at\?at=.*$/, "/infra-at").replace(/\/port-traffic\/port\?.*$/, "/port-traffic/port")
    .replace(/\/adoption-rejections\?.*$/, "/adoption-rejections");
  // the scrolling timeline loads older days (back=24, 48…): in the captured data the events are only on the first day
  if (method === "GET" && /\/(timeline|logs)\?.*[?&]back=\d+/.test(p)) return { ok: true, status: 200, json: async () => ({ events: [], total: 0 }) };
  if (method !== "GET" && api.responses[method + " " + p]) return { ok: true, status: 200, json: async () => JSON.parse(JSON.stringify(api.responses[method + " " + p])) };
  if (method !== "GET" && !(/\/ext\/probe$/.test(p) && api.responses[p])) return { ok: true, status: 200, json: async () => ({ ok: true, detail: "ok", command_id: 1 }) };
  const r = api.responses[p];
  if (r === undefined) { errors.push("chybí zachycená odpověď pro " + p); return { ok: false, status: 404, json: async () => ({ detail: "x" }) }; }
  if (r && r.__status) return { ok: false, status: r.__status, json: async () => JSON.parse(JSON.stringify(r)) };   // simulace chyby serveru
  return { ok: true, status: 200, json: async () => JSON.parse(JSON.stringify(r)) };
}

const ctx = {
  document, console, setTimeout: () => 0, clearTimeout: () => {}, setInterval: () => 0, clearInterval: () => {}, Promise, Date, Math, JSON, Object, Array, String, Number,
  confirm: () => true, navigator: { clipboard: { writeText: async () => {} } }, location: { reload() {} },
  FormData: class { constructor(form) { this.form = form; } get(n) { return this.form[n] ? this.form[n].value : ""; } },
  fetch: async (url, opt) => route((opt && opt.method) || "GET", url, opt && opt.body),
};
ctx.window = ctx;
vm.createContext(ctx);
process.on("unhandledRejection", (e) => errors.push("unhandledRejection: " + (e && e.stack || e)));

(async () => {
  try {
    vm.runInContext(fs.readFileSync(appPath, "utf8") + "\n;globalThis.__t = { cv, itl, pm, tax, cvCursor, showView, openSub, openDetail, drawTopology, renderClients, setCapsmanHost, openAdopt, flowBanner, closeTopLayer, pmAtSet, pmAtClear, extMapSub, extMapTitle, grpPicker, selectPortTraffic, addRejected };", ctx);
    await new Promise((r) => setImmediate(r));
    for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r));
    const visible = ["login", "mfa", "app", "detail"].filter((s) => !byId[s].hidden);
    if (visible.join() !== "app") errors.push("po bootu je vidět " + visible.join());
    const devRows = byId["devices"].children.length;
    // device overview: sorting, filter, column choice
    {
      const head = () => byId["devices-head"].children.map((th) => th.textContent);
      if (!head().some((h) => h.startsWith("Uptime")) || head().some((h) => h.startsWith("Alerty"))) errors.push("zařízení: výchozí sloupce " + head());
      const iUp = head().findIndex((h) => h.startsWith("Uptime"));
      await byId["devices-head"].children[iUp].fire("click");
      if (!byId["devices"].children[0].textContent.includes("SW1")) errors.push("zařízení: třídění podle uptime");
      // sorting by topology takes precedence; a click on the header turns it off so sorting by column applies
      byId["dev-topo"].checked = true; await byId["dev-topo"].fire("change");
      await byId["devices-head"].children[iUp].fire("click");
      if (byId["dev-topo"].checked || !byId["devices-head"].children[iUp].className.includes("sorted")) errors.push("zařízení: klik na sloupec nevypnul řazení podle topologie");
      if (!byId["devices"].children[0].children[iUp].textContent.includes("20 min")) errors.push("zařízení: uptime " + byId["devices"].children[0].children[iUp].textContent);
      await byId["devices-head"].children[iUp].fire("click");
      if (!byId["devices"].children[0].textContent.includes("GW1")) errors.push("zařízení: třídění sestupně");
      // groups (tags): a tag in the row, the Group filter, a field with suggestions and creating a new one, management
      {
        const find = (n, pred) => { if (pred(n)) return n; for (const x of n.children || []) { if (x instanceof El) { const r = find(x, pred); if (r) return r; } } return null; };
        const tick = async () => { for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); };
        const facets = byId["dev-facets"].children.map((x) => x.children[0].textContent);
        if (!facets.includes("Skupina")) errors.push("skupiny: chybí filtr Skupina " + facets.join(","));
        const sec = byId["dev-facets"].children.find((x) => x.children[0].textContent === "Skupina");
        if (!sec.textContent.includes("Výroba") || !sec.textContent.includes("bez skupiny") || sec.textContent.includes("Jinde")) errors.push("skupiny: hodnoty filtru " + sec.textContent);
        if (!find(byId["devices"], (n) => n.className === "grp-chip orange")) errors.push("skupiny: štítek v seznamu zařízení");
        const box = new El("div");
        ctx.__t.grpPicker(box, "client", "AA:BB:CC:00:00:01");
        const inp = find(box, (n) => n.tagName === "INPUT");
        inp.value = "Kam"; await inp.fire("input");
        const drop = find(box, (n) => n.className === "grp-drop");
        if (drop.hidden || !drop.textContent.includes("Vytvořit skupinu „Kam“ pro celého zákazníka") || !drop.textContent.includes("jen pro tuto lokalitu") || drop.textContent.includes("Jinde"))
          errors.push("skupiny: nabídka založení " + drop.textContent);
        inp.value = "výr"; await inp.fire("input");
        if (!find(box, (n) => n.className === "grp-drop").textContent.includes("0 klientů · 1 zařízení")) errors.push("skupiny: nabídka existující skupiny");
        await byId["dev-groups"].fire("click"); await tick();
        if (byId["grp-dlg"].hidden || !byId["grp-body"].textContent.includes("celý zákazník · 1 zařízení · 0 klientů · hlídá se")) errors.push("skupiny: správa " + byId["grp-body"].textContent.slice(0, 160));
        await byId["grp-close"].fire("click");
      }
      // left panel: filter groups with counts; checking narrows the list, "Clear filters" restores everything
      {
        const groups = byId["dev-facets"].children.map((x) => x.children[0].textContent);
        if (!groups.includes("Typ zařízení") || !groups.includes("RouterOS")) errors.push("zařízení: skupiny filtrů " + groups.join(","));
        const sec = byId["dev-facets"].children.find((x) => x.children[0].textContent === "RouterOS");
        const before = byId["devices"].children.length;
        const cb = sec.children[1].children[0]; cb.checked = true; await cb.fire("change");
        if (byId["devices"].children.length >= before || byId["dev-clear"].disabled) errors.push("zařízení: filtr RouterOS nezúžil seznam");
        await byId["dev-clear"].fire("click");
        if (byId["devices"].children.length !== before) errors.push("zařízení: Zrušit filtry");
        // sorting by topology: the child (sw) is below the gateway and indented
        byId["dev-topo"].checked = true; await byId["dev-topo"].fire("change");
        const rows = byId["devices"].children;
        if (!rows[0].textContent.includes("gw") || rows[1].attrs["data-depth"] !== "1")
          errors.push("zařízení: řazení podle topologie");
        byId["dev-topo"].checked = false; await byId["dev-topo"].fire("change");
      }
      byId["dev-q"].value = "sw"; await byId["dev-q"].fire("input");
      if (byId["devices"].children.length !== 1 || byId["dev-count"].textContent !== "1 z 2") errors.push("zařízení: filtr " + byId["dev-count"].textContent);
      byId["dev-q"].value = ""; await byId["dev-q"].fire("input");
      await byId["dev-state"].children[2].fire("click");
      if (!byId["devices"].textContent.includes("Filtru nic neodpovídá")) errors.push("zařízení: filtr stavu");
      await byId["dev-state"].children[4].fire("click");
      if (byId["devices"].children.length !== 2) errors.push("zařízení: s problémem " + byId["devices"].children.length);
      await byId["dev-state"].children[0].fire("click");
      byId["dev-cols-pop"].hidden = true;  // the fake DOM does not read the hidden attribute from HTML
      await byId["dev-cols"].fire("click");
      const cb = byId["dev-cols-pop"].children.find((l) => l.textContent.includes("Alerty")).children[0];
      cb.checked = true; await cb.fire("change");
      if (!head().some((h) => h.startsWith("Alerty"))) errors.push("zařízení: přidání sloupce");
      await byId["devices-head"].children[1].fire("click");   // back by name
    }
    {
      const r0 = byId["devices"].children[0];
      if (!r0.children[1].textContent.includes("GW1") || r0.children[2].textContent !== "rozvaděč 2. patro") errors.push("přehled: identita/poznámka " + r0.children[1].textContent + "|" + r0.children[2].textContent);
      const n0 = requests.length;
      const pn = r0.children[2].fire("dblclick", {});
      for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r));
      if (byId["ask"].hidden || byId["ask-input"].value !== "rozvaděč 2. patro") errors.push("přehled: úprava poznámky");
      else { byId["ask-input"].value = "nová"; byId["ask-ok"].onclick(); await pn; for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r)); }
      if (!requests.slice(n0).some((r) => r.startsWith("PATCH") && /\/devices\/[^/]+$/.test(r))) errors.push("přehled: uložení poznámky");
      const n1 = requests.length;
      const pr = r0.children[1].fire("dblclick", {});
      for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r));
      if (byId["ask"].hidden || byId["ask-input"].value !== "gw" || byId["ask-input"].maxLength !== 63) errors.push("přehled: přejmenování " + byId["ask-input"].value);
      else { byId["ask-input"].value = "GW-praha"; byId["ask-ok"].onclick(); await pr; for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r)); }
      if (!requests.slice(n1).some((r) => r.startsWith("POST") && r.endsWith("/identity"))) errors.push("přehled: odeslání jména");
    }
    // the CSP (style-src 'self') blocks the style attribute – styles may be set only via CSSOM or classes
    {
      const src = require("fs").readFileSync(process.argv[2], "utf8");
      if (/setAttribute\(\s*["']style["']/.test(src) || /[{,]\s*style:\s*[`"']/.test(src) || /style\s*=\s*["'`][^"'`]*:/.test(src.replace(/\.style\.[a-zA-Z]+ = /g, ""))) errors.push("app.js nastavuje atribut style – v produkci ho zablokuje CSP");
      if (/\sstyle="/.test(require("fs").readFileSync(process.argv[3], "utf8"))) errors.push("index.html obsahuje atribut style – zablokuje ho CSP");
    }
    // left navigation: 11 sections with labels (Traffic, Firewall and Alerts are their own sections), badges, switching
    const navBtns = byId["nav-items"].children.filter((b) => b.tagName === "BUTTON");
    if (navBtns.map((b) => b.id).join(",") !== "nav-dash,nav-map,nav-devices,nav-ports,nav-links,nav-clients,nav-traffic,nav-logs,nav-firewall,nav-alerts,nav-settings") errors.push("navigace: pořadí " + navBtns.map((b) => b.id));
    if (navBtns.length !== 11 || navBtns[0].textContent !== "Přehled" || navBtns[0].title !== "Přehled lokality" || navBtns[1].textContent !== "Mapa") errors.push("navigace: sekce " + navBtns.map((b) => b.textContent));
    // customer and controller management is in Settings (a side menu with groups and search); the bell carries the count to resolve
    {
      byId["umenu-list"].hidden = true;  // the fake DOM does not read the hidden attribute from HTML
      await byId["umenu-btn"].fire("click", { stopPropagation() {} });
      if (byId["umenu-list"].hidden) errors.push("záhlaví: nabídka uživatele se neotevřela");
      if (byId["umenu"].hidden || !byId["umenu-btn"].textContent.includes("@") || !byId["who"].textContent.includes("Odhlásit") || !byId["who"].textContent.includes("Změnit heslo")) errors.push("záhlaví: nabídka uživatele " + byId["who"].textContent);
      if (byId["tmenu-btn"] || byId["nav-users"] || byId["nav-system"]) errors.push("záhlaví: nabídka Správa už nemá existovat");
      // settings only: Site · Alerts · Controller (security is in Firewall, profiles in Ports, adding in Devices)
      const SETIDS = ["set-h-site", "net-btn", "wifi-btn", "inet-btn", "vpn-btn", "devbk-btn", "upd-btn", "logdata-btn", "settime-btn", "set-h-watch", "setnt-btn",
        "set-h-ctl", "setusers-btn", "setsites-btn", "setcbk-btn", "settls-btn", "setwb-btn", "setsnmp-btn", "setsys-btn"];
      if (["setsec-btn", "prof-btn", "poll-btn", "data-btn", "sys-btn", "set-h-maint"].some((id) => byId[id])) errors.push("nastavení: staré položky zůstaly");
      if (SETIDS.some((id) => !byId[id])) errors.push("nastavení: v bočním menu chybí " + SETIDS.filter((id) => !byId[id]));
      // the fake DOM does not know texts from HTML – labels for the search test are filled in manually
      const LABELS = { "setusers-btn": "Uživatelé a heslo", "devbk-btn": "Zálohy zařízení", "setcbk-btn": "Zálohy controlleru", "net-btn": "Sítě a DHCP" };
      for (const [id, t] of Object.entries(LABELS)) byId[id].textContent = t;
      await byId["setusers-btn"].fire("click");
      if (byId["view-settings"].hidden || byId["view-users"].hidden || !byId["net-wrap"].hidden || byId["nav-settings"].className !== "navbtn active" || byId["setusers-btn"].className !== "active") errors.push("nastavení: uživatelé jako panel nastavení");
      if (byId["setcbk-btn"].hidden || byId["setsys-btn"].hidden) errors.push("nastavení: položky provozovatele má superadmin vidět");
      // search in the menu: only matching items and the headings of their groups remain
      byId["set-search"].value = "záloh"; await byId["set-search"].fire("input");
      const vis = SETIDS.filter((id) => !byId[id].hidden).join("|");
      if (vis !== "set-h-site|devbk-btn|set-h-ctl|setcbk-btn") errors.push("nastavení: hledání v menu " + vis);
      byId["set-search"].value = ""; await byId["set-search"].fire("input");
      if (byId["setusers-btn"].hidden || byId["net-btn"].hidden) errors.push("nastavení: zrušení hledání");
      // Controller backups: the settings panel – plan, tiered retention, a Dropbox target with pasting the code
      await byId["setcbk-btn"].fire("click");
      for (let i = 0; i < 6; i++) await new Promise((r) => setImmediate(r));
      if (byId["view-backups"].hidden || !byId["view-system"].hidden) errors.push("zálohy: sekce");
      if (byId["bk-keep"].value != 14 || byId["bk-monthly"].value != 12 || !byId["bk-ret-sum"].textContent.includes("nejvýš 26 záloh (14 posledních + 12 měsíčních)")) errors.push("zálohy: retence " + byId["bk-ret-sum"].textContent);
      if (!byId["backup-summary"].textContent.includes("14 posledních + 12 měsíčních")) errors.push("zálohy: souhrn " + byId["backup-summary"].textContent);
      byId["bk-keep"].value = "30"; byId["bk-weekly"].value = "8"; byId["bk-monthly"].value = "24"; await byId["bk-keep"].fire("input");
      if (!byId["bk-ret-sum"].textContent.includes("nejvýš 62 záloh") || !byId["bk-ret-sum"].textContent.includes("2 roky")) errors.push("zálohy: přepočet retence " + byId["bk-ret-sum"].textContent);
      const nb = requests.length;
      await byId["bk-plan"].fire("submit", { preventDefault() {} });
      for (let i = 0; i < 6; i++) await new Promise((r) => setImmediate(r));
      if (!requests.slice(nb).some((r) => r.startsWith("PUT") && r.endsWith("/system/backup-plan"))) errors.push("zálohy: uložení plánu");
      const drow = byId["bt-list"].children[0];
      if (!drow.textContent.includes("Dropbox · 14 posledních + 12 měsíčních") || !drow.textContent.includes("Otevři Dropbox") || !drow.textContent.includes("Dokončit")) errors.push("zálohy: cíl Dropbox " + drow.textContent);
      // external storage: verifying the backup is in the storage; the "Verify backup" button calls the check
      const nrow = byId["bt-list"].children[1];
      if (!nrow.textContent.includes("✓ záloha je v úložišti (12 celkem)") || !nrow.textContent.includes("Ověřit zálohu") || !nrow.textContent.includes("Test spojení")) errors.push("zálohy: ověření v úložišti " + nrow.textContent);
      if (!byId["bt-list"].children[2].textContent.includes("zatím neověřeno")) errors.push("zálohy: neověřené úložiště");
      const nv = requests.length, acts = nrow.children[4].children[0].children;
      await acts.filter((b) => b.textContent === "Ověřit zálohu")[0].fire("click");
      for (let i = 0; i < 6; i++) await new Promise((r) => setImmediate(r));
      if (!requests.slice(nv).some((r) => r.startsWith("POST") && r.endsWith("/verify"))) errors.push("zálohy: ověření neodeslalo dotaz");
      await byId["nav-dash"].fire("click");
      if (byId["hdr-bell"].hidden) errors.push("záhlaví: zvonek");
    }
    await byId["nav-dash"].fire("click");
    if (byId["view-dash"].hidden || !byId["view-activity"].hidden) errors.push("navigace: výchozí pohled");
    // Traffic and Alerts share a page block: each section shows only its own tabs and its own heading
    await byId["nav-traffic"].fire("click");
    if (byId["view-activity"].hidden || byId["act-title"].textContent !== "Provoz" || byId["flow-btn"].hidden || byId["avail-btn"].hidden || !byId["alerts-btn"].hidden || !byId["audit-btn"].hidden || byId["flow-wrap"].hidden || !byId["alerts-wrap"].hidden) errors.push("navigace: Provoz");
    await byId["nav-alerts"].fire("click");
    if (byId["act-title"].textContent !== "Upozornění" || !byId["flow-btn"].hidden || byId["alerts-btn"].hidden || byId["tl-btn"].hidden || !byId["flow-wrap"].hidden || byId["alerts-wrap"].hidden) errors.push("navigace: Upozornění");
    if (byId["view-activity"].hidden || !byId["view-dash"].hidden || byId["nav-alerts"].className !== "navbtn active" || byId["nav-traffic"].className !== "navbtn") errors.push("navigace: přepnutí na upozornění");
    // 3 plans (one with a dangerous step) + 7 alerts to resolve (a muted one does not count)
    if (byId["nav-alerts"].children[1].textContent !== "10") errors.push("navigace: odznak upozornění " + byId["nav-alerts"].children[1].textContent);
    // the default Alerts tab is alerts; the timeline (history): chart, days, rows; search and going to alerts
    const tlTick = async () => { for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); };
    await tlTick();
    if (byId["alerts-wrap"].hidden || !byId["tl-wrap"].hidden) errors.push("upozornění: výchozí záložka");
    await byId["tl-btn"].fire("click"); await tlTick();
    if (byId["tl-wrap"].hidden || !byId["alerts-wrap"].hidden) errors.push("upozornění: přepnutí na časovou osu");
    if (byId["tl-chart"].children.length !== 48) errors.push("časová osa: graf " + byId["tl-chart"].children.length);
    {
      const rows = byId["tl-list"].children.filter((x) => x.className.startsWith("tl-row"));
      const days = byId["tl-list"].children.filter((x) => x.tagName === "H4");
      if (rows.length !== 9 || days.length !== 2) errors.push(`časová osa: ${rows.length} řádků, ${days.length} dnů`);
      if (!rows[4].className.includes("tl-s-critical") || !rows[4].textContent.includes("neozývá")) errors.push("časová osa: alert");
      if (!rows[5].textContent.includes("tiskarna se odpojil")) errors.push("časová osa: klient " + rows[5].textContent);
      byId["tl-q"].value = "ether2"; await byId["tl-q"].fire("input");
      if (byId["tl-list"].children.filter((x) => x.className.startsWith("tl-row")).length !== 3) errors.push("časová osa: hledání");
      byId["tl-q"].value = ""; await byId["tl-q"].fire("input");
    }
    // Overview: gateway and link summary, internet chart, top APs and clients, what is being watched
    {
      await byId["nav-dash"].fire("click"); await tlTick(); await tlTick(); await tlTick();
      const hl = byId["dash-health"].textContent;
      if (byId["dash-health"].children.length !== 6 || !hl.includes("3 připojeníTechnici 2 · Kancelář 1 · 1 podezření") || !hl.includes("O2 · 99,7 % · 6 ms") || !hl.includes("gw-hala · CPU 12 %") || !hl.includes("3 AP · 1 offline") || !hl.includes("ap-hala se neozývá") || !hl.includes("1 slabý signál")) errors.push("přehled: zdraví " + hl);
      if (!byId["dash-health"].children[3].className.includes("warn")) errors.push("přehled: Wi-Fi s offline AP je oranžová");
      const wans = byId["dash-wans"].textContent;
      if (!wans.includes("193.165.120.202") || !wans.includes("118.0 GB") || !wans.includes("neodpovídá") || !wans.includes("↓ 5.2 Mb/s") || !wans.includes("99,65 %")) errors.push("přehled: linky " + wans);
      const svg = byId["dash-chart"].children[0];
      if (!svg || !svg.children.some((x) => x.attrs.class === "rx") || !svg.children.some((x) => x.attrs.class === "avail-down")) errors.push("přehled: graf");
      if (!byId["dash-aps"].textContent.includes("ap-kancelar") || !byId["dash-clients"].textContent.includes("pc-martina") || !byId["dash-switches"].textContent.includes("sw-hala") || !byId["dash-watch"].textContent.includes("sw-hala · ether4")) errors.push("přehled: karty");
      const dv = byId["dash-devs"].textContent;
      if (!dv.includes("řízená4") || !dv.includes("jen sledovaná2") || !dv.includes("cizí (airOS, SNMP)1")) errors.push("přehled: zařízení " + dv);
      if (!byId["dash-wifi"].textContent.includes("97 %") || byId["dash-wifi"].children[0].children[0].children.length !== 5) errors.push("přehled: Wi-Fi zážitek");
      if (byId["dash-svc-card"].hidden || !byId["dash-svc"].textContent.includes("HTTPS") || !byId["dash-svc"].textContent.includes("ostatní")) errors.push("přehled: služby");
      if (byId["dash-range"].children.length !== 4 || byId["dash-layers"].children.length !== 3) errors.push("přehled: ovládání grafu");
      await byId["nav-map"].fire("click"); await tlTick();
      if (byId["view-map"].hidden || !byId["view-dash"].hidden) errors.push("navigace: mapa je samostatná sekce");
      // map: the Topology view shows clients and filters instead of device cards
      await byId["map-mode"].children[0].fire("click");
      const mf = byId["map-filters"];
      if (mf.hidden || !byId["infra-list"].hidden || !mf.textContent.includes("Drátoví (") || !mf.textContent.includes("Stav zařízení") || !mf.textContent.includes("Popisky")) errors.push("mapa: filtry topologie " + mf.textContent.slice(0, 200));
      const all = (n, pred, out = []) => { if (pred(n)) out.push(n); for (const x of n.children || []) if (x instanceof El) all(x, pred, out); return out; };
      const leafs = () => all(byId["infra-svg"], (n) => n.attrs && n.attrs.class === "client").length;
      const before = leafs(), wired = all(mf, (n) => n.tagName === "INPUT")[2];
      wired.checked = false; await wired.fire("change");
      if (!before || leafs() >= before || !byId["map-filters"].textContent.includes("Zrušit filtry")) errors.push(`mapa: filtr drátových klientů ${before} → ${leafs()}`);
      await byId["map-mode"].children[1].fire("click");
      if (!byId["map-filters"].hidden || byId["infra-list"].hidden) errors.push("mapa: návrat na infrastrukturu");
    }
    // timeline next to the map: event marks (clustered), summary
    await tlTick();
    {
      const evs = byId["itl-move"].children.filter((x) => x.className.startsWith("itl-ev"));
      if (!evs.length || !evs.some((x) => x.className.includes("tl-s-critical"))) errors.push("mapa: časová osa " + evs.length);
      if (byId["itl-sum"].textContent !== "7 událostí") errors.push("mapa: souhrn osy " + byId["itl-sum"].textContent);
      // the filter of kinds: five icons with counts, clients off by default (not even loaded), "only problems" beside them
      {
        const chips = byId["itl-kinds"].children, lab = chips.map((c) => `${c.textContent}/${c.attrs["aria-pressed"]}`).join(" ");
        if (lab !== "✓Zařízení2/true ✓Porty2/true Klienti/false ✓Změny2/true ✓Ruční změny1/true Jen problémy/false") errors.push("osa: filtr druhů " + lab);
        if (!chips[0].title.includes("klikem skryješ") || !chips[2].title.includes("skryto – klikem zobrazíš")) errors.push("osa: popisky filtru");
        // a mark: hover shows the preview (icon rows, the commands of a manual change), click pins it and offers where to go
        const marks = () => byId["itl-move"].children.filter((x) => x.className.startsWith("itl-ev"));
        const one = marks().find((x) => (x.attrs["aria-label"] || "").includes("kdvorak změnil zařízení ručně"));
        if (!one) errors.push("osa: značka ruční změny " + marks().map((x) => x.attrs["aria-label"]).join(" | "));
        else {
          await one.fire("pointerenter");
          const pt = byId["itl-pop"].textContent;
          if (byId["itl-pop"].hidden || !pt.includes("čeká na rozhodnutí") || pt.includes("Posunout osu sem")) errors.push("osa: náhled po najetí " + pt);
          await one.fire("pointerleave");
          if (!byId["itl-pop"].hidden) errors.push("osa: náhled po odjetí zmizí");
          await one.fire("click");
          const pt2 = byId["itl-pop"].textContent;
          if (byId["itl-pop"].hidden || !pt2.includes("Posunout osu sem") || !pt2.includes("Co se dělo kolem (±5 min)")) errors.push("osa: připnutý náhled " + pt2);
          await one.fire("pointerleave");
          if (byId["itl-pop"].hidden) errors.push("osa: připnutý náhled zůstává");
        }
        // only problems: warnings and failures stay
        await chips[5].fire("click");
        if (byId["itl-sum"].textContent !== "zobrazeno 3 z 7 událostí" || byId["itl-kinds"].children[5].attrs["aria-pressed"] !== "true") errors.push("osa: jen problémy " + byId["itl-sum"].textContent);
        await byId["itl-kinds"].children[5].fire("click");
        // turning clients on loads them from the server; turning them off again does not ask for them
        const tlReq = () => requests.filter((r) => r.includes("/timeline?hours=24") && !r.includes("back=")).pop() || "";
        await byId["itl-kinds"].children[2].fire("click"); await tlTick();
        if (!tlReq().includes("cats=alert,topo,port,client,wifi,change,audit,manual") || byId["itl-sum"].textContent !== "10 událostí"
            || byId["itl-kinds"].children[2].textContent !== "✓Klienti3") errors.push("osa: zapnutí klientů " + tlReq().split("cats=")[1] + " " + byId["itl-sum"].textContent);
        await byId["itl-kinds"].children[2].fire("click"); await tlTick();
        if (!/cats=alert,topo,port,change,audit,manual$/.test(tlReq()) || byId["itl-sum"].textContent !== "7 událostí") errors.push("osa: vypnutí klientů " + tlReq().split("cats=")[1]);
      }
      // moving the axis into the past: a time instead of "NOW", the map gets the state of that time and a bar with a way back
      // the scale: the wheel zooms (the label says how much time fits), − returns; Shift + wheel moves in time
      {
        const lab0 = byId["itl-scale"].textContent;
        await byId["itl-axis"].fire("wheel", { deltaY: -120 });
        if (ctx.__t.tax.pxh !== 48 || byId["itl-scale"].textContent === lab0) errors.push("osa: přiblížení kolečkem " + ctx.__t.tax.pxh + " " + byId["itl-scale"].textContent);
        await byId["itl-axis"].fire("wheel", { deltaY: 120 });
        if (ctx.__t.tax.pxh !== 24 || byId["itl-scale"].textContent !== lab0 || !byId["itl-now"].textContent.includes("TEĎ")) errors.push("osa: oddálení kolečkem " + ctx.__t.tax.pxh);
      }
      await byId["itl-axis"].fire("wheel", { deltaY: 400, shiftKey: true });
      await ctx.itlLoadState(); await tlTick();      // the timer does not run in the test – loading the state is called directly
      // one scale everywhere: wheel 400 = 200 px = 8 h 20 min into the past
      const atReq = requests.filter((r) => r.includes("/infra-at?at=")).pop() || "";
      const atMs = atReq ? new Date(decodeURIComponent(atReq.split("at=")[1])).getTime() : 0;
      if (byId["itl-now"].textContent.includes("TEĎ") || Math.abs(Date.now() - atMs - 500 * 60000) > 2 * 60000) errors.push("mapa: posun osy " + byId["itl-now"].textContent + " " + atReq);
      if (!byId["infra-warn"].textContent.includes("Stav k") || !byId["infra-warn"].textContent.includes("1 zařízení offline")) errors.push("mapa: stav v minulosti " + byId["infra-warn"].textContent);
      {
        // time travel: the map draws the snapshot of that time (ap-hala was not there yet), after returning the live state again
        const all = (n, pred, out = []) => { if (pred(n)) out.push(n); for (const x of n.children || []) if (x instanceof El) all(x, pred, out); return out; };
        const devs = () => all(byId["infra-svg"], (n) => n.attrs && n.attrs["data-dev"]).map((n) => n.attrs["data-dev"]).sort().join(",");
        if (!byId["infra-warn"].textContent.includes("jsou z té doby") || devs() !== "gw,lost,sw") errors.push("mapa: tehdejší topologie " + devs() + " " + byId["infra-warn"].textContent.slice(0, 160));
        if (!byId["infra-list"].textContent.includes("core-gw") || byId["infra-list"].textContent.includes("ap-hala")) errors.push("mapa: seznam zařízení v minulosti");
        await byId["itl-now"].fire("click"); await tlTick();
        if (devs() !== "ap,gw,lost,sw") errors.push("mapa: návrat živé topologie " + devs());
        const mg = all(byId["infra-svg"], (n) => n.attrs && /^mg (full|watch)$/.test(n.attrs.class || "")).map((n) => n.attrs.class).sort().join(",");
        if (mg !== "mg full,mg watch") errors.push("mapa: puntík řízené/sledované " + mg);
      }
      if (!byId["itl-now"].textContent.includes("TEĎ") || byId["infra-warn"].textContent.includes("Stav k")) errors.push("mapa: návrat na teď");
    }
    // the axis next to the map asks for the kinds that are on (a whole day, thinned on the server); other devices add theirs
    {
      const tlReq = () => requests.filter((r) => r.includes("/timeline?hours=24") && !r.includes("back=")).pop() || "";
      if (!/cats=alert,topo,port,change,audit,manual$/.test(tlReq()) || !tlReq().includes("limit=3000")) errors.push("mapa: osa podle filtru druhů " + tlReq());
      byId["infra-ext"].checked = true; await byId["infra-ext"].fire("change"); await tlTick();
      if (!tlReq().endsWith("manual,ext")) errors.push("mapa: osa s dalšími zařízeními " + tlReq());
      byId["infra-ext"].checked = false; await byId["infra-ext"].fire("change"); await tlTick();
      // layout: hide the timeline with the button on the map, the map over the whole area, Esc returns it
      const wrap = byId["infra-box"], has = (e, c) => String(e.className).split(" ").includes(c);
      await byId["infra-tl-btn"].fire("click");
      if (!byId["infra-tl"].hidden || !has(wrap, "notl") || byId["infra-tl-on"].checked || byId["infra-tl-btn"].attrs["aria-pressed"] !== "false") errors.push("mapa: skrytí osy");
      await byId["infra-tl-btn"].fire("click");
      if (byId["infra-tl"].hidden || has(wrap, "notl")) errors.push("mapa: zobrazení osy");
      await byId["infra-full-btn"].fire("click");
      if (!has(wrap, "full") || byId["infra-full-btn"].textContent !== "✕") errors.push("mapa: celá plocha");
      await byId["infra-list-btn"].fire("click");
      if (!byId["infra-side"].hidden || !has(wrap, "full")) errors.push("mapa: celá plocha bez seznamu");
      await byId["infra-list-btn"].fire("click");
      // Esc closes the topmost layer first (the fake DOM does not read `hidden` from HTML, so other layers look open)
      for (let i = 0; i < 40 && has(wrap, "full"); i++) ctx.__t.closeTopLayer();
      if (has(wrap, "full") || byId["infra-full-btn"].textContent !== "⛶") errors.push("mapa: Esc zavře celou plochu");
    }
    // availability: a row per device, 30 day columns, an ongoing outage
    await byId["avail-btn"].fire("click"); await tlTick();
    {
      const rows = byId["avail-rows"].children;
      if (byId["avail-wrap"].hidden || rows.length !== 2) errors.push("dostupnost: řádky " + rows.length);
      else {
        const strip = rows[1].children[1].children[0];
        if (strip.children.length !== 30 || strip.children[0].className !== "av-none" || strip.children[29].className !== "av-bad")
          errors.push("dostupnost: proužek dnů");
        if (!rows[1].children[2].textContent.includes("99.64") || !rows[1].textContent.includes("trvá")) errors.push("dostupnost: hodnoty " + rows[1].textContent);
        if (!rows[0].children[2].textContent.startsWith("100 ")) errors.push("dostupnost: 100 %");
      }
    }
    await byId["alerts-btn"].fire("click"); await tlTick();
    if (byId["alerts-wrap"].hidden || !byId["plans-wrap"].hidden) errors.push("aktivita: podzáložka alerty");
    await byId["plans-btn"].fire("click");
    if (byId["plans-wrap"].hidden || !byId["alerts-wrap"].hidden) errors.push("aktivita: přepnutí na změny");
    // the log of manual changes across the customer: who, the decision, the backups; filter by the person
    await byId["manual-btn"].fire("click"); await tlTick(); await tlTick();
    {
      const rows = byId["ml-rows"], rt = rows.textContent;
      if (byId["manual-wrap"].hidden || rows.children.length !== 2 || byId["manual-btn"].textContent !== "Ruční změny · 1" || !rt.includes("čeká na rozhodnutí")
          || !rt.includes("vzato na vědomí · spravce@example.cz") || !rt.includes("před #118 · po #121") || !byId["ml-empty"].hidden) errors.push("ruční změny: deník " + rows.children.length);
      if (byId["ml-who"].children.length !== 3 || byId["ml-dev"].children.length !== 2) errors.push("ruční změny: filtry deníku");
      byId["ml-who"].value = "kdvorak"; await byId["ml-who"].fire("change"); await tlTick(); await tlTick();
      if (byId["ml-rows"].children.length !== 1 || !requests.some((r) => r.includes("/manual-changes?days=30&who=kdvorak"))) errors.push("ruční změny: filtr podle osoby");
    }
    await byId["alerts-btn"].fire("click");
    if (byId["nav-site"].hidden) errors.push("navigace: výběr lokality u sekce lokality");
    await byId["setsites-btn"].fire("click");
    if (byId["view-settings"].hidden || byId["view-tenant"].hidden || byId["setsites-btn"].className !== "active") errors.push("navigace: lokality zákazníka jsou panel nastavení");
    await byId["nav-dash"].fire("click");
    if (byId["system-card"].hidden || byId["system-steps"].children.length !== 3) errors.push("stav systému");
    if (byId["users-card"].hidden || byId["users"].children.length !== 2) errors.push("uživatelé: čekány 2 řádky");
    // personal RouterOS accounts: the column in the user list, the owner's card (no password shown), the settings for
    // monitored devices and the account dialog
    {
      const tick = async () => { for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); };
      await tick();
      if (!byId["users"].textContent.includes("technik · write · 5/6") || !byId["users"].textContent.includes("(+2 sledovaných bez účtu)")) errors.push("účty: sloupec v uživatelích");
      const mt = byId["ra-mine"].textContent;
      if (!mt.includes("martin") || !mt.includes("••••••••••••") || !mt.includes("Zobrazit") || !mt.includes("5 z 6") || !mt.includes("čeká: sw-sklad")
          || !mt.includes('/user add name=martin group=full password="TVOJE-HESLO"')) errors.push("účty: moje účty");
      if (byId["ra-set-card"].hidden || byId["ra-sites"].children.length !== 2 || byId["ra-glob"].checked
          || !byId["ra-sites"].textContent.includes("účty se založí") || !byId["ra-sites"].textContent.includes("bez účtů")) errors.push("účty: nastavení sledovaných");
      const n4 = requests.length;
      await byId["ra-set-save"].fire("click"); await tick();
      if (!requests.slice(n4).some((r) => r === "PUT /api/admin/ros-accounts/settings")) errors.push("účty: uložení nastavení");
      const row = byId["users"].children[1], edit = [];
      (function walk(n) { for (const ch of n.children || []) { if (ch.textContent === "Upravit…") edit.push(ch); walk(ch); } })(row);
      if (!edit.length) errors.push("účty: tlačítko Upravit");
      else {
        await edit[0].fire("click"); await tick();
        const bt = byId["ra-body"].textContent;
        if (byId["ra-dlg"].hidden || byId["ra-title"].textContent !== "technik@firma.cz – účet na MikroTicích" || !bt.includes("Všude, kam má přístup")
            || !bt.includes("Vidí ho jen majitel účtu")) errors.push("účty: dialog");
        const n5 = requests.length;
        await byId["ra-save"].fire("click"); await tick();
        if (!requests.slice(n5).some((r) => r === "PUT /api/admin/users/u2/ros-account") || !byId["ra-dlg"].hidden) errors.push("účty: uložení účtu");
      }
    }
    const tiles = byId["overview"].children.length;
    if (tiles < 4 || byId["overview"].textContent.includes("Online")) errors.push("přehled: K řešení bez „Online“, je " + tiles);
    if (!byId["dash-state"].textContent.includes("k řešení: ")) errors.push("přehled: stav lokality " + byId["dash-state"].textContent);
    // click-through from the overview tiles: a list of devices and problems with actions
    {
      const tick = async () => { for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); };
      const find = (n, pred) => (pred(n) ? n : (n.children || []).reduce((a, x) => a || (x instanceof El ? find(x, pred) : null), null));
      const tile = (label) => byId["overview"].children.find((t) => t.textContent.includes(label));
      await tile("Varování").fire("click"); await tick();
      if (byId["ov-drill"].hidden || !byId["ov-drill"].textContent.includes("Potvrdit")) errors.push("přehled: proklik varování " + byId["ov-drill"].textContent.slice(0, 120));
      await tile("Dostupná aktualizace").fire("click"); await tick();
      if (!find(byId["ov-drill"], (n) => n.tagName === "BUTTON" && n.textContent.startsWith("Aktualizovat →"))) errors.push("přehled: proklik aktualizace");
      const n0 = requests.length;
      await tile("Bezpečnostní nálezy").fire("click"); await tick();
      const fixAll = find(byId["ov-drill"], (n) => n.tagName === "BUTTON" && n.textContent === "Opravit vše");
      if (!fixAll || !byId["ov-drill"].textContent.includes("Kopírovat příkaz")) errors.push("přehled: bezpečnostní nálezy " + byId["ov-drill"].textContent.slice(0, 160));
      else {
        const p = fixAll.fire("click"); await tick();
        if (byId["ask"].hidden) errors.push("přehled: dialog opravy");
        else { byId["ask-ok"].onclick(); await p; await tick(); }
        if (!requests.slice(n0).some((r) => r.startsWith("POST") && r.endsWith("/hardening-fix"))) errors.push("přehled: oprava nálezů");
      }
      await tile("Bezpečnostní nálezy").fire("click"); await tick();
      if (!byId["ov-drill"].hidden) errors.push("přehled: druhý klik má proklik zavřít");
    }
    const alertRows = byId["alerts"].children.length;
    // notification targets in the administration: list, state, a target from the file read-only, a form by kind, storing without secrets
    {
      const tick = async () => { for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); };
      const find = (n, pred) => (pred(n) ? n : (n.children || []).reduce((a, x) => a || (x instanceof El ? find(x, pred) : null), null));
      const btn = (root, t) => find(root, (n) => n.tagName === "BUTTON" && n.textContent.includes(t));
      const rows = byId["nt-list"].children;
      if (byId["notify-card"].hidden || rows.length !== 3) errors.push("notifikace: seznam " + rows.length);
      if (!rows[0].textContent.includes("Telegram · -1001234567890") || !rows[0].textContent.includes("v pořádku")) errors.push("notifikace: telegram " + rows[0].textContent);
      if (!rows[1].textContent.includes("chyba: slack: HTTP 404") || !rows[1].textContent.includes("Lab") || !rows[1].textContent.includes("kritické")) errors.push("notifikace: slack " + rows[1].textContent);
      if (!rows[2].textContent.includes("jen ke čtení") || btn(rows[2], "Upravit")) errors.push("notifikace: cíl ze souboru má být jen ke čtení");
      await byId["nt-add"].fire("click");
      if (byId["nt-dlg"].hidden || !byId["nt-secret-l"].textContent.includes("Token bota") || !byId["nt-help"].textContent.includes("BotFather")) errors.push("notifikace: nový cíl – telegram");
      byId["nt-kind"].value = "slack"; await byId["nt-kind"].fire("change");
      if (!byId["nt-secret-l"].textContent.includes("Adresa webhooku")) errors.push("notifikace: přepnutí druhu");
      await byId["nt-cancel"].fire("click");
      await btn(rows[0], "Upravit").fire("click");
      if (byId["nt-name"].value !== "Dohled" || byId["nt-chat"].value !== "-1001234567890" || byId["nt-secret"].value !== "" || byId["nt-keepsecret"].hidden || !byId["nt-kind"].disabled) errors.push("notifikace: úprava");
      const n0 = requests.length;
      await byId["nt-save"].fire("click"); await tick();
      if (!requests.slice(n0).some((r) => r.startsWith("PATCH ") && r.endsWith("/system/notify-targets/11111111-1111-4111-8111-111111111111"))) errors.push("notifikace: uložení");
      const n1 = requests.length;
      await btn(byId["nt-list"].children[0], "Poslat zkoušku").fire("click"); await tick();
      if (!requests.slice(n1).some((r) => r.startsWith("POST ") && r.endsWith("/test"))) errors.push("notifikace: zkouška");
    }
    // incidents: outages merged by topology – cause, consequences, switching to individual alerts, settings
    {
      const tick = async () => { for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); };
      const box = byId["incidents"], find = (n, pred) => (pred(n) ? n : (n.children || []).reduce((a, x) => a || (x instanceof El ? find(x, pred) : null), null));
      const btn = (root, t) => find(root, (n) => n.tagName === "BUTTON" && n.textContent.includes(t));
      const t0 = box.textContent;
      if (!t0.includes("Stul: sw-kravin je nedostupný a s ním 2 zařízení") || !t0.includes("spoj je dole") || !t0.includes("port sfp1")) errors.push("incidenty: karta " + t0.slice(0, 200));
      if (!t0.includes("příčina") || !t0.includes("následek") || !t0.includes("už běží") || !t0.includes("sw-sklad se vrátil")) errors.push("incidenty: strom a časová osa");
      if (!t0.includes("potvrdil admin@example.cz") || t0.includes("Lokalita je nedostupná")) errors.push("incidenty: potvrzení / vyřešené mají být sbalené");
      if (!byId["inc-sum"].textContent.includes("Incidenty: 1 · sloučená upozornění: 2")) errors.push("incidenty: souhrn " + byId["inc-sum"].textContent);
      await btn(box, "Vyřešené incidenty za 7 dní (1)").fire("click");
      if (!box.textContent.includes("Lokalita je nedostupná") || !box.textContent.includes("Trvalo 23 min")) errors.push("incidenty: vyřešené");
      await btn(byId["inc-mode"], "Jednotlivě").fire("click");
      if (byId["incidents"].textContent.includes("sw-kravin je nedostupný")) errors.push("incidenty: režim Jednotlivě má karty skrýt");
      await btn(byId["inc-mode"], "Incidenty").fire("click");
      await byId["inc-conf-btn"].fire("click"); await tick();
      const cf = byId["inc-conf"];
      if (cf.hidden || !cf.textContent.includes("Počkat na souvislosti") || !cf.textContent.includes("Výchozí 90, rozsah 0–600")) errors.push("incidenty: nastavení " + cf.textContent.slice(0, 120));
      const n0 = requests.length;
      await btn(cf, "Uložit").fire("click"); await tick();
      if (!requests.slice(n0).some((r) => r.startsWith("PUT ") && r.endsWith("/incident-conf"))) errors.push("incidenty: uložení nastavení");
      await byId["inc-conf-btn"].fire("click"); await tick();
    }
    // alerts: a group of the same kind, muted ones separately, the counter only of what waits for a human
    {
      const tick = async () => { for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); };
      const tb = byId["alerts"], txt = () => tb.textContent, btn = (t) => { const out = []; const walk = (n) => { if (n.tagName === "BUTTON" && n.textContent.includes(t)) out.push(n); for (const x of n.children || []) if (x instanceof El) walk(x); }; walk(tb); return out[0]; };
      if (!byId["alerts-count"].textContent.includes("7 k řešení") || !byId["alerts-count"].textContent.includes("1 ztlumených")) errors.push("upozornění: počty " + byId["alerts-count"].textContent);
      if (!txt().includes("3× Kmitající port") || txt().includes("ether5") || txt().includes("starší než 7 dní")) errors.push("upozornění: skupina má být sbalená a ztlumené skryté");
      await btn("3× Kmitající port").fire("click");
      if (!byId["alerts"].textContent.includes("ether5") || byId["alerts"].children.length !== 9) errors.push("upozornění: rozbalení skupiny " + byId["alerts"].children.length);
      const n0 = requests.length;
      await btn("Potvrdit vše (3)").fire("click"); await tick();
      if (requests.slice(n0).filter((r) => r.startsWith("POST ") && r.endsWith("/ack")).length !== 3) errors.push("upozornění: potvrdit vše");
      await btn("Ztlumené (1)").fire("click");
      if (!byId["alerts"].textContent.includes("starší než 7 dní") || !byId["alerts"].textContent.includes("ztlumeno do")) errors.push("upozornění: ztlumené");
      const n1 = requests.length;
      await btn("Zrušit ztlumení").fire("click"); await tick();
      if (!requests.slice(n1).some((r) => r === "DELETE /api/admin/tenants/061b0f18-cf0a-4a0a-83f8-f5e9d813870c/alert-mutes/5")) errors.push("upozornění: zrušení ztlumení " + requests.slice(n1));
      await btn("Ztlumit druh").fire("click", { clientX: 10, clientY: 10 });
      const item = byId["ctx"].children.filter((n) => n.tagName === "BUTTON" && n.textContent.includes("na 1 týden"))[0];
      const n2 = requests.length;
      if (!item) errors.push("upozornění: nabídka ztlumení " + byId["ctx"].textContent); else { await item.fire("click"); await tick(); }
      if (!requests.slice(n2).some((r) => r.startsWith("POST ") && r.endsWith("/mute"))) errors.push("upozornění: ztlumení druhu");
    }
    const plansN = byId["plans"].children.length;
    // a plan with a dangerous step: red in the list, approving opens the confirmation; "Deploy" works only after the tick
    {
      const tick = async () => { for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); };
      const pt = byId["plans"].textContent;
      if (!pt.includes("nebezpečná · čeká na potvrzení") || !pt.includes("Za portem je sw-hala – odřízne se i všechno za ním.")) errors.push("nebezpečná změna: seznam plánů");
      const redPlan = byId["plans"].children[0];
      const okBtn = (redPlan.children || []).find((ch) => ch.textContent === "Schválit a aplikovat");
      if (!okBtn) errors.push("nebezpečná změna: tlačítko schválení");
      else {
        const n3 = requests.length;
        await okBtn.onclick(); await tick();
        const dt = byId["dng-body"].textContent;
        if (byId["dng-dlg"].hidden || byId["dng-title"].textContent !== "Změna na sw se nenasadila sama" || !dt.includes("VLAN 40: +tag ether5")
            || !dt.includes("MNG port ether4 na sw se nemění") || !dt.includes("Co je nebezpečná změna?")) errors.push("nebezpečná změna: dialog");
        if (!byId["dng-go"].disabled || byId["dng-go"].textContent !== "Nasadit na sw") errors.push("nebezpečná změna: nasazení bez potvrzení");
        await byId["dng-go"].fire("click"); await tick();
        if (requests.slice(n3).some((r) => r.endsWith("/plans/3/approve"))) errors.push("nebezpečná změna: schváleno bez zaškrtnutí");
        byId["dng-ok"].checked = true; await byId["dng-ok"].fire("change");
        if (byId["dng-go"].disabled) errors.push("nebezpečná změna: zaškrtnutí neodemklo");
        await byId["dng-go"].fire("click"); await tick();
        if (!requests.slice(n3).some((r) => r === "POST /api/admin/tenants/061b0f18-cf0a-4a0a-83f8-f5e9d813870c/plans/3/approve") || !byId["dng-dlg"].hidden) errors.push("nebezpečná změna: potvrzení");
      }
    }
    // site: topology and clients
    await byId["topo-btn"].fire("click");
    if (byId["topo-wrap"].hidden || !byId["infra-wrap"].hidden) errors.push("přehled: podzáložka topologie");
    // wireless links: a list with state, the link card with chart bands, deviation tags and a list of periods
    // Devices → Unmanaged: a new finding with state, approval, watching a segment by ping
    await byId["nav-devices"].fire("click");
    await byId["unm-btn"].fire("click");
    await tlTick();
    {
      const t = byId["unm-main"].textContent;
      if (byId["unm-wrap"].hidden || !t.includes("Nespravované switche") || !t.includes("sw-hala ether7") || !t.includes("3 klientů + spravované zařízení") || !t.includes("Nový") || !t.includes("Výchozí stav") || !t.includes("Schválit") || !t.includes("Hlídat pingem") || !t.includes("Zatím se nehlídá žádný úsek")) errors.push("nespravované: tabulka " + t.slice(-300));
      if (!byId["unm-side"].textContent.includes("Z toho nových1")) errors.push("nespravované: počet nových");
    }
    // Devices → Foreign devices: the list including the peer "via", findings, adding with fingerprint confirmation, the link card in Links
    await byId["ext-btn"].fire("click");
    await tlTick();
    {
      const find = (n, pred) => (pred(n) ? n : (n.children || []).reduce((a, x) => a || (x instanceof El ? find(x, pred) : null), null));
      const all = (n, pred, out = []) => { if (pred(n)) out.push(n); for (const x of n.children || []) if (x instanceof El) all(x, pred, out); return out; };
      const main = byId["ext-main"], t = main.textContent;
      if (byId["ext-wrap"].hidden || !t.includes("jen čtení") || !t.includes("MICH-AP-MLYN") || !t.includes("Kravin-CL přes MICH-AP-MLYN") || !t.includes("−67 dBmo 12 dB horší")
        || !t.includes("−69 dBmv normě") || !t.includes("363 z 520 Mb/s") || !t.includes("sw-mlyn · ether5") || !t.includes("AP · MLtoKR")) errors.push("cizí zařízení: tabulka " + t.slice(0, 700));
      if (!t.includes("Co cizí zařízení hlásí · 4") || !t.includes("signál o 12 dB horší, než má být") || !t.includes("vysílají na překrývajících se kanálech")) errors.push("cizí zařízení: zjištění " + t.slice(-600));
      if (!byId["ext-list-side"].textContent.includes("K řešení3")) errors.push("cizí zařízení: počty " + byId["ext-list-side"].textContent);
      if (all(main, (n) => n.tagName === "BUTTON" && n.textContent === "Přístup").length !== 3) errors.push("cizí zařízení: Přístup jen u přidaných");
      // a device read via SNMP: row, detail with values from the template and ports
      if (!t.includes("sw-dilna") || !t.includes("SNMP v2c") || !t.includes("MikroTik CSS326 (SwOS)") || !t.includes("1 z 2 portů aktivních") || !t.includes("sw-kravin · ether12")) errors.push("cizí zařízení: řádek SNMP " + t.slice(0, 900));
      const srow = all(main, (n) => n.tagName === "TR" && n.className === "clickable").find((r) => r.textContent.includes("sw-dilna"));
      await srow.fire("click");
      {
        const b = byId["ext-side-body"].textContent;
        if (byId["ext-side"].hidden || byId["ext-side-title"].textContent !== "sw-dilna" || !b.includes("CSS326-24G-2S+ SwOS v2.18") || !b.includes("MikroTik · CSS326 (SwOS) · v3")
          || !b.includes("Teplota41,5 °C") || !b.includes("Porty · 1 z 2 aktivních") || !b.includes("Port1 uplink1 Gb/s") || !b.includes("Controller zařízení jen čte")) errors.push("cizí zařízení: detail SNMP " + b);
        // access change: community, version, template → one PUT
        await find(byId["ext-side-body"], (n) => n.tagName === "BUTTON" && n.textContent === "Přístup a šablona").fire("click"); await tlTick();
        const sel = all(byId["ext-side-body"], (n) => n.tagName === "SELECT");
        if (sel.length !== 2 || sel[1].value !== "t-sw" || !byId["ext-side-body"].textContent.includes("MikroTik · CSS326 (SwOS) · v3") || !byId["ext-side-body"].textContent.includes("nešifrovaně")) errors.push("cizí zařízení: přístup SNMP " + byId["ext-side-body"].textContent);
        const before = requests.length;
        await find(byId["ext-side-body"], (n) => n.className === "ext-go").children[0].fire("click"); await tlTick();
        if (!requests.slice(before).some((r) => r.startsWith("PUT ") && r.endsWith("/ext/e9")) || !byId["ext-side"].hidden) errors.push("cizí zařízení: uložení přístupu SNMP " + requests.slice(before));
      }
      // adding: the test shows the fingerprint, no going on without checking it, after login a summary and "both ends"
      await find(byId["ext-list-side"], (n) => n.tagName === "BUTTON" && n.textContent === "Přidat cizí zařízení").fire("click");
      const body = byId["ext-side-body"], inputs = () => all(body, (n) => n.tagName === "INPUT");
      const go = () => find(body, (n) => n.className === "ext-go").children[0];
      if (byId["ext-side"].hidden || go().textContent !== "Vyzkoušet připojení" || body.textContent.includes("Certifikát zařízení")) errors.push("cizí zařízení: formulář " + body.textContent);
      inputs()[0].value = "192.168.93.52"; await inputs()[0].fire("input"); inputs()[1].value = "dohled"; await inputs()[1].fire("input"); inputs()[2].value = "x"; await inputs()[2].fire("input");
      await go().fire("click"); await tlTick();
      if (!body.textContent.includes("SHA-256 AB:AB:AB") || go().textContent !== "Potvrdit otisk a přihlásit" || !go().disabled) errors.push("cizí zařízení: otisk k potvrzení " + body.textContent);
      const pin = inputs().find((i) => i.type === "checkbox"); pin.checked = true; await pin.fire("change");
      if (go().disabled) errors.push("cizí zařízení: po zaškrtnutí otisku jde pokračovat");
      await go().fire("click"); await tlTick();
      if (!body.textContent.includes("✓ Připojeno") || !body.textContent.includes("Protistrana Statek-CL (192.168.93.53) se přidá sama.") || go().textContent !== "Přidat oba konce spoje") errors.push("cizí zařízení: shrnutí " + body.textContent);
      const sent = requests.filter((r) => r.includes("/ext/probe")).length;
      if (sent !== 2) errors.push("cizí zařízení: dvě zkoušky (otisk, přihlášení), bylo " + sent);
      inputs()[2].value = "y"; await inputs()[2].fire("input");
      if (go().textContent !== "Vyzkoušet připojení") errors.push("cizí zařízení: změna údajů vrací na začátek");
      // SNMP: switching the kind, the test suggests a template and shows what the device returns
      const kindBtn = find(body, (n) => n.tagName === "BUTTON" && n.textContent.startsWith("SNMP"));
      api.responses[Object.keys(api.responses).find((k) => k.endsWith("/ext/probe"))] = { template: "t-sw", summary: { name: "sw-dilna", descr: "CSS326-24G-2S+ SwOS v2.18", object_id: "1.3.6.1.4.1.14988.2", uptime: 7200, ports: 26, ports_up: 9,
        values: [{ label: "Teplota", value: 41.5, unit: "°C", state: "ok" }, { label: "Napětí", value: null, unit: "V", state: "missing" }] } };
      await kindBtn.fire("click");
      if (body.textContent.includes("Uživatel") || !body.textContent.includes("Community") || !body.textContent.includes("Vybrat podle zařízení") || go().textContent !== "Vyzkoušet připojení") errors.push("cizí zařízení: formulář SNMP " + body.textContent);
      inputs()[1].value = "public"; await inputs()[1].fire("input");
      await go().fire("click"); await tlTick();
      const tsel = all(body, (n) => n.tagName === "SELECT")[1];
      if (!body.textContent.includes("✓ Zařízení odpovídá") || !body.textContent.includes("9 z 26 portů aktivních") || !body.textContent.includes("Teplota: 41,5 °C") || !body.textContent.includes("Napětí: zařízení nevrací")
        || tsel.value !== "t-sw" || go().textContent !== "Přidat zařízení" || go().disabled) errors.push("cizí zařízení: zkouška SNMP " + body.textContent + " / " + tsel.value);
      await byId["ext-side-x"].fire("click");
      if (!byId["ext-side"].hidden) errors.push("cizí zařízení: × zavře panel");
      // the row opens the link card
      const row = find(main, (n) => n.tagName === "TR" && n.className === "clickable");
      await row.fire("click"); await tlTick(); await tlTick();
      const m = byId["wl-main"].textContent, side = byId["wl-side"].textContent;
      if (byId["view-links"].hidden || !m.includes("Spoj MLtoKR") || !m.includes("airOS · jen čtení") || !m.includes("2 upozornění") || !m.includes("o 12 dB horší, než má být")
        || !m.includes("očekávaný −55 dBm") || !m.includes("363 / 386 z 520 / 624 Mb/s") || !m.includes("sw-mlyn · ether5") || !m.includes("neznámé (MAC na žádném portu)")
        || !m.includes("Co s tím") || !m.includes("Otevřít airOS Kravin-CL ↗") || !m.includes("Controller je neprovádí")) errors.push("cizí spoj: karta " + m);
      if (!side.includes("Kde spoj v síti leží") || !side.includes("MLtoKR · 150 m · −75 dBm · 363 Mb/s") || !side.includes("KRtoCL")) errors.push("cizí spoj: schéma " + side);
      const svg = find(byId["wl-main"], (n) => n.tagName === "SVG");
      if (!svg || all(svg, (n) => n.attrs && n.attrs.class === "down").length !== 1 || all(svg, (n) => n.attrs && String(n.attrs.class).startsWith("ln")).length !== 4) errors.push("cizí spoj: graf");
      const a = find(byId["wl-main"], (n) => n.tagName === "A");
      if (!a || a.href !== "https://192.168.93.50/" || a.rel !== "noopener noreferrer") errors.push("cizí spoj: odkaz do airOS");
      await find(byId["wl-side"], (n) => n.tagName === "BUTTON" && n.textContent.includes("Všechny spoje")).fire("click");
      if (!byId["wl-main"].textContent.includes("Spoje cizích zařízení (Ubiquiti airOS)") || !byId["wl-main"].textContent.includes("−67 dBm / −75 dBm")) errors.push("cizí spoj: seznam ve Spojích " + byId["wl-main"].textContent.slice(-400));
      await byId["nav-devices"].fire("click");
    }
    // System → SNMP templates: a list with the version, editing adds a value and saves, an unused one can be deleted
    {
      const find = (n, pred) => (pred(n) ? n : (n.children || []).reduce((a, x) => a || (x instanceof El ? find(x, pred) : null), null));
      const all = (n, pred, out = []) => { if (pred(n)) out.push(n); for (const x of n.children || []) if (x instanceof El) all(x, pred, out); return out; };
      const lt = byId["snmpt-list"].textContent;
      if (byId["snmpt-card"].hidden || !lt.includes("MikroTikCSS326 (SwOS)v3porty + 1 hodnota1.3.6.1.4.1.14988.21 zařízení") || !lt.includes("ObecnéPorty a systém (IF-MIB)v1porty")) errors.push("šablony SNMP: seznam " + lt);
      await all(byId["snmpt-list"], (n) => n.tagName === "BUTTON" && n.textContent === "Upravit")[1].fire("click");
      const b = byId["ext-side-body"];
      if (byId["ext-side"].hidden || !byId["ext-side-title"].textContent.includes("MikroTik · CSS326 (SwOS)") || !b.textContent.includes("Hodnoty · 1") || !b.textContent.includes("Verze 3. Změna obsahu uloží verzi 4")
        || b.textContent.includes("Smazat šablonu")) errors.push("šablony SNMP: editor " + b.textContent);
      await find(b, (n) => n.tagName === "BUTTON" && n.textContent.includes("Přidat hodnotu")).fire("click");
      if (!b.textContent.includes("Hodnoty · 2") || all(b, (n) => n.className === "ext-item").length !== 2) errors.push("šablony SNMP: přidání hodnoty");
      const before = requests.length;
      await find(b, (n) => n.tagName === "BUTTON" && n.textContent === "Uložit šablonu").fire("click"); await tlTick();
      if (!requests.slice(before).some((r) => r === "PUT /api/admin/snmp-templates/t-sw")) errors.push("šablony SNMP: uložení " + requests.slice(before));
      await byId["snmpt-new"].fire("click");
      if (!byId["ext-side-title"].textContent.includes("Nová šablona SNMP") || !byId["ext-side-body"].textContent.includes("Hodnoty · 0")) errors.push("šablony SNMP: nová");
      await byId["ext-side-x"].fire("click");
    }
    // unified closing: Esc (closeTopLayer) always closes only the topmost layer; × and a click outside the dialog
    {
      const t = ctx.__t, vis = (id) => !byId[id].hidden;
      for (const id of ["maint-x", "rfopt-x", "lacp-x", "fault-x"]) if (!byId[id] || !(byId[id].listeners.click || []).length) errors.push("zavírání: chybí křížek " + id);
      for (let i = 0; i < 20 && t.closeTopLayer(); i++);   // what stayed open from previous steps
      byId["detail"].hidden = false; byId["cl-dlg"].hidden = false; byId["maint-dlg"].hidden = false;
      if (!t.closeTopLayer() || vis("maint-dlg") || !vis("cl-dlg") || !vis("detail")) errors.push("zavírání: Esc má zavřít jen dialog");
      if (!t.closeTopLayer() || vis("cl-dlg") || !vis("detail")) errors.push("zavírání: Esc má zavřít panel klienta a nechat detail");
      if (!t.closeTopLayer() || vis("detail")) errors.push("zavírání: Esc má zavřít detail");
      if (t.closeTopLayer()) errors.push("zavírání: není co zavřít");
      byId["dbv-dlg"].hidden = false;
      await byId["dbv-dlg"].fire("click", { target: byId["dbv-title"] });
      if (!vis("dbv-dlg")) errors.push("zavírání: klik dovnitř okna nesmí zavřít");
      await byId["dbv-dlg"].fire("click", { target: byId["dbv-dlg"] });
      if (vis("dbv-dlg")) errors.push("zavírání: klik mimo okno má zavřít");
      byId["lacp-dlg"].hidden = false;
      await byId["lacp-dlg"].fire("click", { target: byId["lacp-dlg"] });
      if (!vis("lacp-dlg")) errors.push("zavírání: formulář se klikem mimo zavřít nesmí");
      await byId["lacp-x"].fire("click");
      if (vis("lacp-dlg")) errors.push("zavírání: křížek");
    }
    // server error: instead of "HTTP 500" a persistent message with a code (only one) and a dialog with details to copy
    {
      const key = Object.keys(api.responses).find((k) => k.endsWith("/prep")), keep = api.responses[key];
      api.responses[key] = { __status: 500, detail: "Vnitřní chyba controlleru (kód ab12cd34)", error_id: "ab12cd34", kind: "internal" };
      await byId["nav-devices"].fire("click");
      await byId["prep-btn"].fire("click"); await tlTick();
      await byId["prep-btn"].fire("click"); await tlTick();
      const toasts = byId["msg"].children.filter((n) => n.textContent.includes("ab12cd34"));
      if (toasts.length !== 1 || !toasts[0].textContent.includes("vnitřní chybu") || !toasts[0].textContent.includes("2×")) errors.push("chyba serveru: hláška " + byId["msg"].textContent.slice(0, 200));
      else {
        await toasts[0].children[1].children[0].fire("click");
        const t = byId["fault-text"].textContent;
        if (byId["fault"].hidden || !t.includes("journalctl -u mtc-web | grep -A40 ab12cd34") || !t.includes("GET /tenants/") || !t.includes("HTTP 500")) errors.push("chyba serveru: podrobnosti " + t);
        await byId["fault-close"].fire("click");
        if (!byId["fault"].hidden) errors.push("chyba serveru: dialog nejde zavřít");
        await toasts[0].children[1].children[1].fire("click");   // the cross (the fake DOM does not remove the element, it just must not crash)
      }
      api.responses[key] = keep;
    }
    // Devices → Preparation: list of designs, wizard (selecting ports by dragging/Shift, applying VLANs), check and script
    await byId["nav-devices"].fire("click");
    await byId["prep-btn"].fire("click");
    await tlTick();
    {
      const all = (n, pred, out = []) => { if (pred(n)) out.push(n); for (const x of n.children || []) if (x instanceof El) all(x, pred, out); return out; };
      const body = { attrs: {}, tagName: "", children: [byId["prep-side"], byId["prep-body"]], get textContent() { return this.children.map((x) => x.textContent).join(" "); } }, btn = (txt) => all(body, (n) => n.tagName === "BUTTON" && n.textContent.startsWith(txt))[0];
      if (byId["prep-wrap"].hidden || !body.textContent.includes("sw-sklad-2") || !body.textContent.includes("skript stažen") || !btn("Připravit porty a VLAN")) errors.push("příprava: seznam " + body.textContent.slice(0, 200));
      // deployment phases, comparing the deployed design with reality, label
      if (!body.textContent.includes("skript stažen – čeká se") || !body.textContent.includes("ve správě")) errors.push("příprava: fáze nasazení");
      await btn("Porovnat s návrhem").fire("click"); await tlTick();
      const ct = body.textContent;
      if (!ct.includes("3 věcí jinak") || !ct.includes("VLAN bez tagu: v návrhu 5, na zařízení 90") || !ct.includes("má být vypnutý, je zapnutý") || !ct.includes("v návrhu 5, 10, na zařízení 5")) errors.push("příprava: porovnání " + ct.slice(-400));
      await btn("Štítek").fire("click");
      const pa = byId["print-area"].textContent;
      if (!pa.includes("sw-sklad-2") || !pa.includes("1–10") || !pa.includes("Kancelar (5) bez tagu") || !pa.includes("Správa: Sprava (93), DHCP")) errors.push("příprava: štítek " + pa);
      await btn("Upravit").fire("click");
      const port = (p) => all(body, (n) => n.attrs["data-port"] === p)[0];
      if (all(body, (n) => n.attrs["data-port"]).length !== 28) errors.push("příprava: čekáno 28 portů");
      if (!port("ether1").className.includes("hybrid") || !port("ether24").className.includes("trunk") || !port("ether12").className.includes("unset")) errors.push("příprava: stav portů");
      if (!body.textContent.includes("Správa bude dostupná") || !body.textContent.includes("23–24")) errors.push("příprava: dostupnost správy");
      if (!body.textContent.includes("1–10") || !body.textContent.includes("Kancelar (5) bez tagu · Hlas (10) s tagem")) errors.push("příprava: co je nastavené");
      // selection: click on 11, Shift+click on 14 → 4 ports; set VLAN Hlas untagged and apply
      await port("ether11").fire("mousedown", { buttons: 1 });
      await port("ether14").fire("mousedown", { shiftKey: true });
      if (!body.textContent.includes("4 portů · 11–14")) errors.push("příprava: výběr rozsahu");
      const selVlan = all(body, (n) => n.tagName === "SELECT" && n.children.some((o) => o.textContent === "Hlas (10)"))[0];
      selVlan.value = "10"; await selVlan.fire("change");
      await btn("Použít na 4").fire("click");
      if (!port("ether12").className.includes("access") || !body.textContent.includes("Nastaveno 16 z 28")) errors.push("příprava: použití na výběr");
      // LACP: join two ports into a bond; a click on one member then selects both and they are configured together
      await port("ether11").fire("mousedown", { buttons: 1 }); await port("ether12").fire("mousedown", { ctrlKey: true });
      const lacp = all(body, (n) => n.tagName === "LABEL" && n.textContent.includes("Spojit do LACP"))[0];
      if (!lacp) errors.push("příprava: chybí volba LACP");
      else {
        lacp.children[0].checked = true; await lacp.children[0].fire("change");
        await btn("Použít na 2").fire("click");
        if (!port("ether11").className.includes("bond") || !port("ether12").className.includes("bond") || port("ether13").className.includes("bond")) errors.push("příprava: označení členů bondu");
        if (!body.textContent.includes("LACP bond1")) errors.push("příprava: bond v přehledu");
        await port("ether12").fire("mousedown", { buttons: 1 });
        if (!body.textContent.includes("2 portů · 11–12") || !body.textContent.includes("porty se nastavují společně")) errors.push("příprava: klik na člena má vybrat celý bond");
        if (!port("ether11").className.includes("sel")) errors.push("příprava: zvýraznění celého bondu");
        // Shift across a bond takes it whole; Clear bond removes it
        await port("ether13").fire("mousedown", { buttons: 1 }); await port("ether12").fire("mousedown", { shiftKey: true });
        if (!body.textContent.includes("3 portů · 11–13")) errors.push("příprava: rozsah přes bond");
        await port("ether11").fire("mousedown", { buttons: 1 });
        const l2 = all(body, (n) => n.tagName === "LABEL" && n.textContent.includes("Spojit do LACP"))[0];
        if (!l2.children[0].checked) errors.push("příprava: u vybraného bondu má být LACP zaškrtnuté");
      }
      // without a path for the management VLAN the wizard does not let you go on
      await port("ether23").fire("mousedown", {}); await port("ether24").fire("mousedown", { ctrlKey: true });
      await btn("Vyčistit").fire("click");
      if (!body.textContent.includes("Správa nevede ven")) errors.push("příprava: varování bez správy");
      await btn("Pokračovat").fire("click");
      if (!body.textContent.includes("Co je nastavené")) errors.push("příprava: průvodce pustil dál bez správy");
      await port("ether24").fire("mousedown", {});
      await all(body, (n) => n.tagName === "BUTTON" && n.textContent === "Trunk")[0].fire("click");
      await btn("Použít na 1").fire("click");
      await btn("Pokračovat").fire("click");
      if (!body.textContent.includes("VLAN správy") || !body.textContent.includes("DHCP") || !body.textContent.includes("Spanning tree")) errors.push("příprava: krok správa");
      await all(body, (n) => n.tagName === "BUTTON" && n.textContent === "MSTP")[0].fire("click");
      if (!body.textContent.includes("Jméno regionu")) errors.push("příprava: MSTP region");
      if (!body.textContent.includes("IPv6 na switchi") || !body.textContent.includes("ani link-local")) errors.push("příprava: IPv6 výchozí vypnuto");
      await all(body, (n) => n.tagName === "BUTTON" && n.textContent === "Ručně")[0].fire("click");
      if (!body.textContent.includes("IPv6 adresa s prefixem")) errors.push("příprava: IPv6 ručně");
      await all(body, (n) => n.tagName === "BUTTON" && n.textContent === "Vypnuto")[0].fire("click");
      await btn("Pokračovat").fire("click");
      for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r));
      const t = body.textContent;
      if (!requests.some((r) => r.startsWith("PUT ") && r.endsWith("/prep/7"))) errors.push("příprava: návrh se neuložil");
      if (!t.includes("Kopírovat příkaz pro reset") || !t.includes('run-after-reset=($p . "mtc-sw-sklad-2.rsc")') || !t.includes("na controller nevidí") || !t.includes("přes MAC (Neighbors) jen z portu") || !t.includes("/enroll/KEY/prep/7") || !t.includes("mtc-sw-sklad-2.rsc") || !t.includes("zůstanou vypnuté")) errors.push("příprava: kontrola " + t.slice(0, 300));
      const dl = all(body, (n) => n.tagName === "A")[0];
      if (!dl || !dl.href.endsWith("/prep/7/file")) errors.push("příprava: odkaz na soubor");
      await btn("Hotovo").fire("click");
      await tlTick();
      if (!body.textContent.includes("Připravená zařízení")) errors.push("příprava: návrat na seznam");
    }
    await byId["nav-links"].fire("click");
    await tlTick();
    {
      const find = (n, pred) => (pred(n) ? n : (n.children || []).reduce((a, x) => a || (x instanceof El ? find(x, pred) : null), null));
      const all = (n, pred, out = []) => { if (pred(n)) out.push(n); for (const x of n.children || []) if (x instanceof El) all(x, pred, out); return out; };
      const main = byId["wl-main"], row = find(main, (n) => n.tagName === "TR" && n.className === "clickable");
      if (byId["view-links"].hidden || !row) errors.push("spoje: seznam");
      else {
        const txt = row.textContent;
        if (!txt.includes("spoj-hala ↔ spoj-sklad") || !txt.includes("Zhoršený · 48") || !txt.includes("−71 / −69 dBm") || !txt.includes("4,0 %")) errors.push("spoje: řádek " + txt);
        if (!row.title.includes("signál −71 dBm, obvykle −58 dBm")) errors.push("spoje: důvody " + row.title);
        await row.fire("click"); await tlTick(); await tlTick();
        const side = byId["wl-side"].textContent, m = byId["wl-main"];
        if (!side.includes("Všechny spoje (1)") || !side.includes("obvykle −58 / −60") || !side.includes("ping 10× na 10.9.0.21") || !side.includes("Nehlásit upozornění")) errors.push("spoje: panel " + side);
        const chips = all(m, (n) => String(n.className).startsWith("wl-chip "));
        if (chips.length !== 5 || !chips.some((c) => c.textContent.includes("ztrátovost 4,0 %") && c.className.includes("warn"))) errors.push("spoje: štítky " + chips.map((c) => c.textContent));
        const svg = find(m, (n) => n.tagName === "SVG");
        const titles = svg ? all(svg, (n) => n.className === "wl-bt" || (n.attrs && n.attrs.class === "wl-bt")).map((n) => n.textContent) : [];
        if (!svg || !["Provoz", "Signál", "Rychlost spoje", "Ztrátovost a odezva", "CCQ", "Šum na kanálu"].every((t) => titles.includes(t))) errors.push("spoje: pásy grafu " + titles);
        if (svg && all(svg, (n) => String(n.attrs && n.attrs.class).startsWith("wl-ep-bg")).length !== 1) errors.push("spoje: podbarvení odchylky");
        const eps = all(m, (n) => n.className === "wl-ep");
        if (eps.length !== 1 || !eps[0].textContent.includes("propad signálu, pád rychlosti, ztrátovost") || !eps[0].textContent.includes("trvalo 20 min")) errors.push("spoje: úseky " + eps.map((e) => e.textContent));
        if (!requests.some((r) => r.includes("/traffic?hours=24&interface=wlan1"))) errors.push("spoje: dotaz na provoz");
        await tlTick();
        if (!byId["wl-side"].textContent.includes("↓ 84") || !find(byId["wl-side"], (n) => n.tagName === "BUTTON" && n.textContent === "Změřit propustnost")) errors.push("spoje: propustnost " + byId["wl-side"].textContent);
        const back = find(byId["wl-side"], (n) => n.tagName === "BUTTON" && n.textContent.includes("Všechny spoje"));
        await back.fire("click");
        if (!find(byId["wl-main"], (n) => n.tagName === "TABLE")) errors.push("spoje: návrat na seznam");
      }
    }
    // map: a wireless link is a line in the state colour and a click opens the link card
    await byId["nav-dash"].fire("click");
    await tlTick(); await tlTick();
    {
      const all = (n, pred, out = []) => { if (pred(n)) out.push(n); for (const x of n.children || []) if (x instanceof El) all(x, pred, out); return out; };
      const cls = (n) => String((n.attrs && n.attrs.class) || "");
      const wless = all(byId["infra-svg"], (n) => cls(n).includes("wless")), hit = all(byId["infra-svg"], (n) => cls(n) === "link hit");
      if (wless.length !== 1 || !cls(wless[0]).includes("s-degraded") || hit.length !== 1) errors.push(`mapa: bezdrátový spoj ${wless.map(cls)} / ${hit.length}`);
      else {
        if (!hit[0].textContent.includes("spoj-hala ↔ spoj-sklad") || !hit[0].textContent.includes("Zhoršený · 48")) errors.push("mapa: popisek spoje " + hit[0].textContent);
        await hit[0].fire("click", { stopPropagation() {} }); await tlTick(); await tlTick();
        if (byId["view-links"].hidden || !byId["wl-side"].textContent.includes("Všechny spoje (1)")) errors.push("mapa: klik na spoj neotevřel kartu");
      }
    }
    // device backups: customer rules, device selection, versions and comparison with the current configuration
    await byId["nav-settings"].fire("click");
    await byId["devbk-btn"].fire("click");
    await tlTick(); await tlTick();
    {
      const rows = byId["dbk-list"].children;
      if (byId["devbk-wrap"].hidden || rows.length !== 3) errors.push("zálohy zařízení: seznam " + rows.length);
      else {
        if (!byId["dbk-custom"].checked || byId["dbk-keep"].value != 14 || !byId["dbk-changes"].checked) errors.push("zálohy zařízení: pravidla");
        if (!byId["dbk-sum"].textContent.includes("nejvýš 26 verzí (14 posledních + 12 měsíčních)") || !byId["dbk-sum"].textContent.includes("seznam změn")) errors.push("zálohy zařízení: souhrn " + byId["dbk-sum"].textContent);
        if (byId["dbk-count"].textContent !== "2 z 3 se zálohuje" || byId["dbk-all"].checked) errors.push("zálohy zařízení: počet " + byId["dbk-count"].textContent);
        if (!rows[0].textContent.includes("řízené") || !rows[1].textContent.includes("sledované") || !rows[1].textContent.includes("chyba: export soubor") || !rows[2].textContent.includes("nezálohuje se")) errors.push("zálohy zařízení: řádky " + rows[1].textContent);
        const n0 = requests.length, cb = rows[2].children[0].children[0];
        cb.checked = true; await cb.fire("change"); await tlTick();
        if (!requests.slice(n0).some((r) => r.startsWith("POST") && r.endsWith("/device-backups"))) errors.push("zálohy zařízení: zaškrtnutí neodeslalo výběr");
        byId["dbk-follow"].checked = true; byId["dbk-custom"].checked = false; await byId["dbk-follow"].fire("change");
        if (!byId["dbk-keep"].disabled || !byId["dbk-sum"].textContent.includes("jako záloha controlleru (02:30)")) errors.push("zálohy zařízení: režim podle controlleru " + byId["dbk-sum"].textContent);
        const btn = byId["dbk-list"].children[0].children[7].children[0].children[0];
        await btn.fire("click"); await tlTick();
        const vr = byId["dbv-list"].children;
        if (byId["dbv-dlg"].hidden || vr.length !== 3 || !vr[0].textContent.includes("aktuální") || vr[0].textContent.includes("Porovnat")) errors.push("zálohy zařízení: verze " + vr.length);
        else {
          await vr[1].children[3].children[0].children[0].fire("click"); await tlTick();
          if (byId["dbv-diff"].hidden || !byId["dbv-diff"].textContent.includes("+++ vybraná verze") || vr[1].className !== "selected") errors.push("zálohy zařízení: porovnání");
        }
        await byId["dbv-close"].fire("click");
      }
    }
    // Ports section: diagram, filters, a table with the connected device/client, VLAN overview
    await byId["nav-ports"].fire("click");
    await tlTick();
    {
      const find = (n, pred) => (pred(n) ? n : (n.children || []).reduce((a, x) => a || (x instanceof El ? find(x, pred) : null), null));
      const tilesOf = () => { const t = []; find(byId["pm-diagram"], (n) => { if (n.tagName === "BUTTON" && n.className.startsWith("pm-tile")) t.push(n); return false; }); return t; };
      const tiles = tilesOf(), rows = byId["pm-body"].children;
      if (byId["view-ports"].hidden || tiles.length !== 3 || rows.length !== 3) errors.push(`porty: schéma ${tiles.length}, řádků ${rows.length}`);
      {
        // label at a port: an icon, the full name and IP on hover, a click opens the device / client card
        const who = []; find(byId["pm-diagram"], (n) => { if (n.tagName === "BUTTON" && n.className.includes("pm-who")) who.push(n); return false; });
        if (who.length !== 2 || !who[0].title.includes("AP-1 · ether1") || !who[1].title.includes("tiskarna · 10.0.10.21 · AA:BB:CC:00:00:01") || who[1].children.length !== 2) errors.push("porty: popisky s ikonkou " + who.map((w) => w.title));
        else {
          byId["cl-dlg"].hidden = true; await who[1].fire("click");
          if (byId["cl-dlg"].hidden || !byId["cl-title"].textContent.includes("tiskarna")) errors.push("porty: proklik na klienta");
          // the client card from a port knows the connection place; charts and timelines are no longer in the card (Connection analysis, Traffic)
          if (!byId["cl-addr"].textContent.includes("sw · ether3")) errors.push("porty: klient bez místa připojení " + byId["cl-addr"].textContent);
          if (byId["clt-tr"] || byId["clp-jr"] || !byId["cl-insight"] || byId["cl-flow"].disabled) errors.push("klient: karta jen s informacemi a odkazy");
          byId["cl-dlg"].hidden = true;
        }
      }
      // time travel: ports as they were – ether3 then without a link and without a client, another client on ether1; errors are not shown in the past
      {
        await ctx.__t.pmAtSet(Date.now() - 3600e3); await tlTick();
        const t2 = tilesOf(), r2 = byId["pm-body"].children, bn = byId["pm-banners"].textContent;
        if (!bn.includes("Stav portů k") || !bn.includes("Zpět na teď") || bn.includes("1310 chyb")) errors.push("porty v čase: pruh " + bn);
        if (!t2[2].className.includes("down") && !r2[2].className.includes("off")) errors.push("porty v čase: ether3 má být bez linky " + t2[2].className);
        if (r2[2].children[8].textContent !== "–" || r2[0].children[8].textContent !== "AA:BB:CC:00:00:09" || !r2[0].children[4].textContent.includes("stary-pc")) errors.push("porty v čase: klienti " + r2[0].children[4].textContent);
        if (!requests.some((r) => /\/ports\/at\?t=20\d\d-/.test(r))) errors.push("porty v čase: dotaz");
        ctx.__t.pmAtClear();
        const r3 = byId["pm-body"].children;
        if (byId["pm-banners"].textContent.includes("Stav portů k") || r3[2].children[8].textContent !== "AA:BB:CC:00:00:01") errors.push("porty v čase: návrat na teď");
      }
      // one time for the site sections: the time chosen on the map axis is taken over by the ports axis when the section is shown
      {
        const t = Math.round((Date.now() - 2 * 3600e3) / 60000) * 60000;
        ctx.__t.itl.ax.go(t); await tlTick();
        if (ctx.__t.tax.t !== t || !byId["pm-tl-now"].textContent.includes("TEĎ")) errors.push("společný čas: mapa nastaví čas, porty ještě ne " + ctx.__t.tax.t);
        ctx.__t.pm.ax.sync(); await tlTick();
        if (byId["pm-tl-now"].textContent.includes("TEĎ") || ctx.__t.pm.ax.at() !== t || !byId["pm-banners"].textContent.includes("Stav portů k")) errors.push("společný čas: porty převezmou čas " + byId["pm-tl-now"].textContent);
        // the filter is shared too
        if (byId["pm-tl-kinds"].children.length !== 6 || byId["pm-tl-kinds"].children[2].attrs["aria-pressed"] !== "false") errors.push("společný filtr: porty");
        ctx.__t.pm.ax.live(); await tlTick();
        if (ctx.__t.tax.t !== null || !byId["pm-tl-now"].textContent.includes("TEĎ") || byId["pm-banners"].textContent.includes("Stav portů k")) errors.push("společný čas: návrat na teď v portech");
        ctx.__t.itl.ax.sync(); await tlTick();
        if (!byId["itl-now"].textContent.includes("TEĎ")) errors.push("společný čas: mapa se vrátí na teď");
      }
      // alerts above the diagram (a port with errors); the timeline is for the whole site too
      if (!byId["pm-banners"].textContent.includes("ether3: 1310 chyb za 24 h") || byId["pm-tl"].hidden) errors.push("porty: upozornění / osa " + byId["pm-banners"].textContent);
      else {
        if (!tiles[1].className.includes("s-1g") || !tiles[2].className.includes("s-100")) errors.push("porty: barva podle rychlosti " + tiles.map((t) => t.className));
        if (!rows[1].children[4].textContent.includes("AP-1") || !rows[1].children[4].textContent.includes("ether1")) errors.push("porty: protější port " + rows[1].children[4].textContent);
        if (rows[2].children[4].textContent !== "tiskarna" || rows[2].children[8].textContent !== "AA:BB:CC:00:00:01") errors.push("porty: klient na portu");
        if (rows[1].children[11].textContent !== "Sprava (20)") errors.push("porty: nativní VLAN " + rows[1].children[11].textContent);
        // port health: a mark on the tile, an error column, a filter, a detail with reasons and the hourly course
        if (!tiles[2].className.includes("h-warning") || tiles[1].className.includes("h-")) errors.push("porty: značka chyb " + tiles.map((t) => t.className));
        if (!rows[2].children[7].textContent.includes("1310 · FCS") || rows[1].children[7].textContent !== "–") errors.push("porty: sloupec chyb " + rows[2].children[7].textContent);
        if (!tiles[2].title.includes("240 chyb za poslední hodinu") || !tiles[2].title.includes("kabel, konektor nebo rušení")) errors.push("porty: důvod " + tiles[2].title);
        const groups = byId["pm-facets"].children.map((x) => x.children[0].textContent);
        if (!groups.includes("Zdraví portu") || !groups.includes("Rychlost linky") || !groups.includes("PoE") || !groups.includes("Nativní VLAN")) errors.push("porty: filtry " + groups);
        await tiles[2].fire("click");
        await tlTick();
        // port selection: the table stays whole, the port panel opens on the right – Settings (the port editor without jumping to the device detail)
        if (byId["pm-body"].children.length !== 3 || !byId["pm-body"].children[2].className.includes("selected")) errors.push("porty: výběr portu má jen zvýraznit řádek");
        if (byId["pm-side"].hidden || !byId["pm-side-title"].textContent.includes("sw · ether3") || byId["pm-side-set"].hidden || !byId["detail"].hidden) errors.push("porty: panel portu");
        if (!requests.some((r) => r.endsWith("/devices/06813aef-ac70-438a-a7d6-7859862f16ed/ports/ether3"))) errors.push("porty: editor portu v panelu se nenačetl");
        if (!byId["pm-side-set"].textContent.includes("Port ether3")) errors.push("porty: obsah editoru " + byId["pm-side-set"].textContent.slice(0, 120));
        await byId["pm-side-t-stat"].fire("click"); await tlTick();
        if (byId["pm-side-stat"].hidden || !byId["pm-side-kv"].textContent.includes("Nativní VLAN") || !byId["pm-side-kv"].textContent.includes("100Mbps")) errors.push("porty: statistiky portu " + byId["pm-side-kv"].textContent);
        if (!requests.some((r) => r.includes("/port-history?days=7&actions=1&port=ether3"))) errors.push("porty: deník portu");
        // journal: a change made by a human is visible including who made it; a MAC table with VLAN and connection time
        const lg = byId["pm-side-log"].textContent, mt = byId["pm-port"].textContent;
        if (!lg.includes("native VLAN 1 → 10 – provedeno") || !lg.includes("admin@example.cz") || !lg.includes("linka dole")) errors.push("porty: deník s akcemi " + lg);
        if (!mt.includes("tiskarna") || !mt.includes("Připojeno") || !/\d+ d \d+ h/.test(mt)) errors.push("porty: tabulka MAC " + mt.slice(0, 300));
        const det = byId["pm-port"];
        if (det.hidden || !det.textContent.includes("Varování") || !det.textContent.includes("1250 FCS")) errors.push("porty: detail chyb " + det.textContent);
        const bars = find(det, (n) => n.className === "pm-bars");
        if (!bars || bars.children.length !== 48 || bars.children.filter((b) => b.className === "h-warning").length !== 2) errors.push("porty: průběh chyb");
        if (!requests.some((r) => r.includes("/port-errors?hours=48&interface=ether3"))) errors.push("porty: dotaz na chyby portu");
        await tilesOf()[2].fire("click");
        byId["pm-o-vlan"].checked = true; await byId["pm-o-vlan"].fire("change");
        if (byId["pm-vlan"].hidden || !byId["pm-vlan"].textContent.includes("LAN (10)")) errors.push("porty: přehled VLAN");
        byId["pm-o-vlan"].checked = false; await byId["pm-o-vlan"].fire("change");
      }
    }
    await byId["nav-clients"].fire("click"); await byId["cll-btn"].fire("click");
    if (byId["view-clients"].hidden) errors.push("klienti: sekce");
    await byId["nav-settings"].fire("click");
    await byId["wifi-btn"].fire("click");
    if (byId["wifiset-wrap"].hidden || !byId["net-wrap"].hidden) errors.push("nastavení: podzáložka Wi-Fi");
    // Wi-Fi: site roaming and the client timeline
    {
      const tick = async () => { for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r)); };
      const find = (n, pred) => (pred(n) ? n : (n.children || []).reduce((a, x) => a || (x instanceof El ? find(x, pred) : null), null));
      await tick();
      if (!byId["capsman-card"].textContent.includes("CAPsMAN lokality: sw")) errors.push("wifi: karta CAPsMAN " + byId["capsman-card"].textContent.slice(0, 80));
      {
        const n0 = requests.length;
        const pc = ctx.__t.setCapsmanHost(api.sw); await tick();
        if (byId["ask"].hidden) errors.push("wifi: dialog CAPsMAN");
        else { byId["ask-ok"].onclick(); await pc; await tick(); }
        if (!requests.slice(n0).some((r) => r.startsWith("PUT") && r.endsWith("/intent"))) errors.push("wifi: nastavení CAPsMAN");
      }
      const rows = byId["roam-clients"].children;
      if (rows.length !== 2 || !rows[0].textContent.includes("ntb-novak") || !rows[0].textContent.includes("přeskakuje"))
        errors.push("roaming: klienti " + byId["roam-clients"].textContent.slice(0, 160));
      if (byId["roam-matrix"].children[0].children.length !== 2 || !byId["roam-matrix"].textContent.includes("AP-chodba wifi1"))
        errors.push("roaming: matice " + byId["roam-matrix"].textContent.slice(0, 120));
      if (!find(byId["roam-banner"], (n) => n.tagName === "BUTTON" && n.textContent.includes("Zapnout Wi-Fi události"))) errors.push("roaming: zapnutí událostí");
      // a click on a client in roaming opens Connection analysis with this client (not the side panel)
      await rows[0].fire("click"); await tlTick(); await tlTick();
      if (byId["clv-wrap"].hidden || !byId["cl-dlg"].hidden) errors.push("roaming: klik vede do Rozboru připojení");
    }
    await byId["nav-dash"].fire("click");
    await byId["stp-btn"].fire("click");
    if (byId["stp-wrap"].hidden) errors.push("přehled: podzáložka STP");
    // networks and DHCP snooping
    await byId["nav-settings"].fire("click");
    await byId["setov-btn"].fire("click"); await tlTick(); await tlTick();
    {
      // settings: left menu, an Overview with the Wi-Fi, Networks and Internet blocks; Internet has the gateway links and ports
      const ov = byId["setov-body"].textContent;
      if (byId["setov-wrap"].hidden || byId["setov-btn"].className !== "active" || byId["setov-body"].children.length !== 3) errors.push("nastavení: přehled " + byId["setov-body"].children.length);
      if (!ov.includes("Firma") || !ov.includes("1 / 100") || !ov.includes("192.168.10.0/24") || !ov.includes("ether1 · O2") || !ov.includes("99,65 %")) errors.push("nastavení: obsah přehledu " + ov.slice(0, 300));
      await byId["inet-btn"].fire("click"); await tlTick(); await tlTick(); await tlTick();
      const it = byId["inet-body"].textContent;
      if (byId["inet-wrap"].hidden || !byId["setov-wrap"].hidden || !it.includes("193.165.120.1") || !it.includes("118.0 GB") || !it.includes("záloha / neaktivní") || !it.includes("Porty brány gw-hala")) errors.push("nastavení: internet " + it.slice(0, 300));
      // how the gateway selects a link: order, finding, who goes where, probes (read-only from the inventory)
      for (const want of ["Jak brána vybírá linku", "Záloha podle pořadí: ether1 → lte1. Teď jde provoz přes ether1.", "Přesměrování portů přijímá spojení i na lince lte1",
        "sonda Netwatch na 9.9.9.9", "jen stav linky", "maškaráda", "src-address=192.168.30.0/24", "pres-lte", "hlavní tabulka", "ostatní provoz", "ether1 ● → lte1", "jako ostatní provoz", "funguje",
        "o2-internet (9.9.9.9)", "přepne trasy", "jen zapíše nebo oznámí", "poslední čtení"])
        if (!it.includes(want)) errors.push("nastavení: internet – chybí " + want);      // VPN: servers, clients, outdated configuration, removing all of a person's devices
      await byId["vpn-btn"].fire("click"); await tlTick(); await tlTick(); await tlTick();
      const vt = byId["vpn-body"].textContent;
      for (const want of ["Servery WireGuard", "wg-tech", "VPN-TECH", "51821/udp", "běží", "wg-tech-petr-dvorak-notebook", "připojen · 1m5s",
        "zastaralá konfigurace", "čeká na bránu", "+ Přidat klienta", "podezření", "klíč vypnula brána", "20 Mb/s", "07:00–18:00",
        "Odeslané odkazy", "Eva Malá · mobil", "Historie připojení", "AS24940 Hetzner", "Poslat novou konfiguraci všem zastaralým (1)"])
        if (!vt.includes(want)) errors.push("nastavení: VPN – chybí " + want);
      // VPN → Between sites: link, paths of both sides, state and monitoring
      const fnd = (n, pred) => (pred(n) ? n : (n.children || []).reduce((a, x) => a || (x instanceof El ? fnd(x, pred) : null), null));
      const tab = fnd(byId["vpn-body"], (n) => n.tagName === "BUTTON" && n.textContent === "Mezi lokalitami");
      if (!tab) errors.push("nastavení: VPN – záložka Mezi lokalitami");
      else {
        await tab.fire("click");
        const st = byId["vpn-body"].textContent;
        for (const want of ["WireGuard mezi lokalitami", "Centrála ↔ Brno", "Hala ↔ Pobočka Brno", "po záložní cestě", "S2S-BRNO", "hlavní · s2s-brno-a",
          "hc7084a1b2c3.sn.mynetname.net", "gw-brno.firma.cz", "jen volá ven", "vypnutá hlídáním", "čeká na klíč", "10.255.20.0/30",
          "ping každých 1 s", "s2s-local-brno", "+ Nový spoj"])
          if (!st.includes(want)) errors.push("nastavení: VPN mezi lokalitami – chybí " + want);
        await fnd(byId["vpn-body"], (n) => n.tagName === "BUTTON" && n.textContent === "+ Nový spoj").fire("click");
        const ft = byId["vpn-body"].textContent;
        for (const want of ["Nový spoj WireGuard mezi lokalitami", "S lokalitou", "Hlavní cesta", "+ Záložní cesta (druhá linka)", "Uložit a nasadit na obě brány", "výchozí trasa"])
          if (!ft.includes(want)) errors.push("nastavení: VPN nový spoj – chybí " + want);
        // VPN → IPsec: tunnels with state, the reason of a failure, weak choices, the form with presets and pairs
        await fnd(byId["vpn-body"], (n) => n.tagName === "BUTTON" && n.textContent === "IPsec").fire("click");
        const ip = byId["vpn-body"].textContent;
        for (const want of ["Tunely IPsec", "brána gw-praha", "Partner – účetní", "vpn.ucetni.cz · Fortigate", "certifikáty", "částečně · 2/3", "běží · 6d2h",
          "IKEv1 main", "neběží", "algoritmy se neshodují", "slabé: 3des", "hc7084a1b2c3.sn.mynetname.net", "Stáhnout naši CA (.crt)", "+ Nový tunel"])
          if (!ip.includes(want)) errors.push("nastavení: IPsec – chybí " + want);
        await fnd(byId["vpn-body"], (n) => n.tagName === "BUTTON" && n.textContent === "+ Nový tunel").fire("click");
        let ff = byId["vpn-body"].textContent;
        for (const want of ["Nový tunel IPsec", "Protistrana a ověření", "vygeneruje controller", "Fáze 1 (IKE · profil)", "Fáze 2 (ESP · návrh)",
          "GCM a ChaCha20 ověřují samy", "Páry sítí a směrování", "10.20.95.0/24", "NAT a firewall", "Uložit a nasadit na bránu", "Životnost fáze 1 1 d, fáze 2 8 h"])
          if (!ff.includes(want)) errors.push("nastavení: IPsec nový tunel – chybí " + want);
        // a preset fills both phases; a weak choice asks for consent; a second pair
        await fnd(byId["vpn-body"], (n) => n.tagName === "BUTTON" && n.textContent === "Cisco ASA").fire("click");
        ff = byId["vpn-body"].textContent;
        if (!ff.includes("Ověření (u CBC / CTR)") || !ff.includes("Životnost fáze 1 1 d, fáze 2 8 h")) errors.push("nastavení: IPsec předvolba Cisco ASA");
        await fnd(byId["vpn-body"], (n) => n.tagName === "BUTTON" && n.textContent === "3des ⚠").fire("click");
        if (!byId["vpn-body"].textContent.includes("Slabé volby: 3des")) errors.push("nastavení: IPsec slabá volba bez varování");
        await fnd(byId["vpn-body"], (n) => n.tagName === "BUTTON" && n.textContent === "+ Přidat pár sítí").fire("click");
        await fnd(byId["vpn-body"], (n) => n.tagName === "BUTTON" && n.textContent === "certifikáty").fire("click");
        if (!byId["vpn-body"].textContent.includes("CA protistrany (zatím žádná)")) errors.push("nastavení: IPsec certifikáty");
        await fnd(byId["vpn-body"], (n) => n.tagName === "BUTTON" && n.textContent === "Zrušit").fire("click");
        await fnd(byId["vpn-body"], (n) => n.tagName === "BUTTON" && n.textContent === "Klienti (WireGuard)").fire("click");
        if (!byId["vpn-body"].textContent.includes("Servery WireGuard")) errors.push("nastavení: VPN – zpět na klienty");
      }
    }
    {
      // settings → firewall: zones, matrix and gateway rules; a click on a cell filters the rules
      await byId["nav-firewall"].fire("click"); await tlTick(); await tlTick(); await tlTick();
      if (byId["view-firewall"].hidden || !byId["view-settings"].hidden || byId["setfw-btn"]) errors.push("firewall: má být vlastní sekce mimo nastavení");
      const fb = byId["setfw-body"], all = (n, pred, out = []) => { if (pred(n)) out.push(n); for (const x of n.children || []) if (x instanceof El) all(x, pred, out); return out; };
      const cells = all(fb, (n) => n.tagName === "BUTTON" && n.className.startsWith("fwz-c"));
      if (byId["setfw-wrap"].hidden || !fb.textContent.includes("Matice zón") || !fb.textContent.includes("Všechna pravidla (") || cells.length < 4) errors.push("nastavení: firewall " + cells.length + " " + fb.textContent.slice(0, 200));
      else {
        // general rules are not counted into cells, disabled rules are marked and can be filtered out
        const txt = () => byId["setfw-body"].textContent;
        if (!txt().includes("Obecná pravidla (4)") || !txt().includes("bez adresy") || !txt().includes("vypnuté") || !txt().includes("Vypnutá (2)")) errors.push("nastavení: firewall – obecná / vypnutá " + txt().slice(0, 300));
        const offRows = () => all(byId["setfw-body"], (n) => n.tagName === "TR" && n.className === "fw-off").length;
        const segOn = all(byId["setfw-body"], (n) => n.tagName === "BUTTON" && n.textContent.startsWith("Zapnutá"))[0];
        if (offRows() !== 2 || !segOn) errors.push("nastavení: firewall – řádky vypnutých " + offRows());
        else { await segOn.fire("click"); if (offRows() !== 0) errors.push("nastavení: firewall – filtr zapnutých"); await all(byId["setfw-body"], (n) => n.tagName === "BUTTON" && n.textContent === "Vše")[0].fire("click"); }
        await all(byId["setfw-body"], (n) => n.tagName === "BUTTON" && n.className.startsWith("fwz-c") && !n.className.includes("zc-e"))[1].fire("click");
        if (!byId["setfw-body"].textContent.includes("Zobrazit všechna pravidla") || byId["setfw-body"].textContent.includes("Všechna pravidla (")) errors.push("nastavení: firewall – pravidla buňky");
      }
    }
    {
      // Firewall → Who may go where (managed gateway): cell → dialog, exception, command preview, saving
      const tick = async () => { for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r)); };
      const all = (n, pred, out = []) => { if (pred(n)) out.push(n); for (const x of n.children || []) if (x instanceof El) all(x, pred, out); return out; };
      await byId["nav-firewall"].fire("click"); await tick();
      const fb = byId["setfw-body"], ed = all(fb, (n) => n.tagName === "BUTTON" && n.className.includes("zc-e"));
      if (!fb.textContent.includes("Kdo smí kam") || ed.length !== 9 || !fb.textContent.includes("uvnitř zóny")) errors.push("firewall úpravy: matice " + ed.length);
      const gl = ed.find((b) => b.className.includes("zc-custom"));
      if (!gl || gl.textContent !== "Zakázat (1)") errors.push("firewall úpravy: upravená buňka " + (gl && gl.textContent));
      else {
        await gl.fire("click"); await tick();
        if (byId["zc-dlg"].hidden || byId["zc-title"].textContent !== "GUEST → LAN" || byId["zc-reset"].hidden) errors.push("firewall úpravy: dialog");
        if (!byId["zc-exc"].textContent.includes("tisk (9100, 631, 515)") || !byId["zc-exc"].textContent.includes("tiskárna HP")) errors.push("firewall úpravy: výjimky " + byId["zc-exc"].textContent);
        byId["zc-src"].value = "10.20.0.0/24"; byId["zc-svc"].value = "icmp"; byId["zc-note"].value = "ping";
        await byId["zc-add"].fire("click");
        if (!byId["zc-exc"].textContent.includes("ping (ICMP)") || !byId["zc-exc"].textContent.includes("10.20.0.0/24")) errors.push("firewall úpravy: přidání výjimky");
        const n0 = requests.length;
        await byId["zc-preview"].fire("click"); await tick();
        if (!requests.slice(n0).some((r) => r.startsWith("PUT ") && r.endsWith("/zone-policy")) || byId["zc-prev"].hidden
          || !byId["zc-prev"].textContent.includes("GUEST → LAN zakázat, výjimek: 2") || !byId["zc-prev"].textContent.includes("mtc-GUEST-LAN")) errors.push("firewall úpravy: náhled " + byId["zc-prev"].textContent);
        // switching to "deny all" hides the exceptions and does not send them
        const r0 = all(byId["zc-opts"], (n) => n.tagName === "INPUT" && n.value === "drop")[0];
        await r0.fire("change");
        if (!byId["zc-exc-box"].hidden) errors.push("firewall úpravy: režim bez výjimek");
        await byId["zc-save"].fire("click"); await tick();
        if (!byId["zc-dlg"].hidden || requests.slice(n0).filter((r) => r.startsWith("PUT ") && r.endsWith("/zone-policy")).length !== 2) errors.push("firewall úpravy: uložení");
      }
    }
    {
      // Firewall → Overview and check: summary, findings with a link to the rule, what is visible from the internet, a pass test
      const tick = async () => { for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r)); };
      const all = (n, pred, out = []) => { if (pred(n)) out.push(n); for (const x of n.children || []) if (x instanceof El) all(x, pred, out); return out; };
      await byId["fwc-btn"].fire("click"); await tick();
      if (byId["fwc-wrap"].hidden || !byId["setfw-wrap"].hidden) errors.push("firewall: záložka kontroly");
      const sum = byId["fwc-sum"].textContent, find = byId["fwc-find"].textContent;
      if (!sum.includes("Zapnutých pravidel13") || !sum.includes("2 přesměrování") || !sum.includes("17 dní")) errors.push("firewall kontrola: souhrn " + sum);
      if (!find.includes("Vzdálená plocha (RDP): otevřeno celému internetu") || !find.includes("Pravidla, která se nikdy nepoužijí: 1") || !find.includes("pravidlo 12")) errors.push("firewall kontrola: nálezy " + find.slice(0, 300));
      if (!byId["fwc-exp"].textContent.includes("192.168.88.31") || !byId["fwc-exp"].textContent.includes("kdokoli")) errors.push("firewall kontrola: z internetu");
      byId["fwt-src"].value = "1.2.3.4"; byId["fwt-dst"].value = "192.168.88.10"; byId["fwt-port"].value = "443";
      const n0 = requests.length;
      await byId["fwt-form"].fire("submit", { preventDefault() {} }); await tick();
      const out = byId["fwt-out"].textContent;
      if (!requests.slice(n0).some((r) => r.startsWith("POST ") && r.endsWith("/fwcheck"))) errors.push("firewall zkouška: požadavek");
      if (!out.includes("Neprošlo by.") || !out.includes("Rozhodne pravidlo 10") || !out.includes("zóny WAN → LAN") || !out.includes("IPsec")) errors.push("firewall zkouška: výsledek " + out);
      // the link from a finding switches to the rule list and highlights the rule
      await all(byId["fwc-find"], (n) => n.tagName === "BUTTON" && n.textContent === "pravidlo 12")[0].fire("click"); await tick();
      if (byId["setfw-wrap"].hidden || all(byId["setfw-body"], (n) => n.tagName === "TR" && n.className.includes("fw-mark")).length !== 1) errors.push("firewall kontrola: zvýraznění pravidla");
    }
    {
      // overview → busiest client: opens Connection analysis (port chart, flows, path)
      const all = (n, pred, out = []) => { if (pred(n)) out.push(n); for (const x of n.children || []) if (x instanceof El) all(x, pred, out); return out; };
      ctx.showView("dash"); await tlTick(); await tlTick();
      const b = all(byId["dash-clients"], (n) => n.tagName === "BUTTON")[0];
      if (!b) errors.push("přehled: klient není klikací");
      else {
        const n0 = requests.length;
        await b.fire("click"); await tlTick(); await tlTick(); await tlTick();
        if (byId["clv-wrap"].hidden || !requests.slice(n0).some((r) => r.includes("/client-insight?mac="))) errors.push("přehled: klient → Rozbor připojení " + requests.slice(n0));
        // the NAS is on a cable – the default Wi-Fi filter was cleared because of it; further Analysis tests expect the default state
        const cvs = ctx.__t.cv; if (!cvs.f.conn.size && cvs.sel === "11:11:11:11:11:11") { cvs.f.state.add("online"); cvs.f.conn.add("wifi"); cvs.sel = null; cvs.data = null; }
        else errors.push("přehled: Rozbor nezrušil filtr kvůli klientovi na kabelu " + cvs.sel);
      }
    }
    {
      // Add device: a rejected report (already under management) shows in the dialog instead of "Waiting…"
      await ctx.__t.addRejected();
      const w = byId["add-wait"];
      if (!w.className.includes("rej") || !w.textContent.includes("AP02-MICH (HE20A1B2C3D)") || !w.textContent.includes("už je ve správě") || !w.textContent.includes("Otevřít zařízení")) errors.push("přidat: odmítnuté ohlášení " + w.textContent);
    }
    {
      // Clients → Addresses (IPAM, mockup 40): subnets, map, filters, conflict, reservation, customer view
      const all = (n, pred, out = []) => { if (pred(n)) out.push(n); for (const x of n.children || []) if (x instanceof El) all(x, pred, out); return out; };
      ctx.openSub("clients", "ipam"); await tlTick(); await tlTick(); await tlTick();
      if (byId["ipam-wrap"].hidden || byId["ip-subnets"].children.length !== 3) errors.push("adresy: podsítě " + byId["ip-subnets"].children.length);
      if (!byId["ip-subnets"].textContent.includes("LAN") || !byId["ip-subnets"].textContent.includes("veřejné / WAN")) errors.push("adresy: popis podsítí " + byId["ip-subnets"].textContent);
      const cells = byId["ip-map"].children;
      if (cells.length !== 254 || !cells[56].className.includes("k-conflict") || !cells[99].className.includes("k-pool") || !cells[59].className.includes("k-reserved")) errors.push("adresy: mapa");
      const rows = () => byId["ip-table"].children[0].children[1].children;
      if (rows().length !== 10) errors.push("adresy: tabulka " + rows().length);
      if (!byId["ip-head"].textContent.includes("DHCP pool 10.20.90.100-10.20.90.199")) errors.push("adresy: hlavička " + byId["ip-head"].textContent);
      if (!byId["ip-find"].textContent.includes("Překryv podsítí") || !byId["ip-find"].textContent.includes("Olomouc")) errors.push("adresy: zjištění " + byId["ip-find"].textContent);
      if (byId["ip-free"].textContent.indexOf("10.20.90.2") < 0) errors.push("adresy: volné");
      const chip = byId["ip-chips"].children.find((c) => c.textContent.startsWith("ručně v poolu"));
      if (!chip) errors.push("adresy: filtr ručně v poolu");
      else { await chip.fire("click"); if (rows().length !== 1 || !rows()[0].textContent.includes("10.20.90.142")) errors.push("adresy: filtr"); await byId["ip-chips"].children.find((c) => c.textContent.startsWith("ručně v poolu")).fire("click"); }
      await cells[56].fire("click");
      const det = byId["ip-detail"].textContent;
      if (!det.includes("10.20.90.57") || !det.includes("02:00:00:00:00:06") || !det.includes("02:00:00:00:00:07") || !det.includes("tiskarna-hala") || !det.includes("Návrh")) errors.push("adresy: detail konfliktu " + det);
      // a free address → Reserve… → form → POST
      await byId["ip-map"].children[1].fire("click");
      const res = all(byId["ip-detail"], (n) => n.tagName === "BUTTON" && n.textContent === "Vyhradit…")[0];
      if (!res) errors.push("adresy: tlačítko Vyhradit");
      else {
        await res.fire("click"); await tlTick();
        const form = all(byId["ip-detail"], (n) => n.tagName === "FORM")[0];
        if (!form) errors.push("adresy: formulář vyhrazení");
        else {
          const n0 = requests.length;
          await form.fire("submit"); await tlTick();
          if (!requests.slice(n0).some((r) => r.startsWith("POST") && r.endsWith("/ipam/reserve"))) errors.push("adresy: uložení vyhrazení " + requests.slice(n0));
        }
      }
      // another subnet
      { const n0 = requests.length; await byId["ip-subnets"].children[1].fire("click"); await tlTick(); await tlTick();
        if (!requests.slice(n0).some((r) => r.includes("/ipam?cidr=10.20.93.0%2F27")) || byId["ip-table"].children[0].children[1].children.length !== 2) errors.push("adresy: přepnutí podsítě"); }
      // the whole customer: plan, overlaps, subnets of all sites
      await byId["ip-scope-all"].fire("click"); await tlTick(); await tlTick();
      const tn = byId["ip-tenant"].textContent;
      if (byId["ip-tenant"].hidden || !byId["ip-map-card"].hidden || !tn.includes("Plán zákazníka") || !tn.includes("10.20.0.0/16") || !tn.includes("Olomouc 10.20.90.128/25") || !tn.includes("další volná /24: 10.20.0.0/24")) errors.push("adresy: celý zákazník " + tn.slice(0, 300));
      await byId["ip-scope-site"].fire("click"); await tlTick(); await tlTick();
      if (byId["ip-map-card"].hidden) errors.push("adresy: zpět na lokalitu");
    }
    {
      // login: 2FA setup mode (QR with fixed dimensions, a wider card) and the error directly in the form
      ctx.mfaMode(true);
      if (byId["mfa-setup"].hidden || byId["mfa-card"].className !== "auth-card wide" || byId["mfa-title"].textContent !== "Nastav ověření ve dvou krocích") errors.push("2FA: režim nastavení");
      ctx.drawQr(byId["mfa-qr"], ["101", "010", "101"]);
      const svg = byId["mfa-qr"].children[0];
      if (!svg || svg.attrs.width !== "200" || svg.attrs.viewBox !== "0 0 11 11") errors.push("2FA: QR " + JSON.stringify(svg && svg.attrs));
      ctx.mfaMode(false);
      if (!byId["mfa-setup"].hidden || byId["mfa-card"].className !== "auth-card" || byId["mfa-eyebrow"].textContent !== "Krok 2 ze 2") errors.push("2FA: režim ověření");
      ctx.authErr("login-err", "špatný e-mail nebo heslo");
      if (byId["login-err"].hidden || byId["login-err"].textContent !== "špatný e-mail nebo heslo") errors.push("přihlášení: chyba ve formuláři");
      ctx.authErr("login-err", ""); if (!byId["login-err"].hidden) errors.push("přihlášení: skrytí chyby");
    }
    {
      // activity → traffic: sums, clients, services, peers; a click on a client filters; turning off collection asks
      const all = (n, pred, out = []) => { if (pred(n)) out.push(n); for (const x of n.children || []) if (x instanceof El) all(x, pred, out); return out; };
      ctx.openSub("activity", "flow"); await tlTick(); await tlTick();
      const txt = () => byId["flow-body"].textContent;
      if (byId["flow-wrap"].hidden || !txt().includes("Nejaktivnější klienti") || !txt().includes("pc-martina") || !txt().includes("QUIC") || !txt().includes("gw-hala · sbírá")) errors.push("provoz: přehled " + txt().slice(0, 200));
      if (!all(byId["flow-body"], (n) => n.className === "pt-chart").length || !txt().includes("Kam provoz směřuje") || !txt().includes("uchovávají se 30 dní") || !txt().includes("Provoz na portech"))
        errors.push("provoz: graf / protistrany");
      // traffic on ports: sorting by utilization, filters on the left, the port on the right, the device selection goes to the server
      {
        const rows = () => all(byId["flow-body"], (n) => n.tagName === "TR" && /^lg-row/.test(n.className || ""));
        if (rows().length !== 4 || !rows()[0].textContent.includes("ether5") || !rows()[0].textContent.includes("80 %") || !rows()[0].textContent.includes("18 chyb"))
          errors.push("provoz: tabulka portů " + rows().map((r) => r.textContent.slice(0, 30)));
        if (!byId["pt-facets"].textContent.includes("ke klientům") || !byId["pt-facets"].textContent.includes("VLAN 20") || !byId["pt-tl"].children.length) errors.push("provoz: filtry a osa " + byId["pt-facets"].textContent.slice(0, 200));
        const cb = (label) => all(byId["pt-facets"], (n) => n.className === "lg-fi" && n.textContent.startsWith(label))[0].children[0];
        const c1 = cb("ke klientům"); c1.checked = true; await c1.fire("change");
        if (rows().length !== 1 || !txt().includes("ke klientům×")) errors.push("provoz: filtr typu portu " + rows().length);
        c1.checked = false; await c1.fire("change");
        const c2 = cb("využití nad 70 %"); c2.checked = true; await c2.fire("change");
        if (rows().length !== 2) errors.push("provoz: filtr stavu " + rows().length);
        c2.checked = false; await c2.fire("change");
        // columns: hiding Course via the menu, it is remembered; showing it again
        const colBtn = () => all(byId["flow-body"], (n) => n.tagName === "BUTTON" && /^Sloupce/.test(n.textContent))[0];
        const nTh = () => all(byId["flow-body"], (n) => n.tagName === "TH").length;
        const th0 = nTh(); await colBtn().fire("click");
        await byId["ctx"].children.filter((c) => /^ctx-item/.test(c.className || "") && c.textContent.includes("Průběh"))[0].fire("click");
        if (nTh() !== th0 - 1 || !colBtn().textContent.includes("5/6")) errors.push("provoz: skrytí sloupce " + nTh() + "/" + th0);
        await colBtn().fire("click");
        await byId["ctx"].children.filter((c) => /^ctx-item/.test(c.className || "") && c.textContent.includes("Průběh"))[0].fire("click");
        if (nTh() !== th0) errors.push("provoz: návrat sloupce");
        await rows()[0].fire("click"); await tlTick(); await tlTick();
        const pp = byId["pt-port"].textContent;
        if (byId["pt-port"].hidden || !pp.includes("Kdo port vytěžuje") || !pp.includes("tiskarna") || !pp.includes("Port v Portech")) errors.push("provoz: panel portu " + pp.slice(0, 200));
        if (!pp.includes("Upozorní, když je port nad 80 % déle než 10 min")) errors.push("provoz: pravidlo vytíženého portu v panelu");
        const n1 = requests.length, c3 = cb("sw"); c3.checked = true; await c3.fire("change"); await tlTick(); await tlTick();
        if (!requests.slice(n1).some((r) => r.includes("/port-traffic?dev=c98a55a0")) || !requests.slice(n1).some((r) => r.includes("/traffic?hours=24&dev=c98a55a0")) || rows().length !== 2)
          errors.push("provoz: výběr zařízení " + requests.slice(n1));
        await byId["pt-clear"].fire("click"); await tlTick(); await tlTick();
      }
      // detections have one place (Firewall → Security); in Traffic only a count with a link
      if (!txt().includes("zjištění z provozu") || txt().includes("zkouší 412 různých portů")) errors.push("provoz: odkaz na zjištění");
      if (all(byId["flow-body"], (n) => n.className === "dz-card fl-card").length !== 3 || !txt().includes("Všechny skupiny")) errors.push("provoz: karty kdo / kam / co a výběr skupiny");
      await all(byId["flow-body"], (n) => n.tagName === "BUTTON" && n.className === "dz-bar" && n.textContent.startsWith("pc-martina"))[0].fire("click"); await tlTick(); await tlTick();
      if (!txt().includes("Klient 192.168.10.21") || txt().includes("Nejaktivnější klienti") || txt().includes("SSH")) errors.push("provoz: filtr klienta " + txt().slice(0, 200));
      if (!txt().includes("S kým mluvil") || !txt().includes("upload.example-cloud.cn") || !txt().includes("nový cíl") || !txt().includes("nvr-01") || !txt().includes("Odesílá výrazně víc než obvykle") || !txt().includes("nových cílů: 1") || !txt().includes("CN · AS45102 Alibaba") || !txt().includes("IP Geolocation by DB-IP"))
        errors.push("provoz: konverzace klienta " + txt().slice(-400));
      await all(byId["flow-body"], (n) => n.tagName === "BUTTON" && n.textContent.startsWith("×"))[0].fire("click"); await tlTick(); await tlTick();
      if (!txt().includes("Nejaktivnější klienti")) errors.push("provoz: zrušení filtru");
      const n0 = requests.length;
      const pf = all(byId["flow-body"], (n) => n.tagName === "BUTTON" && n.textContent === "Vypnout")[0].fire("click"); await tlTick();
      if (byId["ask"].hidden) errors.push("provoz: dialog vypnutí"); else { byId["ask-ok"].onclick(); await pf; await tlTick(); }
      if (!requests.slice(n0).some((r) => r.startsWith("POST") && r.endsWith("/devices/gw/flow"))) errors.push("provoz: vypnutí sběru " + requests.slice(n0).join(" "));
      ctx.showView("settings"); await tlTick();
    }
    {
      // settings → security: site score, areas, device findings, severity filter and one-click fix
      // Logs and data: data polling and retention and privacy on one settings page
      await byId["logdata-btn"].fire("click"); await tlTick(); await tlTick();
      { const db = byId["data-body"].textContent, nets = [];
        (function walk(n) { if (n.tagName === "INPUT" && n.value === "192.168.40.0/24") nets.push(n); for (const x of n.children || []) if (x instanceof El) walk(x); })(byId["data-body"]);
        if (!db.includes("Sběr provozu: uchování a soukromí") || !db.includes("Čištění dat") || !db.includes("184") || !db.includes("nesledovat vůbec") || nets.length !== 1 || !db.includes("Smazat"))
          errors.push("data a soukromí: " + db.slice(0, 300)); }
      const pb = byId["poll-body"].textContent;
      if (!pb.includes("KR-TELE-SW") || !pb.includes("zpomaleno: procesor zařízení je na 97 %") || !pb.includes("216 čtení za hodinu") || !pb.includes("140 ms"))
        errors.push("čtení dat: přehled zátěže " + pb.slice(0, 200));
      // security is now a tab of the Firewall section
      ctx.showView("firewall"); await byId["fws-btn"].fire("click"); await tlTick(); await tlTick();
      await tlTick();
      { const fw = byId["setsec-body"].textContent;
        if (!fw.includes("Hlídání provozu") || !fw.includes("Výchozí 100, rozsah 10–10000") || !fw.includes("Hádání hesla")) errors.push("zabezpečení: hlídání provozu " + fw.slice(-300));
        if (!fw.includes("Vytížený port") || !fw.includes("Výchozí 80, rozsah 50–100")) errors.push("zabezpečení: práh vytíženého portu");
        if (!fw.includes("Zjištění z provozu (2)") || !fw.includes("zkouší 412 různých portů") || !fw.includes("port ether5 vytížený")) errors.push("zabezpečení: zjištění z provozu " + fw.slice(0, 300)); }
      const sb = byId["setsec-body"], all = (n, pred, out = []) => { if (pred(n)) out.push(n); for (const x of n.children || []) if (x instanceof El) all(x, pred, out); return out; };
      const txt = () => byId["setsec-body"].textContent;
      const score = all(sb, (n) => (n.className || "").startsWith("sec-score"))[0];
      if (byId["setsec-wrap"].hidden || !score || score.textContent !== "49" || score.className !== "sec-score critical") errors.push("zabezpečení: skóre " + txt().slice(0, 200));
      if (!txt().includes("Vážné nedostatky") || !txt().includes("1 kritických · 5 varování · 3 informací") || !txt().includes("1 zařízení bez inventury")) errors.push("zabezpečení: souhrn");
      if (all(sb, (n) => (n.className || "").startsWith("sec-cat ")).length !== 6 || !txt().includes("Vystavení do internetu")) errors.push("zabezpečení: oblasti");
      if (!txt().includes("jana@example.cz") || !txt().includes("Router je otevřený z internetu".slice(0, 0) + "input chain nic nezahazuje") || !txt().includes("1 zařízení bez nálezů")) errors.push("zabezpečení: nálezy");
      if (!txt().includes("Opravit vše automaticky (2)") || !txt().includes("není spravované přes API")) errors.push("zabezpečení: oprava / nezkontrolované");
      await all(byId["setsec-body"], (n) => n.tagName === "BUTTON" && n.textContent === "Kritické")[0].fire("click");
      if (txt().includes("UPnP") || !txt().includes("input chain") || txt().includes("jana@example.cz")) errors.push("zabezpečení: filtr kritických");
      await all(byId["setsec-body"], (n) => n.tagName === "BUTTON" && n.textContent === "Vše")[0].fire("click");
      const n0 = requests.length;
      const pf = all(byId["setsec-body"], (n) => n.tagName === "BUTTON" && n.textContent === "vypnout Telnet")[0].fire("click"); await tlTick();
      if (byId["ask"].hidden) errors.push("zabezpečení: dialog opravy"); else { byId["ask-ok"].onclick(); await pf; await tlTick(); }
      if (!requests.slice(n0).some((r) => r.startsWith("POST") && r.endsWith("/devices/gw/hardening-fix"))) errors.push("zabezpečení: oprava nálezu " + requests.slice(n0).join(" "));
    }
    await byId["net-btn"].fire("click"); await tlTick(); await tlTick();
    if (byId["net-wrap"].hidden || byId["net-rows"].children.length !== 3) errors.push("sítě: tabulka");
    if (!byId["net-rows"].textContent.includes("Relay → 192.168.30.10") || !byId["net-rows"].textContent.includes("1 / 100"))
      errors.push("sítě: DHCP sloupce " + byId["net-rows"].textContent.slice(0, 200));
    if (byId["net-bridges"].children.length !== 4) errors.push("sítě: bridge");
    // site intent (managed mode)
    for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r));
    if (byId["intent-rows"].children.length !== 3) errors.push("záměr: řádky " + byId["intent-rows"].children.length);
    if (byId["intent-access"].value !== "10" || !byId["intent-native"].checked) errors.push("záměr: volby");
    if (!byId["intent-devs"].textContent.includes("3 řízených") || !byId["intent-devs"].textContent.includes("1 jen sledovaných")) errors.push("záměr: zařízení " + byId["intent-devs"].textContent);
    if (!byId["sp-profiles"].children.length) errors.push("sítě: profily portů v Nastavení → Sítě a DHCP");
    {
      const allD = (n, pred, out = []) => { if (pred(n)) out.push(n); for (const x of n.children || []) if (x instanceof El) allD(x, pred, out); return out; };
      const dots = allD(byId["devices"], (n) => /^mg-dot/.test(n.className || ""));
      if (!dots.length || !dots.every((d) => /full|watch/.test(d.className))) errors.push("zařízení: puntík řízené/sledované " + dots.length);
    }
    {
      // list → edit on the right → bar of unsaved changes
      const allI = (n, pred, out = []) => { if (pred(n)) out.push(n); for (const x of n.children || []) if (x instanceof El) allI(x, pred, out); return out; };
      if (!byId["intent-bar"].hidden || !byId["intent-ed"].hidden) errors.push("sítě: lišta/editor bez změn");
      await byId["intent-rows"].children[1].fire("click");
      const inp = allI(byId["intent-ed"], (n) => n.tagName === "INPUT");
      if (byId["intent-ed"].hidden || inp.length !== 5) errors.push("sítě: editor " + inp.length);
      inp[0].value = "Hosté 2"; await inp[0].fire("input");
      if (byId["intent-bar"].hidden || !byId["intent-bar-t"].textContent.includes("Hosté 2") || !byId["intent-rows"].textContent.includes("upraveno")) errors.push("sítě: změna v liště " + byId["intent-bar-t"].textContent);
      await allI(byId["intent-ed"], (n) => n.tagName === "BUTTON" && n.textContent === "Smazat síť")[0].fire("click");
      if (!byId["intent-rows"].textContent.includes("smaže se") || byId["intent-access"].children.length !== 2) errors.push("sítě: smazání " + byId["intent-access"].children.length);
      await allI(byId["intent-ed"], (n) => n.tagName === "BUTTON" && n.textContent === "Nemazat")[0].fire("click");
      await allI(byId["intent-ed"], (n) => n.tagName === "BUTTON" && n.textContent === "Vrátit změny sítě")[0].fire("click");
      if (!byId["intent-bar"].hidden) errors.push("sítě: vrácení změn " + byId["intent-bar-t"].textContent);
      await allI(byId["intent-ed"], (n) => n.tagName === "BUTTON" && n.textContent === "Hotovo")[0].fire("click");
      if (!byId["intent-ed"].hidden) errors.push("sítě: zavření editoru");
    }
    {
      const n0 = requests.length;
      await byId["intent-add"].fire("click");
      if (byId["intent-rows"].children.length !== 4 || byId["intent-ed"].hidden || byId["intent-bar"].hidden) errors.push("záměr: přidání sítě");
      await byId["intent-save"].fire("click");
      await byId["intent-sync"].fire("click");
      const rq = requests.slice(n0);
      if (!rq.some((r) => r.startsWith("PUT") && r.endsWith("/intent"))) errors.push("záměr: uložení");
      if (!rq.some((r) => r.startsWith("POST") && r.endsWith("/intent/reconcile"))) errors.push("záměr: sladění");
    }
    // Wi-Fi: CAPsMAN only from managed devices, SSID cards, editor, AP groups, right button, deployment via a dialog
    {
      const tick = async () => { for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r)); };
      const find = (n, pred) => (pred(n) ? n : (n.children || []).reduce((a, x) => a || (x instanceof El ? find(x, pred) : null), null));
      const ctxItem = (label) => find(byId["ctx"], (n) => n.tagName === "BUTTON" && n.textContent.includes(label));
      await tick();
      if (byId["wifi-host"].children.length !== 4 || byId["wifi-host"].value !== api.sw) errors.push("wifi: CAPsMAN výběr " + byId["wifi-host"].children.length);
      const cards = byId["ssid-cards"].children;
      if (cards.length !== 3) errors.push("wifi: karty SSID " + cards.length);
      if (!cards[1].textContent.includes("2× heslo") || !cards[1].textContent.includes("Sklad") || !cards[0].textContent.includes("všechna AP"))
        errors.push("wifi: karta " + cards[1].textContent);
      if (byId["wifi-deploy"].disabled) errors.push("wifi: nasazení zakázané");
      // group board: without a group + 2 groups, APs in the right columns
      const cols = byId["apg-board"].children;
      if (cols.length !== 3 || !cols[0].textContent.includes("AP-chodba") || !cols[1].textContent.includes("AP-sklad"))
        errors.push("wifi: tabule skupin " + cols.length + " " + (cols[1] || {}).textContent);
      if (!cols[1].textContent.includes("Hoste") || cols[0].textContent.includes("Hoste")) errors.push("wifi: SSID ve skupině");
      let n0 = requests.length;
      // right button on an SSID card
      await cards[1].fire("contextmenu", { clientX: 50, clientY: 60 });
      if (byId["ctx"].hidden || !ctxItem("Zobrazit hesla") || !ctxItem("Kancelář")) errors.push("ctx: menu SSID " + byId["ctx"].textContent);
      else {
        await ctxItem("Vypnout").fire("click");
        if (!byId["ctx"].hidden) errors.push("ctx: menu se po volbě nezavřelo");
        if (!requests.slice(n0).some((r) => r.startsWith("PUT") && r.includes("/ssids/0b9a3c1e-0000-4000-8000-000000000002"))) errors.push("ctx: vypnutí SSID");
      }
      // SSID editor: groups, multiple passwords, saving
      await tick();
      await byId["ssid-cards"].children[0].fire("click", { target: byId["ssid-cards"].children[0] });
      if (byId["ssid-dlg"].hidden || byId["sd-ssid"].value !== "Firma") errors.push("wifi: editor SSID");
      if (byId["sd-groups"].children.length !== 3 || byId["sd-bands"].children.length !== 3) errors.push("wifi: editor skupiny/pásma");
      await byId["sd-groups"].children[1].fire("click");
      await byId["sd-ppsk-add"].fire("click");
      if (byId["sd-ppsk"].children.length !== 1) errors.push("wifi: více hesel řádek");
      byId["sd-csv"].value = "Vyroba;Hosté;vyroba-heslo-1\nnesmysl";
      await byId["sd-csv-ok"].fire("click");
      if (byId["sd-ppsk"].children.length !== 2 || byId["sd-csv"].value !== "nesmysl") errors.push("wifi: import CSV " + byId["sd-ppsk"].children.length);
      n0 = requests.length;
      await byId["sd-save"].fire("click");
      if (!requests.slice(n0).some((r) => r.startsWith("PUT") && r.includes("/ssids/"))) errors.push("wifi: uložení SSID");
      if (!byId["ssid-dlg"].hidden) errors.push("wifi: editor po uložení zůstal");
      await tick();
      // AP: right button → move to a group; dragging into a column
      const chip = find(byId["apg-board"], (n) => /^ap-chip/.test(n.className) && n.textContent.includes("AP-chodba"));
      n0 = requests.length;
      await chip.fire("contextmenu", {});
      if (!ctxItem("Kancelář")) errors.push("ctx: menu AP " + byId["ctx"].textContent);
      else await ctxItem("Kancelář").fire("click");
      await tick();
      const col = byId["apg-board"].children[2];
      await col.fire("drop", { dataTransfer: { getData: () => "d1" } });
      if (requests.slice(n0).filter((r) => r.startsWith("POST") && r.endsWith("/ap-groups")).length !== 2) errors.push("wifi: přesun AP");
      // a new group via a dialog
      n0 = requests.length;
      const pg = byId["apg-add"].fire("click");
      await tick();
      if (byId["ask"].hidden || byId["ask-input"].hidden) errors.push("wifi: dialog nové skupiny");
      else { byId["ask-input"].value = "Venku"; byId["ask-ok"].onclick(); await pg; }
      if (!requests.slice(n0).some((r) => r.startsWith("PUT") && r.endsWith("/intent"))) errors.push("wifi: uložení skupiny");
      await tick();
      // right button on a device row
      await byId["devices"].children[0].fire("contextmenu", {});
      if (!ctxItem("Restart") || !ctxItem("Otevřít detail")) errors.push("ctx: menu zařízení " + byId["ctx"].textContent);
      byId["ctx"].hidden = true;
      n0 = requests.length;
      const p = byId["wifi-deploy"].fire("click");
      await tick();
      if (byId["ask"].hidden || !byId["ask-text"].textContent.includes("Wi-Fi: 2 SSID")) errors.push("wifi: dialog " + byId["ask-text"].textContent.slice(0, 60));
      else { byId["ask-ok"].onclick(); await p; }
      if (!requests.slice(n0).some((r) => r.startsWith("POST") && r.endsWith("/wifi/plan"))) errors.push("wifi: plán");
      if (byId["wifi-result"].children.length < 5 || !byId["wifi-result"].textContent.includes("doladí")) errors.push("wifi: přehled rádií");
    }
    if (byId["maint-bar"].hidden || !byId["maint-bar"].textContent.includes("výměna switche")) errors.push("servisní okno: lišta");
    // channel optimization: a card with a button, a dialog with the proposal
    if (!byId["rfopt-card"].textContent.includes("Optimalizovat kanály")) errors.push("rfopt: karta");
    else {
      const ob = byId["rfopt-card"].children[0].children[1];
      if (ob && ob.onclick) ob.onclick();
      if (byId["rfopt-dlg"].hidden || !byId["rfopt-rows"].textContent.includes("100 / 80 MHz · DFS") ||
          !byId["rfopt-sum"].textContent.includes("6.4 → 0.4")) errors.push("rfopt: dialog");
      byId["rfopt-dlg"].hidden = true;
    }
    if (!byId["dg-rogue"].textContent.includes("E4:5F:01:00:00:09")) errors.push("DHCP: cizí server");
    if (!byId["dg-missing"].textContent.includes("192.168.30.10")) errors.push("DHCP: nedohledaný server");
    const dgRows = byId["dg-devices"].children;
    if (dgRows.length !== 4 || !dgRows[1].textContent.includes("ether1ether2")) errors.push("DHCP: plán po zařízeních " + (dgRows[1] || {}).textContent);
    if (byId["dg-generate"].hidden) errors.push("DHCP: tlačítko plánů");
    if (byId["dg-m-ip"].value !== "192.168.30.10") errors.push("DHCP: předvyplněná IP");
    byId["dg-m-port"].value = "ether5";
    const before = requests.length;
    await byId["dg-manual"].fire("submit");
    if (!requests.slice(before).some((r) => r.startsWith("POST") && r.endsWith("/policy/dhcp_snooping"))) errors.push("DHCP: uložení ručního zdroje");
    await byId["dg-generate"].fire("click");
    // leases: click on the count → overview, map, filter, editing
    const leaseBtn = byId["net-rows"].children[0].children[5].children[0];
    if (!leaseBtn || leaseBtn.className !== "linkbtn") errors.push("sítě: leases nejsou klikací");
    else {
      await leaseBtn.fire("click");
      if (byId["lease-wrap"].hidden) errors.push("leases: panel");
      const lr = byId["lease-rows"].children.filter((r) => /^lease /.test(r.className));
      if (lr.length !== 6) errors.push("leases: řádky " + lr.length);
      if (!byId["lease-rows"].textContent.includes("Synology Incorporated") || !byId["lease-rows"].textContent.includes("zálohy"))
        errors.push("leases: výrobce/poznámka");
      if (byId["lease-map"].children.length !== 254) errors.push("leases: mapa " + byId["lease-map"].children.length);
      if (!byId["lease-sum"].textContent.includes("1 konflikt")) errors.push("leases: souhrn " + byId["lease-sum"].textContent);
      await byId["lease-filter"].children[3].fire("click");
      if (byId["lease-rows"].children.filter((r) => /^lease /.test(r.className)).length !== 3) errors.push("leases: filtr ruční IP");
      await byId["lease-filter"].children[0].fire("click");
      // editing a dynamic client → reservation
      const dyn = byId["lease-rows"].children.find((r) => r.className.startsWith("lease dynamic"));
      await dyn.children[8].children[0].fire("click");
      const ed = byId["lease-rows"].children.find((r) => r.className === "lease-edit-row");
      if (!ed || !ed.textContent.includes("Vytvořit rezervaci a použít") || !ed.textContent.includes("Uložit jen poznámku"))
        errors.push("leases: editor " + (ed ? ed.textContent.slice(0, 120) : "chybí"));
      else {
        const n0 = requests.length;
        const findB = (n, t) => n.tagName === "BUTTON" && n.textContent === t ? n : (n.children || []).reduce((a, x) => a || (x instanceof El ? findB(x, t) : null), null);
        await findB(ed, "Vytvořit rezervaci a použít").fire("click");
        if (!requests.slice(n0).some((r) => r.startsWith("POST") && r.endsWith("/dhcp/dhcp10/lease"))) errors.push("leases: odeslání plánu");
      }
      // a click on a free address in the map = a new reservation with the IP prefilled
      await byId["lease-map"].children[200].fire("click");
      if (!byId["lease-rows"].children[0] || byId["lease-rows"].children[0].className !== "lease-edit-row") errors.push("leases: nová rezervace z mapy");
    }
    if (!requests.some((r) => r.startsWith("POST") && r.endsWith("/plans/dhcp_snooping"))) errors.push("DHCP: generování plánů");
    // deployment: default configuration by role, default passwords
    {
      const tick = async () => { for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r)); };
      // preparation, adoption and passwords from labels are in Devices → Add device
      ctx.showView("devices"); await byId["prep-btn"].fire("click"); await tick();
      if (byId["prep-wrap"].hidden || !byId["prep-body"].children.includes(byId["deploy-wrap"])) errors.push("zařízení: přidat zařízení – příprava a hesla");
      if (byId["deploy-wrap"].hidden || byId["deploy-roles"].children.length !== 5) errors.push("nasazení: role " + byId["deploy-roles"].children.length);
      if (!byId["deploy-roles"].textContent.includes("reset-configuration no-defaults=yes")) errors.push("nasazení: příkaz");
      if (byId["fpw-rows"].children.length !== 2 || !byId["fpw-rows"].textContent.includes("zatím neadoptované")) errors.push("nasazení: hesla");
      const n0 = requests.length;
      byId["fpw-csv"].value = "AB12CD;Heslo1234";
      await byId["fpw-import"].fire("click");
      await byId["fpw-rows"].children[0].children[3].children[0].fire("click");
      if (!requests.slice(n0).some((r) => r.startsWith("POST") && r.endsWith("/factory-passwords/import"))) errors.push("nasazení: import");
      if (!requests.slice(n0).some((r) => r.startsWith("POST") && r.endsWith("/reveal"))) errors.push("nasazení: zobrazení hesla");
      // mockup 38: Add = pending, three ways, prepared, found in the network
      const pt = byId["prep-body"].textContent;
      if (!pt.includes("Přidat zařízení") || !pt.includes("Nový kus z krabice") || !pt.includes("Běžící MikroTik") || !pt.includes("Cizí zařízení") || !pt.includes("Našlo se v síti"))
        errors.push("přidat: stránka " + pt.slice(0, 200));
    }
    // Devices → Updates: summary, table, jobs; in Settings only the rules with a link here
    ctx.showView("devices"); await byId["devupd-btn"].fire("click");
    for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r));
    if (!byId["upg-cands"].textContent.includes("long-term")) errors.push("aktualizace: kanál long-term");
    {
      // quick selection: none → role → all; the table header shows the state
      const rows = () => byId["upg-cands"].children.filter((r) => r.children[0] && r.children[0].children[0]);
      const picked = () => rows().filter((r) => r.children[0].children[0].checked).length;
      const chip = (t) => byId["upg-pick"].children.find((c) => c.tagName === "BUTTON" && c.textContent.startsWith(t));
      const total = rows().length;
      await chip("Nic").fire("click");
      if (picked() !== 0 || byId["upg-all"].checked || !byId["upg-pick"].textContent.includes(`Vybráno 0 z ${total}`)) errors.push("aktualizace: zrušit výběr");
      const role = byId["upg-pick"].children.filter((c) => c.tagName === "BUTTON")[2];
      await role.fire("click");
      if (picked() < 1 || picked() === total && total > 1 || !byId["upg-all"].indeterminate && picked() < total) errors.push("aktualizace: výběr role " + role.textContent);
      byId["upg-all"].checked = true; await byId["upg-all"].fire("change");
      if (picked() !== total) errors.push("aktualizace: vybrat vše");
    }
    if (byId["devupd-wrap"].hidden || byId["upg-stats"].children.length !== 4 || !byId["upg-pol"].textContent) errors.push("zařízení: aktualizace " + byId["upg-stats"].textContent);
    if (byId["devupd-wrap"].children.includes(byId["upg-auto-form"]) || !byId["upd-go"]) errors.push("aktualizace: pravidla zůstala v Zařízení");
    // updates have their own page in Settings
    ctx.showView("settings"); await byId["upd-btn"].fire("click");
    for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r));
    if (byId["upd-wrap"].hidden || byId["au-enabled"] == null) errors.push("nastavení: Aktualizace");
    if (byId["upg-jobs"].children.length !== 2) errors.push("aktualizace lokality: úlohy");
    if (!byId["upg-start"].hidden) errors.push("aktualizace lokality: spuštění musí být skryté, když úloha běží");
    if (!byId["net-wrap"].hidden) errors.push("záložky lokality: po přepnutí má být předchozí panel skrytý");
    await byId["nav-dash"].fire("click");
    await byId["infra-btn"].fire("click");
    for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r));
    if (byId["infra-list"].children.length !== 4) errors.push("infrastruktura: seznam zařízení " + byId["infra-list"].children.length);
    const ig = byId["infra-svg"].children;
    if (ig.length !== 2 || ig[1].children.length < 6) errors.push("infrastruktura: strom se nevykreslil");
    byId["infra-ext"].checked = true;
    await byId["infra-ext"].fire("change");
    for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r));
    // infrastructure: clients with MAC at devices (list and tree)
    {
      const tick = async () => { for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r)); };
      const find = (n, pred) => (pred(n) ? n : (n.children || []).reduce((a, x) => a || (x instanceof El ? find(x, pred) : null), null));
      const card = byId["infra-list"].children[0];
      if (!card.textContent.includes("👥 2 klienti") || !card.textContent.includes("B0:BE:76:12:34:56")) errors.push("infrastruktura: klienti v seznamu " + card.textContent.slice(0, 200));
      const before = JSON.stringify(byId["infra-svg"].children[1].children.length);
      byId["infra-clients"].checked = true;
      await byId["infra-clients"].fire("change"); await tick();
      const pill = find(byId["infra-svg"], (n) => n.attrs && n.attrs.class === "client");
      if (!pill || !pill.textContent.includes("NAS kancelář") || !find(byId["infra-svg"], (n) => n.tagName === "IMAGE"))
        errors.push("infrastruktura: klienti ve stromu " + before);
      // click on a client → client editor
      await pill.fire("click");
      if (byId["cl-dlg"].hidden || byId["cl-label"].value !== "NAS kancelář") errors.push("infrastruktura: editor klienta");
      byId["cl-dlg"].hidden = true;
    }
    // clients: avatar, editor (label, icon), static IP and DHCP network settings
    {
      const tick = async () => { for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r)); };
      const find = (n, pred) => (pred(n) ? n : (n.children || []).reduce((a, x) => a || (x instanceof El ? find(x, pred) : null), null));
      await byId["nav-clients"].fire("click"); await tick(); await tick();
      {
        // clients → connection analysis: the default filter Online + Wi-Fi, the first client is selected and its analysis loads
        const all = (n, pred, out = []) => { if (pred(n)) out.push(n); for (const x of n.children || []) if (x instanceof El) all(x, pred, out); return out; };
        await byId["clv-btn"].fire("click"); await tlTick(); await tlTick(); await tlTick(); await tlTick();
        const main = () => byId["cv-main"].textContent;
        if (byId["clv-wrap"].hidden || !byId["cl-ux"].hidden || byId["clv-btn"].className !== "active") errors.push("rozbor: výchozí pohled klientů");
        if (byId["cv-list"].children.length !== 1 || !byId["cv-list"].textContent.includes("A55-Martina") || !byId["cv-count"].textContent.startsWith("1 ")) errors.push("rozbor: seznam " + byId["cv-list"].textContent);
        if (!byId["cv-facets"].textContent.includes("Online (1)") || !byId["cv-facets"].textContent.includes("Wi-Fi (1)") || !byId["cv-facets"].textContent.includes("ap-kancelar (1)")) errors.push("rozbor: filtry " + byId["cv-facets"].textContent);
        if (!main().includes("ap-kancelar") || !main().includes("sw-hala") || !main().includes("Internet") || !main().includes("dostupnost 100 %")) errors.push("rozbor: cesta " + main().slice(0, 200));
        if (!main().includes("Kanál 36 · 5 GHz · 40 MHz") || !main().includes("Signál -56 dBm") || !main().includes("Přeneseno 24 h")) errors.push("rozbor: klient " + main().slice(0, 400));
        if (!main().includes("AP ap-kancelar") || !main().includes("Klientů 6") || !main().includes("Cizích sítí na kanálu 2") || !main().includes("ap-hala wifi1")) errors.push("rozbor: AP");
        if (!main().includes("Odezva 8 ms") || !main().includes("Ztrátovost 0 %")) errors.push("rozbor: lokalita");
        if (!main().includes("Přechod z ap-hala wifi1 (2,4 GHz) na ap-kancelar wifi2 (5 GHz)") || !main().includes("rychlý přechod (802.11r)") || !main().includes("Odpojeno od ap-hala wifi1") || !main().includes("connection lost")) errors.push("rozbor: záznam " + main().slice(-400));
        const charts = all(byId["cv-main"], (n) => n.tagName === "SVG" && (n.attrs.class || "") === "cv-chart");
        if (charts.length !== 3 || !all(charts[0], (n) => n.tagName === "CIRCLE").length) errors.push("rozbor: grafy a značky " + charts.length);
        if (!all(byId["cv-tl"], (n) => n.tagName === "BUTTON" && /^itl-ev/.test(n.className)).length || byId["cv-ax-now"].textContent !== "TEĎ" || byId["cv-tl"].textContent.includes("7 dní")) errors.push("rozbor: časová osa");
        // unified axis: moving in time → a time at the top instead of NOW; a cursor in the charts; a click on the time = back to now
        {
          const cvs = ctx.__t.cv;
          cvs.ax.go(Date.now() - 3 * 3600e3); await tlTick();
          if (!cvs.at || byId["cv-ax-now"].textContent === "TEĎ" || !/\d:\d\d/.test(byId["cv-ax-now"].textContent)) errors.push("rozbor: posun osy " + byId["cv-ax-now"].textContent);
          const d0 = cvs.data.journey, mid = (new Date(d0.from).getTime() + new Date(d0.until).getTime()) / 2;
          ctx.__t.cvCursor(mid);
          const curs = all(byId["cv-main"], (n) => n.tagName === "LINE" && (n.attrs.class || "") === "cur" && n.attrs.display === "inline");
          if (curs.length !== 3) errors.push("rozbor: kurzor v grafech " + curs.length);
          await byId["cv-ax-now"].fire("click", { stopPropagation() {} }); await tlTick();
          if (cvs.at || byId["cv-ax-now"].textContent !== "TEĎ" || all(byId["cv-main"], (n) => n.tagName === "LINE" && (n.attrs.class || "") === "cur" && n.attrs.display === "inline").length) errors.push("rozbor: návrat na teď");
          // tabs: hiding the filters and the list
          await byId["cv-tog-side"].fire("click"); await byId["cv-tog-list"].fire("click");
          if (!/noside/.test(byId["clv-wrap"].className) || !/nolist/.test(byId["clv-wrap"].className) || byId["cv-tog-side"].textContent !== "›") errors.push("rozbor: ouška " + byId["clv-wrap"].className);
          await byId["cv-tog-side"].fire("click"); await byId["cv-tog-list"].fire("click");
        }
        // cable: another client, a panel with the port; clearing the filters shows all
        await byId["cv-clear"].fire("click"); await tlTick(); await tlTick();
        if (byId["cv-list"].children.length !== 3) errors.push("rozbor: zrušení filtrů " + byId["cv-list"].children.length);
        await all(byId["cv-main"], (n) => n.tagName === "BUTTON" && n.textContent === "Provoz (NetFlow)")[0].fire("click");
        if (!main().includes("Sběr provozu (NetFlow) zapneš")) errors.push("rozbor: záložka provoz");
        await byId["cll-btn"].fire("click"); await tick();
        if (byId["cl-ux"].hidden || !byId["clv-wrap"].hidden) errors.push("rozbor: přepnutí na seznam");
      }
      const rows = byId["clients"].children;
      if (rows.length !== 2 || rows[0].children[0].children[0].textContent !== "🗄️" || !rows[1].textContent.includes("TP-LINK"))
        errors.push("klienti: avatar " + rows.length + " " + (rows[0] && rows[0].children[0].textContent));
      if (!find(rows[1], (n) => n.tagName === "IMG")) errors.push("klienti: logo výrobce");
      // timeline and filters: the slider at the end = now, the connection type filters rows
      if (byId["cl-slider"].max !== "96" || !byId["cl-time-sum"].textContent.includes("nejvíc za období")) errors.push("klienti: časová osa " + byId["cl-time-sum"].textContent);
      if (!/^2 · \d Wi-Fi · \d kabel$/.test(byId["cl-count"].textContent)) errors.push("klienti: počty " + byId["cl-count"].textContent);
      const nWifi = Number(byId["cl-count"].textContent.split(" · ")[1].split(" ")[0]);
      await byId["cl-kind-wifi"].fire("click");
      if (byId["clients"].children.length !== Math.max(1, nWifi) || byId["cl-kind-wifi"].className !== "active") errors.push("klienti: filtr Wi-Fi");
      await byId["cl-kind-all"].fire("click");
      byId["cl-slider"].value = "40"; await byId["cl-slider"].fire("input");
      if (byId["cl-now"].hidden || !byId["cl-time-sum"].textContent.startsWith("připojeno")) errors.push("klienti: posun v čase " + byId["cl-time-sum"].textContent);
      await byId["cl-now"].fire("click");
      if (!byId["cl-now"].hidden || byId["cl-time-label"].textContent !== "Teď") errors.push("klienti: zpět na teď");
      await rows[1].fire("click", { target: rows[1] });
      if (byId["cl-dlg"].hidden || byId["cl-icons"].children.length < 20) errors.push("klienti: editor");
      await tick();
      // fixed IP and address lists: an offered list is added, saving goes to the DHCP server lease
      const chip = find(byId["cl-list-chips"], (n) => n.tagName === "BUTTON" && n.textContent.includes("tiskarny"));
      if (byId["cl-fw"].hidden || !chip) errors.push("klienti: pevná IP a address-listy");
      else {
        await chip.fire("click");
        const n1 = requests.length;
        await byId["cl-fix"].fire("click"); await tick();
        if (!byId["cl-fixchk"].checked || !requests.slice(n1).some((r) => r.startsWith("POST") && r.endsWith("/dhcp/dhcp10/lease"))) errors.push("klienti: uložení fix + address-list " + requests.slice(n1) + byId["cl-fix-res"].textContent);
      }
      byId["cl-label"].value = "Tiskárna";
      await byId["cl-icons"].children[5].fire("click");
      let n0 = requests.length;
      await byId["cl-save"].fire("click"); await tick();
      if (!requests.slice(n0).some((r) => r.startsWith("PUT") && r.includes("/client-notes/B0%3ABE"))) errors.push("klienti: uložení " + requests.slice(n0));
      n0 = requests.length;
      await rows[1].fire("contextmenu", {});
      const it = find(byId["ctx"], (n) => n.tagName === "BUTTON" && n.textContent.includes("Statická IP"));
      if (!it) errors.push("klienti: menu");
      else { await it.fire("click"); await tick(); }
      if (!requests.slice(n0).some((r) => r.endsWith("/clients/B0%3ABE%3A76%3A12%3A34%3A56/dhcp"))) errors.push("klienti: hledání DHCP serveru " + requests.slice(n0));
      if (byId["lease-wrap"].hidden || !byId["lease-rows"].children.some((r) => r.className === "lease-edit-row")) errors.push("klienti: editor rezervace");
      if (byId["lease-net"].hidden || !byId["lease-net-sum"].textContent.includes("192.168.10.1")) errors.push("DHCP síť: přehled");
      const save = find(byId["lease-net-body"], (n) => n.tagName === "BUTTON" && n.textContent.startsWith("Uložit nastavení sítě"));
      n0 = requests.length;
      if (save) { await save.fire("click"); await tick(); }
      if (!requests.slice(n0).some((r) => r.startsWith("POST") && r.endsWith("/dhcp/dhcp10/network"))) errors.push("DHCP síť: uložení");
    }
    const topoEls = byId["topo"].children.length;
    // topology with a foreign link and an SNMP device: a node with a mark, a wireless segment behind the link, labels
    {
      const all = (n, pred, out = []) => { if (pred(n)) out.push(n); for (const x of n.children || []) if (x instanceof El) all(x, pred, out); return out; };
      const xl = { type: "link", key: "K1", label: "MLtoKR", sub: "MICH-AP-MLYN ↔ Kravin-CL", bad: true, signal: -75, cap: 363285, distance: 150 };
      const xd = { type: "dev", id: "e9", label: "SW-Velin", sub: "MikroTik SwOS (porty)", bad: false, ports: 6, ports_up: 3 };
      if (ctx.__t.extMapSub(xl) !== "−75 dBm · 363 Mb/s · 150 m" || ctx.__t.extMapSub(xd) !== "3 z 6 portů aktivních") errors.push("mapa: popisek cizího uzlu " + ctx.__t.extMapSub(xl) + " / " + ctx.__t.extMapSub(xd));
      if (!ctx.__t.extMapTitle(xl).includes("Bezdrátový spoj MLtoKR (cizí zařízení, jen čtení)") || !ctx.__t.extMapTitle(xl).includes("Má upozornění.")) errors.push("mapa: bublina cizího spoje");
      ctx.__t.drawTopology({ root: "a", warnings: [], nodes: [{ id: "a", label: "sw-mlyn", managed: true, state: "adopted" }, { id: "b", label: "sw-kravin", managed: true, state: "adopted" },
        { id: "xt-link-K1", label: "MLtoKR", managed: false, model: xl.sub, xt: xl }, { id: "xt-dev-e9", label: "SW-Velin", managed: false, model: xd.sub, xt: xd }],
        edges: [{ a: "a", b: "xt-link-K1", ports: { a: "ether5" } }, { a: "xt-link-K1", b: "b", ports: { b: "ether1" } }, { a: "b", b: "xt-dev-e9", ports: { b: "ether3" } }] });
      const cls = (n) => String(n.attrs && n.attrs.class), svg = byId["topo"];
      const xn = all(svg, (n) => cls(n).startsWith("node ext xt"));
      if (xn.length !== 2 || !xn.some((n) => cls(n).includes(" bad") && n.textContent.includes("≋ MLtoKR")) || !xn.some((n) => !cls(n).includes(" bad") && n.textContent.includes("▤ SW-Velin"))) errors.push("topologie: uzly cizích zařízení " + xn.map((n) => cls(n) + ":" + n.textContent));
      if (all(svg, (n) => cls(n) === "link wless s-degraded").length !== 1 || all(svg, (n) => cls(n) === "wl-mark s-degraded").length !== 1) errors.push("topologie: bezdrátový úsek za cizím spojem");
    }
    const clientRows = byId["clients"].children.length;
    const wifiRows = byId["wifi-radios"].children.length;
    if (wifiRows !== 5) errors.push("wifi: čekáno 5 rádií, je " + wifiRows);
    if (byId["wifi-plan-wrap"].hidden || byId["wifi-plan"].children.length !== 3) errors.push("wifi: plán kanálů");
    if (!byId["wifi-plan-sum"].textContent.includes("2 změny") || !byId["wifi-plan"].textContent.includes("52 / 20 MHz · DFS"))
      errors.push("wifi: plán kanálů obsah " + byId["wifi-plan-sum"].textContent);
    if (!byId["wifi-radios"].textContent.includes("36 · 5180 MHz")) errors.push("wifi: skutečný kanál v tabulce rádií");
    if (byId["wifi-caps-t"].hidden) errors.push("wifi: tabulka CAPsMAN skrytá");
    const stpRows = byId["stp-bridges"].children.length;
    if (stpRows !== 3) errors.push("stp: čekány 3 bridge, je " + stpRows);
    if (!byId["stp-roots"].textContent.includes("core")) errors.push("stp: chybí root");
    const stpTxt = byId["stp-bridges"].textContent;
    if (!stpTxt.includes("110× za hodinu") || !stpTxt.includes("poslední před chvílí") || !stpTxt.includes("nejvíc portem sfp1"))
      errors.push("stp: změny topologie v tabulce: " + stpTxt.slice(0, 200));
    // one-step adoption: dialog (name, role by model, AP group) and progress at the device
    {
      const tick = async () => { for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); };
      await ctx.__t.openAdopt({ id: "p1", serial: "HGX1", model: "cAP ax", state: "pending" }); await tick();
      if (byId["adopt-dlg"].hidden || !byId["ad-m-ap"].checked || byId["ad-group-f"].hidden) errors.push("adopce: dialog / výchozí role AP");
      byId["ad-name"].value = "AP-sklad";
      const n0 = requests.length;
      await byId["ad-ok"].fire("click"); await tick();
      if (!requests.slice(n0).some((r) => r.startsWith("POST") && r.endsWith("/devices/p1/approve"))) errors.push("adopce: schválení");
      await ctx.__t.openAdopt({ id: "p2", serial: "HGX2", model: "RB5009UG+S+", state: "pending" }); await tick();
      if (!byId["ad-m-monitor"].checked || !byId["ad-group-f"].hidden) errors.push("adopce: router jen sledovat");
      byId["adopt-dlg"].hidden = true;
      const fb = ctx.__t.flowBanner({ id: "x", serial: "S", adopt_flow: { step: "needs_confirm", msg: "vlastní konfigurace", removed: ["firewall: 3 pravidel"] } });
      if (!fb.textContent.includes("Přepsat načisto") || !fb.textContent.includes("firewall")) errors.push("adopce: banner rozhodnutí");
    }
    // adding a device: one dialog with the command; creating a tenant is in All sites
    {
      const tick = async () => { for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); };
      const n0 = requests.length;
      await byId["add-dev"].fire("click"); await tick();
      if (byId["add-dlg"].hidden || !requests.slice(n0).some((r) => r.startsWith("POST") && r.endsWith("/adoption-tokens"))) errors.push("přidat zařízení: dialog / příkaz");
      await byId["add-close"].fire("click");
      if (!byId["add-dlg"].hidden) errors.push("přidat zařízení: zavření");
      if (byId["tenant-card"].hidden) errors.push("nový tenant: karta superadmina");
      if (byId["onboard"] && !byId["onboard"].hidden) errors.push("první kroky: jen v prázdné lokalitě");
    }
    // detail of gw and sw (legacy) + migration preview + backup diff
    await ctx.__t.openDetail(api.gw);
    // device panel: the application stays visible, tabs Overview · Ports · Wi-Fi · Diagnostics
    for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r));
    if (byId["detail"].hidden || byId["app"].hidden) errors.push("panel zařízení: viditelnost");
    if (byId["dp-over"].hidden || !byId["dp-ports"].hidden) errors.push("panel zařízení: výchozí záložka Přehled");
    if (!byId["d-quick"].textContent.includes("portů s linkou")) errors.push("panel zařízení: přehled portů " + byId["d-quick"].textContent.slice(0, 100));
    if (!byId["d-ov-wifi"].hidden) errors.push("panel zařízení: Wi-Fi u brány bez rádií");
    // detail: logy a test rychlosti
    {
      const tick = async () => { for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); };
      const find = (n, pred) => (pred(n) ? n : (n.children || []).reduce((a, x) => a || (x instanceof El ? find(x, pred) : null), null));
      // change history: list, expanding to commands, filter by source
      await byId["dt-chg"].fire("click"); await tick();
      const cl = byId["chg-list"];
      if (byId["dp-chg"].hidden || cl.children.length !== 2 || !cl.textContent.includes("WinBox · 192.168.93.20") || !cl.textContent.includes("mimo controller"))
        errors.push("změny: seznam " + cl.children.length + " " + cl.textContent.slice(0, 120));
      if (!byId["chg-src"].textContent.includes("Mimo controller · 1")) errors.push("změny: počty ve filtru " + byId["chg-src"].textContent);
      if (!find(cl, (n) => n.className === "chg-ver bad")) errors.push("změny: kontrola v konfiguraci „neprojevila se“");
      await cl.children[1].children[0].fire("click"); await tick();
      if (!byId["chg-list"].textContent.includes("protocol-mode=mstp") || !find(byId["chg-list"], (n) => n.className === "chg-ln del"))
        errors.push("změny: rozklik neukázal příkazy");
      await byId["chg-src"].children[2].fire("click"); await tick();
      if (byId["chg-list"].children.length !== 1 || !requests.some((r) => r.includes("/changes?days=30&src=outside")))
        errors.push("změny: filtr mimo controller");
      // manual changes: the record to decide, the difference against the intent, the decision dialog
      {
        const all = (n, pred, out = []) => { if (pred(n)) out.push(n); for (const x of n.children || []) if (x instanceof El) all(x, pred, out); return out; };
        const mb = byId["mc-box"], mt = mb.textContent;
        if (mb.hidden || !mt.includes("Ruční změny k rozhodnutí · 1") || !mt.includes("Zařízení se liší od záměru v 4 bodech") || !mt.includes("kdvorak")
            || !mt.includes("vzato na vědomí · spravce@example.cz") || !mt.includes("noční úloha, domluveno")) errors.push("ruční změny: přehled " + mt.slice(0, 160));
        await find(mb, (n) => n.className === "chg-row mc-row").fire("click"); await tick();
        const mt2 = byId["mc-box"].textContent;
        if (!mt2.includes("Záloha před změnou: #118") || !mt2.includes("Záloha po změně: #121") || !mt2.includes("community=***") || mt2.includes("Vzít na vědomí"))
          errors.push("ruční změny: rozklik záznamu");
        const dec = find(byId["mc-box"], (n) => n.tagName === "BUTTON" && n.textContent === "Rozhodnout…");
        if (!dec) errors.push("ruční změny: tlačítko Rozhodnout");
        else {
          await dec.fire("click"); await tick();
          const bt = byId["mc-body"].textContent;
          if (byId["mc-dlg"].hidden || !bt.includes("dnes access VLAN 20 – záměr: access VLAN 10") || !bt.includes("Co lze jen vrátit") || !bt.includes("nebezpečné")
              || !byId["mc-go"].disabled || byId["mc-go"].textContent !== "Vyber u každé položky, co s ní") errors.push("ruční změny: dialog rozhodnutí " + byId["mc-go"].textContent);
          const opts = all(byId["mc-body"], (n) => n.tagName === "BUTTON" && n.textContent === "Přijmout");
          if (opts.length !== 1) errors.push("ruční změny: volby u položky " + opts.length);
          else {
            await opts[0].fire("click");
            if (byId["mc-go"].disabled || byId["mc-go"].textContent !== "Přijmout 1 a vrátit 1…" || opts[0].className !== "active") errors.push("ruční změny: po výběru " + byId["mc-go"].textContent);
            byId["mc-note"].value = "tiskárna přesunuta";
            const n0 = requests.length;
            await byId["mc-go"].fire("click"); await tick(); await tick();
            if (!requests.slice(n0).some((r) => r.startsWith("POST") && r.endsWith("/manual/decide")) || !byId["mc-dlg"].hidden) errors.push("ruční změny: odeslání rozhodnutí");
            // the revert has a dangerous step: it is not deployed by itself, the confirmation dialog opens
            if (requests.slice(n0).some((r) => r.endsWith("/plans/77/approve")) || byId["dng-dlg"].hidden || !byId["dng-body"].textContent.includes("ether1: pvid 20 → 99"))
              errors.push("ruční změny: nebezpečné vrácení musí čekat na potvrzení");
            await byId["dng-later"].fire("click"); await tick();
          }
        }
      }
      await byId["dt-diag"].fire("click"); await tick();
      if (byId["dp-diag"].hidden || byId["dp-sec"].hidden) errors.push("diagnostika: výchozí podzáložka");
      await byId["dt-logs"].fire("click"); await tick();
      if (byId["dp-diag"].hidden || byId["dp-logs"].hidden || byId["lg-rows"].children.length !== 2 || !byId["lg-rows"].textContent.includes("login failure"))
        errors.push("logy: tabulka " + byId["lg-rows"].children.length);
      if (!byId["lg-volume"].textContent.includes("5 kB denně") || byId["lg-level"].children.length !== 3) errors.push("logy: objem " + byId["lg-volume"].textContent);
      let n0 = requests.length;
      const pl = byId["lg-level"].children[2].fire("click"); await tick();
      if (byId["ask"].hidden || !byId["ask-text"].textContent.includes("MB")) errors.push("logy: dialog úrovně");
      else { byId["ask-ok"].onclick(); await pl; await tick(); }
      if (!requests.slice(n0).some((r) => r.startsWith("POST") && r.endsWith("/syslog"))) errors.push("logy: změna úrovně");
      await byId["dt-tools"].fire("click"); await tick();
      if (byId["dp-tools"].hidden || !byId["dp-logs"].hidden) errors.push("diagnostika: nástroje");
      if (byId["bw-to"].children.length !== 1 || byId["bw-addr"].children[0].value !== "192.168.77.2") errors.push("test rychlosti: cíle");
      if (byId["bw-hist"].children.length !== 2 || !byId["bw-hist"].textContent.includes("912 Mb/s") || !byId["bw-hist"].textContent.includes("limitem je CPU"))
        errors.push("test rychlosti: historie " + byId["bw-hist"].textContent.slice(0, 160));
      if (!find(byId["bw-hist"], (n) => n.tagName === "POLYLINE")) errors.push("test rychlosti: graf");
      if (!byId["bw-est"].textContent.includes("250 MB")) errors.push("test rychlosti: odhad dat " + byId["bw-est"].textContent);
      n0 = requests.length;
      const pb = byId["bw-start"].fire("click"); await tick();
      if (byId["ask"].hidden) errors.push("test rychlosti: dialog");
      else { byId["ask-ok"].onclick(); await pb; await tick(); }
      if (!requests.slice(n0).some((r) => r.startsWith("POST") && r.endsWith("/bwtest"))) errors.push("test rychlosti: spuštění");
      await byId["dt-ports"].fire("click");
    }
    {
      for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r));
      // detail: a note in the field and saving the form (PATCH, not submitting the page)
      if (byId["d-edit-note"].value !== "rozvaděč 2. patro") errors.push("detail: poznámka v poli " + byId["d-edit-note"].value);
      if (byId["d-edit-name"].value !== "gw") errors.push("detail: jméno v poli " + byId["d-edit-name"].value);
      const n0 = requests.length;
      byId["d-edit-note"].value = "jinde";
      await byId["d-edit"].fire("submit");
      if (!requests.slice(n0).some((r) => r.startsWith("PATCH") && r.includes(api.gw))) errors.push("detail: uložení úprav");
    }
    for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r));
    if (byId["d-notes"].hidden || byId["d-notes-list"].children.length !== 2) errors.push("release notes se nezobrazily");
    if (byId["d-upgrade"].hidden) errors.push("tlačítko aktualizace chybí");
    if (byId["d-security"].children.length < 5) errors.push("bezpečnostní nálezy se nezobrazily");
    // our own dialog (not confirm), Cancel sends nothing, Confirm sends POST – on the update button
    // (the module switches observe/manage are gone: a monitored device is only read, a managed one is managed whole)
    {
      const tick = async () => { for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r)); };
      if (byId["d-modules"]) errors.push("moduly: přepínače observe/manage mají zmizet");
      const mb = byId["d-upgrade"];
      ctx.confirm = () => { errors.push("použit systémový confirm()"); return false; };
      const n0 = requests.length;
      let p = mb.onclick({});
      await tick();
      if (byId["ask"].hidden || !byId["ask-text"].textContent.includes("Aktualizovat RouterOS")) errors.push("dialog: neotevřel se");
      byId["ask-cancel"].onclick(); await p;
      if (!byId["ask"].hidden || requests.slice(n0).some((r) => r.startsWith("POST"))) errors.push("dialog: zrušení");
      p = mb.onclick({}); await tick();
      byId["ask-ok"].onclick(); await p; await tick();
      if (!requests.slice(n0).some((r) => r.startsWith("POST") && r.endsWith("/commands"))) errors.push("dialog: potvrzení neposlalo POST");
      await tick();
    }
    // management: takeover preview, port exception, plan via our own dialog
    {
      const tick = async () => { for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r)); };
      await byId["dt-manage"].fire("click"); await tick();
      if (byId["dp-manage"].hidden || !byId["dp-over"].hidden || byId["ctl-ports"].children.length !== 6) errors.push("řízení: porty " + byId["ctl-ports"].children.length);
      if (!byId["ctl-ports"].textContent.includes("ether5-tiskarna (ether5)") || !byId["ctl-ports"].textContent.includes("uplink"))
        errors.push("řízení: jména/důvody portů");
      if (byId["ctl-vlans"].children.length !== 3 || byId["ctl-badge"].textContent !== "sledované") errors.push("řízení: VLAN/stav");
      if (byId["ctl-go"].disabled) errors.push("řízení: tlačítko převzetí");
      // role: switch / switch + CAPsMAN (managed only) / AP (the site has CAPsMAN elsewhere)
      if (byId["ctl-role"].children.length !== 3 || byId["ctl-role"].children[2].disabled || !byId["ctl-role"].children[1].disabled)
        errors.push("řízení: role AP / CAPsMAN");
      const sel = byId["ctl-ports"].children[1].children[1].children[0];
      sel.value = "access:20"; await sel.fire("change");
      const n0 = requests.length;
      await byId["ctl-save"].fire("click");
      if (!requests.slice(n0).some((r) => r.startsWith("PUT") && r.endsWith("/intent"))) errors.push("řízení: uložení výjimek");
      // manual changes the clean configuration will not contain: listed before the takeover, also in its confirmation
      if (byId["ctl-manual"].hidden || !byId["ctl-manual"].textContent.includes("scheduler added (vzato na vědomí)")
          || !byId["ctl-manual"].textContent.includes("Zkopírovat příkazy těchto změn")) errors.push("řízení: ruční změny, které zaniknou");
      const p = byId["ctl-go"].onclick ? byId["ctl-go"].onclick({}) : byId["ctl-go"].fire("click");
      await tick();
      if (!byId["ask"].hidden && !byId["ask-text"].textContent.includes("Ručních změn, které čistá konfigurace nebude obsahovat: 1.")) errors.push("řízení: potvrzení převzetí bez ručních změn");
      if (byId["ask"].hidden) errors.push("řízení: dialog převzetí");
      else { byId["ask-ok"].onclick(); await p; }
      if (!requests.slice(n0).some((r) => r.startsWith("POST") && r.endsWith("/takeover"))) errors.push("řízení: plán převzetí");
      // emergency access: the port picker (uplink blocked), choosing a port and saving; the printable settings sheet
      if (byId["d-mng-open"].hidden) errors.push("nouzový přístup: tlačítko");
      await byId["d-mng-open"].fire("click"); await tick();
      const mb = byId["mng-body"], mtxt = mb.textContent;
      if (byId["mng-dlg"].hidden || !mtxt.includes("Port pro nouzový přístup (MNG)") || !mtxt.includes("Bez MNG portu")) errors.push("nouzový přístup: dialog");
      if (!byId["mng-save"].disabled || byId["mng-save"].textContent !== "Uložit") errors.push("nouzový přístup: uložit bez změny");
      const mbtns = [];
      (function walk(n) { for (const ch of n.children || []) { if (String(ch.className || "").startsWith("mng-p ")) mbtns.push(ch); walk(ch); } })(mb);
      if (mbtns.length !== 6 || !mbtns[0].disabled || mbtns[3].disabled) errors.push("nouzový přístup: porty " + mbtns.length);
      else {
        await mbtns[3].fire("click"); await tick();
        if (!byId["mng-body"].textContent.includes("Vybráno: ether4") || byId["mng-save"].disabled) errors.push("nouzový přístup: výběr portu");
        const n1 = requests.length;
        await byId["mng-save"].fire("click"); await tick();
        if (!requests.slice(n1).some((r) => r.startsWith("PUT") && r.endsWith("/mng-port")) || !byId["mng-dlg"].hidden) errors.push("nouzový přístup: uložení");
      }
      await byId["d-sheet"].fire("click"); await tick();
      const sh = byId["print-area"].textContent;
      if (!sh.includes("List nastavení zařízení") || !sh.includes("Zapoj notebook kabelem do portu ether4") || !sh.includes("MNG – nouzový přístup, chráněný")
          || !sh.includes("Kancelář (10)") || !sh.includes("ether1 → gw-praha") || /hesl[oa]:/i.test(sh)) errors.push("list nastavení: obsah");
      await byId["dt-ports"].fire("click");
      // quick search: sections by keyword (without diacritics) and devices by name
      byId["gs-in"].value = "kanaly"; await byId["gs-in"].fire("input");
      if (byId["gs-list"].hidden || byId["gs-list"].children.length !== 1) errors.push("hledání: sekce Wi-Fi " + byId["gs-list"].children.length);
      byId["gs-in"].value = "gw"; await byId["gs-in"].fire("input");
      if (byId["gs-list"].children.length < 1) errors.push("hledání: zařízení gw");
      byId["gs-in"].value = "xyzxyz"; await byId["gs-in"].fire("input");
      if (byId["gs-list"].children[0].className !== "muted") errors.push("hledání: nic nenalezeno");
      byId["gs-in"].value = ""; await byId["gs-in"].fire("input");
    }
    // port history: two days, port selection filters
    const ph = byId["d-ph"].children;
    if (ph.length !== 4 || ph[0].tagName !== "H4" || ph[1].children.length !== 2) errors.push("historie portů: " + ph.length);
    if (byId["d-ph-port"].children.length !== 3) errors.push("historie portů: výběr portu");
    byId["d-ph-port"].value = "ether2"; await byId["d-ph-port"].onchange();
    for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r));
    if (byId["d-ph"].children.length !== 4 || byId["d-ph-n"].textContent !== "(2 změny)") errors.push("historie portů: filtr portu");
    // firewall: zone matrix (WAN, LAN, GUEST + Router), click on a cell, switching to rules
    const fwT = byId["d-fw"].children[0];
    if (!fwT || fwT.className !== "fw-matrix" || fwT.children.length !== 4) errors.push("firewall: matice zón");
    else {
      const wanLan = fwT.children[1].children[2];
      if (!/fw-block/.test(wanLan.className)) errors.push("firewall: WAN→LAN musí být blokováno");
      await wanLan.fire("click");
      if (byId["d-fw-detail"].hidden || !byId["d-fw-detail-h"].textContent.includes("dstnat")) errors.push("firewall: detail buňky");
    }
    await byId["d-fw-views"].children[1].fire("click");
    if (byId["d-fw"].children[0].className !== "fw-rules" || byId["d-fw"].children[0].children.length !== 14)
      errors.push("firewall: tabulka pravidel");
    await byId["d-fw-views"].children[0].fire("click");
    const prow = byId["d-ports"].children[0];
    const pg = prow && prow.children[0];
    if (!pg || !/^port-group/.test(pg.className) || !pg.children.some((c) => /^port( |$)/.test(c.className)))
      errors.push("panel portů se nevykreslil");
    if (byId["d-traffic"].hidden) errors.push("graf celého zařízení se po otevření detailu nezobrazil");
    // switching port views
    const views = byId["d-ports-views"].children;
    if (views.length !== 6) errors.push("přepínač pohledů portů: " + views.length);
    // connected devices: icon + name above port 1 (camera), tooltip with IP
    const lbl = pg.children.find((c) => /^port-label above/.test(c.className));
    const dev = lbl && lbl.children.find((c) => /^dev/.test(c.className || ""));
    if (!dev || !/camera/.test(dev.children[0].attrs.class || "") || !lbl.title.includes("192.168.10.50"))
      errors.push("panel portů: chybí ikona připojeného zařízení");
    // port table: 4 physical ports (2 in a LACP bond), sorting by anomaly, profile, VLAN name
    if (byId["d-ptable-wrap"].hidden || byId["d-ptable-b"].children.length !== 4) errors.push("tabulka portů");
    // LACP bond below the port panel (ports 5 and 7 – not adjacent)
    if (!byId["d-ports"].textContent.includes("bond-mtc1") || !byId["d-ports"].textContent.includes("5, 7")) errors.push("chybí LACP bond pod porty");
    const ptxt = byId["d-ptable-b"].textContent;
    if (!ptxt.includes("AP trunk") || !ptxt.includes("vlan10-lan (10)") || !ptxt.includes("GW-centrala")) errors.push("tabulka portů: obsah " + ptxt);
    await byId["d-ptable-h"].children[2].fire("click");
    if (!byId["d-ptable-b"].children[0].textContent.includes("45")) errors.push("tabulka portů: řazení podle anomálie");
    await byId["d-ports-opts"].children[1].fire("click");
    if (!byId["d-ptable-wrap"].hidden) errors.push("přepínač tabulky portů");
    await byId["d-ports-opts"].children[1].fire("click");
    await views[5].fire("click");
    if (!byId["d-ports-legend"].textContent.includes("nejhorší port 45")) errors.push("pohled anomálií");
    await views[2].fire("click");
    if (!byId["d-ports"].children.some((c) => c.className === "vlan-row")) errors.push("pohled VLAN: chybí matice");
    if (byId["d-vlan-filter"].hidden) errors.push("pohled VLAN: chybí filtr");
    if (!byId["d-ports"].textContent.includes("192.168.10.0/24")) errors.push("pohled VLAN: chybí podsíť");
    await byId["d-ports-views"].children[3].fire("click");
    if (byId["d-ports"].children[0].className !== "port-row") errors.push("pohled PoE");
    await byId["d-ports-views"].children[0].fire("click");
    // chart switches: the Errors metric, received only
    await byId["tr-metric"].children[1].fire("click");
    await byId["tr-dir"].children[1].fire("click");
    const pl = byId["d-traffic-svg"].children.filter((c) => c.tagName === "POLYLINE").length;
    if (pl !== 1) errors.push("graf: po volbě RX čekána 1 křivka, je " + pl);
    await byId["tr-dir"].children[0].fire("click");
    await byId["tr-metric"].children[0].fire("click");
    // the interface list (diagnostics) now leads to the Ports section; the port editor is shared with the Ports section – tested directly
    ctx.__t.selectPortTraffic(byId["d-ifaces"].children[0].children[0].textContent);
    for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r));
    const lines = byId["d-traffic-svg"].children.filter((c) => c.tagName === "POLYLINE").length;
    if (byId["d-traffic"].hidden || lines !== 2) errors.push("graf provozu: čekány 2 křivky, je " + lines);
    if (byId["tr-scope"].children[1].disabled) errors.push("graf: po kliknutí na port má jít přepnout na port");
    for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r));
    if (byId["port-edit"].hidden) errors.push("editor portu se neotevřel");
    const pe = JSON.stringify(byId["port-edit"].textContent);
    // a monitored device: the controller does not change it – no "Použít", a way to take it over instead
    if (!pe.includes("Sledované zařízení controller nemění") || pe.includes("Použít") || pe.includes("Povolit správu"))
      errors.push("editor portu: sledované zařízení " + pe.slice(0, 160));
    // port profile: choosing "AP trunk" checks VLANs 10 and 40 and adds 50
    const find = (n, pred) => pred(n) ? n : (n.children || []).reduce((a, c) => a || (c instanceof El ? find(c, pred) : null), null);
    const prof = find(byId["port-edit"], (n) => n.className === "pe-prof");
    if (!prof || byId["port-edit"].children.indexOf(prof) > byId["port-edit"].children.findIndex((c) => c.className === "pe-grid"))
      errors.push("editor portu: výběr profilu chybí nebo je pod formulářem");
    else {
      const sel = prof.children[1];
      if (sel.children.length !== 3) errors.push("profil: čekány 3 volby");
      sel.value = "2"; await sel.fire("change");
      const checks = [];
      find(byId["port-edit"], (n) => { if (n.tagName === "INPUT" && n.type === "checkbox" && n.value) checks.push(n); return false; });
      const on = checks.filter((c) => c.checked).map((c) => c.value).join(",");
      const extra = find(byId["port-edit"], (n) => n.tagName === "INPUT" && n.placeholder && n.placeholder.startsWith("další VLAN"));
      if (on !== "10,40" || !extra || extra.value !== "50") errors.push(`profil: VLAN ${on} / ${extra && extra.value}`);
      if (prof.children[2].hidden) errors.push("profil: chybí tlačítko smazat");
    }
    if (!pe.includes("Uložit jako profil")) errors.push("editor portu: chybí uložení profilu");
    if (!pe.includes("Historie portu") || !pe.includes("linka dole")) errors.push("editor portu: chybí historie");
    await byId["tr-range"].children[2].fire("click");
    for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r));
    const l7 = byId["d-traffic-svg"].children.filter((c) => c.tagName === "POLYLINE").length;
    if (l7 !== 4) errors.push("graf 7 dní: čekány 2 křivky + 2 špičky, je " + l7);
    await byId["tr-range"].children[1].fire("click");
    for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r));
    // panel: ⋯ next to the name, the port overview leads to the Ports section, switching the section closes the panel
    {
      const tick = async () => { for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r)); };
      await ctx.__t.openDetail(api.gw); await tick();
      // panel: three tabs like UniFi – Overview (what wants attention), Statistics and history, Settings (functions, actions, management window)
      {
        const allP = (n, pred, out = []) => { if (pred(n)) out.push(n); for (const x of n.children || []) if (x instanceof El) allP(x, pred, out); return out; };
        await byId["dt-over"].fire("click"); await tick();
        if (!byId["d-attn"].textContent.includes("3 chyb") || !byId["d-attn"].textContent.includes("Logy →")) errors.push("panel: chce pozornost " + byId["d-attn"].textContent);
        await byId["dt-chg"].fire("click"); await tick(); await tick();
        if (byId["dp-chg"].hidden || !byId["d-stats"].textContent.includes("login failure")) errors.push("panel: statistiky a historie " + byId["d-stats"].textContent.slice(0, 80));
        await byId["dt-manage"].fire("click"); await tick();
        const acts = allP(byId["d-acts-list"], (n) => n.tagName === "BUTTON");
        if (!acts.length || !acts[0].textContent.includes("WinBox") || !/danger/.test(acts[acts.length - 1].className) || !acts.some((b) => b.textContent === "Restart"))
          errors.push("panel: akce v nastavení " + acts.map((b) => b.textContent));
        await byId["d-ctl-open"].fire("click"); await tick();
        if (byId["ctl-dlg"].hidden || !byId["ctl-dlg-body"].children.includes(byId["d-ctl-fold"])) errors.push("panel: okno řízení zařízení");
        await byId["ctl-x"].fire("click");
        await byId["dt-over"].fire("click"); await tick();
      }
      await byId["d-more"].fire("click");
      const items = byId["ctx"].children.filter((c) => /^ctx-item/.test(c.className || ""));
      const diag = items.find((c) => c.textContent.includes("Diagnostika zařízení"));
      if (byId["ctx"].hidden || !diag || !items.some((c) => c.textContent.includes("Časová osa"))) errors.push("panel: menu ⋯ " + byId["ctx"].textContent.slice(0, 120));
      else { await diag.fire("click"); if (byId["dp-diag"].hidden) errors.push("panel: diagnostika z menu ⋯"); }
      const allN = (n, pred, out = []) => { if (pred(n)) out.push(n); for (const x of n.children || []) if (x instanceof El) allN(x, pred, out); return out; };
      // Logs and diagnostics: from ⋯ a jump into the section with the device preselected
      {
        await byId["d-more"].fire("click");
        const li = byId["ctx"].children.find((c) => /^ctx-item/.test(c.className || "") && c.textContent.includes("Logy a diagnostika"));
        if (!li) errors.push("logy: položka v menu ⋯");
      }
      ctx.__t.showView("logs", true); await tick(); await tick();
      {
        const rows = allN(byId["lg-body"], (n) => n.tagName === "TR" && /lg-row/.test(n.className));
        if (rows.length !== 2 || !rows[0].textContent.includes("×2") || !rows[1].textContent.includes("pppoe-out1"))
          errors.push("logy: řádky a sloučení " + rows.map((r) => r.textContent.slice(0, 40)));
        if (!byId["lg-facets"].textContent.includes("Přihlášení") || !byId["lg-nolog"].textContent.includes("sw")) errors.push("logy: filtry a zařízení bez logů");
        if (!allN(byId["lg-tl"], (n) => n.tagName === "BUTTON" && /^itl-ev/.test(n.className)).length) errors.push("logy: časová osa");
        await rows[1].fire("click");
        const same = allN(byId["lg-body"], (n) => n.tagName === "BUTTON" && n.textContent === "Hledat stejný text")[0];
        if (!same) errors.push("logy: akce u řádku");
        else {
          const n0 = requests.length;
          await same.fire("click", { stopPropagation() {} }); await tick();
          if (!requests.slice(n0).some((r) => r.includes("/logs?lvl=err,warn&q=pppoe-out1"))) errors.push("logy: hledat stejný text " + requests.slice(n0));
        }
        if (byId["lgs-btn"]) errors.push("logy: nálezy patří do Firewallu");
        await byId["lgi-btn"].fire("click"); await tick(); await tick();
        if (!byId["lgi-body"].textContent.includes("VLAN rozhraní na fyzickém portu")) errors.push("logy: rozhraní a VLAN " + byId["lgi-body"].textContent.slice(0, 80));
        await byId["lgt-btn"].fire("click"); await tick();
        if (byId["lgt-dev"].children.length !== 2) errors.push("logy: nástroje – výběr zařízení");
      }
      await ctx.__t.openDetail(api.gw); await tick();
      // WinBox through the controller: from ⋯ → a dialog with a reason → a session with address, user, password and end
      {
        await byId["d-more"].fire("click");
        const wbi = byId["ctx"].children.find((c) => /^ctx-item/.test(c.className || "") && c.textContent.includes("WinBox přes controller"));
        if (!wbi) errors.push("winbox: položka v menu ⋯");
        else {
          await wbi.fire("click"); await tick();
          if (byId["wb-dlg"].hidden || byId["wb-ask"].hidden) errors.push("winbox: dialog s důvodem");
          byId["wb-reason"].value = "kontrola VPN";
          const n0 = requests.length;
          await byId["wb-open"].fire("click"); await tick();
          if (!requests.slice(n0).some((r) => r.startsWith("POST") && r.endsWith("/winbox")) || byId["wb-ses"].hidden
              || byId["wb-connect"].textContent !== "admin.test:40000" || byId["wb-pass"].textContent.includes("Pw")) errors.push("winbox: relace " + byId["wb-connect"].textContent);
          await byId["wb-show"].fire("click");
          if (byId["wb-pass"].textContent !== "Pw1234567890abcdefgh") errors.push("winbox: ukázat heslo");
          byId["wb-x"].fire("click");
        }
      }
      const all = (n, pred, out = []) => { if (pred(n)) out.push(n); for (const x of n.children || []) if (x instanceof El) all(x, pred, out); return out; };
      const tile = all(byId["d-quick"], (n) => n.tagName === "BUTTON" && /^pm-tile( |$)/.test(n.className))[0];
      if (!tile) errors.push("panel: přehled portů v rychlých údajích");
      else {
        await tile.fire("click"); await tick();
        if (!byId["detail"].hidden || !/active/.test(byId["nav-ports"].className)) errors.push("panel: klik na port → sekce Porty");
        // client MAC/IP in the port table → the Clients section with the client card
        const cl = all(byId["pm-body"], (n) => n.tagName === "A" && /^[0-9A-F]{2}:/.test(n.textContent))[0];
        if (!cl) errors.push("porty: MAC klienta jako odkaz");
        else {
          await cl.fire("click", { preventDefault() {}, stopPropagation() {} }); await tick(); await tick();
          if (!/active/.test(byId["nav-clients"].className) || byId["cl-dlg"].hidden) errors.push("porty: klik na klienta → Klienti " + byId["nav-clients"].className + byId["cl-dlg"].hidden);
          byId["cl-dlg"].hidden = true;
        }
      }
      await ctx.__t.openDetail(api.gw); await tick();
      await byId["nav-map"].fire("click"); await tick();
      if (!byId["detail"].hidden) errors.push("panel: přepnutí sekce v levém menu ho nezavřelo");
      await byId["nav-devices"].fire("click"); await tick();
    }
    const diffBtn = byId["d-backups"].children[0].children[4].children[0];
    if (diffBtn && diffBtn.onclick) await diffBtn.onclick();
    const diffShown = !byId["d-diff"].hidden;
    await ctx.__t.openDetail(api.sw);
    for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r));
    if (!byId["d-traffic-info"].textContent.includes("málo dat")) errors.push("prázdný graf: chybí hláška");
    await byId["d-vlan-plan"].fire("click");
    for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r));
    const steps = byId["d-vlan-steps"].children.length;
    console.log(JSON.stringify({ devRows, alertRows, plansN, topoEls, clientRows, wifiRows, diffShown, steps,
                                 title: byId["d-title"].textContent, vlan: byId["d-vlan-status"].textContent,
                                 requests: requests.length }));
  } catch (e) { errors.push(e.stack || String(e)); }
  if (errors.length) { console.error("CHYBY:\n" + errors.join("\n")); process.exit(1); }
  console.log("UI OK");
})();
