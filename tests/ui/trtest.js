// Překlad textů složených serverem (trServer/trDeep v app.js) nad skutečným anglickým slovníkem.
// Spuštění: node trtest.js app.js en.json
const fs = require("fs"), vm = require("vm");
const src = fs.readFileSync(process.argv[2], "utf8");
const dict = JSON.parse(fs.readFileSync(process.argv[3], "utf8")).strings;
const head = src.slice(0, src.indexOf("\nlet csrf"));
const ctx = vm.createContext({ window: { MTC_DICT: dict } });
vm.runInContext(head + "\n;globalThis.__tr = { trServer, trDeep };", ctx);
const { trServer, trDeep } = ctx.__tr;
const errors = [];
const eq = (got, want) => { if (got !== want) errors.push(`čekáno „${want}“, je „${got}“`); };
const cz = /[áčďéěíňóřšťúůýž]/i;

// přesná shoda a šablona s hodnotou
eq(trServer("skupina neexistuje"), "the group does not exist");
eq(trServer("skupina „Tiskárny“ už existuje"), "group “Tiskárny” already exists");
// hodnota šablony se překládá také (vnořená hláška)
eq(trServer("převzetí nelze: lokalita nemá záměr"), "takeover not possible: the site has no intent");
// výčet oddělený středníkem jde po položkách
eq(trServer("neplatná MAC; skupina neexistuje"), "invalid MAC; the group does not exist");
// velké písmeno na začátku
eq(trServer("Skupina neexistuje"), "The group does not exist");
// víc hodnot, pořadí zástupných znaků v překladu se může lišit
eq(trServer("AP-1: v pásmu 5 GHz by bylo 9 SSID – nejvýš 8"), "AP-1: there would be 9 SSIDs in the 5 GHz band – at most 8");
// text, který ve slovníku není (jméno zařízení, data uživatele), zůstává
eq(trServer("SW-Velín"), "SW-Velín");
eq(trServer("Kancelář 2. patro"), "Kancelář 2. patro");
// jméno zadané uživatelem uvnitř šablony zůstává, i když je stejné slovo ve slovníku
eq(trServer("nová VLAN 30 (Kamery)"), "new VLAN 30 (Kamery)");
eq(trServer("na zařízení se něco stalo a nikdo neví co"), "na zařízení se něco stalo a nikdo neví co");
// trDeep překládá jen pole s textem serveru, ne data
const o = trDeep({ detail: "plán neexistuje", name: "plán neexistuje", items: [{ message: "zařízení není online", note: "zařízení není online" }],
                   warnings: ["všechny porty jsou trunky"] });
eq(o.detail, "the plan does not exist"); eq(o.name, "plán neexistuje");
eq(o.items[0].message, "the device is not online"); eq(o.items[0].note, "zařízení není online");
eq(o.warnings[0], "all ports are trunks");
// každý klíč bez hodnot se přeloží sám na sebe; šablony s ukázkovými hodnotami nenechají český text
let bad = 0;
for (const [k, v] of Object.entries(dict)) {
  if (!/\{\d+\}/.test(k)) continue;
  const sample = k.replace(/\{(\d+)\}/g, (m, i) => "X" + i);
  const out = trServer(sample);
  if (cz.test(out) && !cz.test(v) && bad++ < 10) errors.push(`šablona se nepřeložila: ${k} → ${out}`);
}
const t0 = Date.now();
for (let i = 0; i < 2000; i++) trServer("text, který ve slovníku není číslo " + i);
if (Date.now() - t0 > 3000) errors.push("překlad neznámého textu je pomalý: " + (Date.now() - t0) + " ms");
if (errors.length) { console.error("CHYBY:\n" + errors.join("\n")); process.exit(1); }
console.log("TR OK");
