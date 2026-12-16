// VPN invitation: verification code → the key and the PSK are created here (wgkit.js), the controller gets only the public key and the PSK.
"use strict";
(function () {
  const $ = (id) => document.getElementById(id);
  // the server chose the language by the browser and embedded only the texts of this page (mtc-i18n); Czech = source and key
  let D = {};
  try { D = JSON.parse(($("mtc-i18n") || {}).textContent || "{}"); } catch (_e) { D = {}; }
  const __ = (s) => D[s] || s;
  const tw = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let n = tw.nextNode(); n; n = tw.nextNode()) {
    const k = n.nodeValue.replace(/\s+/g, " ").trim();
    if (k && D[k]) n.nodeValue = n.nodeValue.replace(/^(\s*)[\s\S]*?(\s*)$/, (_m, a, b) => a + D[k] + b);
  }
  for (const e of document.querySelectorAll("[placeholder],[title]")) {
    for (const a of ["placeholder", "title"]) if (e.getAttribute(a) && D[e.getAttribute(a)]) e.setAttribute(a, D[e.getAttribute(a)]);
  }
  document.title = __(document.title);
  $("who").textContent = $("who").dataset.name || "";
  const token = location.pathname.split("/").pop();
  let conf = null, name = "vpn";
  function fail(t) { const e = $("err"); e.textContent = t; e.hidden = false; $("go").disabled = false; }
  async function go() {
    const code = $("code").value.trim();
    if (!/^\d{6}$/.test(code)) { fail(__("Kód má 6 číslic.")); return; }
    if (!window.wgkit) { fail(__("Stránka se nenačetla celá – obnov ji.")); return; }
    $("go").disabled = true; $("err").hidden = true;
    const k = window.wgkit.keypair();
    let r;
    try {
      const resp = await fetch(location.pathname, { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code, public_key: k.publicKey, psk: k.psk }) });
      r = await resp.json();
      if (!resp.ok) { fail(r.detail || __("Nepovedlo se.")); return; }
    } catch (_e) { fail(__("Spojení se nepovedlo – zkus to znovu.")); return; }
    if (!r.server_public_key) { fail(__("Server VPN ještě není připravený – zkus to za pár minut znovu s novým odkazem.")); return; }
    conf = ["[Interface]", `PrivateKey = ${k.privateKey}`, `Address = ${r.address}/32`, `DNS = ${r.dns}`, `MTU = ${r.mtu}`, "",
      "[Peer]", `PublicKey = ${r.server_public_key}`, `PresharedKey = ${k.psk}`, `AllowedIPs = ${r.allowed.join(", ")}`,
      `Endpoint = ${r.endpoint}`, "PersistentKeepalive = 25", ""].join("\n");
    name = (r.slug || "vpn").slice(0, 30);
    const m = window.wgkit.qrMatrix(conf), n = m.length, q = 4, cv = $("qr"), sc = Math.floor(cv.width / (n + 2 * q));
    const g = cv.getContext("2d");
    g.fillStyle = "#fff"; g.fillRect(0, 0, cv.width, cv.height); g.fillStyle = "#000";
    const off = Math.floor((cv.width - (n + 2 * q) * sc) / 2);
    m.forEach((row, y) => row.forEach((on, x) => { if (on) g.fillRect(off + (x + q) * sc, off + (y + q) * sc, sc, sc); }));
    $("step1").hidden = true; $("step2").hidden = false;
  }
  $("go").addEventListener("click", go);
  $("code").addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
  $("dl").addEventListener("click", () => {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([conf], { type: "text/plain" })); a.download = name + ".conf"; a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  });
})();
