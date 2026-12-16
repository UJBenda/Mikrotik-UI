"""Wi-Fi of managed sites (F5b): CAPsMAN on one managed device, APs as CAPs.

- Wi-Fi networks (SSIDs) are bound to the intent networks (VLANs); the password is in the DB only encrypted and the
  plan script stores only a placeholder token MTCPSK<id>, the real password is substituted only on delivery to the
  device (services.render_command).
- Manager: `mtc-*` objects (comment "mtc") are replaced as a whole on every deployment – a Wi-Fi change cannot
  interrupt management (APs are wired), hence no revert.
- AP radios are provisioned by radio-mac: a master configuration per radio (channel from the channel plan), further
  SSIDs as slave configurations.
- Roaming: 802.11r (FT, FT over DS) – works only between APs of one CAPsMAN instance; 802.11k/v via steering (rrm, wnm).

Only pure functions, everything into the script via routeros.q().
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from . import channels, regional, txpower
from .routeros import q

TOKEN_RE = re.compile(r"MTCPSK([0-9a-f]{32})")
STEERING = "mtc-steer"


def token(ssid_id: str) -> str:
    return "MTCPSK" + str(ssid_id).replace("-", "")


def _rows(inv: dict, key: str) -> list[dict]:
    v = inv.get(key)
    return [r for r in v if isinstance(r, dict)] if isinstance(v, list) else []


def _true(v: Any) -> bool:
    return str(v).lower() in ("true", "yes")


def _std(bands: list[str], band: str) -> str:
    """The highest radio standard in a band: 5ghz-ax > ac > n > a; 2ghz-ax > n > g."""
    prefix = "2ghz" if band == "2.4" else "5ghz"
    order = ["ax", "ac", "n", "a"] if band == "5" else ["ax", "n", "g"]
    have = {b.split("-", 1)[1] for b in bands if b.startswith(prefix + "-")}
    for o in order:
        if o in have:
            return f"{prefix}-{o}"
    return f"{prefix}-n"


def radios(inv: dict) -> list[dict]:
    """Device radios with the new wifi package: [{interface, mac, band, std}]."""
    out = []
    for r in _rows(inv, "wifi_radios"):
        bands = [b for b in str(r.get("bands") or "").split(",") if b]
        mac = str(r.get("radio-mac") or "").upper()
        if not mac or not bands:
            continue
        band = "5" if any(b.startswith("5ghz") for b in bands) else "2.4" if any(b.startswith("2ghz") for b in bands) else None
        if band:
            out.append({"interface": str(r.get("interface") or ""), "mac": mac, "band": band, "std": _std(bands, band)})
    if out:
        return sorted(out, key=lambda r: r["interface"])
    # an older listing without /interface/wifi/radio: only radios with a fixed known band
    for w in _rows(inv, "wifi"):
        if w.get("master-interface") or _true(w.get("dynamic")):
            continue
        b = str(w.get("channel.band") or "")
        mac = str(w.get("radio-mac") or w.get("mac-address") or "").upper()
        if mac and b[:1] in ("2", "5"):
            band = "2.4" if b.startswith("2") else "5"
            out.append({"interface": str(w.get("default-name") or w.get("name")), "mac": mac, "band": band,
                        "std": b if re.fullmatch(r"[25]ghz-[a-z]+", b) else _std([], band)})
    return sorted(out, key=lambda r: r["interface"])


def supports_wifi(inv: dict) -> bool | None:
    """True = radios with the wifi package (wifi-qcom / wifi-qcom-ac), False = only old wireless, None = no radios."""
    if _rows(inv, "wifi") or _rows(inv, "wifi_radios"):
        return True
    if _rows(inv, "wireless"):
        return False
    return None


def _monitor(inv: dict) -> dict[str, dict]:
    return {str(m.get("name")): m for m in _rows(inv, "wifi_monitor")}


def site_radios(aps: list[dict], invs: dict[str, dict], skip: set[tuple[str, str]] | None = None) -> list[dict]:
    """Site AP radios in the shape for channels.plan (+ mac, std). `skip` = wireless link radios (ptmp.backbone)
    – those are not retuned and get no SSID."""
    out = []
    for d in aps:
        inv = invs.get(str(d["id"]), {})
        mon = _monitor(inv)
        clients: dict[str, int] = {}
        for c in _rows(inv, "wifi_clients"):
            clients[str(c.get("interface"))] = clients.get(str(c.get("interface")), 0) + 1
        sig = txpower.signals(inv)
        for r in radios(inv):
            if skip and (str(d["id"]), r["interface"]) in skip:
                continue
            f_now, w_now = channels.parse_channel((mon.get(r["interface"]) or {}).get("channel"))
            out.append({"device_id": str(d["id"]), "device": d.get("identity") or d.get("serial"),
                        "interface": r["interface"], "mac": r["mac"], "std": r["std"],
                        "band": "2ghz" if r["band"] == "2.4" else "5ghz", "freq_now": f_now, "width_now": w_now,
                        "frequency": "auto", "driver": "wifi", "running": True, "disabled": False,
                        "clients": clients.get(r["interface"], 0), "signals": sig.get(r["interface"], [])})
    return out


def _width_arg(w: int, band: str) -> str:
    if band == "2.4":
        return "20mhz"
    return {20: "20mhz", 40: "20/40mhz", 80: "20/40/80mhz"}[w]


def _applies(s: dict, r: dict, band: str) -> bool:
    """Is the SSID broadcast on this radio? (band, AP group)"""
    if band not in s["bands"].split(","):
        return False
    groups = s.get("groups") or []
    return not groups or r.get("group") in groups


def manager(ssids: list[dict], site_radio_list: list[dict], policy: dict, *, host_has_radios: bool,
            rf: dict | None = None) -> dict:
    """CAPsMAN configuration: {script, summary, radios, notes, blockers, config_map, channel_plan}.

    ssids: [{id, ssid, vlan_id, bands, isolation, ft, enabled, groups, ppsk: [{name, vlan_id}]}] – without passwords.
    Radios: + group (AP group), chip (ax / ac).

    Client VLANs are not handled by the datapath (802.11ac cannot do it), but by the mtc-wifi-vlan script on the AP by
    MAC (cap_vlan_script) – the same for ax and ac. Multiple passwords (multi-passphrase) only on ax (wifi-qcom): on ac a
    client with a VLAN password would not connect, so such an SSID is not broadcast there."""
    blockers: list[str] = []
    notes: list[str] = []
    active = [s for s in ssids if s.get("enabled")]
    if not active:
        blockers.append("žádná zapnutá Wi-Fi síť (SSID)")
    plan = channels.plan(site_radio_list, max_width=int(policy.get("max_width") or 80), dfs=bool(policy.get("dfs", True)))
    by_radio = {(i["device_id"], i["interface"]): i for i in plan["items"]}
    tx_mode = policy.get("tx_power") or "balanced"
    tx = txpower.plan(site_radio_list, tx_mode)
    country = policy.get("country") or regional.country()
    lines = [
        "# Wi-Fi lokality - objekty controlleru se nahradi cele",
        '/interface wifi provisioning remove [find comment="mtc"]',
        '/interface wifi configuration remove [find comment="mtc"]',
        '/interface wifi channel remove [find comment="mtc"]',
        ':do { /interface wifi security multi-passphrase remove [find comment="mtc"] } on-error={}',
        '/interface wifi security remove [find comment="mtc"]',
        '/interface wifi datapath remove [find comment="mtc"]',
        '/interface wifi steering remove [find comment="mtc"]',
    ]
    steering = bool(policy.get("steering", True))
    if steering:
        # steering (802.11k/v) is an add-on: when RouterOS cannot do it, Wi-Fi must run without it
        lines.append(f':do {{ /interface wifi steering add name="{STEERING}" rrm=yes wnm=yes comment="mtc" }} '
                     'on-error={ :log warning "mtc: steering (802.11k/v) se nepodarilo nastavit" }')
    names: dict[str, int] = {}
    config_map: dict[str, str] = {}
    for n, s in enumerate(active, 1):
        names[s["id"]] = n
        ft = "ft=yes ft-over-ds=yes" if s.get("ft", True) else "ft=no"
        pp = s.get("ppsk") or []
        if pp:
            # multiple passwords: WPA2-PSK only (multi-passphrase cannot do WPA3); the main password = the SSID VLAN
            lines.append(f'/interface wifi security add name="mtc-sec{n}" authentication-types=wpa2-psk '
                         f'passphrase={token(s["id"])} multi-passphrase-group="mtc-mp{n}" {ft} comment="mtc"')
            for k, e in enumerate(pp):
                lines.append(f'/interface wifi security multi-passphrase add group="mtc-mp{n}" '
                             f'passphrase={ppsk_token(s["id"], k)} vlan-id={int(e["vlan_id"])} comment="mtc"')
        else:
            lines.append(f'/interface wifi security add name="mtc-sec{n}" authentication-types=wpa2-psk,wpa3-psk '
                         f'passphrase={token(s["id"])} {ft} management-protection=allowed comment="mtc"')
        # without bridge and vlan-id: the mtc-wifi-vlan script on the AP puts the interface into the bridge with the VLAN (by MAC)
        lines.append(f'/interface wifi datapath add name="mtc-dp{n}" client-isolation={"yes" if s.get("isolation") else "no"} '
                     'comment="mtc"')
        lines.append(f'/interface wifi configuration add name="mtc-s{n}" ssid={q(s["ssid"])} country={q(country)} '
                     f'mode=ap security="mtc-sec{n}" datapath="mtc-dp{n}" comment="mtc"')
        config_map[f"mtc-s{n}"] = s["id"]
    radio_rows = []
    for r in site_radio_list:
        band = "2.4" if r["band"].startswith("2") else "5"
        here = [s for s in active if _applies(s, r, band)]
        mine = [s for s in here if not s.get("ppsk") or r.get("chip") == "ax"]
        skipped = [s["ssid"] for s in here if s not in mine]
        if skipped:
            notes.append(f"{r['device']} {r['interface']}: {', '.join(skipped)} se nevysílá – více hesel s VLAN "
                         "umí jen ax (wifi-qcom)")
        it = by_radio.get((r["device_id"], r["interface"]))
        mac = r["mac"]
        key = mac.replace(":", "").lower()
        if not mine:
            notes.append(f"{r['device']} {r['interface']}: v pásmu {band} GHz žádné SSID pro tuto skupinu – rádio mlčí")
            continue
        if len(mine) > intent_hard():
            blockers.append(f"{r['device']} {r['interface']}: {len(mine)} SSID v pásmu {band} GHz – nejvýš {intent_hard()}")
        elif len(mine) > 4:
            notes.append(f"{r['device']} {r['interface']}: {len(mine)} SSID v pásmu {band} GHz – nad 4 klesá "
                         "propustnost (každé SSID vysílá beacony)")
        freq, width = (it["new"]["freq"], it["new"]["width"]) if it else (None, 20)
        # optimization by measurement (rfopt) takes precedence over the plan by AP count
        from . import rfopt

        pin = rfopt.pin_for(rf, r["device_id"], r["interface"], band, policy)
        if pin:
            freq, width = pin["freq"], pin["width"]
            if it:
                it["new"] = {"freq": freq, "channel": channels.chan(freq), "width": width, "dfs": freq in channels.DFS}
                it["change"] = it["now"]["freq"] != freq or it["now"]["width"] != width
                it["reasons"] = ["optimalizace podle měření okolí"] if it["change"] else []
        ch = f'/interface wifi channel add name="mtc-ch-{key}" band={r["std"]} width={_width_arg(width, band)}'
        if freq:
            ch += f" frequency={int(freq)}"
        if band == "5" and not policy.get("dfs", True):
            ch += " skip-dfs-channels=all"
        lines.append(ch + ' comment="mtc"')
        first, rest = mine[0], mine[1:]
        n1 = names[first["id"]]
        tp = (tx.get((r["device_id"], r["interface"])) or {}).get("tx_power")
        tp_why = (tx.get((r["device_id"], r["interface"])) or {}).get("reason")
        if pin and "tx" in pin:
            tp, tp_why = pin["tx"], "optimalizace podle měření okolí"
        txa = f" tx-power={int(tp)}" if tp is not None else ""
        lines.append(f'/interface wifi configuration add name="mtc-r-{key}" ssid={q(first["ssid"])} country={q(country)} '
                     f'mode=ap security="mtc-sec{n1}" datapath="mtc-dp{n1}" '
                     f'channel="mtc-ch-{key}"{txa} comment="mtc"')
        config_map[f"mtc-r-{key}"] = first["id"]
        slaves = ",".join(f"mtc-s{names[s['id']]}" for s in rest)
        lines.append(f"/interface wifi provisioning add radio-mac={mac} action=create-dynamic-enabled "
                     f'master-configuration="mtc-r-{key}"' + (f' slave-configurations="{slaves}"' if slaves else "")
                     + ' comment="mtc"')
        radio_rows.append({"device_id": r["device_id"], "device": r["device"], "interface": r["interface"], "band": band,
                           "group": r.get("group"), "chip": r.get("chip"), "ssids": [s["ssid"] for s in mine],
                           "skipped": skipped, "channel": channels.chan(freq) if freq else None, "width": width,
                           "tx_power": tp, "tx_reason": tp_why, "optimized": bool(pin)})
    if steering:
        lines.append(f':do {{ /interface wifi configuration set [find comment="mtc"] steering="{STEERING}" }} on-error={{}}')
    lines += [
        '/interface wifi capsman set enabled=yes interfaces=bridge upgrade-policy=none require-peer-certificate=no',
    ]
    if host_has_radios:
        # the manager's own radios are controlled by the same CAPsMAN (verify in the lab)
        lines.append(':do { /interface wifi cap set enabled=yes caps-man-addresses=127.0.0.1 lock-to-caps-man=yes } on-error={}')
    lines.append(":do { /interface wifi radio provision [find] } on-error={}")
    if not site_radio_list:
        notes.append("žádné AP s rolí AP + switch – CAPsMAN se nastaví, rádia přibudou po převzetí AP")
    notes += plan.get("notes", [])
    summary = (f"Wi-Fi: {len(active)} SSID ({', '.join(s['ssid'] for s in active)}), {len(radio_rows)} rádií"
               + (f", kolize {plan['before']} → {plan['after']}" if plan.get("before") is not None else ""))
    return {"script": "\n".join(lines) + "\n", "summary": summary, "radios": radio_rows, "notes": notes,
            "blockers": blockers, "channel_plan": plan, "config_map": config_map}


def intent_hard() -> int:
    from .intent import HARD_SSIDS_PER_RADIO

    return HARD_SSIDS_PER_RADIO


def ppsk_token(ssid_id: str, idx: int) -> str:
    return f"MTCMP{str(ssid_id).replace('-', '')}X{int(idx)}"


PPSK_RE = re.compile(r"MTCMP([0-9a-f]{32})X(\d{1,5})")


def fill_secrets(script: str, psk_for, ppsk_for=None) -> str:
    """Substitutes passwords for tokens (on delivery to the device).
    psk_for(ssid_hex) → SSID password; ppsk_for(ssid_hex, index) → multi-passphrase password."""
    def rep(m: re.Match) -> str:
        psk = psk_for(m.group(1))
        if not psk:
            raise ValueError("heslo SSID chybí")
        return q(psk)

    def rep_mp(m: re.Match) -> str:
        psk = ppsk_for(m.group(1), int(m.group(2))) if ppsk_for else None
        if not psk:
            raise ValueError("heslo multi-passphrase chybí")
        return q(psk)

    # a single pass: a substituted password is not searched again (a password can look like a token)
    return re.sub(f"{TOKEN_RE.pattern}|{PPSK_RE.pattern}",
                  lambda m: rep(TOKEN_RE.fullmatch(m.group(0))) if m.group(1) else rep_mp(PPSK_RE.fullmatch(m.group(0))),
                  script)


# --- radio VLANs on the AP by MAC (independent of interface names) ---------------------------------------

def cap_table(host_inv: dict, ap_inv: dict, config_map: dict[str, str], ssids: dict[str, dict]) -> list[dict]:
    """Interfaces of this AP (by MAC) → VLAN: [{mac, ssid, pvid, tagged}].

    CAPsMAN (the host) knows which configuration (and thus SSID) each remote interface has; the AP knows only the MAC.
    Interface names on the AP change (wifi3/wifi4…), MACs do not."""
    macs = {str(w.get("mac-address") or "").upper() for w in _rows(ap_inv, "wifi")} - {""}
    by_ssid_name = {s["ssid"]: sid for sid, s in ssids.items()}
    out: dict[str, dict] = {}
    for w in _rows(host_inv, "wifi"):
        mac = str(w.get("mac-address") or "").upper()
        if mac not in macs:
            continue
        cfg = str(w.get("configuration") or "")
        sid = config_map.get(cfg) or by_ssid_name.get(str(w.get("configuration.ssid") or w.get("ssid") or ""))
        s = ssids.get(sid or "")
        if not s:
            continue
        tagged = sorted({int(e["vlan_id"]) for e in (s.get("ppsk") or [])} - {int(s["vlan_id"])})
        out[mac] = {"mac": mac, "ssid": s["ssid"], "pvid": int(s["vlan_id"]), "tagged": tagged}
    return sorted(out.values(), key=lambda e: e["mac"])


VLAN_SCRIPT = "mtc-wifi-vlan"


def table_sha(table: list[dict]) -> str:
    return hashlib.sha256(json.dumps(table, sort_keys=True).encode()).hexdigest()[:12]


def cap_vlan_source(table: list[dict]) -> str:
    """Source of the script on the AP: every Wi-Fi interface (found by MAC) into the bridge with its SSID's VLAN,
    tagged into the VLANs from multiple passwords; ports of mtc-wifi interfaces that are not in the table are removed."""
    if any(not re.fullmatch(r"[0-9A-F]{2}(:[0-9A-F]{2}){5}", e["mac"]) for e in table):
        raise ValueError("neplatná MAC")
    pairs = ";".join(f'"{e["mac"]}"="{int(e["pvid"])}|{",".join(str(int(v)) for v in e["tagged"])}"' for e in table)
    arr = f"{{{pairs}}}" if table else '[:toarray ""]'
    return f""":local t {arr}
:local keep [:toarray ""]
:foreach i in=[/interface wifi find] do={{
  :local n [/interface wifi get $i name]
  :local m [/interface wifi get $i mac-address]
  :local e ($t->$m)
  :if ([:len $e] > 0) do={{
    :set keep ($keep, $n)
    :local p [:tonum [:pick $e 0 [:find $e "|"]]]
    :local tg [:pick $e ([:find $e "|"] + 1) [:len $e]]
    :local bp [/interface bridge port find where interface=$n bridge=bridge dynamic=no]
    :if ([:len $bp] = 0) do={{
      :do {{ /interface bridge port add bridge=bridge interface=$n pvid=$p frame-types=admit-all comment="mtc-wifi" }} on-error={{ :log warning ("mtc: " . $n . " nejde do bridge") }}
    }} else={{
      :if ([/interface bridge port get ($bp->0) pvid] != $p) do={{ /interface bridge port set ($bp->0) pvid=$p }}
    }}
    :if ([:len $tg] > 0) do={{
      :foreach v in=[:toarray $tg] do={{
        :local bv [/interface bridge vlan find where bridge=bridge vlan-ids=$v dynamic=no]
        :if ([:len $bv] > 0) do={{
          :local cur [/interface bridge vlan get ($bv->0) tagged]
          :if ([:typeof [:find $cur $n]] = "nil") do={{ /interface bridge vlan set ($bv->0) tagged=($cur, $n) }}
        }}
      }}
    }}
  }}
}}
:foreach b in=[/interface bridge port find where comment="mtc-wifi"] do={{
  :if ([:typeof [:find $keep [/interface bridge port get $b interface]]] = "nil") do={{ /interface bridge port remove $b }}
}}
"""


def cap_vlan_body(table: list[dict]) -> str:
    """Installation of the mtc-wifi-vlan script (runs after boot and every 20 s) and the first run."""
    from .routeros import SCRIPT_POLICY, q_source

    sha = table_sha(table)
    return (f'/system scheduler remove [find name="{VLAN_SCRIPT}"]\n'
            f'/system script remove [find name="{VLAN_SCRIPT}"]\n'
            f'/system script add name="{VLAN_SCRIPT}" policy={SCRIPT_POLICY} comment="mtc-wifi:{sha}" '
            f"source={q_source(cap_vlan_source(table))}\n"
            f'/system scheduler add name="{VLAN_SCRIPT}" interval=20s start-date=[/system clock get date] start-time=00:00:00 '
            f'policy={SCRIPT_POLICY} comment="mtc" on-event="/system script run {VLAN_SCRIPT}"\n'
            f"/system script run {VLAN_SCRIPT}\n")


def installed_table_sha(inv: dict) -> str | None:
    for sc in _rows(inv, "scripts"):
        if str(sc.get("name")) == VLAN_SCRIPT:
            c = str(sc.get("comment") or "")
            return c.split(":", 1)[1] if c.startswith("mtc-wifi:") else ""
    return None


def table_basis(inv: dict) -> str:
    """Base of the wifitable plan: fingerprint of the installed table ("nothing" too) – 64 characters like other bases."""
    return hashlib.sha256(str(installed_table_sha(inv)).encode()).hexdigest()


def cap_body(manager_identity: str) -> str:
    """CAP settings on a managed AP: looks for CAPsMAN on the bridge (management) and sticks only to ours."""
    return (f"/interface wifi cap set enabled=yes discovery-interfaces=bridge caps-man-names={q(manager_identity)} "
            # slaves-static: the SSID virtual interfaces stay (stable MACs) and the mtc-wifi-vlan script puts them into the bridge
            "lock-to-caps-man=yes slaves-static=yes\n"
            # physical radios must be controlled by CAPsMAN (after a reset without defconf they are "local" and the default configuration turns them off)
            ':do { /interface wifi set [find where default-name~"^wifi" and !master-interface] '
            # without datapath.bridge: the dynamic port could not be configured – the port in the bridge is made by the mtc-wifi-vlan script
            "configuration.manager=capsman disabled=no } on-error={}\n")


def radios_need_capsman(inv: dict) -> bool:
    """A physical radio not controlled by CAPsMAN (manager local) or turned off."""
    for w in _rows(inv, "wifi"):
        if w.get("master-interface") or _true(w.get("dynamic")) or not str(w.get("default-name") or "").startswith("wifi"):
            continue
        if str(w.get("configuration.manager") or "local") not in ("capsman", "capsman-or-local") or _true(w.get("disabled")):
            return True
    return False


def basis(inv: dict) -> str:
    keep = {k: inv.get(k) for k in ("wifi_capsman", "wifi_prov")}
    return hashlib.sha256(json.dumps(keep, sort_keys=True, default=str).encode()).hexdigest()
