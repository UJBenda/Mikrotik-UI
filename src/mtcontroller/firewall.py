"""Firewall jako zone-based firewall UniFi (zatím jen čtení).

Zóna = seznam rozhraní (/interface list, např. LAN, WAN, GUEST). Matice zón
ukazuje pro každou dvojici zdroj → cíl (chain forward) a zdroj → router
(chain input), co se stane s NOVÝM spojením: první pravidlo, které pro dvojici
platí bez dalších podmínek, rozhodne (accept → povoleno, drop/reject → blokováno);
pravidla s podmínkou (port, protokol, adresa, čas…) před ním jsou výjimky.
Bez rozhodujícího pravidla platí výchozí accept RouterOS. Skoky (jump) do vlastních řetězců se procházejí
(`_cell`), seznamy rozhraní skládané přes include/exclude se rozvinou (`zones`).

Návratový provoz (connection-state=established,related) a zahazování invalid
se do matice nepočítají – ukazují se zvlášť, stejně jako v UniFi.
"""

from __future__ import annotations

import ipaddress
from typing import Any

BUILTIN = {"all", "none", "dynamic", "static"}
SKIP_ACTIONS = {"passthrough", "log", "add-src-to-address-list", "add-dst-to-address-list", "fasttrack-connection"}
ALLOW, BLOCK = {"accept"}, {"drop", "reject", "tarpit"}
# podmínky, které z pravidla dělají výjimku (neplatí pro celou dvojici zón)
COND_KEYS = ("protocol", "src-port", "dst-port", "port", "src-address", "src-address-list", "dst-address",
             "dst-address-list", "dst-address-type", "src-address-type", "time", "ipsec-policy", "connection-mark",
             "packet-mark", "routing-mark", "src-mac-address", "layer7-protocol", "content", "icmp-options",
             "tcp-flags", "limit", "connection-limit", "hotspot", "in-bridge-port", "out-bridge-port")


def _rows(inv: dict, key: str) -> list[dict]:
    v = inv.get(key)
    return [r for r in v if isinstance(r, dict)] if isinstance(v, list) else []


def _true(v: Any) -> bool:
    return str(v).lower() in ("true", "yes")


def zones(inv: dict) -> tuple[list[str], dict[str, list[str]]]:
    names = [str(z.get("name")) for z in _rows(inv, "if_lists")
             if z.get("name") and str(z.get("name")) not in BUILTIN and not _true(z.get("builtin"))]
    members: dict[str, list[str]] = {z: [] for z in names}
    for m in _rows(inv, "if_list_members"):
        if _true(m.get("disabled")) or str(m.get("list")) not in members:
            continue
        members[str(m["list"])].append(str(m.get("interface")))
    # člen může být i další seznam – rozvinout o jednu úroveň
    for z, ifs in members.items():
        extra = [i for x in ifs if x in members for i in members[x]]
        members[z] = sorted(set([i for i in ifs if i not in members] + extra))
    # skládání seznamů: include=LAN,GUEST přidá jejich členy, exclude=… je ubere (jedna úroveň, jako v RouterOS)
    base = {z: set(m) for z, m in members.items()}
    for z in _rows(inv, "if_lists"):
        name = str(z.get("name") or "")
        if name not in members:
            continue
        inc = {i for x in str(z.get("include") or "").split(",") if x.strip() in base for i in base[x.strip()]}
        exc = {i for x in str(z.get("exclude") or "").split(",") if x.strip() in base for i in base[x.strip()]}
        if inc or exc:
            members[name] = sorted((base[name] | inc) - exc)
    return names, members


# --- kam pravidlo míří: zóny podle seznamu rozhraní, rozhraní, adresy i address-listu ---------------------------
# Úroveň shody pravidla se zónou: FULL = pravidlo pokrývá celou zónu, PART = jen její část (jedno rozhraní z více,
# jedna adresa z podsítě), 0 = zóny se netýká. Podmínky na jedné straně se kombinují jako průnik (minimum).
FULL, PART = 2, 1
SIDE_KEYS = {"in": ("in-interface-list", "in-interface", "src-address", "src-address-list"),
             "out": ("out-interface-list", "out-interface", "dst-address", "dst-address-list")}
LOCATION_KEYS = {k for ks in SIDE_KEYS.values() for k in ks}


def _nets(value: Any) -> list:
    """Adresa pravidla (IP, CIDR, rozsah a–b) → seznam sítí; IPv6 a jména se přeskočí."""
    out = []
    for part in str(value or "").split(","):
        part = part.strip()
        try:
            if "-" in part:
                a, b = part.split("-", 1)
                out.extend(ipaddress.summarize_address_range(ipaddress.IPv4Address(a.strip()), ipaddress.IPv4Address(b.strip())))
            elif part:
                out.append(ipaddress.IPv4Network(part, strict=False))
        except (ValueError, TypeError):
            continue
    return out


class Ctx:
    """Co je o zónách potřeba vědět k zařazení pravidla: členové, podsítě, rozhraní k internetu, address-listy."""

    def __init__(self, inv: dict, zl: list[str], members: dict[str, list[str]]):
        self.zones, self.members = zl, members
        by_if: dict[str, list] = {}
        for a in _rows(inv, "addresses"):
            if _true(a.get("disabled")) or not a.get("interface"):
                continue
            by_if.setdefault(str(a["interface"]), []).extend(_nets(a.get("address")))
        self.znets = {z: [n for i in members.get(z, []) for n in by_if.get(i, [])] for z in zl}
        wan_if = set()
        for r in _rows(inv, "routes_default"):
            for key in ("immediate-gw", "gateway"):
                v = str(r.get(key) or "")
                if "%" in v:
                    wan_if.add(v.split("%", 1)[1])
            gw = str(r.get("gateway") or "").split(",")[0].strip()
            if gw and "%" not in gw and not _true(r.get("disabled")):
                try:
                    ipaddress.ip_address(gw)
                except ValueError:
                    wan_if.add(gw)                       # brána je jméno rozhraní (pppoe-out1, lte1, wireguard)
        for d in _rows(inv, "dhcp_client"):
            if d.get("interface") and not _true(d.get("disabled")):
                wan_if.add(str(d["interface"]))
        self.wan = {z for z in zl if wan_if & set(members.get(z, []))}
        if not self.wan:
            self.wan = {z for z in zl if z.upper() == "WAN"}
        self.lists: dict[str, list] | None = None
        if "fw_addrlists" in inv:
            self.lists = {}
            for e in _rows(inv, "fw_addrlists"):
                if not _true(e.get("disabled")) and e.get("list"):
                    self.lists.setdefault(str(e["list"]), []).extend(_nets(e.get("address")))

    def by_ifaces(self, ifs: set[str], named: str | None = None) -> dict[str, int]:
        out = {}
        for z in self.zones:
            m = set(self.members.get(z, []))
            if z == named or (m and m <= ifs):
                out[z] = FULL
            elif m & ifs:
                out[z] = PART
        return out

    def by_nets(self, nets: list) -> dict[str, int]:
        out, local = {}, False
        for z in self.zones:
            zn = self.znets.get(z) or []
            if zn and all(any(n.subnet_of(r) for r in nets) for n in zn):
                out[z] = FULL
            elif any(n.overlaps(r) for n in zn for r in nets):
                out[z] = PART
            local = local or z in out
        if not local:
            # adresa mimo všechny místní podsítě = někde za linkou k internetu
            out = {z: PART for z in self.wan}
        return out


def _invert(hit: dict[str, int], zl: list[str]) -> dict[str, int]:
    """Negace (!): co pravidlo pokrývalo celé, vypadne; co částečně, zůstává částečně; ostatní zóny celé."""
    return {z: (PART if hit.get(z) == PART else FULL) for z in zl if hit.get(z) != FULL}


def _side(rule: dict, side: str, ctx: Ctx, addresses: bool = True) -> tuple[dict[str, int], bool]:
    """({zóna: úroveň shody}, je_pravidlo_na_této_straně_omezené_místem)."""
    lst_k, if_k, addr_k, al_k = SIDE_KEYS[side]
    cur = {z: FULL for z in ctx.zones}
    scoped = False
    for key in (lst_k, if_k, addr_k, al_k) if addresses else (lst_k, if_k):
        raw = rule.get(key)
        if not raw:
            continue
        neg, val = str(raw).startswith("!"), str(raw).lstrip("!")
        if key == lst_k:
            if val == "all":
                hit = {z: FULL for z in ctx.zones}
            else:
                hit = ctx.by_ifaces(set(ctx.members.get(val, [])), val if val in ctx.members else None)
        elif key == if_k:
            hit = ctx.by_ifaces({val})
        elif key == addr_k:
            hit = ctx.by_nets(_nets(val))
        else:
            if ctx.lists is None or val not in ctx.lists:
                # seznam adres neznáme (ještě není v inventuře, dynamický, jména) – může se týkat kterékoli zóny
                hit, neg = {z: PART for z in ctx.zones}, False
            else:
                hit = ctx.by_nets(ctx.lists[val])
        if neg:
            hit = _invert(hit, ctx.zones)
        scoped = True
        cur = {z: min(lv, hit[z]) for z, lv in cur.items() if z in hit}
    return cur, scoped


def _states(rule: dict) -> set[str]:
    """Stavy spojení, kterých se pravidlo týká. Negace (!established,related) = všechny ostatní stavy."""
    raw = str(rule.get("connection-state") or "")
    st = {s for s in raw.lstrip("!").split(",") if s}
    if raw.startswith("!"):
        return {"new", "established", "related", "invalid", "untracked"} - st
    return st


def _has_cond(rule: dict) -> bool:
    """Má pravidlo podmínku mimo určení místa (port, protokol, čas…)? U input je cílová adresa podmínka.
    connection-nat-state=dstnat platí jen pro přesměrované porty – podmínka; negace (!dstnat) ne (viz _cell)."""
    if any(rule.get(k) for k in COND_KEYS if k not in LOCATION_KEYS or rule.get("chain") == "input" and k.startswith("dst-")):
        return True
    nat = str(rule.get("connection-nat-state") or "")
    return bool(nat) and not nat.startswith("!")


def describe(rule: dict) -> str:
    """Čitelný popis podmínek pravidla."""
    parts = []
    for side, label in (("in", "z"), ("out", "do")):
        if rule.get(f"{side}-interface-list"):
            parts.append(f"{label} {rule[f'{side}-interface-list']}")
        elif rule.get(f"{side}-interface"):
            parts.append(f"{label} {rule[f'{side}-interface']}")
    if rule.get("protocol"):
        p = str(rule["protocol"])
        if rule.get("dst-port"):
            p += f"/{rule['dst-port']}"
        parts.append(p)
    elif rule.get("dst-port"):
        parts.append(f"port {rule['dst-port']}")
    for k, label in (("src-address", "zdroj"), ("src-address-list", "zdroj ∈"), ("dst-address", "cíl"),
                     ("dst-address-list", "cíl ∈")):
        if rule.get(k):
            parts.append(f"{label} {rule[k]}")
    if rule.get("connection-state"):
        parts.append(f"stav {rule['connection-state']}")
    if rule.get("connection-nat-state"):
        parts.append(f"NAT {rule['connection-nat-state']}")
    if rule.get("time"):
        parts.append(f"čas {rule['time']}")
    shown = {"protocol", "dst-port", "src-address", "src-address-list", "dst-address", "dst-address-list", "time"}
    for k in COND_KEYS:
        if k not in shown and rule.get(k):
            parts.append(f"{k}={rule[k]}")
    if rule.get("to-addresses") or rule.get("to-ports"):
        parts.append(f"→ {rule.get('to-addresses') or ''}{':' + str(rule['to-ports']) if rule.get('to-ports') else ''}")
    if rule.get("jump-target"):
        parts.append(f"→ {rule['jump-target']}")
    return ", ".join(parts) or "vše"


def _kind(rule: dict) -> str:
    """return / invalid / skip / cond / jump / uncond (pro nová spojení)."""
    if _true(rule.get("disabled")) or _true(rule.get("invalid")):
        return "skip"
    act = str(rule.get("action") or "accept")
    st = _states(rule)
    if act in SKIP_ACTIONS:
        return "skip"
    if st and st <= {"established", "related", "untracked"}:
        return "return"
    if st == {"invalid"}:
        return "invalid"
    if st and "new" not in st:
        return "skip"                                    # nová spojení se ho netýkají
    if _has_cond(rule):
        return "cond"
    return "jump" if act == "jump" else "uncond"


MAX_DEPTH = 8


def _cell(chains: dict[str, list[dict]], sides: dict[int, tuple], start: str, src: str, dst: str | None) -> dict:
    """Co se stane s novým spojením src → dst: první pravidlo, které dvojici pokrývá celou a bez dalších podmínek,
    rozhodne. Před ním jsou výjimky – jen pravidla, která se místem (rozhraním, adresou) vážou právě k těmto zónám;
    pravidla bez určení místa (např. „povol ICMP odkudkoli“) platí všude a vedou se zvlášť jako obecná.

    Skoky do vlastních řetězců se procházejí: nepodmíněný skok pro celou dvojici = pokračuje se v cílovém řetězci
    (a po `return` nebo jeho konci zase za skokem); podmíněný skok je výjimka a pravidla v cíli, která se dvojice
    týkají, také. Pravidla v řetězci, kam vede skok vázaný na místo, se místem vážou také."""
    exceptions: list[int] = []

    def level(r: dict) -> int:
        ins, _a, outs, _b = sides[r["index"]]
        return min(ins.get(src, 0), outs.get(dst, 0) if dst is not None else FULL)

    def collect(name: str, stack: tuple) -> list[int]:
        """Pravidla řetězce (i vnořených), která o dvojici můžou rozhodnout – pro podmíněný skok."""
        found = []
        for r in chains.get(name, []):
            if r["_kind"] in ("skip", "return", "invalid") or not level(r):
                continue
            act = str(r.get("action") or "accept")
            if act == "jump" and r.get("jump-target") in chains and r["jump-target"] not in stack and len(stack) < MAX_DEPTH:
                found.extend(collect(str(r["jump-target"]), stack + (str(r["jump-target"]),)))
            elif act in ALLOW or act in BLOCK:
                found.append(r["index"])
        return found

    def walk(name: str, stack: tuple, inherited: bool) -> dict | None:
        """Rozhodnutí, nebo None (řetězec skončil nebo `return` – pokračuje se u volajícího)."""
        for r in chains.get(name, []):
            lv = level(r)
            if not lv:
                continue
            k = r["_kind"]
            if k in ("skip", "return", "invalid"):
                continue
            _i, in_sc, _o, out_sc = sides[r["index"]]
            scoped = in_sc or out_sc or inherited
            act = str(r.get("action") or "accept")
            tgt = str(r.get("jump-target") or "")
            if act == "jump":
                if tgt not in chains or tgt in stack or len(stack) >= MAX_DEPTH:
                    continue
                if k == "jump" and lv == FULL:
                    res = walk(tgt, stack + (tgt,), scoped)
                    if res is not None:
                        return res
                else:
                    inner = collect(tgt, stack + (tgt,))
                    if not scoped:
                        # skok bez určení místa je obecné pravidlo; k dvojici se vážou jen pravidla uvnitř,
                        # která sama místo určují (jinak by se počítala do každé buňky matice)
                        inner = [x for x in inner if sides[x][1] or sides[x][3]]
                    if scoped or inner:
                        exceptions.extend([r["index"]] + [x for x in inner if x not in exceptions])
                continue
            if act == "return":
                if k == "uncond" and lv == FULL:
                    return None
                if scoped:
                    exceptions.append(r["index"])
                continue
            if k == "cond" or lv == PART:
                if scoped:
                    exceptions.append(r["index"])
                continue
            if act in ALLOW or act in BLOCK:
                note = None
                if act in BLOCK and str(r.get("connection-nat-state") or "") == "!dstnat":
                    note = "kromě přesměrovaných portů (dstnat)"
                return {"decision": "allow" if act in ALLOW else "block", "rule": r["index"],
                        "exceptions": list(dict.fromkeys(exceptions)), "note": note}
        return None

    res = walk(start, (start,), False)
    if res is not None:
        return res
    return {"decision": "allow", "rule": None, "exceptions": list(dict.fromkeys(exceptions)),
            "note": "výchozí accept (žádné pravidlo)"}


def _reach(chains: dict[str, list[dict]], start: str, only_plain: bool) -> list[str]:
    """Řetězce dosažitelné skokem z `start` (only_plain = jen nepodmíněné skoky bez určení místa)."""
    seen, todo = [start], [start]
    while todo:
        for r in chains.get(todo.pop(), []):
            t = str(r.get("jump-target") or "")
            if r["_kind"] == "skip" or str(r.get("action")) != "jump" or t not in chains or t in seen:
                continue
            if only_plain and (r["_kind"] != "jump" or any(r.get(k) for k in LOCATION_KEYS)):
                continue
            seen.append(t)
            todo.append(t)
    return seen


def analyze(inv: dict) -> dict | None:
    if "fw_filter" not in inv:
        return None
    zl, members = zones(inv)
    rules = []
    for idx, r in enumerate(_rows(inv, "fw_filter")):
        rules.append(dict(r, index=idx, _kind=_kind(r)))
    ctx = Ctx(inv, zl, members)
    out: dict[str, Any] = {"zones": zl, "members": members, "matrix": {}, "router": {}, "general": {},
                           "return_traffic": {}, "drop_invalid": {},
                           "subnets": {z: sorted({str(n) for n in ctx.znets.get(z, [])}) for z in zl}}
    scope: dict[int, dict] = {}
    chains: dict[str, list[dict]] = {}
    for r in rules:
        chains.setdefault(str(r.get("chain") or ""), []).append(r)
    # vlastní řetězec se vyhodnocuje jako ten, odkud na něj vede skok (forward: cíl je zóna, input: router)
    base_of = {c: b for b in ("input", "forward") for c in _reach(chains, b, False)}
    sides: dict[int, tuple] = {}
    for r in rules:
        fwd = base_of.get(str(r.get("chain") or ""), "forward") == "forward"
        ins, in_sc = _side(r, "in", ctx)
        # do routeru (input) cílová adresa neurčuje zónu – je to podmínka
        outs, out_sc = _side(r, "out", ctx) if fwd else ({z: FULL for z in zl}, False)
        sides[r["index"]] = (ins, in_sc, outs, out_sc)
        scope[r["index"]] = {"src": sorted(ins) if in_sc else None, "dst": sorted(outs) if out_sc else None}
    for chain in ("forward", "input"):
        # pravidla řetězce a vlastních řetězců, kam z něj vede skok pro všechno (bez podmínky a místa)
        plain = [r for c in _reach(chains, chain, True) for r in chains.get(c, [])]
        # obecná pravidla: mají podmínku, ale žádné určení místa – platí pro všechny dvojice zón
        out["general"][chain] = [r["index"] for r in plain if r["_kind"] == "cond" and not sides[r["index"]][1]
                                 and not sides[r["index"]][3]]
        out["return_traffic"][chain] = any(r["_kind"] == "return" and r.get("action") in ("accept", "fasttrack-connection")
                                           for r in plain)
        out["drop_invalid"][chain] = any(r["_kind"] == "invalid" and r.get("action") in BLOCK for r in plain)
        for src in zl:
            if chain == "forward":
                out["matrix"][src] = {dst: _cell(chains, sides, "forward", src, dst) for dst in zl}
            else:
                out["router"][src] = _cell(chains, sides, "input", src, None)
    out["rules"] = [{"index": r["index"], "chain": r.get("chain"), "action": r.get("action") or "accept",
                     "summary": describe(r), "comment": r.get("comment"), "disabled": _true(r.get("disabled")),
                     "dynamic": _true(r.get("dynamic")), "invalid": _true(r.get("invalid")),
                     "packets": _int(r.get("packets")), "bytes": _int(r.get("bytes")), "log": _true(r.get("log")),
                     "kind": r["_kind"], "base": base_of.get(str(r.get("chain") or "")),
                     "src_zones": scope.get(r["index"], {}).get("src"),
                     "dst_zones": scope.get(r["index"], {}).get("dst")} for r in rules]
    out["nat"] = [{"index": i, "chain": r.get("chain"), "action": r.get("action"), "summary": describe(r),
                   "comment": r.get("comment"), "disabled": _true(r.get("disabled")), "dynamic": _true(r.get("dynamic")),
                   "packets": _int(r.get("packets")), "bytes": _int(r.get("bytes"))}
                  for i, r in enumerate(_rows(inv, "fw_nat"))]
    notes = []
    if not zl:
        notes.append("Zařízení nemá žádné seznamy rozhraní (zóny) – matice je prázdná; pravidla jsou níže.")
    if zl and not out["return_traffic"]["forward"] and out["matrix"]:
        notes.append("Ve forward chybí povolení návratového provozu (established,related) – odpovědi mohou být blokované.")
    if not out["drop_invalid"]["forward"]:
        notes.append("Ve forward chybí zahazování invalid spojení (doporučení MikroTiku).")
    out["notes"] = notes
    return out


def _int(v: Any) -> int | None:
    try:
        return int(str(v))
    except (TypeError, ValueError):
        return None
