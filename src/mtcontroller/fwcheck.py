"""Firewall – overview and check (read-only): findings over the gateway rules and the "would it pass?" test.

Findings (`check`):
- what is forwarded from the internet inside and is risky (remote desktop, SSH, databases…) without a source restriction,
- nothing is denied from the internet inside or to the router,
- rules that are never used because an earlier rule already decided the same traffic,
- rules without a single hit since the gateway started (RouterOS counters are since the restart, so only after a week of runtime),
- rules added outside the controller on a gateway the controller manages,
- missing allowing of replies and dropping of invalid connections (from firewall.analyze).

The test (`trace`) walks the rule chain for a NEW connection source → destination the same way as the router: the
first rule that matches and decides (accept / drop / reject) determines the result. Conditions that cannot be
evaluated from the inventory (time, marks, content, rate limits…) are not guessed – the rule is listed as "may hit"
and the walk continues.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from . import firewall
from .firewall import ALLOW, BLOCK, FULL, _nets, _rows, _true

SECTIONS = ["fw_filter", "fw_nat", "fw_addrlists", "if_lists", "if_list_members", "addresses", "routes_default",
            "dhcp_client", "resource"]
# ports that must not be reachable from the internet for anyone: [(port, service)]
RISKY = {3389: "vzdálená plocha (RDP)", 22: "SSH", 23: "telnet", 445: "sdílení souborů (SMB)", 139: "sdílení souborů (SMB)",
         5900: "VNC", 3306: "databáze MySQL", 5432: "databáze PostgreSQL", 1433: "databáze MS SQL", 8291: "WinBox",
         8728: "API RouterOS", 21: "FTP", 161: "SNMP", 5060: "telefonie (SIP)", 2049: "NFS", 6379: "Redis", 27017: "MongoDB"}
UNUSED_AFTER_DAYS = 7
MAX_JUMPS = 8
# conditions the test can evaluate; the others from firewall.COND_KEYS give "maybe"
KNOWN = {"protocol", "dst-port", "port", "src-address", "src-address-list", "dst-address", "dst-address-list",
         "dst-address-type"}


def _ports(spec: Any) -> list[tuple[int, int]]:
    out = []
    for part in str(spec or "").lstrip("!").split(","):
        m = re.fullmatch(r"\s*(\d+)(?:-(\d+))?\s*", part)
        if m:
            a = int(m.group(1))
            out.append((a, int(m.group(2) or a)))
    return out


def uptime_days(inv: dict) -> float | None:
    """How long the gateway has been running (rule counters are since boot). None = unknown."""
    res = inv.get("resource")
    if isinstance(res, list):
        res = res[0] if res else {}
    up = str((res or {}).get("uptime") or "")
    parts = re.findall(r"(\d+)([wdhms])", up)
    if not parts:
        return None
    sec = sum(int(n) * {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}[u] for n, u in parts)
    return sec / 86400


def _f(level: str, code: str, title: str, text: str, rules: list[int] | None = None, nat: list[int] | None = None) -> dict:
    return {"level": level, "code": code, "title": title, "text": text, "rules": rules or [], "nat": nat or []}


def _exposed(inv: dict, ctx: firewall.Ctx) -> tuple[list[dict], list[dict]]:
    """(findings, list of forwards from the internet) from dst-nat rules."""
    wan_ifs = {i for z in ctx.wan for i in ctx.members.get(z, [])}
    found, ports = [], []
    for i, r in enumerate(_rows(inv, "fw_nat")):
        if _true(r.get("disabled")) or r.get("chain") != "dstnat" or r.get("action") not in ("dst-nat", "netmap", "redirect"):
            continue
        ifl, iface = str(r.get("in-interface-list") or ""), str(r.get("in-interface") or "")
        from_wan = (ifl in ctx.wan) or (iface in wan_ifs) or (not ifl and not iface)
        if ifl.startswith("!") or iface.startswith("!"):
            from_wan = True
        if not from_wan:
            continue
        open_to_all = not r.get("src-address") and not r.get("src-address-list")
        proto = str(r.get("protocol") or "")
        pr = _ports(r.get("dst-port"))
        target = f"{r.get('to-addresses') or 'router'}{':' + str(r['to-ports']) if r.get('to-ports') else ''}"
        ports.append({"nat": i, "protocol": proto, "ports": str(r.get("dst-port") or ""), "target": target,
                      "open": open_to_all, "comment": r.get("comment")})
        if not open_to_all:
            continue
        inner = _ports(r.get("to-ports")) or pr
        risky = sorted({name for lo, hi in pr + inner for p, name in RISKY.items() if lo <= p <= hi})
        if risky:
            found.append(_f("critical", "exposed", f"{risky[0][0].upper() + risky[0][1:]}: otevřeno celému internetu",
                            f"Přesměrování {proto} {r.get('dst-port') or ''} → {target} nemá omezený zdroj. "
                            f"Takovou službu zkouší útočníci nepřetržitě – omez ji na známé adresy nebo ji zpřístupni přes VPN.",
                            nat=[i]))
        elif not pr:
            found.append(_f("critical", "exposed_all", "Přesměrování bez určení portu",
                            f"Pravidlo přesměruje z internetu na {target} veškerý provoz, ne jen vybrané porty – "
                            f"cíl je vystavený celý.", nat=[i]))
    return found, ports


def _shadowed(fw: dict, inv: dict, ctx: firewall.Ctx) -> list[tuple[int, int]]:
    """[(rule that is never used; earlier rule that shadowed it)]."""
    out = []
    for chain in ("forward", "input"):
        deciders: list[tuple[int, dict, dict]] = []      # (index, source zones whole, destination zones whole)
        for idx, r in enumerate(_rows(inv, "fw_filter")):
            if r.get("chain") != chain:
                continue
            kind = firewall._kind(r)
            if kind == "skip":
                continue
            ins, _a = firewall._side(r, "in", ctx)
            outs, _b = firewall._side(r, "out", ctx, addresses=chain == "forward") if chain == "forward" else ({z: FULL for z in ctx.zones}, False)
            if kind in ("cond", "uncond") and ins and outs:
                for didx, dins, douts in deciders:
                    if all(dins.get(z) == FULL for z in ins) and all(douts.get(z) == FULL for z in outs):
                        out.append((idx, didx))
                        break
            act = str(r.get("action") or "accept")
            if kind == "uncond" and (act in ALLOW or act in BLOCK) and not r.get("connection-nat-state") \
                    and not r.get("connection-state"):
                deciders.append((idx, ins, outs))
    return out


def check(inv: dict, managed: bool = False) -> dict | None:
    """Findings and summary of the gateway firewall. None = the firewall is not in the inventory."""
    fw = firewall.analyze(inv)
    if fw is None:
        return None
    zl, members = firewall.zones(inv)
    ctx = firewall.Ctx(inv, zl, members)
    findings, ports = _exposed(inv, ctx)
    inner = [z for z in zl if z not in ctx.wan]
    for w in sorted(ctx.wan):
        open_to = [d for d in inner if fw["matrix"].get(w, {}).get(d, {}).get("decision") == "allow"]
        if open_to:
            findings.append(_f("critical", "wan_forward", f"Z internetu do sítě není nic zakázáno ({', '.join(open_to)})",
                               f"Nová spojení ze zóny {w} do vnitřních zón procházejí. Správně má firewall z internetu "
                               f"pouštět jen odpovědi a přesměrované porty.",
                               [c["rule"] for d in open_to if (c := fw["matrix"][w][d]).get("rule") is not None]))
        if fw["router"].get(w, {}).get("decision") == "allow":
            c = fw["router"][w]
            findings.append(_f("critical", "wan_input", "Router přijímá z internetu všechno",
                               f"Na samotný router se ze zóny {w} dostane cokoli (správa, DNS…). Má být povolené jen to, "
                               f"co je nutné, a zbytek zahozený.", [c["rule"]] if c.get("rule") is not None else []))
    for note in fw["notes"]:
        if "návratového" in note:
            findings.append(_f("warning", "no_return", "Chybí povolení odpovědí na navázaná spojení", note))
        elif "invalid" in note:
            findings.append(_f("warning", "no_invalid", "Neplatná spojení se nezahazují", note))
        else:
            findings.append(_f("info", "no_zones", "Brána nemá zóny", note))
    shadow = _shadowed(fw, inv, ctx)
    if shadow:
        pairs = ", ".join(f"{a} ({b})" for a, b in shadow[:8])
        findings.append(_f("warning", "shadowed", f"Pravidla, která se nikdy nepoužijí: {len(shadow)}",
                           f"Dřívější pravidlo stejný provoz už rozhodne, takže na tato nikdy nedojde (v závorce je "
                           f"pravidlo, které rozhodne dřív): {pairs}. Buď jsou zbytečná, nebo jsou ve špatném pořadí.",
                           [a for a, _b in shadow]))
    days = uptime_days(inv)
    hidden = {a for a, _b in shadow}
    if days is not None and days >= UNUSED_AFTER_DAYS:
        unused = [r["index"] for r in fw["rules"] if not r["disabled"] and not r["dynamic"] and r["kind"] != "skip"
                  and r["packets"] == 0 and r["index"] not in hidden]
        if unused:
            findings.append(_f("info", "unused", f"Pravidla bez jediného zásahu: {len(unused)}",
                               f"Od startu brány před {int(days)} dny tato pravidla nezachytila nic. Mohou to být "
                               f"pozůstatky po zrušené službě – zkontroluj je.", unused))
    own = [r["index"] for r in fw["rules"] if not r["dynamic"] and not str(r.get("comment") or "").startswith("mtc")]
    if managed and own and len(own) < len(fw["rules"]):
        findings.append(_f("info", "manual", f"Pravidla přidaná mimo controller: {len(own)}",
                           "Nemají značku mtc. Controller je nechává být, ale nezná jejich účel a při úpravách "
                           "firewallu s nimi nepočítá.", own))
    order = {"critical": 0, "warning": 1, "info": 2}
    findings.sort(key=lambda f: order[f["level"]])
    active = [r for r in fw["rules"] if not r["disabled"]]
    return {"findings": findings, "exposed": ports, "uptime_days": round(days, 1) if days is not None else None,
            "summary": {"rules": len(active), "disabled": len(fw["rules"]) - len(active), "nat": len([n for n in fw["nat"] if not n["disabled"]]),
                        "exposed": len(ports), "dropped_packets": sum(r["packets"] or 0 for r in active if r["action"] in BLOCK),
                        "counters": any(r["packets"] is not None for r in active)}}


# --- test: would it pass? ---------------------------------------------------------------------------------------

class TraceError(ValueError):
    pass


def _ip(v: Any, src: bool) -> ipaddress.IPv4Address:
    try:
        return ipaddress.IPv4Address(str(v or "").strip())
    except ValueError:
        raise TraceError("odkud: zadej adresu IPv4, např. 192.168.40.25" if src
                         else "kam: zadej adresu IPv4, např. 192.168.10.5") from None


def _iface_of(ip: ipaddress.IPv4Address, inv: dict, wan: list[str]) -> tuple[str | None, bool]:
    """(interface where the address lies; it is the router's own address)."""
    best: tuple[int, str] | None = None
    local = False
    for a in _rows(inv, "addresses"):
        if _true(a.get("disabled")) or not a.get("interface"):
            continue
        try:
            ifc = ipaddress.IPv4Interface(str(a.get("address")))
        except ValueError:
            continue
        if ifc.ip == ip:
            local = True
        if ip in ifc.network and (best is None or ifc.network.prefixlen > best[0]):
            best = (ifc.network.prefixlen, str(a["interface"]))
    if best:
        return best[1], local
    return (wan[0] if wan else None), local


def _addr_match(spec: Any, ip: ipaddress.IPv4Address, lists: dict | None = None, is_list: bool = False) -> bool | None:
    raw = str(spec)
    neg, val = raw.startswith("!"), raw.lstrip("!")
    if is_list:
        if lists is None or val not in lists:
            return None
        nets = lists[val]
    else:
        nets = _nets(val)
        if not nets:
            return None
    return any(ip in n for n in nets) != neg


def _rule_match(r: dict, q: dict, ctx: firewall.Ctx) -> tuple[bool | None, list[str]]:
    """(matches / does not match / don't know, conditions that could not be evaluated)."""
    unknown: list[str] = []
    res: list[bool | None] = []
    for side, ifc in (("in", q["in_if"]), ("out", q["out_if"])):
        for key in (f"{side}-interface-list", f"{side}-interface"):
            raw = r.get(key)
            if not raw:
                continue
            neg, val = str(raw).startswith("!"), str(raw).lstrip("!")
            if ifc is None:
                res.append(None if side == "out" and q["chain"] == "input" else False)
                continue
            hit = (val == "all" or ifc in ctx.members.get(val, [])) if key.endswith("list") else ifc == val
            res.append(hit != neg)
    for key, ip, is_list in (("src-address", q["src"], False), ("dst-address", q["dst"], False),
                             ("src-address-list", q["src"], True), ("dst-address-list", q["dst"], True)):
        if r.get(key):
            m = _addr_match(r[key], ip, ctx.lists, is_list)
            if m is None:
                unknown.append(key)
            res.append(m)
    if r.get("protocol"):
        neg, val = str(r["protocol"]).startswith("!"), str(r["protocol"]).lstrip("!")
        res.append((val == q["proto"]) != neg)
    for key in ("dst-port", "port"):
        if r.get(key):
            if q["port"] is None:
                res.append(False)
            else:
                neg = str(r[key]).startswith("!")
                res.append(any(lo <= q["port"] <= hi for lo, hi in _ports(r[key])) != neg)
    if r.get("connection-state"):
        neg = str(r["connection-state"]).startswith("!")
        st = {s for s in str(r["connection-state"]).lstrip("!").split(",") if s}
        res.append(("new" in st) != neg)
    if r.get("connection-nat-state"):
        neg, val = str(r["connection-nat-state"]).startswith("!"), str(r["connection-nat-state"]).lstrip("!")
        if val == "dstnat":
            res.append(q["dstnat"] != neg)
        else:
            unknown.append("connection-nat-state")
            res.append(None)
    if r.get("dst-address-type"):
        neg, val = str(r["dst-address-type"]).startswith("!"), str(r["dst-address-type"]).lstrip("!")
        if val == "local":
            res.append(q["dst_local"] != neg)
        else:
            unknown.append("dst-address-type")
            res.append(None)
    for key in firewall.COND_KEYS:
        if key not in KNOWN and r.get(key):
            unknown.append(key)
            res.append(None)
    if any(x is False for x in res):
        return False, []
    return (None if any(x is None for x in res) else True), unknown


def _walk(rules: list[dict], chain: str, q: dict, ctx: firewall.Ctx, maybe: list[dict], depth: int = 0) -> dict | None:
    for r in rules:
        if r.get("chain") != chain or _true(r.get("disabled")) or _true(r.get("invalid")):
            continue
        act = str(r.get("action") or "accept")
        hit, unknown = _rule_match(r, dict(q, chain=q["chain"]), ctx)
        if hit is False:
            continue
        if hit is None:
            if act in ALLOW or act in BLOCK or act == "jump":
                maybe.append({"rule": r["index"], "action": act, "why": sorted(set(unknown))})
            continue
        if act in ALLOW or act in BLOCK:
            return {"verdict": "allow" if act in ALLOW else "block", "rule": r["index"]}
        if act == "jump" and r.get("jump-target") and depth < MAX_JUMPS:
            got = _walk(rules, str(r["jump-target"]), q, ctx, maybe, depth + 1)
            if got:
                return got
        if act == "return":
            return None
    return None


def trace(inv: dict, src: Any, dst: Any, proto: Any, port: Any) -> dict:
    """Would a NEW connection src → dst (protocol, destination port) pass the gateway firewall?"""
    if "fw_filter" not in inv:
        raise TraceError("brána zatím nemá firewall v inventuře")
    a, b = _ip(src, True), _ip(dst, False)
    proto = str(proto or "tcp").lower()
    if proto not in ("tcp", "udp", "icmp"):
        raise TraceError("služba: tcp, udp nebo icmp")
    p: int | None = None
    if proto != "icmp":
        try:
            p = int(str(port).strip())
        except (TypeError, ValueError):
            raise TraceError("zadej cílový port 1–65535") from None
        if not 1 <= p <= 65535:
            raise TraceError("zadej cílový port 1–65535")
    zl, members = firewall.zones(inv)
    ctx = firewall.Ctx(inv, zl, members)
    wan = sorted({i for z in ctx.wan for i in members.get(z, [])})
    in_if, _x = _iface_of(a, inv, wan)
    out_if, dst_local = _iface_of(b, inv, wan)
    zone = lambda i: next((z for z in zl if i in members.get(z, [])), None)  # noqa: E731
    steps: list[str] = []
    dstnat = False
    rules = [dict(r, index=i) for i, r in enumerate(_rows(inv, "fw_filter"))]
    q = {"src": a, "dst": b, "proto": proto, "port": p, "in_if": in_if, "out_if": out_if, "dstnat": False,
         "dst_local": dst_local, "chain": "input" if dst_local else "forward"}
    if dst_local:
        # the destination is the router's address: port forwards first, otherwise it is traffic to the router itself
        for i, r in enumerate(_rows(inv, "fw_nat")):
            if _true(r.get("disabled")) or r.get("chain") != "dstnat" or r.get("action") not in ("dst-nat", "netmap"):
                continue
            hit, _u = _rule_match(dict(r, index=i), dict(q, chain="forward", out_if=None), ctx)
            if hit and r.get("to-addresses"):
                try:
                    b2 = ipaddress.IPv4Address(str(r["to-addresses"]).split("-")[0].split(",")[0])
                except ValueError:
                    continue
                p2 = _ports(r.get("to-ports"))
                steps.append(f"Přesměrování (NAT {i}): {b}:{p} → {b2}:{p2[0][0] if p2 else p}")
                b, p, dstnat = b2, (p2[0][0] if p2 else p), True
                out_if, dst_local = _iface_of(b, inv, wan)
                q.update(dst=b, port=p, out_if=out_if, dstnat=True, dst_local=False, chain="forward")
                break
    if q["chain"] == "input":
        q["out_if"] = None
    maybe: list[dict] = []
    got = _walk(rules, q["chain"], q, ctx, maybe)
    res = got or {"verdict": "allow", "rule": None}
    summary = {r["index"]: firewall.describe(r) for r in rules}
    comment = {r["index"]: r.get("comment") for r in rules}
    return {"verdict": res["verdict"], "rule": res["rule"], "rule_summary": summary.get(res["rule"]) if res["rule"] is not None else None,
            "rule_comment": comment.get(res["rule"]) if res["rule"] is not None else None,
            "default": res["rule"] is None, "chain": q["chain"], "dstnat": dstnat, "steps": steps,
            "in_interface": in_if, "out_interface": q["out_if"], "src_zone": zone(in_if), "dst_zone": zone(q["out_if"]) if q["out_if"] else None,
            "maybe": [dict(m, summary=summary.get(m["rule"])) for m in maybe[:10]],
            "query": {"src": str(a), "dst": str(b), "protocol": proto, "port": p}}
