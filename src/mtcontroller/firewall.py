"""The firewall as a UniFi zone-based firewall (read-only so far).

Zone = interface list (/interface list, e.g. LAN, WAN, GUEST). The zone matrix shows for each pair source →
destination (chain forward) and source → router (chain input) what happens to a NEW connection: the first rule that
applies to the pair without further conditions decides (accept → allowed, drop/reject → blocked); rules with a
condition (port, protocol, address, time…) before it are exceptions.
Without a deciding rule the RouterOS default accept applies. Jumps into custom chains are followed (`_cell`), interface
lists composed via include/exclude are expanded (`zones`).

Return traffic (connection-state=established,related) and dropping invalid are not counted into the matrix – they
are shown separately, as in UniFi.
"""

from __future__ import annotations

import ipaddress
from typing import Any

BUILTIN = {"all", "none", "dynamic", "static"}
SKIP_ACTIONS = {"passthrough", "log", "add-src-to-address-list", "add-dst-to-address-list", "fasttrack-connection"}
ALLOW, BLOCK = {"accept"}, {"drop", "reject", "tarpit"}
# conditions that make a rule an exception (it does not apply to the whole zone pair)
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
    # a member can also be another list – expand one level
    for z, ifs in members.items():
        extra = [i for x in ifs if x in members for i in members[x]]
        members[z] = sorted(set([i for i in ifs if i not in members] + extra))
    # composing lists: include=LAN,GUEST adds their members, exclude=… removes them (one level, as in RouterOS)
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


# --- what a rule targets: zones by interface list, interface, address and address list ---------------------------
# Match level of a rule with a zone: FULL = the rule covers the whole zone, PART = only part of it (one interface of several,
# one address from a subnet), 0 = does not concern the zone. Conditions on one side combine as an intersection (minimum).
FULL, PART = 2, 1
SIDE_KEYS = {"in": ("in-interface-list", "in-interface", "src-address", "src-address-list"),
             "out": ("out-interface-list", "out-interface", "dst-address", "dst-address-list")}
LOCATION_KEYS = {k for ks in SIDE_KEYS.values() for k in ks}


def _nets(value: Any) -> list:
    """Rule address (IP, CIDR, range a–b) → list of networks; IPv6 and names are skipped."""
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
    """What needs to be known about zones to classify a rule: members, subnets, internet interfaces, address lists."""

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
                    wan_if.add(gw)                       # the gateway is an interface name (pppoe-out1, lte1, wireguard)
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
            # an address outside all local subnets = somewhere behind the internet link
            out = {z: PART for z in self.wan}
        return out


def _invert(hit: dict[str, int], zl: list[str]) -> dict[str, int]:
    """Negation (!): what the rule covered fully drops out; what partially stays partial; other zones fully."""
    return {z: (PART if hit.get(z) == PART else FULL) for z in zl if hit.get(z) != FULL}


def _side(rule: dict, side: str, ctx: Ctx, addresses: bool = True) -> tuple[dict[str, int], bool]:
    """({zone: match level}, is_the_rule_on_this_side_limited_by_location)."""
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
                # we do not know the address list (not in the inventory yet, dynamic, names) – it can concern any zone
                hit, neg = {z: PART for z in ctx.zones}, False
            else:
                hit = ctx.by_nets(ctx.lists[val])
        if neg:
            hit = _invert(hit, ctx.zones)
        scoped = True
        cur = {z: min(lv, hit[z]) for z, lv in cur.items() if z in hit}
    return cur, scoped


def _states(rule: dict) -> set[str]:
    """Connection states the rule concerns. Negation (!established,related) = all other states."""
    raw = str(rule.get("connection-state") or "")
    st = {s for s in raw.lstrip("!").split(",") if s}
    if raw.startswith("!"):
        return {"new", "established", "related", "invalid", "untracked"} - st
    return st


def _has_cond(rule: dict) -> bool:
    """Does the rule have a condition other than location (port, protocol, time…)? For input the destination address is a condition.
    connection-nat-state=dstnat applies only to forwarded ports – a condition; the negation (!dstnat) is not (see _cell)."""
    if any(rule.get(k) for k in COND_KEYS if k not in LOCATION_KEYS or rule.get("chain") == "input" and k.startswith("dst-")):
        return True
    nat = str(rule.get("connection-nat-state") or "")
    return bool(nat) and not nat.startswith("!")


def describe(rule: dict) -> str:
    """Readable description of the rule's conditions."""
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
    """return / invalid / skip / cond / jump / uncond (for new connections)."""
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
        return "skip"                                    # new connections are not concerned
    if _has_cond(rule):
        return "cond"
    return "jump" if act == "jump" else "uncond"


MAX_DEPTH = 8


def _cell(chains: dict[str, list[dict]], sides: dict[int, tuple], start: str, src: str, dst: str | None) -> dict:
    """What happens to a new connection src → dst: the first rule that covers the pair fully and without further
    conditions decides. Before it are exceptions – only rules bound by location (interface, address) to exactly these
    zones; rules without a location (e.g. "allow ICMP from anywhere") apply everywhere and are listed separately as general.

    Jumps into custom chains are followed: an unconditional jump for the whole pair = continues in the target chain (and
    after `return` or its end again after the jump); a conditional jump is an exception, and so are the rules in the target
    that concern the pair. Rules in a chain reached by a location-bound jump are bound to the location too."""
    exceptions: list[int] = []

    def level(r: dict) -> int:
        ins, _a, outs, _b = sides[r["index"]]
        return min(ins.get(src, 0), outs.get(dst, 0) if dst is not None else FULL)

    def collect(name: str, stack: tuple) -> list[int]:
        """Rules of a chain (nested ones too) that can decide about the pair – for a conditional jump."""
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
        """A decision, or None (the chain ended or `return` – continue at the caller)."""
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
                        # a jump without a location is a general rule; only the rules inside
                        # that determine a location themselves are bound to the pair (otherwise it would count into every matrix cell)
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
    """Chains reachable by a jump from `start` (only_plain = only unconditional jumps without a location)."""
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
    # a custom chain is evaluated like the one the jump comes from (forward: the destination is a zone, input: the router)
    base_of = {c: b for b in ("input", "forward") for c in _reach(chains, b, False)}
    sides: dict[int, tuple] = {}
    for r in rules:
        fwd = base_of.get(str(r.get("chain") or ""), "forward") == "forward"
        ins, in_sc = _side(r, "in", ctx)
        # into the router (input) the destination address does not determine a zone – it is a condition
        outs, out_sc = _side(r, "out", ctx) if fwd else ({z: FULL for z in zl}, False)
        sides[r["index"]] = (ins, in_sc, outs, out_sc)
        scope[r["index"]] = {"src": sorted(ins) if in_sc else None, "dst": sorted(outs) if out_sc else None}
    for chain in ("forward", "input"):
        # rules of the chain and of custom chains reached from it by a jump for everything (without condition and location)
        plain = [r for c in _reach(chains, chain, True) for r in chains.get(c, [])]
        # general rules: they have a condition but no location – they apply to all zone pairs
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
